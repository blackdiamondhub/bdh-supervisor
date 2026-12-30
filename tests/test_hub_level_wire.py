"""The hub-level probe over a real socket (#116 review): only a complete, well-formed reply is an answer.

Each case is a raw HTTP response from a one-shot server, read by HubLevel's own urllib opener, so the
framing (Content-Length, chunked) is the real http.client's. A body cut short, whatever its framing, and
a malformed field are no answer (UNKNOWN), never a level or a legacy_ha. Only a genuine 404 is the
old-hub fallback; a level-only 200 is the hub's documented "can't tell" (legacy_ha: no).

A close-delimited body (no Content-Length, not chunked) can't be told from a truncated one by its framing,
but a proper prefix of a JSON object never parses as one, so it is still read as no answer.
"""
import socket
import threading

import pytest

from bdh_supervisor.config import Config
from bdh_supervisor.hublevel import OLD_HUB, UNKNOWN, Answer, HubLevel

FULL = b'{"hub_level": 1, "legacy_ha": true}'


def head(status="200 OK", *headers):
    return ("HTTP/1.1 " + status + "\r\n" + "".join(h + "\r\n" for h in headers) + "\r\n").encode()


def chunk(data):
    return b"%x\r\n" % len(data) + data + b"\r\n"


def json_ok(body, length=None):
    return head("200 OK", "Content-Type: application/json",
                f"Content-Length: {len(body) if length is None else length}", "Connection: close") + body


CASES = {
    # Complete replies: the controls.
    "content-length": (json_ok(FULL), Answer(1, True, True)),
    "chunked": (head("200 OK", "Transfer-Encoding: chunked") + chunk(FULL[:10]) + chunk(FULL[10:]) + b"0\r\n\r\n",
                Answer(1, True, True)),
    "close-delimited": (head("200 OK", "Connection: close") + FULL, Answer(1, True, True)),
    "legacy false": (json_ok(b'{"hub_level": 1, "legacy_ha": false}'), Answer(1, True, False)),
    # The hub left legacy_ha out (it couldn't tell): documented as no, whatever the level.
    "level only": (json_ok(b'{"hub_level": 1}'), Answer(1, True, False)),
    "level 0 only": (json_ok(b'{"hub_level": 0}'), Answer(0, True, False)),
    "404": (head("404 Not Found", "Content-Length: 9", "Connection: close") + b"Not found", OLD_HUB),
    # Cut short: a body that parses is still no answer when it is shorter than declared.
    "short, parses": (json_ok(FULL, length=len(FULL) + 20), UNKNOWN),
    "short level only": (json_ok(b'{"hub_level": 1}', length=40), UNKNOWN),
    "short, truncated": (json_ok(FULL[:20], length=len(FULL)), UNKNOWN),
    "empty, declared": (json_ok(b"", length=len(FULL)), UNKNOWN),
    "chunk cut mid-data": (head("200 OK", "Transfer-Encoding: chunked") + b"40\r\n" + FULL[:20], UNKNOWN),
    "chunk with no last-chunk": (head("200 OK", "Transfer-Encoding: chunked") + chunk(FULL), UNKNOWN),
    "chunk size garbage": (head("200 OK", "Transfer-Encoding: chunked") + b"zz\r\n" + FULL, UNKNOWN),
    "close-delimited, truncated": (head("200 OK", "Connection: close") + FULL[:-1], UNKNOWN),
    "bad content-length": (head("200 OK", "Content-Length: abc", "Connection: close") + FULL, UNKNOWN),
    # Malformed fields.
    "legacy as string": (json_ok(b'{"hub_level": 1, "legacy_ha": "true"}'), UNKNOWN),
    "legacy as number": (json_ok(b'{"hub_level": 1, "legacy_ha": 1}'), UNKNOWN),
    "legacy null": (json_ok(b'{"hub_level": 1, "legacy_ha": null}'), UNKNOWN),
    "level as string": (json_ok(b'{"hub_level": "1", "legacy_ha": true}'), UNKNOWN),
    "level bool": (json_ok(b'{"hub_level": true, "legacy_ha": true}'), UNKNOWN),
    "level negative": (json_ok(b'{"hub_level": -1, "legacy_ha": true}'), UNKNOWN),
    "not an object": (json_ok(b"[1]"), UNKNOWN),
    # Any other status, even with a well-formed body.
    "204": (head("204 No Content", "Connection: close"), UNKNOWN),
    "302": (head("302 Found", "Location: http://127.0.0.1:1/", "Content-Length: 0", "Connection: close"),
            UNKNOWN),
    "500": (head("500 Internal Server Error", f"Content-Length: {len(FULL)}", "Connection: close") + FULL,
            UNKNOWN),
}


def serve_once(raw):
    """A one-shot server that sends ``raw`` to the first request and closes; returns its port."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)

    def run():
        conn, _ = srv.accept()
        with conn:
            conn.settimeout(5)
            buf = b""
            while b"\r\n\r\n" not in buf:
                got = conn.recv(4096)
                if not got:
                    break
                buf += got
            conn.sendall(raw)
            conn.shutdown(socket.SHUT_WR)
        srv.close()

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return srv.getsockname()[1], thread


@pytest.mark.parametrize("raw, want", list(CASES.values()), ids=list(CASES))
def test_only_a_complete_well_formed_reply_is_an_answer(raw, want):
    port, thread = serve_once(raw)
    probe = HubLevel(Config(broker_host="127.0.0.1", broker_port=port, broker_path="/_broker"))
    got = probe.answer(fresh=True)  # never raises: a broken reply is UNKNOWN
    thread.join(5)
    assert got == want
