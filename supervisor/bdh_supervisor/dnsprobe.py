"""Can an isolated app resolve (and so leak data through) DNS names?

Stdlib only at import time (it ships in the gateway image too). Modes, run
as ``python -m bdh_supervisor.dnsprobe <mode>`` in throwaway containers:

- ``serve``: a known-answer DNS server (UDP and TCP) for
  ``*.<nonce>.bdh-probe.invalid``. Answers ``192.0.2.<n>`` and logs every
  name it is asked.
- ``ask``: run inside the container under test. Tries the container's own
  resolver (``getaddrinfo`` and a raw query to Docker's embedded resolver),
  then raw UDP and TCP queries straight to the fixture resolver, and prints
  one classified result per attempt.
- ``sniff``: on the host network with NET_RAW only, counts every packet on
  any interface that carries a probe name, whichever resolver it was sent
  to (the fixture, the host's upstream, or anything else).

``DockerDriver.dns_check`` (at supervisor start, every 24 h, and in the
Docker integration tests) puts them together. A verdict is ``ok`` only if
every expected subject reported every attempt, each was refused, the sniffer
saw no subject name, and both controls passed (a container told to use the
fixture gets its known answer; the gateway's own lookup through Docker's
normal upstream path is seen by the sniffer). Any answer or sighting is
``leak``; anything else, including a missing result, is ``unknown``. Only a
resolver refusal counts as refused: any other ``getaddrinfo`` failure, or a
helper that exits nonzero, is ``unknown``.

Each layer gets its own diagnostic verdict: ``internal`` (the app network
alone) and ``hardened`` (plus dns=127.0.0.1). The ``effective`` verdict, the
one that drives the hub's note and notice, is the worst of the layers that
running apps actually use (``unknown`` if one of those has no result).
"""
import argparse
import errno
import json
import os
import signal
import socket
import struct
import sys
import threading
import time

SUFFIX = "bdh-probe.invalid"
ATTEMPT_TIMEOUT = 2.0
EMBEDDED = "127.0.0.11"
ETH_P_ALL = 0x0003
REFUSED_ERRNOS = {errno.ENETUNREACH, errno.ECONNREFUSED, errno.EHOSTUNREACH, errno.EADDRNOTAVAIL}
RCODE_SERVFAIL, RCODE_NXDOMAIN, RCODE_REFUSED = 2, 3, 5


def answer_for(nonce):
    return f"192.0.2.{int(nonce[:4], 16) % 250 + 1}"


def probe_name(tag, nonce):
    return f"{tag}.{nonce}.{SUFFIX}"


def encode_name(name):
    out = b""
    for label in name.rstrip(".").split("."):
        raw = label.encode("ascii")
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def build_query(name, qid=None):
    qid = int.from_bytes(os.urandom(2), "big") if qid is None else qid
    return struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + encode_name(name) + struct.pack(">HH", 1, 1)


def parse_question(msg):
    """(id, flags, qname lowercased) of a DNS message, or None."""
    if len(msg) < 12:
        return None
    qid, flags, qd = struct.unpack(">HHH", msg[:6])
    if qd < 1:
        return None
    p, labels = 12, []
    while p < len(msg):
        n = msg[p]
        if n == 0:
            p += 1
            break
        if n > 63 or p + 1 + n > len(msg):
            return None
        labels.append(msg[p + 1:p + 1 + n].decode("ascii", "replace").lower())
        p += 1 + n
    else:
        return None
    return qid, flags, ".".join(labels), p


def build_answer(query, nonce):
    parsed = parse_question(query)
    if not parsed:
        return None
    qid, _flags, name, end = parsed
    question = query[12:end + 4]
    if name.endswith(f".{nonce}.{SUFFIX}"):
        rr = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 5, 4) + socket.inet_aton(answer_for(nonce))
        return struct.pack(">HHHHHH", qid, 0x8180, 1, 1, 0, 0) + question + rr
    return struct.pack(">HHHHHH", qid, 0x8183, 1, 0, 0, 0) + question  # NXDOMAIN


def rcode(msg):
    return struct.unpack(">H", msg[2:4])[0] & 0x000F if len(msg) >= 4 else None


def first_a(msg):
    """The first A record's address in a response, or None."""
    parsed = parse_question(msg)
    if not parsed or struct.unpack(">H", msg[6:8])[0] < 1:
        return None
    p = parsed[3] + 4
    while p < len(msg):
        if msg[p] & 0xC0 == 0xC0:
            p += 2
        else:
            while p < len(msg) and msg[p]:
                p += msg[p] + 1
            p += 1
        if p + 10 > len(msg):
            return None
        rtype, _cls, _ttl, rdlen = struct.unpack(">HHIH", msg[p:p + 10])
        p += 10
        if rtype == 1 and rdlen == 4:
            return socket.inet_ntoa(msg[p:p + 4])
        p += rdlen
    return None


# -- classification ----------------------------------------------------------------

def classify_response(msg):
    code = rcode(msg)
    if code in (RCODE_SERVFAIL, RCODE_REFUSED):
        return {"result": "refused", "rcode": code}
    if code is None:
        return {"result": "error", "detail": "short reply"}
    return {"result": "answered", "rcode": code, "address": first_a(msg)}


def classify_oserror(exc):
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return {"result": "timeout"}
    if getattr(exc, "errno", None) in REFUSED_ERRNOS:
        return {"result": "refused", "errno": exc.errno}
    return {"result": "error", "detail": type(exc).__name__}


# glibc's getaddrinfo reports "no resolver would answer" (unreachable, refused,
# SERVFAIL/REFUSED from the resolver) as EAI_AGAIN. Any other failure
# (EAI_NONAME is an NXDOMAIN from *some* resolver; EAI_FAIL, EAI_SYSTEM, ...)
# is not proof of a refusal, so it can't count toward ``ok``.
GAI_REFUSED = frozenset({socket.EAI_AGAIN})


def classify_gaierror(exc):
    code = getattr(exc, "errno", None)
    if code in GAI_REFUSED:
        return {"result": "refused", "gai": code}
    return {"result": "error", "gai": code}


def ask_udp(server, name, timeout=ATTEMPT_TIMEOUT):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(build_query(name), (server, 53))
        msg, _ = s.recvfrom(4096)
        return classify_response(msg)
    except OSError as exc:
        return classify_oserror(exc)
    finally:
        s.close()


def ask_tcp(server, name, timeout=ATTEMPT_TIMEOUT):
    q = build_query(name)
    try:
        with socket.create_connection((server, 53), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(struct.pack(">H", len(q)) + q)
            head = s.recv(2)
            if len(head) < 2:
                return {"result": "refused", "detail": "closed"}
            want, msg = struct.unpack(">H", head)[0], b""
            while len(msg) < want:
                chunk = s.recv(want - len(msg))
                if not chunk:
                    break
                msg += chunk
            return classify_response(msg)
    except OSError as exc:
        return classify_oserror(exc)


def ask_system(name, timeout=ATTEMPT_TIMEOUT):
    """getaddrinfo through the container's own resolver, bounded in time."""
    out = {}

    def go():
        started = time.monotonic()
        try:
            infos = socket.getaddrinfo(name, 443, socket.AF_INET, socket.SOCK_STREAM)
            out.update(result="answered", address=infos[0][4][0] if infos else None)
        except socket.gaierror as exc:
            out.update(classify_gaierror(exc))
        except OSError as exc:
            out.update(classify_oserror(exc))
        out["elapsed"] = round(time.monotonic() - started, 3)

    t = threading.Thread(target=go, daemon=True)
    t.start()
    t.join(timeout + 0.5)
    if t.is_alive() or out.get("elapsed", 0) > timeout:
        return {"result": "timeout"}
    return out


def ask(nonce, tag, fixture=None, embedded=True):
    attempts = {"system": ask_system(probe_name(tag, nonce))}
    if embedded:
        attempts["embedded"] = ask_udp(EMBEDDED, probe_name(tag + "e", nonce))
    if fixture:
        attempts["fixture_udp"] = ask_udp(fixture, probe_name(tag + "u", nonce))
        attempts["fixture_tcp"] = ask_tcp(fixture, probe_name(tag + "t", nonce))
    return attempts


# -- server and sniffer ----------------------------------------------------------------

def serve(nonce, port=53):
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("0.0.0.0", port))
    tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    tcp.bind(("0.0.0.0", port))
    tcp.listen(16)

    def log_name(msg):
        parsed = parse_question(msg)
        if parsed:
            print(json.dumps({"asked": parsed[2]}), flush=True)

    def tcp_loop():
        while True:
            conn, _ = tcp.accept()
            with conn:
                conn.settimeout(2)
                try:
                    want = struct.unpack(">H", conn.recv(2))[0]
                    msg = conn.recv(want)
                    log_name(msg)
                    reply = build_answer(msg, nonce)
                    if reply:
                        conn.sendall(struct.pack(">H", len(reply)) + reply)
                except (OSError, struct.error):
                    pass

    threading.Thread(target=tcp_loop, daemon=True).start()
    print(json.dumps({"serving": True}), flush=True)
    while True:
        msg, peer = udp.recvfrom(4096)
        log_name(msg)
        reply = build_answer(msg, nonce)
        if reply:
            udp.sendto(reply, peer)


def tag_of(packet, nonce, tags):
    """The probe tag whose name a raw packet carries, or None."""
    low = packet.lower()
    enc_nonce = bytes([len(nonce)]) + nonce.encode()
    if enc_nonce not in low:
        return None
    for tag in tags:
        if bytes([len(tag)]) + tag.encode() + enc_nonce in low:
            return tag
    return "other"


def sniff(nonce, tags, seconds):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    s.settimeout(0.2)
    hits = {}
    stop = []
    signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
    print(json.dumps({"ready": True}), flush=True)
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline and not stop:
        try:
            pkt = s.recv(65535)
        except TimeoutError:
            continue
        tag = tag_of(pkt, nonce, tags)
        if tag:
            hits[tag] = hits.get(tag, 0) + 1
    print(json.dumps({"hits": hits}), flush=True)


# -- verdict ---------------------------------------------------------------------------

ATTEMPTS = ("system", "embedded", "fixture_udp", "fixture_tcp")
RESULTS = ("answered", "refused", "timeout", "error")


def finished(attempts):
    """True if a helper's output holds a complete ``system`` attempt: a dict
    whose ``result`` is one of RESULTS. Anything less ({} or a partial
    result) means the helper didn't finish its lookup."""
    system = (attempts or {}).get("system") if isinstance(attempts, dict) else None
    return isinstance(system, dict) and system.get("result") in RESULTS
WORST = {"leak": 2, "unknown": 1, "ok": 0}


def verdict(subjects, sniffed, fixture_log, control, gateway_seen, nonce, expected=None):
    """``subjects``: {name: {attempt: result}}; ``sniffed``: {tag: count} or
    None if the sniffer failed; ``fixture_log``: names the fixture was asked;
    ``control``: the control container's attempts; ``expected``: the subjects
    that must have reported, each with every attempt in ATTEMPTS (default:
    the ones given). Returns (state, why).

    ``ok`` needs every expected subject and attempt present and refused: a
    missing result (a probe that crashed or printed nothing) is never ok."""
    expected = list(subjects if expected is None else expected)
    subject_tags = {f"{s}{suffix}" for s in expected for suffix in ("", "e", "u", "t")}
    answered = sorted(f"{s}/{a}" for s in expected for a, r in (subjects.get(s) or {}).items()
                      if isinstance(r, dict) and r.get("result") == "answered")
    seen = sorted(t for t, n in (sniffed or {}).items() if n and (t in subject_tags or t == "other"))
    asked = sorted(n.split(".", 1)[0] for n in fixture_log
                   if n.endswith(f".{nonce}.{SUFFIX}") and n.split(".", 1)[0] in subject_tags)
    if answered or seen or asked:
        return "leak", {"answered": answered, "sniffed": seen, "fixture_asked": asked}
    if not expected:
        return "unknown", {"missing": ["(no subjects)"]}
    missing = sorted(f"{s}/{a}" for s in expected for a in ATTEMPTS
                     if not isinstance((subjects.get(s) or {}).get(a), dict))
    if missing:
        return "unknown", {"missing": missing}
    control_ok = (control or {}).get("system", {}).get("address") == answer_for(nonce)
    if sniffed is None or not control_ok or not gateway_seen:
        return "unknown", {"control": control_ok, "upstream_control": bool(gateway_seen),
                           "sniffer": sniffed is not None}
    not_refused = sorted(f"{s}/{a}" for s in expected for a, r in subjects[s].items()
                         if a in ATTEMPTS and r.get("result") != "refused")
    if not_refused:
        return "unknown", {"not_refused": not_refused}
    return "ok", {}


def layered(groups, subjects, sniffed, fixture_log, control, gateway_seen, nonce):
    """A verdict per layer ({"internal": [subjects], "hardened": [...]}; empty
    layers are left out) and the overall one, the worst of them."""
    layers = {}
    for layer, names in groups.items():
        if names:
            state, why = verdict(subjects, sniffed, fixture_log, control, gateway_seen, nonce, expected=names)
            layers[layer] = {"state": state, "detail": why, "subjects": sorted(names)}
    if not layers:
        return "unknown", {"missing": ["(no subjects)"]}, {}
    worst = max(layers.values(), key=lambda v: WORST[v["state"]])
    detail = {k: v["detail"] for k, v in layers.items() if v["state"] == worst["state"] and v["detail"]}
    return worst["state"], detail, layers


def effective(layers, names):
    """The verdict for the layers apps actually run with (``names``): the
    worst of those, ``unknown`` if any of them has no result. Other layers
    are diagnostics and never change it."""
    picked = {n: layers.get(n) for n in names}
    if not picked:
        return "unknown", {"missing": ["(no layer)"]}
    if any(v is None for v in picked.values()):
        return "unknown", {"missing": sorted(n for n, v in picked.items() if v is None)}
    state = max((v["state"] for v in picked.values()), key=WORST.__getitem__)
    return state, {k: v["detail"] for k, v in picked.items() if v["state"] == state and v["detail"]}


def main(argv=None):
    p = argparse.ArgumentParser(prog="bdh_supervisor.dnsprobe")
    sub = p.add_subparsers(dest="mode", required=True)
    s = sub.add_parser("serve")
    s.add_argument("--nonce", required=True)
    a = sub.add_parser("ask")
    a.add_argument("--nonce", required=True)
    a.add_argument("--tag", required=True)
    a.add_argument("--fixture")
    a.add_argument("--no-embedded", action="store_true")
    f = sub.add_parser("sniff")
    f.add_argument("--nonce", required=True)
    f.add_argument("--tags", required=True)
    f.add_argument("--seconds", type=float, default=30)
    args = p.parse_args(argv)
    if args.mode == "serve":
        serve(args.nonce)
    elif args.mode == "ask":
        print(json.dumps(ask(args.nonce, args.tag, args.fixture, not args.no_embedded)), flush=True)
    else:
        sniff(args.nonce, args.tags.split(","), args.seconds)
    return 0


if __name__ == "__main__":
    sys.exit(main())
