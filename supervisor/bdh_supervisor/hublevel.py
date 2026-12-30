"""The hub's level, read live from the hub before anything starts.

The hub serves ``GET <broker>/level`` (``{"hub_level": n}``) on its broker
port. The supervisor never trusts a level the hub sent earlier: after a hub
downgrade the older image sends nothing at all, so the level is asked of the
hub that runs now.

* An answer with a level: that level (definite).
* A hub that has no such route (a genuine 404): 0 (definite): an older hub.
* No answer (the hub restarting, a timeout), any other status, or a reply
  that isn't a complete ``{"hub_level": n}`` (a body shorter than its
  Content-Length, a truncated chunked body, malformed JSON or fields): 0, but
  not definite. Nothing new starts on it, and nothing already running is
  stopped for it alone.

Every answer is one ``Answer`` (level, definite, legacy_ha) taken from one
response, so callers that ask at the same time never see each other's parts.
"""
import http.client
import json
import logging
import threading
import time
import urllib.error
import urllib.request
from typing import NamedTuple

log = logging.getLogger("bdh.supervisor")

TTL_S = 30.0          # a definite answer is reused this long
UNKNOWN_TTL_S = 5.0   # no answer: asked again this soon
TIMEOUT_S = 2.0
MAX_BODY = 4096


class Answer(NamedTuple):
    """One response's reading: ``legacy_ha`` is None exactly when ``definite`` is False."""
    level: int
    definite: bool
    legacy_ha: bool | None


UNKNOWN = Answer(0, False, None)
OLD_HUB = Answer(0, True, True)  # no level route: today's behaviour


class HubLevel:
    def __init__(self, cfg, opener=None, clock=time.monotonic):
        self.url = f"http://{cfg.broker_host}:{cfg.broker_port}{cfg.broker_path.rstrip('/')}/level"
        self.opener = opener or urllib.request.build_opener(_NoRedirect).open
        self.clock = clock
        self._lock = threading.Lock()
        self._hit = None  # (at, Answer)

    def answer(self, fresh=False):
        """The whole :class:`Answer`, cached (TTL) unless ``fresh``."""
        now = self.clock()
        with self._lock:
            hit = self._hit
        if hit is not None and not fresh and now - hit[0] < (TTL_S if hit[1].definite else UNKNOWN_TTL_S):
            return hit[1]
        got = self._ask()
        at = self.clock()  # never under the lock: a clock is never waited on with it held
        with self._lock:
            self._hit = (at, got)
        return got

    def get(self, fresh=False):
        """``(level, definite)``."""
        got = self.answer(fresh)
        return got.level, got.definite

    def level(self):
        return self.get()[0]

    def legacy_ha(self):
        """Whether the hub that runs now lets a version that asks for
        unlimited Home Assistant access run (asked live, read from that one
        response): True only for its own ``legacy_ha: true`` or a genuine 404
        (an older hub with no level route, which doesn't police it); False
        for ``false`` or a level answer that leaves the field out (the hub's
        documented "can't tell: no"); None when the hub doesn't give a
        complete, well-formed answer."""
        return self.answer(True).legacy_ha

    def _ask(self):
        try:
            with self.opener(self.url, timeout=TIMEOUT_S) as resp:
                status = getattr(resp, "status", None)
                if status is not None and status != 200:
                    log.info("hub level: %s answered %s", self.url, status)
                    return UNKNOWN
                raw = _read_whole(resp)
                length = _content_length(resp)
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return OLD_HUB  # an older hub: no such route (the only old-hub answer)
            log.info("hub level: %s answered %s", self.url, exc.code)
            return UNKNOWN
        except (OSError, ValueError, http.client.HTTPException) as exc:
            # No answer, or a body cut short (IncompleteRead, a truncated chunked body).
            log.info("hub level: no complete answer from %s: %r", self.url, exc)
            return UNKNOWN
        if raw is None:
            log.info("hub level: %s answered more than %d bytes", self.url, MAX_BODY)
            return UNKNOWN
        if length is not None and length != len(raw):
            # A short (or garbled) body under a Content-Length: never read as an answer, even when
            # what arrived happens to parse.
            log.info("hub level: %s sent %d of %s bytes", self.url, len(raw), length)
            return UNKNOWN
        try:
            body = json.loads(raw)
        except ValueError:  # truncated or not JSON: not an answer
            log.info("hub level: %s answered something that isn't JSON", self.url)
            return UNKNOWN
        level = body.get("hub_level") if isinstance(body, dict) else None
        if not isinstance(level, int) or isinstance(level, bool) or level < 0:
            log.info("hub level: %s answered without a usable hub_level", self.url)
            return UNKNOWN
        if "legacy_ha" not in body:
            # The hub leaves it out when it can't tell (its DB down): documented as "treat as no",
            # whatever the level. Only a genuine 404 (no level route at all) is an older hub.
            return Answer(level, True, False)
        legacy = body["legacy_ha"]
        if not isinstance(legacy, bool):
            log.info("hub level: %s answered a malformed legacy_ha", self.url)
            return UNKNOWN
        return Answer(level, True, legacy)


def _read_whole(resp):
    """The whole body, read to its end (None: more than MAX_BODY). A body the server cut short raises
    (http.client.IncompleteRead for chunked framing; a Content-Length mismatch is the caller's check)."""
    buf = b""
    while len(buf) <= MAX_BODY:
        chunk = resp.read(MAX_BODY + 1 - len(buf))
        if not chunk:
            return buf
        buf += chunk
    return None


def _content_length(resp):
    """The response's declared Content-Length, or None when it declares none. A malformed one raises
    ValueError (no answer)."""
    headers = getattr(resp, "headers", None)
    value = headers.get("Content-Length") if headers is not None else None
    if value is None:
        return None
    value = value.strip()
    if not value.isdigit():
        raise ValueError(f"bad Content-Length {value!r}")
    return int(value)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class FixedLevel:
    """A hub level that doesn't ask anything (tests, or no broker configured)."""

    def __init__(self, level=0, definite=True, legacy=True):
        self.value, self.definite, self.legacy = level, definite, legacy

    def answer(self, fresh=False):
        return Answer(self.value, self.definite, self.legacy if self.definite else None)

    def get(self, fresh=False):
        return self.value, self.definite

    def legacy_ha(self):
        return self.legacy if self.definite else None

    def level(self):
        return self.value
