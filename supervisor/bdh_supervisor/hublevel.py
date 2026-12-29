"""The hub's level, read live from the hub before anything starts.

The hub serves ``GET <broker>/level`` (``{"hub_level": n}``) on its broker
port. The supervisor never trusts a level the hub sent earlier: after a hub
downgrade the older image sends nothing at all, so the level is asked of the
hub that runs now.

* An answer with a level: that level (definite).
* A hub that answers but has no such route (404) or no level: 0 (definite):
  an older hub.
* No answer (the hub restarting, a timeout): 0, but not definite. Nothing
  new starts on it, and nothing already running is stopped for it alone.
"""
import json
import logging
import threading
import time
import urllib.error
import urllib.request

log = logging.getLogger("bdh.supervisor")

TTL_S = 30.0          # a definite answer is reused this long
UNKNOWN_TTL_S = 5.0   # no answer: asked again this soon
TIMEOUT_S = 2.0
MAX_BODY = 4096


class HubLevel:
    def __init__(self, cfg, opener=None, clock=time.monotonic):
        self.url = f"http://{cfg.broker_host}:{cfg.broker_port}{cfg.broker_path.rstrip('/')}/level"
        self.opener = opener or urllib.request.build_opener(_NoRedirect).open
        self.clock = clock
        self._lock = threading.Lock()
        self._hit = None  # (at, level, definite)
        self._legacy = None  # what the last answer said about legacy_ha

    def get(self, fresh=False):
        """``(level, definite)``."""
        now = self.clock()
        with self._lock:
            hit = self._hit
        if hit is not None and not fresh and now - hit[0] < (TTL_S if hit[2] else UNKNOWN_TTL_S):
            return hit[1], hit[2]
        level, definite = self._ask()
        with self._lock:
            self._hit = (self.clock(), level, definite)
        return level, definite

    def level(self):
        return self.get()[0]

    def legacy_ha(self):
        """Whether the hub that runs now lets a version that asks for
        unlimited Home Assistant access run (asked live): True for an older
        hub that doesn't police it (no route, or no ``legacy_ha`` in a
        definite answer), the hub's own answer otherwise, None when the hub
        doesn't answer."""
        _level, definite = self.get(True)
        if not definite:
            return None
        with self._lock:
            return self._legacy

    def _ask(self):
        self._legacy = None
        level, definite = self._ask_level()
        if definite and self._legacy is None:
            self._legacy = True  # an older hub (or one that left it out): today's behaviour
        return level, definite

    def _ask_level(self):
        try:
            with self.opener(self.url, timeout=TIMEOUT_S) as resp:
                raw = resp.read(MAX_BODY + 1)
        except urllib.error.HTTPError as exc:
            if exc.code in (404, 405):
                return 0, True  # an older hub: no such route
            log.info("hub level: %s answered %s", self.url, exc.code)
            return 0, False
        except (OSError, ValueError) as exc:
            log.info("hub level: no answer from %s: %s", self.url, exc)
            return 0, False
        try:
            body = json.loads(raw[:MAX_BODY])
        except ValueError:
            return 0, True
        level = body.get("hub_level") if isinstance(body, dict) else None
        if not isinstance(level, int) or isinstance(level, bool) or level < 0:
            return 0, True
        if "legacy_ha" in body:
            # A hub that has the field but can't tell (its DB down) leaves it
            # out; one that sends anything but true is read as no.
            self._legacy = body["legacy_ha"] is True
        elif level > 0:
            # A hub that polices HA scope but couldn't say: not allowed.
            self._legacy = False
        return level, True


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class FixedLevel:
    """A hub level that doesn't ask anything (tests, or no broker configured)."""

    def __init__(self, level=0, definite=True, legacy=True):
        self.value, self.definite, self.legacy = level, definite, legacy

    def get(self, fresh=False):
        return self.value, self.definite

    def legacy_ha(self):
        return self.legacy if self.definite else None

    def level(self):
        return self.value
