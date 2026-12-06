"""A short, persisted record of the nightly rebuild windows (#81).

The supervisor logs to the container's json-file, which goes with the
container when Watchtower replaces it. So what each nightly window did
(which apps it rebuilt, skipped or failed, and why) is also kept in
``/state/rebuilds.json``. It is a best-effort history for diagnostics, not
a ledger. ``apps.json`` is the authority: nightly outcomes are recovered from
it at startup (``reconcile``). Skips and polls that were still queued when
the process died are lost.

Rebuild code never waits on this. ``emit`` only queues an event: a full
queue drops the event and counts it. A single daemon thread applies the
events in order, publishes a snapshot for readers and writes the file
atomically. Being a daemon thread, it never holds up process exit: a write
stalled on a slow disk is abandoned at shutdown.
"""
import json
import logging
import math
import os
import queue
import re
import threading
import uuid
from datetime import datetime, timedelta
from datetime import time as dtime
from pathlib import Path

from .models import valid_app_id, valid_version

log = logging.getLogger("bdh.supervisor")

FILE = "rebuilds.json"
SCHEMA = 1
MAX_WINDOWS = 7
MAX_APPS = 48           # app entries per window
MAX_ATTEMPTS = 3        # nightly rebuild attempts kept per app and window
MAX_POLLS = 12          # recent polls kept per window (polls_total counts all)
MAX_WIDENED = 8
MAX_NAME = 64
MAX_IMAGE = 300
MAX_BYTES = 1 << 20     # the file, and so the /rebuilds response
QUEUE_SIZE = 256
IDLE_S = 10.0           # the writer thread exits after this long with nothing to do

TRIGGERS = ("startup", "refresh", "scheduled")
POLL_OUTCOMES = ("no_changes", "detected", "applied", "fetch_failed", "stopped")
RESULTS = ("started", "rebuilt", "failed", "interrupted", "superseded")
TERMINAL = frozenset(RESULTS) - {"started"}
KINDS = ("verify", "download", "uninstalled", "")
SKIP_CODES = ("auto_update_off", "pinned", "install_in_progress", "not_installed", "version_change",
              "uninstalled", "window_closed", "no_time_zone", "blocked_permissions", "newer_version",
              "already_current", "failed_before", "catalog_entry", "catalog_unavailable")

_KEY_RE = re.compile(r"^[A-Za-z0-9_+\-/]{1,64}\|\d{4}-\d\d-\d\d\|\d\d\+\d{1,2}h$")
_IMAGE_RE = re.compile(r"^[a-z0-9.\-/:_]{1,240}@sha256:[0-9a-f]{64}$")
_OP_RE = re.compile(r"^[0-9a-f]{12}$")
_NAME_RE = re.compile(r"^[A-Za-z0-9_.:\-]{1,64}$")


def new_op():
    return uuid.uuid4().hex[:12]


def window_of(tz, now, start_hour, hours):
    """The window (a dict) that ``now`` is in for zone ``tz``, or None.

    A window belongs to the local date it started on, also when it spans
    midnight or a DST change. The key includes the configured start and
    length, so changing them starts a new window.
    """
    if tz is None:
        return None
    local = datetime.fromtimestamp(now, tz)
    offset = (local.hour - start_hour) % 24
    if offset >= hours:
        return None
    day = local.date() if local.hour >= start_hour else local.date() - timedelta(days=1)
    wall = datetime.combine(day, dtime(start_hour))
    start = wall.replace(tzinfo=tz).timestamp()
    end = (wall + timedelta(hours=hours)).replace(tzinfo=tz).timestamp()
    end_hour = (start_hour + hours) % 24
    return {"key": f"{tz.key}|{day.isoformat()}|{start_hour:02d}+{hours}h", "time_zone": tz.key,
            "window": f"{start_hour:02d}:00-{end_hour:02d}:00", "start": start, "end": end}


# -- validation --------------------------------------------------------------

MAX_TS = 4102444800.0      # 2100-01-01 UTC: anything later is damage, not a time
MAX_COUNT = 10**9


def _ts(v):
    """A stored timestamp: a real, finite, non-negative number a float can hold.

    JSON ints are unbounded; a huge one must not reach float() or math (#81 review).
    """
    if not isinstance(v, (int, float)) or isinstance(v, bool):
        return False
    if isinstance(v, int):
        return 0 <= v <= MAX_TS
    return math.isfinite(v) and 0 <= v <= MAX_TS


def _count(v):
    return v if isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= MAX_COUNT else 0


# A schema-1 file holding a number no float can hold (or NaN/Infinity) is corrupt:
# we never write one. Large finite numbers are left to the field validators.
def _unrepresentable(data):
    """Why ``data`` is corrupt ("number out of range"), or "" if every number is a float's."""
    stack = [data]
    while stack:  # iterative: nesting depth is whatever the parser allowed
        v = stack.pop()
        if isinstance(v, dict):
            stack.extend(v.values())
        elif isinstance(v, list):
            stack.extend(v)
        elif isinstance(v, int) and not isinstance(v, bool):
            try:
                float(v)
            except OverflowError:
                return "number out of range"
        elif isinstance(v, float) and not math.isfinite(v):
            return "number out of range"
    return ""


def _opt_image(v):
    return v is None or (isinstance(v, str) and len(v) <= MAX_IMAGE and bool(_IMAGE_RE.match(v)))


def _image(v):
    """``v`` if it's a digest-pinned image ref we can store, else None."""
    return v if v and _opt_image(v) else None


def _clean_win_info(w):
    if not isinstance(w, dict):
        return None
    key, tz, label = w.get("key"), w.get("time_zone"), w.get("window")
    if not (isinstance(key, str) and _KEY_RE.match(key) and isinstance(tz, str) and len(tz) <= MAX_NAME
            and isinstance(label, str) and len(label) <= 16 and _ts(w.get("start")) and _ts(w.get("end"))):
        return None
    return {"key": key, "time_zone": tz, "window": label, "start": float(w["start"]), "end": float(w["end"])}


def _clean_skip(s):
    if s is None:
        return None
    if not (isinstance(s, dict) and s.get("code") in SKIP_CODES and _ts(s.get("at")) and _opt_image(s.get("to"))
            and isinstance(s.get("deferred", False), bool)):
        raise ValueError("skip")
    widened = s.get("widened") or []
    if not (isinstance(widened, list) and len(widened) <= MAX_WIDENED
            and all(isinstance(n, str) and _NAME_RE.match(n) for n in widened)):
        raise ValueError("widened")
    return {"code": s["code"], "to": s.get("to"), "at": float(s["at"]), "deferred": s.get("deferred", False),
            "widened": list(widened)}


def _clean_attempt(a):
    if not (isinstance(a, dict) and isinstance(a.get("op"), str) and _OP_RE.match(a["op"])
            and a.get("result") in RESULTS and a.get("kind", "") in KINDS and _opt_image(a.get("from"))
            and _opt_image(a.get("to")) and _ts(a.get("at"))
            and (a.get("started") is None or _ts(a["started"]))
            and (a.get("error_class") is None or (isinstance(a["error_class"], str)
                                                  and _NAME_RE.match(a["error_class"])))):
        raise ValueError("attempt")
    return {"op": a["op"], "from": a.get("from"), "to": a.get("to"), "result": a["result"],
            "kind": a.get("kind", ""), "error_class": a.get("error_class"),
            "started": float(a["started"]) if a.get("started") is not None else None, "at": float(a["at"])}


def _clean_app(e):
    if not isinstance(e, dict):
        raise ValueError("app")
    version = e.get("version")
    if version is not None and not (valid_version(version)):
        raise ValueError("version")
    det = e.get("detected")
    if det is not None and not (isinstance(det, dict) and _opt_image(det.get("to")) and _ts(det.get("at"))):
        raise ValueError("detected")
    attempts = e.get("attempts") or []
    if not isinstance(attempts, list):
        raise ValueError("attempts")
    return {"version": version, "from": e.get("from") if _opt_image(e.get("from")) else None,
            "detected": {"to": det["to"], "at": float(det["at"])} if det else None,
            "last_skip": _clean_skip(e.get("last_skip")),
            "attempts": [_clean_attempt(a) for a in attempts][-MAX_ATTEMPTS:]}


def _clean_window(w):
    info = _clean_win_info(w)
    if info is None:
        return None
    try:
        polls = [{"at": float(p["at"]), "trigger": p["trigger"], "outcome": p["outcome"]}
                 for p in (w.get("polls") or []) if isinstance(p, dict) and _ts(p.get("at"))
                 and p.get("trigger") in TRIGGERS and p.get("outcome") in POLL_OUTCOMES][-MAX_POLLS:]
    except TypeError:
        polls = []
    apps = {}
    raw = w.get("apps") if isinstance(w.get("apps"), dict) else {}
    for app_id, entry in raw.items():
        if len(apps) >= MAX_APPS:
            break
        if not (valid_app_id(app_id)):
            continue
        try:
            apps[app_id] = _clean_app(entry)
        except (ValueError, TypeError, KeyError):
            continue  # one bad entry doesn't cost the window
    polls_total, dropped = (_count(w.get(k)) for k in ("polls_total", "apps_dropped"))
    return {**info, "first_poll": float(w["first_poll"]) if _ts(w.get("first_poll")) else None,
            "last_poll": float(w["last_poll"]) if _ts(w.get("last_poll")) else None,
            "polls_total": max(polls_total, len(polls)), "polls": polls, "apps": apps, "apps_dropped": dropped}


def app_state(entry):
    """What one app's entry comes down to, for the summary."""
    if entry["attempts"]:
        return entry["attempts"][-1]["result"]
    skip = entry.get("last_skip")
    if skip:
        return "deferred" if skip.get("deferred") else "skipped"
    return "detected"


# -- the log -------------------------------------------------------------------

class RebuildLog:
    def __init__(self, state_dir, window_label=""):
        self.path = Path(state_dir) / FILE
        self.window_label = window_label
        self.windows = []          # newest first; owned by the writer thread once it runs
        self.state, self.reason = "ok", ""
        self.dropped = 0
        self.write_errors = 0
        self._q = queue.Queue(QUEUE_SIZE)
        self._lock = threading.Lock()      # the published snapshot and the thread handle
        self._thread = None
        self._closing = False
        self._abandoned = False
        self._snapshot = []
        self._load()
        self._publish()

    # -- loading -----------------------------------------------------------

    def _load(self):
        try:
            with open(self.path, "rb") as fh:
                raw = fh.read(MAX_BYTES + 1)
        except FileNotFoundError:
            return
        except OSError as exc:
            log.error("%s is unreadable (%s); rebuild history is off", self.path, type(exc).__name__)
            self.state, self.reason = "disabled", "unreadable"
            return
        try:
            if len(raw) > MAX_BYTES:
                raise ValueError("oversized")
            data = json.loads(raw)
            if not isinstance(data, dict):
                raise ValueError("not an object")
            version = data.get("version")
            if not isinstance(version, int) or isinstance(version, bool):
                raise ValueError("no schema version")
        except (ValueError, RecursionError) as exc:
            self._quarantine(str(exc)[:60] or type(exc).__name__)
            return
        if version != SCHEMA:
            # A newer (or older) supervisor's file: keep it as it is for that supervisor.
            log.error("%s has schema %d, this supervisor knows %d; rebuild history is off",
                      self.path, version, SCHEMA)
            self.state, self.reason = "disabled", "unsupported_schema"
            return
        bad = _unrepresentable(data)
        if bad:
            self._quarantine(bad)
            return
        try:
            wins = data.get("windows") if isinstance(data.get("windows"), list) else []
            clean = [w for w in (_clean_window(w) for w in wins) if w is not None]
            self.windows = self._trim(clean)
        except Exception as exc:  # noqa: BLE001 - a bad history file must never stop the supervisor
            self.windows = []
            self._quarantine(type(exc).__name__)

    def _quarantine(self, why):
        log.error("%s is corrupt (%s); keeping it as %s.corrupt and starting empty", self.path, why, FILE)
        try:
            os.replace(self.path, self.path.with_name(FILE + ".corrupt"))
        except OSError as exc:
            log.warning("could not set %s aside (%s); it will be replaced", self.path, type(exc).__name__)

    @staticmethod
    def _trim(windows):
        seen, out = set(), []
        for w in sorted(windows, key=lambda w: w["start"], reverse=True):
            if w["key"] not in seen:
                seen.add(w["key"])
                out.append(w)
        return out[:MAX_WINDOWS]

    # -- reading -----------------------------------------------------------

    def view(self):
        with self._lock:
            windows = self._snapshot
        return {"supported": 1, "state": self.state, "reason": self.reason, "window": self.window_label,
                "dropped": self.dropped, "write_errors": self.write_errors, "windows": windows}

    def summary(self):
        with self._lock:
            windows = self._snapshot
        if not windows:
            return None
        w = max(windows, key=lambda w: w["start"])
        out = {"key": w["key"], "start": w["start"], "end": w["end"], "polls": w["polls_total"],
               "state": self.state}
        for name in ("detected", "skipped", "deferred", *RESULTS):
            out[name] = 0
        for entry in w["apps"].values():
            out[app_state(entry)] += 1
        out["in_progress"] = out.pop("started")
        return out

    # -- events ------------------------------------------------------------

    def emit(self, event):
        """Queue one event; never blocks. A full queue drops it (counted)."""
        if self.state != "ok" or self._closing:
            return
        try:
            self._q.put_nowait(event)
        except queue.Full:
            self.dropped += 1
            return
        with self._lock:
            if self._thread is None:
                self._thread = threading.Thread(target=self._run, name="rebuild-log", daemon=True)
                self._thread.start()

    def _run(self):
        while True:
            try:
                first = self._q.get(timeout=IDLE_S)
            except queue.Empty:
                with self._lock:
                    if self._q.empty():
                        self._thread = None
                        return
                continue
            batch = [first]
            while True:
                try:
                    batch.append(self._q.get_nowait())
                except queue.Empty:
                    break
            stop = False
            try:
                for ev in batch:
                    if ev is None:
                        stop = True
                    else:
                        try:
                            self.apply(ev)
                        except Exception:  # noqa: BLE001 - one bad event mustn't stop the writer
                            log.exception("rebuild history: bad event %s", ev.get("t"))
                if any(ev is not None for ev in batch):
                    self._persist()
            finally:
                for _ in batch:
                    self._q.task_done()
            if stop:
                return

    def _persist(self):
        data = self._publish()
        if self._abandoned or self.state != "ok":
            return
        try:
            self._write(data)
        except OSError as exc:
            self.write_errors += 1
            log.warning("rebuild history: could not write %s: %s", self.path, type(exc).__name__)

    def _publish(self):
        """Encode the model (within MAX_BYTES), swap the readers' snapshot, return the bytes.

        Over the cap, whole windows go first, oldest first. If the newest
        alone is still over (only possible with a lowered cap; the per-window
        bounds keep it far below), its settled app entries go, last id first
        (counted in ``apps_dropped``), and in-flight ones last.
        """
        while True:
            data = json.dumps({"version": SCHEMA, "windows": self.windows}, separators=(",", ":"),
                              sort_keys=True).encode()
            if len(data) <= MAX_BYTES or not self.windows:
                break
            if len(self.windows) > 1:
                self.windows = self.windows[:-1]
                continue
            apps = self.windows[0]["apps"]
            if not apps:
                self.windows = []
                continue
            busy = {a for a, e in apps.items() if app_state(e) == "started"}
            victim = max(set(apps) - busy or set(apps))
            del apps[victim]
            self.windows[0]["apps_dropped"] += 1
        snapshot = json.loads(data)["windows"]
        with self._lock:
            self._snapshot = snapshot
        return data

    def _write(self, data):
        """Same-directory tmp, mode 0600, fsync, atomic replace."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(f".{FILE}.{uuid.uuid4().hex[:8]}.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            if self._abandoned:
                raise OSError("abandoned at shutdown")
            os.replace(tmp, self.path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def flush(self, timeout=5.0):
        """Wait (blocking) until every queued event is applied and written. For tests and shutdown."""
        done = threading.Event()

        def waiter():
            self._q.join()
            done.set()

        threading.Thread(target=waiter, daemon=True).start()
        return done.wait(timeout)

    def close(self, timeout=2.0):
        """Flush for at most ``timeout`` s, then stop. A write still stuck is abandoned:
        the thread is a daemon, so it never holds up process exit."""
        if self._closing:
            return True
        with self._lock:
            thread = self._thread
        flushed = thread is None or self.flush(timeout)
        self._closing = True
        if not flushed:
            self._abandoned = True
            log.warning("rebuild history: write still pending at shutdown; abandoned")
        elif thread is not None:
            try:
                self._q.put_nowait(None)
            except queue.Full:
                pass
        return flushed

    # -- the model (writer thread, or startup before it runs) ------------------

    def _window(self, info, create=True):
        info = _clean_win_info(info)
        if info is None:
            return None
        for w in self.windows:
            if w["key"] == info["key"]:
                return w
        if not create:
            return None
        w = {**info, "first_poll": None, "last_poll": None, "polls_total": 0, "polls": [], "apps": {},
             "apps_dropped": 0}
        self.windows = self._trim([*self.windows, w])
        return w if w in self.windows else None

    @staticmethod
    def _entry(w, app_id, ev):
        entry = w["apps"].get(app_id)
        if entry is None:
            if len(w["apps"]) >= MAX_APPS:
                w["apps_dropped"] += 1
                return None
            entry = w["apps"][app_id] = {"version": None, "from": None, "detected": None, "last_skip": None,
                                         "attempts": []}
        if ev.get("version"):
            entry["version"] = ev["version"]
        if ev.get("from"):
            entry["from"] = ev["from"]
        return entry

    def apply(self, ev):
        t = ev["t"]
        if t == "save":
            return
        ev = {**ev, "from": _image(ev.get("from")), "to": _image(ev.get("to"))}
        if "app" in ev and not valid_app_id(ev["app"]):
            return
        if not valid_version(ev.get("version")):
            ev["version"] = None
        w = self._window(ev["win"])
        if w is None:
            return
        at = float(ev["at"])
        if t == "poll":
            w["polls"] = (w["polls"] + [{"at": at, "trigger": ev["trigger"], "outcome": ev["outcome"]}])[-MAX_POLLS:]
            w["polls_total"] += 1
            w["first_poll"] = at if w["first_poll"] is None else min(w["first_poll"], at)
            w["last_poll"] = at if w["last_poll"] is None else max(w["last_poll"], at)
            if ev["outcome"] == "fetch_failed":
                # Defer what an earlier poll of this window detected and nothing decided since.
                for entry in w["apps"].values():
                    det, skip = entry["detected"], entry["last_skip"]
                    if det and not entry["attempts"] and (skip is None or skip["at"] < det["at"]):
                        entry["last_skip"] = {"code": "catalog_unavailable", "to": None, "at": at,
                                              "deferred": True, "widened": []}
            return
        entry = self._entry(w, ev["app"], ev)
        if entry is None:
            return
        if t == "detected":
            entry["detected"] = {"to": ev["to"], "at": at}
        elif t == "skip":
            entry["last_skip"] = {"code": ev["code"], "to": ev.get("to"), "at": at,
                                  "deferred": bool(ev.get("deferred")),
                                  "widened": [str(n)[:MAX_NAME] for n in (ev.get("widened") or [])][:MAX_WIDENED]}
        elif t in ("started", "outcome"):
            attempt = next((a for a in entry["attempts"] if a["op"] == ev["op"]), None)
            if attempt is None:
                attempt = {"op": ev["op"], "from": ev.get("from"), "to": ev.get("to"), "result": "started",
                           "kind": "", "error_class": None, "started": ev.get("started"), "at": at}
                entry["attempts"] = (entry["attempts"] + [attempt])[-MAX_ATTEMPTS:]
            if t == "outcome" and (attempt["result"] == "started" or attempt["result"] == "interrupted"):
                attempt.update(result=ev["result"], kind=ev.get("kind") or "",
                               error_class=ev.get("error_class"), at=at)

    def reconcile(self, pending, done):
        """Settle ``started`` attempts from ``apps.json`` before anything runs.

        ``pending``: op -> upgrade.nightly of a rebuild that ``resume()`` will
        finish. ``done``: op -> nightly_last, a committed outcome. An attempt
        in neither is marked ``interrupted``; a marker with no attempt (the
        process died before its event was written) is added.
        """
        if self.state != "ok":
            return
        changed, seen = False, set()
        for w in self.windows:
            for entry in w["apps"].values():
                for a in entry["attempts"]:
                    seen.add(a["op"])
                    if a["result"] != "started" or a["op"] in pending:
                        continue
                    changed = True
                    last = done.get(a["op"], (None, None))[1]
                    if last and last.get("result") in TERMINAL and _ts(last.get("at")):
                        a.update(result=last["result"], kind=last.get("kind") or "",
                                 error_class=last.get("error_class"), at=float(last["at"]))
                    else:
                        a["result"] = "interrupted"
        for op, (app_id, m) in {**pending, **done}.items():
            if op in seen or not (isinstance(m, dict) and _ts(m.get("started"))):
                continue
            changed = True
            try:
                self.apply({"t": "started", "win": m.get("window"), "app": app_id, "op": op,
                            "version": m.get("version"), "from": m.get("from"), "to": m.get("to"),
                            "started": m["started"], "at": m["started"]})
                if op in done and m.get("result") in TERMINAL and _ts(m.get("at")):
                    self.apply({"t": "outcome", "win": m.get("window"), "app": app_id, "op": op,
                                "result": m["result"], "kind": m.get("kind"),
                                "error_class": m.get("error_class"), "at": m["at"]})
            except (KeyError, TypeError, ValueError):
                log.warning("rebuild history: unusable marker for %s", app_id)
        self._publish()
        if changed:
            self.emit({"t": "save"})
