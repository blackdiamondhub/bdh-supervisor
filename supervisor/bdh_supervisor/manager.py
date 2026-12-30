"""App state and lifecycle: installs/upgrades, rollback, starts, idle stops, crash backoff."""
import asyncio
import collections
import concurrent.futures
import contextvars
import functools
import importlib.resources
import json
import logging
import os
import re
import threading
import time
import uuid
import zoneinfo
from datetime import datetime
from pathlib import Path

from . import rebuild_log as H
from . import templates as T
from .attest import AttestationError, NoVerification
from .catalog import CatalogError, NeedsNewerHub, asks_unlimited_ha, min_hub, same_image
from .driver import DriverError, token_fingerprint
from .hublevel import HubLevel
from .models import (
    MAX_HOLD_S,
    MAX_HOLDS,
    MAX_REASON,
    MAX_WAKE_AHEAD_S,
    MAX_WAKES,
    AppPlan,
    ImageRef,
    clamp_memory,
    effective_network,
    manifest_companions,
)

log = logging.getLogger("bdh.supervisor")

INSTALLING, INSTALLED, FAILED = "installing", "installed", "failed"
RUNNING, STOPPED, IDLE = "running", "stopped", "idle"
PUBLIC_FIELDS = (
    "app_id", "version", "slot", "approved_network", "allow_lan", "status", "error",
    "installed_version", "desired", "failures", "last_exit", "last_activity", "manifest",
    "image", "build", "pinned",
    # Same-version rebuilds (#505): what the last catalog poll found, what an
    # admitted rebuild is installing and the build that last failed.
    "auto_update", "time_zone", "rebuild_available", "catalog_image", "rebuild_blocked",
    "rebuild_target", "rebuild_failed", "last_catalog_poll",
    # Hub M2: the token generation the hub paired with the build (expect_image), and whether the hub
    # drives this app's builds (no autonomous rebuild: the nightly pass only reports one).
    "generation", "hub_builds",
)
REBUILD_DEFAULTS = {"auto_update": True, "pinned": False, "rebuild_available": None, "catalog_image": "",
                    "rebuild_blocked": "", "rebuild_target": None, "rebuild_failed": None,
                    "last_catalog_poll": None, "generation": None, "hub_builds": False}
# Docker inspections (an app's state, whether it has containers) run on their own small pool, apart
# from the threads stop, update and uninstall use, so stalled ones can never starve those. A caller
# that finds every thread busy waits at most INSPECT_SLOT_WAIT for one to free (healthy inspections take
# milliseconds, so a burst of concurrent readers and installs just takes turns); if none does, the pool
# is backed up (stalled Docker) and it fails fast (503 app_state_unknown) instead of queueing behind them.
INSPECT_WORKERS = 2
INSPECT_SLOT_WAIT = 1.0
INSPECT_SLOT_POLL = 0.005
# The longest the reconcile loop waits for an inspection (it holds the app's lock meanwhile).
INSPECT_TIMEOUT = 10.0
# The longest a settled status read (Manager.status) waits for the app's running operation to finish.
SETTLE_TIMEOUT = 20.0
# A catalog read is reused across a nightly pass while it's at most this old.
CATALOG_FRESH_S = 60
# The longest a forwarded hub → app call (Manager.dispatch) may hold an app's lock.
DISPATCH_MAX_TIMEOUT = 30.0
# Hub operation ids (hub M2): the outcome of every image- or token-changing request the hub sends is kept
# at least this long, so the hub can ask what became of one whose reply it lost (GET /ops/<id>).
OP_KEEP_S = 48 * 3600
OP_RE = re.compile(r"^[A-Za-z0-9_-]{8,64}$")


def _digest(image):
    """The ``sha256:`` digest of an image reference, or "" (the org part of names was renamed once)."""
    digest = str(image or "").rsplit("@", 1)[-1]
    return digest if digest.startswith("sha256:") and len(digest) > 7 else ""


# How long shutdown waits for the rebuild history to reach the disk.
HISTORY_CLOSE_S = 2.0
_ZONE_RE = re.compile(r"^[A-Za-z0-9_+\-]+(/[A-Za-z0-9_+\-]+)*$")


@functools.lru_cache(maxsize=64)
def zone(name):
    """The time zone `name` from the pinned tzdata package, or None if it isn't one.

    Read from tzdata rather than the image's system files, so the window
    follows the zone rules this release pins (e.g. BC's permanent UTC-7).
    """
    if not name or not _ZONE_RE.match(name):
        return None
    try:
        res = importlib.resources.files("tzdata.zoneinfo").joinpath(*name.split("/"))
        with res.open("rb") as fh:
            return zoneinfo.ZoneInfo.from_file(fh, key=name)
    except (OSError, ValueError, ModuleNotFoundError):
        return None


class NotFoundError(Exception):
    """No record of the app. The API answers ``app_not_found`` (which the hub takes as "the app is
    gone") only once :meth:`Manager.absent` also found no container of it."""


class StateUnknown(Exception):
    """No record of the app, but Docker has a container of it (its record was lost: a missing or
    corrupt state file) or couldn't be asked. Not "gone": the hub keeps what depends on it."""

    def __init__(self, app_id, why):
        super().__init__(app_id)
        self.app_id, self.why = app_id, why


# The nightly pass's skip reasons (logged as text) as rebuild-history codes (#81).
_SKIP_CODES = {
    "uninstalled": "uninstalled", "outside its window": "window_closed",
    "auto-update is off": "auto_update_off", "held after a rollback": "pinned",
    "an install is in progress": "install_in_progress", "not installed": "not_installed",
    "the hub wants another version": "version_change", "a newer version is available": "newer_version",
    "already current": "already_current", "this build failed before": "failed_before",
}


def skip_code(reason):
    if reason in _SKIP_CODES:
        return _SKIP_CODES[reason]
    for prefix, code in (("no usable time zone", "no_time_zone"), ("catalog:", "catalog_entry"),
                         ("the new build asks for more", "blocked_permissions"),
                         ("catalog unavailable", "catalog_unavailable")):
        if reason.startswith(prefix):
            return code
    return "catalog_entry"


class ConflictError(Exception):
    pass


class RequestError(Exception):
    """A PUT the supervisor refuses: an HTTP status, a `kind` the hub acts on, and a message."""

    def __init__(self, status, kind, detail):
        super().__init__(detail)
        self.status = status
        self.kind = kind

    def body(self):
        return {"detail": str(self), "kind": self.kind}


def wall_clock():
    """Unix time for request deadlines (the host's clock, which the hub reads too). Not ``Manager.clock``,
    which tests move by hand."""
    return time.time()


class DesiredChanged(RequestError):
    """A conditional start (``if_desired``) found the app's ``desired`` state changed: nothing was done."""

    def __init__(self, app_id, wanted, desired):
        super().__init__(409, "desired_changed", f"{app_id} is {desired}, not {wanted}; not started")
        self.desired = desired

    def body(self):
        return {**super().body(), "desired": self.desired}


class UnpairedBuild(Exception):
    """A hub-driven app's build the hub didn't name with the token generation it minted for it."""


def reports_appliances(manifest):
    """True for a connector: a manifest or catalog entry that reports appliances (hub M2)."""
    if not isinstance(manifest, dict):
        return False
    perms = manifest.get("permissions") or []
    return manifest.get("kind") == "connector" or (isinstance(perms, (list, tuple)) and "appliances.report" in perms)


def hub_driven(rec):
    """True when the hub drives ``rec``'s builds: its token is paired with one build, so nothing here
    swaps it on its own, and every image or token change names the build and its generation."""
    return bool(rec and (rec.get("hub_builds") or reports_appliances(rec.get("manifest"))))


def need_of(src):
    """THE hub-level requirement of a build (a record, a staged upgrade or a previous build): the
    highest of its catalog entry's ``min_hub`` (kept with its digest from admission on) and its image
    manifest's own. Neither is ever dropped for the other."""
    src = src if isinstance(src, dict) else {}
    return max(min_hub(src), min_hub(src.get("manifest")))


class DataError(Exception):
    """A leftover-data delete that didn't fully happen: an HTTP status, a ``kind`` and details."""

    def __init__(self, status, kind, **details):
        super().__init__(kind)
        self.status = status
        self.kind = kind
        self.details = details

    def body(self):
        return {"kind": self.kind, **self.details}


# True inside a unit started by ``_uncancellable`` (and in the tasks it starts).
_IN_UNIT = contextvars.ContextVar("bdh_supervisor_in_unit", default=False)


async def _as_unit(coro):
    _IN_UNIT.set(True)  # this task's own context copy
    return await coro


async def _uncancellable(coro, manager):
    """Run ``coro`` to the end even if the caller is cancelled meanwhile.

    The caller's ``async with lock`` therefore only releases once the work
    is done; a cancel is re-raised afterwards (the work's own outcome is
    then dropped: nobody is waiting for it). The work is tracked in
    ``manager.inflight`` so ``Manager.shutdown`` can wait for it before the
    event loop cancels every task; once shutdown has begun, a new top-level
    unit is refused (cancelled) before it touches anything.
    """
    if manager.closing and not _IN_UNIT.get():
        coro.close()
        raise asyncio.CancelledError()
    task = asyncio.ensure_future(_as_unit(coro))
    manager.inflight.add(task)
    task.add_done_callback(manager.inflight.discard)
    cancelled = False
    while not task.done():
        try:
            await asyncio.wait({task})  # never cancels ``task`` and never raises its error
        except asyncio.CancelledError:
            cancelled = True
    if cancelled or task.cancelled():
        if not task.cancelled():
            task.exception()  # mark it retrieved
        raise asyncio.CancelledError()
    return task.result()


def _identity(volume):
    """What makes a listed volume the same volume: a same-name replacement differs."""
    return (volume["name"], volume["role"], tuple(sorted(volume["labels"].items())), volume["created"])


# Driver calls that change an app's containers, images or volumes. They all
# go through ``Manager._docker``, so a caller cancelled under a per-app lock
# keeps that lock until Docker is done, and shutdown waits for them.
MUTATING_DRIVER_CALLS = frozenset({"pull", "snapshot", "restore", "gc", "start", "stop", "remove",
                                   "remove_volume", "retire"})
# Driver calls that change shared state (firewall, networks, gateway, companion
# images). No per-app lock, but they go through ``_docker`` too so shutdown
# waits for them. tests/test_locks.py enforces both lists.
SHARED_DRIVER_CALLS = frozenset({"prepare", "refresh_companions", "gateway_tick", "rotate_gateway_token",
                                 "retry_gateway"})


class Manager:
    def __init__(self, cfg, driver, catalog, verifier=None, clock=time.time, hub_probe=None):
        self.cfg = cfg
        # The hub's level, asked live (hublevel.py): never what a hub sent once.
        self.hub_probe = hub_probe or HubLevel(cfg)
        self.driver = driver
        self.catalog = catalog
        self.verifier = verifier or NoVerification()
        self.clock = clock
        self.path = Path(cfg.state_dir) / "apps.json"
        self.apps, self.data = self._load()
        self.ops = self._load_ops()
        # Activity isn't persisted, so give each app a full idle window after a
        # restart instead of stopping every on-demand app on the first pass.
        for rec in self.apps.values():
            rec["last_activity"] = clock()
        self.locks = {}
        self.tasks = set()
        self.inflight = set()  # units of Docker work (see _uncancellable)
        self.closing = False
        self.prepared = False
        self.prepare_info = {}
        self.prepare_error = ""
        self.resumed = False
        self.last_poll = None
        self._last_prepare = 0.0
        self._refreshed_at = 0.0
        self._polled_at = None
        self._poll_task = None
        self._inspect_pool = concurrent.futures.ThreadPoolExecutor(INSPECT_WORKERS, "bdh-inspect")
        self._inspect_guard = threading.Lock()
        self._inspecting = 0  # inspections submitted and not finished (queued or running in a thread)
        self._inspect_waiters = collections.deque()  # fail-fast callers waiting for a thread, oldest first

        # What the nightly windows did (#81), kept across container replacements.
        self.history = H.RebuildLog(cfg.state_dir, self.window_label())
        self._reconcile_history()

    # -- Docker inspections ----------------------------------------------

    def inspections_full(self):
        with self._inspect_guard:
            return self._inspecting >= INSPECT_WORKERS

    async def _inspect(self, app_id, fn, *args, timeout=INSPECT_TIMEOUT, fail_fast=True, slot_wait=None):
        """Run read-only driver call ``fn(*args)`` on the inspection pool.

        Every caller fails fast by default: with every inspection thread busy it waits for one to free,
        at most :data:`INSPECT_SLOT_WAIT` (and never past ``timeout``), then raises :class:`StateUnknown`
        (the API answers 503 ``app_state_unknown``). Nothing queues behind stalled inspections; busy but
        healthy ones (concurrent readers, installs) only make it take its turn.
        ``timeout``: the whole call's bound, the wait for a thread included (``TimeoutError``); the thread
        finishes on its own and its answer is dropped. Counted until the thread is done, not until the
        waiter gives up, so stalled inspections keep the pool full. ``slot_wait``: the longest to wait for a
        thread (default :data:`INSPECT_SLOT_WAIT`; 0 for a caller with nothing to wait for, such as the
        reconcile loop, which tries again on its next pass). (``fail_fast=False`` / ``timeout=None``
        exist for tests.)"""
        start = time.monotonic()
        if fail_fast:
            wait = INSPECT_SLOT_WAIT if slot_wait is None else slot_wait
            until = start + (wait if timeout is None else min(wait, timeout))
            me = object()
            queued = False
            try:
                while True:
                    with self._inspect_guard:
                        # A waiter past its deadline never takes a thread, even one that freed just now:
                        # the deadline is checked before any queued grant (only a first try, which
                        # waited for nothing, may take a free thread at its deadline: slot_wait=0).
                        now = time.monotonic()
                        if queued and now >= until:
                            raise StateUnknown(app_id, "Docker inspections are backed up")
                        # First come, first served: a free thread goes to the longest waiter.
                        if self._inspecting < INSPECT_WORKERS and (not self._inspect_waiters
                                                                    or self._inspect_waiters[0] is me):
                            if queued:
                                self._inspect_waiters.popleft()
                                queued = False
                            self._inspecting += 1
                            break
                        if not queued:
                            self._inspect_waiters.append(me)
                            queued = True
                    left = until - time.monotonic()
                    if left <= 0:
                        raise StateUnknown(app_id, "Docker inspections are backed up")
                    await asyncio.sleep(min(INSPECT_SLOT_POLL, left))
            finally:
                if queued:
                    with self._inspect_guard:
                        self._inspect_waiters.remove(me)
        else:
            with self._inspect_guard:
                self._inspecting += 1
        try:
            fut = self._inspect_pool.submit(fn, *args)
        except RuntimeError:
            with self._inspect_guard:
                self._inspecting -= 1
            raise

        def done(_f):
            with self._inspect_guard:
                self._inspecting -= 1

        fut.add_done_callback(done)
        waiter = asyncio.wrap_future(fut)
        if timeout is None:
            return await waiter
        return await asyncio.wait_for(waiter, max(0.0, timeout - (time.monotonic() - start)))

    # -- persistence -----------------------------------------------------

    def _load(self):
        try:
            data = json.loads(self.path.read_text())
        except FileNotFoundError:
            return {}, {}
        except ValueError:
            log.error("%s is corrupt; starting empty", self.path)
            return {}, {}
        if not isinstance(data, dict):
            return {}, {}
        claims = data.get("data")
        claims = {k: v for k, v in claims.items() if isinstance(v, dict) and v.get("claim")} \
            if isinstance(claims, dict) else {}
        apps = data.get("apps", {})
        for rec in apps.values():
            # Records from before #505 have none of these; old code keeps them as-is.
            for key, default in REBUILD_DEFAULTS.items():
                rec.setdefault(key, default)
            if isinstance(rec.get("upgrade"), dict):
                # A stage's own "paired" mark is never trusted (hub M2): only the record's pair, checked
                # where a container is started, says which build the token belongs to.
                rec["upgrade"].pop("paired", None)
            if not rec.get("hub_builds") and reports_appliances(rec.get("manifest")):
                # First contact after this supervisor is deployed: a connector the hub hasn't flagged
                # yet (its periodic sync hasn't run) is hub-driven from now on, never swapped by us.
                rec["hub_builds"] = True
        return apps, claims

    def _load_ops(self):
        """The hub operations recorded (hub M2). One still ``pending`` was cut off by a restart: its
        outcome is ``unknown`` (it may or may not have taken effect)."""
        try:
            data = json.loads(self.path.read_text())
        except (FileNotFoundError, ValueError):
            return {}
        ops = data.get("ops") if isinstance(data, dict) else None
        if not isinstance(ops, dict):
            return {}
        out = {}
        for op, entry in ops.items():
            if isinstance(entry, dict) and OP_RE.match(str(op)):
                if entry.get("outcome") == "pending":
                    entry["outcome"] = "unknown"
                out[op] = entry
        return out

    def save(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            state = {"apps": self.apps, "data": self.data}
            if getattr(self, "ops", None):
                state["ops"] = self.ops  # only once the hub sent one: the file stays as before otherwise
            json.dump(state, fh, indent=1, sort_keys=True)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self.path)

    # -- hub operations (hub M2) -------------------------------------------
    # Every image- or token-changing request from the hub (install, update, rebuild, settings, rollback)
    # carries an operation id. Its outcome is kept (at least OP_KEEP_S), so a hub that lost the reply
    # asks what became of it instead of guessing: ``applied`` (it took effect), ``refused`` (nothing
    # changed), ``unknown`` (cut off: may or may not have), ``pending`` (still running), ``not_seen``.
    # The hub may mark an op it never saw ``dead``; a request with that op arriving late is refused, so
    # "not seen, now dead" is as final as "refused".

    def _prune_ops(self):
        cutoff = self.clock() - OP_KEEP_S
        for op in [o for o, e in self.ops.items() if e.get("at", 0) < cutoff]:
            del self.ops[op]

    def _op_begin(self, op, app_id):
        """Claim ``op`` for a request (synchronously: nothing awaits between the check and the claim).
        Refused (409) if it is dead or was seen before: a request is applied at most once."""
        if not op:
            return
        if not OP_RE.match(str(op)):
            raise RequestError(400, "bad_op", "op must be 8-64 letters, digits, '-' or '_'")
        self._prune_ops()
        entry = self.ops.get(op)
        if entry is not None:
            if entry.get("outcome") == "dead":
                raise RequestError(409, "op_dead", f"operation {op} was given up by the hub; nothing changed")
            raise RequestError(409, "op_replayed", f"operation {op} was received before "
                                                   f"({entry.get('outcome')}); nothing changed")
        self.ops[op] = {"app": app_id, "outcome": "pending", "at": self.clock()}
        self.save()

    def _op_end(self, op, outcome):
        entry = self.ops.get(op) if op else None
        if entry is not None and entry.get("outcome") == "pending":
            entry.update(outcome=outcome, done_at=self.clock())
            self.save()

    async def _as_op(self, op, app_id, call):
        """Run ``call()`` as hub operation ``op``, recording its outcome."""
        self._op_begin(op, app_id)
        try:
            out = await call()
        except (RequestError, ConflictError, NotFoundError):
            self._op_end(op, "refused")  # checked before anything changed
            raise
        except BaseException:
            self._op_end(op, "unknown")
            raise
        self._op_end(op, "applied")
        return out

    def op_status(self, op):
        entry = self.ops.get(op)
        if entry is None:
            return {"op": op, "app": None, "outcome": "not_seen"}
        return {"op": op, "app": entry.get("app"), "outcome": entry.get("outcome")}

    def op_dead(self, op):
        """Mark ``op`` dead if it was never seen (a late arrival is then refused); else its outcome."""
        if not OP_RE.match(str(op)):
            raise RequestError(400, "bad_op", "op must be 8-64 letters, digits, '-' or '_'")
        if op not in self.ops:
            self._prune_ops()
            self.ops[op] = {"app": None, "outcome": "dead", "at": self.clock()}
            self.save()
        return self.op_status(op)

    # -- the build/token pair (hub M2) ---------------------------------------

    @staticmethod
    def _pair(rec, image, generation, token):
        """Record that the hub named ``image`` as the build its ``token`` (``generation``) is for."""
        rec["pair"] = {"image": image, "generation": generation, "token_fp": token_fingerprint(token)}

    def _paired(self, rec, image):
        """True when ``image`` is the build the hub paired ``rec``'s current token and generation with."""
        pair = rec.get("pair") or {}
        return bool(image and rec.get("token") and rec.get("generation") is not None and pair.get("image")
                    and same_image(pair["image"], image, self.cfg.accepted_prefixes)
                    and pair.get("generation") == rec.get("generation")
                    and pair.get("token_fp") == token_fingerprint(rec.get("token")))

    def _target(self, rec):
        """The build ``rec`` will run: the staged one, else the installed one."""
        up = rec.get("upgrade")
        return up["image"] if up and up.get("image") else rec.get("image")

    @staticmethod
    def _named(rec, version):
        """The build a same-version request for ``version`` is about: that version's staged build (a
        rebuild), else the installed one."""
        up = rec.get("upgrade")
        return up["image"] if up and up.get("version") == version and up.get("image") else rec.get("image")

    @staticmethod
    def _before(rec):
        """What a staged build's failure puts back: the running build's token, generation and pair."""
        return {"token": rec.get("token"), "generation": rec.get("generation"), "pair": rec.get("pair")}

    def lock(self, app_id):
        return self.locks.setdefault(app_id, asyncio.Lock())

    async def _docker(self, name, *args):
        """Run a changing driver call in a thread, tracked; a cancel waits for Docker to finish."""
        return await _uncancellable(asyncio.to_thread(getattr(self.driver, name), *args), self)

    def get(self, app_id):
        rec = self.apps.get(app_id)
        if rec is None:
            raise NotFoundError(app_id)
        return rec

    async def absent(self, app_id):
        """Confirm ``app_id`` is gone before saying so (hub M2: the hub purges an uninstalled app's
        appliance history only on that answer): no record AND no container of it in Docker, running
        or stopped. Raises :class:`StateUnknown` otherwise (a container with no record, a record that
        appeared meanwhile, or Docker that can't be asked)."""
        if app_id in self.apps:
            raise StateUnknown(app_id, "it is installed")
        try:
            found = await self._inspect(app_id, self.driver.has_containers, app_id, timeout=INSPECT_TIMEOUT)
        except DriverError as exc:
            raise StateUnknown(app_id, f"Docker can't be asked ({exc})") from exc
        except TimeoutError:
            raise StateUnknown(app_id, "Docker didn't answer in time") from None
        if found:
            raise StateUnknown(app_id, "it has no record here but Docker has a container of it")
        if app_id in self.apps:
            raise StateUnknown(app_id, "it is installed")

    # -- plans and views -------------------------------------------------

    def plan(self, rec):
        manifest = rec.get("manifest") or {}
        return AppPlan(
            app_id=rec["app_id"],
            version=rec.get("installed_version") or rec["version"],
            image=rec.get("image") or "",
            slot=rec["slot"],
            network=effective_network(rec["approved_network"], manifest.get("network", rec["approved_network"]),
                                      rec.get("allow_lan", False)),
            memory_mb=clamp_memory(manifest.get("memory_mb")),
            token=rec["token"],
            lifecycle=manifest.get("lifecycle", "on_demand"),
            companions=manifest_companions(manifest),
            time_zone=rec.get("time_zone") or "UTC",
            hub_brand=json.dumps(rec.get("hub_brand") or {}, separators=(",", ":")),
        )

    def view(self, rec, state=None):
        out = {k: rec.get(k) for k in PUBLIC_FIELDS}
        plan = self.plan(rec)
        out["network"] = plan.network
        out["lifecycle"] = plan.lifecycle
        out["memory_mb"] = plan.memory_mb
        out["holds"] = {k: h for k, h in (rec.get("holds") or {}).items() if h["until"] > self.clock()}
        out["wakes"] = rec.get("wakes") or {}
        out["upstream"] = T.upstream(self.cfg, plan)
        out["previous_version"] = (rec.get("previous") or {}).get("version")
        out["previous_image"] = (rec.get("previous") or {}).get("image")
        out["rollback_available"] = bool((rec.get("previous") or {}).get("snapshot"))
        out["upgrade_stage"] = (rec.get("upgrade") or {}).get("stage")
        # Hub M2: whether the build that will run is the one the current token was paired with (the hub
        # re-pairs a connector that isn't: its container can't start otherwise).
        out["paired"] = self._paired(rec, self._target(rec))
        # Which token the containers run, without the token: the hub's swap
        # fence matches it to a generation.
        out["token_id"] = T.token_id(rec.get("token"))
        if state is not None:
            # One inspection: whether it runs, the image it was created from
            # and the token it was handed (a fingerprint). The hub binds HA
            # writes to these, not to what this record says should run.
            out["running"] = state.running
            out["container_status"] = state.status
            out.update(self._evidence(state))
        return out

    @staticmethod
    def _evidence(state):
        """The container's own evidence for the hub's HA fence, from the same inspection as
        ``running``: the image reference it was created from and the fingerprint of the token in its
        env (``container_token_id``, never the token). Always both keys, so the hub can tell an
        inspected view from an older supervisor's."""
        return {"container_image": state.image_ref if state.exists else "",
                "container_token_id": state.token_id if state.exists else None}

    # -- install / upgrade -----------------------------------------------

    async def put(self, app_id, req):
        """Record what the hub wants and act on it in the background.

        ``req["mode"]``:

        * ``install`` (the default, and all an old hub sends): install or move
          to ``version``. The same version never pulls a new build of itself.
        * ``settings``: runtime settings only, for an installed app. ``version``
          is ignored, so the rollback pin and the live version stay.
        * ``rebuild``: an admin's update of the live version to the catalog's
          current build; staged and saved before this returns.

        ``req["op"]`` (hub M2): the hub's operation id; its outcome is kept (:meth:`op_status`).
        """
        return await self._as_op(req.get("op"), app_id, lambda: self._put(app_id, req))

    async def _put(self, app_id, req):
        for other_id, other in self.apps.items():
            if other_id != app_id and other["slot"] == req["slot"]:
                raise ConflictError(f"slot {req['slot']} is used by {other_id}")
        mode = req.get("mode") or "install"
        if mode == "rebuild":
            return await self._put_rebuild(app_id, req)
        if mode == "settings":
            return await self._put_settings(app_id, req)
        async with self.lock(app_id):
            rec = self.apps.get(app_id)
            fresh = rec is None
            if fresh:
                rec = {"app_id": app_id, "installed_version": "", "manifest": {}, "desired": IDLE,
                       "image": "", "image_id": "", "base": "", "build": "", "previous": None,
                       "upgrade": None, "failures": 0, "next_start": 0, "last_start": 0,
                       "last_activity": 0, "last_exit": None, "error": "", "status": INSTALLING,
                       **REBUILD_DEFAULTS}
            version_changed = rec.get("installed_version") != req["version"]
            pinned = bool(req.get("expect_image")) and req.get("generation") is not None
            if not fresh and version_changed:
                self._check_stage(app_id, rec, req, pinned)
            if not pinned and (fresh or version_changed) \
                    and (hub_driven(rec) or req.get("hub_builds")
                         or await self._catalog_says_connector(app_id, req["version"])):
                # A connector's build is paired with its token by the hub: never installed or moved
                # without the build named and the generation minted for it (an older hub, or a request
                # that lost them). Refused before anything is recorded.
                raise RequestError(400, "expect_image_required",
                                   f"{app_id}'s builds are paired with its token by the hub: name the build "
                                   f"(expect_image) and its token generation")
            if not fresh:
                self._check_token_write(app_id, rec, req, version_changed)
            # The build the hub minted the request's token for (hub M2): resolved and compared before
            # anything is recorded, created or started; a mismatch changes nothing (409 image_mismatch).
            ref = await self._expected(app_id, rec, req, version_changed) if req.get("expect_image") else None
            before = self._before(rec)
            changed_runtime = self._apply_settings(rec, req) and not fresh
            rec["version"] = req["version"]
            if version_changed:
                # A rollback pin and a failed build belong to the version they were for.
                rec.update({"pinned": False, "rebuild_failed": None, "rebuild_target": None,
                            "failed_version": None})
            self.apps[app_id] = rec
            if fresh:
                # A new install claims whatever data the app left: a delete
                # confirmed against the old claim no longer matches.
                self._claim(app_id)
            if version_changed or rec["status"] == FAILED:
                rec["status"], rec["error"] = INSTALLING, ""
            if ref is not None:
                # Exactly the build checked: staged now, under the lock, so the sync installs it and
                # never resolves the catalog again, and nothing starts the old build meanwhile.
                self._stage_install(rec, ref, before)
            if pinned:
                # The token and generation just recorded are for this build (checked above): the staged
                # one, or the one that runs. Only this pair lets a connector's container start.
                self._pair(rec, ref.image if ref is not None else self._named(rec, req["version"]),
                           req["generation"], req["token"])
            self.save()
        self._spawn(self._sync(app_id, restart=changed_runtime))
        return self.view(rec)

    async def _expected(self, app_id, rec, req, version_changed):
        """For a PUT naming ``expect_image``: the catalog build to stage for it, or None when it names
        the build that runs already (an install of the same version never pulls a new build of
        itself). Raises :class:`RequestError` (``image_mismatch``, ``catalog_unavailable``) before the
        request changes anything."""
        want, prefixes = req["expect_image"], self.cfg.accepted_prefixes
        if not version_changed and rec.get("image"):
            running = self._named(rec, req["version"])
            if not same_image(running, want, prefixes):
                raise RequestError(409, "image_mismatch",
                                   f"{app_id} {req['version']} runs {running}, not {want}; nothing changed")
            # The build the request names keeps the requirement it was admitted with: a same-version
            # request (a token or settings change for it) is refused on a hub below it, before anything
            # changes. That is the staged rebuild's requirement when the request names it, else the
            # installed build's.
            up = rec.get("upgrade")
            named_stage = bool(up and up.get("version") == req["version"] and up.get("image"))
            need = need_of(up if named_stage else rec)
            if need > 0 and need > await asyncio.to_thread(self._live_level):
                raise RequestError(409, "needs_newer_hub",
                                   f"{app_id} {req['version']} needs a newer hub; nothing changed")
            return None
        try:
            # The hub's level is read live (an entry whose min_hub is above it is refused).
            ref = await asyncio.to_thread(self.catalog.image, app_id, req["version"], self.cfg.hub_api, True,
                                          self._live_level)
        except NeedsNewerHub as exc:
            raise RequestError(409, "needs_newer_hub", f"{exc}; nothing changed") from exc
        except (CatalogError, OSError) as exc:
            raise RequestError(503, "catalog_unavailable", f"catalog: {exc}") from exc
        if not same_image(ref.image, want, prefixes):
            raise RequestError(409, "image_mismatch",
                               f"{app_id} {req['version']}: the catalog has {ref.image}, not {want}; "
                               f"nothing changed")
        return ref

    async def _catalog_says_connector(self, app_id, version):
        """Whether the catalog entry for ``app_id`` ``version`` reports appliances (a connector), from
        the cached catalog. False when it can't be read: :meth:`_upgrade` checks the pulled manifest
        before anything is swapped, so an unpaired connector still never runs."""
        try:
            data = await asyncio.to_thread(self.catalog.load, False)
            apps = data.get("apps") if isinstance(data, dict) else None
            app = apps.get(app_id) if isinstance(apps, dict) else None
            for entry in (app or {}).get("versions") or []:
                if isinstance(entry, dict) and entry.get("version") == version:
                    return reports_appliances(entry)
        except (CatalogError, OSError, AttributeError, TypeError) as exc:
            log.info("put %s: catalog not read (%s); the pulled manifest decides", app_id, exc)
        return False

    def _check_stage(self, app_id, rec, req, pinned):
        """A version change while another build is staged (and its token with it) is refused (409
        ``stage_pending``): replacing the stage would record the staged build's token as the revert of
        the new one, so a failure would leave the running build with a token minted for another. The
        hub settles the pending stage first. The same request again (a retry) is not a replacement."""
        up = rec.get("upgrade")
        if not up or not (hub_driven(rec) or req.get("hub_builds") or pinned):
            return
        if up.get("version") == req["version"] and (
                not req.get("expect_image") or self._same_stage(up, req["expect_image"])):
            return
        raise RequestError(409, "stage_pending",
                           f"{app_id} is moving to {up.get('version')} ({up.get('image')}); nothing changed")

    def _check_token_write(self, app_id, rec, req, version_changed=False):
        """A hub-driven app's token or generation changes only with the build it is for (hub M2): the
        request names ``expect_image`` and ``generation``, and that build is the one the record will
        run: the staged build when one is staged, else the installed one. Otherwise 400
        (``expect_image_required``) or 409 (``image_mismatch``), before anything changes. A version
        change is checked by :meth:`_expected` instead (against the build it stages)."""
        if not (hub_driven(rec) or req.get("hub_builds")):
            return
        changes = req.get("token") != rec.get("token") or (
            req.get("generation") is not None and req.get("generation") != rec.get("generation"))
        want = req.get("expect_image")
        if not changes and not want:
            return
        if changes and not (want and req.get("generation") is not None):
            raise RequestError(400, "expect_image_required",
                               f"{app_id}'s token is paired with one build: name it (expect_image) and the "
                               f"token's generation")
        if version_changed:
            return
        up = rec.get("upgrade")
        target = up["image"] if up and up.get("image") else rec.get("image")
        if not target or not same_image(target, want, self.cfg.accepted_prefixes):
            raise RequestError(409, "image_mismatch",
                               f"{app_id} will run {target or 'nothing'}, not {want}: its token can't be "
                               f"paired with that build; nothing changed")

    def _same_stage(self, up, image):
        """THE stage comparison (hub M2): whether the staged build ``up`` is ``image``, by name and
        digest under the accepted registry prefixes (never by the reference string). An equivalent
        request (a retry, or the same build under a registry alias) leaves the stage as it is: its
        build, its progress and the running build's revert pair."""
        return bool(up and up.get("image") and image
                    and same_image(up["image"], image, self.cfg.accepted_prefixes))

    def _stage_install(self, rec, ref, before):
        up = rec.get("upgrade")
        if not self._same_stage(up, ref.image):
            up = {"version": ref.version, "image": ref.image, "base": ref.base, "build": ref.build,
                  "min_hub": ref.min_hub, "stage": "pending"}
            rec["upgrade"] = up
        else:
            # The same digest again (a retry, an alias): it keeps the highest requirement either side
            # states, so a stage made without one never drops the catalog's.
            up["min_hub"] = max(min_hub(up), ref.min_hub)
        self._keep_revert(rec, up, before)

    @staticmethod
    def _keep_revert(rec, up, before):
        """A staged build that comes with a new token: remember the token the running build has (and its
        pair), so a failed install puts them back with the build they belong to (a build never runs
        another's token)."""
        if rec.get("image") and before.get("token") and "revert" not in up and (
                (before["token"], before.get("generation")) != (rec.get("token"), rec.get("generation"))):
            up["revert"] = dict(before)

    def _apply_settings(self, rec, req):
        """Store the request's runtime settings; True if the containers must be recreated."""
        new = {"token": req["token"], "slot": req["slot"], "approved_network": req["network"],
               "allow_lan": req["allow_lan"]}
        changed = any(rec.get(k) != v for k, v in new.items())
        rec.update({**new, "hub_brand": req["hub_brand"]})
        if req.get("time_zone") is not None:
            rec["time_zone"] = req["time_zone"]
        else:
            # Not said: keep the zone the hub sent before; a new app has none
            # (never UTC by default: no zone means no nightly rebuilds).
            rec.setdefault("time_zone", "")
        if req.get("auto_update") is not None:
            rec["auto_update"] = bool(req["auto_update"])
        if req.get("hub_builds") is not None:
            # A connector stays hub-driven whatever an older hub says.
            rec["hub_builds"] = bool(req["hub_builds"]) or reports_appliances(rec.get("manifest"))
        if req.get("generation") is not None:
            rec["generation"] = req["generation"]
        rec.pop("hub_level", None)  # never trusted: the level is read live (hublevel.py)
        return changed

    def _installed(self, app_id):
        rec = self.apps.get(app_id)
        if rec is None or not rec.get("installed_version") or not rec.get("image"):
            raise RequestError(409, "not_installed", f"{app_id} is not installed")
        return rec

    async def _put_settings(self, app_id, req):
        restart = False
        async with self.lock(app_id):
            rec = self._installed(app_id)
            # Before anything changes: a token for another build than the one that will run is refused.
            self._check_token_write(app_id, rec, req)
            before = self._before(rec)
            unpaired = rec.get("unpaired")
            changed = self._apply_settings(rec, req)
            if req.get("expect_image") and req.get("generation") is not None:
                target = self._target(rec)
                if target and same_image(target, req["expect_image"], self.cfg.accepted_prefixes):
                    # The token and generation are for the build that will run (checked above).
                    self._pair(rec, target, req["generation"], req["token"])
            if rec.get("upgrade"):
                # The new token is the staged build's: if that build fails, the running one gets its own back.
                self._keep_revert(rec, rec["upgrade"], before)
            if rec["status"] == FAILED and not rec.get("upgrade"):
                # The hub's recovery after a failed update: the old image is still
                # there (and running if it was), so point back at it. The desired
                # version stays as it is, but nothing installs it: remember that
                # it failed, so an explicit rebuild of the live version may go ahead.
                if rec.get("version") != rec.get("installed_version"):
                    rec["failed_version"] = rec.get("version")
                rec["status"], rec["error"] = INSTALLED, ""
            restart = changed and rec.get("desired") == RUNNING and not rec.get("upgrade")
            if unpaired and rec.get("desired") == RUNNING and not rec.get("upgrade") \
                    and self._paired(rec, rec.get("image")):
                # A start the gate refused (its build wasn't paired yet) goes ahead now that it is.
                restart = True
            if restart:
                self._want_start(rec, save=False)
            self.save()
        if restart:
            self._spawn(self._restart_quietly(app_id))
        return self.view(rec)

    async def _put_rebuild(self, app_id, req):
        async with self.lock(app_id):
            rec = self._installed(app_id)
            if req["version"] != rec["installed_version"]:
                raise RequestError(409, "version_mismatch",
                                   f"{app_id} runs {rec['installed_version']}, not {req['version']}; "
                                   f"installed_version={rec['installed_version']}")
            if rec.get("upgrade") or rec.get("status") == INSTALLING:
                # INSTALLING covers an install PUT whose _sync hasn't staged its upgrade yet.
                raise RequestError(409, "upgrading", f"{app_id} is being upgraded")
            wanted = rec.get("version") or rec["installed_version"]
            if (rec.get("status") != FAILED and rec.get("failed_version") != wanted
                    and wanted != rec["installed_version"]):
                # Another version is on its way. A terminal failure releases this:
                # the admin may rebuild the retained version (D4).
                raise RequestError(409, "version_pending",
                                   f"{app_id} is set to move to {rec['version']}; "
                                   f"installed_version={rec['installed_version']}")
            try:
                data = await asyncio.to_thread(self.catalog.load, True)
            except (CatalogError, OSError) as exc:
                raise RequestError(503, "catalog_unavailable", f"catalog: {exc}") from exc
            try:
                chk = await asyncio.to_thread(self.catalog.check, data, app_id, rec["installed_version"],
                                              self.cfg.hub_api, rec.get("manifest") or {},
                                              hub_level=self._live_level)
            except CatalogError as exc:
                raise RequestError(409, "not_in_catalog", str(exc)) from exc
            ref = chk["ref"]
            if (hub_driven(rec) or req.get("hub_builds")) and not (
                    req.get("expect_image") and req.get("generation") is not None):
                raise RequestError(400, "expect_image_required",
                                   f"{app_id}'s builds are paired with its token by the hub: name the build "
                                   f"(expect_image) and its token generation")
            if req.get("expect_image") and not same_image(req["expect_image"], ref.image,
                                                         self.cfg.accepted_prefixes):
                # The hub approved (and minted the request's token for) another build than the
                # catalog names now: never install one it didn't check, and never pair its token
                # with another build. Checked before the approval result, which is about that build.
                raise RequestError(409, "image_mismatch",
                                   f"{app_id} {ref.version}: the catalog now has {ref.image}, "
                                   f"not {req['expect_image']}; nothing changed")
            if chk["blocked"]:
                raise RequestError(409, "needs_approval",
                                   f"{app_id}'s new build asks for more: {', '.join(chk['widened'])}")
            if same_image(rec["image"], ref.image, self.cfg.accepted_prefixes):
                raise RequestError(409, "current", f"{app_id} already runs the catalog's build")
            before = self._before(rec)
            changed_runtime = self._apply_settings(rec, req)
            rec["version"] = req["version"]
            self._stage(rec, ref, before)
            if req.get("expect_image") and req.get("generation") is not None:
                self._pair(rec, ref.image, req["generation"], req["token"])  # checked equal above
                self.save()
            log.info("rebuild %s %s: %s -> %s (admin)", app_id, ref.version, rec["image"], ref.image)
        self._spawn(self._sync(app_id, restart=changed_runtime))
        return self.view(rec)

    def _stage(self, rec, ref, before=None, nightly=None):
        """Admit a same-version rebuild: persist its exact target, so a restart resumes it. Whether a
        connector may run it is decided by the record's pair, where its container is started.

        ``nightly`` (the nightly pass only) ties the staged upgrade to its
        rebuild-history entry; an admin's rebuild has none, so it can never
        settle a nightly entry (#81).
        """
        now = self.clock()
        up = {"version": ref.version, "image": ref.image, "base": ref.base, "build": ref.build,
              "min_hub": ref.min_hub, "stage": "pending", "rebuild": True, "admitted_at": now}
        if nightly:
            up["nightly"] = nightly
        rec.update({
            "pinned": False, "rebuild_failed": None, "status": INSTALLING, "error": "",
            "rebuild_target": {"image": ref.image, "base": ref.base, "build": ref.build, "at": now},
            "upgrade": up,
        })
        if before is not None:
            self._keep_revert(rec, rec["upgrade"], before)
        self.save()

    # -- rebuild history (#81) -------------------------------------------

    def _close_nightly(self, rec, up, result, kind="", exc=None):
        """Record a nightly rebuild's outcome in ``rec`` (saved by the caller's
        terminal save) and return the history event to emit only once that
        save has succeeded; None if ``up`` wasn't a nightly rebuild."""
        nightly = (up or {}).get("nightly")
        if not isinstance(nightly, dict) or not nightly.get("op"):
            return None
        last = {**nightly, "result": result, "kind": kind,
                "error_class": type(exc).__name__ if exc is not None else None, "at": self.clock()}
        rec["nightly_last"] = last
        return {"t": "outcome", "win": nightly.get("window"), "app": rec["app_id"], "op": nightly["op"],
                "version": nightly.get("version"), "from": nightly.get("from"), "to": nightly.get("to"),
                "result": result, "kind": kind, "error_class": last["error_class"], "at": last["at"]}

    def _reconcile_history(self):
        """Settle history entries left ``started`` by a process that went away."""
        pending, done = {}, {}
        for app_id, rec in self.apps.items():
            nightly = (rec.get("upgrade") or {}).get("nightly")
            if isinstance(nightly, dict) and nightly.get("op"):
                pending[nightly["op"]] = (app_id, nightly)
            last = rec.get("nightly_last")
            if isinstance(last, dict) and last.get("op") and last["op"] not in pending:
                done[last["op"]] = (app_id, last)
        try:
            self.history.reconcile(pending, done)
        except Exception:  # noqa: BLE001 - history must never stop the supervisor
            log.exception("rebuild history: reconcile failed")

    def _open_windows(self, now):
        """app id -> the window that's open for it at ``now`` (installed apps only)."""
        out = {}
        for app_id, rec in self.apps.items():
            if rec.get("installed_version") and rec.get("image"):
                win = self._window_now(rec, now)
                if win:
                    out[app_id] = win
        return out

    def _window_now(self, rec, now):
        return H.window_of(zone(rec.get("time_zone") or ""), now, self.cfg.rebuild_window_start,
                           self.cfg.rebuild_window_hours)

    def _emit(self, event):
        try:
            self.history.emit(event)
        except Exception:  # noqa: BLE001 - history must never touch a rebuild
            log.exception("rebuild history: emit failed")

    def _emit_skip(self, app_id, win, reason, chk=None, deferred=False):
        if win is None:
            return
        rec = self.apps.get(app_id) or {}
        self._emit({"t": "skip", "win": win, "app": app_id, "version": rec.get("installed_version"),
                    "from": rec.get("image"), "to": chk["ref"].image if chk else None,
                    "code": skip_code(reason), "widened": (chk or {}).get("widened") or [],
                    "deferred": deferred, "at": self.clock()})

    def _spawn(self, coro):
        task = asyncio.create_task(coro)
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)
        return task

    def _keep(self):
        """Image ids GC must keep: every app's current, previous and in-flight image."""
        keep = set()
        for rec in self.apps.values():
            keep.add(rec.get("image_id"))
            keep.add((rec.get("previous") or {}).get("image_id"))
            keep.add((rec.get("upgrade") or {}).get("image_id"))
        keep.discard(None)
        keep.discard("")
        return keep

    async def _retire(self, app_id):
        """Remove the stopped containers of an app that isn't (re)started after an update or rollback:
        they name a build that is no longer installed. Never breaks the update (logged, and the
        startup sweep tries again)."""
        try:
            removed = await self._docker("retire", app_id)
            if removed:
                log.info("%s: removed stopped containers of a build no longer installed: %s",
                         app_id, ", ".join(removed))
        except Exception as exc:  # noqa: BLE001 - must never break an install
            log.warning("%s: removing stopped containers failed: %s", app_id, exc)

    async def sweep_stale(self):
        """At startup: retire the stopped containers of apps that aren't wanted running when they aren't
        the installed build (left by an update before :meth:`_retire` existed, or a retire that failed),
        including companions a partial retire left after the app's own container was removed. An app
        wanted running is the reconcile loop's: its start recreates it. One app's Docker error never
        stops the others being swept."""
        for app_id in sorted(self.apps):
            rec = self.apps.get(app_id)
            if (rec is None or rec.get("upgrade") or rec.get("desired") == RUNNING
                    or not rec.get("installed_version") or not rec.get("image_id")):
                continue
            try:
                await self._sweep_one(app_id)
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - per app: the next one is still swept
                log.warning("%s: sweeping stale containers failed (%s: %s); its next start replaces them",
                            app_id, type(exc).__name__, exc)

    async def _sweep_one(self, app_id):
        async with self.lock(app_id):
            rec = self.apps.get(app_id)
            if (rec is None or rec.get("upgrade") or rec.get("desired") == RUNNING
                    or not rec.get("image_id")):
                return
            try:
                state = await self._inspect(app_id, self.driver.state, app_id, timeout=INSPECT_TIMEOUT)
                if state.running:
                    return
                if state.exists:
                    stale = state.image_id != rec["image_id"]
                else:
                    # No app container, yet some of the app's (companion) containers may be left.
                    stale = await self._inspect(app_id, self.driver.has_containers, app_id,
                                                timeout=INSPECT_TIMEOUT)
            except (StateUnknown, TimeoutError):
                log.info("%s: Docker didn't answer; stale containers swept on the next start", app_id)
                return
            if not stale:
                return
            await self._retire(app_id)
            await self._gc(app_id)

    async def _gc(self, app_id):
        try:
            removed = await self._docker("gc", app_id, self._keep())
            if removed:
                log.info("gc %s: removed %s", app_id, ", ".join(removed))
        except (DriverError, OSError, Exception) as exc:  # noqa: BLE001 - GC must never break an install
            log.warning("gc %s failed: %s", app_id, exc)

    async def _sync(self, app_id, restart=False, force=True):
        """Bring the app to the catalog's image for its version.

        Upgrades are staged in ``rec["upgrade"]`` and saved after every step
        (``pending`` -> ``verified`` -> ``pulled`` -> ``snapshot``), so a
        supervisor restart in the middle resumes where it stopped. Every step
        is idempotent. An app that already runs its version keeps its image:
        a new build of the same version is applied only once admitted (staged)
        by an admin's rebuild or the nightly window.
        """
        start_after = False
        async with self.lock(app_id):
            rec = self.apps.get(app_id)
            if rec is None:
                return
            version = rec["version"]
            up = rec.get("upgrade")
            staged = bool(up and up.get("version") == version)
            try:
                if staged:
                    ref = ImageRef(up["version"], up["image"], up["base"], up.get("build", ""),
                                   min_hub(up))
                else:
                    ref = await asyncio.to_thread(self.catalog.image, app_id, version, self.cfg.hub_api, force,
                                                  self._live_level)
            except (CatalogError, OSError) as exc:
                if rec.get("installed_version") == version and rec.get("image"):
                    # Offline (or the catalog dropped it): keep running what we have.
                    log.warning("sync %s: catalog unavailable, keeping %s: %s", app_id, rec["image"], exc)
                    if rec["status"] != INSTALLED:
                        rec["status"], rec["error"] = INSTALLED, ""
                        self.save()
                    start_after = restart and rec.get("desired") == RUNNING
                    if start_after:
                        self._want_start(rec)
                else:
                    self._fail(rec, f"catalog: {exc}")
                    return
            else:
                current = rec.get("installed_version") == version and bool(rec.get("image"))
                if current and self._renamed(rec, ref):
                    # Same digests under another accepted registry prefix (an org
                    # rename): nothing to pull, verify or restart.
                    log.info("sync %s: %s is now %s", app_id, rec["image"], ref.image)
                    rec.update({"image": ref.image, "base": ref.base})
                    self.save()
                if current and (not staged or rec.get("image") == ref.image):
                    if rec.get("image") != ref.image:
                        log.info("sync %s: a new build of %s is available, not applied (%s)",
                                 app_id, version, ref.image)
                    if rec.get("upgrade") or rec["status"] != INSTALLED:
                        up = rec.get("upgrade")
                        closed = self._close_nightly(
                            rec, up, "rebuilt" if self._same_stage(up, rec.get("image")) else "superseded")
                        rec.update({"upgrade": None, "rebuild_target": None, "status": INSTALLED, "error": ""})
                        self.save()
                        if closed:
                            self._emit(closed)
                    start_after = restart and rec.get("desired") == RUNNING
                    if start_after:
                        self._want_start(rec)
                else:
                    # Stop, snapshot and the stage saves finish together.
                    start_after = await _uncancellable(self._upgrade(rec, ref), self)
        if start_after:
            await self._restart_quietly(app_id)

    def _renamed(self, rec, ref):
        """True if ``ref`` is the installed image and base, only named under other accepted prefixes."""
        prefixes = self.cfg.accepted_prefixes
        return ((rec.get("image"), rec.get("base")) != (ref.image, ref.base)
                and bool(rec.get("image")) and same_image(rec["image"], ref.image, prefixes)
                and same_image(rec.get("base") or "", ref.base, prefixes))

    async def _upgrade(self, rec, ref):
        app_id = rec["app_id"]
        up = rec.get("upgrade")
        superseded = None
        if not self._same_stage(up, ref.image):
            # A nightly rebuild replaced by another target (e.g. a version PUT
            # that landed before resume) closes as superseded in this same save.
            superseded = self._close_nightly(rec, up, "superseded")
            up = {"version": ref.version, "image": ref.image, "base": ref.base, "build": ref.build,
                  "min_hub": ref.min_hub, "stage": "pending"}
            rec["upgrade"] = up
        else:
            # The same build staged before (perhaps by an older supervisor, without it): the catalog's
            # requirement admitted with it stays with it.
            up["min_hub"] = max(min_hub(up), ref.min_hub)
        rec["status"], rec["error"] = INSTALLING, ""
        self.save()
        if superseded:
            self._emit(superseded)
        stopped = False
        try:
            # Early refusals, for availability (nothing pulled or stopped for a build that can't start): a
            # connector moves only to the build the hub paired its current token with, checked on the
            # record and again on the pulled manifest. THE gate is in _start, where a container is made.
            self._refuse_unpaired(rec, ref, up)
            if up["stage"] in ("pulled", "snapshot"):
                # Resumed after a restart: the build's requirement (its catalog entry's and the pulled
                # image's own min_hub) is checked again against the hub that runs now (it may have
                # been downgraded meanwhile).
                await self._refuse_newer(need_of(up), app_id, ref.version)
            if up["stage"] == "pending":
                await asyncio.to_thread(self.verifier.verify, ref)
                up["stage"] = "verified"
                self.save()
            if up["stage"] == "verified":
                result = await self._docker("pull", app_id, ref)
                # The image itself says so (a staged build, or an entry that left it out); the
                # catalog's requirement is never dropped for it.
                await self._refuse_newer(max(min_hub(up), min_hub(result["manifest"])), app_id, ref.version)
                up.update(manifest=result["manifest"], image_id=result["image_id"], stage="pulled")
                self.save()
            self._refuse_unpaired(rec, ref, up)
            if up["stage"] == "pulled":
                if rec.get("image"):
                    await self._docker("stop", app_id)
                    stopped = True
                    await self._docker("snapshot", app_id, rec["image"])
                up["stage"] = "snapshot"
                self.save()
        except (AttestationError, CatalogError, DriverError, OSError, UnpairedBuild) as exc:
            log.error("install %s %s failed: %s", app_id, ref.version, exc)
            revert = (rec.get("upgrade") or {}).get("revert")
            closed = self._close_nightly(rec, up, "failed",
                                         "verify" if isinstance(exc, AttestationError) else "download", exc)
            rec["upgrade"] = None
            if revert:
                # The build that stays keeps the token it was paired with, never the new build's.
                rec["token"], rec["generation"] = revert["token"], revert.get("generation")
                if "pair" in revert:
                    rec["pair"] = revert["pair"]
            if rec.get("image") and ref.version == rec.get("installed_version"):
                # A failed build of the running version: nightly passes skip
                # this exact build until the catalog has another one.
                rec["rebuild_failed"] = {"image": ref.image,
                                         "kind": "verify" if isinstance(exc, AttestationError) else "download",
                                         "error": str(exc)[:500], "at": self.clock()}
            rec["rebuild_target"] = None
            # The old version (if any) is untouched; bring it back if it was up.
            restart = stopped and rec.get("desired") == RUNNING
            if restart:
                self._want_start(rec, save=False)
            if self._fail(rec, str(exc)) and closed:
                self._emit(closed)
            return restart
        previous = None
        if rec.get("image"):
            previous = {"version": rec.get("installed_version"), "image": rec["image"],
                        "image_id": rec.get("image_id", ""), "base": rec.get("base", ""),
                        "build": rec.get("build", ""), "manifest": rec.get("manifest") or {},
                        "min_hub": min_hub(rec), "snapshot": True}
        closed = self._close_nightly(rec, up, "rebuilt")
        rec.update({
            "previous": previous or rec.get("previous"), "installed_version": ref.version,
            "image": ref.image, "image_id": up.get("image_id", ""), "base": ref.base, "build": ref.build,
            "manifest": up.get("manifest") or {}, "min_hub": max(min_hub(up), ref.min_hub),
            "upgrade": None, "status": INSTALLED, "error": "",
            "failures": 0, "next_start": 0,
            "rebuild_failed": None, "rebuild_target": None, "rebuild_available": False,
            "rebuild_blocked": "", "catalog_image": ref.image, "failed_version": None,
        })
        restart = rec.get("desired") == RUNNING or rec["manifest"].get("lifecycle") == "always"
        if restart:
            self._want_start(rec, save=False)
        self.save()
        if closed:
            self._emit(closed)
        log.info("installed %s %s (%s)", app_id, ref.version, ref.image)
        if previous and not restart:
            # Not running and not started now: its next start makes new containers from the record,
            # so the stopped ones (the previous build's) go now, before GC (they'd pin its image).
            await self._retire(app_id)
        await self._gc(app_id)
        return restart

    def _refuse_unpaired(self, rec, ref, up):
        """An early refusal, for availability only (nothing is pulled or stopped for a build that can't
        start): a connector, by its record or by the pulled manifest, moves only to the build the hub
        paired its current token with. THE gate is :meth:`_check_start`."""
        connector = reports_appliances(up.get("manifest"))
        if (hub_driven(rec) or connector) and not self._paired(rec, ref.image):
            if connector:
                rec["hub_builds"] = True
            raise UnpairedBuild(f"{ref.image} wasn't named by the hub with its token; not installed")

    def _fail(self, rec, reason):
        """Mark ``rec`` failed and save; True if it was saved (the app is still installed)."""
        if self.apps.get(rec["app_id"]) is rec:
            rec["status"], rec["error"] = FAILED, reason[:2000]
            self.save()
            return True
        return False

    async def rollback(self, app_id, expect_image=None, generation=None, token=None, op=None):
        """Go back to the previous image and the data snapshot taken before the upgrade.

        ``expect_image`` (hub M2): the previous build the hub paired ``token`` (its ``generation``) with;
        refused (409 ``image_mismatch``) unless it is the previous build. The token is switched with the
        image, in the same record write, so the restored build never runs the newer build's token. An
        app whose builds the hub drives, or whose previous build is a connector, is rolled back only that
        way (400 ``expect_image_required``). ``op``: the hub's operation id (:meth:`op_status`)."""
        return await self._as_op(op, app_id, lambda: self._rollback(app_id, expect_image, generation, token))

    async def _rollback(self, app_id, expect_image, generation, token):
        async with self.lock(app_id):
            rec = self.get(app_id)
            prev = rec.get("previous")
            if rec.get("upgrade"):
                raise ConflictError(f"{app_id} is being upgraded")
            if not prev or not prev.get("snapshot"):
                raise ConflictError(f"{app_id} has no previous version with a data snapshot")
            if (hub_driven(rec) or reports_appliances(prev.get("manifest"))) \
                    and not (expect_image and token and generation is not None):
                raise RequestError(400, "expect_image_required",
                                   f"{app_id}'s builds are paired with its token by the hub; roll it back "
                                   f"from the hub (expect_image, token and generation)")
            if expect_image and not same_image(prev["image"], expect_image, self.cfg.accepted_prefixes):
                raise RequestError(409, "image_mismatch",
                                   f"{app_id}'s previous build is {prev['image']}, not {expect_image}; "
                                   f"nothing changed")
            paired = {"token": token, "generation": generation} if token else None
            need, unlimited = need_of(prev), asks_unlimited_ha(prev.get("manifest"))
            if need > 0 or unlimited:
                # ONE fresh answer, before anything is stopped or restored, decides both: two probes could
                # straddle a hub restart (a new hub's level with an old hub's legacy fallback).
                ans = await asyncio.to_thread(self.hub_probe.answer, True)
                if need > 0 and need > ans.level:
                    raise ConflictError(f"{app_id} {prev.get('version')} needs a newer hub")
                if unlimited and ans.legacy_ha is not True:
                    # A hub whose HA limits are on (or that can't answer) never gets an unlimited version
                    # back this way.
                    why = ("the hub isn't answering" if ans.legacy_ha is None
                           else "the hub no longer lets it control Home Assistant without limits")
                    raise ConflictError(f"{app_id} {prev.get('version')} can't be restored: it asks for "
                                        f"unlimited Home Assistant access and {why}")
            # The restore and the record that says so finish together.
            restart = await _uncancellable(self._roll_back(rec, prev, paired), self)
        if restart:
            await self._restart_quietly(app_id)
        return self.view(rec)

    async def _roll_back(self, rec, prev, paired=None):
        app_id = rec["app_id"]
        await self._docker("stop", app_id)
        await self._docker("restore", app_id, prev["image"])
        current = {"version": rec.get("installed_version"), "image": rec.get("image", ""),
                   "image_id": rec.get("image_id", ""), "base": rec.get("base", ""),
                   "build": rec.get("build", ""), "manifest": rec.get("manifest") or {},
                   "min_hub": min_hub(rec), "snapshot": False}
        if paired:
            rec.update(paired)
            self._pair(rec, prev["image"], paired["generation"], paired["token"])
        rec.update({
            "version": prev["version"], "installed_version": prev["version"], "image": prev["image"],
            "image_id": prev.get("image_id", ""), "base": prev.get("base", ""),
            "build": prev.get("build", ""), "manifest": prev.get("manifest") or {},
            "min_hub": min_hub(prev),
            "previous": current, "status": INSTALLED, "error": "", "failures": 0, "next_start": 0,
            # Until the hub PUTs again, catalog polls must not re-upgrade it.
            "pinned": True, "rebuild_failed": None, "rebuild_target": None,
        })
        restart = rec.get("desired") == RUNNING or rec["manifest"].get("lifecycle") == "always"
        if restart:
            self._want_start(rec, save=False)
        self.save()
        log.warning("rolled %s back to %s", app_id, prev["version"])
        if not restart:
            await self._retire(app_id)  # the stopped containers are the newer build's
        return restart

    def _want_start(self, rec, save=True):
        """Record, durably, that the app must be (re)started.

        `start()` and the reconcile loop clear it once they've tried, so a
        restart that a cancel or a supervisor restart cut off still happens.
        """
        rec["desired"], rec["start_pending"] = RUNNING, True
        if save:
            self.save()

    async def _start(self, rec, plan, not_after=None, touch=False):
        """Start (or recreate) the app's containers; the outcome is saved with it.

        THE start gate (hub M2), the one place every container of an app is created: when the build
        being started is a connector by its OWN manifest (``rec["manifest"]`` is the manifest of
        ``plan.image``: after an install, upgrade or rebuild the pulled one, after a rollback the
        previous build's), or the hub drives its builds, it starts only with the token the hub paired
        with exactly that build (``rec["pair"]``: build, generation and token fingerprint, all current).
        Otherwise :class:`UnpairedBuild`, before anything is saved, stopped or created: a container
        that runs keeps running. No staging flag is trusted here.

        The intent is saved first, so a supervisor killed mid-start finishes it
        on the next reconcile. Returns the error text, or `None`.
        """
        self._check_start(rec, plan)
        need = need_of(rec)
        level = (await asyncio.to_thread(self.hub_probe.get, True))[0] if need > 0 else None
        if not_after is not None and wall_clock() > not_after:
            # Checked right after the live probe (a hub restarting answers slowly), before either outcome
            # below touches the record: the caller's authority ran out while it was asked, so nothing is
            # recorded (no failure, no backoff), touched or started.
            raise RequestError(409, "deadline_passed", f"{rec['app_id']}: the start came too late; not started")
        if need > 0 and need > level:
            # A cached image the hub that runs now can't police (asked live,
            # before every start; no answer counts as 0): never start it.
            msg = f"{rec['app_id']} {rec.get('installed_version')} needs a newer hub"
            rec["start_pending"] = False
            self._record_failure(rec, msg)  # with backoff: the reconcile loop retries it
            self.save()
            return msg
        now = self.clock()
        if touch:
            rec["last_activity"] = now
        rec.update({"desired": RUNNING, "start_pending": True, "last_start": now, "next_start": 0})
        self.save()
        try:
            await self._docker("start", plan)
        except (DriverError, OSError) as exc:
            rec["start_pending"] = False
            self._record_failure(rec, str(exc))
            self.save()
            return str(exc)
        rec["start_pending"] = False
        rec.pop("unpaired", None)
        self.save()
        return None

    def _check_start(self, rec, plan):
        """THE start gate (see :meth:`_start`): raises :class:`UnpairedBuild`, recorded on ``rec``."""
        if hub_driven(rec) and not self._paired(rec, plan.image):
            reason = (f"{rec['app_id']}: {plan.image or 'no build'} isn't the build its token was paired "
                      f"with by the hub; not started")
            # Still wanted running: the hub's re-pairing (or a later pass, with backoff) starts it.
            rec["unpaired"], rec["start_pending"], rec["desired"] = True, False, RUNNING
            self._record_failure(rec, reason)
            self.save()
            raise UnpairedBuild(reason)

    async def _start_gated(self, rec, plan):
        """:meth:`_start` for the reconcile loop: a refused start is logged (and retried with backoff)."""
        try:
            return await _uncancellable(self._start(rec, plan), self)
        except UnpairedBuild as exc:
            log.warning("%s", exc)
            return str(exc)

    async def _restart_quietly(self, app_id):
        try:
            await self.start(app_id, wait=False)
        except (ConflictError, DriverError, NotFoundError, RequestError) as exc:
            log.warning("start %s failed: %s", app_id, exc)

    # -- lifecycle -------------------------------------------------------

    async def start(self, app_id, wait=True, if_desired=None, not_after=None):
        """Start the app. With ``if_desired`` (``idle``, ``stopped`` or ``running``) only when the app's
        ``desired`` state is that one, compared under the app's lock, the same lock :meth:`stop` takes: a
        stop either lands first (this start is refused, :class:`DesiredChanged`, and nothing changes) or
        after (a normal stop). A caller that wakes an app for its own reasons passes ``if_desired="idle"``,
        so an admin's stop is never undone by a race. Generic: no per-app rule.

        ``not_after`` (Unix wall-clock time) bounds when the decision may be made: a request that waited on
        the app's lock past it is refused (409 ``deadline_passed``) and nothing changes. The caller holds
        its own authority for the request only until then, so a late start can't act on authority it has
        since lost."""
        async with self.lock(app_id):
            rec = self.get(app_id)
            if not_after is not None and wall_clock() > not_after:
                raise RequestError(409, "deadline_passed", f"{app_id}: the start came too late; not started")
            if if_desired is not None and rec.get("desired") != if_desired:
                raise DesiredChanged(app_id, if_desired, rec.get("desired"))
            if not rec.get("installed_version") or not rec.get("image"):
                raise ConflictError(f"{app_id} is not installed ({rec['status']})")
            if rec.get("upgrade"):
                raise ConflictError(f"{app_id} is being upgraded")
            plan = self.plan(rec)
            # The start and the state that records it finish together. ``not_after`` is checked again
            # inside, after the live hub-level probe and before anything (activity included) changes.
            try:
                error = await _uncancellable(self._start(rec, plan, not_after=not_after, touch=True), self)
            except UnpairedBuild as exc:
                raise RequestError(409, "image_mismatch", str(exc)) from None
            if error is not None:
                raise DriverError(error)
        healthy = await self.wait_healthy(plan) if wait else None
        return {**self.view(rec), "healthy": healthy}

    async def wait_healthy(self, plan, timeout=None):
        """Whether the app answers its health check by ``timeout`` (the start timeout). ONE deadline,
        queue time included: each health probe and each Docker inspection waits at most what is left of
        it, and an inspection fails fast (:class:`StateUnknown`) when the pool is saturated."""
        deadline = time.monotonic() + (timeout or self.cfg.start_timeout)
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                return False
            try:
                if await asyncio.wait_for(asyncio.to_thread(self.driver.health, plan, min(2.0, left)), left):
                    return True
            except TimeoutError:
                return False
            left = deadline - time.monotonic()
            if left <= 0:
                return False
            try:
                state = await self._inspect(plan.app_id, self.driver.state, plan.app_id, timeout=left)
            except TimeoutError:
                return False
            if not state.running:
                return False
            await asyncio.sleep(min(0.5, max(0.0, deadline - time.monotonic())))

    async def stop(self, app_id, desired=STOPPED):
        async with self.lock(app_id):
            rec = self.get(app_id)
            rec["desired"] = desired
            rec["next_start"] = 0
            rec["start_pending"] = False  # an admin's stop wins
            self.save()
            await self._docker("stop", app_id)
        return self.view(rec)

    async def activity(self, app_id):
        rec = self.get(app_id)
        rec["last_activity"] = self.clock()
        state = await self._state_now(app_id)
        return {"app_id": app_id, "running": state.running, "desired": rec["desired"]}

    async def _state_now(self, app_id):
        """The app container's state for a reader (status, health, activity): fails fast when the
        inspection pool is saturated and gives up after INSPECT_TIMEOUT, both as :class:`StateUnknown`
        (503 ``app_state_unknown``), never queued behind stalled inspections."""
        try:
            return await self._inspect(app_id, self.driver.state, app_id)
        except TimeoutError:
            raise StateUnknown(app_id, "Docker didn't answer in time") from None

    # -- holds and scheduled wakes ----------------------------------------
    # Persisted (unlike activity) so a supervisor restart doesn't drop a running timer.

    def _put_entry(self, app_id, field, key, at_field, at, limit, cap, reason):
        rec = self.get(app_id)
        now = self.clock()
        entries = {k: v for k, v in (rec.get(field) or {}).items() if v[at_field] > now}
        if at <= now:
            entries.pop(key, None)
        else:
            if key not in entries and len(entries) >= cap:
                raise ConflictError(f"{app_id} already has {cap} {field}")
            entries[key] = {at_field: min(at, now + limit), "reason": reason[:MAX_REASON]}
        rec[field] = entries
        return rec

    def hold(self, app_id, key, until, reason=""):
        """Keep ``app_id`` from idling until ``until`` (capped at MAX_HOLD_S ahead)."""
        rec = self._put_entry(app_id, "holds", key, "until", until, MAX_HOLD_S, MAX_HOLDS, reason)
        # Ending or clearing a hold leaves a full idle window from now.
        rec["last_activity"] = self.clock()
        self.save()
        return self.view(rec)

    def release(self, app_id, key):
        return self.hold(app_id, key, 0)

    def wake_at(self, app_id, key, at, reason=""):
        """Start ``app_id`` at ``at`` (up to MAX_WAKE_AHEAD_S ahead) if it's asleep then."""
        rec = self._put_entry(app_id, "wakes", key, "at", at, MAX_WAKE_AHEAD_S, MAX_WAKES, reason)
        self.save()
        return self.view(rec)

    def cancel_wake(self, app_id, key):
        return self.wake_at(app_id, key, 0)

    def held(self, rec, now):
        return any(h["until"] > now for h in (rec.get("holds") or {}).values())

    async def run_wakes(self):
        """Start idle apps whose scheduled wake is due (an admin's stop still wins)."""
        now = self.clock()
        for app_id, rec in list(self.apps.items()):
            wakes = rec.get("wakes") or {}
            due = [k for k, w in wakes.items() if w["at"] <= now]
            if not due:
                continue
            for k in due:
                wakes.pop(k)
            if rec.get("desired") == STOPPED:
                self.save()
                continue
            if rec.get("desired") == RUNNING:
                rec["last_activity"] = now
                self.save()
                continue
            log.info("%s: scheduled wake (%s)", app_id, ", ".join(due))
            # Saved with the spent wake, so a start cut short still happens.
            self._want_start(rec)
            if self.lock(app_id).locked():
                # Being installed or rebuilt (which can take minutes): don't hold
                # up the loop; the start runs when that work ends.
                continue
            await self._restart_quietly(app_id)

    async def delete(self, app_id, purge_data=False):
        # The lock stays in ``self.locks``: a waiter on it (delete_data, a
        # reinstall) must serialise against the same object as later callers.
        async with self.lock(app_id):
            self.get(app_id)
            # Removal, the record and GC finish together, even if the caller is cancelled.
            await _uncancellable(self._uninstall(app_id, purge_data), self)

    async def _uninstall(self, app_id, purge_data):
        await self._docker("remove", app_id, purge_data)
        rec = self.apps.pop(app_id)
        if purge_data:
            self.data.pop(app_id, None)
        self.save()
        # Queue-only: the record that would carry the outcome is gone with the app.
        closed = self._close_nightly(rec, rec.get("upgrade"), "superseded", "uninstalled")
        if closed:
            self._emit(closed)
        await self._gc(app_id)

    # -- leftover data -----------------------------------------------------

    def _claim(self, app_id, adopted=False):
        entry = {"claim": uuid.uuid4().hex, "claimed_at": self.clock(), "partial": None}
        if adopted:
            entry["adopted"] = True
        self.data[app_id] = entry
        return entry

    def _generation(self, app_id, volumes):
        return T.data_generation(self.data[app_id]["claim"], volumes)

    async def _owned(self, app_id=None):
        """Owned data volumes, by app id (one Docker listing)."""
        by_app = {}
        for v in await asyncio.to_thread(self.driver.data_volumes, app_id):
            by_app.setdefault(v["app_id"], []).append(v)
        return by_app

    async def leftovers(self):
        """Apps with data volumes and no record, each with its current generation.

        The first listing only finds candidates. Each app is then re-read under
        its lock, so saved state (an adoption, dropping a stale partial record)
        only ever changes against what Docker has while nothing else can act
        on that app.
        """
        candidates = await self._owned()
        out = []
        for app_id in sorted(candidates):
            lock = self.lock(app_id)
            if app_id in self.apps or lock.locked():
                continue  # installed, or being installed or cleaned up right now
            async with lock:  # free, so this doesn't wait
                if app_id in self.apps:
                    continue
                volumes = (await self._owned(app_id)).get(app_id, [])
                if not volumes:
                    continue
                dirty = False
                entry = self.data.get(app_id)
                if entry is None:
                    entry, dirty = self._claim(app_id, adopted=True), True
                generation = self._generation(app_id, volumes)
                partial = entry.get("partial")
                state = "not_installed"
                if partial:
                    if partial.get("generation") == generation:
                        state = "partly_deleted"
                    else:
                        entry["partial"], dirty = None, True
                if dirty:
                    self.save()
                out.append({"app_id": app_id, "generation": generation, "state": state,
                            "volumes": [{"name": v["name"], "role": v["role"]}
                                        for v in sorted(volumes, key=lambda v: v["role"])]})
        return out

    async def delete_data(self, app_id, generation):
        """Delete an uninstalled app's data volumes, if they are still what the caller saw.

        Returns ``{"deleted": [...]}`` or raises :class:`DataError` with the outcome.
        """
        async with self.lock(app_id):
            if app_id in self.apps:
                raise DataError(409, "installed")
            try:
                volumes = (await self._owned(app_id)).get(app_id, [])
            except DriverError as exc:
                log.warning("delete_data %s: cannot list volumes: %s", app_id, exc)
                raise DataError(502, "driver") from exc
            if not volumes:
                if self.data.pop(app_id, None) is not None:
                    self.save()
                raise DataError(404, "no_data")
            if app_id not in self.data or self._generation(app_id, volumes) != generation:
                raise DataError(409, "changed")
            volumes = sorted(volumes, key=lambda v: v["role"] != "snapshot")
            names = [v["name"] for v in volumes]
            try:
                busy = await asyncio.to_thread(self.driver.volumes_in_use, names)
            except DriverError as exc:
                log.warning("delete_data %s: cannot check mounts: %s", app_id, exc)
                raise DataError(502, "driver") from exc
            if busy:
                raise DataError(409, "in_use")
            # From the first removal on, the lock is held until Docker and the
            # saved state agree, even if the caller goes away: cancelling an
            # await on a worker thread doesn't stop the thread.
            return await _uncancellable(self._remove_data(app_id, volumes), self)

    async def _remove_data(self, app_id, volumes):
        """Remove ``names`` in order (snapshot first) and map Docker's replies to one outcome.

        Per volume, ``remove_volume`` answers ``removed``, ``not_found``,
        ``in_use``, ``driver`` (Docker refused) or ``lost`` (no answer). Only
        ``removed`` counts as ours; the first other answer stops the delete:

        * ``lost``; or a refusal after which a re-read doesn't find exactly the
          volumes we saw minus the ones we removed (one gone, replaced under the
          same name, relabelled or added); or a re-read that fails: 502
          ``unknown`` (what happened can't be attributed);
        * ``not_found``: 409 ``changed`` if nothing was removed yet (the set
          changed under us), else 502 ``unknown``;
        * ``in_use`` with nothing removed yet: 409 ``in_use``;
        * ``driver`` with nothing removed yet: 502 ``driver``;
        * ``in_use``/``driver`` after a confirmed removal: 500 ``partial``.
        """
        deleted = []
        for name in [v["name"] for v in volumes]:
            reply = await self._docker("remove_volume", name)
            if reply == "removed":
                deleted.append(name)
                continue
            log.warning("delete_data %s: %s -> %s (removed so far: %s)", app_id, name, reply, deleted)
            raise await self._failed(app_id, volumes, deleted, name, reply)
        self.data.pop(app_id, None)
        self.save()
        log.info("delete_data %s: removed %s", app_id, ", ".join(deleted))
        return {"deleted": deleted}

    async def _failed(self, app_id, volumes, deleted, failed, reply):
        names = [v["name"] for v in volumes]
        if reply == "not_found":
            return DataError(409, "changed") if not deleted else DataError(502, "unknown")
        if reply not in ("in_use", "driver"):
            return DataError(502, "unknown")
        # Docker said no. What is left must be exactly the volumes we saw (same
        # name, role, labels including the nonce, and creation time) minus the
        # ones we removed: a same-name replacement is not the volume we kept.
        try:
            left = (await self._owned(app_id)).get(app_id, [])
        except DriverError as exc:
            log.warning("delete_data %s: cannot confirm what is left: %s", app_id, exc)
            return DataError(502, "unknown")
        if {_identity(v) for v in left} != {_identity(v) for v in volumes if v["name"] not in deleted}:
            log.warning("delete_data %s: what is left is not what was there", app_id)
            return DataError(502, "unknown")
        untried = [n for n in names if n not in deleted and n != failed]
        kept = [{"name": failed, "reason_code": reply}] + [{"name": n, "reason_code": "not_tried"} for n in untried]
        if not deleted:
            return DataError(409, "in_use") if reply == "in_use" else DataError(502, "driver", kept=kept)
        after = self._generation(app_id, left)
        self.data[app_id]["partial"] = {"generation": after, "at": self.clock(), "deleted": deleted, "kept": kept}
        self.save()
        return DataError(500, "partial", deleted=deleted, kept=kept, generation=after)

    async def status(self, app_id, settled=False):
        """The app's view. ``settled`` (hub M2): read the record only once no operation holds the app
        (a rollback or update whose reply the hub lost is finished or never started), so what it says
        runs and is staged is final; :class:`StateUnknown` (503 ``app_state_unknown``) when the app stays
        busy for SETTLE_TIMEOUT. Marked ``"settled": true`` so the hub can tell an older supervisor, which
        ignores the parameter, from a settled answer."""
        if not settled:
            rec = self.get(app_id)
            return self.view(rec, await self._state_now(app_id))
        lock = self.lock(app_id)
        try:
            await asyncio.wait_for(lock.acquire(), SETTLE_TIMEOUT)
        except TimeoutError:
            raise StateUnknown(app_id, "an operation on the app is still running") from None
        try:
            view = self.view(self.get(app_id))
        finally:
            lock.release()
        state = await self._state_now(app_id)
        view.update(running=state.running, container_status=state.status, settled=True,
                    **self._evidence(state))
        return view

    async def health(self, app_id):
        rec = self.get(app_id)
        state = await self._state_now(app_id)
        try:
            healthy = state.running and await asyncio.wait_for(
                asyncio.to_thread(self.driver.health, self.plan(rec)), INSPECT_TIMEOUT)
        except TimeoutError:
            healthy = False
        return {"app_id": app_id, "running": state.running, "healthy": bool(healthy),
                "status": state.status, "exit_code": state.exit_code, "oom_killed": state.oom_killed,
                "failures": rec.get("failures", 0)}

    async def dispatch(self, app_id, image, method, path, headers, body, timeout):
        """Forward one hub → app call, only to the build the hub admitted (hub M2).

        The hub calls an app at a fixed address per slot, so a same-version
        rebuild (``poll_catalog``) puts a build whose provenance the hub hasn't
        checked yet behind the same endpoint. Here the call holds the app's
        lock, which every container change takes, from the check to the answer:
        the build is ``image`` (by digest) and its container is the one running
        throughout, or nothing is sent. A cancelled caller keeps the lock until
        the request is done. ``image`` in the reply is the build that answered.
        """
        timeout = max(1.0, min(float(timeout), DISPATCH_MAX_TIMEOUT))
        # One total budget from the hub's call: time spent waiting for the lock or asking Docker counts,
        # so a call the hub has given up on is never sent late (DockerDriver.forward checks it again
        # just before connecting and before sending).
        deadline = time.monotonic() + timeout

        def budget(what):
            left = deadline - time.monotonic()
            if left <= 0:
                raise DriverError(f"{app_id}: no answer within {timeout:g} s ({what}; nothing sent)")
            return left

        # Nothing dispatch waits on outlives the budget: not the app's lock (a container change holding it),
        # nor Docker's answer about the container (asked under the lock, so a stalled inspect would keep
        # stop, update and uninstall out). Past the deadline the lock is let go and nothing is sent; a
        # stalled inspect's thread finishes on its own and its answer is dropped.
        lock = self.lock(app_id)
        try:
            await asyncio.wait_for(lock.acquire(), budget("waiting for the app's lock"))
        except TimeoutError:
            raise DriverError(f"{app_id}: no answer within {timeout:g} s (the app is busy; nothing sent)") from None
        try:
            return await self._dispatch_locked(app_id, image, method, path, headers, body, timeout, deadline,
                                               budget)
        finally:
            lock.release()

    async def _dispatch_locked(self, app_id, image, method, path, headers, body, timeout, deadline, budget):
        """:meth:`dispatch` with the app's lock held: the checks and the call, all within ``deadline``."""
        rec = self.get(app_id)
        want = _digest(image)
        if not want or _digest(rec.get("image")) != want or rec.get("upgrade") \
                or not rec.get("installed_version") or rec.get("start_pending"):
            raise RequestError(409, "image_mismatch", f"{app_id} doesn't run the build asked for")
        try:
            # Fails fast when every inspection thread is busy (stalled Docker): never queued.
            state = await self._inspect(app_id, self.driver.state, app_id, fail_fast=True,
                                        timeout=budget("before asking Docker"))
        except TimeoutError:
            raise DriverError(f"{app_id}: Docker didn't answer within {timeout:g} s (nothing sent)") from None
        if not state.running:
            raise RequestError(409, "not_running", f"{app_id} isn't running")
        if not rec.get("image_id") or state.image_id != rec["image_id"]:
            raise RequestError(409, "image_mismatch", f"{app_id}'s container isn't the build asked for")
        if time.monotonic() >= deadline:
            raise DriverError(f"{app_id}: no answer within {timeout:g} s (nothing sent)")
        rec["last_activity"] = self.clock()
        status, content_type, data = await _uncancellable(asyncio.to_thread(
            self.driver.forward, self.plan(rec), method, path, headers, body, timeout, deadline), self)
        # The identity of the container that answered, checked above under the lock it is still held
        # by: its build and the fingerprint of the token it runs. The hub commits the answer only if
        # both are the ones it approved.
        return {"status": status, "content_type": content_type, "body": data, "image": rec["image"],
                "token_fp": state.token_fp}

    def _record_failure(self, rec, reason):
        rec["failures"] = rec.get("failures", 0) + 1
        delay = min(self.cfg.backoff_base * 2 ** (rec["failures"] - 1), self.cfg.backoff_max)
        rec["next_start"] = self.clock() + delay
        rec["error"] = reason[:2000]
        log.warning("%s failed (%s); retry in %ss", rec["app_id"], reason, delay)

    # -- background ------------------------------------------------------

    async def prepare(self):
        try:
            self.prepare_info = await self._docker("prepare")
            self.prepared, self.prepare_error = True, ""
        except (DriverError, OSError, Exception) as exc:  # noqa: BLE001 - keep the loop alive
            self.prepare_error = str(exc)
            log.error("prepare failed: %s", exc)
        return self.prepared

    async def reconcile_app(self, app_id):
        rec = self.apps.get(app_id)
        if rec is None or not rec.get("installed_version") or rec.get("upgrade"):
            return
        lock = self.lock(app_id)
        if lock.locked():
            return
        async with lock:
            now = self.clock()
            plan = self.plan(rec)
            if await self._stop_if_hub_too_old(rec, plan):
                return
            if rec["desired"] != RUNNING:
                return
            if rec.get("start_pending"):
                # A start (after an install, upgrade, rollback, wake or runtime
                # change) was cut short by a cancel or a restart: finish it.
                log.info("%s: finishing an interrupted start", app_id)
                await self._start_gated(rec, plan)
                return
            try:
                # Under the app's lock: bounded, and skipped at once while every inspection thread is
                # busy (no wait for one: the next pass tries again), so a stalled Docker never keeps
                # stop, update and uninstall of this app waiting.
                state = await self._inspect(app_id, self.driver.state, app_id, plan, fail_fast=True,
                                            timeout=INSPECT_TIMEOUT, slot_wait=0)
            except (StateUnknown, TimeoutError):
                log.info("%s: Docker didn't answer; reconciled on a later pass", app_id)
                return
            down = [n for n in plan.companions if not state.companions.get(n)]
            if state.running and down and not rec.get("next_start"):
                # A dead companion (e.g. go2rtc OOM) leaves the app up but
                # useless; restart the set with the usual backoff.
                rec["last_exit"] = {"code": None, "oom_killed": False, "companions": down, "at": now}
                self._record_failure(rec, f"{app_id} companion {', '.join(down)} is not running")
                self.save()
                return
            if state.running and not down:
                if (state.stale_companions or state.outdated) and now >= rec.get("next_start", 0):
                    # prepare() re-pulled a companion tag (e.g. a bdh-aec fix), or
                    # the containers were made from an older spec (e.g. a supervisor
                    # update changed a template): recreate the set to pick it up.
                    if state.stale_companions:
                        log.info("%s: newer %s image; restarting", app_id, ", ".join(state.stale_companions))
                    if state.outdated:
                        log.info("%s: %s spec changed; restarting", app_id, ", ".join(state.outdated))
                    await self._start_gated(rec, plan)
                    return
                if rec.get("failures") and now - rec.get("last_start", 0) > self.cfg.stable_after:
                    rec["failures"], rec["error"] = 0, ""
                    self.save()
                if (plan.lifecycle == "on_demand" and not self.held(rec, now)
                        and now - rec.get("last_activity", 0) > self.cfg.idle_timeout):
                    log.info("%s idle; stopping", app_id)
                    rec["desired"] = IDLE
                    self.save()
                    await self._docker("stop", app_id)
                return
            if not rec.get("next_start"):
                reason = "out of memory" if state.oom_killed else f"exited with {state.exit_code}"
                rec["last_exit"] = {"code": state.exit_code, "oom_killed": state.oom_killed, "at": now}
                self._record_failure(rec, f"{app_id} {reason}" if state.exists else f"{app_id} is missing")
                self.save()
                return
            if now < rec["next_start"]:
                return
            await self._start_gated(rec, plan)

    def _running_min_hub(self, rec, state):
        """The min_hub of the image the app container actually runs: the
        installed one, an upgrade's or the previous one, matched by the
        container's own image reference; the highest of them when it can't
        be matched (a container from none of them)."""
        known = {}
        for src in (rec, rec.get("upgrade") or {}, rec.get("previous") or {}):
            if src.get("image"):
                known.setdefault(src["image"], need_of(src))
        ref = state.image_ref
        if ref and ref in known:
            return known[ref]
        if not state.running and rec.get("image") in known:
            return known[rec["image"]]  # only companions run: they belong to the installed version
        return max(known.values(), default=need_of(rec))

    async def fence_hub_level(self):
        """Every health pass, for every app, whatever its lock or upgrade:
        stop the containers of an app whose running image needs a newer hub
        than the one that answers now. The hub is asked once per pass, and
        only when something that needs a level runs. Nothing is stopped
        without a definite answer. Starting again is left to the usual
        paths, which ask the level before every start."""
        level = None
        for app_id, rec in list(self.apps.items()):
            if not rec.get("installed_version"):
                continue
            if not any(need_of(src) > 0
                       for src in (rec, rec.get("upgrade") or {}, rec.get("previous") or {})):
                continue  # no build of it needs a hub level: never inspected or stopped here
            try:
                # The bounded inspection pool, failing fast: a stalled Docker never piles up threads
                # here (the next pass asks again).
                state = await self._inspect(app_id, self.driver.state, app_id, fail_fast=True,
                                            timeout=INSPECT_TIMEOUT, slot_wait=0)
            except (StateUnknown, TimeoutError) as exc:
                log.info("hub level fence: %s state unknown: %s", app_id, exc or "timeout")
                continue
            except Exception as exc:  # noqa: BLE001 - one app must not stop the pass
                log.warning("hub level fence: %s state unknown: %s", app_id, exc)
                continue
            if not (state.running or any((state.companions or {}).values())):
                continue
            need = self._running_min_hub(rec, state)
            if need <= 0:
                continue
            if level is None:
                level = await asyncio.to_thread(self.hub_probe.get, True)
            lvl, definite = level
            if not definite or need <= lvl:
                continue
            log.warning("%s needs hub level %s, the hub is at %s; stopping (lock-free)", app_id, need, lvl)
            await self._docker("stop", app_id)
            if self.apps.get(app_id) is rec:
                rec["start_pending"] = False
                self._record_failure(rec, f"{app_id} {rec.get('installed_version')} needs a newer hub")
                self.save()

    async def _stop_if_hub_too_old(self, rec, plan):
        """Before any lifecycle recovery (a pending start, a dead companion,
        a backoff restart, whatever is desired): a version that needs a newer
        hub than the one that runs now (a hub downgraded under it: its older
        broker would give it broader access) is stopped if any of its
        containers (the app or a companion) runs. Only on a definite answer:
        a hub restarting (no answer) doesn't stop anything. ``_start`` asks
        again before it starts anything, so it comes back (with backoff) once
        the hub is new enough. Returns True when it stopped it."""
        need = need_of(rec)
        if need <= 0:
            return False
        try:
            # Under the app's lock: bounded and fail-fast, like the reconcile pass's own inspection.
            state = await self._inspect(rec["app_id"], self.driver.state, rec["app_id"], fail_fast=True,
                                        timeout=INSPECT_TIMEOUT, slot_wait=0)
        except (StateUnknown, TimeoutError):
            return False  # can't tell: nothing stopped on a guess (the next pass asks again)
        if not (state.running or any((state.companions or {}).values())):
            return False
        lvl, definite = await asyncio.to_thread(self.hub_probe.get)
        if not definite or need <= lvl:
            return False
        app_id = rec["app_id"]
        log.warning("%s needs hub level %s, the hub is at %s; stopping", app_id, need, lvl)
        await self._docker("stop", app_id)
        rec["start_pending"] = False
        self._record_failure(rec, f"{app_id} {rec.get('installed_version')} needs a newer hub")
        self.save()
        return True

    async def resume(self):
        """Finish upgrades a restart interrupted (Watchtower may restart us mid-way)."""
        for app_id, rec in list(self.apps.items()):
            if rec.get("upgrade") or rec.get("status") == INSTALLING:
                log.info("resuming sync of %s", app_id)
                self._spawn(self._sync(app_id))
        self.resumed = True
        self._spawn(self._sweep_quietly())

    async def _sweep_quietly(self):
        try:
            await self.sweep_stale()
        except Exception:  # noqa: BLE001 - a sweep never takes the supervisor down
            log.exception("sweeping stale containers failed")

    async def poll_catalog(self, apply=True, trigger=None):
        """Record which apps have a new build of their installed version, then
        (``apply``) rebuild the ones whose maintenance window is open.

        Detection never pulls; it's what ``/catalog/refresh`` runs. The apply
        pass admits one app at a time, rechecking everything under its lock.
        Polls in an open window are recorded in the rebuild history (#81);
        ``trigger`` (startup, refresh, scheduled) only labels them there.
        """
        trigger = trigger or ("scheduled" if apply else "refresh")
        polled_at = self.clock()
        opened = self._open_windows(polled_at)
        try:
            data = await asyncio.to_thread(self.catalog.load, True)
        except (CatalogError, OSError) as exc:
            # Leave what the last poll found (stale, not cleared).
            log.warning("catalog poll: catalog unavailable: %s", exc)
            self.last_poll = self.clock()
            self._emit_polls(opened, polled_at, trigger, "fetch_failed")
            return {"rebuild_available": self._available(), "error": str(exc)}
        fetched_at = self.clock()
        widened = {}
        level = await asyncio.to_thread(self._live_level)
        available = self._detect(data, widened, level)
        self.last_poll = self.clock()
        self._emit_detected(opened, widened)
        # Per window: what this poll found there, then what the pass actually did there.
        outcomes = {w["key"]: "no_changes" for w in opened.values()}
        for app_id, win in opened.items():
            if (self.apps.get(app_id) or {}).get("rebuild_available"):
                outcomes[win["key"]] = "detected"
        if apply and available:
            await self._apply_pass(data, fetched_at, opened, outcomes)
        self._emit_polls(opened, polled_at, trigger, outcomes)
        return {"rebuild_available": self._available()}

    def _emit_polls(self, opened, at, trigger, outcome):
        """One poll record per open window; ``outcome`` is one for all, or a dict by window key."""
        for key, win in {w["key"]: w for w in opened.values()}.items():
            this = outcome.get(key, "no_changes") if isinstance(outcome, dict) else outcome
            self._emit({"t": "poll", "win": win, "at": at, "trigger": trigger, "outcome": this})

    def _emit_detected(self, opened, widened):
        """What this poll's fresh catalog read found for the apps in their window."""
        now = self.clock()
        for app_id, win in sorted(opened.items()):
            rec = self.apps.get(app_id)
            if rec is None:
                continue
            base = {"win": win, "app": app_id, "version": rec.get("installed_version"),
                    "from": rec.get("image"), "at": now}
            if rec.get("rebuild_available"):
                self._emit({**base, "t": "detected", "to": rec.get("catalog_image")})
            elif rec.get("rebuild_blocked") == "unknown":
                self._emit({**base, "t": "skip", "code": "catalog_entry", "to": None})
            elif rec.get("rebuild_blocked"):
                # Never in _available(), so the apply pass never sees it.
                self._emit({**base, "t": "skip", "code": "blocked_permissions",
                            "to": rec.get("catalog_image"), "widened": widened.get(app_id) or []})

    def _available(self):
        return sorted(a for a, rec in self.apps.items() if rec.get("rebuild_available"))

    def _live_level(self):
        """The hub's level now (a fresh probe; no answer counts as 0)."""
        return self.hub_probe.get(True)[0]

    async def _refuse_newer(self, need, app_id, version):
        """Raise CatalogError when the requirement ``need`` (:func:`need_of`) is above the hub that runs now."""
        if need > 0 and need > await asyncio.to_thread(self._live_level):
            raise NeedsNewerHub(f"{app_id} {version} needs a newer hub")

    def _detect(self, data, widened=None, level=0):
        now = self.clock()
        for app_id, rec in sorted(self.apps.items()):
            if not rec.get("installed_version") or not rec.get("image"):
                continue
            try:
                chk = self.catalog.check(data, app_id, rec["installed_version"], self.cfg.hub_api,
                                         rec.get("manifest") or {}, hub_level=level)
            except CatalogError as exc:
                log.info("catalog poll: %s %s: %s", app_id, rec["installed_version"], exc)
                rec.update({"rebuild_available": None, "rebuild_blocked": "unknown", "catalog_image": ""})
            else:
                if widened is not None and chk["blocked"]:
                    widened[app_id] = list(chk.get("widened") or [])
                image = chk["ref"].image
                differs = not same_image(rec["image"], image, self.cfg.accepted_prefixes)
                rec.update({"rebuild_available": differs and not chk["blocked"],
                            "rebuild_blocked": chk["blocked"] if differs else "", "catalog_image": image})
            rec["last_catalog_poll"] = now
        self.save()
        available = self._available()
        log.info("catalog poll: %s", f"new builds available: {', '.join(available)}" if available
                 else "nothing new")
        return available

    def window_label(self):
        start, hours = self.cfg.rebuild_window_start, self.cfg.rebuild_window_hours
        return f"{start:02d}:00-{(start + hours) % 24:02d}:00"

    def in_window(self, rec, now):
        """True/False: is ``now`` inside the app's maintenance window; None: no usable time zone."""
        tz = zone(rec.get("time_zone") or "")
        if tz is None:
            return None
        hour = datetime.fromtimestamp(now, tz).hour
        return (hour - self.cfg.rebuild_window_start) % 24 < self.cfg.rebuild_window_hours

    def _gate(self, rec, now):
        """Why ``rec`` can't be rebuilt by the nightly pass now (cheap checks), or ''."""
        if rec is None:
            return "uninstalled"
        window = self.in_window(rec, now)
        if window is None:
            return f"no usable time zone ({rec.get('time_zone')!r})"
        if not window:
            return "outside its window"
        if rec.get("auto_update") is False:
            return "auto-update is off"
        if hub_driven(rec):
            # Its token is paired with its build: the hub mints one for the new build before asking
            # for it (an admin's Update or the hub's nightly pass). Detection still reports it.
            return "the hub drives its builds"
        if rec.get("pinned"):
            return "held after a rollback"
        if rec.get("upgrade") or rec.get("status") == INSTALLING:
            return "an install is in progress"
        if not rec.get("installed_version") or not rec.get("image"):
            return "not installed"
        if rec.get("version") != rec.get("installed_version"):
            return "the hub wants another version"
        return ""

    def _admit(self, rec, data, now, level=0):
        """``(reason, ref, chk)``: why the nightly pass skips ``rec``, or the build
        to stage; ``chk`` is the catalog check the decision used (None if the
        gate refused before reading the catalog). ``level``: the hub's level, read live."""
        reason = self._gate(rec, now)
        if reason:
            return reason, None, None
        try:
            chk = self.catalog.check(data, rec["app_id"], rec["installed_version"], self.cfg.hub_api,
                                     rec.get("manifest") or {}, hub_level=level)
        except CatalogError as exc:
            return f"catalog: {exc}", None, None
        ref = chk["ref"]
        if chk["blocked"]:
            return f"the new build asks for more ({', '.join(chk['widened'])})", None, chk
        if chk["newer"]:
            return "a newer version is available", None, chk
        if same_image(rec["image"], ref.image, self.cfg.accepted_prefixes):
            return "already current", None, chk
        failed = (rec.get("rebuild_failed") or {}).get("image")
        if failed and same_image(failed, ref.image, self.cfg.accepted_prefixes):
            return "this build failed before", None, chk
        return "", ref, chk

    async def _fresh(self, data, fetched_at, app_id):
        """``(data, fetched_at)`` no older than CATALOG_FRESH_S, or None if the
        re-read failed (the pass stops: stale data never admits a build)."""
        if self.clock() - fetched_at <= CATALOG_FRESH_S:
            return data, fetched_at
        try:
            data = await asyncio.to_thread(self.catalog.load, True)
        except (CatalogError, OSError) as exc:
            left = [a for a in self._available() if a >= app_id]
            log.warning("rebuilds stopped: catalog unavailable (%s); %d apps left for the next window",
                        exc, len(left))
            return None
        return data, self.clock()

    async def _apply_pass(self, data, fetched_at, opened=None, outcomes=None):
        """Rebuild what's admitted, one app at a time. Returns "stopped" if a
        catalog re-read failed part-way (the rest wait for the next poll).

        ``outcomes`` (window key -> poll outcome, for the rebuild history) is
        raised to "applied" for a window where a rebuild was actually started
        and to "stopped" for one whose apps a failed re-read left undone.
        Recording only: admission is the same with or without it.
        """
        opened = opened or {}
        outcomes = {} if outcomes is None else outcomes
        apps = self._available()

        def where(app_id):
            # The window the app is in now, else the one this pass started in.
            rec = self.apps.get(app_id)
            return (self._window_now(rec, self.clock()) if rec else None) or opened.get(app_id)

        def stop(app_id):
            for left in (a for a in apps if a >= app_id):
                win = where(left)
                self._emit_skip(left, win, "catalog unavailable", deferred=True)
                if win and win["key"] in outcomes:
                    outcomes[win["key"]] = "stopped"
            return "stopped"

        for app_id in apps:
            reason = self._gate(self.apps.get(app_id), self.clock())
            if reason:
                log.info("rebuild %s skipped: %s", app_id, reason)
                self._emit_skip(app_id, where(app_id), reason)
                continue
            fresh = await self._fresh(data, fetched_at, app_id)
            if fresh is None:
                return stop(app_id)
            data, fetched_at = fresh
            restart = False
            async with self.lock(app_id):
                # The lock wait may have aged the catalog read: re-read it here,
                # under the lock, so what's admitted is what the catalog says now.
                fresh = await self._fresh(data, fetched_at, app_id)
                if fresh is None:
                    return stop(app_id)
                data, fetched_at = fresh
                rec = self.apps.get(app_id)
                # Everything again, now: the fetch or the lock wait may have
                # taken us past the window, and a PUT, rollback or hub
                # downgrade may have landed (so the level is asked again too).
                level = await asyncio.to_thread(self._live_level)
                now = self.clock()
                reason, ref, chk = self._admit(rec, data, now, level)
                if reason:
                    log.info("rebuild %s skipped: %s", app_id, reason)
                    self._emit_skip(app_id, where(app_id), reason, chk)
                    continue
                log.info("rebuild %s %s: %s -> %s (nightly)", app_id, ref.version, rec["image"], ref.image)
                win = self._window_now(rec, now)
                nightly = {"op": H.new_op(), "window": win, "version": ref.version, "from": rec["image"],
                           "to": ref.image, "started": now}
                self._stage(rec, ref, nightly=nightly)
                self._emit({"t": "started", "win": win, "app": app_id, "op": nightly["op"],
                            "version": ref.version, "from": nightly["from"], "to": ref.image,
                            "started": now, "at": now})
                if win and win["key"] in outcomes and outcomes[win["key"]] != "stopped":
                    outcomes[win["key"]] = "applied"
                restart = await _uncancellable(self._upgrade(rec, ref), self)
            if self.closing:
                return None  # start_pending is durable: the next boot starts it
            if restart:
                await self._restart_quietly(app_id)
        return None

    async def _poll(self, apply, trigger=None):
        try:
            await self.poll_catalog(apply=apply, trigger=trigger)
        except Exception:  # noqa: BLE001 - the next interval retries
            log.exception("catalog poll failed")

    async def gateway_info(self):
        return await asyncio.to_thread(self.driver.gateway_info)

    async def rotate_gateway_token(self):
        return await self._docker("rotate_gateway_token")

    async def retry_gateway(self):
        health = await self._docker("retry_gateway")
        if health:
            self.prepare_info = {**self.prepare_info, "gateway": health}
        return health

    async def tick(self, now):
        """One reconcile pass; ``now`` is a monotonic timestamp."""
        if not self.prepared or now - self._last_prepare > self.cfg.firewall_interval:
            if await self.prepare():
                self._last_prepare = self._refreshed_at = now
        elif self.prepared and now - self._refreshed_at > self.cfg.companion_refresh_interval:
            # Pick up a new companion image (e.g. a bdh-aec fix) well before the next prepare().
            self._refreshed_at = now
            try:
                await self._docker("refresh_companions")
            except Exception as exc:  # noqa: BLE001 - keep the loop alive
                log.warning("companion refresh failed: %s", exc)
        if self.prepared:
            # Retries a failed gateway pull/replace on its own backoff, not the hourly prepare().
            try:
                health = await self._docker("gateway_tick")
            except Exception as exc:  # noqa: BLE001 - keep the loop alive
                log.warning("gateway check failed: %s", exc)
            else:
                if health:
                    self.prepare_info = {**self.prepare_info, "gateway": health}
        if self.prepared and not self.resumed:
            await self.resume()
        # Poll on the first prepared pass, not one interval later: Watchtower restarts
        # us on every supervisor release, which would otherwise postpone it indefinitely.
        # That first poll only detects (a restart at 03:10 mustn't start rebuilding
        # before the hub has had a chance to send settings). The poll runs in the
        # background: a pass of rebuilds takes minutes and mustn't hold up the loop.
        if self.prepared and (self._poll_task is None or self._poll_task.done()) and (
                self._polled_at is None or now - self._polled_at > self.cfg.catalog_poll_interval):
            first = self._polled_at is None
            self._polled_at = now
            self._poll_task = self._spawn(self._poll(apply=not first, trigger="startup" if first else "scheduled"))
        if self.prepared:
            await self.run_wakes()
        # First, and without the app lock or waiting for an upgrade: a hub
        # downgraded under a running scoped app (a stalled pull holds the
        # lock for as long as it takes).
        await self.fence_hub_level()
        for app_id in list(self.apps):
            await self.reconcile_app(app_id)

    async def shutdown(self):
        """Wait for every Docker operation in flight, then return.

        Called from the app's lifespan before the event loop cancels every
        task, which would otherwise cut a unit short and free its lock while
        Docker is still working. Background syncs are cancelled (their units
        still finish; durable state resumes the rest on the next start) and no
        new unit starts. Compose's stop timeout and SIGKILL stay the hard limit.
        """
        self.closing = True
        for task in list(self.tasks):
            task.cancel()
        while self.inflight:
            await asyncio.wait(set(self.inflight))
        if self.tasks:
            await asyncio.wait(set(self.tasks))
        # Stalled inspections are let go (their threads end on their own); nothing waits for them.
        self._inspect_pool.shutdown(wait=False, cancel_futures=True)
        # Bounded, and the writer is a daemon thread: a stalled history
        # write is abandoned, never waited for at exit (#81).
        self.history.close(HISTORY_CLOSE_S)

    async def run_forever(self):
        while True:
            try:
                await self.tick(time.monotonic())
            except Exception:  # noqa: BLE001 - the loop must survive anything
                log.exception("reconcile failed")
            await asyncio.sleep(self.cfg.reconcile_interval)
