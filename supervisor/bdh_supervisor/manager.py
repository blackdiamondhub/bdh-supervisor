"""App state and lifecycle: installs/upgrades, rollback, starts, idle stops, crash backoff."""
import asyncio
import contextvars
import functools
import importlib.resources
import json
import logging
import os
import re
import time
import uuid
import zoneinfo
from datetime import datetime
from pathlib import Path

from . import templates as T
from .attest import AttestationError, NoVerification
from .catalog import CatalogError, asks_unlimited_ha, min_hub, same_image
from .driver import DriverError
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
)
REBUILD_DEFAULTS = {"auto_update": True, "pinned": False, "rebuild_available": None, "catalog_image": "",
                    "rebuild_blocked": "", "rebuild_target": None, "rebuild_failed": None,
                    "last_catalog_poll": None}
# A catalog read is reused across a nightly pass while it's at most this old.
CATALOG_FRESH_S = 60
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
    pass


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
                                   "remove_volume"})
# Driver calls that change shared state (firewall, networks, gateway, companion
# images). No per-app lock, but they go through ``_docker`` too so shutdown
# waits for them. tests/test_locks.py enforces both lists.
SHARED_DRIVER_CALLS = frozenset({"prepare", "refresh_companions"})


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
        return apps, claims

    def save(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            json.dump({"apps": self.apps, "data": self.data}, fh, indent=1, sort_keys=True)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self.path)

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
        out["rollback_available"] = bool((rec.get("previous") or {}).get("snapshot"))
        out["upgrade_stage"] = (rec.get("upgrade") or {}).get("stage")
        # Which token the containers run, without the token: the hub's swap
        # fence matches it to a generation.
        out["token_id"] = T.token_id(rec.get("token"))
        if state is not None:
            # One inspection: whether it runs, the image it was created from
            # and the token it was handed (a fingerprint). The hub binds HA
            # writes to these, not to what this record says should run.
            out["running"] = state.running
            out["container_status"] = state.status
            out["container_image"] = state.image_ref if state.exists else ""
            out["container_token_id"] = state.token_id if state.exists else None
        return out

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
        """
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
            self.save()
        self._spawn(self._sync(app_id, restart=changed_runtime))
        return self.view(rec)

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
            changed = self._apply_settings(rec, req)
            if rec["status"] == FAILED and not rec.get("upgrade"):
                # The hub's recovery after a failed update: the old image is still
                # there (and running if it was), so point back at it. The desired
                # version stays as it is, but nothing installs it: remember that
                # it failed, so an explicit rebuild of the live version may go ahead.
                if rec.get("version") != rec.get("installed_version"):
                    rec["failed_version"] = rec.get("version")
                rec["status"], rec["error"] = INSTALLED, ""
            restart = changed and rec.get("desired") == RUNNING and not rec.get("upgrade")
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
            if req.get("expect_image") and not same_image(req["expect_image"], ref.image,
                                                         self.cfg.accepted_prefixes):
                # The hub approved another build than the catalog names now: never
                # install one it didn't check (it asks the admin to reload). Checked
                # before the approval result, which is about that other build.
                raise RequestError(409, "digest_changed",
                                   f"{app_id} {ref.version}: the catalog now has {ref.image}, "
                                   f"not {req['expect_image']}")
            if chk["blocked"]:
                raise RequestError(409, "needs_approval",
                                   f"{app_id}'s new build asks for more: {', '.join(chk['widened'])}")
            if same_image(rec["image"], ref.image, self.cfg.accepted_prefixes):
                raise RequestError(409, "current", f"{app_id} already runs the catalog's build")
            changed_runtime = self._apply_settings(rec, req)
            rec["version"] = req["version"]
            self._stage(rec, ref)
            log.info("rebuild %s %s: %s -> %s (admin)", app_id, ref.version, rec["image"], ref.image)
        self._spawn(self._sync(app_id, restart=changed_runtime))
        return self.view(rec)

    def _stage(self, rec, ref):
        """Admit a same-version rebuild: persist its exact target, so a restart resumes it."""
        now = self.clock()
        rec.update({
            "pinned": False, "rebuild_failed": None, "status": INSTALLING, "error": "",
            "rebuild_target": {"image": ref.image, "base": ref.base, "build": ref.build, "at": now},
            "upgrade": {"version": ref.version, "image": ref.image, "base": ref.base, "build": ref.build,
                        "stage": "pending", "rebuild": True, "admitted_at": now},
        })
        self.save()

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
                    ref = ImageRef(up["version"], up["image"], up["base"], up.get("build", ""))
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
                        rec.update({"upgrade": None, "rebuild_target": None, "status": INSTALLED, "error": ""})
                        self.save()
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
        if not up or up.get("image") != ref.image:
            up = {"version": ref.version, "image": ref.image, "base": ref.base, "build": ref.build,
                  "stage": "pending"}
            rec["upgrade"] = up
        rec["status"], rec["error"] = INSTALLING, ""
        self.save()
        stopped = False
        try:
            if up["stage"] in ("pulled", "snapshot"):
                # Resumed after a restart: the pulled image's own min_hub is
                # checked again against the hub that runs now (it may have
                # been downgraded meanwhile).
                await self._refuse_newer(up.get("manifest"), app_id, ref.version)
            if up["stage"] == "pending":
                await asyncio.to_thread(self.verifier.verify, ref)
                up["stage"] = "verified"
                self.save()
            if up["stage"] == "verified":
                result = await self._docker("pull", app_id, ref)
                # The image itself says so (a staged build, or an entry that left it out).
                await self._refuse_newer(result["manifest"], app_id, ref.version)
                up.update(manifest=result["manifest"], image_id=result["image_id"], stage="pulled")
                self.save()
            if up["stage"] == "pulled":
                if rec.get("image"):
                    await self._docker("stop", app_id)
                    stopped = True
                    await self._docker("snapshot", app_id, rec["image"])
                up["stage"] = "snapshot"
                self.save()
        except (AttestationError, CatalogError, DriverError, OSError) as exc:
            log.error("install %s %s failed: %s", app_id, ref.version, exc)
            rec["upgrade"] = None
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
            self._fail(rec, str(exc))
            return restart
        previous = None
        if rec.get("image"):
            previous = {"version": rec.get("installed_version"), "image": rec["image"],
                        "image_id": rec.get("image_id", ""), "base": rec.get("base", ""),
                        "build": rec.get("build", ""), "manifest": rec.get("manifest") or {},
                        "snapshot": True}
        rec.update({
            "previous": previous or rec.get("previous"), "installed_version": ref.version,
            "image": ref.image, "image_id": up.get("image_id", ""), "base": ref.base, "build": ref.build,
            "manifest": up.get("manifest") or {}, "upgrade": None, "status": INSTALLED, "error": "",
            "failures": 0, "next_start": 0,
            "rebuild_failed": None, "rebuild_target": None, "rebuild_available": False,
            "rebuild_blocked": "", "catalog_image": ref.image, "failed_version": None,
        })
        restart = rec.get("desired") == RUNNING or rec["manifest"].get("lifecycle") == "always"
        if restart:
            self._want_start(rec, save=False)
        self.save()
        log.info("installed %s %s (%s)", app_id, ref.version, ref.image)
        await self._gc(app_id)
        return restart

    def _fail(self, rec, reason):
        if self.apps.get(rec["app_id"]) is rec:
            rec["status"], rec["error"] = FAILED, reason[:2000]
            self.save()

    async def rollback(self, app_id):
        """Go back to the previous image and the data snapshot taken before the upgrade."""
        async with self.lock(app_id):
            rec = self.get(app_id)
            prev = rec.get("previous")
            if rec.get("upgrade"):
                raise ConflictError(f"{app_id} is being upgraded")
            if not prev or not prev.get("snapshot"):
                raise ConflictError(f"{app_id} has no previous version with a data snapshot")
            try:
                await self._refuse_newer(prev.get("manifest"), app_id, prev.get("version"))
            except CatalogError as exc:
                raise ConflictError(str(exc)) from exc
            if asks_unlimited_ha(prev.get("manifest")):
                # Asked live, before anything is stopped or restored: a hub
                # whose HA limits are on (or that can't answer) never gets an
                # unlimited version back this way.
                legacy = await asyncio.to_thread(self.hub_probe.legacy_ha)
                if legacy is not True:
                    why = ("the hub isn't answering" if legacy is None
                           else "the hub no longer lets it control Home Assistant without limits")
                    raise ConflictError(f"{app_id} {prev.get('version')} can't be restored: it asks for "
                                        f"unlimited Home Assistant access and {why}")
            # The restore and the record that says so finish together.
            restart = await _uncancellable(self._roll_back(rec, prev), self)
        if restart:
            await self._restart_quietly(app_id)
        return self.view(rec)

    async def _roll_back(self, rec, prev):
        app_id = rec["app_id"]
        await self._docker("stop", app_id)
        await self._docker("restore", app_id, prev["image"])
        current = {"version": rec.get("installed_version"), "image": rec.get("image", ""),
                   "image_id": rec.get("image_id", ""), "base": rec.get("base", ""),
                   "build": rec.get("build", ""), "manifest": rec.get("manifest") or {},
                   "snapshot": False}
        rec.update({
            "version": prev["version"], "installed_version": prev["version"], "image": prev["image"],
            "image_id": prev.get("image_id", ""), "base": prev.get("base", ""),
            "build": prev.get("build", ""), "manifest": prev.get("manifest") or {},
            "previous": current, "status": INSTALLED, "error": "", "failures": 0, "next_start": 0,
            # Until the hub PUTs again, catalog polls must not re-upgrade it.
            "pinned": True, "rebuild_failed": None, "rebuild_target": None,
        })
        restart = rec.get("desired") == RUNNING or rec["manifest"].get("lifecycle") == "always"
        if restart:
            self._want_start(rec, save=False)
        self.save()
        log.warning("rolled %s back to %s", app_id, prev["version"])
        return restart

    def _want_start(self, rec, save=True):
        """Record, durably, that the app must be (re)started.

        `start()` and the reconcile loop clear it once they've tried, so a
        restart that a cancel or a supervisor restart cut off still happens.
        """
        rec["desired"], rec["start_pending"] = RUNNING, True
        if save:
            self.save()

    async def _start(self, rec, plan):
        """Start (or recreate) the app's containers; the outcome is saved with it.

        The intent is saved first, so a supervisor killed mid-start finishes it
        on the next reconcile. Returns the error text, or `None`.
        """
        now = self.clock()
        need = min_hub(rec.get("manifest"))
        if need > 0 and need > (await asyncio.to_thread(self.hub_probe.get, True))[0]:
            # A cached image the hub that runs now can't police (asked live,
            # before every start; no answer counts as 0): never start it.
            msg = f"{rec['app_id']} {rec.get('installed_version')} needs a newer hub"
            rec["start_pending"] = False
            self._record_failure(rec, msg)  # with backoff: the reconcile loop retries it
            self.save()
            return msg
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
        self.save()
        return None

    async def _restart_quietly(self, app_id):
        try:
            await self.start(app_id, wait=False)
        except (ConflictError, DriverError, NotFoundError) as exc:
            log.warning("start %s failed: %s", app_id, exc)

    # -- lifecycle -------------------------------------------------------

    async def start(self, app_id, wait=True):
        async with self.lock(app_id):
            rec = self.get(app_id)
            if not rec.get("installed_version") or not rec.get("image"):
                raise ConflictError(f"{app_id} is not installed ({rec['status']})")
            if rec.get("upgrade"):
                raise ConflictError(f"{app_id} is being upgraded")
            rec["last_activity"] = self.clock()
            plan = self.plan(rec)
            # The start and the state that records it finish together.
            error = await _uncancellable(self._start(rec, plan), self)
            if error is not None:
                raise DriverError(error)
        healthy = await self.wait_healthy(plan) if wait else None
        return {**self.view(rec), "healthy": healthy}

    async def wait_healthy(self, plan, timeout=None):
        deadline = time.monotonic() + (timeout or self.cfg.start_timeout)
        while time.monotonic() < deadline:
            if await asyncio.to_thread(self.driver.health, plan):
                return True
            state = await asyncio.to_thread(self.driver.state, plan.app_id)
            if not state.running:
                return False
            await asyncio.sleep(0.5)
        return False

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
        state = await asyncio.to_thread(self.driver.state, app_id)
        return {"app_id": app_id, "running": state.running, "desired": rec["desired"]}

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
        del self.apps[app_id]
        if purge_data:
            self.data.pop(app_id, None)
        self.save()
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

    async def status(self, app_id):
        rec = self.get(app_id)
        state = await asyncio.to_thread(self.driver.state, app_id)
        return self.view(rec, state)

    async def health(self, app_id):
        rec = self.get(app_id)
        state = await asyncio.to_thread(self.driver.state, app_id)
        healthy = state.running and await asyncio.to_thread(self.driver.health, self.plan(rec))
        return {"app_id": app_id, "running": state.running, "healthy": bool(healthy),
                "status": state.status, "exit_code": state.exit_code, "oom_killed": state.oom_killed,
                "failures": rec.get("failures", 0)}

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
                await _uncancellable(self._start(rec, plan), self)
                return
            state = await asyncio.to_thread(self.driver.state, app_id, plan)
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
                    await _uncancellable(self._start(rec, plan), self)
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
            await _uncancellable(self._start(rec, plan), self)

    def _running_min_hub(self, rec, state):
        """The min_hub of the image the app container actually runs: the
        installed one, an upgrade's or the previous one, matched by the
        container's own image reference; the highest of them when it can't
        be matched (a container from none of them)."""
        known = {}
        for src in (rec, rec.get("upgrade") or {}, rec.get("previous") or {}):
            if src.get("image"):
                known.setdefault(src["image"], min_hub(src.get("manifest")))
        ref = state.image_ref
        if ref and ref in known:
            return known[ref]
        if not state.running and rec.get("image") in known:
            return known[rec["image"]]  # only companions run: they belong to the installed version
        return max(known.values(), default=min_hub(rec.get("manifest")))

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
            try:
                state = await asyncio.to_thread(self.driver.state, app_id)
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
        need = min_hub(rec.get("manifest"))
        if need <= 0:
            return False
        state = await asyncio.to_thread(self.driver.state, rec["app_id"], plan)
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

    async def poll_catalog(self, apply=True):
        """Record which apps have a new build of their installed version, then
        (``apply``) rebuild the ones whose maintenance window is open.

        Detection never pulls; it's what ``/catalog/refresh`` runs. The apply
        pass admits one app at a time, rechecking everything under its lock.
        """
        try:
            data = await asyncio.to_thread(self.catalog.load, True)
        except (CatalogError, OSError) as exc:
            # Leave what the last poll found (stale, not cleared).
            log.warning("catalog poll: catalog unavailable: %s", exc)
            self.last_poll = self.clock()
            return {"rebuild_available": self._available(), "error": str(exc)}
        fetched_at = self.clock()
        level = await asyncio.to_thread(self._live_level)
        available = self._detect(data, level)
        self.last_poll = self.clock()
        if apply and available:
            await self._apply_pass(data, fetched_at)
        return {"rebuild_available": self._available()}

    def _available(self):
        return sorted(a for a, rec in self.apps.items() if rec.get("rebuild_available"))

    def _live_level(self):
        """The hub's level now (a fresh probe; no answer counts as 0)."""
        return self.hub_probe.get(True)[0]

    async def _refuse_newer(self, manifest, app_id, version):
        """Raise CatalogError when ``manifest`` needs a newer hub than runs now."""
        need = min_hub(manifest)
        if need > 0 and need > await asyncio.to_thread(self._live_level):
            raise CatalogError(f"{app_id} {version} needs a newer hub")

    def _detect(self, data, level=0):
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
        """``(reason, ref)``: why the nightly pass skips ``rec``, or the build to stage."""
        reason = self._gate(rec, now)
        if reason:
            return reason, None
        try:
            chk = self.catalog.check(data, rec["app_id"], rec["installed_version"], self.cfg.hub_api,
                                     rec.get("manifest") or {}, hub_level=level)
        except CatalogError as exc:
            return f"catalog: {exc}", None
        ref = chk["ref"]
        if chk["blocked"]:
            return f"the new build asks for more ({', '.join(chk['widened'])})", None
        if chk["newer"]:
            return "a newer version is available", None
        if same_image(rec["image"], ref.image, self.cfg.accepted_prefixes):
            return "already current", None
        failed = (rec.get("rebuild_failed") or {}).get("image")
        if failed and same_image(failed, ref.image, self.cfg.accepted_prefixes):
            return "this build failed before", None
        return "", ref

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

    async def _apply_pass(self, data, fetched_at):
        for app_id in self._available():
            reason = self._gate(self.apps.get(app_id), self.clock())
            if reason:
                log.info("rebuild %s skipped: %s", app_id, reason)
                continue
            fresh = await self._fresh(data, fetched_at, app_id)
            if fresh is None:
                return
            data, fetched_at = fresh
            restart = False
            async with self.lock(app_id):
                # The lock wait may have aged the catalog read: re-read it here,
                # under the lock, so what's admitted is what the catalog says now.
                fresh = await self._fresh(data, fetched_at, app_id)
                if fresh is None:
                    return
                data, fetched_at = fresh
                rec = self.apps.get(app_id)
                # Everything again, now: the fetch or the lock wait may have
                # taken us past the window, and a PUT, rollback or hub
                # downgrade may have landed (so the level is asked again too).
                level = await asyncio.to_thread(self._live_level)
                reason, ref = self._admit(rec, data, self.clock(), level)
                if reason:
                    log.info("rebuild %s skipped: %s", app_id, reason)
                    continue
                log.info("rebuild %s %s: %s -> %s (nightly)", app_id, ref.version, rec["image"], ref.image)
                self._stage(rec, ref)
                restart = await _uncancellable(self._upgrade(rec, ref), self)
            if self.closing:
                return  # start_pending is durable: the next boot starts it
            if restart:
                await self._restart_quietly(app_id)

    async def _poll(self, apply):
        try:
            await self.poll_catalog(apply=apply)
        except Exception:  # noqa: BLE001 - the next interval retries
            log.exception("catalog poll failed")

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
            self._poll_task = self._spawn(self._poll(apply=not first))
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

    async def run_forever(self):
        while True:
            try:
                await self.tick(time.monotonic())
            except Exception:  # noqa: BLE001 - the loop must survive anything
                log.exception("reconcile failed")
            await asyncio.sleep(self.cfg.reconcile_interval)
