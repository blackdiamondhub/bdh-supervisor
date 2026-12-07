"""Same-version rebuilds (hub #505): detected on every catalog poll, applied
only in each app's 03:00 window (or by an admin's rebuild), one at a time,
rechecked under the app's lock."""
import asyncio
import json
import logging
import os
import threading
import time
from datetime import datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from bdh_supervisor.api import create_app
from bdh_supervisor.attest import AttestationError
from bdh_supervisor.catalog import CatalogError
from bdh_supervisor.manager import FAILED, INSTALLED, INSTALLING, RUNNING, Manager, RequestError, zone

from .conftest import PREFIX, SUP_TOKEN, TOKEN, image_for, local_ts
from .test_manager import installed, request, settle

NIGHT = "2026-12-05 03:10"
OLD = image_for("hello", "1.0.0")
NEW = image_for("hello", "1.0.0", "rebuilt")


@pytest.fixture
def manager(cfg, driver, catalog, verifier, clock):
    return Manager(cfg, driver, catalog, verifier, clock=clock)


async def rebuilt(manager, catalog, app_id="hello", build="rebuilt", **kw):
    """``app_id`` installed and running; the catalog has a new build of its version."""
    rec = await installed(manager, app_id, **kw)
    await manager.start(app_id, wait=False)
    catalog.builds[app_id] = build
    return rec


def pulls(driver, app_id="hello"):
    return [c[2] for c in driver.named("pull") if c[1] == app_id]


async def night(manager, clock, at=NIGHT, tz="America/Vancouver"):
    clock.now = local_ts(at, tz)
    out = await manager.poll_catalog()
    await settle(manager)
    return out


# -- time zones ----------------------------------------------------------------

def test_zone_rules_come_from_the_pinned_tzdata():
    """BC is on permanent UTC-7 from 2026-11-01; the window follows the pinned rules."""
    noon = datetime(2026, 12, 5, 12)
    assert zone("America/Vancouver").utcoffset(noon) == timedelta(hours=-7)
    assert zone("America/Los_Angeles").utcoffset(noon) == timedelta(hours=-8)
    for bad in ("", "Nowhere/Bogus", "../etc/passwd", "America/../../x", None):
        assert zone(bad) is None


# -- detection -----------------------------------------------------------------

async def test_a_poll_outside_the_window_only_detects(manager, driver, catalog, clock):
    await rebuilt(manager, catalog)
    assert await night(manager, clock, "2026-12-05 12:00") == {"rebuild_available": ["hello"]}
    rec = manager.apps["hello"]
    assert pulls(driver) == [OLD] and rec["image"] == OLD
    assert rec["rebuild_available"] is True and rec["catalog_image"] == NEW and rec["rebuild_blocked"] == ""
    assert rec["last_catalog_poll"] == clock.now
    view = manager.view(rec)
    for key in ("auto_update", "time_zone", "rebuild_available", "catalog_image", "rebuild_blocked",
                "rebuild_target", "rebuild_failed", "last_catalog_poll"):
        assert key in view


async def test_refresh_never_applies_even_in_the_window(manager, driver, catalog, clock):
    await rebuilt(manager, catalog)
    clock.now = local_ts(NIGHT)
    assert await manager.poll_catalog(apply=False) == {"rebuild_available": ["hello"]}
    await settle(manager)
    assert pulls(driver) == [OLD]


async def test_an_entry_the_catalog_cant_run_is_unknown(manager, catalog, clock):
    await rebuilt(manager, catalog)
    catalog.error = CatalogError("hello 1.0.0 was yanked: broken")
    await night(manager, clock)
    rec = manager.apps["hello"]
    assert rec["rebuild_available"] is None and rec["rebuild_blocked"] == "unknown" and rec["image"] == OLD


async def test_an_unreachable_catalog_keeps_what_the_last_poll_found(manager, catalog, clock):
    await rebuilt(manager, catalog)
    await night(manager, clock, "2026-12-05 12:00")
    before = dict(manager.apps["hello"])
    catalog.load_error = CatalogError("cannot fetch the catalog: offline")
    out = await night(manager, clock)
    assert out["rebuild_available"] == ["hello"] and "offline" in out["error"]
    assert manager.apps["hello"] == before and manager.last_poll == clock.now


async def test_a_build_that_asks_for_more_is_reported_not_applied(manager, driver, catalog, clock):
    await rebuilt(manager, catalog)
    catalog.widen["hello"] = ["permissions"]
    await night(manager, clock)
    rec = manager.apps["hello"]
    assert rec["rebuild_available"] is False and rec["rebuild_blocked"] == "needs_approval"
    assert pulls(driver) == [OLD]
    with pytest.raises(RequestError) as err:
        await manager.put("hello", request(mode="rebuild"))
    assert (err.value.status, err.value.kind) == (409, "needs_approval")


# -- the window ------------------------------------------------------------------

@pytest.mark.parametrize(("at", "applied"), [
    ("2026-12-05 02:59:59", False), ("2026-12-05 03:00", True), ("2026-12-05 03:59:30", True),
    ("2026-12-05 04:00", False), ("2026-12-05 15:10", False),
])
async def test_rebuilds_apply_only_in_the_apps_local_window(manager, driver, catalog, clock, at, applied):
    await rebuilt(manager, catalog)
    await night(manager, clock, at)
    assert (manager.apps["hello"]["image"] == NEW) is applied
    assert (pulls(driver)[-1] == NEW) is applied


async def test_each_app_follows_its_own_time_zone(manager, driver, catalog, clock):
    await rebuilt(manager, catalog)
    await rebuilt(manager, catalog, "east", slot=4, time_zone="America/New_York")
    await night(manager, clock, "2026-12-05 03:10", "America/Vancouver")
    assert manager.apps["hello"]["image"] == NEW
    assert manager.apps["east"]["image"] == image_for("east", "1.0.0")
    await night(manager, clock, "2026-12-06 03:10", "America/New_York")
    assert manager.apps["east"]["image"] == image_for("east", "1.0.0", "rebuilt")


@pytest.mark.parametrize("tz", ["", "Nowhere/Bogus"])
async def test_no_usable_time_zone_means_no_nightly_rebuild(manager, driver, catalog, clock, caplog, tz):
    """Never UTC by default: an unknown zone is skipped (and logged) at every hour."""
    await rebuilt(manager, catalog, time_zone=tz)
    caplog.set_level(logging.INFO, "bdh.supervisor")
    for hour in range(24):
        await night(manager, clock, f"2026-12-05 {hour:02d}:10", "UTC")
    assert pulls(driver) == [OLD] and manager.apps["hello"]["rebuild_available"] is True
    assert "no usable time zone" in caplog.text


# -- what the nightly pass skips -------------------------------------------------

async def test_auto_update_off_is_reported_never_applied(manager, driver, catalog, clock):
    await rebuilt(manager, catalog, auto_update=False)
    await night(manager, clock)
    assert manager.apps["hello"]["rebuild_available"] is True and pulls(driver) == [OLD]
    # A PUT that doesn't say keeps it; one that does changes it.
    await installed(manager, token="cd" * 32)
    assert manager.apps["hello"]["auto_update"] is False
    await installed(manager, mode="settings", auto_update=True)
    await night(manager, clock)
    assert manager.apps["hello"]["image"] == NEW


async def test_a_rollback_pin_holds_until_an_admin_acts(manager, driver, catalog, clock):
    await rebuilt(manager, catalog)
    await night(manager, clock)
    assert manager.apps["hello"]["image"] == NEW
    await manager.rollback("hello")
    assert manager.apps["hello"]["pinned"] is True
    await night(manager, clock, "2026-12-06 03:10")
    rec = manager.apps["hello"]
    assert rec["image"] == OLD and rec["rebuild_available"] is True
    # Settings and same-version installs keep the pin.
    await installed(manager, mode="settings")
    await installed(manager)
    assert rec["pinned"] is True and rec["image"] == OLD


async def test_a_newer_version_wins_over_a_nightly_rebuild(manager, driver, catalog, clock):
    await rebuilt(manager, catalog)
    catalog.newer.add("hello")
    await night(manager, clock)
    assert manager.apps["hello"]["image"] == OLD and manager.apps["hello"]["rebuild_available"] is True
    # ...but an admin may still update the live version's build.
    await manager.put("hello", request(mode="rebuild"))
    await settle(manager)
    assert manager.apps["hello"]["image"] == NEW


async def test_the_hub_wanting_another_version_blocks_the_rebuild(manager, driver, catalog, clock):
    await rebuilt(manager, catalog)
    real = catalog.image

    def no_110(app_id, version, hub_api, force=True):
        if version == "1.1.0":
            raise CatalogError("hello 1.1.0 is not in the catalog")
        return real(app_id, version, hub_api, force)

    catalog.image = no_110
    rec = await installed(manager, version="1.1.0")
    assert rec["status"] == FAILED and rec["installed_version"] == "1.0.0"
    await night(manager, clock)
    assert rec["image"] == OLD and pulls(driver) == [OLD]


async def test_a_failed_build_is_skipped_until_the_catalog_has_another(manager, driver, catalog, clock):
    """D7: per digest, and a failed app with its image still gets the next build at night."""
    await rebuilt(manager, catalog)
    driver.pull_fail["hello"] = "registry said 500"
    await night(manager, clock)
    rec = manager.apps["hello"]
    assert rec["status"] == FAILED and rec["image"] == OLD
    assert rec["rebuild_failed"]["image"] == NEW and rec["rebuild_failed"]["kind"] == "download"
    assert driver.containers["hello"]["running"] and driver.started()[-1].image == OLD
    del driver.pull_fail["hello"]
    await night(manager, clock, "2026-12-06 03:10")
    assert pulls(driver) == [OLD, NEW], "the same failed build was tried again"
    assert rec["rebuild_available"] is True
    # The hub's recovery (settings only) clears `failed` but remembers the build.
    await installed(manager, mode="settings")
    assert rec["status"] == INSTALLED and rec["rebuild_failed"]["image"] == NEW
    catalog.builds["hello"] = "rebuilt-2"
    await night(manager, clock, "2026-12-07 03:10")
    assert rec["image"] == image_for("hello", "1.0.0", "rebuilt-2") and rec["status"] == INSTALLED
    assert rec["rebuild_failed"] is None and rec["rebuild_available"] is False


async def test_a_failed_attestation_is_a_verify_failure(manager, driver, catalog, verifier, clock):
    await rebuilt(manager, catalog)
    verifier.error = AttestationError("no attestations found")
    await night(manager, clock)
    rec = manager.apps["hello"]
    assert rec["rebuild_failed"]["kind"] == "verify" and rec["image"] == OLD
    # A version change forgets it.
    verifier.error = None
    await installed(manager, version="1.1.0")
    assert rec["rebuild_failed"] is None and rec["installed_version"] == "1.1.0"


async def test_everything_is_rechecked_under_the_lock(manager, driver, catalog, clock):
    """The pass lists a, b, c; while a rebuilds, b is switched off and the clock passes 04:00."""
    for slot, app_id in enumerate("abc", start=1):
        await rebuilt(manager, catalog, app_id, slot=slot)
    driver.clock = clock

    def a_takes_long(app_id):
        if app_id == "a":
            manager.apps["b"]["auto_update"] = False
            clock.advance(50 * 60)

    driver.snapshot_hook = a_takes_long
    await night(manager, clock)
    assert manager.apps["a"]["image"] == image_for("a", "1.0.0", "rebuilt")  # started, so it finishes
    assert manager.apps["b"]["image"] == image_for("b", "1.0.0")
    assert manager.apps["c"]["image"] == image_for("c", "1.0.0")
    assert [c[1] for c in driver.named("pull")][-1] == "a"


async def test_a_catalog_read_ending_after_the_window_admits_nothing(manager, driver, catalog, clock):
    """The window is checked after any catalog re-read, so its time counts."""
    for slot, app_id in enumerate("ab", start=1):
        await rebuilt(manager, catalog, app_id, slot=slot)
    driver.clock = catalog.clock = clock
    driver.pull_seconds = 70
    catalog.load_delay = 15
    loads = catalog.loads
    await night(manager, clock, "2026-12-05 03:58:30")
    # Detection read (03:58:45), a's pull (03:59:55), the re-read for b (04:00:10).
    assert catalog.loads == loads + 2
    assert manager.apps["a"]["image"] == image_for("a", "1.0.0", "rebuilt")
    assert manager.apps["b"]["image"] == image_for("b", "1.0.0") and not pulls(driver, "b")[1:]


async def test_a_failed_reread_stops_the_pass(manager, driver, catalog, clock):
    for slot, app_id in enumerate("abc", start=1):
        await rebuilt(manager, catalog, app_id, slot=slot)
    driver.clock = clock
    driver.pull_seconds = 90  # every admission after the first needs a re-read

    def offline(app_id):
        catalog.load_error = CatalogError("cannot fetch the catalog: offline")

    driver.snapshot_hook = offline
    await night(manager, clock)
    assert manager.apps["a"]["image"] == image_for("a", "1.0.0", "rebuilt")
    assert [c[1] for c in driver.named("pull")][-1] == "a"
    catalog.load_error = None
    driver.snapshot_hook = None
    await night(manager, clock, "2026-12-06 03:10")
    assert all(manager.apps[a]["image"] == image_for(a, "1.0.0", "rebuilt") for a in "bc")


# -- PUT modes -------------------------------------------------------------------

async def test_a_same_version_put_never_pulls_and_keeps_the_pin(manager, driver, catalog, clock):
    await rebuilt(manager, catalog)
    rec = await installed(manager, token="cd" * 32)  # an install PUT (resync, token rotation)
    assert rec["image"] == OLD and pulls(driver) == [OLD]
    assert driver.started()[-1].token == "cd" * 32


async def test_a_settings_put_never_moves_the_version_after_a_rollback(manager, driver, catalog, clock):
    """Point 1: the hub's row says 1.1.0, the live app is 1.0.0 (rolled back, pinned)."""
    await installed(manager)
    await manager.start("hello", wait=False)
    await installed(manager, version="1.1.0")
    await manager.rollback("hello")
    rec = manager.apps["hello"]
    assert (rec["version"], rec["installed_version"], rec["pinned"]) == ("1.0.0", "1.0.0", True)
    n = len(pulls(driver))
    view = await manager.put("hello", request(version="1.1.0", mode="settings", token="cd" * 32,
                                              auto_update=False))
    await settle(manager)
    assert view["status"] == INSTALLED
    assert (rec["version"], rec["installed_version"], rec["pinned"]) == ("1.0.0", "1.0.0", True)
    assert len(pulls(driver)) == n and rec["auto_update"] is False
    assert driver.started()[-1].token == "cd" * 32 and rec["upgrade"] is None
    # auto_update left out keeps what's stored.
    await manager.put("hello", request(version="1.1.0", mode="settings"))
    await settle(manager)
    assert rec["auto_update"] is False and rec["version"] == "1.0.0"


async def test_a_settings_put_needs_an_installed_app(manager, catalog):
    with pytest.raises(RequestError) as err:
        await manager.put("hello", request(mode="settings"))
    assert (err.value.status, err.value.kind) == (409, "not_installed")
    assert "hello" not in manager.apps


async def test_a_version_change_clears_the_pin(manager, driver, catalog):
    await installed(manager)
    await installed(manager, version="1.1.0")
    await manager.rollback("hello")
    rec = await installed(manager, version="1.1.0")
    assert rec["pinned"] is False and rec["installed_version"] == "1.1.0"


# -- the admin's rebuild ---------------------------------------------------------

async def test_an_admin_rebuild_is_staged_before_the_reply(manager, cfg, driver, catalog, verifier, clock):
    await rebuilt(manager, catalog)
    loads = catalog.loads
    view = await manager.put("hello", request(mode="rebuild"))
    assert catalog.loads == loads + 1  # its own fresh catalog read
    assert view["status"] == INSTALLING and view["rebuild_target"]["image"] == NEW
    # Saved before the 202: a restart now still installs exactly that build.
    saved = json.loads(manager.path.read_text())["apps"]["hello"]
    assert saved["upgrade"]["image"] == NEW and saved["upgrade"]["rebuild"] is True
    await settle(manager)
    rec = manager.apps["hello"]
    assert rec["status"] == INSTALLED and rec["image"] == NEW and rec["previous"]["image"] == OLD
    assert rec["rebuild_target"] is None and rec["rebuild_available"] is False
    assert driver.started()[-1].image == NEW


@pytest.mark.parametrize(("setup", "status", "kind"), [
    ("first_install_failed", 409, "not_installed"),
    ("other_version", 409, "version_mismatch"),
    ("upgrading", 409, "upgrading"),
    ("catalog_down", 503, "catalog_unavailable"),
    ("not_in_catalog", 409, "not_in_catalog"),
    ("current", 409, "current"),
])
async def test_an_admin_rebuild_is_refused_without_side_effects(manager, driver, catalog, setup, status, kind):
    if setup == "first_install_failed":
        catalog.error = CatalogError("missing")
        await installed(manager)
        catalog.error = None
    else:
        await rebuilt(manager, catalog)
    req = request(mode="rebuild", token="cd" * 32)
    if setup == "other_version":
        req["version"] = "1.1.0"
    elif setup == "upgrading":
        manager.apps["hello"]["upgrade"] = {"version": "1.0.0", "image": NEW, "base": "", "stage": "pending"}
    elif setup == "catalog_down":
        catalog.load_error = CatalogError("cannot fetch the catalog: offline")
    elif setup == "not_in_catalog":
        catalog.error = CatalogError("hello 1.0.0 was yanked: broken")
    elif setup == "current":
        catalog.builds.pop("hello")
    before = json.loads(json.dumps(manager.apps["hello"]))
    loads = catalog.loads
    with pytest.raises(RequestError) as err:
        await manager.put("hello", req)
    assert (err.value.status, err.value.kind) == (status, kind)
    if kind == "version_mismatch":
        assert "installed_version=1.0.0" in str(err.value) and catalog.loads == loads
    assert manager.apps["hello"] == before, "a refused rebuild changed the record"
    await settle(manager)
    assert NEW not in pulls(driver)


async def test_an_admin_rebuild_clears_the_pin_and_retries_a_failed_build(manager, driver, catalog, clock):
    await rebuilt(manager, catalog)
    driver.pull_fail["hello"] = "registry said 500"
    await manager.put("hello", request(mode="rebuild"))
    await settle(manager)
    rec = manager.apps["hello"]
    assert rec["status"] == FAILED and rec["rebuild_failed"]["image"] == NEW and rec["rebuild_target"] is None
    rec["pinned"] = True
    del driver.pull_fail["hello"]
    view = await manager.put("hello", request(mode="rebuild"))
    assert view["pinned"] is False and view["rebuild_failed"] is None
    await settle(manager)
    assert rec["status"] == INSTALLED and rec["image"] == NEW


async def test_an_admin_rebuild_targets_the_catalog_now(manager, driver, catalog, clock):
    """What detection saw is display only; the admission reads the catalog again."""
    await rebuilt(manager, catalog)
    await night(manager, clock, "2026-12-05 12:00")
    assert manager.apps["hello"]["catalog_image"] == NEW
    catalog.builds["hello"] = "rebuilt-2"
    await manager.put("hello", request(mode="rebuild"))
    await settle(manager)
    assert manager.apps["hello"]["image"] == image_for("hello", "1.0.0", "rebuilt-2")
    assert NEW not in pulls(driver)


# -- restarts ----------------------------------------------------------------------

class Killed(BaseException):
    """The supervisor process going away mid-step (nothing after it runs)."""


async def test_a_restart_at_pulled_resumes_that_exact_build(manager, cfg, driver, catalog, verifier, clock):
    await rebuilt(manager, catalog)

    def kill(app_id):
        raise Killed()

    driver.snapshot_hook = kill
    clock.now = local_ts(NIGHT)
    with pytest.raises(Killed):
        await manager.poll_catalog()
    assert json.loads(manager.path.read_text())["apps"]["hello"]["upgrade"]["stage"] == "pulled"
    driver.snapshot_hook = None
    catalog.builds["hello"] = "rebuilt-2"
    calls = len(catalog.calls)
    again = Manager(cfg, driver, catalog, verifier, clock=clock)
    await again.resume()
    await settle(again)
    rec = again.apps["hello"]
    assert rec["status"] == INSTALLED and rec["image"] == NEW
    assert pulls(driver) == [OLD, NEW] and len(catalog.calls) == calls
    assert driver.containers["hello"]["running"] and driver.started()[-1].image == NEW
    await again.poll_catalog(apply=False)
    assert rec["rebuild_available"] is True and rec["catalog_image"] == image_for("hello", "1.0.0", "rebuilt-2")


async def test_an_old_state_file_loads_with_defaults(cfg, driver, catalog, verifier, clock):
    """A record written before #505 (no new keys) loads, polls and rebuilds."""
    path = cfg.state_dir
    old = {"app_id": "hello", "version": "1.0.0", "installed_version": "1.0.0", "image": OLD,
           "image_id": driver.image_id(OLD), "base": "", "build": "", "manifest": driver.manifest_for("hello"),
           "desired": "idle", "previous": None, "upgrade": None, "failures": 0, "next_start": 0,
           "last_start": 0, "last_activity": 0, "last_exit": None, "error": "", "status": "installed",
           "token": TOKEN, "slot": 3, "approved_network": "outbound", "allow_lan": False,
           "time_zone": "America/Vancouver", "hub_brand": {}, "pinned": False}
    os.makedirs(path, exist_ok=True)
    with open(os.path.join(path, "apps.json"), "w") as fh:
        json.dump({"apps": {"hello": old}}, fh)
    manager = Manager(cfg, driver, catalog, verifier, clock=clock)
    rec = manager.apps["hello"]
    assert rec["auto_update"] is True and rec["rebuild_available"] is None and rec["rebuild_failed"] is None
    catalog.builds["hello"] = "rebuilt"
    await night(manager, clock)
    assert rec["image"] == NEW
    # ...and what it saves is still readable by the old code (only keys added).
    saved = json.loads(manager.path.read_text())["apps"]["hello"]
    assert set(old) <= set(saved)


# -- registry prefixes ------------------------------------------------------------

LEGACY = "ghcr.io/blackdiamondlodge/"


def test_same_image_knows_the_org_rename_under_the_default_config(cfg):
    from bdh_supervisor.catalog import same_image
    assert cfg.accepted_prefixes == (PREFIX,), "the deployed default accepts only the new org"
    old = LEGACY + OLD[len(PREFIX):]
    assert same_image(old, OLD, cfg.accepted_prefixes) and same_image(OLD, old, cfg.accepted_prefixes)
    assert not same_image(old, NEW, cfg.accepted_prefixes)
    assert not same_image("evil.io/blackdiamondhub/" + OLD[len(PREFIX):], OLD, cfg.accepted_prefixes)


async def test_the_legacy_org_prefix_is_not_a_new_build(manager, cfg, driver, catalog, clock):
    """Reviewer #71-4: default config (new org only); the state file still names
    the image (and a failed build) under the old org, the catalog the new one."""
    assert cfg.accepted_prefixes == (PREFIX,)
    rec = await installed(manager)
    rec["image"] = LEGACY + OLD[len(PREFIX):]
    manager.save()
    await night(manager, clock)
    assert rec["rebuild_available"] is False and len(driver.named("pull")) == 1
    # A failed build recorded under the old org is still that build.
    catalog.builds["hello"] = "rebuilt"
    rec["rebuild_failed"] = {"image": LEGACY + NEW[len(PREFIX):], "at": clock()}
    await night(manager, clock, "2026-12-06 03:10")
    assert len(driver.named("pull")) == 1
    rec["rebuild_failed"] = None
    await night(manager, clock, "2026-12-07 03:10")
    assert rec["image"] == NEW and driver.named("pull")[-1][2] == NEW


async def _waiting_on(lock):
    for _ in range(500):
        if getattr(lock, "_waiters", None):
            return
        await asyncio.sleep(0.01)
    raise AssertionError("nothing waited on the lock")


@pytest.mark.parametrize("change", ["newer", "rebuilt-2"])
async def test_a_catalog_read_that_aged_on_the_lock_is_read_again(manager, driver, catalog, clock, change):
    """Reviewer #71-1: the pass waits on the app's lock past 60 s; what the
    catalog says after the wait is what counts."""
    await rebuilt(manager, catalog)
    clock.now = local_ts(NIGHT)
    lock = manager.lock("hello")
    await lock.acquire()
    loads = catalog.loads
    task = asyncio.create_task(manager.poll_catalog())
    await _waiting_on(lock)
    assert catalog.loads == loads + 1  # the detection read, fresh when the wait began
    clock.advance(120)
    if change == "newer":
        catalog.newer.add("hello")
    else:
        catalog.builds["hello"] = "rebuilt-2"
    lock.release()
    await task
    await settle(manager)
    assert catalog.loads == loads + 2 and catalog.checked[-1] == ("hello", loads + 2)
    rec = manager.apps["hello"]
    if change == "newer":
        assert rec["image"] == OLD and pulls(driver) == [OLD]
    else:
        assert rec["image"] == image_for("hello", "1.0.0", "rebuilt-2") and NEW not in pulls(driver)


async def test_an_admin_rebuild_never_undoes_a_pending_version_install(manager, driver, catalog):
    """Reviewer #71-2: an install PUT for 1.1.0 has recorded the new version but
    its _sync hasn't staged the upgrade yet."""
    await rebuilt(manager, catalog)
    await manager.put("hello", request(version="1.1.0"))  # no settle: _sync hasn't run
    rec = manager.apps["hello"]
    assert rec["upgrade"] is None
    assert (rec["version"], rec["installed_version"]) == ("1.1.0", "1.0.0")
    before = json.loads(json.dumps(rec))
    with pytest.raises(RequestError) as err:
        await manager.put("hello", request(mode="rebuild"))
    assert (err.value.status, err.value.kind) == (409, "upgrading")
    assert manager.apps["hello"] == before and rec["version"] == "1.1.0"
    await settle(manager)
    assert NEW not in pulls(driver)


async def test_a_failed_version_update_releases_the_retained_version_for_a_rebuild(manager, driver, catalog):
    """Ruling #505 item 1: once the 1.1.0 install has failed and stopped, the
    admin's explicit rebuild of the retained 1.0.0 goes ahead (D4)."""
    await rebuilt(manager, catalog)
    catalog.error = CatalogError("hello 1.1.0 is not in the catalog")
    await installed(manager, version="1.1.0")
    catalog.error = None
    rec = manager.apps["hello"]
    assert rec["status"] == FAILED and not rec.get("upgrade")
    assert (rec["version"], rec["installed_version"]) == ("1.1.0", "1.0.0")
    view = await manager.put("hello", request(mode="rebuild", expect_image=NEW))
    assert view["rebuild_target"]["image"] == NEW
    assert rec["version"] == "1.0.0"  # the explicit rebuild targets the live version
    await settle(manager)
    assert NEW in pulls(driver)
    assert (rec["installed_version"], rec["image"], rec["status"]) == ("1.0.0", NEW, INSTALLED)


async def test_a_settings_sync_after_a_failed_version_keeps_the_retained_version_rebuildable(
        manager, driver, catalog):
    """Reviewer #505 delta item 1: the hub's settings sync (auto_update) moves the
    failed record back to INSTALLED but leaves the desired 1.1.0. Nothing installs
    1.1.0, so the admin's rebuild of the live 1.0.0 still goes ahead; an install
    actually in flight is still refused."""
    await rebuilt(manager, catalog)
    catalog.error = CatalogError("hello 1.1.0 is not in the catalog")
    await installed(manager, version="1.1.0")
    catalog.error = None
    rec = manager.apps["hello"]
    assert rec["status"] == FAILED
    await manager.put("hello", request(version="1.1.0", mode="settings", auto_update=False))
    await settle(manager)
    assert (rec["status"], rec["version"], rec["installed_version"]) == (INSTALLED, "1.1.0", "1.0.0")
    assert not rec.get("upgrade")
    view = await manager.put("hello", request(mode="rebuild", expect_image=NEW))
    assert view["rebuild_target"]["image"] == NEW and rec["version"] == "1.0.0"
    await settle(manager)
    assert (rec["installed_version"], rec["image"], rec["status"]) == ("1.0.0", NEW, INSTALLED)
    assert not rec.get("failed_version")
    # A real install of 1.1.0 in flight is never undone.
    await manager.put("hello", request(version="1.1.0"))
    with pytest.raises(RequestError) as err:
        await manager.put("hello", request(mode="rebuild"))
    assert (err.value.status, err.value.kind) == (409, "upgrading")


async def test_a_rebuild_of_a_build_the_hub_did_not_check_is_refused(manager, driver, catalog):
    """Ruling #505 item 3: two catalog snapshots for the same version. The hub
    checked NEW; the catalog now names another build, so nothing is staged."""
    await rebuilt(manager, catalog)
    catalog.builds["hello"] = "rebuilt-again"  # published after the hub checked NEW
    rec = manager.apps["hello"]
    before = json.loads(json.dumps(rec))
    with pytest.raises(RequestError) as err:
        await manager.put("hello", request(mode="rebuild", expect_image=NEW))
    assert (err.value.status, err.value.kind) == (409, "image_mismatch")
    assert manager.apps["hello"] == before
    await settle(manager)
    assert NEW not in pulls(driver)
    # Reviewer #505 delta item 2: the newer build also asks for more access. It's
    # still another build than the hub checked: image_mismatch, not needs_approval
    # (which the hub would record against the build it did check).
    catalog.widen["hello"] = ["permissions"]
    with pytest.raises(RequestError) as err:
        await manager.put("hello", request(mode="rebuild", expect_image=NEW))
    assert (err.value.status, err.value.kind) == (409, "image_mismatch")
    assert manager.apps["hello"] == before
    # Without a checked build named, the approval result is what's reported.
    with pytest.raises(RequestError) as err:
        await manager.put("hello", request(mode="rebuild"))
    assert (err.value.status, err.value.kind) == (409, "needs_approval")
    catalog.widen.pop("hello")
    # The build it did check goes ahead; the old-org name of the same digest counts as the same.
    catalog.builds["hello"] = "rebuilt"
    legacy = NEW.replace("ghcr.io/blackdiamondhub/", "ghcr.io/blackdiamondlodge/")
    view = await manager.put("hello", request(mode="rebuild", expect_image=legacy))
    assert view["rebuild_target"]["image"] == NEW
    await settle(manager)
    assert rec["image"] == NEW


# -- the HTTP API -------------------------------------------------------------------

def test_an_omitted_time_zone_is_never_utc(cfg, driver, catalog, verifier, clock):
    """Reviewer #71-3: left out keeps the stored zone (none for a new app);
    '' and an unknown zone mean no nightly rebuilds."""
    app = create_app(cfg, driver, catalog, verifier, run_background=False)
    manager = app.state.manager
    manager.clock = clock
    with TestClient(app, headers={"Authorization": f"Bearer {SUP_TOKEN}"}) as client:
        body = {"version": "1.0.0", "token": TOKEN, "slot": 1, "network": "none"}
        r = client.put("/apps/hello", json=body)
        assert r.status_code == 202 and r.json()["time_zone"] == ""
        r = client.put("/apps/hello", json={**body, "time_zone": "America/Vancouver"})
        assert r.json()["time_zone"] == "America/Vancouver"
        for mode in ("install", "settings"):
            r = client.put("/apps/hello", json={**body, "mode": mode})
            assert r.json()["time_zone"] == "America/Vancouver", mode
        for tz in ("", "Nowhere/Bogus"):
            r = client.put("/apps/hello", json={**body, "time_zone": tz})
            assert r.json()["time_zone"] == tz
            rec = manager.apps["hello"]
            for hour in (3, 10, 20):  # 03:00 UTC included
                assert manager.in_window(rec, local_ts(f"2026-12-05 {hour:02d}:10", "UTC")) is None
                assert "time zone" in manager._gate(rec, local_ts(f"2026-12-05 {hour:02d}:10", "UTC"))


def test_api_modes_flag_and_errors(cfg, driver, catalog, verifier):
    app = create_app(cfg, driver, catalog, verifier, run_background=False)
    with TestClient(app, headers={"Authorization": f"Bearer {SUP_TOKEN}"}) as client:
        health = client.get("/healthz").json()
        assert health["rebuild_window"] == 1 and health["rebuild_window_hours"] == "03:00-04:00"
        body = {"version": "1.0.0", "token": TOKEN, "slot": 1, "network": "none"}
        r = client.put("/apps/hello", json={**body, "mode": "settings"})
        assert r.status_code == 409 and r.json()["kind"] == "not_installed"
        assert client.put("/apps/hello", json={**body, "mode": "bogus"}).status_code == 422
        assert client.put("/apps/hello", json={**body, "rebuild": True}).status_code == 422
        assert client.put("/apps/hello", json={**body, "auto_update": "maybe"}).status_code == 422
        r = client.put("/apps/hello", json={**body, "time_zone": "", "auto_update": False})
        assert r.status_code == 202 and r.json()["auto_update"] is False and r.json()["time_zone"] == ""
        for _ in range(100):
            if client.get("/apps/hello").json()["status"] == "installed":
                break
        r = client.put("/apps/hello", json={**body, "mode": "rebuild"})
        assert r.status_code == 409 and r.json()["kind"] == "current"
        catalog.builds["hello"] = "rebuilt"
        r = client.put("/apps/hello", json={**body, "mode": "rebuild", "version": "1.1.0"})
        assert r.status_code == 409 and r.json()["kind"] == "version_mismatch"
        assert client.post("/catalog/refresh").json() == {"rebuild_available": ["hello"]}
        r = client.put("/apps/hello", json={**body, "mode": "rebuild"})
        assert r.status_code == 202 and r.json()["rebuild_target"]["image"] == NEW


# -- 30 apps, one night ------------------------------------------------------------

async def test_a_night_of_thirty_rebuilds(cfg, driver, catalog, verifier, clock):
    """30 apps with a new build at 03:40 local: 30 s pulls, 15 s catalog reads;
    a03 takes 10 min, a07 fails. The loop never waits for the pass, a wake for
    an app being rebuilt waits for it, nothing is admitted after 04:00, the rest
    go the next night (where a supervisor restart at `pulled` resumes)."""
    manager = Manager(cfg, driver, catalog, verifier, clock=clock)
    apps = [f"a{i:02d}" for i in range(30)]
    for i, app_id in enumerate(apps, start=1):
        await installed(manager, app_id, slot=i)
        catalog.builds[app_id] = "nightly-1"
    await installed(manager, "idler", slot=40)
    await manager.start("idler", wait=False)
    old = {a: image_for(a, "1.0.0") for a in apps}
    new = {a: image_for(a, "1.0.0", "nightly-1") for a in apps}

    admitted = []
    stage = manager._stage
    manager._stage = lambda rec, ref, *a, **k: (admitted.append((rec["app_id"], clock())),
                                                stage(rec, ref, *a, **k))[1]
    driver.clock = catalog.clock = clock
    driver.pull_seconds, catalog.load_delay = 30, 15
    driver.pull_delay["a03"] = 600
    driver.pull_fail["a07"] = "registry said 500"
    gate, entered = threading.Event(), threading.Event()
    real_pull = driver.pull

    def pull(app_id, ref):
        if app_id == "a05":
            entered.set()
            assert gate.wait(10)
        return real_pull(app_id, ref)

    driver.pull = pull

    # The loop's first poll after a start only detects.
    clock.now = local_ts("2026-12-05 03:40")
    await manager.tick(0.0)
    await settle(manager)
    assert manager._available() == apps and not admitted
    await manager.start("idler", wait=False)  # the restart's first pass idled it

    # The next poll applies, in the background.
    await manager.tick(cfg.catalog_poll_interval + 1.0)
    for _ in range(500):
        if entered.is_set():
            break
        await asyncio.sleep(0.01)
    assert entered.is_set()
    manager.wake_at("a05", "alarm", clock() + 1)
    clock.advance(2)
    manager.apps["idler"]["last_activity"] = clock() - cfg.idle_timeout - 10
    t0 = time.monotonic()
    await manager.tick(cfg.catalog_poll_interval + 2.0)
    assert time.monotonic() - t0 < cfg.reconcile_interval, "the loop waited for the rebuild pass"
    a05 = manager.apps["a05"]
    assert a05["start_pending"] and a05["desired"] == RUNNING and not driver.containers.get("a05")
    assert manager.apps["idler"]["desired"] != RUNNING, "an idle app wasn't stopped during the pass"
    # Contention (reviewer #71-1): a06, next in line, is busy for 90 s (its lock
    # held), and a newer a06 is published meanwhile. The pass's read was fresh
    # when it started waiting; it must read again under the lock and skip a06.
    a06_lock = manager.lock("a06")
    await a06_lock.acquire()
    gate.set()
    await _waiting_on(a06_lock)
    clock.advance(90)
    catalog.newer.add("a06")
    reads_before = catalog.loads
    a06_lock.release()
    await settle(manager)
    assert manager.apps["a06"]["image"] == old["a06"], "admitted from a read that aged on the lock"
    a06_reads = [r for a, r in catalog.checked if a == "a06"]
    assert a06_reads[-1] > reads_before, "a06 was checked against the read from before the wait"
    catalog.newer.discard("a06")
    assert driver.containers["a05"]["running"] and driver.containers["a05"]["plan"].image == new["a05"]

    cutoff = local_ts("2026-12-05 04:00")
    assert admitted and all(at < cutoff for _, at in admitted), admitted
    assert clock() > cutoff  # the last admitted one finished after 04:00
    done = [a for a in apps if manager.apps[a]["image"] == new[a]]
    assert "a03" in done and "a07" not in done and "a06" not in done
    a07 = manager.apps["a07"]
    assert a07["status"] == FAILED and a07["rebuild_failed"]["image"] == new["a07"] and a07["image"] == old["a07"]
    left = [a for a in apps if a not in done and a != "a07"]
    assert left and all(manager.apps[a]["image"] == old[a] for a in left)
    assert [a for a, _ in admitted] == sorted(set(done) | {"a07"})

    # Night 2: the third remaining app's snapshot is cut by a restart.
    victim = left[2]

    def kill(app_id):
        if app_id == victim:
            raise Killed()

    driver.snapshot_hook = kill
    clock.now = local_ts("2026-12-06 03:00")
    with pytest.raises(Killed):
        await manager.poll_catalog()
    driver.snapshot_hook = None
    victim_pulls = len(pulls(driver, victim))
    again = Manager(cfg, driver, catalog, verifier, clock=clock)
    await again.resume()
    await settle(again)
    assert again.apps[victim]["image"] == new[victim] and len(pulls(driver, victim)) == victim_pulls
    await again.tick(0.0)  # first poll after the restart: detect only
    await settle(again)
    a07_pulls = len(pulls(driver, "a07"))
    clock.now = local_ts("2026-12-06 03:20")
    await again.poll_catalog()
    await settle(again)
    assert all(again.apps[a]["image"] == new[a] for a in left)
    assert len(pulls(driver, "a07")) == a07_pulls, "the failed build was retried"
    assert again._available() == ["a07"]

    # Night 3: a07 gets a new build and takes it.
    catalog.builds["a07"] = "nightly-2"
    del driver.pull_fail["a07"]
    clock.now = local_ts("2026-12-07 03:05")
    await again.poll_catalog()
    await settle(again)
    rec = again.apps["a07"]
    assert rec["image"] == image_for("a07", "1.0.0", "nightly-2") and rec["status"] == INSTALLED
    assert rec["rebuild_failed"] is None and again._available() == []


# -- when the catalog build was first seen (m4_verify reads it against the windows' polls) ---------

async def test_the_first_sighting_of_a_build_is_kept_until_the_build_changes(manager, catalog, clock):
    clock.now = local_ts("2026-12-05 11:00")
    await rebuilt(manager, catalog)
    rec = manager.apps["hello"]
    assert rec["catalog_image"] == OLD and rec["catalog_image_seen"] == clock.now  # the install saw its build
    await night(manager, clock, "2026-12-05 12:00")
    first = clock.now
    assert rec["catalog_image"] == NEW and rec["catalog_image_seen"] == first
    await night(manager, clock, "2026-12-05 18:00")  # the same build again: not a new sighting
    assert rec["catalog_image_seen"] == first
    assert manager.view(rec)["catalog_image_seen"] == first
    await night(manager, clock)  # applied in the window: still the build first seen at noon
    assert rec["image"] == NEW and rec["catalog_image_seen"] == first
    catalog.builds["hello"] = "third"
    await night(manager, clock, "2026-12-05 19:00")
    assert rec["catalog_image"] == image_for("hello", "1.0.0", "third") and rec["catalog_image_seen"] == clock.now


async def test_no_catalog_build_has_no_sighting_and_the_next_one_is_new(manager, catalog, clock):
    await rebuilt(manager, catalog)
    await night(manager, clock, "2026-12-05 12:00")
    catalog.error = CatalogError("hello 1.0.0 was yanked: broken")
    await night(manager, clock, "2026-12-05 13:00")
    rec = manager.apps["hello"]
    assert rec["catalog_image"] == "" and rec["catalog_image_seen"] is None
    catalog.error = None
    await night(manager, clock, "2026-12-05 14:00")
    assert rec["catalog_image"] == NEW and rec["catalog_image_seen"] == clock.now


async def test_a_record_from_before_the_field_gets_the_next_poll_and_keeps_it(manager, cfg, driver, catalog,
                                                                              verifier, clock):
    await rebuilt(manager, catalog)
    await night(manager, clock, "2026-12-05 12:00")
    raw = json.loads(manager.path.read_text())
    del raw["apps"]["hello"]["catalog_image_seen"]  # what an older supervisor wrote
    manager.path.write_text(json.dumps(raw))
    again = Manager(cfg, driver, catalog, verifier, clock=clock)
    assert again.apps["hello"]["catalog_image_seen"] is None
    await night(again, clock, "2026-12-05 13:00")
    seen = clock.now  # later than the truth (noon), never earlier
    assert again.apps["hello"]["catalog_image_seen"] == seen
    third = Manager(cfg, driver, catalog, verifier, clock=clock)  # persisted
    await night(third, clock, "2026-12-05 14:00")
    assert third.apps["hello"]["catalog_image_seen"] == seen


async def test_only_scheduled_polls_apply(manager, catalog, clock):
    """The history's contract m4_verify relies on: a "scheduled" poll applies; startup and refresh
    polls only detect, and no caller can mix them."""
    await rebuilt(manager, catalog)
    clock.now = local_ts(NIGHT)
    for apply, trigger in ((True, "startup"), (True, "refresh"), (False, "scheduled")):
        with pytest.raises(ValueError):
            await manager.poll_catalog(apply=apply, trigger=trigger)
    for trigger in ("startup", "refresh"):
        await manager.poll_catalog(apply=False, trigger=trigger)
        await settle(manager)
        assert manager.apps["hello"]["image"] == OLD, trigger  # detected in the window, not applied
    await manager.poll_catalog(apply=True, trigger="scheduled")
    await settle(manager)
    assert manager.apps["hello"]["image"] == NEW
    assert manager.history.flush(5)
    triggers = [p["trigger"] for w in manager.history.view()["windows"] for p in w["polls"]]
    assert triggers == ["startup", "refresh", "scheduled"], triggers
    manager.history.close(0.5)
