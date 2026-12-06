import asyncio
import itertools
import json
import os

import pytest

from bdh_supervisor.attest import AttestationError
from bdh_supervisor.catalog import CatalogError
from bdh_supervisor.driver import DriverError
from bdh_supervisor.manager import (
    FAILED,
    IDLE,
    INSTALLED,
    INSTALLING,
    RUNNING,
    STOPPED,
    ConflictError,
    Manager,
    NotFoundError,
)
from bdh_supervisor.models import ImageRef

from .conftest import PREFIX, TOKEN, image_for, local_ts


def request(**kw):
    base = {"version": "1.0.0", "token": TOKEN, "slot": 3, "network": "outbound", "allow_lan": False,
            "time_zone": "America/Vancouver", "hub_brand": {"name": "BDL"}}
    base.update(kw)
    return base


@pytest.fixture
def manager(cfg, driver, catalog, verifier, clock):
    return Manager(cfg, driver, catalog, verifier, clock=clock)


async def settle(manager):
    """Wait until the manager has no background task left; re-raise the first failure.

    A finished task leaves ``manager.tasks`` only when its done callback runs,
    on a later pass of the loop. ``await asyncio.gather(...)`` over tasks that
    are all done returns without yielding to the loop, so a
    ``while manager.tasks: await gather(...)`` loop could spin forever before
    that callback ran (#72). ``asyncio.wait`` always yields. Every failure is
    retrieved (none goes unobserved) and the first is raised.
    """
    while manager.tasks:
        tasks = list(manager.tasks)
        await asyncio.wait(tasks)
        first = None
        for task in tasks:
            exc = asyncio.CancelledError() if task.cancelled() else task.exception()
            first = first or exc
        if first is not None:
            raise first


async def installed(manager, app_id="hello", **kw):
    await manager.put(app_id, request(**kw))
    await settle(manager)
    return manager.apps[app_id]


async def test_put_installs_in_background(manager, driver, catalog, verifier):
    view = await manager.put("hello", request())
    assert view["status"] == "installing"
    assert view["upstream"] == "http://10.213.3.2:8000"
    assert "token" not in view
    await settle(manager)
    rec = manager.apps["hello"]
    image = image_for("hello", "1.0.0")
    assert rec["status"] == INSTALLED and rec["installed_version"] == "1.0.0"
    assert rec["image"] == image and rec["image_id"] == driver.image_id(image)
    assert rec["previous"] is None and rec["upgrade"] is None
    assert catalog.calls == [("hello", "1.0.0", 2)]
    assert verifier.verified == [image]
    # A fresh install has no data to snapshot.
    assert [c[0] for c in driver.calls] == ["pull", "gc"]


async def test_state_is_persisted_privately(manager, cfg, driver, catalog, clock):
    await installed(manager)
    path = os.path.join(cfg.state_dir, "apps.json")
    assert os.stat(path).st_mode & 0o777 == 0o600
    assert json.load(open(path))["apps"]["hello"]["installed_version"] == "1.0.0"
    again = Manager(cfg, driver, catalog, clock=clock)
    assert again.apps["hello"]["status"] == INSTALLED


async def test_unattested_image_is_refused(manager, driver, verifier):
    verifier.error = AttestationError("no attestations found")
    rec = await installed(manager)
    assert rec["status"] == FAILED and "no attestations" in rec["error"]
    assert not driver.named("pull") and not rec["installed_version"]


async def test_install_failure_is_reported_and_retried(manager, driver, catalog):
    catalog.error = CatalogError("hello 1.0.0 is not in the catalog")
    rec = await installed(manager)
    assert rec["status"] == FAILED and "not in the catalog" in rec["error"]
    with pytest.raises(ConflictError):
        await manager.start("hello")
    catalog.error = None
    rec = await installed(manager)
    assert rec["status"] == INSTALLED


async def test_pull_failure_is_reported(manager, driver):
    driver.pull_error = "the app image is not built on its catalog base"
    rec = await installed(manager)
    assert rec["status"] == FAILED and "catalog base" in rec["error"]


async def test_same_version_put_does_not_reinstall(manager, driver, catalog):
    await installed(manager)
    await installed(manager)
    assert len(driver.named("pull")) == 1
    assert len(catalog.calls) == 2


async def test_same_version_new_digest_is_not_applied_by_a_put(manager, driver, catalog):
    """A new build of the installed version waits for its window or an admin's rebuild (#505)."""
    await installed(manager)
    catalog.builds["hello"] = "rebuild-2"
    rec = await installed(manager)
    assert rec["image"] == image_for("hello", "1.0.0") and rec["status"] == INSTALLED
    assert len(driver.named("pull")) == 1 and rec["previous"] is None


async def test_slot_conflict(manager):
    await installed(manager)
    with pytest.raises(ConflictError):
        await manager.put("other", request(slot=3))


async def test_network_is_capped_by_admin_and_manifest(manager, driver):
    driver.manifest_for("hello", network="lan")
    rec = await installed(manager, network="outbound")
    assert manager.plan(rec).network == "outbound"
    rec = await installed(manager, network="lan", allow_lan=False)
    assert manager.plan(rec).network == "outbound"
    rec = await installed(manager, network="lan", allow_lan=True)
    assert manager.plan(rec).network == "lan"
    driver.manifest_for("other", network="none")
    rec = await installed(manager, "other", network="lan", allow_lan=True, slot=4)
    assert manager.plan(rec).network == "none"


async def test_memory_comes_from_manifest_clamped(manager, driver):
    driver.manifest_for("hello", memory_mb=1024)
    rec = await installed(manager)
    assert manager.plan(rec).memory_mb == 256


async def test_start_waits_for_health(manager, driver):
    await installed(manager)
    out = await manager.start("hello")
    assert out["healthy"] is True and out["desired"] == RUNNING
    plan = driver.started()[0]
    assert plan.token == TOKEN and plan.slot == 3 and plan.time_zone == "America/Vancouver"
    assert json.loads(plan.hub_brand) == {"name": "BDL"}


async def test_start_reports_unhealthy_when_container_dies(manager, driver):
    await installed(manager)
    driver.healthy = False
    orig = driver.start

    def start_then_die(plan):
        orig(plan)
        driver.crash(plan.app_id)

    driver.start = start_then_die
    out = await manager.start("hello")
    assert out["healthy"] is False


async def test_start_unknown_app(manager):
    with pytest.raises(NotFoundError):
        await manager.start("nope")


async def test_driver_start_error_counts_as_failure(manager, driver):
    await installed(manager)
    driver.start_error = "boom"
    with pytest.raises(DriverError):
        await manager.start("hello")
    assert manager.apps["hello"]["failures"] == 1


async def test_crash_backoff_doubles_and_resets_when_stable(manager, driver, clock, cfg):
    await installed(manager)
    await manager.start("hello")
    delays = []
    for _ in range(4):
        driver.crash("hello")
        await manager.reconcile_app("hello")
        rec = manager.apps["hello"]
        delays.append(rec["next_start"] - clock())
        await manager.reconcile_app("hello")  # still backing off
        assert driver.containers["hello"]["running"] is False
        clock.advance(delays[-1] + 0.1)
        await manager.reconcile_app("hello")
        assert driver.containers["hello"]["running"] is True
    assert delays == [cfg.backoff_base * 2 ** i for i in range(4)]
    assert manager.apps["hello"]["last_exit"]["code"] == 1
    manager.apps["hello"]["last_activity"] = clock() + cfg.stable_after
    clock.advance(cfg.stable_after + 1)
    await manager.reconcile_app("hello")
    assert manager.apps["hello"]["failures"] == 0


async def test_dead_companion_restarts_the_app(manager, driver, clock, cfg):
    driver.manifest_for("hello", companions=["go2rtc"])
    await installed(manager)
    await manager.start("hello")
    driver.containers["hello"]["companions"]["go2rtc"] = False
    await manager.reconcile_app("hello")
    rec = manager.apps["hello"]
    assert rec["failures"] == 1 and rec["last_exit"]["companions"] == ["go2rtc"]
    starts = len(driver.started())
    clock.advance(cfg.backoff_base + 0.1)
    await manager.reconcile_app("hello")
    assert len(driver.started()) == starts + 1
    assert driver.containers["hello"]["companions"] == {"go2rtc": True}


async def test_stale_companion_image_restarts_running_app(manager, driver):
    """A re-pulled companion tag (e.g. a bdh-aec fix) reaches running apps without a manual restart."""
    driver.manifest_for("hello", companions=["go2rtc"])
    await installed(manager)
    await manager.start("hello")
    starts = len(driver.started())
    await manager.reconcile_app("hello")
    assert len(driver.started()) == starts
    driver.containers["hello"]["stale"] = ["go2rtc"]
    await manager.reconcile_app("hello")
    assert len(driver.started()) == starts + 1
    assert driver.containers["hello"]["stale"] == []
    assert not manager.apps["hello"].get("failures")
    await manager.reconcile_app("hello")
    assert len(driver.started()) == starts + 1


async def test_changed_spec_restarts_running_app_once(manager, driver):
    """Containers made from an older spec (e.g. a supervisor update changed a
    companion template) are recreated without a manual restart, once."""
    driver.manifest_for("hello", companions=["go2rtc"])
    await installed(manager)
    await manager.start("hello")
    starts = len(driver.started())
    await manager.reconcile_app("hello")
    assert len(driver.started()) == starts
    driver.containers["hello"]["outdated"] = ["go2rtc"]
    await manager.reconcile_app("hello")
    assert len(driver.started()) == starts + 1
    assert not manager.apps["hello"].get("failures")
    await manager.reconcile_app("hello")
    assert len(driver.started()) == starts + 1


async def test_changed_spec_restart_failure_backs_off(manager, driver, clock):
    driver.manifest_for("hello", companions=["go2rtc"])
    await installed(manager)
    await manager.start("hello")
    starts = len(driver.started())
    driver.containers["hello"]["outdated"] = ["app"]
    driver.start_error = "pull failed"
    await manager.reconcile_app("hello")
    await manager.reconcile_app("hello")
    assert len(driver.started()) == starts + 1
    assert manager.apps["hello"]["failures"] == 1
    driver.start_error = None
    clock.advance(manager.cfg.backoff_max + 1)
    await manager.reconcile_app("hello")
    assert len(driver.started()) == starts + 2
    assert driver.containers["hello"]["outdated"] == []


async def test_changed_spec_leaves_stopped_app_alone(manager, driver):
    driver.manifest_for("hello", companions=["go2rtc"])
    await installed(manager)
    await manager.start("hello")
    await manager.stop("hello")
    starts = len(driver.started())
    driver.containers["hello"]["outdated"] = ["go2rtc"]
    await manager.reconcile_app("hello")
    assert len(driver.started()) == starts


async def test_stale_companion_image_leaves_stopped_app_alone(manager, driver):
    driver.manifest_for("hello", companions=["go2rtc"])
    await installed(manager)
    await manager.start("hello")
    await manager.stop("hello")
    starts = len(driver.started())
    driver.containers["hello"]["stale"] = ["go2rtc"]
    await manager.reconcile_app("hello")
    assert len(driver.started()) == starts


async def test_backoff_is_capped(manager, driver, clock, cfg):
    await installed(manager)
    await manager.start("hello")
    manager.apps["hello"]["failures"] = 50
    driver.crash("hello", oom=True)
    await manager.reconcile_app("hello")
    rec = manager.apps["hello"]
    assert rec["next_start"] - clock() == cfg.backoff_max
    assert "out of memory" in rec["error"]


async def test_on_demand_idle_stop_and_activity(manager, driver, clock, cfg):
    await installed(manager)
    await manager.start("hello")
    clock.advance(cfg.idle_timeout - 10)
    assert (await manager.activity("hello"))["running"] is True
    clock.advance(cfg.idle_timeout - 10)
    await manager.reconcile_app("hello")
    assert driver.containers["hello"]["running"] is True
    clock.advance(20)
    await manager.reconcile_app("hello")
    assert driver.containers["hello"]["running"] is False
    assert manager.apps["hello"]["desired"] == IDLE
    await manager.reconcile_app("hello")  # idle apps stay down
    assert driver.containers["hello"]["running"] is False


async def test_restart_gives_on_demand_apps_a_full_idle_window(manager, driver, catalog, clock, cfg):
    await installed(manager)
    await manager.start("hello")
    clock.advance(cfg.idle_timeout - 10)
    again = Manager(cfg, driver, catalog, clock=clock)  # supervisor restarts
    clock.advance(20)
    await again.reconcile_app("hello")
    assert driver.containers["hello"]["running"] is True
    clock.advance(cfg.idle_timeout)
    await again.reconcile_app("hello")
    assert driver.containers["hello"]["running"] is False


async def test_always_apps_start_after_install_and_never_idle(manager, driver, clock, cfg):
    driver.manifest_for("hello", lifecycle="always")
    await installed(manager)
    assert driver.containers["hello"]["running"] is True
    clock.advance(cfg.idle_timeout * 10)
    await manager.reconcile_app("hello")
    assert driver.containers["hello"]["running"] is True


async def test_stopped_apps_are_not_restarted(manager, driver):
    await installed(manager)
    await manager.start("hello")
    await manager.stop("hello")
    assert manager.apps["hello"]["desired"] == STOPPED
    await manager.reconcile_app("hello")
    assert driver.containers["hello"]["running"] is False


async def test_hold_keeps_on_demand_app_up_until_released(manager, driver, catalog, clock, cfg):
    await installed(manager)
    await manager.start("hello")
    manager.hold("hello", "timer-1", clock() + 3 * cfg.idle_timeout, "Pasta")
    clock.advance(2 * cfg.idle_timeout)
    again = Manager(cfg, driver, catalog, clock=clock)  # holds survive a supervisor restart
    await again.reconcile_app("hello")
    assert driver.containers["hello"]["running"] is True
    assert list(again.view(again.apps["hello"])["holds"]) == ["timer-1"]
    again.release("hello", "timer-1")
    clock.advance(cfg.idle_timeout - 10)  # a full idle window after the release
    await again.reconcile_app("hello")
    assert driver.containers["hello"]["running"] is True
    clock.advance(20)
    await again.reconcile_app("hello")
    assert driver.containers["hello"]["running"] is False


async def test_hold_expires_and_is_capped(manager, driver, clock, cfg):
    await installed(manager)
    await manager.start("hello")
    view = manager.hold("hello", "flight", clock() + 7 * 24 * 3600)
    assert view["holds"]["flight"]["until"] == clock() + 24 * 3600
    clock.advance(24 * 3600 + 1)
    assert manager.view(manager.apps["hello"])["holds"] == {}
    await manager.reconcile_app("hello")
    assert driver.containers["hello"]["running"] is False


async def test_hold_count_is_capped(manager):
    await installed(manager)
    for n in range(20):
        manager.hold("hello", f"t{n}", manager.clock() + 60)
    with pytest.raises(ConflictError):
        manager.hold("hello", "t20", manager.clock() + 60)
    manager.hold("hello", "t0", manager.clock() + 120)  # renewing one is fine


async def test_scheduled_wake_starts_idle_app_once(manager, driver, clock, cfg):
    await installed(manager)
    manager.wake_at("hello", "AS341", clock() + 3600, "AS 341 to SFO")
    await manager.run_wakes()
    assert not driver.containers.get("hello", {}).get("running")
    clock.advance(3601)
    await manager.run_wakes()
    await settle(manager)
    assert driver.containers["hello"]["running"] is True
    assert manager.apps["hello"]["wakes"] == {}
    await manager.stop("hello", desired=IDLE)
    await manager.run_wakes()
    assert driver.containers["hello"]["running"] is False


async def test_scheduled_wake_leaves_admin_stopped_app_alone(manager, driver, clock):
    await installed(manager)
    await manager.start("hello")
    await manager.stop("hello")
    manager.wake_at("hello", "w", clock() + 10)
    clock.advance(11)
    await manager.run_wakes()
    assert driver.containers["hello"]["running"] is False
    assert manager.apps["hello"]["wakes"] == {}


async def test_upgrade_restarts_running_app(manager, driver):
    await installed(manager)
    await manager.start("hello")
    await installed(manager, version="1.1.0")
    plan = driver.started()[-1]
    assert plan.version == "1.1.0" and plan.image == image_for("hello", "1.1.0")


async def test_upgrade_snapshots_data_keeps_previous_and_gcs(manager, driver):
    await installed(manager)
    await manager.start("hello")
    v1, v1_id = image_for("hello", "1.0.0"), driver.image_id(image_for("hello", "1.0.0"))
    driver.calls.clear()
    rec = await installed(manager, version="1.1.0")
    names = [c[0] for c in driver.calls]
    # Stop before the snapshot so /data is quiescent; snapshot with the old image.
    assert names.index("stop") < names.index("snapshot") < names.index("gc") < names.index("start")
    assert ("snapshot", "hello", v1) in driver.calls
    assert rec["previous"]["version"] == "1.0.0" and rec["previous"]["snapshot"] is True
    # GC keeps both the current and the N-1 image.
    keep = driver.named("gc")[-1][2]
    assert {v1_id, rec["image_id"]} <= keep and driver.removed_images == []
    await installed(manager, version="1.2.0")
    assert driver.removed_images == [v1_id]
    assert manager.view(manager.apps["hello"])["previous_version"] == "1.1.0"


async def test_failed_upgrade_keeps_old_version_running(manager, driver):
    await installed(manager)
    await manager.start("hello")
    driver.snapshot_error = "disk full"
    rec = await installed(manager, version="1.1.0")
    assert rec["status"] == FAILED and "disk full" in rec["error"]
    assert rec["installed_version"] == "1.0.0" and rec["upgrade"] is None
    assert driver.containers["hello"]["running"] is True
    assert driver.started()[-1].version == "1.0.0"


async def test_interrupted_upgrade_resumes(manager, cfg, driver, catalog, verifier, clock):
    await installed(manager)
    rec = manager.apps["hello"]
    v2 = image_for("hello", "1.1.0")
    # Simulate a supervisor restart after the attestation check, before the pull.
    rec.update(version="1.1.0", status=INSTALLING,
               upgrade={"version": "1.1.0", "image": v2, "base": "b", "build": "", "stage": "verified"})
    manager.save()
    again = Manager(cfg, driver, catalog, verifier, clock=clock)
    await again.reconcile_app("hello")  # leaves a mid-upgrade app alone
    verifier.verified.clear()
    await again.resume()
    await settle(again)
    rec = again.apps["hello"]
    assert rec["status"] == INSTALLED and rec["image"] == v2 and rec["upgrade"] is None
    assert verifier.verified == []  # the attestation stage was already done
    assert rec["previous"]["version"] == "1.0.0"


async def test_rollback_restores_snapshot_and_previous_image(manager, driver, catalog, clock):
    await installed(manager)
    await manager.start("hello")
    with pytest.raises(ConflictError):
        await manager.rollback("hello")
    await installed(manager, version="1.1.0")
    view = await manager.rollback("hello")
    v1 = image_for("hello", "1.0.0")
    assert ("restore", "hello", v1) in driver.calls
    assert view["installed_version"] == "1.0.0" and view["rollback_available"] is False
    assert driver.started()[-1].image == v1
    with pytest.raises(ConflictError):
        await manager.rollback("hello")  # the snapshot is spent
    # Catalog polls leave a rolled-back app alone; the next hub PUT upgrades it again.
    assert view["pinned"] is True
    catalog.builds["hello"] = "rebuilt"
    clock.now = local_ts("2026-12-05 03:10")
    assert (await manager.poll_catalog())["rebuild_available"] == ["hello"]
    assert manager.apps["hello"]["image"] == v1
    assert (await installed(manager, version="1.1.0"))["installed_version"] == "1.1.0"


async def test_offline_catalog_keeps_installed_app(manager, driver, catalog):
    await installed(manager)
    await manager.start("hello")
    catalog.error = CatalogError("cannot fetch the catalog: offline")
    rec = await installed(manager, token="cd" * 32)
    assert rec["status"] == INSTALLED and rec["error"] == ""
    assert driver.started()[-1].token == "cd" * 32


async def test_token_change_restarts_running_app(manager, driver):
    await installed(manager)
    await manager.start("hello")
    await installed(manager, token="cd" * 32)
    assert driver.started()[-1].token == "cd" * 32


async def test_delete(manager, driver):
    await installed(manager)
    await manager.delete("hello", purge_data=True)
    assert "hello" not in manager.apps
    assert ("remove", "hello", True) in driver.calls
    assert driver.named("gc")[-1] == ("gc", "hello", frozenset())
    with pytest.raises(NotFoundError):
        await manager.delete("hello")


async def test_catalog_poll_applies_rebuilds_in_the_window(manager, driver, catalog, clock):
    await installed(manager)
    await manager.start("hello")
    clock.now = local_ts("2026-12-05 03:10")
    assert await manager.poll_catalog() == {"rebuild_available": []}
    catalog.builds["hello"] = "base-bump"
    assert await manager.poll_catalog() == {"rebuild_available": []}  # found and applied
    assert driver.started()[-1].image == image_for("hello", "1.0.0", "base-bump")
    assert manager.apps["hello"]["previous"]["image"] == image_for("hello", "1.0.0")


async def test_first_tick_after_restart_polls_catalog(manager, cfg, driver, catalog, verifier, clock):
    """A restart (e.g. Watchtower) polls at once but only detects; the next poll applies."""
    await installed(manager)
    catalog.builds["hello"] = "base-bump"
    clock.now = local_ts("2026-12-05 03:05")
    restarted = Manager(cfg, driver, catalog, verifier, clock=clock)
    await restarted.tick(1000.0)
    await settle(restarted)
    rec = restarted.apps["hello"]
    assert rec["image"] == image_for("hello", "1.0.0") and rec["rebuild_available"] is True
    assert rec["last_catalog_poll"] == clock.now
    await restarted.tick(1000.0 + cfg.catalog_poll_interval / 2)
    await settle(restarted)
    assert restarted.apps["hello"]["image"] == image_for("hello", "1.0.0")
    await restarted.tick(1001.0 + cfg.catalog_poll_interval)
    await settle(restarted)
    assert restarted.apps["hello"]["image"] == image_for("hello", "1.0.0", "base-bump")


async def test_prepare_failure_is_kept(manager, driver):
    def boom():
        raise DriverError("firewall missing")

    driver.prepare = boom
    assert await manager.prepare() is False
    assert manager.prepare_error == "firewall missing"


async def test_companion_images_refresh_between_prepares(manager, driver, cfg):
    """A new companion image (e.g. a bdh-aec fix) is pulled within minutes, not at the next hourly prepare()."""
    assert cfg.companion_refresh_interval < cfg.firewall_interval

    def refreshes():
        return driver.calls.count(("refresh_companions",))

    await manager.tick(1000.0)
    assert driver.calls.count(("prepare",)) == 1
    await manager.tick(1000.0 + cfg.companion_refresh_interval / 2)
    assert refreshes() == 0
    await manager.tick(1001.0 + cfg.companion_refresh_interval)
    assert refreshes() == 1
    assert driver.calls.count(("prepare",)) == 1


async def test_companion_refresh_failure_keeps_the_loop_alive(manager, driver, cfg):
    def boom():
        raise DriverError("registry down")

    await manager.tick(1000.0)
    driver.refresh_companions = boom
    await manager.tick(1001.0 + cfg.companion_refresh_interval)

NEW_PREFIX = "ghcr.io/blackdiamondhub/"


def moved(catalog, image=True, base=True, prefix=NEW_PREFIX):
    """Rewrite the catalog so the same digests are named under ``prefix`` (an org rename)."""
    original = catalog.image

    def image_(app_id, version, hub_api, force=True, hub_level=0):
        ref = original(app_id, version, hub_api, force, hub_level)
        swap = lambda name: prefix + name[len(PREFIX):]  # noqa: E731
        return ImageRef(ref.version, swap(ref.image) if image else ref.image,
                        swap(ref.base) if base else ref.base, ref.build)

    catalog.image = image_


@pytest.mark.parametrize(("image", "base"), [(True, True), (True, False), (False, True)])
async def test_prefix_only_catalog_change_is_not_an_upgrade(manager, cfg, driver, catalog, verifier, clock,
                                                           image, base):
    await installed(manager, version="1.0.0")
    await installed(manager, version="1.1.0")
    await manager.start("hello")
    before = json.loads(json.dumps(manager.apps["hello"]))
    driver.calls.clear()
    verifier.verified.clear()
    moved(catalog, image=image, base=base)
    assert await manager.poll_catalog() == {"rebuild_available": []}
    assert manager.apps["hello"]["rebuild_available"] is False
    rec = await installed(manager, version="1.1.0")
    await manager.reconcile_app("hello")
    assert [c[0] for c in driver.calls if c[0] in ("stop", "start", "pull", "snapshot", "restore", "gc")] == []
    assert verifier.verified == []
    if image:
        assert rec["image"] == NEW_PREFIX + before["image"][len(PREFIX):]
    if base:
        assert rec["base"] == NEW_PREFIX + before["base"][len(PREFIX):]
    assert rec["image_id"] == before["image_id"] and rec["previous"] == before["previous"]
    assert rec["status"] == INSTALLED and rec["upgrade"] is None and driver.containers["hello"]["running"]
    # ...and it is persisted.
    saved = json.load(open(os.path.join(cfg.state_dir, "apps.json")))["apps"]["hello"]
    assert (saved["image"], saved["base"]) == (rec["image"], rec["base"])
    # A real rebuild under the new prefix is still an upgrade.
    catalog.builds["hello"] = "rebuilt"
    clock.now = local_ts("2026-12-05 03:10")
    assert await manager.poll_catalog() == {"rebuild_available": []}  # found and applied
    want = (NEW_PREFIX if image else PREFIX) + image_for("hello", "1.1.0", "rebuilt")[len(PREFIX):]
    assert driver.started()[-1].image == want


async def test_prefix_change_outside_accepted_prefixes_is_refused(manager, driver, catalog):
    await installed(manager)
    driver.calls.clear()
    moved(catalog, prefix="ghcr.io/evil/")
    rec = await installed(manager)
    # Not a rename, so not adopted: to the supervisor it's a new build, which a
    # PUT never applies (and the real catalog refuses the foreign prefix).
    assert not driver.named("pull")
    assert rec["image"].startswith(PREFIX)
    await manager.poll_catalog(apply=False)
    assert rec["rebuild_available"] is True


async def test_any_prefix_only_catalog_rewrite_is_a_no_op_for_every_installed_app(
        manager, cfg, driver, catalog, verifier):
    """The whole class: moving every app's image and base between accepted prefixes,
    in either direction and in any mix, never stops, pulls, verifies or restarts anything."""
    apps = {"hello": "1.0.0", "cams": "2.1.0", "lights": "0.3.0", "music": "1.4.2"}
    for slot, (app_id, version) in enumerate(apps.items(), start=1):
        await installed(manager, app_id, version=version, slot=slot)
        if app_id != "music":
            await manager.start(app_id)
    original = catalog.image
    prefixes = cfg.accepted_prefixes
    assert NEW_PREFIX in prefixes and PREFIX in prefixes
    combos = list(itertools.product(prefixes, repeat=2))
    for round_, combo in enumerate(combos * 2):
        driver.calls.clear()
        verifier.verified.clear()

        def image_(app_id, version, hub_api, force=True, hub_level=0, combo=combo, round_=round_):
            ref = original(app_id, version, hub_api, force, hub_level)
            i = (list(apps).index(app_id) + round_) % len(combos)
            img_p, base_p = combos[i] if app_id != "hello" else combo
            return ImageRef(ref.version, img_p + ref.image[len(PREFIX):], base_p + ref.base[len(PREFIX):],
                            ref.build)

        catalog.image = image_
        assert await manager.poll_catalog() == {"rebuild_available": []}
        for app_id in apps:
            await manager._sync(app_id)
            await manager.reconcile_app(app_id)
            rec = manager.apps[app_id]
            want = image_(app_id, apps[app_id], 2)
            assert (rec["image"], rec["base"]) == (want.image, want.base)
            assert rec["installed_version"] == apps[app_id] and rec["status"] == INSTALLED
        assert [c for c in driver.calls if c[0] in ("stop", "start", "pull", "snapshot", "restore", "gc")] == []
        assert verifier.verified == []
