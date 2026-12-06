"""Hub M2: a build and its credential are paired before the container starts.

The hub mints an app's token for one build (by digest) and names that build in
every request that changes the image (``expect_image``). The supervisor resolves
the build and refuses a mismatch before it records, creates or starts anything
(409 ``image_mismatch``); the build it stages is exactly the one checked, so the
catalog is never resolved again before the pull. A build never runs another
build's token: a failed install puts the running build's token back with it, and
a rollback switches the token in the same write as the image. Apps whose builds
the hub drives (``hub_builds``: appliance connectors) are never rebuilt by the
nightly pass, which only reports the new build.
"""
import asyncio
import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from bdh_supervisor.catalog import CatalogError
from bdh_supervisor.driver import DriverError
from bdh_supervisor.manager import (
    INSPECT_WORKERS,
    INSTALLED,
    ConflictError,
    Manager,
    RequestError,
    StateUnknown,
)

from .conftest import image_for
from .test_dispatch import SIGNED, forwards
from .test_manager import installed, request, settle
from .test_rebuild import NEW, OLD, night, pulls, rebuilt

NEW_TOKEN = "cd" * 32
V2 = image_for("hello", "2.0.0")


@pytest.fixture
def manager(cfg, driver, catalog, verifier, clock):
    return Manager(cfg, driver, catalog, verifier, clock=clock)


def snapshot(rec):
    return json.loads(json.dumps(rec))


def tokens_started(driver, app_id="hello"):
    return [(c[1].image, c[1].token) for c in driver.named("start") if c[1].app_id == app_id]


# -- install / upgrade: refused before anything changes ------------------------------------------

async def test_a_fresh_install_of_another_build_than_minted_for_creates_nothing(manager, driver, catalog):
    """The hub minted for build X; the catalog moved to Y before the supervisor resolved it."""
    minted_for = image_for("hello", "1.0.0")
    catalog.builds["hello"] = "rebuilt"
    with pytest.raises(RequestError) as err:
        await manager.put("hello", request(expect_image=minted_for, generation=7))
    assert (err.value.status, err.value.kind) == (409, "image_mismatch")
    await settle(manager)
    assert "hello" not in manager.apps and driver.calls == []


async def test_an_upgrade_to_another_build_than_minted_for_changes_nothing(manager, driver, catalog):
    rec = await installed(manager, generation=5)
    await manager.start("hello", wait=False)
    before, calls = snapshot(rec), len(driver.calls)
    catalog.builds["hello"] = "rebuilt"  # 2.0.0's catalog build changed after the hub minted for V2
    with pytest.raises(RequestError) as err:
        await manager.put("hello", request(version="2.0.0", token=NEW_TOKEN, generation=6, expect_image=V2))
    assert (err.value.status, err.value.kind) == (409, "image_mismatch")
    await settle(manager)
    assert snapshot(manager.apps["hello"]) == before  # token, generation, version: all as they were
    assert driver.calls[calls:] == []  # nothing pulled, stopped or started


async def test_the_build_checked_is_the_one_installed_even_if_the_catalog_moves_after(
        manager, driver, catalog):
    """Resolved once, under the lock, and staged: the sync never asks the catalog again."""
    rec = await installed(manager, generation=5)
    await manager.start("hello", wait=False)
    await manager.put("hello", request(version="2.0.0", token=NEW_TOKEN, generation=6, expect_image=V2))
    catalog.builds["hello"] = "rebuilt"  # moves before the background sync runs
    await settle(manager)
    assert (rec["image"], rec["token"], rec["generation"], rec["status"]) == (V2, NEW_TOKEN, 6, INSTALLED)
    assert tokens_started(driver)[-1] == (V2, NEW_TOKEN)


async def test_nothing_starts_the_old_build_with_the_new_token_while_staged(manager, driver, catalog):
    await installed(manager, generation=5)
    await manager.put("hello", request(version="2.0.0", token=NEW_TOKEN, generation=6, expect_image=V2))
    with pytest.raises(ConflictError, match="being upgraded"):
        await manager.start("hello", wait=False)
    await settle(manager)
    assert all(token == NEW_TOKEN for image, token in tokens_started(driver) if image == V2)
    assert all(token != NEW_TOKEN for image, token in tokens_started(driver) if image != V2)


async def test_a_failed_upgrade_puts_the_old_token_back_with_the_old_build(manager, driver, catalog):
    old_token = request()["token"]
    rec = await installed(manager, generation=5)
    await manager.start("hello", wait=False)
    driver.pull_error = "registry down"
    await manager.put("hello", request(version="2.0.0", token=NEW_TOKEN, generation=6, expect_image=V2))
    await settle(manager)
    assert (rec["image"], rec["token"], rec["generation"]) == (OLD, old_token, 5)
    assert all(image == OLD and token == old_token for image, token in tokens_started(driver))


async def test_negative_control_without_the_revert_the_old_build_restarts_on_the_new_token(
        manager, driver, catalog, monkeypatch):
    monkeypatch.setattr(Manager, "_keep_revert", staticmethod(lambda rec, up, before: None))
    rec = await installed(manager, generation=5)
    await manager.start("hello", wait=False)
    driver.pull_error = "registry down"
    await manager.put("hello", request(version="2.0.0", token=NEW_TOKEN, generation=6, expect_image=V2))
    await settle(manager)
    assert rec["image"] == OLD and rec["token"] == NEW_TOKEN  # the pairing this guards against


async def test_a_same_version_install_names_the_build_that_runs(manager, driver, catalog):
    """An install of the same version never pulls a new build of itself, so the build the hub pairs a
    token with must be the running one."""
    rec = await installed(manager, generation=5)
    catalog.builds["hello"] = "rebuilt"
    with pytest.raises(RequestError) as err:
        await manager.put("hello", request(token=NEW_TOKEN, generation=6, expect_image=NEW))
    assert err.value.kind == "image_mismatch" and rec["token"] != NEW_TOKEN
    await manager.put("hello", request(token=NEW_TOKEN, generation=6, expect_image=OLD))
    await settle(manager)
    assert (rec["image"], rec["token"], rec["generation"]) == (OLD, NEW_TOKEN, 6)


async def test_an_unreadable_catalog_refuses_a_paired_install(manager, driver, catalog):
    await installed(manager)
    catalog.error = CatalogError("offline")
    with pytest.raises(RequestError) as err:
        await manager.put("hello", request(version="2.0.0", token=NEW_TOKEN, expect_image=V2))
    assert (err.value.status, err.value.kind) == (503, "catalog_unavailable")


async def test_a_paired_rebuild_reverts_the_token_when_the_build_fails(manager, driver, catalog, verifier):
    from bdh_supervisor.attest import AttestationError

    rec = await rebuilt(manager, catalog, generation=5)
    old_token = rec["token"]
    verifier.error = AttestationError("bad signature")
    await manager.put("hello", request(mode="rebuild", token=NEW_TOKEN, generation=6, expect_image=NEW))
    await settle(manager)
    assert (rec["image"], rec["token"], rec["generation"]) == (OLD, old_token, 5)
    assert rec["rebuild_failed"]["image"] == NEW


# -- the hub drives a connector's builds -----------------------------------------------------------

async def test_the_nightly_pass_only_reports_a_hub_driven_build(manager, driver, catalog, clock):
    rec = await rebuilt(manager, catalog, hub_builds=True, generation=5, expect_image=OLD)
    starts = len(driver.started())
    assert await night(manager, clock) == {"rebuild_available": ["hello"]}
    assert rec["image"] == OLD and pulls(driver) == [OLD] and len(driver.started()) == starts
    assert rec["rebuild_available"] is True and manager.view(rec)["hub_builds"] is True
    # The hub's update: minted first, then the build named with its token.
    await manager.put("hello", request(mode="rebuild", token=NEW_TOKEN, generation=6, expect_image=NEW))
    await settle(manager)
    assert (rec["image"], rec["token"], rec["generation"]) == (NEW, NEW_TOKEN, 6)
    assert tokens_started(driver)[-1] == (NEW, NEW_TOKEN)


async def test_negative_control_an_unflagged_app_is_swapped_on_its_old_token(manager, driver, catalog, clock):
    rec = await rebuilt(manager, catalog, generation=5)
    old_token = rec["token"]
    await night(manager, clock)
    assert rec["image"] == NEW and tokens_started(driver)[-1] == (NEW, old_token)


async def test_a_hub_driven_build_change_must_name_its_build(manager, driver, catalog):
    await rebuilt(manager, catalog, hub_builds=True, generation=5, expect_image=OLD)
    for req in (request(mode="rebuild", token=NEW_TOKEN), request(version="2.0.0", token=NEW_TOKEN),
                # The build named but not the generation minted for it: refused too.
                request(mode="rebuild", token=NEW_TOKEN, expect_image=NEW),
                request(version="2.0.0", token=NEW_TOKEN, expect_image=V2)):
        with pytest.raises(RequestError) as err:
            await manager.put("hello", req)
        assert (err.value.status, err.value.kind) == (400, "expect_image_required")
    # The flag is kept until the hub says otherwise (None keeps it).
    await manager.put("hello", request(mode="settings"))
    assert manager.apps["hello"]["hub_builds"] is True


async def rolled_forward(manager, catalog, **kw):
    if kw.get("hub_builds"):
        kw["expect_image"] = OLD
    rec = await rebuilt(manager, catalog, generation=5, **kw)
    await manager.put("hello", request(mode="rebuild", token=NEW_TOKEN, generation=6, expect_image=NEW))
    await settle(manager)
    assert rec["image"] == NEW and rec["previous"]["image"] == OLD
    return rec


async def test_a_rollback_switches_the_token_with_the_image(manager, driver, catalog):
    old_token = request()["token"]
    rec = await rolled_forward(manager, catalog, hub_builds=True)
    with pytest.raises(RequestError) as err:
        await manager.rollback("hello")
    assert err.value.kind == "expect_image_required" and rec["image"] == NEW
    stops = len(driver.named("stop"))
    with pytest.raises(RequestError) as err:
        await manager.rollback("hello", NEW, 5, old_token)  # not the previous build
    assert err.value.kind == "image_mismatch" and len(driver.named("stop")) == stops
    assert (rec["image"], rec["token"]) == (NEW, NEW_TOKEN)
    await manager.rollback("hello", OLD, 5, old_token)
    await settle(manager)
    assert (rec["image"], rec["token"], rec["generation"]) == (OLD, old_token, 5)
    assert tokens_started(driver)[-1] == (OLD, old_token)


async def test_a_failed_restore_keeps_the_token_with_the_build_that_stays(manager, driver, catalog):
    old_token = request()["token"]
    rec = await rolled_forward(manager, catalog, hub_builds=True)

    def broken(app_id, image):
        raise DriverError("restore failed")

    driver.restore = broken
    with pytest.raises(DriverError):
        await manager.rollback("hello", OLD, 5, old_token)
    assert (rec["image"], rec["token"]) == (NEW, NEW_TOKEN)


async def test_an_unflagged_app_still_rolls_back_without_a_body(manager, driver, catalog):
    rec = await rolled_forward(manager, catalog)
    await manager.rollback("hello")
    assert rec["image"] == OLD


async def test_a_connector_rollback_must_name_the_generation(manager, driver, catalog):
    old_token = request()["token"]
    rec = await rolled_forward(manager, catalog, hub_builds=True)
    with pytest.raises(RequestError) as err:
        await manager.rollback("hello", OLD, None, old_token)
    assert (err.value.status, err.value.kind) == (400, "expect_image_required")
    assert (rec["image"], rec["token"]) == (NEW, NEW_TOKEN)


# -- item 1: no unpinned path for a connector, ever ------------------------------------------------

CONNECTOR = {"permissions": ["appliances.report"]}


async def test_an_unpinned_fresh_connector_install_records_nothing(manager, driver, catalog):
    """An older hub (or a request that lost its pin) asks for a connector: refused before it exists."""
    with pytest.raises(RequestError) as err:
        await manager.put("hello", request(hub_builds=True, generation=3))
    assert (err.value.status, err.value.kind) == (400, "expect_image_required")
    await settle(manager)
    assert "hello" not in manager.apps and driver.calls == []


async def test_the_catalog_names_a_connector_the_hub_didnt_flag(manager, driver, catalog, monkeypatch):
    """A hub that doesn't send hub_builds at all (an old hub): the catalog entry decides."""
    entry = {"version": "1.0.0", **CONNECTOR}
    monkeypatch.setattr(catalog, "load", lambda force=False: {"apps": {"hello": {"versions": [entry]}}})
    with pytest.raises(RequestError) as err:
        await manager.put("hello", request())
    assert err.value.kind == "expect_image_required" and "hello" not in manager.apps


async def test_the_pulled_manifest_stops_an_unpinned_connector_before_it_runs(manager, driver, catalog):
    """Neither the request nor the catalog showed a connector: the pulled manifest does, so nothing is
    started and the record is hub-driven from then on."""
    driver.manifest_for("hello", **CONNECTOR)
    await manager.put("hello", request())
    await settle(manager)
    rec = manager.apps["hello"]
    assert rec["status"] == "failed" and not rec["image"] and driver.started() == []
    assert rec["hub_builds"] is True


async def test_an_unsynced_connector_is_hub_driven_from_first_load(cfg, driver, catalog, verifier, clock):
    """A connector the hub's periodic sync hasn't flagged yet (a supervisor deployed before the hub,
    or a record from before M2): flagged when the state is loaded, never swapped by the nightly pass,
    and an unpinned version change is refused."""
    first = Manager(cfg, driver, catalog, verifier, clock=clock)
    # Installed the way an older supervisor did: no hub_builds, no pin.
    rec = await installed(first)
    rec["manifest"]["permissions"], rec["hub_builds"] = ["appliances.report"], False
    first.save()
    manager = Manager(cfg, driver, catalog, verifier, clock=clock)
    rec = manager.apps["hello"]
    assert rec["hub_builds"] is True
    await manager.start("hello", wait=False)
    catalog.builds["hello"] = "rebuilt"
    starts = len(driver.started())
    assert await night(manager, clock) == {"rebuild_available": ["hello"]}
    assert rec["image"] == OLD and len(driver.started()) == starts
    with pytest.raises(RequestError) as err:
        await manager.put("hello", request(version="2.0.0", token=NEW_TOKEN))
    assert (err.value.status, err.value.kind) == (400, "expect_image_required")


async def test_negative_control_without_the_load_flag_the_nightly_pass_swaps_it(
        cfg, driver, catalog, verifier, clock, monkeypatch):
    from bdh_supervisor import manager as m

    first = Manager(cfg, driver, catalog, verifier, clock=clock)
    rec = await installed(first)
    rec["hub_builds"] = False
    first.save()
    monkeypatch.setattr(m, "reports_appliances", lambda manifest: False)  # no connector detection
    driver.manifest_for("hello", **CONNECTOR)  # not on the record: what an unflagged gate sees
    manager = Manager(cfg, driver, catalog, verifier, clock=clock)
    await manager.start("hello", wait=False)
    catalog.builds["hello"] = "rebuilt"
    await night(manager, clock)
    assert manager.apps["hello"]["image"] == NEW  # swapped on its old token: the bug this guards


async def test_a_resumed_upgrade_the_hub_never_named_fails_closed(cfg, driver, catalog, verifier, clock):
    """An upgrade staged by an older supervisor (no ``paired`` mark) for a connector: never finished
    after a restart; the running build keeps its own token."""
    first = Manager(cfg, driver, catalog, verifier, clock=clock)
    rec = await installed(first, hub_builds=True, generation=5, expect_image=OLD)
    old_token = rec["token"]
    rec["upgrade"] = {"version": "1.0.0", "image": NEW, "base": "", "build": "rebuilt", "stage": "pending",
                      "rebuild": True, "revert": {"token": old_token, "generation": 5}}
    rec["token"], rec["generation"] = NEW_TOKEN, 6
    first.save()
    manager = Manager(cfg, driver, catalog, verifier, clock=clock)
    await manager._sync("hello")
    rec = manager.apps["hello"]
    assert (rec["image"], rec["token"], rec["generation"]) == (OLD, old_token, 5)
    assert pulls(driver).count(NEW) == 0


# -- item 2: a token or generation write names the build it is for -------------------------------

async def test_a_connector_token_write_must_name_its_build(manager, driver, catalog):
    rec = await installed(manager, hub_builds=True, generation=5, expect_image=OLD)
    before = snapshot(rec)
    for req in (request(mode="settings", token=NEW_TOKEN, generation=6),
                request(mode="settings", token=NEW_TOKEN, expect_image=OLD),  # no generation
                request(mode="settings", generation=6)):  # the generation alone changes too
        with pytest.raises(RequestError) as err:
            await manager.put("hello", req)
        assert (err.value.status, err.value.kind) == (400, "expect_image_required")
    # Another build than the one that will run (B's token while A runs): nothing changes.
    with pytest.raises(RequestError) as err:
        await manager.put("hello", request(mode="settings", token=NEW_TOKEN, generation=6, expect_image=V2))
    assert (err.value.status, err.value.kind) == (409, "image_mismatch")
    assert snapshot(rec) == before
    # The running build, with the generation minted for it: applied.
    await manager.put("hello", request(mode="settings", token=NEW_TOKEN, generation=6, expect_image=OLD))
    assert (rec["token"], rec["generation"]) == (NEW_TOKEN, 6)
    # Settings that leave the token alone need no pin (auto-update, time zone).
    await manager.put("hello", request(mode="settings", token=NEW_TOKEN, auto_update=False))
    assert rec["auto_update"] is False


async def test_a_token_write_while_a_build_is_staged_is_for_the_staged_build(manager, driver, catalog):
    """An interrupted update: B is staged, A runs. A token for A would run on B once B starts; a token
    for B is kept with B, and A gets its own back if B fails."""
    rec = await installed(manager, hub_builds=True, generation=5, expect_image=OLD)
    old_token = rec["token"]
    driver.pull_error = "registry down"
    await manager.put("hello", request(version="2.0.0", token=NEW_TOKEN, generation=6, expect_image=V2))
    assert rec["upgrade"]["image"] == V2
    third = "ef" * 32
    with pytest.raises(RequestError) as err:
        await manager.put("hello", request(mode="settings", token=third, generation=7, expect_image=OLD))
    assert err.value.kind == "image_mismatch" and (rec["token"], rec["generation"]) == (NEW_TOKEN, 6)
    await settle(manager)
    # B never went live: A runs with A's token.
    assert (rec["image"], rec["token"], rec["generation"]) == (OLD, old_token, 5)


async def test_a_retried_settings_after_a_lost_reply_is_idempotent(manager, driver, catalog):
    """The hub resends exactly the same paired write: accepted again, nothing else changes."""
    rec = await installed(manager, hub_builds=True, generation=5, expect_image=OLD)
    req = request(mode="settings", token=NEW_TOKEN, generation=6, expect_image=OLD)
    await manager.put("hello", req)
    after = snapshot(rec)
    await manager.put("hello", req)
    assert snapshot(rec) == after
    # A retry naming a build that never went live (the hub thought B was running): refused.
    with pytest.raises(RequestError) as err:
        await manager.put("hello", request(mode="settings", token="ef" * 32, generation=7, expect_image=NEW))
    assert err.value.kind == "image_mismatch" and snapshot(rec) == after


async def test_negative_control_an_unchecked_settings_write_pairs_a_with_bs_token(
        manager, driver, catalog, monkeypatch):
    monkeypatch.setattr(Manager, "_check_token_write", lambda *a, **k: None)
    rec = await installed(manager, hub_builds=True, generation=5, expect_image=OLD)
    await manager.put("hello", request(mode="settings", token=NEW_TOKEN, generation=6, expect_image=V2))
    assert (rec["image"], rec["token"]) == (OLD, NEW_TOKEN)  # A running with B's token


# -- inspections can't starve container changes --------------------------------------------------

class _Stall:
    """``driver.state`` that hangs every call until released."""

    def __init__(self, driver):
        self.real = driver.state
        self.go = threading.Event()
        self.entered = 0
        self.lock = threading.Lock()

    def __call__(self, app_id, plan=None):
        with self.lock:
            self.entered += 1
        self.go.wait(30)
        return self.real(app_id, plan)


@pytest.mark.parametrize("change", ["stop", "update", "uninstall"])
async def test_stalled_inspections_never_starve_stop_update_or_uninstall(
        manager, driver, catalog, clock, change):
    await rebuilt(manager, catalog)
    stall = _Stall(driver)
    driver.state = stall
    try:
        for _ in range(INSPECT_WORKERS):  # each times out and lets the lock go; its thread stays stalled
            with pytest.raises(DriverError, match="nothing sent"):
                await manager.dispatch("hello", OLD, "POST", "/x", SIGNED, b"", 1)
        assert stall.entered == INSPECT_WORKERS and manager.inspections_full()
        # The pool is full of stalled inspections: the next call fails fast, never queued.
        start = time.monotonic()
        for _ in range(5):
            with pytest.raises(StateUnknown) as err:
                await manager.dispatch("hello", OLD, "POST", "/x", SIGNED, b"", 5)
            assert "backed up" in err.value.why
        assert time.monotonic() - start < 0.5
        start = time.monotonic()
        if change == "stop":
            await asyncio.wait_for(manager.stop("hello"), 3)
            assert not driver.containers["hello"]["running"]
        elif change == "update":
            await asyncio.wait_for(night(manager, clock), 3)
            assert manager.apps["hello"]["image"] == NEW
        else:
            await asyncio.wait_for(manager.delete("hello"), 3)
            assert "hello" not in manager.apps
        assert time.monotonic() - start < 2
        assert forwards(driver) == []
    finally:
        stall.go.set()
    for _ in range(100):
        if not manager.inspections_full():
            break
        await asyncio.sleep(0.05)
    assert not manager.inspections_full()


async def test_the_reconcile_loop_skips_an_app_while_inspections_are_backed_up(manager, driver, catalog):
    await rebuilt(manager, catalog)
    stall = _Stall(driver)
    driver.state = stall
    try:
        for _ in range(INSPECT_WORKERS):
            with pytest.raises(DriverError):
                await manager.dispatch("hello", OLD, "POST", "/x", SIGNED, b"", 1)
        await asyncio.wait_for(manager.reconcile_app("hello"), 1)
        assert not manager.lock("hello").locked()
        await asyncio.wait_for(manager.stop("hello"), 2)
    finally:
        stall.go.set()


async def test_negative_control_inspections_on_the_lifecycle_pool_starve_a_stop(
        manager, driver, catalog, monkeypatch):
    """The class: inspections sharing the pool stop/update/uninstall use. With the default executor
    as that shared pool (2 threads) and inspections on it, two stalled ones keep a stop waiting."""
    await rebuilt(manager, catalog)
    loop = asyncio.get_running_loop()
    loop.set_default_executor(ThreadPoolExecutor(2))

    async def shared(app_id, fn, *args, timeout=None, fail_fast=False):
        return await asyncio.wait_for(asyncio.to_thread(fn, *args), timeout)

    monkeypatch.setattr(manager, "_inspect", shared)
    stall = _Stall(driver)
    driver.state = stall
    try:
        for _ in range(2):
            with pytest.raises(DriverError):
                await manager.dispatch("hello", OLD, "POST", "/x", SIGNED, b"", 1)
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(manager.stop("hello"), 1.5)
    finally:
        stall.go.set()
    await asyncio.sleep(0.2)


# -- a settled read: what runs once a rollback or update whose reply was lost has finished ----------

async def test_a_settled_read_waits_for_a_running_rollback(manager, driver, catalog):
    """The hub lost a rollback's reply and asks what runs before undoing its pairing. A plain read
    can still show the newer build while the restore runs; a settled one answers only after it."""
    old_token = request()["token"]
    rec = await rolled_forward(manager, catalog, hub_builds=True)
    gate = threading.Event()
    restore = driver.restore

    def slow(app_id, image):
        gate.wait(5)
        return restore(app_id, image)

    driver.restore = slow
    rolling = asyncio.create_task(manager.rollback("hello", OLD, 5, old_token))
    await asyncio.sleep(0.05)
    assert (await manager.status("hello"))["image"] == NEW  # mid-restore: not final
    reading = asyncio.create_task(manager.status("hello", settled=True))
    await asyncio.sleep(0.05)
    assert not reading.done()
    gate.set()
    await rolling
    view = await reading
    assert (view["image"], view["generation"], view["settled"]) == (OLD, 5, True)
    assert rec["image"] == OLD


async def test_a_settled_read_of_an_app_that_stays_busy_is_unknown(manager, driver, catalog, monkeypatch):
    from bdh_supervisor import manager as m

    await rolled_forward(manager, catalog, hub_builds=True)
    monkeypatch.setattr(m, "SETTLE_TIMEOUT", 0.05)
    lock = manager.lock("hello")
    await lock.acquire()
    try:
        with pytest.raises(StateUnknown):
            await manager.status("hello", settled=True)
    finally:
        lock.release()
    assert (await manager.status("hello", settled=True))["settled"] is True
    assert "settled" not in await manager.status("hello")
