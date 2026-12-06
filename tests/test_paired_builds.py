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
import dataclasses
import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from bdh_supervisor.catalog import CatalogError
from bdh_supervisor.driver import DriverError
from bdh_supervisor.manager import (
    INSPECT_SLOT_WAIT,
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
    # Its build was never paired with its token by the hub: THE start gate refuses it until the hub
    # re-pairs it (a running container keeps running; nothing is created).
    starts = len(driver.started())
    with pytest.raises(RequestError) as err:
        await manager.start("hello", wait=False)
    assert err.value.kind == "image_mismatch" and len(driver.started()) == starts
    assert manager.view(rec)["paired"] is False
    await manager.put("hello", request(mode="settings", generation=5, expect_image=OLD))
    assert manager.view(rec)["paired"] is True
    await settle(manager)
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
        # The pool is full of stalled inspections: the next call fails fast (within the slot wait),
        # never queued behind them.
        for _ in range(3):
            start = time.monotonic()
            with pytest.raises(StateUnknown) as err:
                await manager.dispatch("hello", OLD, "POST", "/x", SIGNED, b"", 5)
            assert "backed up" in err.value.why
            assert time.monotonic() - start < INSPECT_SLOT_WAIT + 0.5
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


# -- round 25, item 1: ONE start gate, on the build's own manifest ----------------------------------

def _no_early_refusal(monkeypatch):
    """Take away the early (availability-only) refusals in _upgrade, so what's left is THE gate."""
    monkeypatch.setattr(Manager, "_refuse_unpaired", lambda self, rec, ref, up: None)


def _connector_started(driver):
    return [p for p in driver.started() if p.app_id == "hello"]


async def test_the_gate_stops_an_install_only_the_manifest_reveals(manager, driver, catalog, monkeypatch):
    _no_early_refusal(monkeypatch)
    driver.manifest_for("hello", lifecycle="always", **CONNECTOR)
    await manager.put("hello", request())  # no pin, no hub_builds, the catalog says nothing
    await settle(manager)
    rec = manager.apps["hello"]
    assert rec["image"] and _connector_started(driver) == []
    assert rec.get("unpaired") is True and "isn't the build its token was paired" in rec["error"]


async def test_the_gate_stops_an_upgrade_only_the_manifest_reveals(manager, driver, catalog, monkeypatch):
    rec = await installed(manager)
    await manager.start("hello", wait=False)
    starts = len(_connector_started(driver))
    _no_early_refusal(monkeypatch)
    driver.manifest_for("hello", lifecycle="always", **CONNECTOR)  # 2.0.0 turns out to be a connector
    await manager.put("hello", request(version="2.0.0"))
    await settle(manager)
    assert rec["image"] == V2 and len(_connector_started(driver)) == starts


async def test_the_gate_stops_a_rebuild_only_the_manifest_reveals(manager, driver, catalog, clock, monkeypatch):
    rec = await rebuilt(manager, catalog)
    starts = len(_connector_started(driver))
    _no_early_refusal(monkeypatch)
    driver.manifest_for("hello", lifecycle="always", **CONNECTOR)
    await night(manager, clock)
    assert rec["image"] == NEW and len(_connector_started(driver)) == starts


async def test_the_gate_stops_a_rollback_to_a_build_only_its_manifest_reveals(manager, driver, catalog):
    """The current build isn't a connector, the previous one is (its own manifest says so). A rollback
    without the hub's pairing is refused up front; one that gets past that check (here: called below
    it) still never starts the previous build."""
    rec = await rolled_forward(manager, catalog)
    rec["previous"]["manifest"] = {**rec["previous"]["manifest"], **CONNECTOR, "lifecycle": "always"}
    with pytest.raises(RequestError) as err:
        await manager.rollback("hello")
    assert (err.value.status, err.value.kind) == (400, "expect_image_required") and rec["image"] == NEW
    starts = len(_connector_started(driver))
    async with manager.lock("hello"):
        restart = await manager._roll_back(rec, rec["previous"])
    assert restart and rec["image"] == OLD
    with pytest.raises(RequestError) as err:
        await manager.start("hello", wait=False)
    assert err.value.kind == "image_mismatch" and len(_connector_started(driver)) == starts


async def test_negative_control_without_the_gate_an_unpaired_connector_starts(manager, driver, catalog, monkeypatch):
    _no_early_refusal(monkeypatch)
    monkeypatch.setattr(Manager, "_check_start", lambda self, rec, plan: None)
    driver.manifest_for("hello", lifecycle="always", **CONNECTOR)
    await manager.put("hello", request())
    await settle(manager)
    assert _connector_started(driver)  # the connector ran a token the hub never paired with it


@pytest.mark.parametrize("drift", ["token", "generation", "image"])
async def test_the_gate_wants_the_whole_pair_current(manager, driver, catalog, drift):
    rec = await installed(manager, hub_builds=True, generation=5, expect_image=OLD)
    await manager.start("hello", wait=False)
    starts = len(_connector_started(driver))
    if drift == "token":
        rec["token"] = NEW_TOKEN
    elif drift == "generation":
        rec["generation"] = 6
    else:
        rec["pair"]["image"] = NEW
    with pytest.raises(RequestError) as err:
        await manager.start("hello", wait=False)
    assert err.value.kind == "image_mismatch" and len(_connector_started(driver)) == starts


async def test_a_refused_start_leaves_a_running_container_alone(manager, driver, catalog):
    """The gate runs before anything is stopped or recreated: the reconcile loop's recreate of an
    outdated container that isn't paired leaves the one that runs."""
    rec = await installed(manager, hub_builds=True, generation=5, expect_image=OLD)
    await manager.start("hello", wait=False)
    assert driver.containers["hello"]["running"]
    rec["pair"] = None
    calls = len(driver.calls)
    with pytest.raises(RequestError):
        await manager.start("hello", wait=False)
    assert driver.containers["hello"]["running"] and not [c for c in driver.calls[calls:] if c[0] != "state"]


async def test_the_hubs_re_pairing_starts_a_refused_connector(manager, driver, catalog):
    rec = await installed(manager, hub_builds=True, generation=5, expect_image=OLD)
    rec["pair"] = None
    with pytest.raises(RequestError):
        await manager.start("hello", wait=False)
    starts = len(_connector_started(driver))
    await manager.put("hello", request(mode="settings", generation=5, expect_image=OLD))
    await settle(manager)
    assert len(_connector_started(driver)) == starts + 1 and "unpaired" not in rec


# -- round 25, item 2: no stage replacement while one is pending ------------------------------------

async def test_a_version_change_while_a_stage_is_pending_is_refused(manager, driver, catalog):
    """B is staged (its sync hasn't taken the app's lock yet, or the supervisor restarted before
    resuming it); the hub asks for C: refused, B's stage and token untouched."""
    old_token = request()["token"]
    rec = await installed(manager, hub_builds=True, generation=5, expect_image=OLD)
    driver.pull_error = "registry down"  # B will fail: A must be left with A's own token
    await manager.put("hello", request(version="2.0.0", token=NEW_TOKEN, generation=6, expect_image=V2))
    assert rec["upgrade"]["image"] == V2
    before = snapshot(rec)
    v3 = image_for("hello", "3.0.0")
    with pytest.raises(RequestError) as err:
        await manager.put("hello", request(version="3.0.0", token="ef" * 32, generation=7, expect_image=v3))
    assert (err.value.status, err.value.kind) == (409, "stage_pending")
    assert snapshot(rec) == before  # B's stage, B's token: untouched
    # The same request again (a retry of B) is not a replacement.
    await manager.put("hello", request(version="2.0.0", token=NEW_TOKEN, generation=6, expect_image=V2))
    await settle(manager)
    assert (rec["image"], rec["token"], rec["generation"]) == (OLD, old_token, 5)  # A with A's token
    assert manager.view(rec)["paired"] is True


ALIAS_PREFIX = "ghcr.io/blackdiamondlodge/"  # the org's old name: an accepted registry alias


def _aliased(image):
    return image.replace("ghcr.io/blackdiamondhub/", ALIAS_PREFIX)


async def _retry_b_under_an_alias(manager, driver, catalog, monkeypatch):
    """A runs paired; B is staged with its token; the hub retries B, the catalog now naming it under the
    registry alias. B then fails. Returns A's record."""
    rec = await installed(manager, hub_builds=True, generation=5, expect_image=OLD)
    await manager.start("hello", wait=False)
    await settle(manager)
    driver.pull_error = "registry down"  # B will fail: A must be left with A's own pair
    await manager.put("hello", request(version="2.0.0", token=NEW_TOKEN, generation=6, expect_image=V2))
    staged = snapshot(rec["upgrade"])
    plain = catalog.image
    monkeypatch.setattr(catalog, "image", lambda *a, **k: (lambda r: dataclasses.replace(r, image=_aliased(r.image)))(
        plain(*a, **k)))
    await manager.put("hello", request(version="2.0.0", token=NEW_TOKEN, generation=6,
                                       expect_image=_aliased(V2)))
    return rec, staged


async def test_an_equivalent_retry_under_a_registry_alias_leaves_the_stage_alone(
        manager, driver, catalog, monkeypatch):
    old_token = request()["token"]
    rec, staged = await _retry_b_under_an_alias(manager, driver, catalog, monkeypatch)
    assert rec["upgrade"]["image"] == staged["image"] and rec["upgrade"]["revert"] == staged["revert"]
    await settle(manager)
    assert (rec["image"], rec["token"], rec["generation"]) == (OLD, old_token, 5)  # A on its own pair
    assert manager._paired(rec, OLD)
    starts = len(tokens_started(driver))
    await manager.stop("hello")
    await manager.start("hello", wait=False)  # through the start gate
    await settle(manager)
    assert tokens_started(driver)[starts:][-1:] == [(OLD, old_token)] and "unpaired" not in rec


async def test_negative_control_a_string_compared_stage_leaves_a_with_bs_token(
        manager, driver, catalog, monkeypatch):
    # The old code: the retry passed _check_stage (digest-compared), then the stage itself was compared
    # by its reference string and replaced, without a revert (the record already held B's token).
    monkeypatch.setattr(Manager, "_check_stage", lambda *a, **k: None)
    monkeypatch.setattr(Manager, "_same_stage", lambda self, up, image: bool(up) and up.get("image") == image)
    rec, _ = await _retry_b_under_an_alias(manager, driver, catalog, monkeypatch)
    await settle(manager)
    assert rec["image"] == OLD and rec["token"] == NEW_TOKEN  # A left with B's token


async def test_negative_control_a_replaced_stage_leaves_a_with_bs_token(manager, driver, catalog, monkeypatch):
    monkeypatch.setattr(Manager, "_check_stage", lambda *a, **k: None)
    rec = await installed(manager, hub_builds=True, generation=5, expect_image=OLD)
    driver.pull_error = "registry down"
    await manager.put("hello", request(version="2.0.0", token=NEW_TOKEN, generation=6, expect_image=V2))
    v3 = image_for("hello", "3.0.0")
    await manager.put("hello", request(version="3.0.0", token="ef" * 32, generation=7, expect_image=v3))
    await settle(manager)
    assert rec["image"] == OLD and rec["token"] == NEW_TOKEN  # A left with B's token


# -- round 25, item 3: hub operation ids -----------------------------------------------------------

OP = "op-0123456789abcdef"


async def test_an_ops_outcome_is_kept_and_a_replay_is_refused(manager, driver, catalog):
    await manager.put("hello", request(hub_builds=True, generation=5, expect_image=OLD, op=OP))
    await settle(manager)
    assert manager.op_status(OP) == {"op": OP, "app": "hello", "outcome": "applied"}
    with pytest.raises(RequestError) as err:
        await manager.put("hello", request(hub_builds=True, generation=5, expect_image=OLD, op=OP))
    assert (err.value.status, err.value.kind) == (409, "op_replayed")
    bad = "op-refused-000001"
    with pytest.raises(RequestError):
        await manager.put("hello", request(token=NEW_TOKEN, generation=6, expect_image=NEW, op=bad))
    assert manager.op_status(bad)["outcome"] == "refused"
    await settle(manager)


async def test_a_get_that_overtakes_the_post_then_a_late_post_is_refused(manager, driver, catalog):
    """The hub's request is delayed in flight; its GET arrives first: not_seen. The hub gives it up
    (dead); the request arriving late changes nothing."""
    rec = await installed(manager, hub_builds=True, generation=5, expect_image=OLD)
    before = snapshot(rec)
    op = "op-late-0000000001"
    assert manager.op_status(op)["outcome"] == "not_seen"
    assert manager.op_dead(op)["outcome"] == "dead"
    with pytest.raises(RequestError) as err:
        await manager.put("hello", request(mode="settings", token=NEW_TOKEN, generation=6, expect_image=OLD,
                                           op=op))
    assert (err.value.status, err.value.kind) == (409, "op_dead")
    assert snapshot(rec) == before
    assert manager.op_status(op)["outcome"] == "dead"


async def test_negative_control_without_ops_a_late_post_lands_after_the_undo(manager, driver, catalog):
    rec = await installed(manager, hub_builds=True, generation=5, expect_image=OLD)
    await manager.put("hello", request(mode="settings", token=NEW_TOKEN, generation=6, expect_image=OLD))
    assert rec["token"] == NEW_TOKEN  # what a hub that already undid its mint would never learn


async def test_an_op_in_flight_is_pending_and_dead_cannot_overtake_it(manager, driver, catalog):
    rec = await installed(manager, hub_builds=True, generation=5, expect_image=OLD)
    op = "op-inflight-000001"
    lock = manager.lock("hello")
    await lock.acquire()
    task = asyncio.create_task(manager.put(
        "hello", request(mode="settings", token=NEW_TOKEN, generation=6, expect_image=OLD, op=op)))
    await asyncio.sleep(0.05)
    assert manager.op_status(op)["outcome"] == "pending"
    assert manager.op_dead(op)["outcome"] == "pending"  # seen: never marked dead
    lock.release()
    await task
    assert manager.op_status(op)["outcome"] == "applied" and rec["token"] == NEW_TOKEN


async def test_a_rollbacks_op_outcome(manager, driver, catalog):
    old_token = request()["token"]
    await rolled_forward(manager, catalog, hub_builds=True)
    refused, applied = "op-rb-refused-01", "op-rb-applied-01"
    with pytest.raises(RequestError):
        await manager.rollback("hello", NEW, 5, old_token, refused)
    assert manager.op_status(refused)["outcome"] == "refused"
    await manager.rollback("hello", OLD, 5, old_token, applied)
    assert manager.op_status(applied)["outcome"] == "applied"
    await settle(manager)


async def test_ops_survive_a_restart_and_a_pending_one_becomes_unknown(cfg, driver, catalog, verifier, clock):
    first = Manager(cfg, driver, catalog, verifier, clock=clock)
    await installed(first, hub_builds=True, generation=5, expect_image=OLD, op=OP)
    first.ops["op-cutoff-000001"] = {"app": "hello", "outcome": "pending", "at": clock()}
    first.op_dead("op-dead-00000001")
    first.save()
    again = Manager(cfg, driver, catalog, verifier, clock=clock)
    assert again.op_status(OP)["outcome"] == "applied"
    assert again.op_status("op-cutoff-000001")["outcome"] == "unknown"
    assert again.op_status("op-dead-00000001")["outcome"] == "dead"
    clock.advance(48 * 3600 + 1)
    again.op_dead("op-other-0000001")  # prunes
    assert again.op_status(OP)["outcome"] == "not_seen"


async def test_a_bad_op_id_is_refused(manager):
    with pytest.raises(RequestError) as err:
        await manager.put("hello", request(op="x"))
    assert err.value.kind == "bad_op" and "hello" not in manager.apps
