"""Cancellation and shutdown never cut Docker work short.

Cancelling an ``asyncio.to_thread`` await doesn't stop the thread, so a
cancelled caller (or the event loop's cancel-all at shutdown) could free a
per-app lock while Docker is still changing that app, and leave saved state
that disagrees with Docker. For every operation that changes an app, these
tests cancel it (or shut down) while Docker is busy and check that the lock
is held until Docker returns, that disk and memory agree, and that a fresh
manager on the same state finishes what the app needs.
"""
import ast
import asyncio
import inspect
import json
import threading
import time
from pathlib import Path

import pytest

from bdh_supervisor import manager as manager_module
from bdh_supervisor.api import create_app
from bdh_supervisor.driver import RuntimeDriver
from bdh_supervisor.manager import MUTATING_DRIVER_CALLS, SHARED_DRIVER_CALLS, Manager

from .conftest import local_ts
from .test_manager import installed, request, settle

TRACKED = MUTATING_DRIVER_CALLS | SHARED_DRIVER_CALLS
# Driver calls that only read.
READ_ONLY_DRIVER_CALLS = frozenset({"state", "logs", "stats", "health", "forward", "data_volumes",
                                    "volumes_in_use", "has_containers", "gateway_info"})
# Shared calls the API makes (not the loop).
API_SHARED_CALLS = frozenset({"rotate_gateway_token", "retry_gateway"})
PACKAGE = Path(manager_module.__file__).parent


@pytest.fixture
def manager(cfg, driver, catalog, verifier, clock):
    return Manager(cfg, driver, catalog, verifier, clock=clock)


# -- the rule is applied everywhere ------------------------------------------

def test_every_driver_call_is_classified():
    methods = {n for n, _ in inspect.getmembers(RuntimeDriver, inspect.isfunction) if not n.startswith("_")}
    assert methods == MUTATING_DRIVER_CALLS | SHARED_DRIVER_CALLS | READ_ONLY_DRIVER_CALLS
    assert not MUTATING_DRIVER_CALLS & SHARED_DRIVER_CALLS
    assert not TRACKED & READ_ONLY_DRIVER_CALLS


def _is_driver(node):
    return ast.unparse(node).split(".")[-1] == "driver"


def test_no_changing_driver_call_bypasses_the_tracked_path():
    """Anywhere in the package (but the drivers themselves), a changing driver
    call is only ever named as ``self._docker("<name>", ...)``."""
    raw, guarded = [], set()
    for path in sorted(PACKAGE.glob("*.py")):
        if path.name in ("driver.py", "docker_driver.py"):
            continue
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            # driver.<name>, self.driver.<name>, manager.driver.<name>: called, passed
            # to to_thread/run_in_executor, or stored.
            if isinstance(node, ast.Attribute) and node.attr in TRACKED and _is_driver(node.value):
                raw.append(f"{path.name}:{node.lineno} {ast.unparse(node)}")
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if (isinstance(func, ast.Name) and func.id == "getattr" and len(node.args) >= 2
                    and _is_driver(node.args[0]) and isinstance(node.args[1], ast.Constant)
                    and node.args[1].value in TRACKED):
                raw.append(f"{path.name}:{node.lineno} {ast.unparse(node)}")
            if isinstance(func, ast.Attribute) and func.attr == "_docker":
                assert path.name == "manager.py" and isinstance(node.args[0], ast.Constant), ast.unparse(node)
                guarded.add(node.args[0].value)
    assert raw == [], "use self._docker(...) for: " + "; ".join(raw)
    assert guarded == TRACKED


# -- the operations ---------------------------------------------------------
# Each setup returns ``op``, a coroutine function doing the operation the way
# its caller does (a request, a spawned sync, the reconcile loop).

async def _uninstall(manager, driver):
    await installed(manager)
    return lambda: manager.delete("hello")


async def _delete_data(manager, driver):
    await installed(manager)
    driver.make_volume("hello", "data")
    await manager.delete("hello")
    row = (await manager.leftovers())[0]
    return lambda: manager.delete_data("hello", row["generation"])


def _synced(manager, req):
    async def op():
        await manager.put("hello", req)
        (task,) = manager.tasks
        return await task
    return op


async def _first_install_always(manager, driver):
    driver.manifest_for("hello", lifecycle="always")
    return _synced(manager, request())


async def _upgrade(manager, driver):
    await installed(manager)
    await manager.start("hello")
    return _synced(manager, request(version="2.0.0"))


async def _rollback(manager, driver):
    await installed(manager)
    await manager.start("hello")
    await installed(manager, version="2.0.0")
    return lambda: manager.rollback("hello")


async def _upgrade_idle(manager, driver):
    await installed(manager)
    await manager.start("hello")
    await manager.stop("hello", desired="idle")
    return _synced(manager, request(version="2.0.0"))


async def _rollback_idle(manager, driver):
    await installed(manager)
    await manager.start("hello")
    await installed(manager, version="2.0.0")
    await manager.stop("hello", desired="idle")
    return lambda: manager.rollback("hello")


async def _stop(manager, driver):
    await installed(manager)
    await manager.start("hello")
    return lambda: manager.stop("hello")


async def _start(manager, driver):
    await installed(manager)
    return lambda: manager.start("hello", wait=False)


async def _wake(manager, driver):
    await installed(manager)
    manager.wake_at("hello", "alarm", manager.clock() + 60)
    manager.clock.advance(120)
    return manager.run_wakes


async def _reconcile_restart(manager, driver):
    await installed(manager)
    await manager.start("hello")
    driver.containers["hello"]["outdated"] = ["app"]
    return lambda: manager.reconcile_app("hello")


async def _reconcile_idle_stop(manager, driver):
    await installed(manager)
    await manager.start("hello")
    manager.clock.advance(manager.cfg.idle_timeout + 10)
    return lambda: manager.reconcile_app("hello")


async def _nightly_rebuild(manager, driver):
    await installed(manager)
    await manager.start("hello")
    manager.catalog.builds["hello"] = "rebuilt"
    manager.clock.now = local_ts("2026-12-05 03:10")
    return manager.poll_catalog


async def _admin_rebuild(manager, driver):
    await installed(manager)
    await manager.start("hello")
    manager.catalog.builds["hello"] = "rebuilt"
    return _synced(manager, request(mode="rebuild"))


# (name, setup, the Docker call to hold up, what the app must end as)
CASES = [
    ("uninstall", _uninstall, "remove", "absent"),
    ("uninstall", _uninstall, "gc", "absent"),
    ("delete_data", _delete_data, "remove_volume", "absent"),
    ("first_install_always", _first_install_always, "pull", "running"),
    ("first_install_always", _first_install_always, "start", "running"),
    ("upgrade", _upgrade, "pull", "running"),
    ("upgrade", _upgrade, "stop", "running"),
    ("upgrade", _upgrade, "snapshot", "running"),
    ("upgrade", _upgrade, "gc", "running"),
    ("upgrade", _upgrade, "start", "running"),
    ("rollback", _rollback, "stop", "running"),
    ("rollback", _rollback, "restore", "running"),
    ("rollback", _rollback, "start", "running"),
    ("upgrade_idle", _upgrade_idle, "retire", "stopped"),
    ("rollback_idle", _rollback_idle, "retire", "stopped"),
    ("nightly_rebuild", _nightly_rebuild, "pull", "running"),
    ("nightly_rebuild", _nightly_rebuild, "snapshot", "running"),
    ("nightly_rebuild", _nightly_rebuild, "start", "running"),
    ("admin_rebuild", _admin_rebuild, "pull", "running"),
    ("admin_rebuild", _admin_rebuild, "snapshot", "running"),
    ("stop", _stop, "stop", "stopped"),
    ("start", _start, "start", "running"),
    ("wake", _wake, "start", "running"),
    ("reconcile_restart", _reconcile_restart, "start", "running"),
    ("reconcile_idle_stop", _reconcile_idle_stop, "stop", "stopped"),
]
PARAMS = pytest.mark.parametrize(("setup", "method", "expect"), [(s, m, e) for _, s, m, e in CASES],
                                 ids=[f"{n}-{m}" for n, _, m, _ in CASES])


def test_every_changing_call_is_exercised():
    assert {method for _, _, method, _ in CASES} == MUTATING_DRIVER_CALLS
    assert {method for method, _ in LOOP_CASES} == SHARED_DRIVER_CALLS - API_SHARED_CALLS


def hold_up(driver, method, entered, release, on_return=None):
    """Make the next ``method`` call wait for ``release``; returns an undo."""
    orig = getattr(driver, method)
    held = []

    def call(*args):
        if not held:
            held.append(True)
            entered.set()
            assert release.wait(5)
            if on_return:
                on_return()
        return orig(*args)

    setattr(driver, method, call)
    return lambda: setattr(driver, method, orig)


def in_memory(manager):
    return json.loads(json.dumps({"apps": manager.apps, "data": manager.data}))


def on_disk(manager):
    return json.loads(manager.path.read_text())


async def recovered(manager, driver):
    """A fresh manager on the same state and Docker, after one boot's worth of work."""
    again = Manager(manager.cfg, driver, manager.catalog, manager.verifier, clock=manager.clock)
    await again.resume()
    await settle(again)
    for app_id in list(again.apps):
        await again.reconcile_app(app_id)
    await settle(again)
    return again


def assert_ends(again, driver, expect):
    rec = again.apps.get("hello")
    c = driver.containers.get("hello")
    if expect == "absent":
        assert rec is None
        return
    assert rec is not None and not rec.get("start_pending")
    if expect == "running":
        assert rec["desired"] == "running"
        assert c and c["running"] and c["plan"].image == rec["image"]
    else:
        assert rec["desired"] != "running" and not (c and c["running"])


# -- a cancelled caller ------------------------------------------------------

@PARAMS
async def test_a_cancelled_operation_holds_the_lock_and_recovers(manager, driver, setup, method, expect):
    op = await setup(manager, driver)
    entered, release = threading.Event(), threading.Event()
    undo = hold_up(driver, method, entered, release)
    task = asyncio.create_task(op())
    try:
        while not entered.is_set():
            assert not task.done(), task.result()
            await asyncio.sleep(0.01)
        task.cancel()
        for _ in range(10):
            await asyncio.sleep(0.01)
        # Docker is still working: the lock must not be free for the next caller.
        assert manager.lock("hello").locked()
        assert not task.done()
    finally:
        release.set()
    with pytest.raises(asyncio.CancelledError):
        await task
    undo()
    assert not manager.lock("hello").locked()
    await settle(manager)
    # What was saved is what the manager believes...
    assert on_disk(manager) == in_memory(manager)
    # ...and a restart finishes whatever the app still needs.
    assert_ends(await recovered(manager, driver), driver, expect)


# -- a graceful shutdown -----------------------------------------------------

@PARAMS
def test_shutdown_waits_for_docker_work_in_flight(cfg, driver, catalog, verifier, clock, setup, method, expect):
    """The lifespan's shutdown runs before asyncio.run cancels every task."""
    events = []

    async def serve_then_stop():
        app = create_app(cfg, driver, catalog, verifier, run_background=False)
        manager = app.state.manager
        manager.clock = clock
        entered, release = threading.Event(), threading.Event()
        async with app.router.lifespan_context(app):
            op = await setup(manager, driver)
            hold_up(driver, method, entered, release,
                    on_return=lambda: events.append(("docker done", manager.lock("hello").locked())))
            running = asyncio.create_task(op())  # left running, as uvicorn's handler would be
            while not entered.is_set():
                # The operation must reach the held-up call; finishing without it is a failure, not a hang.
                assert not running.done(), f"{method} was never called: {running.result()!r}"
                await asyncio.sleep(0.01)
            threading.Timer(0.3, release.set).start()
        events.append("shutdown done")
        return manager, running

    manager, _ = asyncio.run(serve_then_stop())  # then cancels whatever is left
    assert events == [("docker done", True), "shutdown done"]
    driver.__dict__.pop(method, None)  # the held-up call is the real one again

    async def restart():
        assert on_disk(manager) == in_memory(manager)
        assert_ends(await recovered(manager, driver), driver, expect)

    asyncio.run(restart())


# -- a graceful shutdown with the background loop running ---------------------

def _first_tick(manager):
    pass  # the first tick prepares


def _refresh_tick(manager):
    manager.prepared = manager.resumed = True
    manager._last_prepare = time.monotonic()
    manager._refreshed_at = float("-inf")


def _gateway_tick(manager):
    manager.prepared = manager.resumed = True
    manager._last_prepare = manager._refreshed_at = time.monotonic()


# (the shared Docker call to hold up, how to make the loop's next tick make it)
LOOP_CASES = [("prepare", _first_tick), ("refresh_companions", _refresh_tick),
              ("gateway_tick", _gateway_tick)]


@pytest.mark.parametrize(("method", "setup"), LOOP_CASES, ids=[m for m, _ in LOOP_CASES])
def test_shutdown_with_the_loop_running_waits_for_shared_docker_work(cfg, driver, catalog, verifier,
                                                                     method, setup):
    """Shared work (firewall, networks, gateway, companion pulls) has no per-app
    lock, but the shutdown still waits for it."""
    events = []

    async def serve_then_stop():
        app = create_app(cfg, driver, catalog, verifier)  # with the reconcile loop
        manager = app.state.manager
        setup(manager)
        entered, release = threading.Event(), threading.Event()
        hold_up(driver, method, entered, release, on_return=lambda: events.append("docker done"))
        async with app.router.lifespan_context(app):
            for _ in range(500):
                if entered.is_set():
                    break
                await asyncio.sleep(0.01)
            assert entered.is_set(), f"the loop never called {method}"
            threading.Timer(0.3, release.set).start()
        events.append(("shutdown done", len(manager.inflight)))

    asyncio.run(serve_then_stop())  # then cancels whatever is left
    assert events == ["docker done", ("shutdown done", 0)]
