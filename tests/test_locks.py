"""A caller cancelled under a per-app lock keeps it until Docker is done.

Cancelling an ``asyncio.to_thread`` await doesn't stop the thread, so without
this a queued install, delete or restart could run against an app whose
containers or volumes Docker is still changing.
"""
import ast
import asyncio
import inspect
import threading
from pathlib import Path

import pytest

from bdh_supervisor import manager as manager_module
from bdh_supervisor.driver import RuntimeDriver
from bdh_supervisor.manager import MUTATING_DRIVER_CALLS, Manager

from .test_manager import installed, request, settle

# Driver calls that only read, or that never run under a per-app lock.
READ_ONLY_DRIVER_CALLS = frozenset({"prepare", "refresh_companions", "state", "logs", "stats", "health",
                                    "data_volumes", "volumes_in_use", "volumes_present"})


@pytest.fixture
def manager(cfg, driver, catalog, verifier, clock):
    return Manager(cfg, driver, catalog, verifier, clock=clock)


# -- the rule is applied everywhere ------------------------------------------

def test_every_driver_call_is_classified():
    methods = {n for n, _ in inspect.getmembers(RuntimeDriver, inspect.isfunction) if not n.startswith("_")}
    assert methods == MUTATING_DRIVER_CALLS | READ_ONLY_DRIVER_CALLS
    assert not MUTATING_DRIVER_CALLS & READ_ONLY_DRIVER_CALLS


def test_no_mutating_driver_call_bypasses_the_guard():
    tree = ast.parse(Path(manager_module.__file__).read_text(encoding="utf-8"))
    raw, guarded = [], set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Attribute) and func.attr == "_docker":
            assert isinstance(node.args[0], ast.Constant), ast.unparse(node)
            guarded.add(node.args[0].value)
        for arg in node.args:
            # self.driver.<name> passed anywhere (to_thread, run_in_executor...) or called directly
            if (isinstance(arg, ast.Attribute) and ast.unparse(arg.value) == "self.driver"
                    and arg.attr in MUTATING_DRIVER_CALLS):
                raw.append(ast.unparse(node))
        if (isinstance(func, ast.Attribute) and ast.unparse(func.value) == "self.driver"
                and func.attr in MUTATING_DRIVER_CALLS):
            raw.append(ast.unparse(node))
    assert raw == [], "use self._docker(...) for: " + "; ".join(raw)
    assert guarded == MUTATING_DRIVER_CALLS


# -- and holds at runtime, for every operation that takes the lock -----------

async def _uninstall(manager, driver):
    await installed(manager)
    return lambda: manager.delete("hello")


async def _delete_data(manager, driver):
    await installed(manager)
    driver.make_volume("hello", "data")
    await manager.delete("hello")
    row = (await manager.leftovers())[0]
    return lambda: manager.delete_data("hello", row["generation"])


async def _upgrade(manager, driver):
    await installed(manager)

    async def op():
        await manager.put("hello", request(version="2.0.0"))
        (task,) = manager.tasks
        return await task
    return op


async def _rollback(manager, driver):
    await installed(manager)
    await installed(manager, version="2.0.0")
    return lambda: manager.rollback("hello")


async def _stop(manager, driver):
    await installed(manager)
    await manager.start("hello")
    return lambda: manager.stop("hello")


async def _start(manager, driver):
    await installed(manager)
    return lambda: manager.start("hello", wait=False)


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


CASES = [
    ("uninstall", _uninstall, "remove"),
    ("uninstall", _uninstall, "gc"),
    ("delete_data", _delete_data, "remove_volume"),
    ("upgrade", _upgrade, "pull"),
    ("upgrade", _upgrade, "stop"),
    ("upgrade", _upgrade, "snapshot"),
    ("upgrade", _upgrade, "gc"),
    ("rollback", _rollback, "stop"),
    ("rollback", _rollback, "restore"),
    ("stop", _stop, "stop"),
    ("start", _start, "start"),
    ("reconcile_restart", _reconcile_restart, "start"),
    ("reconcile_idle_stop", _reconcile_idle_stop, "stop"),
]


def test_every_mutating_call_is_exercised():
    assert {method for _, _, method in CASES} == MUTATING_DRIVER_CALLS


@pytest.mark.parametrize(("setup", "method"), [(s, m) for _, s, m in CASES],
                         ids=[f"{n}-{m}" for n, _, m in CASES])
async def test_a_cancelled_operation_holds_the_lock_until_docker_is_done(manager, driver, setup, method):
    op = await setup(manager, driver)
    entered, release = threading.Event(), threading.Event()
    orig = getattr(driver, method)

    def blocked(*args):
        entered.set()
        assert release.wait(5)
        return orig(*args)

    setattr(driver, method, blocked)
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
    assert not manager.lock("hello").locked()
    await settle(manager)
