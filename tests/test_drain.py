"""Loops that wait for a set of tasks to drain must yield to the event loop (#72).

A finished task leaves ``manager.tasks`` / ``manager.inflight`` only when its
done callback runs, on a later pass of the loop. Awaiting something that is
already complete (``asyncio.gather`` over finished tasks) doesn't yield, so a
``while tasks: await gather(...)`` loop spins forever without letting that
callback run. That's how the unit suite hung on main after #71.

A coroutine that never yields can't be timed out from its own loop, and a
spinning thread can't be stopped, so each drain check runs in a child process
(``python -m tests.test_drain <scenario> <state dir>``) that the test kills
and reaps on timeout.
"""
import asyncio
import gc
import os
import subprocess
import sys
from pathlib import Path

import pytest

from bdh_supervisor.config import Config
from bdh_supervisor.manager import Manager

from .conftest import SUP_TOKEN, Clock, FakeCatalog, FakeDriver, FakeVerifier
from .test_manager import settle

ROOT = Path(__file__).resolve().parents[1]
CHILD_TIMEOUT = 20  # a drain that works returns in well under a second


def new_manager(state_dir):
    cfg = Config(token=SUP_TOKEN, state_dir=state_dir, catalog_url="https://example.test/c.json",
                 start_timeout=2, reconcile_interval=1)
    return Manager(cfg, FakeDriver(), FakeCatalog(), FakeVerifier(), clock=Clock())


def finished_but_not_discarded(tracked):
    """A task that has finished while its ``tracked.discard`` callback is still queued."""
    fut = asyncio.get_running_loop().create_future()
    tracked.add(fut)
    fut.add_done_callback(tracked.discard)
    fut.set_result(None)  # done now; the discard runs on the loop's next pass
    assert fut.done() and fut in tracked
    return fut


# -- the scenarios (run in the child) -------------------------------------------

async def settle_with(state_dir, tracked):
    manager = new_manager(state_dir)
    finished_but_not_discarded(manager.tasks)
    await settle(manager)
    assert not manager.tasks


async def shutdown_with(state_dir, tracked):
    manager = new_manager(state_dir)
    finished_but_not_discarded(getattr(manager, tracked))
    await manager.shutdown()
    assert not getattr(manager, tracked), f"shutdown returned with {tracked} still tracked"
    assert not manager.inflight and not manager.tasks and manager.closing


SCENARIOS = {"settle": settle_with, "shutdown": shutdown_with}


def run_in_child(scenario, tmp_path, tracked):
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(p for p in sys.path if p)}
    proc = subprocess.Popen([sys.executable, "-m", "tests.test_drain", scenario, str(tmp_path / "state"), tracked],
                            cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        out, _ = proc.communicate(timeout=CHILD_TIMEOUT)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, _ = proc.communicate()  # reaps it
        pytest.fail(f"{scenario} ({tracked}) didn't return in {CHILD_TIMEOUT} s: a drain loop spun without "
                    f"yielding to the event loop\n{out}")
    assert proc.returncode == 0, out


# -- the tests --------------------------------------------------------------------

def test_settle_returns_when_a_finished_task_is_still_tracked(tmp_path):
    run_in_child("settle", tmp_path, "tasks")


@pytest.mark.parametrize("tracked", ["inflight", "tasks"])
def test_shutdown_returns_when_a_finished_task_is_still_tracked(tmp_path, tracked):
    """The production drain (lifespan shutdown) has the same shape as ``settle``."""
    run_in_child("shutdown", tmp_path, tracked)


async def test_settle_raises_a_failure_and_observes_every_one(tmp_path):
    loop = asyncio.get_running_loop()
    unobserved = []
    loop.set_exception_handler(lambda _loop, ctx: unobserved.append(ctx.get("message")))
    manager = new_manager(str(tmp_path / "state"))

    async def boom(n):
        raise RuntimeError(f"sync {n} failed")

    for n in range(3):
        manager._spawn(boom(n))
    with pytest.raises(RuntimeError, match=r"sync \d failed"):
        await settle(manager)
    assert not manager.tasks
    gc.collect()  # a failed task nobody retrieved reports itself when it's collected
    await asyncio.sleep(0)
    assert unobserved == []


if __name__ == "__main__":
    scenario, state_dir, tracked = sys.argv[1:4]
    asyncio.run(SCENARIOS[scenario](state_dir, tracked))
