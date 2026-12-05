"""Loops that wait for a set of tasks to drain must yield to the event loop (#72).

A finished task leaves ``manager.tasks`` / ``manager.inflight`` only when its
done callback runs, on a later pass of the loop. Awaiting something that is
already complete (``asyncio.gather`` over finished tasks) doesn't yield, so a
``while tasks: await gather(...)`` loop spins forever without letting that
callback run. That's how the unit suite hung on main after #71.

Each check runs on its own event loop in a thread: a coroutine that never
yields can't be timed out from its own loop.
"""
import asyncio
import threading

import pytest

from bdh_supervisor.manager import Manager

from .test_manager import settle


def returns_within(make, seconds=5):
    """Run ``make()`` (a coroutine) on a fresh loop; fail if it doesn't return in time."""
    outcome = {}

    def run():
        try:
            asyncio.run(make())
        except BaseException as exc:  # noqa: BLE001 - handed to the test thread
            outcome["error"] = exc

    thread = threading.Thread(target=run, daemon=True, name="drain-check")
    thread.start()
    thread.join(seconds)
    assert not thread.is_alive(), "a drain loop spun without yielding to the event loop"
    if "error" in outcome:
        raise outcome["error"]


def finished_but_not_discarded(tracked):
    """A task that has finished while its ``tracked.discard`` callback is still queued."""
    fut = asyncio.get_running_loop().create_future()
    tracked.add(fut)
    fut.add_done_callback(tracked.discard)
    fut.set_result(None)  # done now; the discard runs on the loop's next pass
    assert fut.done() and fut in tracked
    return fut


@pytest.fixture
def make_manager(cfg, driver, catalog, verifier, clock):
    return lambda: Manager(cfg, driver, catalog, verifier, clock=clock)


def test_settle_returns_when_a_finished_task_is_still_tracked(make_manager):
    async def scenario():
        manager = make_manager()
        finished_but_not_discarded(manager.tasks)
        await settle(manager)
        assert not manager.tasks

    returns_within(scenario)


def test_settle_still_raises_a_background_failure(make_manager):
    async def scenario():
        manager = make_manager()

        async def boom():
            raise RuntimeError("sync failed")

        manager._spawn(boom())
        with pytest.raises(RuntimeError, match="sync failed"):
            await settle(manager)

    returns_within(scenario)


@pytest.mark.parametrize("tracked", ["inflight", "tasks"])
def test_shutdown_returns_when_a_finished_task_is_still_tracked(make_manager, tracked):
    """The production drain (lifespan shutdown) has the same shape as ``settle``."""
    async def scenario():
        manager = make_manager()
        finished_but_not_discarded(getattr(manager, tracked))
        await manager.shutdown()
        assert not manager.inflight and manager.closing

    returns_within(scenario)
