"""Every Docker inspection fails fast when the inspection pool is saturated (hub M2).

Inspections run on their own two-thread pool. A reader that queued behind stalled ones would hang the
hub's request (and, under an app's lock, every container change), so EVERY caller uses the
non-blocking submit: with the pool full it answers 503 ``app_state_unknown`` at once, through the real
routes: GET /apps/<id> (the hub's "what runs", ``_still_running``), GET /apps/<id>/health, POST
/apps/<id>/activity, the absence check behind a 404 and POST /apps/<id>/start?wait=true. And
``wait_healthy`` keeps its own deadline, the time queued for a thread included.
"""

import asyncio
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from bdh_supervisor.manager import INSPECT_WORKERS, Manager, StateUnknown

from .test_dispatch import client, installed_via_api  # noqa: F401 - the fixture
from .test_rebuild import rebuilt


@pytest.fixture
def manager(cfg, driver, catalog, verifier, clock):
    return Manager(cfg, driver, catalog, verifier, clock=clock)


class _Saturated:
    """Both inspection threads busy (stalled Docker) for the block."""

    def __init__(self, manager):
        self.m = manager

    def __enter__(self):
        with self.m._inspect_guard:
            self.m._inspecting = INSPECT_WORKERS
        return self

    def __exit__(self, *exc):
        with self.m._inspect_guard:
            self.m._inspecting = 0


def _unknown(r):
    assert r.status_code == 503, r.text
    assert r.json()["error"] == "app_state_unknown", r.text


@pytest.mark.parametrize("call", [
    ("get", "/apps/hello"),
    ("get", "/apps/hello/health"),
    ("post", "/apps/hello/activity"),
])
def test_readers_fail_fast_when_inspections_are_backed_up(client, catalog, call):  # noqa: F811
    installed_via_api(client, catalog)
    method, path = call
    with _Saturated(client.manager):
        start = time.monotonic()
        r = getattr(client, method)(path)
        took = time.monotonic() - start
    _unknown(r)
    assert took < 1.0
    assert getattr(client, method)(path).status_code == 200  # free again: answered


def test_the_absence_check_fails_fast_too(client):  # noqa: F811
    """A 404 for an app with no record still asks Docker whether a container of it exists; with the
    pool full that is unknown (503), never a queued wait and never ``app_not_found``."""
    with _Saturated(client.manager):
        start = time.monotonic()
        r = client.get("/apps/nope")
        took = time.monotonic() - start
    _unknown(r)
    assert took < 1.0
    r = client.get("/apps/nope")
    assert r.status_code == 404 and r.json()["error"] == "app_not_found"


def test_a_start_that_waits_for_health_fails_fast(client, catalog, driver):  # noqa: F811
    installed_via_api(client, catalog)
    client.post("/apps/hello/stop")
    driver.health = lambda plan, timeout=2.0: False  # not healthy yet: wait_healthy asks Docker
    with _Saturated(client.manager):
        start = time.monotonic()
        r = client.post("/apps/hello/start?wait=true")
        took = time.monotonic() - start
    _unknown(r)
    assert took < 2.0


async def test_wait_healthy_keeps_its_deadline_including_queue_time(manager, driver, catalog):
    """The health probe runs on the default executor: with it saturated, the probe would queue past
    the start timeout. wait_healthy gives up at its own deadline, queue time included."""
    await rebuilt(manager, catalog)
    loop = asyncio.get_running_loop()
    loop.set_default_executor(ThreadPoolExecutor(1))
    block = threading.Event()
    hog = loop.run_in_executor(None, block.wait, 10)  # the only thread, busy
    try:
        plan = manager.plan(manager.apps["hello"])
        start = time.monotonic()
        assert await manager.wait_healthy(plan, timeout=0.5) is False
        assert time.monotonic() - start < 1.0
    finally:
        block.set()
        await hog


async def test_wait_healthy_with_inspections_backed_up_is_unknown(manager, driver, catalog):
    await rebuilt(manager, catalog)
    driver.health = lambda plan, timeout=2.0: False
    plan = manager.plan(manager.apps["hello"])
    with _Saturated(manager):
        start = time.monotonic()
        with pytest.raises(StateUnknown):
            await manager.wait_healthy(plan, timeout=5)
        assert time.monotonic() - start < 1.0


async def test_negative_control_a_queued_inspection_waits_for_a_thread(manager, driver, catalog):
    """The class: a caller that queues (``fail_fast=False``) waits behind stalled inspections."""
    await rebuilt(manager, catalog)
    go = threading.Event()
    real = driver.state

    def stalled(app_id, plan=None):
        go.wait(10)
        return real(app_id, plan)

    stalls = [asyncio.ensure_future(manager._inspect("hello", stalled, "hello", timeout=None))
              for _ in range(INSPECT_WORKERS)]
    await asyncio.sleep(0.1)
    try:
        with pytest.raises(TimeoutError):
            await manager._inspect("hello", driver.state, "hello", fail_fast=False, timeout=0.5)
        with pytest.raises(StateUnknown):
            await manager._inspect("hello", driver.state, "hello")  # the default: fails fast
    finally:
        go.set()
        await asyncio.gather(*stalls)
