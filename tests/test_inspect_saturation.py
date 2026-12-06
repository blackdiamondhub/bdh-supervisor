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

from bdh_supervisor.manager import INSPECT_SLOT_WAIT, INSPECT_WORKERS, Manager, StateUnknown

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
    assert took < INSPECT_SLOT_WAIT + 0.5
    assert getattr(client, method)(path).status_code == 200  # free again: answered


def test_the_absence_check_fails_fast_too(client):  # noqa: F811
    """A 404 for an app with no record still asks Docker whether a container of it exists; with the
    pool full that is unknown (503), never a queued wait and never ``app_not_found``."""
    with _Saturated(client.manager):
        start = time.monotonic()
        r = client.get("/apps/nope")
        took = time.monotonic() - start
    _unknown(r)
    assert took < INSPECT_SLOT_WAIT + 0.5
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
    assert took < INSPECT_SLOT_WAIT + 1.5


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
        assert time.monotonic() - start < INSPECT_SLOT_WAIT + 0.5


async def _burst(manager, driver, apps=("alpha", "bravo", "charlie"), readers=6, inspect_s=0.05):
    """Installs of ``apps`` at once while ``readers`` pollers per app ask for its state (the hub's
    ``wait_installed`` and status reads, the reconcile loop), every Docker inspection taking a
    realistic ``inspect_s``. Returns the readers' :class:`StateUnknown` errors."""
    from .test_manager import installed

    real_state, real_has = driver.state, driver.has_containers

    def slow_state(app_id, plan=None):
        time.sleep(inspect_s)
        return real_state(app_id, plan)

    def slow_has(app_id):
        time.sleep(inspect_s)
        return real_has(app_id)

    driver.state, driver.has_containers = slow_state, slow_has
    unknown = []

    async def poll(app_id):
        for _ in range(3):
            try:
                await manager._state_now(app_id)
            except StateUnknown as exc:
                unknown.append((app_id, exc.why))
            await asyncio.sleep(0)

    try:
        await asyncio.gather(*[installed(manager, a, slot=3 + i) for i, a in enumerate(apps)],
                             *[poll(a) for a in apps for _ in range(readers)])
    finally:
        driver.state, driver.has_containers = real_state, real_has
    for a in apps:
        assert manager.apps[a]["installed_version"], a
    return unknown


async def test_concurrent_installs_and_readers_take_turns_not_503(manager, driver, catalog):
    """The class (stack-e2e caps): two healthy inspections in flight are not a stalled Docker. A burst
    of concurrent installs and readers, more than the pool's threads at once, waits its turn for a
    thread and every reader gets an answer; only a pool that stays full past the slot wait is backed up."""
    assert await _burst(manager, driver) == []
    assert not manager.inspections_full()


async def test_negative_control_failing_at_once_on_a_busy_pool_refuses_healthy_readers(
        manager, driver, catalog, monkeypatch):
    """The fault this replaces: with no wait for a thread (the pool merely busy counts as backed up),
    the same burst of healthy inspections answers some readers "backed up"."""
    import bdh_supervisor.manager as mgr

    monkeypatch.setattr(mgr, "INSPECT_SLOT_WAIT", 0.0)
    unknown = await _burst(manager, driver)
    assert unknown and all("backed up" in why for _, why in unknown)


class _SleepHook:
    """``manager``'s ``asyncio`` with its ``sleep`` (the slot wait's poll) followed by ``after()``; the
    rest is the real module."""

    def __init__(self, after):
        self._after = after

    def __getattr__(self, name):
        return getattr(asyncio, name)

    async def sleep(self, delay, *args):
        await asyncio.sleep(delay, *args)
        self._after()


def _freed_when(manager, monkeypatch, when):
    """A full pool whose threads free the first time a slot-wait poll returns at or after ``when()``
    (monotonic), before the waiter looks again."""
    import bdh_supervisor.manager as mgr

    def after():
        if time.monotonic() >= when():
            with manager._inspect_guard:
                manager._inspecting = 0

    monkeypatch.setattr(mgr, "asyncio", _SleepHook(after))


async def test_a_waiter_past_its_deadline_never_takes_a_thread_that_frees_late(
        manager, driver, catalog, monkeypatch):
    """The class (reviewer, #85): the deadline is checked before any queued grant. A thread that frees
    just after the waiter's slot wait ran out (before it looked again) goes unused: StateUnknown, and the
    driver is never called."""
    await rebuilt(manager, catalog)
    calls = []
    wait = 0.1
    deadline = []
    _freed_when(manager, monkeypatch, lambda: deadline[0])
    with _Saturated(manager):
        deadline.append(time.monotonic() + wait)
        with pytest.raises(StateUnknown):
            await manager._inspect("hello", lambda *_: calls.append(1), "hello", slot_wait=wait)
    assert calls == []
    assert not manager._inspect_waiters


async def test_control_a_thread_that_frees_within_the_wait_is_taken(manager, driver, catalog, monkeypatch):
    """The same harness with the thread freeing before the deadline: the waiter takes it and the driver
    runs (so the test above can see a late grant)."""
    await rebuilt(manager, catalog)
    calls = []
    wait = 0.5
    start = []
    _freed_when(manager, monkeypatch, lambda: start[0] + 0.05)
    with _Saturated(manager):
        start.append(time.monotonic())
        await manager._inspect("hello", lambda *_: calls.append(1), "hello", slot_wait=wait)
    assert calls == [1]


async def test_the_slot_wait_stays_within_the_callers_own_timeout(manager, driver, catalog):
    await rebuilt(manager, catalog)
    with _Saturated(manager):
        start = time.monotonic()
        with pytest.raises(StateUnknown):
            await manager._inspect("hello", driver.state, "hello", timeout=0.2)
        assert time.monotonic() - start < 0.5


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
