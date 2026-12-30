"""Conditional start (hub M8): ``start(if_desired=...)`` compares ``desired`` under the app's lock.

The hub wakes an idle app for events with ``if_desired="idle"``. An admin's stop must win whatever the
timing: a check made outside the lock followed by a plain start would undo a stop that landed in between.
"""
import asyncio
import copy
import threading
import time

import pytest
from fastapi.testclient import TestClient

from bdh_supervisor import manager as manager_mod
from bdh_supervisor.api import create_app
from bdh_supervisor.manager import IDLE, RUNNING, STOPPED, DesiredChanged, Manager, RequestError

from .conftest import SUP_TOKEN
from .test_api import body as put_body
from .test_manager import installed


def running(driver, app_id="hello"):
    """Whether the app's container runs (an installed app that never started has none)."""
    return bool(driver.containers.get(app_id, {}).get("running"))


@pytest.fixture
def manager(cfg, driver, catalog, verifier, clock):
    return Manager(cfg, driver, catalog, verifier, clock=clock)


async def test_idle_app_is_started_when_desired_matches(manager, driver):
    rec = await installed(manager)
    assert rec["desired"] == IDLE
    out = await manager.start("hello", if_desired=IDLE)
    assert out["desired"] == RUNNING
    assert running(driver)


async def test_stopped_app_is_refused_and_nothing_changes(manager, driver, clock):
    await installed(manager)
    await manager.start("hello")
    await manager.stop("hello")
    rec = manager.apps["hello"]
    before = (dict(rec), len(driver.started()))
    clock.advance(60)
    with pytest.raises(DesiredChanged) as err:
        await manager.start("hello", if_desired=IDLE)
    assert (err.value.status, err.value.kind, err.value.desired) == (409, "desired_changed", STOPPED)
    assert err.value.body()["desired"] == STOPPED
    assert (dict(rec), len(driver.started())) == before  # no start, no activity, no save of anything new
    assert not running(driver)
    await manager.reconcile_app("hello")
    assert not running(driver)


async def test_running_app_is_not_restarted_by_an_idle_wake(manager, driver):
    await installed(manager)
    await manager.start("hello")
    n = len(driver.started())
    with pytest.raises(DesiredChanged):
        await manager.start("hello", if_desired=IDLE)
    assert len(driver.started()) == n


async def test_without_if_desired_start_is_unchanged(manager, driver):
    """An admin's own start still starts a stopped app (today's behaviour)."""
    await installed(manager)
    await manager.stop("hello")
    out = await manager.start("hello")
    assert out["desired"] == RUNNING and running(driver)


async def test_stop_between_the_callers_check_and_the_start_wins(manager, driver):
    """The hub checks eligibility (the app is idle), an admin stops it, then the hub's start arrives."""
    await installed(manager)
    proceed = asyncio.Event()
    checked = asyncio.Event()

    async def hub_wake():
        assert manager.apps["hello"]["desired"] == IDLE  # the hub's eligibility check passed
        checked.set()
        await proceed.wait()  # barrier: held after the check, before the handoff
        return await manager.start("hello", if_desired=IDLE)

    wake = asyncio.create_task(hub_wake())
    await checked.wait()
    await manager.stop("hello")  # the admin's stop lands in between
    proceed.set()
    with pytest.raises(DesiredChanged):
        await wake
    assert manager.apps["hello"]["desired"] == STOPPED
    assert not running(driver)


async def test_start_waiting_on_a_stop_in_progress_is_refused(manager, driver, monkeypatch):
    """A stop holding the lock (Docker slow to stop) and a conditional start queued on it: the start sees
    the stop's ``desired`` once it gets the lock."""
    await installed(manager)
    release = threading.Event()
    in_stop = threading.Event()
    real_stop = driver.stop

    def slow_stop(app_id):
        in_stop.set()
        release.wait(5)
        return real_stop(app_id)

    monkeypatch.setattr(driver, "stop", slow_stop)
    stop = asyncio.create_task(manager.stop("hello"))
    while not in_stop.is_set():
        await asyncio.sleep(0.01)
    start = asyncio.create_task(manager.start("hello", if_desired=IDLE))
    await asyncio.sleep(0.05)
    assert not start.done()  # queued on the app's lock
    release.set()
    await stop
    with pytest.raises(DesiredChanged):
        await start
    assert manager.apps["hello"]["desired"] == STOPPED
    assert not running(driver)


async def test_start_that_gets_the_lock_first_is_then_stopped_normally(manager, driver, monkeypatch):
    await installed(manager)
    release = threading.Event()
    in_start = threading.Event()
    real_start = driver.start

    def slow_start(plan):
        in_start.set()
        release.wait(5)
        return real_start(plan)

    monkeypatch.setattr(driver, "start", slow_start)
    start = asyncio.create_task(manager.start("hello", wait=False, if_desired=IDLE))
    while not in_start.is_set():
        await asyncio.sleep(0.01)
    stop = asyncio.create_task(manager.stop("hello"))
    await asyncio.sleep(0.05)
    assert not stop.done()
    release.set()
    await start
    await stop
    assert manager.apps["hello"]["desired"] == STOPPED
    assert not running(driver)


@pytest.fixture
def client(cfg, driver, catalog, verifier):
    app = create_app(cfg, driver, catalog, verifier, run_background=False)
    with TestClient(app, headers={"Authorization": f"Bearer {SUP_TOKEN}"}) as c:
        yield c


def _install(client):
    assert client.put("/apps/hello", json=put_body()).status_code == 202
    for _ in range(100):
        if client.get("/apps/hello").json()["status"] == "installed":
            return
        time.sleep(0.02)
    raise AssertionError("not installed")


def soon(s=5.0):
    return time.time() + s


def test_api_conditional_start(client):
    assert client.get("/healthz").json()["conditional_start"] == 2
    _install(client)
    assert client.post("/apps/hello/stop").json()["desired"] == STOPPED
    r = client.post("/apps/hello/wake", json={"if_desired": "idle", "not_after": soon()})
    assert r.status_code == 409
    assert r.json() == {"detail": "hello is stopped, not idle; not started", "kind": "desired_changed",
                        "desired": "stopped"}
    assert client.get("/apps/hello").json()["running"] is False
    assert client.post("/apps/hello/wake", json={"if_desired": "stopped", "not_after": soon()}).status_code == 200
    assert client.post("/apps/hello/start").status_code == 200  # today's start, unchanged


def test_start_takes_no_condition(client):
    """The condition lives only on /wake: /start keeps its old shape, so nothing sent to /start can be a
    condition an old supervisor would silently drop."""
    _install(client)
    client.post("/apps/hello/stop")
    assert client.post("/apps/hello/start", json={"if_desired": "idle"}).status_code == 200  # body ignored
    assert client.get("/apps/hello").json()["desired"] == RUNNING


@pytest.mark.parametrize("bad", [{"if_desired": "asleep", "not_after": "soon"}, {"if_desired": "idle", "x": 1},
                                 {"if_desired": 3}, {}, None,
                                 # f2 r3 H1: the deadline is required (an older hub's body is refused) ...
                                 {"if_desired": "idle"},
                                 # ... and near: a far deadline would let a request wait out its caller.
                                 {"if_desired": "idle", "not_after": "far"},
                                 {"if_desired": "idle", "not_after": "later"}])
def test_api_rejects_a_bad_or_missing_condition(client, bad):
    _install(client)
    if isinstance(bad, dict) and bad.get("not_after") == "soon":
        bad = {**bad, "not_after": soon()}
    elif isinstance(bad, dict) and bad.get("not_after") == "far":
        bad = {**bad, "not_after": soon(3600)}
    r = client.post("/apps/hello/wake", json=bad) if bad is not None else client.post("/apps/hello/wake")
    assert r.status_code == 422
    assert client.get("/apps/hello").json()["running"] is False


# f2 r3 H1: a conditional start is decided by its deadline or not at all. The hub holds its authority (the
# share and install locks) only until then; a start queued past it must not act on authority since lost.

async def test_start_queued_past_its_deadline_is_refused(manager, driver, monkeypatch):
    """A stop holds the lock (Docker slow); a wake queues behind it; by the time it gets the lock its
    deadline has gone: refused, nothing changes. The stop here ends as idle (an on-demand app's own stop
    path), so only the deadline can refuse it."""
    await installed(manager)
    release = threading.Event()
    in_hold = threading.Event()
    real_start = driver.start

    def slow(plan):
        in_hold.set()
        release.wait(5)
        return real_start(plan)

    # An unconditional start holding the lock stands in for any slow lock holder.
    monkeypatch.setattr(driver, "start", slow)
    first = asyncio.create_task(manager.start("hello", wait=False))
    while not in_hold.is_set():
        await asyncio.sleep(0.01)
    monkeypatch.setattr(driver, "start", real_start)
    await asyncio.sleep(0)
    deadline = time.time() + 0.2
    late = asyncio.create_task(manager.start("hello", wait=False, if_desired=RUNNING, not_after=deadline))
    await asyncio.sleep(0.05)
    assert not late.done()  # queued on the app's lock
    await asyncio.sleep(0.3)  # the caller's deadline passes while it waits
    n = len(driver.started())
    release.set()
    await first
    with pytest.raises(RequestError) as err:
        await late
    assert (err.value.status, err.value.kind) == (409, "deadline_passed")
    assert len(driver.started()) == n + 1  # only the first start's container (if any) - no second start


async def test_deadline_is_checked_after_the_lock_not_before(manager, driver, monkeypatch):
    """Negative control for the class: the same request decided in time starts the app."""
    await installed(manager)
    out = await manager.start("hello", wait=False, if_desired=IDLE, not_after=time.time() + 5)
    assert out["desired"] == RUNNING and running(driver)


async def test_past_deadline_refuses_before_anything_changes(manager, driver, monkeypatch):
    await installed(manager)
    monkeypatch.setattr(manager_mod, "wall_clock", lambda: 1000.0)
    rec = manager.apps["hello"]
    before = (dict(rec), len(driver.started()))
    with pytest.raises(RequestError) as err:
        await manager.start("hello", if_desired=IDLE, not_after=999.0)
    assert err.value.kind == "deadline_passed"
    assert (dict(rec), len(driver.started())) == before
    assert not running(driver)


async def test_a_live_level_probe_that_answers_after_the_deadline_starts_nothing(
        manager, driver, hub, monkeypatch):
    """A scoped app: the hub-level probe (slow while the hub restarts) answers after the caller's
    authority expired. Rechecked after the probe: nothing touched, recorded or started."""
    driver.manifest_for("hello", min_hub=1)
    hub.value = 1
    await installed(manager)
    now = [1000.0]
    monkeypatch.setattr(manager_mod, "wall_clock", lambda: now[0])
    real_get = hub.get

    def slow_get(fresh=False):
        now[0] = 1010.0  # the probe took 10 s
        return real_get(fresh)

    hub.get = slow_get
    rec = manager.apps["hello"]
    before = (dict(rec), len(driver.started()))
    asks = hub.asks
    with pytest.raises(RequestError) as err:
        await manager.start("hello", wait=False, if_desired=IDLE, not_after=1005.0)
    assert err.value.kind == "deadline_passed"
    assert hub.asks == asks + 1  # the probe was asked (the first deadline check passed)
    assert (dict(rec), len(driver.started())) == before  # desired, last_activity, start_pending unchanged
    assert not running(driver)
    # Negative control: the same probe answering in time starts it.
    now[0] = 1000.0
    out = await manager.start("hello", wait=False, if_desired=IDLE, not_after=1020.0)
    assert out["desired"] == RUNNING and running(driver)


@pytest.mark.parametrize("level, definite", [(1, True), (0, True), (0, False)],
                         ids=["sufficient", "insufficient", "no answer"])
async def test_a_late_probe_reply_of_any_kind_changes_nothing(manager, driver, hub, monkeypatch, level, definite):
    """Whatever the late probe says (enough, too low, or nothing), the expired wake records nothing:
    no failure, no retry backoff, no error, no save."""
    driver.manifest_for("hello", min_hub=1)
    hub.value = 1
    await installed(manager)
    rec = manager.apps["hello"]
    now = [1000.0]
    monkeypatch.setattr(manager_mod, "wall_clock", lambda: now[0])
    real_get = hub.get

    def slow_get(fresh=False):
        now[0] = 1010.0
        hub.value, hub.definite = level, definite
        return real_get(fresh)

    hub.get = slow_get
    before = (copy.deepcopy(rec), len(driver.started()))
    saves = []
    real_save = manager.save
    monkeypatch.setattr(manager, "save", lambda *a, **k: (saves.append(1), real_save(*a, **k))[1])
    with pytest.raises(RequestError) as err:
        await manager.start("hello", wait=False, if_desired=IDLE, not_after=1005.0)
    assert err.value.kind == "deadline_passed"
    assert (rec, len(driver.started())) == before  # no failure, backoff, error or last_activity
    assert not saves and not running(driver)


def test_api_wake_past_its_deadline_is_409_and_starts_nothing(client):
    _install(client)
    r = client.post("/apps/hello/wake", json={"if_desired": "idle", "not_after": time.time() - 1})
    assert r.status_code == 409 and r.json()["kind"] == "deadline_passed"
    assert client.get("/apps/hello").json()["running"] is False
