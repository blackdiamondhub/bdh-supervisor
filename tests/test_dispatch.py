"""Hub → app calls forwarded only to the build the hub admitted (hub M2).

The hub calls an app at a fixed address per slot. A same-version rebuild swaps
the container behind that address, so only the supervisor, which makes every
swap under the app's lock, can promise the build that gets a call is the one
the hub checked. These tests hold a call in flight and try to swap under it.
"""
import asyncio
import base64
import http.server
import socket
import threading
import time

import pytest
from fastapi.testclient import TestClient

from bdh_supervisor import docker_driver
from bdh_supervisor import templates as T
from bdh_supervisor.api import create_app
from bdh_supervisor.driver import DriverError, token_fingerprint
from bdh_supervisor.manager import Manager, RequestError

from .conftest import SUP_TOKEN, image_for
from .test_manager import settle
from .test_rebuild import NEW, OLD, night, rebuilt

SIGNED = {"x-bdh-time": "1", "x-bdh-nonce": "n", "x-bdh-signature-v2": "s", "content-type": "application/json"}


@pytest.fixture
def manager(cfg, driver, catalog, verifier, clock):
    return Manager(cfg, driver, catalog, verifier, clock=clock)


def call(manager, image=OLD, path="/_bdh/appliances/decode", body=b"{}"):
    return manager.dispatch("hello", image, "POST", path, SIGNED, body, 15)


def built(driver, image):
    """What the fake app answers when ``image``'s container runs."""
    return f'{{"built_from": "{driver.image_id(image)}"}}'.encode()


def forwards(driver):
    return driver.named("forward")


class Gate:
    """Blocks the forward in its thread until released."""

    def __init__(self):
        self.entered, self.go = threading.Event(), threading.Event()

    def __call__(self, plan):
        self.entered.set()
        assert self.go.wait(5)


async def entered(gate):
    for _ in range(500):
        if gate.entered.is_set():
            return
        await asyncio.sleep(0.01)
    raise AssertionError("the forward never started")


# -- the build named, and only it --------------------------------------------------

async def test_a_call_reaches_the_running_build_it_names(manager, driver, catalog):
    await rebuilt(manager, catalog)
    out = await call(manager)
    assert out["status"] == 200 and out["image"] == OLD
    assert out["body"] == built(driver, OLD)
    (_, app_id, method, path, headers, body), = forwards(driver)
    assert (app_id, method, path, body) == ("hello", "POST", "/_bdh/appliances/decode", b"{}")
    assert headers == SIGNED


@pytest.mark.parametrize("image", [NEW, image_for("other", "1.0.0"), "", "latest", OLD.rsplit("@", 1)[0]])
async def test_a_call_naming_another_build_is_never_sent(manager, driver, catalog, image):
    await rebuilt(manager, catalog)
    with pytest.raises(RequestError) as err:
        await call(manager, image)
    assert (err.value.status, err.value.kind) == (409, "image_mismatch")
    assert forwards(driver) == []


async def test_the_same_digest_under_the_old_org_name_is_the_same_build(manager, driver, catalog):
    await rebuilt(manager, catalog)
    renamed = OLD.replace("blackdiamondhub/", "blackdiamondlodge/")
    assert (await call(manager, renamed))["image"] == OLD


async def test_a_stopped_app_is_not_woken_by_a_call(manager, driver, catalog):
    await rebuilt(manager, catalog)
    await manager.stop("hello")
    with pytest.raises(RequestError) as err:
        await call(manager)
    assert err.value.kind == "not_running" and forwards(driver) == []
    assert not driver.containers["hello"]["running"]


async def test_a_container_that_isnt_the_recorded_build_gets_nothing(manager, driver, catalog):
    """The record says OLD but the container runs something else (changed outside the supervisor)."""
    await rebuilt(manager, catalog)
    driver.containers["hello"]["image"] = driver.image_id(NEW)
    with pytest.raises(RequestError) as err:
        await call(manager)
    assert err.value.kind == "image_mismatch" and forwards(driver) == []


async def test_mid_upgrade_or_mid_start_nothing_is_sent(manager, driver, catalog):
    rec = await rebuilt(manager, catalog)
    for flag in ("upgrade", "start_pending"):
        rec[flag] = {"stage": "pulled"} if flag == "upgrade" else True
        with pytest.raises(RequestError):
            await call(manager)
        rec.pop(flag) if flag == "upgrade" else rec.update(start_pending=False)
    assert forwards(driver) == []


# -- a swap can't happen under a call ---------------------------------------------

async def test_a_rebuild_waits_for_the_call_in_flight_and_then_the_old_build_gets_nothing(
        manager, driver, catalog, clock):
    """The check → send boundary: the rebuild that would swap the container is
    held at the app's lock until the answer is in; after it, the old build's
    name is refused."""
    await rebuilt(manager, catalog)
    gate = Gate()
    driver.forward_hook = gate
    in_flight = asyncio.create_task(call(manager))
    await entered(gate)
    swap = asyncio.create_task(night(manager, clock))
    await asyncio.sleep(0.2)
    assert [c for c in driver.named("pull") if c[2] == NEW] == [] and driver.named("stop") == []
    gate.go.set()
    out = await in_flight
    assert out["image"] == OLD and out["body"] == built(driver, OLD)
    await swap
    await settle(manager)
    assert manager.apps["hello"]["image"] == NEW and driver.containers["hello"]["image"] == driver.image_id(NEW)
    driver.forward_hook = None
    with pytest.raises(RequestError) as err:
        await call(manager, OLD)
    assert err.value.kind == "image_mismatch"
    assert len(forwards(driver)) == 1
    assert (await call(manager, NEW))["image"] == NEW


async def test_a_stop_and_a_restart_wait_for_the_call_too(manager, driver, catalog):
    await rebuilt(manager, catalog)
    gate = Gate()
    driver.forward_hook = gate
    in_flight = asyncio.create_task(call(manager))
    await entered(gate)
    stop = asyncio.create_task(manager.stop("hello"))
    restart = asyncio.create_task(manager.start("hello", wait=False))
    await asyncio.sleep(0.2)
    assert driver.named("stop") == [] and len(driver.started()) == 1
    gate.go.set()
    assert (await in_flight)["status"] == 200
    await stop
    await restart


async def test_a_cancelled_call_keeps_the_lock_until_its_request_is_done(manager, driver, catalog, clock):
    """The hub hung up: the request thread may still be sending, so no swap may start yet."""
    await rebuilt(manager, catalog)
    gate = Gate()
    driver.forward_hook = gate
    in_flight = asyncio.create_task(call(manager))
    await entered(gate)
    in_flight.cancel()
    await asyncio.sleep(0.05)
    assert manager.lock("hello").locked()
    swap = asyncio.create_task(night(manager, clock))
    await asyncio.sleep(0.2)
    assert [c for c in driver.named("pull") if c[2] == NEW] == []
    gate.go.set()
    with pytest.raises(asyncio.CancelledError):
        await in_flight
    await swap
    await settle(manager)
    assert manager.apps["hello"]["image"] == NEW


async def test_an_app_that_doesnt_answer_is_a_driver_error(manager, driver, catalog):
    await rebuilt(manager, catalog)

    def gone(plan):
        driver.containers["hello"]["running"] = False

    driver.forward_hook = gone
    with pytest.raises(DriverError):
        await call(manager)


# -- the API -------------------------------------------------------------------------

@pytest.fixture
def client(cfg, driver, catalog, verifier):
    app = create_app(cfg, driver, catalog, verifier, run_background=False)
    with TestClient(app, headers={"Authorization": f"Bearer {SUP_TOKEN}"}) as c:
        c.manager = app.state.manager
        yield c


def installed_via_api(client, catalog):
    client.portal.call(rebuilt, client.manager, catalog)


def dispatch_body(**kw):
    base = {"image": OLD, "method": "POST", "path": "/_bdh/appliances/decode", "headers": SIGNED,
            "body": base64.b64encode(b'{"a": 1}').decode()}
    base.update(kw)
    return base


def test_the_capability_flag(client):
    assert client.get("/healthz").json()["dispatch"] == 1


def test_dispatch_over_the_api(client, driver, catalog):
    installed_via_api(client, catalog)
    r = client.post("/apps/hello/dispatch", json=dispatch_body())
    assert r.status_code == 200, r.text
    assert r.json()["image"] == OLD and r.json()["status"] == 200
    assert base64.b64decode(r.json()["body"]) == built(driver, OLD)
    assert forwards(driver)[-1][5] == b'{"a": 1}'
    r = client.post("/apps/hello/dispatch", json=dispatch_body(image=NEW))
    assert r.status_code == 409 and r.json()["kind"] == "image_mismatch"
    assert client.post("/apps/nope/dispatch", json=dispatch_body()).status_code == 404


def test_dispatch_with_inspections_backed_up_is_503_app_state_unknown(client, driver, catalog):
    installed_via_api(client, catalog)
    m = client.manager
    with m._inspect_guard:
        m._inspecting = 2  # both inspection threads busy (stalled Docker)
    try:
        r = client.post("/apps/hello/dispatch", json=dispatch_body())
    finally:
        with m._inspect_guard:
            m._inspecting = 0
    assert r.status_code == 503 and r.json()["error"] == "app_state_unknown", r.text
    assert forwards(driver) == []


def test_dispatch_needs_the_supervisor_token(client, catalog):
    installed_via_api(client, catalog)
    r = client.post("/apps/hello/dispatch", json=dispatch_body(), headers={"Authorization": "Bearer x"})
    assert r.status_code == 401


@pytest.mark.parametrize("bad", [
    {"path": "//evil.example/x"}, {"path": "http://evil.example/"}, {"path": "/a/../../x"}, {"path": "x"},
    {"path": "/a b"}, {"path": "/a\r\nHost: x"}, {"method": "DELETE"}, {"timeout": 300},
    {"headers": {"Host": "evil.example"}}, {"headers": {"Authorization": "Bearer x"}},
    {"headers": {"x-bdh-time": "1\r\nX: y"}}, {"body": "not base64!"}, {"image": ""}, {"extra": 1},
])
def test_dispatch_validation(client, driver, catalog, bad):
    installed_via_api(client, catalog)
    assert client.post("/apps/hello/dispatch", json=dispatch_body(**bad)).status_code == 422
    assert forwards(driver) == []


# -- the Docker driver's forward -----------------------------------------------------

class _App(http.server.BaseHTTPRequestHandler):
    handled = []

    def log_message(self, *args):
        pass

    def do_POST(self):
        _App.handled.append(self.path)
        size = int(self.headers.get("Content-Length") or 0)
        seen = self.rfile.read(size)
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:1/elsewhere")
            self.end_headers()
            return
        out = b"x" * (docker_driver.MAX_FORWARD_BODY + 1) if self.path == "/big" else \
            b'{"seen": "' + seen + b'", "sig": "' + self.headers.get("x-bdh-signature-v2", "").encode() + b'"}'
        self.send_response(404 if self.path == "/missing" else 200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(out)


@pytest.fixture
def app_server(monkeypatch):
    _App.handled.clear()
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _App)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    monkeypatch.setattr(T, "upstream", lambda cfg, plan: f"http://127.0.0.1:{server.server_port}")
    yield
    server.shutdown()


class _Plan:
    app_id = "hello"


def real_driver(cfg):
    drv = object.__new__(docker_driver.DockerDriver)
    drv.cfg = cfg
    return drv


def test_the_docker_driver_forwards_and_never_follows_a_redirect(cfg, app_server):
    drv = real_driver(cfg)
    status, ctype, body = drv.forward(_Plan, "POST", "/x", SIGNED, b"hi", 5)
    assert (status, ctype, body) == (200, "application/json", b'{"seen": "hi", "sig": "s"}')
    assert drv.forward(_Plan, "POST", "/redirect", SIGNED, b"", 5)[0] == 302
    assert drv.forward(_Plan, "POST", "/missing", SIGNED, b"", 5)[0] == 404
    with pytest.raises(DriverError):
        drv.forward(_Plan, "POST", "/big", SIGNED, b"", 5)


def test_the_docker_driver_reports_no_answer(cfg, monkeypatch):
    monkeypatch.setattr(T, "upstream", lambda cfg, plan: "http://127.0.0.1:1")
    with pytest.raises(DriverError):
        real_driver(cfg).forward(_Plan, "POST", "/x", SIGNED, b"", 2)


# -- the identity that answered (hub M2) ----------------------------------------------

async def test_the_reply_names_the_token_the_answering_container_runs(manager, driver, catalog):
    """The hub commits an answer only if the build AND the token that produced it are the ones it
    approved, so the reply carries the token's fingerprint (never the token)."""
    await rebuilt(manager, catalog)
    token = driver.containers["hello"]["plan"].token
    out = await call(manager)
    assert out["token_fp"] == token_fingerprint(token) and len(out["token_fp"]) == 32
    assert token not in repr(out)
    driver.containers["hello"]["token"] = "f" * 64  # a container recreated with another token
    assert (await call(manager))["token_fp"] == token_fingerprint("f" * 64) != token_fingerprint(token)


def test_the_docker_state_reads_the_token_from_the_container_env():
    attrs = {"Config": {"Env": ["A=1", "BDH_APP_TOKEN=" + "a" * 64, "B=2"]}}
    assert docker_driver._container_token_fp(attrs) == token_fingerprint("a" * 64)
    assert docker_driver._container_token_fp({"Config": {"Env": ["A=1"]}}) == ""
    assert docker_driver._container_token_fp({}) == ""
    assert token_fingerprint("") == ""


# -- a total deadline (hub M2) ----------------------------------------------------------

class _Drip(http.server.BaseHTTPRequestHandler):
    """Answers one byte every 0.2 s for ever: a per-read socket timeout never fires."""
    closed = threading.Event()
    sent = []

    def log_message(self, *args):
        pass

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        try:
            for _ in range(200):
                self.wfile.write(b"x")
                self.wfile.flush()
                _Drip.sent.append(time.monotonic())
                time.sleep(0.2)
        except OSError:
            _Drip.closed.set()


@pytest.fixture
def drip_server(monkeypatch):
    _Drip.closed.clear()
    _Drip.sent.clear()
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Drip)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    monkeypatch.setattr(T, "upstream", lambda cfg, plan: f"http://127.0.0.1:{server.server_port}")
    yield server
    server.shutdown()


def test_a_slow_drip_answer_is_cut_at_the_total_deadline(cfg, drip_server):
    start = time.monotonic()
    with pytest.raises(DriverError, match="no answer within"):
        real_driver(cfg).forward(_Plan, "POST", "/x", SIGNED, b"", 1)
    assert time.monotonic() - start < 1.8
    # The connection was torn down: the app's next write fails and nothing keeps running against it.
    assert _Drip.closed.wait(3)
    count = len(_Drip.sent)
    time.sleep(0.6)
    assert len(_Drip.sent) == count


def test_a_connect_that_completes_after_the_deadline_sends_nothing(cfg, app_server, monkeypatch):
    """The connect is bounded by what is left of the budget, and checked again once connected: a
    connect that completes late (a slow SYN-ACK, a busy host) sends nothing to the app."""
    real = socket.create_connection
    asked = []

    def slow(address, timeout=None, *a, **kw):
        asked.append(timeout)
        sock = real(address, timeout, *a, **kw)
        time.sleep(1.3)  # connected, but only after the deadline
        return sock

    monkeypatch.setattr(docker_driver.http.client.socket, "create_connection", slow)
    deadline = time.monotonic() + 1.0
    with pytest.raises(DriverError, match="no answer within"):
        real_driver(cfg).forward(_Plan, "POST", "/x", SIGNED, b"hi", 1, deadline)
    assert asked and 0 < asked[0] <= 1.0
    time.sleep(0.3)
    assert _App.handled == []  # the app never saw the request
    with pytest.raises(DriverError, match="nothing sent"):  # an expired budget doesn't even connect
        real_driver(cfg).forward(_Plan, "POST", "/x", SIGNED, b"hi", 1, time.monotonic() - 0.01)
    assert len(asked) == 1


async def test_a_dispatch_that_waited_out_its_budget_for_the_lock_sends_nothing(manager, driver, catalog):
    """Time spent waiting for the app's lock (an install, a rebuild) counts against the call's budget:
    once the hub has given up, the call is never sent late."""
    await rebuilt(manager, catalog)
    lock = manager.lock("hello")
    await lock.acquire()

    async def release_later():
        await asyncio.sleep(1.3)
        lock.release()

    task = asyncio.create_task(release_later())
    before = len(forwards(driver))
    with pytest.raises(DriverError, match="nothing sent"):
        await manager.dispatch("hello", OLD, "POST", "/x", SIGNED, b"", 1)
    await task
    assert len(forwards(driver)) == before


def test_each_forward_uses_a_fresh_connection(cfg, app_server, monkeypatch):
    made = []
    real = docker_driver.http.client.HTTPConnection

    def track(*a, **kw):
        conn = real(*a, **kw)
        made.append(conn)
        return conn

    monkeypatch.setattr(docker_driver.http.client, "HTTPConnection", track)
    drv = real_driver(cfg)
    drv.forward(_Plan, "POST", "/x", SIGNED, b"a", 5)
    drv.forward(_Plan, "POST", "/x", SIGNED, b"b", 5)
    assert len(made) == 2 and all(c.sock is None for c in made)


async def test_a_slow_drip_releases_the_apps_lock_by_the_deadline(manager, driver, catalog, cfg, drip_server):
    """Through Manager.dispatch: the lock every container change takes is free again once the
    deadline passes, and the dripping app has been cut off."""
    await rebuilt(manager, catalog)
    real = real_driver(cfg)
    driver.forward = lambda plan, method, path, headers, body, timeout, deadline=None: real.forward(
        plan, method, path, headers, body, timeout, deadline)
    start = time.monotonic()
    with pytest.raises(DriverError, match="no answer within"):
        await manager.dispatch("hello", OLD, "POST", "/x", SIGNED, b"", 1)
    assert time.monotonic() - start < 2.5
    assert not manager.lock("hello").locked()
    assert _Drip.closed.wait(3)


class _StalledInspect:
    """``driver.state`` whose first call (dispatch's, under the app's lock) hangs until released."""

    def __init__(self, driver):
        self.real, self.armed = driver.state, True
        self.entered, self.go, self.done = threading.Event(), threading.Event(), threading.Event()

    def __call__(self, app_id, plan=None):
        if self.armed:
            self.armed = False
            self.entered.set()
            self.go.wait(10)
            out = self.real(app_id, plan)
            self.done.set()
            return out
        return self.real(app_id, plan)


@pytest.mark.parametrize("change", ["stop", "update", "uninstall"])
async def test_a_stalled_inspect_lets_container_changes_through_by_the_deadline(
        manager, driver, catalog, clock, change):
    """Docker's answer about the container is asked under the app's lock: a stalled inspect is bounded
    by the call's budget, so stop, update and uninstall get the lock once the deadline passes, and
    the call sends nothing, then or when the inspect finally answers."""
    await rebuilt(manager, catalog)
    stalled = _StalledInspect(driver)
    driver.state = stalled
    start = time.monotonic()
    with pytest.raises(DriverError, match="nothing sent"):
        await manager.dispatch("hello", OLD, "POST", "/x", SIGNED, b"", 1)
    assert stalled.entered.is_set() and not stalled.done.is_set()  # still stalled
    assert time.monotonic() - start < 1.5
    assert not manager.lock("hello").locked()
    if change == "stop":
        await asyncio.wait_for(manager.stop("hello"), 5)
        assert not driver.containers["hello"]["running"]
    elif change == "update":
        await asyncio.wait_for(night(manager, clock), 5)
        assert manager.apps["hello"]["image"] == NEW
    else:
        await asyncio.wait_for(manager.delete("hello"), 5)
        assert "hello" not in manager.apps
    stalled.go.set()
    assert await asyncio.to_thread(stalled.done.wait, 5)
    await asyncio.sleep(0.1)
    assert forwards(driver) == []


async def test_negative_control_an_unbounded_inspect_holds_the_lock(manager, driver, catalog, monkeypatch):
    """Without the bound (the inspect waited for in full), the lock stays held past the deadline."""
    await rebuilt(manager, catalog)
    stalled = _StalledInspect(driver)
    driver.state = stalled
    real_wait_for = asyncio.wait_for

    async def unbounded(aw, timeout):
        return await real_wait_for(aw, None)

    monkeypatch.setattr("bdh_supervisor.manager.asyncio.wait_for", unbounded)
    call_task = asyncio.create_task(manager.dispatch("hello", OLD, "POST", "/x", SIGNED, b"", 1))
    await asyncio.sleep(1.5)  # past the deadline
    assert manager.lock("hello").locked() and not call_task.done()
    stalled.go.set()
    with pytest.raises(DriverError, match="nothing sent"):
        await call_task
    assert forwards(driver) == []
