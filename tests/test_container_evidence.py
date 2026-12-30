"""The hub's HA fence trusts what the container itself runs: GET /apps/<id>
carries ``running``, ``container_image`` and ``container_token_id`` from ONE
docker inspection (never the record's own idea of what should run). And the
hub-level fence stops a running scoped app after a hub downgrade without the
app lock or waiting for an upgrade (a stalled pull)."""
import asyncio
import threading
from unittest import mock

import pytest
from docker.errors import NotFound
from fastapi.testclient import TestClient

from bdh_supervisor import templates as T
from bdh_supervisor.api import create_app
from bdh_supervisor.docker_driver import DockerDriver
from bdh_supervisor.manager import Manager

from .conftest import SUP_TOKEN, TOKEN, image_for
from .test_manager import installed, request, settle

OTHER = "cd" * 32


@pytest.fixture
def manager(cfg, driver, catalog, verifier, clock):
    return Manager(cfg, driver, catalog, verifier, clock=clock)


def test_docker_state_reads_image_and_token_fingerprint_from_one_inspection(cfg):
    d = DockerDriver(cfg, client=mock.MagicMock())
    ref = image_for("hello", "1.0.0")
    app = {"State": {"Running": True, "Status": "running"}, "Image": "sha256:app",
           "Config": {"Image": ref, "Env": ["A=1", f"{T.TOKEN_ENV}={TOKEN}", "B=2"]}}
    calls = []

    def inspect(name):
        calls.append(name)
        if name != "bdh-app-hello":
            raise NotFound(name)
        return app

    d.api.inspect_container.side_effect = inspect
    d._image_id = lambda ref: ""
    st = d.state("hello")
    assert calls.count("bdh-app-hello") == 1  # the same inspection
    assert st.running and st.image_ref == ref and st.token_id == T.token_id(TOKEN)
    assert TOKEN not in repr(st)
    # No token in the environment: no fingerprint (never a match by accident).
    app["Config"]["Env"] = ["A=1"]
    assert d.state("hello").token_id is None


async def test_status_reports_the_container_not_the_record(manager, driver):
    await installed(manager)
    await manager.start("hello", wait=False)
    view = await manager.status("hello")
    assert view["running"] is True
    assert view["container_image"] == image_for("hello", "1.0.0")
    assert view["container_token_id"] == T.token_id(TOKEN) == view["token_id"]
    assert TOKEN not in str(view)
    # The record moves on (a new token, not yet applied): the container's
    # evidence still says what really runs.
    rec = manager.apps["hello"]
    rec["token"] = OTHER
    view = await manager.status("hello")
    assert view["token_id"] == T.token_id(OTHER)
    assert view["container_token_id"] == T.token_id(TOKEN)
    # Stopped: running False; gone: no evidence at all.
    driver.stop("hello")
    view = await manager.status("hello")
    assert view["running"] is False and view["container_image"] == image_for("hello", "1.0.0")
    driver.containers.pop("hello")
    view = await manager.status("hello")
    assert view["running"] is False and view["container_image"] == "" and view["container_token_id"] is None


async def test_status_after_a_native_rollback_shows_the_restored_image(manager, driver, hub):
    await installed(manager)
    await manager.put("hello", request(version="1.1.0"))
    await settle(manager)
    await manager.start("hello", wait=False)
    assert (await manager.status("hello"))["container_image"] == image_for("hello", "1.1.0")
    await manager.rollback("hello")
    await settle(manager)
    view = await manager.status("hello")
    assert view["pinned"] is True
    assert view["container_image"] == image_for("hello", "1.0.0")
    # The same token runs on: only the image tells the hub it changed.
    assert view["container_token_id"] == T.token_id(TOKEN)


def test_healthz_flags_container_evidence(cfg, driver, catalog, verifier):
    app = create_app(cfg, driver, catalog, verifier, run_background=False)
    with TestClient(app, headers={"Authorization": f"Bearer {SUP_TOKEN}"}) as client:
        assert client.get("/healthz").json()["container_evidence"] is True


# -- the hub-level fence, lock-free -------------------------------------------------

async def test_a_downgrade_during_a_stalled_pull_stops_the_running_scoped_app(manager, catalog, driver, clock, hub):
    driver.manifest_for("hello", min_hub=1)
    hub.value = 1
    rec = await installed(manager)
    await manager.start("hello", wait=False)
    assert driver.state("hello").running
    # An update whose pull stalls: the app lock is held and rec["upgrade"] set.
    gate = threading.Event()
    real_pull = driver.pull

    def stalled(app_id, ref):
        gate.wait(10)
        return real_pull(app_id, ref)

    driver.pull = stalled
    await manager.put("hello", request(version="1.1.0"))
    for _ in range(50):
        await asyncio.sleep(0.01)
        if (rec.get("upgrade") or {}).get("stage") == "verified":
            break
    assert manager.lock("hello").locked() and rec["upgrade"]
    # The hub is downgraded under it; nothing is PUT.
    hub.value = 0
    await manager.reconcile_app("hello")  # the locked path skips it...
    assert driver.state("hello").running
    await manager.fence_hub_level()       # ...the fence doesn't
    assert not driver.state("hello").running and "needs a newer hub" in rec["error"]
    # The pull finishes; the new version (min_hub 1 too) is refused or not
    # started on the old hub.
    gate.set()
    await settle(manager)
    assert not driver.state("hello").running
    clock.advance(10_000)
    await manager.tick(clock())
    assert not driver.state("hello").running


async def test_the_fence_needs_a_definite_answer_and_spares_unscoped_apps(manager, catalog, driver, hub):
    driver.manifest_for("hello", min_hub=1)
    hub.value = 1
    await installed(manager)
    driver.manifest_for("plain")
    await installed(manager, "plain", slot=4)
    await manager.start("hello", wait=False)
    await manager.start("plain", wait=False)
    hub.value, hub.definite = 0, False  # restarting: no answer
    await manager.fence_hub_level()
    assert driver.state("hello").running
    hub.definite = True
    asks = hub.asks
    await manager.fence_hub_level()
    assert not driver.state("hello").running and driver.state("plain").running
    assert hub.asks == asks + 1  # once per pass
    # Nothing scoped runs: the hub isn't asked at all.
    asks = hub.asks
    await manager.fence_hub_level()
    assert hub.asks == asks


async def test_the_fence_judges_the_image_the_container_runs(manager, catalog, driver, hub):
    # Installed 1.0.0 is unscoped; an upgrade to a scoped 1.1.0 already runs
    # its container (the record not yet switched): that one is judged.
    driver.manifest_for("hello")
    hub.value = 1
    rec = await installed(manager)
    await manager.start("hello", wait=False)
    up_image = image_for("hello", "1.1.0")
    rec["upgrade"] = {"version": "1.1.0", "image": up_image, "stage": "snapshot", "manifest": {"min_hub": 1}}
    driver.containers["hello"]["ref"] = up_image
    hub.value = 0
    await manager.fence_hub_level()
    assert not driver.state("hello").running
    # And the other way round: the old unscoped image runs, the upgrade target is scoped.
    driver.containers["hello"].update(running=True, ref=rec["image"])
    await manager.fence_hub_level()
    assert driver.state("hello").running
