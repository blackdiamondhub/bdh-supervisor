"""What changed porting the container-evidence branch onto main (#116):
the settled status carries the evidence too, the hub-minted (``expect_image``)
path refuses a build the hub is too old for, and the hub-level fence never
inspects an app that has no scoped build and never waits for a stalled Docker.
"""
import time

import pytest
from fastapi.testclient import TestClient

from bdh_supervisor import templates as T
from bdh_supervisor.api import create_app
from bdh_supervisor.manager import INSPECT_WORKERS, Manager, RequestError

from .conftest import SUP_TOKEN, TOKEN, image_for
from .test_manager import installed, request, settle


@pytest.fixture
def manager(cfg, driver, catalog, verifier, clock):
    return Manager(cfg, driver, catalog, verifier, clock=clock)


class _Saturated:
    """Every inspection thread busy (a stalled Docker) for the block."""

    def __init__(self, manager):
        self.m = manager

    def __enter__(self):
        with self.m._inspect_guard:
            self.m._inspecting = INSPECT_WORKERS
        return self

    def __exit__(self, *exc):
        with self.m._inspect_guard:
            self.m._inspecting = 0


async def test_the_settled_status_carries_the_container_evidence(manager, driver):
    await installed(manager)
    await manager.start("hello", wait=False)
    view = await manager.status("hello", settled=True)
    assert view["settled"] is True and view["running"] is True
    assert view["container_image"] == image_for("hello", "1.0.0")
    assert view["container_token_id"] == T.token_id(TOKEN)
    driver.containers.pop("hello")
    view = await manager.status("hello", settled=True)
    assert view["running"] is False and view["container_image"] == "" and view["container_token_id"] is None


async def test_the_list_view_has_no_container_evidence(manager):
    """The hub treats a ``container_image`` key as "inspected": the list view never inspects."""
    await installed(manager)
    view = manager.view(manager.apps["hello"])
    assert "container_image" not in view and "container_token_id" not in view and "running" not in view
    assert view["token_id"] == T.token_id(TOKEN)


async def test_a_hub_minted_install_the_hub_is_too_old_for_is_refused(manager, driver, catalog, hub):
    catalog.min_hub[("hello", "1.0.0")] = 1
    hub.value = 0
    with pytest.raises(RequestError) as err:
        await manager.put("hello", request(expect_image=image_for("hello", "1.0.0")))
    assert (err.value.status, err.value.kind) == (409, "needs_newer_hub")
    await settle(manager)
    assert "hello" not in manager.apps and driver.calls == []
    # The same request once the hub is new enough.
    hub.value = 1
    await manager.put("hello", request(expect_image=image_for("hello", "1.0.0")))
    await settle(manager)
    assert manager.apps["hello"]["installed_version"] == "1.0.0"


async def test_the_fence_never_inspects_an_app_with_no_scoped_build(manager, driver, hub):
    driver.manifest_for("hello")
    await installed(manager)
    await manager.start("hello", wait=False)
    hub.value, hub.definite = 0, True
    inspected = []
    real = driver.state
    driver.state = lambda app_id: inspected.append(app_id) or real(app_id)
    await manager.fence_hub_level()
    assert inspected == [] and hub.asks == 0
    assert real("hello").running


async def test_the_fence_fails_fast_when_inspections_are_backed_up(manager, driver, hub):
    driver.manifest_for("hello", min_hub=1)
    hub.value = 1
    await installed(manager)
    await manager.start("hello", wait=False)
    hub.value = 0
    with _Saturated(manager):
        start = time.monotonic()
        await manager.fence_hub_level()
        assert time.monotonic() - start < 0.5
    assert driver.state("hello").running  # unknown state: nothing stopped on a guess
    await manager.fence_hub_level()
    assert not driver.state("hello").running


async def test_the_recovery_check_fails_fast_when_inspections_are_backed_up(manager, driver, hub):
    driver.manifest_for("hello", min_hub=1)
    hub.value = 1
    rec = await installed(manager)
    await manager.start("hello", wait=False)
    hub.value = 0
    with _Saturated(manager):
        start = time.monotonic()
        assert await manager._stop_if_hub_too_old(rec, manager.plan(rec)) is False
        assert time.monotonic() - start < 0.5
    assert driver.state("hello").running
    assert await manager._stop_if_hub_too_old(rec, manager.plan(rec)) is True
    assert not driver.state("hello").running


def test_healthz_keeps_mains_flags_and_adds_the_evidence_ones(cfg, driver, catalog, verifier):
    app = create_app(cfg, driver, catalog, verifier, run_background=False)
    with TestClient(app, headers={"Authorization": f"Bearer {SUP_TOKEN}"}) as client:
        health = client.get("/healthz").json()
    assert health["container_evidence"] is True and health["token_id"] is True
    assert health["min_hub"] is True and health["hub_level_live"] is True
    # The hub reads the rebuild window as an int >= 1 (capabilities()): unchanged by the port.
    assert isinstance(health["rebuild_window"], int) and health["rebuild_window"] >= 1
