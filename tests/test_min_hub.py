"""min_hub: the supervisor never installs, rebuilds, rolls back to or starts an
app image that needs a newer hub than the one asking (an older hub, which
sends no hub_level, counts as 0). And token_id in app views."""
import copy
import hashlib

import pytest
from fastapi.testclient import TestClient

from bdh_supervisor.api import create_app
from bdh_supervisor.catalog import CatalogError, find_version, min_hub, rebuild_check
from bdh_supervisor.manager import FAILED, INSTALLED, ConflictError, Manager, RequestError

from .conftest import BASE, PREFIX, SUP_TOKEN, TOKEN, image_for, local_ts
from .test_manager import installed, request, settle


@pytest.fixture
def manager(cfg, driver, catalog, verifier, clock):
    return Manager(cfg, driver, catalog, verifier, clock=clock)

DIGEST = "sha256:" + "c" * 64


def entry(version, **kw):
    return {"version": version, "hub_api": 2, "kind": "image", "build": "b1", "channel": "stable",
            "image": f"{PREFIX}bdh-app-hello@{DIGEST}", "base": BASE, **kw}


def cat(*entries):
    return {"schema": 1, "apps": {"hello": {"versions": list(entries)}}}


# -- the catalog functions ---------------------------------------------------

@pytest.mark.parametrize("doc, level", [
    ({}, 0), (None, 0), ({"min_hub": None}, 0), ({"min_hub": 0}, 0), ({"min_hub": 1}, 1), ({"min_hub": 3}, 3),
    # malformed values refuse rather than admit
    ({"min_hub": "1"}, 10_001), ({"min_hub": True}, 10_001), ({"min_hub": -1}, 10_001),
    ({"min_hub": 1.5}, 10_001), ({"min_hub": 10**9}, 10_001), ({"min_hub": [1]}, 10_001),
])
def test_min_hub_reads_entries_and_manifests(doc, level):
    assert min_hub(doc) == level


def test_find_version_refuses_an_entry_above_the_hub_level():
    data = cat(entry("1.0.0", min_hub=1))
    for level in (0,):  # an older hub sends none: 0
        with pytest.raises(CatalogError, match="needs a newer hub"):
            find_version(data, "hello", "1.0.0", 2, PREFIX, level)
    with pytest.raises(CatalogError, match="needs a newer hub"):
        find_version(data, "hello", "1.0.0", 2, PREFIX)  # the default is 0 too
    assert find_version(data, "hello", "1.0.0", 2, PREFIX, 1).version == "1.0.0"
    assert find_version(data, "hello", "1.0.0", 2, PREFIX, 2).version == "1.0.0"
    with pytest.raises(CatalogError):
        find_version(cat(entry("1.0.0", min_hub="x")), "hello", "1.0.0", 2, PREFIX, 5)


def test_rebuild_check_refuses_and_ignores_newer_entries_the_hub_cant_take():
    data = cat(entry("1.0.0"), entry("1.1.0", min_hub=1))
    with pytest.raises(CatalogError, match="needs a newer hub"):
        rebuild_check(cat(entry("1.0.0", min_hub=1)), "hello", "1.0.0", 2, PREFIX, {}, 0)
    # 1.1.0 can't be offered to a level-0 hub, so it doesn't hold back 1.0.0's rebuild.
    assert rebuild_check(data, "hello", "1.0.0", 2, PREFIX, {}, 0)["newer"] is False
    assert rebuild_check(data, "hello", "1.0.0", 2, PREFIX, {}, 1)["newer"] is True


# -- the manager -------------------------------------------------------------

async def test_install_refused_without_a_hub_level(manager, catalog, driver):
    catalog.min_hub[("hello", "1.0.0")] = 1
    rec = await installed(manager)  # an older hub: no hub_level
    assert rec["status"] == FAILED and "needs a newer hub" in rec["error"]
    assert not driver.named("pull") and not driver.started()


async def test_install_refused_below_and_allowed_at_the_level(manager, catalog, driver):
    catalog.min_hub[("hello", "1.0.0")] = 2
    rec = await installed(manager, hub_level=1)
    assert rec["status"] == FAILED and not driver.named("pull")
    catalog.min_hub[("hello", "1.0.0")] = 1
    await manager.put("hello", request(hub_level=1))
    await settle(manager)
    assert manager.apps["hello"]["status"] == INSTALLED and manager.apps["hello"]["hub_level"] == 1


async def test_an_image_whose_manifest_needs_more_is_not_swapped_in(manager, catalog, driver):
    # The catalog entry leaves min_hub out; the image's own manifest says it.
    await installed(manager, hub_level=1)
    driver.manifest_for("hello", min_hub=2)
    await manager.put("hello", request(version="1.1.0", hub_level=1))
    await settle(manager)
    rec = manager.apps["hello"]
    assert rec["status"] == FAILED and "needs a newer hub" in rec["error"]
    assert rec["installed_version"] == "1.0.0" and rec["image"] == image_for("hello", "1.0.0")
    assert not driver.named("snapshot")


async def test_a_cached_image_is_not_started_once_the_hub_level_drops(manager, catalog, driver, clock):
    driver.manifest_for("hello", min_hub=1)
    catalog.min_hub[("hello", "1.0.0")] = 1
    rec = await installed(manager, hub_level=1)
    assert rec["status"] == INSTALLED
    await manager.start("hello", wait=False)
    assert len(driver.started()) == 1
    driver.stop("hello")
    # A downgraded hub's settings PUT (no hub_level).
    await manager.put("hello", request(mode="settings"))
    await settle(manager)
    assert rec["hub_level"] == 0
    with pytest.raises(Exception, match="needs a newer hub"):
        await manager.start("hello", wait=False)
    # The reconcile loop (an interrupted start, then the crash backoff) never starts it either.
    rec["start_pending"] = True
    await manager.reconcile_app("hello")
    clock.advance(10_000)
    await manager.reconcile_app("hello")
    assert len(driver.started()) == 1
    assert rec["next_start"] > 0 and "needs a newer hub" in rec["error"]


async def test_rollback_refuses_a_previous_version_the_hub_cant_take(manager, catalog, driver):
    driver.manifest_for("hello", min_hub=1)
    await installed(manager, hub_level=1)
    await manager.put("hello", request(version="1.1.0", hub_level=1))
    await settle(manager)
    rec = manager.apps["hello"]
    assert rec["installed_version"] == "1.1.0" and rec["previous"]["snapshot"]
    before = copy.deepcopy(rec)
    await manager.put("hello", request(version="1.1.0", mode="settings"))  # level 0 now
    await settle(manager)
    with pytest.raises(ConflictError, match="needs a newer hub"):
        await manager.rollback("hello")
    assert not driver.named("restore")
    assert rec["installed_version"] == before["installed_version"]
    # At the level it needs, the same rollback goes ahead.
    await manager.put("hello", request(version="1.1.0", mode="settings", hub_level=1))
    await settle(manager)
    await manager.rollback("hello")
    assert rec["installed_version"] == "1.0.0"


async def test_admin_rebuild_refused_without_the_level(manager, catalog, driver):
    await installed(manager, hub_level=1)
    catalog.builds["hello"] = "b2"
    catalog.min_hub[("hello", "1.0.0")] = 1
    with pytest.raises(RequestError) as exc:
        await manager.put("hello", request(mode="rebuild"))  # an older hub
    assert exc.value.status == 409 and "needs a newer hub" in str(exc.value.body())
    view = await manager.put("hello", request(mode="rebuild", hub_level=1))
    assert view["status"] == "installing"


async def test_nightly_rebuild_uses_the_stored_level(manager, catalog, driver, clock):
    await installed(manager)  # level 0
    catalog.min_hub[("hello", "1.0.0")] = 1
    catalog.builds["hello"] = "b2"
    clock.now = local_ts("2026-12-06 03:30")  # inside the 03:00-04:00 window
    reason, ref = manager._admit(manager.apps["hello"], catalog.load(), clock())
    assert ref is None and "needs a newer hub" in reason
    manager._detect(catalog.load())
    assert manager.apps["hello"]["rebuild_available"] is None


# -- the API -------------------------------------------------------------------

def test_healthz_flags_token_id_and_hub_level_validation(cfg, driver, catalog, verifier):
    app = create_app(cfg, driver, catalog, verifier, run_background=False)
    with TestClient(app, headers={"Authorization": f"Bearer {SUP_TOKEN}"}) as client:
        health = client.get("/healthz").json()
        assert health["min_hub"] is True and health["token_id"] is True
        body = {"version": "1.0.0", "token": TOKEN, "slot": 1, "network": "none"}
        for bad in (-1, 10_001, "x", 1.5):
            assert client.put("/apps/hello", json={**body, "hub_level": bad}).status_code == 422, bad
        view = client.put("/apps/hello", json={**body, "hub_level": 1}).json()
        assert view["token_id"] == hashlib.sha256(TOKEN.encode()).hexdigest()[:16]
        assert TOKEN not in str(view)
        assert view["hub_level"] == 1
