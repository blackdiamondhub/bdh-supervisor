"""A catalog entry's ``min_hub`` stays with its digest (#116 review): checked at admission, then kept
through staging, install and rollback, and enforced with the image manifest's own (the higher wins).
An image whose manifest leaves ``min_hub`` out is no less bound by its catalog entry. A same-version,
hub-minted PUT (``expect_image``) is refused on a hub below it before any setting or token changes.
"""
import copy

import pytest

from bdh_supervisor.manager import FAILED, INSTALLED, ConflictError, Manager, RequestError, need_of

from .conftest import BASE, TOKEN, image_for
from .test_manager import installed, request, settle

OTHER_TOKEN = "t" * 43


@pytest.fixture
def manager(cfg, driver, catalog, verifier, clock):
    return Manager(cfg, driver, catalog, verifier, clock=clock)


def test_need_of_is_the_higher_of_the_catalog_and_the_manifest():
    assert need_of({}) == 0 and need_of(None) == 0
    assert need_of({"min_hub": 1, "manifest": {}}) == 1
    assert need_of({"min_hub": 0, "manifest": {"min_hub": 2}}) == 2
    assert need_of({"min_hub": 3, "manifest": {"min_hub": 2}}) == 3
    assert need_of({"min_hub": "x"}) > 10_000  # malformed: refuses


async def test_an_install_keeps_the_catalog_requirement_the_manifest_leaves_out(manager, catalog, driver, hub):
    catalog.min_hub[("hello", "1.0.0")] = 1  # the image's own manifest says nothing
    hub.value = 1
    rec = await installed(manager)
    assert rec["status"] == INSTALLED and rec["min_hub"] == 1 and "min_hub" not in rec["manifest"]
    assert "min_hub" not in manager.view(rec)
    await manager.start("hello", wait=False)
    assert driver.state("hello").running
    # The hub is downgraded: the running app is fenced, and no start is allowed.
    hub.value = 0
    await manager.fence_hub_level()
    assert not driver.state("hello").running and "needs a newer hub" in rec["error"]
    with pytest.raises(Exception, match="needs a newer hub"):
        await manager.start("hello", wait=False)
    assert len(driver.started()) == 1


async def test_a_staged_build_keeps_its_catalog_requirement_across_a_resume(manager, catalog, driver, hub):
    hub.value = 1
    await installed(manager)
    rec = manager.apps["hello"]
    # Admitted at level 1 (its entry needs 1; its manifest says nothing), pulled, then the supervisor
    # restarted and the hub was downgraded.
    up = {"version": "1.1.0", "image": image_for("hello", "1.1.0"), "base": BASE, "build": "",
          "min_hub": 1, "stage": "pulled", "manifest": {}, "image_id": "sha256:x"}
    rec.update({"version": "1.1.0", "upgrade": up})
    hub.value = 0
    for stage in ("pulled", "snapshot"):
        rec["upgrade"] = dict(up, stage=stage)
        await manager._sync("hello")
        assert rec["status"] == FAILED and "needs a newer hub" in rec["error"], stage
        assert rec["installed_version"] == "1.0.0" and not driver.named("snapshot")


async def test_an_upgrade_records_the_requirement_and_moves_it_to_previous(manager, catalog, driver, hub):
    catalog.min_hub[("hello", "1.0.0")] = 1
    hub.value = 1
    await installed(manager)
    await manager.put("hello", request(version="1.1.0"))  # 1.1.0 needs nothing
    await settle(manager)
    rec = manager.apps["hello"]
    assert rec["installed_version"] == "1.1.0" and need_of(rec) == 0
    assert rec["previous"]["min_hub"] == 1 and rec["previous"]["manifest"].get("min_hub") is None
    # Rolling back to 1.0.0 on a hub below it is refused, though its manifest says nothing.
    before = copy.deepcopy(rec)
    hub.value = 0
    with pytest.raises(ConflictError, match="needs a newer hub"):
        await manager.rollback("hello")
    assert not driver.named("restore") and rec == before
    # At its level the rollback goes ahead, and the requirement comes back with the build.
    hub.value = 1
    await manager.rollback("hello")
    assert rec["installed_version"] == "1.0.0" and rec["min_hub"] == 1 and rec["previous"]["min_hub"] == 0
    hub.value = 0
    await manager.fence_hub_level()  # nothing runs yet: nothing to stop, nothing broken
    with pytest.raises(Exception, match="needs a newer hub"):
        await manager.start("hello", wait=False)


async def test_a_nightly_or_admin_rebuild_stages_the_requirement(manager, catalog, driver, hub):
    hub.value = 1
    await installed(manager)
    rec = manager.apps["hello"]
    catalog.min_hub[("hello", "1.0.0")] = 1
    catalog.builds["hello"] = "b2"
    data = catalog.load()
    chk = catalog.check(data, "hello", "1.0.0", manager.cfg.hub_api, rec["manifest"], hub_level=1)
    manager._stage(rec, chk["ref"])
    assert rec["upgrade"]["min_hub"] == 1


@pytest.mark.parametrize("stored", ["record", "manifest"])
async def test_a_same_version_hub_minted_put_is_refused_below_the_requirement(manager, catalog, driver, hub, stored):
    hub.value = 1
    if stored == "record":
        catalog.min_hub[("hello", "1.0.0")] = 1
    else:
        driver.manifest_for("hello", min_hub=1)
    want = image_for("hello", "1.0.0")
    await manager.put("hello", request(expect_image=want, generation=1))
    await settle(manager)
    rec = manager.apps["hello"]
    assert rec["status"] == INSTALLED and need_of(rec) == 1
    before = copy.deepcopy(rec)
    calls = len(driver.calls)
    hub.value = 0
    with pytest.raises(RequestError) as err:
        await manager.put("hello", request(expect_image=want, generation=2, token=OTHER_TOKEN,
                                           time_zone="Europe/Paris"))
    assert (err.value.status, err.value.kind) == (409, "needs_newer_hub")
    await settle(manager)
    assert rec == before and rec["token"] == TOKEN and rec["generation"] == 1  # nothing changed
    assert len(driver.calls) == calls
    # The same request on a hub at the level goes through.
    hub.value = 1
    await manager.put("hello", request(expect_image=want, generation=2, token=OTHER_TOKEN))
    await settle(manager)
    assert rec["token"] == OTHER_TOKEN and rec["generation"] == 2


async def test_a_same_version_put_with_no_requirement_never_asks_the_hub(manager, catalog, driver, hub):
    """Every app installed at both sites today: no min_hub anywhere, so nothing is asked or refused."""
    want = image_for("hello", "1.0.0")
    await manager.put("hello", request(expect_image=want, generation=1))
    await settle(manager)
    asks = hub.asks
    hub.value, hub.definite = 0, False
    await manager.put("hello", request(expect_image=want, generation=2, token=OTHER_TOKEN))
    await settle(manager)
    assert manager.apps["hello"]["token"] == OTHER_TOKEN and hub.asks == asks
