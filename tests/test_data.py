"""Leftover data: GET /data and DELETE /data/{id} (issue #477)."""
import asyncio
import json
import os
import threading

import pytest
from fastapi.testclient import TestClient

from bdh_supervisor import templates as T
from bdh_supervisor.api import create_app
from bdh_supervisor.driver import DriverError
from bdh_supervisor.manager import FAILED, INSTALLED, INSTALLING, DataError, Manager

from .conftest import SUP_TOKEN
from .test_manager import installed, request, settle

DATA, SNAP = T.data_volume("hello"), T.snapshot_volume("hello")


@pytest.fixture
def manager(cfg, driver, catalog, verifier, clock):
    return Manager(cfg, driver, catalog, verifier, clock=clock)


def reload(manager):
    return Manager(manager.cfg, manager.driver, manager.catalog, manager.verifier, clock=manager.clock)


async def uninstalled_with_data(manager, driver, app_id="hello", snapshot=True):
    """Install, let the app make its data (and a snapshot), uninstall keeping it."""
    await installed(manager, app_id)
    driver.make_volume(app_id, "data")
    if snapshot:
        driver.make_volume(app_id, "snapshot")
    await manager.delete(app_id)


async def listed(manager, app_id="hello"):
    return {row["app_id"]: row for row in await manager.leftovers()}.get(app_id)


async def outcome(manager, app_id, generation):
    try:
        return 200, await manager.delete_data(app_id, generation)
    except DataError as exc:
        return exc.status, exc.body()


def removals(driver):
    return [c[1] for c in driver.named("remove_volume")]


# -- ownership ---------------------------------------------------------------

async def test_only_an_exactly_owned_pair_is_listed_or_deleted(manager, driver):
    await uninstalled_with_data(manager, driver)
    driver.volumes[T.data_volume("nolabel")] = {"labels": {}, "created": "x"}
    driver.volumes[T.data_volume("wrongapp")] = {"labels": T.labels("other", "data"), "created": "x"}
    driver.volumes[T.data_volume("rename") + "-old"] = {"labels": T.labels("rename", "data"), "created": "x"}
    driver.volumes[T.data_volume("wrongrole")] = {"labels": T.labels("wrongrole", "snapshot"), "created": "x"}
    unmanaged = T.labels("unmanaged", "data")
    del unmanaged[T.MANAGED]
    driver.volumes[T.data_volume("unmanaged")] = {"labels": unmanaged, "created": "x"}
    driver.make_volume("other", "data")  # another app's pair, also left behind
    driver.make_volume("other", "snapshot")

    rows = {r["app_id"]: r for r in await manager.leftovers()}
    assert set(rows) == {"hello", "other"}
    assert rows["hello"]["volumes"] == [{"name": DATA, "role": "data"}, {"name": SNAP, "role": "snapshot"}]
    assert rows["hello"]["state"] == "not_installed"

    for foreign in ("nolabel", "wrongapp", "rename", "wrongrole", "unmanaged"):
        status, body = await outcome(manager, foreign, "0" * 32)
        assert (status, body) == (404, {"kind": "no_data"})
    assert removals(driver) == []

    status, body = await outcome(manager, "hello", rows["hello"]["generation"])
    assert (status, body) == (200, {"deleted": [SNAP, DATA]})
    assert removals(driver) == [SNAP, DATA]  # snapshot first
    assert T.data_volume("other") in driver.volumes and T.snapshot_volume("other") in driver.volumes
    assert len([n for n in driver.volumes if "nolabel" in n or "wrong" in n or "rename" in n
                or "unmanaged" in n]) == 5
    assert "hello" not in manager.data


async def test_an_installed_app_is_never_listed(manager, driver):
    await installed(manager)
    driver.make_volume("hello", "data")
    assert await manager.leftovers() == []


# -- generation --------------------------------------------------------------

async def test_reinstall_mints_a_new_claim_with_the_same_volumes(manager, driver):
    await uninstalled_with_data(manager, driver)
    before = dict(driver.volumes)
    g1 = (await listed(manager))["generation"]
    claim1 = manager.data["hello"]["claim"]

    await installed(manager)  # reuses both volumes as they are
    assert manager.data["hello"]["claim"] != claim1
    await manager.delete("hello")
    assert driver.volumes == before  # byte-identical names, CreatedAt and nonces

    g2 = (await listed(manager))["generation"]
    assert g2 != g1
    status, body = await outcome(manager, "hello", g1)
    assert (status, body) == (409, {"kind": "changed"})
    assert removals(driver) == []
    assert (await outcome(manager, "hello", g2))[0] == 200


async def test_an_update_does_not_mint_a_claim(manager, driver):
    await installed(manager)
    claim = manager.data["hello"]["claim"]
    await installed(manager, version="1.0.1")
    await installed(manager, slot=4)
    assert manager.data["hello"]["claim"] == claim


async def test_the_claim_is_saved_before_the_install_touches_anything(manager, driver, cfg):
    seen = []
    orig = driver.pull

    def pull(app_id, ref):
        on_disk = json.load(open(os.path.join(cfg.state_dir, "apps.json")))
        seen.append(on_disk["data"][app_id]["claim"])
        return orig(app_id, ref)

    driver.pull = pull
    await installed(manager)
    assert seen == [manager.data["hello"]["claim"]]


async def test_a_volume_replaced_in_the_same_second_changes_the_generation(manager, driver):
    await uninstalled_with_data(manager, driver)
    old = dict(driver.volumes[DATA])
    g1 = (await listed(manager))["generation"]
    driver.make_volume("hello", "data", created=old["created"])  # same name, same CreatedAt
    assert driver.volumes[DATA]["created"] == old["created"]
    assert driver.volumes[DATA]["labels"][T.VOLUME_ID_LABEL] != old["labels"][T.VOLUME_ID_LABEL]
    g2 = (await listed(manager))["generation"]
    assert g2 != g1
    assert await outcome(manager, "hello", g1) == (409, {"kind": "changed"})
    assert removals(driver) == []


def test_generation_inputs():
    vol = {"name": DATA, "role": "data", "labels": {T.VOLUME_ID_LABEL: "a" * 32}, "created": "t"}
    g = T.data_generation("c1", [vol])
    assert len(g) == 32 and int(g, 16) >= 0
    assert T.data_generation("c2", [vol]) != g
    assert T.data_generation("c1", [{**vol, "labels": {T.VOLUME_ID_LABEL: "b" * 32}}]) != g
    legacy = {**vol, "labels": {}}
    assert T.data_generation("c1", [legacy]) != T.data_generation("c1", [{**legacy, "created": "u"}])
    snap = {**vol, "name": SNAP, "role": "snapshot"}
    assert T.data_generation("c1", [vol, snap]) == T.data_generation("c1", [snap, vol])
    assert T.data_generation("c1", [vol, snap]) != g


async def test_legacy_leftovers_are_adopted_once(manager, driver):
    driver.make_volume("hello", "data", nonce=False)
    driver.make_volume("hello", "snapshot", nonce=False)
    first = await listed(manager)
    assert manager.data["hello"]["adopted"] is True
    assert (await listed(manager))["generation"] == first["generation"]
    again = reload(manager)
    assert (await listed(again))["generation"] == first["generation"]
    assert (await outcome(again, "hello", first["generation"]))[0] == 200


async def test_a_state_file_without_data_loads(cfg, driver, catalog, verifier, clock):
    os.makedirs(cfg.state_dir, exist_ok=True)
    with open(os.path.join(cfg.state_dir, "apps.json"), "w") as fh:
        json.dump({"apps": {}}, fh)
    manager = Manager(cfg, driver, catalog, verifier, clock=clock)
    assert manager.data == {}
    driver.make_volume("hello", "data")
    assert (await listed(manager))["state"] == "not_installed"
    assert json.load(open(os.path.join(cfg.state_dir, "apps.json")))["data"]["hello"]["claim"]


async def test_purging_on_uninstall_drops_the_claim(manager, driver):
    await installed(manager)
    driver.make_volume("hello", "data")
    await manager.delete("hello", purge_data=True)
    assert "hello" not in manager.data and await manager.leftovers() == []


# -- refusals ------------------------------------------------------------------

@pytest.mark.parametrize("status", [INSTALLED, INSTALLING, FAILED])
async def test_an_app_with_a_record_is_refused(manager, driver, status):
    await installed(manager)
    driver.make_volume("hello", "data")
    manager.apps["hello"]["status"] = status
    driver.calls.clear()
    assert await outcome(manager, "hello", "0" * 32) == (409, {"kind": "installed"})
    assert driver.calls == []


@pytest.mark.parametrize("busy", [DATA, SNAP])
async def test_a_mounted_volume_stops_the_delete(manager, driver, busy):
    await uninstalled_with_data(manager, driver)
    g = (await listed(manager))["generation"]
    driver.mounted.add(busy)
    assert await outcome(manager, "hello", g) == (409, {"kind": "in_use"})
    assert removals(driver) == [] and DATA in driver.volumes and SNAP in driver.volumes


async def test_already_gone(manager, driver):
    await uninstalled_with_data(manager, driver)
    g = (await listed(manager))["generation"]
    driver.volumes.clear()
    assert await outcome(manager, "hello", g) == (404, {"kind": "no_data"})
    assert "hello" not in manager.data


async def test_a_one_volume_leftover_that_was_never_cleaned_is_not_installed(manager, driver):
    await uninstalled_with_data(manager, driver, snapshot=False)
    row = await listed(manager)
    assert row["state"] == "not_installed" and row["volumes"] == [{"name": DATA, "role": "data"}]
    assert manager.data["hello"]["partial"] is None


# -- partial and unknown outcomes ---------------------------------------------------

async def test_partial_is_recorded_and_retried(manager, driver):
    await uninstalled_with_data(manager, driver)
    g = (await listed(manager))["generation"]
    driver.remove_results[DATA] = ["driver"]
    status, body = await outcome(manager, "hello", g)
    assert status == 500
    assert body["kind"] == "partial" and body["deleted"] == [SNAP]
    assert body["kept"] == [{"name": DATA, "reason_code": "driver"}]
    row = await listed(manager)
    assert row["state"] == "partly_deleted" and row["generation"] == body["generation"] != g
    assert row["volumes"] == [{"name": DATA, "role": "data"}]

    again = reload(manager)
    assert (await listed(again))["state"] == "partly_deleted"
    assert await outcome(again, "hello", body["generation"]) == (200, {"deleted": [DATA]})
    assert "hello" not in again.data and await again.leftovers() == []


async def test_docker_refusing_a_volume_in_use_is_reported_as_such(manager, driver):
    await uninstalled_with_data(manager, driver)
    g = (await listed(manager))["generation"]
    driver.remove_results[DATA] = ["in_use"]
    status, body = await outcome(manager, "hello", g)
    assert status == 500 and body["kept"] == [{"name": DATA, "reason_code": "in_use"}]


async def test_a_partial_record_goes_stale_when_the_set_changes(manager, driver):
    await uninstalled_with_data(manager, driver)
    g = (await listed(manager))["generation"]
    driver.remove_results[DATA] = ["driver"]
    await outcome(manager, "hello", g)
    driver.make_volume("hello", "data")  # replaced: a new nonce
    row = await listed(manager)
    assert row["state"] == "not_installed" and manager.data["hello"]["partial"] is None


async def test_a_reinstall_clears_partial(manager, driver):
    await uninstalled_with_data(manager, driver)
    g = (await listed(manager))["generation"]
    driver.remove_results[DATA] = ["driver"]
    await outcome(manager, "hello", g)
    await installed(manager)
    assert manager.data["hello"]["partial"] is None
    await manager.delete("hello")
    assert (await listed(manager))["state"] == "not_installed"


# -- the delete state machine: every Docker reply at every position ------------------

UNKNOWN = (502, {"kind": "unknown"})
# (position, scripted reply, the volume afterwards: False there, True gone,
#  "replaced" a new owned one by the same name, "foreign" an unowned one) -> (status, body)
OUTCOMES = [
    ("first", "removed", True, (200, {"deleted": [SNAP, DATA]})),
    ("first", "not_found", True, (409, {"kind": "changed"})),
    ("first", "in_use", False, (409, {"kind": "in_use"})),
    ("first", "in_use", True, UNKNOWN),
    ("first", "driver", False, (502, {"kind": "driver", "kept": [{"name": SNAP, "reason_code": "driver"},
                                                               {"name": DATA, "reason_code": "not_tried"}]})),
    ("first", "driver", True, UNKNOWN),
    ("first", "lost", False, UNKNOWN),
    ("first", "lost", True, UNKNOWN),
    ("second", "removed", True, (200, {"deleted": [SNAP, DATA]})),
    ("second", "not_found", True, UNKNOWN),
    ("second", "in_use", False, (500, {"kind": "partial", "deleted": [SNAP],
                                       "kept": [{"name": DATA, "reason_code": "in_use"}]})),
    ("second", "in_use", True, UNKNOWN),
    ("second", "driver", False, (500, {"kind": "partial", "deleted": [SNAP],
                                       "kept": [{"name": DATA, "reason_code": "driver"}]})),
    ("second", "driver", True, UNKNOWN),
    ("second", "lost", False, UNKNOWN),
    ("second", "lost", True, UNKNOWN),
    # Refused, and the name now holds another volume: not the one we kept.
    ("first", "in_use", "replaced", UNKNOWN),
    ("first", "driver", "replaced", UNKNOWN),
    ("second", "in_use", "replaced", UNKNOWN),
    ("second", "driver", "replaced", UNKNOWN),
    ("second", "in_use", "foreign", UNKNOWN),
    ("second", "driver", "foreign", UNKNOWN),
]


@pytest.mark.parametrize("position,reply,gone,expected", OUTCOMES,
                         ids=[f"{p}-{r}-{'gone' if g is True else g or 'there'}" for p, r, g, _ in OUTCOMES])
async def test_each_docker_reply_maps_to_one_outcome(manager, driver, position, reply, gone, expected):
    await uninstalled_with_data(manager, driver)
    g = (await listed(manager))["generation"]
    target = SNAP if position == "first" else DATA
    driver.remove_results[target] = [(reply, gone)]
    status, body = await outcome(manager, "hello", g)
    after = body.pop("generation", None)
    assert (status, body) == expected

    # The data volume is never tried after the snapshot failed.
    tried = [SNAP] if position == "first" and reply != "removed" else [SNAP, DATA]
    assert removals(driver) == tried
    row = await listed(manager)
    if status == 200:
        assert "hello" not in manager.data and row is None
    elif status == 500:
        # A confirmed partial, recorded against what is left.
        assert row["state"] == "partly_deleted" and row["generation"] == after
        assert reload(manager).data["hello"]["partial"]["generation"] == after
    else:
        # Nothing claimed: the listing shows only what Docker has.
        assert manager.data.get("hello", {}).get("partial") is None
        assert row is None or row["state"] == "not_installed"
    if expected == UNKNOWN:
        assert set(body) == {"kind"}  # no names: none of them can be vouched for


async def test_a_lost_reply_with_another_volume_left_is_unknown(manager, driver):
    """Absence after an error doesn't prove our call removed it, even with one volume left."""
    await uninstalled_with_data(manager, driver)
    g = (await listed(manager))["generation"]
    driver.remove_results[SNAP] = [("driver", True)]
    assert await outcome(manager, "hello", g) == UNKNOWN
    row = await listed(manager)
    assert row["state"] == "not_installed" and row["volumes"] == [{"name": DATA, "role": "data"}]


async def test_an_unconfirmed_outcome_is_unknown(manager, driver):
    await uninstalled_with_data(manager, driver)
    g = (await listed(manager))["generation"]
    driver.remove_results[DATA] = ["driver"]
    listing, reads = driver.data_volumes, []

    def failing_reread(app_id=None):
        reads.append(app_id)
        if len(reads) > 1:
            raise DriverError("socket closed")
        return listing(app_id)

    driver.data_volumes = failing_reread
    status, body = await outcome(manager, "hello", g)
    assert (status, body) == (502, {"kind": "unknown"})
    assert manager.data["hello"]["partial"] is None
    driver.data_volumes = listing
    assert (await listed(manager))["state"] == "not_installed"


# -- locks -------------------------------------------------------------------

async def test_uninstall_keeps_the_lock(manager, driver):
    await installed(manager)
    lock = manager.lock("hello")
    await manager.delete("hello")
    assert manager.lock("hello") is lock


async def test_uninstall_delete_and_reinstall_run_in_order(manager, driver):
    await installed(manager)
    driver.make_volume("hello", "data")
    driver.make_volume("hello", "snapshot")
    volumes = [v for v in driver.data_volumes("hello")]
    g = T.data_generation(manager.data["hello"]["claim"], volumes)
    driver.calls.clear()
    results = await asyncio.gather(manager.delete("hello"), manager.delete_data("hello", g),
                                   manager.put("hello", request()))
    await settle(manager)
    assert results[1] == {"deleted": [SNAP, DATA]}
    order = [c[0] for c in driver.calls if c[0] in ("remove", "remove_volume", "pull")]
    assert order == ["remove", "remove_volume", "remove_volume", "pull"]
    assert manager.apps["hello"]["status"] == INSTALLED


async def test_delete_data_waits_for_an_inflight_snapshot(manager, driver, catalog):
    await installed(manager)
    driver.make_volume("hello", "data")
    release = threading.Event()
    orig = driver.snapshot

    def slow_snapshot(app_id, image):
        assert release.wait(5)
        orig(app_id, image)

    driver.snapshot = slow_snapshot
    catalog.builds["hello"] = "rebuild-2"
    await manager.put("hello", request())
    for _ in range(50):  # let the upgrade reach the snapshot
        await asyncio.sleep(0.01)
        if manager.lock("hello").locked():
            break
    task = asyncio.create_task(outcome(manager, "hello", "0" * 32))
    await asyncio.sleep(0.05)
    assert not task.done()
    release.set()
    assert await task == (409, {"kind": "installed"})
    await settle(manager)


async def test_a_listing_racing_a_partial_delete_keeps_the_record(manager, driver):
    """A listing that read Docker before a partial delete must not drop its record."""
    await uninstalled_with_data(manager, driver)
    g = (await listed(manager))["generation"]
    driver.remove_results[DATA] = ["driver"]
    entered, release = threading.Event(), threading.Event()
    orig = driver.data_volumes

    def slow_full_listing(app_id=None):
        out = orig(app_id)  # read now: both volumes
        if app_id is None and not entered.is_set():
            entered.set()
            assert release.wait(5)
        return out

    driver.data_volumes = slow_full_listing
    listing = asyncio.create_task(manager.leftovers())
    while not entered.is_set():
        await asyncio.sleep(0.01)
    status, body = await outcome(manager, "hello", g)
    assert status == 500
    release.set()
    rows = await listing
    assert rows[0]["state"] == "partly_deleted" and rows[0]["generation"] == body["generation"]
    assert manager.data["hello"]["partial"]["generation"] == body["generation"]
    assert (await listed(manager))["state"] == "partly_deleted"
    assert (await listed(reload(manager)))["state"] == "partly_deleted"


async def test_a_cancelled_delete_holds_the_lock_until_docker_is_done(manager, driver):
    await uninstalled_with_data(manager, driver)
    g = (await listed(manager))["generation"]
    entered, release = threading.Event(), threading.Event()
    orig = driver.remove_volume

    def slow_remove(name):
        if name == SNAP:
            entered.set()
            assert release.wait(5)
        return orig(name)

    driver.remove_volume = slow_remove
    driver.calls.clear()
    delete = asyncio.create_task(manager.delete_data("hello", g))
    while not entered.is_set():
        await asyncio.sleep(0.01)
    reinstall = asyncio.create_task(manager.put("hello", request()))
    await asyncio.sleep(0.02)
    delete.cancel()
    for _ in range(10):
        await asyncio.sleep(0.01)
    # Docker is still deleting: the reinstall must not have started.
    assert manager.lock("hello").locked()
    assert "hello" not in manager.apps and not reinstall.done() and not driver.named("pull")
    release.set()
    with pytest.raises(asyncio.CancelledError):
        await delete
    await reinstall
    await settle(manager)
    order = [c[0] if c[0] != "remove_volume" else c[1] for c in driver.calls
             if c[0] in ("remove_volume", "pull")]
    assert order == [SNAP, DATA, "pull"]
    assert DATA not in driver.volumes and SNAP not in driver.volumes
    assert manager.apps["hello"]["status"] == INSTALLED and manager.data["hello"]["partial"] is None


async def test_adoption_skips_an_app_being_installed(manager, driver):
    driver.make_volume("hello", "data", nonce=False)
    async with manager.lock("hello"):
        assert await manager.leftovers() == []
        assert "hello" not in manager.data
    assert (await listed(manager))["state"] == "not_installed"


# -- API ---------------------------------------------------------------------

@pytest.fixture
def client(cfg, driver, catalog, verifier):
    app = create_app(cfg, driver, catalog, verifier, run_background=False)
    with TestClient(app, headers={"Authorization": f"Bearer {SUP_TOKEN}"}) as c:
        c.manager = app.state.manager
        yield c


def api_delete(client, app_id, body, **kw):
    return client.request("DELETE", f"/data/{app_id}", json=body, **kw)


def test_api_lists_and_deletes(client, driver):
    driver.make_volume("hello", "data")
    r = client.get("/data")
    assert r.status_code == 200
    out = r.json()
    assert out["supported"] == 1
    row = out["leftovers"][0]
    assert set(row) == {"app_id", "generation", "state", "volumes"}
    r = api_delete(client, "hello", {"generation": row["generation"]})
    assert r.status_code == 200 and r.json() == {"deleted": [DATA]}
    r = api_delete(client, "hello", {"generation": row["generation"]})
    assert r.status_code == 404 and r.json() == {"kind": "no_data"}


def test_api_error_bodies_carry_a_kind_and_no_docker_text(client, driver):
    driver.make_volume("hello", "data")
    driver.make_volume("hello", "snapshot")
    g = client.get("/data").json()["leftovers"][0]["generation"]
    driver.remove_results[DATA] = ["driver"]
    r = api_delete(client, "hello", {"generation": g})
    assert r.status_code == 500 and r.json()["kind"] == "partial"
    driver.list_error = "Cannot connect to the Docker daemon at unix:///var/run/docker.sock"
    r = client.get("/data")
    assert r.status_code == 502 and r.json() == {"kind": "driver"}
    r = api_delete(client, "hello", {"generation": g})
    assert r.status_code == 502 and r.json() == {"kind": "driver"}


@pytest.mark.parametrize("body", [None, {}, {"generation": ""}, {"generation": "A" * 32},
                                  {"generation": "0" * 31}, {"generation": "g" * 32},
                                  {"generation": "0" * 32, "purge": True}])
def test_api_rejects_a_bad_generation(client, driver, body):
    driver.make_volume("hello", "data")
    r = api_delete(client, "hello", body)
    assert r.status_code == 422
    assert DATA in driver.volumes and not driver.named("remove_volume")


def test_api_bad_app_id(client):
    assert api_delete(client, "Hello", {"generation": "0" * 32}).status_code == 422


def test_api_auth(client):
    for headers in ({"Authorization": ""}, {"Authorization": "Bearer wrong"}):
        assert client.get("/data", headers=headers).status_code == 401
        assert api_delete(client, "hello", {"generation": "0" * 32}, headers=headers).status_code == 401


def test_an_unknown_route_has_no_kind(client):
    r = client.get("/data/hello/extra")
    assert r.status_code == 404 and "kind" not in r.json()
