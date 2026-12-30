"""min_hub: the supervisor never installs, rebuilds, rolls back to, resumes or
starts an app image that needs a newer hub than the one running now, and stops
a running one after a hub downgrade. The level is read live from the hub
(hublevel.py), never taken from a PUT: an older hub has no level route (0), and
a hub that doesn't answer counts as 0 too. And token_id in app views."""
import copy
import hashlib
import io
import json
import urllib.error

import pytest
from fastapi.testclient import TestClient

from bdh_supervisor.api import create_app
from bdh_supervisor.catalog import CatalogError, find_version, min_hub, rebuild_check
from bdh_supervisor.config import Config
from bdh_supervisor.hublevel import HubLevel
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


def test_the_level_is_asked_only_when_an_entry_needs_it():
    asks = []

    def probe():
        asks.append(1)
        return 1

    assert find_version(cat(entry("1.0.0")), "hello", "1.0.0", 2, PREFIX, probe).version == "1.0.0"
    assert asks == []
    assert find_version(cat(entry("1.0.0", min_hub=1)), "hello", "1.0.0", 2, PREFIX, probe).version == "1.0.0"
    assert asks == [1]
    data = cat(entry("1.0.0", min_hub=1), entry("1.1.0", min_hub=1), entry("1.2.0", min_hub=1))
    asks.clear()
    assert rebuild_check(data, "hello", "1.0.0", 2, PREFIX, {}, probe)["newer"] is True
    assert asks == [1]  # once per check, not per entry
    # A probe that can't say counts as 0.
    with pytest.raises(CatalogError, match="needs a newer hub"):
        find_version(cat(entry("1.0.0", min_hub=1)), "hello", "1.0.0", 2, PREFIX, lambda: None)


def test_rebuild_check_refuses_and_ignores_newer_entries_the_hub_cant_take():
    data = cat(entry("1.0.0"), entry("1.1.0", min_hub=1))
    with pytest.raises(CatalogError, match="needs a newer hub"):
        rebuild_check(cat(entry("1.0.0", min_hub=1)), "hello", "1.0.0", 2, PREFIX, {}, 0)
    # 1.1.0 can't be offered to a level-0 hub, so it doesn't hold back 1.0.0's rebuild.
    assert rebuild_check(data, "hello", "1.0.0", 2, PREFIX, {}, 0)["newer"] is False
    assert rebuild_check(data, "hello", "1.0.0", 2, PREFIX, {}, 1)["newer"] is True


# -- the live level -------------------------------------------------------------

class Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


def probe_with(reply):
    seen = []

    def opener(url, timeout):
        seen.append((url, timeout))
        if isinstance(reply, BaseException):
            raise reply
        return Resp(reply)
    return opener, seen


def http_error(code):
    return urllib.error.HTTPError("http://x", code, "x", {}, None)


@pytest.mark.parametrize("reply, want", [
    (json.dumps({"hub_level": 1}).encode(), (1, True)),
    (json.dumps({"hub_level": 0}).encode(), (0, True)),
    # A 200 without a complete, usable level is no answer: 0, and not definite.
    (b"{}", (0, False)), (b"[]", (0, False)), (b"nope", (0, False)), (b"", (0, False)),
    (b'{"hub_level": 1, "legacy_ha": tr', (0, False)),  # truncated
    (b'{"hub_level": 1, "pad": "' + b"x" * 5000 + b'"}', (0, False)),  # more than MAX_BODY
    (json.dumps({"hub_level": "1"}).encode(), (0, False)), (json.dumps({"hub_level": True}).encode(), (0, False)),
    (json.dumps({"hub_level": -1}).encode(), (0, False)),
    # Only a genuine 404 is an older hub (it has no such route): 0 for sure.
    (http_error(404), (0, True)),
    # No answer: 0, and not definite (nothing new starts; nothing running stops).
    (http_error(405), (0, False)), (http_error(500), (0, False)),
    (http_error(502), (0, False)), (OSError("refused"), (0, False)), (TimeoutError(), (0, False)),
])
def test_hub_level_probe(reply, want):
    opener, seen = probe_with(reply)
    cfg = Config(broker_host="172.17.0.1", broker_port=8099, broker_path="/_broker")
    probe = HubLevel(cfg, opener=opener)
    assert probe.get() == want
    assert seen == [("http://172.17.0.1:8099/_broker/level", 2.0)]


def test_hub_level_probe_caches_and_fresh_asks_again():
    opener, seen = probe_with(json.dumps({"hub_level": 1}).encode())
    t = [0.0]
    probe = HubLevel(Config(), opener=opener, clock=lambda: t[0])
    probe.get(), probe.get()
    assert len(seen) == 1
    t[0] = 31
    probe.get()
    assert len(seen) == 2
    probe.get(fresh=True)
    assert len(seen) == 3


# -- the manager -------------------------------------------------------------

async def test_install_refused_on_an_older_hub(manager, catalog, driver, hub):
    catalog.min_hub[("hello", "1.0.0")] = 1
    rec = await installed(manager)  # the hub has no level route: 0
    assert rec["status"] == FAILED and "needs a newer hub" in rec["error"]
    assert not driver.named("pull") and not driver.started()


async def test_install_refused_when_the_hub_doesnt_answer(manager, catalog, driver, hub):
    catalog.min_hub[("hello", "1.0.0")] = 1
    hub.value, hub.definite = 1, False
    rec = await installed(manager)
    assert rec["status"] == FAILED and "needs a newer hub" in rec["error"]
    assert not driver.named("pull")


async def test_a_level_in_the_put_is_ignored(manager, catalog, driver, hub):
    catalog.min_hub[("hello", "1.0.0")] = 2
    hub.value = 1
    rec = await installed(manager, hub_level=5)  # never trusted
    assert rec["status"] == FAILED and not driver.named("pull")
    assert "hub_level" not in rec and "hub_level" not in manager.view(rec)
    hub.value = 2
    await manager.put("hello", request())
    await settle(manager)
    assert manager.apps["hello"]["status"] == INSTALLED


async def test_an_image_whose_manifest_needs_more_is_not_swapped_in(manager, catalog, driver, hub):
    # The catalog entry leaves min_hub out; the image's own manifest says it.
    hub.value = 1
    await installed(manager)
    driver.manifest_for("hello", min_hub=2)
    await manager.put("hello", request(version="1.1.0"))
    await settle(manager)
    rec = manager.apps["hello"]
    assert rec["status"] == FAILED and "needs a newer hub" in rec["error"]
    assert rec["installed_version"] == "1.0.0" and rec["image"] == image_for("hello", "1.0.0")
    assert not driver.named("snapshot")


async def test_a_resumed_upgrade_rechecks_the_pulled_manifest(manager, catalog, driver, hub):
    hub.value = 1
    await installed(manager)
    driver.manifest_for("hello", min_hub=1)
    rec = manager.apps["hello"]
    # A supervisor restart left 1.1.0 pulled (its manifest needs level 1), then
    # the hub was downgraded before the resume.
    up = {"version": "1.1.0", "image": image_for("hello", "1.1.0"), "base": BASE, "build": "",
          "stage": "pulled", "manifest": {"min_hub": 1}, "image_id": "sha256:x"}
    rec.update({"version": "1.1.0", "upgrade": up})
    hub.value = 0
    for stage in ("pulled", "snapshot"):
        rec["upgrade"] = dict(up, stage=stage)
        await manager._sync("hello")
        assert rec["status"] == FAILED and "needs a newer hub" in rec["error"], stage
        assert rec["installed_version"] == "1.0.0" and not driver.named("snapshot")


async def test_a_cached_image_is_not_started_once_the_hub_is_downgraded(manager, catalog, driver, clock, hub):
    driver.manifest_for("hello", min_hub=1)
    catalog.min_hub[("hello", "1.0.0")] = 1
    hub.value = 1
    rec = await installed(manager)
    assert rec["status"] == INSTALLED
    await manager.start("hello", wait=False)
    assert len(driver.started()) == 1
    driver.stop("hello")
    hub.value = 0  # the hub was downgraded; it sends nothing at all
    with pytest.raises(Exception, match="needs a newer hub"):
        await manager.start("hello", wait=False)
    # The reconcile loop (an interrupted start, then the crash backoff) never starts it either.
    rec["start_pending"] = True
    await manager.reconcile_app("hello")
    clock.advance(10_000)
    await manager.reconcile_app("hello")
    assert len(driver.started()) == 1
    assert rec["next_start"] > 0 and "needs a newer hub" in rec["error"]
    # A hub that doesn't answer is no better.
    hub.value, hub.definite = 1, False
    clock.advance(10_000)
    await manager.reconcile_app("hello")
    assert len(driver.started()) == 1
    # Back on a new enough hub, the backoff retry starts it.
    hub.definite = True
    clock.advance(10_000)
    await manager.reconcile_app("hello")
    assert len(driver.started()) == 2


async def test_a_running_scoped_app_is_stopped_after_a_downgrade_with_no_put(manager, catalog, driver, clock, hub):
    driver.manifest_for("hello", min_hub=1)
    driver.manifest_for("plain")
    hub.value = 1
    rec = await installed(manager)
    other = await installed(manager, "plain", slot=4)
    await manager.start("hello", wait=False)
    await manager.start("plain", wait=False)
    puts = len(driver.calls)
    assert driver.state("hello").running and driver.state("plain").running
    # The hub restarts (no answer): nothing is stopped for that alone.
    hub.definite = False
    await manager.reconcile_app("hello")
    assert driver.state("hello").running
    # The hub is downgraded: no PUT, no settings; the next health pass asks it.
    hub.value, hub.definite = 0, True
    await manager.reconcile_app("hello")
    await manager.reconcile_app("plain")
    assert not driver.state("hello").running and "needs a newer hub" in rec["error"]
    assert driver.state("plain").running and not other.get("error")  # min_hub 0: untouched
    assert len(driver.calls) > puts
    # It stays down on the old hub...
    clock.advance(10_000)
    await manager.reconcile_app("hello")
    assert not driver.state("hello").running
    # ...and comes back once the hub is upgraded again.
    hub.value = 1
    clock.advance(10_000)
    await manager.reconcile_app("hello")
    assert driver.state("hello").running


async def test_rollback_refuses_a_previous_version_the_hub_cant_take(manager, catalog, driver, hub):
    driver.manifest_for("hello", min_hub=1)
    hub.value = 1
    await installed(manager)
    await manager.put("hello", request(version="1.1.0"))
    await settle(manager)
    rec = manager.apps["hello"]
    assert rec["installed_version"] == "1.1.0" and rec["previous"]["snapshot"]
    before = copy.deepcopy(rec)
    hub.value = 0
    with pytest.raises(ConflictError, match="needs a newer hub"):
        await manager.rollback("hello")
    assert not driver.named("restore")
    assert rec["installed_version"] == before["installed_version"]
    # At the level it needs, the same rollback goes ahead.
    hub.value = 1
    await manager.rollback("hello")
    assert rec["installed_version"] == "1.0.0"


async def test_admin_rebuild_refused_on_an_older_hub(manager, catalog, driver, hub):
    hub.value = 1
    await installed(manager)
    catalog.builds["hello"] = "b2"
    catalog.min_hub[("hello", "1.0.0")] = 1
    hub.value = 0
    with pytest.raises(RequestError) as exc:
        await manager.put("hello", request(mode="rebuild", hub_level=1))  # the PUT's level is ignored
    assert exc.value.status == 409 and "needs a newer hub" in str(exc.value.body())
    hub.value = 1
    view = await manager.put("hello", request(mode="rebuild"))
    assert view["status"] == "installing"
    await settle(manager)


async def test_nightly_rebuild_asks_the_live_level(manager, catalog, driver, clock, hub):
    await installed(manager)
    catalog.min_hub[("hello", "1.0.0")] = 1
    catalog.builds["hello"] = "b2"
    clock.now = local_ts("2026-12-06 03:30")  # inside the 03:00-04:00 window
    reason, ref, _ = manager._admit(manager.apps["hello"], catalog.load(), clock(), 0)
    assert ref is None and "needs a newer hub" in reason
    asks = hub.asks
    await manager.poll_catalog(apply=True)
    assert hub.asks > asks
    assert manager.apps["hello"]["rebuild_available"] is None
    assert manager.apps["hello"]["image"] == image_for("hello", "1.0.0")


# -- the API -------------------------------------------------------------------

def test_healthz_flags_and_the_ignored_put_level(cfg, driver, catalog, verifier):
    app = create_app(cfg, driver, catalog, verifier, run_background=False)
    with TestClient(app, headers={"Authorization": f"Bearer {SUP_TOKEN}"}) as client:
        health = client.get("/healthz").json()
        assert health["min_hub"] is True and health["token_id"] is True and health["hub_level_live"] is True
        body = {"version": "1.0.0", "token": TOKEN, "slot": 1, "network": "none"}
        for bad in (-1, 10_001, "x", 1.5):
            assert client.put("/apps/hello", json={**body, "hub_level": bad}).status_code == 422, bad
        view = client.put("/apps/hello", json={**body, "hub_level": 1}).json()
        assert view["token_id"] == hashlib.sha256(TOKEN.encode()).hexdigest()[:16]
        assert TOKEN not in str(view)
        assert "hub_level" not in view


# -- every running scoped container, before any lifecycle recovery -----------------

async def _running_scoped(manager, driver, hub, **manifest):
    driver.manifest_for("hello", min_hub=1, **manifest)
    hub.value = 1
    rec = await installed(manager)
    await manager.start("hello", wait=False)
    assert driver.state("hello").running
    return rec


async def test_a_downgrade_stops_an_app_whose_companion_failed(manager, catalog, driver, clock, hub):
    rec = await _running_scoped(manager, driver, hub, companions=["go2rtc"])
    # The companion died: the usual recovery would restart the set. The hub
    # was downgraded first, so it is stopped instead and never restarted.
    driver.containers["hello"]["companions"]["go2rtc"] = False
    hub.value = 0
    starts = len(driver.started())
    await manager.reconcile_app("hello")
    assert not driver.state("hello").running and "needs a newer hub" in rec["error"]
    clock.advance(10_000)
    await manager.reconcile_app("hello")
    assert len(driver.started()) == starts and not driver.state("hello").running


async def test_a_downgrade_stops_a_companion_left_running(manager, catalog, driver, clock, hub):
    rec = await _running_scoped(manager, driver, hub, companions=["go2rtc"])
    # Only the companion runs (the app exited): still stopped, not restarted.
    driver.containers["hello"]["running"] = False
    hub.value = 0
    await manager.reconcile_app("hello")
    assert ("stop", "hello") in driver.calls[-3:] and "needs a newer hub" in rec["error"]
    assert not any(driver.state("hello").companions.values())


async def test_a_downgrade_stops_a_running_app_with_a_pending_start(manager, catalog, driver, clock, hub):
    rec = await _running_scoped(manager, driver, hub)
    rec["start_pending"] = True  # an interrupted restart: recovery would finish it
    hub.value = 0
    starts = len(driver.started())
    await manager.reconcile_app("hello")
    assert not driver.state("hello").running and rec["start_pending"] is False
    assert len(driver.started()) == starts and "needs a newer hub" in rec["error"]


async def test_a_downgrade_stops_a_running_app_even_when_not_desired(manager, catalog, driver, hub):
    from bdh_supervisor.manager import IDLE

    rec = await _running_scoped(manager, driver, hub)
    rec["desired"] = IDLE  # e.g. an idle stop that didn't take
    hub.value = 0
    await manager.reconcile_app("hello")
    assert not driver.state("hello").running


async def test_no_answer_stops_nothing_whatever_the_state(manager, catalog, driver, hub):
    rec = await _running_scoped(manager, driver, hub)
    rec["start_pending"] = True
    hub.value, hub.definite = 0, False
    await manager.reconcile_app("hello")
    assert ("stop", "hello") not in driver.calls


# -- rollback to a version that asks for unlimited HA access ----------------------

async def _two_versions(manager, driver, hub, old_perms, new_perms):
    hub.value = 1
    driver.manifest_for("hello", permissions=old_perms)
    await installed(manager)
    driver.manifest_for("hello", permissions=new_perms)
    await manager.put("hello", request(version="1.1.0"))
    await settle(manager)
    rec = manager.apps["hello"]
    assert rec["installed_version"] == "1.1.0" and rec["previous"]["snapshot"]
    return rec


@pytest.mark.parametrize("legacy, definite", [(False, True), (None, False)])
async def test_rollback_to_an_unlimited_version_is_refused_before_anything_is_restored(
        manager, catalog, driver, hub, legacy, definite):
    rec = await _two_versions(manager, driver, hub, ["ha.call:switch.turn_on"],
                              ["ha.call:switch.turn_on@switch.tv_*"])
    hub.legacy, hub.definite = legacy, definite
    stops = len(driver.named("stop"))
    with pytest.raises(ConflictError, match="unlimited Home Assistant access"):
        await manager.rollback("hello")
    assert not driver.named("restore") and len(driver.named("stop")) == stops
    assert rec["installed_version"] == "1.1.0"


async def test_rollback_to_an_unlimited_version_goes_ahead_while_the_hub_accepts_it(manager, catalog, driver, hub):
    rec = await _two_versions(manager, driver, hub, ["ha.call:switch.turn_on"],
                              ["ha.call:switch.turn_on@switch.tv_*"])
    hub.legacy = True  # log mode with legacy acceptance on (or an older hub)
    await manager.rollback("hello")
    assert rec["installed_version"] == "1.0.0"


async def test_rollback_to_a_scoped_version_is_not_asked_about(manager, catalog, driver, hub):
    rec = await _two_versions(manager, driver, hub, ["ha.call:switch.turn_on@switch.a"],
                              ["ha.call:switch.turn_on@switch.a", "ha.read:switch.*"])
    hub.legacy = False
    await manager.rollback("hello")
    assert rec["installed_version"] == "1.0.0"


@pytest.mark.parametrize("body, want", [
    ({"hub_level": 1, "legacy_ha": True}, True),
    ({"hub_level": 1, "legacy_ha": False}, False),
    ({"hub_level": 0, "legacy_ha": True}, True),
    ({"hub_level": 1, "legacy_ha": "yes"}, None),   # a malformed field: no answer
    ({"hub_level": 1, "legacy_ha": 1}, None),
    ({"hub_level": 1, "legacy_ha": None}, None),
    ({"hub_level": 1}, False),       # the hub couldn't say: documented as no
    ({"hub_level": 0}, False),       # level only is no 404: never the old-hub fallback
    ({}, None),                      # no usable level: no answer
])
def test_legacy_ha_probe(body, want):
    opener, _ = probe_with(json.dumps(body).encode())
    assert HubLevel(Config(), opener=opener).legacy_ha() is want


@pytest.mark.parametrize("reply, want", [
    (http_error(404), True), (http_error(405), None), (http_error(502), None), (OSError("x"), None),
    (b'{"hub_level": 1, "legacy_ha": tr', None),  # a truncated 200 is no answer, never "an old hub"
    (b"<html>", None),
])
def test_legacy_ha_probe_without_an_answer(reply, want):
    opener, _ = probe_with(reply)
    assert HubLevel(Config(), opener=opener).legacy_ha() is want


def test_legacy_ha_is_read_from_its_own_response_when_probes_overlap():
    """A health pass or catalog poll that probes between the rollback's response and its read never
    changes what the rollback is told."""
    bodies = [{"hub_level": 1, "legacy_ha": True}, {"hub_level": 1, "legacy_ha": False}]

    def opener(url, timeout):
        return Resp(json.dumps(bodies.pop(0)).encode())

    calls = [0]
    probe = None

    def clock():
        # HubLevel reads the clock before asking and again after the answer: the second read of the
        # rollback's probe is where another caller's whole probe gets in.
        calls[0] += 1
        if calls[0] == 2:
            assert probe.get(fresh=True) == (1, True)  # the other caller: legacy_ha false
        return 0.0

    probe = HubLevel(Config(), opener=opener, clock=clock)
    assert probe.legacy_ha() is True
    assert bodies == []  # both asked
