"""The rebuild history (#81): what each nightly window did, kept in /state so
it survives the supervisor container being replaced."""
import asyncio
import json
import os
import subprocess
import sys
import textwrap
import threading
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from bdh_supervisor import rebuild_log as H
from bdh_supervisor.api import create_app
from bdh_supervisor.attest import AttestationError
from bdh_supervisor.catalog import CatalogError
from bdh_supervisor.manager import _SKIP_CODES, Manager, skip_code, zone

from .conftest import SUP_TOKEN, image_for, local_ts
from .test_manager import request, settle
from .test_rebuild import NEW, NIGHT, OLD, Killed, night, pulls, rebuilt

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def manager(cfg, driver, catalog, verifier, clock):
    m = Manager(cfg, driver, catalog, verifier, clock=clock)
    yield m
    m.history.close(0.5)


def flushed(manager):
    assert manager.history.flush(5), "the history writer didn't catch up"
    return manager.history.view()


def on_disk(cfg):
    return json.loads((Path(cfg.state_dir) / H.FILE).read_text())


def win(view, idx=0):
    return view["windows"][idx]


def attempt(view, app_id="hello", idx=0):
    return win(view, idx)["apps"][app_id]["attempts"][-1]


def apps_json(manager):
    return json.loads(manager.path.read_text())["apps"]


def fresh_manager(cfg, driver, catalog, verifier, clock):
    return Manager(cfg, driver, catalog, verifier, clock=clock)


# -- the acceptance case ---------------------------------------------------------

async def test_the_last_window_survives_a_container_replacement(cfg, manager, driver, catalog, verifier, clock):
    await rebuilt(manager, catalog)                                     # rebuilt
    await rebuilt(manager, catalog, "off", slot=4, auto_update=False)   # skipped
    await rebuilt(manager, catalog, "broken", slot=5)                   # failed
    driver.pull_fail["broken"] = "pull: manifest unknown at https://user:pw@ghcr.io/x?token=t"
    await night(manager, clock)
    start = local_ts("2026-12-05 03:00")
    assert manager.history.flush(5)
    manager.history.close(1)

    # A new container: a fresh API app and Manager on the same /state.
    app = create_app(cfg, driver, catalog, verifier, run_background=False)
    app.state.manager.clock = clock
    with TestClient(app, headers={"Authorization": f"Bearer {SUP_TOKEN}"}) as c:
        body = c.get("/rebuilds").json()
        health = c.get("/healthz").json()
    assert body["state"] == "ok" and body["window"] == "03:00-04:00" and len(body["windows"]) == 1
    w = body["windows"][0]
    assert w["key"] == "America/Vancouver|2026-12-05|03+1h"
    assert (w["start"], w["end"]) == (start, start + 3600)
    assert w["polls_total"] == 1 and w["polls"][0]["trigger"] == "scheduled"
    assert w["polls"][0]["outcome"] == "applied"
    hello = w["apps"]["hello"]
    assert hello["from"] == OLD and hello["version"] == "1.0.0"
    assert {k: hello["attempts"][0][k] for k in ("from", "to", "result")} == \
        {"from": OLD, "to": NEW, "result": "rebuilt"}
    assert w["apps"]["off"]["last_skip"]["code"] == "auto_update_off"
    assert w["apps"]["off"]["attempts"] == []
    broken = w["apps"]["broken"]["attempts"][0]
    assert (broken["result"], broken["kind"], broken["error_class"]) == ("failed", "download", "DriverError")
    assert broken["to"] == image_for("broken", "1.0.0", "rebuilt")
    # No raw exception text (URLs, credentials) in the history.
    assert "pw@" not in json.dumps(body) and "token=" not in json.dumps(body)
    s = health["last_rebuild_window"]
    assert (s["key"], s["rebuilt"], s["skipped"], s["failed"], s["in_progress"]) == (w["key"], 1, 1, 1, 0)
    for key in ("ok", "prepared", "error", "firewall", "hub_api", "gateway", "attestation", "last_catalog_poll",
                "apps", "rebuild_window", "rebuild_window_hours", "dns_isolation"):
        assert key in health
    # The durable app state agrees.
    saved = json.loads((Path(cfg.state_dir) / "apps.json").read_text())["apps"]
    assert saved["hello"]["image"] == NEW and saved["hello"]["nightly_last"]["result"] == "rebuilt"
    assert saved["broken"]["image"] == image_for("broken", "1.0.0")


async def test_a_verify_failure_is_recorded_as_one(manager, catalog, verifier, clock):
    await rebuilt(manager, catalog)
    verifier.error = AttestationError("no provenance for https://x?sig=secret")
    await night(manager, clock)
    a = attempt(flushed(manager))
    assert (a["result"], a["kind"], a["error_class"]) == ("failed", "verify", "AttestationError")
    assert manager.apps["hello"]["image"] == OLD


async def test_rebuilds_needs_the_supervisor_token(cfg, driver, catalog, verifier):
    app = create_app(cfg, driver, catalog, verifier, run_background=False)
    with TestClient(app) as c:
        assert c.get("/rebuilds").status_code == 401
        assert c.get("/rebuilds", headers={"Authorization": "Bearer " + "x" * 40}).status_code == 401
        ok = c.get("/rebuilds", headers={"Authorization": f"Bearer {SUP_TOKEN}"})
        assert ok.status_code == 200 and ok.json()["windows"] == []
        assert c.get("/healthz", headers={"Authorization": f"Bearer {SUP_TOKEN}"}).json()[
            "last_rebuild_window"] is None


# -- restarts and the two commit gaps --------------------------------------------

def _kill_at_snapshot(driver):
    def kill(app_id):
        raise Killed()
    driver.snapshot_hook = kill


async def test_a_mid_window_replacement_finishes_in_the_original_window(cfg, manager, driver, catalog, verifier,
                                                                       clock):
    await rebuilt(manager, catalog)
    _kill_at_snapshot(driver)
    clock.now = local_ts(NIGHT)
    with pytest.raises(Killed):
        await manager.poll_catalog()
    assert attempt(flushed(manager))["result"] == "started"
    manager.history.close(1)
    driver.snapshot_hook = None
    clock.now = local_ts("2026-12-05 04:20")  # resumed after the window closed
    again = fresh_manager(cfg, driver, catalog, verifier, clock)
    assert attempt(flushed(again))["result"] == "started"  # resume() will finish it
    await again.resume()
    await settle(again)
    view = flushed(again)
    assert len(view["windows"]) == 1 and win(view)["key"] == "America/Vancouver|2026-12-05|03+1h"
    assert attempt(view)["result"] == "rebuilt" and again.apps["hello"]["image"] == NEW
    again.history.close(1)


async def test_gap_1_a_crash_after_stage_is_recovered_from_apps_json(cfg, manager, driver, catalog, verifier, clock):
    await rebuilt(manager, catalog)
    manager.history.emit = lambda ev: None  # the process dies before any history reaches the disk
    _kill_at_snapshot(driver)
    clock.now = local_ts(NIGHT)
    with pytest.raises(Killed):
        await manager.poll_catalog()
    assert apps_json(manager)["hello"]["upgrade"]["nightly"]["to"] == NEW
    driver.snapshot_hook = None
    again = fresh_manager(cfg, driver, catalog, verifier, clock)
    a = attempt(flushed(again))
    assert (a["result"], a["from"], a["to"]) == ("started", OLD, NEW)
    await again.resume()
    await settle(again)
    assert attempt(flushed(again))["result"] == "rebuilt"
    again.history.close(1)


async def test_a_crash_before_stage_leaves_no_entry_and_no_marker(cfg, manager, driver, catalog, verifier, clock):
    await rebuilt(manager, catalog)

    def die(*a, **kw):
        raise Killed()

    manager._stage = die
    clock.now = local_ts(NIGHT)
    with pytest.raises(Killed):
        await manager.poll_catalog()
    view = flushed(manager)
    assert view["windows"][0]["apps"]["hello"]["attempts"] == []  # detected only
    assert not apps_json(manager)["hello"].get("upgrade")
    again = fresh_manager(cfg, driver, catalog, verifier, clock)
    assert attempt_count(flushed(again)) == 0
    again.history.close(1)


def attempt_count(view):
    return sum(len(e["attempts"]) for w in view["windows"] for e in w["apps"].values())


async def test_gap_2_a_crash_after_the_terminal_save_is_recovered(cfg, manager, driver, catalog, verifier, clock):
    await rebuilt(manager, catalog)
    emit = manager.history.emit
    manager.history.emit = lambda ev: None if ev["t"] == "outcome" else emit(ev)
    await night(manager, clock)
    assert attempt(flushed(manager))["result"] == "started"
    manager.history.close(1)
    again = fresh_manager(cfg, driver, catalog, verifier, clock)
    a = attempt(flushed(again))
    assert a["result"] == "rebuilt" and again.apps["hello"]["image"] == NEW
    again.history.close(1)


async def test_a_started_entry_with_no_evidence_is_interrupted(cfg, manager, driver, catalog, verifier, clock):
    await rebuilt(manager, catalog)
    emit = manager.history.emit
    manager.history.emit = lambda ev: None if ev["t"] == "outcome" else emit(ev)
    await night(manager, clock)
    flushed(manager)
    manager.history.close(1)
    data = json.loads(manager.path.read_text())
    data["apps"]["hello"].pop("nightly_last")  # e.g. an older supervisor consumed the marker
    manager.path.write_text(json.dumps(data))
    again = fresh_manager(cfg, driver, catalog, verifier, clock)
    assert attempt(flushed(again))["result"] == "interrupted"
    assert flushed(again)["windows"] == on_disk(cfg)["windows"]
    again.history.close(1)


async def test_a_failed_terminal_save_never_publishes_the_outcome(cfg, manager, driver, catalog, verifier, clock):
    await rebuilt(manager, catalog)
    real_save = manager.save

    def save():
        if manager.apps["hello"]["image"] == NEW:
            raise OSError("disk full")
        real_save()

    manager.save = save
    clock.now = local_ts(NIGHT)
    with pytest.raises(OSError):
        await manager.poll_catalog()
    assert attempt(flushed(manager))["result"] == "started"
    assert "nightly_last" not in apps_json(manager)["hello"]
    manager.history.close(1)
    # The disk still says "staged at snapshot": the next supervisor finishes it.
    again = fresh_manager(cfg, driver, catalog, verifier, clock)
    assert attempt(flushed(again))["result"] == "started"
    await again.resume()
    await settle(again)
    assert attempt(flushed(again))["result"] == "rebuilt"
    again.history.close(1)


async def test_a_failed_failure_save_never_publishes_the_failure(manager, driver, catalog, clock):
    await rebuilt(manager, catalog)
    driver.pull_fail["hello"] = "boom"
    real_save = manager.save

    def save():
        if manager.apps["hello"]["status"] == "failed":
            raise OSError("disk full")
        real_save()

    manager.save = save
    clock.now = local_ts(NIGHT)
    with pytest.raises(OSError):
        await manager.poll_catalog()
    assert attempt(flushed(manager))["result"] == "started"


# -- what is and isn't attributed -------------------------------------------------

async def test_an_admin_rebuild_to_the_same_build_never_settles_a_nightly_entry(manager, driver, catalog, clock):
    await rebuilt(manager, catalog)
    driver.pull_fail["hello"] = "registry down"
    await night(manager, clock)
    assert attempt(flushed(manager))["result"] == "failed"
    driver.pull_fail.clear()
    clock.now = local_ts("2026-12-05 03:30")
    await manager.put("hello", request(mode="rebuild", expect_image=NEW))
    await settle(manager)
    assert manager.apps["hello"]["image"] == NEW
    view = flushed(manager)
    assert [a["result"] for a in win(view)["apps"]["hello"]["attempts"]] == ["failed"]
    assert manager.apps["hello"]["nightly_last"]["result"] == "failed"


async def test_a_version_put_before_resume_supersedes_the_nightly_rebuild(cfg, manager, driver, catalog, verifier,
                                                                          clock):
    await rebuilt(manager, catalog)
    _kill_at_snapshot(driver)
    clock.now = local_ts(NIGHT)
    with pytest.raises(Killed):
        await manager.poll_catalog()
    manager.history.close(1)
    driver.snapshot_hook = None
    again = fresh_manager(cfg, driver, catalog, verifier, clock)
    await again.put("hello", request(version="1.1.0"))
    await settle(again)
    assert again.apps["hello"]["installed_version"] == "1.1.0"
    assert attempt(flushed(again))["result"] == "superseded"
    assert apps_json(again)["hello"]["nightly_last"]["result"] == "superseded"
    again.history.close(1)


async def test_an_uninstall_mid_rebuild_supersedes_it(cfg, manager, driver, catalog, verifier, clock):
    await rebuilt(manager, catalog)
    _kill_at_snapshot(driver)
    clock.now = local_ts(NIGHT)
    with pytest.raises(Killed):
        await manager.poll_catalog()
    manager.history.close(1)
    driver.snapshot_hook = None
    again = fresh_manager(cfg, driver, catalog, verifier, clock)
    await again.delete("hello")
    a = attempt(flushed(again))
    assert (a["result"], a["kind"]) == ("superseded", "uninstalled")
    again.history.close(1)


async def test_a_blocked_only_night_is_recorded_from_detection(manager, driver, catalog, clock):
    await rebuilt(manager, catalog)
    catalog.widen["hello"] = ["permissions"]
    await night(manager, clock)
    w = win(flushed(manager))
    skip = w["apps"]["hello"]["last_skip"]
    assert (skip["code"], skip["to"], skip["widened"]) == ("blocked_permissions", NEW, ["permissions"])
    assert w["polls"][-1]["outcome"] == "no_changes" and pulls(driver) == [OLD]


async def test_no_change_and_failed_polls_are_recorded_without_guessing(manager, catalog, clock):
    await rebuilt(manager, catalog)
    catalog.builds["hello"] = ""  # nothing new
    await night(manager, clock)
    catalog.load_error = CatalogError("offline")
    clock.advance(1800)
    await manager.poll_catalog()
    w = win(flushed(manager))
    assert [p["outcome"] for p in w["polls"]] == ["no_changes", "fetch_failed"]
    assert w["apps"] == {}  # nothing inferred from earlier detections


async def test_a_failed_fetch_defers_what_this_window_detected(manager, catalog, clock):
    await rebuilt(manager, catalog)
    clock.now = local_ts(NIGHT)
    await manager.poll_catalog(apply=False)  # refresh: detects, never applies
    catalog.load_error = CatalogError("offline")
    clock.advance(600)
    await manager.poll_catalog()
    w = win(flushed(manager))
    assert [(p["trigger"], p["outcome"]) for p in w["polls"]] == [("refresh", "detected"),
                                                                 ("scheduled", "fetch_failed")]
    entry = w["apps"]["hello"]
    assert entry["detected"]["to"] == NEW
    assert (entry["last_skip"]["code"], entry["last_skip"]["deferred"]) == ("catalog_unavailable", True)


async def test_a_failed_reread_defers_the_rest(manager, driver, catalog, clock):
    for slot, app_id in enumerate("abc", start=1):
        await rebuilt(manager, catalog, app_id, slot=slot)
    driver.clock = clock
    driver.pull_seconds = 90

    def offline(app_id):
        catalog.load_error = CatalogError("cannot fetch the catalog: offline")

    driver.snapshot_hook = offline
    await night(manager, clock)
    w = win(flushed(manager))
    assert w["apps"]["a"]["attempts"][0]["result"] == "rebuilt"
    for app_id in "bc":
        skip = w["apps"][app_id]["last_skip"]
        assert (skip["code"], skip["deferred"], skip["to"]) == ("catalog_unavailable", True, None)
    assert w["polls"][-1]["outcome"] == "stopped"


async def test_a_pass_crossing_the_window_end_records_window_closed(manager, driver, catalog, clock):
    for slot, app_id in enumerate("ab", start=1):
        await rebuilt(manager, catalog, app_id, slot=slot)
    driver.clock = catalog.clock = clock
    driver.pull_seconds = 70
    catalog.load_delay = 15
    await night(manager, clock, "2026-12-05 03:58:30")
    view = flushed(manager)
    assert len(view["windows"]) == 1
    w = win(view)
    assert w["apps"]["a"]["attempts"][0]["result"] == "rebuilt"
    assert w["apps"]["b"]["last_skip"]["code"] == "window_closed"


async def test_a_detect_only_startup_poll_is_labelled(manager, catalog, clock):
    await rebuilt(manager, catalog)
    clock.now = local_ts(NIGHT)
    await manager.poll_catalog(apply=False, trigger="startup")
    w = win(flushed(manager))
    assert (w["polls"][0]["trigger"], w["polls"][0]["outcome"]) == ("startup", "detected")


async def test_polls_outside_every_window_write_nothing(cfg, manager, catalog, clock):
    await rebuilt(manager, catalog)
    await night(manager, clock, "2026-12-05 12:00")
    assert flushed(manager)["windows"] == []
    assert not (Path(cfg.state_dir) / H.FILE).exists()


async def test_concurrent_refresh_and_apply_keep_order(cfg, manager, driver, catalog, clock):
    for slot, app_id in enumerate("ab", start=1):
        await rebuilt(manager, catalog, app_id, slot=slot)
    clock.now = local_ts(NIGHT)
    await asyncio.gather(manager.poll_catalog(), manager.poll_catalog(apply=False))
    await settle(manager)
    view = flushed(manager)
    assert view["windows"] == on_disk(cfg)["windows"]
    w = win(view)
    assert sorted(p["trigger"] for p in w["polls"]) == ["refresh", "scheduled"]
    assert all(w["apps"][a]["attempts"][-1]["result"] == "rebuilt" for a in "ab")


async def test_two_zones_make_two_windows(manager, catalog, clock):
    await rebuilt(manager, catalog)
    await rebuilt(manager, catalog, "east", slot=4, time_zone="America/New_York")
    await night(manager, clock, "2026-12-05 03:10", "America/New_York")
    await night(manager, clock, "2026-12-05 03:10", "America/Vancouver")
    view = flushed(manager)
    assert [w["time_zone"] for w in view["windows"]] == ["America/Vancouver", "America/New_York"]
    assert set(view["windows"][0]["apps"]) == {"hello"} and set(view["windows"][1]["apps"]) == {"east"}


async def test_a_pass_where_every_candidate_is_skipped_records_detected(manager, driver, catalog, clock):
    """#81 review: entering the apply pass isn't applying; nothing started, so `detected`."""
    await rebuilt(manager, catalog, auto_update=False)
    await night(manager, clock)
    w = win(flushed(manager))
    assert w["apps"]["hello"]["last_skip"]["code"] == "auto_update_off"
    assert [p["outcome"] for p in w["polls"]] == ["detected"] and pulls(driver) == [OLD]


async def test_each_open_window_gets_its_own_poll_outcome(manager, driver, catalog, clock):
    """#81 review: three windows open at once (three zones on UTC-7 in December). One rebuilds,
    one only skips, one has nothing new: one poll each, each saying what happened there."""
    await rebuilt(manager, catalog, "hello", slot=1, time_zone="America/Vancouver")
    await rebuilt(manager, catalog, "west", slot=2, time_zone="America/Phoenix", auto_update=False)
    await rebuilt(manager, catalog, "quiet", slot=3, time_zone="America/Whitehorse")
    catalog.builds["quiet"] = ""
    await night(manager, clock)
    by_zone = {w["time_zone"]: w for w in flushed(manager)["windows"]}
    outcomes = {z: [p["outcome"] for p in w["polls"]] for z, w in by_zone.items()}
    assert outcomes == {"America/Vancouver": ["applied"], "America/Phoenix": ["detected"],
                        "America/Whitehorse": ["no_changes"]}
    assert by_zone["America/Vancouver"]["apps"]["hello"]["attempts"][0]["result"] == "rebuilt"
    assert by_zone["America/Phoenix"]["apps"]["west"]["last_skip"]["code"] == "auto_update_off"
    assert by_zone["America/Whitehorse"]["apps"] == {}


async def test_a_stopped_pass_marks_only_the_windows_it_left_undone(manager, driver, catalog, clock):
    """`a` (Vancouver) rebuilds, then the re-read fails: `b` (Phoenix) is deferred.
    Vancouver applied; Phoenix stopped."""
    await rebuilt(manager, catalog, "a", slot=1, time_zone="America/Vancouver")
    await rebuilt(manager, catalog, "b", slot=2, time_zone="America/Phoenix")
    driver.clock = clock
    driver.pull_seconds = 90

    def offline(app_id):
        catalog.load_error = CatalogError("cannot fetch the catalog: offline")

    driver.snapshot_hook = offline
    await night(manager, clock)
    by_zone = {w["time_zone"]: w for w in flushed(manager)["windows"]}
    assert [p["outcome"] for p in by_zone["America/Vancouver"]["polls"]] == ["applied"]
    assert [p["outcome"] for p in by_zone["America/Phoenix"]["polls"]] == ["stopped"]
    assert by_zone["America/Phoenix"]["apps"]["b"]["last_skip"]["deferred"] is True


# -- window identity ---------------------------------------------------------------

def test_a_window_spanning_midnight_keeps_its_start_date():
    tz = zone("America/Los_Angeles")
    w = H.window_of(tz, local_ts("2026-12-06 00:30", "America/Los_Angeles"), 23, 2)
    assert w["key"] == "America/Los_Angeles|2026-12-05|23+2h" and w["window"] == "23:00-01:00"
    assert w["start"] == local_ts("2026-12-05 23:00", "America/Los_Angeles")
    assert H.window_of(tz, local_ts("2026-12-06 01:00", "America/Los_Angeles"), 23, 2) is None


def test_a_window_across_a_dst_change_belongs_to_its_start_date():
    tz = zone("America/Los_Angeles")
    at = local_ts("2026-11-01 02:30", "America/Los_Angeles")  # after fall-back, PST
    w = H.window_of(tz, at, 1, 2)
    assert w["key"] == "America/Los_Angeles|2026-11-01|01+2h"
    assert w["end"] - w["start"] == 3 * 3600  # 01:00 PDT to 03:00 PST


def test_a_window_config_change_is_a_new_window():
    tz = zone("America/Vancouver")
    at = local_ts(NIGHT)
    assert H.window_of(tz, at, 3, 1)["key"] != H.window_of(tz, at, 3, 2)["key"]
    assert H.window_of(tz, at, 2, 2)["key"] != H.window_of(tz, at, 3, 1)["key"]


async def test_eight_nights_keep_seven_and_the_summary_follows_start(manager, catalog, clock):
    await rebuilt(manager, catalog, build="")
    for day in range(1, 9):
        await night(manager, clock, f"2026-12-{day:02d} 03:10")
    view = flushed(manager)
    days = [w["key"].split("|")[1] for w in view["windows"]]
    assert days == [f"2026-12-{d:02d}" for d in range(8, 1, -1)]
    # An event for an older (still kept) window arriving last doesn't move the summary.
    old = view["windows"][-1]
    manager.history.emit({"t": "poll", "win": {k: old[k] for k in ("key", "time_zone", "window", "start", "end")},
                          "at": old["start"] + 60, "trigger": "refresh", "outcome": "no_changes"})
    flushed(manager)
    assert manager.history.summary()["key"] == view["windows"][0]["key"]


# -- skip codes ---------------------------------------------------------------------

def test_every_skip_reason_has_its_own_code():
    for reason, code in _SKIP_CODES.items():
        assert skip_code(reason) == code and code in H.SKIP_CODES
    assert skip_code("no usable time zone ('')") == "no_time_zone"
    assert skip_code("catalog: hello 1.0.0 was yanked") == "catalog_entry"
    assert skip_code("the new build asks for more (permissions)") == "blocked_permissions"
    assert skip_code("catalog unavailable") == "catalog_unavailable"


# -- bad files ----------------------------------------------------------------------

def _state(cfg):
    p = Path(cfg.state_dir)
    p.mkdir(parents=True, exist_ok=True)
    return p / H.FILE


def _health(cfg, driver, catalog, verifier):
    app = create_app(cfg, driver, catalog, verifier, run_background=False)
    with TestClient(app, headers={"Authorization": f"Bearer {SUP_TOKEN}"}) as c:
        h, r = c.get("/healthz"), c.get("/rebuilds")
    assert h.status_code == 200 and r.status_code == 200
    return h.json(), r.json()


@pytest.mark.parametrize("content", [b"{not json", b"[]", b'{"windows": []}', b'{"version": "1"}',
                                     b" " * (H.MAX_BYTES + 1)])
def test_a_corrupt_file_is_set_aside(cfg, driver, catalog, verifier, content):
    path = _state(cfg)
    path.write_bytes(content)
    health, body = _health(cfg, driver, catalog, verifier)
    assert body["state"] == "ok" and body["windows"] == [] and health["last_rebuild_window"] is None
    assert path.with_name(H.FILE + ".corrupt").read_bytes() == content


def test_bad_fields_are_dropped_one_by_one(cfg, driver, catalog, verifier):
    good = H.window_of(zone("America/Vancouver"), local_ts(NIGHT), 3, 1)
    ok_attempt = {"op": "a" * 12, "from": OLD, "to": NEW, "result": "rebuilt", "kind": "", "at": 5.0}
    windows = [
        {**good, "polls": [{"at": 1.0, "trigger": "scheduled", "outcome": "applied"},
                           {"at": -1.0, "trigger": "scheduled", "outcome": "applied"}],
         "apps": {"hello": {"attempts": [ok_attempt]},
                  "bad": {"attempts": [{**ok_attempt, "result": "bogus"}]},
                  "BAD ID": {"attempts": []},
                  "late": {"attempts": [{**ok_attempt, "at": H.MAX_TS * 10}]},
                  "img": {"attempts": [{**ok_attempt, "to": "not-an-image"}]}}},
        {**good, "key": "nope"},
        {**good, "key": good["key"].replace("12-05", "12-04"), "start": "yesterday"},
    ]
    _state(cfg).write_text(json.dumps({"version": 1, "windows": windows}))
    health, body = _health(cfg, driver, catalog, verifier)
    assert [w["key"] for w in body["windows"]] == [good["key"]]
    w = body["windows"][0]
    assert set(w["apps"]) == {"hello"} and len(w["polls"]) == 1
    assert health["last_rebuild_window"]["rebuilt"] == 1


def _small_file(**overrides):
    """A small, otherwise valid history file with one rebuilt attempt; ``overrides``
    replace a field by path ("window.start", "attempt.at", ...)."""
    w = H.window_of(zone("America/Vancouver"), local_ts(NIGHT), 3, 1)
    a = {"op": "a" * 12, "from": OLD, "to": NEW, "result": "rebuilt", "kind": "", "started": w["start"] + 60,
         "at": w["start"] + 120}
    window = {**w, "first_poll": w["start"] + 1, "last_poll": w["start"] + 2, "polls_total": 1, "apps_dropped": 0,
              "polls": [{"at": w["start"] + 1, "trigger": "scheduled", "outcome": "applied"}],
              "apps": {"hello": {"version": "1.0.0", "from": OLD, "detected": {"to": NEW, "at": w["start"] + 1},
                                 "last_skip": None, "attempts": [a]}}}
    parts = {"window": window, "attempt": a, "poll": window["polls"][0],
             "detected": window["apps"]["hello"]["detected"]}
    for path, value in overrides.items():
        where, field = path.split(".")
        parts[where][field] = value
    return {"version": 1, "windows": [window]}


HUGE = 10**400  # a valid JSON integer no float can hold
NUMERIC = ["window.start", "window.end", "window.first_poll", "window.last_poll", "window.polls_total",
           "window.apps_dropped", "attempt.at", "attempt.started", "poll.at", "detected.at"]


@pytest.mark.parametrize("field", NUMERIC)
def test_a_number_no_float_can_hold_is_corrupt_not_fatal(cfg, driver, catalog, verifier, field):
    """#81 review: a huge integer raised OverflowError in the loader and stopped startup."""
    content = json.dumps(_small_file(**{field: HUGE})).encode()
    assert len(content) < 2048
    path = _state(cfg)
    path.write_bytes(content)
    health, body = _health(cfg, driver, catalog, verifier)  # starts; /healthz and /rebuilds 200 with the token
    assert health["last_rebuild_window"] is None
    assert body["state"] == "ok" and body["windows"] == []
    assert path.with_name(H.FILE + ".corrupt").read_bytes() == content


@pytest.mark.parametrize("literal", [b"1e400", b"-1e400", b"NaN", b"Infinity", b"-Infinity"])
def test_non_finite_numbers_are_corrupt(cfg, driver, catalog, verifier, literal):
    content = json.dumps(_small_file(**{"attempt.at": 987654321})).encode().replace(b"987654321", literal)
    assert literal in content
    path = _state(cfg)
    path.write_bytes(content)
    _, body = _health(cfg, driver, catalog, verifier)
    assert body["windows"] == [] and path.with_name(H.FILE + ".corrupt").exists()


@pytest.mark.parametrize("field", NUMERIC)
def test_the_validators_never_raise_on_huge_numbers(field):
    """Belt and braces under the parser: the cleaners themselves reject, never raise."""
    raw = _small_file(**{field: HUGE})["windows"][0]
    out = H._clean_window(raw)  # must not raise OverflowError
    if field in ("window.start", "window.end"):
        assert out is None
    elif field in ("window.polls_total", "window.apps_dropped"):
        assert out[field.split(".")[1]] in (0, 1)
    elif field in ("window.first_poll", "window.last_poll"):
        assert out[field.split(".")[1]] is None
    elif field == "poll.at":
        assert out["polls"] == []
    else:
        assert out["apps"] == {}


def test_out_of_range_numbers_are_dropped_as_fields(cfg, driver, catalog, verifier):
    """Representable but impossible values (a timestamp after 2100, a negative count) lose
    just that field or entry, as other bad fields do; the file isn't corrupt."""
    content = _small_file(**{"window.polls_total": -5, "window.apps_dropped": 10**12, "attempt.at": H.MAX_TS + 1})
    _state(cfg).write_text(json.dumps(content))
    _, body = _health(cfg, driver, catalog, verifier)
    w = body["windows"][0]
    assert (w["polls_total"], w["apps_dropped"], w["apps"]) == (1, 0, {})


def test_a_large_representable_integer_drops_only_its_entry(cfg, driver, catalog, verifier):
    """Ruling on #84: a big finite integer (more than 15 digits, still a float) in one entry is
    a bad field for the schema-1 validators, not a corrupt file."""
    content = _small_file()
    w = content["windows"][0]
    good = w["apps"]["hello"]
    w["apps"]["other"] = {**good, "attempts": [{**good["attempts"][0], "at": 10**20}]}
    w["polls_total"] = 10**20
    path = _state(cfg)
    path.write_text(json.dumps(content))
    _, body = _health(cfg, driver, catalog, verifier)
    assert body["state"] == "ok" and not path.with_name(H.FILE + ".corrupt").exists()
    kept = body["windows"][0]
    assert set(kept["apps"]) == {"hello"} and kept["polls_total"] == 1


@pytest.mark.parametrize("bad", [HUGE, float("nan"), float("inf")], ids=["huge_int", "nan", "inf"])
def test_a_newer_schema_with_any_number_is_kept_untouched(cfg, driver, catalog, verifier, bad):
    """Ruling on #84: the schema check comes first; a newer supervisor's file is never moved aside."""
    content = json.dumps({"version": 2, "windows": [{"start": bad}], "future": HUGE}).encode()
    path = _state(cfg)
    path.write_bytes(content)
    health, body = _health(cfg, driver, catalog, verifier)
    assert (body["state"], body["reason"]) == ("disabled", "unsupported_schema")
    assert path.read_bytes() == content and not path.with_name(H.FILE + ".corrupt").exists()


def test_deep_nesting_is_corrupt_not_fatal(cfg, driver, catalog, verifier):
    content = b'{"version":1,"windows":' + b"[" * 100_000 + b"]" * 100_000 + b"}"
    path = _state(cfg)
    path.write_bytes(content)
    _, body = _health(cfg, driver, catalog, verifier)
    assert body["windows"] == [] and path.with_name(H.FILE + ".corrupt").exists()


async def test_an_unsupported_schema_is_kept_and_recording_stops(cfg, driver, catalog, verifier, clock):
    path = _state(cfg)
    raw = json.dumps({"version": 2, "windows": [{"anything": True}]}).encode()
    path.write_bytes(raw)
    m = Manager(cfg, driver, catalog, verifier, clock=clock)
    await rebuilt(m, catalog)
    await night(m, clock)
    assert m.apps["hello"]["image"] == NEW
    m.history.flush(5)
    assert path.read_bytes() == raw
    view = m.history.view()
    assert (view["state"], view["reason"], view["windows"]) == ("disabled", "unsupported_schema", [])
    health, _ = _health(cfg, driver, catalog, verifier)
    assert health["last_rebuild_window"] is None


def test_an_unreadable_file_disables_recording(cfg, driver, catalog, verifier):
    _state(cfg).mkdir()  # reading a directory raises an OSError
    health, body = _health(cfg, driver, catalog, verifier)
    assert (body["state"], body["reason"]) == ("disabled", "unreadable")


async def test_the_file_stays_within_its_byte_cap(manager, monkeypatch):
    monkeypatch.setattr(H, "MAX_BYTES", 4000)
    tz = zone("America/Vancouver")
    for day in range(1, 8):
        w = H.window_of(tz, local_ts(f"2026-12-{day:02d} 03:10"), 3, 1)
        for i in range(10):
            manager.history.emit({"t": "skip", "win": w, "app": f"app{i}", "from": OLD, "to": NEW,
                                  "code": "auto_update_off", "at": w["start"] + i})
    # An in-flight rebuild in the newest window is the last thing trimmed.
    manager.history.emit({"t": "started", "win": w, "app": "app9", "op": "f" * 12, "from": OLD, "to": NEW,
                      "started": w["start"] + 30, "at": w["start"] + 30})
    view = flushed(manager)
    assert 1 <= len(view["windows"]) < 7
    assert len((manager.history.path).read_bytes()) <= 4000
    assert view["windows"][0]["key"].split("|")[1] == "2026-12-07"  # the oldest go first
    assert view["windows"][0]["apps"]["app9"]["attempts"][0]["result"] == "started"


async def test_app_entries_per_window_are_capped(manager, monkeypatch):
    monkeypatch.setattr(H, "MAX_APPS", 3)
    w = H.window_of(zone("America/Vancouver"), local_ts(NIGHT), 3, 1)
    for i in range(5):
        manager.history.emit({"t": "detected", "win": w, "app": f"app{i}", "to": NEW, "at": w["start"]})
    manager.history.emit({"t": "skip", "win": w, "app": "app0", "code": "pinned", "at": w["start"] + 1})
    out = win(flushed(manager))
    assert sorted(out["apps"]) == ["app0", "app1", "app2"] and out["apps_dropped"] == 2
    assert out["apps"]["app0"]["last_skip"]["code"] == "pinned"


# -- the writer ---------------------------------------------------------------------

async def test_failing_history_writes_never_touch_a_rebuild(cfg, manager, driver, catalog, clock):
    await rebuilt(manager, catalog)

    def fail(data):
        raise OSError(28, "No space left on device")

    manager.history._write = fail
    await night(manager, clock)
    assert manager.apps["hello"]["image"] == NEW and apps_json(manager)["hello"]["image"] == NEW
    view = flushed(manager)
    assert view["write_errors"] >= 1 and attempt(view)["result"] == "rebuilt"  # readers still see it
    assert not (Path(cfg.state_dir) / H.FILE).exists()


async def test_a_stalled_history_write_never_delays_a_rebuild(manager, driver, catalog, clock):
    for slot, app_id in enumerate("ab", start=1):
        await rebuilt(manager, catalog, app_id, slot=slot)
    release = threading.Event()
    manager.history._write = lambda data: release.wait(30)
    t0 = time.monotonic()
    await night(manager, clock)
    assert time.monotonic() - t0 < 2
    assert [manager.apps[a]["image"] for a in "ab"] == [image_for(a, "1.0.0", "rebuilt") for a in "ab"]
    assert [c[1] for c in driver.named("pull")][-2:] == ["a", "b"]
    release.set()


async def test_a_full_queue_drops_and_counts(manager):
    release = threading.Event()
    manager.history._write = lambda data: release.wait(30)
    w = H.window_of(zone("America/Vancouver"), local_ts(NIGHT), 3, 1)
    for i in range(H.QUEUE_SIZE + 50):
        manager.history.emit({"t": "poll", "win": w, "at": w["start"] + i, "trigger": "scheduled",
                              "outcome": "no_changes"})
    assert manager.history.view()["dropped"] > 0
    release.set()


async def test_shutdown_flushes_within_its_timeout(cfg, manager, catalog, clock):
    await rebuilt(manager, catalog)
    await night(manager, clock)
    await manager.shutdown()
    assert on_disk(cfg)["windows"][0]["apps"]["hello"]["attempts"][0]["result"] == "rebuilt"


async def test_shutdown_abandons_a_stalled_write(cfg, manager, catalog, clock):
    await rebuilt(manager, catalog)
    manager.history._write = lambda data: threading.Event().wait(60)
    await night(manager, clock)
    t0 = time.monotonic()
    await manager.shutdown()
    assert time.monotonic() - t0 < 4


def test_the_process_exits_with_a_stalled_writer(tmp_path):
    """The writer is a daemon thread: a write stuck in the kernel can't keep
    the supervisor alive after shutdown (asyncio's executor would)."""
    script = textwrap.dedent(f"""
        import asyncio, threading, time, sys
        sys.path[:0] = [{str(ROOT / "supervisor")!r}, {str(ROOT)!r}]
        from tests.conftest import Clock, FakeCatalog, FakeDriver, FakeVerifier, local_ts
        from tests.test_manager import request, settle
        from bdh_supervisor.config import Config
        from bdh_supervisor.manager import Manager

        async def main():
            cfg = Config(token="s" * 40, state_dir={str(tmp_path / "state")!r},
                         catalog_url="https://example.test/c.json", dns_check=False)
            catalog, clock = FakeCatalog(), Clock()
            m = Manager(cfg, FakeDriver(), catalog, FakeVerifier(), clock=clock)
            m.history._write = lambda data: threading.Event().wait(3600)
            await m.put("hello", request())
            await settle(m)
            catalog.builds["hello"] = "rebuilt"
            clock.now = local_ts("2026-12-05 03:10")
            await m.poll_catalog()
            await settle(m)
            await m.shutdown()
            print("shut down", flush=True)

        asyncio.run(main())
    """)
    t0 = time.monotonic()
    out = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=30,
                         cwd=str(ROOT), env={**os.environ, "PYTHONPATH": ""})
    assert out.returncode == 0, out.stderr
    assert "shut down" in out.stdout
    assert time.monotonic() - t0 < 15
