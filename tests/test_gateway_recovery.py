"""How the gateway recovers, holds and backs off (PR #86 review, round 1).

- A hold is set only when the previous image is confirmed serving at .254;
  any other failed recovery keeps a timed retry (a hold can't bring a missing
  gateway back).
- A hold never keeps the gateway off the committed token.
- A hold survives a supervisor restart; an unreadable network list is
  "unknown", not a change.
- A hold lasts only while the fallback is healthy (running, answering at .254,
  on the committed token); otherwise the timed recovery takes over, and a
  deadline set by a later failure is never cut short.
- Backoff deadlines are checked at the point of retry, under the gateway lock.
- App networks don't appear or go while the gateway is being verified.
- A failed MAC lookup never stops an app from starting, and a MAC change
  keeps the build the slot entry was made for.
"""
import json
import threading
import time
from pathlib import Path
from unittest import mock

import pytest
from docker.errors import APIError, NotFound

from bdh_supervisor import templates as T
from bdh_supervisor.docker_driver import GATEWAY_BACKOFF, GATEWAY_HOLD_CHECK, HOLD_FILE
from bdh_supervisor.driver import DriverError

from .test_gateway_docker_mac import APPS, _held, _hub, _next
from .test_gateway_lifecycle import GW_NEXT, GW_REF, HOME, IDS, SPARE, _cred, _driver, _running


def _hold_file(d):
    return Path(d.cfg.state_dir) / HOLD_FILE


def _creates(dk):
    return [e for e in dk.events if e[0] == "create"]


# -- 1. a hold only over a fallback confirmed serving ------------------------------------

def test_no_previous_image_keeps_a_timed_recovery(cfg):
    d, dk, clock = _driver(cfg)
    dk.attach_fails = 100
    assert d._ensure_gateway() is False
    health = d.gateway_health()
    assert d._gw_held is None and not _hold_file(d).exists()
    assert health["retry_in"] == GATEWAY_BACKOFF[0] and "retry" not in health
    dk.events.clear()
    clock.t += GATEWAY_BACKOFF[0]
    d.gateway_tick()
    assert _creates(dk), "the timed retry never ran"


def _swap_fails(cfg):
    d, dk, clock = _running(cfg)
    new, dk2, _ = _driver(cfg, ref=GW_NEXT)
    new.clock = clock
    dk2.containers = dk.containers
    return new, dk2, clock


def test_a_fallback_that_cannot_be_created_is_not_held(cfg):
    new, dk, clock = _swap_fails(cfg)
    dk.attach_fails = 100
    real = dk.create

    def create(spec, start=False, stamp=None):
        if spec["image"] == IDS[GW_REF]:
            raise APIError("no such image")
        return real(spec, start, stamp)
    new._create = create
    assert new._ensure_gateway() is False
    assert new._gw_held is None and not _hold_file(new).exists()
    assert new.gateway_health()["state"] == "down" and "retry_in" in new.gateway_health()


def test_a_fallback_that_does_not_answer_is_not_held(cfg):
    new, dk, clock = _swap_fails(cfg)
    dk.not_ready.add(HOME)
    assert new._ensure_gateway() is False
    assert _creates(dk)[-1] == ("create", T.GATEWAY_NAME, HOME, IDS[GW_REF])   # it did fall back
    assert new._gw_held is None and new.gateway_health()["retry_in"] == GATEWAY_BACKOFF[0]
    dk.not_ready.clear()
    clock.t += GATEWAY_BACKOFF[0]
    assert new.gateway_tick()["state"] == "ok"


def test_a_confirmed_fallback_is_held(cfg):
    """Control: the previous image answers at .254, so the swap is held."""
    new, dk, clock = _swap_fails(cfg)
    dk.attach_fails = 100
    assert new._ensure_gateway() is False
    assert new._gw_held is not None and _hold_file(new).exists()
    assert new.gateway_health()["retry"] == "on_change"


def test_a_held_gateway_that_dies_is_brought_back(cfg):
    new, dk, clock = _held(cfg)
    dk.refuse_nets.clear()
    dk.containers[T.GATEWAY_NAME]["State"]["Running"] = False
    dk.events.clear()
    new._ensure_gateway()                     # the hourly prepare()
    assert _creates(dk) and dk.containers[T.GATEWAY_NAME]["State"]["Running"]


# -- 2. a hold never keeps an uncommitted token ---------------------------------------

def _assert_running_on(d, dk, token):
    gw = dk.gateway()
    assert gw["Config"]["Env"][T.GATEWAY_TOKEN_ENV] == token
    assert gw["Config"]["Labels"][T.TOKEN_VERIFIER_LABEL] == T.token_verifier(token)
    assert d._gateway_holds(token) is True


@pytest.mark.parametrize("fails", [5, 1000], ids=["restore-swaps", "restore-falls-back-again"])
def test_a_rotation_that_falls_back_runs_the_committed_token(cfg, fails):
    new, dk, _ = _swap_fails(cfg)
    old = _cred(new.cfg)["token"]
    dk.attach_fails = fails
    with pytest.raises(DriverError):
        new.rotate_gateway_token()
    assert _cred(new.cfg) == {"token": old, "epoch": 0}
    assert not (Path(new.cfg.state_dir) / "gateway.token.next").exists()
    _assert_running_on(new, dk, old)


def test_a_held_gateway_on_another_token_is_repaired_by_prepare(cfg):
    new, dk, _ = _held(cfg)
    dk.refuse_nets.clear()
    gw = dk.containers[T.GATEWAY_NAME]
    stray = "bdhgw1_" + "s" * 43
    gw["Config"]["Labels"][T.TOKEN_VERIFIER_LABEL] = T.token_verifier(stray)
    new._ensure_gateway()
    assert dk.containers[T.GATEWAY_NAME]["Config"]["Labels"][T.TOKEN_VERIFIER_LABEL] == \
        T.token_verifier(new.gateway_token())


# -- 3. the hold survives a restart; unknown is not a change ---------------------------

def test_a_hold_survives_a_supervisor_restart(cfg):
    new, dk, clock = _held(cfg)
    dk.refuse_nets.clear()                    # would succeed now, but nothing approved a retry
    again, dk2 = _next(cfg, dk, clock)
    assert again._gw_held == new._gw_held
    assert again.gateway_health()["state"] == "degraded"
    dk2.events.clear()
    for _ in range(12):
        clock.t += 300
        again.gateway_tick()
        again._ensure_gateway()
    assert not _creates(dk2) and "stop" not in dk2.kinds()
    assert dk2.containers[T.GATEWAY_NAME]["Image"] == IDS[GW_REF]
    assert again.retry_gateway()["state"] == "ok"   # the manual trigger still works
    assert not _hold_file(again).exists()


def test_a_restart_with_a_new_gateway_image_retries(cfg):
    new, dk, clock = _held(cfg)
    dk.refuse_nets.clear()
    rec = json.loads(_hold_file(new).read_text())
    rec["ref"] = "ghcr.io/blackdiamondhub/bdh-gateway@sha256:" + "0" * 64   # held for an older ref
    _hold_file(new).write_text(json.dumps(rec))
    again, dk2 = _next(cfg, dk, clock)
    clock.t += GATEWAY_HOLD_CHECK
    assert again.gateway_tick()["state"] == "ok"


def _held_with_unknown_networks(cfg):
    d, dk, clock = _hub(cfg)
    assert d._ensure_gateway() is True
    new, dk2 = _next(cfg, dk, clock)
    gw = dk2.containers[T.GATEWAY_NAME]["Id"]
    dk2.nets["bdh-app-weather"].attrs["Containers"].pop(gw)
    dk2.refuse_nets.add("bdh-app-weather")
    real = new._hold_nets
    new._hold_nets = mock.Mock(side_effect=APIError("daemon busy"))
    assert new._ensure_gateway() is False
    assert new._gw_held["nets"] is None
    new._hold_nets = real
    return new, dk2, clock


def test_an_unknown_network_set_is_not_a_change(cfg):
    new, dk, clock = _held_with_unknown_networks(cfg)
    dk.refuse_nets.clear()
    dk.events.clear()
    for _ in range(5):
        clock.t += GATEWAY_HOLD_CHECK
        new.gateway_tick()
    assert not _creates(dk)
    # The first list it could read became the hold's own.
    assert json.loads(_hold_file(new).read_text())["nets"] == new._hold_nets()
    dk.add_app("timers", "c" * 64, "10.213.11.253")    # a real change still retries
    clock.t += GATEWAY_HOLD_CHECK
    assert new.gateway_tick()["state"] == "ok"


def test_an_unreadable_network_list_while_held_is_not_a_change(cfg):
    new, dk, clock = _held(cfg)
    dk.refuse_nets.clear()
    new._hold_nets = mock.Mock(side_effect=APIError("daemon busy"))
    dk.events.clear()
    for _ in range(5):
        clock.t += GATEWAY_HOLD_CHECK
        new.gateway_tick()
        new._ensure_gateway()
    assert not _creates(dk)


# -- round 2: a hold lasts only while the fallback is healthy --------------------------

def _rotation_falls_back_then_restore_times_out(cfg):
    """The reviewer's case: rotation falls back on the uncommitted token, then the
    forced restore's candidate never answers at the spare address."""
    new, dk, clock = _swap_fails(cfg)
    committed = _cred(new.cfg)["token"]
    dk.attach_fails = 5
    spare = {"calls": 0, "silent": True}
    real = dk.ready

    def ready(ip, timeout):
        if ip == SPARE:
            spare["calls"] += 1
            if spare["calls"] > 1 and spare["silent"]:   # the rotation's candidate answered; the restore's doesn't
                dk.events.append(("ready", ip))
                return False
        return real(ip, timeout)
    new._ready = ready
    with pytest.raises(DriverError):
        new.rotate_gateway_token()
    gw = dk.gateway()
    assert gw["Config"]["Labels"][T.TOKEN_VERIFIER_LABEL] != T.token_verifier(committed)   # the scenario
    return new, dk, clock, committed, spare


def test_a_rotation_fallback_whose_restore_times_out_is_retried_after_the_deadline(cfg):
    new, dk, clock, committed, spare = _rotation_falls_back_then_restore_times_out(cfg)
    retry_in = new.gateway_health()["retry_in"]
    spare["silent"] = False
    dk.events.clear()
    clock.t += retry_in - 1
    new.gateway_tick()
    assert not _creates(dk), "recovered before the deadline"
    for _ in range(20):                         # 10 minutes of ticks, as in the reviewer's reproduction
        clock.t += 30
        new.gateway_tick()
    assert _creates(dk), "no retry after the deadline"
    _assert_running_on(new, dk, committed)
    assert new.gateway_health()["state"] == "ok"
    assert new._gw_held is None and not _hold_file(new).exists()


def test_prepare_keeps_the_deadline_after_a_failed_restore(cfg):
    """The deadline is never cut short, even with the gateway on an uncommitted
    token: the timed path owns recovery."""
    new, dk, clock, committed, spare = _rotation_falls_back_then_restore_times_out(cfg)
    retry_in = new.gateway_health()["retry_in"]
    spare["silent"] = False
    _prepared(new)
    dk.events.clear()
    clock.t += retry_in - 1
    new.prepare()
    assert not _creates(dk), "prepare() recovered before the deadline"
    clock.t += 1
    new.prepare()
    _assert_running_on(new, dk, committed)


def test_a_stopped_held_fallback_is_recovered_by_the_tick(cfg):
    new, dk, clock = _held(cfg)
    dk.refuse_nets.clear()
    dk.containers[T.GATEWAY_NAME]["State"]["Running"] = False
    dk.events.clear()
    clock.t += GATEWAY_HOLD_CHECK
    assert new.gateway_tick()["state"] == "ok"
    assert _creates(dk) and new._gw_held is None
    assert dk.containers[T.GATEWAY_NAME]["State"]["Running"]


def test_a_running_fallback_that_does_not_answer_is_not_serving_for_prepare(cfg):
    new, dk, clock = _held(cfg)
    dk.refuse_nets.clear()
    silent = {"on": True}
    real_ready, real_create = new._ready, new._create

    def ready(ip, timeout):
        if silent["on"] and ip == HOME:
            dk.events.append(("ready", ip))
            return False
        return real_ready(ip, timeout)

    def create(spec, start=False, stamp=None):
        silent["on"] = False                    # the hung process goes with its container
        return real_create(spec, start, stamp)
    new._ready, new._create = ready, create
    assert dk.containers[T.GATEWAY_NAME]["State"]["Running"]
    dk.events.clear()
    _prepared(new).prepare()
    assert _creates(dk), "prepare() kept a silent fallback as if it were serving"
    assert new._gw_held is None and new.gateway_health()["state"] == "ok"
    assert dk.containers[T.GATEWAY_NAME]["Image"] == IDS[GW_NEXT]


def test_a_healthy_hold_does_not_churn(cfg):
    """Control: running, answering and on the committed token, the hold stays
    through a day of ticks and hourly prepare() calls, and its health is checked."""
    new, dk, clock = _held(cfg)
    dk.refuse_nets.clear()                      # a retry would succeed; nothing asked for one
    _prepared(new)
    dk.events.clear()
    for minute in range(24 * 60):
        clock.t += 60
        new.gateway_tick()
        if minute % 60 == 0:
            new.prepare()
    assert not _creates(dk) and "stop" not in dk.kinds()
    assert ("ready", HOME) in dk.events, "the hold's health was never checked"
    assert new._gw_held is not None and dk.containers[T.GATEWAY_NAME]["Image"] == IDS[GW_REF]


# -- 4. the backoff deadline is checked where the retry happens -------------------------

def _prepared(d):
    d._ensure_network = lambda *a, **k: None
    d.apply_firewall = lambda: True
    d.refresh_companions = lambda: None
    return d


def test_prepare_before_the_deadline_does_not_retry_a_failed_pull(cfg):
    new, dk, clock = _swap_fails(cfg)
    _prepared(new)
    dk.unpullable.add(GW_NEXT)
    new.prepare()
    assert new.gateway_health()["state"] == "stale"
    pulls = lambda: [e for e in dk.events if e == ("pull", GW_NEXT)]   # noqa: E731
    assert len(pulls()) == 1
    clock.t += GATEWAY_BACKOFF[0] - 1
    new.prepare()
    assert len(pulls()) == 1, "prepare() retried before the deadline"
    dk.unpullable.clear()
    clock.t += 1
    new.prepare()
    assert len(pulls()) == 2 and new.gateway_health()["state"] == "ok"


def test_prepare_before_the_deadline_does_not_retry_a_silent_candidate(cfg):
    new, dk, clock = _swap_fails(cfg)
    _prepared(new)
    dk.not_ready.add(SPARE)
    new.prepare()
    assert new.gateway_health()["state"] == "degraded" and len(_creates(dk)) == 1
    clock.t += GATEWAY_BACKOFF[0] - 1
    new.prepare()
    assert len(_creates(dk)) == 1, "prepare() retried before the deadline"
    clock.t += 1
    new.prepare()
    assert len(_creates(dk)) == 2


class SpyLock:
    """An RLock that says when a second thread has to wait for it."""

    def __init__(self):
        self.lock = threading.RLock()
        self.contended = threading.Event()

    def __enter__(self):
        if not self.lock.acquire(blocking=False):
            self.contended.set()
            self.lock.acquire()
        return self

    def __exit__(self, *exc):
        self.lock.release()


def test_a_due_tick_does_not_overtake_a_manual_retry(cfg):
    new, dk, clock = _swap_fails(cfg)
    dk.not_ready.add(SPARE)
    new._ensure_gateway()                          # candidate never answers: backoff 60 s
    clock.t += GATEWAY_BACKOFF[0]                   # the tick is now due
    new._gw_lock = SpyLock()
    with new._gw_lock:
        tick = threading.Thread(target=new.gateway_tick)
        tick.start()
        assert new._gw_lock.contended.wait(5), "the tick never reached the lock"
        before = len(_creates(dk))
        new.retry_gateway()                        # fails again: a fresh, longer backoff
        assert len(_creates(dk)) == before + 1
        assert new.gateway_health()["retry_in"] == GATEWAY_BACKOFF[1]
        after_retry = len(_creates(dk))
    tick.join(5)
    assert not tick.is_alive()
    assert len(_creates(dk)) == after_retry, "the tick retried inside the new backoff"


def test_a_due_tick_still_retries(cfg):
    """Control: with no manual retry in between, the due tick does retry."""
    new, dk, clock = _swap_fails(cfg)
    dk.not_ready.add(SPARE)
    new._ensure_gateway()
    clock.t += GATEWAY_BACKOFF[0]
    before = len(_creates(dk))
    new.gateway_tick()
    assert len(_creates(dk)) == before + 1


# -- 5. app networks wait for gateway verification --------------------------------------

def _during_verification(d, dk, action):
    """Run ``action`` in another thread when verification first checks .254;
    report whether it had finished by the time verification went on."""
    seen = {}
    real = dk.ready

    def ready(ip, timeout):
        if ip == HOME and "thread" not in seen:
            seen["thread"] = threading.Thread(target=action)
            seen["thread"].start()
            time.sleep(0.3)
            seen["done_during"] = not seen["thread"].is_alive()
            dk.events.append(("verified",))
        return real(ip, timeout)
    d._ready = ready
    return seen


def test_an_app_network_is_not_removed_during_verification(cfg):
    d, dk, _ = _hub(cfg)
    seen = _during_verification(d, dk, lambda: d._remove_network("radiant"))
    assert d._ensure_gateway() is True
    seen["thread"].join(5)
    assert seen["done_during"] is False
    kinds = dk.kinds()
    assert kinds.index("verified") < kinds.index("net_remove")


def test_an_app_network_is_not_created_during_verification(cfg):
    d, dk, _ = _hub(cfg)
    made = []

    def ensure_network(spec, labels=None):
        dk.events.append(("net_create",))
        made.append(dk.add_app("timers", "c" * 64, "10.213.11.253"))
        return made[-1]
    d._ensure_network = ensure_network
    d._ensure_image = d._ensure_volume = lambda *a, **k: None
    d._remove_app_containers = lambda app_id: None
    d.dns_isolated = lambda image: True
    d.firewall_ok = True
    plan = mock.MagicMock(app_id="timers", image="img@sha256:" + "d" * 64, network="outbound", slot=11,
                          version="1.0.0", companions=[])
    real_create = d._create

    def create(spec, start=False, stamp=None):
        if spec.get("name") in (T.GATEWAY_NAME, T.GATEWAY_NEXT_NAME):
            return real_create(spec, start, stamp)
        dk.events.append(("app_create",))
    d._create = create

    def start():
        with mock.patch.object(T, "network_spec", return_value={"name": "bdh-app-timers"}), \
                mock.patch.object(T, "app_container", return_value={"name": "bdh-app-timers"}):
            d.start(plan)
    seen = _during_verification(d, dk, start)
    assert d._ensure_gateway() is True
    seen["thread"].join(5)
    assert seen["done_during"] is False
    kinds = dk.kinds()
    assert kinds.index("verified") < kinds.index("net_create") < kinds.index("app_create")


# -- 6/7. MAC lookups never block an app; a MAC change keeps the build ------------------

def test_a_failed_mac_lookup_does_not_stop_the_app_starting(cfg):
    d, dk, _ = _hub(cfg)
    d._ensure_gateway()
    net = dk.add_app("timers", "c" * 64, "10.213.11.253")
    d._ensure_network = lambda spec, labels=None: net
    d._ensure_image = d._ensure_volume = lambda *a, **k: None
    d._remove_app_containers = lambda app_id: None
    d.dns_isolated = lambda image: True
    d.firewall_ok = True
    d._attached_macs = mock.Mock(side_effect=APIError("inspect failed"))
    started = []
    real_create = d._create
    d._create = lambda spec, start=False, stamp=None: (started.append(spec.get("name"))
                                                       if spec.get("name") == "bdh-app-timers"
                                                       else real_create(spec, start, stamp))
    plan = mock.MagicMock(app_id="timers", image="img@sha256:" + "d" * 64, network="outbound", slot=11,
                          version="1.0.0", companions=[])
    with mock.patch.object(T, "network_spec", return_value={"name": "bdh-app-timers"}), \
            mock.patch.object(T, "app_container", return_value={"name": "bdh-app-timers"}):
        d.start(plan)
    assert started == ["bdh-app-timers"]
    assert d._attached_macs.called


def test_a_mac_change_keeps_the_build_identity(cfg):
    d, dk, _ = _hub(cfg)
    d._ensure_gateway()
    d.api.inspect_container.side_effect = NotFound("no app container")
    app_id, nid, ip = APPS[0]
    img = "ghcr.io/blackdiamondhub/bdh-app-weather@sha256:" + "c" * 64
    d._slot_cache[ip] = d._slot_entry(app_id, nid, "1.2.0", img)     # as start() records it
    d.push_slots()
    first = dk.pushed_slots()[ip]
    assert (first["version"], first["digest"]) == ("1.2.0", "sha256:" + "c" * 64)
    gw = dk.containers[T.GATEWAY_NAME]["Id"]
    dk.nets["bdh-app-weather"].attrs["Containers"][gw]["MacAddress"] = "02:00:00:00:00:01"
    d.push_slots()
    after = dk.pushed_slots()[ip]
    assert after["mac"] == "02:00:00:00:00:01"
    assert (after["app"], after["install"], after["version"], after["digest"]) == \
        (app_id, nid[:16], "1.2.0", "sha256:" + "c" * 64)


def test_a_recreated_network_does_not_inherit_the_build(cfg):
    """Negative control: a new network ID is a new install; the cached build isn't reused."""
    d, dk, _ = _hub(cfg)
    d._ensure_gateway()
    d.api.inspect_container.side_effect = NotFound("no app container")
    app_id, nid, ip = APPS[0]
    d._slot_cache[ip] = d._slot_entry(app_id, nid, "1.2.0", "img@sha256:" + "c" * 64)
    dk.nets.pop("bdh-app-weather")
    dk.add_app(app_id, "f" * 64, ip)
    d._connect_gateway_everywhere()
    d.push_slots()
    entry = dk.pushed_slots()[ip]
    assert entry["install"] == "f" * 16 and entry["digest"] == "" and entry["version"] == ""
