"""DockerDriver's gateway lifecycle (its own image; verify-first swap).

The Docker side is an in-memory model of the two gateway containers, so the
tests can check the order of every step. The real swap (rename, the move to
.254, live sessions) is covered by tests/test_integration_docker.py.
"""
import dataclasses
import itertools
import json
from pathlib import Path
from unittest import mock

import pytest
from docker.errors import NotFound

from bdh_supervisor import templates as T
from bdh_supervisor.docker_driver import GATEWAY_BACKOFF, DockerDriver
from bdh_supervisor.driver import DriverError

GW_REF = "ghcr.io/blackdiamondhub/bdh-gateway@sha256:" + "a" * 64
GW_NEXT = "ghcr.io/blackdiamondhub/bdh-gateway@sha256:" + "b" * 64
_IDS = itertools.count(1)
IDS = {GW_REF: "sha256:" + "1" * 64, GW_NEXT: "sha256:" + "2" * 64,
       "ghcr.io/blackdiamondhub/bdh-supervisor:latest": "sha256:" + "9" * 64}


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


class Docker:
    """The gateway containers and the calls the lifecycle makes."""

    def __init__(self, d):
        self.d = d
        self.containers = {}
        self.events = []
        self.not_ready = set()      # addresses whose /ready fails
        self.unpullable = set()
        self.attach_fails = 0       # _connect_gateway_everywhere calls that leave it unattached
        d._ensure_image = self.ensure_image
        d._image_id = lambda ref: IDS.get(ref, ref if ref.startswith("sha256:") else "")
        d._gateway_attrs = lambda name=T.GATEWAY_NAME: self.containers.get(name)
        d._create = self.create
        d._remove_container = self.remove
        d.api.rename.side_effect = self.rename
        d._connect_gateway_everywhere = self.connect
        d._missing_attachments = self.missing
        d._ready = self.ready
        d._gateway_rev = lambda image_id: "rev-" + image_id[7:11]
        self.control = []           # (method, path, body) sent to the control port
        self.control_status = 200
        d._control = self.control_call

    def control_call(self, method, path, body=None):
        self.control.append((method, path, body))
        return self.control_status, {}

    def ensure_image(self, ref):
        self.events.append(("pull", ref))
        if ref in self.unpullable:
            raise DriverError(f"cannot pull {ref}")

    def create(self, spec, start=False, stamp=None):
        self.remove(spec["name"])
        n = next(_IDS)
        image = spec["image"]
        self.containers[spec["name"]] = {
            "Id": f"c{n}", "Name": spec["name"], "Image": IDS.get(image, image),
            "Config": {"Image": image, "Env": dict(spec.get("environment") or {}),
                       "Labels": {**(spec.get("labels") or {}), T.SPEC_LABEL: stamp or T.spec_hash(spec)}},
            "State": {"Running": start}, "ip": spec["ipv4_address"], "attached": False,
        }
        self.events.append(("create", spec["name"], spec["ipv4_address"], image))
        return f"c{n}"

    def remove(self, name):
        if self.containers.pop(name, None):
            self.events.append(("remove", name))

    def rename(self, old, new):
        key = next(k for k, c in self.containers.items() if old in (k, c["Id"]))
        c = self.containers.pop(key)
        c["Name"] = new
        self.containers[new] = c
        self.events.append(("rename", key, new))

    def connect(self):
        c = self.containers.get(T.GATEWAY_NAME)
        self.events.append(("connect",))
        if c is None:
            raise NotFound("no gateway")
        if self.attach_fails:
            self.attach_fails -= 1
            return
        c["ip"] = T.host_ip(self.d.cfg, 255, T.GATEWAY_HOST)
        c["attached"] = True

    def missing(self):
        c = self.containers.get(T.GATEWAY_NAME)
        return [] if c and c["attached"] else ["bdh-egress"]

    def ready(self, ip, timeout):
        self.events.append(("ready", ip))
        if ip in self.not_ready:
            return False
        return any(c["ip"] == ip and c["State"]["Running"] for c in self.containers.values())

    def gateway(self):
        return self.containers[T.GATEWAY_NAME]

    def kinds(self):
        return [e[0] for e in self.events]


SPARE = "10.213.255.250"
HOME = "10.213.255.254"


def _driver(cfg, ref=GW_REF, **changes):
    cfg = dataclasses.replace(cfg, gateway_image=ref, **changes)
    Path(cfg.state_dir).mkdir(parents=True, exist_ok=True)
    clock = Clock()
    d = DockerDriver(cfg, client=mock.MagicMock(), clock=clock, sleep=lambda s: None)
    return d, Docker(d), clock


def _running(cfg, ref=GW_REF, **changes):
    """A driver with an up-to-date gateway already running."""
    d, dk, clock = _driver(cfg, ref, **changes)
    d._ensure_gateway()
    dk.events.clear()
    return d, dk, clock


def test_cold_start_creates_the_gateway_at_254(cfg):
    d, dk, _ = _driver(cfg)
    d._ensure_gateway()
    assert dk.events == [("pull", GW_REF), ("create", T.GATEWAY_NAME, HOME, GW_REF), ("connect",),
                         ("ready", HOME)]
    assert d.gateway_health()["state"] == "ok"
    assert d.gateway_health()["image_id"] == IDS[GW_REF]
    assert d.gateway_health()["rev"] == "rev-1111"


def test_a_supervisor_only_release_keeps_the_gateway(cfg):
    """New supervisor image, same gateway ref: no create, no remove."""
    d, dk, _ = _running(cfg)
    before = dk.gateway()["Id"]
    released, dk2, _ = _driver(cfg, supervisor_image="ghcr.io/blackdiamondhub/bdh-supervisor:sha-new")
    dk2.containers = dk.containers
    released._ensure_gateway()
    assert "create" not in dk2.kinds() and "remove" not in dk2.kinds() and "rename" not in dk2.kinds()
    assert dk2.gateway()["Id"] == before
    assert released.gateway_health()["state"] == "ok"


def test_without_a_gateway_ref_the_gateway_runs_the_supervisor_image(cfg):
    d, dk, _ = _driver(cfg, ref="")
    assert d.cfg.gateway_ref == d.cfg.supervisor_image
    d._ensure_gateway()
    assert ("create", T.GATEWAY_NAME, HOME, d.cfg.supervisor_image) in dk.events


def test_a_new_gateway_image_is_verified_at_the_spare_address_then_swapped(cfg):
    d, dk, _ = _running(cfg)
    old = dk.gateway()["Id"]
    new, dk2, _ = _driver(cfg, ref=GW_NEXT)
    dk2.containers = dk.containers
    new._ensure_gateway()
    assert dk2.events == [
        ("pull", GW_NEXT),
        ("create", T.GATEWAY_NEXT_NAME, SPARE, GW_NEXT),
        ("ready", SPARE),                       # verified before the old one goes
        ("remove", T.GATEWAY_NAME),
        ("rename", T.GATEWAY_NEXT_NAME, T.GATEWAY_NAME),
        ("connect",),                           # moved to .254 + every app network
        ("ready", HOME),
    ]
    gw = dk2.gateway()
    assert gw["Id"] != old and gw["Image"] == IDS[GW_NEXT] and gw["ip"] == HOME
    # The candidate carried the final spec's stamp, so the next pass is a no-op.
    dk2.events.clear()
    new._ensure_gateway()
    assert dk2.kinds() == ["pull", "connect", "ready"]
    prev = json.loads((Path(cfg.state_dir) / "gateway.prev").read_text())
    assert prev == {"image_id": IDS[GW_REF], "ref": GW_REF}


def test_a_changed_spec_with_the_same_image_also_swaps(cfg):
    d, dk, _ = _running(cfg)
    changed, dk2, _ = _driver(cfg, egress_ports=(443,))
    dk2.containers = dk.containers
    changed._ensure_gateway()
    assert ("create", T.GATEWAY_NEXT_NAME, SPARE, GW_REF) in dk2.events


def test_a_candidate_that_never_answers_leaves_the_old_gateway(cfg):
    d, dk, clock = _running(cfg)
    old = dk.gateway()["Id"]
    new, dk2, clock = _driver(cfg, ref=GW_NEXT)
    dk2.containers = dk.containers
    dk2.not_ready.add(SPARE)
    new._ensure_gateway()
    assert dk2.gateway()["Id"] == old
    assert T.GATEWAY_NEXT_NAME not in dk2.containers
    assert ("remove", T.GATEWAY_NAME) not in dk2.events
    health = new.gateway_health()
    assert health["state"] == "degraded" and health["retry_in"] == GATEWAY_BACKOFF[0]
    # Not retried before the backoff, retried after it.
    dk2.events.clear()
    clock.t += GATEWAY_BACKOFF[0] - 1
    new.gateway_tick()
    assert dk2.events == []
    dk2.not_ready.clear()
    clock.t += 1
    assert new.gateway_tick()["state"] == "ok"
    assert dk2.gateway()["Image"] == IDS[GW_NEXT]


def test_a_failed_pull_keeps_the_running_gateway_and_backs_off(cfg):
    d, dk, clock = _running(cfg)
    old = dk.gateway()["Id"]
    new, dk2, clock = _driver(cfg, ref=GW_NEXT)
    dk2.containers = dk.containers
    dk2.unpullable.add(GW_NEXT)
    delays = []
    for _ in range(len(GATEWAY_BACKOFF) + 1):
        new._ensure_gateway()
        delays.append(new.gateway_health()["retry_in"])
        assert new.gateway_health()["state"] == "stale"
        assert dk2.gateway()["Id"] == old
        assert "create" not in dk2.kinds() and "remove" not in dk2.kinds()
    assert delays == [*GATEWAY_BACKOFF, GATEWAY_BACKOFF[-1]]
    dk2.unpullable.clear()
    clock.t += GATEWAY_BACKOFF[-1]
    assert new.gateway_tick()["state"] == "ok"


def test_a_failed_pull_with_no_gateway_is_an_error(cfg):
    d, dk, _ = _driver(cfg)
    dk.unpullable.add(GW_REF)
    with pytest.raises(DriverError):
        d._ensure_gateway()
    assert d.gateway_health()["state"] == "down"


def test_attach_failures_retry_then_recreate(cfg):
    d, dk, _ = _running(cfg)
    new, dk2, _ = _driver(cfg, ref=GW_NEXT)
    dk2.containers = dk.containers
    dk2.attach_fails = 3      # the swap's connect and two of the three reattaches
    new._ensure_gateway()
    assert [e for e in dk2.events if e[0] == "create"] == [("create", T.GATEWAY_NEXT_NAME, SPARE, GW_NEXT)]
    assert new.gateway_health()["state"] == "ok"
    # All three reattaches fail too: recreate from the same image.
    d, dk, _ = _running(cfg)
    new, dk2, _ = _driver(cfg, ref=GW_NEXT)
    dk2.containers = dk.containers
    dk2.attach_fails = 4
    new._ensure_gateway()
    creates = [e for e in dk2.events if e[0] == "create"]
    assert creates == [("create", T.GATEWAY_NEXT_NAME, SPARE, GW_NEXT), ("create", T.GATEWAY_NAME, HOME, GW_NEXT)]
    assert new.gateway_health()["state"] == "ok"


def test_a_gateway_that_cannot_be_attached_falls_back_to_the_previous_image(cfg):
    d, dk, _ = _running(cfg)
    new, dk2, _ = _driver(cfg, ref=GW_NEXT)
    dk2.containers = dk.containers
    dk2.attach_fails = 5      # every attempt with the new image fails
    new._ensure_gateway()
    creates = [e for e in dk2.events if e[0] == "create"]
    assert creates[-1] == ("create", T.GATEWAY_NAME, HOME, IDS[GW_REF])
    assert dk2.gateway()["Image"] == IDS[GW_REF]
    assert new.gateway_health()["state"] == "degraded"


def test_an_interrupted_swap_with_the_old_gateway_still_running_starts_over(cfg):
    d, dk, _ = _running(cfg)
    new, dk2, _ = _driver(cfg, ref=GW_NEXT)
    dk2.containers = dk.containers
    # Killed right after starting the candidate.
    token = new.gateway_token()
    dk2.create(T.gateway_container(new.cfg, GW_NEXT, candidate=True, token=token), start=True,
               stamp=T.spec_hash(T.gateway_container(new.cfg, GW_NEXT, token=token)))
    dk2.events.clear()
    new._ensure_gateway()
    assert [e[0] for e in dk2.events].count("create") == 1
    assert dk2.gateway()["Image"] == IDS[GW_NEXT] and T.GATEWAY_NEXT_NAME not in dk2.containers


def test_an_interrupted_swap_after_the_old_gateway_went_adopts_the_candidate(cfg):
    new, dk, _ = _driver(cfg, ref=GW_NEXT)
    token = new.gateway_token()
    cid = dk.create(T.gateway_container(new.cfg, GW_NEXT, candidate=True, token=token), start=True,
                    stamp=T.spec_hash(T.gateway_container(new.cfg, GW_NEXT, token=token)))
    dk.events.clear()
    new._ensure_gateway()
    assert "create" not in dk.kinds()
    assert dk.gateway()["Id"] == cid and dk.gateway()["ip"] == HOME
    assert new.gateway_health()["state"] == "ok"


def test_a_leftover_candidate_for_another_image_is_not_adopted(cfg):
    new, dk, _ = _driver(cfg, ref=GW_NEXT)
    dk.create(T.gateway_container(new.cfg, GW_REF, candidate=True), start=True)
    new._ensure_gateway()
    assert dk.gateway()["Image"] == IDS[GW_NEXT]
    assert T.GATEWAY_NEXT_NAME not in dk.containers


def test_prepare_reports_gateway_health(cfg):
    d, dk, _ = _driver(cfg)
    d._ensure_network = lambda *a, **k: None
    d.apply_firewall = lambda: True
    d.refresh_companions = lambda: None
    info = d.prepare()
    assert info["firewall"] is True and info["gateway"]["state"] == "ok"


def test_gateway_tick_does_nothing_when_nothing_is_due(cfg):
    d, dk, _ = _running(cfg)
    assert d.gateway_tick()["state"] == "ok"
    assert dk.events == []


# -- the gateway's credential (M4) ----------------------------------------------

def _state(cfg, name):
    return Path(cfg.state_dir) / name


def test_the_gateway_gets_a_stored_token_and_only_its_verifier_is_shown(cfg):
    d, dk, _ = _running(cfg)
    token = _state(d.cfg, "gateway.token").read_text()
    assert token.startswith("bdhgw1_") and len(token) == 50
    assert _state(d.cfg, "gateway.token").stat().st_mode & 0o777 == 0o600
    gw = dk.gateway()
    assert gw["Config"]["Env"][T.GATEWAY_TOKEN_ENV] == token
    assert gw["Config"]["Labels"][T.TOKEN_VERIFIER_LABEL] == T.token_verifier(token)
    info = d.gateway_info()
    assert token not in json.dumps(info)
    assert info["verifier"] == T.token_verifier(token) and info["epoch"] == 0
    assert info["address"] == HOME and info["running_verifier_matches"] is True


def test_the_token_survives_a_supervisor_restart_without_a_gateway_swap(cfg):
    d, dk, _ = _running(cfg)
    again, dk2, _ = _driver(cfg)
    dk2.containers = dk.containers
    again._ensure_gateway()
    assert "create" not in dk2.kinds()


def test_the_token_is_not_part_of_the_spec_stamp(cfg):
    a = T.gateway_container(cfg, GW_REF, token="bdhgw1_" + "a" * 43)
    b = T.gateway_container(cfg, GW_REF, token="bdhgw1_" + "a" * 43)
    b["environment"][T.GATEWAY_TOKEN_ENV] = "bdhgw1_" + "b" * 43
    assert T.spec_hash(a) == T.spec_hash(b)


def test_rotation_swaps_the_gateway_then_commits_the_token(cfg):
    d, dk, _ = _running(cfg)
    old = _state(d.cfg, "gateway.token").read_text()
    assert d.rotate_gateway_token() == {"epoch": 1}
    new = _state(d.cfg, "gateway.token").read_text()
    assert new != old and not _state(d.cfg, "gateway.token.next").exists()
    assert dk.gateway()["Config"]["Labels"][T.TOKEN_VERIFIER_LABEL] == T.token_verifier(new)
    assert dk.kinds().count("create") == 1  # one candidate, renamed and moved
    assert d.gateway_info()["epoch"] == 1


def test_a_failed_rotation_keeps_the_old_token(cfg):
    d, dk, _ = _running(cfg)
    old = _state(d.cfg, "gateway.token").read_text()
    dk.not_ready.add(SPARE)
    with pytest.raises(DriverError):
        d.rotate_gateway_token()
    assert _state(d.cfg, "gateway.token").read_text() == old
    assert not _state(d.cfg, "gateway.token.next").exists()
    assert dk.gateway()["Config"]["Labels"][T.TOKEN_VERIFIER_LABEL] == T.token_verifier(old)
    assert d.gateway_info()["epoch"] == 0


def test_an_interrupted_rotation_is_finished_when_the_gateway_runs_the_new_token(cfg):
    d, dk, _ = _running(cfg)
    nxt = "bdhgw1_" + "n" * 43
    _state(d.cfg, "gateway.token.next").write_text(nxt)
    # Killed after the swap, before the rename.
    dk.gateway()["Config"]["Labels"][T.TOKEN_VERIFIER_LABEL] = T.token_verifier(nxt)
    again, dk2, _ = _driver(cfg)
    dk2.containers = dk.containers
    again._recover_token()
    assert _state(d.cfg, "gateway.token").read_text() == nxt
    assert not _state(d.cfg, "gateway.token.next").exists()
    assert again.gateway_info()["epoch"] == 1


def test_an_interrupted_rotation_is_abandoned_when_the_gateway_runs_the_old_token(cfg):
    d, dk, _ = _running(cfg)
    old = _state(d.cfg, "gateway.token").read_text()
    _state(d.cfg, "gateway.token.next").write_text("bdhgw1_" + "n" * 43)
    again, dk2, _ = _driver(cfg)
    dk2.containers = dk.containers
    again._ensure_gateway()
    assert _state(d.cfg, "gateway.token").read_text() == old
    assert not _state(d.cfg, "gateway.token.next").exists()
    assert "create" not in dk2.kinds()


def test_a_corrupt_token_file_is_replaced(cfg):
    d, dk, _ = _driver(cfg)
    _state(d.cfg, "gateway.token").write_text("not a token")
    token = d.gateway_token()
    assert token.startswith("bdhgw1_") and _state(d.cfg, "gateway.token").read_text() == token


# -- the slot map -------------------------------------------------------------------

class Net:
    def __init__(self, nid, app_id, ip):
        self.id = nid
        self.attrs = {"Labels": {"bdh.gateway_ip": ip, "bdh.app": app_id}}


def _with_nets(d, nets, apps=None):
    d.client.networks.list.return_value = nets
    apps = apps or {}

    def inspect(name):
        app_id = name.removeprefix("bdh-app-")
        if app_id not in apps:
            raise NotFound("no container")
        version, image = apps[app_id]
        return {"Config": {"Image": image, "Labels": {"bdh.version": version}}}
    d.api.inspect_container.side_effect = inspect


def test_push_slots_sends_the_whole_map_with_a_rising_generation(cfg):
    d, dk, _ = _running(cfg)
    img = "ghcr.io/blackdiamondhub/bdh-app-weather@sha256:" + "c" * 64
    _with_nets(d, [Net("d" * 64, "weather", "10.213.3.254")], {"weather": ("1.2.0", img)})
    dk.control.clear()
    assert d.push_slots() is True
    assert d.push_slots() is True
    (m1, p1, b1), (m2, p2, b2) = dk.control
    assert (m1, p1) == ("PUT", "/slots") and b2["gen"] > b1["gen"]
    assert b1["slots"] == {"10.213.3.254": {"app": "weather", "install": "d" * 16, "version": "1.2.0",
                                            "digest": "sha256:" + "c" * 64}}


def test_a_recreated_network_gets_a_new_install_id(cfg):
    d, dk, _ = _running(cfg)
    _with_nets(d, [Net("a" * 64, "weather", "10.213.3.254")])
    d.push_slots()
    _with_nets(d, [Net("b" * 64, "weather", "10.213.3.254")])
    d.push_slots()
    first, second = (c[2]["slots"]["10.213.3.254"]["install"] for c in dk.control[-2:])
    assert first != second


def test_push_slots_adopts_the_gateways_generation_on_409(cfg):
    d, dk, _ = _running(cfg)
    _with_nets(d, [])
    calls = []

    def control(method, path, body=None):
        calls.append(body["gen"])
        return (409, {"gen": 500}) if len(calls) == 1 else (200, {})
    d._control = control
    assert d.push_slots() is True
    assert calls[1] == 501


def test_a_failed_push_never_raises_and_is_retried_by_the_tick(cfg):
    d, dk, clock = _running(cfg)
    _with_nets(d, [])
    dk.control_status = None
    assert d.push_slots() is False
    dk.control.clear()
    clock.t += 299
    d.gateway_tick()
    assert dk.control == []
    clock.t += 1
    d.gateway_tick()
    assert [c[:2] for c in dk.control] == [("PUT", "/slots")]
