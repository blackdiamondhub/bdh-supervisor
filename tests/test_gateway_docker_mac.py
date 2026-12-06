"""The gateway on a Docker that doesn't honour a requested MAC (27.x at Sun Peaks).

The supervisor asks for gateway_mac() on every app network, but Docker 27.5
assigns its own MAC (02:42 + the IPv4 address) on a network connect. The
attach check must look at addresses only, the slot map must carry the MAC
the interface really has, and a swap that falls back must never be retried
on a timer. The model here runs the driver's real attach, check and slot-map
code against fake networks; tests/test_gateway_lifecycle.py covers the swap
order with those stubbed.
"""
from docker.errors import APIError, NotFound

from bdh_supervisor import templates as T
from bdh_supervisor.docker_driver import GATEWAY_BACKOFF, GATEWAY_HOLD_CHECK, DockerDriver, gateway_mac

from .test_gateway_lifecycle import GW_NEXT, GW_REF, HOME, IDS, SPARE, Docker, _driver


def docker27_mac(ip):
    """What Docker 27 gives an endpoint, whatever was asked for."""
    return "02:42:" + ":".join(f"{int(b):02x}" for b in ip.split("."))


class FakeNet:
    def __init__(self, dk, name, nid, labels=None):
        self.dk, self.name, self.id = dk, name, nid
        self.attrs = {"Labels": dict(labels or {}), "Containers": {}}

    def reload(self):
        pass

    def connect(self, container, ipv4_address=None, mac_address=None, **_):
        c = self.dk.containers.get(container)
        if c is None:
            raise NotFound(f"no container {container}")
        self.dk.net_calls.append(("connect", self.name))
        if self.name in self.dk.refuse_nets:
            raise APIError("cannot attach")
        if any(i["IPv4Address"].split("/")[0] == ipv4_address for i in self.attrs["Containers"].values()):
            raise APIError("Address already in use")
        mac = mac_address if (self.dk.honour_mac and mac_address) else docker27_mac(ipv4_address)
        # Fresh dicts, as a real reload returns: callers may be iterating the old ones.
        self.attrs = {**self.attrs, "Containers": {**self.attrs["Containers"], c["Id"]: {
            "Name": container, "IPv4Address": f"{ipv4_address}/16", "MacAddress": mac}}}
        if self.name == T.EGRESS_NETWORK:
            c["ip"] = ipv4_address

    def disconnect(self, cid, force=False):
        self.dk.net_calls.append(("disconnect", self.name))
        self.attrs = {**self.attrs, "Containers": {
            k: v for k, v in self.attrs["Containers"].items() if k != cid}}

    def remove(self):
        self.dk.events.append(("net_remove", self.name))
        self.dk.nets.pop(self.name, None)


class MacDocker(Docker):
    """Docker's networks too: the driver's own attach/check code runs."""

    def __init__(self, d, honour_mac=False):
        super().__init__(d)
        self.honour_mac = honour_mac
        self.net_calls = []
        self.refuse_nets = set()
        self.nets = {T.EGRESS_NETWORK: FakeNet(self, T.EGRESS_NETWORK, "e" * 64)}
        # The real methods, not the base model's stubs.
        d._connect_gateway_everywhere = DockerDriver._connect_gateway_everywhere.__get__(d)
        d._missing_attachments = DockerDriver._missing_attachments.__get__(d)
        d._gateway_attrs = self.attrs
        d.client.networks.get.side_effect = self.get_net
        d.client.networks.list.side_effect = lambda filters=None: [n for n in self.nets.values()
                                                                    if n.name != T.EGRESS_NETWORK]

    def add_app(self, app_id, nid, ip):
        name = f"bdh-app-{app_id}"
        self.nets[name] = FakeNet(self, name, nid, {"bdh.gateway_ip": ip, "bdh.app": app_id})
        return self.nets[name]

    def get_net(self, name):
        if name not in self.nets:
            raise NotFound(name)
        return self.nets[name]

    def attrs(self, name=T.GATEWAY_NAME):
        c = self.containers.get(name)
        if c is None:
            return None
        nets = {}
        for net in self.nets.values():
            info = net.attrs["Containers"].get(c["Id"])
            if info:
                nets[net.name] = {"IPAddress": info["IPv4Address"].split("/")[0],
                                  "MacAddress": info["MacAddress"], "NetworkID": net.id}
        return {**c, "NetworkSettings": {"Networks": nets}}

    def create(self, spec, start=False, stamp=None):
        cid = super().create(spec, start, stamp)
        # Created on bdh-egress at its address (Docker attaches the first network at create).
        egress = self.nets[T.EGRESS_NETWORK]
        for other, info in list(egress.attrs["Containers"].items()):
            if info["IPv4Address"].split("/")[0] == spec["ipv4_address"]:
                egress.attrs["Containers"].pop(other)
        egress.attrs["Containers"][cid] = {"Name": spec["name"], "IPv4Address": spec["ipv4_address"] + "/16",
                                           "MacAddress": docker27_mac(spec["ipv4_address"])}
        return cid

    def remove(self, name):
        c = self.containers.get(name)
        if c:
            for net in self.nets.values():
                net.attrs["Containers"].pop(c["Id"], None)
        super().remove(name)

    def ready(self, ip, timeout):
        self.events.append(("ready", ip))
        if ip in self.not_ready:
            return False
        egress = self.nets[T.EGRESS_NETWORK].attrs["Containers"]
        return any(i["IPv4Address"].split("/")[0] == ip and any(
            c["Id"] == cid and c["State"]["Running"] for c in self.containers.values())
            for cid, i in egress.items())

    def gateway_mac_on(self, name):
        gw = self.containers[T.GATEWAY_NAME]
        return self.nets[name].attrs["Containers"][gw["Id"]]["MacAddress"]

    def pushed_slots(self):
        puts = [body for method, path, body in self.control if (method, path) == ("PUT", "/slots")]
        return puts[-1]["slots"] if puts else None


APPS = (("weather", "a" * 64, "10.213.3.254"), ("radiant", "b" * 64, "10.213.4.253"))


def _hub(cfg, honour_mac=False, ref=GW_REF):
    d, _, clock = _driver(cfg, ref=ref)
    dk = MacDocker(d, honour_mac)
    for app_id, nid, ip in APPS:
        dk.add_app(app_id, nid, ip)
    return d, dk, clock


def _next(cfg, dk, clock):
    """A supervisor release that brings GW_NEXT, on the same Docker."""
    new, _, _ = _driver(cfg, ref=GW_NEXT)
    new.clock = clock
    dk2 = MacDocker(new, dk.honour_mac)
    dk2.containers, dk2.nets = dk.containers, dk.nets
    for net in dk2.nets.values():
        net.dk = dk2
    return new, dk2


def test_docker_that_picks_its_own_mac_still_brings_the_gateway_up(cfg):
    d, dk, _ = _hub(cfg, honour_mac=False)
    assert d._ensure_gateway() is True
    assert d.gateway_health()["state"] == "ok"
    assert dk.kinds().count("create") == 1               # no recreate, no fallback
    assert d._missing_attachments() == []
    slots = dk.pushed_slots()
    for app_id, nid, ip in APPS:
        real = dk.gateway_mac_on(f"bdh-app-{app_id}")
        assert real == docker27_mac(ip) != gateway_mac(nid)
        # The slot map names the interface's real MAC, so the gateway's interface check binds it.
        assert slots[ip]["mac"] == real and slots[ip]["install"] == nid[:16]


def test_docker_that_honours_the_mac_gets_the_requested_one(cfg):
    """Control: where Docker honours the request the map carries gateway_mac()."""
    d, dk, _ = _hub(cfg, honour_mac=True)
    assert d._ensure_gateway() is True
    slots = dk.pushed_slots()
    for app_id, nid, ip in APPS:
        assert dk.gateway_mac_on(f"bdh-app-{app_id}") == gateway_mac(nid) == slots[ip]["mac"]


def test_a_wrong_address_is_still_missing(cfg):
    """Negative control: only the MAC was relaxed; an interface on the wrong
    address is still not attached."""
    d, dk, _ = _hub(cfg)
    assert d._ensure_gateway() is True
    net = dk.nets["bdh-app-weather"]
    gw = dk.containers[T.GATEWAY_NAME]["Id"]
    net.attrs["Containers"][gw]["IPv4Address"] = "10.213.3.99/16"
    assert d._missing_attachments() == ["bdh-app-weather"]
    d._connect_gateway_everywhere()                    # repaired: reconnected at its address
    assert d._missing_attachments() == []


def test_a_mac_docker_chose_is_not_reconnected(cfg):
    """No disconnect/connect churn when only the MAC differs from the request."""
    d, dk, _ = _hub(cfg)
    d._ensure_gateway()
    dk.net_calls.clear()
    for _ in range(3):
        d._connect_gateway_everywhere()
        d._missing_attachments()
    assert dk.net_calls == []


def test_the_mac_mismatch_is_logged_once_at_info(cfg, caplog):
    d, dk, _ = _hub(cfg)
    caplog.set_level("INFO", logger="bdh.supervisor.docker")
    d._ensure_gateway()
    for _ in range(3):
        d._missing_attachments()
    lines = [r for r in caplog.records if "not the requested" in r.getMessage()]
    assert len(lines) == len(APPS) and all(r.levelname == "INFO" for r in lines)


def test_a_new_image_swaps_on_docker_that_picks_its_own_mac(cfg):
    """What failed at Sun Peaks: the swap verified nowhere, recreated, then fell back."""
    d, dk, _ = _hub(cfg)
    d._ensure_gateway()
    new, dk2 = _next(cfg, dk, d.clock)
    dk2.events.clear()
    assert new._ensure_gateway() is True
    assert new.gateway_health()["state"] == "ok"
    assert dk2.containers[T.GATEWAY_NAME]["Image"] == IDS[GW_NEXT]
    assert dk2.kinds().count("create") == 1 and "falling" not in str(dk2.events)
    slots = dk2.pushed_slots()
    assert {ip: s["mac"] for ip, s in slots.items()} == {ip: docker27_mac(ip) for _, _, ip in APPS}


def test_the_slot_cache_follows_a_changed_interface_mac(cfg):
    d, dk, _ = _hub(cfg)
    d._ensure_gateway()
    img = "ghcr.io/blackdiamondhub/bdh-app-weather@sha256:" + "c" * 64
    d._slot_cache["10.213.3.254"] = d._slot_entry("weather", "a" * 64, "1.2.0", img)
    gw = dk.containers[T.GATEWAY_NAME]["Id"]
    dk.nets["bdh-app-weather"].attrs["Containers"][gw]["MacAddress"] = "02:00:00:00:00:01"
    d.push_slots()
    entry = dk.pushed_slots()["10.213.3.254"]
    assert entry["mac"] == "02:00:00:00:00:01"
    assert (entry["version"], entry["digest"]) == ("1.2.0", "sha256:" + "c" * 64)


# -- a fallback is held, not retried on a timer ----------------------------------

def _held(cfg):
    """A running GW_REF gateway; the GW_NEXT swap can't attach weather and falls back."""
    d, dk, clock = _hub(cfg)
    assert d._ensure_gateway() is True
    new, dk2 = _next(cfg, dk, clock)
    gw = dk2.containers[T.GATEWAY_NAME]["Id"]
    dk2.nets["bdh-app-weather"].attrs["Containers"].pop(gw)
    dk2.refuse_nets.add("bdh-app-weather")
    assert new._ensure_gateway() is False
    assert dk2.containers[T.GATEWAY_NAME]["Image"] == IDS[GW_REF]      # fell back
    return new, dk2, clock


def test_a_fallback_is_not_retried_on_a_timer(cfg):
    new, dk, clock = _held(cfg)
    health = new.gateway_health()
    assert health["state"] == "degraded" and health["retry"] == "on_change" and "retry_in" not in health
    dk.events.clear()
    for _ in range(30):                     # ten hours of ticks and hourly prepare() passes
        clock.t += 1200
        new.gateway_tick()
        new._ensure_gateway()
    assert "create" not in dk.kinds() and "stop" not in dk.kinds() and "remove" not in dk.kinds()
    assert dk.containers[T.GATEWAY_NAME]["Image"] == IDS[GW_REF]


def test_a_held_fallback_retries_when_the_app_networks_change(cfg):
    new, dk, clock = _held(cfg)
    dk.refuse_nets.clear()
    dk.events.clear()
    new.gateway_tick()
    assert "create" not in dk.kinds()       # nothing changed yet
    dk.add_app("timers", "c" * 64, "10.213.11.253")
    new.gateway_tick()                      # within GATEWAY_HOLD_CHECK: not looked at yet
    assert "create" not in dk.kinds()
    clock.t += GATEWAY_HOLD_CHECK
    assert new.gateway_tick()["state"] == "ok"
    assert dk.containers[T.GATEWAY_NAME]["Image"] == IDS[GW_NEXT]


def test_a_held_fallback_retries_on_the_manual_trigger(cfg):
    new, dk, _ = _held(cfg)
    dk.refuse_nets.clear()
    assert new.retry_gateway()["state"] == "ok"
    assert dk.containers[T.GATEWAY_NAME]["Image"] == IDS[GW_NEXT]


def test_a_held_fallback_retries_for_a_new_gateway_image(cfg):
    new, dk, clock = _held(cfg)
    dk.refuse_nets.clear()
    new._set_hold({**new._gw_held, "ref": "ghcr.io/blackdiamondhub/bdh-gateway@sha256:" + "0" * 64})
    clock.t += GATEWAY_HOLD_CHECK
    assert new.gateway_tick()["state"] == "ok"


def test_a_held_fallback_lists_the_networks_at_most_once_a_minute(cfg):
    new, dk, clock = _held(cfg)
    calls = []
    real = new._hold_nets
    new._hold_nets = lambda: calls.append(clock.t) or real()
    for _ in range(120):                    # ten minutes of 5 s ticks
        clock.t += 5
        new.gateway_tick()
    assert len(calls) == 10


def test_a_candidate_that_never_answers_still_backs_off_on_a_timer(cfg):
    """Control: that failure never touched the running gateway, so it keeps its timed retry."""
    d, dk, clock = _hub(cfg)
    d._ensure_gateway()
    new, dk2 = _next(cfg, dk, clock)
    dk2.not_ready.add(SPARE)
    new._ensure_gateway()
    assert new.gateway_health()["retry_in"] == GATEWAY_BACKOFF[0]
    dk2.not_ready.clear()
    clock.t += GATEWAY_BACKOFF[0]
    assert new.gateway_tick()["state"] == "ok"
    assert dk2.containers[T.GATEWAY_NAME]["Image"] == IDS[GW_NEXT]


def test_the_gateway_address_is_unchanged(cfg):
    d, dk, _ = _hub(cfg)
    d._ensure_gateway()
    assert dk.containers[T.GATEWAY_NAME]["ip"] == HOME
