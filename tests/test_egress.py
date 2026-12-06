"""What the gateway records for the connection report (egress.py, egress_names.py)."""
import asyncio
import json
import random
import ssl
import struct
import time
from pathlib import Path

import pytest

from bdh_supervisor import egress as E
from bdh_supervisor import egress_names as N

PKG = Path(E.__file__).parent


# -- canonical names -----------------------------------------------------------------

def test_the_shared_vectors_pass():
    vectors = json.loads((PKG / "egress_names_vectors.json").read_text(encoding="utf-8"))
    for raw, want in vectors["host"]:
        assert N.canonical_host(raw) == want, raw
    for raw, port, want in vectors["authority"]:
        got = N.split_authority(raw, port)
        assert (list(got) if got else None) == want, raw


def test_the_module_is_pinned():
    """The hub and the catalog vendor this file byte for byte; a change here
    must be copied there and SHA updated in all three."""
    assert N.digest() == N.SHA


# -- ClientHello ---------------------------------------------------------------------

def real_hello(server_hostname="example.com"):
    """A ClientHello from Python's own TLS stack."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = ctx.wrap_bio(incoming, outgoing, server_hostname=server_hostname)
    with pytest.raises(ssl.SSLWantReadError):
        tls.do_handshake()
    return outgoing.read()


def ext(etype, data):
    return struct.pack(">HH", etype, len(data)) + data


def sni_ext(name):
    raw = name if isinstance(name, bytes) else name.encode()
    entry = b"\x00" + struct.pack(">H", len(raw)) + raw
    return ext(0, struct.pack(">H", len(entry)) + entry)


def handshake(extensions=b"", with_ext_block=True, body_pad=0):
    body = b"\x03\x03" + b"\x11" * 32 + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00"
    if with_ext_block:
        body += struct.pack(">H", len(extensions)) + extensions
    body += b"\x00" * body_pad
    return b"\x01" + len(body).to_bytes(3, "big") + body


def records(hs, split=None):
    """TLS handshake records carrying ``hs``, optionally cut into records at ``split``."""
    parts = [hs] if split is None else [hs[:split], hs[split:]]
    return b"".join(b"\x16\x03\x01" + struct.pack(">H", len(p)) + p for p in parts)


def sniff(data, step=None):
    s = E.HelloSniffer()
    if step:
        for i in range(0, len(data), step):
            if s.feed(data[i:i + step]):
                break
    else:
        s.feed(data)
    return s


def test_reads_the_server_name_from_a_real_hello():
    s = sniff(real_hello("api.Example.com"))
    assert s.done and s.sni == "api.example.com" and not s.ech


def test_one_byte_at_a_time():
    s = sniff(real_hello("api.example.com"), step=1)
    assert s.sni == "api.example.com"


def test_a_hello_split_across_records():
    hs = handshake(sni_ext("split.example.org"))
    assert sniff(records(hs, split=7)).sni == "split.example.org"


def test_no_sni_is_none():
    assert sniff(real_hello(None)).sni == N.NONE
    assert sniff(records(handshake(with_ext_block=False))).sni == N.NONE
    assert sniff(records(handshake(ext(10, b"\x00\x02\x00\x1d")))).sni == N.NONE


def test_not_tls_is_none():
    assert sniff(b"SSH-2.0-OpenSSH_9\r\n").sni == N.NONE


def test_an_ip_literal_sni():
    assert sniff(records(handshake(sni_ext("1.2.3.4")))).sni == "1.2.3.4"


@pytest.mark.parametrize("name", [b"bad_name!.com", b"localhost", b"\xff\xfe.com", b"a..b"])
def test_a_bad_name_is_invalid(name):
    assert sniff(records(handshake(sni_ext(name)))).sni == N.INVALID


def test_ech_is_flagged():
    s = sniff(records(handshake(sni_ext("public.example.net") + ext(E.ECH_EXT, b"\x00" * 40))))
    assert s.sni == "public.example.net" and s.ech


def test_truncated_waits_then_gives_up():
    data = real_hello()
    s = sniff(data[:len(data) // 2])
    assert not s.done
    s.give_up()
    assert s.done and s.sni == N.UNKNOWN


def test_oversized_is_unknown_and_bounded():
    claims_too_much = b"\x16\x03\x01\x00\x04\x01" + (E.MAX_HELLO + 1).to_bytes(3, "big")
    assert sniff(claims_too_much).sni == N.UNKNOWN
    # Records that keep coming without completing the hello.
    s = E.HelloSniffer()
    hs_head = b"\x01" + E.MAX_HELLO.to_bytes(3, "big")
    s.feed(b"\x16\x03\x01" + struct.pack(">H", 16384) + hs_head + b"\x00" * (16384 - 4))
    s.feed(b"\x16\x03\x01" + struct.pack(">H", 100) + b"\x00" * 100)
    assert s.done and s.sni == N.UNKNOWN and len(s.buf) == 0


def test_not_a_client_hello_is_unknown():
    assert sniff(b"\x16\x03\x01\x00\x04\x02\x00\x00\x00").sni == N.UNKNOWN


def test_mutated_hellos_never_raise():
    rng = random.Random(1234)
    base = bytearray(real_hello("fuzz.example.com"))
    for _ in range(2000):
        data = bytearray(base)
        for _ in range(rng.randint(1, 8)):
            op = rng.random()
            i = rng.randrange(len(data))
            if op < 0.6:
                data[i] = rng.randrange(256)
            elif op < 0.8:
                del data[i:i + rng.randint(1, 20)]
            else:
                data[i:i] = bytes(rng.randrange(256) for _ in range(rng.randint(1, 20)))
        s = E.HelloSniffer()
        for i in range(0, len(data), rng.randint(1, 512)):
            s.feed(bytes(data[i:i + 512]))
            assert len(s.buf) <= E.MAX_HELLO + 5
        s.give_up()
        assert s.sni in N.SENTINELS or N.canonical_host(s.sni) == s.sni or N.canonical_ip(s.sni) == s.sni


@pytest.mark.parametrize(("kind", "host", "other", "flag"), [
    ("connect", "example.com", "example.com", False),
    ("connect", "example.com", "other.com", True),
    ("connect", "example.com", N.NONE, False),
    ("connect", "example.com", N.UNKNOWN, False),
    ("connect", "example.com", N.INVALID, True),
    ("connect", "1.2.3.4", "example.com", True),
    ("connect", N.INVALID, "example.com", False),
    ("http", "example.com", "www.example.com", True),
])
def test_mismatch(kind, host, other, flag):
    assert E.mismatch(kind, host, other) is flag


# -- slot map ------------------------------------------------------------------------

MAC1 = "02:aa:bb:cc:dd:01"
MAC2 = "02:aa:bb:cc:dd:02"


class FakeIfaces:
    def __init__(self):
        self.where = {}  # ip -> (name, index, mac)

    def of(self, ip):
        return self.where.get(ip)


ENTRY = {"app": "weather", "install": "0123456789abcdef", "version": "1.2.0", "digest": "sha256:" + "a" * 64,
         "mac": MAC1}


def test_slot_map_lookup_and_stale_generations():
    ifs = FakeIfaces()
    ifs.where["10.213.3.254"] = ("eth3", 7, MAC1)
    m = E.SlotMap(ifs)
    m.apply(6, {"10.213.3.254": ENTRY})
    assert m.lookup("10.213.3.254") == ("weather", "0123456789abcdef", "1.2.0", "sha256:" + "a" * 64)
    with pytest.raises(E.Conflict):
        m.apply(5, {})
    with pytest.raises(E.Conflict):
        m.apply(6, {})
    assert m.lookup("10.213.3.254")[0] == "weather"
    assert m.lookup("10.213.4.254") is None


def test_a_reused_slot_never_inherits_the_old_owner():
    """The push for the new network failed; the old entry is still in the map,
    but the IP now sits on a new interface, so the row is unmapped."""
    ifs = FakeIfaces()
    ifs.where["10.213.3.254"] = ("eth3", 7, MAC1)
    m = E.SlotMap(ifs)
    m.apply(1, {"10.213.3.254": ENTRY})
    ifs.where["10.213.3.254"] = ("eth9", 12, MAC1)
    assert m.lookup("10.213.3.254") is None
    del ifs.where["10.213.3.254"]
    assert m.lookup("10.213.3.254") is None


def test_an_entry_for_another_revisions_interface_is_void():
    """The app was rebuilt: its network (and the gateway's interface, with a
    new MAC) was recreated at the same IP. A late or failed push leaves the
    old revision's entry in the map; it must not bind to the new interface."""
    ifs = FakeIfaces()
    ifs.where["10.213.3.254"] = ("eth3", 7, MAC2)   # the new revision's interface
    m = E.SlotMap(ifs)
    m.apply(1, {"10.213.3.254": ENTRY})             # a delayed push for the old one (MAC1)
    assert m.lookup("10.213.3.254") is None
    m.apply(2, {"10.213.3.254": {**ENTRY, "digest": "sha256:" + "b" * 64, "mac": MAC2}})
    assert m.lookup("10.213.3.254")[3] == "sha256:" + "b" * 64


def test_an_entry_bound_before_a_rebuild_is_void_after_it():
    ifs = FakeIfaces()
    ifs.where["10.213.3.254"] = ("eth3", 7, MAC1)
    m = E.SlotMap(ifs)
    m.apply(1, {"10.213.3.254": ENTRY})
    assert m.lookup("10.213.3.254")[0] == "weather"
    ifs.where["10.213.3.254"] = ("eth3", 8, MAC2)   # recreated; the push for it failed
    assert m.lookup("10.213.3.254") is None


def test_an_entry_for_an_address_with_no_interface_is_void():
    m = E.SlotMap(FakeIfaces())
    m.apply(1, {"10.213.3.254": ENTRY})
    assert m.lookup("10.213.3.254") is None


@pytest.mark.parametrize("bad", [
    {"app": "Weather"}, {"app": "(unmapped)"}, {**ENTRY, "install": "xyz"}, {**ENTRY, "digest": "md5:1"},
    {**ENTRY, "version": "1 2"}, {**ENTRY, "extra": 1}, {**ENTRY, "mac": "aa:bb:cc:dd:ee:ff"},
    {**ENTRY, "mac": "02:AA:BB:CC:DD:EE"}, {**ENTRY, "mac": None}, "nope",
])
def test_bad_entries_are_refused_whole(bad):
    m = E.SlotMap(FakeIfaces())
    m.apply(1, {"10.213.3.254": ENTRY})
    entry = bad if isinstance(bad, str) else {**ENTRY, **bad}
    if isinstance(bad, dict) and "mac" in bad and bad["mac"] is None:
        entry.pop("mac")
    with pytest.raises(E.Invalid):
        m.apply(2, {"10.213.3.254": entry})
    assert m.gen == 1 and m.entries


def test_bad_generations_and_addresses():
    m = E.SlotMap(FakeIfaces())
    for gen in (0, -1, True, "3", None):
        with pytest.raises(E.Invalid):
            m.apply(gen, {})
    with pytest.raises(E.Invalid):
        m.apply(1, {"not-an-ip": ENTRY})
    assert m.delete("10.0.0.1") is False


def test_interfaces_revalidate_the_cache():
    addrs = {"eth0": "10.213.3.254", "eth1": "10.213.255.254"}
    index = {"eth0": 4, "eth1": 5}
    macs = {"eth0": MAC1, "eth1": MAC2}
    scans = []

    def scan():
        scans.append(1)
        return [(index[n], n) for n in addrs]
    ifs = E.Interfaces(scan=scan, addr_of=addrs.get, index_of=lambda n: index[n], mac_of=macs.get)
    assert ifs.of("10.213.3.254") == ("eth0", 4, MAC1)
    assert ifs.of("10.213.3.254") == ("eth0", 4, MAC1) and len(scans) == 1
    index["eth0"], macs["eth0"] = 9, MAC2  # removed and recreated
    assert ifs.of("10.213.3.254") == ("eth0", 9, MAC2) and len(scans) == 2


# -- recording -----------------------------------------------------------------------

class Clock:
    def __init__(self, t=1_800_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


IDENT = ("weather", "0123456789abcdef", "1.2.0", "sha256:" + "a" * 64)


def _rows(rec):
    rows, _, _ = rec.take()
    return rows


def test_a_flow_is_held_until_its_sni_is_known():
    clock = Clock()
    rec = E.Recorder(clock)
    flow = rec.flow(IDENT, "connect", "api.example.com", 443, "1.2.3.4")
    flow.add(up=500)
    assert rec.table == {}
    s = E.HelloSniffer()
    s.feed(records(handshake(sni_ext("api.example.com"))))
    flow.resolve(s)
    flow.add(down=2000)
    flow.close()
    (row,) = _rows(rec)
    assert (row["host"], row["sni"], row["conns"], row["up"], row["down"]) == ("api.example.com", "api.example.com",
                                                                               1, 500, 2000)
    assert row["addrs"] == ["1.2.3.4"] and row["mismatch"] is False and row["outcome"] == "ok"


def test_a_mismatch_is_flagged_on_the_row():
    rec = E.Recorder(Clock())
    flow = rec.flow(IDENT, "connect", "allowed.example.com", 443, "1.2.3.4")
    s = E.HelloSniffer()
    s.feed(records(handshake(sni_ext("elsewhere.example.net"))))
    flow.resolve(s)
    (row,) = _rows(rec)
    assert row["sni"] == "elsewhere.example.net" and row["mismatch"] is True


def test_a_flow_closed_before_its_hello_is_unknown():
    rec = E.Recorder(Clock())
    flow = rec.flow(IDENT, "connect", "api.example.com", 443, "1.2.3.4")
    flow.add(up=3)
    flow.close()
    (row,) = _rows(rec)
    assert row["sni"] == N.UNKNOWN and row["up"] == 3 and row["conns"] == 1


def test_bytes_land_in_the_hour_they_flow():
    clock = Clock(3600 * 500_000 + 3590)
    rec = E.Recorder(clock)
    flow = rec.flow(IDENT, "http", "example.com", 80, "1.2.3.4", sni=N.NONE)
    flow.add(up=10)
    clock.t += 20
    flow.add(down=99)
    rows = sorted(_rows(rec), key=lambda r: r["hour"])
    assert [(r["hour"], r["conns"], r["up"], r["down"]) for r in rows] == [(500_000, 1, 10, 0), (500_001, 0, 0, 99)]


ZERO = {"conns": 0, "up": 0, "down": 0}


def test_new_keys_beyond_the_cap_go_to_other():
    rec = E.Recorder(Clock(), max_keys=4)     # reserve 1: three named keys, then (other)
    for i in range(6):
        rec.event(IDENT, "connect", f"h{i}.example.com", 443, N.NONE, "unresolved")
    rows, overflow, spill = rec.take()
    assert overflow == 3 and len(rows) == 4 and spill == ZERO
    other = [r for r in rows if r["host"] == N.OTHER]
    assert other[0]["conns"] == 3 and other[0]["port"] == 0
    assert rec.take() == ([], 0, ZERO)


def test_the_table_never_grows_past_its_cap():
    """Many apps (each needs its own (other) key) can't push the table past
    max_keys: what doesn't fit is counted in spill, with no names."""
    rec = E.Recorder(Clock(), max_keys=32)
    total = 0
    for app in range(40):
        ident = (f"app{app}", "0123456789abcdef", "1.0.0", "")
        for i in range(10):
            flow = rec.flow(ident, "connect", f"h{i}.example.com", 443, "1.2.3.4", sni=N.NONE)
            flow.add(up=7, down=11)
            total += 1
            assert len(rec.table) <= 32
    rows, overflow, spill = rec.take()
    assert len(rows) <= 32 and overflow > 0 and spill["conns"] > 0
    assert sum(r["conns"] for r in rows) + spill["conns"] == total
    assert sum(r["up"] for r in rows) + spill["up"] == 7 * total
    assert sum(r["down"] for r in rows) + spill["down"] == 11 * total


def test_a_paused_recorder_keeps_nothing():
    rec = E.Recorder(Clock())
    rec.paused = True
    rec.event(IDENT, "connect", "example.com", 443, N.NONE, "unresolved")
    rec.flow(IDENT, "http", "example.com", 80, "1.2.3.4", sni=N.NONE).add(up=5)
    assert rec.table == {} and rec.take() == ([], 0, ZERO)


def test_addresses_are_capped():
    rec = E.Recorder(Clock())
    for i in range(20):
        rec.flow(IDENT, "http", "example.com", 80, f"1.2.3.{i}", sni=N.NONE)
    (row,) = _rows(rec)
    assert row["conns"] == 20 and len(row["addrs"]) == E.MAX_ADDRS


def test_nothing_but_names_is_recorded():
    rec = E.Recorder(Clock())
    flow = rec.flow(IDENT, "http", "example.com", 80, "1.2.3.4", sni=N.NONE)
    flow.add(up=len(b"GET /secret?token=abc HTTP/1.1"))
    text = json.dumps(_rows(rec))
    assert "secret" not in text and "token" not in text


# -- sealing and delivery ------------------------------------------------------------

class Hub:
    """A fake gateway.egress_report: answers from a script, keeps what it acked.
    A 200 carries the broker's result ``{"ack": <seq>}`` (``ack`` overrides it:
    "missing", "malformed" or a wrong int)."""

    def __init__(self, *script):
        self.script = list(script)
        self.seen = []
        self.acked = []
        self.pause = None
        self.ack = None

    async def __call__(self, body):
        self.seen.append(body)
        status = self.script.pop(0) if self.script else 200
        retry = None
        if isinstance(status, tuple):
            status, retry = status
        if status == "boom":
            raise OSError("down")
        sent = json.loads(body)
        result = {"ack": sent["seq"]}
        if self.ack == "missing":
            result = {}
        elif self.ack == "malformed":
            result = {"ack": str(sent["seq"])}
        elif self.ack == "none":
            result = None
        elif self.ack is not None:
            result = {"ack": self.ack}
        ack = (result or {}).get("ack")
        real = isinstance(ack, int) and not isinstance(ack, bool) and ack == sent["seq"]
        if status == 409 or (status == 200 and real):
            self.acked.append(sent)
        if status == 200 and self.pause is not None and result is not None:
            result["pause"] = self.pause
        return status, retry, (result if status == 200 else None)


def _reporter(hub, clock, **kw):
    rec = E.Recorder(clock)
    return rec, E.Reporter(rec, hub, rev="r1", clock=clock, boot="b" * 32, **kw)


def run(coro):
    return asyncio.run(coro)


def test_a_sealed_chunk_is_delivered_once():
    clock, hub = Clock(), Hub()
    rec, rep = _reporter(hub, clock)
    rec.event(IDENT, "connect", "example.com", 443, N.NONE, "unresolved")
    assert rep.seal() == 1
    assert run(rep.deliver_once()) == 0
    assert run(rep.deliver_once()) is None
    (env,) = hub.acked
    assert env["v"] == 1 and env["seq"] == 1 and env["boot"] == "b" * 32 and env["rev"] == "r1"
    assert env["rows"][0]["host"] == "example.com" and env["lost"] == [] and env["overflow"] == 0


@pytest.mark.parametrize("status", [409])
def test_a_duplicate_is_an_ack(status):
    clock, hub = Clock(), Hub(status)
    rec, rep = _reporter(hub, clock)
    rep.seal(force=True)
    assert run(rep.deliver_once()) == 0 and not rep.outbox


def test_429_resends_the_same_bytes_after_retry_after():
    clock, hub = Clock(), Hub((429, 42), (503, 9999))
    rec, rep = _reporter(hub, clock)
    rec.event(IDENT, "connect", "example.com", 443, N.NONE, "unresolved")
    rep.seal()
    assert run(rep.deliver_once()) == 42
    assert run(rep.deliver_once()) == E.MAX_RETRY_AFTER
    assert run(rep.deliver_once()) == 0
    assert hub.seen[0] == hub.seen[1] == hub.seen[2] and len(hub.acked) == 1


def test_an_old_hub_404_keeps_chunks_until_it_upgrades():
    clock, hub = Clock(), Hub(*[404] * 200)
    rec, rep = _reporter(hub, clock)
    for minute in range(30):
        rec.event(IDENT, "connect", f"h{minute}.example.com", 443, N.NONE, "unresolved")
        rep.seal()
        delay = run(rep.deliver_once())
        assert delay in E.BACKOFF
        clock.t += 60
    assert len(rep.outbox) == 30 and rep.dropped == 0
    hub.script = []  # the hub is upgraded
    while run(rep.deliver_once()) == 0:
        pass
    assert [env["seq"] for env in hub.acked] == list(range(1, 31))
    assert sum(len(env["rows"]) for env in hub.acked) == 30


@pytest.mark.parametrize("status", [401, 403, 500, "boom"])
def test_transient_failures_back_off_and_keep_the_chunk(status):
    clock, hub = Clock(), Hub(status, status)
    rec, rep = _reporter(hub, clock)
    rep.seal(force=True)
    assert run(rep.deliver_once()) == E.BACKOFF[0]
    assert run(rep.deliver_once()) == E.BACKOFF[1]
    assert run(rep.deliver_once()) == 0 and len(hub.acked) == 1


@pytest.mark.parametrize("status", [400, 413, 422])
def test_a_rejected_chunk_is_dropped_and_reported_as_lost(status):
    clock, hub = Clock(), Hub(status)
    rec, rep = _reporter(hub, clock)
    rec.event(IDENT, "connect", "example.com", 443, N.NONE, "unresolved")
    rep.seal()
    assert run(rep.deliver_once()) == 0 and rep.dropped == 1
    rep.seal()
    run(rep.deliver_once())
    (env,) = hub.acked
    assert env["lost"] == [{"from": int(clock.t), "to": int(clock.t), "rows": 1, "conns": 1}]


def test_chunks_older_than_a_day_are_dropped_as_lost():
    clock, hub = Clock(), Hub()
    rec, rep = _reporter(hub, clock)
    rec.event(IDENT, "connect", "example.com", 443, N.NONE, "unresolved")
    rep.seal()
    clock.t += E.MAX_CHUNK_AGE + 1
    assert run(rep.deliver_once()) is None and rep.dropped == 1 and rep.lost


def test_lost_entries_are_bounded():
    clock, hub = Clock(), Hub()
    rec, rep = _reporter(hub, clock)
    for i in range(E.MAX_LOST + 10):
        rep._record_lost(E.Chunk(i, b"", 0, 1, 2, i, i + 1))
    assert len(rep.lost) == E.MAX_LOST and rep.lost[-1]["rows"] == 11 and rep.lost_total == E.MAX_LOST + 10



def test_a_dropped_chunk_gives_back_the_lost_entries_it_carried():
    """Two drops in a row (found in the builder rehearsal: the hub answered
    422 twice). The second chunk carried the first one's ``lost`` entry; when
    it is dropped too, that entry must come back, not vanish."""
    clock, hub = Clock(), Hub(422, 422)
    rec, rep = _reporter(hub, clock)
    rec.event(IDENT, "connect", "example.com", 443, N.NONE, "unresolved")
    rep.seal()
    first = int(clock.t)
    assert run(rep.deliver_once()) == 0 and rep.dropped == 1
    clock.t += 60
    rep.seal(force=True)  # a heartbeat, carrying the first entry
    assert rep.outbox[0].carried and not rep.lost
    assert run(rep.deliver_once()) == 0 and rep.dropped == 2
    clock.t += 60
    rep.seal(force=True)
    run(rep.deliver_once())
    (env,) = hub.acked
    assert env["lost"] == [{"from": first, "to": first, "rows": 1, "conns": 1},
                           {"from": first + 60, "to": first + 60, "rows": 0, "conns": 0}]
    assert rep.lost == [] and rep.lost_total == 2


def test_carried_entries_given_back_stay_bounded():
    clock, hub = Clock(), Hub()
    rec, rep = _reporter(hub, clock)
    carried = [{"from": i, "to": i + 1, "rows": 1, "conns": 2} for i in range(E.MAX_LOST)]
    rep._record_lost(E.Chunk(1, b"", 0, 3, 4, 100, 101, carried))
    assert len(rep.lost) == E.MAX_LOST
    assert sum(e["rows"] for e in rep.lost) == E.MAX_LOST + 3
    assert sum(e["conns"] for e in rep.lost) == 2 * E.MAX_LOST + 4
    assert rep.lost_total == 1  # one chunk dropped


def test_a_dropped_first_chunk_counts_its_spill_as_lost():
    clock, hub = Clock(), Hub(422)
    rec = E.Recorder(clock, max_keys=4)
    rep = E.Reporter(rec, hub, rev="r1", clock=clock, boot="b" * 32)
    total = 0
    for app in range(6):
        ident = (f"app{app}", "0123456789abcdef", "1.0.0", "")
        for i in range(3):
            rec.flow(ident, "connect", f"h{i}.example.com", 443, "1.2.3.4", sni=N.NONE).add(up=1, down=1)
            total += 1
    assert rec.spill["conns"] > 0
    rep.seal()
    assert sum(c.conns for c in rep.outbox) == total  # rows plus spill
    while rep.outbox:
        run(rep.deliver_once())
        hub.script.append(422)
    assert sum(e["conns"] for e in rep.lost) == total


def test_heartbeat_only_every_five_minutes():
    clock, hub = Clock(), Hub()
    rec, rep = _reporter(hub, clock)
    assert rep.seal() == 1  # first one
    clock.t += 60
    assert rep.seal() == 0
    clock.t += E.HEARTBEAT_INTERVAL
    assert rep.seal() == 1
    assert json.loads(rep.outbox[-1].body)["rows"] == []


def test_chunks_split_by_size_and_rows():
    clock, hub = Clock(), Hub()
    rec, rep = _reporter(hub, clock, max_chunk=4096)
    for i in range(100):
        rec.event(IDENT, "connect", f"host{i}.example.com", 443, N.NONE, "unresolved")
    made = rep.seal()
    assert made > 1
    bodies = [json.loads(c.body) for c in rep.outbox]
    assert all(len(c.body) <= 4096 for c in rep.outbox)
    assert sum(len(b["rows"]) for b in bodies) == 100
    assert [b["seq"] for b in bodies] == list(range(1, made + 1))


def test_a_full_outbox_stops_sealing_and_keeps_merging():
    clock, hub = Clock(), Hub()
    rec, rep = _reporter(hub, clock, outbox_bytes=1500)
    rec.event(IDENT, "connect", "example.com", 443, N.NONE, "unresolved")
    assert rep.seal() == 1
    rep.outbox_cap = rep.pending_bytes() + 40      # no room for another chunk
    rec.event(IDENT, "connect", "example.com", 443, N.NONE, "unresolved")
    assert rep.seal() == 0 and len(rec.table) == 1 and len(rep.outbox) == 1


def test_the_outbox_cap_is_per_row_not_per_batch():
    """With room for only some rows, those are sealed and the rest stay live:
    the outbox never passes its cap, and nothing is lost."""
    clock, hub = Clock(), Hub()
    rec, rep = _reporter(hub, clock, outbox_bytes=3000, max_chunk=192 * 1024)
    for i in range(40):
        rec.event(IDENT, "connect", f"host{i}.example.com", 443, N.NONE, "unresolved")
    assert rep.seal() >= 1
    assert rep.pending_bytes() <= 3000
    sealed = sum(len(json.loads(c.body)["rows"]) for c in rep.outbox)
    assert 0 < sealed < 40 and len(rec.table) == 40 - sealed


def test_an_envelope_that_cannot_fit_keeps_everything_live():
    clock, hub = Clock(), Hub()
    rec, rep = _reporter(hub, clock, outbox_bytes=50)
    rec.event(IDENT, "connect", "example.com", 443, N.NONE, "unresolved")
    assert rep.seal() == 0 and len(rec.table) == 1 and not rep.outbox


def _fill(rec, n, prefix="host"):
    for i in range(n):
        flow = rec.flow(IDENT, "connect", f"{prefix}{i}.example.com", 443, "1.2.3.4", sni=N.NONE)
        flow.add(up=i, down=1)


def test_a_spliced_body_is_the_envelope_byte_for_byte():
    clock, hub = Clock(), Hub()
    rec, rep = _reporter(hub, clock)
    _fill(rec, 30)
    rec.overflow = 2
    assert rep.seal() == 1
    (chunk,) = rep.outbox
    env = json.loads(chunk.body)
    assert chunk.body == rep._envelope(env["rows"], 2, env["spill"], [], clock(), 1)
    assert len(env["rows"]) == 30 and env["overflow"] == 2


def test_a_seal_lets_the_event_loop_run_between_slices():
    """Sealing thousands of rows must not stall the relays that share the
    loop: other tasks run while a full table is encoded."""
    clock, hub = Clock(), Hub()
    rec, rep = _reporter(hub, clock)
    _fill(rec, 4 * E.SEAL_SLICE)

    async def go():
        ticks = 0
        done = False

        async def ticker():
            nonlocal ticks
            while not done:
                ticks += 1
                await asyncio.sleep(0)
        task = asyncio.create_task(ticker())
        await asyncio.sleep(0)
        start = ticks
        made = await rep.seal_async()
        done = True
        await task
        return made, ticks - start
    made, ticks = run(go())
    assert made >= 1 and ticks >= 4
    assert sum(len(json.loads(c.body)["rows"]) for c in rep.outbox) == 4 * E.SEAL_SLICE and not rec.table


def test_a_seal_cancelled_midway_loses_nothing():
    clock, hub = Clock(), Hub()
    rec, rep = _reporter(hub, clock, max_chunk=4096)
    _fill(rec, 3 * E.SEAL_SLICE)
    want = sum(r["conns"] for r in rec.table.values())

    async def go():
        task = asyncio.create_task(rep.seal_async())
        for _ in range(2):
            await asyncio.sleep(0)
        # Recording goes on while the seal is suspended.
        rec.event(IDENT, "connect", "late.example.com", 443, N.NONE, "unresolved")
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    run(go())
    sealed = sum(r["conns"] for c in rep.outbox for r in json.loads(c.body)["rows"])
    assert rep.outbox and rec.table, "the seal should have been cut off partway"
    assert sealed + sum(r["conns"] for r in rec.table.values()) == want + 1
    assert [c.seq for c in rep.outbox] == list(range(1, len(rep.outbox) + 1))


def test_rows_a_seal_holds_keep_their_slots_while_traffic_refills_the_table():
    """At capacity, a seal takes rows out of the table, the loop runs and new
    traffic arrives. The taken rows' slots stay reserved: the new traffic goes
    to (other) (counted in overflow), and every taken row comes back by name
    when the seal is cancelled. Nothing goes to spill."""
    clock, hub = Clock(), Hub()
    rec = E.Recorder(clock, max_keys=2 * E.SEAL_SLICE)
    rep = E.Reporter(rec, hub, rev="r1", clock=clock, boot="b" * 32, max_chunk=1 << 20)
    named = rec.max_keys - rec.reserve
    _fill(rec, named)
    assert len(rec.table) == named and rec.overflow == 0
    before = {(r, v["conns"], v["up"]) for r, v in rec.table.items()}

    async def go():
        task = asyncio.create_task(rep.seal_async())
        await asyncio.sleep(0)  # the seal has taken SEAL_SLICE rows and yielded
        assert len(rec.table) == named - E.SEAL_SLICE
        _fill(rec, E.SEAL_SLICE, prefix="late")
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    run(go())
    assert not rep.outbox
    assert rec.spill["conns"] == 0 and rec.spill["up"] == 0, "a held row was pushed into spill"
    assert before <= {(r, v["conns"], v["up"]) for r, v in rec.table.items()}, "a held row lost its name"
    late = [v for k, v in rec.table.items() if k[6] == N.OTHER]
    assert len(late) == 1 and late[0]["conns"] == E.SEAL_SLICE and rec.overflow >= E.SEAL_SLICE
    assert len(rec.table) <= rec.max_keys and rec.held == 0


def test_committed_rows_free_their_slots():
    clock, hub = Clock(), Hub()
    rec, rep = _reporter(hub, clock)
    _fill(rec, 3 * E.SEAL_SLICE)
    assert rep.seal() >= 1 and rec.held == 0 and rec.used() == 0


@pytest.mark.parametrize("ending", ["commit", "cancel"])
def test_a_held_key_stays_visible_to_new_traffic(ending):
    """At capacity, while a seal holds a key, a second hit to that same key
    is counted under its name in the key's reserved slot (not (other), not
    spill). On commit the sealed row and the fresh one are both there; on
    cancel they merge back into one row."""
    clock, hub = Clock(), Hub()
    rec = E.Recorder(clock, max_keys=2 * E.SEAL_SLICE)
    rep = E.Reporter(rec, hub, rev="r1", clock=clock, boot="b" * 32, max_chunk=1 << 20)
    named = rec.max_keys - rec.reserve
    _fill(rec, named)
    again = [f"host{i}.example.com" for i in range(10)]  # among the first rows the seal takes

    async def go():
        task = asyncio.create_task(rep.seal_async())
        await asyncio.sleep(0)  # SEAL_SLICE rows taken and held
        assert all(k[6] not in again for k in rec.table)
        for host in again:
            rec.flow(IDENT, "connect", host, 443, "1.2.3.4", sni=N.NONE).add(up=1000)
        if ending == "cancel":
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
        else:
            await task
    run(go())
    assert rec.spill["conns"] == 0 and rec.overflow == 0, "a second hit to a held key lost its name"
    assert not [k for k in rec.table if k[6] == N.OTHER]
    live = {k[6]: v for k, v in rec.table.items()}
    sealed = {r["host"]: r for c in rep.outbox for r in json.loads(c.body)["rows"]}
    for i, host in enumerate(again):
        if ending == "cancel":
            assert (live[host]["conns"], live[host]["up"]) == (2, i + 1000), host
        else:
            assert (sealed[host]["conns"], sealed[host]["up"]) == (1, i), host
            assert (live[host]["conns"], live[host]["up"]) == (1, 1000), host
    assert rec.held == 0 and not rec.held_keys and rec.used() == len(rec.table) <= rec.max_keys


def test_a_full_outbox_costs_one_row_not_the_table():
    """With almost no room the seal takes one row and puts it back; the rest
    of the table is never touched (a full outbox during an outage used to
    encode and restore every row, every minute)."""
    clock, hub = Clock(), Hub()
    rec, rep = _reporter(hub, clock, outbox_bytes=1500)
    rec.event(IDENT, "connect", "example.com", 443, N.NONE, "unresolved")
    assert rep.seal() == 1
    rep.outbox_cap = rep.pending_bytes() + 400
    _fill(rec, 500)
    popped = []
    real = rec.pop

    def counting(key):
        popped.append(key)
        return real(key)
    rec.pop = counting
    assert rep.seal() == 0 and len(popped) == 1 and len(rec.table) == 500


def test_sustained_backpressure_conserves_every_count():
    """The hub is down for hours with a small outbox: the outbox stays under
    its cap, the live table under its key cap, and when the hub comes back
    every connection and byte arrives exactly once (or is counted in spill,
    overflow or lost, never silently gone)."""
    clock, hub = Clock(), Hub(*(["boom"] * 100_000))
    rec = E.Recorder(clock, max_keys=64)
    rep = E.Reporter(rec, hub, rev="r1", clock=clock, boot="b" * 32, outbox_bytes=20_000, max_chunk=4096)
    conns = up = 0
    for minute in range(6 * 60):
        for i in range(5):
            flow = rec.flow(IDENT, "connect", f"h{(minute * 5 + i) % 200}.example.com", 443, "1.2.3.4",
                            sni=N.NONE)
            flow.add(up=3)
            conns += 1
            up += 3
        run(rep.step())
        assert rep.pending_bytes() <= 20_000 and len(rec.table) <= 64
        clock.t += 60
    hub.script = []
    clock.t += 1000
    for _ in range(10_000):
        run(rep.step())
        if not rep.outbox and not rec.table:
            break
        clock.t += 1
    rep.seal(force=True)
    while run(rep.deliver_once()) == 0:
        pass
    got_conns = sum(r["conns"] for env in hub.acked for r in env["rows"])
    got_conns += sum(env["spill"].get("conns", 0) for env in hub.acked)
    got_up = sum(r["up"] for env in hub.acked for r in env["rows"]) + sum(env["spill"].get("up", 0)
                                                                         for env in hub.acked)
    assert rep.dropped == 0 and got_conns == conns and got_up == up
    assert [e["seq"] for e in hub.acked] == sorted({e["seq"] for e in hub.acked})


def test_sealing_does_not_bring_a_retry_forward():
    clock, hub = Clock(), Hub(500, 500, 500)
    rec, rep = _reporter(hub, clock)
    rec.event(IDENT, "connect", "example.com", 443, N.NONE, "unresolved")
    rep.next_seal = clock.t
    run(rep.step())                                   # seals and tries: 500, retry in BACKOFF[0]
    assert len(hub.seen) == 1 and rep.retry_at == clock.t + E.BACKOFF[0]
    rec.event(IDENT, "connect", "other.example.com", 443, N.NONE, "unresolved")
    rep.next_seal = clock.t                           # another seal is due before the retry
    run(rep.step())
    assert len(hub.seen) == 1 and len(rep.outbox) == 2
    clock.t += E.BACKOFF[0]
    run(rep.step())
    assert len(hub.seen) == 2


def test_a_slow_hub_does_not_stop_recording_or_sealing():
    """Delivery runs in its own task; while a post hangs on a slow relay,
    the proxy keeps recording and the seal timer keeps sealing."""
    async def go():
        release = asyncio.Event()
        posts = []

        async def slow(body):
            posts.append(body)
            await release.wait()
            return 200, None, {"ack": json.loads(body)["seq"]}
        clock = Clock()
        rec = E.Recorder(clock)
        rep = E.Reporter(rec, slow, rev="r1", clock=clock, boot="b" * 32)
        rec.event(IDENT, "connect", "a.example.com", 443, N.NONE, "unresolved")
        assert rep.seal() == 1
        task = asyncio.create_task(rep.run())
        await asyncio.sleep(0.05)
        assert len(posts) == 1                        # stuck in the relay
        for i in range(5):
            rec.event(IDENT, "connect", f"b{i}.example.com", 443, N.NONE, "unresolved")
        assert len(rec.table) == 5                    # recording goes on
        assert rep.seal() == 1 and len(rep.outbox) == 2
        release.set()
        for _ in range(100):
            await asyncio.sleep(0.01)
            if not rep.outbox:
                break
        task.cancel()
        return rep, posts
    rep, posts = run(go())
    assert not rep.outbox and len(posts) == 2


def test_a_pause_answer_discards_what_is_held_and_keeps_nothing():
    clock, hub = Clock(), Hub()
    hub.pause = 3600
    rec, rep = _reporter(hub, clock)
    rec.event(IDENT, "connect", "a.example.com", 443, N.NONE, "unresolved")
    rep.seal()
    rec.event(IDENT, "connect", "b.example.com", 443, N.NONE, "unresolved")
    rep.seal()
    assert len(rep.outbox) == 2
    assert run(rep.deliver_once()) == 0
    assert rep.paused and not rep.outbox and rec.table == {}
    rec.event(IDENT, "connect", "c.example.com", 443, N.NONE, "unresolved")
    assert rec.table == {}
    # Only heartbeats while paused, marked as such.
    clock.t += E.HEARTBEAT_INTERVAL
    assert rep.seal() == 1
    body = json.loads(rep.outbox[-1].body)
    assert body["rows"] == [] and body["paused"] is True
    # The hub turns reports back on: the next answer has no pause.
    hub.pause = None
    run(rep.deliver_once())
    assert not rep.paused
    rep.seal()
    rec.event(IDENT, "connect", "d.example.com", 443, N.NONE, "unresolved")
    assert len(rec.table) == 1


def test_a_pause_ends_by_itself_and_is_capped():
    clock, hub = Clock(), Hub()
    hub.pause = 10 * E.MAX_PAUSE
    rec, rep = _reporter(hub, clock)
    rep.seal(force=True)
    run(rep.deliver_once())
    assert rep.paused_until == clock.t + E.MAX_PAUSE
    clock.t += E.MAX_PAUSE
    assert not rep.paused
    rep.seal(force=True)
    rec.event(IDENT, "connect", "x.example.com", 443, N.NONE, "unresolved")
    assert len(rec.table) == 1


@pytest.mark.parametrize("pause", [True, "60", -5, 0, 1.5, None])
def test_bad_pause_values_do_not_pause(pause):
    clock, hub = Clock(), Hub()
    hub.pause = pause
    rec, rep = _reporter(hub, clock)
    rep.seal(force=True)
    run(rep.deliver_once())
    assert not rep.paused


@pytest.mark.parametrize("ack", ["missing", "malformed", "none", 99, True])
def test_a_200_without_the_right_ack_is_not_a_delivery(ack):
    """Missing, malformed or wrong ack: the chunk stays, the same bytes are
    resent after a backoff, and a pause in that answer is not applied."""
    clock, hub = Clock(), Hub()
    hub.ack, hub.pause = ack, 3600
    rec, rep = _reporter(hub, clock)
    rec.event(IDENT, "connect", "a.example.com", 443, N.NONE, "unresolved")
    rep.seal()
    body = rep.outbox[0].body
    assert run(rep.deliver_once()) == E.BACKOFF[0]
    assert len(rep.outbox) == 1 and rep.outbox[0].body == body
    assert not rep.paused and rep.dropped == 0 and hub.acked == []
    hub.ack, hub.pause = None, None
    assert run(rep.deliver_once()) == 0
    assert not rep.outbox and hub.seen[-1] == body and len(hub.acked) == 1


def test_an_ack_for_an_earlier_seq_does_not_dequeue_the_next_chunk():
    clock, hub = Clock(), Hub()
    rec, rep = _reporter(hub, clock)
    for name in ("a", "b"):
        rec.event(IDENT, "connect", f"{name}.example.com", 443, N.NONE, "unresolved")
        rep.seal()
    assert run(rep.deliver_once()) == 0
    hub.ack = 1  # a stale answer for seq 1 while seq 2 is in flight
    assert run(rep.deliver_once()) != 0
    assert [c.seq for c in rep.outbox] == [2]


def test_conservation_through_an_outage():
    """Every connection counted reaches the hub exactly once across an outage."""
    clock, hub = Clock(), Hub(*(["boom"] * 50))
    rec, rep = _reporter(hub, clock)
    total = 0
    for minute in range(120):
        for _ in range(3):
            rec.event(IDENT, "connect", f"h{minute % 7}.example.com", 443, N.NONE, "unresolved")
            total += 1
        rep.seal()
        run(rep.deliver_once())
        clock.t += 60
    while run(rep.deliver_once()) == 0:
        pass
    rep.seal(force=True)
    while run(rep.deliver_once()) == 0:
        pass
    assert sum(r["conns"] for env in hub.acked for r in env["rows"]) == total
    assert len({env["seq"] for env in hub.acked}) == len(hub.acked)


def test_http_post_against_a_server():
    async def go(answer):
        got = {"answer": answer}

        async def handle(reader, writer):
            head = await reader.readuntil(b"\r\n\r\n")
            length = int([h for h in head.decode().split("\r\n") if h.lower().startswith("content-length")][0]
                         .split(":")[1])
            got["head"], got["body"] = head.decode(), await reader.readexactly(length)
            writer.write(got.pop("answer"))
            await writer.drain()
            writer.close()
        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        async with server:
            result = await E.http_post("127.0.0.1", port, "/_broker/rpc/gateway.egress_report", "tok", b"{}")
        return result, got
    (status, retry, pause), got = run(go(b"HTTP/1.1 429 Too Many\r\nRetry-After: 17\r\nContent-Length: 0\r\n\r\n"))
    assert (status, retry, pause) == (429, 17, None) and got["body"] == b"{}"
    assert got["head"].startswith("POST /_broker/rpc/gateway.egress_report HTTP/1.1\r\n")
    assert "Authorization: Bearer tok\r\n" in got["head"]


def _answer(status, body=b"", extra=b""):
    return (f"HTTP/1.1 {status}\r\n".encode() + extra + f"Content-Length: {len(body)}\r\n\r\n".encode() + body)


@pytest.mark.parametrize(("answer", "want"), [
    (_answer("200 OK", b'{"ok": true, "result": {"ack": 3, "pause": 600}}'), (200, None, {"ack": 3, "pause": 600})),
    (_answer("200 OK", b'{"ok": true, "result": {"ack": 1}}'), (200, None, {"ack": 1})),
    (_answer("200 OK", b'{"ack": 1, "pause": 600}'), (200, None, None)),   # not the broker envelope
    (_answer("200 OK", b'{"ok": true, "result": [1]}'), (200, None, None)),
    (_answer("200 OK", b'{"ok": true}'), (200, None, None)),
    (_answer("200 OK", b"not json"), (200, None, None)),
    (_answer("200 OK", b"[1]"), (200, None, None)),
    (_answer("429 Slow", extra="Retry-After: \u0661\u0662\r\n".encode()), (429, None, None)),
])
def test_http_post_reads_the_answer(answer, want):
    async def go():
        async def handle(reader, writer):
            await reader.readuntil(b"\r\n\r\n")
            writer.write(answer)
            await writer.drain()
            writer.close()
        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        async with server:
            return await E.http_post("127.0.0.1", port, "/x", "tok", b"")
    assert run(go()) == want

_ACK = b'{"ok": true, "result": {"ack": 3, "pause": 600}}'
_BIG = b'{"ok": true, "result": {"ack": 3, "x": "' + b"a" * E.MAX_ANSWER + b'"}}'


def _chunks(*parts):
    out = b"".join(f"{len(p):x}\r\n".encode() + p + b"\r\n" for p in parts)
    return out + b"0\r\n\r\n"


def _post_to(answer, close=True, timeout=10.0):
    async def go():
        release = asyncio.Event()

        async def handle(reader, writer):
            await reader.readuntil(b"\r\n\r\n")
            writer.write(answer)
            await writer.drain()
            if not close:
                await release.wait()  # hold the connection open until the client has given up
            writer.close()
        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        async with server:
            try:
                return await E.http_post("127.0.0.1", port, "/x", "tok", b"", timeout=timeout)
            finally:
                release.set()
    return run(go())


@pytest.mark.parametrize(("answer", "want"), [
    # No length: the body ends when the hub closes the connection (we send Connection: close).
    (b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n" + _ACK, (200, None, {"ack": 3, "pause": 600})),
    # Daphne's own framing: chunked, split anywhere, chunk extensions allowed.
    (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + _chunks(_ACK[:7], _ACK[7:]),
     (200, None, {"ack": 3, "pause": 600})),
    (b"HTTP/1.1 200 OK\r\ntransfer-encoding: Chunked\r\n\r\n" + b"5;x=1\r\n" + _ACK[:5] + b"\r\n"
     + _chunks(_ACK[5:]), (200, None, {"ack": 3, "pause": 600})),
    # Bounded by MAX_ANSWER whatever the framing.
    (b"HTTP/1.1 200 OK\r\n\r\n" + _BIG, (200, None, None)),
    (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + _chunks(_BIG[:4000], _BIG[4000:]), (200, None, None)),
    (_answer("200 OK", _BIG), (200, None, None)),
    # Malformed or ambiguous framing: trust no body.
    (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n" + _ACK + b"\r\n0\r\n\r\n", (200, None, None)),
    (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\xd9\xa1\r\n" + _ACK, (200, None, None)),
    (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + f"{len(_ACK):x}\r\n".encode() + _ACK + b"XX",
     (200, None, None)),
    (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n" + _chunks(_ACK), (200, None, None)),
    (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 49\r\n\r\n" + _chunks(_ACK),
     (200, None, None)),
    (b"HTTP/1.1 200 OK\r\nContent-Length: 49\r\nContent-Length: 49\r\n\r\n" + _ACK, (200, None, None)),
    (b"HTTP/1.1 200 OK\r\nContent-Length: 4x\r\n\r\n" + _ACK, (200, None, None)),
    # A non-200 never yields a result, length or not.
    (b"HTTP/1.1 503 Busy\r\nRetry-After: 1\r\n\r\n" + _ACK, (503, 1, None)),
])
def test_http_post_reads_answers_without_a_length(answer, want):
    assert _post_to(answer) == want


def test_http_post_without_a_length_is_bounded_by_the_timeout():
    # The hub never closes: the read-to-EOF fallback must not wait past the post timeout.
    started = time.monotonic()
    with pytest.raises(TimeoutError):
        _post_to(b"HTTP/1.1 200 OK\r\n\r\n" + _ACK, close=False, timeout=0.3)
    assert time.monotonic() - started < 2


def test_a_chunked_ack_is_delivered_and_dequeued():
    # End to end through deliver_once and the real http_post: the hub's chunked 200 is an ACK.
    clock = Clock()

    async def go():
        async def handle(reader, writer):
            head = await reader.readuntil(b"\r\n\r\n")
            length = int([h for h in head.decode().split("\r\n") if h.lower().startswith("content-length")][0]
                         .split(":")[1])
            seq = json.loads(await reader.readexactly(length))["seq"]
            body = b'{"ok": true, "result": {"ack": %d}}' % seq
            writer.write(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + _chunks(body[:9], body[9:]))
            await writer.drain()
            writer.close()
        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]

        async def post(body):
            return await E.http_post("127.0.0.1", port, "/x", "tok", body)
        rec, rep = _reporter(post, clock)
        rec.event(IDENT, "connect", "example.com", 443, N.NONE, "unresolved")
        rep.seal(force=True)
        async with server:
            first = await rep.deliver_once()
        return first, rep
    first, rep = run(go())
    assert first == 0 and not rep.outbox and rep.backoff == 0


# --- the chunked body ends at its final CRLF, after any trailers -------------------------

_CHUNKED = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
_BODY = f"{len(_ACK):x}\r\n".encode() + _ACK + b"\r\n"


@pytest.mark.parametrize("trailers", [
    b"\r\n",  # none
    b"X-Checksum: abc\r\n\r\n",
    b"X-A: 1\r\nX-B:2\r\nX-Empty:\r\n\r\n",
    b"X-Tab:\ta\tb \r\nX-Obs: caf\xe9\r\nX!#$%&'*+-.^_`|~9: v\r\n\r\n",  # HTAB, obs-text, every tchar
])
def test_a_complete_chunked_answer_with_trailers_is_accepted(trailers):
    assert _post_to(_CHUNKED + _BODY + b"0\r\n" + trailers) == (200, None, {"ack": 3, "pause": 600})


@pytest.mark.parametrize("tail", [
    b"0\r\n",  # the last chunk, but not the final CRLF
    b"0",  # not even its line
    b"0\r\nX-A: 1\r\n",  # a trailer, then the connection closes
    b"0\r\nX-A: 1",  # half a trailer line
])
def test_a_truncated_end_is_not_an_answer(tail):
    with pytest.raises(ValueError):
        _post_to(_CHUNKED + _BODY + tail)


@pytest.mark.parametrize("trailers", [
    b"not a field\r\n\r\n",
    b": no name\r\n\r\n",
    b"Bad Name: x\r\n\r\n",
    b"X\x00A: 1\r\n\r\n",  # NUL in the name
    b"X(A): 1\r\n\r\n",  # a delimiter, not a tchar
    b"X-\xe9: 1\r\n\r\n",  # non-ASCII name
    b"X-A: a\nb\r\n\r\n",  # bare LF in the value
    b"X-A: a\rb\r\n\r\n",  # bare CR in the value
    b"X-A: a\x00b\r\n\r\n",  # NUL in the value
    b"X-A: a\x7fb\r\n\r\n",  # DEL in the value
    b"X-Pad: " + b"a" * E.MAX_TRAILERS + b"\r\n\r\n",  # past the bound
    b"".join(b"X-%d: 1\r\n" % i for i in range(1000)) + b"\r\n",  # many small ones, past it too
])
def test_malformed_or_oversized_trailers_trust_no_body(trailers):
    assert _post_to(_CHUNKED + _BODY + b"0\r\n" + trailers) == (200, None, None)


@pytest.mark.parametrize("trailers", [b"X\x00A: 1\r\n\r\n", b"X-A: a\nb\r\n\r\n"])
def test_negative_control_any_byte_names_and_values_accept_control_characters(monkeypatch, trailers):
    monkeypatch.setattr(E, "_TCHAR", bytes(range(256)).replace(b":", b""))
    monkeypatch.setattr(E, "_VCHAR", bytes(range(256)))
    assert _post_to(_CHUNKED + _BODY + b"0\r\n" + trailers) == (200, None, {"ack": 3, "pause": 600})


def test_a_held_open_end_is_bounded_by_the_timeout():
    started = time.monotonic()
    with pytest.raises(TimeoutError):
        _post_to(_CHUNKED + _BODY + b"0\r\nX-A: 1\r\n", close=False, timeout=0.3)
    assert time.monotonic() - started < 2


def test_negative_control_stopping_at_the_last_chunk_accepts_a_truncated_answer(monkeypatch):
    async def skip(reader):
        return True  # the decoder before: return at size 0, read nothing more
    monkeypatch.setattr(E, "_read_trailers", skip)
    assert _post_to(_CHUNKED + _BODY + b"0\r\n") == (200, None, {"ack": 3, "pause": 600})


@pytest.mark.parametrize("tail, queued", [
    (b"0\r\n", True),  # cut off before the final CRLF
    (b"0\r\nX\x00A: 1\r\n\r\n", True),  # NUL in a trailer name
    (b"0\r\nX-A: a\nb\r\n\r\n", True),  # bare LF in a trailer value
    (b"0\r\nX-A: 1\r\n\r\n", False),  # control: a well-formed end is an ACK
])
def test_a_bad_chunked_end_keeps_the_chunk_queued(tail, queued):
    # Through deliver_once: a truncated or malformed end isn't an ACK; the chunk stays for a retry.
    clock = Clock()

    async def go():
        async def handle(reader, writer):
            head = await reader.readuntil(b"\r\n\r\n")
            length = int([h for h in head.decode().split("\r\n") if h.lower().startswith("content-length")][0]
                         .split(":")[1])
            seq = json.loads(await reader.readexactly(length))["seq"]
            body = b'{"ok": true, "result": {"ack": %d}}' % seq
            writer.write(_CHUNKED + f"{len(body):x}\r\n".encode() + body + b"\r\n" + tail)
            await writer.drain()
            writer.close()
        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]

        async def post(body):
            return await E.http_post("127.0.0.1", port, "/x", "tok", body)
        rec, rep = _reporter(post, clock)
        rec.event(IDENT, "connect", "example.com", 443, N.NONE, "unresolved")
        rep.seal(force=True)
        async with server:
            first = await rep.deliver_once()
        return first, rep
    first, rep = run(go())
    assert (first > 0 and len(rep.outbox) == 1) if queued else (not rep.outbox)
