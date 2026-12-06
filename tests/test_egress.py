"""What the gateway records for the connection report (egress.py, egress_names.py)."""
import asyncio
import json
import random
import ssl
import struct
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

class FakeIfaces:
    def __init__(self):
        self.where = {}  # ip -> (name, index)

    def of(self, ip):
        return self.where.get(ip)


ENTRY = {"app": "weather", "install": "0123456789abcdef", "version": "1.2.0", "digest": "sha256:" + "a" * 64}


def test_slot_map_lookup_and_stale_generations():
    ifs = FakeIfaces()
    ifs.where["10.213.3.254"] = ("eth3", 7)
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
    ifs.where["10.213.3.254"] = ("eth3", 7)
    m = E.SlotMap(ifs)
    m.apply(1, {"10.213.3.254": ENTRY})
    ifs.where["10.213.3.254"] = ("eth9", 12)
    assert m.lookup("10.213.3.254") is None
    del ifs.where["10.213.3.254"]
    assert m.lookup("10.213.3.254") is None


def test_an_entry_for_an_address_with_no_interface_is_void():
    m = E.SlotMap(FakeIfaces())
    m.apply(1, {"10.213.3.254": ENTRY})
    assert m.lookup("10.213.3.254") is None


@pytest.mark.parametrize("bad", [
    {"app": "Weather"}, {"app": "(unmapped)"}, {**ENTRY, "install": "xyz"}, {**ENTRY, "digest": "md5:1"},
    {**ENTRY, "version": "1 2"}, {**ENTRY, "extra": 1}, "nope",
])
def test_bad_entries_are_refused_whole(bad):
    m = E.SlotMap(FakeIfaces())
    m.apply(1, {"10.213.3.254": ENTRY})
    entry = bad if isinstance(bad, str) else {**ENTRY, **bad}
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
    scans = []

    def scan():
        scans.append(1)
        return [(index[n], n) for n in addrs]
    ifs = E.Interfaces(scan=scan, addr_of=addrs.get, index_of=lambda n: index[n])
    assert ifs.of("10.213.3.254") == ("eth0", 4)
    assert ifs.of("10.213.3.254") == ("eth0", 4) and len(scans) == 1
    index["eth0"] = 9  # removed and recreated
    assert ifs.of("10.213.3.254") == ("eth0", 9) and len(scans) == 2


# -- recording -----------------------------------------------------------------------

class Clock:
    def __init__(self, t=1_800_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


IDENT = ("weather", "0123456789abcdef", "1.2.0", "sha256:" + "a" * 64)


def _rows(rec):
    rows, _ = rec.take()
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


def test_new_keys_beyond_the_cap_go_to_other():
    rec = E.Recorder(Clock(), max_keys=3)
    for i in range(6):
        rec.event(IDENT, "connect", f"h{i}.example.com", 443, N.NONE, "unresolved")
    rows, overflow = rec.take()
    assert overflow == 3 and len(rows) == 4
    other = [r for r in rows if r["host"] == N.OTHER]
    assert other[0]["conns"] == 3 and other[0]["port"] == 0
    assert rec.take() == ([], 0)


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
    """A fake gateway.egress_report: answers from a script, keeps what it acked."""

    def __init__(self, *script):
        self.script = list(script)
        self.seen = []
        self.acked = []

    async def __call__(self, body):
        self.seen.append(body)
        status = self.script.pop(0) if self.script else 200
        retry = None
        if isinstance(status, tuple):
            status, retry = status
        if status == "boom":
            raise OSError("down")
        if status in (200, 409):
            self.acked.append(json.loads(body))
        return status, retry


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
    rec, rep = _reporter(hub, clock, outbox_bytes=1)
    rec.event(IDENT, "connect", "example.com", 443, N.NONE, "unresolved")
    assert rep.seal() == 1
    rec.event(IDENT, "connect", "example.com", 443, N.NONE, "unresolved")
    assert rep.seal() == 0 and len(rec.table) == 1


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
    async def go():
        got = {}

        async def handle(reader, writer):
            head = await reader.readuntil(b"\r\n\r\n")
            length = int([h for h in head.decode().split("\r\n") if h.lower().startswith("content-length")][0]
                         .split(":")[1])
            got["head"], got["body"] = head.decode(), await reader.readexactly(length)
            writer.write(b"HTTP/1.1 429 Too Many\r\nRetry-After: 17\r\nContent-Length: 0\r\n\r\n")
            await writer.drain()
            writer.close()
        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        async with server:
            result = await E.http_post("127.0.0.1", port, "/_broker/rpc/gateway.egress_report", "tok", b"{}")
        return result, got
    (status, retry), got = run(go())
    assert (status, retry) == (429, 17) and got["body"] == b"{}"
    assert got["head"].startswith("POST /_broker/rpc/gateway.egress_report HTTP/1.1\r\n")
    assert "Authorization: Bearer tok\r\n" in got["head"]
