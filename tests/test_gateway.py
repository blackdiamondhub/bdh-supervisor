import asyncio
import json
import socket
import struct

import pytest

from bdh_supervisor import gateway as G


@pytest.mark.parametrize(("addr", "ok"), [
    ("1.1.1.1", True), ("2606:4700::1111", True),
    ("10.0.0.1", False), ("192.168.1.10", False), ("172.17.0.1", False), ("127.0.0.1", False),
    ("169.254.169.254", False), ("100.64.0.1", False), ("224.0.0.1", False), ("0.0.0.0", False),
    ("::1", False), ("fe80::1%eth0", False), ("fd00::1", False), ("::ffff:192.168.1.1", False),
    ("not-an-ip", False),
])
def test_public_address(addr, ok):
    assert G.public_address(addr) is ok


@pytest.mark.parametrize(("local", "ok"), [
    ("10.213.7.254", True), ("10.213.7.253", False), ("10.213.255.254", False), ("10.214.7.254", False),
    ("", False),
])
def test_proxy_only_on_outbound_addresses(local, ok):
    assert G.proxy_allowed_from(local, "10.213") is ok


def test_split_host_port():
    assert G.split_host_port("example.com:8443", 443) == ("example.com", 8443)
    assert G.split_host_port("example.com", 443) == ("example.com", 443)
    assert G.split_host_port("[2606:4700::1111]:443", 80) == ("2606:4700::1111", 443)
    with pytest.raises(G.Denied):
        G.split_host_port(":443", 80)
    with pytest.raises(G.Denied):
        G.split_host_port("x:y", 80)


@pytest.mark.parametrize("port", ["\u0664\u0664\u0663", "\uff14\uff14\uff13", "\u096a\u096a\u0969", "+443",
                                  "0x1bb", " 443"])
def test_ports_are_ascii_digits_only(port):
    with pytest.raises(G.Denied):
        G.split_host_port(f"example.com:{port}", 80)
    assert G.N.split_authority(f"example.com:{port}", 443) is None


def test_rewrite_absolute_strips_hop_headers():
    host, port, head, mism = G.rewrite_absolute(
        "GET", "http://user@example.com:8080/a?b=1", "HTTP/1.1",
        ["Host: example.com", "Proxy-Authorization: x", "Proxy-Connection: keep-alive", "Accept: */*"])
    assert (host, port, mism) == ("example.com", 8080, False)
    text = head.decode()
    assert text.startswith("GET /a?b=1 HTTP/1.1\r\n")
    assert "Proxy-" not in text and "Accept: */*" in text and text.endswith("Connection: close\r\n\r\n")
    with pytest.raises(G.Denied):
        G.rewrite_absolute("GET", "ftp://example.com/", "HTTP/1.1", [])


async def test_resolve_public_denies_private_names():
    with pytest.raises(G.Denied) as info:
        await G.resolve_public("localhost", 80)
    assert info.value.status == 403


async def test_open_vetted_checks_port_first():
    with pytest.raises(G.Denied, match="port 22"):
        await G.open_vetted("example.com", 22, frozenset({443}))


@pytest.mark.parametrize("granted", [True, False])
async def test_a_stalled_reader_holds_a_bounded_number_of_bytes_in_the_gateway(monkeypatch, granted):
    """The remote sends as fast as it can; the app reads nothing. What the
    gateway takes in stops at its own small buffers (kernel socket buffers
    are charged to its cgroup), instead of TCP autotuning them to MBs: 200
    stalled downloads OOM-killed the 64 MB gateway before this bound."""
    sent = [0]
    done = asyncio.Event()

    async def upstream(reader, writer):
        writer.get_extra_info("socket").setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
        chunk = b"z" * 4096
        try:
            while not done.is_set():
                writer.write(chunk)
                await writer.drain()
                sent[0] += len(chunk)
        except ConnectionError:
            pass
        writer.close()
    up = await asyncio.start_server(upstream, "127.0.0.1", 0)
    up_port = up.sockets[0].getsockname()[1]

    async def public(host, port, loop=None):
        return [(socket.AF_INET, "127.0.0.1")]
    monkeypatch.setattr(G, "resolve_public", public)
    monkeypatch.setattr(G, "proxy_allowed_from", lambda local, prefix: True)
    gw = G.Gateway("127.0.0.1:1", "10.213", [up_port])
    if not granted:
        gw.grants = G.Grants(total=0)
    listener = G.ProxyListener(gw, "127.0.0.1", 0)
    port = listener.sock.getsockname()[1]
    client = socket.socket()
    client.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    client.setblocking(False)
    loop = asyncio.get_running_loop()
    await loop.sock_connect(client, ("127.0.0.1", port))
    async with up:
        await loop.sock_sendall(client, f"CONNECT stream.example.com:{up_port} HTTP/1.1\r\n\r\n".encode())
        reply = await asyncio.wait_for(loop.sock_recv(client, 39), 5)   # just the 200 line, no more
        assert reply.startswith(b"HTTP/1.1 200")
        await asyncio.sleep(1.0)              # the app never reads again
        settled = sent[0]
        await asyncio.sleep(0.5)
        done.set()
        client.close()
        listener.close()
        await listener.wait_closed()
    # The upstream receive buffer (UPSTREAM_RCVBUF, which the kernel doubles
    # and loopback overshoots on skb truesize), the small app-side buffers, the
    # reader (paused at 2x its limit plus one read), the write buffer and the
    # test's own 4 KB buffers: a few upstream windows, and no longer growing.
    # Unbounded autotuning took in 3.5 MB here. Without a grant the upstream
    # buffer stays TUNNEL_SOCKBUF, so a stalled tunnel holds little more than
    # its app-side buffers (135 KB here, all counted; a big window took 438 KB).
    bound = 4 * G.UPSTREAM_RCVBUF + 128 * 1024 if granted else 192 * 1024
    assert settled < bound, (settled, bound)
    assert sent[0] - settled < 64 * 1024, (settled, sent[0])
    assert gw.grants.held == 0  # handed back when the tunnel closed


async def test_an_upstream_keeps_its_window_scale_but_starts_small(monkeypatch):
    """A receive buffer set before connect also caps the window scale the SYN
    offers, and with it every later window at 64 KB (1 MB/s at 60 ms, however
    big the grant): the upstream is connected first, then made small."""
    async def accept(reader, writer):
        await reader.read()
        writer.close()
    server = await asyncio.start_server(accept, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]

    async def public(host, port, loop=None):
        return [(socket.AF_INET, "127.0.0.1")]
    monkeypatch.setattr(G, "resolve_public", public)
    async with server:
        reader, writer, _ = await G.open_vetted("example.com", port, frozenset({port}))
        sock = writer.get_extra_info("socket")
        try:
            info = sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 104)
            rcvbuf = sock.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
            window = sock.getsockopt(socket.IPPROTO_TCP, G.TCP_WINDOW_CLAMP)
        finally:
            writer.close()
    rcv_wscale = info[6] >> 4
    assert rcv_wscale >= 5, rcv_wscale           # room for windows of MBs
    assert rcvbuf <= 4 * G.TUNNEL_SOCKBUF
    assert window <= G.WINDOW_SMALL


def test_grants_cap_the_pool_and_each_app():
    g = G.Grants(total=3, per_app=2)
    assert g.take("a") and g.take("a")
    assert not g.take("a")              # the app's share
    assert g.take("b")
    assert not g.take("c")              # the pool
    g.give("a")
    assert g.take("c")
    assert g.by_app == {"a": 1, "b": 1, "c": 1} and g.held == 3


class _Sock:
    def __init__(self):
        self.clamps = []

    def setsockopt(self, level, opt, value):
        if (level, opt) == (socket.SOL_SOCKET, socket.SO_RCVBUF):
            self.clamps.append(("rcvbuf", value))
        else:
            assert (level, opt) == (socket.IPPROTO_TCP, G.TCP_WINDOW_CLAMP)
            self.clamps.append(value)


class _Upstream:
    def __init__(self, sock):
        self.sock = sock

    def get_extra_info(self, name):
        return self.sock if name == "socket" else None


def test_a_window_is_granted_after_bulk_bytes_and_released_once():
    sock, grants = _Sock(), G.Grants(total=1, per_app=1)
    w = G.Window(grants, "10.213.0.2", _Upstream(sock))
    w.moved(G.GRANT_AFTER - 1)
    assert not w.granted and sock.clamps == []      # small talk keeps the small window
    w.moved(1)
    assert w.granted and sock.clamps == [("rcvbuf", G.UPSTREAM_RCVBUF), G.WINDOW_BIG] and grants.held == 1
    other = G.Window(grants, "10.213.0.3", _Upstream(_Sock()))
    other.moved(G.GRANT_AFTER)
    assert not other.granted                         # the pool is spent
    w.release()
    w.release()
    assert sock.clamps == [("rcvbuf", G.UPSTREAM_RCVBUF), G.WINDOW_BIG, G.WINDOW_SMALL,
                           ("rcvbuf", G.TUNNEL_SOCKBUF)] and grants.held == 0


async def test_an_idle_download_gives_its_grant_back(monkeypatch):
    monkeypatch.setattr(G, "GRANT_IDLE", 0.05)
    sock, grants = _Sock(), G.Grants()
    w = G.Window(grants, "10.213.0.2", _Upstream(sock))
    reader = asyncio.StreamReader()
    reader.feed_data(b"x" * G.GRANT_AFTER)

    class Sink:
        def __init__(self):
            self.n = 0

        def write(self, data):
            self.n += len(data)

        async def drain(self):
            pass

        def close(self):
            pass
    sink = Sink()
    task = asyncio.create_task(G.pipe(reader, sink, chunk=G.TUNNEL_READ, window=w))
    await asyncio.sleep(0.01)
    assert w.granted
    await asyncio.sleep(0.15)                        # nothing more arrives
    assert not w.granted and grants.held == 0 and sock.clamps[-2:] == [G.WINDOW_SMALL, ("rcvbuf", G.TUNNEL_SOCKBUF)]
    reader.feed_data(b"y" * 10)                       # the read it was waiting on is not lost
    reader.feed_eof()
    await asyncio.wait_for(task, 1)
    assert sink.n == G.GRANT_AFTER + 10


async def _request(port, payload):
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(payload)
    await writer.drain()
    data = await asyncio.wait_for(reader.read(), 5)
    writer.close()
    return data


async def test_proxy_refuses_connections_not_on_outbound_address():
    gw = G.Gateway("127.0.0.1:1", "10.213", [443])
    server = await asyncio.start_server(gw.proxy, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    async with server:
        data = await _request(port, b"CONNECT example.com:443 HTTP/1.1\r\n\r\n")
    assert data.startswith(b"HTTP/1.1 403")
    assert b"no outbound access" in data


async def test_proxy_denies_private_destinations(monkeypatch):
    monkeypatch.setattr(G, "proxy_allowed_from", lambda local, prefix: True)
    gw = G.Gateway("127.0.0.1:1", "10.213", [80, 443])
    server = await asyncio.start_server(gw.proxy, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    async with server:
        data = await _request(port, b"CONNECT 127.0.0.1:443 HTTP/1.1\r\n\r\n")
        assert data.startswith(b"HTTP/1.1 403")
        data = await _request(port, b"GET http://192.168.1.1/ HTTP/1.1\r\nHost: 192.168.1.1\r\n\r\n")
        assert data.startswith(b"HTTP/1.1 403")
        data = await _request(port, b"CONNECT example.com:25 HTTP/1.1\r\n\r\n")
        assert data.startswith(b"HTTP/1.1 403")


async def test_relay_forwards_to_broker():
    async def echo(reader, writer):
        writer.write(b"broker:" + await reader.read(5))
        await writer.drain()
        writer.close()

    broker = await asyncio.start_server(echo, "127.0.0.1", 0)
    bport = broker.sockets[0].getsockname()[1]
    gw = G.Gateway(f"127.0.0.1:{bport}", "10.213", [443])
    relay = await asyncio.start_server(gw.relay, "127.0.0.1", 0)
    rport = relay.sockets[0].getsockname()[1]
    async with broker, relay:
        assert await _request(rport, b"hello") == b"broker:hello"


@pytest.mark.parametrize(("local", "net", "ok"), [
    ("10.213.255.254", "10.213.255.0/24", True), ("10.213.255.250", "10.213.255.0/24", True),
    ("10.213.7.254", "10.213.255.0/24", False), ("10.213.7.253", "10.213.255.0/24", False),
    ("", "10.213.255.0/24", False), ("10.213.255.254", "nonsense", False),
])
def test_control_only_on_the_egress_address(local, net, ok):
    assert G.control_allowed_from(local, net) is ok


async def _control(control_net):
    gw = G.Gateway("127.0.0.1:1", "10.213", [443], control_net=control_net, rev="r1")
    server = await asyncio.start_server(gw.control, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    async with server:
        ready = await _request(port, b"GET /ready HTTP/1.1\r\nHost: x\r\n\r\n")
        other = await _request(port, b"GET /slots HTTP/1.1\r\nHost: x\r\n\r\n")
    return ready, other


async def test_control_ready_answers_on_the_control_network():
    ready, other = await _control("127.0.0.0/8")
    assert ready.startswith(b"HTTP/1.1 200")
    body = json.loads(ready.split(b"\r\n\r\n", 1)[1])
    assert body == {"ok": True, "rev": "r1", "address": "127.0.0.1"}
    assert other.startswith(b"HTTP/1.1 404")


async def test_control_closes_connections_from_app_networks_unread():
    try:
        ready, other = await _control("10.213.255.0/24")
    except ConnectionResetError:  # closed with the request unread
        return
    assert ready == b"" and other == b""


async def test_serve_listens_on_the_control_port_and_stops_on_sigterm():
    import os
    import signal

    gw = G.Gateway("127.0.0.1:1", "10.213", [443], control_net="127.0.0.0/8")
    socks = [socket.socket() for _ in range(3)]
    for s in socks:
        s.bind(("127.0.0.1", 0))
    ports = [s.getsockname()[1] for s in socks]
    for s in socks:
        s.close()
    task = asyncio.create_task(G.serve(ports[0], ports[1], gw, ports[2]))
    data = b""
    for _ in range(100):
        try:
            data = await _request(ports[2], b"GET /ready HTTP/1.1\r\n\r\n")
            break
        except OSError:
            await asyncio.sleep(0.02)
    assert data.startswith(b"HTTP/1.1 200")
    os.kill(os.getpid(), signal.SIGTERM)
    await asyncio.wait_for(task, 5)


async def test_the_relay_answers_while_the_proxy_loop_is_busy():
    """The relay has its own thread and loop: a main loop stuck for half a
    second (a burst of tunnel setups, a seal) doesn't hold up hub calls."""
    import os
    import signal
    import threading
    import time

    async def broker(reader, writer):
        writer.write(await reader.read(64))
        await writer.drain()
        writer.close()

    def round_trip(port, out):
        started = time.monotonic()
        with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
            s.sendall(b"ping")
            out.append((s.recv(64), time.monotonic() - started))

    bsrv = await asyncio.start_server(broker, "127.0.0.1", 0)
    bport = bsrv.sockets[0].getsockname()[1]
    gw = G.Gateway(f"127.0.0.1:{bport}", "10.213", [443], control_net="127.0.0.0/8")
    socks = [socket.socket() for _ in range(3)]
    for s in socks:
        s.bind(("127.0.0.1", 0))
    ports = [s.getsockname()[1] for s in socks]
    for s in socks:
        s.close()
    async with bsrv:
        task = asyncio.create_task(G.serve(ports[0], ports[1], gw, ports[2]))
        for _ in range(100):
            try:
                await _request(ports[2], b"GET /ready HTTP/1.1\r\n\r\n")
                break
            except OSError:
                await asyncio.sleep(0.02)
        out = []
        # The broker lives on this loop too, so the reply waits for it; the
        # relay's accept must not.
        blocker = threading.Thread(target=round_trip, args=(ports[0], out))
        relay_loop = None
        for t in threading.enumerate():
            if t.name == "relay":
                relay_loop = t
        assert relay_loop is not None
        stuck = time.monotonic()
        blocker.start()
        time.sleep(0.3)                    # the main loop is stuck; the relay accepts meanwhile
        assert gw.relay_active == 1         # accepted and counted on the relay's own loop
        assert time.monotonic() - stuck >= 0.3
        await asyncio.to_thread(blocker.join, 5)
        assert out and out[0][0] == b"ping"
        os.kill(os.getpid(), signal.SIGTERM)
        await asyncio.wait_for(task, 5)
    assert not relay_loop.is_alive()


# -- M4: what the proxy records, admission and the authenticated control port ------------

TOKEN = "bdhgw1_" + "t" * 43


MAC = "02:11:22:33:44:55"


class Ifaces:
    def of(self, ip):
        return ("lo", 1, MAC)


async def _serve(gw, handler):
    server = await asyncio.start_server(handler, "127.0.0.1", 0)
    return server, server.sockets[0].getsockname()[1]


def _rows(gw):
    rows, _, _ = gw.rec.take()
    return rows


async def test_a_none_app_is_refused_before_any_lookup(monkeypatch):
    looked = []

    async def no_lookup(*a, **k):
        looked.append(a)
        raise AssertionError("resolved a name for a none app")
    monkeypatch.setattr(G, "resolve_public", no_lookup)
    gw = G.Gateway("127.0.0.1:1", "10.213", [443])
    server, port = await _serve(gw, gw.proxy)
    async with server:
        data = await _request(port, b"CONNECT exfil.example.com:443 HTTP/1.1\r\n\r\n")
        bad = await _request(port, b"CONNECT not a target HTTP/1.1\r\n\r\n")
    assert data.startswith(b"HTTP/1.1 403") and bad.startswith(b"HTTP/1.1 403") and looked == []
    rows = {r["host"]: r for r in _rows(gw)}
    assert rows["exfil.example.com"]["outcome"] == "refused_none"
    assert rows["exfil.example.com"]["app"] == "(unmapped)"


@pytest.mark.parametrize(("payload", "outcome", "host", "port"), [
    (b"CONNECT example.com:25 HTTP/1.1\r\n\r\n", "blocked_port", "example.com", 25),
    (b"CONNECT 127.0.0.1:443 HTTP/1.1\r\n\r\n", "private_addr", "127.0.0.1", 443),
    (b"CONNECT bad_name!:443 HTTP/1.1\r\n\r\n", "bad_request", "(invalid)", 0),
    (b"GET http://example.com/ HTTP/1.1\r\nHost: a.com\r\nHost: b.com\r\n\r\n", "bad_request", "(invalid)", 0),
])
async def test_refusals_are_recorded(monkeypatch, payload, outcome, host, port):
    monkeypatch.setattr(G, "proxy_allowed_from", lambda local, prefix: True)
    gw = G.Gateway("127.0.0.1:1", "10.213", [80, 443])
    server, sport = await _serve(gw, gw.proxy)
    async with server:
        data = await _request(sport, payload)
    assert data.startswith(b"HTTP/1.1 4")
    (row,) = _rows(gw)
    assert (row["outcome"], row["host"], row["port"], row["conns"]) == (outcome, host, port, 1)


async def test_a_tunnel_records_the_sni_and_bytes(monkeypatch):
    from .test_egress import handshake, records, sni_ext

    async def upstream(reader, writer):
        await reader.read(4096)
        writer.write(b"x" * 300)
        await writer.drain()
        writer.close()
    up, up_port = await _serve(None, upstream)

    async def vetted(host, port, allowed):
        r, w = await asyncio.open_connection("127.0.0.1", up_port)
        return r, w, "203.0.113.9"
    monkeypatch.setattr(G, "proxy_allowed_from", lambda local, prefix: True)
    monkeypatch.setattr(G, "open_vetted", vetted)
    gw = G.Gateway("127.0.0.1:1", "10.213", [443])
    hello = records(handshake(sni_ext("cdn.other.net")))
    server, port = await _serve(gw, gw.proxy)
    async with server, up:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(b"CONNECT api.example.com:443 HTTP/1.1\r\n\r\n")
        await reader.readuntil(b"\r\n\r\n")
        writer.write(hello)
        await writer.drain()
        got = await asyncio.wait_for(reader.read(), 5)
        writer.close()
        await asyncio.sleep(0.05)
    assert got == b"x" * 300
    (row,) = _rows(gw)
    assert (row["host"], row["sni"], row["mismatch"], row["conns"]) == ("api.example.com", "cdn.other.net", True, 1)
    assert row["up"] == len(hello) and row["down"] == 300 and row["addrs"] == ["203.0.113.9"]


@pytest.mark.parametrize("listener", ["listener", "stream"])
async def test_a_full_gateway_answers_503_without_reading(listener):
    gw = G.Gateway("127.0.0.1:1", "10.213", [443])
    gw.active = G.MAX_PROXY
    if listener == "listener":
        server = G.ProxyListener(gw, "127.0.0.1", 0)
        port = server.sock.getsockname()[1]
    else:
        server, port = await _serve(gw, gw.proxy)
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        data = await asyncio.wait_for(reader.read(), 5)
        writer.close()
    finally:
        server.close()
        await server.wait_closed()
    # The same refusal as a rate limit: 503 + Retry-After, one throttled count, no name.
    assert data == G.THROTTLED_REPLY and gw.rejected == 1 and gw.active == G.MAX_PROXY
    assert [(r["kind"], r["host"], r["outcome"], r["conns"]) for r in _rows(gw)] == [
        ("proxy", "(other)", "throttled", 1)]
    assert gw.apps.apps == {}, "a full pool spent the app's rate tokens"


def test_the_pool_is_shared_and_exhaustion_is_decided_at_accept():
    """Two apps fill the gateway-wide pool between them; a third app is refused
    at accept with a throttled count on its own row, and gets in as soon as
    one connection ends."""
    unlimited = G.AppAdmission(rate=1e9, burst=10**9, total_rate=1e9, total_burst=10**9, monotonic=_Clock())
    gw = G.Gateway("127.0.0.1:1", "10.213", [443], admission=unlimited)
    idents = {f"10.213.{n}.254": (f"app{n}", f"{n:016x}", "1.0", "") for n in (1, 2, 3)}
    gw.map.lookup = idents.get
    a, b, c = idents
    got = [gw.admit_app(a) for _ in range(G.APP_MAX_PROXY + 1)]
    assert got == [True] * G.APP_MAX_PROXY + [False], "an app held more than its share"
    assert all(gw.admit_app(b) for _ in range(G.MAX_PROXY - G.APP_MAX_PROXY))
    assert gw.active == G.MAX_PROXY and gw.stats()["pool_full"] == 1
    assert not gw.admit_app(c) and not gw.admit_app(b)
    assert (gw.rejected, gw.apps.throttled) == (2, 1)
    assert gw.stats()["pool_full"] == 1, "a refusal at a full pool isn't a new fill"
    assert c not in gw.apps.apps, "a pool refusal spent the third app's tokens"
    rows = {r["app"]: r["conns"] for r in _rows(gw) if r["outcome"] == "throttled"}
    assert rows == {"app1": 1, "app2": 1, "app3": 1}
    gw.release_app(a)
    assert gw.stats()["pool_full"] == 1
    assert gw.admit_app(c) and gw.active == G.MAX_PROXY
    assert gw.stats()["pool_full"] == 2, "filling it again is counted again"


async def test_a_full_proxy_pool_never_starves_the_broker_relay():
    """Outbound traffic can fill the proxy pool; every app's hub calls still go through."""
    async def echo(reader, writer):
        writer.write(b"broker:" + await reader.read(5))
        await writer.drain()
        writer.close()
    assert G.MAX_PROXY + G.MAX_RELAY == G.MAX_CONNECTIONS
    broker, bport = await _serve(None, echo)
    gw = G.Gateway(f"127.0.0.1:{bport}", "10.213", [443])
    gw.active = G.MAX_PROXY
    relay, rport = await _serve(gw, gw.relay)
    async with broker, relay:
        assert await _request(rport, b"hello") == b"broker:hello"
        for _ in range(100):  # the first relay's handler has ended
            if gw.relay_active == 0:
                break
            await asyncio.sleep(0.02)
        assert gw.relay_active == 0
        gw.relay_active = G.MAX_RELAY
        try:
            refused = await _request(rport, b"hello")
        except ConnectionResetError:
            refused = b""
        assert refused == b"", "a full relay pool still reached the broker"
    assert (gw.rejected, gw.relay_rejected) == (0, 1)
    assert gw.stats()["relay_rejected"] == 1


async def test_server_first_bytes_are_not_delayed_under_load(monkeypatch):
    """§4.7: a server that speaks first (no ClientHello ever comes) gets its
    first byte to the app with < 50 ms added, with the proxy pool full of other
    held tunnels; the SNI wait never holds the remote's bytes."""
    import resource
    import time

    # Four descriptors per held tunnel in this one process (app, gateway x2, remote).
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    want = 4096 if hard == resource.RLIM_INFINITY else min(hard, 4096)
    if soft < want:
        resource.setrlimit(resource.RLIMIT_NOFILE, (want, hard))
    held_n = min(G.MAX_PROXY - 1, (max(soft, want) - 64) // 4)
    async def banner(reader, writer):
        writer.write(b"220 hello\r\n")
        await writer.drain()
        await reader.read()
        writer.close()
    up, up_port = await _serve(None, banner)

    async def vetted(host, port, allowed):
        r, w = await asyncio.open_connection("127.0.0.1", up_port)
        return r, w, "203.0.113.9"
    monkeypatch.setattr(G, "proxy_allowed_from", lambda local, prefix: True)
    monkeypatch.setattr(G, "open_vetted", vetted)
    # One test client stands in for many apps: lift the per-app limits.
    unlimited = G.AppAdmission(rate=1e9, burst=10**9, cap=10**9, total_rate=1e9, total_burst=10**9)
    gw = G.Gateway("127.0.0.1:1", "10.213", [443], admission=unlimited)
    server, port = await _serve(gw, gw.proxy)
    held, added = [], []
    async with server, up:
        for _ in range(held_n):
            r, w = await asyncio.open_connection("127.0.0.1", port)
            w.write(b"CONNECT busy.example.com:443 HTTP/1.1\r\n\r\n")
            held.append((r, w))
        for r, _w in held:
            await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 5)
        assert gw.active == held_n
        for _ in range(20):
            t = time.perf_counter()
            r, w = await asyncio.open_connection("127.0.0.1", up_port)
            await asyncio.wait_for(r.readline(), 5)
            direct = time.perf_counter() - t
            w.close()
            t = time.perf_counter()
            r, w = await asyncio.open_connection("127.0.0.1", port)
            w.write(b"CONNECT smtp.example.com:443 HTTP/1.1\r\n\r\n")
            await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 5)
            first = await asyncio.wait_for(r.readline(), 5)
            proxied = time.perf_counter() - t
            w.close()
            assert first == b"220 hello\r\n"
            added.append((proxied - direct) * 1000)
        for _r, w in held:
            w.close()
        await asyncio.sleep(0.05)
    added.sort()
    print(f"\nserver-first added latency with {held_n} tunnels held: p50 {added[10]:.2f} ms max {added[-1]:.2f} ms")
    assert added[-1] < 50, added


class _Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def test_an_app_gets_its_burst_then_its_rate():
    clock = _Clock()
    a = G.AppAdmission(rate=10, burst=5, cap=100, monotonic=clock)
    assert [a.admit("10.213.1.254") for _ in range(6)] == [True] * 5 + [False]
    clock.t += 0.1  # one token back
    assert a.admit("10.213.1.254") and not a.admit("10.213.1.254")
    assert a.throttled == 2
    assert a.admit("10.213.2.254"), "one app's limit throttled another app"


def test_all_apps_together_are_held_to_the_gateway_rate():
    clock = _Clock()
    a = G.AppAdmission(rate=10, burst=5, cap=100, total_rate=10, total_burst=8, monotonic=clock)
    got = [a.admit(ip) for ip in ("a", "b") for _ in range(5)]
    assert got == [True] * 8 + [False] * 2 and (a.throttled, a.throttled_total) == (0, 2)
    clock.t += 0.1  # one token back in each bucket
    assert a.admit("b") and not a.admit("c")
    assert a.apps["b"][1] == 4, "a gateway-wide refusal still took the app's token or slot"
    assert G.TOTAL_RATE >= G.APP_RATE


def test_an_app_cannot_hold_more_than_its_share_of_the_pool():
    a = G.AppAdmission(rate=1e9, burst=10**9, cap=3, total_rate=1e9, total_burst=10**9, monotonic=_Clock())
    assert [a.admit("x") for _ in range(4)] == [True, True, True, False]
    a.release("x")
    assert a.admit("x") and not a.admit("x")
    assert G.APP_MAX_PROXY * 2 <= G.MAX_PROXY


def test_idle_apps_are_swept_so_the_table_stays_bounded():
    clock = _Clock()
    a = G.AppAdmission(rate=10, burst=5, cap=100, monotonic=clock)
    a.admit("idle")
    a.release("idle")
    a.admit("busy")  # still holds a connection
    clock.t += a.SWEEP + 1
    a.admit("other")
    assert set(a.apps) == {"busy", "other"}


@pytest.mark.parametrize("listener", ["listener", "stream"])
async def test_a_throttled_app_gets_503_before_anything_is_read(monkeypatch, listener):
    clock = _Clock()
    gw = G.Gateway("127.0.0.1:1", "10.213", [443],
                   admission=G.AppAdmission(rate=1, burst=1, cap=10, monotonic=clock))
    opened = []

    async def vetted(host, port, allowed):
        opened.append(host)
        raise G.Denied(502, "unresolved", "unresolved")
    monkeypatch.setattr(G, "proxy_allowed_from", lambda local, prefix: True)
    monkeypatch.setattr(G, "open_vetted", vetted)
    admitted = []
    inner = gw.proxy_admitted

    async def counting(reader, writer, local):
        admitted.append(local)
        await inner(reader, writer, local)
    gw.proxy_admitted = counting
    if listener == "listener":  # what serve() runs
        server = G.ProxyListener(gw, "127.0.0.1", 0)
        port = server.sock.getsockname()[1]
    else:
        server, port = await _serve(gw, gw.proxy)
    try:
        first = await _request(port, b"CONNECT a.example.com:443 HTTP/1.1\r\n\r\n")
        # No request is sent: the refusal can't depend on reading one.
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        second = await asyncio.wait_for(reader.read(), 5)
        writer.close()
    finally:
        server.close()
        await server.wait_closed()
    assert first.startswith(b"HTTP/1.1 502") and second.startswith(b"HTTP/1.1 503")
    assert opened == ["a.example.com"] and gw.apps.throttled == 1
    assert (gw.active, gw.rejected, gw.stats()["throttled"]) == (0, 0, 1)
    assert gw.apps.apps["127.0.0.1"][1] == 0, "a finished connection still counts against its app"
    assert b"Retry-After: 1\r\n" in second and second == G.THROTTLED_REPLY
    assert admitted == ["127.0.0.1"], "a throttled connection reached the proxy handler"
    throttled = [r for r in _rows(gw) if r["outcome"] == "throttled"]
    assert [(r["kind"], r["host"], r["sni"], r["port"], r["conns"]) for r in throttled] == [
        ("proxy", "(other)", "(other)", 0, 1)], "the app's refusal is one count, never a name"


async def _ctl(gw, method, path, body=None, token=TOKEN):
    server, port = await _serve(gw, gw.control)
    payload = json.dumps(body).encode() if body is not None else b""
    auth = f"Authorization: Bearer {G.control_bearer(token)}\r\n" if token else ""
    async with server:
        data = await _request(port, f"{method} {path} HTTP/1.1\r\nHost: x\r\n{auth}"
                                    f"Content-Length: {len(payload)}\r\n\r\n".encode() + payload)
    head, _, rest = data.partition(b"\r\n\r\n")
    return int(head.split()[1]), json.loads(rest or b"{}")


ENTRY = {"app": "weather", "install": "0123456789abcdef", "version": "1.0.0", "digest": "", "mac": MAC}


async def test_the_control_port_needs_the_bearer():
    from bdh_supervisor import egress as E
    gw = G.Gateway("127.0.0.1:1", "10.213", [443], control_net="127.0.0.0/8", token=TOKEN,
                   slotmap=E.SlotMap(Ifaces()))
    assert (await _ctl(gw, "PUT", "/slots", {"gen": 1, "slots": {}}, token=None))[0] == 401
    assert (await _ctl(gw, "PUT", "/slots", {"gen": 1, "slots": {}}, token="bdhgw1_" + "x" * 43))[0] == 401
    assert (await _ctl(gw, "GET", "/nope"))[0] == 404
    assert (await _ctl(gw, "PUT", "/slots", {"gen": 2, "slots": {"10.213.3.254": ENTRY}})) == (
        200, {"ok": True, "gen": 2})
    assert gw.map.lookup("10.213.3.254")[0] == "weather"
    assert (await _ctl(gw, "PUT", "/slots", {"gen": 1, "slots": {}})) == (409, {"ok": False, "gen": 2})
    assert (await _ctl(gw, "PUT", "/slots", {"gen": 3, "slots": {"10.213.3.254": {"app": "X"}}}))[0] == 400
    assert (await _ctl(gw, "DELETE", "/slots/10.213.3.254")) == (200, {"ok": True, "removed": True})
    status, stats = await _ctl(gw, "GET", "/stats")
    assert status == 200 and stats["map_gen"] == 2 and stats["mapped"] == 0
    assert TOKEN not in json.dumps(stats)


async def test_without_a_token_the_control_port_only_answers_ready():
    gw = G.Gateway("127.0.0.1:1", "10.213", [443], control_net="127.0.0.0/8")
    assert (await _ctl(gw, "PUT", "/slots", {"gen": 1, "slots": {}}, token=""))[0] == 401
    assert gw.reporter is None


async def test_reports_reach_the_broker_with_the_token():
    got = []

    async def broker(reader, writer):
        head = await reader.readuntil(b"\r\n\r\n")
        length = int([h for h in head.decode().split("\r\n") if h.lower().startswith("content-length")][0]
                     .split(":")[1])
        got.append((head.decode(), json.loads(await reader.readexactly(length))))
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
        await writer.drain()
        writer.close()
    server, port = await _serve(None, broker)
    gw = G.Gateway(f"127.0.0.1:{port}", "10.213", [443], token=TOKEN, rev="r9")
    gw.rec.event(("weather", "0123456789abcdef", "1.0.0", ""), "connect", "example.com", "", 443, "unresolved")
    async with server:
        await gw.reporter.flush(3)
    (head, env), = got
    assert head.startswith("POST /_broker/rpc/gateway.egress_report HTTP/1.1")
    assert f"Authorization: Bearer {TOKEN}" in head
    assert env["rev"] == "r9" and env["rows"][0]["host"] == "example.com" and "stats" in env


# -- what the proxy logs (never names or request text) ---------------------------------

SECRET_HOST = "exfil-target.example.com"


@pytest.mark.parametrize("payload", [
    f"CONNECT {SECRET_HOST}:25 HTTP/1.1\r\n\r\n".encode(),
    f"GET http://{SECRET_HOST}/q?token=hunter2 HTTP/1.1\r\nHost: {SECRET_HOST}\r\n\r\n".encode(),
    f"GET http://{SECRET_HOST}/q?token=hunter2 HTTP/1.1\r\nHost: bad host!\r\n\r\n".encode(),
    f"CONNECT {SECRET_HOST}:443?token=hunter2 HTTP/1.1\r\n\r\n".encode(),
    f"BREW {SECRET_HOST} token=hunter2\r\n\r\n".encode(),
])
async def test_logs_carry_no_destination_or_request_text(monkeypatch, caplog, payload):
    async def unresolved(host, port, allowed):
        raise G.Denied(502, f"cannot resolve {host}", "unresolved")
    monkeypatch.setattr(G, "proxy_allowed_from", lambda local, prefix: True)
    monkeypatch.setattr(G, "open_vetted", unresolved)
    caplog.set_level("DEBUG", logger=G.log.name)
    caplog.set_level("DEBUG", logger=G.E.log.name)
    gw = G.Gateway("127.0.0.1:1", "10.213", [80, 443])
    server, port = await _serve(gw, gw.proxy)
    async with server:
        data = await _request(port, payload)
    assert data.startswith(b"HTTP/1.1 4") or data.startswith(b"HTTP/1.1 5")
    text = caplog.text
    assert caplog.records and "exfil" not in text and "hunter2" not in text and "token" not in text


async def test_a_malformed_host_header_is_a_bounded_400(monkeypatch):
    monkeypatch.setattr(G, "proxy_allowed_from", lambda local, prefix: True)

    async def never(*a):
        raise AssertionError("a request with a bad Host was forwarded")
    monkeypatch.setattr(G, "open_vetted", never)
    gw = G.Gateway("127.0.0.1:1", "10.213", [80, 443])
    server, port = await _serve(gw, gw.proxy)
    bad_hosts = [b"bad host!", b"example.com:\xd9\xa8\xd9\xa0", b"x" * 3000, b"[::1", b"a..b", b""]
    async with server:
        for bad in bad_hosts:
            data = await _request(port, b"GET http://example.com/ HTTP/1.1\r\nHost: " + bad + b"\r\n\r\n")
            assert data.startswith(b"HTTP/1.1 400"), bad
            assert len(data) < 256 and bad not in data.split(b"\r\n\r\n", 1)[1] or not bad
    rows = _rows(gw)
    assert {r["outcome"] for r in rows} == {"bad_request"} and {r["host"] for r in rows} == {N_INVALID}


N_INVALID = G.N.INVALID


async def test_rewrite_absolute_refuses_a_bad_host():
    for bad in ("bad host!", "example.com:\u0668\u0660", "a..b"):
        with pytest.raises(G.Denied) as info:
            G.rewrite_absolute("GET", "http://example.com/", "HTTP/1.1", [f"Host: {bad}"])
        assert info.value.status == 400


@pytest.mark.parametrize("line", [b"Host", b"Host example.com", b"host"])
async def test_a_host_line_with_no_colon_is_a_clean_400_and_close(monkeypatch, line):
    monkeypatch.setattr(G, "proxy_allowed_from", lambda local, prefix: True)

    async def never(*a):
        raise AssertionError("a request with a malformed header was forwarded")
    monkeypatch.setattr(G, "open_vetted", never)
    gw = G.Gateway("127.0.0.1:1", "10.213", [80, 443])
    server, port = await _serve(gw, gw.proxy)
    async with server:
        # _request reads to EOF: the gateway answers and closes.
        data = await asyncio.wait_for(
            _request(port, b"GET http://example.com/ HTTP/1.1\r\n" + line + b"\r\n\r\n"), 5)
    assert data.startswith(b"HTTP/1.1 400") and len(data) < 256
    assert b"example.com" not in data
    assert [r["outcome"] for r in _rows(gw)] == ["bad_request"]
    with pytest.raises(G.Denied):
        G.parse_head(b"GET http://example.com/ HTTP/1.1\r\n" + line + b"\r\n\r\n")
    with pytest.raises(G.Denied):
        G.host_headers([line.decode()])


# -- stopping flushes what the gateway holds -------------------------------------------

async def test_sigterm_with_an_open_tunnel_flushes_the_pending_rows(monkeypatch):
    """A swap stops the old gateway with SIGTERM: its live tunnels are ended,
    their counts land in the table, and the last seal reaches the hub."""
    import os
    import signal

    from .test_egress import handshake, records, sni_ext

    got = []

    async def broker(reader, writer):
        head = await reader.readuntil(b"\r\n\r\n")
        length = int([h for h in head.decode().split("\r\n") if h.lower().startswith("content-length")][0]
                     .split(":")[1])
        got.append(json.loads(await reader.readexactly(length)))
        reply = json.dumps({"ok": True, "result": {"ack": got[-1]["seq"]}}).encode()
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(reply) + reply)
        await writer.drain()
        writer.close()

    async def upstream(reader, writer):
        await reader.read(4096)
        writer.write(b"y" * 100)
        await writer.drain()
        await reader.read()                # a long-lived tunnel, until the gateway ends it
        writer.close()
    bsrv, bport = await _serve(None, broker)
    usrv, uport = await _serve(None, upstream)

    async def vetted(host, port, allowed):
        r, w = await asyncio.open_connection("127.0.0.1", uport)
        return r, w, "203.0.113.9"
    monkeypatch.setattr(G, "proxy_allowed_from", lambda local, prefix: True)
    monkeypatch.setattr(G, "open_vetted", vetted)
    gw = G.Gateway(f"127.0.0.1:{bport}", "10.213", [443], control_net="127.0.0.0/8", token=TOKEN)
    gw.rec.event(("weather", "0123456789abcdef", "1.0.0", ""), "connect", "pending.example.com", "", 443,
                 "unresolved")
    socks = [socket.socket() for _ in range(3)]
    for s_ in socks:
        s_.bind(("127.0.0.1", 0))
    ports = [s_.getsockname()[1] for s_ in socks]
    for s_ in socks:
        s_.close()
    async with bsrv, usrv:
        task = asyncio.create_task(G.serve(ports[0], ports[1], gw, ports[2]))
        for _ in range(100):
            try:
                reader, writer = await asyncio.open_connection("127.0.0.1", ports[1])
                break
            except OSError:
                await asyncio.sleep(0.02)
        writer.write(b"CONNECT api.example.com:443 HTTP/1.1\r\n\r\n")
        await reader.readuntil(b"\r\n\r\n")
        writer.write(records(handshake(sni_ext("api.example.com"))))
        await writer.drain()
        assert await reader.readexactly(100) == b"y" * 100
        started = asyncio.get_running_loop().time()
        os.kill(os.getpid(), signal.SIGTERM)
        await asyncio.wait_for(task, 10)
        took = asyncio.get_running_loop().time() - started
        writer.close()
    assert took < G.CLOSE_GRACE + G.FLUSH_BUDGET + 1
    rows = [r for env in got for r in env["rows"]]
    hosts = {r["host"]: r for r in rows}
    assert "pending.example.com" in hosts
    tunnel = hosts["api.example.com"]
    assert tunnel["sni"] == "api.example.com" and tunnel["conns"] == 1 and tunnel["down"] == 100


class _Transport:
    def __init__(self, sock="s"):
        self.sock, self.aborted, self.closing = sock, 0, False

    def get_extra_info(self, name):
        return self.sock if name == "socket" else None

    def is_closing(self):
        return self.closing

    def abort(self):
        self.aborted += 1
        self.closing = True


class _Writer:
    def __init__(self, transport):
        self.transport = transport


class _LookClock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


def _sweeps(lv, clock, looks, every=G.LIVENESS_EVERY):
    """One sweep per ``looks`` entry (sock -> Look), ``every`` seconds apart."""
    for seen in looks:
        lv.look = lambda sock, seen=seen: seen.get(sock)
        lv.sweep()
        clock.now += every


ANSWERED = G.Look(False, 0, 0.0)


def _silent_tries(n, rise=True):
    """``n`` looks LIVENESS_EVERY apart of a socket nobody answers: the kernel
    tries again every look if ``rise``, else its one try stays unanswered."""
    return [G.Look(False, (i + 1) if rise else 1, 1.0 + i * G.LIVENESS_EVERY) for i in range(n)]


SPAN = int(G.LIVENESS_SILENCE / G.LIVENESS_EVERY) + 1  # looks that cover LIVENESS_SILENCE


def test_liveness_cuts_a_peer_silent_for_the_whole_window_with_tries_rising():
    """Unanswered on every look for LIVENESS_SILENCE, nothing back from the
    peer in that time, and the kernel's tries rising: gone, aborted with its
    upstream. One look short of the window: kept."""
    clock, gone, up = _LookClock(), _Transport("gone"), _Transport("up")
    lv = G.Liveness(clock=clock)
    lv.watch(_Writer(gone))
    lv.link(_Writer(gone), _Writer(up))
    _sweeps(lv, clock, [{"gone": s} for s in _silent_tries(SPAN - 1)])
    assert (gone.aborted, up.aborted, lv.gone) == (0, 0, 0)
    _sweeps(lv, clock, [{"gone": G.Look(False, SPAN + 1, SPAN * G.LIVENESS_EVERY + 1)}])
    assert (gone.aborted, up.aborted, lv.gone) == (1, 1, 1)
    assert lv.watched == {}  # an aborted socket isn't looked at again


def test_liveness_keeps_a_peer_through_an_outage_it_recovers_from():
    """A transient interruption: the retries go unanswered for a while, then
    one is answered (the try count drops to 0). Repeated outages, each shorter
    than LIVENESS_SILENCE, are never added up."""
    clock, t = _LookClock(), _Transport("t")
    lv = G.Liveness(clock=clock)
    lv.watch(_Writer(t))
    for _ in range(5):
        _sweeps(lv, clock, [{"t": s} for s in _silent_tries(SPAN - 2)] + [{"t": ANSWERED}])
    assert (t.aborted, lv.gone) == (0, 0)


def test_liveness_keeps_a_peer_whose_one_lost_answer_waits_for_the_next_probe():
    """One probe's answer lost on a backed-off zero window: the next probe is
    up to TCP_RTO_MAX away, so the try count stays at 1 and the silence grows.
    No second try went unanswered: kept, however long."""
    clock, t = _LookClock(), _Transport("t")
    lv = G.Liveness(clock=clock)
    lv.watch(_Writer(t))
    _sweeps(lv, clock, [{"t": s} for s in _silent_tries(4 * SPAN, rise=False)])
    assert (t.aborted, lv.gone) == (0, 0)


def test_liveness_needs_the_silence_from_the_peer_not_just_the_looks():
    """Unanswered on every look for the window with tries rising, but the peer
    did answer in between (tcpi_last_ack_recv is short: each try is a new one
    after an answer): kept. An idle socket's long silence with a fresh probe
    in flight, on fewer looks than the window: kept."""
    clock, busy, idle = _LookClock(), _Transport("busy"), _Transport("idle")
    lv = G.Liveness(clock=clock)
    for t in (busy, idle):
        lv.watch(_Writer(t))
    _sweeps(lv, clock, [{"busy": G.Look(False, i + 1, 0.5), "idle": ANSWERED} for i in range(2 * SPAN)])
    _sweeps(lv, clock, [{"busy": ANSWERED, "idle": G.Look(False, 1 + i, 60.0 + i)} for i in range(SPAN - 1)])
    assert (busy.aborted, idle.aborted, lv.gone) == (0, 0, 0)


def test_liveness_cuts_a_socket_the_kernel_gave_up_on_at_once():
    """TCP_CLOSE on a transport still open (the loop wasn't reading it, so it
    never heard): aborted on the first look, with its upstream. A closing
    transport and one the kernel can't say anything about are left alone."""
    clock = _LookClock()
    dead, up, closing, unknown = _Transport("dead"), _Transport("up"), _Transport("c"), _Transport("u")
    closing.closing = True
    lv = G.Liveness(clock=clock)
    for t in (dead, closing, unknown):
        lv.watch(_Writer(t))
    lv.link(_Writer(dead), _Writer(up))
    _sweeps(lv, clock, [{"dead": G.Look(True, 0, 0.0), "c": G.Look(True, 0, 0.0)}])
    assert (dead.aborted, up.aborted, closing.aborted, unknown.aborted, lv.gone) == (1, 1, 0, 0, 1)
    lv.forget(_Writer(closing))
    assert set(lv.watched) == {unknown}


def test_link_after_the_app_socket_went_takes_the_upstream_down():
    app, up = _Transport("app"), _Transport("up")
    lv = G.Liveness()
    lv.watch(_Writer(app))
    app.closing = True  # gone while upstream was being dialled
    lv.link(_Writer(app), _Writer(up))
    assert up.aborted == 1


async def test_a_healthy_app_socket_has_keepalive_and_nothing_unanswered():
    """On a real socket: KEEPALIVE is set, and a peer that answers leaves
    nothing unanswered (TCP_INFO is read, not guessed)."""
    got = asyncio.Event()
    seen = {}

    async def accept(reader, writer):
        lv = G.Liveness()
        lv.watch(writer)
        sock = writer.transport.get_extra_info("socket")
        seen["keepalive"] = (sock.getsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE),
                             sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE),
                             sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL),
                             sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT))
        writer.write(b"x" * 1000)
        await writer.drain()
        await asyncio.sleep(0.2)
        seen["look"] = G.look(sock)
        got.set()
        writer.close()

    server = await asyncio.start_server(accept, "127.0.0.1", 0)
    async with server:
        r, w = await asyncio.open_connection("127.0.0.1", server.sockets[0].getsockname()[1])
        await asyncio.wait_for(got.wait(), 5)
        assert await r.read(1000)
        w.close()
    assert seen["keepalive"] == (1, *G.KEEPALIVE)
    assert seen["look"].closed is False and seen["look"].tries == 0
    assert 0.1 <= seen["look"].silent < 5  # the ACK of the 1000 bytes, ~0.2 s ago


def test_look_says_none_when_the_kernel_cannot_say():
    class NoInfo:
        def getsockopt(self, *a):
            raise OSError("no")
    assert G.look(NoInfo()) is None
    with socket.socket() as s:
        assert G.look(s).closed is True  # never connected: TCP_CLOSE


def _gone_when(flag):
    return lambda sock: G.Look(True, 0, 0.0) if flag["on"] else ANSWERED


async def _wait_for(cond, timeout=5):
    for _ in range(int(timeout / 0.02)):
        if cond():
            return True
        await asyncio.sleep(0.02)
    return cond()


async def test_a_tunnel_to_a_gone_app_gives_its_slot_back(monkeypatch):
    """The app side stops answering (here: ``look`` says so; on a real host,
    test_gateway_frees_the_slots_of_a_gone_app): the gateway aborts its
    socket, the tunnel ends both ways and the pool slot comes back."""
    up_closed = asyncio.Event()

    async def upstream(reader, writer):
        await reader.read()  # until the gateway closes its side
        up_closed.set()
        writer.close()
    up = await asyncio.start_server(upstream, "127.0.0.1", 0)
    up_port = up.sockets[0].getsockname()[1]

    async def public(host, port, loop=None):
        return [(socket.AF_INET, "127.0.0.1")]
    monkeypatch.setattr(G, "resolve_public", public)
    monkeypatch.setattr(G, "proxy_allowed_from", lambda local, prefix: True)
    gw = G.Gateway("127.0.0.1:1", "10.213", [up_port])
    gone = {"on": False}
    gw.liveness = G.Liveness(every=0.05, look=_gone_when(gone))
    listener = G.ProxyListener(gw, "127.0.0.1", 0)
    watching = asyncio.create_task(gw.liveness.run())
    r, w = await asyncio.open_connection("127.0.0.1", listener.sock.getsockname()[1])
    try:
        async with up:
            w.write(f"CONNECT stream.example.com:{up_port} HTTP/1.1\r\n\r\n".encode())
            assert (await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 5)).startswith(b"HTTP/1.1 200")
            await asyncio.sleep(0.3)
            assert gw.active == 1 and gw.liveness.gone == 0  # answering: kept
            gone["on"] = True
            await asyncio.wait_for(up_closed.wait(), 5)
            assert await _wait_for(lambda: gw.active == 0)
            assert gw.liveness.gone == 1 and gw.liveness.watched == {}
            assert gw.stats()["gone"] == 1
    finally:
        watching.cancel()
        w.close()
        listener.close()
        await listener.wait_closed()


async def test_a_relay_to_a_gone_app_gives_its_slot_back():
    broker_closed = asyncio.Event()

    async def broker(reader, writer):
        await reader.read()
        broker_closed.set()
        writer.close()
    b = await asyncio.start_server(broker, "127.0.0.1", 0)
    gw = G.Gateway(f"127.0.0.1:{b.sockets[0].getsockname()[1]}", "10.213", [443])
    gone = {"on": False}
    gw.relay_liveness = G.Liveness(every=0.05, look=_gone_when(gone))
    watching = asyncio.create_task(gw.relay_liveness.run())
    relay = await asyncio.start_server(gw.relay, "127.0.0.1", 0)
    try:
        async with b, relay:
            r, w = await asyncio.open_connection("127.0.0.1", relay.sockets[0].getsockname()[1])
            assert await _wait_for(lambda: gw.relay_active == 1)
            await asyncio.sleep(0.2)
            assert gw.relay_active == 1 and gw.relay_liveness.gone == 0
            gone["on"] = True
            await asyncio.wait_for(broker_closed.wait(), 5)
            assert await _wait_for(lambda: gw.relay_active == 0)
            assert gw.stats()["relay_gone"] == 1
            w.close()
    finally:
        watching.cancel()


# An upstream that never reads, made the same on every host. Loopback's MTU is
# 64 KiB, so by default every buffer here (the gateway's 4 KiB app socket and
# 8 KiB upstream send buffer, a small receive buffer) is smaller than one
# segment: the sender then
# moves a sub-segment at a time, paced by the receiver's delayed ACKs, whose
# timing differs between hosts and kernels, and the upload can take many
# seconds to back up, or never stays backed up for long. Both ends the test
# owns use a real link's MSS instead (TCP_MAXSEG on the sink's listening
# socket and on the app's socket before connect, so each leg moves full
# segments that are ACKed at once, as on the app bridge), and every buffer is set
# explicitly (which also turns autotuning off: the relay's send buffer would
# otherwise grow to tcp_wmem's max, megabytes on some hosts). What the upstream
# can take is then a few hundred KiB, moved in milliseconds anywhere.
LINK_MSS = 1460
SINK_RCVBUF = 64 * 1024
BLOCKED_HOLD = 1.0  # seconds the upload must stay parked before the app "goes"
BLOCKED_DEADLINE = 30.0  # a slow, shared runner gets there in well under a second


async def _app_connect(port):
    """The app's connection to the gateway, with a real link's MSS."""
    sock = socket.socket()
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG, LINK_MSS)
    sock.setblocking(False)
    await asyncio.get_running_loop().sock_connect(sock, ("127.0.0.1", port))
    return await asyncio.open_connection(sock=sock)


class _Sink:
    """An upstream end that accepts the connection and then never reads or
    writes (a plain socket: no event-loop reader takes anything off it), so
    the gateway's upload ends up waiting in drain() and its download in
    read(). It says whether the gateway's side was closed once asked."""

    def __init__(self):
        self.conns, self.listen, self.accepting = [], None, None

    async def start(self):
        self.listen = socket.socket()
        # Accepted sockets inherit both; the MSS goes out in the SYN-ACK.
        self.listen.setsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG, LINK_MSS)
        self.listen.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, SINK_RCVBUF)
        self.listen.bind(("127.0.0.1", 0))
        self.listen.listen()
        self.listen.setblocking(False)
        self.accepting = asyncio.create_task(self._accept())
        return self.listen.getsockname()[1]

    async def _accept(self):
        loop = asyncio.get_running_loop()
        while True:
            conn, _addr = await loop.sock_accept(self.listen)
            self.conns.append(conn)

    def rcvbuf(self):
        return self.conns[0].getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF) if self.conns else None

    def mss(self):
        return self.conns[0].getsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG) if self.conns else None

    async def closed(self, timeout=5):
        """Read everything left; True once the gateway's side ended (EOF or reset)."""
        loop = asyncio.get_running_loop()
        try:
            async with asyncio.timeout(timeout):
                while await loop.sock_recv(self.conns[0], 1 << 20):
                    pass
        except TimeoutError:
            return False
        except ConnectionError:
            pass
        return True

    def stop(self):
        """Reset every connection (a gateway pump still parked on one, as
        in a negative control, ends) and stop listening."""
        self.accepting.cancel()
        for conn in self.conns:
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            conn.close()
        self.listen.close()


async def _flood(w, stop, sent):
    """The app's upload, until the gateway stops taking it."""
    chunk = b"u" * 65536
    try:
        while not stop.is_set():
            w.write(chunk)
            sent["bytes"] = sent.get("bytes", 0) + len(chunk)
            await w.drain()
    except ConnectionError:
        pass


def _upstream(monkeypatch):
    """The gateway's upstream writer of the next splice (relay and proxy
    alike). Its send buffer is set to the proxy's own TUNNEL_SOCKBUF before a
    byte moves, so the relay's is fixed too (no autotuning)."""
    seen = {}
    real = G.splice

    async def spy(r1, w1, r2, w2, *args, **kwargs):
        w2.transport.get_extra_info("socket").setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, G.TUNNEL_SOCKBUF)
        seen["uw"] = w2
        return await real(r1, w1, r2, w2, *args, **kwargs)
    monkeypatch.setattr(G, "splice", spy)
    return seen


async def _blocked(seen, sink, sent, hold=BLOCKED_HOLD, deadline=BLOCKED_DEADLINE):
    """(True, ...) once the gateway's upstream write buffer has stayed above
    its high mark for ``hold`` seconds: the upstream takes nothing more, so
    the upload pump is parked in ``uw.drain()``, where an abort of the app
    socket alone never reaches it. Otherwise (False, what was seen), so a
    host where it never happens says why."""
    loop = asyncio.get_running_loop()
    end = loop.time() + deadline
    since, peak, resets = None, 0, 0
    while loop.time() < end:
        uw = seen.get("uw")
        size = uw.transport.get_write_buffer_size() if uw is not None else 0
        peak = max(peak, size)
        if uw is not None and size > uw.transport.get_write_buffer_limits()[1]:
            since = since or loop.time()
            if loop.time() - since >= hold:
                return True, None
        elif since is not None:
            since, resets = None, resets + 1
        await asyncio.sleep(0.02)
    sock = seen["uw"].transport.get_extra_info("socket") if "uw" in seen else None
    return False, {
        "flooded": sent.get("bytes", 0), "peak_buffer": peak, "resets": resets,
        "upstream_sndbuf": sock and sock.getsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF),
        "sink_rcvbuf": sink.rcvbuf(), "sink_mss": sink.mss(),
    }


async def test_a_tunnel_to_a_gone_app_with_its_upload_blocked_upstream_ends_both_ways(monkeypatch):
    """The upload waits in upstream drain() (the remote reads nothing) and the
    download waits for an upstream read (the remote sends nothing), so
    neither pump sees the app socket's abort: liveness takes the upstream
    down too, the slot comes back and the remote sees the end."""
    sink = _Sink()
    port = await sink.start()
    seen = _upstream(monkeypatch)

    async def public(host, port, loop=None):
        return [(socket.AF_INET, "127.0.0.1")]
    monkeypatch.setattr(G, "resolve_public", public)
    monkeypatch.setattr(G, "proxy_allowed_from", lambda local, prefix: True)
    gw = G.Gateway("127.0.0.1:1", "10.213", [port])
    gone = {"on": False}
    gw.liveness = G.Liveness(every=0.05, look=_gone_when(gone))
    listener = G.ProxyListener(gw, "127.0.0.1", 0)
    watching = asyncio.create_task(gw.liveness.run())
    stop, sent = asyncio.Event(), {}
    r, w = await _app_connect(listener.sock.getsockname()[1])
    flooding = None
    try:
        w.write(f"CONNECT sink.example.com:{port} HTTP/1.1\r\n\r\n".encode())
        assert (await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 5)).startswith(b"HTTP/1.1 200")
        flooding = asyncio.create_task(_flood(w, stop, sent))
        ok, saw = await _blocked(seen, sink, sent)
        assert ok, ("the upload never backed up", saw)
        assert gw.active == 1 and len(sink.conns) == 1
        gone["on"] = True
        assert await _wait_for(lambda: gw.active == 0), ("the slot is still held", gw.stats())
        assert gw.liveness.gone == 1
        assert await sink.closed(), "the upstream connection is still open"
    finally:
        stop.set()
        watching.cancel()
        w.transport.abort()
        if flooding:
            await asyncio.gather(flooding, return_exceptions=True)
        sink.stop()
        listener.close()
        await asyncio.wait_for(listener.wait_closed(), 5)


async def test_a_relay_to_a_gone_app_with_its_upload_blocked_upstream_ends_both_ways(monkeypatch):
    sink = _Sink()
    port = await sink.start()
    seen = _upstream(monkeypatch)
    gw = G.Gateway(f"127.0.0.1:{port}", "10.213", [443])
    gone = {"on": False}
    gw.relay_liveness = G.Liveness(every=0.05, look=_gone_when(gone))
    watching = asyncio.create_task(gw.relay_liveness.run())
    relay = await asyncio.start_server(gw.relay, "127.0.0.1", 0)
    stop, sent = asyncio.Event(), {}
    r, w = await _app_connect(relay.sockets[0].getsockname()[1])
    flooding = asyncio.create_task(_flood(w, stop, sent))
    try:
        ok, saw = await _blocked(seen, sink, sent)
        assert ok, ("the upload never backed up", saw)
        assert gw.relay_active == 1 and len(sink.conns) == 1
        gone["on"] = True
        assert await _wait_for(lambda: gw.relay_active == 0), ("the slot is still held", gw.stats())
        assert gw.stats()["relay_gone"] == 1
        assert await sink.closed(), "the broker connection is still open"
    finally:
        stop.set()
        watching.cancel()
        w.transport.abort()
        await asyncio.gather(flooding, return_exceptions=True)
        sink.stop()
        relay.close()
