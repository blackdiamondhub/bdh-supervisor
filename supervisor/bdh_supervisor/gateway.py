"""The shared app gateway (runs in its own container, ``bdh-gateway``).

It sits on the ``bdh-egress`` bridge and joins every app's internal network,
which otherwise has no route anywhere. It offers apps exactly two things:

- port 8099: a TCP relay to the hub broker (``BDH_BROKER_TARGET``), so the
  app's ``BDH_BROKER_URL`` is ``http://<gateway ip on its network>:8099/_broker``.
  The broker authenticates every call with the app's token. It runs on its
  own thread and event loop (`RelayThread`), so proxy load can't queue it.
- port 3128: an HTTP proxy (``CONNECT`` and absolute-form ``http://``) for
  ``outbound`` apps only, i.e. connections that arrived on a ``.254`` address.
  Destinations must resolve to public addresses (no private, loopback,
  link-local, CGNAT, multicast or reserved ranges) on an allowed port
  (``BDH_EGRESS_PORTS``, default 80,443). The proxy connects to the address it
  checked, so DNS rebinding can't redirect it.

- port 3129: a control listener for the supervisor. It only answers
  connections that arrived on the gateway's own ``bdh-egress`` address
  (``BDH_GATEWAY_CONTROL_NET``); one that arrived on an app network address
  is closed unread. ``GET /ready`` is open (it says only the rev); ``PUT
  /slots``, ``DELETE /slots/<ip>`` and ``GET /stats`` need
  ``HMAC-SHA256(token, "control")`` as a bearer. The supervisor checks a
  replacement gateway at a spare egress address before swapping it in, then
  moves it to ``.254``: the listeners are bound to 0.0.0.0, so they keep
  serving across the move.

Connection report (``egress``): every proxied connection and refusal is
counted per app, host, TLS server_name and port (no payloads, paths or
headers), sealed into chunks and posted to the hub's
``gateway.egress_report`` with the gateway's own credential
(``BDH_GATEWAY_TOKEN``). Unsent chunks are held in memory only (bounded); a
restart loses them and the hub records the gap.
"""
import asyncio
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import signal
import socket
import sys
import threading
import time
from typing import NamedTuple

from . import egress as E
from . import egress_names as N

log = logging.getLogger("bdh.gateway")

MAX_HEAD = 16 * 1024
MAX_CONTROL_BODY = 256 * 1024
HEAD_TIMEOUT = 15
CONNECT_TIMEOUT = 15
# Admission: 320 connections in all, in two pools, so outbound traffic that
# fills the proxy can never starve any app's broker relay (its hub calls).
# The proxy pool is sized so that every tunnel stalled at once still fits the
# gateway's 64 MB (§4.7: memory.peak <= 48 MiB with 256 stalled downloads).
MAX_RELAY = 64
MAX_PROXY = 256
MAX_CONNECTIONS = MAX_RELAY + MAX_PROXY
# Per app (per gateway address): no app may hold more than half the proxy
# pool, and new proxy connections are rate limited, so one app churning
# connections can't take the shared gateway's CPU from the others' relays.
APP_MAX_PROXY = MAX_PROXY // 2
APP_RATE = 50.0  # new proxy connections a second, sustained
APP_BURST = 100
# Across all apps. A tunnel costs the gateway ~2 ms of CPU to set up (lookup,
# connect, ClientHello), so 100 a second keeps it well inside its 0.5 CPU.
TOTAL_RATE = 100.0
TOTAL_BURST = 200
WRITE_HWM = 64 * 1024  # the broker relay (at most MAX_RELAY of them)
# A proxied tunnel's buffers. Kernel socket buffers are charged to the
# gateway's cgroup; left alone, TCP autotuning grows them to MBs (200
# stalled downloads OOM-killed the gateway), so every tunnel socket's are
# fixed (which turns autotuning off). Everything a stalled app reader piles
# up behind (the app-side send buffer, the write high-water mark, the
# StreamReader, paused at 2x its limit) stays small.
#
# The download window over the internet is the one buffer that sets
# throughput (~ window / round trip; Sun Peaks sees 30-80 ms), and a
# stalled tunnel can have a whole window queued in the kernel. So it is
# granted, not fixed. The receive buffer is left alone until the connect
# has finished (a receive buffer set before it also clamps the window scale
# the SYN offers, which caps every later window at 64 KB), then set small
# with the window clamped to match; it stays small until the tunnel is
# moving bulk data and wins one of GRANTS (at most GRANTS_PER_APP per
# app); then its receive buffer and window clamp grow to UPSTREAM_RCVBUF /
# WINDOW_BIG. A grant is a memory reservation: it is held until the tunnel
# closes or its download has been idle GRANT_IDLE seconds (an empty kernel
# queue), even while the app reader is stalled, so at most GRANTS big
# windows can ever be queued at once. Uploads (app -> internet) are small
# for home apps and keep small buffers both ends.
UPSTREAM_RCVBUF = 128 * 1024  # the kernel doubles it: room for WINDOW_BIG
WINDOW_SMALL = 8 * 1024
WINDOW_BIG = 192 * 1024
GRANTS = 8  # 8 big windows queued at once is ~3 MiB of kernel memory
GRANTS_PER_APP = 4
GRANT_AFTER = 32 * 1024  # bytes down before a tunnel asks for a grant
GRANT_IDLE = 2.0
TCP_WINDOW_CLAMP = getattr(socket, "TCP_WINDOW_CLAMP", 10)
TUNNEL_SOCKBUF = 8 * 1024
# The app side is a local hop (sub-millisecond), so a small buffer costs no
# throughput; it is where a stalled app reader's bytes would pile up.
APP_SOCKBUF = 4 * 1024
# User-space bytes a stalled tunnel holds: the upstream StreamReader (paused
# at 2x TUNNEL_READ) plus the app-side write buffer (TUNNEL_HWM).
TUNNEL_READ = 4 * 1024
TUNNEL_HWM = 4 * 1024
HOP_HEADERS = {"proxy-connection", "proxy-authorization", "connection", "keep-alive"}
REPORT_PATH = "/_broker/rpc/gateway.egress_report"
FLUSH_BUDGET = 3.0
CLOSE_GRACE = 1.0
# An app that is gone (its container stopped and its network namespace torn
# down, or its network disconnected) can't answer for its sockets any more:
# no FIN, RST or ACK ever comes back. The gateway's side of such a socket
# would otherwise hold its pool slot until the kernel gives up, which for a
# zero-window peer (a stalled reader) is never without a user timeout, and
# for data in flight is ~15 minutes (tcp_retries2).
#
# TCP_USER_TIMEOUT can't tell gone from slow: it cuts a live reader that has
# kept its window shut longer than the timeout, though the reader acks every
# probe (measured on kernel 6.8: aborted at U + ~1 s). The app side is a
# local hop, so the gateway asks the kernel instead: every LIVENESS_EVERY
# seconds it reads each app-side socket's TCP_INFO (see ``look``). Idle
# sockets send keepalives (KEEPALIVE) so an idle gone app is found too.
#
# A socket is gone when the kernel has already given up on it (TCP_CLOSE: a
# socket the event loop isn't reading can't learn that by itself), or when
# all of this held on every look for LIVENESS_SILENCE seconds: a
# retransmission or window/keepalive probe was unanswered, nothing at all
# came back from the peer (tcpi_last_ack_recv), and the kernel tried again in
# that time and wasn't answered either (tcpi_retransmits/tcpi_probes rose).
# A live app's kernel answers in well under a millisecond (its CPU quota
# doesn't throttle the network stack), so only a path that stays silent that
# long is cut; a single lost answer is not (the try count doesn't rise until
# the next try, and that one is answered).
#
# The tradeoff, in numbers (local RTO 200 ms, doubling): data in flight is
# retried at ~0.2, 0.6, 1.4, 3.0, 6.2, 12.6, 25.4 s, so an outage on the
# app's link that ends within ~12 s is recovered by the 12.6 s retry, inside
# LIVENESS_SILENCE, and the connection lives on; a longer one is cut (TCP
# would have waited ~15 min). A stalled reader (zero window) or an idle
# socket is cut only if two probes in a row go unanswered, i.e. the outage
# spans a whole probe interval. The worst case is a zero-window socket whose
# probes are already i apart: two lost probes (at i and 3i) and an answer
# not before 7i > LIVENESS_SILENCE means i > ~2.9 s, so an outage shorter
# than ~8.5 s is survived whatever the socket was doing; a longer one may be
# cut, which is the price of freeing a gone app's slots in under a minute
# instead of TCP's ~15. How soon a gone app's sockets are found:
# data in flight in LIVENESS_SILENCE plus a look (~22 s); a zero window
# within two probes after the app went (probes back off, so up to twice
# TCP_RTO_MAX, 240 s, for a reader that had already been stalled for
# minutes); an idle socket at KEEPALIVE idle + LIVENESS_SILENCE plus a look
# (~52 s), before the kernel's own keepalive limit (idle + interval * count,
# 60 s).
LIVENESS_EVERY = 2.0
LIVENESS_SILENCE = 20.0
KEEPALIVE = (30, 5, 6)  # idle seconds, interval, count (the kernel's own limit)
TCP_INFO = getattr(socket, "TCP_INFO", 11)
TCP_CLOSE = 7


class Denied(Exception):
    def __init__(self, status, reason, outcome="bad_request"):
        super().__init__(reason)
        self.status = status
        self.reason = reason
        self.outcome = outcome


def public_address(value):
    try:
        ip = ipaddress.ip_address(value.split("%", 1)[0])
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip.is_global and not ip.is_multicast and not ip.is_reserved


def proxy_allowed_from(local_ip, prefix):
    """Only connections that arrived on an outbound app's ``.254`` address."""
    parts = local_ip.split(".")
    return (len(parts) == 4 and ".".join(parts[:2]) == prefix and parts[3] == "254"
            and parts[2] != "255")


def control_allowed_from(local_ip, control_net):
    """Only connections that arrived on the gateway's bdh-egress address."""
    try:
        return ipaddress.ip_address(local_ip) in ipaddress.ip_network(control_net)
    except ValueError:
        return False


def control_bearer(token):
    return hmac.new(token.encode(), b"control", hashlib.sha256).hexdigest()


def split_host_port(value, default_port):
    value = value.strip()
    if value.startswith("["):
        host, _, rest = value[1:].partition("]")
        port = rest[1:] if rest.startswith(":") else ""
    elif value.count(":") == 1:
        host, port = value.split(":")
    else:
        host, port = value, ""
    if not host:
        raise Denied(400, "missing host")
    if port and not (port.isascii() and port.isdigit()):
        raise Denied(400, "bad port")
    return host, int(port) if port else default_port


async def resolve_public(host, port, loop=None):
    """The public addresses ``host`` resolves to; Denied if any is private."""
    loop = loop or asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise Denied(502, f"cannot resolve {host}", "unresolved") from exc
    addrs = []
    for family, _type, _proto, _name, sockaddr in infos:
        if not public_address(sockaddr[0]):
            raise Denied(403, f"{host} resolves to a non-public address", "private_addr")
        addrs.append((family, sockaddr[0]))
    if not addrs:
        raise Denied(502, f"cannot resolve {host}", "unresolved")
    return addrs


async def open_vetted(host, port, allowed_ports):
    """(reader, writer, address connected to)."""
    if port not in allowed_ports:
        raise Denied(403, f"port {port} is not allowed", "blocked_port")
    last = None
    loop = asyncio.get_running_loop()
    for family, addr in await resolve_public(host, port):
        sock = socket.socket(family, socket.SOCK_STREAM)
        try:
            sock.setblocking(False)
            bound_buffers(sock, rcv=None)  # the receive side after connect (see WINDOW_SMALL)
            await asyncio.wait_for(loop.sock_connect(sock, (addr, port)), CONNECT_TIMEOUT)
            widen(sock, False)
            reader, writer = await asyncio.open_connection(sock=sock, limit=TUNNEL_READ)
            return reader, writer, N.canonical_ip(addr) or addr
        except (TimeoutError, OSError) as exc:
            sock.close()
            last = exc
    raise Denied(502, f"cannot connect to {host}:{port}: {last}", "connect_failed")


def bound_buffers(sock, rcv=TUNNEL_SOCKBUF, snd=TUNNEL_SOCKBUF):
    for opt, size in ((socket.SO_RCVBUF, rcv), (socket.SO_SNDBUF, snd)):
        if size is None:
            continue
        try:
            sock.setsockopt(socket.SOL_SOCKET, opt, size)
        except OSError:
            pass


def widen(sock, big):
    """Grow (or shrink back) an established upstream socket's download window."""
    try:
        if big:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, UPSTREAM_RCVBUF)
            sock.setsockopt(socket.IPPROTO_TCP, TCP_WINDOW_CLAMP, WINDOW_BIG)
        else:
            sock.setsockopt(socket.IPPROTO_TCP, TCP_WINDOW_CLAMP, WINDOW_SMALL)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, TUNNEL_SOCKBUF)
    except OSError:
        pass


def keepalive(sock, idle=KEEPALIVE[0], interval=KEEPALIVE[1], count=KEEPALIVE[2]):
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, idle)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, interval)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, count)
    except (OSError, AttributeError):
        pass


class Look(NamedTuple):
    """What the kernel says about one socket (``look``)."""

    closed: bool  # the kernel has given up on it (TCP_CLOSE)
    tries: int  # retransmissions or probes the peer hasn't answered, in a row (reset by any ACK)
    silent: float  # seconds since anything came back from the peer (tcpi_last_ack_recv)


def look(sock):
    """The socket's TCP_INFO as a ``Look``; None if the kernel can't say."""
    try:
        info = sock.getsockopt(socket.IPPROTO_TCP, TCP_INFO, 60)
    except (OSError, AttributeError):
        return None
    if len(info) < 60:
        return None
    return Look(info[0] == TCP_CLOSE, max(info[2], info[3]), int.from_bytes(info[56:60], "little") / 1000)


class _Watch:
    __slots__ = ("first", "tries", "peers")

    def __init__(self):
        self.first = self.tries = None  # since when, and from how many tries, unanswered on every look
        self.peers = []  # the upstream transports this app socket feeds and is fed by


class Liveness:
    """The app-side sockets of one event loop, looked at every ``every``
    seconds; one whose peer is gone (see LIVENESS_EVERY) is aborted together
    with its upstream (``link``), which ends its tunnel or relay both ways,
    wherever its pumps are waiting, and gives back its slot."""

    def __init__(self, every=LIVENESS_EVERY, silence=LIVENESS_SILENCE, look=look, clock=time.monotonic):
        self.every, self.silence, self.look, self.clock = every, silence, look, clock
        self.watched = {}  # app transport -> _Watch
        self.gone = 0

    def watch(self, writer):
        transport = writer.transport
        sock = transport.get_extra_info("socket")
        if sock is not None:
            keepalive(sock)
        self.watched[transport] = _Watch()

    def link(self, writer, upstream):
        """``upstream`` (a writer) goes with ``writer``'s app socket. An app
        socket that is already closing (gone while upstream was dialled) takes
        it down at once."""
        if writer.transport.is_closing():
            upstream.transport.abort()
            return
        entry = self.watched.get(writer.transport)
        if entry is not None:
            entry.peers.append(upstream.transport)

    def forget(self, writer):
        self.watched.pop(writer.transport, None)

    def _is_gone(self, entry, seen, now):
        if seen is None:
            entry.first = entry.tries = None
            return False
        if seen.closed:
            return True
        if not seen.tries:
            entry.first = entry.tries = None
            return False
        if entry.first is None:
            entry.first, entry.tries = now, seen.tries
            return False
        return (now - entry.first >= self.silence and seen.silent >= self.silence
                and seen.tries > entry.tries)

    def sweep(self):
        now = self.clock()
        for transport, entry in list(self.watched.items()):
            if transport.is_closing():
                continue
            sock = transport.get_extra_info("socket")
            seen = self.look(sock) if sock is not None else None
            if not self._is_gone(entry, seen, now):
                continue
            self.watched.pop(transport, None)
            self.gone += 1
            transport.abort()
            for peer in entry.peers:
                peer.abort()

    async def run(self):
        while True:
            await asyncio.sleep(self.every)
            self.sweep()


class Grants:
    """Who may advertise WINDOW_BIG (see GRANTS)."""

    def __init__(self, total=GRANTS, per_app=GRANTS_PER_APP):
        self.total, self.per_app = total, per_app
        self.held = 0
        self.by_app = {}

    def take(self, app):
        if self.held >= self.total or self.by_app.get(app, 0) >= self.per_app:
            return False
        self.held += 1
        self.by_app[app] = self.by_app.get(app, 0) + 1
        return True

    def give(self, app):
        self.held -= 1
        left = self.by_app[app] - 1
        if left:
            self.by_app[app] = left
        else:
            del self.by_app[app]


class Window:
    """One tunnel's download window: small, or big while it holds a grant."""

    def __init__(self, grants, app, upstream):
        self.grants, self.app = grants, app
        self.sock = upstream.get_extra_info("socket")
        self.granted = False
        self.seen = 0

    def moved(self, n):
        self.seen += n
        if not self.granted and self.seen >= GRANT_AFTER and self.sock is not None \
                and self.grants.take(self.app):
            self.granted = True
            widen(self.sock, True)

    def release(self):
        if self.granted:
            self.granted = False
            self.seen = 0
            widen(self.sock, False)
            self.grants.give(self.app)


def _hwm(writer, high=WRITE_HWM):
    try:
        writer.transport.set_write_buffer_limits(high=high)
    except (AttributeError, RuntimeError):
        pass


async def _read(reader, chunk, window):
    """The next chunk; a granted window that has been idle GRANT_IDLE
    seconds gives its grant back (nothing is queued for it any more)."""
    if window is None or not window.granted:
        return await reader.read(chunk)
    try:
        return await asyncio.wait_for(reader.read(chunk), GRANT_IDLE)
    except TimeoutError:
        window.release()
        return await reader.read(chunk)


async def pipe(reader, writer, observe=None, chunk=65536, window=None):
    try:
        while data := await _read(reader, chunk, window):
            if window is not None:
                window.moved(len(data))
            writer.write(data)
            if observe:
                # After the write is queued (watching never delays the bytes) but
                # before the drain yields, so the ClientHello is seen before any reply.
                observe(data)
            await writer.drain()
    except (OSError, asyncio.CancelledError):  # ConnectionError, or the kernel gave up (ETIMEDOUT)
        pass
    finally:
        try:
            writer.close()
        except Exception:  # noqa: S110 - closing a broken socket
            pass


async def splice(r1, w1, r2, w2, up=None, down=None, chunk=65536, window=None):
    """r1/w1 is the app side, r2/w2 upstream; ``window`` is r2's download window."""
    try:
        await asyncio.gather(pipe(r1, w2, up, chunk), pipe(r2, w1, down, chunk, window))
    finally:
        if window is not None:
            window.release()


async def read_head(reader):
    head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), HEAD_TIMEOUT)
    if len(head) > MAX_HEAD:
        raise Denied(431, "request head too large")
    return head


def parse_head(head):
    lines = head.decode("latin-1").split("\r\n")
    try:
        method, target, version = lines[0].split(" ")
    except ValueError as exc:
        raise Denied(400, "bad request line") from exc
    headers = [line for line in lines[1:] if line]
    # A header line has a name and a colon; anything else (a bare "Host") is
    # malformed and gets a clean 400, never an exception in the proxy.
    if any(":" not in line for line in headers):
        raise Denied(400, "malformed header")
    return method, target, version, headers


def host_headers(headers):
    out = []
    for h in headers:
        name, colon, value = h.partition(":")
        if not colon:
            raise Denied(400, "malformed header")
        if name.strip().lower() == "host":
            out.append(value.strip())
    return out


def absolute_target(target):
    """``http://host[:port]/path`` -> (canonical host, port, path)."""
    if not target.lower().startswith("http://"):
        raise Denied(400, "only CONNECT and http:// requests are proxied")
    rest = target[len("http://"):]
    authority, slash, path = rest.partition("/")
    authority, q, query = authority.partition("?")
    # Userinfo is never forwarded (nor recorded).
    parsed = N.split_authority(authority.rsplit("@", 1)[-1], 80)
    if not parsed:
        raise Denied(400, "bad host")
    if slash:
        return parsed[0], parsed[1], slash + path
    return parsed[0], parsed[1], "/" + q + query


def rewrite_absolute(method, target, version, headers):
    """``GET http://host/path`` -> (host, port, origin-form head bytes, Host mismatch).

    A request with more than one Host header, or a Host that isn't a valid
    authority, is refused (400). A Host that differs from the target's
    authority is forwarded to the authority (as always) and flagged."""
    host, port, path = absolute_target(target)
    hosts = host_headers(headers)
    if len(hosts) > 1:
        raise Denied(400, "duplicate Host header")
    mism = False
    if hosts:
        given = N.split_authority(hosts[0], 80)
        if given is None:
            raise Denied(400, "bad Host header")
        mism = E.mismatch("http", host, given[0])
    kept = [h for h in headers if h.split(":", 1)[0].strip().lower() not in HOP_HEADERS]
    out = [f"{method} {path} {version}", *kept, "Connection: close", "", ""]
    return host, port, "\r\n".join(out).encode("latin-1"), mism


class Bucket:
    """A token bucket: ``rate`` a second, up to ``burst`` saved."""

    __slots__ = ("tokens", "stamp")

    def __init__(self, burst, now):
        self.tokens = float(burst)
        self.stamp = now

    def refill(self, rate, burst, now):
        self.tokens = min(burst, self.tokens + (now - self.stamp) * rate)
        self.stamp = now
        return self.tokens


class AppAdmission:
    """Who may open a new proxy connection, decided before anything is read.

    Per gateway address (one per app network): a token bucket plus a cap on
    connections held. Across all apps: one more bucket, sized so the gateway's
    share of a CPU keeps headroom for every app's broker relay. A refusal
    costs one short reply. Bounded: one entry per app address, and idle full
    entries are dropped on the next sweep.
    """

    SWEEP = 60.0

    def __init__(self, rate=APP_RATE, burst=APP_BURST, cap=APP_MAX_PROXY, total_rate=TOTAL_RATE,
                 total_burst=TOTAL_BURST, monotonic=time.monotonic):
        self.rate, self.burst, self.cap = rate, burst, cap
        self.total_rate, self.total_burst = total_rate, total_burst
        self.now = monotonic
        self.apps = {}  # local ip -> [Bucket, active]
        self.total = Bucket(total_burst, self.now())
        self.throttled = 0  # refused by an app's own limit
        self.throttled_total = 0  # refused by the gateway-wide limit
        self._swept = self.now()

    def admit(self, key):
        now = self.now()
        if now - self._swept > self.SWEEP:
            self._sweep(now)
        entry = self.apps.get(key)
        if entry is None:
            entry = self.apps[key] = [Bucket(self.burst, now), 0]
        bucket = entry[0]
        if bucket.refill(self.rate, self.burst, now) < 1 or entry[1] >= self.cap:
            self.throttled += 1
            return False
        if self.total.refill(self.total_rate, self.total_burst, now) < 1:
            self.throttled_total += 1
            return False
        bucket.tokens -= 1
        self.total.tokens -= 1
        entry[1] += 1
        return True

    def release(self, key):
        entry = self.apps.get(key)
        if entry is not None and entry[1] > 0:
            entry[1] -= 1

    def _sweep(self, now):
        self._swept = now
        idle = [k for k, (bucket, active) in self.apps.items()
                if not active and bucket.refill(self.rate, self.burst, now) >= self.burst]
        for k in idle:
            del self.apps[k]

def _reply_bytes(status, reason, retry_after=None):
    body = (reason + "\n").encode()
    extra = f"Retry-After: {retry_after}\r\n" if retry_after else ""
    return (f"HTTP/1.1 {status} Denied\r\nContent-Type: text/plain\r\n{extra}"
            f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode() + body


THROTTLED_REPLY = _reply_bytes(503, "too many new connections", retry_after=1)


class ProxyListener:
    """The proxy's listening socket, accepted here rather than by an asyncio
    server, so a rate-limit refusal costs one ``accept``, one ``send`` of a
    fixed reply and a ``close``: no transport, stream, task or read (lead
    ruling: refuse at the protocol level). Admitted sockets become streams
    running ``Gateway.proxy_admitted``.

    Duck-types the ``asyncio.Server`` calls ``_close`` makes.
    """

    ACCEPT_BATCH = 64
    BACKLOG = 1024

    def __init__(self, gateway, host, port):
        self.gateway = gateway
        self.loop = asyncio.get_running_loop()
        self.sock = socket.create_server((host, port), backlog=self.BACKLOG, reuse_port=False)
        self.sock.setblocking(False)
        self.sockets = [self.sock]
        self.writers = set()
        self.tasks = set()
        self.closed = False
        self.loop.add_reader(self.sock.fileno(), self._accept)

    def _accept(self):
        for _ in range(self.ACCEPT_BATCH):
            try:
                conn, _addr = self.sock.accept()
            except (BlockingIOError, InterruptedError):
                return
            except OSError as exc:  # out of descriptors: back off like asyncio does
                log.warning("proxy accept failed: %s", exc.strerror or exc)
                self.loop.remove_reader(self.sock.fileno())
                self.loop.call_later(1.0, self._resume)
                return
            try:
                local = conn.getsockname()[0]
            except OSError:
                conn.close()
                continue
            if not self.gateway.admit_app(local):
                try:
                    conn.setblocking(False)
                    conn.send(THROTTLED_REPLY)
                except OSError:
                    pass
                conn.close()
                continue
            conn.setblocking(False)
            task = self.loop.create_task(self._serve(conn, local))
            self.tasks.add(task)
            task.add_done_callback(self.tasks.discard)

    def _resume(self):
        if not self.closed:
            self.loop.add_reader(self.sock.fileno(), self._accept)

    async def _serve(self, conn, local):
        bound_buffers(conn, APP_SOCKBUF, APP_SOCKBUF)
        try:
            reader, writer = await asyncio.open_connection(sock=conn, limit=MAX_HEAD)
        except BaseException:
            conn.close()
            self.gateway.release_app(local)
            raise
        self.writers.add(writer)
        try:
            await self.gateway.proxy_admitted(reader, writer, local)
        finally:
            self.writers.discard(writer)
            writer.close()

    def close(self):
        if not self.closed:
            self.closed = True
            self.loop.remove_reader(self.sock.fileno())
            self.sock.close()

    def close_clients(self):
        for writer in list(self.writers):
            writer.close()

    def abort_clients(self):
        for writer in list(self.writers):
            writer.transport.abort()

    async def wait_closed(self):
        if self.tasks:
            await asyncio.wait(set(self.tasks))


class Gateway:
    def __init__(self, broker_target, prefix, egress_ports, control_net=None, rev="", token="",
                 slotmap=None, clock=time.time, report_path=REPORT_PATH, admission=None):
        host, port = split_host_port(broker_target, 8099)
        self.broker = (host, port)
        self.prefix = prefix
        self.egress_ports = frozenset(egress_ports)
        self.control_net = control_net or f"{prefix}.255.0/24"
        self.rev = rev
        self.token = token
        self.active = 0  # proxy connections
        self.pool_full = 0  # times the proxy pool filled (active reached MAX_PROXY)
        self.relay_active = 0
        self.rejected = 0
        self.relay_rejected = 0
        self.apps = admission or AppAdmission()
        self.grants = Grants()
        self.liveness = Liveness()  # the proxy's app sockets (main loop)
        self.relay_liveness = Liveness()  # the relay's (its own loop)
        self.map = slotmap or E.SlotMap()
        self.rec = E.Recorder(clock=clock)
        self.reporter = E.Reporter(self.rec, self._post, rev=rev, clock=clock, stats=self.stats) if token else None
        self.report_path = report_path

    # -- admission ---------------------------------------------------------

    def _admit_relay(self):
        if self.relay_active >= MAX_RELAY:
            self.relay_rejected += 1
            return False
        self.relay_active += 1
        return True

    def stats(self):
        return {"active": self.active, "pool_full": self.pool_full, "rejected": self.rejected,
                "relay_active": self.relay_active,
                "relay_rejected": self.relay_rejected, "gone": self.liveness.gone,
                "relay_gone": self.relay_liveness.gone, "throttled": self.apps.throttled,
                "throttled_total": self.apps.throttled_total,
                "keys": len(self.rec.table),
                "pending_bytes": self.reporter.pending_bytes() if self.reporter else 0,
                "dropped": self.reporter.dropped if self.reporter else 0,
                "lost": self.reporter.lost_total if self.reporter else 0, "map_gen": self.map.gen,
                "mapped": len(self.map.entries)}

    async def _post(self, body):
        return await E.http_post(*self.broker, self.report_path, self.token, body)

    # -- control -------------------------------------------------------------

    def _authorised(self, headers):
        if not self.token:
            return False
        want = "Bearer " + control_bearer(self.token)
        for h in headers:
            name, _, value = h.partition(":")
            if name.strip().lower() == "authorization":
                return hmac.compare_digest(value.strip().encode(), want.encode())
        return False

    async def control(self, reader, writer):
        local = (writer.get_extra_info("sockname") or ("",))[0]
        if not control_allowed_from(local, self.control_net):
            writer.close()
            return
        try:
            method, target, _version, headers = parse_head(await read_head(reader))
            body = b""
            length = next((h.split(":", 1)[1].strip() for h in headers
                           if h.split(":", 1)[0].strip().lower() == "content-length"), "0")
            if not length.isdigit() or int(length) > MAX_CONTROL_BODY:
                await self._send(writer, 413, "Too Large", {"ok": False})
                return
            if int(length):
                body = await asyncio.wait_for(reader.readexactly(int(length)), HEAD_TIMEOUT)
        except (Denied, TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, ConnectionError):
            writer.close()
            return
        if method == "GET" and target == "/ready":
            await self._send(writer, 200, "OK", {"ok": True, "rev": self.rev, "address": local})
            return
        route = (method, "/slots" if target.startswith("/slots") else target)
        if route not in {("PUT", "/slots"), ("DELETE", "/slots"), ("GET", "/stats")}:
            await self._send(writer, 404, "Not Found", {"ok": False})
            return
        if not self._authorised(headers):
            await self._send(writer, 401, "Unauthorized", {"ok": False})
            return
        if route == ("GET", "/stats"):
            await self._send(writer, 200, "OK", {"ok": True, **self.stats()})
        elif route == ("DELETE", "/slots"):
            ip = target[len("/slots/"):] if target.startswith("/slots/") else ""
            await self._send(writer, 200, "OK", {"ok": True, "removed": self.map.delete(ip)})
        else:
            await self._put_slots(writer, body)

    async def _put_slots(self, writer, body):
        try:
            data = json.loads(body)
            count = self.map.apply(data.get("gen"), data.get("slots"))
        except E.Conflict:
            log.info("slot map: stale push refused (current gen %s)", self.map.gen)
            await self._send(writer, 409, "Conflict", {"ok": False, "gen": self.map.gen})
            return
        except (E.Invalid, ValueError, AttributeError, TypeError):
            await self._send(writer, 400, "Bad Request", {"ok": False})
            return
        log.info("slot map: gen %s, %s entries", self.map.gen, count)
        await self._send(writer, 200, "OK", {"ok": True, "gen": self.map.gen})

    @staticmethod
    async def _send(writer, status, reason, payload):
        body = json.dumps(payload).encode()
        writer.write(f"HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\n"
                     f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode() + body)
        try:
            await writer.drain()
        except ConnectionError:
            pass
        finally:
            writer.close()

    # -- relay ---------------------------------------------------------------

    async def relay(self, reader, writer):
        if not self._admit_relay():
            writer.close()
            return
        self.relay_liveness.watch(writer)
        try:
            try:
                ur, uw = await asyncio.wait_for(asyncio.open_connection(*self.broker), CONNECT_TIMEOUT)
            except (TimeoutError, OSError) as exc:
                log.warning("broker unreachable: %s", exc)
                writer.close()
                return
            self.relay_liveness.link(writer, uw)
            _hwm(writer)
            _hwm(uw)
            await splice(reader, writer, ur, uw)
        finally:
            self.relay_liveness.forget(writer)
            self.relay_active -= 1

    # -- proxy ---------------------------------------------------------------

    def admit_app(self, local):
        """Every limit on a new proxy connection, decided at accept: the
        gateway-wide pool (MAX_PROXY held), then the app's own rate and cap,
        then the gateway-wide rate. A refusal of any kind is the same 503 +
        Retry-After and one count on the app's `throttled` row (no name).
        An admitted connection holds a pool slot until ``release_app``."""
        if self.active >= MAX_PROXY:
            self.rejected += 1  # the pool is checked first, so a full pool spends no tokens
        elif self.apps.admit(local):
            self.active += 1
            if self.active == MAX_PROXY:
                # Counted here, not sampled: a full pool can last less than any poll.
                self.pool_full += 1
            return True
        self.rec.event(self.map.lookup(local) or E.unmapped(), "proxy", N.OTHER, N.OTHER, 0, "throttled")
        return False

    def release_app(self, local):
        self.active -= 1
        self.apps.release(local)

    async def proxy(self, reader, writer):
        """The proxy on a stream server (tests); ``serve`` uses ``ProxyListener``."""
        local = (writer.get_extra_info("sockname") or ("",))[0]
        if not self.admit_app(local):
            writer.write(THROTTLED_REPLY)
            writer.close()
            return
        await self.proxy_admitted(reader, writer, local)

    async def proxy_admitted(self, reader, writer, local):
        """A connection ``admit_app`` let in (it holds a pool slot)."""
        self.liveness.watch(writer)
        try:
            await self._proxy(reader, writer)
        finally:
            self.liveness.forget(writer)
            self.release_app(local)

    async def _proxy(self, reader, writer):
        peer = writer.get_extra_info("peername") or ("?",)
        local = (writer.get_extra_info("sockname") or ("",))[0]
        ident = self.map.lookup(local) or E.unmapped()
        try:
            # Read the request first so a refusal is a clean reply, not a reset.
            head = await read_head(reader)
        except Denied as exc:
            await self._reply(writer, exc.status, exc.reason)
            return
        except (TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, ConnectionError):
            writer.close()
            return
        kind, host, port = "http", N.INVALID, 0
        try:
            try:
                method, target, version, headers = parse_head(head)
                if method == "CONNECT":
                    kind = "connect"
                    parsed = N.split_authority(target, 443)
                    if not parsed:
                        raise Denied(400, "bad CONNECT target")
                    host, port = parsed
                else:
                    host, port, head, mism = rewrite_absolute(method, target, version, headers)
            except Denied:
                if not proxy_allowed_from(local, self.prefix):
                    raise Denied(403, "this network has no outbound access", "refused_none") from None
                raise
            # Checked before any lookup: a ``none`` app can't make the gateway resolve a name.
            if not proxy_allowed_from(local, self.prefix):
                raise Denied(403, "this network has no outbound access", "refused_none")
            ur, uw, addr = await open_vetted(host, port, self.egress_ports)
        except Denied as exc:
            self.rec.event(ident, kind, host, N.NONE, port, exc.outcome)
            # Never the destination or the request text: the report carries names, logs don't.
            log.info("%s refused: %s %s", peer[0], exc.status, exc.outcome)
            await self._reply(writer, exc.status, exc.reason)
            return
        except (TimeoutError, ConnectionError):
            writer.close()
            return
        log.debug("%s %s port %s", peer[0], kind, port)
        self.liveness.link(writer, uw)
        _hwm(writer, TUNNEL_HWM)
        _hwm(uw, TUNNEL_HWM)
        window = Window(self.grants, local, uw)
        if kind == "connect":
            await self._tunnel(reader, writer, ur, uw, self.rec.flow(ident, kind, host, port, addr), window)
        else:
            flow = self.rec.flow(ident, kind, host, port, addr, sni=N.NONE, mism=mism)
            try:
                uw.write(head)
                await uw.drain()
            except ConnectionError:
                writer.close()
                uw.close()
                return
            flow.add(up=len(head))
            await splice(reader, writer, ur, uw, lambda d: flow.add(up=len(d)), lambda d: flow.add(down=len(d)),
                         TUNNEL_READ, window)

    async def _tunnel(self, reader, writer, ur, uw, flow, window=None):
        sniffer = E.HelloSniffer()

        def settle():
            sniffer.give_up()
            flow.resolve(sniffer)

        def up(data):
            flow.add(up=len(data))
            if not flow.final and sniffer.feed(data):
                flow.resolve(sniffer)

        def down(data):
            if not flow.final:
                settle()  # the remote spoke first: a server-first protocol
            flow.add(down=len(data))

        try:
            writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
            await writer.drain()
        except ConnectionError:
            uw.close()
            flow.close()
            return
        timer = asyncio.get_running_loop().call_later(E.HELLO_TIMEOUT, settle)
        try:
            await splice(reader, writer, ur, uw, up, down, TUNNEL_READ, window)
        finally:
            timer.cancel()
            flow.close()

    @staticmethod
    async def _reply(writer, status, reason, retry_after=None):
        writer.write(_reply_bytes(status, reason, retry_after))

        try:
            await writer.drain()
        except ConnectionError:
            pass
        finally:
            writer.close()


class RelayThread:
    """The broker relay on its own thread and event loop. Every app's hub
    calls go through it, so the proxy's work (tunnel setups, refusals,
    sealing) on the main loop can never queue a relay connection behind it:
    the relay waits at most a GIL switch interval for the main thread, and
    only the gateway's CPU quota is shared. Touches only the relay counters."""

    def __init__(self, gateway, port, host="0.0.0.0"):
        self.gateway, self.host, self.port = gateway, host, port
        self.loop = None
        self._stop = None
        self._ready = threading.Event()
        self._error = None
        self.thread = threading.Thread(target=self._run, name="relay", daemon=True)

    def start(self, timeout=10):
        self.thread.start()
        if not self._ready.wait(timeout):
            raise RuntimeError("the relay did not start")
        if self._error:
            raise self._error

    def _run(self):
        try:
            asyncio.run(self._main())
        except BaseException as exc:  # noqa: BLE001 - reported to start()
            self._error = exc
            self._ready.set()

    async def _main(self):
        self.loop = asyncio.get_running_loop()
        self._stop = asyncio.Event()
        server = await asyncio.start_server(self.gateway.relay, self.host, self.port)
        watching = asyncio.create_task(self.gateway.relay_liveness.run())
        self._ready.set()
        await self._stop.wait()
        watching.cancel()
        await _close(server)

    def stop(self, timeout=CLOSE_GRACE + 2):
        if self.loop and self.thread.is_alive():
            self.loop.call_soon_threadsafe(self._stop.set)
        self.thread.join(timeout)


async def serve(relay_port, proxy_port, gateway, control_port=3129):
    relay = RelayThread(gateway, relay_port)
    await asyncio.to_thread(relay.start)
    proxy = ProxyListener(gateway, "0.0.0.0", proxy_port)
    control = await asyncio.start_server(gateway.control, "0.0.0.0", control_port, limit=MAX_HEAD)
    log.info("gateway %s: relay :%s -> %s:%s, proxy :%s (ports %s), control :%s (%s), report %s",
             gateway.rev or "dev", relay_port, *gateway.broker, proxy_port, sorted(gateway.egress_ports),
             control_port, gateway.control_net, "on" if gateway.reporter else "off (no token)")
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, stop.set)
        except (NotImplementedError, RuntimeError):  # pragma: no cover - not the main thread
            pass
    reporting = asyncio.create_task(gateway.reporter.run()) if gateway.reporter else None
    watching = asyncio.create_task(gateway.liveness.run())
    await stop.wait()
    log.info("gateway: stopping")
    watching.cancel()
    await asyncio.gather(_close(proxy, control), asyncio.to_thread(relay.stop))
    if reporting:
        reporting.cancel()
        try:
            await reporting
        except asyncio.CancelledError:
            pass
        await gateway.reporter.flush(FLUSH_BUDGET)


async def _close(*servers, grace=CLOSE_GRACE):
    """Stop listening and end the open connections, so each one's counts land
    in the table before the last seal. ``Server.wait_closed`` would otherwise
    wait for every long-lived tunnel and the flush would never run."""
    for server in servers:
        server.close()
        close_clients = getattr(server, "close_clients", None)  # Python 3.13+
        if close_clients:
            close_clients()
    try:
        await asyncio.wait_for(asyncio.gather(*(s.wait_closed() for s in servers)), grace)
    except TimeoutError:
        for server in servers:
            abort = getattr(server, "abort_clients", None)
            if abort:
                abort()
    await asyncio.sleep(0.05)  # let the handlers' finally blocks run


def main():
    logging.basicConfig(level=os.environ.get("BDH_LOG_LEVEL", "INFO"), stream=sys.stdout,
                        format="%(asctime)s %(levelname)s %(message)s")
    token = os.environ.pop("BDH_GATEWAY_TOKEN", "")
    gateway = Gateway(
        os.environ.get("BDH_BROKER_TARGET", "172.17.0.1:8099"),
        os.environ.get("BDH_SUBNET_PREFIX", "10.213"),
        [int(p) for p in os.environ.get("BDH_EGRESS_PORTS", "80,443").split(",") if p.strip()],
        control_net=os.environ.get("BDH_GATEWAY_CONTROL_NET") or None,
        rev=os.environ.get("BDH_GATEWAY_REV", ""),
        token=token,
        report_path=os.environ.get("BDH_GATEWAY_REPORT_PATH", REPORT_PATH),
    )
    asyncio.run(serve(int(os.environ.get("BDH_GATEWAY_RELAY_PORT", "8099")),
                      int(os.environ.get("BDH_GATEWAY_PROXY_PORT", "3128")), gateway,
                      int(os.environ.get("BDH_GATEWAY_CONTROL_PORT", "3129"))))


if __name__ == "__main__":
    main()
