"""What the gateway records for the connection (egress) report.

Stdlib only (the gateway image is a bare python). Nothing here reads or
keeps payload bytes beyond the first ≤16 KB an app sends on a CONNECT
tunnel, which are scanned for the TLS ClientHello's server_name and then
dropped; nothing records paths, queries or headers other than the host part
of an authority and Host.

- ``HelloSniffer``: incremental, bounded ClientHello parser (SNI, ECH).
- ``SlotMap``: which app owns a gateway address (pushed by the supervisor
  over the control port), with interface ownership so a reused slot can't
  inherit a stale owner.
- ``Recorder``: the live rollup table, keyed per hour, capped.
- ``Reporter``: seals the table into immutable chunks, keeps them in a
  bounded outbox and delivers them to the hub's ``gateway.egress_report``.
"""
import asyncio
import collections
import fcntl
import ipaddress
import json
import logging
import os
import re
import socket
import struct
import time

from . import egress_names as N

log = logging.getLogger("bdh.gateway.egress")

KINDS = ("connect", "http")
OUTCOMES = ("ok", "refused_none", "blocked_port", "unresolved", "private_addr", "connect_failed", "bad_request")
UNMAPPED = "(unmapped)"
MAX_HELLO = 16 * 1024
HELLO_TIMEOUT = 10.0
MAX_KEYS = 4096
MAX_ADDRS = 8
MAX_CHUNK_BYTES = 192 * 1024
MAX_CHUNK_ROWS = 2000
OUTBOX_BYTES = 4 * 1024 * 1024
SEAL_INTERVAL = 60
HEARTBEAT_INTERVAL = 300
MAX_CHUNK_AGE = 24 * 3600
BACKOFF = (5, 10, 20, 40, 80, 160, 300)
MAX_RETRY_AFTER = 300
MAX_LOST = 64
INSTALL = re.compile(r"^[0-9a-f]{16}$")
DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
VERSION = re.compile(r"^[A-Za-z0-9.+!_-]{1,64}$")
ECH_EXT = 0xFE0D


# -- ClientHello ------------------------------------------------------------

class HelloSniffer:
    """Feed it what the app sends on a tunnel; it stops at the server_name.

    ``sni`` ends as a canonical name or IP literal, ``N.INVALID`` (present
    but not a valid host), ``N.NONE`` (TLS without SNI, or not TLS) or
    ``N.UNKNOWN`` (malformed, too large, or not seen in time). Bounded: it
    never holds more than ``MAX_HELLO`` bytes and never raises.
    """

    def __init__(self):
        self.buf = bytearray()
        self.done = False
        self.sni = N.UNKNOWN
        self.ech = False

    def feed(self, data):
        if self.done:
            return True
        try:
            self.buf += data[:MAX_HELLO + 5 - len(self.buf)]
            self._parse()
        except Exception:  # noqa: BLE001 - a parser bug must not hurt the tunnel
            self._finish(N.UNKNOWN)
        if not self.done and len(self.buf) > MAX_HELLO:
            self._finish(N.UNKNOWN)
        return self.done

    def give_up(self):
        """The remote spoke first, or the time ran out."""
        if not self.done:
            self._finish(N.UNKNOWN)

    def _finish(self, sni):
        self.done = True
        self.sni = sni
        self.buf = bytearray()

    def _parse(self):
        buf = self.buf
        if buf and buf[0] != 0x16:
            return self._finish(N.NONE)  # not a TLS handshake
        # Reassemble the handshake payload from consecutive records.
        hs, pos = bytearray(), 0
        while pos + 5 <= len(buf):
            if buf[pos] != 0x16:
                return self._finish(N.UNKNOWN)
            length = (buf[pos + 3] << 8) | buf[pos + 4]
            if length == 0 or length > 16384 + 2048:
                return self._finish(N.UNKNOWN)
            if pos + 5 + length > len(buf):
                hs += buf[pos + 5:]
                break
            hs += buf[pos + 5:pos + 5 + length]
            pos += 5 + length
        if len(hs) < 4:
            return None
        if hs[0] != 0x01:
            return self._finish(N.UNKNOWN)  # not a ClientHello
        body_len = int.from_bytes(hs[1:4], "big")
        if body_len > MAX_HELLO:
            return self._finish(N.UNKNOWN)
        if len(hs) < 4 + body_len:
            return None  # need more
        self._client_hello(bytes(hs[4:4 + body_len]))
        return None

    def _client_hello(self, b):
        p = 2 + 32  # legacy_version, random
        sid = b[p]
        p += 1 + sid
        cs = int.from_bytes(b[p:p + 2], "big")
        p += 2 + cs
        comp = b[p]
        p += 1 + comp
        if p == len(b):
            return self._finish(N.NONE)  # no extensions at all
        ext_total = int.from_bytes(b[p:p + 2], "big")
        p += 2
        end = p + ext_total
        if end > len(b):
            return self._finish(N.UNKNOWN)
        sni = N.NONE
        while p + 4 <= end:
            etype = int.from_bytes(b[p:p + 2], "big")
            elen = int.from_bytes(b[p + 2:p + 4], "big")
            p += 4
            if p + elen > end:
                return self._finish(N.UNKNOWN)
            data = b[p:p + elen]
            p += elen
            if etype == ECH_EXT:
                self.ech = True
            elif etype == 0:
                sni = self._server_name(data)
        if p != end:
            return self._finish(N.UNKNOWN)
        return self._finish(sni)

    @staticmethod
    def _server_name(data):
        if len(data) < 2:
            return N.UNKNOWN
        total = int.from_bytes(data[0:2], "big")
        p, end = 2, 2 + total
        if end != len(data):
            return N.UNKNOWN
        while p + 3 <= end:
            ntype, nlen = data[p], int.from_bytes(data[p + 1:p + 3], "big")
            p += 3
            if p + nlen > end:
                return N.UNKNOWN
            if ntype == 0:
                try:
                    raw = data[p:p + nlen].decode("ascii")
                except UnicodeDecodeError:
                    return N.INVALID
                return N.canonical_host(raw) or N.INVALID
            p += nlen
        return N.UNKNOWN


def mismatch(kind, host, other):
    """CONNECT host vs SNI, or absolute-URL authority vs Host. No SNI (or
    not observed) is not a mismatch; an IP host with any SNI name is."""
    if other in (N.NONE, N.UNKNOWN) or host in N.SENTINELS:
        return False
    return other != host


# -- slot map ------------------------------------------------------------------

SIOCGIFADDR = 0x8915


def _iface_addr(name):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        packed = fcntl.ioctl(s.fileno(), SIOCGIFADDR, struct.pack("256s", name.encode()[:15]))
        return socket.inet_ntoa(packed[20:24])
    except OSError:
        return None
    finally:
        s.close()


class Interfaces:
    """Which interface holds a local IPv4 address (name, index), with a cache
    that is re-validated on every lookup (one ioctl) and rebuilt on a miss."""

    def __init__(self, scan=None, addr_of=_iface_addr, index_of=None):
        self._scan = scan or socket.if_nameindex
        self._addr_of = addr_of
        self._index_of = index_of or socket.if_nametoindex
        self._cache = {}

    def _rebuild(self):
        self._cache = {}
        for index, name in self._scan():
            ip = self._addr_of(name)
            if ip:
                self._cache[ip] = (name, index)

    def of(self, ip):
        hit = self._cache.get(ip)
        if hit:
            try:
                if self._addr_of(hit[0]) == ip and self._index_of(hit[0]) == hit[1]:
                    return hit
            except OSError:
                pass
        self._rebuild()
        return self._cache.get(ip)


class Conflict(Exception):
    pass


class Invalid(Exception):
    pass


class SlotMap:
    """``{gateway ip: (app, install, version, digest)}`` from the supervisor.

    Each entry remembers the interface that held its IP when it was applied.
    If the IP now sits on another interface (the network was removed and
    created again for a reused slot) or none, the entry is void and the
    connection is ``(unmapped)``: a stale owner is never applied."""

    def __init__(self, interfaces=None):
        self.interfaces = interfaces or Interfaces()
        self.gen = 0
        self.entries = {}

    @staticmethod
    def _validate(ip, e):
        try:
            ipaddress.IPv4Address(ip)
        except ValueError as exc:
            raise Invalid(f"bad address {ip!r}") from exc
        if not isinstance(e, dict) or set(e) - {"app", "install", "version", "digest"}:
            raise Invalid("bad entry")
        app, install = e.get("app"), e.get("install")
        version, digest = e.get("version", ""), e.get("digest", "")
        if not (isinstance(app, str) and N.APP_ID.match(app)):
            raise Invalid("bad app id")
        if not (isinstance(install, str) and INSTALL.match(install)):
            raise Invalid("bad install id")
        if not (isinstance(version, str) and (version == "" or VERSION.match(version))):
            raise Invalid("bad version")
        if not (isinstance(digest, str) and (digest == "" or DIGEST.match(digest))):
            raise Invalid("bad digest")
        return (app, install, version, digest)

    def apply(self, gen, slots):
        if not isinstance(gen, int) or isinstance(gen, bool) or gen < 1:
            raise Invalid("bad gen")
        if gen <= self.gen:
            raise Conflict(f"gen {gen} <= {self.gen}")
        if not isinstance(slots, dict) or len(slots) > 1024:
            raise Invalid("bad slots")
        entries = {ip: (self._validate(ip, e), None) for ip, e in slots.items()}
        entries = {ip: (ident, self.interfaces.of(ip)) for ip, (ident, _) in entries.items()}
        self.gen, self.entries = gen, entries
        return len(entries)

    def delete(self, ip):
        return self.entries.pop(ip, None) is not None

    def lookup(self, local_ip):
        entry = self.entries.get(local_ip)
        if not entry:
            return None
        ident, iface = entry
        if iface is None or self.interfaces.of(local_ip) != iface:
            return None
        return ident


def unmapped():
    return (UNMAPPED, "", "", "")


# -- recording -------------------------------------------------------------------

class Recorder:
    """The live rollup table: (hour, app, install, version, digest, kind,
    host, sni, port, outcome) -> counters. Bytes land in the hour they flow.
    At ``max_keys`` a new key goes to that app/hour's ``(other)`` key."""

    def __init__(self, clock=time.time, max_keys=MAX_KEYS):
        self.clock = clock
        self.max_keys = max_keys
        self.table = {}
        self.overflow = 0

    def _row(self, ident, kind, host, sni, port, outcome, mism=False, ech=False):
        now = self.clock()
        hour = int(now // 3600)
        key = (hour, *ident, kind, host, sni, port, outcome)
        row = self.table.get(key)
        if row is None:
            if len(self.table) >= self.max_keys:
                self.overflow += 1
                key = (hour, *ident, kind, N.OTHER, N.OTHER, 0, outcome)
                row = self.table.get(key)
            if row is None:
                row = self.table[key] = {"addrs": set(), "conns": 0, "up": 0, "down": 0,
                                         "first": int(now), "last": int(now), "mismatch": False, "ech": False}
        row["last"] = max(row["last"], int(now))
        row["mismatch"] |= mism
        row["ech"] |= ech
        return row

    def event(self, ident, kind, host, sni, port, outcome, mism=False):
        """One connection that never carried data (refused or failed)."""
        self._row(ident, kind, host, sni, port, outcome, mism)["conns"] += 1

    def flow(self, ident, kind, host, port, addr, sni=None, mism=False):
        return Flow(self, ident, kind, host, port, addr, sni, mism)

    def take(self):
        rows, self.table = self.table, {}
        overflow, self.overflow = self.overflow, 0
        out = []
        for (hour, app, install, version, digest, kind, host, sni, port, outcome), r in rows.items():
            out.append({"hour": hour, "app": app, "install": install, "version": version, "digest": digest,
                        "kind": kind, "host": host, "sni": sni, "port": port, "outcome": outcome,
                        "addrs": sorted(r["addrs"]), "conns": r["conns"], "up": r["up"], "down": r["down"],
                        "first": r["first"], "last": r["last"], "mismatch": r["mismatch"], "ech": r["ech"]})
        return out, overflow


class Flow:
    """One proxied connection. Until its SNI is known (CONNECT) its counts
    are held here, then written under the final key; after that every byte
    count goes straight into the row for the current hour."""

    def __init__(self, rec, ident, kind, host, port, addr, sni, mism):
        self.rec, self.ident, self.kind, self.host, self.port = rec, ident, kind, host, port
        self.addr = addr
        self.sni = sni
        self.mism = mism
        self.ech = False
        self.pending_up = self.pending_down = 0
        self.counted = False
        if sni is not None:
            self._settle()

    @property
    def final(self):
        return self.sni is not None

    def resolve(self, sniffer):
        if self.final:
            return
        self.sni = sniffer.sni
        self.ech = sniffer.ech
        self.mism = mismatch(self.kind, self.host, self.sni)
        self._settle()

    def _settle(self):
        row = self.rec._row(self.ident, self.kind, self.host, self.sni, self.port, "ok", self.mism, self.ech)
        if not self.counted:
            row["conns"] += 1
            self.counted = True
            if self.addr and len(row["addrs"]) < MAX_ADDRS:
                row["addrs"].add(self.addr)
        row["up"] += self.pending_up
        row["down"] += self.pending_down
        self.pending_up = self.pending_down = 0

    def add(self, up=0, down=0):
        if not self.final:
            self.pending_up += up
            self.pending_down += down
            return
        row = self.rec._row(self.ident, self.kind, self.host, self.sni, self.port, "ok", self.mism, self.ech)
        row["up"] += up
        row["down"] += down

    def close(self):
        if not self.final:
            self.sni = N.UNKNOWN
            self._settle()


# -- sealing and delivery ----------------------------------------------------------

class Chunk:
    __slots__ = ("seq", "body", "sealed_at", "rows", "conns", "first", "last")

    def __init__(self, seq, body, sealed_at, rows, conns, first, last):
        self.seq, self.body, self.sealed_at = seq, body, sealed_at
        self.rows, self.conns, self.first, self.last = rows, conns, first, last


def _dumps(obj):
    return json.dumps(obj, separators=(",", ":"), sort_keys=True).encode()


class Reporter:
    """Seal the live table into immutable chunks; deliver them in order.

    A chunk's bytes never change after its ``seq`` is assigned, so a retry
    can't double-count. The outbox is bounded; when it is full, sealing
    waits and the live table keeps merging."""

    def __init__(self, recorder, post, rev="", clock=time.time, sleep=asyncio.sleep, boot=None,
                 stats=None, outbox_bytes=OUTBOX_BYTES, max_chunk=MAX_CHUNK_BYTES):
        self.rec = recorder
        self.post = post
        self.rev = rev
        self.clock = clock
        self.sleep = sleep
        self.boot = boot or os.urandom(16).hex()
        self.stats = stats or (lambda: {})
        self.outbox = collections.deque()
        self.outbox_cap = outbox_bytes
        self.max_chunk = max_chunk
        self.seq = 0
        self.lost = []
        self.lost_total = 0
        self.dropped = 0
        self.last_seal = 0.0
        self.last_ack = None
        self.backoff = 0
        self.wake = asyncio.Event()

    def pending_bytes(self):
        return sum(len(c.body) for c in self.outbox)

    def _record_lost(self, chunk):
        self.lost_total += 1
        entry = {"from": chunk.first, "to": chunk.last, "rows": chunk.rows, "conns": chunk.conns}
        if len(self.lost) >= MAX_LOST:  # merge into the last entry
            last = self.lost[-1]
            entry = {"from": min(last["from"], entry["from"]), "to": max(last["to"], entry["to"]),
                     "rows": last["rows"] + entry["rows"], "conns": last["conns"] + entry["conns"]}
            self.lost[-1] = entry
        else:
            self.lost.append(entry)

    def seal(self, force=False):
        """Seal the live table into chunks (if the outbox has room). An empty
        table is sealed as a heartbeat every HEARTBEAT_INTERVAL, or when forced."""
        now = self.clock()
        if self.pending_bytes() >= self.outbox_cap:
            return 0
        if not self.rec.table and not force and not self.lost and now - self.last_seal < HEARTBEAT_INTERVAL:
            return 0
        rows, overflow = self.rec.take()
        self.last_seal = now
        encoded = sorted((_dumps(r), r) for r in rows)
        made = 0
        overhead = 1024 + len(_dumps(self.lost)) + len(_dumps(self.stats()))
        batch, size = [], overhead
        groups = []
        for raw, row in encoded:
            if batch and (size + len(raw) + 1 > self.max_chunk or len(batch) >= MAX_CHUNK_ROWS):
                groups.append(batch)
                batch, size = [], overhead
            batch.append(row)
            size += len(raw) + 1
        groups.append(batch)
        for i, group in enumerate(groups):
            self._append(group, overflow if i == 0 else 0, now)
            made += 1
        self.wake.set()
        return made

    def _append(self, rows, overflow, now):
        self.seq += 1
        lost, self.lost = self.lost, []
        envelope = {"v": 1, "boot": self.boot, "seq": self.seq, "sealed_at": int(now), "rev": self.rev,
                    "overflow": overflow, "lost": lost, "stats": self.stats(), "rows": rows}
        firsts = [r["first"] for r in rows] or [int(now)]
        lasts = [r["last"] for r in rows] or [int(now)]
        self.outbox.append(Chunk(self.seq, _dumps(envelope), now, len(rows),
                                 sum(r["conns"] for r in rows), min(firsts), max(lasts)))

    async def deliver_once(self):
        """Try the oldest chunk. Returns seconds to wait before the next try
        (0 = go on), or None when the outbox is empty."""
        while self.outbox and self.clock() - self.outbox[0].sealed_at > MAX_CHUNK_AGE:
            self._drop(self.outbox.popleft(), "older than 24 h")
        if not self.outbox:
            return None
        chunk = self.outbox[0]
        try:
            status, retry_after = await self.post(chunk.body)
        except (TimeoutError, OSError, ValueError) as exc:
            status, retry_after = None, None
            log.info("report %s not delivered: %s", chunk.seq, type(exc).__name__)
        if status in (200, 409):
            self.outbox.popleft()
            self.last_ack = self.clock()
            self.backoff = 0
            return 0
        if status in (400, 413, 422):
            self._drop(self.outbox.popleft(), f"rejected ({status})")
            self.backoff = 0
            return 0
        if status in (429, 503):
            self.backoff = 0
            return min(max(retry_after or 30, 1), MAX_RETRY_AFTER)
        delay = BACKOFF[min(self.backoff, len(BACKOFF) - 1)]
        self.backoff += 1
        return delay

    def _drop(self, chunk, why):
        self.dropped += 1
        self._record_lost(chunk)
        log.warning("report %s dropped: %s (%s rows, %s connections)", chunk.seq, why, chunk.rows, chunk.conns)

    async def run(self):
        """Seal every SEAL_INTERVAL (and at each UTC hour) and deliver continuously."""
        def next_after(t):
            return min(t + SEAL_INTERVAL, (int(t // 3600) + 1) * 3600)

        next_seal = next_after(self.clock())
        while True:
            now = self.clock()
            if now >= next_seal:
                self.seal()
                next_seal = next_after(now)
            delay = await self.deliver_once()
            if delay == 0:
                continue
            wait = min(delay if delay is not None else SEAL_INTERVAL, max(next_seal - self.clock(), 0.1))
            self.wake.clear()
            try:
                await asyncio.wait_for(self.wake.wait(), wait)
            except TimeoutError:
                pass

    async def flush(self, budget=3.0):
        """On SIGTERM: seal, then one delivery pass within ``budget`` seconds."""
        self.seal(force=True)
        deadline = self.clock() + budget
        while self.outbox and self.clock() < deadline:
            try:
                delay = await asyncio.wait_for(self.deliver_once(), max(deadline - self.clock(), 0.1))
            except TimeoutError:
                break
            if delay:
                break


async def http_post(host, port, path, token, body, timeout=10.0):
    """POST ``body`` (JSON) with a bearer token; (status, Retry-After seconds)."""
    async def go():
        reader, writer = await asyncio.open_connection(host, port)
        try:
            writer.write((f"POST {path} HTTP/1.1\r\nHost: {host}:{port}\r\n"
                          f"Authorization: Bearer {token}\r\nContent-Type: application/json\r\n"
                          f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode() + body)
            await writer.drain()
            head = await reader.readuntil(b"\r\n\r\n")
            lines = head.decode("latin-1").split("\r\n")
            status = int(lines[0].split(" ")[1])
            retry_after = None
            for line in lines[1:]:
                name, _, value = line.partition(":")
                if name.strip().lower() == "retry-after":
                    try:
                        retry_after = int(value.strip())
                    except ValueError:
                        retry_after = None
            return status, retry_after
        finally:
            writer.close()
    try:
        return await asyncio.wait_for(go(), timeout)
    except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, IndexError) as exc:
        raise ValueError("bad response") from exc
