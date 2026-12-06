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

# `proxy` + `throttled`: refused by a rate limit before the request was read,
# so neither the kind nor the destination is known (host/sni `(other)`, port 0).
KINDS = ("connect", "http", "proxy")
OUTCOMES = ("ok", "refused_none", "blocked_port", "unresolved", "private_addr", "connect_failed", "bad_request",
            "throttled")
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
MAC = re.compile(r"^02(?::[0-9a-f]{2}){5}$")
MAX_PAUSE = 24 * 3600
MAX_ANSWER = 4096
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
SIOCGIFHWADDR = 0x8927


def _iface_addr(name):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        packed = fcntl.ioctl(s.fileno(), SIOCGIFADDR, struct.pack("256s", name.encode()[:15]))
        return socket.inet_ntoa(packed[20:24])
    except OSError:
        return None
    finally:
        s.close()


def _iface_mac(name):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        packed = fcntl.ioctl(s.fileno(), SIOCGIFHWADDR, struct.pack("256s", name.encode()[:15]))
        return ":".join(f"{b:02x}" for b in packed[18:24])
    except OSError:
        return None
    finally:
        s.close()


class Interfaces:
    """Which interface holds a local IPv4 address (name, index, MAC), with a
    cache that is re-validated on every lookup (one ioctl) and rebuilt on a miss."""

    def __init__(self, scan=None, addr_of=_iface_addr, index_of=None, mac_of=_iface_mac):
        self._scan = scan or socket.if_nameindex
        self._addr_of = addr_of
        self._index_of = index_of or socket.if_nametoindex
        self._mac_of = mac_of
        self._cache = {}

    def _rebuild(self):
        self._cache = {}
        for index, name in self._scan():
            ip = self._addr_of(name)
            if ip:
                self._cache[ip] = (name, index, self._mac_of(name))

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

    Each entry names the MAC the supervisor gave the gateway's interface on
    that app network (derived from the network's Docker ID, which is new for
    every network, and a network is created again for every app revision).
    An entry binds to the interface holding its IP only if that interface has
    its MAC, and stays bound to that interface: if the IP moves (the network
    was removed and created again) or the entry was built for an earlier
    network (a delayed or stale push), the entry is void and the connection
    is ``(unmapped)``. A stale owner, or an earlier revision, is never applied."""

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
        if not isinstance(e, dict) or set(e) - {"app", "install", "version", "digest", "mac"}:
            raise Invalid("bad entry")
        if not (isinstance(e.get("mac"), str) and MAC.match(e["mac"])):
            raise Invalid("bad mac")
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
        return (app, install, version, digest), e["mac"]

    def _bind(self, ip, mac):
        iface = self.interfaces.of(ip)
        return iface if iface is not None and iface[2] == mac else None

    def apply(self, gen, slots):
        if not isinstance(gen, int) or isinstance(gen, bool) or gen < 1:
            raise Invalid("bad gen")
        if gen <= self.gen:
            raise Conflict(f"gen {gen} <= {self.gen}")
        if not isinstance(slots, dict) or len(slots) > 1024:
            raise Invalid("bad slots")
        checked = {ip: self._validate(ip, e) for ip, e in slots.items()}
        entries = {ip: (ident, self._bind(ip, mac)) for ip, (ident, mac) in checked.items()}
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

def _new_row(now):
    return {"addrs": set(), "conns": 0, "up": 0, "down": 0, "first": int(now), "last": int(now),
            "mismatch": False, "ech": False}


class Recorder:
    """The live rollup table: (hour, app, install, version, digest, kind,
    host, sni, port, outcome) -> counters. Bytes land in the hour they flow.

    The table never holds more than ``max_keys`` keys. Past ``max_keys -
    reserve`` a new key goes to that app/hour's ``(other)`` key; when even
    that can't be added, its counts go to ``spill`` (totals only, no names).
    Either way ``overflow`` counts it. While ``paused`` nothing is kept.

    A row a seal has taken (``pop``) keeps its slot reserved (``held``)
    until the seal commits it to a chunk (``commit``) or gives it back
    (``restore(..., reserved=True)``), so traffic recorded meanwhile can't
    take the slot and push the row into spill. A held key stays visible:
    new traffic for it starts a fresh row in its own reserved slot, which
    the commit leaves live (sealed next time) and a restore merges into."""

    def __init__(self, clock=time.time, max_keys=MAX_KEYS):
        self.clock = clock
        self.max_keys = max_keys
        self.reserve = max(1, max_keys // 16)
        self.table = {}
        self.overflow = 0
        self.spill = _new_row(0)
        self.paused = False
        self.held_keys = set()  # keys a seal has taken and not yet committed or restored
        self.held = 0  # of those, the ones whose slot isn't back in the table

    def used(self):
        return len(self.table) + self.held

    def _row(self, ident, kind, host, sni, port, outcome, mism=False, ech=False):
        now = self.clock()
        if self.paused:
            return _new_row(now)  # counted nowhere
        hour = int(now // 3600)
        key = (hour, *ident, kind, host, sni, port, outcome)
        row = self.table.get(key) or self._reclaim(key, now)
        if row is None:
            if self.used() >= self.max_keys - self.reserve:
                self.overflow += 1
                key = (hour, *ident, kind, N.OTHER, N.OTHER, 0, outcome)
                row = self.table.get(key) or self._reclaim(key, now)
            if row is None:
                if self.used() >= self.max_keys:
                    return self.spill
                row = self.table[key] = _new_row(now)
        row["last"] = max(row["last"], int(now))
        row["mismatch"] |= mism
        row["ech"] |= ech
        return row

    def _reclaim(self, key, now):
        """A fresh row for a key a seal holds, in that key's reserved slot."""
        if key not in self.held_keys or key in self.table:
            return None
        self.held -= 1
        row = self.table[key] = _new_row(now)
        return row

    def _release(self, key):
        """The seal is done with ``key``: its reserved slot is free unless
        new traffic already moved it back into the table."""
        if key not in self.held_keys:
            return
        self.held_keys.discard(key)
        if key not in self.table:
            self.held -= 1

    def event(self, ident, kind, host, sni, port, outcome, mism=False):
        """One connection that never carried data (refused or failed)."""
        self._row(ident, kind, host, sni, port, outcome, mism)["conns"] += 1

    def flow(self, ident, kind, host, port, addr, sni=None, mism=False):
        return Flow(self, ident, kind, host, port, addr, sni, mism)

    @staticmethod
    def key_of(r):
        return (r["hour"], r["app"], r["install"], r["version"], r["digest"], r["kind"], r["host"], r["sni"],
                r["port"], r["outcome"])

    @staticmethod
    def _out(key, r):
        hour, app, install, version, digest, kind, host, sni, port, outcome = key
        return {"hour": hour, "app": app, "install": install, "version": version, "digest": digest,
                "kind": kind, "host": host, "sni": sni, "port": port, "outcome": outcome,
                "addrs": sorted(r["addrs"]), "conns": r["conns"], "up": r["up"], "down": r["down"],
                "first": r["first"], "last": r["last"], "mismatch": r["mismatch"], "ech": r["ech"]}

    def take_totals(self):
        """(overflow, spill), zeroed in the table."""
        overflow, self.overflow = self.overflow, 0
        spill, self.spill = self.spill, _new_row(0)
        return overflow, {"conns": spill["conns"], "up": spill["up"], "down": spill["down"]}

    def pop(self, key):
        """One row out of the table (None if it is gone); its slot stays
        reserved until ``commit`` or ``restore(..., reserved=True)``."""
        r = self.table.pop(key, None)
        if r is None:
            return None
        self.held_keys.add(key)
        self.held += 1
        return self._out(key, r)

    def commit(self, rows):
        """Popped ``rows`` are in a chunk: their slots are free (or stay with
        the fresh rows recorded for the same keys meanwhile)."""
        for r in rows:
            self._release(self.key_of(r))

    def take(self):
        """(rows, overflow, spill) and an empty table."""
        rows, self.table = self.table, {}
        overflow, spill = self.take_totals()
        return [self._out(k, r) for k, r in rows.items()], overflow, spill

    def restore(self, rows, overflow=0, spill=None, reserved=False):
        """Put rows that were taken but not sealed back (merging with anything
        recorded since), so nothing is lost when the outbox has no room."""
        for r in rows:
            key = self.key_of(r)
            if reserved:
                self._release(key)  # its own slot, or its fresh row: always room below
            row = self.table.get(key)
            if row is None:
                if self.used() >= self.max_keys:
                    row = self.spill
                else:
                    row = self.table[key] = _new_row(r["first"])
            if row is not self.spill:
                row["addrs"].update(r["addrs"][:MAX_ADDRS - len(row["addrs"])] if len(row["addrs"]) < MAX_ADDRS
                                    else [])
                row["first"] = min(row["first"], r["first"])
                row["last"] = max(row["last"], r["last"])
                row["mismatch"] |= r["mismatch"]
                row["ech"] |= r["ech"]
            row["conns"] += r["conns"]
            row["up"] += r["up"]
            row["down"] += r["down"]
        self.overflow += overflow
        for k in ("conns", "up", "down"):
            self.spill[k] += (spill or {}).get(k, 0)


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
    """A sealed report. ``carried`` is the ``lost`` list it took from the
    reporter (the first chunk of a seal only): if this chunk is dropped too,
    those entries go back, so a second drop never erases the first one."""
    __slots__ = ("seq", "body", "sealed_at", "rows", "conns", "first", "last", "carried")

    def __init__(self, seq, body, sealed_at, rows, conns, first, last, carried=()):
        self.seq, self.body, self.sealed_at = seq, body, sealed_at
        self.rows, self.conns, self.first, self.last = rows, conns, first, last
        self.carried = tuple(carried)


def _dumps(obj):
    return json.dumps(obj, separators=(",", ":"), sort_keys=True).encode()


SEAL_SLICE = 256  # rows encoded between event-loop turns while sealing
_ROWS_MARK = "\x00rows\x00"  # stands in for the rows while the envelope is encoded
_ROWS_SLOT = b'"rows":' + _dumps(_ROWS_MARK)


class Reporter:
    """Seal the live table into immutable chunks; deliver them in order.

    A chunk's bytes never change after its ``seq`` is assigned, so a retry
    can't double-count. The outbox is a hard cap: a row is sealed only if its
    chunk still fits; rows that don't stay in (go back to) the live table,
    which keeps merging. When the next delivery attempt is due is decided
    only by the hub's answers (``retry_at``), never by sealing.

    The hub can answer an accepted chunk with ``pause`` (seconds): reports
    are turned off on that hub. The gateway then keeps nothing, drops what it
    holds, and sends only heartbeats, whose answers renew or end the pause."""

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
        self.max_chunk = min(max_chunk, outbox_bytes)
        self.seq = 0
        self.lost = []
        self.lost_total = 0
        self.dropped = 0
        self.last_seal = 0.0
        self.last_ack = None
        self.backoff = 0
        self.retry_at = 0.0
        self.paused_until = 0.0
        self.next_seal = self._next_after(clock())
        self.wake = asyncio.Event()

    def pending_bytes(self):
        return sum(len(c.body) for c in self.outbox)

    @property
    def paused(self):
        return self.clock() < self.paused_until

    def _record_lost(self, chunk):
        """A dropped chunk: first the entries it carried (they were never
        delivered either), then its own rows."""
        self.lost_total += 1
        for entry in chunk.carried:
            self._add_lost(dict(entry))
        self._add_lost({"from": chunk.first, "to": chunk.last, "rows": chunk.rows, "conns": chunk.conns})

    def _add_lost(self, entry):
        if len(self.lost) >= MAX_LOST:  # merge into the last entry
            last = self.lost[-1]
            entry = {"from": min(last["from"], entry["from"]), "to": max(last["to"], entry["to"]),
                     "rows": last["rows"] + entry["rows"], "conns": last["conns"] + entry["conns"]}
            self.lost[-1] = entry
        else:
            self.lost.append(entry)

    def _envelope(self, rows, overflow, spill, lost, now, seq):
        return _dumps({"v": 1, "boot": self.boot, "seq": seq, "sealed_at": int(now), "rev": self.rev,
                       "overflow": overflow, "spill": spill, "lost": lost, "stats": self.stats(),
                       "paused": self.paused, "rows": rows})

    def _frame(self, overflow, spill, lost, now, seq):
        """The envelope around its rows: (before, after). Rows are encoded
        once, as they leave the table, and spliced in between, so the body is
        byte-for-byte ``_envelope`` with those rows."""
        body = self._envelope(_ROWS_MARK, overflow, spill, lost, now, seq)
        before, mark, after = body.partition(_ROWS_SLOT)
        if not mark:
            raise RuntimeError("the rows marker is missing from the envelope")
        return before + b'"rows":', after

    def seal(self, force=False):
        """Seal the live table into chunks, row by row while the outbox has
        room. An empty table is sealed as a heartbeat every
        HEARTBEAT_INTERVAL, or when forced. Returns the number of chunks made."""
        for _ in self._sealing(force):
            pass
        return self._made

    async def seal_async(self, force=False):
        """``seal`` that lets the event loop run every SEAL_SLICE rows, so a
        full table (thousands of rows, ~100 ms of encoding on the gateway's
        CPU share) never stalls the relays it shares the loop with."""
        steps = self._sealing(force)
        try:
            for _ in steps:
                await asyncio.sleep(0)
        finally:
            steps.close()  # cancelled mid-seal: the rows it held go back to the table
        return self._made

    def _sealing(self, force):
        """The seal, as a generator that yields between slices. Rows leave
        the table one at a time, only as far as the outbox has room, so a
        full outbox costs one row, not the table. A row taken but not sealed
        (no room, or the seal was interrupted) goes back to the table."""
        self._made = 0
        now = self.clock()
        self.rec.paused = self.paused
        if not self.rec.table and not force and not self.lost and now - self.last_seal < HEARTBEAT_INTERVAL:
            return
        room = self.outbox_cap - self.pending_bytes()
        if room <= 0:
            return
        rec = self.rec
        overflow, spill = rec.take_totals()
        keys = list(rec.table)
        pos = 0
        held = []  # taken rows not yet in a chunk: [(raw, row)]
        made = 0
        try:
            while True:
                first = made == 0
                lost = self.lost if first else []
                before, after = self._frame(overflow if first else 0, spill if first else {}, lost, now,
                                            self.seq + 1)
                limit = min(self.max_chunk, room)
                size = len(before) + len(after) + 4
                n = 0  # rows of ``held`` in this chunk
                while n < MAX_CHUNK_ROWS:
                    if n == len(held):
                        if pos >= len(keys):
                            break
                        key = keys[pos]
                        pos += 1
                        row = rec.pop(key)
                        if row is not None:
                            held.append((_dumps(row), row))
                        if pos % SEAL_SLICE == 0:
                            yield  # only with every taken row in ``held``
                        if row is None:
                            continue
                    raw = held[n][0]
                    if size + len(raw) + 1 > limit:
                        break
                    size += len(raw) + 1
                    n += 1
                if size > limit or (n == 0 and (held or not first)):
                    break  # not even one row (or the envelope) fits, or nothing is left: keep the rest live
                batch = held[:n]
                body = before + b"[" + b",".join(raw for raw, _ in batch) + b"]" + after
                if len(body) > room:
                    break
                del held[:n]
                rec.commit([r for _, r in batch])
                self.seq += 1
                carried = ()
                if first:
                    carried, self.lost = self.lost, []
                rows = [r for _, r in batch]
                # The first chunk also carries the spill: if it is dropped, those connections are lost too.
                conns = sum(r["conns"] for r in rows) + (spill.get("conns", 0) if first else 0)
                self.outbox.append(Chunk(self.seq, body, now, len(rows), conns,
                                         min([r["first"] for r in rows] or [int(now)]),
                                         max([r["last"] for r in rows] or [int(now)]), carried))
                room -= len(body)
                made += 1
                self._made = made
                if not held and pos >= len(keys):
                    break
        finally:
            self._made = made
            if held or not made:
                rec.restore([r for _, r in held], 0 if made else overflow, None if made else spill,
                            reserved=True)
            if made:
                self.last_seal = now
                self.wake.set()

    async def deliver_once(self):
        """Try the oldest chunk. Returns seconds to wait before the next try
        (0 = go on), or None when the outbox is empty."""
        while self.outbox and self.clock() - self.outbox[0].sealed_at > MAX_CHUNK_AGE:
            self._drop(self.outbox.popleft(), "older than 24 h")
        if not self.outbox:
            return None
        chunk = self.outbox[0]
        result = None
        try:
            answer = await self.post(chunk.body)
            status, retry_after = answer[0], answer[1]
            result = answer[2] if len(answer) > 2 else None
        except (TimeoutError, OSError, ValueError) as exc:
            status, retry_after = None, None
            log.info("report %s not delivered: %s", chunk.seq, type(exc).__name__)
        pause = None
        if status == 200:
            # Accepted only when the hub names this chunk: {"result": {"ack": <seq>}}.
            ack = result.get("ack") if isinstance(result, dict) else None
            if isinstance(ack, int) and not isinstance(ack, bool) and ack == chunk.seq:
                pause = result.get("pause")
            else:
                log.info("report %s: the answer did not acknowledge it", chunk.seq)
                status = None  # a failed delivery: back off, resend the same bytes
        if status in (200, 409):
            self.outbox.popleft()
            self.last_ack = self.clock()
            self.backoff = 0
            if status == 200:
                self._set_pause(pause)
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

    def _set_pause(self, pause):
        was = self.paused
        if isinstance(pause, int) and not isinstance(pause, bool) and pause > 0:
            self.paused_until = self.clock() + min(pause, MAX_PAUSE)
            if not was:
                # Reports are off on the hub: keep nothing and send nothing but heartbeats.
                held = len(self.outbox)
                self.outbox.clear()
                self.rec.take()
                self.lost = []
                log.info("reports turned off by the hub; %s held chunks discarded", held)
        elif was or self.paused_until:
            self.paused_until = 0.0
            log.info("reports turned on by the hub")
        self.rec.paused = self.paused

    def _drop(self, chunk, why):
        self.dropped += 1
        self._record_lost(chunk)
        log.warning("report %s dropped: %s (%s rows, %s connections)", chunk.seq, why, chunk.rows, chunk.conns)

    async def step(self):
        """One pass of the run loop; returns how long to wait before the next."""
        now = self.clock()
        if now >= self.next_seal:
            await self.seal_async()
            self.next_seal = self._next_after(now)
        if self.outbox and self.clock() >= self.retry_at:
            delay = await self.deliver_once()
            if delay == 0:
                return 0
            if delay is not None:
                self.retry_at = self.clock() + delay
        wake_at = self.next_seal
        if self.outbox:
            wake_at = min(wake_at, max(self.retry_at, self.clock()))
        return max(wake_at - self.clock(), 0.1)

    @staticmethod
    def _next_after(t):
        return min(t + SEAL_INTERVAL, (int(t // 3600) + 1) * 3600)

    async def run(self):
        """Seal every SEAL_INTERVAL (and at each UTC hour); deliver when the
        hub's last answer allows."""
        self.next_seal = self._next_after(self.clock())
        while True:
            wait = await self.step()
            if wait == 0:
                continue
            self.wake.clear()
            try:
                # A seal only wakes delivery early when no retry is pending.
                await asyncio.wait_for(self.wake.wait(), wait)
            except TimeoutError:
                pass

    async def flush(self, budget=3.0):
        """On SIGTERM: seal, then one delivery pass within ``budget`` seconds
        (a pending retry deadline is ignored: this is the last chance)."""
        self.seal(force=True)
        deadline = self.clock() + budget
        while self.outbox and self.clock() < deadline:
            try:
                delay = await asyncio.wait_for(self.deliver_once(), max(deadline - self.clock(), 0.1))
            except TimeoutError:
                break
            if delay:
                break


async def _read_to_eof(reader):
    """A body framed by the connection closing; None past MAX_ANSWER."""
    data = b""
    while len(data) <= MAX_ANSWER:
        part = await reader.read(MAX_ANSWER + 1 - len(data))
        if not part:
            return data
        data += part
    return None


_HEX = frozenset(b"0123456789abcdefABCDEF")
MAX_TRAILERS = 4096  # bytes of trailer section after the last chunk
# RFC 9110 5.6.2 tchar (a field name is a token) and 5.5 field-value bytes:
# visible ASCII, obs-text, SP and HTAB; no NUL, bare CR, bare LF or other controls.
_TCHAR = b"!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
_VCHAR = bytes(range(0x21, 0x7F)) + bytes(range(0x80, 0x100)) + b" \t"


async def _read_trailers(reader):
    """The trailer section and the final CRLF after the last chunk (RFC 9112
    7.1.2). True when complete; False when a line isn't a field or the section
    is past MAX_TRAILERS. A truncated section raises IncompleteReadError (the
    caller's "bad response"); the post timeout bounds the wait."""
    seen = 0
    while True:
        line = await reader.readuntil(b"\r\n")
        seen += len(line)
        if seen > MAX_TRAILERS:
            return False
        if line == b"\r\n":
            return True
        name, colon, value = line[:-2].partition(b":")
        if not colon or not name or name.strip(_TCHAR) or value.strip(_VCHAR):
            return False


async def _read_chunked(reader):
    """A chunked body (RFC 9112 7.1) up to and including its final CRLF; None
    when malformed or past MAX_ANSWER / MAX_TRAILERS. The body counts only once
    the whole message has arrived."""
    data = b""
    while True:
        line = await reader.readuntil(b"\r\n")
        size = line[:-2].split(b";", 1)[0].strip()
        if not size or len(size) > 8 or not set(size) <= _HEX:
            return None
        size = int(size, 16)
        if size == 0:
            return data if await _read_trailers(reader) else None
        if len(data) + size > MAX_ANSWER:
            return None
        data += await reader.readexactly(size)
        if await reader.readexactly(2) != b"\r\n":
            return None


async def http_post(host, port, path, token, body, timeout=10.0):
    """POST ``body`` (JSON) with a bearer token; (status, Retry-After seconds,
    the broker envelope's ``result`` object on a 200, else None)."""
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
            retry_after, length, chunked, framing_ok = None, None, False, True
            for line in lines[1:]:
                name, _, value = line.partition(":")
                name, value = name.strip().lower(), value.strip()
                if name == "retry-after":
                    retry_after = int(value) if value.isascii() and value.isdigit() else None
                elif name == "content-length":
                    if length is not None or not (value.isascii() and value.isdigit()):
                        framing_ok = False  # repeated or malformed: trust no body
                    else:
                        length = int(value)
                elif name == "transfer-encoding":
                    if value.lower() == "chunked" and not chunked:
                        chunked = True
                    else:
                        framing_ok = False
            if length is not None and chunked:
                framing_ok = False
            result = None
            if status == 200 and framing_ok:
                if chunked:
                    raw = await _read_chunked(reader)
                elif length is not None:
                    raw = await reader.readexactly(length) if 0 < length <= MAX_ANSWER else None
                else:
                    # No length (we sent Connection: close): the body ends at EOF.
                    raw = await _read_to_eof(reader)
                try:
                    answer = json.loads(raw) if raw else None
                except ValueError:
                    answer = None
                # The hub's broker envelope: {"ok": true, "result": {"ack": <seq>, "pause": <s>}}.
                if isinstance(answer, dict) and isinstance(answer.get("result"), dict):
                    result = answer["result"]
            return status, retry_after, result
        finally:
            writer.close()
    try:
        return await asyncio.wait_for(go(), timeout)
    except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, IndexError) as exc:
        raise ValueError("bad response") from exc
