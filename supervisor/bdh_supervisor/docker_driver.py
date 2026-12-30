"""The Docker implementation of :class:`~bdh_supervisor.driver.RuntimeDriver`.

Every container it creates comes from :mod:`bdh_supervisor.templates`; this
module only maps those specs onto the Docker API.
"""
import base64
import datetime
import hashlib
import http.client
import io
import json
import logging
import os
import re
import socket
import tarfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

import docker
from docker.errors import APIError, DockerException, ImageNotFound, NotFound
from docker.types import IPAMConfig, IPAMPool, Mount

from . import dnsprobe
from . import templates as T
from .driver import ContainerState, DriverError, RuntimeDriver, token_fingerprint
from .gateway import control_bearer
from .models import COMPANIONS, NETWORK_LAN, NETWORK_NONE, NETWORK_OUTBOUND

log = logging.getLogger("bdh.supervisor.docker")

GATEWAY_IP_LABEL = "bdh.gateway_ip"
# The app revision a network was created for: a new revision gets a new network,
# so the gateway's attribution can never carry over from the previous one.
REVISION_LABEL = "bdh.revision"
APP_JSON = "/opt/bdh/app.json"
BASE_LABEL = "org.blackdiamondlodge.bdh.runtime"
HUB_API_LABEL = "org.blackdiamondlodge.bdh.hub_api"
MAX_MANIFEST_BYTES = 256 * 1024
GATEWAY_READY_TIMEOUT = 20
GATEWAY_ATTACH_TRIES = 3
# Longer than the gateway's own close grace + flush budget (1 + 3 s).
GATEWAY_STOP_TIMEOUT = 10
# Retry a failed gateway pull, or a candidate that never answered, after 1, 2,
# 5, 15, then every 60 min. Those keep the running gateway untouched, and the
# deadline is checked at the point of retry (under the gateway lock), so the
# hourly prepare() doesn't retry early either. A swap that fell back to the
# previous image, once that image is confirmed serving at .254, is held: never
# retried on a timer (each try stops the running gateway), only when the
# gateway image or the app networks change, or on POST /gateway/retry. The hold
# is kept in the state dir, so a supervisor restart doesn't release it. A
# failed recovery with nothing confirmed serving keeps the timed backoff.
GATEWAY_BACKOFF = (60, 120, 300, 900, 3600)
# While a fallback is held, how often gateway_tick() lists the app networks to see a change.
GATEWAY_HOLD_CHECK = 60
HOLD_READY_TIMEOUT = 5      # a held fallback that can't answer /ready in this long loses its hold
HOLD_FILE = "gateway.hold"
# The gateway's own credential for gateway.egress_report (never logged or returned).
TOKEN_FILE = "gateway.token"  # noqa: S105 - a file name; {"token", "epoch"}
RECOVER_READY_TIMEOUT = 5
MAPGEN_FILE = "gateway.mapgen"
TOKEN_RE = re.compile(r"^bdhgw1_[A-Za-z0-9_-]{43}$")
SLOT_HEAL_INTERVAL = 300
CONTROL_TIMEOUT = 3
DNS_CHECK_INTERVAL = 24 * 3600
DNS_SNIFF_SECONDS = 120


def _atomic_write(path, text, mode=0o600):
    """tmp + fsync + rename + directory fsync."""
    path = Path(path)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w") as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)
    dfd = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def gateway_mac(network_id):
    """The MAC the gateway's interface on an app network gets: locally
    administered, derived from the network's Docker ID (new for every
    network). The slot map names it, so an entry can only bind to the
    interface of the network it was built for."""
    digest = hashlib.sha256(network_id.encode()).digest()
    return "02:" + ":".join(f"{b:02x}" for b in digest[:5])


def revision(image):
    """What identifies an app revision: its digest, else the image reference."""
    return image.rsplit("@", 1)[1] if "@sha256:" in (image or "") else (image or "")[:200]


def new_gateway_token():
    return "bdhgw1_" + base64.urlsafe_b64encode(os.urandom(32)).rstrip(b"=").decode()


class DockerDriver(RuntimeDriver):
    def __init__(self, cfg, client=None, clock=time.monotonic, sleep=time.sleep):
        self.cfg = cfg
        self.client = client or docker.from_env(version="auto", timeout=120)
        self.api = self.client.api
        self.firewall_ok = False
        self.clock, self._sleep = clock, sleep
        self._gw_lock = threading.RLock()
        self._gw_health = {"state": "unknown", "detail": "", "ref": cfg.gateway_ref}
        self._gw_failures, self._gw_retry_at = 0, 0.0
        # {"ref", "nets", "detail"} while a confirmed fallback is held (persisted); None otherwise
        self._gw_held = self._load_hold()
        self._gw_hold_checked = 0.0  # clock() of the last network read for the hold in gateway_tick()
        self._mac_noted = set()     # (network, MAC) pairs already logged as not the requested MAC
        self._token_override = None
        self._slot_cache = {}
        self._slots_pushed_at = None
        if self._gw_held is not None:
            self._gw_health = {"state": "degraded", "detail": self._gw_held.get("detail", ""),
                               "ref": cfg.gateway_ref, "retry": "on_change"}
        self._dns_health = {"state": "unknown", "checked": None}
        self._dns_due = 0.0
        self._dns_thread = None
        self._dns_unknown = 0
        self._image_labels = {}

    # -- shared pieces -------------------------------------------------

    def prepare(self):
        self._ensure_image(self.cfg.supervisor_image)
        self._ensure_network(T.egress_network_spec(self.cfg))
        self.firewall_ok = self.apply_firewall()
        self._ensure_gateway()
        self.refresh_companions()
        return {"firewall": self.firewall_ok, "gateway": self.gateway_health()}

    def refresh_companions(self):
        """Re-pull the companions' tags; ``state`` then flags containers on an old image."""
        for name in COMPANIONS:
            ref = T.companion_image(self.cfg, name)
            try:
                self.api.pull(ref)
            except APIError as exc:
                log.warning("cannot refresh %s: %s", ref, exc)

    def apply_firewall(self):
        if self.cfg.firewall == "off":
            return False
        try:
            code, output = self._run_once(T.firewall_container(self.cfg, self.cfg.supervisor_image), 60)
        except DriverError as exc:
            log.error("firewall helper failed: %s", exc)
            return False
        if code != 0:
            log.error("firewall helper exited %s: %s", code, output[-2000:])
            return False
        return True

    def _image_id(self, ref):
        try:
            return self.client.images.get(ref).id
        except ImageNotFound:
            return ""

    def _ensure_image(self, ref):
        if self._image_id(ref):
            return
        try:
            self.api.pull(ref)
        except APIError as exc:
            raise DriverError(f"cannot pull {ref}: {exc}") from exc

    def _ensure_network(self, spec, extra_labels=None):
        wanted_labels = {**spec["labels"], **(extra_labels or {})}
        try:
            net = self.client.networks.get(spec["name"])
            attrs = net.attrs
            subnets = [c.get("Subnet") for c in (attrs.get("IPAM") or {}).get("Config") or []]
            same = (subnets == [spec["subnet"]] and bool(attrs.get("Internal")) == spec["internal"]
                    and all((attrs.get("Labels") or {}).get(k) == v for k, v in wanted_labels.items()))
            if same:
                return net
            log.info("recreating network %s", spec["name"])
            net.reload()
            for cid in list((net.attrs.get("Containers") or {}).keys()):
                try:
                    net.disconnect(cid, force=True)
                except APIError:
                    pass
            net.remove()
        except NotFound:
            pass
        return self.client.networks.create(
            spec["name"], driver=spec["driver"], internal=spec["internal"], check_duplicate=True,
            ipam=IPAMConfig(pool_configs=[IPAMPool(subnet=spec["subnet"])]),
            labels=wanted_labels, options=spec["options"],
        )

    # -- the shared gateway ------------------------------------------------
    #
    # The gateway runs its own image (cfg.gateway_ref, pinned by digest and
    # baked into the supervisor release), so a supervisor-only release leaves
    # it alone. It is replaced only when its image or spec changes, and then
    # verify-first: a candidate starts at the spare egress address and must
    # answer /ready before the old one goes; the candidate is then renamed
    # and moved to .254 (same process, so no second recreate). If the new one
    # can't be attached, the previous image comes back. A failed pull keeps
    # the running gateway and retries with backoff (gateway_tick).

    def gateway_health(self):
        return dict(self._gw_health)

    def gateway_tick(self):
        """Retry a failed gateway update once its backoff has passed (or a held
        one once what it waits on changed); re-push the slot map every
        SLOT_HEAL_INTERVAL; start the DNS check when due. Eligibility is decided
        under the gateway lock, so a manual retry can't be overtaken by a tick
        that decided before it."""
        with self._gw_lock:
            due = False
            if self._gw_held is not None and self._gw_retry_at:
                self._set_hold(None)      # a later failure set a deadline: the timed path owns recovery
            if self._gw_held is not None:
                if self.clock() - self._gw_hold_checked >= GATEWAY_HOLD_CHECK:
                    self._gw_hold_checked = self.clock()
                    if not self._held_healthy():
                        # The hold spares only a healthy fallback. A stopped, silent or
                        # wrong-token one is recovered now (a hold sets no deadline;
                        # a failed recovery sets one through _gw_backoff()).
                        log.warning("gateway: the held fallback stopped serving; recovering")
                        self._set_hold(None)
                        due = True
                    else:
                        due = self._hold_changed()
            else:
                due = bool(self._gw_retry_at) and self.clock() >= self._gw_retry_at
            if due:
                try:
                    self._ensure_gateway()
                except DriverError as exc:
                    log.warning("gateway retry failed: %s", exc)
        if self._slots_pushed_at is None or self.clock() - self._slots_pushed_at >= SLOT_HEAL_INTERVAL:
            self.push_slots()
        self._maybe_dns_check()
        return self.gateway_health()

    def _gw_set(self, state, detail="", **extra):
        self._gw_health = {"state": state, "detail": detail, "ref": self.cfg.gateway_ref, **extra}
        if state == "ok":
            self._gw_failures, self._gw_retry_at = 0, 0.0
            self._set_hold(None)

    # -- the hold ------------------------------------------------------------------

    def _hold_nets(self):
        """The app networks by name and Docker ID (a recreated network is a change)."""
        nets = self.client.networks.list(filters={"label": [f"{T.MANAGED}=1", "bdh.role=network"]})
        return sorted([n.name, n.id] for n in nets)

    def _load_hold(self):
        try:
            hold = json.loads(self._state_path(HOLD_FILE).read_text())
        except FileNotFoundError:
            return None
        except (OSError, ValueError) as exc:
            # Unreadable: treat as held on the current image with the networks unknown.
            log.warning("gateway: the hold record is unreadable (%s); keeping the hold", type(exc).__name__)
            return {"ref": self.cfg.gateway_ref, "nets": None, "detail": "held (record unreadable)"}
        if not isinstance(hold, dict) or not isinstance(hold.get("ref"), str):
            return {"ref": self.cfg.gateway_ref, "nets": None, "detail": "held (record unreadable)"}
        nets = hold.get("nets")
        if nets is not None and not (isinstance(nets, list)
                                     and all(isinstance(n, list) and len(n) == 2 for n in nets)):
            nets = None
        return {"ref": hold["ref"], "nets": nets, "detail": str(hold.get("detail", ""))}

    def _set_hold(self, hold):
        if hold is None and self._gw_held is None:
            return
        self._gw_held = hold
        path = self._state_path(HOLD_FILE)
        try:
            if hold is None:
                path.unlink(missing_ok=True)
            else:
                _atomic_write(path, json.dumps(hold), 0o644)
        except OSError as exc:
            log.warning("gateway: cannot record the hold (%s); it lasts until the next restart",
                        type(exc).__name__)

    def _hold_changed(self):
        """Has what a held fallback waits on changed: the gateway image, or the
        app networks? A network list that can't be read is unknown, not a change;
        a hold recorded without one takes the first list it can read as its own."""
        held = self._gw_held
        if held["ref"] != self.cfg.gateway_ref:
            return True
        try:
            nets = self._hold_nets()
        except (APIError, DockerException, OSError) as exc:
            log.info("gateway: cannot list the app networks (%s); the hold stays", type(exc).__name__)
            return False
        if held["nets"] is None:
            self._set_hold({**held, "nets": nets})
            return False
        return nets != held["nets"]

    def _serving_on_committed_token(self):
        """The gateway is running and labelled with the committed token's verifier."""
        attrs = self._gateway_attrs()
        if not (attrs and (attrs.get("State") or {}).get("Running")):
            return False
        token = self.gateway_token()
        verifier = ((attrs.get("Config") or {}).get("Labels") or {}).get(T.TOKEN_VERIFIER_LABEL, "")
        return not token or verifier == T.token_verifier(token)

    def _held_healthy(self):
        """A held fallback still earns its hold: running on the committed token
        and answering /ready at .254."""
        return (self._serving_on_committed_token()
                and self._ready(T.host_ip(self.cfg, 255, T.GATEWAY_HOST), HOLD_READY_TIMEOUT))

    def _gw_hold(self, state, detail):
        """A swap fell back to the previous image, confirmed serving at .254: no
        timed retry (each one stops the running gateway). Retried when the
        gateway image or the app networks change, or on retry_gateway()."""
        self._gw_failures += 1
        self._gw_retry_at = 0.0
        self._gw_hold_checked = self.clock()
        try:
            nets = self._hold_nets()
        except (APIError, DockerException, OSError) as exc:
            log.warning("gateway: cannot list the app networks (%s); the hold records them later",
                        type(exc).__name__)
            nets = None
        self._set_hold({"ref": self.cfg.gateway_ref, "nets": nets, "detail": detail})
        self._gw_set(state, detail, retry="on_change")
        log.warning("gateway %s: %s (retried when the gateway image or the app networks change, "
                    "or on POST /gateway/retry)", state, detail)

    def retry_gateway(self):
        """The manual trigger: retry a held (or backing-off) gateway update now."""
        with self._gw_lock:
            self._set_hold(None)
            self._gw_retry_at = 0.0
            try:
                self._ensure_gateway(force=True)
            except DriverError as exc:
                log.warning("gateway retry failed: %s", exc)
            return self.gateway_health()

    def _gw_backoff(self, state, detail):
        delay = GATEWAY_BACKOFF[min(self._gw_failures, len(GATEWAY_BACKOFF) - 1)]
        self._gw_failures += 1
        self._gw_retry_at = self.clock() + delay
        self._set_hold(None)          # a deadline and a hold never coexist: the timed retry wins
        self._gw_set(state, detail, retry_in=delay)
        log.warning("gateway %s: %s (retry in %ss)", state, detail, delay)

    def _gateway_attrs(self, name=T.GATEWAY_NAME):
        try:
            return self.api.inspect_container(name)
        except NotFound:
            return None

    def _gateway_current(self, attrs, spec, image_id):
        """Same image (local image ID vs the container's image ID: like for
        like, never a manifest digest) and same spec stamp."""
        stamp = ((attrs.get("Config") or {}).get("Labels") or {}).get(T.SPEC_LABEL)
        return bool(image_id) and attrs.get("Image") == image_id and stamp in self._stamps(spec)

    def _ensure_gateway(self, force=False):
        """Bring the gateway to the current image, spec and token. True when
        the result was verified (answering at .254, attached everywhere).

        Unless ``force`` (the manual retry, a credential restore, an app start
        with no gateway running) or a rotation, a held fallback or a backoff
        deadline that hasn't passed only re-attaches the running gateway. A hold
        lasts only while the fallback is healthy (running on the committed token,
        answering at .254); otherwise it is dropped and recovery runs now. A
        deadline is never cut short."""
        with self._gw_lock:
            if self._token_override is None:
                self._recover_token()
            if not force and self._token_override is None:
                if self._gw_held is not None:
                    if self._held_healthy() and not self._hold_changed():
                        # A held fallback: the hourly prepare() mustn't stop the running gateway again.
                        self._attach("held")
                        return False
                    log.info("gateway: the held fallback is unhealthy or what it waits on changed; "
                             "recovering")
                    self._set_hold(None)
                elif self._gw_retry_at and self.clock() < self._gw_retry_at:
                    # Before the deadline nothing is recreated, whatever the reason
                    # (a failed pull, a silent candidate, a failed token restore).
                    attrs = self._gateway_attrs()
                    if attrs and (attrs.get("State") or {}).get("Running"):
                        self._attach("backing off")
                    return False
            ref = self.cfg.gateway_ref
            current = self._gateway_attrs()
            running = bool(current and (current.get("State") or {}).get("Running"))
            try:
                self._ensure_image(ref)
            except DriverError as exc:
                if running:
                    self._gw_backoff("stale", f"{exc}; keeping the running gateway")
                    self._attach("keeping the running gateway")
                    return False
                self._gw_backoff("down", str(exc))
                raise
            spec = T.gateway_container(self.cfg, ref, token=self.gateway_token())
            image_id = self._image_id(ref)
            if current is None:
                adopted = self._adopt_candidate(spec, image_id)
                if adopted is not None:
                    return adopted
            if running and self._gateway_current(current, spec, image_id):
                self._remove_container(T.GATEWAY_NEXT_NAME)
                self._attach("refresh")
                return self._verify_gateway(spec, image_id)
            if not running:
                # Nothing is serving: no point in a candidate.
                self._remove_container(T.GATEWAY_NEXT_NAME)
                self._create(spec, start=True)
                self._attach("cold start")
                return self._verify_gateway(spec, image_id)
            return self._replace_gateway(spec, image_id, current)

    def _attach(self, why):
        """Attach the gateway everywhere; a Docker error is logged and left to
        _verify_gateway, which retries, recreates and falls back."""
        try:
            self._connect_gateway_everywhere()
        except (APIError, NotFound, DockerException, OSError) as exc:
            log.warning("gateway: attach failed (%s): %s", why, exc)

    def _adopt_candidate(self, spec, image_id):
        """A supervisor stopped between removing the old gateway and renaming
        the candidate: finish the swap with the candidate instead of a new one.
        None when there was nothing to adopt, else whether it verified."""
        cand = self._gateway_attrs(T.GATEWAY_NEXT_NAME)
        if not cand:
            return None
        if (cand.get("State") or {}).get("Running") and self._gateway_current(cand, spec, image_id):
            log.info("gateway: adopting the replacement left by an interrupted swap")
            try:
                self.api.rename(cand["Id"], T.GATEWAY_NAME)
            except (APIError, NotFound) as exc:
                log.warning("gateway: rename failed: %s", exc)
            self._attach("adopt")
            return self._verify_gateway(spec, image_id)
        self._remove_container(T.GATEWAY_NEXT_NAME)
        return None

    def _replace_gateway(self, spec, image_id, current):
        self._save_prev(current)
        cand = T.gateway_container(self.cfg, spec["image"], candidate=True,
                                   token=spec["environment"].get(T.GATEWAY_TOKEN_ENV, ""))
        self._create(cand, start=True, stamp=T.spec_hash(spec))
        spare = cand["ipv4_address"]
        if not self._ready(spare, GATEWAY_READY_TIMEOUT):
            self._remove_container(T.GATEWAY_NEXT_NAME)
            self._gw_backoff("degraded", f"the new gateway did not answer at {spare}; keeping the old one")
            return False
        log.info("gateway: replacing %s with %s", current.get("Image", "")[:19], image_id[:19])
        # SIGTERM and a wait, so the old gateway seals and delivers what it holds.
        self._stop_container(T.GATEWAY_NAME, GATEWAY_STOP_TIMEOUT)
        self._remove_container(T.GATEWAY_NAME)
        try:
            self.api.rename(T.GATEWAY_NEXT_NAME, T.GATEWAY_NAME)
        except (APIError, NotFound) as exc:
            log.warning("gateway: rename failed: %s", exc)
        self._attach("swap")
        return self._verify_gateway(spec, image_id)

    def _stop_container(self, name, timeout):
        try:
            self.api.stop(name, timeout=timeout)
        except NotFound:
            pass
        except (APIError, DockerException, OSError) as exc:
            log.warning("gateway: stop of %s failed (%s); removing it", name, exc)

    def _verify_gateway(self, spec, image_id):
        """Check the gateway answers at .254 and sits on every network it should;
        repair the attachments, then recreate, then fall back to the previous image."""
        for attempt in range(GATEWAY_ATTACH_TRIES + 1):
            missing = self._missing_attachments()
            if not missing and self._ready(spec["ipv4_address"], GATEWAY_READY_TIMEOUT if attempt else 5):
                self._gw_set("ok", image_id=image_id, rev=self._gateway_rev(image_id))
                self.push_slots()
                return True
            log.warning("gateway: not ready or missing on %s (attempt %s)", missing or "-", attempt + 1)
            if attempt == GATEWAY_ATTACH_TRIES:
                break
            self._attach(f"reattach {attempt + 1}")
        log.error("gateway: recreating from %s", spec["image"])
        try:
            self._create(spec, start=True)
        except (APIError, NotFound, DockerException) as exc:
            log.error("gateway: recreate failed: %s", exc)
        self._attach("after recreate")
        if not self._missing_attachments() and self._ready(spec["ipv4_address"], GATEWAY_READY_TIMEOUT):
            self._gw_set("ok", image_id=image_id, rev=self._gateway_rev(image_id))
            self.push_slots()
            return True
        prev = self._load_prev()
        home = spec["ipv4_address"]
        if prev and prev != image_id:
            log.error("gateway: falling back to the previous image %s", prev[:19])
            created = True
            try:
                self._create(dict(spec, image=prev), start=True)
            except (APIError, NotFound, DockerException) as exc:
                log.error("gateway: fallback create failed: %s", exc)
                created = False
            self._attach("after fallback")
            if created and self._ready(home, GATEWAY_READY_TIMEOUT):
                self._gw_hold("degraded", "the new gateway could not be attached; running the previous one")
                return False
            self._gw_backoff("down", "neither the new gateway nor the previous one answers")
            return False
        # No previous image to fall back to: nothing is confirmed serving as a
        # fallback, so keep a timed recovery path rather than a hold.
        self._gw_backoff("degraded" if self._ready(home, 5) else "down", "the gateway could not be attached")
        return False

    def _missing_attachments(self):
        """App networks (and bdh-egress) where the gateway lacks its address.
        Only the address counts: Docker may not honour a requested MAC (27.x
        assigns its own on connect), and the slot map carries whatever MAC the
        interface really has (_attached_macs)."""
        want = self._gateway_networks()
        attrs = self._gateway_attrs() or {}
        have = {name: ((n or {}).get("IPAddress"), ((n or {}).get("MacAddress") or "").lower())
                for name, n in ((attrs.get("NetworkSettings") or {}).get("Networks") or {}).items()}
        missing = []
        for name, (ip, mac) in want.items():
            got = have.get(name)
            if not got or got[0] != ip:
                missing.append(name)
            elif mac and got[1] and got[1] != mac and (name, got[1]) not in self._mac_noted:
                self._mac_noted.add((name, got[1]))
                log.info("gateway: Docker gave %s MAC %s, not the requested %s; the slot map uses %s",
                         name, got[1], mac, got[1])
        return sorted(missing)

    def _attached_macs(self):
        """{network ID: the gateway interface's MAC as Docker reports it}."""
        attrs = self._gateway_attrs() or {}
        macs = {}
        for n in ((attrs.get("NetworkSettings") or {}).get("Networks") or {}).values():
            nid, mac = (n or {}).get("NetworkID"), ((n or {}).get("MacAddress") or "").lower()
            if nid and mac:
                macs[nid] = mac
        return macs

    def _gateway_networks(self):
        """{network name: (gateway address, MAC or None)} for bdh-egress and every app network."""
        want = {T.EGRESS_NETWORK: (T.host_ip(self.cfg, 255, T.GATEWAY_HOST), None)}
        for net in self.client.networks.list(filters={"label": [f"{T.MANAGED}=1", "bdh.role=network"]}):
            ip = (net.attrs.get("Labels") or {}).get(GATEWAY_IP_LABEL)
            if ip:
                want[net.name] = (ip, gateway_mac(net.id))
        return want

    def _ready(self, ip, timeout):
        url = f"http://{ip}:{T.GATEWAY_CONTROL_PORT}/ready"
        deadline = self.clock() + timeout
        while True:
            try:
                with self._urlopen(url, 2) as resp:
                    if resp.status == 200 and json.loads(resp.read(4096) or b"{}").get("ok"):
                        return True
            except (OSError, ValueError):
                pass
            if self.clock() >= deadline:
                return False
            self._sleep(0.5)

    @staticmethod
    def _urlopen(url, timeout):
        return urllib.request.build_opener(urllib.request.ProxyHandler({})).open(url, timeout=timeout)

    def _gateway_rev(self, image_id):
        try:
            labels = (self.api.inspect_image(image_id).get("Config") or {}).get("Labels") or {}
        except (APIError, NotFound):
            return ""
        return labels.get(T.GATEWAY_REV_LABEL, "")

    def _prev_path(self):
        return Path(self.cfg.state_dir) / "gateway.prev"

    def _save_prev(self, attrs):
        try:
            self._prev_path().write_text(json.dumps({"image_id": attrs.get("Image", ""),
                                                     "ref": (attrs.get("Config") or {}).get("Image", "")}))
        except OSError as exc:
            log.warning("gateway: cannot record the previous image: %s", exc)

    def _load_prev(self):
        try:
            image_id = json.loads(self._prev_path().read_text()).get("image_id") or ""
        except (OSError, ValueError, AttributeError):
            return ""
        return image_id if image_id and self._image_id(image_id) else ""

    def _connect_gateway_everywhere(self):
        with self._gw_lock:
            self._connect_gateway(self.client.networks.get(T.EGRESS_NETWORK),
                                  T.host_ip(self.cfg, 255, T.GATEWAY_HOST))
            for net in self.client.networks.list(filters={"label": [f"{T.MANAGED}=1", "bdh.role=network"]}):
                ip = (net.attrs.get("Labels") or {}).get(GATEWAY_IP_LABEL)
                if ip:
                    self._connect_gateway(net, ip, gateway_mac(net.id))

    def _connect_gateway(self, net, ip, mac=None):
        with self._gw_lock:
            gw = self._gateway_attrs() or {}
            net.reload()
            for cid, info in (net.attrs.get("Containers") or {}).items():
                # By ID: a renamed candidate can still be listed under its old name.
                if cid == gw.get("Id") or info.get("Name") == T.GATEWAY_NAME:
                    # The address is what matters; a MAC Docker chose instead of ``mac``
                    # is kept (reconnecting would only get the same one again).
                    if (info.get("IPv4Address") or "").split("/")[0] == ip:
                        return
                    net.disconnect(cid, force=True)
            if mac:
                net.connect(T.GATEWAY_NAME, ipv4_address=ip, mac_address=mac)
            else:
                net.connect(T.GATEWAY_NAME, ipv4_address=ip)

    # -- the gateway's credential ---------------------------------------------------
    #
    # /state/gateway.token holds {"token", "epoch"}: the gateway's bearer for
    # gateway.egress_report and the rotation count, in one file so they can't
    # disagree. The hub gets only the token's sha256 (GET /gateway).
    #
    # Rotation writes gateway.token.next ({"token": new, "epoch": n + 1}), swaps
    # the gateway onto it (verify-first, as for an image change), and renames
    # .next over gateway.token only when the swap verified AND the gateway at
    # .254 proves it holds the new token (an authenticated control call). Any
    # other outcome deletes .next, and the next pass puts the gateway back on
    # the committed token (the verifier label is part of the spec stamp).
    # A supervisor killed in between finishes the rotation on its next start
    # only on the same proof; the verifier label alone is never trusted.

    def _state_path(self, name):
        return Path(self.cfg.state_dir) / name

    def _read_cred(self, name=TOKEN_FILE):
        """{"token", "epoch"} or None (missing, corrupt or a bad token)."""
        try:
            data = json.loads(self._state_path(name).read_text())
        except (OSError, ValueError):
            return None
        if not isinstance(data, dict):
            return None
        token, epoch = data.get("token"), data.get("epoch")
        if not (isinstance(token, str) and TOKEN_RE.match(token)):
            return None
        if not isinstance(epoch, int) or isinstance(epoch, bool) or epoch < 0:
            return None
        return {"token": token, "epoch": epoch}

    def _write_cred(self, name, token, epoch):
        _atomic_write(self._state_path(name), json.dumps({"token": token, "epoch": epoch}))

    def gateway_token(self):
        """The token the gateway should run with ("" if the state dir is unusable)."""
        if self._token_override:
            return self._token_override
        cred = self._read_cred()
        if cred:
            return cred["token"]
        token = new_gateway_token()
        try:
            self._write_cred(TOKEN_FILE, token, 0)
        except OSError as exc:
            log.warning("gateway: cannot store its token (%s); connection reports are off", type(exc).__name__)
            return ""
        return token

    def _epoch(self):
        cred = self._read_cred()
        return cred["epoch"] if cred else 0

    def _running_verifier(self):
        attrs = self._gateway_attrs() or {}
        return ((attrs.get("Config") or {}).get("Labels") or {}).get(T.TOKEN_VERIFIER_LABEL, "")

    def _gateway_holds(self, token):
        """The gateway at .254 answers an authenticated control call made with
        ``token``: proof it runs with it (a label could be stale or forged)."""
        status, _ = self._control("GET", "/stats", token=token)
        return status == 200

    def _commit_token(self):
        """.next -> gateway.token in one rename (token and epoch together)."""
        os.replace(self._state_path(TOKEN_FILE + ".next"), self._state_path(TOKEN_FILE))
        dfd = os.open(self.cfg.state_dir, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
        return self._epoch()

    def _drop_next(self):
        try:
            self._state_path(TOKEN_FILE + ".next").unlink()
        except FileNotFoundError:
            pass

    def _cutover_proven(self, token, timeout):
        """The checks a rotation commits on, whether it runs now or is being
        finished after a crash: the gateway sits on bdh-egress AND every app
        network (repaired if not), answers /ready at .254, and proves it holds
        ``token`` with an authenticated control call."""
        for attempt in range(GATEWAY_ATTACH_TRIES + 1):
            if not self._missing_attachments():
                break
            if attempt == GATEWAY_ATTACH_TRIES:
                log.warning("gateway: still not attached everywhere; the new token is not committed")
                return False
            self._attach(f"cutover repair {attempt + 1}")
        return (self._ready(T.host_ip(self.cfg, 255, T.GATEWAY_HOST), timeout)
                and self._gateway_holds(token))

    def _recover_token(self):
        path = self._state_path(TOKEN_FILE + ".next")
        if not path.exists():
            return
        nxt = self._read_cred(TOKEN_FILE + ".next")
        try:
            if (nxt and self._running_verifier() == T.token_verifier(nxt["token"])
                    and self._cutover_proven(nxt["token"], RECOVER_READY_TIMEOUT)):
                log.info("gateway: finishing an interrupted token rotation (epoch %s)", nxt["epoch"])
                self._commit_token()
            else:
                log.info("gateway: abandoning an interrupted token rotation")
                self._drop_next()
        except OSError as exc:
            log.warning("gateway: token recovery failed: %s", type(exc).__name__)

    def rotate_gateway_token(self):
        with self._gw_lock:
            self._recover_token()
            current = self._read_cred()
            if not current:
                self.gateway_token()
                current = self._read_cred()
                if not current:
                    raise DriverError("the gateway token cannot be stored")
            new = new_gateway_token()
            try:
                self._write_cred(TOKEN_FILE + ".next", new, current["epoch"] + 1)
            except OSError as exc:
                raise DriverError(f"cannot store the new gateway token: {type(exc).__name__}") from exc
            self._token_override = new
            try:
                verified = self._ensure_gateway()
            except DriverError:
                verified = False
            finally:
                self._token_override = None
            if verified and self._cutover_proven(new, GATEWAY_READY_TIMEOUT):
                epoch = self._commit_token()
                log.info("gateway: token rotated (epoch %s)", epoch)
                return {"epoch": epoch}
            self._drop_next()
            log.warning("gateway: token rotation did not verify; going back to the current token")
            try:
                # Forced: a hold or backoff set by the failed swap must not keep the
                # gateway (possibly a fallback created with the new token) off the committed one.
                self._ensure_gateway(force=True)
            except DriverError as exc:
                log.warning("gateway: restoring the current token failed: %s", exc)
            raise DriverError("the gateway could not be moved to a new token; it keeps the old one")

    def gateway_info(self):
        """What the hub needs to check gateway reports: never the token itself."""
        cred = self._read_cred() or {"token": "", "epoch": 0}
        attrs = self._gateway_attrs() or {}
        health = self.gateway_health()
        token = cred["token"]
        return {"verifier": T.token_verifier(token) if token else "", "epoch": cred["epoch"],
                "address": T.host_ip(self.cfg, 255, T.GATEWAY_HOST), "digest": attrs.get("Image", ""),
                "rev": health.get("rev", ""), "state": health.get("state", "unknown"),
                "running_verifier_matches": bool(token) and self._running_verifier() == T.token_verifier(token),
                "dns_isolation": self.dns_health()}

    # -- the slot map (which app is behind each gateway address) ---------------------

    @staticmethod
    def _slot_entry(app_id, network_id, version, image, network_revision=None, mac=None):
        """The network's Docker ID is new each time the network is created
        (and it is created again for every app revision), so a reused slot or
        a new revision gets a new install id. ``mac`` is the gateway's
        interface on that network as Docker reports it (the requested
        gateway_mac() when Docker honoured it); without one the requested MAC
        is used, which binds nothing until a push with the real one. The digest
        is given only when it is the revision the network was made for: a row
        without one never counts as evidence for any build."""
        digest = image.rsplit("@", 1)[1] if "@sha256:" in (image or "") else ""
        if network_revision is not None and revision(image) != network_revision:
            digest, version = "", ""
        return {"app": app_id, "install": network_id[:16], "version": version or "", "digest": digest,
                "mac": mac or gateway_mac(network_id)}

    def _slot_entries(self):
        slots = {}
        macs = self._attached_macs()
        for net in self.client.networks.list(filters={"label": [f"{T.MANAGED}=1", "bdh.role=network"]}):
            labels = net.attrs.get("Labels") or {}
            ip, app_id = labels.get(GATEWAY_IP_LABEL), labels.get("bdh.app")
            if not ip or not app_id:
                continue
            mac = macs.get(net.id)
            cached = self._slot_cache.get(ip)
            if cached and cached["app"] == app_id and cached["install"] == net.id[:16]:
                # Same app on the same network: the build it was made for still holds;
                # only the interface MAC may have changed (Docker's own, or a reconnect).
                if mac and cached["mac"] != mac:
                    cached = self._slot_cache[ip] = {**cached, "mac": mac}
                slots[ip] = cached
                continue
            version, image = "", ""
            try:
                cfg = self.api.inspect_container(T.container_name(app_id)).get("Config") or {}
                version, image = (cfg.get("Labels") or {}).get("bdh.version", ""), cfg.get("Image", "")
            except (NotFound, APIError):
                pass
            slots[ip] = self._slot_entry(app_id, net.id, version, image, labels.get(REVISION_LABEL, ""), mac)
        return slots

    def _next_gen(self):
        path = self._state_path(MAPGEN_FILE)
        try:
            gen = int(path.read_text().strip() or 0) + 1
        except (OSError, ValueError):
            gen = int(time.time())  # monotonic enough after a lost file: wall-clock seconds
        _atomic_write(path, str(gen), 0o644)
        return gen

    def _control(self, method, path, body=None, token=None):
        token = token or self.gateway_token()
        if not token:
            return None, {}
        data = json.dumps(body).encode() if body is not None else None
        url = f"http://{T.host_ip(self.cfg, 255, T.GATEWAY_HOST)}:{T.GATEWAY_CONTROL_PORT}{path}"
        req = urllib.request.Request(url, data=data, method=method,
                                     headers={"Authorization": f"Bearer {control_bearer(token)}",
                                              "Content-Type": "application/json"})
        try:
            with self._urlopen(req, CONTROL_TIMEOUT) as r:
                return r.status, json.loads(r.read(65536) or b"{}")
        except urllib.error.HTTPError as exc:
            try:
                return exc.code, json.loads(exc.read(65536) or b"{}")
            except ValueError:
                return exc.code, {}
        except (OSError, ValueError):
            return None, {}

    def push_slots(self):
        """Send the whole map (never blocks an app: failures only log)."""
        with self._gw_lock:
            try:
                slots = self._slot_entries()
                for _attempt in range(2):
                    gen = self._next_gen()
                    status, reply = self._control("PUT", "/slots", {"gen": gen, "slots": slots})
                    if status == 409 and isinstance(reply.get("gen"), int):
                        _atomic_write(self._state_path(MAPGEN_FILE), str(reply["gen"]), 0o644)
                        continue
                    break
            except (APIError, DockerException, OSError) as exc:
                status = None
                log.warning("gateway: slot map not built: %s", type(exc).__name__)
            self._slots_pushed_at = self.clock()
            if status != 200:
                log.warning("gateway: slot map push failed (%s); connections show as unmapped until the next push",
                            status or "no answer")
                return False
            return True

    def _delete_slot(self, ip):
        status, _ = self._control("DELETE", f"/slots/{ip}")
        if status != 200:
            log.info("gateway: slot %s not deleted (%s); the interface check voids it anyway", ip, status)

    # -- DNS isolation -----------------------------------------------------------------

    def dns_isolated(self, image):
        """Does the app image ask for no DNS (DNS_LABEL)? Cached per image ref.

        ``None`` when Docker can't say (not cached, asked again next time): a
        guess changes the container spec, so one failed inspect would restart
        a labelled app without its hardening and then again with it.
        """
        if image not in self._image_labels:
            try:
                labels = (self.api.inspect_image(image).get("Config") or {}).get("Labels") or {}
            except (APIError, NotFound) as exc:
                log.warning("dns label of %s unknown: %s", image, exc)
                return None
            self._image_labels[image] = labels.get(T.DNS_LABEL) == T.DNS_ISOLATED
        return self._image_labels[image]

    def dns_health(self):
        return dict(self._dns_health)

    def _maybe_dns_check(self):
        if not self.cfg.dns_check or (self._dns_thread and self._dns_thread.is_alive()):
            return
        if self.clock() < self._dns_due:
            return
        self._dns_due = self.clock() + DNS_CHECK_INTERVAL
        self._dns_thread = threading.Thread(target=self._dns_check_logged, name="dns-check", daemon=True)
        self._dns_thread.start()

    def _dns_check_logged(self):
        try:
            result = self.dns_check()
        except Exception as exc:  # noqa: BLE001 - a broken check is "unknown", never fatal
            result = {"state": "unknown", "detail": {"error": type(exc).__name__},
                      "checked": datetime.datetime.now(datetime.UTC).isoformat(timespec="seconds")}
        self._dns_health = result
        if result["state"] == "unknown":
            self._dns_unknown += 1
            (log.warning if self._dns_unknown >= 3 else log.info)("dns check: unknown %s", result.get("detail"))
        else:
            self._dns_unknown = 0
            (log.error if result["state"] == "leak" else log.info)("dns check: %s %s", result["state"],
                                                                   result.get("detail") or "")

    def _wait_log(self, cid, needle, timeout):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if needle in self.api.logs(cid, stdout=True, stderr=True).decode("utf-8", "replace"):
                return True
            self._sleep(0.1)
        return False

    @staticmethod
    def _json_lines(text):
        out = []
        for line in text.splitlines():
            try:
                value = json.loads(line)
            except ValueError:
                continue
            if isinstance(value, dict):
                out.append(value)
        return out

    def _run_json(self, spec, timeout):
        """The helper's last JSON line, or {} (counted as missing, so the
        verdict is ``unknown``) when it couldn't run or exited nonzero."""
        try:
            code, output = self._run_once(spec, timeout)
        except DriverError:
            return {}
        if code != 0:
            log.info("dns check: helper %s exited %s", spec.get("name", "?"), code)
            return {}
        lines = self._json_lines(output)
        return lines[-1] if lines else {}

    def _exec_json(self, container, cmd, timeout=15):
        try:
            ex = self.api.exec_create(container, cmd, stdout=True, stderr=True)
            output = self.api.exec_start(ex["Id"]).decode("utf-8", "replace")
            code = self.api.exec_inspect(ex["Id"]).get("ExitCode")
        except (APIError, NotFound):
            return {}
        if code != 0:
            return {}
        lines = self._json_lines(output)
        return lines[-1] if lines else {}

    def dns_check(self, leaky=False):
        """Run the known-answer DNS check (see dnsprobe). ``leaky`` swaps the
        subjects for two deliberately on a normal bridge, one unhardened and
        one hardened (CI red-proof); each layer's result is reported apart."""
        cfg, image = self.cfg, self.cfg.supervisor_image
        nonce = os.urandom(6).hex()
        fixture_ip = T.dnsprobe_fixture_ip(cfg)
        if leaky:
            subjects = [("sl", NETWORK_OUTBOUND, False, None, T.DNSPROBE_NET),
                        ("sk", NETWORK_OUTBOUND, True, None, T.DNSPROBE_NET)]
        else:
            subjects = [("sn", NETWORK_NONE, False, None, T.DNSPROBE_SUBJECT_NET),
                        ("so", NETWORK_OUTBOUND, False, None, T.DNSPROBE_SUBJECT_NET),
                        ("sh", NETWORK_OUTBOUND, True, None, T.DNSPROBE_SUBJECT_NET),
                        ("sf", NETWORK_OUTBOUND, False, [fixture_ip], T.DNSPROBE_SUBJECT_NET)]
        tags = ["ctl", "gw"] + [s[0] + x for s in subjects for x in ("", "e", "u", "t")]
        nets = T.dnsprobe_networks(cfg)
        helpers = []
        sniffed, asked, control, results, gw_result = None, [], {}, {}, {}
        started = time.monotonic()
        in_use = {"internal", "hardened"} if leaky else self._dns_layers_in_use()
        try:
            self._ensure_image(image)
            for spec in nets:
                self._ensure_network(spec)
            resolver = self._create(T.dnsprobe_resolver(cfg, image, nonce), start=True)
            helpers.append(resolver)
            sniffer = self._create(T.dnsprobe_sniffer(image, nonce, tags, DNS_SNIFF_SECONDS), start=True)
            helpers.append(sniffer)
            sniffing = self._wait_log(sniffer, '"ready"', 10)
            self._wait_log(resolver, '"serving"', 10)
            control = self._run_json(T.dnsprobe_control(cfg, image, nonce), 20)
            gw_result = self._exec_json(T.GATEWAY_NAME, ["python", "-m", "bdh_supervisor.dnsprobe", "ask",
                                                         "--nonce", nonce, "--tag", "gw", "--no-embedded"])
            for tag, network, isolated, dns, net in subjects:
                spec = T.dnsprobe_subject(cfg, image, nonce, tag, network, isolated, dns, net)
                results[tag] = self._run_json(spec, 30)
            self._sleep(1.0)  # let a forwarded query reach the wire
            if sniffing:
                self.api.kill(sniffer, signal="SIGTERM")
                code = None
                try:
                    code = (self.api.wait(sniffer, timeout=10) or {}).get("StatusCode")
                except Exception as exc:  # noqa: BLE001 - requests timeout
                    log.info("dns check: sniffer did not stop: %s", type(exc).__name__)
                lines = self._json_lines(self.api.logs(sniffer, stdout=True).decode("utf-8", "replace"))
                # A sniffer that failed (or never said how it ended) saw nothing we can trust.
                if code == 0:
                    sniffed = next((line["hits"] for line in lines if "hits" in line), None)
            asked = [line["asked"] for line in
                     self._json_lines(self.api.logs(resolver, stdout=True).decode("utf-8", "replace"))
                     if "asked" in line]
        finally:
            for cid in helpers:
                self._remove_container(cid)
            for spec in nets:
                try:
                    self.client.networks.get(spec["name"]).remove()
                except (NotFound, APIError):
                    pass
        # The upstream control passes only if the gateway's lookup was seen on
        # the wire AND the helper that made it finished cleanly with its result:
        # a packet followed by a crash or a nonzero exit proves nothing.
        gateway_seen = bool((sniffed or {}).get("gw")) and dnsprobe.finished(gw_result)
        groups = {"internal": [s[0] for s in subjects if not s[2]], "hardened": [s[0] for s in subjects if s[2]]}
        _overall, _why, layers = dnsprobe.layered(groups, results, sniffed, asked, control, gateway_seen, nonce)
        # The verdict that drives the hub's note and notice is the one for the
        # layers apps actually run with (§2.3); every layer is still reported,
        # as a diagnostic only.
        if in_use is None:
            # Couldn't tell which layers the running apps use: never "ok".
            effective, (state, why) = [], ("unknown", {"discovery": "failed"})
        else:
            # No isolated app running: every layer counts.
            effective = sorted(set(in_use) & set(layers)) or sorted(layers)
            state, why = dnsprobe.effective(layers, effective)
        return {"state": state, "detail": why, "effective": effective,
                "layers": {k: {"state": v["state"], "subjects": v["subjects"]} for k, v in layers.items()},
                "subjects": {t: sorted({r.get("result", "?") for r in a.values() if isinstance(r, dict)})
                             for t, a in results.items()},
                "checked": datetime.datetime.now(datetime.UTC).isoformat(timespec="seconds"),
                "seconds": round(time.monotonic() - started, 1)}

    def _dns_layers_in_use(self):
        """Which DNS layer each running isolated app container has: "hardened"
        (dns=127.0.0.1) or "internal" (the app network alone). ``lan`` apps
        (host network) use the host's resolver and are not part of the check.
        An empty set means no isolated app is running; None means Docker
        couldn't be asked (the verdict is then ``unknown``)."""
        used = set()
        try:
            found = self.client.containers.list(filters={"label": [f"{T.MANAGED}=1", "bdh.app"]})
        except (APIError, DockerException, OSError) as exc:
            log.info("dns check: listing app containers failed: %s", type(exc).__name__)
            return None
        for c in found:
            host = (c.attrs.get("HostConfig") or {})
            if host.get("NetworkMode") == "host":
                continue
            used.add("hardened" if list(host.get("Dns") or []) == list(T.DNS_ISOLATED_SERVERS) else "internal")
        return used
    # -- containers ----------------------------------------------------

    def _create(self, spec, start=False, stamp=None):
        """``stamp`` overrides the spec stamp (a gateway candidate carries the
        final spec's, so it is current once renamed and moved)."""
        self._remove_container(spec["name"])
        host_kwargs = dict(spec["host_config"])
        mounts = [Mount(m["target"], m["source"], type=m["type"], read_only=m["read_only"])
                  for m in spec["mounts"]]
        host_config = self.api.create_host_config(mounts=mounts or None, **host_kwargs)
        networking = None
        if spec["network"]:
            endpoint = self.api.create_endpoint_config(ipv4_address=spec["ipv4_address"]) \
                if spec["ipv4_address"] else self.api.create_endpoint_config()
            networking = self.api.create_networking_config({spec["network"]: endpoint})
        created = self.api.create_container(
            spec["image"], command=spec["command"], name=spec["name"], user=spec["user"],
            environment=spec["environment"], labels={**spec["labels"], T.SPEC_LABEL: stamp or T.spec_hash(spec)},
            entrypoint=spec["entrypoint"],
            working_dir=spec.get("working_dir"), healthcheck=spec.get("healthcheck"),
            host_config=host_config, networking_config=networking, detach=True,
            network_disabled=spec["host_config"].get("network_mode") == "none",
        )
        if start:
            self.api.start(created["Id"])
        return created["Id"]

    def _remove_container(self, name):
        try:
            self.api.remove_container(name, force=True)
        except NotFound:
            pass

    def _run_once(self, spec, timeout):
        cid = self._create(spec, start=True)
        try:
            try:
                result = self.api.wait(cid, timeout=timeout)
            except Exception as exc:  # noqa: BLE001 - requests timeout
                raise DriverError(f"{spec['name']} timed out after {timeout}s") from exc
            output = self.api.logs(cid, stdout=True, stderr=True).decode("utf-8", "replace")
            return result.get("StatusCode", 1), output
        finally:
            self._remove_container(cid)

    def _ensure_volume(self, name, app_id, role):
        try:
            self.client.volumes.get(name)
        except NotFound:
            labels = T.labels(app_id, role, {T.VOLUME_ID_LABEL: uuid.uuid4().hex})
            self.client.volumes.create(name, labels=labels)

    # -- leftover data -----------------------------------------------------

    def data_volumes(self, app_id=None):
        filters = [f"{T.MANAGED}=1"] + ([f"bdh.app={app_id}"] if app_id else [])
        try:
            listed = self.api.volumes(filters={"label": filters}).get("Volumes") or []
        except (APIError, OSError) as exc:
            raise DriverError(f"cannot list volumes: {exc}") from exc
        out = []
        for v in listed:
            owner = T.owned_volume(v.get("Name"), v.get("Labels"))
            if owner is None or (app_id and owner[0] != app_id):
                continue
            out.append({"app_id": owner[0], "name": v["Name"], "role": owner[1],
                        "labels": dict(v.get("Labels") or {}), "created": v.get("CreatedAt") or ""})
        return out

    def volumes_in_use(self, names):
        busy = []
        try:
            for name in names:
                if self.api.containers(all=True, filters={"volume": name}):
                    busy.append(name)
        except (APIError, OSError) as exc:
            raise DriverError(f"cannot list containers: {exc}") from exc
        return busy

    def remove_volume(self, name):
        try:
            self.api.remove_volume(name)
        except NotFound:
            return "not_found"
        except APIError as exc:
            # Docker answered: it did not remove the volume.
            log.warning("cannot remove volume %s: %s", name, exc)
            return "in_use" if exc.status_code == 409 else "driver"
        except (OSError, DockerException) as exc:
            # No answer (timeout, socket closed): it may or may not be gone.
            log.warning("no answer removing volume %s: %s", name, exc)
            return "lost"
        return "removed"

    # -- images ----------------------------------------------------------

    def _pull(self, ref):
        try:
            self.api.pull(ref)
            return self.api.inspect_image(ref)
        except (APIError, NotFound) as exc:
            raise DriverError(f"cannot pull {ref}: {exc}") from exc

    def pull(self, app_id, ref):
        base = self._pull(ref.base)
        app = self._pull(ref.image)
        check_image(app, base, self.cfg.hub_api)
        manifest = self._read_manifest(app_id, ref.image)
        if manifest.get("id") != app_id:
            raise DriverError(f"{ref.image} is app {manifest.get('id')!r}, not {app_id!r}")
        if manifest.get("version") != ref.version:
            raise DriverError(f"{ref.image} is version {manifest.get('version')!r}, not {ref.version!r}")
        return {"manifest": manifest, "image_id": app["Id"]}

    def _read_manifest(self, app_id, image):
        spec = T.manifest_probe(app_id, image)
        cid = self._create(spec)
        try:
            stream, _ = self.api.get_archive(cid, APP_JSON)
            raw = b"".join(stream)
        except NotFound as exc:
            raise DriverError(f"{image} has no {APP_JSON}; was it built by the bdh builder?") from exc
        finally:
            self._remove_container(cid)
        try:
            with tarfile.open(fileobj=io.BytesIO(raw)) as tar:
                member = tar.next()
                if member is None or not member.isfile() or member.size > MAX_MANIFEST_BYTES:
                    raise DriverError(f"{image}: bad {APP_JSON}")
                data = json.loads(tar.extractfile(member).read())
        except (tarfile.TarError, ValueError) as exc:
            raise DriverError(f"{image}: unreadable {APP_JSON}: {exc}") from exc
        if not isinstance(data, dict):
            raise DriverError(f"{image}: {APP_JSON} is not an object")
        return data

    def snapshot(self, app_id, image):
        snap = T.snapshot_volume(app_id)
        try:
            self.client.volumes.get(snap).remove(force=True)
        except NotFound:
            pass
        self._ensure_volume(T.data_volume(app_id), app_id, "data")
        self._ensure_volume(snap, app_id, "snapshot")
        self._copy(app_id, image, "snapshot")

    def restore(self, app_id, image):
        try:
            self.client.volumes.get(T.snapshot_volume(app_id))
        except NotFound as exc:
            raise DriverError(f"{app_id} has no data snapshot") from exc
        self._ensure_volume(T.data_volume(app_id), app_id, "data")
        self._copy(app_id, image, "restore")

    def _copy(self, app_id, image, action):
        self._ensure_image(image)
        code, output = self._run_once(T.data_copy_container(app_id, image, action), self.cfg.snapshot_timeout)
        if code != 0:
            raise DriverError(f"{action} of {app_id} data failed ({code}): {output.strip()[-1500:]}")

    def gc(self, app_id, keep):
        # The app's repository under every accepted prefix: after an org rename
        # one image can carry both names (same digest), and is still only the app's.
        names = [f"{p}bdh-app-{app_id}" for p in self.cfg.accepted_prefixes]
        removed = []
        images = {}
        for name in names:
            for image in self.api.images(name=name, all=False):
                images.setdefault(image["Id"], image)
        for image in images.values():
            if image["Id"] in keep:
                continue
            digests = image.get("RepoDigests") or []
            if not digests or not all(d.startswith(tuple(n + "@" for n in names)) for d in digests):
                continue  # shared with another repository (e.g. a base): leave it
            # (The containerd image store lists ``repo@digest`` as a tag too.)
            ours = tuple(n + c for n in names for c in (":", "@"))
            if any(t for t in image.get("RepoTags") or [] if not t.startswith(ours)):
                continue
            try:
                # Docker refuses to delete (without force) an image referenced by
                # several repositories, so drop the extra names first.
                refs = list(dict.fromkeys(digests + list(image.get("RepoTags") or [])))
                named = [n for n in names if any(r.startswith((n + "@", n + ":")) for r in refs)]
                for n in named[:-1]:
                    for r in refs:
                        if r.startswith((n + "@", n + ":")):
                            self.api.remove_image(r, force=False, noprune=True)
                self.api.remove_image(image["Id"], force=False, noprune=False)
                removed.append(image["Id"])
            except (APIError, NotFound) as exc:
                log.info("gc: keeping %s: %s", image["Id"], exc)
        return removed

    # -- running -------------------------------------------------------

    def start(self, plan):
        if plan.network != NETWORK_LAN and self.cfg.firewall == "required" and not self.firewall_ok:
            self.firewall_ok = self.apply_firewall()
            if not self.firewall_ok:
                raise DriverError("the host firewall is not in place; refusing to start app containers")
        self._ensure_image(plan.image)
        isolated = self.dns_isolated(plan.image)
        if isolated is None:
            raise DriverError(f"can't read the labels of {plan.image}; not starting it on a guess")
        companions = [T.companion_container(self.cfg, plan, name, isolated) for name in plan.companions]
        for spec in companions:
            # Pull before tearing anything down so a missing image can't leave the app stopped.
            self._ensure_image(spec["image"])
        self._ensure_volume(T.data_volume(plan.app_id), plan.app_id, "data")
        self._remove_app_containers(plan.app_id)
        net_spec = T.network_spec(self.cfg, plan)
        if net_spec:
            gw_ip = T.gateway_ip(self.cfg, plan.slot, plan.network)
            # Under the gateway lock: an app network never appears or goes while the
            # gateway is being verified, swapped or held on a recorded network set.
            with self._gw_lock:
                # A new revision gets a new network (and so a new gateway interface):
                # the previous revision's slot entry can't apply to it where Docker
                # honours the requested MAC, even if the push below fails.
                net = self._ensure_network(net_spec, {GATEWAY_IP_LABEL: gw_ip,
                                                      REVISION_LABEL: revision(plan.image)})
                self._ensure_gateway_running()
                self._connect_gateway(net, gw_ip, gateway_mac(net.id))
                # Before the app starts, so its first connection is attributed. The
                # interface's real MAC is read inside push_slots(), whose failures
                # only log: a failed lookup or push never blocks the app (its rows
                # are "(unmapped)" until the heal).
                self._slot_cache[gw_ip] = self._slot_entry(plan.app_id, net.id, plan.version, plan.image)
                self.push_slots()
        else:
            self._remove_network(plan.app_id)
        for spec in companions:
            self._create(spec, start=True)
        self._create(T.app_container(self.cfg, plan, isolated), start=True)

    def _ensure_gateway_running(self):
        attrs = self._gateway_attrs()
        if attrs and (attrs.get("State") or {}).get("Running"):
            return
        # An app is starting and nothing serves its network: not a retry, so no backoff applies.
        self._ensure_gateway(force=True)

    def _app_containers(self, app_id):
        return self.client.containers.list(all=True, filters={"label": [f"{T.MANAGED}=1", f"bdh.app={app_id}"]})

    def has_containers(self, app_id):
        try:
            return bool(self._app_containers(app_id))
        except DockerException as exc:
            raise DriverError(f"cannot list {app_id}'s containers: {exc}") from exc

    def _remove_app_containers(self, app_id):
        for c in self._app_containers(app_id):
            try:
                c.remove(force=True)
            except NotFound:
                pass

    def _remove_network(self, app_id):
        with self._gw_lock:   # never while the gateway is being verified (see start())
            self._remove_network_locked(app_id)

    def _remove_network_locked(self, app_id):
        try:
            net = self.client.networks.get(T.app_network(app_id))
        except NotFound:
            return
        ip = (net.attrs.get("Labels") or {}).get(GATEWAY_IP_LABEL)
        if ip:
            # Before the network goes: its address may be reused by another app.
            self._slot_cache.pop(ip, None)
            self._delete_slot(ip)
        net.reload()
        for cid in list((net.attrs.get("Containers") or {}).keys()):
            try:
                net.disconnect(cid, force=True)
            except APIError:
                pass
        net.remove()

    def stop(self, app_id):
        for c in self._app_containers(app_id):
            if c.status == "running":
                c.stop(timeout=10)

    def retire(self, app_id):
        try:
            containers = self._app_containers(app_id)
        except DockerException as exc:
            raise DriverError(f"cannot list {app_id}'s containers: {exc}") from exc
        if any(c.status not in ("exited", "created", "dead") for c in containers):
            return []  # something runs (or is starting): only a start replaces it
        removed, failed = [], []
        for c in containers:
            try:
                c.remove(force=False)
            except NotFound:
                continue
            except DockerException as exc:
                failed.append(f"{c.name}: {exc}")
                continue
            removed.append(c.name)
        if failed:
            raise DriverError(f"cannot remove {app_id}'s stopped containers ({'; '.join(failed)}); "
                              f"removed {removed or 'none'}")
        return removed

    def remove(self, app_id, purge_data=False):
        self._remove_app_containers(app_id)
        self._remove_network(app_id)
        self.push_slots()
        names = [T.data_volume(app_id), T.snapshot_volume(app_id)] if purge_data else []
        for name in names:
            try:
                self.client.volumes.get(name).remove(force=True)
            except NotFound:
                pass

    def state(self, app_id, plan=None):
        try:
            attrs = self.api.inspect_container(T.container_name(app_id))
        except NotFound:
            return ContainerState()
        st = attrs.get("State") or {}
        live = {"app": attrs}
        companions = {}
        stale = []
        for name in COMPANIONS:
            try:
                c = self.api.inspect_container(T.container_name(app_id, name))
            except NotFound:
                continue
            live[name] = c
            companions[name] = bool((c.get("State") or {}).get("Running"))
            latest = self._image_id(T.companion_image(self.cfg, name))
            if latest and c.get("Image") and c["Image"] != latest:
                stale.append(name)
        config = attrs.get("Config") or {}
        token = next((e.split("=", 1)[1] for e in config.get("Env") or ()
                      if isinstance(e, str) and e.startswith(T.TOKEN_ENV + "=")), "")
        return ContainerState(
            image_ref=config.get("Image") or "", token_id=T.token_id(token),
            exists=True, running=bool(st.get("Running")), exit_code=st.get("ExitCode"),
            oom_killed=bool(st.get("OOMKilled")), started_at=st.get("StartedAt") or "",
            image_id=attrs.get("Image") or "", status=st.get("Status") or "",
            token_fp=_container_token_fp(attrs),
            companions=companions, stale_companions=stale,
            outdated=self._outdated(plan, live) if plan else [],
        )

    def _outdated(self, plan, live):
        """Containers whose spec stamp differs from what ``start(plan)`` would create.

        Containers from before the stamp existed have none and count as
        outdated once; their recreation stamps them.
        """
        isolated = self.dns_isolated(plan.image)
        if isolated is None:
            return []  # can't tell: never restart on a guess (asked again next pass)
        wanted = {"app": T.app_container(self.cfg, plan, isolated)}
        wanted.update((n, T.companion_container(self.cfg, plan, n, isolated)) for n in plan.companions)
        out = []
        for role, c in live.items():
            spec = wanted.get(role)
            stamp = ((c.get("Config") or {}).get("Labels") or {}).get(T.SPEC_LABEL)
            if spec is None:
                out.append(role)
                continue
            stamps = self._stamps(spec)
            if role == "app":
                stamps |= self._stamps(T.without_image_digest(spec))
            if stamp not in stamps:
                out.append(role)
        return out

    def _stamps(self, spec):
        """``spec``'s stamp, and its stamps with the image under the other accepted
        prefixes: renaming the registry (same digest) is not a reason to recreate."""
        stamps = {T.spec_hash(spec)}
        image = spec.get("image") or ""
        for prefix in self.cfg.accepted_prefixes:
            if image.startswith(prefix):
                rest = image[len(prefix):]
                stamps.update(T.spec_hash(dict(spec, image=p + rest)) for p in self.cfg.accepted_prefixes)
                break
        return stamps

    def logs(self, app_id, lines):
        try:
            raw = self.api.logs(T.container_name(app_id), stdout=True, stderr=True, tail=lines)
        except NotFound:
            return ""
        return raw.decode("utf-8", "replace")

    def stats(self, app_id):
        try:
            # one_shot skips the second sample Docker takes for CPU (~1 s); we only read memory.
            data = self.api.stats(T.container_name(app_id), stream=False, one_shot=True)
        except NotFound:
            return {}
        mem = data.get("memory_stats") or {}
        if not mem.get("usage"):
            return {}
        detail = mem.get("stats") or {}
        inactive = detail.get("inactive_file", detail.get("total_inactive_file", 0))
        return {
            "memory_bytes": mem.get("usage", 0),
            "memory_limit_bytes": mem.get("limit", 0),
            "working_set_bytes": max(0, mem.get("usage", 0) - inactive),
            "anon_bytes": detail.get("anon", detail.get("total_rss", 0)),
            "pids": (data.get("pids_stats") or {}).get("current", 0),
        }

    def health(self, plan, timeout=2.0):
        try:
            with urllib.request.urlopen(T.health_url(self.cfg, plan), timeout=timeout) as resp:
                return resp.status == 200 and json.loads(resp.read(4096)).get("ok") is True
        except (OSError, ValueError):
            return False

    def forward(self, plan, method, path, headers, body, timeout, deadline=None):
        """One request on a fresh connection (never reused) with a TOTAL wall-clock deadline
        (``deadline``, ``time.monotonic()``; else ``timeout`` seconds from now): a socket timeout bounds
        each read, not the whole answer, so an app that drips its answer a byte at a time could
        otherwise hold the app's lock (``Manager.dispatch``) indefinitely. The connect is bounded by what
        is left, and the budget is checked again once connected, just before sending: a connect that
        completes late sends nothing. At the deadline the connection is shut down (the app sees it
        closed, nothing keeps running against it here) and this raises DriverError."""
        if deadline is None:
            deadline = time.monotonic() + float(timeout)

        def left():
            return deadline - time.monotonic()

        if left() <= 0:
            raise DriverError(f"{plan.app_id}: no answer within {timeout:g} s (nothing sent)")
        url = urllib.parse.urlsplit(T.upstream(self.cfg, plan) + path)
        conn = http.client.HTTPConnection(url.hostname, url.port or 80, timeout=left())
        expired = threading.Event()

        held = []  # the socket, kept: once the answer says `Connection: close` conn.sock is None

        def cut():
            sock = held[0] if held else conn.sock
            if sock is not None:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

        def abort():
            expired.set()
            cut()

        timer = threading.Timer(max(left(), 0.0), abort)
        timer.daemon = True
        timer.start()
        resp = None
        try:
            target = (url.path or "/") + (f"?{url.query}" if url.query else "")
            sent = {k: v for k, v in dict(headers).items() if k.lower() != "connection"}
            sent["Connection"] = "close"
            conn.connect()  # bounded by what was left when the connection was made (its timeout)
            held.append(conn.sock)
            if left() <= 0 or expired.is_set():
                raise TimeoutError("deadline passed while connecting; nothing sent")
            conn.sock.settimeout(left())
            conn.request(method, target, body=body or None, headers=sent)
            resp = conn.getresponse()
            chunks, size = [], 0
            while True:
                if time.monotonic() >= deadline:
                    raise TimeoutError("deadline")
                chunk = resp.read1(65536)
                if not chunk:
                    break
                size += len(chunk)
                if size > MAX_FORWARD_BODY:
                    raise DriverError(f"{plan.app_id}: answer over {MAX_FORWARD_BODY} bytes")
                chunks.append(chunk)
            status, content_type = resp.status, resp.getheader("Content-Type", "") or ""
        except DriverError:
            raise
        except (OSError, http.client.HTTPException, ValueError) as exc:
            if expired.is_set() or time.monotonic() >= deadline:
                raise DriverError(f"{plan.app_id}: no answer within {timeout:g} s") from exc
            raise DriverError(f"{plan.app_id} unreachable: {exc}") from exc
        finally:
            timer.cancel()
            # Shut the socket down, not just close it: the response's file object (kept alive by a
            # traceback, say) still holds it, and a plain close leaves the connection open to the app.
            cut()
            if resp is not None:
                resp.close()
            conn.close()
        if expired.is_set():
            raise DriverError(f"{plan.app_id}: no answer within {timeout:g} s")
        return status, content_type, b"".join(chunks)


# Hub → app calls the supervisor forwards (Manager.dispatch) go only to the
# app's own upstream, on a fresh connection each: a redirect is handed back as
# the answer, never followed (http.client follows none).
MAX_FORWARD_BODY = 1 << 20


def _container_token_fp(attrs):
    """The fingerprint of the BDH_APP_TOKEN the container was created with ("" if none)."""
    for item in (attrs.get("Config") or {}).get("Env") or []:
        if isinstance(item, str) and item.startswith("BDH_APP_TOKEN="):
            return token_fingerprint(item.split("=", 1)[1])
    return ""


def check_image(app, base, hub_api):
    """Can ``app`` (``docker inspect`` of the app image) run on this supervisor?

    This is a compatibility check, not a security one (attestation is): the
    base must be a bdh runtime for this hub API, the app image's layers must
    extend the base's (so it really was built ``FROM`` it), and the image must
    not declare volumes or change the base's environment.
    """
    base_cfg = base.get("Config") or {}
    labels = base_cfg.get("Labels") or {}
    if labels.get(BASE_LABEL) != "1":
        raise DriverError("the base is not a bdh-app-runtime image")
    if labels.get(HUB_API_LABEL) != str(hub_api):
        raise DriverError(f"the base is for hub API {labels.get(HUB_API_LABEL)}, this supervisor runs {hub_api}")
    base_layers = (base.get("RootFS") or {}).get("Layers") or []
    app_layers = (app.get("RootFS") or {}).get("Layers") or []
    if not base_layers or app_layers[:len(base_layers)] != base_layers:
        raise DriverError("the app image is not built on its catalog base (layers differ)")
    app_cfg = app.get("Config") or {}
    if app_cfg.get("Volumes"):
        raise DriverError(f"the app image declares volumes: {sorted(app_cfg['Volumes'])}")
    if sorted(app_cfg.get("Env") or []) != sorted(base_cfg.get("Env") or []):
        raise DriverError("the app image changes its base's environment")
