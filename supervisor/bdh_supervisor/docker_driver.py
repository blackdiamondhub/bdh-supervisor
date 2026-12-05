"""The Docker implementation of :class:`~bdh_supervisor.driver.RuntimeDriver`.

Every container it creates comes from :mod:`bdh_supervisor.templates`; this
module only maps those specs onto the Docker API.
"""
import io
import json
import logging
import tarfile
import threading
import time
import urllib.request
import uuid
from pathlib import Path

import docker
from docker.errors import APIError, DockerException, ImageNotFound, NotFound
from docker.types import IPAMConfig, IPAMPool, Mount

from . import templates as T
from .driver import ContainerState, DriverError, RuntimeDriver
from .models import COMPANIONS, NETWORK_LAN

log = logging.getLogger("bdh.supervisor.docker")

GATEWAY_IP_LABEL = "bdh.gateway_ip"
APP_JSON = "/opt/bdh/app.json"
BASE_LABEL = "org.blackdiamondlodge.bdh.runtime"
HUB_API_LABEL = "org.blackdiamondlodge.bdh.hub_api"
MAX_MANIFEST_BYTES = 256 * 1024
GATEWAY_READY_TIMEOUT = 20
GATEWAY_ATTACH_TRIES = 3
# Retry a failed gateway pull/replace after 1, 2, 5, 15, then every 60 min.
GATEWAY_BACKOFF = (60, 120, 300, 900, 3600)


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
        """Retry a failed gateway update once its backoff has passed."""
        if self._gw_retry_at and self.clock() >= self._gw_retry_at:
            try:
                self._ensure_gateway()
            except DriverError as exc:
                log.warning("gateway retry failed: %s", exc)
        return self.gateway_health()

    def _gw_set(self, state, detail="", **extra):
        self._gw_health = {"state": state, "detail": detail, "ref": self.cfg.gateway_ref, **extra}
        if state == "ok":
            self._gw_failures, self._gw_retry_at = 0, 0.0

    def _gw_backoff(self, state, detail):
        delay = GATEWAY_BACKOFF[min(self._gw_failures, len(GATEWAY_BACKOFF) - 1)]
        self._gw_failures += 1
        self._gw_retry_at = self.clock() + delay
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

    def _ensure_gateway(self):
        with self._gw_lock:
            ref = self.cfg.gateway_ref
            current = self._gateway_attrs()
            running = bool(current and (current.get("State") or {}).get("Running"))
            try:
                self._ensure_image(ref)
            except DriverError as exc:
                if running:
                    self._gw_backoff("stale", f"{exc}; keeping the running gateway")
                    self._connect_gateway_everywhere()
                    return
                self._gw_backoff("down", str(exc))
                raise
            spec = T.gateway_container(self.cfg, ref)
            image_id = self._image_id(ref)
            if current is None:
                adopted = self._adopt_candidate(spec, image_id)
                if adopted:
                    return
            if running and self._gateway_current(current, spec, image_id):
                self._remove_container(T.GATEWAY_NEXT_NAME)
                self._connect_gateway_everywhere()
                self._verify_gateway(spec, image_id)
                return
            if not running:
                # Nothing is serving: no point in a candidate.
                self._remove_container(T.GATEWAY_NEXT_NAME)
                self._create(spec, start=True)
                self._connect_gateway_everywhere()
                self._verify_gateway(spec, image_id)
                return
            self._replace_gateway(spec, image_id, current)

    def _adopt_candidate(self, spec, image_id):
        """A supervisor stopped between removing the old gateway and renaming
        the candidate: finish the swap with the candidate instead of a new one."""
        cand = self._gateway_attrs(T.GATEWAY_NEXT_NAME)
        if not cand:
            return False
        if (cand.get("State") or {}).get("Running") and self._gateway_current(cand, spec, image_id):
            log.info("gateway: adopting the replacement left by an interrupted swap")
            self.api.rename(cand["Id"], T.GATEWAY_NAME)
            self._connect_gateway_everywhere()
            self._verify_gateway(spec, image_id)
            return True
        self._remove_container(T.GATEWAY_NEXT_NAME)
        return False

    def _replace_gateway(self, spec, image_id, current):
        self._save_prev(current)
        cand = T.gateway_container(self.cfg, spec["image"], candidate=True)
        self._create(cand, start=True, stamp=T.spec_hash(spec))
        spare = cand["ipv4_address"]
        if not self._ready(spare, GATEWAY_READY_TIMEOUT):
            self._remove_container(T.GATEWAY_NEXT_NAME)
            self._gw_backoff("degraded", f"the new gateway did not answer at {spare}; keeping the old one")
            return
        log.info("gateway: replacing %s with %s", current.get("Image", "")[:19], image_id[:19])
        self._remove_container(T.GATEWAY_NAME)
        self.api.rename(T.GATEWAY_NEXT_NAME, T.GATEWAY_NAME)
        self._connect_gateway_everywhere()
        self._verify_gateway(spec, image_id)

    def _verify_gateway(self, spec, image_id):
        """Check the gateway answers at .254 and sits on every network it should;
        repair the attachments, then recreate, then fall back to the previous image."""
        for attempt in range(GATEWAY_ATTACH_TRIES + 1):
            missing = self._missing_attachments()
            if not missing and self._ready(spec["ipv4_address"], GATEWAY_READY_TIMEOUT if attempt else 5):
                self._gw_set("ok", image_id=image_id, rev=self._gateway_rev(image_id))
                return True
            log.warning("gateway: not ready or missing on %s (attempt %s)", missing or "-", attempt + 1)
            if attempt == GATEWAY_ATTACH_TRIES:
                break
            try:
                self._connect_gateway_everywhere()
            except (APIError, NotFound) as exc:
                log.warning("gateway: reattach failed: %s", exc)
        log.error("gateway: recreating from %s", spec["image"])
        self._create(spec, start=True)
        try:
            self._connect_gateway_everywhere()
        except (APIError, NotFound) as exc:
            log.warning("gateway: attach after recreate failed: %s", exc)
        if not self._missing_attachments() and self._ready(spec["ipv4_address"], GATEWAY_READY_TIMEOUT):
            self._gw_set("ok", image_id=image_id, rev=self._gateway_rev(image_id))
            return True
        prev = self._load_prev()
        if prev and prev != image_id:
            log.error("gateway: falling back to the previous image %s", prev[:19])
            self._create(dict(spec, image=prev), start=True)
            try:
                self._connect_gateway_everywhere()
            except (APIError, NotFound) as exc:
                log.warning("gateway: attach after fallback failed: %s", exc)
            self._gw_backoff("degraded", "the new gateway could not be attached; running the previous one")
            return False
        self._gw_backoff("degraded", "the gateway could not be attached")
        return False

    def _missing_attachments(self):
        want = self._gateway_networks()
        attrs = self._gateway_attrs() or {}
        have = {name: (n or {}).get("IPAddress")
                for name, n in ((attrs.get("NetworkSettings") or {}).get("Networks") or {}).items()}
        return sorted(name for name, ip in want.items() if have.get(name) != ip)

    def _gateway_networks(self):
        """{network name: gateway address} for bdh-egress and every app network."""
        want = {T.EGRESS_NETWORK: T.host_ip(self.cfg, 255, T.GATEWAY_HOST)}
        for net in self.client.networks.list(filters={"label": [f"{T.MANAGED}=1", "bdh.role=network"]}):
            ip = (net.attrs.get("Labels") or {}).get(GATEWAY_IP_LABEL)
            if ip:
                want[net.name] = ip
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
                    self._connect_gateway(net, ip)

    def _connect_gateway(self, net, ip):
        with self._gw_lock:
            gw = self._gateway_attrs() or {}
            net.reload()
            for cid, info in (net.attrs.get("Containers") or {}).items():
                # By ID: a renamed candidate can still be listed under its old name.
                if cid == gw.get("Id") or info.get("Name") == T.GATEWAY_NAME:
                    if (info.get("IPv4Address") or "").split("/")[0] == ip:
                        return
                    net.disconnect(cid, force=True)
            net.connect(T.GATEWAY_NAME, ipv4_address=ip)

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
        companions = [T.companion_container(self.cfg, plan, name) for name in plan.companions]
        for spec in companions:
            # Pull before tearing anything down so a missing image can't leave the app stopped.
            self._ensure_image(spec["image"])
        self._ensure_volume(T.data_volume(plan.app_id), plan.app_id, "data")
        self._remove_app_containers(plan.app_id)
        net_spec = T.network_spec(self.cfg, plan)
        if net_spec:
            gw_ip = T.gateway_ip(self.cfg, plan.slot, plan.network)
            net = self._ensure_network(net_spec, {GATEWAY_IP_LABEL: gw_ip})
            self._ensure_gateway_running()
            self._connect_gateway(net, gw_ip)
        else:
            self._remove_network(plan.app_id)
        for spec in companions:
            self._create(spec, start=True)
        self._create(T.app_container(self.cfg, plan), start=True)

    def _ensure_gateway_running(self):
        attrs = self._gateway_attrs()
        if attrs and (attrs.get("State") or {}).get("Running"):
            return
        self._ensure_gateway()

    def _app_containers(self, app_id):
        return self.client.containers.list(all=True, filters={"label": [f"{T.MANAGED}=1", f"bdh.app={app_id}"]})

    def _remove_app_containers(self, app_id):
        for c in self._app_containers(app_id):
            try:
                c.remove(force=True)
            except NotFound:
                pass

    def _remove_network(self, app_id):
        try:
            net = self.client.networks.get(T.app_network(app_id))
        except NotFound:
            return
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

    def remove(self, app_id, purge_data=False):
        self._remove_app_containers(app_id)
        self._remove_network(app_id)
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
        return ContainerState(
            exists=True, running=bool(st.get("Running")), exit_code=st.get("ExitCode"),
            oom_killed=bool(st.get("OOMKilled")), started_at=st.get("StartedAt") or "",
            image_id=attrs.get("Image") or "", status=st.get("Status") or "",
            companions=companions, stale_companions=stale,
            outdated=self._outdated(plan, live) if plan else [],
        )

    def _outdated(self, plan, live):
        """Containers whose spec stamp differs from what ``start(plan)`` would create.

        Containers from before the stamp existed have none and count as
        outdated once; their recreation stamps them.
        """
        wanted = {"app": T.app_container(self.cfg, plan)}
        wanted.update((n, T.companion_container(self.cfg, plan, n)) for n in plan.companions)
        out = []
        for role, c in live.items():
            spec = wanted.get(role)
            stamp = ((c.get("Config") or {}).get("Labels") or {}).get(T.SPEC_LABEL)
            if spec is None or stamp not in self._stamps(spec):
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
