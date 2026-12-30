"""Platform-owned container templates.

Pure functions that turn an :class:`~bdh_supervisor.models.AppPlan` into
container specs. Nothing an app or the hub sends can add mounts, capabilities,
devices or host networking: the only inputs are the validated plan fields.

A spec is a plain dict the driver maps onto the Docker API::

    {"name", "image", "entrypoint", "command", "user", "working_dir", "environment",
     "labels", "healthcheck", "host_config": {...docker create_host_config kwargs...},
     "mounts": [{"type": "volume"|"tmpfs", "source", "target", "read_only"}],
     "network": <network name or None>, "ipv4_address": <ip or None>}

Addressing: each app gets the internal bridge ``bdh-app-<id>`` with subnet
``<prefix>.<slot>.0/24``. The app is ``.2``, a companion ``.3``, and the
shared gateway joins as ``.254`` (outbound apps: broker relay + egress proxy)
or ``.253`` (network ``none``: broker relay only).

App containers run the app's own image (``plan.image``, pinned by digest),
but everything that decides how it runs is set here, not taken from the
image: user, entrypoint, command, working dir, environment, mounts (only
``/data`` and a ``/tmp`` tmpfs) and the health check (the image's
``HEALTHCHECK`` is disabled). The driver refuses images that declare
``VOLUME``s or set ``ENV`` beyond their base's, so nothing in the image can
add anonymous volumes or environment.
"""
import hashlib
import json
import re

from .models import NETWORK_LAN, NETWORK_OUTBOUND, valid_app_id

UID = "10001:10001"
APP_PORT = 8000
GATEWAY_RELAY_PORT = 8099
GATEWAY_PROXY_PORT = 3128
GATEWAY_CONTROL_PORT = 3129
GATEWAY_NAME = "bdh-gateway"
# A replacement gateway is started under this name at the spare egress
# address, checked, then renamed and moved to .254 (DockerDriver._replace_gateway).
GATEWAY_NEXT_NAME = "bdh-gateway-next"
GATEWAY_HOST = 254
GATEWAY_SPARE_HOST = 250
GATEWAY_REV_LABEL = "org.blackdiamondhub.bdh.gateway_rev"
# sha256 of the gateway's token (not secret): rotation and crash recovery compare it.
TOKEN_VERIFIER_LABEL = "bdh.gateway.token_verifier"  # noqa: S105 - a label name
GATEWAY_TOKEN_ENV = "BDH_GATEWAY_TOKEN"  # noqa: S105 - a variable name
# App images built FROM a runtime carrying this label get no DNS at all on
# none/outbound networks (dns=127.0.0.1: the embedded resolver forwards to a
# closed port in the app's own namespace). Keyed on the image so a supervisor
# release changes no installed app's spec; each app picks it up with its
# rebuild on that runtime.
DNS_LABEL = "org.blackdiamondhub.bdh.dns"
DNS_ISOLATED = "isolated"
DNS_ISOLATED_SERVERS = ["127.0.0.1"]
# The DNS self-check's throwaway networks: slot 254 is never an app slot (MAX_SLOT 253).
DNSPROBE_SLOT = 254
EGRESS_NETWORK = "bdh-egress"
MANAGED = "bdh.managed"
SPEC_LABEL = "bdh.spec"
LOG_CONFIG = {"type": "json-file", "config": {"max-size": "1m", "max-file": "2"}}
COMPANION_MEMORY_MB = 192
# 16 simultaneous doorbell streams peaked at ~117 MB on MI (idle ~23 MB).
AEC_MEMORY_MB = 128
HELPER_MEMORY_MB = 128
NO_HEALTHCHECK = {"test": ["NONE"]}
GO2RTC_PORT = 1984


def app_network(app_id):
    return f"bdh-app-{app_id}"


TOKEN_ENV = "BDH_APP_TOKEN"  # noqa: S105 - the variable's name, not a secret


def token_id(token):
    """A non-secret fingerprint of an app token (what the hub's swap fence
    matches to a generation): never the token itself."""
    return hashlib.sha256(token.encode()).hexdigest()[:16] if isinstance(token, str) and token else None


def container_name(app_id, role="app"):
    return f"bdh-app-{app_id}" if role == "app" else f"bdh-app-{app_id}-{role}"


def data_volume(app_id):
    return f"bdh-app-{app_id}-data"


def snapshot_volume(app_id):
    return f"bdh-app-{app_id}-data-snap"


# A random id stamped on each data/snapshot volume when the supervisor creates
# it (Docker can't relabel a volume later), so a volume replaced under the same
# name, even within the same second, is a different volume.
VOLUME_ID_LABEL = "bdh.volume_id"
DATA_ROLES = {"data": data_volume, "snapshot": snapshot_volume}


def owned_volume(name, labels):
    """``(app_id, role)`` if this volume is an app's data, else None.

    Ownership needs the exact name *and* the labels together: ``bdh.managed=1``,
    ``bdh.app=<id>`` and ``bdh.role`` ``data``/``snapshot``, with the name the
    supervisor gives that app's volume of that role. Anything else (unlabelled,
    another app's id, a wrong role, a look-alike name) is never an app's data.
    """
    labels = labels or {}
    app_id, role = labels.get("bdh.app"), labels.get("bdh.role")
    if labels.get(MANAGED) != "1" or role not in DATA_ROLES or not app_id or not valid_app_id(app_id):
        return None
    if name != DATA_ROLES[role](app_id):
        return None
    return app_id, role


def volume_identity(volume):
    """What tells this volume apart from one replaced under its name."""
    vid = (volume.get("labels") or {}).get(VOLUME_ID_LABEL)
    return vid if vid else f"legacy:{volume.get('created') or ''}"


def data_generation(claim, volumes):
    """The opaque generation of an app's leftover data: its claim plus each volume's identity.

    ``volumes`` are ``{"name", "role", "labels", "created"}``. It changes when an
    install claims the data (a new claim) or a volume is replaced (a new id).
    """
    lines = sorted(f"{v['name']}|{v['role']}|{volume_identity(v)}" for v in volumes)
    raw = "\n".join(["v1", claim or "", *lines])
    return hashlib.sha256(raw.encode()).hexdigest()[:32]


def subnet(cfg, slot):
    return f"{cfg.subnet_prefix}.{slot}.0/24"


def host_ip(cfg, slot, host):
    return f"{cfg.subnet_prefix}.{slot}.{host}"


def app_ip(cfg, slot):
    return host_ip(cfg, slot, 2)


def companion_ip(cfg, slot):
    return host_ip(cfg, slot, 3)


def gateway_ip(cfg, slot, network):
    """The gateway's address on the app's network; the proxy only serves .254."""
    return host_ip(cfg, slot, 254 if network == NETWORK_OUTBOUND else 253)


def lan_port(cfg, slot):
    return cfg.lan_port_base + slot


def lan_go2rtc_port(cfg, slot):
    return cfg.lan_go2rtc_port_base + slot


def upstream(cfg, plan):
    """Where the hub proxy reaches the app."""
    if plan.network == NETWORK_LAN:
        return f"http://127.0.0.1:{lan_port(cfg, plan.slot)}"
    return f"http://{app_ip(cfg, plan.slot)}:{APP_PORT}"


def health_url(cfg, plan):
    return upstream(cfg, plan) + "/_bdh/health"


def spec_hash(spec):
    """A digest of everything a container spec asks for (not its own label).

    The driver stamps it on containers it creates as ``SPEC_LABEL``; a running
    container whose stamp differs from its current spec's (a template change
    in a supervisor update, a new go2rtc listen address, env, ...) is
    recreated by the reconcile loop.
    """
    clean = dict(spec, labels={k: v for k, v in (spec.get("labels") or {}).items() if k != SPEC_LABEL})
    env = spec.get("environment")
    if isinstance(env, dict) and GATEWAY_TOKEN_ENV in env:
        # The token itself is never hashed; its verifier label stands for it.
        clean["environment"] = {k: v for k, v in env.items() if k != GATEWAY_TOKEN_ENV}
    raw = json.dumps(clean, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def labels(app_id=None, role="app", extra=None):
    out = {MANAGED: "1", "bdh.role": role, "com.centurylinklabs.watchtower.enable": "false"}
    if app_id:
        out["bdh.app"] = app_id
    out.update(extra or {})
    return out


def network_spec(cfg, plan):
    """The app's own bridge, or None for lan apps (host network)."""
    if plan.network == NETWORK_LAN:
        return None
    return {
        "name": app_network(plan.app_id),
        "driver": "bridge",
        "internal": True,
        "subnet": subnet(cfg, plan.slot),
        "labels": labels(plan.app_id, "network"),
        "options": {"com.docker.network.bridge.enable_icc": "true"},
    }


def egress_network_spec(cfg):
    return {
        "name": EGRESS_NETWORK,
        "driver": "bridge",
        "internal": False,
        "subnet": cfg.egress_cidr,
        "labels": labels(None, "network"),
        "options": {},
    }


def _hardened(memory_mb, pids, tmp_mb, network_mode, cpus=None):
    host = {
        "read_only": True,
        "cap_drop": ["ALL"],
        "security_opt": ["no-new-privileges:true"],
        "pids_limit": pids,
        "mem_limit": f"{memory_mb}m",
        "memswap_limit": f"{memory_mb}m",
        "tmpfs": {"/tmp": f"rw,noexec,nosuid,nodev,size={tmp_mb}m,uid=10001,gid=10001,mode=0700"},
        "network_mode": network_mode,
        "init": True,
        "log_config": LOG_CONFIG,
        "restart_policy": {"Name": "no"},
        "ipc_mode": "private",
    }
    if cpus:
        host["nano_cpus"] = int(cpus * 1e9)
    return host


IMAGE_DIGEST_ENV = "BDH_IMAGE_DIGEST"
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


def image_digest(image):
    """The manifest digest ``image`` is pinned by (``sha256:<64 hex>``), else "".

    Apps get it as ``BDH_IMAGE_DIGEST``: the hub fences every appliance command
    with the digest it admitted, and the SDK refuses one that names another
    build. "" (a tag, a malformed reference) makes the SDK refuse every command:
    fail closed."""
    _, sep, digest = (image or "").rpartition("@")
    return digest if sep and _DIGEST.fullmatch(digest) else ""


def without_image_digest(spec):
    """``spec`` as a supervisor before ``BDH_IMAGE_DIGEST`` would have made it.

    A container stamped with that spec isn't recreated only to add the variable
    (a supervisor release restarts no installed app); it gets it at its next
    create (a start after idle, an update, a rebuild). Until then the SDK
    refuses its appliance commands (fail closed)."""
    env = {k: v for k, v in spec["environment"].items() if k != IMAGE_DIGEST_ENV}
    return dict(spec, environment=env)


def app_env(cfg, plan):
    env = {
        "BDH_APP_ID": plan.app_id,
        TOKEN_ENV: plan.token,
        "BDH_DATA_DIR": "/data",
        "BDH_TIME_ZONE": plan.time_zone,
        "BDH_HUB_BRAND": plan.hub_brand,
        "BDH_APP_VERSION": plan.version,
        IMAGE_DIGEST_ENV: image_digest(plan.image),
    }
    if plan.network == NETWORK_LAN:
        env["BDH_HOST"] = "127.0.0.1"
        env["BDH_PORT"] = str(lan_port(cfg, plan.slot))
        env["BDH_BROKER_URL"] = f"http://{cfg.broker_host}:{cfg.broker_port}{cfg.broker_path}"
        if "go2rtc" in plan.companions:
            env["BDH_GO2RTC_URL"] = f"http://127.0.0.1:{lan_go2rtc_port(cfg, plan.slot)}"
        if "aec" in plan.companions:
            env["BDH_AEC_URL"] = f"http://127.0.0.1:{cfg.lan_aec_port_base + plan.slot}"
        return env
    gw = gateway_ip(cfg, plan.slot, plan.network)
    env["BDH_HOST"] = "0.0.0.0"
    env["BDH_PORT"] = str(APP_PORT)
    env["BDH_BROKER_URL"] = f"http://{gw}:{GATEWAY_RELAY_PORT}{cfg.broker_path}"
    no_proxy = [gw, host_ip(cfg, plan.slot, 253), companion_ip(cfg, plan.slot), "localhost", "127.0.0.1"]
    if plan.network == NETWORK_OUTBOUND:
        proxy = f"http://{gw}:{GATEWAY_PROXY_PORT}"
        for key in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
            env[key] = proxy
    env["NO_PROXY"] = env["no_proxy"] = ",".join(no_proxy)
    if "go2rtc" in plan.companions:
        env["BDH_GO2RTC_URL"] = f"http://{companion_ip(cfg, plan.slot)}:{GO2RTC_PORT}"
    return env


def isolate_dns(spec, plan, dns_isolated):
    """Add ``dns=127.0.0.1`` to a none/outbound app's container (see DNS_LABEL).
    Without it the spec is exactly what it was, so its stamp doesn't change."""
    if dns_isolated and plan.network != NETWORK_LAN and spec["host_config"].get("network_mode") != "host":
        spec["host_config"] = {**spec["host_config"], "dns": list(DNS_ISOLATED_SERVERS)}
    return spec


def app_container(cfg, plan, dns_isolated=False):
    return isolate_dns(_app_container(cfg, plan), plan, dns_isolated)


def _app_container(cfg, plan):
    lan = plan.network == NETWORK_LAN
    return {
        "name": container_name(plan.app_id),
        "image": plan.image,
        "entrypoint": ["python", "-m", "bdh_sdk.runtime"],
        "command": [],
        "user": UID,
        "working_dir": "/tmp",
        "environment": app_env(cfg, plan),
        "labels": labels(plan.app_id, "app", {"bdh.version": plan.version}),
        "healthcheck": NO_HEALTHCHECK,
        "host_config": _hardened(plan.memory_mb, cfg.pids_limit, 64,
                                 "host" if lan else app_network(plan.app_id), cfg.cpus),
        "mounts": [
            {"type": "volume", "source": data_volume(plan.app_id), "target": "/data", "read_only": False},
        ],
        "network": None if lan else app_network(plan.app_id),
        "ipv4_address": None if lan else app_ip(cfg, plan.slot),
    }


def go2rtc_config(cfg, plan):
    """go2rtc's config; ``lan`` apps get WebRTC browsers can reach.

    A ``lan`` go2rtc runs on the host network. Its API (``lan_go2rtc_port_base
    + slot``) listens on loopback only: browsers reach it through the app,
    which checks who may watch or talk before relaying, so go2rtc's own
    unauthenticated API (and its stream list and editor) is not on the LAN.
    WebRTC media listens on ``go2rtc_webrtc_port`` (UDP+TCP), which a browser
    can only use after signalling through the app. That port is host-wide, so
    only one ``lan`` app per host can have a go2rtc companion with WebRTC.
    """
    if plan.network != NETWORK_LAN:
        return {"api": {"listen": f":{GO2RTC_PORT}"}, "rtsp": {"listen": ""},
                "webrtc": {"listen": ""}, "log": {"level": "warn"}}
    webrtc = {"listen": f":{cfg.go2rtc_webrtc_port}"}
    if cfg.go2rtc_candidates:
        webrtc["candidates"] = list(cfg.go2rtc_candidates)
    return {
        "api": {"listen": f"127.0.0.1:{lan_go2rtc_port(cfg, plan.slot)}"},
        "rtsp": {"listen": ""},
        "webrtc": webrtc,
        "log": {"level": "warn"},
    }


def aec_container(cfg, plan):
    """bdh-aec (doorbell echo cancellation) next to a ``lan`` app's go2rtc.

    Host network like go2rtc, which pulls ``/aec.ts`` from it. Its HTTP port
    (``lan_aec_port_base + slot``) is loopback-only like go2rtc's API: the app
    relays the kiosk's talk websocket to it after checking who may talk, and
    aec relays it on through its loopback-only talk port to go2rtc.
    """
    if plan.network != NETWORK_LAN or "go2rtc" not in plan.companions:
        raise ValueError("the aec companion needs a lan app with go2rtc")
    return {
        "name": container_name(plan.app_id, "aec"),
        "image": companion_image(cfg, "aec"),
        "entrypoint": None,
        "command": None,
        "user": UID,
        "environment": {
            "GO2RTC": f"http://127.0.0.1:{lan_go2rtc_port(cfg, plan.slot)}",
            "HTTP_HOST": "127.0.0.1",
            "HTTP_PORT": str(cfg.lan_aec_port_base + plan.slot),
            "TALK_PORT": str(cfg.lan_aec_talk_port_base + plan.slot),
            "HOME": "/tmp",
        },
        "labels": labels(plan.app_id, "aec"),
        "host_config": _hardened(AEC_MEMORY_MB, cfg.pids_limit, 16, "host", 1.0),
        "mounts": [],
        "network": None,
        "ipv4_address": None,
    }


def companion_image(cfg, name):
    return {"go2rtc": cfg.go2rtc_image, "aec": cfg.aec_image}[name]


def companion_container(cfg, plan, name, dns_isolated=False):
    return isolate_dns(_companion_container(cfg, plan, name), plan, dns_isolated)


def _companion_container(cfg, plan, name):
    if name == "aec":
        return aec_container(cfg, plan)
    if name != "go2rtc":
        raise ValueError(f"unknown companion {name!r}")
    lan = plan.network == NETWORK_LAN
    return {
        "name": container_name(plan.app_id, name),
        "image": companion_image(cfg, name),
        "entrypoint": ["go2rtc"],
        "command": ["-config", json.dumps(go2rtc_config(cfg, plan), separators=(",", ":"))],
        "user": UID,
        # Without a soft limit Go lets the heap grow to ~2x live data before
        # collecting, so WebRTC consumer churn got go2rtc OOM-killed at the
        # cgroup limit. GOMEMLIMIT makes the GC work harder well below it.
        "environment": {"GOMEMLIMIT": f"{COMPANION_MEMORY_MB * 3 // 4}MiB"},
        "labels": labels(plan.app_id, name),
        "host_config": _hardened(COMPANION_MEMORY_MB, 64, 16,
                                 "host" if lan else app_network(plan.app_id), 0.5),
        "mounts": [],
        "network": None if lan else app_network(plan.app_id),
        "ipv4_address": None if lan else companion_ip(cfg, plan.slot),
    }


def data_copy_container(app_id, image, action):
    """A one-shot helper copying an app's ``/data`` volume (no network, app uid).

    ``snapshot`` copies the data volume (read-only) into the empty snapshot
    volume; ``restore`` replaces the data volume's contents with the
    snapshot's. ``image`` is the app's own image (it has ``sh`` and ``cp``).
    The destination is always mounted on ``/data``, which the base image
    owns as the app uid, so Docker gives a new, empty volume that owner.
    """
    data, snap = data_volume(app_id), snapshot_volume(app_id)
    if action == "snapshot":
        src, dst = data, snap
        script = "cp -a /src/. /data/"
    elif action == "restore":
        src, dst = snap, data
        script = "find /data -mindepth 1 -delete && cp -a /src/. /data/"
    else:
        raise ValueError(action)
    mounts = [{"type": "volume", "source": src, "target": "/src", "read_only": True},
              {"type": "volume", "source": dst, "target": "/data", "read_only": False}]
    return {
        "name": f"bdh-app-{app_id}-{action}",
        "image": image,
        "entrypoint": ["sh", "-c"],
        "command": [script],
        "user": UID,
        "working_dir": "/tmp",
        "environment": {},
        "labels": labels(app_id, action),
        "healthcheck": NO_HEALTHCHECK,
        "host_config": _hardened(HELPER_MEMORY_MB, 64, 8, "none", 1.0),
        "mounts": mounts,
        "network": None,
        "ipv4_address": None,
    }


def manifest_probe(app_id, image):
    """A never-started container used only to read ``/opt/bdh/app.json``."""
    return {
        "name": f"bdh-app-{app_id}-probe",
        "image": image,
        "entrypoint": ["true"],
        "command": [],
        "user": UID,
        "working_dir": "/tmp",
        "environment": {},
        "labels": labels(app_id, "probe"),
        "healthcheck": NO_HEALTHCHECK,
        "host_config": _hardened(HELPER_MEMORY_MB, 16, 1, "none"),
        "mounts": [],
        "network": None,
        "ipv4_address": None,
    }


def token_verifier(token):
    return hashlib.sha256(token.encode()).hexdigest() if token else ""


def gateway_container(cfg, image, candidate=False, token=""):
    """The gateway's spec. ``candidate`` is the same container under the
    replacement name at the spare egress address; it is stamped with the
    final spec's hash (see DockerDriver._replace_gateway), so the stamp
    survives the rename and move."""
    env = {
        "BDH_GATEWAY_RELAY_PORT": str(GATEWAY_RELAY_PORT),
        "BDH_GATEWAY_PROXY_PORT": str(GATEWAY_PROXY_PORT),
        "BDH_GATEWAY_CONTROL_PORT": str(GATEWAY_CONTROL_PORT),
        "BDH_GATEWAY_CONTROL_NET": cfg.egress_cidr,
        "BDH_BROKER_TARGET": f"{cfg.broker_host}:{cfg.broker_port}",
        "BDH_SUBNET_PREFIX": cfg.subnet_prefix,
        "BDH_EGRESS_PORTS": ",".join(str(p) for p in cfg.egress_ports),
    }
    extra = {}
    if token:
        env[GATEWAY_TOKEN_ENV] = token
        env["BDH_GATEWAY_REPORT_PATH"] = f"{cfg.broker_path}/rpc/gateway.egress_report"
        extra[TOKEN_VERIFIER_LABEL] = token_verifier(token)
    return {
        "name": GATEWAY_NEXT_NAME if candidate else GATEWAY_NAME,
        "image": image,
        "entrypoint": ["python", "-m", "bdh_supervisor.gateway"],
        "command": None,
        "user": UID,
        "environment": env,
        "labels": labels(None, "gateway", extra),
        "host_config": {**_hardened(64, 64, 8, EGRESS_NETWORK, 0.5), "restart_policy": {"Name": "unless-stopped"}},
        "mounts": [],
        "network": EGRESS_NETWORK,
        "ipv4_address": host_ip(cfg, 255, GATEWAY_SPARE_HOST if candidate else GATEWAY_HOST),
    }


def firewall_container(cfg, image, action="apply"):
    """One-shot helper that installs the host INPUT rules (needs NET_ADMIN on
    the host network namespace; nothing else)."""
    return {
        "name": "bdh-firewall",
        "image": image,
        "entrypoint": ["python", "-m", "bdh_supervisor.firewall"],
        "command": [action, "--apps", cfg.apps_cidr, "--egress", cfg.egress_cidr,
                    "--broker", f"{cfg.broker_host}:{cfg.broker_port}"],
        "user": "0:0",
        "environment": {},
        "labels": labels(None, "firewall"),
        "host_config": {
            "read_only": True,
            "cap_drop": ["ALL"],
            "cap_add": ["NET_ADMIN", "NET_RAW"],
            "security_opt": ["no-new-privileges:true"],
            "pids_limit": 32,
            "mem_limit": "64m",
            "network_mode": "host",
            "tmpfs": {"/tmp": "rw,noexec,nosuid,nodev,size=8m", "/run": "rw,noexec,nosuid,nodev,size=1m"},
            "log_config": LOG_CONFIG,
            "restart_policy": {"Name": "no"},
        },
        "mounts": [],
        "network": None,
        "ipv4_address": None,
    }


# -- DNS self-check (bdh_supervisor.dnsprobe) ---------------------------------------
# Two throwaway networks in slot 254 (never an app's): an internal one shaped
# exactly like an app network for the subjects, and an ordinary bridge for
# the known-answer resolver and its control.

DNSPROBE_NET = "bdh-dnsprobe"
DNSPROBE_SUBJECT_NET = "bdh-dnsprobe-subject"


def dnsprobe_networks(cfg):
    base = f"{cfg.subnet_prefix}.{DNSPROBE_SLOT}"
    fixture = {"name": DNSPROBE_NET, "driver": "bridge", "internal": False, "subnet": f"{base}.128/25",
               "labels": labels(None, "dnsprobe"), "options": {}}
    shape = network_spec(cfg, _probe_plan(cfg, NETWORK_OUTBOUND))
    subject = dict(shape, name=DNSPROBE_SUBJECT_NET, subnet=f"{base}.0/25", labels=labels(None, "dnsprobe"))
    return fixture, subject


def dnsprobe_fixture_ip(cfg):
    return f"{cfg.subnet_prefix}.{DNSPROBE_SLOT}.130"


def _probe_plan(cfg, network):
    from .models import AppPlan
    return AppPlan(app_id="dnsprobe", version="0", image=cfg.supervisor_image, slot=DNSPROBE_SLOT,
                   network=network, memory_mb=48, token="0" * 64)


def _probe(name, image, command, network, host_config, ipv4=None, user=UID):
    return {"name": name, "image": image, "entrypoint": ["python", "-m", "bdh_supervisor.dnsprobe"],
            "command": command, "user": user, "environment": {}, "labels": labels(None, "dnsprobe"),
            "healthcheck": NO_HEALTHCHECK, "host_config": host_config, "mounts": [], "network": network,
            "ipv4_address": ipv4}


def dnsprobe_resolver(cfg, image, nonce):
    host = _hardened(HELPER_MEMORY_MB, 32, 8, DNSPROBE_NET, 0.5)
    host["sysctls"] = {"net.ipv4.ip_unprivileged_port_start": "53"}
    return _probe("bdh-dnsprobe-resolver", image, ["serve", "--nonce", nonce], DNSPROBE_NET, host,
                  dnsprobe_fixture_ip(cfg))


def dnsprobe_sniffer(image, nonce, tags, seconds):
    """Host network, NET_RAW only: sees a probe name on any interface."""
    host = {**_hardened(HELPER_MEMORY_MB, 32, 8, "host", 0.5), "cap_add": ["NET_RAW"]}
    return _probe("bdh-dnsprobe-sniffer", image,
                  ["sniff", "--nonce", nonce, "--tags", ",".join(tags), "--seconds", str(seconds)],
                  None, host, user="0:0")


def dnsprobe_control(cfg, image, nonce):
    host = {**_hardened(HELPER_MEMORY_MB, 32, 8, DNSPROBE_NET, 0.5), "dns": [dnsprobe_fixture_ip(cfg)]}
    return _probe("bdh-dnsprobe-control", image, ["ask", "--nonce", nonce, "--tag", "ctl", "--no-embedded"],
                  DNSPROBE_NET, host)


def dnsprobe_subject(cfg, image, nonce, tag, network, dns_isolated=False, dns=None, net=DNSPROBE_SUBJECT_NET):
    """The real app template for a ``network`` app, running the probe instead
    of the app: same host config (limits, caps, dns), on the probe network."""
    spec = app_container(cfg, _probe_plan(cfg, network), dns_isolated)
    host = {**spec["host_config"], "network_mode": net}
    if dns is not None:
        host["dns"] = list(dns)
    return _probe(f"bdh-dnsprobe-{tag}", image,
                  ["ask", "--nonce", nonce, "--tag", tag, "--fixture", dnsprobe_fixture_ip(cfg)], net, host)
