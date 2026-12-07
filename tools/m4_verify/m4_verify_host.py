#!/usr/bin/env python3
"""M4 plan section 12 steps 2/3: a READ-ONLY snapshot of one hub host.

Run as root on the hub host (docker needs sudo there). It only runs
`docker ps` / `docker inspect` / `docker image inspect`, reads cgroup files,
`cat`s gateway.ref in the supervisor container, GETs the hub /healthz, and
GETs the supervisor's /healthz and /gateway through the hub's own client
(broker.supervisor.request). Nothing is written, restarted or changed.

Never printed: container Env, the supervisor token, the gateway token (only
the sha256 verifier the supervisor already publishes on /gateway).

usage: m4_verify_host.py <hub-lan-ip> <label>     -> one JSON document on stdout
(m4_verify.py streams this file to the host over ssh stdin; nothing is uploaded.)
"""
import json
import re
import subprocess
import sys
import time
import urllib.request

HUB = "BlackDiamondHub"
GATEWAY_PREFIX = "bdh-gateway"
APP_PREFIX = "bdh-app-"


def sh(*args, timeout=60):
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr.strip()[-400:]
    except Exception as exc:  # noqa: BLE001 - recorded, never fatal
        return -1, "", repr(exc)


def inspect(*ids):
    rc, out, _ = sh("docker", "inspect", *ids)
    return json.loads(out) if rc == 0 and out.strip() else []


def image_inspect(ref):
    rc, out, _ = sh("docker", "image", "inspect", ref)
    return (json.loads(out) or [{}])[0] if rc == 0 and out.strip() else {}


def cgroup(cid):
    """memory.current/peak/max and CPU throttling, read from the host (cgroup v2)."""
    for base in (f"/sys/fs/cgroup/system.slice/docker-{cid}.scope", f"/sys/fs/cgroup/docker/{cid}"):
        try:
            stat = dict(line.split() for line in open(f"{base}/cpu.stat"))
        except FileNotFoundError:
            continue
        out = {"cgroup": base, "cpu.nr_throttled": int(stat.get("nr_throttled", 0)),
               "cpu.throttled_usec": int(stat.get("throttled_usec", 0))}
        for name in ("memory.current", "memory.peak", "memory.max"):
            try:
                v = open(f"{base}/{name}").read().strip()
                out[name] = int(v) if v.isdigit() else v
            except FileNotFoundError:
                out[name] = None
        try:  # memory.peak needs kernel >= 5.19; the events still show limit hits on older kernels
            ev = dict(line.split() for line in open(f"{base}/memory.events"))
            out["memory.events"] = {k: int(v) for k, v in ev.items()}
        except FileNotFoundError:
            out["memory.events"] = None
        return out
    return {"cgroup": None}


def _label_ok(k):
    if k == "bdh.gateway.token_verifier":
        return True
    if "token" in k.lower():
        return False
    return k.startswith(("bdh.", "org.blackdiamondhub.", "org.blackdiamondlodge."))


def brief(c):
    """Only non-secret fields of a container (never Config.Env)."""
    cfg = c.get("Config") or {}
    st = c.get("State") or {}
    hc = c.get("HostConfig") or {}
    return {"id": c.get("Id", "")[:12], "name": c.get("Name", "").lstrip("/"),
            "created": c.get("Created"), "started": st.get("StartedAt"), "status": st.get("Status"),
            "running": bool(st.get("Running")),
            "restart_count": c.get("RestartCount"), "config_image": cfg.get("Image"),
            "image_id": c.get("Image"), "dns": hc.get("Dns") or [], "network_mode": hc.get("NetworkMode"),
            "labels": {k: v for k, v in (cfg.get("Labels") or {}).items() if _label_ok(k)}}


def all_containers():
    rc, out, _ = sh("docker", "ps", "-a", "--no-trunc", "--format", "{{.ID}}")
    ids = out.split() if rc == 0 else []
    return inspect(*ids) if ids else []


def hub_healthz(ip):
    req = urllib.request.Request("http://127.0.0.1:8000/healthz", headers={"Host": ip})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return {"status": r.status, "body": r.read(4096).decode("utf-8", "replace")[:400]}
    except Exception as exc:  # noqa: BLE001
        return {"status": getattr(exc, "code", None), "error": repr(exc)[:300]}


SUP_SNIPPET = r"""
import json
from broker import supervisor as s
out = {}
for path in ("/healthz", "/gateway", "/apps", "/rebuilds"):
    try:
        out[path] = {"json": s.request("GET", path)}
    except Exception as exc:
        out[path] = {"error": type(exc).__name__, "detail": str(exc)[:300]}
print("@@" + json.dumps(out, default=str))
"""


def supervisor_api():
    rc, out, err = sh("docker", "exec", "-w", "/app", HUB, "/app/.venv/bin/python", "manage.py",
                      "shell", "-c", SUP_SNIPPET, timeout=120)
    for line in out.splitlines():
        if line.startswith("@@"):
            return json.loads(line[2:])
    return {"error": f"rc={rc}", "stderr": err}


def rebuilds_from(api):
    """The /rebuilds history from supervisor_api(), or None when it couldn't be read (never an empty
    history: no windows reads as "no window has polled yet")."""
    body = (api.get("/rebuilds") or {}).get("json")
    return body if isinstance(body, dict) else None


def broker_sources(hours=6):
    """Q8 read-only: which source addresses the hub's broker sees (Daphne access log)."""
    rc, out, _ = sh("sh", "-c", f"docker logs --since {hours}h {HUB} 2>&1 | grep _broker/rpc/", timeout=120)
    counts = {}
    for line in out.splitlines():
        addr = line.split(" ", 1)[0].rsplit(":", 1)[0]
        if addr.count(".") == 3:
            counts[addr] = counts.get(addr, 0) + 1
    return {"hours": hours, "by_source": counts}


def nat_rules():
    rc, out, _ = sh("iptables", "-t", "nat", "-S", "POSTROUTING")
    return [line for line in out.splitlines() if "MASQUERADE" in line or "SNAT" in line]


DNS_LABEL = "org.blackdiamondhub.bdh.dns"   # = templates.DNS_LABEL (tests/test_m4_verify_tool.py checks)
DNS_ISOLATED = "isolated"
HARDENED_DNS = ["127.0.0.1"]                 # = templates.DNS_ISOLATED_SERVERS
# Only "verified" is a pass. "not yet verified" is neither a pass nor a problem: the app hasn't run the
# current build since it was updated (stopped / idle on-demand), or the update was skipped on purpose.
VERIFIED, PROBLEM, NOT_YET, LAN = "verified", "problem", "not yet verified", "lan"
PROBE = ("import socket; socket.setdefaulttimeout(3)\n"
         "try:\n socket.getaddrinfo('example.com', 443); print('RESOLVES')\n"
         "except OSError as e:\n print('NO:' + type(e).__name__)")


def resolve_probe(container_id):
    """Does a name resolve inside the running app? Runs one python process in it; changes nothing.
    Only a clean exit with one of the two known answers counts; anything else is unknown (None)."""
    rc, out, err = sh("docker", "exec", container_id, "python", "-c", PROBE, timeout=20)
    out = out.strip()
    if rc != 0:
        return None
    if out == "RESOLVES":
        return True
    if out.startswith("NO:"):
        return False
    return None  # the probe itself failed (no python, exec refused): unknown, never a pass


def image_labels(ref):
    """The image's labels, or None when it can't be inspected (unknown, never "unlabelled")."""
    rc, out, _ = sh("docker", "image", "inspect", ref)
    if rc != 0 or not out.strip():
        return None
    try:
        return ((json.loads(out) or [{}])[0].get("Config") or {}).get("Labels") or {}
    except (ValueError, AttributeError, IndexError):
        return None


def _digest(ref):
    return ref.rsplit("@", 1)[-1] if isinstance(ref, str) and "@" in ref else None


def last_event(rebuilds, app_id):
    """The newest /rebuilds event for ``app_id`` across every window: a skip or an update attempt, with
    the build it was about (``to``). A skip that names no build is tied to the build its window had
    detected before it, if any. ``None`` when nothing is recorded."""
    best = None
    for w in (rebuilds or {}).get("windows") or []:
        entry = (w.get("apps") or {}).get(app_id)
        if not isinstance(entry, dict):
            continue
        cands = []
        skip = entry.get("last_skip")
        if isinstance(skip, dict) and skip.get("code"):
            to, det = skip.get("to"), entry.get("detected") or {}
            if to is None and det.get("to") and (det.get("at") or 0) <= (skip.get("at") or 0):
                to = det["to"]
            cands.append({"kind": "skip", "at": skip.get("at") or 0, "code": skip["code"], "to": to})
        for a in entry.get("attempts") or []:
            if isinstance(a, dict):
                cands.append({"kind": "attempt", "at": a.get("at") or 0, "result": a.get("result"),
                              "to": a.get("to")})
        for c in cands:
            if best is None or c["at"] > best["at"]:
                best = c
    return best


# A poll that read the catalog (a fetch_failed poll saw nothing) and could apply what it found: only
# "scheduled" polls apply; startup and refresh polls only detect (the supervisor enforces it).
SEEING_POLLS = ("no_changes", "detected", "applied")
APPLYING_TRIGGERS = ("scheduled",)


def window_polls_since(rebuilds, r, since, now):
    """(polls, open): the times of the update-window polls for ``r``'s time zone that read the catalog
    and could apply, at or after ``since``, and whether such a window is still open at ``now``."""
    tz = r.get("time_zone")
    polls, still_open = [], False
    for w in (rebuilds or {}).get("windows") or []:
        if tz and w.get("time_zone") and w["time_zone"] != tz:
            continue
        mine = [p.get("at") or 0 for p in w.get("polls") or []
                if isinstance(p, dict) and p.get("outcome") in SEEING_POLLS
                and p.get("trigger") in APPLYING_TRIGGERS and (p.get("at") or 0) >= since]
        polls += mine
        if mine and (w.get("end") or 0) > now:
            still_open = True
    return sorted(polls), still_open


def _iso(ts):
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(ts))


def _behind(r, ev, rebuilds, now):
    """(category, detail) for an app whose catalog has a newer build than it runs.

    A record about this build decides it (skip or running update: not yet; an update that ended
    otherwise: problem). Without one, ``catalog_image_seen`` (when the supervisor first saw the
    build) says whether an update window has polled since: none has -> not yet, waiting for the
    window; one has and recorded nothing for the build -> problem. A supervisor without the field
    gets the old answer: no record about this build is a problem."""
    want = _digest(r.get("catalog_image"))
    if ev is not None and _digest(ev.get("to")) == want:
        if ev["kind"] == "skip":
            return NOT_YET, f"skipped ({ev['code']})"
        if ev["result"] == "started":
            return NOT_YET, "updating (an update to the catalog build is running)"
        return PROBLEM, f"lagging: the update to the catalog build ended {ev['result']}"
    seen = r.get("catalog_image_seen")
    if isinstance(seen, (int, float)) and not isinstance(seen, bool):
        polls, still_open = window_polls_since(rebuilds, r, seen, now)
        if not polls:
            return NOT_YET, f"waiting for update window (build first seen {_iso(seen)})"
        if still_open:
            return NOT_YET, f"waiting for update window (open; build first seen {_iso(seen)})"
        return PROBLEM, (f"lagging: an update window polled at {_iso(polls[0])}, after the build was first "
                         f"seen ({_iso(seen)}), and recorded neither an update nor a skip for it")
    if ev is None:
        return PROBLEM, "lagging: a newer catalog build was not applied and nothing was recorded for it"
    what = f"skip {ev['code']}" if ev["kind"] == "skip" else f"attempt {ev['result']}"
    return PROBLEM, f"lagging: the newest record ({what}) is about another build"


def categorise(records, containers, rebuilds, labels_of, probe, now=None):
    """One row per installed app: (category, detail). ``records`` = /apps, ``containers`` = brief()
    of the bdh-app-* containers by name, ``labels_of(image) -> dict | None`` (None: couldn't inspect),
    ``probe(container_id) -> bool | None``, ``now`` the time to judge open windows by (default: now)."""
    now = time.time() if now is None else now
    rows = {}
    for r in sorted(records, key=lambda r: r["app_id"]):
        app_id = r["app_id"]
        c = containers.get(f"{APP_PREFIX}{app_id}")
        row = {"image": r.get("image"), "catalog_image": r.get("catalog_image"), "network": r.get("network"),
               "desired": r.get("desired"), "container": (c or {}).get("status") or "missing"}
        behind = bool(r.get("rebuild_available")) and r.get("catalog_image") and r["catalog_image"] != r["image"]
        running = bool(c and c.get("running"))
        if c and c.get("config_image") != r.get("image"):
            row["container_build"] = c.get("config_image")
        if running and c.get("config_image") != r.get("image"):
            cat, why = PROBLEM, "running a build that isn't the installed one"
        elif r.get("status") == "failed":
            cat, why = PROBLEM, "the supervisor reports the app failed"
        elif behind and rebuilds is None:
            cat, why = PROBLEM, "update history unavailable: /rebuilds couldn't be read"
        elif behind:
            cat, why = _behind(r, last_event(rebuilds, app_id), rebuilds, now)
        elif r.get("status") not in ("installed", None) or r.get("upgrade_stage"):
            cat, why = NOT_YET, f"updating ({r.get('status')}, {r.get('upgrade_stage')})"
        elif r.get("network") == "lan":
            cat, why = LAN, "host network: DNS checks don't apply"
        elif not running:
            cat, why = NOT_YET, "stopped: hasn't run the installed build yet"
        else:
            labels = labels_of(r["image"])
            labelled = None if labels is None else labels.get(DNS_LABEL) == DNS_ISOLATED
            hardened = c.get("dns") == HARDENED_DNS
            resolves = probe(c["id"])
            row.update(dns_label=labelled, dns_hardened=hardened, resolves=resolves)
            if resolves is None:
                cat, why = PROBLEM, "the resolve probe failed to run"
            elif resolves:
                cat, why = PROBLEM, "a name resolves inside the app"
            elif labelled is None:
                cat, why = PROBLEM, "couldn't inspect the image, so dns=127.0.0.1 can't be checked"
            elif labelled and not hardened:
                cat, why = PROBLEM, "labelled image without dns=127.0.0.1"
            else:
                cat, why = VERIFIED, "names don't resolve" + ("" if labelled else " (base without the DNS label)")
        row.update(category=cat, detail=why)
        rows[app_id] = row
    counts = {}
    for row in rows.values():
        key = row["category"]
        if key == NOT_YET:
            key = f"{NOT_YET}: {row['detail'].split(':')[0].split(' (')[0]}"
        counts[key] = counts.get(key, 0) + 1
    return rows, counts


def headroom():
    info = {}
    for line in open("/proc/meminfo"):
        k, v = line.split(":", 1)
        if k in ("MemTotal", "MemAvailable", "SwapTotal", "SwapFree"):
            info[k + "_MiB"] = int(v.split()[0]) // 1024
    rc, out, _ = sh("df", "-BM", "--output=avail,pcent", "/")
    info["disk_root"] = " ".join(out.split()[2:]) if rc == 0 else None
    return info


IPV4_RE = re.compile(r"^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$")
LABEL_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def parse_args(argv):
    """``[ip, label]``, both checked (they reach a Host header and the output only)."""
    if len(argv) != 2 or not IPV4_RE.match(argv[0]) or not LABEL_RE.match(argv[1]):
        raise SystemExit("usage: m4_verify_host.py <hub-lan-ipv4> <label [A-Za-z0-9_-]>")
    return argv[0], argv[1]


def main():
    ip, label = parse_args(sys.argv[1:])
    cs = all_containers()
    name = lambda c: c.get("Name", "").lstrip("/")  # noqa: E731
    sup = [c for c in cs if "bdh-supervisor" in ((c.get("Config") or {}).get("Image") or "")
           and not name(c).startswith(GATEWAY_PREFIX)]
    gws = [c for c in cs if name(c).startswith(GATEWAY_PREFIX)]
    apps = [c for c in cs if name(c).startswith(APP_PREFIX)]
    doc = {"label": label, "host": ip, "taken_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "supervisor": [], "gateway": [], "apps": [], "headroom": headroom()}

    for c in sup:
        b = brief(c)
        b["repo_digests"] = image_inspect(c.get("Image", "")).get("RepoDigests")
        rc, ref, err = sh("docker", "exec", c["Id"], "cat", "/opt/bdh/gateway.ref")
        b["gateway_ref"] = ref.strip() if rc == 0 else None
        b["gateway_ref_error"] = None if rc == 0 else err
        doc["supervisor"].append(b)

    ref = next((s["gateway_ref"] for s in doc["supervisor"] if s.get("gateway_ref")), None)
    for c in gws:
        b = brief(c)
        digests = image_inspect(c.get("Image", "")).get("RepoDigests") or []
        b["repo_digests"] = digests
        if ref:
            want = ref.rsplit("@", 1)[-1]
            b["matches_gateway_ref"] = any(d.rsplit("@", 1)[-1] == want for d in digests)
            b["config_image_is_ref"] = b["config_image"] == ref
        b["cgroup"] = cgroup(c["Id"]) if (c.get("State") or {}).get("Running") else {"running": False}
        doc["gateway"].append(b)

    for c in sorted(apps, key=name):
        doc["apps"].append({k: v for k, v in brief(c).items() if k != "labels"})

    doc["hub_healthz"] = hub_healthz(ip)
    doc["broker_sources"] = broker_sources()
    doc["nat_postrouting"] = nat_rules()
    rc, kern, _ = sh("uname", "-r")
    doc["kernel"] = kern.strip()
    doc["supervisor_api"] = supervisor_api()
    gw = (doc["supervisor_api"].get("/gateway") or {}).get("json") or {}
    hz = (doc["supervisor_api"].get("/healthz") or {}).get("json") or {}
    records = ((doc["supervisor_api"].get("/apps") or {}).get("json") or {}).get("apps")
    rebuilds = rebuilds_from(doc["supervisor_api"])
    if records is None:
        rows, counts = {}, {"error": "no /apps from the supervisor"}
    else:
        by_name = {a["name"]: a for a in doc["apps"]}
        rows, counts = categorise(records, by_name, rebuilds, image_labels, resolve_probe)
    doc["verification"] = rows
    dns = gw.get("dns_isolation") or hz.get("dns_isolation") or {}
    doc["summary"] = {
        "supervisor_image": [s["repo_digests"] for s in doc["supervisor"]],
        "supervisor_created": [s["created"] for s in doc["supervisor"]],
        "gateway_ref": ref,
        "gateway_containers": [g["name"] for g in doc["gateway"]],
        "gateway_ids": [g["id"] for g in doc["gateway"]],
        "gateway_matches_ref": [g.get("matches_gateway_ref") for g in doc["gateway"]],
        "gateway_created": [g["created"] for g in doc["gateway"]],
        "gateway_memory_peak_MiB": [round(g["cgroup"]["memory.peak"] / 1048576, 1) for g in doc["gateway"]
                                    if isinstance(g["cgroup"].get("memory.peak"), int)],
        "gateway_memory_current_MiB": [round(g["cgroup"]["memory.current"] / 1048576, 1) for g in doc["gateway"]
                                       if isinstance(g["cgroup"].get("memory.current"), int)],
        "memory_peak_supported": any(isinstance(g["cgroup"].get("memory.peak"), int) for g in doc["gateway"]),
        "kernel": doc["kernel"],
        "broker_sources_6h": doc["broker_sources"]["by_source"],
        "gateway_state": gw.get("state"),
        "dns_isolation_state": dns.get("state"),
        "dns_isolation_layers": dns.get("layers"),
        "supervisor_GET_gateway": "present" if gw else (doc["supervisor_api"].get("/gateway") or {}).get("error"),
        "supervisor_healthz_ok": hz.get("ok"),
        "hub_healthz": doc["hub_healthz"].get("status"),
        "app_containers": {a["name"]: a["id"] for a in doc["apps"]},
        "verification_counts": counts,
        "verification_not_passing": {k: f"{v['category']}: {v['detail']}" for k, v in rows.items()
                                     if v["category"] not in (VERIFIED, LAN)},
    }
    print(json.dumps(doc, indent=1, default=str))


if __name__ == "__main__":
    main()
