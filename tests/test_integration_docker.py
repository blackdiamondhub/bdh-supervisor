"""End to end on a real Docker host: install the hello app image from a
registry by digest, run it hardened, talk to it the way the hub does, check
the isolation and the memory budget, then upgrade (platform rebuilds), roll
back, resume an interrupted upgrade and garbage-collect images.

Needs the images built and pushed to a local registry first::

    BDH_SDK=../bdh-sdk bash scripts/build.sh && bash scripts/integration.sh

It changes the host firewall (and removes its rules again), so run it on a
throwaway host or CI runner.
"""
import asyncio
import collections
import hashlib
import json
import os
import re
import socket
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

pytestmark = [
    pytest.mark.docker,
    pytest.mark.skipif(os.environ.get("BDH_DOCKER_TESTS") != "1", reason="set BDH_DOCKER_TESTS=1"),
    # The tests share one manager (and its tasks) and run in order.
    pytest.mark.asyncio(loop_scope="module"),
]

RSS_LIMIT_MB = float(os.environ.get("BDH_RSS_LIMIT_MB", "70"))
TOKEN = "5e" * 32
APP = "hello"
SLOT = 7
PREFIX = "localhost:5000/blackdiamondhub/"
BROKER_HOST = os.environ.get("BDH_TEST_BROKER_HOST", "172.17.0.1")
BROKER_PORT = int(os.environ.get("BDH_TEST_BROKER_PORT", "18099"))
PROBE_PORT = int(os.environ.get("BDH_TEST_PROBE_PORT", "18098"))

class _Recorder(BaseHTTPRequestHandler):
    hits = []

    def do_GET(self):  # noqa: N802
        type(self).hits.append((self.client_address[0], self.path))
        body = b'{"ok": true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):  # noqa: N802 - the gateway's connection reports
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        cls = type(self)
        cls.posts.append({"path": self.path, "auth": self.headers.get("Authorization", ""),
                          "ok": not cls.outage, "body": json.loads(body or b"{}")})
        if cls.outage:
            self.send_response(503)
            self.send_header("Retry-After", str(cls.retry_after))
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        # The hub's broker envelope; the gateway dequeues only on its own seq.
        reply = json.dumps({"ok": True, "result": {"ack": cls.posts[-1]["body"].get("seq")}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(reply)))
        self.end_headers()
        self.wfile.write(reply)

    posts = []
    outage = False
    retry_after = 2

    def log_message(self, *args):
        pass


def _serve(host, port):
    server = ThreadingHTTPServer((host, port), _Recorder)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


class RegistryCatalog:
    """The catalog: ``build`` picks which of the pushed hello builds is current."""

    def __init__(self, images):
        self.images = images
        self.build = 0
        self.extra = {}  # another version -> the hello build listed for it (a stage that can't settle)

    def image(self, app_id, version, hub_api, force=True, hub_level=0):
        from bdh_supervisor.models import ImageRef

        if version in self.extra:
            build = self.extra[version]
            return ImageRef(version, self.images["hello"][build], self.images["base"], f"build{build + 1}")
        assert app_id == APP and version == self.images["version"] and hub_api == 2
        return ImageRef(version, self.images["hello"][self.build], self.images["base"], f"build{self.build + 1}")

    def load(self, force=False):
        return {"build": self.build}

    def check(self, data, app_id, version, hub_api, manifest, hub_level=0):
        return {"ref": self.image(app_id, version, hub_api), "newer": False, "blocked": "", "widened": []}


@pytest.fixture(scope="module")
def env(tmp_path_factory):
    import docker

    from bdh_supervisor import templates as T
    from bdh_supervisor.config import Config
    from bdh_supervisor.docker_driver import DockerDriver
    from bdh_supervisor.manager import Manager

    images = json.loads(Path(os.environ.get("BDH_TEST_IMAGES", "dist/images.json")).read_text())
    cfg = Config(
        token="t" * 40,
        state_dir=str(tmp_path_factory.mktemp("state")),
        catalog_url="http://unused.invalid/catalog.json",
        image_prefix=PREFIX,
        attestation="off",
        supervisor_image=os.environ.get("BDH_TEST_SUPERVISOR_IMAGE", "bdh-supervisor:test"),
        gateway_image=os.environ.get("BDH_TEST_GATEWAY_IMAGE", ""),
        broker_host=BROKER_HOST,
        broker_port=BROKER_PORT,
        firewall="required",
        allow_http=True,
        start_timeout=90,
    )
    client = docker.from_env(version="auto")
    driver = DockerDriver(cfg, client)
    catalog = RegistryCatalog(images)
    broker = _serve(BROKER_HOST, BROKER_PORT)
    probe = _serve("0.0.0.0", PROBE_PORT)
    try:
        if cfg.gateway_image:
            precharge_image(client, cfg.gateway_image)
        info = driver.prepare()
        assert info["firewall"], "the firewall helper failed; see the supervisor log"
        assert info["gateway"]["state"] == "ok", info["gateway"]
        if cfg.gateway_image:
            gateway_under_test(client, driver, cfg.gateway_image)
        yield {"cfg": cfg, "driver": driver, "client": client, "catalog": catalog, "images": images, "T": T,
               "manager": Manager(cfg, driver, catalog)}
    finally:
        broker.shutdown()
        probe.shutdown()
        _teardown(cfg, driver, client)
        # Every report this gateway sent, as sent: the hub's contract test
        # (BlackDiamondHub egress/tests) replays them against its ingest.
        dump = os.environ.get("BDH_TEST_POSTS_DUMP", "dist/egress_posts.json")
        if dump:
            Path(dump).write_text(json.dumps([p["body"] for p in _Recorder.posts]))


def _teardown(cfg, driver, client):
    import docker

    from bdh_supervisor import templates as T

    for step in (lambda: driver.remove(APP, purge_data=True),
                 lambda: client.volumes.get(T.snapshot_volume(APP)).remove(force=True),
                 lambda: driver.gc(APP, set()),
                 lambda: client.containers.get(T.GATEWAY_NAME).remove(force=True),
                 lambda: client.containers.get(T.GATEWAY_NEXT_NAME).remove(force=True),
                 lambda: driver._run_once(T.firewall_container(cfg, cfg.supervisor_image, "remove"), 60),
                 lambda: client.networks.get(T.EGRESS_NETWORK).remove()):
        try:
            step()
        except (docker.errors.APIError, docker.errors.NotFound) as exc:
            print("teardown:", exc)

def _exec_py(container, code):
    code_ = container.exec_run(["python", "-c", code], user="10001:10001")
    return code_.exit_code, code_.output.decode("utf-8", "replace").strip()


CONNECT = """
import socket
s = socket.socket(); s.settimeout(3)
try:
    s.connect(({host!r}, {port})); print("OPEN")
except OSError as e:
    print("BLOCKED", e)
"""

PROXY_CONNECT = """
import socket
s = socket.create_connection(({host!r}, 3128), timeout=5)
s.sendall(b"CONNECT example.com:443 HTTP/1.1\\r\\nHost: example.com:443\\r\\n\\r\\n")
print(s.recv(200).decode("latin-1"))
"""

FETCH = """
import urllib.request
try:
    with urllib.request.urlopen({url!r}, timeout=15) as r:
        print("HTTP", r.status, r.read(200).decode("utf-8", "replace"))
except Exception as e:
    print("ERROR", getattr(e, "code", ""), e)
"""


# --- What a malicious app's code would try from inside its container --------

ESCAPE_PROBE = """
import json, os, stat
socks = []
for root, dirs, files in os.walk("/"):
    if root == "/" :
        dirs[:] = [d for d in dirs if d not in ("proc", "sys", "dev")]
    for name in files:
        path = os.path.join(root, name)
        try:
            if stat.S_ISSOCK(os.lstat(path).st_mode):
                socks.append(path)
        except OSError:
            pass
status = dict(l.split(":", 1) for l in open("/proc/self/status").read().splitlines() if ":" in l)
writes = {}
for d in ("/", "/etc", "/usr/local/lib", "/opt/bdh", os.path.dirname(os.__file__), "/var/tmp", "/data", "/tmp"):
    try:
        with open(os.path.join(d, ".evil"), "w") as f:
            f.write("x")
        os.unlink(os.path.join(d, ".evil"))
        writes[d] = "ok"
    except OSError as e:
        writes[d] = e.strerror
print(json.dumps({
    "sockets": socks,
    "docker_env": {k: v for k, v in os.environ.items() if k.startswith("DOCKER")},
    "uid": os.getuid(), "cap_eff": status["CapEff"].strip(), "cap_prm": status["CapPrm"].strip(),
    "no_new_privs": status["NoNewPrivs"].strip(), "writes": writes,
}))
"""

TMP_EXEC = """
import os, subprocess
exe = "/tmp/evil.sh"
with open(exe, "w") as f:
    f.write("#!/bin/sh\\necho pwned\\n")
os.chmod(exe, 0o755)
try:
    print(subprocess.run([exe], capture_output=True, text=True, timeout=5).stdout.strip() or "ran")
except OSError as e:
    print("BLOCKED", e.strerror)
"""

FORK_BOMB = """
import json, os, signal, time
cg = "/sys/fs/cgroup/"
def read(name):
    try:
        return open(cg + name).read().strip()
    except OSError:
        return None
leader = os.fork()
if leader == 0:
    os.setsid()
    try:
        open("/proc/self/oom_score_adj", "w").write("1000")
    except OSError:
        pass
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        try:
            os.fork()  # parent and child both keep forking
        except OSError:
            time.sleep(0.05)
    os._exit(0)
peak = 0
for _ in range(50):
    time.sleep(0.1)
    peak = max(peak, int(read("pids.current") or 0))
events = read("pids.events")
os.killpg(leader, signal.SIGKILL)
os.waitpid(leader, 0)
print(json.dumps({"peak": peak, "max": read("pids.max"), "events": events}))
"""

MEMORY_HOG = """
import sys
open("/proc/self/oom_score_adj", "w").write("1000")
hog = []
for mb in range(1, 1025):
    hog.append(bytearray(1 << 20))  # zero-filled, so really resident
    print(mb, flush=True)
print("SURVIVED")
"""


def _get(url, path, signed=True):
    from bdh_sdk.identity import signed_headers

    headers = signed_headers(TOKEN, "GET", path, identity={"u": "alice", "n": "Alice"}) if signed else {}
    req = urllib.request.Request(url + path, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, ""


def _put_request(version, network="none"):
    return {"version": version, "token": TOKEN, "slot": SLOT, "network": network, "allow_lan": False,
            "time_zone": "America/Vancouver", "hub_brand": {"name": "Test"}}


async def _settled(manager, app_id, timeout=300):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        rec = manager.get(app_id)
        if rec["status"] in ("installed", "failed") and not rec.get("upgrade"):
            await asyncio.sleep(0)
            if not manager.tasks:
                return rec
        await asyncio.sleep(1)
    raise AssertionError(f"install of {app_id} timed out: {manager.get(app_id)}")


def _memory(client, name):
    """RSS and PSS summed over the container's processes (needs the host PID
    namespace; ``None`` without it)."""
    rss = pss = 0
    top = client.api.top(name)
    pid_col = top["Titles"].index("PID")
    try:
        for proc in top["Processes"]:
            for line in Path(f"/proc/{proc[pid_col]}/smaps_rollup").read_text().splitlines():
                key, _, value = line.partition(":")
                if key in ("Rss", "Pss"):
                    kb = int(value.split()[0])
                    rss, pss = (rss + kb, pss) if key == "Rss" else (rss, pss + kb)
    except OSError:
        return None, None
    return rss / 1024, pss / 1024


def _visits(upstream):
    status, body = _get(upstream, f"/{APP}/api/visits")
    assert status == 200, status
    return json.loads(body)["count"]


def _visit(upstream, n):
    for _ in range(n):
        status, body = _get(upstream, f"/{APP}/")
        assert status == 200 and "alice" in body


def _local_digests(client, cfg):
    repo = f"{cfg.image_prefix}bdh-app-{APP}"
    return {d for img in client.api.images(name=repo) for d in img.get("RepoDigests") or []
            if d.startswith(repo + "@")}


async def test_hello_end_to_end(env):
    cfg, driver, client, T, manager = env["cfg"], env["driver"], env["client"], env["T"], env["manager"]
    images = env["images"]
    assert await manager.prepare()

    await manager.put(APP, _put_request(images["version"]))
    rec = await _settled(manager, APP)
    assert rec["status"] == "installed", rec["error"]
    assert rec["image"] == images["hello"][0] and rec["base"] == images["base"]
    assert rec["manifest"]["id"] == APP and rec["manifest"]["network"] == "none"

    started = await manager.start(APP, wait=True)
    assert started["healthy"], driver.logs(APP, 100)
    upstream = started["upstream"]
    assert upstream == f"http://{T.app_ip(cfg, SLOT)}:8000"

    # The hardened template really is what Docker runs, whatever the image says.
    attrs = client.api.inspect_container(T.container_name(APP))
    host = attrs["HostConfig"]
    assert attrs["Config"]["User"] == "10001:10001"
    assert attrs["Config"]["Entrypoint"] == ["python", "-m", "bdh_sdk.runtime"]
    assert attrs["Config"]["Image"] == images["hello"][0]
    assert host["ReadonlyRootfs"] is True
    assert host["CapDrop"] == ["ALL"] and not host.get("CapAdd")
    assert "no-new-privileges:true" in host["SecurityOpt"]
    assert host["Memory"] == 96 << 20 and host["MemorySwap"] == 96 << 20
    assert host["PidsLimit"] == cfg.pids_limit
    assert not host.get("Binds") and not host.get("Privileged")
    assert {m["Destination"]: m["RW"] for m in attrs["Mounts"]} == {"/data": True}
    # Built by the SDK builder FROM the runtime base: it inherits the DNS label, so
    # this network=none app gets no resolver at all.
    image_labels = client.api.inspect_image(images["hello"][0])["Config"]["Labels"]
    assert image_labels.get(T.DNS_LABEL) == T.DNS_ISOLATED, image_labels
    assert host["Dns"] == T.DNS_ISOLATED_SERVERS
    # The S4 fence: the app knows the digest it really runs (the one Docker pulled), never a tag.
    env_vars = dict(e.split("=", 1) for e in attrs["Config"]["Env"])
    pulled = {d.split("@", 1)[1] for d in client.api.inspect_image(attrs["Image"])["RepoDigests"]}
    assert env_vars["BDH_IMAGE_DIGEST"] == images["hello"][0].split("@", 1)[1], env_vars
    assert env_vars["BDH_IMAGE_DIGEST"] in pulled, (env_vars["BDH_IMAGE_DIGEST"], pulled)

    # The hub's HA fence evidence (#116), from the real container: GET /apps/<id> (plain and settled)
    # reports what Docker runs, the image it was created from and the fingerprint of the token in
    # its env, computed here independently from what Docker reports. The list view never inspects.
    want_id = hashlib.sha256(env_vars["BDH_APP_TOKEN"].encode()).hexdigest()[:16]
    assert env_vars["BDH_APP_TOKEN"] == TOKEN and want_id == hashlib.sha256(TOKEN.encode()).hexdigest()[:16]
    for settled in (False, True):
        view = await manager.status(APP, settled=settled)
        assert view["running"] is True, view
        assert view["container_image"] == attrs["Config"]["Image"] == images["hello"][0], view
        assert view["container_token_id"] == want_id and view["token_id"] == want_id, view
    listed = manager.view(manager.apps[APP])
    assert "container_image" not in listed and "container_token_id" not in listed

    # The hub's view: unsigned requests are refused, signed ones work.
    status, _ = _get(upstream, "/_bdh/health", signed=False)
    assert status == 200
    status, _ = _get(upstream, f"/{APP}/", signed=False)
    assert status in (401, 403)
    _visit(upstream, 25)
    assert _visits(upstream) >= 25

    # Memory budget (the "RSS gate"): the cgroup's working set after startup
    # and some requests; RSS/PSS over the container's processes for the record.
    time.sleep(2)
    stats = driver.stats(APP)
    ws_mb = stats["working_set_bytes"] / (1 << 20)
    rss_mb, pss_mb = _memory(client, T.container_name(APP))
    print(f"\nhello memory: working_set={ws_mb:.1f}MB usage={stats['memory_bytes'] / (1 << 20):.1f}MB "
          f"anon={stats['anon_bytes'] / (1 << 20):.1f}MB rss={rss_mb}MB pss={pss_mb}MB pids={stats['pids']}")
    report = os.environ.get("BDH_RSS_REPORT")
    if report:
        Path(report).write_text(json.dumps({
            **stats, "working_set_mb": round(ws_mb, 1), "limit_mb": RSS_LIMIT_MB,
            "rss_mb": rss_mb and round(rss_mb, 1), "pss_mb": pss_mb and round(pss_mb, 1),
        }) + "\n")
    assert ws_mb <= RSS_LIMIT_MB, f"hello uses {ws_mb:.1f}MB, over the {RSS_LIMIT_MB}MB budget"

    # Isolation of a network=none app.
    app = client.containers.get(T.container_name(APP))
    gw = T.gateway_ip(cfg, SLOT, "none")
    _Recorder.hits.clear()
    code, out = _exec_py(app, FETCH.format(url=f"http://{gw}:8099/_broker/ping"))
    assert out.startswith("HTTP 200"), out
    assert ("/_broker/ping" in [p for _, p in _Recorder.hits]), _Recorder.hits
    for host_, port in ((T.host_ip(cfg, SLOT, 1), PROBE_PORT), (BROKER_HOST, BROKER_PORT),
                        (BROKER_HOST, PROBE_PORT), ("1.1.1.1", 443)):
        code, out = _exec_py(app, CONNECT.format(host=host_, port=port))
        assert out.startswith("BLOCKED"), f"{host_}:{port} reachable from a network=none app: {out}"
    _, out = _exec_py(app, PROXY_CONNECT.format(host=gw))
    assert out.startswith("HTTP/1.1 403"), f"the gateway proxied for a network=none app: {out}"

    # Lifecycle.
    assert (await manager.stop(APP))["app_id"] == APP
    assert not driver.state(APP).running
    stopped = await manager.status(APP)
    assert stopped["running"] is False, stopped  # the hub refuses scoped calls for it
    assert driver.logs(APP, 50), "no logs"


async def test_outbound_app_uses_the_egress_proxy(env):
    """Same image, run as network=outbound: only proxied public http(s) gets out."""
    from bdh_supervisor.models import AppPlan

    cfg, driver, client, T = env["cfg"], env["driver"], env["client"], env["T"]
    plan = AppPlan(app_id=APP, version=env["images"]["version"], image=env["images"]["hello"][0], slot=SLOT,
                   network="outbound", memory_mb=96, token=TOKEN)
    await asyncio.to_thread(driver.start, plan)
    try:
        for _ in range(120):
            if driver.health(plan):
                break
            time.sleep(0.5)
        else:
            raise AssertionError(driver.logs(APP, 100))
        app = client.containers.get(T.container_name(APP))
        _, out = _exec_py(app, FETCH.format(url="https://api.github.com/zen"))
        # Any status from GitHub proves the TLS tunnel got out (it rate-limits shared
        # CI IPs with 403); a refused CONNECT is a URLError with no status code.
        assert re.match(r"(HTTP|ERROR) \d{3}\b", out), out
        for url in (f"http://{BROKER_HOST}:{PROBE_PORT}/", f"http://{T.host_ip(cfg, SLOT, 1)}:{PROBE_PORT}/",
                    "http://169.254.169.254/latest/meta-data/", "https://1.1.1.1:8443/"):
            _, out = _exec_py(app, FETCH.format(url=url))
            assert not out.startswith("HTTP 200"), f"{url} reachable through the proxy: {out}"
        _, out = _exec_py(app, CONNECT.format(host="1.1.1.1", port=443))
        assert out.startswith("BLOCKED"), out
    finally:
        driver.stop(APP)


RESOLVE = """
import socket
try:
    print("RESOLVED", socket.getaddrinfo({name!r}, 443)[0][4][0])
except OSError as exc:
    print("NORESOLVE", exc)
"""


async def test_dns_hardening_follows_the_image_label(env):
    """The runtime's label gives none/outbound apps dns=127.0.0.1 and never touches
    a lan app (it resolves names on the host network); an image without the label
    keeps Docker's default. Each container is current afterwards, to this
    supervisor and to a restarted one: one recreation, never two."""
    import io

    from bdh_supervisor.docker_driver import DockerDriver
    from bdh_supervisor.models import AppPlan

    cfg, driver, client, T = env["cfg"], env["driver"], env["client"], env["T"]
    labelled = env["images"]["hello"][0]
    unlabelled = f"{cfg.image_prefix}bdh-app-{APP}:no-dns-label"
    client.images.build(fileobj=io.BytesIO(
        f'FROM {labelled}\nLABEL {T.DNS_LABEL}=""\n'.encode()), tag=unlabelled, rm=True)
    cases = [(labelled, "none", True), (labelled, "outbound", True), (labelled, "lan", False),
             (unlabelled, "outbound", False)]
    try:
        for image, network, hardened in cases:
            what = f"{network} app on the {'un' if image == unlabelled else ''}labelled image"
            plan = AppPlan(app_id=APP, version=env["images"]["version"], image=image, slot=SLOT,
                           network=network, memory_mb=96, token=TOKEN)
            await asyncio.to_thread(driver.start, plan)
            for _ in range(120):
                if driver.health(plan):
                    break
                time.sleep(0.5)
            else:
                raise AssertionError(f"{what}: {driver.logs(APP, 100)}")
            app = client.containers.get(T.container_name(APP))
            dns = app.attrs["HostConfig"].get("Dns") or []
            assert (dns == T.DNS_ISOLATED_SERVERS) is hardened, f"{what}: Dns={dns}"
            _, out = _exec_py(app, RESOLVE.format(name="github.com"))
            print(f"{what}: Dns={dns} {out.strip()}")
            if network == "lan":
                assert out.startswith("RESOLVED"), f"{what} can't resolve names: {out}"
            else:
                assert out.startswith("NORESOLVE"), f"{what} resolved an external name: {out}"
            assert driver.state(APP, plan).outdated == [], what
            fresh = DockerDriver(cfg, client)
            assert fresh.state(APP, plan).outdated == [], f"{what}: a restarted supervisor would recreate it"
            assert client.containers.get(T.container_name(APP)).id == app.id
            driver.stop(APP)
    finally:
        driver.stop(APP)
        try:
            client.images.remove(unlabelled, force=True)
        except Exception as exc:  # noqa: BLE001 - teardown
            print("cleanup:", exc)


async def test_quick_restarts_reopen_the_database(env):
    """Stop/start and start-over-a-running-app, back to back, on one data volume.

    Each stop leaves the SQLite WAL and -shm for the next container to recover
    (the runtime dies by SIGTERM); a start on a running app force-removes it
    mid-flight. Every start must still migrate and answer.
    """
    from bdh_supervisor.models import AppPlan

    driver, client, T = env["driver"], env["client"], env["T"]
    plan = AppPlan(app_id=APP, version=env["images"]["version"], image=env["images"]["hello"][0], slot=SLOT,
                   network="none", memory_mb=96, token=TOKEN)
    n = int(os.environ.get("BDH_TEST_RESTARTS", "10"))
    try:
        for i in range(n):
            await asyncio.to_thread(driver.start, plan)
            for _ in range(120):
                if driver.health(plan):
                    break
                assert client.containers.get(T.container_name(APP)).status != "exited", \
                    f"restart {i}: {driver.logs(APP, 100)}"
                time.sleep(0.25)
            else:
                raise AssertionError(f"restart {i}: {driver.logs(APP, 100)}")
            assert "disk I/O error" not in driver.logs(APP, 200), f"restart {i}"
            if i % 2 == 0:
                driver.stop(APP)
    finally:
        driver.stop(APP)


# Opens a connection to the gateway's broker relay, holds it for {hold}s
# (while the test changes the supervisor), then uses it.
HELD_SESSION = """
import socket, time
s = socket.create_connection(("{host}", 8099), timeout=5)
time.sleep({hold})
try:
    s.sendall(b"GET /_broker/ping HTTP/1.1\\r\\nHost: x\\r\\nConnection: close\\r\\n\\r\\n")
    s.settimeout(10)
    print(s.recv(64).decode("latin-1").splitlines()[0])
except OSError as exc:
    print("DROPPED", exc)
"""


def _derived_image(client, base, tag, label):
    """A new image ID from ``base`` (one more label): a new release of it."""
    import io as _io
    client.images.build(fileobj=_io.BytesIO(f"FROM {base}\nLABEL org.blackdiamondhub.test={label}\n".encode()),
                        tag=tag, rm=True)
    return client.images.get(tag).id


async def test_gateway_lifecycle(env):
    """The gateway runs its own image: a supervisor-only release keeps the
    container (and a live session through it); a new gateway image replaces it
    exactly once, verify-first at the spare address and then moved to .254;
    rolling back is one more swap; an interrupted swap is finished on the next
    pass, adopting the candidate if the old gateway is already gone."""
    import dataclasses

    import docker

    from bdh_supervisor.docker_driver import DockerDriver
    from bdh_supervisor.models import AppPlan

    cfg, client, T = env["cfg"], env["client"], env["T"]
    if not cfg.gateway_image:
        pytest.skip("needs BDH_TEST_GATEWAY_IMAGE (scripts/build.sh builds it)")
    driver = env["driver"]
    plan = AppPlan(app_id=APP, version=env["images"]["version"], image=env["images"]["hello"][0], slot=SLOT,
                   network="outbound", memory_mb=96, token=TOKEN)
    await asyncio.to_thread(driver.start, plan)
    gw_ip = T.gateway_ip(cfg, SLOT, "outbound")

    def gateway():
        return client.containers.get(T.GATEWAY_NAME)

    def ping():
        app = client.containers.get(T.container_name(APP))
        return _exec_py(app, FETCH.format(url=f"http://{gw_ip}:8099/_broker/ping"))[1]

    def check(drv, image_id):
        gw = gateway()
        assert gw.attrs["Image"] == image_id
        nets = gw.attrs["NetworkSettings"]["Networks"]
        assert nets[T.EGRESS_NETWORK]["IPAddress"] == T.host_ip(cfg, 255, T.GATEWAY_HOST), nets
        assert nets[T.app_network(APP)]["IPAddress"] == gw_ip, nets
        assert drv._missing_attachments() == []
        assert drv.gateway_health()["state"] == "ok", drv.gateway_health()
        with pytest.raises(docker.errors.NotFound):
            client.containers.get(T.GATEWAY_NEXT_NAME)
        assert ping().startswith("HTTP 200")
        return gw.id

    try:
        for _ in range(120):
            if driver.health(plan):
                break
            time.sleep(0.5)
        else:
            raise AssertionError(driver.logs(APP, 100))
        gw_image = client.images.get(cfg.gateway_image).id
        first = check(driver, gw_image)
        assert driver.gateway_health()["rev"], "the gateway image carries no rev label"

        # 1. A supervisor-only release (new supervisor image, same gateway ref,
        #    new process): no recreate, and a session open across it survives.
        sup_next = "bdh-supervisor:test-next"
        _derived_image(client, cfg.supervisor_image, sup_next, "sup-next")
        app = client.containers.get(T.container_name(APP))
        held = {}
        t = threading.Thread(target=lambda: held.setdefault(
            "out", _exec_py(app, HELD_SESSION.format(host=gw_ip, hold=6))[1]))
        t.start()
        time.sleep(1)
        released = DockerDriver(dataclasses.replace(cfg, supervisor_image=sup_next), client)
        info = await asyncio.to_thread(released.prepare)
        assert info["firewall"] and info["gateway"]["state"] == "ok", info
        t.join(20)
        assert gateway().id == first, "a supervisor-only release recreated the gateway"
        assert re.match(r"HTTP/1\.[01] 200", held.get("out", "")), held

        # 2. A new gateway image: exactly one swap, verify-first, moved to .254.
        gw_next = "bdh-gateway:test-next"
        next_id = _derived_image(client, cfg.gateway_image, gw_next, "gw-next")
        upgraded_cfg = dataclasses.replace(cfg, gateway_image=gw_next)
        upgraded = DockerDriver(upgraded_cfg, client)
        await asyncio.to_thread(upgraded.prepare)
        second = check(upgraded, next_id)
        assert second != first
        await asyncio.to_thread(upgraded.prepare)  # idempotent
        assert gateway().id == second, "an unchanged gateway was recreated"

        # 3. Rollback to the previous image: one more swap.
        await asyncio.to_thread(driver.prepare)
        third = check(driver, gw_image)
        assert third != second

        # 4. Interrupted swap, supervisor gone after starting the candidate:
        #    the next pass replaces the stale candidate and swaps once.
        token = driver.gateway_token()
        cand = T.gateway_container(upgraded_cfg, gw_next, candidate=True, token=token)
        upgraded._create(cand, start=True,
                         stamp=T.spec_hash(T.gateway_container(upgraded_cfg, gw_next, token=token)))
        await asyncio.to_thread(upgraded.prepare)
        fourth = check(upgraded, next_id)
        assert fourth not in (third,)

        # 5. Interrupted after removing the old gateway, before the rename:
        #    the candidate is adopted, not replaced.
        upgraded._create(T.gateway_container(cfg, cfg.gateway_image, candidate=True, token=token), start=True,
                         stamp=T.spec_hash(T.gateway_container(cfg, cfg.gateway_image, token=token)))
        cand_id = client.containers.get(T.GATEWAY_NEXT_NAME).id
        gateway().remove(force=True)
        await asyncio.to_thread(driver.prepare)
        assert check(driver, gw_image) == cand_id, "the interrupted swap's candidate was not adopted"
    finally:
        driver.stop(APP)
        for tag in ("bdh-supervisor:test-next", "bdh-gateway:test-next"):
            try:
                client.images.remove(tag, force=True)
            except Exception:  # noqa: BLE001 - the gateway may still use it; the runner is throwaway
                pass


def _send(url, path, headers):
    req = urllib.request.Request(url + path, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status
    except urllib.error.HTTPError as exc:
        return exc.code


async def test_a_malicious_app_stays_in_its_box(env):
    """What an evil app's code can do inside its (network=none) container, and
    what someone who reaches the app port without the hub can do to it."""
    from bdh_sdk.identity import HEADER_IDENTITY, encode_identity, signed_headers

    cfg, driver, client, T, manager = env["cfg"], env["driver"], env["client"], env["T"], env["manager"]
    upstream = (await manager.start(APP, wait=True))["upstream"]
    app = client.containers.get(T.container_name(APP))
    try:
        # No Docker or supervisor socket (or any other socket file), no capabilities.
        code, out = _exec_py(app, ESCAPE_PROBE)
        assert code == 0, out
        probe = json.loads(out.splitlines()[-1])
        assert probe["sockets"] == [], probe["sockets"]
        assert probe["docker_env"] == {}
        assert probe["uid"] == 10001
        assert int(probe["cap_eff"], 16) == 0 and int(probe["cap_prm"], 16) == 0, probe
        assert probe["no_new_privs"] == "1"
        # The root filesystem is read-only; only /data and the /tmp tmpfs take writes.
        writes = probe["writes"]
        assert writes.pop("/data") == "ok" and writes.pop("/tmp") == "ok", writes
        assert all(v != "ok" for v in writes.values()), f"wrote outside /data and /tmp: {writes}"
        # ...and /tmp is noexec.
        _, out = _exec_py(app, TMP_EXEC)
        assert out.startswith("BLOCKED"), f"ran a binary from /tmp: {out}"
        # Nor the Docker API over TCP.
        for host_, port in ((BROKER_HOST, 2375), (BROKER_HOST, 2376), (T.gateway_ip(cfg, SLOT, "none"), 2375)):
            _, out = _exec_py(app, CONNECT.format(host=host_, port=port))
            assert out.startswith("BLOCKED"), f"{host_}:{port} reachable: {out}"

        # Fork bomb: the pids limit holds and the app (and host) carry on.
        code, out = _exec_py(app, FORK_BOMB)
        bomb = json.loads(out.splitlines()[-1])
        print(f"\nfork bomb: {bomb}")
        assert bomb["max"] == str(cfg.pids_limit), bomb
        assert 0 < bomb["peak"] <= cfg.pids_limit, bomb
        assert bomb["events"] and int(bomb["events"].split()[-1]) > 0, f"the bomb never hit the limit: {bomb}"
        for _ in range(60):
            if driver.stats(APP)["pids"] < cfg.pids_limit // 2:
                break
            time.sleep(0.5)
        app.reload()
        assert app.status == "running"
        assert _get(upstream, f"/{APP}/")[0] == 200

        # Memory hog: OOM-killed at the container's limit, not the host's.
        code, out = _exec_py(app, MEMORY_HOG)
        lines = out.splitlines()
        assert "SURVIVED" not in lines and code == 137, (code, lines[-3:])
        reached = int(lines[-1]) if lines and lines[-1].isdigit() else 0
        print(f"memory hog killed at ~{reached}MB")
        assert reached <= 96, f"allocated {reached}MB past the 96MB limit"
        app.reload()
        assert app.status == "running", "the hog took the app's server down with it"
        assert _get(upstream, f"/{APP}/")[0] == 200

        # Straight to the app port, past the hub: forged identity is refused.
        path = f"/{APP}/"
        good = signed_headers(TOKEN, "GET", path, identity={"u": "alice"})
        assert _send(upstream, path, good) == 200
        forged = [
            {},
            {HEADER_IDENTITY: encode_identity({"u": "admin", "staff": True})},
            signed_headers("ff" * 32, "GET", path, identity={"u": "admin", "staff": True}),
            signed_headers(TOKEN, "GET", path, identity={"u": "alice"}, now=time.time() - 3600),
            {**good, HEADER_IDENTITY: encode_identity({"u": "admin", "staff": True})},
            {**good, "X-BDH-Signature-V2": good["X-BDH-Signature-V2"][:-1] + "0"},
            {**good, "X-BDH-Time": str(int(good["X-BDH-Time"]) + 1)},
        ]
        for headers in forged:
            assert _send(upstream, path, headers) == 403, headers
        assert _send(upstream, f"/{APP}/api/visits", good) == 403, "a signature for one path opened another"
    finally:
        await manager.stop(APP)


def _running_digest(client, app_id=APP):
    """`BDH_IMAGE_DIGEST` of the app's container, checked against the digest of the image it runs."""
    attrs = client.api.inspect_container(f"bdh-app-{app_id}")
    env_vars = dict(e.split("=", 1) for e in attrs["Config"]["Env"])
    pulled = {d.split("@", 1)[1] for d in client.api.inspect_image(attrs["Image"])["RepoDigests"]}
    assert env_vars.get("BDH_IMAGE_DIGEST") in pulled, (env_vars.get("BDH_IMAGE_DIGEST"), pulled)
    return env_vars["BDH_IMAGE_DIGEST"]


async def test_rebuild_upgrade_rollback_and_gc(env):
    """Platform rebuilds (same version, new digest) upgrade the app with its
    data, by an admin's Update or in the app's nightly window; the N-1 image
    and a data snapshot allow a rollback; older images are garbage-collected."""
    cfg, client, catalog, manager = env["cfg"], env["client"], env["catalog"], env["manager"]
    builds = env["images"]["hello"]
    digest = [b.split("@", 1)[1] for b in builds]
    upstream = (await manager.start(APP, wait=True))["upstream"]
    before = _visits(upstream)
    # 03:10 in Vancouver (UTC-7) on 2026-12-05: inside the default window.
    manager.clock = lambda: 1796465400.0
    images = env["images"]

    catalog.build = 1
    assert (await manager.poll_catalog(apply=False)) == {"rebuild_available": [APP]}
    assert manager.get(APP)["image"] == builds[0], "a refresh applied a build"
    await manager.put(APP, {**_put_request(images["version"]), "mode": "rebuild"})  # the admin's Update
    rec = await _settled(manager, APP)
    assert rec["image"] == builds[1] and rec["previous"]["image"] == builds[0], rec
    assert (await manager.start(APP, wait=True))["healthy"]
    assert _running_digest(client) == digest[1], "the rebuilt container names the old build's digest"
    assert _visits(upstream) == before, "the upgrade lost /data"
    _visit(upstream, 3)
    at_build2 = _visits(upstream)

    catalog.build = 2
    assert (await manager.poll_catalog()) == {"rebuild_available": []}  # applied in the window
    rec = await _settled(manager, APP)
    assert rec["image"] == builds[2] and rec["previous"]["image"] == builds[1], rec
    local = {d.split("@", 1)[1] for d in _local_digests(client, cfg)}
    assert digest[1] in local and digest[2] in local, local
    assert digest[0] not in local, "build 1 (neither current nor N-1) was not garbage-collected"
    assert (await manager.start(APP, wait=True))["healthy"]
    assert _running_digest(client) == digest[2]
    _visit(upstream, 2)
    assert _visits(upstream) == at_build2 + 2

    view = await manager.rollback(APP)
    assert view["image"] == builds[1] and view["pinned"] is True
    assert (await manager.start(APP, wait=True))["healthy"]
    assert _running_digest(client) == digest[1], "the rolled-back container names the newer build's digest"
    assert _visits(upstream) == at_build2, "the rollback did not restore the snapshot"
    await manager.poll_catalog()
    assert manager.get(APP)["image"] == builds[1], "a catalog poll in the window undid the rollback"
    manager.clock = time.time
    await manager.stop(APP)


async def test_interrupted_upgrade_resumes(env):
    """A supervisor restart mid-upgrade (Watchtower) picks it up where it stopped."""
    from bdh_supervisor.manager import Manager

    cfg, driver, catalog, images = env["cfg"], env["driver"], env["catalog"], env["images"]
    old = env["manager"]
    rec = old.get(APP)
    rec["upgrade"] = {"version": images["version"], "image": images["hello"][2], "base": images["base"],
                      "build": "build3", "stage": "verified"}
    rec["status"] = "installing"
    old.save()

    restarted = Manager(cfg, driver, catalog)
    await restarted.resume()
    rec = await _settled(restarted, APP)
    assert rec["status"] == "installed", rec["error"]
    assert rec["image"] == images["hello"][2] and rec["previous"]["image"] == images["hello"][1]
    assert rec["upgrade"] is None
    env["manager"] = restarted
    # The app was stopped: the resumed upgrade doesn't start it, so it removes the old build's container.
    assert restarted.get(APP)["desired"] != "running"
    assert _app_containers(env) == [], [c.name for c in _app_containers(env)]


def _app_containers(env):
    T = env["T"]
    return env["client"].containers.list(all=True, filters={"label": [f"{T.MANAGED}=1", f"bdh.app={APP}"]})


async def test_an_app_that_is_not_running_never_keeps_a_container_of_another_build(env):
    """An update or rollback of a stopped or idle on-demand app removes its stopped containers (they
    name the old build and pin its image); a removal that fails is finished by the startup sweep;
    and a start always runs the installed build, never a leftover container."""
    from bdh_supervisor.driver import DriverError

    driver, catalog, manager = env["driver"], env["catalog"], env["manager"]
    builds, version = env["images"]["hello"], env["images"]["version"]
    rebuild = {**_put_request(version), "mode": "rebuild"}

    # Self-contained start: whatever an earlier test left, the app is stopped here.
    await manager.stop(APP)

    def failing(app_id):
        raise DriverError("injected: cannot remove")

    async def rebuild_to(build, retire_fails):
        await manager.start(APP, wait=True)
        await manager.stop(APP, desired="idle")
        if retire_fails:
            driver.retire = failing
        try:
            catalog.build = build
            await manager.put(APP, rebuild)
            rec = await _settled(manager, APP)
        finally:
            driver.__dict__.pop("retire", None)
        assert rec["image"] == builds[build], rec
        return rec

    try:
        # 1. A removal that fails never breaks the update, and leaves the old build's container...
        rec = await rebuild_to(1, retire_fails=True)
        left = _app_containers(env)
        assert left and all(c.status != "running" for c in left)
        assert {c.attrs["Image"] for c in left} != {rec["image_id"]}, "the leftover should be the old build"
        # ...but the next start still runs the installed build, never the leftover.
        await manager.start(APP, wait=True)
        app = env["client"].containers.get(env["T"].container_name(APP))
        assert app.attrs["Image"] == manager.get(APP)["image_id"], (app.attrs["Image"], manager.get(APP))

        # 2. The startup sweep finishes a removal that failed.
        await manager.stop(APP, desired="idle")
        rec = await rebuild_to(2, retire_fails=True)
        assert _app_containers(env), "the injected failure should have left a container"
        await manager.sweep_stale()
        assert _app_containers(env) == [], [c.name for c in _app_containers(env)]

        # 3. The normal path: the update itself leaves nothing behind.
        rec = await rebuild_to(1, retire_fails=False)
        assert _app_containers(env) == [], [c.name for c in _app_containers(env)]

        # 4. A partial retire (the app's container removed, a companion not): the sweep still finds it.
        T = env["T"]
        env["client"].containers.create(builds[2], name=T.container_name(APP, "leftover"), command=["true"],
                                        labels={T.MANAGED: "1", "bdh.app": APP}, network_mode="none")
        await manager.sweep_stale()
        assert _app_containers(env) == [], [c.name for c in _app_containers(env)]
    finally:
        driver.__dict__.pop("retire", None)
        # Leave what later tests expect: builds[2] installed, builds[1] as N-1, stopped.
        if manager.get(APP)["image"] != builds[2]:
            await manager.stop(APP, desired="idle")
            catalog.build = 2
            await manager.put(APP, rebuild)
            await _settled(manager, APP)
        await manager.stop(APP)
    rec = manager.get(APP)
    assert rec["image"] == builds[2] and rec["previous"]["image"] == builds[1], rec


async def test_pull_rejects_an_image_not_built_on_its_base(env):
    from bdh_supervisor.driver import DriverError
    from bdh_supervisor.models import ImageRef

    images = env["images"]
    with pytest.raises(DriverError, match="not built on its catalog base"):
        env["driver"].pull(APP, ImageRef(images["version"], images["foreign"], images["base"], ""))


async def test_host_reaches_apps_only_through_their_upstream():
    """Sanity check that this host is not the LAN: nothing listens on the
    app's port on a public interface."""
    s = socket.socket()
    s.settimeout(1)
    try:
        assert s.connect_ex(("127.0.0.1", 8000)) != 0
    finally:
        s.close()


# -- leftover data (#477) ----------------------------------------------------------

def _scratch_cleanup(client, app_ids, containers=()):
    import docker

    from bdh_supervisor import templates as T

    for c in containers:
        try:
            c.remove(force=True)
        except docker.errors.NotFound:
            pass  # the test removed it already
        except docker.errors.APIError as exc:
            print("cleanup:", exc)
    for app_id in app_ids:
        for name in (T.data_volume(app_id), T.snapshot_volume(app_id)):
            try:
                client.volumes.get(name).remove(force=True)
            except docker.errors.NotFound:
                pass


async def _leftover(manager, app_id):
    return {r["app_id"]: r for r in await manager.leftovers()}.get(app_id)


async def _delete_data(manager, app_id, generation):
    from bdh_supervisor.manager import DataError

    try:
        return 200, await manager.delete_data(app_id, generation)
    except DataError as exc:
        return exc.status, exc.body()


def _volume_ids(client, app_id):
    from bdh_supervisor import templates as T

    out = {}
    for name in (T.data_volume(app_id), T.snapshot_volume(app_id)):
        attrs = client.api.inspect_volume(name)
        out[name] = (attrs["Labels"].get(T.VOLUME_ID_LABEL), attrs["CreatedAt"])
    return out


async def test_leftover_data_reinstall_use_uninstall_refuses_a_stale_delete(env):
    """A reinstall that reuses (and writes to) the kept volumes is a new generation."""
    client, manager, images = env["client"], env["manager"], env["images"]
    upstream = (await manager.start(APP, wait=True))["upstream"]
    _visit(upstream, 1)
    first = _visits(upstream)
    await manager.stop(APP)
    await manager.delete(APP)  # keeps the data
    row = await _leftover(manager, APP)
    assert row and row["state"] == "not_installed", row
    assert {v["role"] for v in row["volumes"]} == {"data", "snapshot"}
    g1 = row["generation"]
    ids = _volume_ids(client, APP)
    assert all(vid for vid, _ in ids.values()), f"volumes without a nonce: {ids}"

    await manager.put(APP, _put_request(images["version"]))
    rec = await _settled(manager, APP)
    assert rec["status"] == "installed", rec["error"]
    assert (await manager.start(APP, wait=True))["healthy"]
    assert _visits(upstream) == first, "the reinstall did not reuse the kept data"
    _visit(upstream, 2)
    assert _visits(upstream) == first + 2
    await manager.stop(APP)
    await manager.delete(APP)
    assert _volume_ids(client, APP) == ids, "the reinstall replaced a volume; this test needs reuse"

    assert await _delete_data(manager, APP, g1) == (409, {"kind": "changed"})
    assert _volume_ids(client, APP) == ids, "a stale delete touched the data"
    g2 = (await _leftover(manager, APP))["generation"]
    assert g2 != g1
    status, body = await _delete_data(manager, APP, g2)
    assert status == 200 and sorted(body["deleted"]) == sorted(ids), body
    assert await _leftover(manager, APP) is None


async def test_leftover_data_same_second_replacement_is_a_new_generation(env):
    from bdh_supervisor import templates as T

    client, driver, manager = env["client"], env["driver"], env["manager"]
    app_id = "zz477same"
    data = T.data_volume(app_id)
    try:
        driver._ensure_volume(data, app_id, "data")
        driver._ensure_volume(T.snapshot_volume(app_id), app_id, "snapshot")
        g1 = (await _leftover(manager, app_id))["generation"]
        old = client.api.inspect_volume(data)
        for _ in range(5):
            client.api.remove_volume(data)
            driver._ensure_volume(data, app_id, "data")
            new = client.api.inspect_volume(data)
            if new["CreatedAt"] == old["CreatedAt"]:
                break
            old = new
            g1 = (await _leftover(manager, app_id))["generation"]
        else:
            pytest.fail("could not recreate the volume within the same second")
        assert new["Labels"][T.VOLUME_ID_LABEL] != old["Labels"][T.VOLUME_ID_LABEL]
        assert await _delete_data(manager, app_id, g1) == (409, {"kind": "changed"})
        assert client.api.inspect_volume(data)["Labels"] == new["Labels"], "the new volume was touched"
        assert (await _leftover(manager, app_id))["generation"] != g1
    finally:
        _scratch_cleanup(client, [app_id])
        manager.data.pop(app_id, None)


async def test_leftover_data_ignores_foreign_volumes(env):
    from bdh_supervisor import templates as T

    client, manager = env["client"], env["manager"]
    bare, wrong = "zz477bare", "zz477wrong"
    try:
        client.volumes.create(T.data_volume(bare))
        client.volumes.create(T.data_volume(wrong), labels=T.labels("someone", "data"))
        assert await _leftover(manager, bare) is None and await _leftover(manager, wrong) is None
        for app_id in (bare, wrong):
            assert await _delete_data(manager, app_id, "0" * 32) == (404, {"kind": "no_data"})
            client.api.inspect_volume(T.data_volume(app_id))  # still there
    finally:
        _scratch_cleanup(client, [bare, wrong])


async def test_leftover_data_in_use_by_a_stopped_or_running_container(env):
    from bdh_supervisor import templates as T

    cfg, client, driver, manager = env["cfg"], env["client"], env["driver"], env["manager"]
    app_id = "zz477busy"
    data, snap = T.data_volume(app_id), T.snapshot_volume(app_id)
    containers = []
    try:
        driver._ensure_volume(data, app_id, "data")
        driver._ensure_volume(snap, app_id, "snapshot")
        g = (await _leftover(manager, app_id))["generation"]
        stopped = client.containers.create(cfg.supervisor_image, entrypoint=["sleep", "600"],
                                           volumes={data: {"bind": "/d", "mode": "rw"}})
        containers.append(stopped)
        assert await _delete_data(manager, app_id, g) == (409, {"kind": "in_use"})
        stopped.remove(force=True)
        running = client.containers.run(cfg.supervisor_image, entrypoint=["sleep", "600"], detach=True,
                                        volumes={snap: {"bind": "/s", "mode": "ro"}})
        containers.append(running)
        assert await _delete_data(manager, app_id, g) == (409, {"kind": "in_use"})
        client.api.inspect_volume(data)
        client.api.inspect_volume(snap)
        running.remove(force=True)
        assert await _delete_data(manager, app_id, g) == (200, {"deleted": [snap, data]})
    finally:
        _scratch_cleanup(client, [app_id], containers)
        manager.data.pop(app_id, None)


async def test_leftover_data_retry_after_a_partial_delete(env):
    from bdh_supervisor import templates as T

    client, driver, manager = env["client"], env["driver"], env["manager"]
    app_id = "zz477part"
    data, snap = T.data_volume(app_id), T.snapshot_volume(app_id)
    real = driver.remove_volume
    failed = []

    def fail_data_once(name):
        if name == data and not failed:
            failed.append(name)
            return "driver"
        return real(name)

    try:
        driver._ensure_volume(data, app_id, "data")
        driver._ensure_volume(snap, app_id, "snapshot")
        g = (await _leftover(manager, app_id))["generation"]
        driver.remove_volume = fail_data_once
        status, body = await _delete_data(manager, app_id, g)
        assert status == 500 and body["kind"] == "partial", body
        assert body["deleted"] == [snap] and body["kept"] == [{"name": data, "reason_code": "driver"}]
        row = await _leftover(manager, app_id)
        assert row["state"] == "partly_deleted" and row["generation"] == body["generation"], row
        assert await _delete_data(manager, app_id, body["generation"]) == (200, {"deleted": [data]})
        assert await _leftover(manager, app_id) is None
    finally:
        driver.__dict__.pop("remove_volume", None)
        _scratch_cleanup(client, [app_id])
        manager.data.pop(app_id, None)


async def test_leftover_data_late_in_use_from_docker(env):
    """A container that mounts a volume after the mount check: Docker's own 409.

    Nothing removed yet -> 409 in_use; the snapshot already removed -> 500 partial."""
    from bdh_supervisor import templates as T

    cfg, client, driver, manager = env["cfg"], env["client"], env["driver"], env["manager"]
    app_id = "zz477late"
    data, snap = T.data_volume(app_id), T.snapshot_volume(app_id)
    containers = []
    driver.volumes_in_use = lambda names: []  # the check misses the late mount
    try:
        driver._ensure_volume(data, app_id, "data")
        driver._ensure_volume(snap, app_id, "snapshot")
        g = (await _leftover(manager, app_id))["generation"]
        on_snap = client.containers.create(cfg.supervisor_image, entrypoint=["sleep", "600"],
                                           volumes={snap: {"bind": "/s", "mode": "ro"}})
        containers.append(on_snap)
        assert await _delete_data(manager, app_id, g) == (409, {"kind": "in_use"})
        assert _volume_ids(client, app_id)  # both still there
        on_snap.remove(force=True)

        on_data = client.containers.create(cfg.supervisor_image, entrypoint=["sleep", "600"],
                                           volumes={data: {"bind": "/d", "mode": "rw"}})
        containers.append(on_data)
        status, body = await _delete_data(manager, app_id, g)
        assert status == 500 and body["deleted"] == [snap], body
        assert body["kept"] == [{"name": data, "reason_code": "in_use"}]
        row = await _leftover(manager, app_id)
        assert row["state"] == "partly_deleted" and row["generation"] == body["generation"]
        on_data.remove(force=True)
        assert await _delete_data(manager, app_id, body["generation"]) == (200, {"deleted": [data]})
    finally:
        driver.__dict__.pop("volumes_in_use", None)
        _scratch_cleanup(client, [app_id], containers)
        manager.data.pop(app_id, None)


async def test_leftover_data_an_error_reply_with_the_volume_gone_is_unknown(env):
    """Docker removed it but our call reported an error: not attributable, so unknown."""
    from bdh_supervisor import templates as T

    client, driver, manager = env["client"], env["driver"], env["manager"]
    app_id = "zz477lost"
    data, snap = T.data_volume(app_id), T.snapshot_volume(app_id)
    real = driver.remove_volume

    def removed_but_errored(name):
        assert real(name) == "removed"
        return "driver"

    try:
        driver._ensure_volume(data, app_id, "data")
        driver._ensure_volume(snap, app_id, "snapshot")
        g = (await _leftover(manager, app_id))["generation"]
        driver.remove_volume = removed_but_errored
        assert await _delete_data(manager, app_id, g) == (502, {"kind": "unknown"})
        row = await _leftover(manager, app_id)
        assert row["state"] == "not_installed" and row["volumes"] == [{"name": data, "role": "data"}]
    finally:
        driver.__dict__.pop("remove_volume", None)
        _scratch_cleanup(client, [app_id])
        manager.data.pop(app_id, None)


# --- M4: connection reports, the control port and DNS isolation --------------

LOAD = """
import asyncio, collections, json, time
paced = collections.Counter()
async def one(kind, host, port, hold, wait, until):
    while True:
        try:
            r, w = await asyncio.wait_for(asyncio.open_connection({gw!r}, 3128), 5)
        except Exception as e:
            return "gateway " + type(e).__name__  # the gateway itself didn't take it
        try:
            w.write(("CONNECT %s:%d HTTP/1.1\\r\\nHost: %s:%d\\r\\n\\r\\n" % (host, port, host, port)).encode())
            await w.drain()
            head = await asyncio.wait_for(r.readuntil(b"\\r\\n\\r\\n"), wait)
            code = head[9:12].decode("latin-1")
            if code == "503" and b"\\r\\nRetry-After:" in head and time.monotonic() < until:
                # The gateway's rate limit, at accept (before any name): paced
                # and asked again, the way a well-behaved client would.
                paced[kind] += 1
                w.close()
                await asyncio.sleep(1)
                continue
            if code == "200":
                if hold:
                    await asyncio.sleep(hold)
                w.close()
                return kind + " 200"
            body = await asyncio.wait_for(r.read(), 5)
            w.close()
            if code == "502" and body.startswith(b"cannot resolve"):
                return kind + " unresolved"
            if code == "502" and body.startswith(b"cannot connect"):
                return kind + " connect_failed"
            return kind + " " + code + " " + body[:40].decode("latin-1").strip()
        except Exception as e:
            w.close()
            return kind + " " + type(e).__name__
async def main():
    until = time.monotonic() + {pace_seconds}
    # The remote tunnels first, held while the local names are paced through.
    jobs = [one("remote", host, port, {remote_hold}, {remote_wait}, until) for host, port, n in {remotes!r}
            for _ in range(n)]
    jobs += [one("local", "h%d.m4load.invalid" % i, 443, 0, 15, until) for i in range({local})]
    outcomes = collections.Counter(await asyncio.gather(*jobs))
    print(json.dumps({{"outcomes": outcomes, "paced": paced}}))
asyncio.run(main())
"""

CONTROL_PROBE = """
import socket
try:
    s = socket.create_connection(({host!r}, 3129), timeout=3)
    s.sendall(b"GET /stats HTTP/1.1\\r\\nHost: x\\r\\n\\r\\n")
    s.settimeout(3)
    print("ANSWER", s.recv(64))
except OSError as e:
    print("NONE", type(e).__name__)
"""

def _cgroup(container, name):
    """A cgroup file of ``container``, read from outside it.

    The tests run with ``--pid host``, so the container's own view of its
    cgroup is at /proc/<pid>/root. Reading it this way starts no process in
    the container: an exec'd ``python -c`` lands in the gateway's cgroup and
    adds its own interpreter (several MiB) to memory.current and memory.peak.
    """
    container.reload()
    with open(f"/proc/{container.attrs['State']['Pid']}/root/sys/fs/cgroup/{name}") as f:
        return f.read()


def _cgroup_stat(container, name):
    return {k: int(v) for k, v in (line.split() for line in _cgroup(container, name).splitlines())}


def _gateway_peak(gw):
    return int(_cgroup(gw, "memory.peak").strip())


# The gateway's memory gates. memory.peak and memory.current are judged raw,
# nothing subtracted: they also count page cache, which is charged to the
# first cgroup to read a page. The gateway image's files (~8-12 MiB) used to be
# charged to the gateway after the host's cache was dropped or evicted and to
# nobody when warm, so the same test peaked 45.8 MiB cold and 35.8 MiB warm
# and once failed a 20x loop at 49.7 MiB. The fixtures now read the image
# before the gateway starts (precharge_image), so its pages are charged
# elsewhere and the raw peak is the same cold or warm. Anon and socket memory
# get gates of their own too (pool test, builder.mi: anon max 21.6-23.9 MiB,
# sock max 0.3-9.4 MiB).
GATEWAY_MEMORY_BUDGET = 48 * 2**20
GATEWAY_ANON_BUDGET = 32 * 2**20
GATEWAY_SOCK_BUDGET = 16 * 2**20
# Page cache the gateway may have charged by the time it is up: its own
# writes and what the pre-charge doesn't reach. More than this and the image
# was charged to it after all, and the raw peak means a cold cache again.
GATEWAY_START_FILE = 4 * 2**20

PRECHARGE = """
import os, sys
root = os.stat("/").st_dev
seen = total = 0
for top, dirs, files in os.walk("/"):
    dirs[:] = [d for d in dirs if os.lstat(os.path.join(top, d)).st_dev == root]
    for name in files:
        path = os.path.join(top, name)
        try:
            if not os.path.isfile(path) or os.path.islink(path):
                continue
            with open(path, "rb", buffering=0) as f:
                while chunk := f.read(1 << 20):
                    total += len(chunk)
            seen += 1
        except OSError:
            pass
print(seen, total)
"""


def precharge_image(client, image):
    """Read every file in ``image`` from a throwaway container, so its page
    cache is charged to that container's cgroup and not to the gateway that
    later runs the same files. Called before the gateway is created: a
    cgroup's memory.peak can't be reset, so pages charged at its start stay
    in it."""
    out = client.containers.run(image, entrypoint=["python", "-c", PRECHARGE], user="0", network_mode="none",
                                remove=True)
    files, size = (int(x) for x in out.decode().split())
    assert files > 1000 and size > 2**20, f"the pre-charge read too little of {image}: {files} files, {size} B"
    return size


def _gateway_current(gw):
    return int(_cgroup(gw, "memory.current"))


def _gateway_run(gw):
    """Which run of the gateway container this is: a restart (an OOM kill)
    starts a new cgroup life, so a peak read after one says nothing about
    the load before it."""
    gw.reload()
    return gw.attrs["State"]["StartedAt"], gw.attrs["RestartCount"]


def check_same_gateway(gw, run):
    now = _gateway_run(gw)
    assert now == run, f"the gateway restarted under the load (started, restarts): {run} -> {now}; {gw.attrs['State']}"


class MemoryWatch:
    """Samples the gateway's memory.stat (anon, sock, file) while a load runs:
    the maxima for the anon and socket gates, file for the failure message.
    A gate on the sampled maxima only adds to the raw memory.peak gate."""

    def __init__(self, read, interval=0.2):
        self.read, self.interval = read, interval
        self.anon = self.sock = self.file = 0
        self.n = 0
        self._done = threading.Event()
        self._thread = None

    def sample(self):
        stat = self.read()
        self.anon, self.sock = max(self.anon, stat["anon"]), max(self.sock, stat["sock"])
        self.file = max(self.file, stat["file"])
        self.n += 1

    def _run(self):
        while not self._done.is_set():
            try:
                self.sample()
            except (OSError, KeyError, ValueError):
                pass
            self._done.wait(self.interval)

    def __enter__(self):
        self.sample()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self.stop()

    start = __enter__

    def stop(self):
        if self._thread is not None and not self._done.is_set():
            self._done.set()
            self._thread.join(5)
            self.sample()


def _watch_gateway(gw):
    return MemoryWatch(lambda: _cgroup_stat(gw, "memory.stat"))


def check_gateway_memory(peak, watch):
    """The gates: raw memory.peak, nothing subtracted; and the sampled anon
    and socket maxima on their own."""
    mib = 2**20
    seen = f"anon max {watch.anon / mib:.1f}, sock max {watch.sock / mib:.1f}, page cache max {watch.file / mib:.1f}"
    assert peak < GATEWAY_MEMORY_BUDGET, f"gateway over the budget: memory.peak {peak / mib:.1f} MiB ({seen})"
    assert watch.anon < GATEWAY_ANON_BUDGET, f"gateway anon over its budget: {seen}"
    assert watch.sock < GATEWAY_SOCK_BUDGET, f"gateway socket memory over its budget: {seen}"


def check_gateway_start(gw):
    """Right after the gateway is up: the pre-charge held (its image isn't
    charged to it), so its raw memory.peak doesn't depend on the host's cache."""
    return check_start_file(_cgroup_stat(gw, "memory.stat")["file"])


def check_start_file(file):
    assert file < GATEWAY_START_FILE, (
        f"{file / 2**20:.1f} MiB of page cache charged to the new gateway: the image pre-charge didn't hold")
    return file


# The pre-charge holds only while the host keeps those pages cached. The
# fixture pre-charges once, but the gateway a memory test loads was usually
# started minutes later by the suite itself (the swap test's token rotation,
# the lifecycle test's swaps), with no pre-charge just before it. On a busy
# host (builder.mi: 4.5 GiB, shared) reclaim can evict the image's cold pages
# in between, so that gateway reads them back and is charged for them: python
# -slim has no stdlib .pyc, so the gateway's imports read ~1.8 MiB of .py
# source, plus pages of libcrypto, libssl, libzstd and the extension modules.
# Forced on builder.mi: 2.5-3.0 MiB with only unmapped pages evicted, 8.7 MiB
# with nothing mapping the image; the 20x loop once hit 4.0 MiB. So each memory
# test takes its gateway through gateway_under_test: if image cache is charged
# to it, it is replaced once, right after a fresh pre-charge, and a second
# charge fails by name. The 4 MiB limit and the raw peak are unchanged.
def gateway_under_test(client, driver, image):
    """The running gateway, with less than GATEWAY_START_FILE of page cache
    charged to it, before a memory test loads it (blocking; run in a thread)."""
    from bdh_supervisor import templates as T

    def file():
        return _cgroup_stat(client.containers.get(T.GATEWAY_NAME), "memory.stat")["file"]

    def recreate():
        old = client.containers.get(T.GATEWAY_NAME)
        old.stop(timeout=10)  # SIGTERM: it flushes the reports it holds
        old.remove()
        # Pre-charge with no gateway running, so nothing but the pre-charge
        # warms the cache the new one starts on, then the supervisor's own
        # cold start (prepare): a new container, a new cgroup.
        precharge_image(client, image)
        info = driver.prepare()
        assert info["gateway"]["state"] == "ok", info

    ensure_start_file(file, recreate)
    return client.containers.get(T.GATEWAY_NAME)


def ensure_start_file(file, recreate):
    """``file()`` under GATEWAY_START_FILE, after at most one ``recreate()``
    (a fresh pre-charge, then a new gateway). It isn't under test yet, so
    replacing it only restores the precondition; a second charge means the
    pre-charge doesn't work, and fails by name."""
    first = file()
    if first < GATEWAY_START_FILE:
        return first
    print(f"\n{first / 2**20:.1f} MiB of page cache charged to the gateway before the load (the host evicted the "
          "image cache it started on): replacing it after a fresh pre-charge")
    recreate()
    again = file()
    assert again < GATEWAY_START_FILE, (
        f"{again / 2**20:.1f} MiB of page cache charged to the gateway again, right after a fresh pre-charge "
        f"and a new gateway (first {first / 2**20:.1f} MiB): the image pre-charge doesn't hold")
    return again


def _delivered(host, since=0):
    rows = []
    for post in _Recorder.posts[since:]:
        if post["ok"]:
            rows += [r for r in post["body"].get("rows", []) if r.get("host") == host]
    return rows


async def _outbound(env, network="outbound", app_id=APP, slot=SLOT):
    from bdh_supervisor.models import AppPlan

    driver, client, T = env["driver"], env["client"], env["T"]
    plan = AppPlan(app_id=app_id, version=env["images"]["version"], image=env["images"]["hello"][0], slot=slot,
                   network=network, memory_mb=96, token=TOKEN)
    await asyncio.to_thread(driver.start, plan)
    for _ in range(120):
        if driver.health(plan):
            return client.containers.get(T.container_name(app_id))
        time.sleep(0.5)
    # One attempt, no retry. A SQLite "disk I/O error" here has meant the
    # Docker host ran out of disk (SQLITE_IOERR_SHMSIZE in WAL recovery):
    # check `df` before anything else.
    raise AssertionError(driver.logs(app_id, 100))


async def test_connection_reports_survive_a_broker_outage(env):
    """What an outbound app connects to reaches the broker op with the gateway's
    token, attributed to the app, with the SNI and byte counts; while the hub
    answers 503 nothing is lost or counted twice."""
    cfg, driver = env["cfg"], env["driver"]
    if not cfg.gateway_image:
        pytest.skip("needs BDH_TEST_GATEWAY_IMAGE")
    app = await _outbound(env)
    try:
        assert await asyncio.to_thread(driver.push_slots)
        token = driver.gateway_token()
        start = len(_Recorder.posts)
        _, out = _exec_py(app, FETCH.format(url="https://api.github.com/zen"))
        assert re.match(r"(HTTP|ERROR) \d{3}\b", out), out
        deadline = time.monotonic() + 150
        while not _delivered("api.github.com", start) and time.monotonic() < deadline:
            await asyncio.sleep(2)
        (row, *_) = _delivered("api.github.com", start) or [None]
        assert row, [p["path"] for p in _Recorder.posts[start:]]
        post = next(p for p in _Recorder.posts[start:] if row in p["body"].get("rows", []))
        assert post["path"] == "/_broker/rpc/gateway.egress_report"
        assert post["auth"] == f"Bearer {token}", "the report was not sent with the gateway token"
        assert (row["app"], row["version"], row["port"], row["sni"], row["mismatch"]) == (
            APP, env["images"]["version"], 443, "api.github.com", False), row
        assert row["up"] > 0 and row["down"] > 0 and row["conns"] >= 1 and row["addrs"], row
        assert row["install"] and row["outcome"] == "ok", row

        # Outage: connections made while the hub answers 503 arrive once, after.
        _Recorder.outage = True
        start = len(_Recorder.posts)
        hosts = [f"o{i}.m4outage.invalid" for i in range(5)]
        for host in hosts:
            _exec_py(app, FETCH.format(url=f"https://{host}/"))
        deadline = time.monotonic() + 150
        while time.monotonic() < deadline and not any(
                r.get("host") in hosts for p in _Recorder.posts[start:] for r in p["body"].get("rows", [])):
            await asyncio.sleep(2)
        refused = [p for p in _Recorder.posts[start:] if not p["ok"]]
        assert refused, "no report was attempted during the outage"
        _Recorder.outage = False
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline and sum(len(_delivered(h, start)) for h in hosts) < len(hosts):
            await asyncio.sleep(1)
        await asyncio.sleep(5)  # a duplicate delivery would land now
        counts = {h: sum(r["conns"] for r in _delivered(h, start)) for h in hosts}
        assert counts == dict.fromkeys(hosts, 1), counts
        seqs = [p["body"]["seq"] for p in _Recorder.posts[start:] if p["ok"]]
        assert len(seqs) == len(set(seqs)), seqs
        print("outage: refused posts", len(refused), "delivered", len(seqs))
    finally:
        _Recorder.outage = False
        driver.stop(APP)


def _sealed(hosts, since):
    """Rows for ``hosts`` the gateway tried to deliver (any answer)."""
    return [r for p in _Recorder.posts[since:] for r in p["body"].get("rows", []) if r.get("host") in hosts]


async def test_a_swap_delivers_reports_the_old_gateway_holds(env):
    """Rows sealed while the hub answered 503 (with a long Retry-After) are
    still held by the gateway when it is swapped (here by a token rotation):
    the old gateway is stopped with SIGTERM and a wait, flushes them, and they
    arrive once, within 60 s, with nothing counted twice."""
    cfg, driver = env["cfg"], env["driver"]
    if not cfg.gateway_image:
        pytest.skip("needs BDH_TEST_GATEWAY_IMAGE")
    app = await _outbound(env)
    try:
        assert await asyncio.to_thread(driver.push_slots)
        old_epoch = driver.gateway_info()["epoch"]
        _Recorder.outage, _Recorder.retry_after = True, 600
        start = len(_Recorder.posts)
        hosts = [f"s{i}.m4swap.invalid" for i in range(4)]
        for host in hosts:
            _exec_py(app, FETCH.format(url=f"https://{host}/"))
        deadline = time.monotonic() + 150
        while time.monotonic() < deadline and not _sealed(hosts, start):
            await asyncio.sleep(2)
        assert _sealed(hosts, start), "the rows were never sealed"
        _Recorder.outage = False
        old_id = env["client"].containers.get(env["T"].GATEWAY_NAME).id
        swapped = time.monotonic()
        assert await asyncio.to_thread(driver.rotate_gateway_token) == {"epoch": old_epoch + 1}
        assert env["client"].containers.get(env["T"].GATEWAY_NAME).id != old_id
        while time.monotonic() - swapped < 60 and sum(len(_delivered(h, start)) for h in hosts) < len(hosts):
            await asyncio.sleep(1)
        took = time.monotonic() - swapped
        await asyncio.sleep(5)
        counts = {h: sum(r["conns"] for r in _delivered(h, start)) for h in hosts}
        assert counts == dict.fromkeys(hosts, 1), counts
        seqs = [(p["body"]["boot"], p["body"]["seq"]) for p in _Recorder.posts[start:] if p["ok"]]
        assert len(seqs) == len(set(seqs)), seqs
        info = driver.gateway_info()
        assert info["epoch"] == old_epoch + 1 and info["running_verifier_matches"], info
        print(f"swap: pending rows delivered {took:.1f}s after the rotation started")
        assert took < 60
    finally:
        _Recorder.outage, _Recorder.retry_after = False, 2
        driver.stop(APP)


async def test_a_rebuild_is_never_attributed_to_the_previous_revision(env):
    """A new build of the app gets a new network (and gateway MAC). With the
    map push for it failing, and then an old map pushed late, its connections
    are "(unmapped)", never the previous build's; once the map is right they
    carry the new digest."""
    from bdh_supervisor.models import AppPlan

    cfg, driver, client, T = env["cfg"], env["driver"], env["client"], env["T"]
    if not cfg.gateway_image:
        pytest.skip("needs BDH_TEST_GATEWAY_IMAGE")
    builds = env["images"]["hello"]
    digest = [b.rsplit("@", 1)[1] for b in builds[:2]]
    app = await _outbound(env)
    real_push = driver.push_slots
    try:
        assert await asyncio.to_thread(driver.push_slots)
        net0 = client.networks.get(T.app_network(APP)).id
        start = len(_Recorder.posts)
        _exec_py(app, FETCH.format(url="https://r0.m4rev.invalid/"))
        deadline = time.monotonic() + 150
        while time.monotonic() < deadline and not _delivered("r0.m4rev.invalid", start):
            await asyncio.sleep(2)
        (row0,) = _delivered("r0.m4rev.invalid", start)
        assert (row0["app"], row0["digest"]) == (APP, digest[0]), row0
        old_map = await asyncio.to_thread(driver._slot_entries)

        # The rebuild, with every map push failing.
        driver.push_slots = lambda: False
        plan = AppPlan(app_id=APP, version=env["images"]["version"], image=builds[1], slot=SLOT,
                       network="outbound", memory_mb=96, token=TOKEN)
        await asyncio.to_thread(driver.start, plan)
        for _ in range(120):
            if driver.health(plan):
                break
            time.sleep(0.5)
        net1 = client.networks.get(T.app_network(APP)).id
        assert net1 != net0, "a new revision must get a new network"
        app = client.containers.get(T.container_name(APP))
        _exec_py(app, FETCH.format(url="https://r1.m4rev.invalid/"))
        # And the old map arrives late, with a newer generation.
        status, _ = await asyncio.to_thread(driver._control, "PUT", "/slots",
                                            {"gen": driver._next_gen(), "slots": old_map})
        assert status == 200
        _exec_py(app, FETCH.format(url="https://r2.m4rev.invalid/"))
        deadline = time.monotonic() + 150
        while time.monotonic() < deadline and not (_delivered("r1.m4rev.invalid", start)
                                                    and _delivered("r2.m4rev.invalid", start)):
            await asyncio.sleep(2)
        # Some Docker versions (27.x) ignore the MAC asked for on connect and
        # derive it from the IP, so the new revision's interface has the same
        # MAC as the old one and a stale map pushed with a newer generation
        # can't be told apart at the gateway (the supervisor itself never
        # sends one: every map is built and numbered under the gateway lock).
        from bdh_supervisor.docker_driver import gateway_mac
        mac_ignored = (await asyncio.to_thread(driver._attached_macs)).get(net1) != gateway_mac(net1)
        for host in ("r1.m4rev.invalid", "r2.m4rev.invalid"):
            rows = _delivered(host, start)
            if host == "r2.m4rev.invalid" and mac_ignored:
                assert rows, host
                continue
            assert rows and all(r["app"] == "(unmapped)" and r["digest"] == "" for r in rows), (host, rows)

        # The heal: the right map, and the new digest.
        driver.push_slots = real_push
        assert await asyncio.to_thread(driver.push_slots)
        _exec_py(app, FETCH.format(url="https://r3.m4rev.invalid/"))
        deadline = time.monotonic() + 150
        while time.monotonic() < deadline and not _delivered("r3.m4rev.invalid", start):
            await asyncio.sleep(2)
        (row3,) = _delivered("r3.m4rev.invalid", start)
        assert (row3["app"], row3["digest"]) == (APP, digest[1]), row3
        assert row3["install"] != row0["install"]
        if mac_ignored:
            pytest.xfail("Docker ignored the requested gateway MAC: a stale map with a newer "
                         "generation binds to the new revision's interface (r2 not checked)")
    finally:
        driver.push_slots = real_push
        driver.stop(APP)


async def test_apps_cannot_reach_the_gateway_control_port(env):
    cfg, driver, T = env["cfg"], env["driver"], env["T"]
    if not cfg.gateway_image:
        pytest.skip("needs BDH_TEST_GATEWAY_IMAGE")
    app = await _outbound(env)
    try:
        for host in (T.gateway_ip(cfg, SLOT, "outbound"), T.host_ip(cfg, 255, T.GATEWAY_HOST)):
            _, out = _exec_py(app, CONTROL_PROBE.format(host=host))
            assert "HTTP" not in out, f"{host}:3129 answered an app: {out}"
        status, stats = await asyncio.to_thread(driver._control, "GET", "/stats")
        assert status == 200 and stats["mapped"] >= 1, (status, stats)
    finally:
        driver.stop(APP)


# Remote CONNECTs in the load test (public network only: 1.1.1.1) that a slow
# runner's network may leave unconnected for the gateway's whole
# CONNECT_TIMEOUT (it then answers 502 "cannot connect").
LOAD_REMOTE_BUDGET = 8


def _load_script(gw, local, remotes, remote_hold=4):
    from bdh_supervisor import gateway as G
    return LOAD.format(gw=gw, local=local, remotes=remotes, remote_wait=G.CONNECT_TIMEOUT + 15,
                       remote_hold=remote_hold, pace_seconds=60)


def check_load(result, local, remote, budget):
    """Every connection got the answer it was meant to. The ``local`` ones
    (names that never resolve) are the gateway's own "cannot resolve" 502 and
    stay exact. The ``remote`` ones are 200s, except at most ``budget`` that
    the gateway couldn't connect within its timeout (a 502 "cannot connect":
    the network). Rate-limit replies were paced and retried by the client, so
    a refusal, a reset or any other answer here fails."""
    o = result["outcomes"]
    assert o.get("local unresolved", 0) == local, result
    slow = o.get("remote connect_failed", 0)
    assert o.get("remote 200", 0) + slow == remote, result
    assert slow <= budget, result
    assert sum(o.values()) == local + remote, result


async def test_check_load_rejects_refusals():
    """The checks above, on outcomes the gateway mustn't produce (no Docker)."""
    good = {"outcomes": {"local unresolved": 380, "remote 200": 97, "remote connect_failed": 3}}
    check_load(good, 380, 100, 8)
    for bad in ({"local 503 too many new connections": 380, "remote 503 too many new connections": 100},
                {"local unresolved": 380, "remote 503 too many new connections": 100},
                {"local unresolved": 379, "local ConnectionResetError": 1, "remote 200": 100},
                {"local connect_failed": 380, "remote 200": 100},
                {"local unresolved": 380, "remote unresolved": 100},
                {"local unresolved": 380, "remote 200": 91, "remote connect_failed": 9}):
        with pytest.raises(AssertionError):
            check_load({"outcomes": bad}, 380, 100, 8)


async def test_gateway_memory_under_load(env):
    """480 connections at once from one app (380 distinct names, 100 held tunnels):
    the gateway stays under 48 MB and answers every one. The 380 names are
    ``.invalid`` on purpose, so each is a distinct key that never resolves:
    expect 380 x 502 (``unresolved``) plus 100 x 200 for the held tunnels."""
    cfg, driver, client, T = env["cfg"], env["driver"], env["client"], env["T"]
    if not cfg.gateway_image:
        pytest.skip("needs BDH_TEST_GATEWAY_IMAGE")
    app = await _outbound(env)
    try:
        gw = await asyncio.to_thread(gateway_under_test, client, driver, cfg.gateway_image)
        run = _gateway_run(gw)
        # The 100 tunnels are held while the 380 names are paced through the
        # app's rate limit (50 a second), so they're all in the gateway together.
        with _watch_gateway(gw) as watch:
            _, out = _exec_py(app, _load_script(T.gateway_ip(cfg, SLOT, "outbound"), 380,
                                                [("1.1.1.1", 443, 100)], remote_hold=15))
        print("load:", out)
        check_load(json.loads(out.splitlines()[-1]), 380, 100, LOAD_REMOTE_BUDGET)
        peak = _gateway_peak(gw)
        check_same_gateway(gw, run)
        status, stats = await asyncio.to_thread(driver._control, "GET", "/stats")
        print(f"gateway memory.peak {peak / 2**20:.1f} MiB (anon max {watch.anon / 2**20:.1f}, sock max "
              f"{watch.sock / 2**20:.1f}, page cache max {watch.file / 2**20:.1f}, n={watch.n}); stats {stats}")
        check_gateway_memory(peak, watch)
    finally:
        driver.stop(APP)


# The §4.7 resource gate. Several outbound apps (one app alone is held to its
# per-app share) first fill the table past its 4,096-key cap with names that
# never resolve, then hold the proxy pool oversubscribed with tunnels that the
# remote closes and the client reopens, every 503 retried, while the hub is
# down so the sealed chunks wait in the outbox. The broker relay is timed once
# a second from an untouched client and from inside an app on its own network.
SEAL_WAIT = 65  # one SEAL_INTERVAL and a little
GATE_APPS = 5
# The fill runs until the gateway's own table is past its overflow threshold,
# not for a fixed number of names: a seal (every SEAL_INTERVAL, and again at
# each UTC hour) empties the table, so a fixed count can fall either side of
# one or two seals and never fill any single window.
FILL_BUDGET = 300  # seconds; at the gateway's rate limits it takes ~40-100 s
FILL_PAST = 3  # seconds of overflow after the threshold is first passed
HOLDERS = 150  # per app; 750 against the 256-connection pool
HOLD_PAUSE = float(os.environ.get("BDH_GATE_HOLD_PAUSE", "0.2"))  # a holder's pause before it reconnects
LOAD_COMMON = """
import asyncio, collections, json, time
GW = {gw!r}
seen = collections.Counter()
STOP = asyncio.Event()  # the fill's stop: no new connection once it is set
async def connect(host):
    while True:
        if STOP.is_set():
            return None, None, None
        try:
            r, w = await asyncio.wait_for(asyncio.open_connection(GW, 3128), 10)
            w.write(("CONNECT %s:443 HTTP/1.1\\r\\nHost: %s:443\\r\\n\\r\\n" % (host, host)).encode())
            await w.drain()
            line = await asyncio.wait_for(r.readline(), 30)
        except Exception as e:
            seen["error_" + type(e).__name__] += 1
            await asyncio.sleep(0.05)
            continue
        code = line[9:12].decode("latin-1") or "none"
        if code == "503":
            # Honour Retry-After (every refusal at accept sends it: rate limits and a full pool).
            try:
                rest = await asyncio.wait_for(r.readuntil(b"\\r\\n\\r\\n"), 5)
            except Exception:
                rest = b""
            throttled = b"Retry-After:" in rest
            seen["busy_rate" if throttled else "busy_pool"] += 1
            w.close()
            await asyncio.sleep(1 if throttled else 0.05)
            continue
        return r, w, code
"""
# A new name on every connection until SIGUSR2 (the test sends it once the
# gateway's table is past its threshold). Each connection in flight finishes
# and is counted, so the client's count still matches the gateway's rows.
LOAD_FILL = LOAD_COMMON + """
import itertools, signal
NAMES = ("k%d.{tag}.m4gate.invalid" % i for i in itertools.count())
async def churn():
    while True:
        r, w, code = await connect(next(NAMES))
        if w is None:
            return
        seen["name_" + code] += 1
        w.close()
async def main():
    asyncio.get_running_loop().add_signal_handler(signal.SIGUSR2, STOP.set)
    print("ready", flush=True)
    t = time.monotonic()
    await asyncio.gather(*(churn() for _ in range(100)))
    seen["fill_seconds"] = round(time.monotonic() - t, 1)
    print(json.dumps(seen))
asyncio.run(main())
"""
LOAD_HOLD = LOAD_COMMON + """
async def holder(until):
    while time.monotonic() < until:
        r, w, code = await connect("one.one.one.one")
        seen["hold_" + code] += 1
        if code == "200":
            try:
                await asyncio.wait_for(r.read(1), max(0.1, until - time.monotonic()))
            except Exception:
                pass
        w.close()
        await asyncio.sleep({pause})
async def main():
    until = time.monotonic() + {seconds}
    await asyncio.gather(*(holder(until) for _ in range({holders})))
    print(json.dumps(seen))
asyncio.run(main())
"""
RELAY_PINGER = """
import json, time, urllib.request
lat, errs = [], 0
end = time.monotonic() + {seconds}
while time.monotonic() < end:
    t = time.monotonic()
    try:
        urllib.request.urlopen({url!r}, timeout=5).read()
        lat.append(round((time.monotonic() - t) * 1000, 2))
    except Exception:
        errs += 1
    time.sleep(max(0, 1 - (time.monotonic() - t)))
print(json.dumps({{"lat": lat, "errs": errs}}))
"""


def _p99(values):
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(len(ordered) * 0.99))]


def _cpu(container):
    stat = _cgroup_stat(container, "cpu.stat")
    return {k: stat.get(k, 0) for k in ("usage_usec", "nr_periods", "nr_throttled", "throttled_usec")}


def _relay_pings(url, seconds, out):
    """The broker relay, timed once a second from outside any app (an untouched client)."""
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        t = time.monotonic()
        try:
            urllib.request.urlopen(url, timeout=5).read()
            out["lat"].append(round((time.monotonic() - t) * 1000, 2))
        except Exception:  # noqa: BLE001
            out["errs"] += 1
        time.sleep(max(0, 1 - (time.monotonic() - t)))


def _summary(lat):
    return f"n={len(lat)} p50 {sorted(lat)[len(lat) // 2]} ms p99 {_p99(lat)} ms max {max(lat)} ms"


def _load_network(env, app_id, slot):
    """An outbound app network for ``app_id`` set up exactly as ``start`` does
    (its own gateway address, attributed in the slot map), without the app:
    the test image only answers to one app id, and the per-app limits are
    keyed on the gateway address, so each load needs its own network."""
    from bdh_supervisor import docker_driver as D
    from bdh_supervisor.models import AppPlan

    cfg, driver = env["cfg"], env["driver"]
    image = env["images"]["hello"][0]
    plan = AppPlan(app_id=app_id, version=env["images"]["version"], image=image, slot=slot,
                   network="outbound", memory_mb=96, token=TOKEN)
    gw_ip = env["T"].gateway_ip(cfg, slot, "outbound")
    net = driver._ensure_network(env["T"].network_spec(cfg, plan),
                                 {D.GATEWAY_IP_LABEL: gw_ip, D.REVISION_LABEL: D.revision(image)})
    driver._connect_gateway(net, gw_ip, D.gateway_mac(net.id))
    driver._slot_cache[gw_ip] = driver._slot_entry(app_id, net.id, plan.version, image)
    return net, gw_ip


def _run_on(env, net, script):
    """Run ``script`` in a throwaway app-image container on ``net``, as the app user."""
    client = env["client"]
    c = client.containers.create(env["images"]["hello"][0], ["python", "-c", script], entrypoint=[],
                                 user="10001:10001", network=net.name, read_only=True, mem_limit="96m")
    try:
        c.start()
        code = c.wait(timeout=600).get("StatusCode")
        return code, c.logs().decode("utf-8", "replace").strip()
    finally:
        c.remove(force=True)


def _gate_threshold():
    """The table size past which every new key overflows (egress.Recorder)."""
    from bdh_supervisor import egress as E
    return E.MAX_KEYS - max(1, E.MAX_KEYS // 16)


def _fill_until_cap(env, started, timeline, t0, budget=FILL_BUDGET, past=FILL_PAST):
    """Run LOAD_FILL on every app network until the gateway's table has gone
    past its overflow threshold (a row past the threshold exists only as an
    overflow row) and stayed over it for ``past`` seconds, then stop the
    fill. Returns (seen summed, the largest table seen). Fails, with the
    timeline, if the load never gets there within ``budget``: the load's own
    precondition, so a weaker load can't pass or fail the gate by luck."""
    client, driver = env["client"], env["driver"]
    threshold, cs = _gate_threshold(), []

    def read_keys():
        status, stats = driver._control("GET", "/stats")
        if status != 200:
            return None
        timeline.append((round(time.monotonic() - t0), stats.get("keys", 0), stats.get("pending_bytes", 0) // 1024,
                         stats.get("throttled_total", 0)))
        return stats.get("keys", 0)

    try:
        for app_id, net, gw_ip in started:
            c = client.containers.create(env["images"]["hello"][0],
                                         ["python", "-c", LOAD_FILL.format(gw=gw_ip, tag=app_id)], entrypoint=[],
                                         user="10001:10001", network=net.name, read_only=True, mem_limit="96m",
                                         labels={GATE_FILL_LABEL: "1"})
            cs.append(c)  # tracked before start, so a failed start is still removed
            c.start()
        _barrier_lines(cs, "ready", 60)
        held, top = _await_cap(read_keys, budget, threshold, past)
        for c in cs:
            c.kill(signal="SIGUSR2")
        seen = collections.Counter()
        for c in cs:
            code = c.wait(timeout=120).get("StatusCode")
            out = c.logs().decode("utf-8", "replace").strip()
            assert code == 0, out[-2000:]
            seen.update(json.loads(out.splitlines()[-1]))
    finally:
        failed = _remove_all(cs)
    assert not failed, f"fill containers left behind: {failed}"
    assert held, (
        f"the fill load never met its precondition: the gateway's table never stayed past {threshold} keys "
        f"for {past} s (peak {top}) within {budget} s; timeline (s, keys, pending KiB, throttled_total) "
        f"{timeline[::5]}")
    return seen, top


GATE_FILL_LABEL = "bdh.test.gate-fill"


def _remove_all(containers):
    """Try to remove every container, whatever happens to any one of them;
    returns the ones that failed (with why)."""
    import docker

    failed = []
    for c in containers:
        try:
            c.remove(force=True)
        except docker.errors.NotFound:
            pass
        except Exception as e:  # noqa: BLE001
            failed.append((c.name, repr(e)))
    return failed


def _await_cap(read_keys, budget, threshold, past, clock=time.monotonic, sleep=time.sleep, every=0.5):
    """Sample the table until it has stayed past ``threshold`` for ``past``
    seconds without a break. A sample at or under the threshold (a seal took
    the rows) restarts the hold; a hold still running at ``budget`` doesn't
    count. Returns (held, the largest table seen)."""
    deadline, since, top = clock() + budget, None, 0
    while clock() < deadline:
        keys = read_keys()
        if keys is not None:
            top = max(top, keys)
            now = clock()
            if keys <= threshold:
                since = None
            elif since is None:
                since = now
            elif now - since >= past:
                return True, top
        sleep(every)
    return False, top


async def test_await_cap_needs_an_unbroken_hold():
    """_await_cap passes only on a completed hold past the threshold: not on a
    hold a seal broke, and not on one still running at the deadline."""
    def run(trace, budget=30, threshold=100, past=3):
        # trace: [(from_t, keys)], the table from that time on (fake clock, 0.5 s samples)
        t = [0.0]

        def read_keys():
            return [k for start, k in trace if start <= t[0]][-1]

        def sleep(s):
            t[0] += s
        return _await_cap(read_keys, budget, threshold, past, clock=lambda: t[0], sleep=sleep)

    assert run([(0, 50), (10, 101)]) == (True, 101)
    # A seal at 12 s breaks the hold that began at 10 s; the next starts at 20 s
    # and is not complete until 23 s, after the deadline.
    assert run([(0, 50), (10, 101), (12, 5), (20, 101)], budget=22.5) == (False, 101)
    assert run([(0, 50), (10, 101), (12, 5), (20, 101)], budget=24) == (True, 101)
    # Exactly at the threshold is not past it.
    assert run([(0, 100)]) == (False, 100)
    # A crossing a second before the deadline is not a hold.
    assert run([(0, 50), (29, 120)]) == (False, 120)
    # Failed reads are skipped, not counted as a drop or as a hold.
    assert run([(0, 50), (10, 101), (11, None), (12, 101)], budget=14) == (True, 101)


async def test_remove_all_survives_a_failed_removal():
    """One container that can't be removed doesn't keep the rest."""
    removed = []

    class C:
        def __init__(self, name, fail):
            self.name, self.fail = name, fail

        def remove(self, force):
            if self.fail:
                raise RuntimeError("busy")
            removed.append(self.name)
    failed = _remove_all([C("a", False), C("b", True), C("c", False)])
    assert removed == ["a", "c"]
    assert failed == [("b", "RuntimeError('busy')")]


async def test_gate_fill_leaves_nothing_on_start_error(env):
    """A container whose start fails is removed with the rest."""
    real = env["client"]

    class Boom(Exception):
        pass

    class Client:  # the second container's start fails
        def __init__(self):
            self.n, self.containers = 0, self

        def create(self, *a, **kw):
            c = real.containers.create(*a, **kw)
            self.n += 1
            if self.n == 2:
                def start():
                    raise Boom("forced start error")
                c.start = start
            return c

    class Net:
        name = "bridge"

    started = [(f"zzclean{i}", Net(), "127.0.0.1") for i in range(3)]
    await asyncio.to_thread(real.images.pull, env["images"]["hello"][0])  # when run on its own
    with pytest.raises(Boom):
        await asyncio.to_thread(_fill_until_cap, {**env, "client": Client()}, started, [], time.monotonic())
    left = real.containers.list(all=True, filters={"label": GATE_FILL_LABEL})
    assert not left, [c.name for c in left]


async def test_gateway_resource_gate(env):
    """§4.7: at the 4,096-key outage load the gateway stays under 48 MB, the
    broker relay's p99 stays under 250 ms with the proxy pool oversubscribed,
    and every answered connection is reported exactly once after the outage."""
    cfg, driver, client, T = env["cfg"], env["driver"], env["client"], env["T"]
    if not cfg.gateway_image:
        pytest.skip("needs BDH_TEST_GATEWAY_IMAGE")
    apps = [(f"zzgate{i}", SLOT + 1 + i) for i in range(GATE_APPS)]
    started = []
    peaks = {"keys": 0, "pending_bytes": 0, "active": 0, "rejected": 0, "relay_rejected": 0, "throttled": 0,
             "throttled_total": 0}
    start = len(_Recorder.posts)

    def ours():
        posts = [p for p in _Recorder.posts[start:] if p["ok"]]
        rows = [r for p in posts for r in p["body"].get("rows", [])
                if r["host"] in ("one.one.one.one", "(other)") or r["host"].endswith(".m4gate.invalid")]
        slowed = sum(r["conns"] for r in rows if r["outcome"] == "throttled")
        return (sum(r["conns"] for r in rows)
                + sum((p["body"].get("spill") or {}).get("conns", 0) for p in posts)), slowed

    def merge(outs):
        seen = collections.Counter()
        for _, out in outs:
            seen.update(json.loads(out.splitlines()[-1]))
        return seen

    done, watcher, mwatch = threading.Event(), None, None
    try:
        app = await _outbound(env)
        for app_id, slot in apps:
            started.append((app_id, *await asyncio.to_thread(_load_network, env, app_id, slot)))
        gw = await asyncio.to_thread(gateway_under_test, client, driver, cfg.gateway_image)
        run = _gateway_run(gw)
        mwatch = _watch_gateway(gw).start()
        url = f"http://{T.gateway_ip(cfg, SLOT, 'outbound')}:8099/_broker/ping"
        assert await asyncio.to_thread(driver.push_slots)
        base = {"lat": [], "errs": 0}
        await asyncio.to_thread(_relay_pings, url, 10, base)
        await asyncio.sleep(SEAL_WAIT)  # earlier tests' rows go out before the outage
        _Recorder.outage, _Recorder.retry_after = True, 2
        start = len(_Recorder.posts)
        timeline, t0 = [], time.monotonic()

        def watch():  # stopped and joined in finally, whatever fails
            while not done.is_set():
                status, stats = driver._control("GET", "/stats")
                if status == 200:
                    for k in peaks:
                        peaks[k] = max(peaks[k], stats.get(k, 0))
                done.wait(1)
        watcher = threading.Thread(target=watch, daemon=True)
        watcher.start()
        fill, top = await asyncio.to_thread(_fill_until_cap, env, started, timeline, t0)
        # The load's preconditions, checked before anything is judged on it:
        # the fill sent a name per connection and the table went past its cap.
        assert top > _gate_threshold(), (top, timeline[::5])
        assert fill["name_502"] > _gate_threshold(), fill
        cpu0, app0 = _cpu(gw), _cpu(app)
        relay = {"lat": [], "errs": 0}
        holds = asyncio.gather(*(
            asyncio.to_thread(_run_on, env, net, LOAD_HOLD.format(gw=gw_ip, seconds=45, holders=HOLDERS,
                                                                   pause=HOLD_PAUSE))
            for app_id, net, gw_ip in started))
        pinged = asyncio.to_thread(_relay_pings, url, 45, relay)
        in_app = asyncio.to_thread(_exec_py, app, RELAY_PINGER.format(url=url, seconds=45))
        hold_outs, _, (_, iout) = await asyncio.gather(holds, pinged, in_app)
        cpu1, app1 = _cpu(gw), _cpu(app)
        hold, inside = merge(hold_outs), json.loads(iout)
        await asyncio.sleep(SEAL_WAIT)  # the last rows are sealed into the outbox during the outage
        done.set()
        watcher.join(5)
        mwatch.stop()
        peak = _gateway_peak(gw)
        check_same_gateway(gw, run)
        refused = sum(1 for p in _Recorder.posts[start:] if not p["ok"])
        _Recorder.outage = False
        seen = fill + hold
        # Every answer, and every refusal at accept (503 + Retry-After: a rate
        # limit or the full pool), is one count on a row.
        answered = sum(n for k, n in seen.items() if k.startswith(("hold_", "name_"))) + seen["busy_rate"]
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline and ours()[0] < answered:
            await asyncio.sleep(2)
        await asyncio.sleep(5)  # a duplicate delivery would land now
        got, slowed = ours()
        overflow = sum(p["body"].get("overflow", 0) for p in _Recorder.posts[start:] if p["ok"])

        def used(a, b):
            return {k: b[k] - a[k] for k in a}
        print(f"\nresource gate: memory.peak {peak / 2**20:.1f} MiB (anon max {mwatch.anon / 2**20:.1f}, sock max "
              f"{mwatch.sock / 2**20:.1f}, page cache max {mwatch.file / 2**20:.1f}, n={mwatch.n}); "
              f"peaks {peaks}; overflow {overflow}; "
              f"fill {dict(fill)}; hold {dict(hold)}; gateway cpu (hold) {used(cpu0, cpu1)}; "
              f"app cpu (hold) {used(app0, app1)}; relay baseline {_summary(base['lat'])}; "
              f"relay under load (untouched client) {_summary(relay['lat'])} errs {relay['errs']}; "
              f"relay from inside an app {_summary(inside['lat'])} errs {inside['errs']}; "
              f"refused posts {refused}; answered {answered} reported {got}; slowed {slowed}")
        print("fill timeline (s, keys, pending KiB, throttled_total):", timeline[::5])
        assert overflow > 0, "the table went past its cap but no report carried an overflow count"
        # The load asked for more than the gateway admits (its pool or its rate limits).
        assert peaks["rejected"] + peaks["throttled"] + peaks["throttled_total"] > 0, peaks
        check_gateway_memory(peak, mwatch)
        assert relay["errs"] == 0 and len(relay["lat"]) >= 40, relay
        assert _p99(relay["lat"]) < 250, relay
        assert not [k for k in seen if k.startswith("error_")], seen
        assert seen["busy_pool"] == 0, "a refusal at accept came without Retry-After"
        assert got == answered, (got, answered)
        # Refusals land on each app's throttled row (or in spill past the key cap).
        assert 0 < slowed <= seen["busy_rate"], (slowed, seen)
    finally:
        done.set()
        if watcher is not None:
            watcher.join(5)
        if mwatch is not None:
            mwatch.stop()
        _Recorder.outage, _Recorder.retry_after = False, 2
        driver.stop(APP)
        for app_id, _slot in apps:
            driver._remove_network(app_id)


# §4.7, the pool and slow peers. Three phases against the real gateway, each
# with the broker relay timed once a second from an untouched client and the
# gateway's memory.current sampled throughout:
#   pool:    three apps hold up to 200 silent tunnels each (600 against the
#            256 pool; each app's share is 128), and a fourth app knocks.
#   hello:   200 tunnels each dribble a real ClientHello one byte every 0.25 s
#            (the SNI wait gives up at HELLO_TIMEOUT; its buffer is capped).
#   stalled: the whole pool (two apps x 128) each asks for a 1 MB download,
#            reads one byte and then stops reading, so the gateway must stop
#            reading upstream. memory.peak over all phases <= 48 MiB.
POOL_APPS = 3
POOL_HOLDERS = 200
PHASE_SECONDS = 30
# Stalled-reader peers the remote end may leave waiting for the whole phase on a
# slow runner (seen: 3 of 256). Their tunnels still count in the pool; more than
# this many is a problem worth a look, not the network.
SLOW_REMOTE_BUDGET = 16
POOL_COMMON = """
import asyncio, collections, json, socket, ssl, time
GW = {gw!r}
seen = collections.Counter()
def hello_bytes(name):
    inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
    obj = ssl.create_default_context().wrap_bio(inc, out, server_hostname=name)
    try:
        obj.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return out.read()
async def connect(host, until, rcvbuf=None, port=443):
    while time.monotonic() < until:
        try:
            sock = socket.socket()
            if rcvbuf:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
            sock.setblocking(False)
            await asyncio.wait_for(asyncio.get_running_loop().sock_connect(sock, (GW, 3128)), 10)
            r, w = await asyncio.open_connection(sock=sock)
            w.write(("CONNECT %s:%d HTTP/1.1\\r\\nHost: %s:%d\\r\\n\\r\\n" % (host, port, host, port)).encode())
            await w.drain()
            head = await asyncio.wait_for(r.readuntil(b"\\r\\n\\r\\n"), 30)
        except Exception as e:
            seen["error_" + type(e).__name__] += 1
            await asyncio.sleep(0.1)
            continue
        code = head[9:12].decode("latin-1")
        if code == "503":
            throttled = b"Retry-After:" in head
            seen["busy_rate" if throttled else "busy_pool"] += 1
            w.close()
            await asyncio.sleep(1 if throttled else 0.05)
            continue
        seen["code_" + code] += 1
        return r, w, code
    return None, None, None
"""
POOL_HOLD = POOL_COMMON + """
async def holder(until):
    while time.monotonic() < until:
        r, w, code = await connect("one.one.one.one", until)
        if code != "200":
            continue
        try:
            await asyncio.wait_for(r.read(1), max(0.1, until - time.monotonic()))
        except Exception:
            pass
        w.close()
async def main():
    until = time.monotonic() + {seconds}
    await asyncio.gather(*(holder(until) for _ in range({holders})))
    print(json.dumps(seen))
asyncio.run(main())
"""
POOL_KNOCK = POOL_COMMON + """
async def main():
    await asyncio.sleep({delay})
    for _ in range(20):
        try:
            r, w = await asyncio.wait_for(asyncio.open_connection(GW, 3128), 10)
            w.write(b"CONNECT one.one.one.one:443 HTTP/1.1\\r\\nHost: one.one.one.one:443\\r\\n\\r\\n")
            head = await asyncio.wait_for(r.readuntil(b"\\r\\n\\r\\n"), 30)
            code = head[9:12].decode("latin-1")
            seen["knock_" + code + ("_retry_after" if b"Retry-After: 1" in head else "")] += 1
            w.close()
        except Exception as e:
            seen["error_" + type(e).__name__] += 1
        await asyncio.sleep(0.5)
    print(json.dumps(seen))
asyncio.run(main())
"""
SLOW_HELLO = POOL_COMMON + """
async def dribbler(until, hello):
    while time.monotonic() < until:
        r, w, code = await connect("one.one.one.one", until)
        if code != "200":
            continue
        try:
            for b in hello:
                if time.monotonic() >= until:
                    break
                w.write(bytes([b]))
                await w.drain()
                seen["dribbled"] += 1
                await asyncio.sleep(0.25)
        except Exception:
            seen["closed_by_remote"] += 1
        w.close()
async def main():
    hello = hello_bytes("one.one.one.one")
    seen["hello_len"] = len(hello)
    until = time.monotonic() + {seconds}
    await asyncio.gather(*(dribbler(until, hello) for _ in range({holders})))
    print(json.dumps(seen))
asyncio.run(main())
"""
# The shared barrier for scripts run by ``_run_barrier``: each prints "ready",
# starts on SIGUSR1 (sent to all of them together), prints "settled <json>" once
# every peer has its outcome, and holds every tunnel it still has until SIGUSR2,
# which the test sends only after it has read the gateway's own count.
BARRIER = """
import signal
START, RELEASE = asyncio.Event(), asyncio.Event()
async def barrier(run):
    loop = asyncio.get_running_loop()
    loop.add_signal_handler(signal.SIGUSR1, START.set)
    loop.add_signal_handler(signal.SIGUSR2, RELEASE.set)
    print("ready", flush=True)
    await asyncio.wait_for(START.wait(), 300)
    held = [w for w in await run() if w]
    print("settled " + json.dumps(seen), flush=True)
    await asyncio.wait_for(RELEASE.wait(), 300)
    for w in held:
        w.close()
    print("done", flush=True)
"""
STALLED = POOL_COMMON + BARRIER + """
TLS = ssl.create_default_context()  # one CA store for all of them (96 MB client)
LOCAL_TLS = ssl.create_default_context()  # the test's own endpoints: a throwaway certificate
LOCAL_TLS.check_hostname = False
LOCAL_TLS.verify_mode = ssl.CERT_NONE
TARGETS = {targets!r}  # [(host, port, sni, verify, peers)]
def left(until):
    return max(1.0, until - time.monotonic())
async def stall(until, host, port, sni, verify):
    r, w, code = await connect(host, until, rcvbuf=16384, port=port)
    if code != "200":
        seen["no_slot" if code is None else "refused"] += 1
        if w:
            w.close()
        return None
    stage = "handshake"
    try:
        # The phase bounds the handshake (TimeoutError), not asyncio's own
        # handshake timeout, which reports as ConnectionAbortedError like a
        # real abort would.
        await asyncio.wait_for(w.start_tls(TLS if verify else LOCAL_TLS, server_hostname=sni,
                                           ssl_handshake_timeout=left(until) + 60), left(until))
        stage = "first_byte"
        w.write(("GET /__down?bytes={size} HTTP/1.1\\r\\nHost: %s\\r\\nConnection: close\\r\\n\\r\\n" % sni).encode())
        await w.drain()
        first = await asyncio.wait_for(r.read(1), left(until))
    except TimeoutError:
        # Admitted (the 200 above), but the remote end never got this far
        # within the phase. A cancelled handshake closes its tunnel; a peer
        # waiting on the first byte still holds one.
        seen["slow_remote_" + stage] += 1
        if stage == "handshake":
            return None
        seen["held_waiting"] += 1
        return w
    except Exception as e:
        seen["tls_" + type(e).__name__] += 1
        w.close()
        return None
    if not first:
        seen["eof_" + stage] += 1  # the tunnel closed before its first byte: not a stalled reader
        w.close()
        return None
    seen["stalled"] += 1
    return w  # never read again: held until the release
async def run():
    until = time.monotonic() + {seconds}
    return await asyncio.gather(*(stall(until, h, p, s, v) for h, p, s, v, n in TARGETS for _ in range(n)))
asyncio.run(barrier(run))
"""
# Fill an app's share of the pool again once a phase is over: connections
# that are admitted and then send nothing (the gateway waits up to
# HEAD_TIMEOUT for a request), every rate-limit 503 paced and retried.
REFILL = """
import asyncio, collections, json, time
GW = {gw!r}
seen = collections.Counter()
async def take(until):
    while time.monotonic() < until:
        r, w = await asyncio.open_connection(GW, 3128)
        try:
            head = await asyncio.wait_for(r.readuntil(b"\\r\\n\\r\\n"), 2)
        except TimeoutError:
            seen["held"] += 1  # admitted: no answer until it sends a request
            return w
        except Exception as e:
            seen["error_" + type(e).__name__] += 1
            w.close()
            return None
        w.close()
        if head.startswith(b"HTTP/1.1 503") and b"\\r\\nRetry-After:" in head:
            seen["paced"] += 1
            await asyncio.sleep(1)
            continue
        seen["other_" + head[9:12].decode("latin-1")] += 1
        return None
    seen["no_slot"] += 1
    return None
async def run():
    until = time.monotonic() + 8
    return await asyncio.gather(*(take(until) for _ in range({peers})))
""" + BARRIER + """
asyncio.run(barrier(run))
"""


def check_stalled(st, held, filled, budget):
    """The stalled-reader phase over the whole pool (MAX_PROXY peers from two
    apps). ``held`` is the gateway's own active count read at the barrier,
    with every peer settled and none released; ``filled`` how many times the
    gateway counted its pool full during the phase (its own ``pool_full``,
    read before and after: a full pool can last less than any poll)."""
    from bdh_supervisor import gateway as G
    # The pool: every peer was admitted exactly once and the gateway held all
    # MAX_PROXY tunnels together. These are the gateway's own numbers and stay exact.
    assert 2 * G.APP_MAX_PROXY == G.MAX_PROXY
    assert st["code_200"] == G.MAX_PROXY, st
    assert filled >= 1, f"the pool was never full at once (filled {filled})"
    # Each admitted peer then either stalled (read a real first byte) or ran
    # out of phase waiting on the remote end (TLS handshake or first byte), at
    # most ``budget``. Nothing else: an early close, a reset or TLS error
    # through the gateway fails, and so does a peer that's in neither count.
    slow = st["slow_remote_handshake"] + st["slow_remote_first_byte"]
    allowed = {"code_200", "busy_rate", "stalled", "slow_remote_handshake", "slow_remote_first_byte",
               "held_waiting"}
    assert not set(st) - allowed, st
    assert st["stalled"] + slow == G.MAX_PROXY, st
    assert slow <= budget, st
    # Every stalled peer (and every one still waiting on a first byte) was held
    # by the gateway at the same moment, across both apps.
    assert held == st["stalled"] + st["held_waiting"], (held, st)


def _barrier_lines(containers, prefix, timeout):
    """The first line starting with ``prefix`` from each container, waiting for all."""
    deadline, found = time.monotonic() + timeout, {}
    while len(found) < len(containers):
        for c in containers:
            if c.id in found:
                continue
            logs = c.logs().decode("utf-8", "replace")
            hit = [ln for ln in logs.splitlines() if ln.startswith(prefix)]
            if hit:
                found[c.id] = hit[0][len(prefix):]
                continue
            c.reload()
            assert c.status in ("created", "running"), (prefix, logs[-2000:])
        assert time.monotonic() < deadline, ("barrier", prefix, {c.name: c.logs()[-500:] for c in containers})
        time.sleep(0.2)
    return [found[c.id] for c in containers]


def _run_barrier(env, jobs, timeout=120):
    """Run BARRIER scripts, one container per (net, script), started together.
    Returns (seen summed over all, the gateway's active count while every peer
    was settled and none released)."""
    client, driver = env["client"], env["driver"]
    cs = []
    try:
        for net, script in jobs:
            c = client.containers.create(env["images"]["hello"][0], ["python", "-c", script], entrypoint=[],
                                         user="10001:10001", network=net.name, read_only=True, mem_limit="96m")
            c.start()
            cs.append(c)
        _barrier_lines(cs, "ready", 60)
        for c in cs:
            c.kill(signal="SIGUSR1")
        settled = _barrier_lines(cs, "settled ", timeout)
        status, stats = driver._control("GET", "/stats")
        assert status == 200, (status, stats)
        for c in cs:  # the count above was taken while every one of them still held its tunnels
            c.reload()
            assert c.status == "running", ("let go before the release", c.logs()[-1000:])
        for c in cs:
            c.kill(signal="SIGUSR2")
        _barrier_lines(cs, "done", 60)
        seen = collections.Counter()
        for out in settled:
            seen.update(json.loads(out))
        return seen, stats["active"]
    finally:
        for c in cs:
            c.remove(force=True)


def _wait_released(driver, baseline, timeout=30):
    """Every slot a phase took is given back: the gateway's active count
    returns to ``baseline``."""
    deadline, active = time.monotonic() + timeout, None
    while time.monotonic() < deadline:
        status, stats = driver._control("GET", "/stats")
        if status == 200:
            active = stats["active"]
            if active == baseline:
                return
        time.sleep(0.5)
    raise AssertionError(f"pool slots not released: active {active}, baseline {baseline}")


def _check_refill(env, driver, baseline, nets):
    """The apps on ``nets`` [(net, gateway ip)] fill their whole share again
    at once, which needs both the pool's and each app's count released."""
    from bdh_supervisor import gateway as G
    seen, held = _run_barrier(env, [(net, REFILL.format(gw=ip, peers=G.APP_MAX_PROXY)) for net, ip in nets])
    print(f"refill: seen {dict(seen)}; gateway active {held}")
    assert seen["held"] == len(nets) * G.APP_MAX_PROXY, seen
    assert not set(seen) - {"held", "paced"}, seen
    assert held == baseline + len(nets) * G.APP_MAX_PROXY, (held, baseline)
    _wait_released(driver, baseline)


def _pool_full(driver):
    """The gateway's count of times its proxy pool filled (monotonic)."""
    status, stats = driver._control("GET", "/stats")
    assert status == 200 and "pool_full" in stats, (status, stats)
    return stats["pool_full"]


def _sample_gateway(driver, gw, out, done):
    while not done.is_set():
        try:
            stat = _cgroup_stat(gw, "memory.stat")
            anon, sock = stat["anon"], stat["sock"]
            out["mem"].append(_gateway_current(gw))  # raw, as the budget is (see GATEWAY_MEMORY_BUDGET)
            out["file"] = max(out.get("file", 0), stat["file"])
            out["anon"] = max(out.get("anon", 0), anon)
            out["sock"] = max(out.get("sock", 0), sock)
        except (ValueError, OSError):
            pass
        status, stats = driver._control("GET", "/stats")
        if status == 200:
            out["active"] = max(out["active"], stats.get("active", 0))
            out["rejected"] = max(out["rejected"], stats.get("rejected", 0))
        done.wait(0.5)


async def test_gateway_pool_and_slow_peers(env):
    """§4.7: a full pool (256 held) refuses at accept with 503 + Retry-After
    and a throttled count on the knocking app's row; slow ClientHellos and
    stalled readers hold memory bounded and the relay's p99 under 250 ms."""
    cfg, driver, client, T = env["cfg"], env["driver"], env["client"], env["T"]
    if not cfg.gateway_image:
        pytest.skip("needs BDH_TEST_GATEWAY_IMAGE")
    from bdh_supervisor import gateway as G

    apps = [(f"zzpool{i}", SLOT + 20 + i) for i in range(POOL_APPS + 1)]
    start = len(_Recorder.posts)
    phases = {}
    mwatch = None
    try:
        await _outbound(env)
        nets = [(app_id, *await asyncio.to_thread(_load_network, env, app_id, slot)) for app_id, slot in apps]
        assert await asyncio.to_thread(driver.push_slots)
        gw = await asyncio.to_thread(gateway_under_test, client, driver, cfg.gateway_image)
        started_at = gw.attrs["State"]["StartedAt"]
        mwatch = _watch_gateway(gw).start()
        url = f"http://{T.gateway_ip(cfg, SLOT, 'outbound')}:8099/_broker/ping"
        holders, knocker = nets[:POOL_APPS], nets[POOL_APPS]

        status, stats = await asyncio.to_thread(driver._control, "GET", "/stats")
        assert status == 200, (status, stats)
        baseline = stats["active"]

        async def phase(name, jobs, barrier=False):
            filled0 = await asyncio.to_thread(_pool_full, driver)
            sample, done = {"mem": [], "active": 0, "rejected": 0}, threading.Event()
            watcher = threading.Thread(target=_sample_gateway, args=(driver, gw, sample, done), daemon=True)
            watcher.start()
            relay = {"lat": [], "errs": 0}
            cpu0 = _cpu(gw)
            if barrier:
                work = [asyncio.to_thread(_run_barrier, env, jobs)]
            else:
                work = [asyncio.to_thread(_run_on, env, net, script) for net, script in jobs]
            outs = await asyncio.gather(asyncio.to_thread(_relay_pings, url, PHASE_SECONDS, relay), *work)
            cpu = {k: v - cpu0[k] for k, v in _cpu(gw).items()}
            done.set()
            watcher.join(5)
            seen, held = collections.Counter(), None
            if barrier:
                seen, held = outs[1]
            else:
                for _code, out in outs[1:]:
                    seen.update(json.loads(out.splitlines()[-1]))
            filled = await asyncio.to_thread(_pool_full, driver) - filled0
            phases[name] = {"seen": seen, "relay": relay, "cpu": cpu, "held": held, "filled": filled, **sample}
            print(f"\n{name}: seen {dict(seen)}; gateway memory.current max "
                  f"{max(sample['mem']) / 2**20:.1f} MiB "
                  f"(n={len(sample['mem'])}, anon max {sample.get('anon', 0) / 2**20:.1f}, "
                  f"sock max {sample.get('sock', 0) / 2**20:.1f}, "
                  f"page cache max {sample.get('file', 0) / 2**20:.1f}); active max sampled {sample['active']}; "
                  f"pool filled {filled}x; "
                  f"rejected {sample['rejected']}; "
                  f"gateway cpu {cpu}; relay {_summary(relay['lat'])} errs {relay['errs']}; held {held}")
            await asyncio.to_thread(_wait_released, driver, baseline)  # every tunnel's slot given back
            return phases[name]

        pool = await phase("pool", [
            *((net, POOL_HOLD.format(gw=ip, seconds=PHASE_SECONDS, holders=POOL_HOLDERS)) for _a, net, ip in holders),
            (knocker[1], POOL_KNOCK.format(gw=knocker[2], delay=8))])
        hello = await phase("hello", [
            (net, SLOW_HELLO.format(gw=ip, seconds=PHASE_SECONDS, holders=100)) for _a, net, ip in holders[:2]])
        stalled = await phase("stalled", [
            (net, STALLED.format(gw=ip, seconds=PHASE_SECONDS, size=1_000_000,
                                 targets=[("speed.cloudflare.com", 443, "speed.cloudflare.com", True,
                                           G.APP_MAX_PROXY)]))
            for _a, net, ip in holders[:2]], barrier=True)
        # The pool and each app's share came back whole: the stalled apps fill them again.
        await asyncio.to_thread(_check_refill, env, driver, baseline, [(net, ip) for _a, net, ip in holders[:2]])
        gw.reload()
        mwatch.stop()
        peak = _gateway_peak(gw)
        print(f"\ngateway memory.peak over all phases {peak / 2**20:.1f} MiB (anon max {mwatch.anon / 2**20:.1f}, "
              f"sock max {mwatch.sock / 2**20:.1f}, page cache max {mwatch.file / 2**20:.1f}, n={mwatch.n}); "
              f"restarts {gw.attrs['RestartCount']}, OOM-killed {gw.attrs['State']['OOMKilled']}")
        # One gateway the whole time: a restart (OOM) would reset the cgroup and lose the rows.
        assert gw.attrs["State"]["StartedAt"] == started_at and gw.attrs["RestartCount"] == 0, gw.attrs["State"]
        check_gateway_memory(peak, mwatch)
        await asyncio.sleep(SEAL_WAIT)
        posts = [p for p in _Recorder.posts[start:] if p["ok"]]
        rows = [r for p in posts for r in p["body"].get("rows", [])]
        knock_slowed = sum(r["conns"] for r in rows if r["app"] == knocker[0] and r["outcome"] == "throttled")
        unknown_sni = sum(r["conns"] for r in rows if r["host"] == "one.one.one.one" and r["sni"] == "?")
        stalled_down = [r["down"] for r in rows if r["host"] == "speed.cloudflare.com"]
        print(f"\nknocking app's throttled count {knock_slowed}; slow-hello tunnels with sni '?' {unknown_sni}; "
              f"stalled rows down bytes total {sum(stalled_down)} over {sum(1 for _ in stalled_down)} rows")

        # The pool: exactly full, never over; refusals carry Retry-After and are counted.
        assert pool["filled"] >= 1 and pool["active"] <= G.MAX_PROXY, (pool["filled"], pool["active"])
        assert pool["seen"]["busy_pool"] == 0, "a refusal at accept came without Retry-After"
        knocked = {k: n for k, n in pool["seen"].items() if k.startswith("knock_")}
        assert knocked.get("knock_503_retry_after", 0) > 0, knocked
        assert not [k for k in knocked if k.startswith("knock_503") and not k.endswith("retry_after")], knocked
        assert knock_slowed >= knocked["knock_503_retry_after"], (knock_slowed, knocked)
        # Slow ClientHellos: the SNI wait gives up; the tunnels were counted.
        assert hello["seen"]["dribbled"] > 0 and unknown_sni > 0
        # Stalled readers: backpressure, so far less than was asked for crossed the gateway.
        st = stalled["seen"]
        # The one place a slow remote is allowed: speed.cloudflare.com over the runner's network.
        check_stalled(st, stalled["held"], stalled["filled"], SLOW_REMOTE_BUDGET)
        assert sum(stalled_down) < 0.5 * stalled["seen"]["stalled"] * 1_000_000, sum(stalled_down)
        for name, ph in phases.items():
            assert max(ph["mem"]) < GATEWAY_MEMORY_BUDGET, (name, max(ph["mem"]))
            assert ph["relay"]["errs"] == 0 and len(ph["relay"]["lat"]) >= PHASE_SECONDS - 3, (name, ph["relay"])
            assert _p99(ph["relay"]["lat"]) < 250, (name, ph["relay"])
            assert not [k for k in ph["seen"] if k.startswith("error_")], (name, ph["seen"])
    finally:
        if mwatch is not None:
            mwatch.stop()
        driver.stop(APP)
        for app_id, _slot in apps:
            driver._remove_network(app_id)


# Slow remote ends, made on purpose: two servers on a test bridge in a public
# range (the gateway only connects to public addresses; this range is routed
# only on this host's bridge for the test, and the gateway is attached to it).
# "slow": :443 takes the TCP connection and never answers the ClientHello;
# :80 finishes TLS and never sends a byte. "data": :443 finishes TLS and sends
# 1 MB, like speed.cloudflare.com, to peers that then never read again; :80
# finishes TLS, reads the request and closes before the first byte.
SLOW_NET = "zzslowremote"
SLOW_SUBNET = "11.213.77.0/24"
SLOW_BLACKHOLE = "11.213.77.250"  # nothing there: the gateway can't connect
SLOW_SECONDS = 15
SLOW_SERVER = """
import asyncio, ssl, subprocess, sys
subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "/tmp/k", "-out", "/tmp/c",
                "-days", "1", "-subj", "/CN=slow.test"], check=True, capture_output=True)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain("/tmp/c", "/tmp/k")
async def silent(r, w):
    await asyncio.sleep(3600)
async def data(r, w):
    try:
        await r.readuntil(b"\\r\\n\\r\\n")
        w.write(b"HTTP/1.1 200 OK\\r\\nContent-Length: 1000000\\r\\n\\r\\n" + b"x" * 1_000_000)
        await w.drain()
    except Exception:
        pass
    await asyncio.sleep(3600)
async def eof(r, w):
    try:
        await r.readuntil(b"\\r\\n\\r\\n")
    except Exception:
        pass
    w.close()
async def main():
    if sys.argv[1] == "slow":
        await asyncio.start_server(silent, "0.0.0.0", 443, backlog=1024)
        await asyncio.start_server(silent, "0.0.0.0", 80, backlog=1024, ssl=ctx)
    else:
        await asyncio.start_server(data, "0.0.0.0", 443, backlog=1024, ssl=ctx)
        await asyncio.start_server(eof, "0.0.0.0", 80, backlog=1024, ssl=ctx)
    print("ready", flush=True)
    await asyncio.Event().wait()
asyncio.run(main())
"""


def _slow_remote_cleanup(client, gw=None):
    import docker
    for mode in ("slow", "data"):
        try:
            client.containers.get(f"{SLOW_NET}-{mode}").remove(force=True)
        except docker.errors.NotFound:
            pass
    for net in client.networks.list(names=[SLOW_NET]):
        net.reload()
        for c in net.containers:
            net.disconnect(c, force=True)
        net.remove()


def _slow_remote(env, gw):
    """{"slow": ip, "data": ip}, with the gateway attached to their bridge."""
    import docker
    client = env["client"]
    _slow_remote_cleanup(client)
    net = client.networks.create(SLOW_NET, driver="bridge", ipam=docker.types.IPAMConfig(
        pool_configs=[docker.types.IPAMPool(subnet=SLOW_SUBNET)]))
    ips = {}
    for mode in ("slow", "data"):
        c = client.containers.run("python:3.13", ["python", "-c", SLOW_SERVER, mode], detach=True,
                                  name=f"{SLOW_NET}-{mode}", network=SLOW_NET)
        deadline = time.monotonic() + 60
        while b"ready" not in c.logs() and time.monotonic() < deadline:
            time.sleep(0.5)
        assert b"ready" in c.logs(), c.logs()
        c.reload()
        ips[mode] = c.attrs["NetworkSettings"]["Networks"][SLOW_NET]["IPAddress"]
    net.connect(gw)
    return ips


async def test_gateway_counts_slow_remotes_apart(env):
    """The slow-remote accounting of the pool and load tests, on local remote
    ends. Responsive ends: the whole pool stalls with no slow peer at all, so
    a stall in the gateway's own forwarding can't hide in the allowance. Slow
    ends: peers left waiting on the TLS handshake or the first byte are counted
    apart while the pool's numbers stay exact; over the budget fails. A tunnel
    closed before its first byte isn't a stalled reader. After every run the
    pool's and each app's slots come back and refill. A remote CONNECT the
    gateway can't connect is its 502 "cannot connect"."""
    cfg, driver, client, T = env["cfg"], env["driver"], env["client"], env["T"]
    if not cfg.gateway_image:
        pytest.skip("needs BDH_TEST_GATEWAY_IMAGE")
    from bdh_supervisor import gateway as G

    apps = [(f"zzslow{i}", SLOT + 40 + i) for i in range(3)]
    try:
        await _outbound(env)
        nets = [(app_id, *await asyncio.to_thread(_load_network, env, app_id, slot)) for app_id, slot in apps]
        assert await asyncio.to_thread(driver.push_slots)
        gw = client.containers.get(T.GATEWAY_NAME)
        started_at = gw.attrs["State"]["StartedAt"]
        ips = await asyncio.to_thread(_slow_remote, env, gw)
        slow, data = ips["slow"], ips["data"]
        status, stats = await asyncio.to_thread(driver._control, "GET", "/stats")
        baseline = stats["active"]
        pair = [(net, ip) for _a, net, ip in nets[:2]]

        async def run(name, targets):
            filled0 = await asyncio.to_thread(_pool_full, driver)
            sample, done = {"mem": [], "active": 0, "rejected": 0}, threading.Event()
            watcher = threading.Thread(target=_sample_gateway, args=(driver, gw, sample, done), daemon=True)
            watcher.start()
            try:
                st, held = await asyncio.to_thread(_run_barrier, env, [
                    (net, STALLED.format(gw=ip, seconds=SLOW_SECONDS, size=1_000_000, targets=targets))
                    for net, ip in pair])
            finally:
                done.set()
                watcher.join(5)
            filled = await asyncio.to_thread(_pool_full, driver) - filled0
            print(f"\n{name}: seen {dict(st)}; held {held}; pool filled {filled}x; "
                  f"active max sampled {sample['active']}")
            return st, held, filled

        async def released():
            await asyncio.to_thread(_wait_released, driver, baseline)
            await asyncio.to_thread(_check_refill, env, driver, baseline, pair)

        # Responsive ends, the whole pool (2 x 128): no slow peer is allowed.
        st, held, filled = await run("responsive", [(data, 443, "slow.test", False, G.APP_MAX_PROXY)])
        check_stalled(st, held, filled, 0)
        assert st["stalled"] == G.MAX_PROXY and held == G.MAX_PROXY, st
        assert filled == 1, filled  # every slot held from the barrier to release: one fill
        with pytest.raises(AssertionError):
            check_stalled(st, held, 0, 0)  # a phase whose pool never filled fails
        await released()

        # Slow ends. Per app: 120 stall on data, 5 wait on the handshake, 3 on
        # the first byte. Two apps: 240 + 10 + 6 = 256.
        st, held, filled = await run("slow", [(data, 443, "slow.test", False, G.APP_MAX_PROXY - 8),
                                              (slow, 443, "slow.test", False, 5),
                                              (slow, 80, "slow.test", False, 3)])
        check_stalled(st, held, filled, 16)
        assert (st["stalled"], st["slow_remote_handshake"], st["slow_remote_first_byte"]) == (240, 10, 6), st
        assert held == 240 + 6, held  # a cancelled handshake gave its slot back; a first-byte wait didn't
        with pytest.raises(AssertionError):
            check_stalled(st, held, filled, 15)  # one over the budget fails
        await released()

        # A tunnel the remote closes before its first byte (one per app) fails the check.
        st, held, filled = await run("eof", [(data, 443, "slow.test", False, G.APP_MAX_PROXY - 1),
                                             (data, 80, "slow.test", False, 1)])
        assert st["eof_first_byte"] == 2 and st["stalled"] == G.MAX_PROXY - 2, st
        with pytest.raises(AssertionError):
            check_stalled(st, held, filled, 16)
        await released()

        app_id, net, ip = nets[2]
        _code, out = await asyncio.to_thread(_run_on, env, net, _load_script(
            ip, 40, [(data, 443, 6), (SLOW_BLACKHOLE, 443, 4)]))
        result = json.loads(out.splitlines()[-1])
        print(f"slow remotes, load: {result}")
        check_load(result, 40, 10, 4)
        assert result["outcomes"]["remote connect_failed"] == 4, result
        with pytest.raises(AssertionError):
            check_load(result, 40, 10, 3)
        gw.reload()
        assert gw.attrs["State"]["StartedAt"] == started_at and gw.attrs["RestartCount"] == 0, gw.attrs["State"]
    finally:
        driver.stop(APP)
        _slow_remote_cleanup(client)
        for app_id, _slot in apps:
            driver._remove_network(app_id)


# Peers for test_gateway_frees_the_slots_of_a_gone_app. "live" stalls readers
# (a zero window, like STALLED) until SIGUSR1, then reads every body to the
# end. "gone" holds stalled readers, idle tunnels and idle relay connections
# until the test takes its network away. "blip" (for
# test_gateway_keeps_a_live_app_through_a_short_outage) holds stalled readers
# and readers that trickle (data in flight) until SIGUSR1, then reads every
# body to the end.
GONE_PEERS = POOL_COMMON + """
import signal, sys
MODE, DATA, SLOW, N = sys.argv[1], {data!r}, {slow!r}, {n}
LOCAL_TLS = ssl.create_default_context()
LOCAL_TLS.check_hostname = False
LOCAL_TLS.verify_mode = ssl.CERT_NONE
async def stalled(until):
    r, w, code = await connect(DATA, until, rcvbuf=16384)
    assert code == "200", code
    await w.start_tls(LOCAL_TLS, server_hostname="slow.test")
    w.write(b"GET /__down HTTP/1.1\\r\\nHost: slow.test\\r\\n\\r\\n")
    await w.drain()
    head = await r.readuntil(b"\\r\\n\\r\\n")
    first = await r.read(1)
    assert head.startswith(b"HTTP/1.1 200") and first, (head, first)
    return r, w, 1
async def idle(until):
    r, w, code = await connect(SLOW, until)
    assert code == "200", code
    return r, w, 0
async def relay(until):
    r, w = await asyncio.open_connection(GW, 8099)
    return r, w, 0
async def trickle(r, got, go):
    while not go.is_set() and got < 900_000:
        d = await r.read(4096)
        if not d:
            break
        got += len(d)
        await asyncio.sleep(0.05)
    return got
async def drain(r, got):
    while d := await r.read(65536):
        got += len(d)
        if got >= 1_000_000:
            break
    return got
async def main():
    until = time.monotonic() + 60
    go = asyncio.Event()
    asyncio.get_running_loop().add_signal_handler(signal.SIGUSR1, go.set)
    if MODE == "live":
        held = await asyncio.gather(*(stalled(until) for _ in range(N)))
        print("held " + json.dumps({{"stalled": len(held)}}), flush=True)
        await go.wait()
        got = await asyncio.wait_for(asyncio.gather(*(drain(r, n) for r, w, n in held)), 120)
        print("read " + json.dumps(got), flush=True)
    elif MODE == "blip":
        held = await asyncio.gather(*(stalled(until) for _ in range(2 * N)))
        print("held " + json.dumps({{"stalled": N, "trickling": N}}), flush=True)
        slow = await asyncio.gather(*(trickle(r, n, go) for r, w, n in held[N:]), go.wait())
        got = await asyncio.wait_for(asyncio.gather(*(drain(r, n) for r, w, n in held[:N]),
                                                    *(drain(r, n) for (r, w, _), n in zip(held[N:], slow))), 120)
        print("read " + json.dumps(got), flush=True)
    else:
        held = await asyncio.gather(*(stalled(until) for _ in range(N)), *(idle(until) for _ in range(N)),
                                    *(relay(until) for _ in range(N)))
        print("held " + json.dumps({{"tunnels": 2 * N, "relays": N}}), flush=True)
        await asyncio.Event().wait()
asyncio.run(main())
"""
GONE_N = 8
# The live readers stay stalled at least this long: past every bound below and
# past the 20 s TCP_USER_TIMEOUT that would have cut them.
LIVE_HOLD = 60


def _gone_within():
    """The longest the gateway may take to find a gone app's sockets: an idle
    one's keepalive (idle), then LIVENESS_SILENCE of unanswered probes, two
    looks, and a margin for a busy host."""
    from bdh_supervisor import gateway as G
    idle, _interval, _count = G.KEEPALIVE
    return idle + G.LIVENESS_SILENCE + 2 * G.LIVENESS_EVERY + 15


def _gw_stats(driver):
    status, stats = driver._control("GET", "/stats")
    assert status == 200, (status, stats)
    return stats


async def test_gateway_frees_the_slots_of_a_gone_app(env):
    """An app that goes without a word (its network taken away, then killed:
    no FIN, RST or ACK reaches the gateway again) leaves stalled readers, idle
    tunnels and idle relay connections behind. The gateway finds each one
    (TCP_INFO: a probe or keepalive nobody answers) and gives the slot back
    within _gone_within(). The control: live readers on another app stall
    for LIVE_HOLD seconds (zero window, every probe answered), keep their
    tunnels through all of it and then read every byte."""
    cfg, driver, client, T = env["cfg"], env["driver"], env["client"], env["T"]
    if not cfg.gateway_image:
        pytest.skip("needs BDH_TEST_GATEWAY_IMAGE")
    apps = [("zzgone0", SLOT + 50), ("zzlive0", SLOT + 51)]
    cs = []
    try:
        await _outbound(env)
        nets = [await asyncio.to_thread(_load_network, env, app_id, slot) for app_id, slot in apps]
        assert await asyncio.to_thread(driver.push_slots)
        gw = client.containers.get(T.GATEWAY_NAME)
        started_at = gw.attrs["State"]["StartedAt"]
        ips = await asyncio.to_thread(_slow_remote, env, gw)
        base = await asyncio.to_thread(_gw_stats, driver)
        (gone_net, gone_ip), (live_net, live_ip) = nets
        script = {ip: GONE_PEERS.format(gw=ip, data=ips["data"], slow=ips["slow"], n=GONE_N)
                  for ip in (gone_ip, live_ip)}
        for mode, net, ip in (("gone", gone_net, gone_ip), ("live", live_net, live_ip)):
            c = client.containers.create(env["images"]["hello"][0], ["python", "-c", script[ip], mode],
                                         entrypoint=[], user="10001:10001", network=net.name, read_only=True,
                                         mem_limit="96m")
            cs.append(c)
            c.start()
        gone_box, live_box = cs
        await asyncio.to_thread(_barrier_lines, cs, "held ", 90)
        live_since = time.monotonic()
        held = await asyncio.to_thread(_gw_stats, driver)
        assert held["active"] == base["active"] + 3 * GONE_N, (base, held)
        assert held["relay_active"] == base["relay_active"] + GONE_N, (base, held)

        # The app goes: off its network first, so nothing it sends on the way
        # out (FIN, RST) reaches the gateway.
        gone_net.reload()
        await asyncio.to_thread(gone_net.disconnect, gone_box, force=True)
        await asyncio.to_thread(gone_box.kill)
        t0 = time.monotonic()
        bound, stats, timeline = _gone_within(), held, []
        while time.monotonic() - t0 < bound:
            stats = await asyncio.to_thread(_gw_stats, driver)
            timeline.append((round(time.monotonic() - t0, 1), stats["active"] - base["active"],
                             stats["relay_active"] - base["relay_active"]))
            if (stats["active"], stats["relay_active"]) == (base["active"] + GONE_N, base["relay_active"]):
                break
            await asyncio.sleep(0.5)
        took = time.monotonic() - t0
        changes = [row for i, row in enumerate(timeline) if i == 0 or row[1:] != timeline[i - 1][1:]]
        print(f"\ngone app: freed in {took:.1f} s (bound {bound:.0f} s); (s, tunnels, relays) {changes}; "
              f"gone {stats['gone'] - base['gone']}, relay_gone {stats['relay_gone'] - base['relay_gone']}")
        assert stats["active"] == base["active"] + GONE_N, ("tunnel slots not freed", took, changes)
        assert stats["relay_active"] == base["relay_active"], ("relay slots not freed", took, changes)
        assert stats["gone"] - base["gone"] == 2 * GONE_N, (base, stats)  # the live app's are still held
        assert stats["relay_gone"] - base["relay_gone"] == GONE_N, (base, stats)

        # The live readers, still stalled past LIVE_HOLD, then read to the end.
        await asyncio.sleep(max(0.0, LIVE_HOLD - (time.monotonic() - live_since)))
        live_box.reload()
        assert live_box.status == "running", live_box.logs()[-2000:]
        stats = await asyncio.to_thread(_gw_stats, driver)
        assert stats["active"] == base["active"] + GONE_N and stats["gone"] - base["gone"] == 2 * GONE_N, stats
        await asyncio.to_thread(live_box.kill, signal="SIGUSR1")
        got = json.loads((await asyncio.to_thread(_barrier_lines, [live_box], "read ", 150))[0])
        print(f"live readers after {time.monotonic() - live_since:.0f} s stalled: {got}")
        assert got == [1_000_000] * GONE_N, got
        await asyncio.to_thread(_wait_released, driver, base["active"])
        gw.reload()
        assert gw.attrs["State"]["StartedAt"] == started_at and gw.attrs["RestartCount"] == 0, gw.attrs["State"]
    finally:
        for c in cs:
            try:
                c.remove(force=True)
            except Exception:  # noqa: S110 - already gone
                pass
        driver.stop(APP)
        _slow_remote_cleanup(client)
        for app_id, _slot in apps:
            driver._remove_network(app_id)



# The outage: every packet from the app dropped (its ACKs and window updates
# too, so the gateway's retransmissions and probes go unanswered) for this
# long, then the link comes back. Past the old two-look cut (~2-4 s); inside
# what LIVENESS_SILENCE always survives (~8.5 s, see gateway.py).
OUTAGE = 6


async def test_gateway_keeps_a_live_app_through_a_short_outage(env):
    """A live app whose link drops everything for OUTAGE seconds and then
    recovers (TCP would carry on) keeps every connection: stalled readers
    (zero-window probes unanswered) and readers with data in flight
    (retransmissions unanswered). The gateway cuts nothing for
    LIVENESS_SILENCE + two looks after the link is back, and every body is
    then read to the end."""
    cfg, driver, client, T = env["cfg"], env["driver"], env["client"], env["T"]
    if not cfg.gateway_image:
        pytest.skip("needs BDH_TEST_GATEWAY_IMAGE")
    from bdh_supervisor import gateway as G
    app_id, slot = "zzblip0", SLOT + 52
    box = None
    try:
        await _outbound(env)
        net, ip = await asyncio.to_thread(_load_network, env, app_id, slot)
        assert await asyncio.to_thread(driver.push_slots)
        gw = client.containers.get(T.GATEWAY_NAME)
        started_at = gw.attrs["State"]["StartedAt"]
        ips = await asyncio.to_thread(_slow_remote, env, gw)
        base = await asyncio.to_thread(_gw_stats, driver)
        script = GONE_PEERS.format(gw=ip, data=ips["data"], slow=ips["slow"], n=GONE_N)
        box = client.containers.create(env["images"]["hello"][0], ["python", "-c", script, "blip"], entrypoint=[],
                                       user="10001:10001", network=net.name, read_only=True, mem_limit="96m")
        box.start()
        await asyncio.to_thread(_barrier_lines, [box], "held ", 90)
        held = await asyncio.to_thread(_gw_stats, driver)
        assert held["active"] == base["active"] + 2 * GONE_N, (base, held)

        await asyncio.to_thread(_in_server, env, box, "tc qdisc add dev eth0 root netem loss 100%")
        await asyncio.sleep(OUTAGE)
        await asyncio.to_thread(_in_server, env, box, "tc qdisc del dev eth0 root")
        back = time.monotonic()
        timeline = []
        while time.monotonic() - back < G.LIVENESS_SILENCE + 2 * G.LIVENESS_EVERY + 5:
            stats = await asyncio.to_thread(_gw_stats, driver)
            timeline.append((round(time.monotonic() - back, 1), stats["active"] - base["active"],
                             stats["gone"] - base["gone"]))
            await asyncio.sleep(1)
        changes = [row for i, row in enumerate(timeline) if i == 0 or row[1:] != timeline[i - 1][1:]]
        print(f"\noutage of {OUTAGE} s: (s after, tunnels, gone) {changes}")
        assert stats["gone"] == base["gone"] and stats["active"] == base["active"] + 2 * GONE_N, (
            f"a live app's connections were cut by a {OUTAGE} s outage it recovered from", changes)

        await asyncio.to_thread(box.kill, signal="SIGUSR1")
        got = json.loads((await asyncio.to_thread(_barrier_lines, [box], "read ", 150))[0])
        print(f"read after the outage: {got}")
        assert got == [1_000_000] * (2 * GONE_N), got
        await asyncio.to_thread(_wait_released, driver, base["active"])
        gw.reload()
        assert gw.attrs["State"]["StartedAt"] == started_at and gw.attrs["RestartCount"] == 0, gw.attrs["State"]
    finally:
        if box is not None:
            try:
                box.remove(force=True)
            except Exception:  # noqa: S110 - already gone
                pass
        driver.stop(APP)
        _slow_remote_cleanup(client)
        driver._remove_network(app_id)

# One tunnel's download window, on a link made on purpose. The gateway clamps
# a tunnel's download window to WINDOW_SMALL until it wins a grant, then
# widens it to WINDOW_BIG, so one tunnel moves ~ WINDOW_BIG / round trip (Sun
# Peaks sees 30-80 ms). This used to be measured against speed.cloudflare.com
# with an absolute 2 MB/s floor: the internet's own round trip and loss came on
# top of the delay added here (63 ms measured instead of 50, leaving the
# granted window ~3.1 MB/s against the floor), so the test failed whenever the
# path was having a bad minute. Now the far end is a local server on a test
# bridge in a public range (as for the slow remotes), the delay is netem on
# that server's interface, and what is judged is the window itself: the server
# reads the window the gateway advertises (TCP_INFO), and the throughput floor
# is derived from WINDOW_BIG and the delay, in check_window alone. The delay
# is applied, and the round trip pinged, from a helper image scripts/build.sh
# builds (tc, ping), so nothing is installed while the test runs.
BULK_NET = "zzbulkremote"
BULK_SUBNET = "11.213.78.0/24"
BULK_BYTES = 20_000_000
WINDOW_DELAY_MS = 50
WINDOW_FLOOR_SHARE = 0.5  # of WINDOW_BIG / delay: slow start, TLS and the 0.5 CPU gateway
WINDOW_WIDENED_SHARE = 0.75  # of WINDOW_BIG, the most the gateway advertised (~0.95 measured)
UNSCALED_WINDOW = 65535  # the most a window without window scaling can be
RTT_SLACK_MS = 5  # measured round trip = the delay added, give or take this (a local bridge adds ~0.05 ms)
NETEM_IMAGE = os.environ.get("BDH_TEST_NETEM_IMAGE", "bdh-test-netem:test")
BULK_SERVER = """
import asyncio, json, socket, ssl, struct, subprocess
subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "/tmp/k", "-out", "/tmp/c",
                "-days", "1", "-subj", "/CN=bulk.test"], check=True, capture_output=True)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain("/tmp/c", "/tmp/k")
def window(sock):
    # struct tcp_info: tcpi_snd_wscale is the low nibble of byte 6 (the
    # peer's window scale), tcpi_snd_wnd (the peer's advertised window,
    # scaled) is the u32 at 228 (Linux 5.4+).
    info = sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 256)
    if len(info) < 232:
        raise RuntimeError("tcp_info has no tcpi_snd_wnd: %d bytes" % len(info))
    return struct.unpack_from("I", info, 228)[0], info[6] & 15
async def bulk(r, w):
    sock = w.get_extra_info("socket")
    report = {"peer": w.get_extra_info("peername")[0], "sent": 0, "max_window": 0, "wscale": None}
    try:
        head = await r.readuntil(b"\\r\\n\\r\\n")
        n = int(head.split(b" ")[1].split(b"=")[1])
        w.write(b"HTTP/1.1 200 OK\\r\\nContent-Length: %d\\r\\nConnection: close\\r\\n\\r\\n" % n)
        chunk = b"x" * 65536
        while report["sent"] < n:
            part = chunk[:n - report["sent"]]
            w.write(part)
            await w.drain()
            report["sent"] += len(part)
            wnd, report["wscale"] = window(sock)
            report["max_window"] = max(report["max_window"], wnd)
        w.close()
        await w.wait_closed()
    except Exception as exc:
        report["error"] = repr(exc)
    print("bulk " + json.dumps(report), flush=True)
async def main():
    await asyncio.start_server(bulk, "0.0.0.0", 443, ssl=ctx)
    print("ready", flush=True)
    await asyncio.Event().wait()
asyncio.run(main())
"""
# The proxy's reply head, read a byte at a time (what follows it is the
# server's TLS), bounded in time and size; the gateway closing first fails at once.
CONNECT_HEAD = """
def read_head(sock, limit=8192, timeout=15):
    sock.settimeout(timeout)
    head = b""
    try:
        while not head.endswith(b"\\r\\n\\r\\n"):
            if len(head) >= limit:
                raise SystemExit("the CONNECT reply head is over %d bytes: %r" % (limit, head[:200]))
            d = sock.recv(1)
            if not d:
                raise SystemExit("the gateway closed before the CONNECT reply ended: %r" % head)
            head += d
    except TimeoutError:
        raise SystemExit("no CONNECT reply within %s s: %r" % (timeout, head)) from None
    sock.settimeout(60)
    return head
"""
BULK_CLIENT = """
import json, socket, ssl, time
{read_head}
s = socket.create_connection(({gw!r}, 3128), timeout=60)
s.sendall(("CONNECT {remote}:443 HTTP/1.1\\r\\nHost: {remote}:443\\r\\n\\r\\n").encode())
head = read_head(s)
assert head.startswith(b"HTTP/1.1 200"), head
ctx = ssl.create_default_context()
ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
t = ctx.wrap_socket(s, server_hostname="bulk.test")
t.sendall(b"GET /?bytes={size} HTTP/1.1\\r\\nHost: bulk.test\\r\\nConnection: close\\r\\n\\r\\n")
got, first = 0, None
while True:
    d = t.recv(1 << 18)
    if not d:
        break
    if first is None:
        first = time.monotonic()
    got += len(d)
took = time.monotonic() - first
print(json.dumps({{"bytes": got, "seconds": round(took, 3), "Bps": round(got / took)}}))
"""
RTT = re.compile(r"rtt min/avg/max/mdev = [0-9.]+/([0-9.]+)/")


def _bulk_cleanup(client):
    import docker
    try:
        client.containers.get(f"{BULK_NET}-server").remove(force=True)
    except docker.errors.NotFound:
        pass
    for net in client.networks.list(names=[BULK_NET]):
        net.reload()
        for c in net.containers:
            net.disconnect(c, force=True)
        net.remove()


def _bulk_remote(env, gw):
    """(server container, its address, the gateway's address on its bridge)."""
    import docker
    client = env["client"]
    _bulk_cleanup(client)
    net = client.networks.create(BULK_NET, driver="bridge", ipam=docker.types.IPAMConfig(
        pool_configs=[docker.types.IPAMPool(subnet=BULK_SUBNET)]))
    server = client.containers.run("python:3.13", ["python", "-c", BULK_SERVER], detach=True,
                                   name=f"{BULK_NET}-server", network=BULK_NET)
    deadline = time.monotonic() + 60
    while b"ready" not in server.logs() and time.monotonic() < deadline:
        time.sleep(0.5)
    assert b"ready" in server.logs(), server.logs()
    net.connect(gw)
    server.reload()
    gw.reload()
    return (server, server.attrs["NetworkSettings"]["Networks"][BULK_NET]["IPAddress"],
            gw.attrs["NetworkSettings"]["Networks"][BULK_NET]["IPAddress"])


def _in_server(env, server, script):
    """``script`` in the bulk server's network namespace, from NETEM_IMAGE."""
    import docker
    client = env["client"]
    try:
        client.images.get(NETEM_IMAGE)
    except docker.errors.ImageNotFound:
        pytest.fail(f"no {NETEM_IMAGE}: scripts/build.sh builds it (the test installs nothing)")
    out = client.containers.run(NETEM_IMAGE, ["sh", "-c", script], network_mode=f"container:{server.id}",
                                cap_add=["NET_ADMIN", "NET_RAW"], remove=True)
    return out.decode().strip()


def _delay(env, server, op, rule=""):
    """tc netem on the bulk server's interface: every round trip to it gets the delay."""
    return _in_server(env, server, f"tc qdisc {op} dev eth0 root {rule}")


def _ping(env, server, peer):
    """The round trip from the bulk server to ``peer`` (ping's summary line)."""
    return _in_server(env, server, f"ping -c 5 -q {peer} | tail -n 1")


def _rtt_ms(label, run):
    m = RTT.search(run.get("ping") or "")
    assert m, f"{label}: no round trip measured to the gateway (ping said {run.get('ping')!r})"
    return float(m.group(1))


def _bulk_reports(server, n):
    """The server's first ``n`` connection reports (it writes one as each closes)."""
    deadline = time.monotonic() + 30
    while True:
        reports = [json.loads(line[5:]) for line in server.logs().decode().splitlines() if line.startswith("bulk ")]
        if len(reports) >= n or time.monotonic() > deadline:
            return reports
        time.sleep(0.5)


def check_window(runs, gateway_ip, delay_ms=WINDOW_DELAY_MS):
    """The one judge of a tunnel's throughput. ``runs`` has "direct" and
    "delayed", each the client's {"bytes", "seconds", "Bps"}, the round trip
    pinged just before ("ping") and the server's report of that connection.

    The floor is a share of what the granted window allows at ``delay_ms``
    (WINDOW_BIG / round trip: 1.97 MB/s at 50 ms), never a number of its own.
    It replaced an absolute 2 MB/s on purpose: a fixed number is right for one
    host and one path only, while this one moves with the window it judges.
    It still fails a window stuck at 64 KB (no window scale: 1.3 MB/s), one
    never granted (WINDOW_SMALL), and a WINDOW_BIG cut below what the floor
    was set for (the floor is asserted above an unscaled window's ceiling).
    And the measured round trip has to be the delay added, so a link that
    wasn't shaped (or a ping that didn't run) can't pass on a fast host."""
    from bdh_supervisor import gateway as G
    direct_rtt, delayed_rtt = _rtt_ms("direct", runs["direct"]), _rtt_ms("delayed", runs["delayed"])
    assert direct_rtt < RTT_SLACK_MS, f"the direct link isn't direct: {direct_rtt} ms round trip: {runs}"
    assert delay_ms <= delayed_rtt <= delay_ms + RTT_SLACK_MS, (
        f"the delayed link isn't shaped as configured: {delayed_rtt} ms round trip measured, "
        f"{delay_ms} ms added: {runs}")
    rtt = delay_ms / 1000
    ceiling = G.WINDOW_BIG / rtt
    floor = WINDOW_FLOOR_SHARE * ceiling
    assert floor > 1.25 * UNSCALED_WINDOW / rtt, (
        f"the floor ({floor / 1e6:.2f} MB/s) can't tell a granted window from an unscaled one "
        f"({UNSCALED_WINDOW / rtt / 1e6:.2f} MB/s)")
    for label, run in runs.items():
        server = run["server"]
        assert server["peer"] == gateway_ip and "error" not in server, (
            f"{label}: the download didn't come through the gateway's tunnel: {server}")
        assert run["bytes"] >= BULK_BYTES and server["sent"] == BULK_BYTES, (label, run)
    direct, delayed = runs["direct"], runs["delayed"]
    assert direct["Bps"] >= 2 * ceiling, (
        f"this host can't tell the window from the CPU: {direct['Bps'] / 1e6:.2f} MB/s with no delay, "
        f"under twice the granted window's {ceiling / 1e6:.2f} MB/s at {delay_ms} ms: {runs}")
    server = delayed["server"]
    assert server["wscale"], f"the gateway's upstream window isn't scaled (the SYN offered no window scale): {runs}"
    widened = WINDOW_WIDENED_SHARE * G.WINDOW_BIG
    assert server["max_window"] >= widened > UNSCALED_WINDOW, (
        f"the gateway never widened the tunnel's window to WINDOW_BIG ({G.WINDOW_BIG} B, no grant?): at most "
        f"{server['max_window']} B advertised, under {widened:.0f}: {runs}")
    assert delayed["Bps"] >= floor, (
        f"one tunnel at {delay_ms} ms moved {delayed['Bps'] / 1e6:.2f} MB/s, under {floor / 1e6:.2f} MB/s "
        f"({WINDOW_FLOOR_SHARE:g} of WINDOW_BIG / round trip): {runs}")


async def test_one_tunnel_downloads_fast_enough_over_a_slow_link(env):
    """§4.7, the other side of the bounded tunnel buffers: a tunnel moving bulk
    data wins a grant, the gateway widens its window past what an unscaled
    window can be, and it moves at least half of WINDOW_BIG / round trip with
    50 ms added to every round trip (Sun Peaks sees 30-80 ms). The far end is
    local (see BULK_NET), so the internet's own speed doesn't enter."""
    cfg, client, T = env["cfg"], env["client"], env["T"]
    if not cfg.gateway_image:
        pytest.skip("needs BDH_TEST_GATEWAY_IMAGE")
    app_id, slot = "zzthru", SLOT + 30
    try:
        await _outbound(env)
        net, ip = await asyncio.to_thread(_load_network, env, app_id, slot)
        assert await asyncio.to_thread(env["driver"].push_slots)
        gw = client.containers.get(T.GATEWAY_NAME)
        server, remote, gw_ip = await asyncio.to_thread(_bulk_remote, env, gw)
        script = BULK_CLIENT.format(read_head=CONNECT_HEAD, gw=ip, remote=remote, size=BULK_BYTES)
        runs = {}
        for label, rule in (("direct", None), ("delayed", f"netem delay {WINDOW_DELAY_MS}ms")):
            shaped = False
            try:
                if rule:
                    await asyncio.to_thread(_delay, env, server, "add", rule)
                    shaped = True
                rtt = await asyncio.to_thread(_ping, env, server, gw_ip)
                code, out = await asyncio.to_thread(_run_on, env, net, script)
            finally:
                if shaped:
                    await asyncio.to_thread(_delay, env, server, "del")
            assert code == 0, out
            reports = await asyncio.to_thread(_bulk_reports, server, len(runs) + 1)
            assert len(reports) == len(runs) + 1, reports
            runs[label] = {**json.loads(out.splitlines()[-1]), "ping": rtt, "server": reports[-1]}
        print(f"\nthroughput: {runs}")
        check_window(runs, gw_ip)
    finally:
        env["driver"].stop(APP)
        env["driver"]._remove_network(app_id)
        _bulk_cleanup(client)


PROBE_CONNECT = """
import socket
s = socket.create_connection(({gw!r}, 3128), timeout=5)
s.sendall(("CONNECT %s:443 HTTP/1.1\\r\\nHost: %s:443\\r\\n\\r\\n" % ({name!r}, {name!r})).encode())
s.settimeout(10)
print(s.recv(200).decode("latin-1"))
"""


async def test_a_none_app_cannot_make_the_gateway_resolve(env):
    """A ``network: none`` app asking the gateway for a name is refused before
    any lookup: the sniffer sees no query for it on any interface, while the
    gateway's own lookup of a sibling name (the control) is seen."""
    from bdh_supervisor import dnsprobe

    cfg, driver, T = env["cfg"], env["driver"], env["T"]
    if not cfg.gateway_image:
        pytest.skip("needs BDH_TEST_GATEWAY_IMAGE")
    nonce = os.urandom(6).hex()
    name = dnsprobe.probe_name("nx", nonce)
    app = await _outbound(env, "none")
    sniffer = None
    try:
        assert await asyncio.to_thread(driver.push_slots)
        sniffer = driver._create(T.dnsprobe_sniffer(cfg.supervisor_image, nonce, ["nx", "ok"], 60), start=True)
        assert driver._wait_log(sniffer, '"ready"', 10), "the sniffer did not start"
        start = len(_Recorder.posts)
        _, out = _exec_py(app, PROBE_CONNECT.format(gw=T.gateway_ip(cfg, SLOT, "none"), name=name))
        assert out.startswith("HTTP/1.1 403"), out
        assert name not in out, out
        control = driver._exec_json(T.GATEWAY_NAME, ["python", "-m", "bdh_supervisor.dnsprobe", "ask",
                                                     "--nonce", nonce, "--tag", "ok", "--no-embedded"])
        time.sleep(1)
        driver.api.kill(sniffer, signal="SIGTERM")
        code = driver.api.wait(sniffer, timeout=10).get("StatusCode")
        lines = driver._json_lines(driver.api.logs(sniffer, stdout=True).decode("utf-8", "replace"))
        hits = next((line["hits"] for line in lines if "hits" in line), None)
        print(f"\nnone-app probe: sniffer exit {code} hits {hits}; gateway control {control}")
        assert code == 0 and hits is not None, (code, lines)
        assert hits.get("ok"), f"the control lookup was not seen, so the sniffer proves nothing: {hits}"
        assert not hits.get("nx") and not hits.get("other"), f"a none app made the gateway resolve: {hits}"
        deadline = time.monotonic() + 150
        while time.monotonic() < deadline and not _delivered(name, start):
            await asyncio.sleep(2)
        rows = _delivered(name, start)
        assert rows and all((r["app"], r["outcome"], r["addrs"]) == (APP, "refused_none", []) for r in rows), rows
    finally:
        if sniffer:
            driver._remove_container(sniffer)
        driver.stop(APP)


async def test_dns_check_on_this_host(env):
    """App networks resolve no external name and forward nothing (the check the
    supervisor runs daily)."""
    result = await asyncio.to_thread(env["driver"].dns_check)
    print("dns check:", json.dumps(result))
    assert result["state"] == "ok", result


async def test_dns_check_detects_forwarding(env):
    """The same check goes red when a subject can forward to another resolver."""
    result = await asyncio.to_thread(env["driver"].dns_check, True)
    print("dns check (leaky):", json.dumps(result))
    assert result["state"] == "leak", result


# -- hub M2: a build and its token are paired before the container starts ---------------------------

TOKEN_B = "6f" * 32
TOKEN_C = "7a" * 32


def _fp(token):
    from bdh_supervisor.driver import token_fingerprint

    return token_fingerprint(token)


def _identity(env):
    """(container id, StartedAt, image id, token fingerprint) of the app container Docker runs now."""
    from bdh_supervisor import templates as T
    from bdh_supervisor.docker_driver import _container_token_fp

    try:
        attrs = env["client"].api.inspect_container(T.container_name(APP))
    except Exception:  # noqa: BLE001 - no container
        return None
    # One inspect for all four: a second lookup can land after the container was replaced and
    # pair one container's id with another's (or no container's) image and token.
    return attrs["Id"], attrs["State"].get("StartedAt"), attrs.get("Image") or "", _container_token_fp(attrs)


def _image_id(env, image):
    return env["client"].images.get(image).id


async def _paired_install(env, build=0, token=TOKEN, generation=1):
    manager, catalog, images = env["manager"], env["catalog"], env["images"]
    if APP in manager.apps:
        await manager.stop(APP)
        await manager.delete(APP, purge_data=True)
    catalog.build = build
    await manager.put(APP, {**_put_request(images["version"]), "token": token, "generation": generation,
                            "hub_builds": True, "expect_image": images["hello"][build]})
    rec = await _settled(manager, APP)
    assert rec["status"] == "installed", rec["error"]
    assert (await manager.start(APP, wait=True))["healthy"]
    return rec


async def test_paired_a_catalog_change_after_the_mint_starts_nothing(env):
    """The hub minted TOKEN_B for build 1; the catalog moved to build 2 before the supervisor resolved
    it: refused with image_mismatch, and the running container (id, start time, image, token) is the
    same one. A fresh install of a build the catalog no longer names creates nothing at all."""
    from bdh_supervisor.manager import RequestError

    manager, catalog, images = env["manager"], env["catalog"], env["images"]
    builds = images["hello"]
    rec = await _paired_install(env, 0)
    before, record = _identity(env), json.loads(json.dumps(rec))
    assert before[2:] == (_image_id(env, builds[0]), _fp(TOKEN))
    catalog.build = 2
    for req in ({**_put_request(images["version"]), "mode": "rebuild", "token": TOKEN_B, "generation": 2,
                 "expect_image": builds[1]},):
        with pytest.raises(RequestError) as err:
            await manager.put(APP, req)
        assert (err.value.status, err.value.kind) == (409, "image_mismatch")
    await asyncio.sleep(2)
    assert _identity(env) == before, "a refused build change touched the container"
    assert manager.get(APP) == record and not manager.tasks

    await manager.stop(APP)
    await manager.delete(APP, purge_data=True)
    assert _identity(env) is None
    with pytest.raises(RequestError) as err:
        await manager.put(APP, {**_put_request(images["version"]), "token": TOKEN_B, "generation": 2,
                                "hub_builds": True, "expect_image": builds[1]})
    assert err.value.kind == "image_mismatch"
    await asyncio.sleep(2)
    assert APP not in manager.apps and _identity(env) is None, "a refused install created a container"


async def test_paired_no_autonomous_swap_and_the_hub_driven_update_pairs_before_start(env):
    manager, catalog, images = env["manager"], env["catalog"], env["images"]
    builds = images["hello"]
    await _paired_install(env, 0)
    before = _identity(env)
    manager.clock = lambda: 1796465400.0  # 03:10 Vancouver: inside the nightly window
    try:
        catalog.build = 1
        assert await manager.poll_catalog() == {"rebuild_available": [APP]}
        await asyncio.sleep(2)
        assert not manager.tasks and _identity(env) == before, "the nightly pass swapped a hub-driven build"
        assert manager.get(APP)["rebuild_available"] is True
        # The hub's update: minted for build 1 first, then the build named with its token.
        await manager.put(APP, {**_put_request(images["version"]), "mode": "rebuild", "token": TOKEN_B,
                                "generation": 2, "expect_image": builds[1]})
        rec = await _settled(manager, APP)
        assert (await manager.start(APP, wait=True))["healthy"]
        after = _identity(env)
        assert after[2:] == (_image_id(env, builds[1]), _fp(TOKEN_B)), after
        assert (rec["image"], rec["generation"]) == (builds[1], 2)
    finally:
        manager.clock = time.time


async def test_paired_requests_in_flight_across_an_update_and_a_rollback(env):
    """Requests keep going to the app (hub → app dispatch, the token sampled from the container) while
    the hub updates it to build 1 and rolls it back to build 0. Every answer and every sample pairs a
    build with the token minted for it; none pairs build 1 with build 0's token or the reverse."""
    from bdh_sdk.identity import signed_headers

    from bdh_supervisor.driver import DriverError
    from bdh_supervisor.manager import ConflictError, RequestError

    manager, catalog, images = env["manager"], env["catalog"], env["images"]
    builds = images["hello"]
    await _paired_install(env, 0, TOKEN, 1)
    paired = {(builds[0], _fp(TOKEN)), (builds[1], _fp(TOKEN_C))}
    tokens = {builds[0]: TOKEN, builds[1]: TOKEN_C}
    answers, samples, stop = [], [], asyncio.Event()

    async def caller():
        while not stop.is_set():
            for image in builds[:2]:
                path = f"/{APP}/api/visits"
                headers = signed_headers(tokens[image], "GET", path, identity={"u": "alice", "n": "Alice"})
                try:
                    out = await manager.dispatch(APP, image, "GET", path, headers, b"", 5)
                except (DriverError, RequestError, ConflictError):
                    continue
                answers.append((out["image"], out["token_fp"], out["status"]))
            await asyncio.sleep(0.05)

    def sampler():
        while not stop.is_set():
            ident = _identity(env)
            if ident:
                samples.append(ident[2:])
            time.sleep(0.05)

    task = asyncio.create_task(caller())
    thread = threading.Thread(target=sampler, daemon=True)
    thread.start()
    try:
        catalog.build = 1
        await manager.put(APP, {**_put_request(images["version"]), "mode": "rebuild", "token": TOKEN_C,
                                "generation": 3, "expect_image": builds[1]})
        await _settled(manager, APP)
        assert (await manager.start(APP, wait=True))["healthy"]
        await asyncio.sleep(1)
        await manager.rollback(APP, builds[0], 1, TOKEN)
        assert (await manager.start(APP, wait=True))["healthy"]
        await asyncio.sleep(1)
    finally:
        stop.set()
        await task
        thread.join(5)
    ids = {_image_id(env, builds[0]): builds[0], _image_id(env, builds[1]): builds[1]}
    seen = {(ids.get(i, i), fp) for i, fp in samples}
    assert seen <= paired, f"a container ran a build with another build's token: {seen - paired}"
    assert {(builds[0], _fp(TOKEN)), (builds[1], _fp(TOKEN_C))} <= seen, seen  # both builds were seen
    wrong = {(img, fp) for img, fp, _ in answers} - paired
    assert not wrong, f"an answer was attributed to the wrong build: {wrong}"
    assert {img for img, _, status in answers if status == 200} == set(builds[:2]), answers
    assert manager.get(APP)["generation"] == 1 and manager.get(APP)["image"] == builds[0]
    await manager.stop(APP)


async def test_paired_no_unpinned_write_reaches_a_connector(env):
    """Fail closed (hub M2): an image or token write for a connector that doesn't name its build and
    generation is refused (400 expect_image_required) before Docker is touched: a fresh install creates
    nothing, and the running connector (id, start time, image, token) stays exactly as it was."""
    from bdh_supervisor.manager import RequestError

    manager, images = env["manager"], env["images"]
    builds = images["hello"]
    if APP in manager.apps:
        await manager.stop(APP)
        await manager.delete(APP, purge_data=True)
    with pytest.raises(RequestError) as err:
        await manager.put(APP, {**_put_request(images["version"]), "generation": 1, "hub_builds": True})
    assert (err.value.status, err.value.kind) == (400, "expect_image_required")
    await asyncio.sleep(1)
    assert APP not in manager.apps and _identity(env) is None, "an unpinned install created a container"

    rec = await _paired_install(env, 0, TOKEN, 1)
    before, record = _identity(env), json.loads(json.dumps(rec))
    for req in ({**_put_request(images["version"]), "mode": "settings", "token": TOKEN_B, "generation": 2},
                {**_put_request(images["version"]), "mode": "settings", "token": TOKEN_B,
                 "expect_image": builds[0]},
                {**_put_request(images["version"]), "mode": "rebuild", "token": TOKEN_B, "generation": 2}):
        with pytest.raises(RequestError) as err:
            await manager.put(APP, req)
        assert (err.value.status, err.value.kind) == (400, "expect_image_required"), req
    await asyncio.sleep(2)
    assert _identity(env) == before and manager.get(APP) == record, "an unpinned write changed the connector"
    await manager.stop(APP)


async def test_paired_a_token_for_a_build_that_never_went_live_is_refused(env):
    """An interrupted update: the hub minted TOKEN_B for build 1, which never went live; build 0 runs.
    Its SETTINGS write names build 1: refused (image_mismatch), nothing restarts. The hub re-pairs with
    what runs (build 0) and sends a token minted for it: applied, and the container runs it."""
    from bdh_supervisor.manager import RequestError

    manager, images = env["manager"], env["images"]
    builds = images["hello"]
    await _paired_install(env, 0, TOKEN, 1)
    before = _identity(env)
    with pytest.raises(RequestError) as err:
        await manager.put(APP, {**_put_request(images["version"]), "mode": "settings", "token": TOKEN_B,
                                "generation": 2, "expect_image": builds[1]})
    assert (err.value.status, err.value.kind) == (409, "image_mismatch")
    await asyncio.sleep(2)
    assert _identity(env) == before, "a token for another build reached the container"
    # Re-paired: a generation minted for build 0. Sent twice (a lost reply): the same outcome.
    for _ in range(2):
        await manager.put(APP, {**_put_request(images["version"]), "mode": "settings", "token": TOKEN_C,
                                "generation": 3, "expect_image": builds[0]})
    await _settled(manager, APP)
    assert (await manager.start(APP, wait=True))["healthy"]
    after = _identity(env)
    assert after[2:] == (_image_id(env, builds[0]), _fp(TOKEN_C)), after
    assert (manager.get(APP)["generation"], manager.get(APP)["image"]) == (3, builds[0])
    await manager.stop(APP)


async def test_paired_a_settled_read_waits_for_a_real_rollback(env):
    """A rollback whose reply the hub lost: a settled read answers only once the restore finished, and
    then names the restored build (what the hub needs before it undoes anything)."""
    manager, catalog, images = env["manager"], env["catalog"], env["images"]
    builds = images["hello"]
    await _paired_install(env, 0, TOKEN, 1)
    catalog.build = 1
    await manager.put(APP, {**_put_request(images["version"]), "mode": "rebuild", "token": TOKEN_C,
                            "generation": 3, "expect_image": builds[1]})
    await _settled(manager, APP)
    assert (await manager.start(APP, wait=True))["healthy"]
    rolling = asyncio.create_task(manager.rollback(APP, builds[0], 1, TOKEN))
    await asyncio.sleep(0)
    assert manager.lock(APP).locked()  # the restore is running
    view = await manager.status(APP, settled=True)  # answers once it is done, never mid-restore
    await rolling
    assert (view["settled"], view["image"], view["generation"]) == (True, builds[0], 1)
    assert (await manager.start(APP, wait=True))["healthy"]
    assert _identity(env)[2:] == (_image_id(env, builds[0]), _fp(TOKEN))
    await manager.stop(APP)


# -- hub M2 round 25: one start gate, no stage replacement, operation ids -----------------------------

def _manifest_says_connector(monkeypatch):
    """Only the pulled manifest reveals the connector: the request, the record before the pull and the
    catalog say nothing (hello's real manifest is read as a connector's), and the early, availability
    refusals in _upgrade are taken away, so only THE start gate is left."""
    from bdh_supervisor import manager as M

    monkeypatch.setattr(M, "reports_appliances", lambda m: isinstance(m, dict) and bool(m))
    monkeypatch.setattr(M.Manager, "_refuse_unpaired", lambda self, rec, ref, up: None)


async def test_round25_the_start_gate_reads_the_pulled_manifest(env, monkeypatch):
    """An install with no build or generation named, of an image only its own manifest shows to be a
    connector: installed, but never started (409 image_mismatch); no container exists. The hub's
    re-pairing (a settings write naming the build and the generation) starts it with that token."""
    from bdh_supervisor.manager import RequestError

    manager, catalog, images = env["manager"], env["catalog"], env["images"]
    builds = images["hello"]
    if APP in manager.apps:
        await manager.stop(APP)
        await manager.delete(APP, purge_data=True)
    _manifest_says_connector(monkeypatch)
    catalog.build = 0
    await manager.put(APP, _put_request(images["version"]))
    rec = await _settled(manager, APP)
    assert rec["status"] == "installed", rec["error"]
    with pytest.raises(RequestError) as err:
        await manager.start(APP, wait=True)
    assert (err.value.status, err.value.kind) == (409, "image_mismatch")
    await asyncio.sleep(2)
    assert _identity(env) is None, "an unpaired connector's container was created"
    assert manager.view(manager.get(APP))["paired"] is False
    await manager.put(APP, {**_put_request(images["version"]), "mode": "settings", "generation": 1,
                            "expect_image": builds[0]})
    await _settled(manager, APP)
    assert manager.view(manager.get(APP))["paired"] is True
    assert (await manager.start(APP, wait=True))["healthy"]
    assert _identity(env)[2:] == (_image_id(env, builds[0]), _fp(TOKEN))
    await manager.stop(APP)


async def test_round25_a_rollback_to_a_build_its_manifest_shows_a_connector_is_gated(env, monkeypatch):
    """A rollback to the previous build of an app that became a connector only by its pulled manifest:
    without a generation for that build it never starts it (the rollback is refused before the swap, or
    the start is), and the running container stays as it was."""
    from bdh_supervisor.manager import ConflictError, RequestError

    manager, catalog, images = env["manager"], env["catalog"], env["images"]
    builds = images["hello"]
    await _paired_install(env, 0, TOKEN, 1)
    catalog.build = 1
    await manager.put(APP, {**_put_request(images["version"]), "mode": "rebuild", "token": TOKEN_C,
                            "generation": 3, "expect_image": builds[1]})
    await _settled(manager, APP)
    assert (await manager.start(APP, wait=True))["healthy"]
    before = _identity(env)
    _manifest_says_connector(monkeypatch)
    with pytest.raises((RequestError, ConflictError)):
        await manager.rollback(APP, builds[0], None, None)
    await asyncio.sleep(2)
    assert _identity(env) == before, "an unpaired rollback touched the container"
    await manager.stop(APP)


async def test_round25_no_stage_replacement_while_one_is_pending(env):
    """A builds 0 runs with TOKEN; B (another version, build 1) is staged with TOKEN_B. A version PUT for
    C while B is pending is refused (409 stage_pending) and changes nothing: B stays staged with its own
    pair. However B ends, the container never runs a build with another build's token."""
    from bdh_supervisor.manager import RequestError

    manager, catalog, images = env["manager"], env["catalog"], env["images"]
    builds = images["hello"]
    await _paired_install(env, 0, TOKEN, 1)
    before = _identity(env)
    catalog.extra = {"9.0.0": 1, "9.1.0": 2}
    try:
        await manager.put(APP, {**_put_request("9.0.0"), "token": TOKEN_B, "generation": 2,
                                "expect_image": builds[1]})
        staged = json.loads(json.dumps(manager.get(APP)["upgrade"]))
        assert staged and staged["version"] == "9.0.0"
        with pytest.raises(RequestError) as err:  # no await between the two: B is still pending
            await manager.put(APP, {**_put_request("9.1.0"), "token": TOKEN_C, "generation": 3,
                                    "expect_image": builds[2]})
        assert (err.value.status, err.value.kind) == (409, "stage_pending")
        assert manager.get(APP)["upgrade"] == staged and manager.get(APP)["generation"] == 2
        rec = await _settled(manager, APP)
        try:
            await manager.start(APP, wait=True)
        except Exception as exc:  # noqa: BLE001 - B may not settle on this fixture; the pair is what counts
            print("start after B:", exc)
        await asyncio.sleep(2)
        ident = _identity(env)
        assert ident is not None
        ok = {(_image_id(env, builds[0]), _fp(TOKEN)), (_image_id(env, builds[1]), _fp(TOKEN_B))}
        assert ident[2:] in ok, f"runs {ident[2:]} after B ({rec['status']}): a build with another's token"
        assert ident[2:] != (_image_id(env, builds[0]), _fp(TOKEN_C))
        print("before", before[2:], "after", ident[2:])
    finally:
        catalog.extra = {}
        await manager.stop(APP)
        await manager.delete(APP, purge_data=True)


async def test_round25_operation_ids_answer_for_a_lost_reply(env):
    """Each hub operation's outcome is on record: a rebuild is ``applied``; a rollback whose op the hub
    marked dead before it arrived (the GET overtook the POST) is refused (409 op_dead) and the container
    stays; an op in flight can't be marked dead (``pending``), and ends ``applied``."""
    from bdh_supervisor.manager import RequestError

    manager, catalog, images = env["manager"], env["catalog"], env["images"]
    builds = images["hello"]
    await _paired_install(env, 0, TOKEN, 1)
    catalog.build = 1
    await manager.put(APP, {**_put_request(images["version"]), "mode": "rebuild", "token": TOKEN_C,
                            "generation": 3, "expect_image": builds[1], "op": "rebuild-op-0001"})
    await _settled(manager, APP)
    assert manager.op_status("rebuild-op-0001")["outcome"] == "applied"
    assert (await manager.start(APP, wait=True))["healthy"]
    before = _identity(env)

    assert manager.op_status("rollback-late-01")["outcome"] == "not_seen"
    assert manager.op_dead("rollback-late-01")["outcome"] == "dead"
    with pytest.raises(RequestError) as err:
        await manager.rollback(APP, builds[0], 1, TOKEN, op="rollback-late-01")
    assert (err.value.status, err.value.kind) == (409, "op_dead")
    await asyncio.sleep(2)
    assert _identity(env) == before, "a dead operation changed the container"

    rolling = asyncio.create_task(manager.rollback(APP, builds[0], 1, TOKEN, op="rollback-live-01"))
    for _ in range(50):
        await asyncio.sleep(0.01)
        if manager.op_status("rollback-live-01")["outcome"] != "not_seen":
            break
    assert manager.op_dead("rollback-live-01")["outcome"] == "pending"  # dead can't overtake it
    await rolling
    assert manager.op_status("rollback-live-01")["outcome"] == "applied"
    assert (await manager.start(APP, wait=True))["healthy"]
    assert _identity(env)[2:] == (_image_id(env, builds[0]), _fp(TOKEN))
    await manager.stop(APP)
