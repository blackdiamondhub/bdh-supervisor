"""Rehearsal (plan §3.4, pairing "old hub + new supervisor"): this gateway
against a real hub image that has no ``gateway.egress_report`` yet.

Run by ``scripts/rehearse_old_hub.sh``, which starts that hub (on the host
network, its broker on 172.17.0.1:BDH_REHEARSAL_HUB_PORT) and Postgres, then
this module. For BDH_REHEARSAL_MINUTES (15) it keeps two outbound app
networks and one ``none`` network busy once a minute and checks:

- the reports the hub refuses are held (never dropped or lost), retried with
  backoff (no tight loop), and the gateway logs at most a line per attempt;
- the gateway's memory stays flat and its outbox small;
- every outbound fetch through the proxy still works, and ``none`` is still
  refused, the whole time;
- a supervisor-only restart (a new driver, same gateway image) keeps the
  gateway and the app containers.
"""
import asyncio
import json
import os
import time

import pytest

from tests.test_integration_docker import (
    APP,
    FETCH_FIXTURE,
    FIXTURE_NAME,
    PREFIX,
    TOKEN,
    RegistryCatalog,
    _cgroup,
    _exec_py,
    _outbound,
    _slow_remote,
    _slow_remote_cleanup,
    _teardown,
)

pytestmark = [
    pytest.mark.docker,
    pytest.mark.skipif(not os.environ.get("BDH_REHEARSAL_HUB_PORT"), reason="run scripts/rehearse_old_hub.sh"),
    pytest.mark.asyncio(loop_scope="module"),
]

HUB_HOST = "172.17.0.1"
HUB_PORT = int(os.environ.get("BDH_REHEARSAL_HUB_PORT") or 0)
MINUTES = float(os.environ.get("BDH_REHEARSAL_MINUTES", "15"))
REPORT = os.environ.get("BDH_REHEARSAL_REPORT", "dist/rehearsal.json")

FETCH_VIA = """
import ssl, urllib.request, time
t = time.monotonic()
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE  # the local fixture's throwaway certificate
opener = urllib.request.build_opener(urllib.request.ProxyHandler({{"https": "http://{gw}:3128"}}),
                                     urllib.request.HTTPSHandler(context=ctx))
try:
    with opener.open({url!r}, timeout=20) as r:
        print("HTTP", r.status, int((time.monotonic() - t) * 1000))
except Exception as e:
    print("ERROR", getattr(e, "code", ""), type(e).__name__, int((time.monotonic() - t) * 1000))
"""

CONNECT_NONE = """
import socket
try:
    s = socket.create_connection(({gw!r}, 3128), timeout=5)
    s.sendall(b"CONNECT none.m4fixture.invalid:443 HTTP/1.1\\r\\nHost: none.m4fixture.invalid:443\\r\\n\\r\\n")
    s.settimeout(5)
    print(s.recv(40).decode("latin-1").splitlines()[0])
except OSError as e:
    print("NONE", type(e).__name__)
"""


@pytest.fixture(scope="module")
def env(tmp_path_factory):
    import docker

    from bdh_supervisor import templates as T
    from bdh_supervisor.config import Config
    from bdh_supervisor.docker_driver import DockerDriver

    images = json.loads(open(os.environ.get("BDH_TEST_IMAGES", "dist/images.json")).read())
    cfg = Config(
        token="t" * 40,
        state_dir=str(tmp_path_factory.mktemp("state")),
        catalog_url="http://unused.invalid/catalog.json",
        image_prefix=PREFIX,
        attestation="off",
        supervisor_image=os.environ.get("BDH_TEST_SUPERVISOR_IMAGE", "bdh-supervisor:test"),
        gateway_image=os.environ.get("BDH_TEST_GATEWAY_IMAGE", "bdh-gateway:test"),
        broker_host=HUB_HOST,
        broker_port=HUB_PORT,
        firewall="required",
        allow_http=True,
        start_timeout=90,
    )
    client = docker.from_env(version="auto")
    driver = DockerDriver(cfg, client)
    nets = []
    try:
        info = driver.prepare()
        assert info["firewall"] and info["gateway"]["state"] == "ok", info
        yield {"cfg": cfg, "driver": driver, "client": client, "catalog": RegistryCatalog(images),
               "images": images, "T": T, "nets": nets}
    finally:
        for net in nets:
            try:
                for c in client.containers.list(all=True, filters={"network": net.name}):
                    c.remove(force=True)
            except Exception as exc:  # noqa: BLE001 - throwaway host
                print("teardown:", exc)
        _teardown(cfg, driver, client)
        for net in nets:
            try:
                net.reload()
                for cid in list(net.attrs.get("Containers") or {}):
                    net.disconnect(cid, force=True)
                net.remove()
            except Exception as exc:  # noqa: BLE001
                print("teardown:", exc)


def _network(env, app_id, slot, network):
    """An app network set up as ``start`` does (gateway attached and mapped),
    without the app container: the test image answers to one app id only."""
    from bdh_supervisor import docker_driver as D
    from bdh_supervisor.models import AppPlan

    cfg, driver, T = env["cfg"], env["driver"], env["T"]
    image = env["images"]["hello"][0]
    plan = AppPlan(app_id=app_id, version=env["images"]["version"], image=image, slot=slot,
                   network=network, memory_mb=96, token=TOKEN)
    gw_ip = T.gateway_ip(cfg, slot, network)
    net = driver._ensure_network(T.network_spec(cfg, plan),
                                 {D.GATEWAY_IP_LABEL: gw_ip, D.REVISION_LABEL: D.revision(image)})
    driver._connect_gateway(net, gw_ip, D.gateway_mac(net.id))
    driver._slot_cache[gw_ip] = driver._slot_entry(app_id, net.id, plan.version, image)
    env["nets"].append(net)
    return net, gw_ip


def _run_on(env, net, script):
    c = env["client"].containers.create(env["images"]["hello"][0], ["python", "-c", script], entrypoint=[],
                                        user="10001:10001", network=net.name, read_only=True, mem_limit="96m")
    try:
        c.start()
        c.wait(timeout=120)
        return c.logs().decode("utf-8", "replace").strip()
    finally:
        c.remove(force=True)


def _stats(driver):
    status, stats = driver._control("GET", "/stats")
    assert status == 200, status
    return stats


def _gateway_lines(gw, since):
    return [ln for ln in gw.logs(since=since).decode("utf-8", "replace").splitlines() if ln.strip()]


async def test_old_hub_holds_reports_and_apps_are_unaffected(env):
    from bdh_supervisor.docker_driver import DockerDriver

    cfg, driver, client, T = env["cfg"], env["driver"], env["client"], env["T"]
    app = await _outbound(env)  # hello, outbound, slot 7
    assert await asyncio.to_thread(driver.push_slots)
    out2, gw2 = _network(env, "rehearse2", 8, "outbound")
    none, gw_none = _network(env, "rehearse3", 9, "none")
    assert await asyncio.to_thread(driver.push_slots)
    gw = client.containers.get(T.GATEWAY_NAME)
    # The outbound traffic goes to the local bulk fixture by name, never a public service.
    await asyncio.to_thread(_slow_remote, env, gw, ("bulk",))
    ids_before = {"gateway": gw.id, "app": app.id}
    started = int(time.time())
    print("rehearsal: hub broker", f"{HUB_HOST}:{HUB_PORT}", "minutes", MINUTES, "ids", ids_before)

    samples, fetches, refused = [], [], []
    deadline = time.monotonic() + MINUTES * 60
    minute = 0
    while time.monotonic() < deadline:
        t0 = time.monotonic()
        # Traffic: the app itself (its own proxy env), a second outbound network, a none network.
        _, a = _exec_py(app, FETCH_FIXTURE.format(url=f"https://{FIXTURE_NAME}/__down?bytes=1000&m={minute}"))
        b = await asyncio.to_thread(_run_on, env, out2, FETCH_VIA.format(gw=gw2, url=f"https://{FIXTURE_NAME}/__down?bytes=1000&m={minute}"))
        c = await asyncio.to_thread(_run_on, env, none, CONNECT_NONE.format(gw=gw_none))
        fetches += [("app", a), ("net2", b)]
        refused.append(c)
        stats = await asyncio.to_thread(_stats, driver)
        mem = int(_cgroup(gw, "memory.current").strip())
        samples.append({"t": round(time.monotonic() - t0 + minute * 60), "mem": mem,
                        "pending": stats["pending_bytes"], "dropped": stats["dropped"], "lost": stats["lost"],
                        "keys": stats["keys"], "rejected": stats["rejected"]})
        print(f"rehearsal min {minute:2d}: mem {mem / 1048576:.1f} MiB pending {stats['pending_bytes']} B "
              f"dropped {stats['dropped']} lost {stats['lost']} keys {stats['keys']} | app {a[:22]!r} "
              f"net2 {b[:22]!r} none {c[:40]!r}")
        minute += 1
        await asyncio.sleep(max(0, 60 - (time.monotonic() - t0)))

    lines = _gateway_lines(gw, started)
    report_lines = [ln for ln in lines if "report" in ln]

    # A supervisor-only restart (new process, same gateway image): nothing is recreated.
    restarted = DockerDriver(cfg, client)
    info = await asyncio.to_thread(restarted.prepare)
    assert info["gateway"]["state"] == "ok", info
    ids_after = {"gateway": client.containers.get(T.GATEWAY_NAME).id,
                 "app": client.containers.get(T.container_name(APP)).id}
    final = await asyncio.to_thread(_stats, restarted)

    mems = [s["mem"] for s in samples]
    warm = mems[2:] or mems
    result = {"minutes": MINUTES, "ids_before": ids_before, "ids_after": ids_after, "samples": samples,
              "fetch_errors": [f for f in fetches if not f[1].startswith("HTTP 200 ")],
              "none_answers": sorted(set(refused)), "gateway_log_lines": len(lines),
              "report_log_lines": len(report_lines), "report_log_sample": report_lines[:12],
              "final_stats": {k: final[k] for k in ("pending_bytes", "dropped", "lost", "keys", "active")},
              "mem_min": min(warm), "mem_max": max(warm)}
    os.makedirs(os.path.dirname(REPORT) or ".", exist_ok=True)
    with open(REPORT, "w") as f:
        json.dump(result, f, indent=1)
    print("rehearsal result:", json.dumps({k: v for k, v in result.items() if k != "samples"}, indent=1))

    try:
        # Held, not dropped: the hub refuses every report, so the outbox holds them all.
        assert all(s["dropped"] == 0 and s["lost"] == 0 for s in samples), samples
        assert final["dropped"] == 0 and final["lost"] == 0, final
        assert samples[-1]["pending"] > 0, "nothing was held: were reports sealed at all?"
        assert final["pending_bytes"] < 256 * 1024, final
        # Backoff, not a loop: the gateway logs at most one line per attempt, and
        # attempts back off to one per 5 min (5+10+20+40+80+160+300... s).
        assert len(report_lines) <= 4 + MINUTES, report_lines[:20]
        assert len(lines) <= 20 + 2 * MINUTES, lines[:40]
        # Flat memory after warm-up (well under the 48 MiB gate, no growth).
        assert max(warm) - min(warm) < 2 * 1048576, warm
        assert max(mems) < 48 * 1048576, mems
        # Apps unaffected: every fetch got its 200; none is refused.
        assert not result["fetch_errors"], result["fetch_errors"]
        assert all(r.startswith("HTTP/1.1 403") for r in refused), sorted(set(refused))
        # Supervisor-only restart: same gateway, same app container.
        assert ids_after == ids_before, (ids_before, ids_after)
    finally:
        driver.stop(APP)
        _slow_remote_cleanup(client)
