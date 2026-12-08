"""The integration tests' tunnel throughput gate (test_integration_docker.py).

A throughput floor in bytes a second only means something for one host and
one path. The old one (2 MB/s from speed.cloudflare.com with 50 ms added)
judged the internet as much as the gateway, and failed when the path was
slow. So throughput is judged in one place, check_window: the far end is a
local server, the floor is a share of WINDOW_BIG / the delay added, the
server's view of the window the gateway advertised is judged too, and a host
too slow to tell the window from its CPU fails by name.

The guard below fails on the ways that can slip back, each with a negative
control: a throughput comparison outside check_window, a floor written as a
number, a check_window that doesn't derive its floor from WINDOW_BIG, and a
throughput test whose far end isn't the local bulk server (or that names an
internet host), and a test that installs packages while it runs (the shaped
link's tc and ping come from an image scripts/build.sh builds).
"""
import ast
import importlib.util
import re
import socket
from pathlib import Path

import pytest

TESTS = Path(__file__).parent
JUDGE = "check_window"
LOCAL_REMOTE = "_bulk_remote"
THROUGHPUT = re.compile(r"Bps|throughput|THROUGHPUT|FLOOR|\bfloor\b|ceiling", re.IGNORECASE)
INSTALLS = re.compile(r"\bapk add\b|apt-get install|pip install")
INTERNET_HOST = re.compile(r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|dev|cloud)\b", re.IGNORECASE)


def _integration():
    spec = importlib.util.spec_from_file_location("_itest_tput", TESTS / "test_integration_docker.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


IT = _integration()


def _calls(fn):
    return {n.func.id for n in ast.walk(fn) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}


def _number(node):
    return isinstance(node, ast.Constant) and isinstance(node.value, (int, float)) and not isinstance(node.value, bool)


def throughput_gate_problems(source, filename="<test>"):
    problems = []
    tree = ast.parse(source)
    for n in ast.walk(tree):
        if isinstance(n, ast.Constant) and isinstance(n.value, str) and (m := INSTALLS.search(n.value)):
            problems.append(f"{filename}:{n.lineno} installs packages while the test runs ({m.group()})")
    strings = {}
    for n in tree.body:
        if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
            name, value = n.targets[0].id, n.value
            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                strings[name] = value.value
            if "FLOOR" in name and not name.endswith("_SHARE"):
                problems.append(f"{filename}:{name} is a throughput floor of its own, not a share of the window")
    for fn in (n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))):
        where = f"{filename}:{fn.name}"
        compares = [n for n in ast.walk(fn) if isinstance(n, ast.Compare)
                    and any(THROUGHPUT.search(ast.unparse(x)) for x in [n.left, *n.comparators])]
        if fn.name == JUDGE:
            if "WINDOW_BIG" not in ast.unparse(fn):
                problems.append(f"{where} doesn't derive its floor from WINDOW_BIG")
            for n in compares:
                if any(_number(x) for x in [n.left, *n.comparators]):
                    problems.append(f"{where} judges throughput against a number: {ast.unparse(n)}")
            continue
        if compares:
            problems.append(f"{where} judges throughput outside {JUDGE}: {ast.unparse(compares[0])}")
        used = {n.id for n in ast.walk(fn) if isinstance(n, ast.Name)}  # called, or handed to a thread
        if JUDGE in used:
            if LOCAL_REMOTE not in used:
                problems.append(f"{where} measures throughput without the local far end ({LOCAL_REMOTE})")
            texts = [(name, strings[name]) for name in sorted(used & set(strings))]
            texts += [("a literal", n.value) for n in ast.walk(fn)
                      if isinstance(n, ast.Constant) and isinstance(n.value, str)]
            for name, text in texts:
                if m := INTERNET_HOST.search(text):
                    problems.append(f"{where} measures throughput against an internet host ({m.group()} in {name})")
    return problems


def _files():
    return [p for p in sorted(TESTS.glob("test_*.py")) if p.name != Path(__file__).name]


def test_the_throughput_gate_follows_the_rules():
    judged = 0
    for path in _files():
        source = path.read_text(encoding="utf-8")
        assert throughput_gate_problems(source, path.name) == []
        judged += source.count(f"{JUDGE}(runs")
    assert judged >= 1, judged  # the guard still sees the gate it guards


GOOD = '''
WINDOW_FLOOR_SHARE = 0.5
BULK_CLIENT = "CONNECT {remote}:443 ... Host: bulk.test"
def check_window(runs, delay_ms):
    ceiling = G.WINDOW_BIG / (delay_ms / 1000)
    assert runs["direct"]["Bps"] >= 2 * ceiling
    assert runs["delayed"]["Bps"] >= WINDOW_FLOOR_SHARE * ceiling
async def test_window(env, gw):
    server, remote, gw_ip = _bulk_remote(env, gw)
    runs = {"delayed": _run_on(env, BULK_CLIENT.format(remote=remote))}
    check_window(runs, 50)
'''

BAD = {
    # The flake this guard is for: an absolute floor, judged in the test.
    "the old absolute floor": '''
THROUGHPUT_FLOOR = 2_000_000
async def test_slow_link(env):
    runs = {"+50ms": _run_on(env, SCRIPT)}
    assert runs["+50ms"]["MBps"] * 1e6 >= THROUGHPUT_FLOOR, runs
''',
    "a throughput assert beside the judge": GOOD + '''
async def test_more(env, gw):
    server, remote, gw_ip = _bulk_remote(env, gw)
    runs = {"delayed": _run_on(env, BULK_CLIENT)}
    check_window(runs, 50)
    assert runs["delayed"]["Bps"] > 3e6
''',
    "a floor written as a number in the judge": GOOD.replace(
        'assert runs["delayed"]["Bps"] >= WINDOW_FLOOR_SHARE * ceiling', 'assert runs["delayed"]["Bps"] >= 2000000'),
    "a judge not derived from WINDOW_BIG": GOOD.replace("G.WINDOW_BIG", "196608"),
    "a floor constant of its own": GOOD.replace("WINDOW_FLOOR_SHARE = 0.5", "WINDOW_FLOOR = 2e6"),
    "the far end is the internet": GOOD.replace("{remote}:443", "speed.cloudflare.com:443"),
    "an internet host as a literal": GOOD.replace(
        "BULK_CLIENT.format(remote=remote)", 'BULK_CLIENT.format(remote="speed.cloudflare.com")'),
    "no local far end": GOOD.replace("server, remote, gw_ip = _bulk_remote(env, gw)", 'remote = "1.1.1.1"'),
    # The review's case: tc fetched from a package mirror on every run.
    "a package installed at test time": GOOD + 'DELAY = "apk add -q iproute2-tc; tc qdisc add dev eth0 root netem"\n',
}

RULES = {
    "the old absolute floor": ["is a throughput floor of its own", "judges throughput outside check_window"],
    "a throughput assert beside the judge": ["judges throughput outside check_window"],
    "a floor written as a number in the judge": ["judges throughput against a number"],
    "a judge not derived from WINDOW_BIG": ["doesn't derive its floor from WINDOW_BIG"],
    "a floor constant of its own": ["is a throughput floor of its own"],
    "the far end is the internet": ["against an internet host (speed.cloudflare.com in BULK_CLIENT)"],
    "an internet host as a literal": ["against an internet host (speed.cloudflare.com in a literal)"],
    "no local far end": ["without the local far end"],
    "a package installed at test time": ["installs packages while the test runs (apk add)"],
}


def test_the_guard_passes_the_rules_it_states():
    assert throughput_gate_problems(GOOD) == []


@pytest.mark.parametrize("case", sorted(BAD))
def test_the_guard_names_the_rule_broken(case):
    problems = throughput_gate_problems(BAD[case])
    assert len(problems) == len(RULES[case]), (case, problems)
    assert all(any(rule in p for p in problems) for rule in RULES[case]), (case, problems)


# check_window on runs shaped like the builder's (50 ms added).
GW = "11.213.78.3"


def _ping(ms):
    return f"rtt min/avg/max/mdev = {ms - 0.01:.3f}/{ms:.3f}/{ms + 0.01:.3f}/0.006 ms"


def _runs(delayed_bps=2_890_000, direct_bps=58_000_000, window=186_368, wscale=7, peer=GW, sent=20_000_000,
          direct_ping=_ping(0.06), delayed_ping=_ping(50.06)):
    def run(bps, wnd, ping):
        return {"bytes": 20_000_064, "seconds": 20e6 / bps, "Bps": bps, "ping": ping,
                "server": {"peer": peer, "sent": sent, "max_window": wnd, "wscale": wscale}}
    return {"direct": run(direct_bps, window, direct_ping), "delayed": run(delayed_bps, window, delayed_ping)}


def test_a_granted_window_passes():
    IT.check_window(_runs(), GW)


@pytest.mark.parametrize("change, message", [
    # Measured on builder with a gateway built so (the integration test's negative controls).
    ({"window": 65_536, "delayed_bps": 1_240_148}, "never widened the tunnel's window to WINDOW_BIG"),
    ({"window": 65_535, "wscale": 0, "delayed_bps": 1_283_211}, "isn't scaled"),
    ({"window": 8_192, "delayed_bps": 160_000}, "never widened the tunnel's window to WINDOW_BIG"),
    ({"delayed_bps": 1_800_000}, "one tunnel at 50 ms moved 1.80 MB/s, under 1.97 MB/s"),
    ({"direct_bps": 3_300_000}, "this host can't tell the window from the CPU"),
    ({"peer": "11.213.78.9"}, "didn't come through the gateway's tunnel"),
    ({"sent": 1_000_000}, "'direct'"),
    # The link wasn't shaped: a fast host passes every other check.
    ({"delayed_ping": _ping(0.06), "delayed_bps": 40_000_000}, "the delayed link isn't shaped as configured"),
    ({"delayed_ping": _ping(80.0)}, "the delayed link isn't shaped as configured: 80.0 ms"),
    ({"delayed_ping": ""}, "delayed: no round trip measured"),
    ({"direct_ping": "ping: bad address"}, "direct: no round trip measured"),
    ({"direct_ping": _ping(50.0)}, "the direct link isn't direct"),
])
def test_check_window_fails_by_name(change, message):
    with pytest.raises(AssertionError, match=re.escape(message)):
        IT.check_window(_runs(**change), GW)


def test_the_floor_tells_a_granted_window_from_an_unscaled_one():
    from bdh_supervisor import gateway as G
    rtt = IT.WINDOW_DELAY_MS / 1000
    assert IT.WINDOW_FLOOR_SHARE * G.WINDOW_BIG / rtt > 1.25 * IT.UNSCALED_WINDOW / rtt
    assert IT.WINDOW_WIDENED_SHARE * G.WINDOW_BIG > IT.UNSCALED_WINDOW


def _read_head():
    ns = {}
    exec(IT.CONNECT_HEAD, ns)  # the client's own code, as it runs in the app container
    return ns["read_head"]


def test_the_connect_head_is_read_up_to_its_end_and_no_further():
    a, b = socket.socketpair()
    with a, b:
        b.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n\x16\x03\x01")
        assert _read_head()(a) == b"HTTP/1.1 200 Connection established\r\n\r\n"
        assert a.recv(3) == b"\x16\x03\x01"  # the server's TLS is left for the TLS layer


def _eof_after(data):
    def peer(b):
        b.sendall(data)
        b.shutdown(socket.SHUT_WR)
    return peer


@pytest.mark.parametrize("peer, kwargs, message", [
    (_eof_after(b"HTTP/1.1 200 OK\r\n"), {},
     r"the gateway closed before the CONNECT reply ended: b'HTTP/1.1 200 OK\r\n'"),
    (_eof_after(b""), {}, "the gateway closed before the CONNECT reply ended: b''"),
    (lambda b: b.sendall(b"x" * 300), {"limit": 256}, "the CONNECT reply head is over 256 bytes"),
    (lambda b: b.sendall(b"HTTP/1.1 200"), {"timeout": 0.2}, "no CONNECT reply within 0.2 s: b'HTTP/1.1 200'"),
])
def test_a_connect_head_that_never_ends_fails_fast(peer, kwargs, message):
    a, b = socket.socketpair()
    with a, b:
        peer(b)
        with pytest.raises(SystemExit, match=re.escape(message)):
            _read_head()(a, **kwargs)
