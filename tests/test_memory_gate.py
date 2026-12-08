"""The integration tests' gateway memory gates (test_integration_docker.py).

memory.peak and memory.current are judged raw, with nothing subtracted. A
sampled page-cache minimum taken off the peak could hide a real peak: the
cache at the moment of the peak isn't known, and memory.stat's ``file`` also
counts shmem and tmpfs. Instead the fixtures make the raw peak deterministic
(the image is read before the gateway starts, so its pages are charged
elsewhere), and anon and socket memory have gates of their own. The host can
evict those pages again before a later gateway starts, so a memory test takes
its gateway through gateway_under_test: one replacement right after a fresh
pre-charge if image cache is charged to it, then a failure by name.

The guard below fails on the ways a gate can slip back: a raw reading
adjusted before it is judged, a raw read outside the two helpers, a
memory.peak gate that isn't check_gateway_memory or isn't on a gateway from
gateway_under_test, a start check without a pre-charge before the gateway
start, or the budget written out twice. Each rule has a negative control.
"""
import ast
import importlib.util
import threading
from pathlib import Path

import pytest

TESTS = Path(__file__).parent
MiB = 2**20


def _integration():
    spec = importlib.util.spec_from_file_location("_itest_mem", TESTS / "test_integration_docker.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


IT = _integration()
READERS = {"_gateway_peak": "memory.peak", "_gateway_current": "memory.current"}


def _called(node, names):
    return isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in names


def _calls(fn):
    return {n.func.id for n in ast.walk(fn) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}


def _names(fn):
    """Every name ``fn`` uses: called, or passed on (``asyncio.to_thread(f, ...)``)."""
    return {n.id for n in ast.walk(fn) if isinstance(n, ast.Name)}


# A start check is only as good as the pre-charge just before the gateway it
# judges was started: a check with no pre-charge, or a gateway (re)started
# before the pre-charge, is the flake the 20x loop found.
START_CHECKS = {"check_gateway_start", "ensure_start_file"}
START_FILE_JUDGES = {"check_start_file", "ensure_start_file"}
GATEWAY_STARTS = {"rotate_gateway_token", "prepare"}


def _lines(fn, names):
    return [n.lineno for n in ast.walk(fn) if isinstance(n, ast.Call) and (
        (isinstance(n.func, ast.Name) and n.func.id in names)
        or (isinstance(n.func, ast.Attribute) and n.func.attr in names))]


def _start_check_problems(fn, where):
    problems = []
    if fn.name not in START_FILE_JUDGES and any(
            isinstance(n, ast.Compare) and any(isinstance(x, ast.Name) and x.id == "GATEWAY_START_FILE"
                                               for x in [n.left, *n.comparators]) for n in ast.walk(fn)):
        problems.append(f"{where} judges the start's page cache outside {sorted(START_FILE_JUDGES)}")
    if _lines(fn, START_CHECKS):
        pre, starts = _lines(fn, {"precharge_image"}), _lines(fn, GATEWAY_STARTS)
        if not pre:
            problems.append(f"{where} checks a gateway's start without pre-charging the image")
        elif starts and min(starts) < min(pre):
            problems.append(f"{where} (re)starts the gateway before it pre-charges the image")
    return problems


def _tainted(fn):
    """Names bound to a raw reading in ``fn`` (``x = _gateway_peak(gw)``)."""
    names = set()
    for n in ast.walk(fn):
        if isinstance(n, ast.Assign) and _called(n.value, READERS):
            names |= {t.id for t in n.targets if isinstance(t, ast.Name)}
    return names


def _raw(node, names):
    """``node`` is a raw reading: a reader call or a name bound to one."""
    return _called(node, READERS) or (isinstance(node, ast.Name) and node.id in names)


def memory_gate_problems(source, filename="<test>"):
    problems = []
    tree = ast.parse(source)
    for fn in (n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))):
        where = f"{filename}:{fn.name}"
        consts = {n.value for n in ast.walk(fn) if isinstance(n, ast.Constant) and isinstance(n.value, str)}
        for reader, cgroup_file in READERS.items():
            if cgroup_file in consts and fn.name != reader:
                problems.append(f"{where} reads {cgroup_file} itself, not through {reader}")
        if fn.name in READERS and any(isinstance(n, ast.BinOp) for n in ast.walk(fn)):
            problems.append(f"{where} adjusts the raw reading it returns")
        problems += _start_check_problems(fn, where)
        names = _tainted(fn) | ({"peak"} if fn.name == "check_gateway_memory" else set())
        for n in ast.walk(fn):
            if isinstance(n, ast.BinOp) and isinstance(n.op, (ast.Sub, ast.Add)) and (
                    _raw(n.left, names) or _raw(n.right, names)):
                problems.append(f"{where} adds to or subtracts from a raw memory reading")
        if fn.name == "check_gateway_memory":
            judged = any(isinstance(n, ast.Compare) and _raw(n.left, names)
                         and any(isinstance(c, ast.Name) and c.id == "GATEWAY_MEMORY_BUDGET" for c in n.comparators)
                         for n in ast.walk(fn))
            if not judged:
                problems.append(f"{where} doesn't judge memory.peak raw against GATEWAY_MEMORY_BUDGET")
            continue
        if "_gateway_peak" in _calls(fn):
            if "gateway_under_test" not in _names(fn):
                problems.append(f"{where} gates memory.peak on a gateway it didn't take through gateway_under_test")
            if "check_gateway_memory" not in _calls(fn):
                problems.append(f"{where} gates memory.peak without check_gateway_memory")
            if "check_same_gateway" not in _calls(fn) and "StartedAt" not in consts:
                problems.append(f"{where} reads memory.peak without checking the gateway didn't restart")
            for n in ast.walk(fn):
                if isinstance(n, ast.Compare) and any(_raw(x, names) for x in [n.left, *n.comparators]):
                    problems.append(f"{where} gates memory.peak outside check_gateway_memory")
    return problems


def _files():
    return [p for p in sorted(TESTS.glob("test_*.py")) if p.name != Path(__file__).name]


def test_the_memory_gates_follow_the_rules():
    gates = 0
    for path in _files():
        source = path.read_text(encoding="utf-8")
        assert memory_gate_problems(source, path.name) == []
        gates += source.count("check_gateway_memory(peak")
        assert source.count("48 * 2**20") + source.count("48 * 1048576") <= (
            1 if path.name == "test_integration_docker.py" else 0), f"{path.name} writes the budget out again"
    assert gates >= 3, gates  # the guard still sees the gates it guards


GOOD_HELPERS = '''
def _gateway_peak(gw):
    return int(_cgroup(gw, "memory.peak").strip())
def _gateway_current(gw):
    return int(_cgroup(gw, "memory.current"))
def check_gateway_memory(peak, watch):
    assert peak < GATEWAY_MEMORY_BUDGET, peak
'''
GOOD_GATE = '''
def test_gate(client, driver, image, watch):
    gw = gateway_under_test(client, driver, image)
    run = _gateway_run(gw)
    peak = _gateway_peak(gw)
    check_same_gateway(gw, run)
    print(peak / 2**20)
    check_gateway_memory(peak, watch)
'''
GOOD_START = '''
def gateway_under_test(client, driver, image):
    def file():
        return _cgroup_stat(client.containers.get(NAME), "memory.stat")["file"]
    def recreate():
        client.containers.get(NAME).remove(force=True)
        precharge_image(client, image)
        driver.prepare()
    ensure_start_file(file, recreate)
    return client.containers.get(NAME)
def ensure_start_file(file, recreate):
    first = file()
    if first < GATEWAY_START_FILE:
        return first
    recreate()
    assert file() < GATEWAY_START_FILE
def fixture(client, driver, image):
    precharge_image(client, image)
    driver.prepare()
    check_gateway_start(client.containers.get(NAME))
'''

BAD = {
    # The review's first escape: a raw assert next to the helper.
    "raw assert beside the helper": GOOD_HELPERS + '''
def test_gate(gw, watch, run):
    gw = gateway_under_test(client, driver, image)
    peak = _gateway_peak(gw)
    check_same_gateway(gw, run)
    check_gateway_memory(peak, watch)
    assert peak < GATEWAY_MEMORY_BUDGET
''',
    # The review's second escape, now the wrong way round: the current
    # helper takes page cache off before anything sees it.
    "current helper less page cache": GOOD_HELPERS.replace(
        'return int(_cgroup(gw, "memory.current"))',
        'return int(_cgroup(gw, "memory.current")) - _cgroup_stat(gw, "memory.stat")["file"]') + GOOD_GATE,
    "peak less a floor at the call": GOOD_HELPERS + '''
def test_gate(gw, watch, floor, run):
    gw = gateway_under_test(client, driver, image)
    peak = _gateway_peak(gw)
    check_same_gateway(gw, run)
    check_gateway_memory(peak - floor, watch)
''',
    "peak less a floor inside the check": GOOD_HELPERS.replace(
        "assert peak < GATEWAY_MEMORY_BUDGET", "assert peak - watch.file < GATEWAY_MEMORY_BUDGET") + GOOD_GATE,
    "a check that doesn't judge the peak": GOOD_HELPERS.replace(
        "assert peak < GATEWAY_MEMORY_BUDGET", "assert watch.anon < GATEWAY_ANON_BUDGET") + GOOD_GATE,
    "a reading less page cache where it is sampled": GOOD_HELPERS + GOOD_GATE + '''
def _sample(gw, out, file):
    out.append(_gateway_current(gw) - file)
''',
    "memory.current read inline": GOOD_HELPERS + GOOD_GATE + '''
def _sample(gw, out):
    out.append(int(_cgroup(gw, "memory.current")))
''',
    "a peak gate without the check": GOOD_HELPERS + '''
def test_gate(gw, run):
    gw = gateway_under_test(client, driver, image)
    peak = _gateway_peak(gw)
    check_same_gateway(gw, run)
    print(peak)
''',
    # A peak read across a restart is a new cgroup's: the load before it is lost.
    "a peak gate that doesn't check for a restart": GOOD_HELPERS + '''
def test_gate(gw, watch):
    gw = gateway_under_test(client, driver, image)
    peak = _gateway_peak(gw)
    check_gateway_memory(peak, watch)
''',
    # The 20x loop's flake: the memory test judged whatever gateway the suite
    # had last started, with no pre-charge before it.
    "a peak gate on a gateway nobody pre-charged": GOOD_HELPERS + '''
def test_gate(client, watch):
    gw = client.containers.get(NAME)
    check_gateway_start(gw)
    run = _gateway_run(gw)
    peak = _gateway_peak(gw)
    check_same_gateway(gw, run)
    check_gateway_memory(peak, watch)
''',
    "a start check with no pre-charge": GOOD_HELPERS + GOOD_GATE + GOOD_START.replace(
        "    precharge_image(client, image)\n    driver.prepare()", "    driver.prepare()"),
    "a recreate with no pre-charge": GOOD_HELPERS + GOOD_GATE + GOOD_START.replace(
        "        precharge_image(client, image)\n        driver.prepare()",
        "        driver.prepare()"),
    "a recreate before its pre-charge": GOOD_HELPERS + GOOD_GATE + GOOD_START.replace(
        "        precharge_image(client, image)\n        driver.prepare()",
        "        driver.prepare()\n        precharge_image(client, image)"),
    "a gateway started before the fixture's pre-charge": GOOD_HELPERS + GOOD_GATE + GOOD_START.replace(
        "    precharge_image(client, image)\n    driver.prepare()",
        "    driver.prepare()\n    precharge_image(client, image)"),
    "the start's page cache judged by hand": GOOD_HELPERS + GOOD_GATE + GOOD_START + '''
def test_gate_by_hand(gw):
    assert _cgroup_stat(gw, "memory.stat")["file"] < GATEWAY_START_FILE
''',
}


def test_the_guard_passes_the_rules_it_states():
    assert memory_gate_problems(GOOD_HELPERS + GOOD_GATE + GOOD_START) == []


@pytest.mark.parametrize("case", sorted(BAD))
def test_the_guard_catches(case):
    assert memory_gate_problems(BAD[case]), f"the guard let through: {case}"


START_RULES = {
    "a peak gate on a gateway nobody pre-charged": "didn't take through gateway_under_test",
    "a start check with no pre-charge": "fixture checks a gateway's start without pre-charging",
    "a recreate with no pre-charge": "gateway_under_test checks a gateway's start without pre-charging",
    "a recreate before its pre-charge": "gateway_under_test (re)starts the gateway before it pre-charges",
    "a gateway started before the fixture's pre-charge": "fixture (re)starts the gateway before it pre-charges",
    "the start's page cache judged by hand": "test_gate_by_hand judges the start's page cache outside",
}


@pytest.mark.parametrize("case", sorted(START_RULES))
def test_the_guard_names_the_start_rule_broken(case):
    assert BAD[case] != GOOD_HELPERS + GOOD_GATE + GOOD_START, f"{case}: the edit didn't apply"
    problems = memory_gate_problems(BAD[case])
    assert any(START_RULES[case] in p for p in problems), problems


class _Gateway:
    """ensure_start_file's view of a gateway: the page cache charged to each
    one in turn, and how many times it was replaced."""

    def __init__(self, *charged):
        self.charged, self.replaced = list(charged), 0

    def file(self):
        return self.charged[min(self.replaced, len(self.charged) - 1)]

    def recreate(self):
        self.replaced += 1


def test_a_gateway_with_its_image_charged_is_replaced_once_after_a_fresh_precharge():
    """The 20x loop's failure: a gateway the suite started after the host
    evicted the image (4.0 MiB charged). It is replaced once, and the gate runs
    on the replacement; a clean gateway is kept."""
    gw = _Gateway(2 * MiB)
    assert IT.ensure_start_file(gw.file, gw.recreate) == 2 * MiB and gw.replaced == 0
    gw = _Gateway(IT.GATEWAY_START_FILE, MiB // 8)
    assert IT.ensure_start_file(gw.file, gw.recreate) == MiB // 8 and gw.replaced == 1


def test_a_precharge_that_does_not_hold_fails_by_name_after_one_replacement():
    """The negative control: with the pre-charge off (or not working), the
    replacement is charged too, and the test fails by name, not by a retry loop."""
    gw = _Gateway(9 * MiB, 9 * MiB)
    with pytest.raises(AssertionError, match="again, right after a fresh pre-charge .* pre-charge doesn't hold"):
        IT.ensure_start_file(gw.file, gw.recreate)
    assert gw.replaced == 1


def _watch(samples):
    """A MemoryWatch that read ``samples`` (anon, sock, file), one per sample."""
    rows = iter(samples)
    watch = IT.MemoryWatch(lambda: dict(zip(("anon", "sock", "file"), next(rows), strict=True)))
    for _ in samples:
        watch.sample()
    return watch


def test_a_cache_dip_between_samples_cannot_hide_the_peak():
    """The review's case. Page cache shrinks (reclaimed, or a tmpfs file
    removed) as anon grows, between two samples: the true peak is over the
    budget, and the sampled cache minimum is above the cache at the peak. The
    old check (peak less the sampled minimum) passed it; the raw check fails."""
    tick = [(20 * MiB, 2 * MiB, 12 * MiB)] * 10
    tick[5] = (40 * MiB, 6 * MiB, 3 * MiB)  # the peak: 49 MiB, with page cache down to 3
    peak = max(sum(t) for t in tick)
    assert peak >= IT.GATEWAY_MEMORY_BUDGET
    sampled = tick[::4]  # ticks 0, 4, 8: the sampler never saw tick 5
    watch = _watch(sampled)
    assert peak - min(f for _a, _s, f in sampled) < IT.GATEWAY_MEMORY_BUDGET  # what the old check let through
    with pytest.raises(AssertionError, match="over the budget: memory.peak 49.0 MiB"):
        IT.check_gateway_memory(peak, watch)


def test_anon_and_socket_memory_have_gates_of_their_own():
    under = IT.GATEWAY_MEMORY_BUDGET - 1
    IT.check_gateway_memory(under, _watch([(24 * MiB, 9 * MiB, 0)]))
    with pytest.raises(AssertionError, match="anon over"):
        IT.check_gateway_memory(under, _watch([(1, 1, 0), (IT.GATEWAY_ANON_BUDGET, 0, 0)]))
    with pytest.raises(AssertionError, match="socket memory over"):
        IT.check_gateway_memory(under, _watch([(0, IT.GATEWAY_SOCK_BUDGET, 0), (1, 1, 0)]))
    with pytest.raises(AssertionError, match="over the budget"):
        IT.check_gateway_memory(IT.GATEWAY_MEMORY_BUDGET, _watch([(0, 0, 0)]))


def test_a_gateway_charged_with_its_image_is_caught_at_start():
    """If the pre-charge didn't hold (the image's ~9 MiB charged to the
    gateway), the raw gates would mean a cold cache again: fail there, by name."""
    IT.check_start_file(2 * MiB)
    with pytest.raises(AssertionError, match="pre-charge didn't hold"):
        IT.check_start_file(9 * MiB)


def test_the_watch_keeps_its_maxima_across_a_failed_read():
    reads = [{"anon": 5, "sock": 1, "file": 3}, OSError("gone"), {"anon": 2, "sock": 7, "file": 1}]
    enough = threading.Event()

    def read():
        if len(reads) == 1:
            enough.set()
        r = reads.pop(0) if len(reads) > 1 else reads[0]
        if isinstance(r, Exception):
            raise r
        return r
    with IT.MemoryWatch(read, interval=0.01) as watch:
        assert enough.wait(5)
    assert (watch.anon, watch.sock, watch.file) == (5, 7, 3) and watch.n >= 2
