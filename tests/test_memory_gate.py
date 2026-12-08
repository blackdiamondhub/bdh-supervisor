"""The integration tests' gateway memory gates (test_integration_docker.py).

memory.peak and memory.current are judged raw, with nothing subtracted. A
sampled page-cache minimum taken off the peak could hide a real peak: the
cache at the moment of the peak isn't known, and memory.stat's ``file`` also
counts shmem and tmpfs. Instead the fixtures make the raw peak deterministic
(the image is read before the gateway starts, so its pages are charged
elsewhere), and anon and socket memory have gates of their own.

The guard below fails on the ways a gate can slip back: a raw reading
adjusted before it is judged, a raw read outside the two helpers, a
memory.peak gate that isn't check_gateway_memory, or the budget written out
twice. Each rule has a negative control.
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
def test_gate(gw, watch):
    run = _gateway_run(gw)
    peak = _gateway_peak(gw)
    check_same_gateway(gw, run)
    print(peak / 2**20)
    check_gateway_memory(peak, watch)
'''

BAD = {
    # The review's first escape: a raw assert next to the helper.
    "raw assert beside the helper": GOOD_HELPERS + '''
def test_gate(gw, watch, run):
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
    peak = _gateway_peak(gw)
    check_same_gateway(gw, run)
    print(peak)
''',
    # A peak read across a restart is a new cgroup's: the load before it is lost.
    "a peak gate that doesn't check for a restart": GOOD_HELPERS + '''
def test_gate(gw, watch):
    peak = _gateway_peak(gw)
    check_gateway_memory(peak, watch)
''',
}


def test_the_guard_passes_the_rules_it_states():
    assert memory_gate_problems(GOOD_HELPERS + GOOD_GATE) == []


@pytest.mark.parametrize("case", sorted(BAD))
def test_the_guard_catches(case):
    assert memory_gate_problems(BAD[case]), f"the guard let through: {case}"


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
