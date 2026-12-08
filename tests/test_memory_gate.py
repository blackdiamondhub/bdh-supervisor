"""The integration tests' gateway memory gate (test_integration_docker.py)
judges what the gateway holds, not page cache charged to its cgroup. Page
cache depends on whether the gateway or another container read the image's
files first (~8-12 MiB after a host cache drop, ~0 warm), so a gate on raw
memory.peak or memory.current failed on a host whose cache had been evicted.
"""
import ast
import importlib.util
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


def test_page_cache_is_not_held_memory():
    budget = IT.GATEWAY_MEMORY_BUDGET
    # The run that failed: memory.peak 49.7 MiB with ~11 MiB of page cache.
    assert IT.check_gateway_memory(int(49.7 * MiB), 11 * MiB) < budget
    # Held memory at the budget fails, whatever the page cache.
    for cache in (0, 9 * MiB, 40 * MiB):
        with pytest.raises(AssertionError, match="over the budget"):
            IT.check_gateway_memory(budget + cache, cache)
    IT.check_gateway_memory(budget - 1, 0)


def _functions(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    return [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]


def _calls(fn):
    return {n.func.id for n in ast.walk(fn) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}


def test_every_memory_gate_leaves_page_cache_out():
    """The class: every test that reads memory.peak judges it with
    check_gateway_memory; memory.current is read only where page cache is
    taken off; 48 MiB is written once."""
    files = sorted(TESTS.glob("test_*.py"))
    peak_readers, current_readers = [], []
    for path in files:
        if path.name == "test_memory_gate.py":
            continue
        source = path.read_text(encoding="utf-8")
        assert source.count("48 * 2**20") + source.count("48 * 1048576") <= (
            1 if path.name == "test_integration_docker.py" else 0), path.name
        for fn in _functions(path):
            calls = _calls(fn)
            if "_gateway_peak" in calls:
                peak_readers.append(fn.name)
                assert "check_gateway_memory" in calls, f"{path.name}:{fn.name} gates raw memory.peak"
            if any(isinstance(n, ast.Constant) and n.value == "memory.current" for n in ast.walk(fn)):
                current_readers.append(fn.name)
    assert set(current_readers) <= {"_gateway_held", "_sample_gateway"}, current_readers
    assert len(peak_readers) >= 3, peak_readers  # the guard still sees the gates
