"""The runtime dependency audit in publish.yml (and ci.yml), run as written.

The step's ``run:`` script is pulled out of the workflow and run in bash
against a stub scanner, so the workflow path itself is tested.
"""
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
WF = ROOT / ".github" / "workflows"
STEP = "Audit the runtime lock"

pytestmark = pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")

SCANNER = """#!/usr/bin/env bash
printf '%s\\n' "$@" > "$STUB_ARGS"
exit "${STUB_RC:-0}"
"""


def step(workflow, name):
    lines = (WF / workflow).read_text().splitlines()
    start = next(i for i, line in enumerate(lines) if line.strip() == f"- name: {name}")
    step_indent = len(lines[start]) - len(lines[start].lstrip())
    end = next((i for i in range(start + 1, len(lines))
                if lines[i].strip() and len(lines[i]) - len(lines[i].lstrip()) <= step_indent), len(lines))
    block = lines[start:end]
    run = next(i for i, line in enumerate(block) if line.strip() == "run: |")
    indent = len(block[run + 1]) - len(block[run + 1].lstrip())
    return "\n".join(line[indent:] for line in block[run + 1:]) + "\n"


def names(workflow):
    return [line.strip()[len("- name: "):] for line in (WF / workflow).read_text().splitlines()
            if line.strip().startswith("- name: ")]


@pytest.fixture
def tree(tmp_path):
    (tmp_path / "scripts").mkdir()
    shutil.copy(ROOT / "scripts" / "audit_gate.sh", tmp_path / "scripts" / "audit_gate.sh")
    return tmp_path


def run(tree, workflow, name, scanner=True, **env):
    if scanner:
        d = tree / ".sdk" / "builder"
        d.mkdir(parents=True, exist_ok=True)
        (d / "audit.sh").write_text(SCANNER)
    args = tree / "args"
    args.unlink(missing_ok=True)
    p = subprocess.run(["bash", "-c", step(workflow, name)], check=False, cwd=tree, capture_output=True, text=True,
                       env={**os.environ, "STUB_ARGS": str(args), **env}, timeout=60)
    got = args.read_text().split("\n")[:-1] if args.exists() else None
    return p.returncode, p.stdout + p.stderr, got


@pytest.mark.parametrize("rc", [0, 1, 2, 3])
def test_warn_mode_publishes_whatever_the_scanner_says(tree, rc):
    code, out, got = run(tree, "publish.yml", STEP, RUNTIME_AUDIT_MODE="warn", STUB_RC=str(rc))
    assert code == 0, out
    assert got == ["runtime/requirements.txt", "runtime", "warn", "build"]


@pytest.mark.parametrize("rc", [1, 2, 3])
def test_fail_mode_stops_publication(tree, rc):
    code, out, _ = run(tree, "publish.yml", STEP, RUNTIME_AUDIT_MODE="fail", STUB_RC=str(rc))
    assert code == 1, out
    assert f"audit.sh exited {rc} in fail mode" in out


def test_a_missing_scanner_fails_in_fail_mode_only(tree):
    code, out, _ = run(tree, "publish.yml", STEP, scanner=False, RUNTIME_AUDIT_MODE="fail")
    assert code == 1 and "nothing can audit in fail mode" in out
    code, out, _ = run(tree, "publish.yml", STEP, scanner=False, RUNTIME_AUDIT_MODE="warn")
    assert code == 0 and "not audited (warn mode)" in out


def test_the_audit_runs_before_anything_is_pushed():
    order = names("publish.yml")
    audit = order.index(STEP)
    for pushed in ("bdh-app-runtime", "bdh-gateway", "bdh-supervisor", "Move latest"):
        assert audit < order.index(pushed), pushed
    text = (WF / "publish.yml").read_text()
    assert "RUNTIME_AUDIT_MODE: warn" in text


def test_ci_runs_the_same_gate(tree):
    code, out, got = run(tree, "ci.yml", "Audit runtime/requirements.txt", STUB_RC="1")
    assert code == 0, out
    assert got == ["runtime/requirements.txt", "runtime", "warn", "build"]
