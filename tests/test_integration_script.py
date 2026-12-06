"""scripts/integration.sh refuses bad settings and a nearly full disk (exit 2) before running."""
import os
import shutil
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "integration.sh"
SOCK = "/var/run/docker.sock"

pytestmark = pytest.mark.skipif(sys.platform == "win32" or not shutil.which("sh"), reason="needs a POSIX sh")


def _run(tmp_path, env=None, docker=None):
    """Run the script with a fake ``docker`` first on PATH (it records each call)."""
    bin_ = tmp_path / "bin"
    bin_.mkdir(exist_ok=True)
    fake = bin_ / "docker"
    fake.write_text(textwrap.dedent(docker or """\
        #!/bin/sh
        echo "$*" >> "$(dirname "$0")/calls"
        exit 99
        """))
    fake.chmod(0o755)
    full = {k: v for k, v in os.environ.items()
            if k not in ("BDH_MIN_FREE_GB", "DOCKER_HOST", "DOCKER_CONTEXT")}
    full["PATH"] = f"{bin_}{os.pathsep}{full.get('PATH', '')}"
    full.update(env or {})
    proc = subprocess.run(["sh", str(SCRIPT)], env=full, capture_output=True, text=True, timeout=30)
    calls = (bin_ / "calls").read_text().splitlines() if (bin_ / "calls").exists() else []
    return proc, calls


@pytest.mark.parametrize("value", ["abc", "-1", "1.5", "10000", "999999999999999999999", " 3", "3 "])
def test_bad_min_free_gb_is_refused_before_docker(tmp_path, value):
    proc, calls = _run(tmp_path, {"BDH_MIN_FREE_GB": value})
    assert proc.returncode == 2, proc.stderr
    assert "BDH_MIN_FREE_GB must be a whole number of GiB from 0 to 9999" in proc.stderr
    assert calls == []


@pytest.mark.parametrize("env", [{"DOCKER_HOST": "tcp://192.0.2.1:2375"},
                                 {"DOCKER_HOST": "unix:///run/user/1000/docker.sock"},
                                 {"DOCKER_CONTEXT": "remote"}])
def test_another_daemon_is_refused_before_docker(tmp_path, env):
    proc, calls = _run(tmp_path, env)
    assert proc.returncode == 2, proc.stderr
    assert "is not supported: the suite mounts /var/run/docker.sock" in proc.stderr
    assert calls == []


FAKE = """\
    #!/bin/sh
    echo "$*" >> "$(dirname "$0")/calls"
    case "$1" in
        info) echo "{FAKE_SEC}" ;;
        run) printf 'Filesystem 1024-blocks Used Available Capacity Mounted on\\n'
             printf '/dev/x 100 50 {FAKE_FREE} 50%% /v\\n' ;;
        *) exit 99 ;;
    esac
    """

needs_sock = pytest.mark.skipif(not os.path.exists(SOCK), reason=f"needs {SOCK} to exist")


def _fake(sec="[name=seccomp,profile=builtin]", free_kb="1048576"):
    return FAKE.replace("{FAKE_SEC}", sec).replace("{FAKE_FREE}", free_kb)


@needs_sock
def test_rootless_is_refused(tmp_path):
    proc, calls = _run(tmp_path, docker=_fake(sec="[name=rootless]"))
    assert proc.returncode == 2, proc.stderr
    assert "rootless Docker is not supported" in proc.stderr


@needs_sock
@pytest.mark.parametrize("free_kb, need", [("1048575", "1"), ("0", "3"), ("2097152", "3")])
def test_too_little_space_is_refused(tmp_path, free_kb, need):
    proc, calls = _run(tmp_path, {"BDH_MIN_FREE_GB": need}, docker=_fake(free_kb=free_kb))
    assert proc.returncode == 2, proc.stderr
    assert "GiB free for Docker volumes (need" in proc.stderr
    # Measured in an anonymous volume that --rm removes; never a named one.
    run = [c for c in calls if c.startswith("run ")]
    assert run == ["run --rm --network none -v /v python:3.13 df -Pk /v"]
    assert not [c for c in calls if c.startswith("volume")]


@needs_sock
@pytest.mark.parametrize("free_kb", ["", "lots"])
def test_unreadable_df_is_refused(tmp_path, free_kb):
    proc, _ = _run(tmp_path, docker=_fake(free_kb=free_kb))
    assert proc.returncode == 2, proc.stderr
    assert "couldn't read free space from df" in proc.stderr


@needs_sock
def test_enough_space_goes_on_to_the_suite(tmp_path):
    proc, calls = _run(tmp_path, {"BDH_MIN_FREE_GB": "1"}, docker=_fake(free_kb="1048576"))
    assert "GiB free" not in proc.stderr
    # The suite itself ran next (the fake prints nothing for it; its args span lines).
    assert calls[:2] == ["info -f {{.SecurityOptions}}", "run --rm --network none -v /v python:3.13 df -Pk /v"]
    assert calls[2].startswith("run --rm --network host"), calls
