"""m4_verify's remote command under REAL sudo: the dummy password must never reach stdout, stderr or
evidence, whether sudo asks for it, doesn't (NOPASSWD), or holds cached credentials.

Needs root and sudo, with the users tools/m4_verify/sudo_check.sh creates; skipped anywhere else
(run that script on a Docker host: it builds a throwaway container and runs this file in it).
"""
import importlib.util
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

TOOLS = Path(__file__).resolve().parents[1] / "tools" / "m4_verify"
DUMMY = os.environ.get("M4_SUDO_DUMMY", "")

pytestmark = pytest.mark.skipif(
    not (DUMMY and os.geteuid() == 0 and shutil.which("sudo") and shutil.which("runuser")),
    reason="real-sudo harness only (tools/m4_verify/sudo_check.sh)")


def _load(name):
    spec = importlib.util.spec_from_file_location(name, TOOLS / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


D = _load("m4_verify")
SITE = D.Site("mi", "hub", "10.0.0.10")
# Stands in for m4_verify_host.py: a valid snapshot naming who ran it.
FAKE_HOST = ("import json, os, sys\n"
             "print(json.dumps({'label': sys.argv[2], 'host': sys.argv[1], 'taken_utc': 't',"
             " 'verification': {}, 'summary': {'euid': os.geteuid()}}))\n")


def as_user(user, command, data):
    """What sshd does: the login user's shell runs the command string, stdin = the stream."""
    return subprocess.run(["runuser", "-u", user, "--", "sh", "-c", command], input=data,
                          capture_output=True, timeout=60)


def clean(p):
    blob = p.stdout + p.stderr
    return DUMMY.encode() not in blob and DUMMY[:8].encode() not in blob


def ok(p):
    assert p.returncode == 0, (p.returncode, p.stderr[-300:])
    doc = json.loads(p.stdout)
    assert doc["summary"]["euid"] == 0 and doc["label"] == "after-mi"
    return doc


def test_password_required():
    p = as_user("pwuser", D.REMOTE, D.payload(DUMMY, SITE, "after", FAKE_HOST))
    ok(p)
    assert clean(p)


def test_nopasswd_the_line_reaches_python_and_is_dropped():
    p = as_user("npuser", D.REMOTE, D.payload(DUMMY, SITE, "after", FAKE_HOST))
    ok(p)
    assert clean(p)


def test_cached_credentials():
    """With a valid cached timestamp sudo wouldn't ask; -k makes it ask anyway, and even without -k the
    line would only reach BOOT."""
    assert as_user("cacheuser", "sudo -S -p '' -v", (DUMMY + "\n").encode()).returncode == 0
    assert as_user("cacheuser", "sudo -n true", b"").returncode == 0          # the cache is really warm
    p = as_user("cacheuser", D.REMOTE, D.payload(DUMMY, SITE, "after", FAKE_HOST))
    ok(p)
    assert clean(p)
    no_k = D.REMOTE.replace("sudo -S -k ", "sudo -S ", 1)
    assert as_user("cacheuser", "sudo -n true", b"").returncode == 0
    p = as_user("cacheuser", no_k, D.payload(DUMMY, SITE, "after", FAKE_HOST))
    ok(p)
    assert clean(p)


def test_wrong_password_fails_without_running_or_leaking():
    p = as_user("pwuser", D.REMOTE, D.payload("not-" + DUMMY, SITE, "after", FAKE_HOST))
    assert p.returncode != 0 and p.stdout == b"" and clean(p) and b"not-" not in p.stderr


def test_the_failing_script_shows_only_the_fixed_line():
    p = as_user("npuser", D.REMOTE, D.payload(DUMMY, SITE, "after", "raise ValueError(open('/etc/shadow').read())\n"))
    assert p.returncode == 98 and clean(p)
    assert p.stderr.decode().strip() == f"{D.ERR_TAG} ValueError at line 3"


def test_evidence_and_printed_output_through_main(tmp_path, monkeypatch):
    monkeypatch.setattr(D, "HOST_SCRIPT", tmp_path / "fake_host.py")
    D.HOST_SCRIPT.write_text(FAKE_HOST)
    users = {"mi": "pwuser", "sp": "npuser"}

    def runner(argv, input=None, capture_output=True, timeout=None):
        if argv[0] != "ssh":                                   # the secret lookup
            return subprocess.CompletedProcess(argv, 0, (DUMMY + "\n").encode(), b"")
        return as_user(users[argv[-2].split("-")[1]], argv[-1], input)

    lines = []
    env = {"BDH_VERIFY_SITES": "mi=h-mi=10.0.0.10;sp=h-sp=10.0.0.11", "BDH_VERIFY_SUDO": "x",
           "BDH_SECRETS_CMD": "fake"}
    out = tmp_path / "ev"
    assert D.main(["--label", "after", "--out-dir", str(out)], env=env, runner=runner, out=lines.append) == 0
    files = sorted(out.iterdir())
    assert [f.name for f in files] == ["m4-after-mi.json", "m4-after-sp.json"]
    blob = "\n".join(lines) + "".join(f.read_text() for f in files)
    assert DUMMY not in blob and DUMMY[:8] not in blob


def test_control_the_old_command_leaks_under_nopasswd():
    """Negative control: the command 317900d shipped (no -k, script straight from stdin) echoes the
    password in a SyntaxError under NOPASSWD, so this harness would catch a regression."""
    old = DUMMY + "\n" + "import sys\nsys.argv = ['x', '10.0.0.10', 'after-mi']\n" + FAKE_HOST
    p = as_user("npuser", "sudo -S -p '' python3 -", old.encode())
    assert p.returncode != 0 and not clean(p)
