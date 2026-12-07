#!/usr/bin/env python3
"""Run m4_verify_host.py on one or more hub hosts and keep each JSON snapshot (see README.md).

Nothing here names a host or holds a secret:
  BDH_VERIFY_SITES   "key=ssh-destination=hub-lan-ipv4[=jump-host]" entries separated by ";"
  BDH_VERIFY_SUDO    the NAME of the secret holding the hosts' sudo password
  BDH_SECRETS_CMD    optional command that prints a secret for "get <name>"
                     (default: pwsh -NoProfile -File ~/.copilot/skills/secrets/sec.ps1)

  python tools/m4_verify/m4_verify.py --label before [--out-dir DIR]
  python tools/m4_verify/m4_verify.py --label after --compare before

Every field is checked before use. The remote command is a constant (``sudo -S -p '' python3 -``):
the password, then the host script with its two checked arguments, go over ssh's stdin, so nothing
is uploaded and nothing from the environment reaches a remote shell. A site whose ssh or script exits
non-zero, or whose output isn't the snapshot asked for, writes no evidence and makes the run fail.
"""
import argparse
import json
import os
import re
import shlex
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

HERE = Path(__file__).resolve().parent
HOST_SCRIPT = HERE / "m4_verify_host.py"
REMOTE = "sudo -S -p '' python3 -"
TIMEOUT = 600

KEY_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,15}$")
LABEL_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
_HOST = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,62})(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}))*"
HOST_RE = re.compile(rf"^{_HOST}$")
DEST_RE = re.compile(rf"^(?:[a-z_][a-z0-9_-]{{0,31}}@)?{_HOST}$")
IPV4_RE = re.compile(r"^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$")


class VerifyError(Exception):
    pass


@dataclass(frozen=True)
class Site:
    key: str
    dest: str
    ip: str
    jump: str = ""


def parse_sites(text):
    sites, keys = [], set()
    for entry in (text or "").split(";"):
        if not entry.strip():
            continue
        parts = entry.strip().split("=")
        if len(parts) not in (3, 4):
            raise VerifyError(f"site entry needs key=dest=ip[=jump]: {entry!r}")
        key, dest, ip, jump = (*parts, "")[:4]
        if not KEY_RE.match(key):
            raise VerifyError(f"bad site key {key!r}")
        if not DEST_RE.match(dest):
            raise VerifyError(f"bad ssh destination {dest!r}")
        if not IPV4_RE.match(ip):
            raise VerifyError(f"bad hub IPv4 {ip!r}")
        if jump and not DEST_RE.match(jump):
            raise VerifyError(f"bad jump host {jump!r}")
        if key in keys:
            raise VerifyError(f"site key {key!r} given twice")
        keys.add(key)
        sites.append(Site(key, dest, ip, jump))
    if not sites:
        raise VerifyError("BDH_VERIFY_SITES names no site")
    return sites


def check_label(label):
    if not LABEL_RE.match(label or ""):
        raise VerifyError(f"bad label {label!r} (use [A-Za-z0-9_-], up to 32)")
    return label


def ssh_argv(site):
    jump = ["-J", site.jump] if site.jump else []
    return ["ssh", "-o", "BatchMode=yes", *jump, "--", site.dest, REMOTE]


def payload(password, site, label, script):
    """What goes down ssh's stdin: the sudo password line, then the host script with its arguments
    set first (both checked; they can't leave the string literal)."""
    if "\n" in password or "\r" in password:
        raise VerifyError("the sudo password has a line break")
    argv = json.dumps(["m4_verify_host.py", site.ip, f"{label}-{site.key}"])
    return (password + "\n" + f"import sys\nsys.argv = {argv}\n" + script).encode()


def run_site(site, label, password, script, runner=subprocess.run):
    """The parsed snapshot, or VerifyError. Never returns a partial result."""
    try:
        p = runner(ssh_argv(site), input=payload(password, site, label, script), capture_output=True,
                   timeout=TIMEOUT)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise VerifyError(f"{site.key}: ssh didn't run: {type(exc).__name__}") from None
    if p.returncode != 0:
        err = (p.stderr or b"").decode("utf-8", "replace")
        err = " | ".join(line for line in err.splitlines()[-5:] if "sudo" not in line.lower())[-300:]
        raise VerifyError(f"{site.key}: exit {p.returncode}: {err}")
    try:
        doc = json.loads(p.stdout)
    except ValueError:
        raise VerifyError(f"{site.key}: the output isn't JSON") from None
    if not isinstance(doc, dict) or doc.get("label") != f"{label}-{site.key}" or doc.get("host") != site.ip \
            or not isinstance(doc.get("summary"), dict) or "verification" not in doc:
        raise VerifyError(f"{site.key}: the output isn't the snapshot asked for")
    return doc


def write_evidence(out_dir, label, key, doc):
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"m4-{label}-{key}.json"
    tmp = path.with_suffix(".json.part")
    tmp.write_text(json.dumps(doc, indent=1), encoding="utf-8")
    os.replace(tmp, path)
    return path


def compare(old, new):
    a, b = old.get("app_containers") or {}, new.get("app_containers") or {}
    changed = [f"{n} {a.get(n)} -> {b.get(n)}" for n in sorted(set(a) | set(b)) if a.get(n) != b.get(n)]
    return [f"app containers changed: {len(changed)}", *changed,
            f"gateway ids: {','.join(old.get('gateway_ids') or [])} -> {','.join(new.get('gateway_ids') or [])}"]


def secret(name, env=os.environ, runner=subprocess.run):
    if not re.match(r"^[A-Za-z0-9_.-]{1,64}$", name or ""):
        raise VerifyError("set BDH_VERIFY_SUDO to the secret's name")
    cmd = shlex.split(env["BDH_SECRETS_CMD"]) if env.get("BDH_SECRETS_CMD") else [
        "pwsh", "-NoProfile", "-File", str(Path.home() / ".copilot" / "skills" / "secrets" / "sec.ps1")]
    try:
        p = runner([*cmd, "get", name], capture_output=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise VerifyError(f"the secrets command didn't run: {type(exc).__name__}") from None
    value = (p.stdout or b"").decode().strip()
    if p.returncode != 0 or not value:
        raise VerifyError(f"the secrets command failed (exit {p.returncode})")
    return value


def main(argv=None, env=os.environ, runner=subprocess.run, out=print):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--label", required=True)
    ap.add_argument("--compare", default="")
    ap.add_argument("--out-dir", type=Path, default=Path.cwd() / "evidence")
    args = ap.parse_args(argv)
    try:
        label = check_label(args.label)
        if args.compare:
            check_label(args.compare)
        sites = parse_sites(env.get("BDH_VERIFY_SITES"))
        password = secret(env.get("BDH_VERIFY_SUDO"), env, runner)
    except VerifyError as exc:
        out(f"m4_verify: {exc}")
        return 2
    script = HOST_SCRIPT.read_text(encoding="utf-8")
    failed = 0
    for site in sites:
        try:
            doc = run_site(site, label, password, script, runner)
        except VerifyError as exc:
            out(f"== {site.key} FAILED, no evidence written: {exc}")
            failed += 1
            continue
        path = write_evidence(args.out_dir, label, site.key, doc)
        out(f"== {site.key} {doc.get('taken_utc')} -> {path}")
        out(json.dumps(doc["summary"], indent=1))
        if args.compare:
            old = args.out_dir / f"m4-{args.compare}-{site.key}.json"
            if old.exists():
                out("\n".join(compare(json.loads(old.read_text(encoding="utf-8")).get("summary") or {},
                                      doc["summary"])))
            else:
                out(f"(no {old.name} to compare with)")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
