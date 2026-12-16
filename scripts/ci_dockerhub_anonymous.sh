#!/usr/bin/env bash
# CI only: make every Docker Hub pull anonymous (BlackDiamondHub#582).
#
# GitHub's hosted runner images ship ~/.docker/config.json with a built-in
# Docker Hub login. Docker Hub rejects it at times ("401 incorrect username or
# password", then "429 too many failed login attempts"), which fails every
# pull from docker.io while anonymous pulls keep working. So: log out of each
# Docker Hub entry, then fail unless none is left in auths, credHelpers or the
# credsStore. A config that can't be read fails too. Run it as the first step
# after checkout, before anything pulls from Docker Hub (service containers
# start before any step, so they use mirror.gcr.io instead).
#
# The same file is in BlackDiamondHub and bdh-supervisor; keep them equal.
set -euo pipefail
exec python3 - "$@" <<'EOF'
import json
import os
import subprocess
import sys

DEFAULT = "https://index.docker.io/v1/"
cfg_dir = os.environ.get("DOCKER_CONFIG") or os.path.join(os.path.expanduser("~"), ".docker")
path = os.path.join(cfg_dir, "config.json")


def fail(msg):
    print(f"::error::{msg}", file=sys.stderr)
    sys.exit(1)


def is_hub(key):
    host = str(key).lower().split("://", 1)[-1].split("/", 1)[0]
    return host == "docker.io" or host.endswith(".docker.io")


def load():
    if not os.path.exists(path):
        return {}  # no config at all: the client pulls anonymously
    try:
        with open(path, encoding="utf-8") as f:
            cfg = json.load(f)
    except (OSError, ValueError) as e:
        fail(f"can't read {path}: {e}")
    if not isinstance(cfg, dict):
        fail(f"{path} is not a JSON object")
    for key in ("auths", "credHelpers"):
        if not isinstance(cfg.get(key, {}), dict):
            fail(f"{path}: {key} is not an object")
    store = cfg.get("credsStore")
    if store is not None and not isinstance(store, str):
        fail(f"{path}: credsStore is not a string")
    return cfg


def stored(cfg):
    store = cfg.get("credsStore")
    if not store:
        return set()
    try:
        r = subprocess.run([f"docker-credential-{store}", "list"],
                           capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as e:
        fail(f"credsStore {store!r} can't be listed: {e}")
    if r.returncode:
        fail(f"credsStore {store!r} can't be listed (exit {r.returncode})")
    try:
        listed = json.loads(r.stdout or "{}")
    except ValueError:
        fail(f"credsStore {store!r} listed something that isn't JSON")
    if not isinstance(listed, dict):
        fail(f"credsStore {store!r} listed something that isn't an object")
    return {k for k in listed if is_hub(k)}


def hub_entries(cfg):
    return ({k for k in cfg.get("auths") or {} if is_hub(k)}
            | {k for k in cfg.get("credHelpers") or {} if is_hub(k)}
            | stored(cfg))


for server in sorted(hub_entries(load()) | {DEFAULT}):
    r = subprocess.run(["docker", "logout", server], capture_output=True, text=True)
    if r.returncode:
        fail(f"docker logout {server} failed: {r.stderr.strip()}")

left = hub_entries(load())
if left:
    fail("a Docker Hub login is still configured after logout: " + ", ".join(sorted(left)))
print(f"Docker Hub pulls are anonymous ({path})")
EOF
