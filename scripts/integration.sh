#!/bin/sh
# Run the Docker integration test: installs, upgrades, rolls back and probes
# the hello app, and enforces the memory budget. Needs scripts/build.sh first.
# The test runs in a container on the host network (and PID namespace, to
# measure PSS, hence also SYS_PTRACE) with the Docker socket, like the supervisor; it adds (and
# removes) host firewall rules.
set -eu
cd "$(dirname "$0")/.."

fail() { echo "integration.sh: $*" >&2; exit 2; }

# Settings first (no Docker needed to refuse them).
# A disk that fills up mid-run fails app starts with SQLite "disk I/O error"
# (WAL recovery can't grow the -shm file), so the run needs this much free.
min_gb="${BDH_MIN_FREE_GB:-3}"
case "$min_gb" in
    [0-9]|[0-9][0-9]|[0-9][0-9][0-9]|[0-9][0-9][0-9][0-9]) ;;
    *) fail "BDH_MIN_FREE_GB must be a whole number of GiB from 0 to 9999, not '$min_gb'" ;;
esac
# The suite drives the daemon behind /var/run/docker.sock (mounted below), so
# every docker command here must talk to that same daemon.
sock=/var/run/docker.sock
case "${DOCKER_HOST:-unix://$sock}" in
    "unix://$sock") ;;
    *) fail "DOCKER_HOST=$DOCKER_HOST is not supported: the suite mounts $sock, so it must run against that daemon" ;;
esac
case "${DOCKER_CONTEXT:-default}" in
    default) unset DOCKER_CONTEXT ;;
    *) fail "DOCKER_CONTEXT=$DOCKER_CONTEXT is not supported: the suite mounts $sock, so it must run against that daemon" ;;
esac

[ -S "$sock" ] || fail "no Docker socket at $sock (the suite needs the local daemon)"
export DOCKER_HOST="unix://$sock"
sec=$(docker info -f '{{.SecurityOptions}}') || fail "can't reach the Docker daemon at $sock"
case "$sec" in
    *rootless*) fail "rootless Docker is not supported (the suite adds host firewall rules)" ;;
esac

# Free space where that daemon keeps volumes (app data lives there), measured
# in an anonymous volume that --rm removes.
df_out=$(docker run --rm --network none -v /v python:3.13 df -Pk /v) \
    || fail "couldn't measure free space in a Docker volume (docker run ... df failed)"
free_kb=$(printf '%s\n' "$df_out" | awk 'NR==2 {print $4}')
case "$free_kb" in
    ''|*[!0-9]*) fail "couldn't read free space from df: $df_out" ;;
esac
free_gb=$((free_kb / 1048576))
if ! [ "$free_gb" -ge "$min_gb" ]; then
    fail "only ${free_gb} GiB free for Docker volumes (need ${min_gb}; BDH_MIN_FREE_GB)"
fi
echo "integration.sh: ${free_gb} GiB free for Docker volumes"
docker run --rm --network host --pid host --cap-add SYS_PTRACE -v /var/run/docker.sock:/var/run/docker.sock -v "$PWD":/src -w /src \
    -e BDH_DOCKER_TESTS=1 \
    -e BDH_TEST_IMAGES=dist/images.json \
    -e BDH_TEST_SUPERVISOR_IMAGE="${SUPERVISOR_IMAGE:-bdh-supervisor:test}" \
    -e BDH_TEST_GATEWAY_IMAGE="${GATEWAY_IMAGE:-bdh-gateway:test}" \
    -e BDH_TEST_NETEM_IMAGE="${NETEM_IMAGE:-bdh-test-netem:test}" \
    -e BDH_RSS_LIMIT_MB="${BDH_RSS_LIMIT_MB:-70}" \
    -e BDH_RSS_REPORT=dist/rss.json \
    -e BDH_TEST_RESTARTS="${BDH_TEST_RESTARTS:-10}" \
    python:3.13 sh -c '
        pip install --quiet --root-user-action=ignore --require-hashes -r requirements-dev.txt \
        && pip install --quiet --root-user-action=ignore --no-deps \
            "$(grep -o "https://github.com/blackdiamondhub/bdh-sdk/releases/download/[^ ]*\.whl" runtime/requirements.in)" \
        && python -m pytest -m docker -s -p no:cacheprovider "$@" tests/test_integration_docker.py' sh "$@"
