#!/usr/bin/env bash
# CI only: replace the runner's Docker Engine with $DOCKER_VERSION from Docker's
# apt repo (Ubuntu noble) and wait until the daemon answers.
#
# docker.service allows 3 starts a minute (StartLimitBurst=3). On a fresh runner
# the engine was started at boot seconds earlier, the package scripts restart
# it, and a containerd.io upgrade bounces containerd under it, so one more
# `systemctl restart docker` could hit the limit and fail with "Job for
# docker.service failed". So: stop the engine before the install, leave the
# runner's containerd.io alone, clear the start counter, then start once.
set -euo pipefail
want=${DOCKER_VERSION:?set DOCKER_VERSION}

diag() {
  echo "::group::docker diagnostics"
  systemctl status docker.service docker.socket containerd.service --no-pager || true
  sudo journalctl -u docker.service -u docker.socket -u containerd.service --no-pager -o short-precise -n 200 || true
  echo "::endgroup::"
}
# rc is assigned inside the trap string.
# shellcheck disable=SC2154
trap 'rc=$?; [ "$rc" -eq 0 ] || diag; exit "$rc"' EXIT

sudo install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/ubuntu/gpg | sudo gpg --dearmor --yes -o /etc/apt/keyrings/docker.gpg
echo "deb [arch=amd64 signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu noble stable" \
  | sudo tee /etc/apt/sources.list.d/docker.list >/dev/null
sudo apt-get update -q
# Capture first, then pick: awk quitting early would SIGPIPE apt-cache (141 under pipefail).
madison=$(apt-cache madison docker-ce)
v=$(awk -v want="$want" '!f && $3 ~ ("^5:" want "-") {print $3; f=1}' <<<"$madison")
test -n "$v" || { echo "docker-ce $want not in the apt repo"; exit 1; }
sudo apt-get remove -y moby-engine moby-cli moby-buildx moby-containerd moby-runc 2>/dev/null || true

sudo timeout 90 systemctl stop docker.socket docker.service
sudo systemctl reset-failed docker.service docker.socket || true
# containerd.io is not named: the runner's copy satisfies docker-ce (apt pulls
# it in only if it is missing), so it isn't upgraded and restarted mid-install.
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y --allow-downgrades \
  "docker-ce=$v" "docker-ce-cli=$v" docker-buildx-plugin
sudo systemctl reset-failed docker.service docker.socket || true
# Bounded: docker.service has TimeoutStartSec=0, so an unbounded start can hang.
sudo timeout 90 systemctl start docker.socket docker.service

ready=
for _ in $(seq 1 30); do
  if timeout 10 docker info >/dev/null 2>&1; then ready=1; break; fi
  sleep 2
done
test -n "$ready" || { echo "dockerd did not answer docker info"; exit 1; }
got=$(timeout 10 docker version -f '{{.Server.Version}}')
echo "Docker server $got, containerd $(containerd --version | awk '{print $3}')"
test "$got" = "$want"
