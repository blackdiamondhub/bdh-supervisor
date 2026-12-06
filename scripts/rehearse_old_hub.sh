#!/bin/sh
# Rehearse the "old hub + new supervisor" pairing (plan §3.4): the gateway
# built by scripts/build.sh against a real hub image that has no
# gateway.egress_report op yet, for BDH_REHEARSAL_MINUTES (15).
#
#   BDH_SDK=../bdh-sdk bash scripts/build.sh && sh scripts/rehearse_old_hub.sh
#
# HUB_IMAGE defaults to the Mercer Island hub image on GHCR. The hub runs on
# the host network (as on the hubs) with its broker on 172.17.0.1:$port, next
# to a throwaway Postgres; both are removed afterwards. Like integration.sh it
# changes the host firewall, so run it on a throwaway host (builder.mi).
set -eu
cd "$(dirname "$0")/.."

hub_image="${HUB_IMAGE:-ghcr.io/blackdiamondhub/blackdiamondhub/blackdiamondhub:mercerisland}"
port="${BDH_REHEARSAL_HUB_PORT:-18199}"
minutes="${BDH_REHEARSAL_MINUTES:-15}"
pg=bdh-rehearsal-pg
hub=bdh-rehearsal-hub

cleanup() {
    docker rm -f "$hub" "$pg" >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM
cleanup

docker pull -q "$hub_image" >/dev/null
echo "rehearse: hub image $hub_image $(docker image inspect -f '{{.Id}}' "$hub_image")"
echo "rehearse: hub revision $(docker image inspect -f '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$hub_image")"

docker run -d --name "$pg" -e POSTGRES_PASSWORD=rehearsal postgres:13 >/dev/null
pg_ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$pg")
for _ in $(seq 1 60); do
    docker exec "$pg" pg_isready -q -U postgres && break
    sleep 1
done

docker run -d --name "$hub" --network host \
    -e DJANGO_SECRET_KEY="rehearsal-$(od -An -tx1 -N16 /dev/urandom | tr -d ' \n')" \
    -e DB_NAME=postgres -e DB_HOST="$pg_ip" -e DB_USER=postgres -e DB_PASSWORD=rehearsal \
    -e ALLOWED_HOSTS=192.168.1.199 -e PORT=18000 \
    -e BROKER_BIND=172.17.0.1 -e BROKER_PORT="$port" -e APP_PORTS=0 -e MCP_PORT=0 -e BDH_MDNS=off \
    "$hub_image" >/dev/null
for i in $(seq 1 120); do
    code=$(curl -s -o /dev/null -w '%{http_code}' -X POST "http://172.17.0.1:$port/_broker/rpc/hub.brand" || true)
    [ "$code" = 403 ] && break
    [ "$i" = 120 ] && { docker logs --tail 50 "$hub"; echo "rehearse: the hub never answered"; exit 2; }
    sleep 2
done
echo "rehearse: hub broker on 172.17.0.1:$port answers an unknown token with $code"

status=0
docker run --rm --network host --pid host --cap-add SYS_PTRACE -v /var/run/docker.sock:/var/run/docker.sock \
    -v "$PWD":/src -w /src \
    -e BDH_DOCKER_TESTS=1 -e BDH_TEST_IMAGES=dist/images.json \
    -e BDH_TEST_SUPERVISOR_IMAGE="${SUPERVISOR_IMAGE:-bdh-supervisor:test}" \
    -e BDH_TEST_GATEWAY_IMAGE="${GATEWAY_IMAGE:-bdh-gateway:test}" \
    -e BDH_REHEARSAL_HUB_PORT="$port" -e BDH_REHEARSAL_MINUTES="$minutes" \
    -e BDH_REHEARSAL_REPORT=dist/rehearsal.json \
    python:3.13 sh -c '
        pip install --quiet --root-user-action=ignore --require-hashes -r requirements-dev.txt \
        && pip install --quiet --root-user-action=ignore --no-deps \
            "$(grep -o "https://github.com/blackdiamondhub/bdh-sdk/releases/download/[^ ]*\.whl" runtime/requirements.in)" \
        && python -m pytest -m docker -s -p no:cacheprovider -o faulthandler_timeout=0 tests/test_rehearsal_old_hub.py' || status=$?

# What the hub saw: one audit row per refused report, and its log.
docker exec -w /app "$hub" /app/.venv/bin/python manage.py shell -c '
from broker.models import AuditEntry
from django.db.models import Min, Max, Count
q = AuditEntry.objects.filter(op="gateway.egress_report")
a = q.aggregate(n=Count("id"), first=Min("created"), last=Max("created"))
print("rehearse: hub audit rows for gateway.egress_report:", a["n"], "from", a["first"], "to", a["last"])
print("rehearse: details", sorted(set(q.values_list("app_id", "allowed", "detail"))))
times = list(q.order_by("created").values_list("created", flat=True))
print("rehearse: gaps between attempts (s)", [round((b - a).total_seconds()) for a, b in zip(times, times[1:])])
' || status=$?
echo "rehearse: hub log lines mentioning egress_report: $(docker logs "$hub" 2>&1 | grep -c egress_report || true)"
docker logs "$hub" 2>&1 | grep egress_report | tail -3 || true
exit "$status"
