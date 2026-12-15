#!/usr/bin/env bash
# Local smoke test for the Rampart image: build it, run it the way a user would
# (docker run, hardened flags, no compose, no proxy) and exercise the main paths.
#
#   scripts/smoke.sh                  # build rampart:smoke, then test it
#   SMOKE_IMAGE=rampart:dev scripts/smoke.sh   # test an existing image, skip the build
#   SMOKE_NETWORK=bridge scripts/smoke.sh      # publish the port instead of host networking
#   SMOKE_PORT=18900 scripts/smoke.sh
#
# Host networking is the default because it also works in sandboxes without
# bridge networking. Needs: docker, curl. Nothing is installed on the host and
# only the container/volume created here are removed afterwards.
set -euo pipefail

cd "$(dirname "$0")/.."

PORT="${SMOKE_PORT:-18800}"
NETWORK="${SMOKE_NETWORK:-host}"
IMAGE="${SMOKE_IMAGE:-}"
NAME="rampart-smoke-$$"
VOL="rampart-smoke-data-$$"
PASS="smoke-test-pw-$$"
JAR="$(mktemp)"
BASE="http://127.0.0.1:${PORT}"
fails=0

cleanup() {
  docker rm -f "$NAME" >/dev/null 2>&1 || true
  docker volume rm "$VOL" >/dev/null 2>&1 || true
  rm -f "$JAR"
}
trap cleanup EXIT

ok()   { printf '  ok    %s\n' "$1"; }
fail() { printf '  FAIL  %s\n' "$1"; fails=$((fails + 1)); }
check() { # check <description> <command...>
  local d="$1"; shift
  if "$@" >/dev/null 2>&1; then ok "$d"; else fail "$d"; fi
}
code() { curl -s -o /dev/null -w '%{http_code}' "$@" || true; }

start() {
  local netargs=()
  if [ "$NETWORK" = host ]; then
    netargs=(--network host -e "FW_ADDR=127.0.0.1:${PORT}")
  else
    netargs=(-p "127.0.0.1:${PORT}:8000")
  fi
  docker run -d --name "$NAME" "${netargs[@]}" \
    -v "$VOL":/data \
    -e FW_ADMIN_PASSWORD="$PASS" \
    --read-only --cap-drop ALL --security-opt no-new-privileges \
    --memory 1g --pids-limit 256 \
    "$IMAGE" >/dev/null
}

wait_healthy() {
  local s=""
  for _ in $(seq 1 30); do
    s="$(docker inspect -f '{{.State.Health.Status}}' "$NAME" 2>/dev/null || true)"
    [ "$s" = healthy ] && return 0
    sleep 2
  done
  echo "    last health status: ${s:-none}"; docker logs "$NAME" 2>&1 | tail -5
  return 1
}

login() {
  curl -s -o /dev/null -w '%{http_code}' -c "$JAR" -H 'Content-Type: application/json' \
    -d "{\"name\":\"admin\",\"password\":\"${PASS}\"}" "$BASE/api/login" || true
}

if [ -z "$IMAGE" ]; then
  IMAGE="rampart:smoke"
  echo "== build $IMAGE (with go test)"
  docker build --network=host --build-arg RUN_TESTS=1 -t "$IMAGE" . >/dev/null
fi

echo "== start container (network: $NETWORK, port: $PORT)"
start
check "becomes healthy" wait_healthy

echo "== unauthenticated"
[ "$(code "$BASE/login.html")" = 200 ] && ok "login page served" || fail "login page served"
[ "$(code "$BASE/healthz")" = 200 ] && ok "/healthz" || fail "/healthz"
[ "$(code "$BASE/api/firewalls")" = 401 ] && ok "API requires a session" || fail "API requires a session"
[ "$(code -H 'Content-Type: application/json' -d '{"name":"admin","password":"wrong-password"}' "$BASE/api/login")" = 401 ] \
  && ok "wrong password rejected" || fail "wrong password rejected"

echo "== authenticated"
[ "$(login)" = 200 ] && ok "admin login (created from FW_ADMIN_PASSWORD)" || fail "admin login"
FW_JSON="$(curl -s -b "$JAR" -H 'Content-Type: application/json' \
  -d '{"name":"smoke-fw","vendor":"mikrotik"}' "$BASE/api/firewalls" || true)"
FW_ID="$(printf '%s' "$FW_JSON" | sed -n 's/.*"id":"\([^"]*\)".*/\1/p')"
[ -n "$FW_ID" ] && ok "create firewall ($FW_ID)" || fail "create firewall: $FW_JSON"
if [ -n "$FW_ID" ]; then
  [ "$(code -b "$JAR" -F "file=@samples/mt_hq.rsc" "$BASE/api/firewalls/$FW_ID/upload")" = 200 ] \
    && ok "upload samples/mt_hq.rsc" || fail "upload samples/mt_hq.rsc"
  [ "$(code -b "$JAR" "$BASE/api/firewalls/$FW_ID/data")" = 200 ] && ok "parsed data" || fail "parsed data"
  [ "$(code -b "$JAR" "$BASE/api/firewalls/$FW_ID/audit")" = 200 ] && ok "audit findings" || fail "audit findings"
fi

echo "== palo alto (panos) upload"
PA_JSON="$(curl -s -b "$JAR" -H 'Content-Type: application/json' \
  -d '{"name":"smoke-panos","vendor":"panos"}' "$BASE/api/firewalls" || true)"
PA_ID="$(printf '%s' "$PA_JSON" | sed -n 's/.*"id":"\([^"]*\)".*/\1/p')"
[ -n "$PA_ID" ] && ok "create panos firewall ($PA_ID)" || fail "create panos firewall: $PA_JSON"
if [ -n "$PA_ID" ]; then
  [ "$(code -b "$JAR" -F "file=@samples/panos_hq.xml" "$BASE/api/firewalls/$PA_ID/upload")" = 200 ] \
    && ok "upload samples/panos_hq.xml" || fail "upload samples/panos_hq.xml"
  curl -s -b "$JAR" "$BASE/api/firewalls/$PA_ID/data" | grep -q '"vendor":"panos"' \
    && ok "parsed as panos" || fail "parsed as panos"
  curl -s -b "$JAR" "$BASE/api/firewalls/$PA_ID/audit" | grep -q 'panos-admin-default' \
    && ok "panos audit rules ran" || fail "panos audit rules ran"
  curl -s -b "$JAR" "$BASE/api/firewalls/$PA_ID/data" | grep -q 'SYNTHETIC0PSK' \
    && fail "panos secrets leaked into the data" || ok "panos secrets redacted"
fi

echo "== demo data (load-demo / remove-demo)"
docker exec "$NAME" /fwreview load-demo -data /data >/dev/null 2>&1 \
  && ok "load-demo" || fail "load-demo"
DEMO_LIST="$(curl -s -b "$JAR" "$BASE/api/firewalls" || true)"
printf '%s' "$DEMO_LIST" | grep -q 'Valdoran HQ' && ok "demo firewalls listed" || fail "demo firewalls listed"
DEMO_ID="$(printf '%s' "$DEMO_LIST" | sed -n 's/.*"id":"\([^"]*\)","name":"Valdoran HQ".*/\1/p')"
if [ -n "$DEMO_ID" ]; then
  curl -s -b "$JAR" "$BASE/api/firewalls/$DEMO_ID/data" | grep -q '"vendor":"fortigate"' \
    && ok "demo firewall parses" || fail "demo firewall parses"
fi
docker exec "$NAME" /fwreview load-demo -data /data 2>&1 | grep -q 'already exists' \
  && ok "load-demo is idempotent" || fail "load-demo is idempotent"
docker exec "$NAME" /fwreview remove-demo -data /data >/dev/null 2>&1 \
  && ok "remove-demo" || fail "remove-demo"
curl -s -b "$JAR" "$BASE/api/firewalls" | grep -q 'Valdoran HQ' \
  && fail "demo firewalls gone after remove-demo" || ok "demo firewalls gone after remove-demo"

echo "== restart keeps data, ignores FW_ADMIN_PASSWORD"
docker restart "$NAME" >/dev/null
check "healthy again after restart" wait_healthy
[ "$(login)" = 200 ] && ok "login after restart" || fail "login after restart"
if [ -n "$FW_ID" ]; then
  curl -s -b "$JAR" "$BASE/api/firewalls" | grep -q "$FW_ID" \
    && ok "firewall persisted in the volume" || fail "firewall persisted in the volume"
fi
docker logs "$NAME" 2>&1 | grep -q 'FW_ADMIN_PASSWORD is ignored' \
  && ok "second start ignores FW_ADMIN_PASSWORD" || fail "second start ignores FW_ADMIN_PASSWORD"

echo
if [ "$fails" -eq 0 ]; then echo "smoke test passed"; else echo "smoke test: $fails check(s) failed"; exit 1; fi
