#!/usr/bin/env bash
# Runs the browser tests (e2e/*.test.mjs) against the app image and the demo data.
#
#   scripts/e2e.sh                         # build rampart:e2e, start it, load the demo, run the tests
#   E2E_IMAGE=rampart:ci scripts/e2e.sh    # test an existing image, skip the build
#   E2E_ONLY=audit scripts/e2e.sh          # only the test files whose name contains "audit"
#
# Everything runs in Docker: the app image and the official Playwright image
# (headless Chromium). Host networking is used like in scripts/smoke.sh so it
# also works in sandboxes without bridge networking and on CI runners. Needs:
# docker, network access for the first pull of the Playwright image and for
# `npm install playwright` inside the container. Nothing is written on the host.
# Prints how long each phase took.
set -euo pipefail

cd "$(dirname "$0")/.."

# The npm package version must equal the image's (the browsers in the image
# belong to exactly one Playwright version); same default as scripts/screenshots.sh.
PLAYWRIGHT_VERSION="${PLAYWRIGHT_VERSION:-1.50.0}"
PLAYWRIGHT_IMAGE="${PLAYWRIGHT_IMAGE:-mcr.microsoft.com/playwright:v${PLAYWRIGHT_VERSION}-noble}"
PORT="${E2E_PORT:-18950}"
IMAGE="${E2E_IMAGE:-}"
ONLY="${E2E_ONLY:-}"
NAME="rampart-e2e-$$"
VOL="rampart-e2e-data-$$"
PASS="e2e-pw-$$"

cleanup() {
  docker rm -f "$NAME" >/dev/null 2>&1 || true
  docker volume rm "$VOL" >/dev/null 2>&1 || true
}
trap cleanup EXIT

t0=$SECONDS
phase() { printf '   (%ss)\n' "$((SECONDS - t0))"; t0=$SECONDS; }

if [ -z "$IMAGE" ]; then
  IMAGE="rampart:e2e"
  echo "== build $IMAGE"
  docker build --network=host -t "$IMAGE" . >/dev/null
  phase
fi

echo "== start app on 127.0.0.1:$PORT"
docker run -d --name "$NAME" --network host -e "FW_ADDR=127.0.0.1:${PORT}" \
  -v "$VOL":/data -e FW_ADMIN_PASSWORD="$PASS" -e TZ=UTC \
  --read-only --cap-drop ALL --security-opt no-new-privileges "$IMAGE" >/dev/null
for _ in $(seq 1 30); do
  [ "$(docker inspect -f '{{.State.Health.Status}}' "$NAME" 2>/dev/null || true)" = healthy ] && break
  sleep 2
done
[ "$(docker inspect -f '{{.State.Health.Status}}' "$NAME")" = healthy ] || { docker logs "$NAME" | tail -5; exit 1; }
echo "== load demo data"
docker exec "$NAME" /rampart load-demo >/dev/null
phase

echo "== run tests (Playwright $PLAYWRIGHT_VERSION)"
docker run --rm --network host --ipc host \
  -e BASE="http://127.0.0.1:${PORT}" -e PASS="$PASS" -e ONLY="$ONLY" \
  -e PLAYWRIGHT_VERSION="$PLAYWRIGHT_VERSION" \
  -v "$PWD/e2e":/e2e:ro -w /e2e "$PLAYWRIGHT_IMAGE" \
  sh -c 'mkdir -p /tmp/run && cp -r /e2e/. /tmp/run/ && cd /tmp/run \
    && npm install --no-save --no-audit --no-fund "playwright@${PLAYWRIGHT_VERSION}" >/dev/null \
    && node --test --test-concurrency=2 --test-reporter=spec $(ls *${ONLY}*.test.mjs)'
phase
echo "== e2e passed"
