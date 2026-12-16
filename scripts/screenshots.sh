#!/usr/bin/env bash
# Regenerates the README screenshots in assets/ from the synthetic demo data.
#
#   scripts/screenshots.sh                  # build rampart:shots, start it, load the demo, shoot, clean up
#   SHOTS_IMAGE=rampart:dev scripts/screenshots.sh   # use an existing image, skip the build
#   SHOTS_OUT=/tmp/shots scripts/screenshots.sh      # write somewhere else than assets/
#
# Everything runs in Docker: the app image and the official Playwright image
# (headless Chromium). Host networking is used like in scripts/smoke.sh so it
# also works in sandboxes without bridge networking. Needs: docker, network
# access for the first pull of the Playwright image. The only things written on
# the host are the PNGs in the output directory.
#
# DRAFT: not yet run end to end. See scripts/screenshots/shoot.mjs for what is
# captured; the trace query there depends on the demo data.
set -euo pipefail

cd "$(dirname "$0")/.."

# The npm package version must equal the image's (the browsers in the image
# belong to exactly one Playwright version). Pin the image by digest once a
# known-good run exists (like the other base images).
PLAYWRIGHT_VERSION="${PLAYWRIGHT_VERSION:-1.50.0}"
PLAYWRIGHT_IMAGE="${PLAYWRIGHT_IMAGE:-mcr.microsoft.com/playwright:v${PLAYWRIGHT_VERSION}-noble}"
PORT="${SHOTS_PORT:-18900}"
IMAGE="${SHOTS_IMAGE:-}"
OUT="${SHOTS_OUT:-$PWD/assets}"
NAME="rampart-shots-$$"
VOL="rampart-shots-data-$$"
PASS="shots-pw-$$"

cleanup() {
  docker rm -f "$NAME" >/dev/null 2>&1 || true
  docker volume rm "$VOL" >/dev/null 2>&1 || true
}
trap cleanup EXIT

if [ -z "$IMAGE" ]; then
  IMAGE="rampart:shots"
  echo "== build $IMAGE"
  docker build --network=host -t "$IMAGE" . >/dev/null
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

echo "== shoot (Playwright, $PLAYWRIGHT_IMAGE)"
mkdir -p "$OUT"
docker run --rm --network host --ipc host \
  -e BASE="http://127.0.0.1:${PORT}" -e PASS="$PASS" -e OUT=/out \
  -e PLAYWRIGHT_VERSION="$PLAYWRIGHT_VERSION" \
  -v "$PWD/scripts/screenshots":/shots:ro -v "$OUT":/out \
  -w /shots "$PLAYWRIGHT_IMAGE" \
  sh -c 'mkdir -p /tmp/run && cp shoot.mjs /tmp/run/ && cd /tmp/run && npm install --no-save --no-audit --no-fund "playwright@${PLAYWRIGHT_VERSION}" >/dev/null && node shoot.mjs'

echo "== done: $OUT"
git status --short -- "$OUT" 2>/dev/null || true
