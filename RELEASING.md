# Releasing

Images are published to Docker Hub (`nicostav/rampart`, `linux/amd64` +
`linux/arm64`) by `.woodpecker/publish.yaml` when a version tag is pushed.

## One-time setup

- Woodpecker secrets `registry_user` and `registry_token` (Docker Hub access
  token, Read & Write only), restricted to the `tag` event.
- Woodpecker cron `weekly-scan` (repo → Settings → Crons, e.g. `0 6 * * 1`) for
  `.woodpecker/scan.yaml`, which scans the published `latest` image.

## Cut a release

1. Make sure `main` is green (`lint`, `docker-build` incl. the Trivy scan).
2. `git tag -s v1.2.3 && git push origin v1.2.3`
3. The pipeline builds both architectures, scans them (HIGH/CRITICAL with a
   fix fail the release), pushes, and merges the multi-arch manifest.

`v1.2.3` publishes `1.2.3`, `1.2` and `latest`. A pre-release such as
`v1.2.3-rc1` publishes only `1.2.3-rc1`. Per-arch tags (`1.2.3-amd64`,
`1.2.3-arm64`) are also left on Docker Hub.

## Security rebuilds

Base images are pinned by digest, so patches arrive only when you bump the
digests (Dockerfile + `.woodpecker/*.yaml`) and release again. A failing weekly
scan is the signal to do that. Accepted findings go in `.trivyignore`, each
with a comment explaining why.
