# Releasing

Images are published to Docker Hub (`nicostav/rampart`) and mirrored to GHCR
(`ghcr.io/<owner>/rampart`), `linux/amd64` + `linux/arm64`, by
`.github/workflows/release.yml` when a version tag is pushed.

## One-time setup

- GitHub environment `release` (Settings → Environments): required reviewer =
  you, deployment branches and tags limited to tags `v*`.
  - secret `DOCKERHUB_TOKEN`: Docker Hub access token with Read & Write scope
    only (no Delete), created for GitHub Actions;
  - variable `DOCKERHUB_USERNAME`.
- Tag ruleset for `v*`: only maintainers may create tags; no deletion or update.
- After the first release, make the GHCR package public (Packages → package
  settings → visibility).
- The weekly scan (`.github/workflows/scheduled-scan.yml`) needs no setup. Docker
  Hub pulls are anonymous because the repository is public.

## Cut a release

1. Make sure `main` is green (`fmt-vet`, `test`, `static-analysis`, `docs`, `js`,
   `docker` incl. the Trivy scan), and skim `README.md` and `AGENTS.md` for claims
   that are no longer true (the `docs` job only catches broken links and paths).
2. In `CHANGELOG.md` rename `## [Unreleased]` to `## [1.2.3] - YYYY-MM-DD`, add a fresh
   empty `## [Unreleased]` above it, and merge that. The section becomes the
   GitHub release notes.
3. `git tag -s v1.2.3 && git push origin v1.2.3`
4. The workflow builds both architectures without secrets, scans them (HIGH/CRITICAL
   with a fix fail the release), waits for your approval of the `release`
   environment, then pushes the scanned tarballs and merges them into one
   multi-arch manifest on both registries, and finally creates the GitHub release
   with the changelog section as notes (`scripts/release-notes.py`; the job fails
   if the section is missing or empty). Pre-release tags are marked as such and may
   use the `Unreleased` section.

`v1.2.3` publishes `1.2.3`, `1.2` and `latest`. A pre-release such as
`v1.2.3-rc1` publishes only `1.2.3-rc1`. Per-arch tags (`1.2.3-amd64`,
`1.2.3-arm64`) are also left on both registries.

## Security rebuilds

Base images are pinned by digest. Dependabot opens pull requests for the
Dockerfile digests, Go modules and the pinned actions; merge them and release
again. The Trivy image digest (`TRIVY_IMAGE` in the three workflows) is not
covered by Dependabot: bump it by hand now and then. A failing weekly scan is
the signal to rebuild. Accepted findings go in `.trivyignore`, each with a
comment explaining why.
