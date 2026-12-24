# syntax=docker/dockerfile:1
# Multi-stage build: compile the Go binary, run it in a scratch image as a
# non-root user. The SQLite driver (modernc.org/sqlite) is pure Go, so
# CGO_ENABLED=0 works and no runtime libs are needed.

# Base images are pinned by digest (the tag is kept for readability); bump both
# together, e.g. `docker buildx imagetools inspect golang:1.27-alpine`.
FROM --platform=$BUILDPLATFORM golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
# VERSION is stamped into the binary (`rampart version`); RUN_TESTS=1 runs the
# Go tests inside the build. Tests are off by default so a deploy never depends
# on test flakiness — CI (.github/workflows/ci.yml) runs them on every push.
ARG VERSION=dev
ARG RUN_TESTS=0
# Cross-compile natively (no emulation): the final stage is scratch, so the
# build stage always runs on the build host and only GOOS/GOARCH change.
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# tests use testdata/ (fixtures + golden) at BUILD time only; the runtime image
# gets no sample data and no samples/ — real configs are uploaded by users
RUN if [ "$RUN_TESTS" = "1" ]; then go test ./...; fi
# timetzdata embeds the zone database so TZ works in the scratch image
RUN CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH:-amd64} go build -trimpath -tags timetzdata \
      -ldflags="-s -w -X main.version=${VERSION}" -o /out/rampart ./cmd/rampart \
 && mkdir -p /data /backups && chown 65534:65534 /data /backups

FROM scratch
ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="Rampart" \
      org.opencontainers.image.description="Multi-vendor firewall config review" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.licenses="MIT"
COPY --from=build /out/rampart /rampart
COPY --from=build /src/web /app/web
# /data keeps its 65534 ownership when a named volume is first mounted there
# (COPY resets ownership, hence --chown)
COPY --from=build --chown=65534:65534 /data /data
# empty mount point for scheduled backups (FW_BACKUP_DIR=/backups), same ownership reasoning
COPY --from=build --chown=65534:65534 /backups /backups
USER 65534:65534
WORKDIR /app
VOLUME ["/data"]
EXPOSE 8000
# Listen address is env-driven (the flag -addr still overrides it); the
# healthcheck follows the same variable and probes loopback for wildcards.
# Publish the port on loopback unless a reverse proxy sits in front.
ENV FW_ADDR=0.0.0.0:8000
# Default data directory for every command, so `docker exec rampart /rampart
# list-users` and `load-demo` hit the volume without repeating -data /data.
ENV FW_DATA=/data
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["/rampart", "healthcheck"]
ENTRYPOINT ["/rampart"]
CMD ["serve", "-data", "/data", "-web", "/app/web"]
