# Operations

## Networking

Networking defaults to host mode (`FW_NETWORK_MODE=host`, app on host port 8000
via `FW_ADDR`), which also works in restricted sandboxes without bridge
networking. On a normal host, switch to the bridge network in `.env`:
`FW_NETWORK_MODE=bridge` + `FW_BIND=8000:8000` (or `127.0.0.1:8000:8000` for
localhost-only). In bridge mode the app listens on container port 8000 and
`ports:` does the mapping.

State (SQLite DB + uploaded configs) lives in the named volume
`fwreview_fw-data` (`fw-data` in docker-compose.yml, mounted at `/data`).

## TLS

Bridge mode only. Uncomment the `nginx` service in docker-compose.yml, put
`fullchain.pem` + `privkey.pem` into `./certs/`, then:

```bash
FW_NETWORK_MODE=bridge docker compose --profile proxy up -d   # listens on 443, see the nginx.conf header
```

### Client IP behind a proxy

The login rate limit and the audit trail use the TCP peer address. The
`X-Forwarded-For` header is **ignored unless the peer is a trusted proxy**
(otherwise any client could pick its own IP and bypass the limiter). When
fronting the app with nginx, set the proxy's address range in `.env`:

```bash
FW_TRUSTED_PROXIES=172.16.0.0/12   # comma-separated CIDRs/IPs; find yours with: docker network inspect fwreview_default
```

The right-most hop that is not itself a trusted proxy is taken as the client.

## Limits

Uploads are limited per request (64 MB), per file (32 MB), per firewall
(50 files, 128 MB in total) and per non-admin user (100 firewalls); a review
covers at most 20 firewalls. Exceeding a limit returns HTTP 413 or 429 with a
message. The limits are constants in `internal/server/handlers.go`.

## Backup and reset

Everything lives in the volume: `fw-reviewer.db` (users, sessions, firewalls,
audit trail) and `uploads/<firewall_id>/`.

```bash
# backup
docker compose stop fwreview && docker run --rm -v fwreview_fw-data:/data -v "$PWD":/backup alpine tar czf /backup/fw-data.tgz /data && docker compose start fwreview
# reset everything (all users, firewalls, uploads)
docker compose down -v && docker compose up -d
```

Logins, uploads and deletes are recorded in the `audit` table.

## CI (Forgejo + Woodpecker)

Pipelines live in `.woodpecker/` and run on every push and pull request; all
steps execute in containers. Enable the repo once in the Woodpecker app
(ci.disroot.org); it registers the Forgejo webhook automatically.

- `lint.yaml`: `gofmt -l .` (must be empty), `go vet ./...`, `go build ./...`,
  `go test ./...` (golden tests included) in `golang:1.27-alpine`, plus
  `node --check` on the vanilla JS in `node:22-alpine`.
- `docker-build.yaml`: builds the image with kaniko (no privileged
  Docker-in-Docker needed) to prove the Dockerfile, which runs
  `go test ./...`, still works. It only builds (`--no-push`). To publish to the
  Forgejo registry on tags, push to `git.disroot.org/nicostav/rampart` with
  registry secrets; that variant needs the repo marked trusted in Woodpecker.
