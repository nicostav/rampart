# Operations

## Networking

Compose project, service, container and image are all called `rampart`.

By default the app listens on `127.0.0.1:8000` only, in host networking mode
(`FW_NETWORK_MODE=host`), which also works in restricted sandboxes without
bridge networking. On a normal Docker host you can use the bridge network
instead; the matching settings are in `.env.example` (`FW_NETWORK_MODE=bridge`,
`FW_ADDR=0.0.0.0:8000` inside the container, `FW_BIND` as the host side of the
published port).

State (SQLite DB + uploaded configs) lives in the named volume
`rampart_data` (`data` in docker-compose.yml, mounted at `/data`).

The container is read-only, drops all capabilities, has memory/process limits
and a healthcheck (`docker compose ps` shows `healthy`; the probe is the
unauthenticated `GET /healthz`, which only checks that the database answers).

### Reaching it from other devices

Pick one.

**A. Your own reverse proxy.** The proxy talks plain HTTP to the app (and may
terminate TLS itself). Make the app reachable for it and trust it:

```bash
FW_ADDR=0.0.0.0:8000              # or one interface address (host mode)
FW_TRUSTED_PROXIES=192.168.1.10   # your proxy's IP/CIDR
```

Without `FW_TRUSTED_PROXIES` the app ignores `X-Forwarded-*` and sees every
client as the proxy. With it, the real client IP is used for the login rate
limit and the audit trail, and an `X-Forwarded-Proto: https` from the proxy
makes the session cookie `Secure` and enables HSTS. Do not expose port 8000
directly to untrusted networks: it is plain HTTP.

**B. Bundled Caddy.** `docker compose --profile tls up -d` adds a Caddy
container that terminates TLS and proxies to the app; only Caddy listens on the
network (443, and 80 for the redirect), the app stays on loopback. The
certificate mode is `RAMPART_TLS` in `.env`:

| `RAMPART_TLS` | Certificate | Needs |
|---|---|---|
| `internal` (default) | Caddy's local CA | any name/IP in `RAMPART_HOST`; clients trust the CA root once |
| `acme` | Let's Encrypt | a public DNS name in `RAMPART_HOST`, ports 80/443 reachable from the internet |
| `file` | your own | `./certs/fullchain.pem` and `./certs/privkey.pem` |

Caddy's root certificate for `internal` mode is in the `caddy-data` volume:
`docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt .` and
import it into the OS/browser trust store of each device. Ports can be changed
with `RAMPART_HTTP_PORT` / `RAMPART_HTTPS_PORT`. Caddy runs in the same network
mode as the app; in bridge mode also set `RAMPART_UPSTREAM=rampart:8000` and
`FW_TRUSTED_PROXIES` to the bridge network's range
(`docker network inspect rampart_default`).

### Client IP behind a proxy

The login rate limit and the audit trail use the TCP peer address. The
`X-Forwarded-For` header is **ignored unless the peer is a trusted proxy**
(otherwise any client could pick its own IP and bypass the limiter). The
right-most hop that is not itself a trusted proxy is taken as the client. The
compose default for `FW_TRUSTED_PROXIES` is `127.0.0.1`, which is what the
bundled Caddy in host mode connects from.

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
docker compose stop rampart && docker run --rm -v rampart_data:/data -v "$PWD":/backup alpine tar czf /backup/fw-data.tgz /data && docker compose start rampart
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
