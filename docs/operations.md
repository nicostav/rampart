# Operations

## Running the image

The image is the product: it listens on `0.0.0.0:8000` inside the container
(`FW_ADDR`), keeps all state in the volume mounted at `/data` and has its own
healthcheck (`docker ps` shows `healthy`; the probe is the unauthenticated
`GET /healthz`, which only checks that the database answers). How you run it,
and what sits in front of it, is up to you.

### Configuration (environment variables)

| Variable | Default | Meaning |
|---|---|---|
| `FW_ADMIN_PASSWORD` | – | creates the admin user on first start (min. 8 characters); ignored once users exist |
| `FW_ADMIN_NAME` | `admin` | name of that admin user |
| `FW_ADDR` | `0.0.0.0:8000` (image) | listen address inside the container |
| `FW_TRUSTED_PROXIES` | none | comma-separated IPs/CIDRs of reverse proxies whose `X-Forwarded-*` is trusted |
| `TZ` | `UTC` | time zone for logs and timestamps |

### docker run

```bash
docker run -d --name rampart --restart unless-stopped \
  -p 127.0.0.1:8000:8000 -v rampart_data:/data \
  -e FW_ADMIN_PASSWORD='choose-a-password' \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  --memory 1g --pids-limit 256 \
  rampart:latest
```

The hardening flags (read-only root, no capabilities, limits) are not part of
the image and have to be passed by whoever runs it. State (SQLite DB + uploaded
configs) lives in the named volume `rampart_data`.

### Docker Compose

[`docker-compose.yml`](../docker-compose.yml) is an example of the same thing:
loopback port, volume, hardening, `.env` for the variables. It uses
`RAMPART_IMAGE` (default `rampart:latest`), so build or pull the image first.
For development, [`compose.dev.yaml`](../compose.dev.yaml) builds from the
checkout and switches to host networking, which also works in sandboxes without
Docker bridge networking:

```bash
docker compose -f docker-compose.yml -f compose.dev.yaml up -d --build
```

### Reaching it from other devices

Rampart serves plain HTTP. Without a proxy, keep the port on loopback and use
an SSH tunnel or VPN when you need remote access; the session cookie and the
uploaded configs are otherwise sent in clear text.

For a normal setup put a reverse proxy (Caddy, nginx, Traefik, ...) in front.
It talks plain HTTP to the app and may terminate TLS. Tell the app which proxy
to trust:

```bash
-e FW_TRUSTED_PROXIES=192.168.1.10   # your proxy's IP/CIDR, as narrow as possible
```

Without `FW_TRUSTED_PROXIES` the app ignores `X-Forwarded-*` and sees every
client as the proxy. With it, the real client IP is used for the login rate
limit and the audit trail, and an `X-Forwarded-Proto: https` from the proxy
makes the session cookie `Secure` and enables HSTS. Choosing and configuring
the proxy and the trusted range is the operator's job; do not publish port 8000
directly on untrusted networks. Proxies should allow request bodies up to
64 MB (uploads) and a few minutes of response time.

### Example: Caddy

[`deploy/caddy/compose.yaml`](../deploy/caddy/compose.yaml) is a ready-made
stack with Caddy in front of the image (needs Docker bridge networking). Only
Caddy publishes ports (443, and 80 for the redirect); the app is not reachable
from outside. The proxy has a fixed address on a private network, which is the
only address the app trusts. The variables are listed at the top of that file;
the certificate mode is `RAMPART_TLS`:

| `RAMPART_TLS` | Certificate | Needs |
|---|---|---|
| `internal` (default) | Caddy's local CA | any name/IP in `RAMPART_HOST`; clients trust the CA root once |
| `acme` | Let's Encrypt | a public DNS name in `RAMPART_HOST`, ports 80/443 reachable from the internet |
| `file` | your own | `deploy/caddy/certs/fullchain.pem` and `privkey.pem` |

Caddy's root certificate for `internal` mode is in the `caddy-data` volume:
`docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt .` (run in
`deploy/caddy`) and import it into the OS/browser trust store of each device.
This stack and the one above both name their container `rampart`: run one or
the other. Its data lives in its own volume (`rampart-caddy_data`).

### Client IP behind a proxy

The login rate limit and the audit trail use the TCP peer address. The
`X-Forwarded-For` header is **ignored unless the peer is a trusted proxy**
(otherwise any client could pick its own IP and bypass the limiter). The
right-most hop that is not itself a trusted proxy is taken as the client.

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
docker stop rampart && docker run --rm -v rampart_data:/data -v "$PWD":/backup alpine tar czf /backup/fw-data.tgz /data && docker start rampart
# reset everything (all users, firewalls, uploads), then start it again as above
docker rm -f rampart && docker volume rm rampart_data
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
  `go test ./...`, still works. It only builds (`--no-push`); no image is
  published yet. Publishing on tags needs a registry, its secrets and the repo
  marked trusted in Woodpecker.

## Testing the image locally

`scripts/smoke.sh` builds the image (with `go test` inside the build) and runs
it as a user would, with `docker run` and the hardening flags, no compose and no
proxy: health, login, upload and audit of a sample config, and persistence and
first-start-only admin creation across a restart. It cleans up its own
container and volume. `SMOKE_IMAGE=<image>` skips the build, `SMOKE_NETWORK=bridge`
publishes the port instead of host networking (the default, which also works in
sandboxes), `SMOKE_PORT` changes the port.

By hand, behind a proxy: start the Caddy example, then check that the
client IP in the audit trail is yours (and not the proxy's), and that the
session cookie is `Secure` and `Strict-Transport-Security` is present over
HTTPS.
