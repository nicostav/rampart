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
| `FW_ADMIN_PASSWORD` | – | creates the first account (system admin, root) on first start (min. 8 characters); ignored once users exist |
| `FW_ADMIN_NAME` | `admin` | name of that account |
| `FW_ADDR` | `0.0.0.0:8000` (image) | listen address inside the container |
| `FW_DATA` | `/data` (image), `data` otherwise | data directory used by `serve` and the CLI commands; `-data` overrides it |
| `FW_TRUSTED_PROXIES` | none | comma-separated IPs/CIDRs of reverse proxies whose `X-Forwarded-*` is trusted |
| `FW_COOKIE_SECURE` | `auto` | `Secure` flag of the session cookie: `auto` (only when the request is HTTPS), `always` or `never`; see [Reaching it from other devices](#reaching-it-from-other-devices) |
| `FW_BACKUP_DIR` | unset | Directory for scheduled backups (separate volume recommended); unset = off; see [Scheduled backups](#scheduled-backups) |
| `TZ` | `UTC` | time zone of the server: log lines and the backup schedule time (`HH:MM`). The web UI shows timestamps in the browser's time zone; they are stored in UTC |

### Image and tags

Images are published on Docker Hub as `nicostav/rampart` for `linux/amd64` and
`linux/arm64` (Raspberry Pi 4/5 with a 64-bit OS); Docker picks the right one.

| Tag | Meaning |
|---|---|
| `1.2.3` | exact release, never changes: **pin this** |
| `1.2` | newest patch of that minor release |
| `latest` | newest stable release |
| `1.2.3-rc1` | pre-release, never becomes `latest` |
| `1.2.3-amd64`, `1.2.3-arm64` | single-architecture images behind `1.2.3` |

To update: pull the new tag, `docker rm -f rampart`, and run it again with the
same volume. State is in the volume, so nothing is lost. Releases are described in
[RELEASING.md](../RELEASING.md). The image can also be built from a checkout
(`docker build -t rampart:latest .`).

### docker run

```bash
docker run -d --name rampart --restart unless-stopped \
  -p 127.0.0.1:8000:8000 -v rampart_data:/data \
  -e FW_ADMIN_PASSWORD='choose-a-password' \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  --memory 1g --pids-limit 256 \
  nicostav/rampart:1.2.3   # a pinned version; or rampart:latest if built locally
```

The hardening flags (read-only root, no capabilities, limits) are not part of
the image and have to be passed by whoever runs it. State (SQLite DB + uploaded
configs) lives in the named volume `rampart_data`.

### Docker Compose

[`docker-compose.yml`](../docker-compose.yml) is an example of the same thing:
loopback port, volume, hardening, `.env` for the variables. It uses
`RAMPART_IMAGE` (default `rampart:latest`, i.e. a local build); set it to
`nicostav/rampart:1.2.3` to run the published image, or build locally first.
For development, [`compose.dev.yaml`](../compose.dev.yaml) builds from the
checkout and switches to host networking, which also works in sandboxes without
Docker bridge networking:

```bash
docker compose -f docker-compose.yml -f compose.dev.yaml up -d --build
```

The dev override also mounts a separate volume `rampart_backups` at `/backups` and
sets `FW_BACKUP_DIR=/backups`, so scheduled backups can be tried right away. The
image ships `/backups` owned by the container user, which is what makes a fresh
volume writable.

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

Over plain HTTP (the default when only the container runs) the session cookie
has no `Secure` flag and HSTS is not sent: a login still works, but anyone on the
network path can read the cookie. The server logs a warning at start while no
trusted proxy is configured. `FW_COOKIE_SECURE` controls the flag:

| Value | Cookie |
|---|---|
| `auto` (default) | `Secure` when the request is HTTPS: direct TLS, or `X-Forwarded-Proto: https` from a trusted proxy |
| `always` | always `Secure`, even if the proxy header is missing or the proxy is not listed; use behind a TLS proxy. Over plain HTTP the browser drops the cookie (Chrome and Firefox keep it for `localhost`, Safari and LAN addresses do not), so nobody can log in |
| `never` | never `Secure`, also behind a TLS proxy |

HSTS follows the real request, not this setting. With `always` and no
`FW_TRUSTED_PROXIES`, let the proxy send `Strict-Transport-Security`.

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

## Users, tenants and permissions

Firewalls belong to **tenants**. What someone may do depends on their role in
the firewall's tenant; a user can be a member of several tenants, with one role
in each.

| Role | Scope | May |
|---|---|---|
| **system admin** | platform | create/disable tenants and users, manage the members of any tenant, read the whole audit log. **No access to firewall data** unless they join a tenant |
| **tenant admin** | one tenant | everything an editor may, plus delete firewalls, manage the tenant's members, create users in it, read its audit log |
| **editor** | one tenant | everything a viewer may, plus create firewalls, upload configs, change the active config, rename |
| **viewer** | one tenant | review, audit findings, data (read-only) |

The system admin role is deliberately not a data role. A system admin who needs
to look at configs adds themself to the tenant (Tenants → Members → *Add me*):
that membership is visible to the tenant's admins, which cannot change or
remove it, and it is written to the audit log.

Rules worth knowing:

- Tenant admins add **existing users by their exact name** only; they cannot list
  or search other users, and a system admin's account looks like "no such user"
  to them. System admins create accounts anywhere; tenant admins only inside
  their own tenant.
- Accounts created by an admin, and accounts after a password reset, must choose
  their own password at the next sign-in (the API refuses everything else until
  they do). Resetting generates a random one-time password, shown once.
- Nothing can leave the platform without an administrator: the last active
  system admin and the last tenant admin of a tenant cannot be demoted, disabled,
  removed or deleted. Nobody can disable, demote, reset or delete their own
  account, and only the root account (the first one) can modify itself.
- Users who are not members of a firewall's tenant get the same "not found" as
  for a firewall that does not exist.

The first account created from `FW_ADMIN_PASSWORD` is system admin and root, and
also tenant admin of the tenant **Default**, so a single-user install works out
of the box (drop that membership for strict separation). Upgrading a database
from before tenants keeps everybody's access as it was: admins become system
admins (and tenant admins of every migrated tenant), firewalls owned by an admin
go to **Default**, and each other user gets a personal tenant (named after
them, they are its tenant admin) that receives their firewalls.

### Recovery from the command line

If nobody can sign in (forgotten password, the only admin disabled), use the CLI
inside the container. It works on the same database as the server, can run
while the server is up, applies the same rules (the last system admin cannot be
revoked) and logs to the audit trail as user `cli`. Passwords are read from the
environment, never from arguments:

```bash
docker exec rampart /rampart list-users
docker exec -e FW_NEW_PASSWORD='a-temporary-password' rampart \
  /rampart reset-password -name alice
docker exec rampart /rampart set-system-admin -name alice        # grant + enable
docker exec rampart /rampart set-system-admin -name alice -off   # revoke
```

`reset-password` revokes all sessions and forces a new password at the next
sign-in; it does not re-enable a disabled account, `set-system-admin` does.

## Demo data

A fresh installation is empty. `load-demo` creates the tenant "Demo" with
synthetic firewalls for each vendor, so you can try the network map, audit and flow tester without your own
exports. Select the three Valdoran firewalls, or Bern and Zurich, in one review to
see VPN links and end-to-end paths. The dual-stack pairs (FortiGate, MikroTik, pfSense with OPNsense, and PAN-OS: IPv4 and
IPv6 rules, tunnel selectors and routes) show the IPv6 analysis. The PAN-OS pairs are hand-written and
experimental, and the set shows the limits of the review as well as its features.

```bash
docker exec rampart /rampart load-demo
docker exec rampart /rampart remove-demo    # delete the tenant again
```

Every active system admin becomes tenant admin of "Demo" (a system admin has no
other firewall access). Later system admins are not added automatically: add them
under **Tenants**. Running `load-demo` again changes nothing while the tenant
exists. `load-demo` needs an existing system admin, so start the server once
first. `remove-demo` refuses to delete firewalls someone added to the tenant
themselves unless `-force` is given. All data is synthetic or scrubbed; the files live in
`internal/demo/files/` (copies of samples). `load-demo` does not add firewalls to a
Demo tenant that already exists: after an upgrade that adds demo firewalls, run
`remove-demo` and then `load-demo` again.

Two pairs are exports of lab devices (MikroTik RouterOS and OPNsense 26.x, secrets
and public addresses scrubbed) and show what the parsers read from a real device:
"MikroTik Lab (prefix delegation)" with its peer has a DHCPv6-delegated prefix
(`from-pool`) and a deliberately weak IPsec tunnel; "OPNsense Lab (VTI, client
pool)" with its peer has a delegated IPv6 prefix (DHCPv6 and a tracked interface), a
route-based tunnel (VTI), a remote-access connection with a client pool and
EAP, a transport-mode connection and a weak tunnel. Review each pair together to
see the connection, or open the lab firewall alone to see the warnings, the VPN
tab and the audit findings.

## Limits

Uploads are limited per request (64 MB), per file (32 MB), per firewall
(50 files, 128 MB in total) and per tenant (100 firewalls, shared by its
members); a review covers at most 20 firewalls. Exceeding a limit returns HTTP
413 or 429 with a message. The limits are constants in
`internal/server/handlers.go`.

## Backup and reset

Everything lives in the volume: `rampart.db` (users, sessions, firewalls,
audit trail), `uploads/<firewall_id>/` and `backups/` (the automatic copies of
the database made before a schema migration, see below; they hold password
hashes like the database).

```bash
# backup
docker stop rampart && docker run --rm -v rampart_data:/data -v "$PWD":/backup alpine tar czf /backup/fw-data.tgz /data && docker start rampart
# reset everything (all users, firewalls, uploads), then start it again as above
docker rm -f rampart && docker volume rm rampart_data
```

Back up before every update: the database is migrated on start. Before a
migration changes an existing database, Rampart copies it to
`backups/rampart-v<from>-before-v<to>.db` in the data volume (mode 0600; the
newest three copies are kept). The copy covers the database only, not
`uploads/`, and it sits in the same volume, so it does not replace a backup
taken outside. If the copy cannot be written (disk full, read-only volume), the
start fails with "refusing to migrate without a backup" and the database stays
untouched. A new installation has nothing to copy. To go back, stop the
container and replace `rampart.db` with the copy (delete `rampart.db-wal` and
`rampart.db-shm`), then start the previous image version. Backups hold
uploaded configs and password hashes; keep them as protected as the configs
themselves.

### Backup archive (CLI)

`rampart backup -dir DIR` (or `FW_BACKUP_DIR`) writes
`rampart-backup-<UTC time>.tar.gz` (mode 0600) containing a consistent snapshot of
`rampart.db`, every upload and a `manifest.json` with sizes and SHA-256 sums. It
can run while the server is up, e.g. `docker exec rampart /rampart backup -dir /backups`.
Snapshot and uploads are not taken at the same instant: a file deleted in
between leaves a database row without a file (restore reports it as a warning);
a file uploaded in between is an unreferenced extra. A failed run leaves no
partial archive and touches no older one. A directory on the same filesystem as
the data prints a warning, since it does not survive loss of that disk. The
archive holds all configs and password hashes, protect it accordingly.

Restoring an archive is described under [Restore](#restore).

### Scheduled backups

In the web UI this is the **Backups** tab of the admin page (system admins only).
With `FW_BACKUP_DIR` set (flag `-backup-dir`, ideally a separate volume or host
mount, e.g. `-v /srv/rampart-backups:/backups -e FW_BACKUP_DIR=/backups`),
`serve` writes the same archives on a schedule. Without it the feature is off and
switching it on is refused. Scheduling is on by default (daily at 03:00, 7 copies), so
setting `FW_BACKUP_DIR` is all it takes to start; an admin can switch it off. The location can only be set by the operator, never over
the API. System admins (and nobody else) manage it:

| Request | Meaning |
|---|---|
| `GET /api/admin/backup` | settings, last result, next run, running flag, `same_disk` warning, `alert` after 3 failures in a row |
| `PUT /api/admin/backup` | `enabled`, `interval` (`6h`, `daily`, `weekly`), `time` (`HH:MM`, server time zone `TZ`), `weekday` (0 = Sunday, weekly), `keep` (1-365, default 7); unset fields stay |
| `GET /api/admin/backups` | archives in the backup directory, newest first |
| `POST /api/admin/backups` | start a backup now (202; one at a time, at least 10 s apart) |

The next run is derived from the last successful backup, so a restart does not
trigger one; after downtime exactly one catch-up run happens. The first run after
setting the location is immediate. A failed run leaves older archives untouched and is retried
after an hour; pruning to `keep` archives happens only after a successful run.
Leftover `.partial` files from a crash are removed at start. Results appear in the
audit log as `backup-ok` / `backup-failed`.

In the compose examples `/backups` is the named volume `backups`, which lives on the
same disk as `data`; set `FW_BACKUP_SOURCE` (in `.env`) to a host directory on another
disk or a NAS mount, owned by uid 65534, to survive a disk failure. The panel warns
while both share a disk.

### Restore

#### From a backup archive (`rampart-backup-*.tar.gz`)

Restore only with the server stopped. `restore` checks layout, sizes, hashes,
schema version and database integrity before it touches anything. It refuses a
data directory that already has a database or uploads unless you pass `-force`,
which moves them to `<data>/pre-restore-<time>/` instead of deleting them.

```bash
docker stop rampart
# list the archives (the compose examples use the volume "backups"; with
# FW_BACKUP_SOURCE use that host path instead)
docker run --rm -v rampart_backups:/backups alpine ls -l /backups

# restore into the existing data volume, keeping what is there in pre-restore-*
docker run --rm -v rampart_data:/data -v rampart_backups:/backups \
  rampart:latest restore -force /backups/rampart-backup-<time>.tar.gz
# or into a new, empty volume (no -force needed): -v rampart_restored:/data

docker start rampart
```

Use the image you actually run (`docker inspect -f '{{.Config.Image}}' rampart`:
`rampart:dev`, `nicostav/rampart:<version>`, ...), not an old local `rampart:latest`.
An image without the `backup`/`restore` commands (older than this feature) just prints
the help text; `docker run --rm IMAGE version` shows what an image is. The volume names carry the compose project prefix, `docker volume ls` shows them.
With `docker run` the entrypoint is already `/rampart`, so the command starts at
`restore`. Check afterwards that you can log in and the firewalls list is complete.

#### From a volume tarball

For a tarball of the whole `data` volume (made with `tar czf fw-data.tgz /data`, see the top of this section):

```bash
docker rm -f rampart
docker volume rm rampart_data              # only if you want to replace the current data
docker volume create rampart_data
docker run --rm -v rampart_data:/data -v "$PWD":/backup alpine \
  sh -c 'cd / && tar xzf /backup/fw-data.tgz'   # the archive stores the paths as data/...
```

Then start the image with the same options as before and check that you can log
in and that the firewalls list is complete. If the restored data came from a newer
Rampart version than the one you start, use the newer image (an older one cannot
read a migrated database). Restore into the same image tag you backed up from
when in doubt.

Logins, uploads, deletes and all user, tenant and membership changes are
recorded in the `audit` table. System admins read it under **Audit log** (or
`GET /api/audit`); tenant admins see the events of their own tenants. Rows are
kept for a year or 100,000 entries, whichever is reached first.

## CI (GitHub Actions)

Workflows live in `.github/workflows/`; `ci` runs on pull requests and pushes to
`main`, `release` on version tags, `scheduled-scan` weekly. Every action is pinned
to a commit SHA and Dependabot keeps them current. Jobs run on GitHub-hosted
runners with a read-only `GITHUB_TOKEN`.

- `ci.yml`: six independent jobs (the status checks to require): `fmt-vet`
  (`gofmt -l .` must be empty, `go vet ./...`), `test` (`go test -race ./...`,
  golden tests included), `static-analysis` (staticcheck + govulncheck), `docs` (`scripts/check-docs.py`: broken
  Markdown links, missing repo paths, stale status text in `AGENTS.md`), `js`
  (`node --check` on every script in `web/static/`), and `docker` (builds the
  image, which proves the Dockerfile still works, then scans it with Trivy:
  HIGH/CRITICAL findings that have a fix fail the build). The server tests lower
  the scrypt cost in `internal/server/main_test.go`; a test pins the production
  value (2^15).
- `release.yml`: on a `v*` tag, builds amd64 and arm64 (Go cross-compiles; no
  emulation) in a job without secrets, scans both with Trivy, and only then, after
  approval of the `release` environment, pushes them to Docker Hub and GHCR and
  merges them into one multi-arch tag. Needs the environment secret
  `DOCKERHUB_TOKEN` and the variable `DOCKERHUB_USERNAME`.
- `scheduled-scan.yml`: a weekly Trivy scan of `nicostav/rampart:latest`. A failure
  means a new fixable CVE: bump the base image digests and release again.
  Accepted findings go in `.trivyignore` with a comment saying why.

See [RELEASING.md](../RELEASING.md) for how to cut a release.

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
