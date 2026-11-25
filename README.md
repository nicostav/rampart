# Rampart — firewall config review

Upload firewall config exports per firewall through a multi-user web UI (Go,
login required) and get the derived network visualized with filterable
policy/object/VPN tables, a rule-based audit of each config, and end-to-end
paths through the IPsec tunnels between firewalls.

Supported vendors (pick one per firewall in the UI; the CLI auto-detects per
site unless forced with `-v`):

| Vendor | Input |
|--------|-------|
| `fortigate` | FortiOS `show …` exports (`.txt`) + optional GUI policy list JSON (hit counters) |
| `mikrotik` | RouterOS `/export` text (`.rsc`) + optional counters JSON |
| `pfsense` | pfSense `config.xml` backup (`.xml`) + optional counters JSON (matched by rule `tracker`) |
| `opnsense` | OPNsense `config.xml` backup (`.xml`) + optional counters JSON (matched by rule `tracker`) |

`pfsense` and `opnsense` share one parser (`internal/vendors/bsd*.go`, both
forks use the same XML config schema) and are registered as two vendors; the
XML root element (`<pfsense>` vs `<opnsense>`) drives auto-detection. IPsec
phase-2 selectors become cross-site tunnels like for the other vendors;
OpenVPN servers render under the SSL-VPN card, OPNsense WireGuard under
WireGuard.

Each vendor parser lives in `internal/vendors/<name>.go` and normalizes its
export into the same data model (`internal/model`), so the web UI and the
cross-site tunnel/path analysis (`internal/fwanalysis`) work unchanged —
including mixed-vendor pairs (e.g. FortiGate HQ ↔ MikroTik branch). Add a new
vendor by creating `internal/vendors/<name>.go` with `Build(files, counters)` +
`Sniff(text)` and registering it via `vendors.Register` in `init()`.

## Run with Docker (recommended for the server)

Everything runs in a container; the Go binary never runs on the host directly.
State (SQLite DB + uploaded configs) lives in the named volume `fwreview_fw-data`
(declared as `fw-data` in docker-compose.yml, mounted at `/data`).

```bash
# 1. set the admin password once (first start creates the admin automatically)
cp .env.example .env   # then edit FW_ADMIN_PASSWORD

# 2. start — plain compose, one file, works on any Docker host
docker compose up -d
# -> http://<server>:8000/   (logs: docker compose logs -f fwreview)
```

Networking defaults to host mode (`FW_NETWORK_MODE=host`, app on host port 8000 via
`FW_ADDR`), which also works in restricted sandboxes without bridge networking.
On a normal host you can switch to the default bridge network + port mapping in `.env`:
`FW_NETWORK_MODE=bridge` + `FW_BIND=8000:8000` (or `127.0.0.1:8000:8000` for localhost-only).
In bridge mode the app listens on container port 8000 and `ports:` does the mapping.
For internet exposure, an optional nginx TLS proxy is included (profile `proxy`,
bridge mode only — see Operations).

The image contains **no sample data** — real configs are uploaded per firewall
through the UI/API. (`testdata/` fixtures are used only at build time by the tests.)

## CLI (local, no server)

```bash
go run ./cmd/fwreview parse -s HQ samples/mt_hq.rsc -s BR samples/mt_branch.rsc   # print data.json payload
go run ./cmd/fwreview parse -c samples/mt_hq.rsc --build-only                     # write web/static/data.json
go run ./cmd/fwreview parse -c router.rsc -v mikrotik                             # force vendor
go run ./cmd/fwreview parse -s HQ samples/pf_hq.xml -s BR samples/opnsense_branch.xml   # pfSense ↔ OPNsense S2S
go run ./cmd/fwreview audit -s HQ samples/mt_hq.rsc                               # config audit (findings)
go run ./cmd/fwreview audit -c samples/fgt_hq.txt --json --fail-on high           # JSON + CI exit code (non-zero on high or worse)
```

## Config audit

Every parsed firewall can be audited against a configurable rule set
(policy hygiene, unused objects, zones, VPN crypto, and CIS-style device
settings like management services / admin trusthost). The rules are **data**:
the built-in set is embedded (`internal/audit/rules.default.yaml`); to
override, extend or disable rules at runtime, place a `rules.yaml` in the
data volume (`/data/rules.yaml`, i.e. the `fwreview_fw-data` volume) — entries
merge by `key` over the defaults (`enabled: false` disables, `severity`/`params`
override) and are hot-reloaded without restart. In the server the Audit
section of the review UI reads `GET /api/firewalls/<id>/audit`; the CLI has
`fwreview audit` (same rules). Findings never enter `data.json` (the golden
contract is unchanged).

MikroTik notes: parse a RouterOS `/export` (Winbox/WebFig "Download", or
`/export file=…` on the CLI). Zones are interface/interface-list names plus one
`ipsec:<peer/group>` pseudo-zone per tunnel-mode IPsec policy; services are
synthesized from `protocol`/`dst-port`; an optional counters JSON (list of
`{"comment"|"action", "bytes"}` rows) is matched by comment, else by rule order.
Synthetic example exports are in `samples/` (repo only, not in the image).

Additional FortiGate sections such as `firewall vip`, `firewall ippool`,
`firewall service group` or `firewall address6` are used when present.

## Operations

- **Backup**: everything lives in the `fwreview_fw-data` volume (`/data`): `fw-reviewer.db`
  (users/sessions/firewalls/audit) + `uploads/<firewall_id>/`. Back up with
  `docker compose stop fwreview && docker run --rm -v fwreview_fw-data:/data -v "$PWD":/backup alpine tar czf /backup/fw-data.tgz /data && docker compose start fwreview`.
- **Reset everything** (all users, firewalls, uploads): `docker compose down -v && docker compose up -d`.
- **Logs**: `docker compose logs -f fwreview`. Audit trail (logins, uploads, deletes) is in the `audit` table.
- **TLS** (bridge mode only): uncomment the `nginx` service in docker-compose.yml,
  put `fullchain.pem` + `privkey.pem` into `./certs/`, then
  `FW_NETWORK_MODE=bridge docker compose --profile proxy up -d` (listens on 443, see the nginx.conf header).

## CI (Forgejo + Woodpecker)

Pipelines live in `.woodpecker/` and run on every push and pull request — all steps
execute in containers, nothing is installed on the host. Enable the repo once in the
Woodpecker app (ci.disroot.org); it registers the Forgejo webhook automatically.

- `lint.yaml` — `gofmt -l .` (must be empty), `go vet ./...`, `go build ./...`,
  `go test ./...` (golden tests included) in `golang:1.27-alpine`, plus
  `node --check` on the vanilla JS in `node:22-alpine`.
- `docker-build.yaml` — builds the Docker image with **kaniko** (no privileged
  Docker-in-Docker service needed, so it works on untrusted repos) to prove the
  Dockerfile (which runs `go test ./...` at image build time) still works. It only
  builds (`--no-push`) — deployment is unchanged: `docker compose up -d` on the server
  builds from the checkout. To publish images to the Forgejo registry on tags instead,
  push to `git.disroot.org/nicostav/rampart` with registry secrets (that variant needs
  the repo marked trusted in Woodpecker).

## What you get

- **Overview** (two or more sites):
  - Tiles: reachable zone pairs, how many of them allow any service, how many paths are
    not fully logged, and tunnel policies without a counterpart.
  - Map of the sites joined through the tunnel. Each arrow is a zone pair that is reachable
    end to end; red means any service is allowed.
  - Table of end-to-end paths: effective source and destination, effective services,
    and the policy on each firewall. Policy links open the site view with that policy
    highlighted.
  - List of tunnel policies that only one of the two firewalls allows.
- **Site view** (one tab per site):
  - **Network map**: zones/interfaces from the policies, their subnets and the address
    objects used in each zone. Arrows are the allowed zone-to-zone flows; the number is
    the policy count, red arrows include policies with service `ALL`. Hover for
    IPs/ranges, click a zone or an arrow to filter the policy table. ⚠ marks objects
    used on a zone whose subnets they are not part of.
  - **Policies**: in evaluation order with a plain-language summary, zones, objects,
    services, users, NAT, logging, traffic and findings. Searchable (also by IP),
    filterable by zone and finding, sortable.
  - **Address objects**: type, value, zone, usage.
  - **VPN**: IPsec phase 1/2 (including the peer site), SSL-VPN settings,
    authentication rules and portals.

## How the network is derived

- **Zones** = all `srcintf`/`dstintf` values in the policies.
- **Zone subnets**:
  - internal zones: `interface-subnet` objects used with that zone;
  - IPsec zones: the phase 2 remote selector;
  - `ssl.root`: the SSL-VPN tunnel pool.
- **Hit counters** from the JSON are attached by row order and only if action, log
  setting and service count match for every policy.
- **Tunnels between sites** are matched when one site's local phase 2 selector overlaps
  the other site's remote selector and vice versa.
- **End-to-end path** = an outgoing tunnel policy on the sending firewall combined with
  an incoming tunnel policy on the receiving firewall, where the intersection of:
  - both policies' source and destination addresses,
  - the phase 2 selectors of both sides,
  - the source and destination zone subnets,
  - both policies' ports
  is not empty.
  - All combinations are listed; shadowing by first-match order is not modelled.
    Because all tunnel policies are *accept*, this does not change reachability.
- Values not in the export (e.g. VIPs such as `WAN_111.7`, service group `Windows AD`)
  are marked as "not contained in the export".
