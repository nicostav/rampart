# Rampart

Rampart is a multi-user web app for reviewing firewall configurations. You
upload config exports per firewall; it derives the network (zones, flows,
address objects), lists policies, objects and VPNs in filterable tables, audits
the config against a rule set, and computes end-to-end paths through IPsec
tunnels between sites.

![Flows view: allowed traffic between zones as a Sankey diagram](assets/rampart-flows.png)

Every vendor is normalized into one data model, so the same views and the
cross-site analysis work for mixed pairs (e.g. FortiGate HQ ↔ MikroTik branch,
pfSense ↔ OPNsense). Nothing is pushed to or pulled from a device: you work
from exported files only.

| Vendor | Input |
|--------|-------|
| `fortigate` | FortiOS `show …` exports (`.txt`) + optional GUI policy list JSON (hit counters) |
| `mikrotik` | RouterOS `/export` text (`.rsc`) + optional counters JSON |
| `pfsense` | pfSense `config.xml` backup + optional counters JSON |
| `opnsense` | OPNsense `config.xml` backup + optional counters JSON |
| `panos` | Palo Alto PAN-OS XML export of one firewall (Device → Setup → Operations → *Export named configuration snapshot*); no counters yet |

## Install

Rampart is one Docker image (`linux/amd64`, `linux/arm64`); the server runs only
in Docker. Pin a version instead of `latest` for anything you depend on; see
[tags and updating](docs/operations.md#image-and-tags).

```bash
docker run -d --name rampart --restart unless-stopped \
  -p 127.0.0.1:8000:8000 -v rampart_data:/data \
  -e FW_ADMIN_PASSWORD='choose-a-password' \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  --memory 1g --pids-limit 256 \
  nicostav/rampart:latest
```

Open http://127.0.0.1:8000/ and log in as `admin` (or `FW_ADMIN_NAME`) with that
password. It is only used on first start. The image ships no sample data.

Firewalls belong to tenants; people get a role (viewer, editor, tenant admin) per
tenant, and system admins manage tenants and users without seeing any firewall
data. Create tenants and users under **Tenants** / **Users** after logging in;
the permission model and the recovery commands for a locked-out admin are in
[docs/operations.md](docs/operations.md#users-tenants-and-permissions).

Rampart speaks plain HTTP. Keep the port on loopback (as above) or reach it over
an SSH tunnel/VPN; for access from other devices put a reverse proxy of your
choice in front. Proxy setup, the environment variables, Docker Compose and a
ready-made Caddy example are in [docs/operations.md](docs/operations.md).

Quick local check of the image: `scripts/smoke.sh`.

### Development

To build the image from a checkout, run `docker build -t rampart:latest .`. To
rebuild from the working tree and run it (host networking, see
[`compose.dev.yaml`](compose.dev.yaml)):

```bash
cp .env.example .env && $EDITOR .env   # once: set FW_ADMIN_PASSWORD
docker compose -f docker-compose.yml -f compose.dev.yaml up -d --build
docker compose logs -f rampart         # logs
docker compose down                    # stop (data stays in the rampart_data volume)
```

The UI in `web/` has no build step, but it is baked into the image, so re-run
the `up -d --build` line after editing it.

Any uploaded file ending in `.json` (case-insensitive) is treated as the
counters file, everything else as a config; if several `.json` files exist the
last one by name is used. Parsing is bounded (file/line/depth limits, and a
30 s budget per parse after which the request gets an error). If no parser
recognizes a file, auto-detection fails with an error instead of guessing.

## Usage

1. Click **Add firewall**, pick the vendor, name it.
2. Open **⋯ → Manage configs** and upload the export (one file is active at a time).
3. Click **Review**.

Each site view has a network map (Flows, Zone map, Matrix), a policy table
with plain-language summaries, address objects, VPN details and the config
audit. With two or more sites selected, the overview shows reachable zone
pairs across tunnels.

![Overview of three sites and their tunnels, with the zone pairs that can reach each other](assets/rampart-multi-firewall-overview.png)

The **Trace** section is a flow tester: enter source, destination, protocol and
port and it lists every policy on the way, in rule order. The deciding rule is
highlighted and later rules that also match are marked as shadowed. In a review
of several firewalls the packet is followed through the tunnels. Routing comes
from zone subnets and VPN selectors; NAT is not simulated, and rules that
depend on users, schedules or unknown services are shown as "maybe".

![Flow tester following a packet from a branch through the tunnel to the HQ file server](assets/rampart-trace.png)

![Policy table with plain-language summaries and findings](assets/rampart-policies.png)

![Config audit findings by severity](assets/rampart-audit-issues.png)

### CLI

The CLI parses and audits exports without the server:

```bash
go run ./cmd/fwreview parse -s HQ samples/mt_hq.rsc -s BR samples/mt_branch.rsc
go run ./cmd/fwreview audit -c samples/fgt_hq.txt --json --fail-on high   # non-zero exit on high or worse
```

```bash
go run ./cmd/fwreview trace -s HQ samples/mt_hq.rsc -s BR samples/mt_branch.rsc \
  --src 10.10.0.5 --dst 10.20.0.9 --proto tcp --port 443   # exit 3 if denied
```

`fwreview` without arguments lists all flags. Audit rules are YAML and can be
overridden at runtime; see [docs/audit.md](docs/audit.md).

## Limits of the review

Rampart is a heuristic aid for reading configs, not a compliance certification
or a substitute for testing on the device. Know what it does not model:

- **IPv4 only.** Paths and the flow tester ignore IPv6; IPv6-only rules are marked.
- **No NAT simulation.** Source and destination NAT are shown where the config
  states them, but the tracer does not rewrite addresses between hops.
- **Negated matches** (`!`, `<not/>`) are kept as conditions; paths skip such
  rules and the tracer marks them undecidable.
- **Routing** is derived from zone subnets and VPN selectors, not from the
  routing table. Rules that depend on users, schedules or unknown services show as "maybe".
- **Palo Alto PAN-OS is experimental.** The parser was written from the documented
  schema and a hand-made sample; there is no Panorama support and no hit counters.
- **MikroTik mangle and IPv6 rules** are not analysed (a warning names them). The
  raw table is: a raw `drop` is evaluated before the filter rules, while raw
  `accept` and `notrack` never count as allow rules.
- **FortiGate** shows one VDOM per site; pfSense/OPNsense outbound NAT is a
  heuristic; MikroTik rule IDs are positions in the export.

Each parse also lists warnings for anything it skipped or guessed; read them
before trusting a result. More in [docs/how-it-works.md](docs/how-it-works.md).

## Documentation

- [docs/operations.md](docs/operations.md): networking, TLS, users and tenants, recovery, backup/reset, CI
- [docs/audit.md](docs/audit.md): rule set and overrides
- [docs/how-it-works.md](docs/how-it-works.md): how zones, tunnels and paths are derived, vendor notes
- [CHANGELOG.md](CHANGELOG.md), [SECURITY.md](SECURITY.md), [RELEASING.md](RELEASING.md)

To add a vendor, create `internal/vendors/<name>.go` with `Build(files, counters)`
and `Sniff(text)` and register it with `vendors.Register` in `init()`. See
[AGENTS.md](AGENTS.md) for the architecture.

## License

[MIT](LICENSE)
