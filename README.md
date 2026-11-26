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

## Install

The server runs only in Docker.

```bash
cp .env.example .env          # set FW_ADMIN_PASSWORD
docker compose up -d          # http://127.0.0.1:8000/ (loopback only by default)
docker compose logs -f rampart
```

Log in as `admin` (or `FW_ADMIN_NAME`) with the password from `.env`. The
image ships no sample data. Host vs. bridge networking and the optional TLS
proxy are covered in [docs/operations.md](docs/operations.md).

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

![Policy table with plain-language summaries and findings](assets/rampart-policies.png)

![Config audit findings by severity](assets/rampart-audit-issues.png)

### CLI

The CLI parses and audits exports without the server:

```bash
go run ./cmd/fwreview parse -s HQ samples/mt_hq.rsc -s BR samples/mt_branch.rsc
go run ./cmd/fwreview audit -c samples/fgt_hq.txt --json --fail-on high   # non-zero exit on high or worse
```

`fwreview` without arguments lists all flags. Audit rules are YAML and can be
overridden at runtime; see [docs/audit.md](docs/audit.md).

## Documentation

- [docs/operations.md](docs/operations.md): networking, TLS, backup/reset, CI
- [docs/audit.md](docs/audit.md): rule set and overrides
- [docs/how-it-works.md](docs/how-it-works.md): how zones, tunnels and paths are derived, vendor notes

To add a vendor, create `internal/vendors/<name>.go` with `Build(files, counters)`
and `Sniff(text)` and register it with `vendors.Register` in `init()`. See
[AGENTS.md](AGENTS.md) for the architecture.

## License

[MIT](LICENSE)
