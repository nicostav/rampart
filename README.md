# Rampart

Rampart is a multi-user web app for reviewing firewall configurations. You
upload config exports per firewall; it derives the network (zones, flows,
address objects), lists policies, objects and VPNs in filterable tables, audits
the config against a rule set, and computes end-to-end paths through IPsec
tunnels between sites.

![Flows view: allowed traffic between zones as a Sankey diagram](assets/rampart-flow-view.png)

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
password, which is only used on first start. Rampart speaks plain HTTP: keep the
port on loopback, or put a reverse proxy in front for other devices.

No exports at hand? Load a demo tenant with synthetic firewalls for each vendor, including exports of lab devices.
They show up on the dashboard under the tenant "Demo":

```bash
docker exec rampart /rampart load-demo      # remove-demo deletes it again
```

Proxy setup, environment variables, Compose, users and tenants, backup and
recovery are in [docs/operations.md](docs/operations.md).

## Usage

![The firewall list with each firewall's type, config files and Review button](assets/rampart-firewalls.png)

1. Click **Add firewall**, pick the vendor, name it.
2. Open **⋯ → Manage configs** and upload the export (one file is active at a time;
   an uploaded `.json` is read as the counters file).
3. Click **Review**.

Each site view has a network map (Flows, Zone map, Matrix), a policy table
with plain-language summaries, address objects, VPN details and the config
audit, which can be exported as PDF, CSV or JSON. With two or more sites
selected, the overview shows reachable zone pairs across tunnels and a combined
audit.

![Overview of three sites and their tunnels, with the zone pairs that can reach each other](assets/rampart-multi-fw-overview.png)

The **Trace** section is a flow tester: enter source, destination, protocol and
port and it lists every policy on the way, in rule order. The deciding rule is
highlighted and later rules that also match are marked as shadowed. In a review
of several firewalls the packet is followed through the tunnels. Routing comes
from zone subnets and VPN selectors; NAT is not simulated, and rules that
depend on users, schedules or unknown services are shown as "maybe".

![Flow tester following a packet from a branch through the tunnel to the HQ file server](assets/rampart-flow-tester.png)

The **Compare** section shows what changed between two uploaded versions of a
firewall's config (**⋯ → Manage configs → Compare versions** also opens it). It
compares the parsed model, not the text, so reordered lines and renumbered rule
ids are not changes: policies (added, removed, edited, moved), address objects,
services, zones and VPN settings, plus the audit findings that are new or
resolved. In a review of several firewalls it also lists end-to-end paths and
tunnel links with the other firewalls that appeared or disappeared. The result
can be downloaded as PDF, CSV or JSON. Secret values are redacted in the model,
so a changed key is not visible.

### CLI

The CLI parses and audits exports without the server:

```bash
go run ./cmd/rampart parse -s HQ samples/mt_hq.rsc -s BR samples/mt_branch.rsc
go run ./cmd/rampart audit -c samples/fgt_hq.txt --json --fail-on high   # non-zero exit on high or worse
go run ./cmd/rampart audit -c samples/fgt_hq.txt --pdf -o audit.pdf      # also --csv / --json
```

```bash
go run ./cmd/rampart trace -s HQ samples/mt_hq.rsc -s BR samples/mt_branch.rsc \
  --src 10.10.0.5 --dst 10.20.0.9 --proto tcp --port 443   # exit 3 if denied
```

```bash
go run ./cmd/rampart diff old.rsc new.rsc                       # exit 3 if the versions differ
go run ./cmd/rampart diff old.rsc new.rsc --peer BR br.rsc --pdf -o change.pdf   # with paths and links to a peer
```

`rampart` without arguments lists all flags. Audit rules are YAML and can be
overridden at runtime; see [docs/audit.md](docs/audit.md).

## Limits of the review

Rampart is a heuristic aid for reading configs, not a compliance certification
or a substitute for testing on the device. Know what it does not model:

- **IPv6 is partial.** FortiGate, MikroTik, pfSense, OPNsense and PAN-OS: IPv6 rules, objects, zone subnets, IPsec IPv6 selectors, site-to-site paths and the flow tester work.
- **No NAT simulation.** Source and destination NAT are shown where the config
  states them, but the tracer does not rewrite addresses between hops.
- **Negated matches** (`!`, `<not/>`) are kept as conditions; paths skip such
  rules and the tracer marks them undecidable.
- **Routing** is derived from zone subnets and VPN selectors, not from the
  routing table. Rules that depend on users, schedules or unknown services show as "maybe".
- **Palo Alto PAN-OS is experimental.** The parser was written from the documented
  schema and a hand-made sample; there is no Panorama support and no hit counters.
- **MikroTik mangle and the IPv6 mangle and NAT tables** are not analysed (a warning names them). The
  raw table is: a raw `drop` is evaluated before the filter rules, while raw
  `accept` and `notrack` never count as allow rules.
- **FortiGate** shows one VDOM per site; pfSense/OPNsense outbound NAT is a
  heuristic; MikroTik rule IDs are positions in the export.

Each parse also lists warnings for anything it skipped or guessed; read them
before trusting a result. More in [docs/how-it-works.md](docs/how-it-works.md).

## Documentation

- [docs/operations.md](docs/operations.md): networking, TLS, users and tenants, demo data, recovery, backup/reset, CI
- [docs/audit.md](docs/audit.md): rule set and overrides
- [docs/how-it-works.md](docs/how-it-works.md): how zones, tunnels and paths are derived, vendor notes
- [CONTRIBUTING.md](CONTRIBUTING.md) (build from source, add a vendor), [CHANGELOG.md](CHANGELOG.md), [SECURITY.md](SECURITY.md), [RELEASING.md](RELEASING.md)

## License

[MIT](LICENSE). The name "Rampart" and the logo are not licensed for use as the identity of a derived product. Bundled fonts are under the SIL OFL 1.1, see [web/static/fonts/LICENSES.md](web/static/fonts/LICENSES.md).
