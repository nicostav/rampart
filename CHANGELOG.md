# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/). Versions follow semantic versioning.

## [Unreleased]

## [0.4.0] - 2026-12-25

### Added
- Config compare: shows what changed between two uploaded versions of one firewall's config, in the new Compare section of a site view (also reachable from Manage configs → Compare versions). It compares the parsed model, not the text, so reordered lines and renumbered rule ids are not changes: policies (added, removed, edited, moved), address objects, services, zones and VPN settings, and the audit findings that are new or resolved. In a review of several firewalls it also lists end-to-end paths and tunnel links with the other firewalls that appeared, disappeared or changed. Result as PDF, CSV or JSON. API `GET /api/firewalls/{id}/diff?from=&to=[&peers=][&format=]` (read access; nothing is stored and the active config does not change).
- CLI `rampart diff OLD NEW [--peer NAME FILE...] [--json|--csv|--pdf -o FILE]`; exit code 3 when the versions differ, so it can gate a change review.
- Demo tenant: "MikroTik HQ (dual-stack)" also holds an older version of its config (not active), so the compare has something to show. An existing Demo tenant needs `remove-demo` then `load-demo` to get it.

### Changed
- The firewall type is now shown by a readable label that leads with the company or product and puts the OS in brackets (for example "Fortinet FortiGate (FortiOS)", "MikroTik (RouterOS)", "Palo Alto (PAN-OS)", "Netgate pfSense") in the Add firewall dialog and the dashboard. The list is built from the registered parsers (`GET /api/vendors`), so a new vendor appears without editing the UI. The stored type names are unchanged.

## [0.3.1] - 2026-12-23

### Changed
- The remaining parser warnings are reworded the same way: sections that are in the export but not read (local-in, mangle, PAN-OS rulebases, SPDs) now say they are not part of paths, the flow tester or the audit; counter-file problems say that the file does not belong to the config and no counters are shown; missing PAN-OS profiles say which crypto cannot be audited; and the pfSense/OPNsense WAN guess, the root-element mismatch, the MikroTik built-in lists and jump-only chains, and the FortiGate mixed zone explain what they mean for the review.
- Warnings about delegated IPv6 prefixes (MikroTik `from-pool`, OPNsense/pfSense `track6`) and about Swanctl transport-mode children, client pools and SPDs are reworded to say what the situation is, why the export lacks the information, and what it means for the review.
- Overview: a selected tunnel link lists the networks in each site card one per line (they were cut off after 18 characters, which hid the very network a red link complains about), and below them what the peer expects, also one per line. The card grows with the number of lines (long lists end in `+N more`), and the connection pill moves along its line so it never covers a card.
- The `mt_anon` golden fixture now includes the 23 IPv6 filter rules of that export.
- pfSense/OPNsense: `ipprotocol` inet6/inet46 rules now carry a `family` field (`ipv6`/`dual`) in the JSON instead of the `ipprotocol=inet6` condition. The Policies table no longer lists that condition under the rule name. Analysis is unchanged: IPv6-only rules are still left out.

### Fixed
- Site linking: two tunnels whose selectors only overlap are no longer linked when their IKE endpoints contradict each other (a tunnel to peer X is not paired with a tunnel of a firewall that is not X). Exactly mirrored selectors still always link, so NAT does not break a pair. Endpoints are read for OPNsense (Swanctl and the legacy phase 1); other vendors link by selectors as before.
- FortiGate: IP pools (`ippool`, `ippool6`) named by a policy now count as used, so `object-unused` no longer reports them.
- PAN-OS: a static route whose destination is an address object (not a prefix) now counts for the default-route interface and route-based tunnel selectors.

### Added
- Demo tenant: two more pairs, exports of MikroTik and OPNsense lab devices, show what the parsers read from real devices: delegated IPv6 prefixes, a VTI, a remote-access connection with a client pool, a transport-mode connection and a deliberately weak tunnel. An existing Demo tenant needs `remove-demo` then `load-demo` to get them. A new test keeps demo files identical to their `samples/` twins, and six browser tests cover the lab firewalls.
- OPNsense Swanctl, the rest of the model: a connection with a client pool (remote access, e.g. EAP) is listed under the dial-up VPNs with the pool as its zone's network, no longer as a site-to-site tunnel without networks; a VTI (route-based tunnel) is analysed under its interface's zone (the tunnel is that interface, not `enc0`), with the static routes via its gateway as the zone's networks and its tunnel addresses shown; transport-mode children are listed and audited for weak crypto but give no selectors, and a transport-only connection no longer produces an empty zone. The "Pools/VTIs are not analysed" warnings are gone; certificate authentication and SPDs are still not read.
- pfSense/OPNsense IPv6 prefix delegation: an interface on DHCPv6 shows the prefix size it requests (`dhcp6-ia-pd-len`), and an interface that tracks another interface's prefix (`track6`) shows which one and the prefix id. A tracked interface has no subnet in the export: none is invented, and a warning says its IPv6 subnet is delegated. New sample `samples/opnsense_lab_ext.xml` (pfSense uses the same keys; not checked against a real pfSense export).
- MikroTik IPv6 prefix delegation: an `/ipv6 address` taken `from-pool` takes the pool's `prefix` (from `/ipv6 pool`) as its interface's subnet, so rules on the delegated prefix are matched to their zone, the flow tester finds the zone for a source inside it, and there is no false zone-mismatch flag. A pool filled by a DHCPv6 client has no prefix in the export: no subnet is invented and a warning names the pool and the client interface. New sample `samples/mikrotik_lab_pd.rsc`.
- Browser tests: `scripts/e2e.sh` runs 20 Playwright tests (`e2e/`, in Docker, against the image and the demo tenant) covering login and dashboard dialogs, the audit Family filter, tags and export, the overview graph (red-link reason, one-network-per-line cards, pill placement) and the flow tester. New CI job `e2e`; its total time is written to the job summary.
- MikroTik: IPsec peer addresses are read as tunnel endpoints (peer `address`, `local-address`, else the router's own interface addresses), so a tunnel to peer X is no longer linked to a firewall that is not X when the selectors only overlap. New samples `samples/mikrotik_lab.rsc` and `mikrotik_lab_peer.rsc`.
- Overview: a red (non-mirrored) tunnel link now says why. `links[].mismatch` names which side's network has no match in the other side's selector (for example `HQ remote 10.21.0.0/16 has no match in BR local`); it shows in the link's tooltip and as a line under the graph when the link is selected.
- OPNsense 26.x IPsec: connections of the `OPNsense/Swanctl` model (strongSwan swanctl) are read next to the legacy `<ipsec><phase1>/<phase2>` section. Each enabled connection becomes a VPN entry and an `ipsec:<description>` zone (peer from `remote_addrs`); its enabled tunnel-mode children are the phase 2 entries and their `local_ts`/`remote_ts` (comma lists, IPv4 and IPv6) are the tunnel selectors for paths and the flow tester, so rules on `enc0`/`ipsec` expand to these zones. `vpn-weak-crypto` now sees the crypto: weak IKE/ESP algorithms and DH groups, `aggressive=1` as aggressive mode, and a child whose `esp_proposals` has no DH group as PFS disabled. Pre-shared keys and EAP ids are never copied. Pools, VTIs, SPDs, certificate/EAP authentication and non-tunnel children are not analysed (a warning names pools/VTIs/SPDs and skipped children). New samples `samples/opnsense_swanctl.xml` and `opnsense_swanctl_peer.xml`.
- Audit: findings on IPv6 and dual-stack policies carry a `family` field and an `IPv6` / `IPv4+6` tag in the audit tables. A Family filter (IPv4 / IPv6) in both audit tables applies to the exports too (`filter.family`, CLI `--family ipv4|ipv6`); the CSV export gains a `family` column.
- PAN-OS IPv6: `ip-netmask`/`ip-range` IPv6 address objects, `layer3/ipv6` interface addresses, IPv6 static routes and `proxy-id-v6` selectors are analysed. PAN-OS rules carry no family, so it is derived from their addresses (only when the export holds IPv6; IPv4-only exports are unchanged). IPv6 rules appear in paths, audit, zone-mismatch (per family) and the flow tester. The demo tenant gains a dual-stack PAN-OS pair (copies of `samples/panos_hq_v6.xml` and `panos_branch_v6.xml`). NPTv6 is not modelled.
- pfSense/OPNsense IPv6: `ipprotocol` inet6/inet46 rules, `ipaddrv6`/`subnetv6` interface prefixes (one `<iface>-subnet` object holds both families), IPv6 aliases and IPsec IPv6 selectors are analysed (Policies table, audit, zone graphs, flow tester, site-to-site paths per family). Outbound NAT is never assumed for IPv6-only rules. New samples `samples/pf_hq_v6.xml` and `opnsense_branch_v6.xml`, also in the demo tenant.
- MikroTik IPv6: `/ipv6 firewall filter` and `raw` rules, `/ipv6 address`, `/ipv6 route`, `/ipv6 firewall address-list` and IPv6 IPsec policies are analysed (Policies table, audit, zone graphs, flow tester, site-to-site paths per family). The "IPv6 firewall filter/raw rules are not analysed" warning is gone; the IPv6 mangle and NAT tables still get one. `protocol=icmpv6` is a known service. New samples `samples/mt_hq_v6.rsc` and `mt_branch_v6.rsc`, also in the demo tenant.
- Demo tenant: a dual-stack FortiGate pair (HQ and Branch, copies of `samples/fgt_hq_v6.txt` and `fgt_branch_v6.txt`) shows IPv6 rules, paths, audit findings and the flow tester.
- FortiGate IPv6 policies show their config number everywhere a person reads it (Policies table, audit table and finding texts, shadow chip, trace, PDF export), with an `IPv6` marker; the `v6-` id stays in refs, JSON and CSV.
- UI: IPv6 connections in the overview and IPv6 one-sided policies carry an `IPv6` tag, and FortiGate IPv6 rules appear in the zone graphs (Flows, Zone map, Matrix); their policy lists name them like any other rule. One-sided entries have a `family` field.
- Config audit covers IPv6 rules: the all-service, any-source-from-WAN and cleartext checks no longer skip them, and the shadow check compares IPv6 prefixes (`address6` objects included).
- Policies table: IPv6 and dual-stack rules carry an `IPv6` / `IPv4+6` tag, and FortiGate `policy6` rules show their config number (the internal id `v6-<n>` stays in the API, CLI and exports).
- FortiGate IPsec IPv6 phase 2 selectors (`src-name6`/`dst-name6`, `subnet6`, `start-ip6`/`end-ip6`) are read. Tunnels link per address family, site-to-site paths and one-sided rules are computed for IPv6 as well (`family: ipv6` on the path in the JSON), and the flow tester follows IPv6 flows through tunnels. IPv4 paths are unchanged. New sample `samples/fgt_branch_v6.txt` is the peer of `fgt_hq_v6.txt`. The UI does not label IPv6 paths yet.
- The flow tester (`POST /api/trace`, `rampart trace`, Trace section) accepts IPv6 addresses (both ends the same family) and evaluates IPv6 and dual-stack rules. FortiGate zones now also get the IPv6 interface addresses (`ip6-address`) and `router static6` routes. 
- FortiGate: `config firewall policy6` rules are parsed (ids `v6-<id>`, `family` `ipv6`) and show up in the Policies table and the audit (shadowing, ALL services, disabled, unused objects). `address6` prefixes and ranges, `addrgrp6` and `ippool6` are read as objects. IPv6 rules are not yet part of the zone graphs, paths or the flow tester, and local-in-policy6 is still only a warning.
- Parse warnings for objects that were silently ignored: disabled pfSense/OPNsense aliases, disabled MikroTik address-list entries and disabled PAN-OS IPsec tunnels.

## [0.3.0] 2026-12-19

### Added
- Accessibility: toast messages are announced to screen readers, the keyboard focus ring on the topology nodes is visible, and `prefers-reduced-motion` turns off transitions.
- The compose examples (`docker-compose.yml`, `deploy/caddy/compose.yaml`) mount `/backups` (named volume `backups`, or `FW_BACKUP_SOURCE`) and set `FW_BACKUP_DIR`, so scheduled backups run out of the box; the image ships `/backups` owned by the container user; `scripts/smoke.sh` runs a backup and restores it into a fresh volume.
- Scheduled backups of the complete state (on by default once the location is set: daily at 03:00, 7 copies) (database, uploads): set `FW_BACKUP_DIR` (flag `-backup-dir`) and system admins configure the schedule at runtime (`6h`, `daily` or `weekly`, time of day, number of archives kept, default 7) through `GET/PUT /api/admin/backup`; `GET /api/admin/backups` lists the archives, `POST /api/admin/backups` starts one now. Old archives are pruned only after a successful run, a failing target is retried hourly, the last result is kept across restarts and runs are written to the audit log (`backup-ok`, `backup-failed`, `backup-settings`). Needs database schema 4 (new `settings` table). System admins get a **Backups** tab in the admin page: location (read-only), last result, next run, the schedule form, a "Run now" button and the list of archives, with warnings for an unset location, repeated failures and a location on the data disk.
- `rampart backup` writes one `rampart-backup-<time>.tar.gz` (consistent database snapshot, all uploaded configs, manifest with SHA-256 per entry) into `-dir` / `FW_BACKUP_DIR`; `rampart restore ARCHIVE` verifies the archive completely, then restores it into an empty data directory (with `-force` existing data is moved to `pre-restore-<time>`, not deleted). The server must be stopped for a restore.
- Export of the config audit as PDF, CSV or JSON from the Audit section of a site and from the new review-wide Audit view. The export follows the table filters. Server: `POST /api/audit/export`; CLI: `rampart audit --json|--csv|--pdf [-o FILE] [--severity S] [--category C] [--search TEXT]`.
- With two or more sites, the overview now has a sidebar with an **Audit** entry that lists the findings of all sites, including the cross-site findings, with a site filter. The PDF export starts with the logo and a per-site overview table of findings by severity.

### Changed
- Before a schema migration changes an existing database, Rampart writes a copy to `backups/` in the data directory (newest three kept). If the copy cannot be written the start is refused and the database is left as it was.
- `FW_COOKIE_SECURE` (`auto`, `always`, `never`; flag `-cookie-secure`) sets when the session cookie gets the `Secure` flag. `auto` keeps the previous behaviour (HTTPS requests only), so plain-HTTP setups keep working; `always` is for deployments behind a TLS proxy. `serve` now logs a warning when it runs without TLS and without trusted proxies.
- Failed logins: the audit log records the typed name only for existing accounts or for names that look like a username (at most 32 characters, no whitespace or control characters). Anything else is logged as "(unknown user)", so a password pasted into the name field no longer ends up in the log. The login response is unchanged.
- New logo mark (arc and dot) in the top bar and as favicon, with a dark and a light variant that follow the theme.

### Fixed
- Timestamps in the dashboard and admin pages (created, uploaded, audit log, backups) were shown as raw UTC; they now appear in the browser's time zone. `TZ` still sets the server's zone for logs and the backup schedule time.
- A config of another vendor (e.g. an OPNsense `config.xml` on a MikroTik firewall) is now refused with "the file looks like opnsense, but this firewall is set to mikrotik" instead of parsing as an empty export. Files no parser recognizes still pass for the chosen vendor.
- An upload that does not parse no longer takes over a firewall that already has a working config: the batch is refused with 422 and nothing changes (a replaced file of the same name is restored, the active config stays). The first upload of a firewall is still kept so the parse error can be fixed. Both cases are written to the audit log (`upload-rejected`, `upload-parse-error`) with the parse error.
- An upload or a firewall update that waited for the per-firewall lock while the firewall was deleted now answers 404 instead of recreating its upload directory; updating the active file now takes the same lock as uploads and file deletes. The lock table no longer grows with every firewall ever created.

## [0.2.0] - 2026-12-15

### Added
- `rampart load-demo` / `remove-demo`: create or delete the tenant "Demo" with synthetic firewalls for each supported vendor, so a new installation can be tried without own exports. The files are embedded in the binary and only loaded on request.
- `FW_DATA` environment variable: default for `-data` in `serve` and the CLI commands. The image sets it to `/data`, so `docker exec rampart /rampart list-users` needs no flag.

### Changed
- The binary, Go module and database file are now called `rampart` (were `fwreview` and `fw-reviewer.db`), e.g. `docker exec rampart /rampart list-users`. An existing data volume must be renamed (`fw-reviewer.db*` → `rampart.db*`) or it starts empty.

### Repository
- The release workflow now creates the GitHub release from the matching `CHANGELOG.md` section (`scripts/release-notes.py`).
- New `docs` CI job (`scripts/check-docs.py`): fails on broken Markdown links, missing repo paths and stale status text in `AGENTS.md`.

## [0.1.3] - 2026-12-14

### Added
- About dialog in the top bar (dashboard, admin and site views) showing the build version, the Go runtime and the audit rule-set version, fed by the new authenticated `GET /api/about`.

### Repository
- CI moved from Woodpecker to GitHub Actions: `ci` (fmt-vet, test, static-analysis, js, docker), `release` (multi-arch image scanned with Trivy, published to Docker Hub and GHCR after approval of the `release` environment) and a weekly `scheduled-scan`. Actions are pinned to commit SHAs; Dependabot covers Go modules, the Dockerfile and the actions. Added `CODEOWNERS`.
- The JS syntax check now covers every script in `web/static/`.

### Changed
- Naming: the UI no longer mentions Nodath. The logo image files are now `rampart-*.png` and the logo's alt text reads "Rampart".

## [0.1.2] - 2026-12-11

### Changed
- Zone map: with a zone selected, that zone sits alone in the middle row and its neighbours are split over a row above and a row below, so no line crosses another box.
- Go toolchain raised to 1.27.5 (Dockerfile, `go.mod`, CI) to pick up the fix for [GO-2026-7052](https://pkg.go.dev/vuln/GO-2026-7052).

### Fixed
- "Hide deny flows" inside a zone view hid every allow flow in a block as soon as one deny rule was part of it. A flow now stays visible while it has an accept rule and is counted by its accept rules only; the Flows, Zone map and Matrix views and the flow tooltip agree on this.
- Disabled rules are no longer counted in the flow views (band width, policy counts, traffic, tooltips). The policies table still lists them, flagged as disabled.

### Repository
- Issue forms (parser failure, audit finding, other bug, feature request), a pull request template, `CONTRIBUTING.md` and private vulnerability reporting in `SECURITY.md`.

## [0.1.0] - 2026-12-09

### Added
- Palo Alto PAN-OS vendor (`panos`). Experimental: written against the documented schema and a hand-made sample, not a real export.
- Flow tester: hop-by-hop trace through policies and IPsec tunnels (UI section, `POST /api/trace`, `rampart trace`).
- Multi-tenant user management: tenants, per-tenant roles, user and tenant admin, audit log, recovery commands.
- Config audit with a YAML rule set (hot-reloaded overrides), including cross-site checks, FortiGate and MikroTik admin-access checks and PAN-OS settings checks.
- Multi-site overview with site and tunnel graph, readable reachability rules, token-based policy filter, light theme.
- FortiGate multi-VDOM exports (one VDOM per site, the rest named in a warning), predefined services, `intrazone allow` zones, subnet and range phase-2 selectors, interface-address and static-route zone subnets.
- pfSense/OPNsense: zone names from interface descriptions, floating rules and extra match conditions, interface-address and virtual-IP aliases, Latin-1 exports.
- MikroTik `/ip firewall raw` support: raw rules are listed first in the policy table, the flow tester evaluates the raw prerouting stage before the filter rules (drop decides, `jump` is followed, `notrack` makes the hop uncertain), and an earlier raw drop removes a path it fully covers.
- New warnings for things the parsers ignore or guess: skipped VDOMs, ignored PAN-OS rulebases, MikroTik mangle and IPv6 tables, pfSense destinations assumed to be on the WAN side, truncated path lists.

### Changed
- New visual design (Nodath design system v2): dark and light theme, serif titles, square controls, unframed tables, a context sidebar with a site header, and a fixed 48px top bar. The top-bar subtitle in a site view shows only the config date; explanatory hint texts were removed from the UI.
- Negated rule matches (`!` in MikroTik, `<not/>` in pfSense/OPNsense, PAN-OS negate flags) are kept as `negated=…` conditions. Paths skip such rules and the tracer marks them undecidable instead of treating them as plain matches.
- MikroTik: user chains and `jump` targets no longer decide packets in trace or paths; `!list` and include/exclude interface lists are expanded; a masquerade rule with a destination or IPsec match no longer counts as NAT (NAT can be under-reported).
- A rule covered by an earlier rule is always reported as shadowed; the separate "redundant" wording for a covering rule with the same action is gone.
- A tunnel whose selector is `0.0.0.0/0` links only to another catch-all tunnel. An earlier deny that fully covers an accept now removes the reported path.
- Secret redaction no longer hides `tls-*` settings such as `tls-min-version`; a bare `tls` key (static key blob) is still redacted.
- Parse limits tightened (XML node limit 300,000), registering a vendor twice is an error, concurrent parses are bounded.

### Fixed
- `no-inspection` flagged almost every FortiGate accept rule because `utm-status` was read with an underscore.
- `Collapse` produced too-wide networks when a prefix appeared three or more times next to a neighbour, which widened some path labels.
- FortiGate IPv6 dotted masks with gaps were accepted as prefixes.
- Zone-mismatch false positives for WAN and WireGuard zones, shared IPsec rules and destination-NAT addresses.
- MikroTik hosts were detected only for IPv4 (`/32`), not by address length.
- Many pfSense/OPNsense, MikroTik and FortiGate parsing errors found in a full parser review; each has a regression test.

### Known limitations
- Paths and trace are IPv4 only; IPv6-only rules are marked and left out. NAT is not simulated.
- pfSense/OPNsense outbound NAT is a heuristic and port forwards are shown only in part.
- A non-quick floating pfSense rule is marked but still treated as deciding.
- MikroTik rule IDs are positions in the export.
- PAN-OS: no Panorama, no hit counters, wildcard and region addresses not resolved.
- Findings are a heuristic review aid, not a compliance certification.
