# How it works

## Vendor notes

`pfsense` and `opnsense` share one parser (`internal/vendors/bsd*.go`; both use
the same XML config schema) and are registered as two vendors. The XML root
element (`<pfsense>` vs `<opnsense>`) drives auto-detection. OpenVPN servers
render under the SSL-VPN card, OPNsense WireGuard under WireGuard. OPNsense IPsec
is read from both the legacy `<ipsec>` section and the 26.x `OPNsense/Swanctl`
model (connections, children and their traffic selectors; PFS is on when a
child's `esp_proposals` ends with a DH group). Connections with a client pool
(remote access) show under the dial-up list with the pool as their network;
VTI (route-based) tunnels are analysed under their interface's zone, with the
static routes behind it as the zone's networks; transport-mode children are
listed and audited but give no selectors. Not read: SPDs and certificate
authentication.

**MikroTik**: parse a RouterOS `/export` (Winbox/WebFig "Download", or
`/export file=…`). Zones are interface/interface-list names plus one
`ipsec:<peer/group>` pseudo-zone per tunnel-mode IPsec policy. Services are
synthesized from `protocol`/`dst-port`. An optional counters JSON (list of
`{"comment"|"action", "bytes"}` rows) is matched by comment, else by rule order.

The **raw table** (`/ip firewall raw`) runs before connection tracking and the
filter chains, and is listed first in the policy table (chain `raw/prerouting`,
`raw/output` or `raw/<custom>`, ids `raw-N`). A raw `drop` is a deny that sees
the packet first: the flow tester evaluates it before the filter rules (which
then show as shadowed), and an earlier raw drop that fully covers a forward
accept removes the reported path. Raw `accept` and `notrack` only leave the raw
table, so they never count as allow rules; a matching `notrack` marks the hop
uncertain, because filter rules for new connections may not see the packet.
`jump` into a custom raw chain is followed by the tester (depth-limited);
paths and audit checks ignore custom raw chains. Raw output rules are about the
router itself and not traced. Traffic arriving decrypted from a tunnel is not
run through raw (it is unclear whether raw prerouting sees it again); the hop
says so. Mangle and the IPv6 mangle and NAT tables are not analysed (a warning names them).

**PAN-OS** (`panos`): parse the XML configuration export of a single firewall
(web UI *Export named configuration snapshot*, or
`/api/?type=export&category=configuration`). One virtual system is shown
(`vsys1`, else the first; the others are listed in a warning). Panorama exports
(device groups/templates) are rejected: export the device configuration instead.
Zones are the exported security zones. Zones made only of IPsec tunnel interfaces
are replaced by one `ipsec:<tunnel>` zone per tunnel, and rules naming such a
zone reference only the tunnels whose remote selectors cover the rule's
addresses. Tunnel selectors are the proxy-IDs; route-based tunnels without
proxy-IDs use the static routes via the tunnel interface as remote selector.
Zone `kind` is `wan` for zones holding an interface with a default route or a
DHCP/PPPoE client (else by name: untrust/wan/outside/…) and `sslvpn` for
GlobalProtect tunnel interfaces (pool as zone subnet). Rules match applications,
not ports: `application-default` and `any` service with named applications become
synthesized `app-default:…` / `app:…` services with unknown ports (shown as
"unknown" in cross-site paths); only service `any` + application `any` counts as
ALL services. Security profiles / groups feed the "no security profiles" check.
Destination-NAT rules appear as `nat:<rule>` objects; the rule's pre-NAT
destination is not flagged as a zone mismatch. `intrazone-default` /
`interzone-default` are listed as implicit rules.

**FortiGate**: additional sections such as `firewall vip`, `firewall ippool`,
`firewall service group` or `firewall address6` are used when present.

Synthetic example exports are in `samples/` (repo only, not in the image). The
PAN-OS pair (`panos_hq.xml` ↔ `panos_branch.xml`) was written by hand from the
documented schema, not exported from a real device: check new field layouts
against a real export before relying on them.

## How the network is derived

- **Zones** = all `srcintf`/`dstintf` values in the policies.
- **Zone subnets**:
  - internal zones: `interface-subnet` objects used with that zone;
  - IPsec zones: the phase 2 remote selector;
  - `ssl.root`: the SSL-VPN tunnel pool.
- **Hit counters** from the JSON are attached by row order and only if action,
  log setting and service count match for every policy.
- **Tunnels between sites** are matched when one site's local phase 2 selector
  overlaps the other site's remote selector and vice versa.
- **End-to-end path** = an outgoing tunnel policy on the sending firewall
  combined with an incoming tunnel policy on the receiving firewall, where the
  intersection of both policies' source and destination addresses, the phase 2
  selectors of both sides, the source and destination zone subnets, and both
  policies' ports is not empty.
  - All combinations are listed; shadowing by first-match order is not
    modelled. Because all tunnel policies are *accept*, this does not change
    reachability.
- Values not in the export (e.g. VIPs, service groups) are marked as "not
  contained in the export".

## Comparing two versions

`internal/diff` compares two parses of one firewall (`rampart diff OLD NEW`,
`GET /api/firewalls/{id}/diff?from=&to=`, the Compare section). It never looks at
text. Both files must parse with the firewall's vendor; nothing is stored and the
active config does not change.

- **Policies** are matched in three passes: identical content, then same chain
  and name, then same id when at least three of interfaces, addresses, services
  and action still agree (FortiGate ids are stable, so an edited and renamed rule
  is still found). Everything left is added or removed. Order matters for a
  firewall, so a rule that left its relative place is reported as moved (the
  longest run of rules that kept their order stays put, so one inserted rule does
  not make all the others look moved). Lists inside a rule (addresses, services)
  are compared without regard to their order. Counters, summaries, flags and the
  positional ids are not compared.
- **Objects, services, zones and VPN entries** are matched by name and compared
  field by field. `used_in`, resolved members and zone links written by the
  cross-site linking are derived, so they are left out. VPN settings are flattened
  to dotted keys, phase 2, identities and peers included under their tunnel.
- **Findings** are keyed by rule, reference and related object, not by text. A
  policy reference of the old version is first mapped to the id of the same rule
  in the new version, so a rule that only moved keeps its finding. Only the
  single-site audit is compared; cross-site findings (they exist only in a
  multi-site review) are not.
- **Paths and links** need peer firewalls (`--peer` on the CLI, the other firewalls
  of the review in the UI). A path is identified by its zones, tunnel and source
  and destination networks; the same path with other services is a change. A link
  counts as changed when its selectors started or stopped mirroring each other.
  The peers are taken as they are (their active config) on both sides.
