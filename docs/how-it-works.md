# How it works

## Vendor notes

`pfsense` and `opnsense` share one parser (`internal/vendors/bsd*.go`; both use
the same XML config schema) and are registered as two vendors. The XML root
element (`<pfsense>` vs `<opnsense>`) drives auto-detection. OpenVPN servers
render under the SSL-VPN card, OPNsense WireGuard under WireGuard.

**MikroTik**: parse a RouterOS `/export` (Winbox/WebFig "Download", or
`/export file=…`). Zones are interface/interface-list names plus one
`ipsec:<peer/group>` pseudo-zone per tunnel-mode IPsec policy. Services are
synthesized from `protocol`/`dst-port`. An optional counters JSON (list of
`{"comment"|"action", "bytes"}` rows) is matched by comment, else by rule order.

**FortiGate**: additional sections such as `firewall vip`, `firewall ippool`,
`firewall service group` or `firewall address6` are used when present.

Synthetic example exports are in `samples/` (repo only, not in the image).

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
