package vendors

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"

	"rampart/internal/fwanalysis"
	"rampart/internal/model"
)

// OPNsense 26.x keeps IPsec in the MVC model OPNsense/Swanctl (strongSwan
// swanctl) instead of the legacy top-level <ipsec><phase1>/<phase2>. A
// Connection is the phase 1 (IKE) side, its children are the phase 2 (ESP)
// entries with the traffic selectors; locals/remotes carry the identities and
// auth type, linked by the connection uuid. Pools, VTIs, SPDs and certificate/
// EAP authentication are not read.

// bsSwanctlDHToken matches the key exchange group a swanctl proposal may end
// with (modp2048, ecp256, curve25519, ...): a child without one has no PFS.
var bsSwanctlDHToken = regexp.MustCompile(`^(modp\d+|ecp\d+(bp)?|curve25519|x25519|x448|mlkem\d+|ke\d+_.+)$`)

func bsSwanctlHasDH(proposals string) bool {
	for _, prop := range strings.Split(proposals, ",") {
		for _, tok := range strings.Split(strings.ToLower(strings.TrimSpace(prop)), "-") {
			if bsSwanctlDHToken.MatchString(tok) {
				return true
			}
		}
	}
	return false
}

// bsEndpointAddrs reads the IP addresses of an endpoint list ("a, b"). Hostnames,
// ranges, subnets and "%any" are skipped: an endpoint without concrete addresses
// is unknown to the tunnel matching.
func bsEndpointAddrs(s string) []netip.Addr {
	var out []netip.Addr
	for _, f := range strings.Split(s, ",") {
		if a, err := netip.ParseAddr(strings.TrimSpace(f)); err == nil {
			out = append(out, a.Unmap())
		}
	}
	return out
}

// bsReadSwanctl adds one vpn.ipsec entry, one tunnel and one zone name per
// enabled Connection, next to what the legacy section produced.
func bsReadSwanctl(tree *bsNode, tunnels *[]fwanalysis.Tunnel, tunnelIdx map[string]int,
	vpnIPsec *[]model.IPsec, zoneNames *[]string, gws map[string]string, warnings *[]string) {
	sw := tree.at("OPNsense", "Swanctl")
	if sw == nil {
		return
	}
	for _, sec := range []string{"Pools", "VTIs", "SPDs"} {
		if n := sw.child(sec); n != nil && len(n.Children) > 0 {
			*warnings = append(*warnings, fmt.Sprintf("IPsec (Swanctl) %s are not analysed.", sec))
		}
	}

	// identities and auth type per connection uuid (secrets and eap ids are left out)
	side := func(group, item string) map[string][]any {
		out := map[string][]any{}
		for _, n := range sw.at(group).kids(item) {
			if !bsIsTrue(n, "enabled") {
				continue
			}
			out[n.val("connection")] = append(out[n.val("connection")], map[string]any{"auth": n.val("auth"), "id": n.val("id")})
		}
		return out
	}
	locals, remotes := side("locals", "local"), side("remotes", "remote")

	conns := sw.at("Connections").kids("Connection")
	for i, c := range conns {
		if !bsIsTrue(c, "enabled") {
			continue
		}
		uuid := c.Attrs["uuid"]
		descr := c.val("description")
		if descr == "" {
			descr = uuid
		}
		if descr == "" {
			descr = fmt.Sprintf("connection-%d", i+1)
		}
		tname := "ipsec:" + descr
		if _, dup := tunnelIdx[tname]; dup { // same description as a legacy phase 1
			tname = "ipsec:" + descr + " (swanctl)"
		}
		gw := c.val("remote_addrs")
		if gw == "" {
			gw = "dynamic peer"
		}
		gws[tname] = gw
		*zoneNames = append(*zoneNames, tname)

		s := map[string]any{}
		for _, f := range c.Children {
			if v := strings.TrimSpace(f.Text); v != "" && len(f.Children) == 0 {
				s[f.Name] = v
			}
		}
		if c.val("aggressive") == "1" {
			s["mode"] = "aggressive" // what the weak-crypto check reads
		}
		if l := locals[uuid]; len(l) > 0 {
			s["local"] = l
		}
		if r := remotes[uuid]; len(r) > 0 {
			s["remote"] = r
		}
		entry := model.IPsec{Name: tname, Settings: redactSecrets(s), Phase2: []model.NamedSettings{}}

		ti := len(*tunnels)
		tunnelIdx[tname] = ti
		*tunnels = append(*tunnels, fwanalysis.Tunnel{Name: tname, Phase1: tname, LocalNames: []model.Selector{}, RemoteNames: []model.Selector{}})
		t := &(*tunnels)[ti]
		t.LocalAddrs = bsEndpointAddrs(c.val("local_addrs"))
		t.RemoteAddrs = bsEndpointAddrs(c.val("remote_addrs"))

		n := 0
		for _, ch := range sw.at("children").kids("child") {
			if ch.val("connection") != uuid || !bsIsTrue(ch, "enabled") {
				continue
			}
			n++
			name := ch.val("description")
			if name == "" {
				name = fmt.Sprintf("%s-child-%d", descr, n)
			}
			if m := ch.val("mode"); m != "" && m != "tunnel" {
				*warnings = append(*warnings, fmt.Sprintf("IPsec child %q of %q uses mode %q: only tunnel mode is analysed.", name, descr, m))
				continue
			}
			cs := map[string]any{}
			for _, f := range ch.Children {
				if v := strings.TrimSpace(f.Text); v != "" && len(f.Children) == 0 {
					cs[f.Name] = v
				}
			}
			// swanctl has no PFS switch: it is on when the proposal ends with a DH group
			if esp := ch.val("esp_proposals"); !bsSwanctlHasDH(esp) {
				cs["pfs_group"] = "none"
			}
			entry.Phase2 = append(entry.Phase2, model.NamedSettings{Name: name, Settings: redactSecrets(cs)})

			for _, sd := range []struct {
				key string
				dst *[]netip.Prefix
				nam *[]model.Selector
			}{{"local_ts", &t.Local, &t.LocalNames}, {"remote_ts", &t.Remote, &t.RemoteNames}} {
				for _, ts := range strings.Split(ch.val(sd.key), ",") {
					ts = strings.TrimSpace(ts)
					if ts == "" {
						continue
					}
					net, ok := toNet(ts)
					if !ok {
						*sd.nam = append(*sd.nam, model.Selector{Name: ts, Values: []string{ts}})
						continue
					}
					val := net.String()
					if net.Bits() == net.Addr().BitLen() {
						val += " (host)"
					}
					*sd.dst = append(*sd.dst, net)
					*sd.nam = append(*sd.nam, model.Selector{Name: ts, Values: []string{val}})
				}
			}
		}
		entry.Local = t.LocalNames
		entry.Remote = t.RemoteNames
		*vpnIPsec = append(*vpnIPsec, entry)
	}
}
