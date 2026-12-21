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

// bsSwanctl collects what bsReadSwanctl adds to the build: next to the legacy
// IPsec section, the Swanctl model yields regular tunnels, route-based tunnels
// (VTI) and remote-access connections with a client pool.
type bsSwanctl struct {
	Tunnels   *[]fwanalysis.Tunnel
	TunnelIdx map[string]int
	VPNIPsec  *[]model.IPsec
	Dialup    *[]model.IPsec
	ZoneNames *[]string
	GW        map[string]string
	Warnings  *[]string
	// VTIIface maps a VTI reqid to the key of the assigned interface (device ipsec<reqid>)
	VTIIface map[string]string
	// out
	VTITunnel map[string]bool   // tunnel names that are VTI interfaces (the zone is the interface)
	PoolZones map[string]bsPool // zone name -> client pool of a remote-access connection
}

type bsPool struct {
	Name string
	Nets []netip.Prefix
}

// bsVTIDev matches the interface key of a VTI device (OPNsense names it ipsec<reqid>).
var bsVTIDev = regexp.MustCompile(`^ipsec(\d+)$`)

// bsReadSwanctl adds, per enabled Connection of OPNsense/Swanctl:
//   - a regular site-to-site connection: one vpn.ipsec entry, one tunnel (selectors from the
//     children's local_ts/remote_ts) and one ipsec: zone;
//   - a VTI (route-based) connection whose device is an assigned interface: the tunnel is the
//     interface's zone (VTI traffic arrives there, not on enc0), its catch-all selectors are
//     not zone networks;
//   - a connection with a client pool (remote access): a vpn.dialup entry and a zone whose
//     network is the pool; display-only, no tunnel to link;
//   - a connection with only transport-mode children: a vpn.ipsec entry (its crypto is audited)
//     but no tunnel and no zone, as host-to-host traffic is not forwarded traffic.
func bsReadSwanctl(tree *bsNode, o *bsSwanctl) {
	sw := tree.at("OPNsense", "Swanctl")
	if sw == nil {
		return
	}
	o.VTITunnel, o.PoolZones = map[string]bool{}, map[string]bsPool{}
	if n := sw.child("SPDs"); n != nil && len(n.Children) > 0 {
		*o.Warnings = append(*o.Warnings, "IPsec (Swanctl) SPDs (custom security policy entries) are in the export but not read, so they are not part of the paths, the flow tester or the audit.")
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

	pools := map[string]bsPool{} // pool name -> addresses
	for _, pl := range sw.at("Pools").kids("Pool") {
		if !bsIsTrue(pl, "enabled") || pl.val("name") == "" {
			continue
		}
		bp := bsPool{Name: pl.val("name")}
		for _, a := range strings.Split(pl.val("addrs"), ",") {
			if n, ok := toNet(strings.TrimSpace(a)); ok {
				bp.Nets = append(bp.Nets, n)
			}
		}
		pools[bp.Name] = bp
	}
	vtis := map[string]*bsNode{} // reqid -> VTI
	for _, v := range sw.at("VTIs").kids("VTI") {
		if bsIsTrue(v, "enabled") && v.val("reqid") != "" {
			vtis[v.val("reqid")] = v
		}
	}

	scalars := func(n *bsNode) map[string]any {
		m := map[string]any{}
		for _, f := range n.Children {
			if v := strings.TrimSpace(f.Text); v != "" && len(f.Children) == 0 {
				m[f.Name] = v
			}
		}
		return m
	}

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
		entryName := "ipsec:" + descr
		if _, dup := o.TunnelIdx[entryName]; dup { // same description as a legacy phase 1
			entryName = "ipsec:" + descr + " (swanctl)"
		}

		s := scalars(c)
		if c.val("aggressive") == "1" {
			s["mode"] = "aggressive" // what the weak-crypto check reads
		}
		if l := locals[uuid]; len(l) > 0 {
			s["local"] = l
		}
		if r := remotes[uuid]; len(r) > 0 {
			s["remote"] = r
		}
		entry := model.IPsec{Name: entryName, Settings: s, Phase2: []model.NamedSettings{}}

		// children: every enabled one is listed (its crypto is audited); only tunnel-mode
		// children give selectors
		type child struct {
			node   *bsNode
			tunnel bool
		}
		var kids []child
		vtiReqid := ""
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
			mode := ch.val("mode")
			isTunnel := mode == "" || mode == "tunnel"
			if !isTunnel {
				*o.Warnings = append(*o.Warnings, fmt.Sprintf("IPsec child %q of %q uses %s mode: it protects traffic between the two firewalls themselves (host to host), not traffic forwarded between networks. It is listed and its crypto is audited, but it gives no selectors for paths or the flow tester.", name, descr, mode))
			}
			cs := scalars(ch)
			// swanctl has no PFS switch: it is on when the proposal ends with a DH group
			if !bsSwanctlHasDH(ch.val("esp_proposals")) {
				cs["pfs_group"] = "none"
			}
			entry.Phase2 = append(entry.Phase2, model.NamedSettings{Name: name, Settings: redactSecrets(cs)})
			kids = append(kids, child{ch, isTunnel})
			if _, ok := vtis[ch.val("reqid")]; ok && isTunnel {
				vtiReqid = ch.val("reqid")
			}
		}
		entry.Settings = redactSecrets(entry.Settings)

		poolName := c.val("pools")
		tunnelKids := 0
		for _, k := range kids {
			if k.tunnel {
				tunnelKids++
			}
		}

		switch {
		case poolName != "": // remote access: clients get addresses from the pool
			zone := entryName
			pool := pools[poolName]
			if pool.Name == "" {
				pool.Name = poolName
				*o.Warnings = append(*o.Warnings, fmt.Sprintf("IPsec connection %q uses the client pool %q, which is not defined or is disabled in the export, so the addresses of its clients are unknown.", descr, poolName))
			}
			o.GW[zone] = "mobile clients (pool " + pool.Name + ")"
			o.PoolZones[zone] = pool
			*o.ZoneNames = append(*o.ZoneNames, zone)
			*o.Dialup = append(*o.Dialup, entry) // display-only: no tunnel to link
			continue
		case tunnelKids == 0: // host-to-host only: audited, but nothing to forward
			*o.VPNIPsec = append(*o.VPNIPsec, entry)
			continue
		}

		tname := entryName
		vti := vtis[vtiReqid]
		if vti != nil {
			if key := o.VTIIface[vtiReqid]; key != "" {
				tname = key // the interface zone is the tunnel
				o.VTITunnel[tname] = true
				entry.Settings["vti_interface"] = key
				entry.Settings["vti_tunnel_local"] = vti.val("tunnel_local")
				entry.Settings["vti_tunnel_remote"] = vti.val("tunnel_remote")
			}
		}
		gw := c.val("remote_addrs")
		if gw == "" {
			gw = "dynamic peer"
		}
		o.GW[tname] = gw
		if !o.VTITunnel[tname] {
			*o.ZoneNames = append(*o.ZoneNames, tname)
		}

		ti := len(*o.Tunnels)
		o.TunnelIdx[tname] = ti
		*o.Tunnels = append(*o.Tunnels, fwanalysis.Tunnel{Name: tname, Phase1: entryName, LocalNames: []model.Selector{}, RemoteNames: []model.Selector{}})
		t := &(*o.Tunnels)[ti]
		t.LocalAddrs = bsEndpointAddrs(c.val("local_addrs"))
		t.RemoteAddrs = bsEndpointAddrs(c.val("remote_addrs"))
		for _, k := range kids {
			if !k.tunnel {
				continue
			}
			for _, sd := range []struct {
				key string
				dst *[]netip.Prefix
				nam *[]model.Selector
			}{{"local_ts", &t.Local, &t.LocalNames}, {"remote_ts", &t.Remote, &t.RemoteNames}} {
				for _, ts := range strings.Split(k.node.val(sd.key), ",") {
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
		*o.VPNIPsec = append(*o.VPNIPsec, entry)
	}
}

// bsRoutesVia returns the networks of the enabled static routes whose gateway sits on
// the interface with this key (route-based tunnels learn their networks this way).
func bsRoutesVia(tree *bsNode, ifaceKey string) []netip.Prefix {
	gwIface := map[string]string{}
	for _, g := range append(tree.at("OPNsense", "Gateways").kids("gateway_item"), tree.at("gateways").kids("gateway_item")...) {
		if g.val("disabled") == "1" || g.val("name") == "" {
			continue
		}
		gwIface[g.val("name")] = g.val("interface")
	}
	var out []netip.Prefix
	for _, r := range tree.at("staticroutes").kids("route") {
		if r.val("disabled") == "1" || (r.has("enabled") && !bsIsTrue(r, "enabled")) {
			continue
		}
		if gwIface[r.val("gateway")] != ifaceKey {
			continue
		}
		if n, ok := toNet(strings.TrimSpace(r.val("network"))); ok {
			out = append(out, n)
		}
	}
	return out
}
