package vendors

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"rampart/internal/fwanalysis"
	"rampart/internal/model"
)

// panWANHint marks zones that are conventionally the untrusted side.
var panWANHint = regexp.MustCompile(`(?i)untrust|wan|outside|internet|isp`)

// panAnyNet is the "any" selector of route-based tunnels / any addresses.
var panAnyNet = netip.MustParsePrefix("0.0.0.0/0")

type panIface struct {
	name   string
	nets   []netip.Prefix
	dynWAN bool // DHCP/PPPoE client that installs a default route
}

type panZoneDef struct {
	name, ztype string
	members     []string
}

// panIPsec is the per-tunnel build state.
type panIPsec struct {
	zone, tunnel, gateway, tif, peer string
	remoteSel                        []model.Selector
	remoteNets                       [][]netip.Prefix
	fromRoutes                       bool
}

// panNAT is one enabled NAT rule.
type panNAT struct {
	name           string
	from, to       []string
	src, dst       []string
	pool           string // source translation, "" = none
	dstTranslation bool
}

// panSettings converts a PAN-OS element into the settings map used by VPN
// entries: <member> lists become comma-joined strings, <entry name="x"> become
// keys named x, leaves become their text. Secret-looking keys are redacted.
func panSettings(n *bsNode) map[string]any {
	m := map[string]any{}
	if n == nil {
		return m
	}
	for _, c := range n.Children {
		key := c.Name
		if c.Name == "entry" {
			key = panName(c)
		}
		if key == "" || c.Name == "member" {
			continue
		}
		m[key] = panValue(c)
	}
	return redactSecrets(m)
}

func panValue(n *bsNode) any {
	if len(n.Children) == 0 {
		return strings.TrimSpace(n.Text)
	}
	allMembers := true
	for _, c := range n.Children {
		if c.Name != "member" {
			allMembers = false
			break
		}
	}
	if allMembers {
		var l []string
		for _, c := range n.Children {
			l = append(l, strings.TrimSpace(c.Text))
		}
		return strings.Join(l, ", ")
	}
	return panSettings(n)
}

func panBuild(configFiles []string, countersFile string) (*model.Site, *fwanalysis.Ctx, error) {
	var tree *bsNode
	var warnings, sources []string
	for _, f := range configFiles {
		raw, err := os.ReadFile(f)
		if err != nil {
			return nil, nil, err
		}
		r, err := parseBsXML(string(raw))
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", f, err)
		}
		if r.Name != "config" {
			return nil, nil, fmt.Errorf("%s: root element <%s> is not a PAN-OS <config>", filepath.Base(f), r.Name)
		}
		if tree == nil {
			tree = r
		} else {
			tree.Children = append(tree.Children, r.Children...)
		}
		sources = append(sources, filepath.Base(f))
	}
	if tree == nil {
		return nil, nil, fmt.Errorf("no config files")
	}

	dev := tree.at("devices").child("entry")
	if dev == nil {
		return nil, nil, fmt.Errorf("no <devices><entry> found – not a PAN-OS configuration export")
	}
	vsysList := panEntries(dev, "vsys")
	if len(vsysList) == 0 {
		if dev.has("device-group") || dev.has("template") || dev.has("template-stack") {
			return nil, nil, fmt.Errorf("this looks like a Panorama export (device groups/templates); export the configuration of a single firewall instead")
		}
		return nil, nil, fmt.Errorf("no <vsys> found in the PAN-OS configuration")
	}
	vs := vsysList[0]
	for _, v := range vsysList {
		if panName(v) == "vsys1" {
			vs = v
			break
		}
	}
	if len(vsysList) > 1 {
		var others []string
		for _, v := range vsysList {
			if v != vs {
				others = append(others, panName(v))
			}
		}
		warnings = append(warnings, fmt.Sprintf("Multiple virtual systems: showing %s only (ignored: %s).", panName(vs), strings.Join(others, ", ")))
	}
	// rulebases the analysis does not read but that change the effective result
	for _, t := range []struct{ name, what string }{
		{"application-override", "application-override rules"}, {"pbf", "policy-based forwarding rules"},
		{"decryption", "decryption rules"}, {"qos", "QoS rules"}, {"dos", "DoS protection rules"},
		{"authentication", "authentication rules"}, {"tunnel-inspect", "tunnel inspection rules"},
	} {
		if n := len(panEntries(vs, "rulebase", t.name, "rules")); n > 0 {
			warnings = append(warnings, fmt.Sprintf("%d %s are in the export but not read, so they are not part of the paths, the flow tester or the audit.", n, t.what))
		}
	}
	if countersFile != "" {
		if _, err := os.Stat(countersFile); err == nil {
			warnings = append(warnings, "Hit counters are not supported for PAN-OS yet – counter file ignored.")
		}
	}

	obj := newPanObjects(tree.at("shared"), vs)

	hostname := dev.val("deviceconfig", "system", "hostname")
	if hostname == "" && len(configFiles) > 0 {
		hostname = filepath.Base(configFiles[0])
	}

	// ---- interfaces (ethernet, aggregate, vlan, loopback, tunnel + sub-units) ----
	ifaces := map[string]*panIface{}
	var ifaceOrder []string
	var walkIface func(e *bsNode)
	walkIface = func(e *bsNode) {
		name := panName(e)
		if name != "" {
			ifc := &panIface{name: name}
			ipNodes := append(slices.Clone(panEntries(e, "layer3", "ip")), panEntries(e, "ip")...)
			ipNodes = append(ipNodes, panEntries(e, "layer3", "ipv6", "address")...) // IPv6 addresses
			ipNodes = append(ipNodes, panEntries(e, "ipv6", "address")...)
			for _, ip := range ipNodes {
				v := panName(ip)
				if n, ok := toNet(v); ok {
					if n.Addr().Is6() && n.Addr().IsLinkLocalUnicast() {
						continue
					}
					ifc.nets = append(ifc.nets, n)
				} else if _, ok := obj.addr[v]; ok { // address object used as interface IP
					ifc.nets = append(ifc.nets, obj.Nets(v)...)
				}
			}
			for _, dyn := range [][]string{{"layer3", "dhcp-client"}, {"dhcp-client"}, {"layer3", "pppoe"}, {"pppoe"}} {
				if e.has(dyn...) {
					d := e.at(dyn...)
					if d.val("create-default-route") != "no" && d.val("default-route") != "no" { // PAN-OS default is yes
						ifc.dynWAN = true
					}
				}
			}
			ifaces[name] = ifc
			ifaceOrder = append(ifaceOrder, name)
		}
		for _, u := range append(slices.Clone(panEntries(e, "layer3", "units")), panEntries(e, "units")...) {
			walkIface(u)
		}
	}
	for _, typ := range dev.at("network", "interface").kids("") {
		for _, e := range typ.kids("entry") {
			walkIface(e)
		}
		for _, u := range panEntries(typ, "units") {
			walkIface(u)
		}
	}
	// "<iface>-subnet" objects (like pfSense/MikroTik interface subnets)
	for _, name := range ifaceOrder {
		ifc := ifaces[name]
		if len(ifc.nets) == 0 {
			continue
		}
		var vals []string
		for _, n := range ifc.nets {
			v := n.String()
			if n.Bits() == n.Addr().BitLen() {
				v += " (host)"
			}
			vals = append(vals, v+fmt.Sprintf(" (subnet of interface %s)", name))
		}
		obj.setAddr(name+"-subnet", &addrDesc{Name: name + "-subnet", Kind: "address", Type: "interface-subnet",
			Values: vals, Nets: slices.DeleteFunc(slices.Clone(ifc.nets), func(n netip.Prefix) bool { return n.Bits() == 0 }),
			Interface: ptrStr(name), Comment: ptrStr("")})
	}

	// ---- static routes: default-route interfaces + route-based tunnel selectors ----
	routesByIface := map[string][]netip.Prefix{}
	defaultRouteIface := map[string]bool{}
	for _, vr := range panEntries(dev, "network", "virtual-router") {
		for _, r := range slices.Concat(panEntries(vr, "routing-table", "ip", "static-route"), panEntries(vr, "routing-table", "ipv6", "static-route")) {
			ifn := r.val("interface")
			if ifn == "" {
				continue
			}
			// the destination is a prefix or the name of an address object
			dsts := []netip.Prefix(nil)
			if dst, ok := toNet(r.val("destination")); ok {
				dsts = append(dsts, dst)
			} else {
				dsts = obj.Nets(r.val("destination"))
			}
			for _, dst := range dsts {
				if dst.Bits() == 0 {
					defaultRouteIface[ifn] = true
					continue
				}
				routesByIface[ifn] = append(routesByIface[ifn], dst)
			}
		}
	}

	// ---- zones as defined ----
	var zoneDefs []panZoneDef
	ifaceZone := map[string]string{}
	for _, z := range panEntries(vs, "zone") {
		def := panZoneDef{name: panName(z), ztype: "layer3"}
		for _, t := range z.at("network").kids("") {
			if len(t.kids("member")) > 0 {
				def.ztype = t.Name
				def.members = append(def.members, panMembers(t)...)
			}
		}
		for _, m := range def.members {
			ifaceZone[m] = def.name
		}
		zoneDefs = append(zoneDefs, def)
	}

	// ---- GlobalProtect (display-only, vpn.ssl) ----
	gpIfaces := map[string]bool{}
	gpPools := map[string][]fwanalysis.SubnetNets{}
	var gpPortals []model.NamedSettings
	gpGateways, gpPortalCount := 0, 0
	for _, g := range slices.Concat(panEntries(vs, "global-protect", "global-protect-gateway"),
		panEntries(dev, "network", "tunnel", "global-protect-gateway")) {
		gpGateways++
		if ti := g.val("tunnel-interface"); ti != "" {
			gpIfaces[ti] = true
			for _, cfg := range panEntries(g, "remote-user-tunnel-configs") {
				for _, pool := range panMembers(cfg, "ip-pools") {
					if n, ok := toNet(pool); ok {
						gpPools[ti] = append(gpPools[ti], fwanalysis.SubnetNets{Name: "GlobalProtect pool " + pool,
							Values: []string{n.String()}, Nets: []netip.Prefix{n}})
					}
				}
			}
		}
		gpPortals = append(gpPortals, model.NamedSettings{Name: "gateway:" + panName(g), Settings: panSettings(g)})
	}
	for _, p := range slices.Concat(panEntries(vs, "global-protect", "global-protect-portal"),
		panEntries(dev, "network", "global-protect", "global-protect-portal")) {
		gpPortalCount++
		gpPortals = append(gpPortals, model.NamedSettings{Name: "portal:" + panName(p), Settings: panSettings(p)})
	}

	// ---- IPsec: IKE gateways + tunnels → vpn.ipsec + tunnels (proxy-ids) ----
	gateways := map[string]*bsNode{}
	for _, g := range panEntries(dev, "network", "ike", "gateway") {
		gateways[panName(g)] = g
	}
	ikeProfiles := map[string]*bsNode{}
	for _, p := range panEntries(dev, "network", "ike", "crypto-profiles", "ike-crypto-profiles") {
		ikeProfiles[panName(p)] = p
	}
	ipsecProfiles := map[string]*bsNode{}
	for _, p := range panEntries(dev, "network", "ike", "crypto-profiles", "ipsec-crypto-profiles") {
		ipsecProfiles[panName(p)] = p
	}
	join := func(n *bsNode, path ...string) string { return strings.Join(panMembers(n, path...), ", ") }

	var tunnels []fwanalysis.Tunnel
	var ipsecs []*panIPsec
	ipsecByIface := map[string]*panIPsec{}
	var vpnIPsec []model.IPsec
	var offTunnels []string
	for _, t := range panEntries(dev, "network", "tunnel", "ipsec") {
		if panYes(t, "disabled") {
			offTunnels = append(offTunnels, panName(t))
			continue
		}
		name := panName(t)
		ip := &panIPsec{zone: "ipsec:" + name, tunnel: name, tif: t.val("tunnel-interface")}
		if gws := panEntries(t, "auto-key", "ike-gateway"); len(gws) > 0 {
			ip.gateway = panName(gws[0])
		}
		gw := gateways[ip.gateway]
		switch {
		case gw.has("peer-address", "ip"):
			ip.peer = gw.val("peer-address", "ip")
		case gw.has("peer-address", "fqdn"):
			ip.peer = gw.val("peer-address", "fqdn")
		default:
			ip.peer = "dynamic peer"
			if ip.gateway == "" || gw == nil {
				warnings = append(warnings, fmt.Sprintf("IPsec tunnel %q: its IKE gateway %q is not in the export, so the peer of the tunnel is unknown.", name, ip.gateway))
			}
		}

		// phase 1 settings: gateway as exported + resolved IKE crypto profile
		s := panSettings(gw)
		s["ike-gateway"] = ip.gateway
		if ip.tif != "" {
			s["tunnel-interface"] = ip.tif
		}
		ver := gw.val("protocol", "version")
		if ver == "" {
			ver = "ikev1"
			if gw.has("protocol", "ikev2") && !gw.has("protocol", "ikev1") {
				ver = "ikev2"
			}
		}
		s["ike-version"] = ver
		profName := gw.val("protocol", "ikev2", "ike-crypto-profile")
		if profName == "" || ver == "ikev1" {
			if p := gw.val("protocol", "ikev1", "ike-crypto-profile"); p != "" {
				profName = p
			}
		}
		if profName != "" {
			s["ike-crypto-profile"] = profName
			if p := ikeProfiles[profName]; p != nil {
				s["ike-encryption"] = join(p, "encryption")
				s["ike-hash"] = join(p, "hash")
				s["ike-dh-group"] = join(p, "dh-group")
			} else {
				warnings = append(warnings, fmt.Sprintf("IKE crypto profile %q (gateway %s) is not in the export, so the IKE crypto of that gateway cannot be audited.", profName, ip.gateway))
			}
		}

		// phase 2 settings shared by every proxy-id: IPsec crypto profile
		ipsecProf := t.val("auto-key", "ipsec-crypto-profile")
		crypto := map[string]any{}
		if ipsecProf != "" {
			crypto["ipsec-crypto-profile"] = ipsecProf
			if p := ipsecProfiles[ipsecProf]; p != nil {
				if p.has("esp") {
					crypto["esp-encryption"] = join(p, "esp", "encryption")
					crypto["esp-authentication"] = join(p, "esp", "authentication")
				}
				if p.has("ah") {
					crypto["ah-authentication"] = join(p, "ah", "authentication")
				}
				dh := p.val("dh-group")
				if dh == "" || dh == "no-pfs" {
					crypto["pfs-dh-group"] = "none" // read by the weak-crypto audit as "PFS disabled"
				} else {
					crypto["pfs-dh-group"] = dh
				}
			} else {
				warnings = append(warnings, fmt.Sprintf("IPsec crypto profile %q (tunnel %s) is not in the export, so the IPsec crypto of that tunnel cannot be audited.", ipsecProf, name))
			}
		}

		entry := model.IPsec{Name: ip.zone, Settings: s, Phase2: []model.NamedSettings{}}
		tn := fwanalysis.Tunnel{Name: ip.zone, LocalNames: []model.Selector{}, RemoteNames: []model.Selector{}}
		p2base := func(extra map[string]any) map[string]any {
			m := map[string]any{"tunnel": name}
			for k, v := range crypto {
				m[k] = v
			}
			for k, v := range extra {
				m[k] = v
			}
			return m
		}
		pids := slices.Concat(panEntries(t, "auto-key", "proxy-id"), panEntries(t, "auto-key", "proxy-id-v6"))
		for _, pid := range pids {
			ln, rn := panProxyNet(pid.val("local")), panProxyNet(pid.val("remote"))
			if pid.val("local") == "" {
				ln = []netip.Prefix{panAnyNet}
			}
			if pid.val("remote") == "" {
				rn = []netip.Prefix{panAnyNet}
			}
			tn.Local = append(tn.Local, ln...)
			tn.Remote = append(tn.Remote, rn...)
			lsel, rsel := panSelector(pid.val("local"), obj), panSelector(pid.val("remote"), obj)
			lv, rv := lsel.Values[0], rsel.Values[0]
			tn.LocalNames = append(tn.LocalNames, lsel)
			tn.RemoteNames = append(tn.RemoteNames, rsel)
			ip.remoteSel = append(ip.remoteSel, rsel)
			ip.remoteNets = append(ip.remoteNets, rn)
			proto := "any"
			for _, c := range pid.at("protocol").kids("") {
				proto = c.Name
			}
			entry.Phase2 = append(entry.Phase2, model.NamedSettings{Name: panName(pid),
				Settings: p2base(map[string]any{"proxy-id": panName(pid), "local": lv, "remote": rv, "protocol": proto})})
		}
		if len(pids) == 0 {
			// route-based tunnel without proxy-ids: remote = static routes via the
			// tunnel interface, local = any
			ip.fromRoutes = true
			tn.Local = []netip.Prefix{panAnyNet}
			tn.LocalNames = []model.Selector{panSelector("", obj)}
			if routes := routesByIface[ip.tif]; len(routes) > 0 {
				for _, r := range routes {
					tn.Remote = append(tn.Remote, r)
					sel := panSelector(r.String(), obj)
					tn.RemoteNames = append(tn.RemoteNames, sel)
					ip.remoteSel = append(ip.remoteSel, sel)
					ip.remoteNets = append(ip.remoteNets, []netip.Prefix{r})
				}
			} else {
				tn.Remote = []netip.Prefix{panAnyNet}
				sel := panSelector("", obj)
				tn.RemoteNames = []model.Selector{sel}
				ip.remoteSel = []model.Selector{sel}
				ip.remoteNets = [][]netip.Prefix{{panAnyNet}}
			}
			entry.Phase2 = append(entry.Phase2, model.NamedSettings{Name: "route-based",
				Settings: p2base(map[string]any{"proxy-id": "none (route-based)"})})
		}
		entry.Local, entry.Remote = tn.LocalNames, tn.RemoteNames
		tunnels = append(tunnels, tn)
		ipsecs = append(ipsecs, ip)
		if ip.tif != "" {
			ipsecByIface[ip.tif] = ip
		}
		vpnIPsec = append(vpnIPsec, entry)
	}

	// ---- zone classification ----
	// A zone made only of IPsec tunnel interfaces is replaced by one pseudo-zone
	// per tunnel ("ipsec:<name>", like pfSense/MikroTik): rules naming the real
	// zone are expanded to those, so the cross-site path analysis can match
	// them. Mixed zones keep their own name and additionally expand.
	tunnelsOfZone := map[string][]string{}
	pureIPsec := map[string]bool{}
	for _, zd := range zoneDefs {
		only := len(zd.members) > 0
		for _, m := range zd.members {
			if ip, ok := ipsecByIface[m]; ok {
				tunnelsOfZone[zd.name] = append(tunnelsOfZone[zd.name], ip.zone)
			} else {
				only = false
			}
		}
		pureIPsec[zd.name] = only
	}
	kindOfZone := func(zd panZoneDef) string {
		for _, m := range zd.members {
			if gpIfaces[m] {
				return "sslvpn"
			}
		}
		for _, m := range zd.members {
			if defaultRouteIface[m] || (ifaces[m] != nil && ifaces[m].dynWAN) {
				return "wan"
			}
		}
		if panWANHint.MatchString(zd.name) {
			return "wan"
		}
		return "internal"
	}
	expand := func(list []string) []string {
		var out []string
		for _, z := range list {
			if strings.EqualFold(z, "any") {
				out = append(out, "(any)")
				continue
			}
			if ts := tunnelsOfZone[z]; len(ts) > 0 {
				out = append(out, ts...)
				if !pureIPsec[z] {
					out = append(out, z)
				}
				continue
			}
			out = append(out, z)
		}
		if len(out) == 0 {
			return []string{"(any)"}
		}
		return slices.Compact(out)
	}

	// narrow keeps, among the tunnel pseudo-zones produced by expand, only the
	// tunnels whose remote selectors overlap the rule's address on that side
	// (a shared "vpn" zone holds several tunnels; a rule for 10.99.0.0/16 only
	// concerns the tunnel that routes it). When nothing overlaps, or the
	// address is unknown/any/negated, the full expansion stays.
	ipsecByZone := map[string]*panIPsec{}
	for _, ip := range ipsecs {
		ipsecByZone[ip.zone] = ip
	}
	narrow := func(zones, addrs []string, negated bool) []string {
		var nets []netip.Prefix
		for _, a := range addrs {
			for _, n := range obj.Nets(a) {
				if n.Bits() > 0 {
					nets = append(nets, n)
				}
			}
		}
		if negated || len(nets) == 0 {
			return zones
		}
		var out []string
		dropped := false
		for _, z := range zones {
			ip := ipsecByZone[z]
			if ip == nil {
				out = append(out, z)
				continue
			}
			var remote []netip.Prefix
			for _, rn := range ip.remoteNets {
				remote = append(remote, rn...)
			}
			if fwanalysis.Overlaps(nets, remote) {
				out = append(out, z)
			} else {
				dropped = true
			}
		}
		hasTunnel := false
		for _, z := range out {
			if ipsecByZone[z] != nil {
				hasTunnel = true
			}
		}
		if !dropped || !hasTunnel {
			return zones // nothing to narrow, or it would drop every tunnel
		}
		return out
	}

	// ---- NAT rules ----
	var natRules []panNAT
	for _, r := range panEntries(vs, "rulebase", "nat", "rules") {
		if panYes(r, "disabled") {
			continue
		}
		nr := panNAT{name: panName(r), from: panMembers(r, "from"), to: panMembers(r, "to"),
			src: panMembers(r, "source"), dst: panMembers(r, "destination")}
		if st := r.at("source-translation"); st != nil && len(st.Children) > 0 {
			switch {
			case st.has("dynamic-ip-and-port", "interface-address"):
				nr.pool = "interface address " + st.val("dynamic-ip-and-port", "interface-address", "interface")
				if ip := st.val("dynamic-ip-and-port", "interface-address", "ip"); ip != "" {
					nr.pool = "interface address " + ip
				}
			case st.has("dynamic-ip-and-port"):
				nr.pool = "dynamic-ip-and-port " + strings.Join(panMembers(st, "dynamic-ip-and-port", "translated-address"), ", ")
			case st.has("dynamic-ip"):
				nr.pool = "dynamic-ip " + strings.Join(panMembers(st, "dynamic-ip", "translated-address"), ", ")
			case st.has("static-ip"):
				nr.pool = "static-ip " + st.val("static-ip", "translated-address")
			}
		}
		if dt := r.at("destination-translation"); dt != nil && dt.val("translated-address") != "" {
			nr.dstTranslation = true
			val := fmt.Sprintf("Destination NAT %s → %s", strings.Join(panOrAny(nr.dst), ", "), dt.val("translated-address"))
			if p := dt.val("translated-port"); p != "" {
				val += ":" + p
			}
			obj.setAddr("nat:"+nr.name, &addrDesc{Name: "nat:" + nr.name, Kind: "vip", Type: "vip",
				Values: []string{val}, Comment: ptrStr(r.val("description"))})
		}
		natRules = append(natRules, nr)
	}

	// ---- security rules → policies ----
	type ruleInfo struct {
		origFrom, origTo []string
		negSrc, negDst   bool
		hasProfiles      bool
	}
	var infos []ruleInfo
	var policies []model.Policy

	// PAN-OS rules carry no address family: the addresses decide (an `any` side matches both).
	// Family is derived from them, and only when the export holds IPv6 at all, so an IPv4-only
	// export keeps its JSON unchanged.
	hasV6 := false
	isV6 := func(ps ...netip.Prefix) {
		for _, n := range ps {
			if n.Addr().Is6() && !n.Addr().Is4In6() {
				hasV6 = true
			}
		}
	}
	for _, a := range obj.addr {
		isV6(a.Nets...)
	}
	for _, rs := range routesByIface {
		isV6(rs...)
	}
	for _, t := range tunnels {
		isV6(t.Local...)
		isV6(t.Remote...)
	}
	ruleFamily := func(src, dst []string, negSrc, negDst bool) string {
		if !hasV6 {
			return ""
		}
		fams := func(addrs []string, neg bool) (v4, v6 bool) {
			if neg {
				return true, true
			}
			for _, a := range addrs {
				for _, n := range obj.Nets(a) {
					if n.Bits() == 0 {
						continue
					}
					if n.Addr().Is4() {
						v4 = true
					} else {
						v6 = true
					}
				}
			}
			if !v4 && !v6 { // any, FQDN or unknown: no concrete prefix, so both families
				return true, true
			}
			return v4, v6
		}
		s4, s6 := fams(src, negSrc)
		d4, d6 := fams(dst, negDst)
		switch v4, v6 := s4 && d4, s6 && d6; {
		case v4 && v6:
			return model.FamilyDual
		case v6:
			return model.FamilyIPv6
		}
		return ""
	}
	for i, r := range panEntries(vs, "rulebase", "security", "rules") {
		name := panName(r)
		from, to := panMembers(r, "from"), panMembers(r, "to")
		apps := panMembers(r, "application")
		svcs := panMembers(r, "service")
		if len(svcs) == 0 {
			svcs = []string{"any"}
		}
		var service []string
		for _, s := range svcs {
			switch {
			case strings.EqualFold(s, "any") && panIsAny(apps):
				service = append(service, "ALL")
				obj.setSvc("ALL", &panSvc{atoms: []fwanalysis.Atom{{Proto: "any", Lo: 0, Hi: 65535}}})
			case strings.EqualFold(s, "any"):
				service = append(service, obj.registerApp(apps, false))
			case s == "application-default":
				service = append(service, obj.registerApp(apps, true))
			default:
				service = append(service, s)
			}
		}
		service = slices.Compact(service)

		srcaddr, dstaddr := panAddrList(panMembers(r, "source"), obj), panAddrList(panMembers(r, "destination"), obj)
		negSrc, negDst := panYes(r, "negate-source"), panYes(r, "negate-destination")
		srcintf, dstintf := narrow(expand(from), srcaddr, negSrc), narrow(expand(to), dstaddr, negDst)
		zoneScope := ""
		switch r.val("rule-type") {
		case "intrazone":
			dstintf, zoneScope = srcintf, "same"
		case "interzone":
			zoneScope = "different"
		}
		action := "deny"
		if r.val("action") == "allow" {
			action = "accept"
		}
		status := "enable"
		if panYes(r, "disabled") {
			status = "disable"
		}
		logEnd, logStart := panFlag(r, true, "log-end"), panYes(r, "log-start")
		logtraffic := "disable"
		switch {
		case logEnd:
			logtraffic = "all"
		case logStart:
			logtraffic = "start"
		}
		var users []string
		for _, u := range panMembers(r, "source-user") {
			if !slices.Contains([]string{"any", "known-user", "unknown", "pre-logon"}, strings.ToLower(u)) {
				users = append(users, u)
			}
		}
		prof, hasProf := "", false
		if g := r.val("profile-setting", "group", "member"); g != "" {
			prof, hasProf = "group: "+g, true
		} else if ps := r.at("profile-setting", "profiles"); ps != nil && len(ps.Children) > 0 {
			var parts []string
			for _, c := range ps.Children {
				if m := panMembers(c); len(m) > 0 {
					parts = append(parts, c.Name+": "+strings.Join(m, ", "))
				}
			}
			prof, hasProf = strings.Join(parts, "; "), len(parts) > 0
		}
		utm := "disable"
		if hasProf {
			utm = "enable"
		}
		sched := r.val("schedule")
		policies = append(policies, model.Policy{
			Seq: i + 1, ID: name, Name: name,
			Srcintf: srcintf, Dstintf: dstintf,
			Srcaddr: srcaddr, Dstaddr: dstaddr,
			Service: service, Action: action, Status: status, Schedule: sched, ZoneScope: zoneScope,
			Groups: []string{}, Users: nzS(users), Nat: "disable", Poolname: []string{},
			Logtraffic: logtraffic, UTMStatus: &utm, Profiles: &model.Maybe{Val: prof},
			Comments: r.val("description"), Family: ruleFamily(srcaddr, dstaddr, negSrc, negDst),
		})
		// match conditions the model has no field for: the rule matches less than its zones,
		// addresses and services say
		{
			pp := &policies[len(policies)-1]
			for _, k := range []string{"category", "source-hip", "destination-hip"} {
				if m := panMembers(r, k); len(m) > 0 && !panIsAny(m) {
					pp.Conditions = append(pp.Conditions, k+"="+strings.Join(m, ","))
				}
			}
			if len(users) > 0 {
				pp.Conditions = append(pp.Conditions, "source-user="+strings.Join(users, ","))
			}
			if sched != "" {
				pp.Conditions = append(pp.Conditions, "schedule="+sched)
			}
		}
		if negSrc {
			policies[len(policies)-1].Conditions = append(policies[len(policies)-1].Conditions, model.NegatedCond("source"))
		}
		if negDst {
			policies[len(policies)-1].Conditions = append(policies[len(policies)-1].Conditions, model.NegatedCond("destination"))
		}
		infos = append(infos, ruleInfo{origFrom: from, origTo: to, negSrc: negSrc, negDst: negDst, hasProfiles: hasProf})
	}

	// ---- source NAT heuristic (zones + addresses; PAN-OS matches pre-NAT addresses) ----
	zoneOverlap := func(natZones, ruleZones []string) bool {
		if panIsAny(natZones) || panIsAny(ruleZones) {
			return true
		}
		for _, z := range ruleZones {
			if slices.Contains(natZones, z) {
				return true
			}
		}
		return false
	}
	addrNets := func(l []string) []netip.Prefix {
		var out []netip.Prefix
		for _, a := range l {
			for _, n := range obj.Nets(a) {
				if n.Bits() > 0 {
					out = append(out, n)
				}
			}
		}
		return out
	}
	for pi := range policies {
		p := &policies[pi]
		if p.Action != "accept" || p.IPv6Only() { // source NAT here is IPv4 (NPTv6 is not modelled)
			continue
		}
		for _, nr := range natRules {
			if nr.pool == "" || !zoneOverlap(nr.from, infos[pi].origFrom) || !zoneOverlap(nr.to, infos[pi].origTo) {
				continue
			}
			if sn, pn := addrNets(panAddrList(nr.src, obj)), addrNets(p.Srcaddr); len(sn) > 0 && len(pn) > 0 && !fwanalysis.Overlaps(sn, pn) {
				continue
			}
			if dn, pn := addrNets(panAddrList(nr.dst, obj)), addrNets(p.Dstaddr); len(dn) > 0 && len(pn) > 0 && !fwanalysis.Overlaps(dn, pn) {
				continue
			}
			p.Nat = "enable"
			p.Poolname = []string{nr.pool + " (" + nr.name + ")"}
			break
		}
	}

	// ---- implicit default rules (intrazone-default allow / interzone-default deny) ----
	defOverride := map[string]*bsNode{}
	for _, e := range panEntries(vs, "rulebase", "default-security-rules", "rules") {
		defOverride[panName(e)] = e
	}
	for _, d := range []struct{ name, action, text string }{
		{"intrazone-default", "accept", "Traffic within one zone is allowed unless a rule above matches."},
		{"interzone-default", "deny", "Deny everything between zones that is not allowed by a rule above."},
	} {
		action, logtraffic := d.action, "disable"
		if o := defOverride[d.name]; o != nil {
			if o.val("action") == "allow" {
				action = "accept"
			} else if o.val("action") != "" {
				action = "deny"
			}
			if panYes(o, "log-end") {
				logtraffic = "all"
			}
		}
		scope := "different"
		if d.name == "intrazone-default" {
			scope = "same"
		}
		policies = append(policies, model.Policy{
			Seq: len(policies) + 1, ID: d.name, Name: d.name, ZoneScope: scope,
			Srcintf: []string{"(any)"}, Dstintf: []string{"(any)"}, Srcaddr: []string{"all"}, Dstaddr: []string{"all"},
			Service: []string{"ALL"}, Action: action, Status: "enable", Groups: []string{}, Users: []string{},
			Nat: "disable", Poolname: []string{}, Logtraffic: logtraffic, Profiles: &model.Maybe{Val: ""},
			Flags: []model.Flag{}, Implicit: true, Summary: d.text, Family: ruleFamily(nil, nil, false, false),
		})
		infos = append(infos, ruleInfo{})
	}
	obj.setSvc("ALL", &panSvc{atoms: []fwanalysis.Atom{{Proto: "any", Lo: 0, Hi: 65535}}})

	// ---- zones ----
	var zoneOrder []string
	zoneIdx := map[string]*zoneB{}
	getZone := func(name, kind string) *zoneB {
		if zb, ok := zoneIdx[name]; ok {
			return zb
		}
		zb := newZoneB(name, kind)
		zoneIdx[name] = zb
		zoneOrder = append(zoneOrder, name)
		return zb
	}
	for _, zd := range zoneDefs {
		if pureIPsec[zd.name] {
			continue // replaced by the per-tunnel zones below
		}
		zb := getZone(zd.name, kindOfZone(zd))
		zb.z.Info = append(zb.z.Info, "Zone type: "+zd.ztype)
		if len(zd.members) > 0 {
			zb.z.Info = append(zb.z.Info, "Interfaces: "+strings.Join(zd.members, ", "))
		}
		var srcs []string
		for _, m := range zd.members {
			if ifc := ifaces[m]; ifc != nil && len(ifc.nets) > 0 {
				if a := obj.addr[m+"-subnet"]; a != nil {
					zb.subnets = append(zb.subnets, fwanalysis.SubnetNets{Name: a.Name, Values: a.Values, Nets: a.Nets})
					srcs = append(srcs, m)
				}
			}
		}
		if len(srcs) > 0 {
			zb.z.SubnetSource = "interface address on " + strings.Join(srcs, ", ")
		}
		switch zb.z.Kind {
		case "wan":
			zb.z.Info = append(zb.z.Info, "Internet / untrusted")
		case "sslvpn":
			zb.z.Info = append(zb.z.Info, "GlobalProtect tunnel interface")
			for _, m := range zd.members {
				zb.subnets = append(zb.subnets, gpPools[m]...)
			}
			if len(zb.subnets) > 0 {
				zb.z.SubnetSource = "GlobalProtect client IP pool"
			}
		}
	}
	for _, ip := range ipsecs {
		zb := getZone(ip.zone, "ipsec")
		for i, sel := range ip.remoteSel {
			zb.subnets = append(zb.subnets, fwanalysis.SubnetNets{Name: sel.Name, Values: sel.Values, Nets: ip.remoteNets[i]})
		}
		if ip.fromRoutes {
			zb.z.SubnetSource = "static routes via " + ip.tif
		} else {
			zb.z.SubnetSource = "IPsec proxy-id remote"
		}
		zb.z.Info = append(zb.z.Info, "IPsec tunnel to "+ip.peer, "IKE gateway: "+ip.gateway)
		if ip.tif != "" {
			info := "Tunnel interface: " + ip.tif
			if z := ifaceZone[ip.tif]; z != "" {
				info += " (zone " + z + ")"
			}
			zb.z.Info = append(zb.z.Info, info)
		}
	}
	for _, p := range policies {
		for _, z := range slices.Concat(p.Srcintf, p.Dstintf) {
			getZone(z, "internal")
		}
	}

	// ---- objects per zone + consistency check ----
	dnatDst := map[string]string{} // pre-NAT destination object -> NAT rule name
	for _, nr := range natRules {
		if nr.dstTranslation {
			for _, d := range nr.dst {
				dnatDst[d] = nr.name
			}
		}
	}
	addrUsage := map[string]map[string]bool{}
	usageOrder := map[string][]string{}
	for pi := range policies {
		p := &policies[pi]
		p.Flags = slices.Clone(p.Flags)
		if p.Flags == nil {
			p.Flags = []model.Flag{}
		}
		if p.Implicit {
			continue
		}
		for _, side := range []struct {
			ifaces, addrs []string
			label         string
		}{{p.Srcintf, p.Srcaddr, "Source"}, {p.Dstintf, p.Dstaddr, "Destination"}} {
			for _, a := range side.addrs {
				if addrUsage[a] == nil {
					addrUsage[a] = map[string]bool{}
				}
				if !addrUsage[a][p.ID] {
					addrUsage[a][p.ID] = true
					usageOrder[a] = append(usageOrder[a], p.ID)
				}
				negated := (side.label == "Source" && infos[pi].negSrc) || (side.label == "Destination" && infos[pi].negDst)
				// A rule matches the PRE-NAT destination against the POST-NAT zone:
				// the public address of a destination-NAT rule legitimately lies
				// outside the zone it leads to. Such a rule also "uses" the NAT object.
				preNAT := false
				if side.label == "Destination" {
					if nm, ok := dnatDst[a]; ok {
						preNAT = true
						vip := "nat:" + nm
						if addrUsage[vip] == nil {
							addrUsage[vip] = map[string]bool{}
						}
						if !addrUsage[vip][p.ID] {
							addrUsage[vip][p.ID] = true
							usageOrder[vip] = append(usageOrder[vip], p.ID)
						}
					}
				}
				for _, z := range side.ifaces {
					zb := zoneIdx[z]
					if a != "all" {
						zb.addObject(a, p.ID)
					}
					if negated || preNAT || zoneMismatchExempt(zb.z.Kind) {
						continue // inverted / pre-NAT matches are by definition outside the zone
					}
					// compare within the rule's family (a v6 rule in a zone with only IPv4 subnets says nothing)
					inFamily := func(pf netip.Prefix) bool { return pf.Addr().Is4() == p.MatchesIPv4() }
					var znets, anets []netip.Prefix
					for _, sn := range zb.subnets {
						znets = append(znets, slices.DeleteFunc(slices.Clone(sn.Nets), func(pf netip.Prefix) bool { return !inFamily(pf) })...)
					}
					for _, n := range obj.Nets(a) {
						if n.Bits() > 0 && inFamily(n) {
							anets = append(anets, n)
						}
					}
					if len(znets) > 0 && len(anets) > 0 && !fwanalysis.Overlaps(anets, znets) {
						p.Flags = append(p.Flags, model.Flag{Key: "zone-mismatch",
							Text: fmt.Sprintf("%s %s is outside the known subnets of %s", side.label, a, z)})
						zb.addMismatch(a, p.ID)
					}
				}
			}
		}
	}

	// ---- flags & summary ----
	for pi := range policies {
		p := &policies[pi]
		if p.Implicit {
			continue
		}
		if in := infos[pi]; in.negSrc || in.negDst {
			what := "Source"
			if in.negDst {
				what = "Destination"
			}
			if in.negSrc && in.negDst {
				what = "Source and destination"
			}
			p.Flags = append(p.Flags, model.Flag{Key: "negated", Text: what + " match is inverted (negate)"})
		}
		if p.Action == "accept" {
			if slices.Contains(p.Service, "ALL") {
				p.Flags = append(p.Flags, model.Flag{Key: "all-service", Text: "Allows ALL services (any application, any port)"})
			}
			if slices.Contains(p.Srcaddr, "all") {
				for _, z := range p.Srcintf {
					if zoneIdx[z].z.Kind == "wan" {
						p.Flags = append(p.Flags, model.Flag{Key: "any-source", Text: "Any source from the internet"})
						break
					}
				}
			}
			if p.Logtraffic != "all" {
				p.Flags = append(p.Flags, model.Flag{Key: "log", Text: fmt.Sprintf("Traffic log: %s (not all sessions logged)", p.Logtraffic)})
			}
			if !infos[pi].hasProfiles {
				p.Flags = append(p.Flags, model.Flag{Key: "no-inspection", Text: "No security profiles (no AV/IPS/URL filtering)"})
			}
		}
		if p.Status == "disable" {
			p.Flags = append(p.Flags, model.Flag{Key: "disabled", Text: "Rule is disabled"})
		}
		p.Summary = fwanalysis.Summarize(*p)
	}

	// ---- flows ----
	type flowKey struct{ a, b string }
	flowIdx := map[flowKey]int{}
	var flows []model.Flow
	for _, p := range policies {
		if p.Implicit {
			continue
		}
		for _, a := range p.Srcintf {
			for _, b := range p.Dstintf {
				k := flowKey{a, b}
				fi, ok := flowIdx[k]
				if !ok {
					flows = append(flows, model.Flow{From: a, To: b, Policies: []string{}})
					fi = len(flows) - 1
					flowIdx[k] = fi
				}
				f := &flows[fi]
				f.Policies = append(f.Policies, p.ID)
				if p.Action == "accept" && slices.Contains(p.Service, "ALL") {
					f.AllService = true
				}
			}
		}
	}

	// ---- catalogues ----
	nameSet := map[string]bool{}
	for a := range addrUsage {
		nameSet[a] = true
	}
	for _, zb := range zoneIdx {
		for _, sn := range zb.subnets {
			nameSet[sn.Name] = true
		}
	}
	for _, n := range obj.order {
		nameSet[n] = true
	}
	names := make([]string, 0, len(nameSet))
	for n := range nameSet {
		names = append(names, n)
	}
	slices.Sort(names)
	inherited := inheritedZoneObjects(zoneOrder, zoneIdx, obj.describeAddress)
	addresses := map[string]model.Address{}
	for _, n := range names {
		d := obj.describeAddress(n)
		entry := d.toModel()
		entry.Values = nzS(entry.Values)
		if d.Kind == "group" {
			var resolved []string
			for _, r := range obj.Resolve(n) {
				if rd, ok := r.Data.(*addrDesc); ok {
					resolved = append(resolved, fmt.Sprintf("%s: %s", r.Name, strings.Join(rd.Values, "; ")))
				}
			}
			entry.Resolved = nzS(resolved)
		}
		entry.UsedIn = sortedIDs(usageOrder[n])
		var zs []string
		for _, zn := range zoneOrder {
			_, direct := zoneIdx[zn].objects[n]
			if direct || inherited[zn][n] {
				zs = append(zs, zn)
			}
		}
		slices.Sort(zs)
		entry.Zones = nzS(zs)
		addresses[n] = entry
	}

	svcSet := map[string]bool{}
	for _, p := range policies {
		for _, s := range p.Service {
			svcSet[s] = true
		}
	}
	for _, n := range obj.svcO {
		svcSet[n] = true
	}
	svcNames := make([]string, 0, len(svcSet))
	for n := range svcSet {
		svcNames = append(svcNames, n)
	}
	slices.Sort(svcNames)
	services := map[string]model.Service{}
	for _, n := range svcNames {
		s := obj.describeService(n)
		var used []string
		for _, p := range policies {
			if !p.Implicit && slices.Contains(p.Service, n) {
				used = append(used, p.ID)
			}
		}
		s.UsedIn = nzS(used)
		services[n] = s
	}

	// ---- zone list + vpn + data + ctx ----
	var zoneList []*model.Zone
	zoneCtx := map[string]*fwanalysis.ZoneCtx{}
	for _, zn := range zoneOrder {
		zb := zoneIdx[zn]
		for _, sn := range zb.subnets {
			zb.z.Subnets = append(zb.z.Subnets, model.ZoneSubnet{Name: sn.Name, Values: nzS(sn.Values)})
		}
		objs := make([]string, 0, len(zb.objects))
		for a := range zb.objects {
			objs = append(objs, a)
		}
		slices.Sort(objs)
		zb.z.Objects = objs
		mm := map[string]any{}
		for _, a := range zb.misOrder {
			var l []string
			for id := range zb.mismatch[a] {
				l = append(l, id)
			}
			slices.Sort(l)
			mm[a] = l
		}
		zb.z.Mismatch = mm
		zoneList = append(zoneList, zb.z)
		zoneCtx[zn] = &fwanalysis.ZoneCtx{Zone: zb.z, Subnets: zb.subnets}
	}

	sslSettings := map[string]any{}
	if gpGateways > 0 || gpPortalCount > 0 {
		sslSettings["globalprotect-gateways"] = gpGateways
		sslSettings["globalprotect-portals"] = gpPortalCount
	}
	data := &model.Site{
		Meta: model.Meta{Hostname: hostname, Vendor: panosVendor, Sources: nzS(sources),
			Counters: false, Warnings: nzS(func() []string {
				if len(offTunnels) > 0 {
					return append(warnings, fmt.Sprintf("%d disabled IPsec tunnel(s) are ignored: %s", len(offTunnels), warnList(offTunnels)))
				}
				return warnings
			}())},
		Zones: withoutAnyZones(zoneList), Policies: policies, Flows: flows, Addresses: addresses, Services: services,
		VPN: model.VPN{IPsec: vpnIPsec, SSL: model.SSL{Settings: sslSettings, AuthRules: []map[string]any{}, Portals: gpPortals}},
	}
	var ctxPolicies []model.Policy
	for _, p := range policies {
		if !p.Implicit {
			ctxPolicies = append(ctxPolicies, p)
		}
	}
	obj.freeze()
	ctx := &fwanalysis.Ctx{Obj: obj, Zones: zoneCtx, Tunnels: tunnels, Data: data, Policies: ctxPolicies, Raw: tree}
	return data, ctx, nil
}

// panAddrList maps rule source/destination members to address names ("any"
// and an empty list become "all"; literals register on first use).
func panAddrList(members []string, o *panObjects) []string {
	if panIsAny(members) {
		return []string{"all"}
	}
	for _, m := range members {
		o.describeAddress(m)
	}
	return slices.Clone(members)
}

func panOrAny(l []string) []string {
	if len(l) == 0 {
		return []string{"any"}
	}
	return l
}

// panSelector names one proxy-id / route selector after its CIDR (like the
// pfSense parser) and registers the literal as an address object. An empty or
// "any" value is the builtin "all".
func panSelector(v string, o *panObjects) model.Selector {
	if v == "" || strings.EqualFold(v, "any") {
		return model.Selector{Name: "all", Values: []string{"0.0.0.0/0 (any)"}}
	}
	n, ok := toNet(v)
	if !ok {
		return model.Selector{Name: v, Values: []string{v}}
	}
	o.describeAddress(v)
	val := n.String()
	if n.Bits() == n.Addr().BitLen() {
		val += " (host)"
	}
	return model.Selector{Name: v, Values: []string{val}}
}

// panProxyNet parses a proxy-id endpoint ("10.0.0.0/24", "any", empty).
func panProxyNet(v string) []netip.Prefix {
	if v == "" || strings.EqualFold(v, "any") {
		return []netip.Prefix{panAnyNet}
	}
	if n, ok := toNet(v); ok {
		return []netip.Prefix{n}
	}
	return nil
}
