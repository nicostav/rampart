package vendors

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"rampart/internal/fwanalysis"
	"rampart/internal/model"
)

// bsBuild is the pfSense/OPNsense Build: parse config.xml file(s) and
// normalize into the shared model.Site, mirroring mtBuild (zones from
// interfaces, filter rules → policies, synthesized services, phase-2
// selectors → tunnels for LinkSites).
func bsBuild(flavor string, configFiles []string, countersFile string) (*model.Site, *fwanalysis.Ctx, error) {
	var tree *bsNode
	var warnings []string
	var sources []string
	for _, f := range configFiles {
		raw, err := os.ReadFile(f)
		if err != nil {
			return nil, nil, err
		}
		r, err := parseBsXML(string(raw))
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", f, err)
		}
		if r.Name != flavor {
			if r.Name == pfsenseVendor || r.Name == opnsenseVendor {
				warnings = append(warnings, fmt.Sprintf("%s: the root element <%s> does not match the firewall type %q, so this may be an export of another product. It was read anyway.", filepath.Base(f), r.Name, flavor))
			}
		}
		if tree == nil {
			tree = r
		} else {
			tree.Children = append(tree.Children, r.Children...) // merge extra files
		}
		sources = append(sources, filepath.Base(f))
	}
	if tree == nil {
		return nil, nil, fmt.Errorf("no config files")
	}

	obj := newBsObjects(tree)
	var offAliases []string
	for _, a := range append(tree.at("aliases").kids("alias"), tree.at("OPNsense", "Firewall", "Alias", "aliases").kids("alias")...) {
		if v := a.val("enabled"); v == "0" || strings.EqualFold(v, "no") {
			offAliases = append(offAliases, a.val("name"))
		}
	}
	if len(offAliases) > 0 {
		warnings = append(warnings, fmt.Sprintf("%d disabled alias(es) are ignored, rules naming them match nothing: %s", len(offAliases), warnList(offAliases)))
	}

	hostname := tree.at("system").val("hostname")
	if d := tree.at("system").val("domain"); d != "" {
		if hostname != "" {
			hostname += "." + d
		} else {
			hostname = d
		}
	}
	if hostname == "" && len(configFiles) > 0 {
		hostname = filepath.Base(configFiles[0])
	}

	// ---- interfaces ----
	wanIfaces := map[string]bool{}
	wgIfaces := map[string]bool{}
	ifaceSet := map[string]bool{}
	ifaceEnabled := map[string]bool{}
	ifaceIP := map[string]string{}
	ifaceDescr := map[string]string{}
	ifaceDev := map[string]string{}
	var ifaceOrder []string
	for _, c := range tree.at("interfaces").kids("") {
		name := c.Name
		if name == "" {
			continue
		}
		ifaceOrder = append(ifaceOrder, name)
		ifaceSet[name] = true
		ifaceIP[name] = c.val("ipaddr")
		ifaceDescr[name] = strings.TrimSpace(c.val("descr"))
		ifaceDev[name] = c.val("if")
		if !bsIsTrue(c, "enable") {
			continue
		}
		ifaceEnabled[name] = true
		lname := strings.ToLower(name)
		// the interface that carries a gateway (or a PPPoE uplink) is the uplink, whatever it is called
		if strings.Contains(lname, "wan") || c.val("gateway") != "" || strings.EqualFold(c.val("ipaddr"), "pppoe") {
			wanIfaces[name] = true
		}
		if strings.HasPrefix(lname, "wg") || strings.EqualFold(c.val("type"), "wireguard") {
			wgIfaces[name] = true
		}
	}

	kindOf := func(z string) string {
		lz := strings.ToLower(z)
		if strings.HasPrefix(z, "ipsec:") || lz == "ipsec" || lz == "enc0" || bsVTIDev.MatchString(lz) {
			return "ipsec" // bsVTIDev: the interface of a VTI (route-based tunnel)
		}
		if wgIfaces[z] {
			return "wireguard"
		}
		if strings.Contains(lz, "wan") || wanIfaces[z] {
			return "wan"
		}
		return "internal"
	}

	// ---- IPsec: phase1/phase2 → vpn.ipsec + tunnels (phase-2 selectors) ----
	// phase2 entries may be nested inside phase1 (real pfSense exports) or
	// siblings under <ipsec> linked by <ikeid> (OPNsense-style exports).
	ipsecRoot := tree.at("ipsec")
	p1s := ipsecRoot.kids("phase1")
	p2Siblings := ipsecRoot.kids("phase2")
	var tunnels []fwanalysis.Tunnel
	tunnelIdx := map[string]int{}
	var vpnIPsec []model.IPsec
	var ipsecZoneNames []string
	ipsecGW := map[string]string{}
	for i, p1 := range p1s {
		if bsIsTrue(p1, "disabled") {
			continue
		}
		descr := p1.val("description") // pfSense spelling
		if descr == "" {
			descr = p1.val("descr") // OPNsense spelling
		}
		if descr == "" {
			if id := p1.val("ikeid"); id != "" {
				descr = "phase1-" + id
			} else {
				descr = fmt.Sprintf("phase1-%d", i+1)
			}
		}
		tname := "ipsec:" + descr
		ipsecZoneNames = append(ipsecZoneNames, tname)
		gw := p1.val("remote-gateway")
		if gw == "" {
			gw = p1.val("gateway")
		}
		if gw == "" {
			gw = "dynamic peer"
		}
		ipsecGW[tname] = gw

		s := bsSettings(p1)
		entry := model.IPsec{Name: tname, Settings: s, Phase2: []model.NamedSettings{}}

		ti, ok := tunnelIdx[tname]
		if !ok {
			ti = len(tunnels)
			tunnelIdx[tname] = ti
			tunnels = append(tunnels, fwanalysis.Tunnel{Name: tname, Phase1: tname, LocalNames: []model.Selector{}, RemoteNames: []model.Selector{}})
		}
		t := &tunnels[ti]
		t.RemoteAddrs = bsEndpointAddrs(gw)

		seenP2 := map[string]bool{}
		p2s := p1.kids("phase2")
		for _, p2 := range p2s {
			seenP2[p2.val("uniqid")] = true
		}
		for _, p2 := range p2Siblings {
			ikeid := p2.val("ikeid")
			if ikeid != "" && ikeid != p1.val("ikeid") {
				continue
			}
			if ikeid == "" && len(p1s) > 1 {
				continue // ambiguous sibling with several phase1s
			}
			if u := p2.val("uniqid"); u != "" && seenP2[u] {
				continue
			}
			p2s = append(p2s, p2)
		}

		for j, p2 := range p2s {
			if bsIsTrue(p2, "disabled") {
				continue
			}
			p2name := p2.val("description")
			if p2name == "" {
				p2name = p2.val("descr")
			}
			if p2name == "" {
				p2name = fmt.Sprintf("%s-p2-%d", descr, j+1)
			}
			ps := bsSettings(p2)
			entry.Phase2 = append(entry.Phase2, model.NamedSettings{Name: p2name, Settings: ps})

			for _, side := range []struct {
				keys []string
				dst  *[]netip.Prefix
				nam  *[]model.Selector
			}{{
				keys: []string{"localid", "local"},
				dst:  &t.Local, nam: &t.LocalNames,
			}, {
				keys: []string{"remoteid", "remote", "remote-network"},
				dst:  &t.Remote, nam: &t.RemoteNames,
			}} {
				for _, k := range side.keys {
					for _, sel := range p2.kids(k) {
						nets, name, values := bsSelector(sel, obj)
						*side.dst = append(*side.dst, nets...)
						if name != "" {
							*side.nam = append(*side.nam, model.Selector{Name: name, Values: values})
						}
					}
				}
			}
		}
		entry.Local = t.LocalNames
		entry.Remote = t.RemoteNames
		vpnIPsec = append(vpnIPsec, entry)
	}
	// OPNsense 26.x: IPsec lives in OPNsense/Swanctl (read next to the legacy section)
	vtiIface := map[string]string{} // VTI reqid -> key of the assigned interface (device ipsec<reqid>)
	for _, c := range tree.at("interfaces").kids("") {
		if m := bsVTIDev.FindStringSubmatch(c.val("if")); m != nil && bsIsTrue(c, "enable") {
			vtiIface[m[1]] = c.Name
		}
	}
	var vpnDialup []model.IPsec
	swan := &bsSwanctl{Tunnels: &tunnels, TunnelIdx: tunnelIdx, VPNIPsec: &vpnIPsec, Dialup: &vpnDialup,
		ZoneNames: &ipsecZoneNames, GW: ipsecGW, Warnings: &warnings, VTIIface: vtiIface}
	bsReadSwanctl(tree, swan)

	// ---- WireGuard (OPNsense <wireguard>; pfSense package not covered) ----
	var wireguard []model.Wireguard
	wgIdx := map[string]int{}
	for _, c := range tree.at("interfaces").kids("") {
		if !wgIfaces[c.Name] || !bsIsTrue(c, "enable") {
			continue
		}
		s := bsSettings(c)
		wgIdx[c.Name] = len(wireguard)
		wireguard = append(wireguard, model.Wireguard{Name: c.Name, Settings: s, Peers: []model.WireguardPeer{}})
	}
	for _, p := range tree.at("wireguard").kids("peer") {
		if bsIsTrue(p, "disabled") {
			continue
		}
		s := bsSettings(p)
		name := p.val("descr")
		if name == "" {
			name = p.val("public-key")
		}
		if name == "" {
			name = "peer"
		}
		peer := model.WireguardPeer{Name: name, Settings: s}
		ifc := p.val("interface")
		if i, ok := wgIdx[ifc]; ok {
			wireguard[i].Peers = append(wireguard[i].Peers, peer)
		} else if len(wireguard) > 0 {
			for i := range wireguard { // peer without interface: show on all
				wireguard[i].Peers = append(wireguard[i].Peers, peer)
			}
		} else {
			wgIdx["wireguard"] = len(wireguard)
			wireguard = append(wireguard, model.Wireguard{Name: "wireguard", Settings: bsSettings(tree.at("wireguard", "general")), Peers: []model.WireguardPeer{peer}})
		}
	}

	// ---- OpenVPN: servers → vpn.ssl portals, clients counted in settings ----
	var ovpnServers []model.NamedSettings
	var ovpnClients []any
	for _, s := range tree.at("openvpn").kids("openvpn-server") {
		if bsIsTrue(s, "disable") {
			continue
		}
		st := bsSettings(s)
		name := s.val("descr")
		if name == "" {
			name = "server-" + s.val("vpnid")
		}
		ovpnServers = append(ovpnServers, model.NamedSettings{Name: name, Settings: st})
	}
	for _, c := range tree.at("openvpn").kids("openvpn-client") {
		if bsIsTrue(c, "disable") {
			continue
		}
		for _, r := range c.kids("remote") {
			ovpnClients = append(ovpnClients, strings.TrimSpace(r.Text))
		}
	}

	// ---- NAT (outbound mode + manual/hybrid rules) ----
	natMode := tree.at("nat", "outbound").val("mode") // automatic | hybrid | manual | disabled
	var natRules []*bsNode
	for _, r := range tree.at("nat").kids("rule") {
		if bsIsTrue(r, "disabled") {
			continue
		}
		// rules with a <target> are port forwards / 1:1 NAT, not outbound
		// masquerade — expose them as vip-style objects instead
		if target := r.val("target"); target != "" {
			ifc := r.val("interface")
			ext := ifaceIP[ifc]
			if ext == "" {
				ext = ifc
			}
			lp := r.val("local-port")
			if lp == "" {
				lp = r.at("destination").val("port")
			}
			dp := r.at("destination").val("port")
			val := fmt.Sprintf("Port forward %s:%s → %s", ext, lp, target)
			if dp != "" && dp != lp {
				val = fmt.Sprintf("Port forward %s:%s → %s:%s", ext, lp, target, dp)
			}
			name := r.val("descr")
			if name == "" {
				name = "port-forward-" + target
			}
			obj.setAddr("nat:"+name, &addrDesc{Name: "nat:" + name, Kind: "vip", Type: "vip",
				Values: []string{val}, Comment: ptrStr(r.val("descr"))})
			continue
		}
		natRules = append(natRules, r)
	}

	// ---- filter rules → policies ----
	// Two rule shapes: classic pfSense (<filter><rule> with nested
	// <source>/<destination> blocks) and OPNsense MVC (<OPNsense><Firewall>
	// <Filter><rules><rule uuid> with flat source_net/destination_net fields).
	// Both normalize into bsRule.
	type bsRule struct {
		id, action, descr, direction, proto string
		ifaces                              []string
		src, dst                            []string
		dstPort, icmpTypes                  string
		disabled, log, notSrc, notDst       bool
		ipproto                             string
		extra                               []string // match conditions the model has no field for
	}
	// bsExtraConds lists what a rule matches beyond interface/address/protocol/destination port
	// ("key=value"), so it counts as narrowed and does not shadow other rules.
	bsExtraConds := func(pairs ...[2]string) []string {
		var out []string
		for _, kv := range pairs {
			if kv[1] != "" {
				out = append(out, kv[0]+"="+kv[1])
			}
		}
		return out
	}
	var rules []bsRule
	for i, r := range tree.at("filter").kids("rule") { // classic pfSense
		id := r.val("tracker")
		if id == "" {
			id = fmt.Sprintf("%d", i+1)
		}
		rules = append(rules, bsRule{
			id: id, action: r.val("type"), descr: r.val("descr"),
			direction: r.val("direction"), proto: r.val("protocol"),
			ifaces:    bsSplitList(r.val("interface")),
			src:       bsRuleAddr(r.at("source"), obj),
			dst:       bsRuleAddr(r.at("destination"), obj),
			dstPort:   r.at("destination").val("port"),
			icmpTypes: r.val("icmptype"),
			disabled:  bsIsTrue(r, "disabled"),
			log:       r.has("log"),
			notSrc:    r.has("source", "not"),
			notDst:    r.has("destination", "not"),
			ipproto:   strings.ToLower(r.val("ipprotocol")),
			extra: func() []string {
				x := bsExtraConds([2]string{"src-port", r.at("source").val("port")},
					[2]string{"gateway", r.val("gateway")}, [2]string{"schedule", r.val("sched")},
					[2]string{"tcpflags", strings.Join([]string{r.val("tcpflags1"), r.val("tcpflags2")}, "/")},
					[2]string{"os", r.val("os")})
				x = slices.DeleteFunc(x, func(c string) bool { return c == "tcpflags=/" })
				if bsIsTrue(r, "floating") {
					x = append(x, "floating=yes")
					if !bsIsTrue(r, "quick") {
						x = append(x, "quick=no") // first-match does not apply: a later rule can override it
					}
				}
				return x
			}(),
		})
	}
	for i, r := range tree.at("OPNsense", "Firewall", "Filter", "rules").kids("rule") { // OPNsense MVC
		id := r.Attrs["uuid"]
		if id == "" {
			id = r.val("sequence")
		}
		if id == "" {
			id = fmt.Sprintf("%d", i+1)
		}
		rules = append(rules, bsRule{
			id: id, action: r.val("action"), descr: r.val("description"),
			direction: r.val("direction"), proto: r.val("protocol"),
			ifaces:   bsSplitList(r.val("interface")),
			src:      bsFlatAddr(r.val("source_net"), obj, ifaceSet),
			dst:      bsFlatAddr(r.val("destination_net"), obj, ifaceSet),
			dstPort:  r.val("destination_port"),
			disabled: r.val("enabled") == "0",
			log:      r.val("log") == "1",
			notSrc:   r.val("source_not") == "1",
			notDst:   r.val("destination_not") == "1",
			ipproto:  strings.ToLower(r.val("ipprotocol")),
			extra: bsExtraConds([2]string{"src-port", r.val("source_port")}, [2]string{"gateway", r.val("gateway")},
				[2]string{"schedule", r.val("sched")}, [2]string{"os", r.val("os")}),
		})
	}

	expand := func(list []string) []string {
		var out []string
		for _, x := range list {
			lx := strings.ToLower(x)
			if lx == "ipsec" || lx == "enc0" {
				if len(ipsecZoneNames) > 0 {
					out = append(out, ipsecZoneNames...)
				} else {
					out = append(out, "ipsec")
				}
				continue
			}
			out = append(out, x)
		}
		return out
	}

	var policies []model.Policy
	for i, r := range rules {
		action := bsActionMap[strings.ToLower(r.action)]
		if action == "" {
			action = "deny"
			if t := strings.ToLower(r.action); t != "" {
				action = t
			}
		}

		var srcintf, dstintf []string
		switch strings.ToLower(r.direction) {
		case "out":
			srcintf = []string{"(any)"}
			dstintf = expand(r.ifaces)
		default: // "in" (default) / "any"
			srcintf = expand(r.ifaces)
			dstintf = []string{"(any)"}
		}
		if len(r.ifaces) == 0 {
			srcintf = []string{"(any)"}
			dstintf = []string{"(any)"}
		}

		svc := obj.registerService(r.proto, r.dstPort, r.icmpTypes)

		status := "enable"
		if r.disabled {
			status = "disable"
		}
		logtraffic := "disable"
		if r.log {
			logtraffic = "all"
		}
		p := model.Policy{
			Seq: i + 1, ID: r.id, Name: r.descr,
			Srcintf: srcintf, Dstintf: dstintf, Srcaddr: r.src, Dstaddr: r.dst,
			Service: []string{svc}, Action: action, Status: status, Schedule: "",
			Groups: []string{}, Users: []string{}, Nat: "disable", Poolname: []string{},
			Logtraffic: logtraffic, Comments: r.descr,
		}
		p.Conditions = append(p.Conditions, r.extra...)
		switch r.ipproto {
		case "inet6":
			p.Family = model.FamilyIPv6
		case "inet46":
			p.Family = model.FamilyDual
		}
		if r.notSrc {
			p.Conditions = append(p.Conditions, model.NegatedCond("source"))
		}
		if r.notDst {
			p.Conditions = append(p.Conditions, model.NegatedCond("destination"))
		}
		policies = append(policies, p)
	}

	// ---- synthesized tunnel policies (like MT's ipsec policies) ----
	// pfSense filter rules on the "IPsec" pseudo-interface reference the
	// tunnel zones directly; the synthesized in/out policies per phase-2
	// selector pair are what ComputePaths matches on (same as MT).
	var tunnelPolicies []model.Policy
	for _, t := range tunnels {
		label := strings.TrimPrefix(t.Name, "ipsec:")
		var localNames, remoteNames []string
		for _, s := range t.LocalNames {
			localNames = append(localNames, s.Name)
		}
		for _, s := range t.RemoteNames {
			remoteNames = append(remoteNames, s.Name)
		}
		if len(localNames) == 0 {
			localNames = []string{"all"}
		}
		if len(remoteNames) == 0 {
			remoteNames = []string{"all"}
		}
		base := model.Policy{
			Seq: 0, Name: "IPsec tunnel " + label, Chain: "ipsec", Service: []string{"ALL"},
			Action: "accept", Status: "enable", Schedule: "",
			Groups: []string{}, Users: []string{}, Nat: "disable", Poolname: []string{},
			Logtraffic: "all", Flags: []model.Flag{}, Tunnel: true,
		}
		out := base
		out.ID = "ipsec-out-" + label
		out.Srcintf = []string{"(any)"}
		out.Dstintf = []string{t.Name}
		out.Srcaddr = localNames
		out.Dstaddr = remoteNames
		out.Summary = fmt.Sprintf("Allow %s to reach %s through IPsec tunnel %s.", strings.Join(localNames, ", "), strings.Join(remoteNames, ", "), label)
		tunnelPolicies = append(tunnelPolicies, out)
		in := base
		in.ID = "ipsec-in-" + label
		in.Srcintf = []string{t.Name}
		in.Dstintf = []string{"(any)"}
		in.Srcaddr = remoteNames
		in.Dstaddr = localNames
		in.Summary = fmt.Sprintf("Allow %s arriving via IPsec tunnel %s to reach %s.", strings.Join(remoteNames, ", "), label, strings.Join(localNames, ", "))
		tunnelPolicies = append(tunnelPolicies, in)
	}
	policies = append(policies, tunnelPolicies...)
	for i := range policies {
		policies[i].Seq = i + 1
		if policies[i].Tunnel {
			policies[i].ID = fmt.Sprintf("tunnel-%d", i+1)
		}
	}

	// ---- zones ----
	var zoneOrder []string
	zoneIdx := map[string]*zoneB{}
	getZone := func(name string) *zoneB {
		if zb, ok := zoneIdx[name]; ok {
			return zb
		}
		zb := newZoneB(name, kindOf(name))
		zoneIdx[name] = zb
		zoneOrder = append(zoneOrder, name)
		return zb
	}
	for _, name := range ifaceOrder { // every enabled interface is a zone (a disabled one only if a rule names it)
		if ifaceEnabled[name] {
			getZone(name)
		}
	}
	for _, p := range policies {
		for _, z := range append(slices.Clone(p.Srcintf), p.Dstintf...) {
			getZone(z)
		}
	}
	for _, z := range ipsecZoneNames {
		getZone(z)
	}

	fillZone := func(z string, zb *zoneB) {
		for _, name := range obj.order {
			a := obj.addr[name]
			if a.Type == "interface-subnet" && a.Interface != nil && *a.Interface == z && len(a.Nets) > 0 {
				zb.subnets = append(zb.subnets, fwanalysis.SubnetNets{Name: a.Name, Values: a.Values, Nets: a.Nets})
				zb.z.SubnetSource = "interface address on " + z
			}
		}
		if pool, ok := swan.PoolZones[z]; ok { // remote access: the clients' addresses are the zone
			var vals []string
			for _, n := range pool.Nets {
				vals = append(vals, n.String())
			}
			if len(pool.Nets) > 0 {
				zb.subnets = []fwanalysis.SubnetNets{{Name: "pool " + pool.Name, Values: vals, Nets: pool.Nets}}
				zb.z.SubnetSource = "IPsec client pool " + pool.Name
			}
			zb.z.Info = append(zb.z.Info, "IPsec remote access (mobile clients, pool "+pool.Name+")")
		} else if ti, ok := tunnelIdx[z]; ok && swan.VTITunnel[z] {
			// route-based tunnel: the selectors are catch-all, the networks behind it are the
			// static routes whose gateway is on the VTI interface
			if nets := bsRoutesVia(tree, z); len(nets) > 0 {
				var vals []string
				for _, n := range nets {
					vals = append(vals, n.String())
				}
				zb.subnets = []fwanalysis.SubnetNets{{Name: "routes via " + z, Values: vals, Nets: nets}}
				zb.z.SubnetSource = "static routes via the VTI"
			}
			zb.z.Info = append(zb.z.Info, "IPsec VTI to "+ipsecGW[z]+" (route-based tunnel)", "Peer phase 1: "+strings.TrimPrefix(tunnels[ti].Phase1, "ipsec:"))
		} else if ti, ok := tunnelIdx[z]; ok {
			t := tunnels[ti]
			zb.subnets = nil
			for _, n := range t.RemoteNames {
				zb.subnets = append(zb.subnets, fwanalysis.SubnetNets{Name: n.Name, Values: n.Values, Nets: t.Remote})
			}
			zb.z.SubnetSource = "IPsec phase 2 remote selector"
			peer := strings.TrimPrefix(z, "ipsec:")
			gw := ipsecGW[z]
			zb.z.Info = append(zb.z.Info, "IPsec tunnel to "+gw, "Peer phase 1: "+peer)
		}
		if zb.z.Kind == "wan" {
			zb.z.Info = append(zb.z.Info, "Internet / untrusted")
		}
	}
	for _, z := range zoneOrder {
		fillZone(z, zoneIdx[z])
	}

	// ---- fallback zone inference from address objects (like MT) ----
	zoneNetsOf := func(zb *zoneB) []netip.Prefix {
		var out []netip.Prefix
		for _, s := range zb.subnets {
			out = append(out, s.Nets...)
		}
		return out
	}
	// wanZone returns the existing wan-kind zone (e.g. the "wan" interface),
	// creating a synthetic "WAN" zone when the export has none.
	wanZone := func() string {
		for _, z := range zoneOrder {
			if zoneIdx[z].z.Kind == "wan" {
				return z
			}
		}
		if _, ok := zoneIdx["WAN"]; !ok {
			zb := newZoneB("WAN", "wan")
			zoneIdx["WAN"] = zb
			zoneOrder = append(zoneOrder, "WAN")
			fillZone("WAN", zb)
		}
		return "WAN"
	}
	var wanGuess []string
	for pi := range policies {
		p := &policies[pi]
		for _, side := range []struct {
			ifaces *[]string
			addrs  []string
			isDst  bool
		}{{&p.Srcintf, p.Srcaddr, false}, {&p.Dstintf, p.Dstaddr, true}} {
			if !slices.Equal(*side.ifaces, []string{"(any)"}) {
				continue
			}
			var nets []netip.Prefix
			for _, a := range side.addrs {
				for _, n := range obj.Nets(a) {
					if n.Bits() > 0 {
						nets = append(nets, n)
					}
				}
			}
			if len(nets) == 0 {
				// destination "any" (no concrete nets) stays (any): the rule
				// allows every destination, not only the internet
				continue
			}
			var matches []string
			seenM := map[string]bool{}
			for _, z := range zoneOrder {
				zn := zoneNetsOf(zoneIdx[z])
				for _, n := range nets {
					for _, m := range zn {
						if n.Addr().BitLen() == m.Addr().BitLen() && n.Overlaps(m) {
							if !seenM[z] {
								matches = append(matches, z)
								seenM[z] = true
							}
							break
						}
					}
				}
			}
			if len(matches) == 1 {
				*side.ifaces = []string{matches[0]}
			} else if len(matches) == 0 {
				*side.ifaces = []string{wanZone()}
				wanGuess = append(wanGuess, fmt.Sprintf("%s (%s)", p.Name, strings.Join(side.addrs, ", ")))
			}
		}
	}

	if len(wanGuess) > 0 {
		warnings = append(warnings, fmt.Sprintf("%d rule side(s) use addresses that are in none of the interface subnets, so they were assumed to be on the internet (WAN) side: %s",
			len(wanGuess), strings.Join(wanGuess[:min(5, len(wanGuess))], "; ")))
	}

	// ---- zone names: the interface description instead of its config key ----
	// Rules and the config name an interface by key (wan, lan, opt1, ...); the
	// description the admin gave it (USERS, SERVERS, ...) is what people know it
	// by. Everything above works on keys, so rename only now.
	ifaceLabel := map[string]string{}
	{
		reserved := map[string]bool{"(any)": true, "any": true, "all": true, "ipsec": true, "enc0": true}
		taken := map[string]bool{}
		for _, k := range ifaceOrder {
			taken[strings.ToLower(k)] = true
		}
		for _, k := range ifaceOrder {
			d := ifaceDescr[k]
			if d == "" || d == k {
				continue
			}
			l := d
			if strings.EqualFold(d, k) {
				delete(taken, strings.ToLower(k)) // only differs in case: not a collision
			}
			if reserved[strings.ToLower(l)] || taken[strings.ToLower(l)] {
				l = d + " (" + k + ")"
			}
			if taken[strings.ToLower(l)] {
				continue // still not unique: keep the key
			}
			taken[strings.ToLower(l)] = true
			ifaceLabel[k] = l
		}
	}
	relabel := func(l []string) {
		for i, z := range l {
			if n, ok := ifaceLabel[z]; ok {
				l[i] = n
			}
		}
	}
	if len(ifaceLabel) > 0 {
		for pi := range policies {
			relabel(policies[pi].Srcintf)
			relabel(policies[pi].Dstintf)
		}
		relabel(zoneOrder)
		for k, l := range ifaceLabel {
			if zb, ok := zoneIdx[k]; ok {
				delete(zoneIdx, k)
				zoneIdx[l] = zb
				zb.z.Name = l
			}
		}
	}
	// a VTI tunnel is named after its interface: follow the interface's rename
	for i := range tunnels {
		if l, ok := ifaceLabel[tunnels[i].Name]; ok && swan.VTITunnel[tunnels[i].Name] {
			tunnelIdx[l] = tunnelIdx[tunnels[i].Name]
			delete(tunnelIdx, tunnels[i].Name)
			tunnels[i].Name = l
		}
	}
	for _, k := range ifaceOrder {
		name := k
		if l, ok := ifaceLabel[k]; ok {
			name = l
		}
		if zb, ok := zoneIdx[name]; ok {
			info := "Interface " + k
			if dev := ifaceDev[k]; dev != "" {
				info += " (" + dev + ")"
			}
			zb.z.Info = append(zb.z.Info, info)
			if c := tree.at("interfaces", k); c != nil {
				lines, tracked := bsIPv6ModeInfo(c)
				zb.z.Info = append(zb.z.Info, lines...)
				if tracked != "" {
					warnings = append(warnings, fmt.Sprintf("Interface %s tracks the IPv6 prefix delegated to %s: the provider hands out that network at runtime, so the export names no IPv6 subnet for it. IPv6 rules on this interface cannot be checked against a network, and the flow tester cannot tell by address that an IPv6 source belongs to it.", name, tracked))
				}
			}
		}
	}

	// ---- NAT heuristic (after dstintf inference) ----
	for pi := range policies {
		p := &policies[pi]
		if p.Action != "accept" || p.Tunnel || p.IPv6Only() { // outbound NAT is an IPv4 matter
			continue
		}
		srcNets := obj.Nets(p.Srcaddr[0])
		for _, a := range p.Srcaddr {
			srcNets = append(srcNets, obj.Nets(a)...)
		}
		dstNets := obj.Nets(p.Dstaddr[0])
		for _, a := range p.Dstaddr {
			dstNets = append(dstNets, obj.Nets(a)...)
		}
		// an "any" destination includes the internet, so outbound NAT applies
		dstAny := slices.Equal(p.Dstintf, []string{"(any)"})
		dstWAN := dstAny && slices.Equal(p.Dstaddr, []string{"all"})
		for _, z := range p.Dstintf {
			if zb := zoneIdx[z]; zb != nil && zb.z.Kind == "wan" {
				dstWAN = true
			}
		}
		for _, nr := range natRules {
			if nr.val("target") != "" {
				continue // port forward, not outbound NAT
			}
			nif := nr.val("interface")
			if l, ok := ifaceLabel[nif]; ok {
				nif = l
			}
			if nif != "" && !dstAny && !slices.Contains(p.Dstintf, nif) {
				continue
			}
			snets := bsRuleAddrNets(nr.at("source"), obj)
			if len(snets) > 0 && len(srcNets) > 0 && !fwanalysis.Overlaps(snets, srcNets) {
				continue
			}
			dnets := bsRuleAddrNets(nr.at("destination"), obj)
			if len(dnets) > 0 && len(dstNets) > 0 && !fwanalysis.Overlaps(dnets, dstNets) {
				continue
			}
			pool := nr.val("target")
			if pool == "" {
				pool = "interface address"
			}
			if d := nr.val("descr"); d != "" {
				pool += " (" + d + ")"
			}
			p.Nat = "enable"
			p.Poolname = []string{pool}
			break
		}
		if p.Nat == "disable" && dstWAN && (natMode == "automatic" || natMode == "hybrid") {
			p.Nat = "enable"
			p.Poolname = []string{"outbound " + natMode}
		}
	}

	// ---- counters (matched by rule tracker id, else positionally) ----
	if countersFile != "" {
		if _, err := os.Stat(countersFile); err == nil {
			raw, err := os.ReadFile(countersFile)
			if err != nil {
				return nil, nil, err
			}
			var rows []map[string]any
			if err := json.Unmarshal(raw, &rows); err != nil {
				return nil, nil, fmt.Errorf("counters file %s: %w", countersFile, err)
			}
			sources = append(sources, filepath.Base(countersFile))
			var nonTunnel []model.Policy
			for _, p := range policies {
				if !p.Tunnel {
					nonTunnel = append(nonTunnel, p)
				}
			}
			bsMatchCounters(nonTunnel, rows, &warnings)
			copy(policies, nonTunnel) // non-tunnel policies are the first len(nonTunnel)
		}
	}

	// ---- objects per zone + consistency check ----
	addrUsage := map[string]map[string]bool{}
	usageOrder := map[string][]string{}
	for pi := range policies {
		p := &policies[pi]
		p.Flags = []model.Flag{}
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
				// A rule on the shared ipsec/enc0 interface is expanded to every tunnel zone; the
				// address only has to fit the union of those tunnels, not each one.
				var tunZones []string
				for _, z := range side.ifaces {
					if zoneIdx[z].z.Kind == "ipsec" {
						tunZones = append(tunZones, z)
					}
				}
				groupTun := len(tunZones) > 1
				for _, z := range side.ifaces {
					zb := zoneIdx[z]
					if a != "all" {
						zb.addObject(a, p.ID)
					}
					if zoneMismatchExempt(zb.z.Kind) || (groupTun && zb.z.Kind == "ipsec") {
						continue
					}
					// compare within the rule's family (a v6 rule in a zone with only IPv4 subnets says nothing)
					inFamily := func(pf netip.Prefix) bool { return pf.Addr().Is4() == p.MatchesIPv4() }
					var znets []netip.Prefix
					for _, sn := range zb.subnets {
						znets = append(znets, slices.DeleteFunc(slices.Clone(sn.Nets), func(pf netip.Prefix) bool { return !inFamily(pf) })...)
					}
					var anets []netip.Prefix
					for _, n := range obj.Nets(a) {
						if n.Bits() > 0 && inFamily(n) {
							anets = append(anets, n)
						}
					}
					if len(znets) > 0 && len(anets) > 0 && !fwanalysis.Overlaps(anets, znets) {
						msg := fmt.Sprintf("%s %s is outside the known subnets of %s", side.label, a, z)
						p.Flags = append(p.Flags, model.Flag{Key: "zone-mismatch", Text: msg})
						zb.addMismatch(a, p.ID)
					}
				}
				if groupTun {
					inFamily := func(pf netip.Prefix) bool { return pf.Addr().Is4() == p.MatchesIPv4() }
					var znets, anets []netip.Prefix
					for _, z := range tunZones {
						for _, sn := range zoneIdx[z].subnets {
							znets = append(znets, slices.DeleteFunc(slices.Clone(sn.Nets), func(pf netip.Prefix) bool { return !inFamily(pf) })...)
						}
					}
					for _, n := range obj.Nets(a) {
						if n.Bits() > 0 && inFamily(n) {
							anets = append(anets, n)
						}
					}
					if len(znets) > 0 && len(anets) > 0 && !fwanalysis.Overlaps(anets, znets) {
						msg := fmt.Sprintf("%s %s is outside the known subnets of all IPsec tunnels", side.label, a)
						p.Flags = append(p.Flags, model.Flag{Key: "zone-mismatch", Text: msg})
						for _, z := range tunZones {
							zoneIdx[z].addMismatch(a, p.ID)
						}
					}
				}
			}
		}
	}

	// ---- flags & summary ----
	for pi := range policies {
		p := &policies[pi]
		if pi < len(rules) && (rules[pi].notSrc || rules[pi].notDst) {
			what := "Source"
			if rules[pi].notDst {
				what = "Destination"
			}
			if rules[pi].notSrc && rules[pi].notDst {
				what = "Source and destination"
			}
			p.Flags = append(p.Flags, model.Flag{Key: "negated", Text: what + " match is inverted (not)"})
		}
		if p.Action == "accept" && !p.Tunnel {
			if slices.Contains(p.Service, "ALL") {
				p.Flags = append(p.Flags, model.Flag{Key: "all-service", Text: "Allows ALL services"})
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
				p.Flags = append(p.Flags, model.Flag{Key: "log", Text: "Rule does not log all sessions"})
			}
		}
		if v, ok := p.BytesNumVal(); ok && v == 0 {
			p.Flags = append(p.Flags, model.Flag{Key: "zero", Text: "0 B – no traffic since counter reset"})
		}
		if p.Name == "" {
			p.Flags = append(p.Flags, model.Flag{Key: "unnamed", Text: "Rule has no comment/name"})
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
		if p.Tunnel {
			continue
		}
		for _, a := range p.Srcintf {
			for _, b := range p.Dstintf {
				k := flowKey{a, b}
				fi, ok := flowIdx[k]
				if !ok {
					flows = append(flows, model.Flow{From: a, To: b, Policies: []string{}, AllService: false, BytesNum: 0})
					fi = len(flows) - 1
					flowIdx[k] = fi
				}
				f := &flows[fi]
				f.Policies = append(f.Policies, p.ID)
				if p.Action == "accept" && slices.Contains(p.Service, "ALL") {
					f.AllService = true
				}
				if v, ok := p.BytesNumVal(); ok {
					f.BytesNum += v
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
	var names []string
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
		if entry.Interface != nil {
			if l, ok := ifaceLabel[*entry.Interface]; ok {
				entry.Interface = ptrStr(l)
			}
		}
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
	var svcNames []string
	for n := range svcSet {
		svcNames = append(svcNames, n)
	}
	slices.Sort(svcNames)
	services := map[string]model.Service{}
	for _, n := range svcNames {
		s := obj.describeService(n)
		var used []string
		for _, p := range policies {
			if !p.Tunnel && slices.Contains(p.Service, n) {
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
		var objs []string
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
	if len(ovpnServers) > 0 || len(ovpnClients) > 0 {
		sslSettings["openvpn-servers"] = len(ovpnServers)
		sslSettings["openvpn-clients"] = ovpnClients
	}
	vpn := model.VPN{
		IPsec: vpnIPsec,
		SSL:   model.SSL{Settings: sslSettings, AuthRules: []map[string]any{}, Portals: ovpnServers},
	}
	if len(wireguard) > 0 {
		vpn.Wireguard = wireguard
	}
	if len(vpnDialup) > 0 {
		vpn.Dialup = vpnDialup
	}

	countersAttached := false
	for _, p := range policies {
		if p.Bytes != nil {
			countersAttached = true
			break
		}
	}
	data := &model.Site{
		Meta: model.Meta{
			Hostname: hostname, Vendor: flavor, Sources: nzS(sources), ConfigDate: bsConfigDate(tree),
			Counters: countersAttached, Warnings: nzS(warnings),
		},
		Zones:     withoutAnyZones(zoneList),
		Policies:  policies,
		Flows:     flows,
		Addresses: addresses,
		Services:  services,
		VPN:       vpn,
	}
	obj.freeze()
	ctx := &fwanalysis.Ctx{Obj: obj, Zones: zoneCtx, Tunnels: tunnels, Data: data, Policies: policies, Raw: tree}
	return data, ctx, nil
}

// bsSelector reads one phase-2 selector element (<localid>/<remoteid> with
// <type> + <address>) into nets + a display name/values. A type without an
// address names an interface ("lan", "opt1", …) → that interface's subnet.
func bsSelector(sel *bsNode, o *bsObjects) (nets []netip.Prefix, name string, values []string) {
	if sel == nil {
		return nil, "", nil
	}
	typ := strings.ToLower(sel.val("type"))
	addr := strings.TrimSpace(sel.val("address"))
	// Real pfSense/OPNsense exports store a network as <address>10.20.0.0</address><netbits>16</netbits>
	// (the prefix is only inside <address> in hand-written configs). Dropping the netbits turned every
	// such network into a /32 host, so the tunnel never matched its peer's selectors.
	if bits := strings.TrimSpace(sel.val("netbits")); bits != "" && addr != "" && !strings.Contains(addr, "/") {
		if _, err := netip.ParsePrefix(addr + "/" + bits); err == nil {
			addr += "/" + bits
		}
	}
	name = addr
	if name == "" {
		name = typ
	}
	switch {
	case addr == "" && (typ == "" || typ == "any"):
		return []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, name, []string{"0.0.0.0/0 (any)"}
	case addr == "" && (typ == "network" || typ == "address" || typ == "dynamic" || typ == "mobile"):
		return nil, name, nil // selector type without a concrete value
	case addr == "":
		// type names an interface ("lan", "wan", …) → its subnet
		ref := bsNetworkRef(typ, o)
		return o.Nets(ref), ref, []string{ref}
	case strings.EqualFold(addr, "any") || typ == "any":
		return []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, name, []string{"0.0.0.0/0 (any)"}
	}
	if net, ok := toNet(addr); ok {
		o.describeAddress(addr)
		val := net.String()
		if net.Bits() == net.Addr().BitLen() {
			val += " (host)"
		}
		return []netip.Prefix{net}, name, []string{val}
	}
	return nil, name, []string{addr}
}

// bsRuleAddrNets resolves a rule address block to nets (for NAT matching).
func bsRuleAddrNets(n *bsNode, o *bsObjects) []netip.Prefix {
	var out []netip.Prefix
	for _, a := range bsRuleAddr(n, o) {
		out = append(out, o.Nets(a)...)
	}
	return out
}

// ---- counters ---------------------------------------------------------------

// bsMatchCounters attaches counter rows to policies: by rule <tracker> id
// (pfSense logs reference it) when present, else positionally with an action
// sanity check (like MT).
func bsMatchCounters(policies []model.Policy, rows []map[string]any, warnings *[]string) {
	if len(rows) == 0 {
		return
	}
	byTracker := map[string]map[string]any{}
	haveTracker := false
	for _, r := range rows {
		t := ""
		if v, ok := r["tracker"]; ok {
			t = fmt.Sprintf("%v", v)
		}
		if t != "" {
			byTracker[t] = r
			haveTracker = true
		}
	}
	if haveTracker {
		matched := 0
		for i := range policies {
			if r, ok := byTracker[policies[i].ID]; ok {
				attachBytes(&policies[i], r)
				matched++
			}
		}
		if matched == 0 {
			*warnings = append(*warnings, "The counter file identifies rules by tracker id, but none of those ids is a rule of this config, so no counters are shown.")
		}
		return
	}
	var mism []string
	for i := range policies {
		if i >= len(rows) {
			break
		}
		action, _ := rows[i]["action"].(string)
		if bsActionMap[strings.ToLower(action)] != policies[i].Action {
			mism = append(mism, policies[i].ID)
		}
	}
	if len(mism) > 0 {
		*warnings = append(*warnings, fmt.Sprintf("The counter file does not match this config: its rows do not follow the order of the rules (first differences at rule IDs %s), so no counters are shown.", strings.Join(mism[:min(5, len(mism))], ", ")))
		return
	}
	for i := range policies {
		if i < len(rows) {
			attachBytes(&policies[i], rows[i])
		}
	}
}
