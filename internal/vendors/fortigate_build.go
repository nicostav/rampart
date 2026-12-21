package vendors

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"rampart/internal/fwanalysis"
	"rampart/internal/model"
)

// zoneB is the per-zone build state; z is shared with Data.Zones and the ctx
// (so link_sites' "Peer: ..." info append shows up in the JSON, like Python).
type zoneB struct {
	z        *model.Zone
	subnets  []fwanalysis.SubnetNets
	objects  map[string]map[string]bool
	objOrder []string
	mismatch map[string]map[string]bool
	misOrder []string
}

func newZoneB(name, kind string) *zoneB {
	return &zoneB{
		z:        &model.Zone{Name: name, Kind: kind, Info: []string{}, Subnets: []model.ZoneSubnet{}, Objects: []string{}, Mismatch: map[string]any{}},
		objects:  map[string]map[string]bool{},
		mismatch: map[string]map[string]bool{},
	}
}

func (zb *zoneB) addObject(a, id string) {
	if _, ok := zb.objects[a]; !ok {
		zb.objects[a] = map[string]bool{}
		zb.objOrder = append(zb.objOrder, a)
	}
	zb.objects[a][id] = true
}

func (zb *zoneB) addMismatch(a, id string) {
	if _, ok := zb.mismatch[a]; !ok {
		zb.mismatch[a] = map[string]bool{}
		zb.misOrder = append(zb.misOrder, a)
	}
	zb.mismatch[a][id] = true
}

func fgBuild(configFiles []string, countersFile string) (*model.Site, *fwanalysis.Ctx, error) {
	tree := newFgTree()
	meta := map[string]string{}
	var warnings []string
	var sources []string
	for _, f := range configFiles {
		raw, err := os.ReadFile(f)
		if err != nil {
			return nil, nil, err
		}
		if h := fgParseConfig(string(raw), tree); h != "" {
			if _, ok := meta["hostname"]; !ok {
				meta["hostname"] = h
			}
		}
		sources = append(sources, filepath.Base(f))
	}
	warnings = append(warnings, fgFlattenVdoms(tree)...)
	// tables the analysis does not read: say so instead of silently dropping them
	for _, t := range []struct{ path, what string }{
		{"firewall local-in-policy", "local-in policies (traffic to the firewall itself)"},
		{"firewall local-in-policy6", "IPv6 local-in policies"},
		{"firewall proxy-policy", "explicit proxy policies"},
		{"firewall central-snat-map", "central SNAT rules"},
		{"firewall DoS-policy", "DoS policies"},
	} {
		if n := len(tree.section(t.path).entryOrder); n > 0 {
			warnings = append(warnings, fmt.Sprintf("%d %s (config %s) are in the export but not read, so they are not part of the paths, the flow tester or the audit.", n, t.what, t.path))
		}
	}
	obj := newFgObjects(tree)
	warnings = append(warnings, obj.problems()...)

	// ---- policies ----
	// `firewall policy` and `firewall policy6` share their fields; the IPv6
	// ones get the id "v6-<id>" (ids are unique per table only) and Family ipv6.
	mkPolicy := func(e fgNamed, seq int, id string, v6 bool) model.Policy {
		s := e.Node.Settings
		p := model.Policy{
			Seq:        seq,
			ID:         id,
			Name:       fgFirst(s, "name", ""),
			Srcintf:    nzS(s["srcintf"]),
			Dstintf:    nzS(s["dstintf"]),
			Srcaddr:    nzS(s["srcaddr"]),
			Dstaddr:    nzS(s["dstaddr"]),
			Service:    nzS(s["service"]),
			Action:     fgFirst(s, "action", "deny"),
			Status:     fgFirst(s, "status", "enable"),
			Schedule:   fgFirst(s, "schedule", ""),
			Groups:     nzS(s["groups"]),
			Users:      nzS(s["users"]),
			Nat:        fgFirst(s, "nat", "disable"),
			Logtraffic: fgFirst(s, "logtraffic", "utm"),
			UTMStatus:  ptrStr(fgFirst(s, "utm-status", fgFirst(s, "utm_status", "disable"))),
			Comments:   fgFirst(s, "comments", ""),
		}
		if v6 {
			p.Family = model.FamilyIPv6
		}
		if fgFirst(s, "ippool") == "enable" {
			p.Poolname = nzS(slices.Concat(s["poolname"], s["poolname6"]))
		} else {
			p.Poolname = []string{}
		}
		for _, is := range []struct{ flag, side, prefix string }{{"internet-service", "destination", "internet-service"}, {"internet-service-src", "source", "internet-service-src"}} {
			if fgFirst(s, is.flag, "disable") != "enable" {
				continue
			}
			var names []string
			for _, k := range []string{is.prefix + "-name", is.prefix + "-group", is.prefix + "-custom", is.prefix + "-custom-group"} {
				for _, n := range s[k] {
					names = append(names, "internet-service:"+n)
				}
			}
			if len(names) == 0 {
				names = []string{"internet-service:(unspecified)"}
			}
			if is.side == "destination" {
				p.Dstaddr = names
				p.Service = []string{"internet-service"}
			} else {
				p.Srcaddr = names
			}
			p.Conditions = append(p.Conditions, "internet-service="+is.side)
		}
		for _, n := range []struct{ key, side string }{{"srcaddr-negate", "source"}, {"dstaddr-negate", "destination"}, {"service-negate", "service"}} {
			if fgFirst(s, n.key, "disable") == "enable" {
				p.Conditions = append(p.Conditions, model.NegatedCond(n.side))
			}
		}
		// FortiOS enforces security profiles when any of them is attached
		// (profile-group, or the individual sensors); utm-status alone is not
		// reliable across versions.
		if prof := fgSecurityProfiles(s); prof != "" {
			p.Profiles = &model.Maybe{Val: prof}
			if *p.UTMStatus != "enable" {
				p.UTMStatus = ptrStr("enable")
			}
		}
		return p
	}
	var policies []model.Policy
	for seq, e := range tree.section("firewall policy").entriesInOrder() {
		policies = append(policies, mkPolicy(e, seq+1, e.Name, false))
	}

	// ---- counters ----
	var implicit *struct {
		bytes    any
		bytesNum *float64
		log      string
	}
	countersAttached := false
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
			if extra := fgMatchCounters(policies, rows, &warnings); extra != nil {
				countersAttached = true
				for _, r := range extra {
					if strings.ToUpper(getStr(r, "Action", "")) == "DENY" {
						implicit = &struct {
							bytes    any
							bytesNum *float64
							log      string
						}{bytes: r["Bytes"], bytesNum: fwanalysis.ParseBytes(getStr(r, "Bytes", "")), log: getStr(r, "Log", "")}
					}
				}
			}
		}
	}

	// IPv6 policies come after the counters: the counter export belongs to the
	// IPv4 table and must not be matched against them.
	for _, e := range tree.section("firewall policy6").entriesInOrder() {
		policies = append(policies, mkPolicy(e, len(policies)+1, "v6-"+e.Name, true))
	}

	// ---- VPN ----
	p1 := tree.section("vpn ipsec phase1-interface").entriesInOrder()
	p2 := tree.section("vpn ipsec phase2-interface").entriesInOrder()
	ssl := tree.section("vpn ssl settings")
	portals := tree.section("vpn ssl web portal").entriesInOrder()
	var ipsec, dialup []model.IPsec
	p1names := map[string]bool{}
	for _, e := range p1 {
		p1names[e.Name] = true
		var phase2 []model.NamedSettings
		for _, e2 := range p2 {
			if fgFirst(e2.Node.Settings, "phase1name") == e.Name {
				phase2 = append(phase2, model.NamedSettings{Name: e2.Name, Settings: fgSettings(e2.Node.Settings)})
			}
		}
		s := fgSettings(e.Node.Settings)
		entry := model.IPsec{Name: e.Name, Settings: s, Phase2: phase2}
		// dynamic / mode-cfg phase1 = client-to-site (dialup), not site-to-site
		if fgFirst(e.Node.Settings, "type") == "dynamic" || slices.Contains(e.Node.Settings["mode-cfg"], "enable") {
			dialup = append(dialup, entry)
		} else {
			ipsec = append(ipsec, entry)
		}
	}
	var modeCfg []model.NamedSettings
	for _, e := range tree.section("vpn ipsec mode-cfg").entriesInOrder() {
		modeCfg = append(modeCfg, model.NamedSettings{Name: e.Name, Settings: fgSettingsDeep(e.Node)})
	}
	var authRules []map[string]any
	if ar := ssl.subGet("authentication-rule"); ar != nil {
		for _, e := range ar.entriesInOrder() {
			m := map[string]any{"id": e.Name}
			for k, v := range e.Node.Settings {
				m[k] = strings.Join(v, " ")
			}
			authRules = append(authRules, m)
		}
	}
	var portalList []model.NamedSettings
	for _, e := range portals {
		portalList = append(portalList, model.NamedSettings{Name: e.Name, Settings: fgSettings(e.Node.Settings)})
	}
	vpn := model.VPN{
		IPsec: ipsec,
		SSL:   model.SSL{Settings: fgSettings(ssl.Settings), AuthRules: authRules, Portals: portalList},
	}
	if len(dialup) > 0 {
		vpn.Dialup = dialup
	}
	if len(modeCfg) > 0 {
		vpn.IPsecModeCfg = modeCfg
	}

	// ---- FortiGate zones that wrap IPsec tunnel interfaces ----
	// A policy names the zone (config system zone), never its member interface, so a zone such as
	// Z_VPN_BR1 = {VPN_BR1} must be tied to its tunnel, or the tunnel is never matched to its policies
	// and every rule behind it looks like it has no counterpart on the peer.
	//   - one tunnel in the zone: the tunnel is analysed under the zone's name (policies stay unchanged)
	//   - several tunnels in the zone: a policy on the zone applies to each member, so the zone is
	//     replaced by its tunnels in the policies' interface lists
	//   - tunnel mixed with other interfaces: cannot be linked cleanly, reported as a warning
	tunnelZone := map[string]string{} // phase-1 name -> zone that names it in policies
	ipsecZone := map[string]bool{}    // zones made only of tunnel interfaces
	expandZone := map[string][]string{}
	for _, e := range tree.section("system zone").entriesInOrder() {
		var tun, other []string
		for _, m := range e.Node.Settings["interface"] {
			if p1names[m] {
				tun = append(tun, m)
			} else {
				other = append(other, m)
			}
		}
		switch {
		case len(tun) == 0:
		case len(other) > 0:
			warnings = append(warnings, fmt.Sprintf("Zone %s contains IPsec tunnel interfaces (%s) together with other interfaces, so a policy that uses the zone cannot be tied to one tunnel: the tunnels are not linked to those policies.",
				e.Name, strings.Join(tun, ", ")))
		case len(tun) == 1:
			ipsecZone[e.Name] = true
			tunnelZone[tun[0]] = e.Name
		default:
			ipsecZone[e.Name] = true
			expandZone[e.Name] = tun
		}
	}
	if len(expandZone) > 0 {
		for i := range policies {
			policies[i].Srcintf = fgExpandZones(policies[i].Srcintf, expandZone)
			policies[i].Dstintf = fgExpandZones(policies[i].Dstintf, expandZone)
		}
	}
	// the name a tunnel goes by in policies and zones (its zone when it has one)
	tunnelName := func(phase1 string) string {
		if z, ok := tunnelZone[phase1]; ok {
			return z
		}
		return phase1
	}

	// ---- zones ----
	var zoneOrder []string
	zoneIdx := map[string]*zoneB{}
	// zone members and interface roles decide the kind, not just the zone's name
	zoneMembersOf := map[string][]string{}
	intrazoneAllow := map[string]bool{}
	for _, e := range tree.section("system zone").entriesInOrder() {
		zoneMembersOf[e.Name] = e.Node.Settings["interface"]
		intrazoneAllow[e.Name] = fgFirst(e.Node.Settings, "intrazone", "deny") == "allow"
	}
	wanRole := map[string]bool{}
	for _, e := range tree.section("system interface").entriesInOrder() {
		if fgFirst(e.Node.Settings, "role", "") == "wan" {
			wanRole[e.Name] = true
		}
	}
	getZone := func(name string) *zoneB {
		if zb, ok := zoneIdx[name]; ok {
			return zb
		}
		kind := "internal"
		members := []string{name}
		if m := zoneMembersOf[name]; len(m) > 0 {
			members = append(members, m...)
		}
		isWan := false
		for _, m := range members {
			if wanRole[m] || strings.Contains(strings.ToLower(m), "wan") {
				isWan = true
			}
		}
		switch {
		case slices.ContainsFunc(members, func(m string) bool { return strings.HasPrefix(m, "ssl.") }):
			kind = "sslvpn"
		case p1names[name], ipsecZone[name]:
			kind = "ipsec"
		case isWan:
			kind = "wan"
		}
		zb := newZoneB(name, kind)
		zb.z.IntrazoneAllow = intrazoneAllow[name]
		zoneIdx[name] = zb
		zoneOrder = append(zoneOrder, name)
		return zb
	}
	for _, p := range policies {
		for _, z := range append(slices.Clone(p.Srcintf), p.Dstintf...) {
			getZone(z)
		}
	}

	// subnets: interface-subnet objects used with the zone
	for _, p := range policies {
		for _, side := range []struct {
			ifaces, addrs []string
		}{{p.Srcintf, p.Srcaddr}, {p.Dstintf, p.Dstaddr}} {
			for _, z := range side.ifaces {
				zb := zoneIdx[z]
				for _, a := range side.addrs {
					for _, r := range obj.Resolve(a) {
						d, ok := r.Data.(*addrDesc)
						if !ok || d.Type != "interface-subnet" || len(d.Nets) == 0 {
							continue
						}
						if !slices.ContainsFunc(zb.subnets, func(s fwanalysis.SubnetNets) bool { return s.Name == r.Name }) {
							zb.subnets = append(zb.subnets, fwanalysis.SubnetNets{Name: r.Name, Values: d.Values, Nets: d.Nets})
							zb.z.SubnetSource = "interface subnet objects used in policies"
						}
					}
				}
			}
		}
	}

	// subnets: addresses of the zone's interfaces and static routes via them.
	// A policy names a zone, never an interface, and most zones have no
	// interface-subnet object, so without this an address could not be placed.
	zoneMembers := map[string][]string{}
	for _, e := range tree.section("system zone").entriesInOrder() {
		zoneMembers[e.Name] = e.Node.Settings["interface"]
	}
	ifaceNets := map[string][]netip.Prefix{}
	secNets := map[string][]netip.Prefix{} // config secondaryip entries
	for _, e := range tree.section("system interface").entriesInOrder() {
		if ip := e.Node.Settings["ip"]; len(ip) >= 2 {
			if pf, ok := parseFortiCIDR(ip[0], ip[1]); ok && pf.Bits() > 0 {
				ifaceNets[e.Name] = append(ifaceNets[e.Name], pf)
			}
		}
		// IPv6 address of the interface (`config ipv6` / `set ip6-address <addr>/<len>`)
		if v6 := e.Node.subGet("ipv6"); v6 != nil {
			if a := fgFirst(v6.Settings, "ip6-address"); a != "" {
				if pf, err := netip.ParsePrefix(a); err == nil && pf.Bits() > 0 {
					ifaceNets[e.Name] = append(ifaceNets[e.Name], pf.Masked())
				}
			}
		}
		if sec := e.Node.subGet("secondaryip"); sec != nil {
			for _, se := range sec.entriesInOrder() {
				if ip := se.Node.Settings["ip"]; len(ip) >= 2 {
					if pf, ok := parseFortiCIDR(ip[0], ip[1]); ok && pf.Bits() > 0 {
						secNets[e.Name] = append(secNets[e.Name], pf)
					}
				}
			}
		}
	}
	routeNets := map[string][]netip.Prefix{}
	for _, e := range tree.section("router static").entriesInOrder() {
		dst, dev := e.Node.Settings["dst"], fgFirst(e.Node.Settings, "device")
		if len(dst) < 2 || dev == "" {
			continue
		}
		if pf, ok := parseFortiCIDR(dst[0], dst[1]); ok && pf.Bits() > 0 {
			routeNets[dev] = append(routeNets[dev], pf)
		}
	}
	for _, e := range tree.section("router static6").entriesInOrder() {
		dev := fgFirst(e.Node.Settings, "device")
		if pf, err := netip.ParsePrefix(fgFirst(e.Node.Settings, "dst")); err == nil && dev != "" && pf.Bits() > 0 {
			routeNets[dev] = append(routeNets[dev], pf.Masked())
		}
	}
	for _, name := range zoneOrder {
		zb := zoneIdx[name]
		// tunnels have their own source; a WAN zone reaches the whole internet
		// via its default route, so its interface /29 says nothing about addresses
		if zb.z.Kind == "ipsec" || zb.z.Kind == "sslvpn" || zb.z.Kind == "wan" {
			continue
		}
		members := zoneMembers[name]
		if len(members) == 0 {
			members = []string{name}
		}
		var sources []string
		add := func(pf netip.Prefix, label, source string) {
			if slices.ContainsFunc(zb.subnets, func(sn fwanalysis.SubnetNets) bool { return slices.Contains(sn.Nets, pf) }) {
				return
			}
			zb.subnets = append(zb.subnets, fwanalysis.SubnetNets{Name: label, Values: []string{pf.String()}, Nets: []netip.Prefix{pf}})
			if !slices.Contains(sources, source) {
				sources = append(sources, source)
			}
		}
		for _, m := range members {
			if p1names[m] {
				continue
			}
			for _, pf := range ifaceNets[m] {
				add(pf, m+" address", "interface addresses")
			}
			for _, pf := range secNets[m] {
				add(pf, m+" secondary address", "interface addresses")
			}
			for _, pf := range routeNets[m] {
				add(pf, "route via "+m, "static routes")
			}
		}
		if len(sources) > 0 {
			if zb.z.SubnetSource != "" {
				sources = append([]string{zb.z.SubnetSource}, sources...)
			}
			zb.z.SubnetSource = strings.Join(sources, " + ")
		}
	}

	// ---- tunnels (phase 2 selectors) ----
	var tunnels []fwanalysis.Tunnel
	for ti, t := range ipsec {
		sel := &fwanalysis.Tunnel{Name: tunnelName(t.Name), Phase1: t.Name, LocalNames: []model.Selector{}, RemoteNames: []model.Selector{}}
		for _, ph := range t.Phase2 {
			for _, side := range []struct {
				key string
				dst *[]netip.Prefix
				nam *[]model.Selector
			}{{"src-name", &sel.Local, &sel.LocalNames}, {"dst-name", &sel.Remote, &sel.RemoteNames}} {
				for _, r := range fgPhase2Side(obj, ph.Settings, strings.TrimSuffix(side.key, "-name")) {
					*side.dst = append(*side.dst, r.nets...)
					*side.nam = append(*side.nam, model.Selector{Name: r.name, Values: r.values})
				}
			}
		}
		tunnels = append(tunnels, *sel)
		ipsec[ti].Local = sel.LocalNames
		ipsec[ti].Remote = sel.RemoteNames
	}

	// zone info + phase-2 remote selector subnets
	for _, t := range ipsec {
		zb, ok := zoneIdx[tunnelName(t.Name)]
		if !ok {
			continue
		}
		s1 := t.Settings
		gw := fgFirstAny(s1, "remotegw-ddns")
		if gw == "" {
			gw = fgFirstAny(s1, "remote-gw")
		}
		if gw == "" {
			gw = "dynamic peer"
		}
		zb.z.Info = append(zb.z.Info,
			fmt.Sprintf("IPsec tunnel on %s to %s", fgFirstAnyDefault(s1, "interface", "?"), gw),
			fmt.Sprintf("Phase 1 proposals: %s", strings.Join(fgAnyList(s1["proposal"]), " ")),
			fmt.Sprintf("IKE version: %s", fgFirstAnyDefault(s1, "ike-version", "1 (default)")))
		for _, ph := range t.Phase2 {
			dstSel := fgPhase2Side(obj, ph.Settings, "dst")
			if src := fgPhase2Label(ph.Settings, "src"); src != "" {
				zb.z.Info = append(zb.z.Info, "Local selector: "+src)
			}
			for _, r := range dstSel {
				zb.subnets = append(zb.subnets, fwanalysis.SubnetNets{Name: r.name, Values: r.values, Nets: r.nets})
			}
			if dst := fgPhase2Label(ph.Settings, "dst"); dst != "" && len(dstSel) > 0 {
				zb.z.SubnetSource = "phase 2 remote selector " + dst
			}
		}
	}

	// dialup (client-to-site) zone info
	for _, t := range dialup {
		zb, ok := zoneIdx[t.Name]
		if !ok {
			continue
		}
		zb.z.Info = append(zb.z.Info,
			fmt.Sprintf("IPsec dialup (client-to-site) on %s", fgFirstAnyDefault(t.Settings, "interface", "?")),
			fmt.Sprintf("IKE version: %s", fgFirstAnyDefault(t.Settings, "ike-version", "1 (default)")))
	}

	// sslvpn + wan zone info
	for _, name := range zoneOrder {
		zb := zoneIdx[name]
		if zb.z.Kind == "sslvpn" {
			for _, pool := range fgAnyList(ssl.Settings["tunnel-ip-pools"]) {
				for _, r := range obj.Resolve(pool) {
					d, ok := r.Data.(*addrDesc)
					if ok && len(d.Nets) > 0 {
						zb.subnets = append(zb.subnets, fwanalysis.SubnetNets{Name: r.Name, Values: d.Values, Nets: d.Nets})
					}
				}
				zb.z.SubnetSource = "SSL-VPN tunnel IP pool"
			}
			groups := []string{}
			seenG := map[string]bool{}
			for _, r := range authRules {
				if g, _ := r["groups"].(string); g != "" && !seenG[g] {
					seenG[g] = true
					groups = append(groups, g)
				}
			}
			srcAddr := ssl.Settings["source-address"]
			if len(srcAddr) == 0 {
				srcAddr = []string{"all"}
			}
			zb.z.Info = append(zb.z.Info,
				fmt.Sprintf("Listening on %s port %s", strings.Join(ssl.Settings["source-interface"], " "), fgFirst(ssl.Settings, "port", "443 (default)")),
				fmt.Sprintf("Allowed sources: %s", strings.Join(srcAddr, " ")),
				"Groups: "+strings.Join(groups, ", "))
		}
		if zb.z.Kind == "wan" {
			zb.z.Info = append(zb.z.Info, "Internet / untrusted")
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
				for _, z := range side.ifaces {
					zb := zoneIdx[z]
					if a != "all" {
						zb.addObject(a, p.ID)
					}
					if slices.Contains(p.Conditions, model.NegatedCond(strings.ToLower(side.label))) {
						continue // an inverted match is by definition outside the zone
					}
					// a rule is checked against the zone subnets of its own family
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
			}
		}
	}

	// ---- flags & summary ----
	for i := range policies {
		p := &policies[i]
		if p.Negated() {
			p.Flags = append(p.Flags, model.Flag{Key: "negated", Text: "Inverted match (" + strings.Join(fgNegatedSides(p), ", ") + ") – analysis treats it as undecidable"})
		}
		if p.Action == "accept" && !p.Negated() {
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
				p.Flags = append(p.Flags, model.Flag{Key: "log", Text: fmt.Sprintf("Traffic log: %s (not all sessions logged)", p.Logtraffic)})
			}
			prof := "no-inspection"
			if p.Profiles != nil {
				if s, ok := p.Profiles.Val.(string); ok {
					prof = s
				}
			}
			if (prof == "no-inspection" || prof == "") && (p.UTMStatus == nil || *p.UTMStatus != "enable") {
				p.Flags = append(p.Flags, model.Flag{Key: "no-inspection", Text: "No security profiles (no IPS/AV/web filter)"})
			}
		}
		if v, ok := p.BytesNumVal(); ok && v == 0 {
			p.Flags = append(p.Flags, model.Flag{Key: "zero", Text: "0 B – no traffic since counter reset"})
		}
		if p.Name == "" {
			p.Flags = append(p.Flags, model.Flag{Key: "unnamed", Text: "Policy has no name"})
		}
		if p.Status == "disable" {
			p.Flags = append(p.Flags, model.Flag{Key: "disabled", Text: "Policy is disabled"})
		}
		p.Summary = fwanalysis.Summarize(*p)
	}

	if implicit != nil {
		bn := &model.Maybe{}
		if implicit.bytesNum != nil {
			bn.Val = *implicit.bytesNum
		}
		policies = append(policies, model.Policy{
			Seq: len(policies) + 1, ID: "0", Name: "Implicit deny",
			Srcintf: []string{"any"}, Dstintf: []string{"any"}, Srcaddr: []string{"all"},
			Dstaddr: []string{"all"}, Service: []string{"ALL"}, Action: "deny",
			Status: "enable", Schedule: "always", Groups: []string{}, Users: []string{},
			Nat: "disable", Poolname: []string{}, Logtraffic: implicit.log,
			Comments: "", Bytes: &model.Maybe{Val: implicit.bytes}, BytesNum: bn,
			Profiles: &model.Maybe{Val: ""}, Flags: []model.Flag{}, Implicit: true,
			Summary: "Deny everything not allowed by a policy above.",
		})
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
	for n := range obj.addr {
		nameSet[n] = true
	}
	for n := range obj.grp {
		nameSet[n] = true
	}
	for _, n := range slices.Concat(obj.addr6O, obj.grp6O) {
		nameSet[n] = true
	}
	// defined VIPs / VIP groups, so unused ones are visible to the audit too
	for n := range obj.vip {
		nameSet[n] = true
	}
	for n := range obj.vipgrp {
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
		entry.Zones = nzS(zs)
		addresses[n] = entry
	}
	poolUse := map[string][]string{}
	for _, p := range policies {
		for _, pn := range p.Poolname {
			if !slices.Contains(poolUse[pn], p.ID) {
				poolUse[pn] = append(poolUse[pn], p.ID)
			}
		}
	}
	for pool, ids := range poolUse {
		if _, ok := addresses[pool]; !ok {
			entry := obj.describeAddress(pool).toModel()
			entry.Values = nzS(entry.Values)
			entry.UsedIn = sortedIDs(ids)
			addresses[pool] = entry
		}
	}

	svcSet := map[string]bool{}
	for _, p := range policies {
		for _, s := range p.Service {
			svcSet[s] = true
		}
	}
	for n := range obj.svc {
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
			if !p.Implicit && slices.Contains(p.Service, n) {
				used = append(used, p.ID)
			}
		}
		s.UsedIn = nzS(used)
		services[n] = s
	}

	// ---- zone list + data + ctx ----
	var zoneList []*model.Zone
	zoneCtx := map[string]*fwanalysis.ZoneCtx{}
	for _, zn := range zoneOrder {
		zb := zoneIdx[zn]
		for _, sn := range zb.subnets {
			zb.z.Subnets = append(zb.z.Subnets, model.ZoneSubnet{Name: sn.Name, Values: nzS(sn.Values)})
		}
		for _, o := range zb.objOrder {
			ids := zb.objects[o]
			var l []string
			for id := range ids {
				l = append(l, id)
			}
			slices.Sort(l)
			zb.z.Objects = append(zb.z.Objects, o)
		}
		// objects sorted by name (Python sorted(z["objects"]))
		slices.Sort(zb.z.Objects)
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

	hostname := meta["hostname"]
	if hostname == "" {
		hostname = fgFirst(tree.section("system global").Settings, "hostname", "")
	}
	if hostname == "" {
		hostname = fgFirst(tree.section("system global").Settings, "alias", "")
	}
	if hostname == "" {
		hostname = "FortiGate"
	}
	data := &model.Site{
		Meta: model.Meta{
			Hostname: hostname, Vendor: fortigateVendor, Sources: nzS(sources),
			Counters: countersAttached, Warnings: nzS(warnings),
		},
		Zones:     withoutAnyZones(zoneList),
		Policies:  policies,
		Flows:     flows,
		Addresses: addresses,
		Services:  services,
		VPN:       vpn,
	}
	var ctxPolicies []model.Policy
	for _, p := range policies {
		if !p.Implicit {
			ctxPolicies = append(ctxPolicies, p)
		}
	}
	ctx := &fwanalysis.Ctx{Obj: obj, Zones: zoneCtx, Tunnels: tunnels, Data: data, Policies: ctxPolicies, Raw: tree}
	return data, ctx, nil
}

// sortedIDs mirrors Python's sorted(set, key=lambda x: int(x) if x.isdigit() else 0)
// (stable sort; the golden test normalizes used_in order anyway because
// Python's set iteration order is hash-dependent).
func sortedIDs(ids []string) []string {
	out := slices.Clone(ids)
	slices.SortStableFunc(out, func(a, b string) int {
		ka, kb := idKey(a), idKey(b)
		if ka != kb {
			return ka - kb
		}
		return 0
	})
	return nzS(out)
}

func idKey(s string) int {
	if s == "" {
		return 0
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0
	}
	return n
}

func nzS(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// fgFirstAny reads a key from a map[string]any produced by fgSettings
// (values are []string there).
// fgExpandZones replaces the names that are keys of zones by their member interfaces, keeping
// the order and dropping duplicates.
func fgExpandZones(names []string, zones map[string][]string) []string {
	out := make([]string, 0, len(names))
	add := func(n string) {
		if !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	for _, n := range names {
		if members, ok := zones[n]; ok {
			for _, m := range members {
				add(m)
			}
			continue
		}
		add(n)
	}
	return out
}

func fgFirstAny(m map[string]any, key string) string {
	if _, ok := m[key]; !ok {
		return ""
	}
	return fgFirstAnyDefault(m, key, "")
}

func fgFirstAnyDefault(m map[string]any, key, def string) string {
	v, ok := m[key]
	if !ok {
		return def
	}
	switch t := v.(type) {
	case string:
		return t
	case []string:
		if len(t) > 0 {
			return t[0]
		}
		return def
	case []any:
		if len(t) > 0 {
			if s, ok := t[0].(string); ok {
				return s
			}
		}
		return def
	}
	return def
}

func fgAnyList(v any) []string {
	switch t := v.(type) {
	case []string:
		return t
	case []any:
		var out []string
		for _, x := range t {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// withoutAnyZones drops the "any" / "(any)" placeholders a rule's interface
// list can name: they are not zones, so they must not show in the zone list.
// The analysis context keeps them (the trace tolerates both).
func withoutAnyZones(zs []*model.Zone) []*model.Zone {
	out := make([]*model.Zone, 0, len(zs))
	for _, z := range zs {
		if z.Name == "any" || z.Name == "(any)" {
			continue
		}
		out = append(out, z)
	}
	return out
}

// fgSecurityProfiles lists the security profiles a FortiGate policy uses
// ("av=default, ips=protect"), or "" when it has none.
func fgSecurityProfiles(s map[string][]string) string {
	var parts []string
	if v := fgFirst(s, "profile-group", ""); v != "" && fgFirst(s, "profile-type", "single") == "group" {
		parts = append(parts, "group="+v)
	}
	for _, k := range []string{"av-profile", "webfilter-profile", "dnsfilter-profile", "ips-sensor",
		"application-list", "file-filter-profile", "emailfilter-profile", "dlp-profile", "voip-profile", "waf-profile"} {
		if v := fgFirst(s, k, ""); v != "" {
			parts = append(parts, k+"="+v)
		}
	}
	return strings.Join(parts, ", ")
}

type fgSelAddr struct {
	name   string
	values []string
	nets   []netip.Prefix
}

// fgPhase2Type is the selector type of one phase-2 side ("src" / "dst"): FortiOS
// stores it in <side>-addr-type (name | subnet | range | ip); the key is omitted for
// the default (subnet), so fall back to whichever value is present.
func fgPhase2Type(s map[string]any, side string) string {
	if t := fgFirstAny(s, side+"-addr-type"); t != "" {
		return t
	}
	switch {
	case fgFirstAny(s, side+"-name6") != "":
		return "name6"
	case fgFirstAny(s, side+"-subnet6") != "":
		return "subnet6"
	case fgFirstAny(s, side+"-start-ip6") != "":
		return "range6"
	case fgFirstAny(s, side+"-name") != "":
		return "name"
	case fgFirstAny(s, side+"-start-ip") != "":
		return "range"
	case len(fgAnyList(s[side+"-subnet"])) > 0:
		return "subnet"
	}
	return ""
}

// fgPhase2Label is a printable form of a phase-2 selector side ("" when unset).
func fgPhase2Label(s map[string]any, side string) string {
	switch fgPhase2Type(s, side) {
	case "name":
		return fgFirstAny(s, side+"-name")
	case "name6":
		return fgFirstAny(s, side+"-name6")
	case "subnet6":
		return fgFirstAny(s, side+"-subnet6")
	case "range6", "ip6":
		a, b := fgFirstAny(s, side+"-start-ip6"), fgFirstAny(s, side+"-end-ip6")
		if b == "" || b == a {
			return a
		}
		return a + "-" + b
	case "subnet":
		return strings.Join(fgAnyList(s[side+"-subnet"]), " ")
	case "range", "ip":
		a, b := fgFirstAny(s, side+"-start-ip"), fgFirstAny(s, side+"-end-ip")
		if b == "" || b == a {
			return a
		}
		return a + "-" + b
	}
	return ""
}

// fgPhase2Side resolves one side of a phase-2 selector to networks, whichever way
// the export spells it (address object / group, subnet, IP range, single IP).
func fgPhase2Side(obj *fgObjects, s map[string]any, side string) []fgSelAddr {
	var out []fgSelAddr
	switch fgPhase2Type(s, side) {
	case "name", "name6":
		suffix := "-name"
		if fgPhase2Type(s, side) == "name6" {
			suffix = "-name6"
		}
		for _, r := range obj.Resolve(fgFirstAny(s, side+suffix)) {
			if d, ok := r.Data.(*addrDesc); ok && len(d.Nets) > 0 {
				out = append(out, fgSelAddr{r.Name, d.Values, d.Nets})
			}
		}
	case "subnet6":
		if pf, err := netip.ParsePrefix(fgFirstAny(s, side+"-subnet6")); err == nil {
			pf = pf.Masked()
			out = append(out, fgSelAddr{pf.String(), []string{pf.String()}, []netip.Prefix{pf}})
		}
	case "range6", "ip6":
		a, errA := netip.ParseAddr(fgFirstAny(s, side+"-start-ip6"))
		b := a
		if e := fgFirstAny(s, side+"-end-ip6"); e != "" {
			var errB error
			if b, errB = netip.ParseAddr(e); errB != nil {
				return nil
			}
		}
		if errA == nil {
			if nets, ok := fwanalysis.RangeNetsAll(a, b); ok && !a.Unmap().Is4() {
				out = append(out, fgSelAddr{fgPhase2Label(s, side), []string{fgPhase2Label(s, side)}, nets})
			}
		}
	case "subnet":
		v := fgAnyList(s[side+"-subnet"])
		if len(v) >= 2 {
			if n, ok := parseFortiCIDR(v[0], v[1]); ok {
				out = append(out, fgSelAddr{n.String(), []string{n.String()}, []netip.Prefix{n}})
			}
		} else if len(v) == 1 {
			if n, ok := toNet(v[0]); ok {
				out = append(out, fgSelAddr{n.String(), []string{n.String()}, []netip.Prefix{n}})
			}
		}
	case "range", "ip":
		a, errA := netip.ParseAddr(fgFirstAny(s, side+"-start-ip"))
		b := a
		if e := fgFirstAny(s, side+"-end-ip"); e != "" {
			var errB error
			b, errB = netip.ParseAddr(e)
			if errB != nil {
				return nil
			}
		}
		if errA == nil {
			if nets, ok := fwanalysis.RangeNets(a, b); ok {
				out = append(out, fgSelAddr{fgPhase2Label(s, side), []string{fgPhase2Label(s, side)}, nets})
			}
		}
	}
	return out
}

// fgNegatedSides lists the inverted match sides of a policy ("source", ...).
func fgNegatedSides(p *model.Policy) []string {
	var out []string
	for _, c := range p.Conditions {
		if s, ok := strings.CutPrefix(c, "negated="); ok {
			out = append(out, s)
		}
	}
	return out
}
