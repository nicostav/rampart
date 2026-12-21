package vendors

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"rampart/internal/fwanalysis"
	"rampart/internal/model"
)

// mtBuild is the port of mikrotik.py build().
func mtBuild(configFiles []string, countersFile string) (*model.Site, *fwanalysis.Ctx, error) {
	tree := newMtNode()
	var warnings []string
	var sources []string
	configDate := ""
	for _, f := range configFiles {
		raw, err := os.ReadFile(f)
		if err != nil {
			return nil, nil, err
		}
		if d := mtConfigDate(string(raw)); d > configDate {
			configDate = d // newest header date across the files
		}
		mtParseExport(string(raw), tree)
		sources = append(sources, filepath.Base(f))
	}

	obj := newMtObjects(tree)
	warnings = append(warnings, obj.poolNotes...)
	offEntries := map[string]int{}
	for _, e := range append(slices.Clone(mtSec(tree, "ip", "firewall", "address-list").Entries), mtSec(tree, "ipv6", "firewall", "address-list").Entries...) {
		if e["disabled"] == "yes" && e["dynamic"] != "yes" {
			offEntries[e["list"]]++
		}
	}
	if len(offEntries) > 0 {
		var l []string
		n := 0
		for name, c := range offEntries {
			l = append(l, fmt.Sprintf("%s (%d)", name, c))
			n += c
		}
		slices.Sort(l)
		warnings = append(warnings, fmt.Sprintf("%d disabled address-list entries are ignored: %s", n, warnList(l)))
	}
	hostname := mtSec(tree, "system", "identity").Settings["name"]
	if hostname == "" && len(configFiles) > 0 {
		hostname = filepath.Base(configFiles[0])
	}

	// interface lists (v6/v7): name -> [interfaces]
	ifLists := map[string][]string{}
	for _, e := range mtSec(tree, "interface", "list").Entries {
		if _, ok := ifLists[e["name"]]; !ok {
			ifLists[e["name"]] = []string{}
		}
	}
	for _, e := range mtSec(tree, "interface", "list", "member").Entries {
		if e["disabled"] == "yes" {
			continue
		}
		ifLists[e["list"]] = append(ifLists[e["list"]], e["interface"])
	}
	// `/interface list add name=X include=A,B exclude=C`: composed lists. Resolve recursively;
	// the built-in lists (all, dynamic, static, none) have no members in an export.
	{
		incl := map[string][]string{}
		excl := map[string][]string{}
		for _, e := range mtSec(tree, "interface", "list").Entries {
			incl[e["name"]] = mtSplitList(e["include"])
			excl[e["name"]] = mtSplitList(e["exclude"])
		}
		var resolve func(name string, seen map[string]bool) []string
		resolve = func(name string, seen map[string]bool) []string {
			if seen[name] {
				return nil
			}
			seen[name] = true
			out := slices.Clone(ifLists[name])
			for _, i := range incl[name] {
				if _, ok := ifLists[i]; ok {
					out = append(out, resolve(i, seen)...)
				} else if i != "" {
					warnings = append(warnings, fmt.Sprintf("Interface list %q includes the built-in list %q. RouterOS fills built-in lists itself and the export does not show their members, so the interfaces in it are unknown.", name, i))
				}
			}
			for _, x := range excl[name] {
				ex := resolve(x, map[string]bool{})
				out = slices.DeleteFunc(out, func(m string) bool { return slices.Contains(ex, m) })
			}
			return out
		}
		resolved := map[string][]string{}
		for n := range ifLists {
			if len(incl[n]) > 0 || len(excl[n]) > 0 {
				resolved[n] = slices.Compact(resolve(n, map[string]bool{}))
			}
		}
		for n, m := range resolved {
			ifLists[n] = m
		}
	}
	wanLists := map[string]bool{}
	for n := range ifLists {
		if strings.Contains(strings.ToLower(n), "wan") {
			wanLists[n] = true
		}
	}
	// an interface the router masquerades out of (or a PPPoE client) is the uplink whatever its name
	for _, e := range mtSec(tree, "ip", "firewall", "nat").Entries {
		if e["action"] != "masquerade" || e["disabled"] == "yes" || strings.HasPrefix(e["out-interface-list"], "!") || strings.HasPrefix(e["out-interface"], "!") {
			continue
		}
		for _, l := range mtSplitList(e["out-interface-list"]) {
			if _, ok := ifLists[l]; ok {
				wanLists[l] = true
			}
		}
	}
	wanIfaces := map[string]bool{}
	for _, e := range mtSec(tree, "ip", "firewall", "nat").Entries {
		if e["action"] == "masquerade" && e["disabled"] != "yes" && !strings.HasPrefix(e["out-interface"], "!") {
			for _, i := range mtSplitList(e["out-interface"]) {
				wanIfaces[i] = true
			}
		}
	}
	for _, e := range mtSec(tree, "interface", "pppoe-client").Entries {
		if e["disabled"] != "yes" && e["name"] != "" {
			wanIfaces[e["name"]] = true
		}
	}
	for n := range wanLists {
		for _, i := range ifLists[n] {
			wanIfaces[i] = true
		}
	}
	for _, e := range append(slices.Clone(mtSec(tree, "ip", "address").Entries), mtSec(tree, "ipv6", "address").Entries...) {
		if i := e["interface"]; strings.Contains(strings.ToLower(i), "wan") {
			wanIfaces[i] = true
		}
	}

	// WireGuard interfaces (become zones of kind "wireguard" when used in rules,
	// directly or via an interface list that consists only of WireGuard interfaces)
	wgIfaces := map[string]bool{}
	for _, e := range mtSec(tree, "interface", "wireguard").Entries {
		if e["disabled"] != "yes" && e["name"] != "" {
			wgIfaces[e["name"]] = true
		}
	}
	wgOnlyLists := map[string]bool{}
	for list, members := range ifLists {
		if len(members) == 0 {
			continue
		}
		all := true
		for _, m := range members {
			if !wgIfaces[m] {
				all = false
				break
			}
		}
		if all {
			wgOnlyLists[list] = true
		}
	}

	kindOf := func(z string) string {
		if strings.HasPrefix(z, "ipsec:") {
			return "ipsec"
		}
		if wgIfaces[z] || wgOnlyLists[z] {
			return "wireguard"
		}
		if strings.Contains(strings.ToLower(z), "wan") || wanLists[z] || wanIfaces[z] {
			return "wan"
		}
		return "internal"
	}

	// ---- NAT (masquerade) rules for the NAT heuristic ----
	var masq []map[string]string
	for _, e := range mtSec(tree, "ip", "firewall", "nat").Entries {
		if e["chain"] == "srcnat" && slices.Contains([]string{"masquerade", "src-nat"}, e["action"]) && e["disabled"] != "yes" {
			masq = append(masq, e)
		}
	}

	// ---- IPsec ----
	ipsecPeers := mtSec(tree, "ip", "ipsec", "peer").Entries
	ipsecProps := mtSec(tree, "ip", "ipsec", "proposal").Entries
	ipsecPolicies := mtSec(tree, "ip", "ipsec", "policy").Entries

	var tunnels []fwanalysis.Tunnel
	tunnelIdx := map[string]int{}
	var tunnelPolicies []model.Policy
	var vpnIPsec []model.IPsec
	// the IKE (phase 1) crypto and lifetime live in the peer's profile: expose
	// them on the peer entry as "profile-<key>" so the audit sees them
	ikeProfiles := map[string]map[string]string{}
	for _, pr := range mtSec(tree, "ip", "ipsec", "profile").Entries {
		if n := pr["name"]; n != "" {
			ikeProfiles[n] = pr
		}
	}
	for _, peer := range ipsecPeers {
		if pr, ok := ikeProfiles[peer["profile"]]; ok {
			merged := map[string]string{}
			for k, v := range peer {
				merged[k] = v
			}
			for k, v := range pr {
				if k != "name" {
					merged["profile-"+k] = v
				}
			}
			peer = merged
		}
		pname := peer["name"]
		if pname == "" {
			pname = peer["address"]
			if pname == "" {
				pname = "?"
			}
		}
		var p2 []model.NamedSettings
		for i, e := range ipsecPolicies {
			if e["peer"] == peer["name"] || e["peer"] == pname {
				name := e["name"]
				if name == "" {
					name = fmt.Sprintf("policy%d", i)
				}
				p2 = append(p2, model.NamedSettings{Name: name, Settings: mtSettings(e)})
			}
		}
		vpnIPsec = append(vpnIPsec, model.IPsec{Name: pname, Settings: mtSettings(peer), Phase2: p2})
	}

	// ---- WireGuard (/interface wireguard + /interface wireguard peer) ----
	var wireguard []model.Wireguard
	wgIdx := map[string]int{}
	for _, e := range mtSec(tree, "interface", "wireguard").Entries {
		if e["disabled"] == "yes" || e["name"] == "" {
			continue
		}
		s := mtSettings(e)
		wgIdx[e["name"]] = len(wireguard)
		wireguard = append(wireguard, model.Wireguard{Name: e["name"], Settings: s, Peers: []model.WireguardPeer{}})
	}
	// RouterOS exports print the peer submenu as both "peer" and "peers"
	for _, sec := range []*mtNode{mtSec(tree, "interface", "wireguard", "peer"), mtSec(tree, "interface", "wireguard", "peers")} {
		for _, e := range sec.Entries {
			if e["disabled"] == "yes" {
				continue
			}
			iface := e["interface"]
			i, ok := wgIdx[iface]
			if !ok {
				// peer whose interface has no enabled entry — still show it
				wgIdx[iface] = len(wireguard)
				wireguard = append(wireguard, model.Wireguard{Name: iface, Settings: map[string]any{}, Peers: []model.WireguardPeer{}})
				i = wgIdx[iface]
			}
			s := mtSettings(e)
			pname := e["name"]
			if pname == "" {
				pname = e["comment"]
			}
			if pname == "" {
				pname = e["public-key"]
			}
			if pname == "" {
				pname = "peer"
			}
			wireguard[i].Peers = append(wireguard[i].Peers, model.WireguardPeer{Name: pname, Settings: s})
		}
	}

	// ---- IPsec dialup: mode-configs + their identities (+ template policies) ----
	var dialup []model.IPsec
	modeCfgIdx := map[string]int{}
	for _, e := range mtSec(tree, "ip", "ipsec", "mode-config").Entries {
		if e["disabled"] == "yes" {
			continue
		}
		name := e["name"]
		if name == "" {
			name = "mode-config"
		}
		s := mtSettings(e)
		modeCfgIdx[name] = len(dialup)
		dialup = append(dialup, model.IPsec{Name: name, Settings: s, Phase2: []model.NamedSettings{}})
	}
	tmplByGroup := map[string][]model.NamedSettings{}
	for i, e := range ipsecPolicies {
		if e["disabled"] == "yes" || e["template"] != "yes" {
			continue
		}
		g := e["group"]
		if g == "" {
			continue
		}
		name := e["name"]
		if name == "" {
			name = fmt.Sprintf("policy%d", i)
		}
		tmplByGroup[g] = append(tmplByGroup[g], model.NamedSettings{Name: name, Settings: mtSettings(e)})
	}
	for _, e := range mtSec(tree, "ip", "ipsec", "identity").Entries {
		if e["disabled"] == "yes" {
			continue
		}
		mc := e["mode-config"]
		if mc == "" {
			continue // site-to-site identity; the peer entry covers it
		}
		i, ok := modeCfgIdx[mc]
		if !ok {
			modeCfgIdx[mc] = len(dialup)
			dialup = append(dialup, model.IPsec{Name: mc, Settings: map[string]any{}, Phase2: []model.NamedSettings{}})
			i = modeCfgIdx[mc]
		}
		s := mtSettings(e)
		idName := e["remote-id"]
		if idName == "" {
			idName = e["my-id"]
		}
		if idName == "" {
			idName = e["certificate"]
		}
		if idName == "" {
			idName = e["comment"]
		}
		if idName == "" {
			idName = "(unnamed)"
		}
		dialup[i].Identities = append(dialup[i].Identities, model.NamedSettings{Name: idName, Settings: s})
		if ptg := e["policy-template-group"]; ptg != "" {
			dialup[i].Phase2 = append(dialup[i].Phase2, tmplByGroup[ptg]...)
		}
	}

	// A peer without local-address answers from any address the router owns: those are
	// its possible local IKE endpoints (a peer may name an address on another router only
	// if that one is not this router).
	var ownAddrs []netip.Addr
	for _, e := range slices.Concat(mtSec(tree, "ip", "address").Entries, mtSec(tree, "ipv6", "address").Entries) {
		if e["disabled"] == "yes" {
			continue
		}
		if p, err := netip.ParsePrefix(e["address"]); err == nil {
			ownAddrs = append(ownAddrs, p.Addr().Unmap())
		} else if a, err := netip.ParseAddr(e["address"]); err == nil {
			ownAddrs = append(ownAddrs, a.Unmap())
		}
	}
	for _, e := range ipsecPolicies {
		if e["disabled"] == "yes" || e["tunnel"] != "yes" {
			continue
		}
		src, dst := e["src-address"], e["dst-address"]
		if src == "" || dst == "" {
			continue
		}
		label := e["group"]
		if label == "" {
			label = e["peer"]
		}
		if label == "" {
			label = dst
		}
		zone := "ipsec:" + label
		srcNet, srcOK := toNet(src)
		dstNet, dstOK := toNet(dst)
		t := fwanalysis.Tunnel{
			Name:        zone,
			Phase1:      e["peer"],
			LocalNames:  []model.Selector{{Name: src, Values: []string{src}}},
			RemoteNames: []model.Selector{{Name: dst, Values: []string{dst}}},
		}
		// IKE endpoints: the peer's address, and local-address when the peer sets one
		for _, pe := range ipsecPeers {
			if pe["name"] != "" && pe["name"] == e["peer"] {
				t.RemoteAddrs = mtEndpointAddrs(pe["address"])
				t.LocalAddrs = mtEndpointAddrs(pe["local-address"])
				if len(t.LocalAddrs) == 0 {
					t.LocalAddrs = ownAddrs
				}
				break
			}
		}
		if srcOK {
			t.Local = []netip.Prefix{srcNet}
		}
		if dstOK {
			t.Remote = []netip.Prefix{dstNet}
		}
		if _, ok := tunnelIdx[zone]; !ok {
			tunnelIdx[zone] = len(tunnels)
			tunnels = append(tunnels, t)
		} else {
			ex := &tunnels[tunnelIdx[zone]]
			ex.Local = append(ex.Local, t.Local...)
			ex.Remote = append(ex.Remote, t.Remote...)
			ex.LocalNames = append(ex.LocalNames, t.LocalNames...)
			ex.RemoteNames = append(ex.RemoteNames, t.RemoteNames...)
		}
		for _, cidr := range []string{src, dst} { // literals resolve as objects
			obj.describeAddress(cidr)
		}
		base := model.Policy{
			Seq: 0, Name: e["comment"], Chain: "ipsec", Service: []string{"ALL"},
			Action: "accept", Status: "enable", Schedule: "",
			Groups: []string{}, Users: []string{}, Nat: "disable", Poolname: []string{},
			Logtraffic: "all", Comments: e["comment"], Flags: []model.Flag{}, Tunnel: true,
		}
		if base.Name == "" {
			base.Name = "IPsec tunnel " + label
		}
		// outbound view and inbound view (mirror FortiGate tunnel-interface policies)
		if srcOK && dstOK && !srcNet.Addr().Is4() && !dstNet.Addr().Is4() {
			base.Family = model.FamilyIPv6
		}
		out := base
		out.ID = "ipsec-out-" + label
		out.Srcintf = []string{"(any)"}
		out.Dstintf = []string{zone}
		out.Srcaddr = []string{src}
		out.Dstaddr = []string{dst}
		out.Summary = fmt.Sprintf("Allow %s to reach %s through IPsec tunnel %s.", src, dst, label)
		tunnelPolicies = append(tunnelPolicies, out)
		in := base
		in.ID = "ipsec-in-" + label
		in.Srcintf = []string{zone}
		in.Dstintf = []string{"(any)"}
		in.Srcaddr = []string{dst}
		in.Dstaddr = []string{src}
		in.Summary = fmt.Sprintf("Allow %s arriving via IPsec tunnel %s to reach %s.", dst, label, src)
		tunnelPolicies = append(tunnelPolicies, in)
	}

	// ---- filter rules -> policies ----
	var policies []model.Policy
	type filterTable struct {
		entries []map[string]string
		v6      bool
	}
	for _, ft := range []filterTable{{mtSec(tree, "ip", "firewall", "filter").Entries, false}, {mtSec(tree, "ipv6", "firewall", "filter").Entries, true}} {
		for i, e := range ft.entries {
			chain := e["chain"]
			if chain == "" {
				chain = "forward"
			}
			e, negated := mtStripNegation(e)
			var srcintf, dstintf []string
			switch chain {
			case "input":
				srcintf = orDefault(mtSplitList(e["in-interface-list"]), mtSplitList(e["in-interface"]), []string{"(any)"})
				dstintf = []string{"router"}
			case "output":
				srcintf = []string{"router"}
				dstintf = orDefault(mtSplitList(e["out-interface-list"]), mtSplitList(e["out-interface"]), []string{"(any)"})
			default:
				srcintf = orDefault(mtSplitList(e["in-interface-list"]), mtSplitList(e["in-interface"]), []string{"(any)"})
				dstintf = orDefault(mtSplitList(e["out-interface-list"]), mtSplitList(e["out-interface"]), []string{"(any)"})
			}

			var srcaddr, dstaddr []string
			if a := e["src-address"]; a != "" {
				srcaddr = append(srcaddr, a)
			}
			srcaddr = append(srcaddr, mtSplitList(e["src-address-list"])...)
			if a := e["dst-address"]; a != "" {
				dstaddr = append(dstaddr, a)
			}
			dstaddr = append(dstaddr, mtSplitList(e["dst-address-list"])...)
			for _, cidr := range []string{e["src-address"], e["dst-address"]} {
				if cidr != "" {
					obj.describeAddress(cidr)
				}
			}
			svc := obj.serviceName(e)
			obj.registerService(svc, e)

			action := actionMap[e["action"]]
			if action == "" {
				action = e["action"]
				if action == "" {
					action = "deny"
				}
			}
			nat := "disable"
			var poolname []string
			for _, m := range masq {
				if ft.v6 {
					break // the NAT heuristic reads /ip firewall nat only
				}
				// a masquerade that only applies to some destinations or to non-IPsec traffic says
				// nothing about this rule as a whole: do not claim NAT from it
				if m["dst-address"] != "" || m["dst-address-list"] != "" || m["ipsec-policy"] != "" {
					continue
				}
				mOut := map[string]bool{}
				for _, x := range mtSplitList(m["out-interface-list"]) {
					mOut[x] = true
				}
				for _, x := range mtSplitList(m["out-interface"]) {
					mOut[x] = true
				}
				var mSrc []string
				mSrc = append(mSrc, mtSplitList(m["src-address-list"])...)
				if m["src-address"] != "" {
					mSrc = append(mSrc, m["src-address"])
				}
				dstSet := map[string]bool{}
				for _, x := range dstintf {
					dstSet[x] = true
				}
				srcSet := map[string]bool{}
				for _, x := range srcaddr {
					srcSet[x] = true
				}
				mSrcSet := map[string]bool{}
				for _, x := range mSrc {
					mSrcSet[x] = true
				}
				hit := false
				for x := range dstSet {
					if mOut[x] {
						hit = true
						break
					}
				}
				if hit && (len(mSrc) == 0 || len(srcaddr) == 0) {
					nat = "enable"
					poolname = []string{m["comment"]}
					if poolname[0] == "" {
						poolname[0] = "masquerade"
					}
					break
				}
				if hit && len(srcaddr) > 0 && len(mSrc) > 0 {
					for x := range srcSet {
						if mSrcSet[x] {
							nat = "enable"
							poolname = []string{m["comment"]}
							if poolname[0] == "" {
								poolname[0] = "masquerade"
							}
							break
						}
					}
					if nat == "enable" {
						break
					}
				}
			}

			status := "enable"
			if e["disabled"] == "yes" {
				status = "disable"
			}
			logtraffic := "disable"
			if e["log"] == "yes" {
				logtraffic = "all"
			}
			users := mtSplitList(e["src-user"])
			if len(users) == 0 {
				users = mtSplitList(e["user"])
			}
			if srcaddr == nil {
				srcaddr = []string{"all"}
			}
			if dstaddr == nil {
				dstaddr = []string{"all"}
			}
			id, fam := fmt.Sprintf("%d", i+1), ""
			if ft.v6 {
				id, fam = "v6-"+id, model.FamilyIPv6 // ids are per table in the export
			}
			policies = append(policies, model.Policy{
				Seq: i + 1, ID: id, Family: fam, Name: e["comment"], Chain: chain,
				Srcintf: srcintf, Dstintf: dstintf, Srcaddr: srcaddr, Dstaddr: dstaddr,
				Service: []string{svc}, Action: action, Status: status, Schedule: "",
				Groups: []string{}, Users: users, Nat: nat, Poolname: nzS(poolname),
				Logtraffic: logtraffic, Comments: e["comment"],
				Conditions: append(mtUnmodelledConditions(e), negated...),
			})
		}
	}

	rawPolicies := append(mtRawPolicies(tree, obj, false), mtRawPolicies(tree, obj, true)...)
	rawUser := map[string]int{}
	var rawOrder []string
	for _, p := range rawPolicies {
		if p.UserChain() {
			if rawUser[p.RawChain()] == 0 {
				rawOrder = append(rawOrder, p.RawChain())
			}
			rawUser[p.RawChain()]++
		}
	}
	for _, c := range rawOrder {
		warnings = append(warnings, fmt.Sprintf("Raw chain %q (%d rules) is only entered through jump rules. The flow tester follows the jumps, but paths and the audit checks do not look at its rules.", c, rawUser[c]))
	}

	userChains := map[string]int{}
	var chainOrder []string
	for _, p := range policies {
		if p.UserChain() {
			if userChains[p.Chain] == 0 {
				chainOrder = append(chainOrder, p.Chain)
			}
			userChains[p.Chain]++
		}
	}
	for _, c := range chainOrder {
		warnings = append(warnings, fmt.Sprintf("Filter chain %q (%d rules) is only entered through jump rules. Its rules are listed, but they are not part of paths, the flow tester or the audit checks that look at accepting rules.", c, userChains[c]))
	}

	// tables the analysis does not read: say so instead of silently dropping them
	for _, t := range []struct {
		path []string
		what string
	}{
		{[]string{"ip", "firewall", "mangle"}, "/ip firewall mangle rules"},
		{[]string{"ipv6", "firewall", "mangle"}, "/ipv6 firewall mangle rules"},
		{[]string{"ipv6", "firewall", "nat"}, "/ipv6 firewall nat rules"},
	} {
		if n := len(mtSec(tree, t.path...).Entries); n > 0 {
			warnings = append(warnings, fmt.Sprintf("%d %s are in the export but not read, so they are not part of the paths, the flow tester or the audit.", n, t.what))
		}
	}

	policies = append(policies, tunnelPolicies...)
	for i := range policies {
		policies[i].Seq = i + 1
		if policies[i].Tunnel {
			policies[i].ID = fmt.Sprintf("tunnel-%d", i+1)
		}
	}

	// ---- expand negated interface-lists ("!WAN" -> concrete zone set) ----
	var rawZones []string
	for _, p := range policies {
		for _, z := range append(slices.Clone(p.Srcintf), p.Dstintf...) {
			if !slices.Contains(rawZones, z) {
				rawZones = append(rawZones, z)
			}
		}
	}
	var candidates []string
	for _, z := range rawZones {
		if !strings.HasPrefix(z, "!") && z != "(any)" && z != "router" {
			candidates = append(candidates, z)
		}
	}
	for i := range policies {
		p := &policies[i]
		for _, side := range []struct {
			raw *[]string
			dst *[]string
		}{{&p.Srcintf, &p.SrcintfRaw}, {&p.Dstintf, &p.DstintfRaw}} {
			raw := slices.Clone(*side.raw)
			var exp []string
			for _, z := range raw {
				if strings.HasPrefix(z, "!") {
					base := z[1:]
					var add []string
					for _, c := range candidates {
						if c != base {
							add = append(add, c)
						}
					}
					if len(add) == 0 {
						add = candidates
					}
					exp = append(exp, add...)
				} else {
					exp = append(exp, z)
				}
			}
			seen := slices.Clone(exp)
			seen = slices.Compact(seen)
			if !slices.Equal(seen, raw) {
				*side.dst = raw
				*side.raw = seen
			}
		}
	}

	// ---- counters ----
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
			// the counter export belongs to /ip firewall filter: IPv6 rules and tunnels stay out
			var nonTunnel []model.Policy
			var at []int
			for i, p := range policies {
				if !p.Tunnel && !p.IPv6Only() {
					nonTunnel = append(nonTunnel, p)
					at = append(at, i)
				}
			}
			mtMatchCounters(nonTunnel, rows, &warnings)
			for k, i := range at {
				policies[i] = nonTunnel[k]
			}
		}
	}

	// raw rules come first: they are evaluated before the filter chains
	if len(rawPolicies) > 0 {
		policies = append(slices.Clone(rawPolicies), policies...)
		for i := range policies {
			policies[i].Seq = i + 1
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
	for _, p := range policies {
		for _, z := range append(slices.Clone(p.Srcintf), p.Dstintf...) {
			getZone(z)
		}
	}

	fillZone := func(z string, zb *zoneB) {
		ifaces := []string{z}
		if l, ok := ifLists[z]; ok {
			ifaces = l
		}
		for _, iface := range ifaces {
			for _, name := range obj.order {
				a := obj.addr[name]
				if a.Type == "interface-subnet" && a.Interface != nil && *a.Interface == iface && len(a.Nets) > 0 {
					zb.subnets = append(zb.subnets, fwanalysis.SubnetNets{Name: a.Name, Values: a.Values, Nets: a.Nets})
					zb.z.SubnetSource = "/ip address on " + iface
				}
			}
		}
		// static routes reached through one of the zone's interfaces: networks behind it. WAN and
		// VPN zones are skipped (a default route says nothing about the internet's addresses)
		if !zoneMismatchExempt(zb.z.Kind) {
			var added bool
			for _, e := range append(slices.Clone(mtSec(tree, "ip", "route").Entries), mtSec(tree, "ipv6", "route").Entries...) {
				dst, ok := toNet(e["dst-address"])
				if !ok || dst.Bits() == 0 || e["disabled"] == "yes" || e["blackhole"] != "" && e["gateway"] == "" {
					continue
				}
				gw, viaIf, _ := strings.Cut(e["gateway"], "%")
				via := ""
				if slices.Contains(ifaces, gw) {
					via = gw
				} else if slices.Contains(ifaces, viaIf) && viaIf != "" {
					via = viaIf
				} else if ga, err := netip.ParseAddr(gw); err == nil {
					for _, iface := range ifaces {
						for _, name := range obj.order {
							a := obj.addr[name]
							if a.Type == "interface-subnet" && a.Interface != nil && *a.Interface == iface && fwanalysis.Overlaps(a.Nets, []netip.Prefix{netip.PrefixFrom(ga, ga.BitLen())}) {
								via = iface
							}
						}
					}
				}
				if via == "" || slices.ContainsFunc(zb.subnets, func(sn fwanalysis.SubnetNets) bool { return slices.Contains(sn.Nets, dst) }) {
					continue
				}
				zb.subnets = append(zb.subnets, fwanalysis.SubnetNets{Name: "route via " + via, Values: []string{dst.String()}, Nets: []netip.Prefix{dst}})
				added = true
			}
			if added {
				if zb.z.SubnetSource != "" {
					zb.z.SubnetSource += " + static routes"
				} else {
					zb.z.SubnetSource = "static routes"
				}
			}
		}
		if g, ok := obj.addr[z]; ok && g.Kind == "group" {
			for _, r := range obj.Resolve(z) {
				if d, ok := r.Data.(*addrDesc); ok && len(d.Nets) > 0 {
					zb.subnets = append(zb.subnets, fwanalysis.SubnetNets{Name: r.Name, Values: d.Values, Nets: d.Nets})
					zb.z.SubnetSource = "address-list " + z
				}
			}
		}
		if ti, ok := tunnelIdx[z]; ok {
			t := tunnels[ti]
			zb.subnets = nil
			for _, n := range t.RemoteNames {
				zb.subnets = append(zb.subnets, fwanalysis.SubnetNets{Name: n.Name, Values: n.Values, Nets: t.Remote})
			}
			zb.z.SubnetSource = "IPsec policy dst-address (remote selector)"
			peer := strings.SplitN(z, ":", 2)[1]
			zb.z.Info = append(zb.z.Info, "IPsec tunnel to peer/group "+peer)
		}
		if zb.z.Kind == "wan" {
			zb.z.Info = append(zb.z.Info, "Internet / untrusted")
		}
	}
	for _, z := range zoneOrder {
		fillZone(z, zoneIdx[z])
	}

	// ---- fallback zone inference from address objects ----
	zoneNetsOf := func(zb *zoneB) []netip.Prefix {
		var out []netip.Prefix
		for _, s := range zb.subnets {
			out = append(out, s.Nets...)
		}
		return out
	}
	for pi := range policies {
		p := &policies[pi]
		if p.Tunnel || p.Raw() {
			continue // raw rules match before routing: an unset interface really means any
		}
		for _, side := range []struct {
			ifaces *[]string
			addrs  []string
		}{{&p.Srcintf, p.Srcaddr}, {&p.Dstintf, p.Dstaddr}} {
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
				continue
			}
			var matches []string
			for _, z := range zoneOrder {
				zn := zoneNetsOf(zoneIdx[z])
				for _, n := range nets {
					for _, m := range zn {
						if n.Addr().BitLen() == m.Addr().BitLen() && n.Overlaps(m) {
							matches = append(matches, z)
							break
						}
					}
				}
			}
			if len(matches) == 1 {
				*side.ifaces = []string{matches[0]}
			} else if len(matches) == 0 {
				*side.ifaces = []string{"WAN"}
				if _, ok := zoneIdx["WAN"]; !ok {
					zb := newZoneB("WAN", "wan")
					zoneIdx["WAN"] = zb
					zoneOrder = append(zoneOrder, "WAN")
					fillZone("WAN", zb)
				}
			}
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
					if zoneMismatchExempt(zb.z.Kind) || p.Conditions != nil && slices.Contains(p.Conditions, model.NegatedCond(strings.ToLower(side.label))) {
						continue // an inverted match is by definition outside the zone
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
			}
		}
	}

	// ---- flags & summary ----
	for pi := range policies {
		p := &policies[pi]
		if p.Negated() {
			p.Flags = append(p.Flags, model.Flag{Key: "negated", Text: "Inverted match (" + strings.Join(fgNegatedSides(p), ", ") + ") – analysis treats it as undecidable"})
		}
		// rules that only pass replies (established/related) and inverted matches are no plain allow
		if p.Action == "accept" && !p.Tunnel && p.NewConnections() && !p.Negated() {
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
		// summary shows the raw (possibly negated) zones, not the expanded set
		sum := *p
		if p.SrcintfRaw != nil {
			sum.Srcintf = p.SrcintfRaw
		}
		if p.DstintfRaw != nil {
			sum.Dstintf = p.DstintfRaw
		}
		p.Summary = fwanalysis.Summarize(sum)
	}

	// ---- flows ----
	type flowKey struct{ a, b string }
	flowIdx := map[flowKey]int{}
	var flows []model.Flow
	fwd, rtr := false, false
	for _, p := range policies {
		if p.Tunnel || p.Raw() {
			continue
		}
		chain := p.Chain
		if chain == "" {
			chain = "forward"
		}
		for _, a := range p.Srcintf {
			for _, b := range p.Dstintf {
				k := flowKey{a, b}
				fi, ok := flowIdx[k]
				if !ok {
					flows = append(flows, model.Flow{From: a, To: b, Policies: []string{},
						AllService: false, BytesNum: 0, Forward: ptrBool(false), Router: ptrBool(false)})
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
				if chain == "forward" {
					f.Forward = ptrBool(true)
					fwd = true
				}
				if chain == "input" || chain == "output" {
					f.Router = ptrBool(true)
					rtr = true
				}
			}
		}
	}
	_ = fwd
	_ = rtr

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

	// ---- zone list ----
	var zoneList []*model.Zone
	zoneCtx := map[string]*fwanalysis.ZoneCtx{}
	for _, zn := range zoneOrder {
		zb := zoneIdx[zn]
		for _, sn := range zb.subnets {
			zb.z.Subnets = append(zb.z.Subnets, model.ZoneSubnet{Name: sn.Name, Values: nzS(sn.Values)})
		}
		for _, o := range zb.objOrder {
			_ = o
		}
		slices.Sort(zb.z.Objects)
		// rebuild Objects sorted (objOrder is insertion; Python sorts keys)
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

	// ---- VPN ----
	var pppProfiles []model.NamedSettings
	for _, e := range mtSec(tree, "ppp", "profile").Entries {
		pppProfiles = append(pppProfiles, model.NamedSettings{Name: e["name"], Settings: mtSettings(e)})
	}
	pppSecrets := mtSec(tree, "ppp", "secret").Entries
	profNames := make([]any, 0, len(pppProfiles))
	for _, p := range pppProfiles {
		profNames = append(profNames, p.Name)
	}
	vpn := model.VPN{
		IPsec: vpnIPsec,
		SSL: model.SSL{
			Settings:  map[string]any{"profiles": profNames, "vpn-users": len(pppSecrets)},
			AuthRules: []map[string]any{},
			Portals:   []model.NamedSettings{},
		},
	}
	if len(dialup) > 0 {
		vpn.Dialup = dialup
	}
	if len(wireguard) > 0 {
		vpn.Wireguard = wireguard
	}
	if len(ipsecProps) > 0 {
		var props []model.NamedSettings
		for _, e := range ipsecProps {
			props = append(props, model.NamedSettings{Name: e["name"], Settings: mtSettings(e)})
		}
		vpn.IPsecProposals = props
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
			Hostname: hostname, Vendor: mikrotikVendor, Sources: nzS(sources), ConfigDate: configDate,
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
	ctxPolicies = append(ctxPolicies, policies...) // includes tunnel policies (Python keeps them in ctx)
	obj.freeze()
	ctx := &fwanalysis.Ctx{Obj: obj, Zones: zoneCtx, Tunnels: tunnels, Data: data, Policies: ctxPolicies, Raw: tree}
	return data, ctx, nil
}

func orDefault(a, b, def []string) []string {
	if len(a) > 0 {
		return a
	}
	if len(b) > 0 {
		return b
	}
	return def
}

// mtSettings converts a RouterOS kv entry to the JSON shape (string values).
func mtSettings(e map[string]string) map[string]any {
	out := make(map[string]any, len(e))
	for k, v := range e {
		out[k] = v
	}
	return redactSecrets(out)
}

// mtUnmodelledKeys are filter match keys that narrow a rule but are not part
// of the normalized policy (interfaces, addresses, protocol/dst-port).
// mtUnmodelledConditions keeps them as "key=value" so audit and path analysis
// know the rule matches less than its normalized fields say.
var mtUnmodelledKeys = []string{
	"connection-state", "connection-nat-state", "connection-mark", "connection-type",
	"connection-bytes", "connection-limit", "connection-rate", "packet-mark", "routing-mark",
	"layer7-protocol", "content", "tcp-flags", "icmp-options", "dscp", "time", "limit",
	"random", "nth", "hotspot", "src-mac-address", "tls-host", "port", "src-port",
	"in-bridge-port", "out-bridge-port", "in-bridge-port-list", "out-bridge-port-list",
	"tcp-mss", "dst-limit", "per-connection-classifier", "ipsec-policy", "packet-size", "ttl", "psd", "ingress-priority", "ipv4-options", "ipv6-options", "hop-limit", "headers", "dst-address-type", "src-address-type",
}

func mtUnmodelledConditions(e map[string]string) []string {
	var out []string
	for _, k := range mtUnmodelledKeys {
		if v := e[k]; v != "" {
			out = append(out, k+"="+v)
		}
	}
	return out
}

// mtStripNegation removes the "!" that inverts an address / address-list / protocol / dst-port
// match, so the objects resolve, and records which sides the rule inverts (it matches
// everything except what it lists).
func mtStripNegation(e map[string]string) (map[string]string, []string) {
	e = maps.Clone(e)
	var negated []string
	for _, n := range []struct {
		side string
		keys []string
	}{{"source", []string{"src-address", "src-address-list"}}, {"destination", []string{"dst-address", "dst-address-list"}}, {"service", []string{"protocol", "dst-port"}}} {
		for _, k := range n.keys {
			if v, ok := strings.CutPrefix(e[k], "!"); ok {
				e[k] = v
				if !slices.Contains(negated, model.NegatedCond(n.side)) {
					negated = append(negated, model.NegatedCond(n.side))
				}
			}
		}
	}
	return e, negated
}

// rawActions maps a /ip firewall raw action to a policy action. Only drop decides the packet:
// accept and notrack leave the raw table and the filter chains still apply, so they never
// get the action "accept".
var rawActions = map[string]string{"drop": "deny", "accept": model.ActionRawAccept, "notrack": model.ActionRawNotrack}

// mtRawPolicies reads /ip firewall raw into policies of the raw chains, in export order. Raw
// rules see the packet before routing, so they have no out-interface (prerouting) and match the
// pre-NAT destination.
func mtRawPolicies(tree *mtNode, obj *mtObjects, v6 bool) []model.Policy {
	var out []model.Policy
	section := "ip"
	if v6 {
		section = "ipv6"
	}
	for i, e := range mtSec(tree, section, "firewall", "raw").Entries {
		e, negated := mtStripNegation(e)
		chain := e["chain"]
		if chain == "" {
			chain = "prerouting"
		}
		action := rawActions[e["action"]]
		if action == "" {
			action = e["action"] // jump, return, log, passthrough, add-*-to-address-list: do not decide
		}
		srcintf := orDefault(mtSplitList(e["in-interface-list"]), mtSplitList(e["in-interface"]), []string{"(any)"})
		dstintf := []string{"(any)"}
		if chain == "output" {
			srcintf = []string{"router"}
			dstintf = orDefault(mtSplitList(e["out-interface-list"]), mtSplitList(e["out-interface"]), []string{"(any)"})
		}
		var srcaddr, dstaddr []string
		if a := e["src-address"]; a != "" {
			srcaddr = append(srcaddr, a)
		}
		srcaddr = append(srcaddr, mtSplitList(e["src-address-list"])...)
		if a := e["dst-address"]; a != "" {
			dstaddr = append(dstaddr, a)
		}
		dstaddr = append(dstaddr, mtSplitList(e["dst-address-list"])...)
		for _, cidr := range []string{e["src-address"], e["dst-address"]} {
			if cidr != "" {
				obj.describeAddress(cidr)
			}
		}
		if srcaddr == nil {
			srcaddr = []string{"all"}
		}
		if dstaddr == nil {
			dstaddr = []string{"all"}
		}
		svc := obj.serviceName(e)
		obj.registerService(svc, e)
		status := "enable"
		if e["disabled"] == "yes" {
			status = "disable"
		}
		logtraffic := "disable"
		if e["log"] == "yes" {
			logtraffic = "all"
		}
		cond := append(mtUnmodelledConditions(e), negated...)
		pol := model.Policy{
			ID: fmt.Sprintf("raw-%d", i+1), Name: e["comment"], Chain: model.RawChainPrefix + chain,
			Srcintf: srcintf, Dstintf: dstintf, Srcaddr: srcaddr, Dstaddr: dstaddr,
			Service: []string{svc}, Action: action, Status: status,
			Groups: []string{}, Users: []string{}, Nat: "disable",
			Logtraffic: logtraffic, Comments: e["comment"], Conditions: cond,
		}
		if e["action"] == "jump" {
			pol.JumpTarget = e["jump-target"]
		}
		if v6 {
			pol.ID, pol.Family = fmt.Sprintf("v6-raw-%d", i+1), model.FamilyIPv6
		}
		out = append(out, pol)
	}
	return out
}
