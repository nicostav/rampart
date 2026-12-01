package audit

import (
	"strings"

	"fwreview/internal/fwanalysis"
	"fwreview/internal/model"
)

// Object and zone checks.

func init() {
	RegisterCheck(CheckDef{Name: "object_unused", Category: CatObject, DefaultSeverity: SevInfo, Run: checkObjectUnused})
	RegisterCheck(CheckDef{Name: "object_not_in_zone", Category: CatObject, DefaultSeverity: SevMedium,
		NewParams: func() any { return &noZoneParams{} },
		Run:       checkObjectNotInZone})
	RegisterCheck(CheckDef{Name: "zone_no_subnets", Category: CatZone, DefaultSeverity: SevMedium,
		NewParams: func() any { return &skipKindsParams{SkipKinds: []string{"wireguard"}} },
		Run:       checkZoneNoSubnets})
	RegisterCheck(CheckDef{Name: "zone_unused", Category: CatZone, DefaultSeverity: SevInfo, Run: checkZoneUnused})
}

type skipKindsParams struct {
	SkipKinds []string `yaml:"skip_kinds"`
}

type noZoneParams struct {
	// reserved for future tuning (e.g. only check objects used in policies)
	OnlyUsed *bool `yaml:"only_used"`
}

// usedWithMembers returns the objects that count as used: those a policy uses
// directly plus, at any nesting depth, every member of a used group (a host
// that only sits in a group the rulebase uses is in use).
func usedWithMembers(names []string, direct func(string) bool, members func(string) []string) map[string]bool {
	used := map[string]bool{}
	var queue []string
	for _, n := range names {
		if direct(n) {
			used[n] = true
			queue = append(queue, n)
		}
	}
	for len(queue) > 0 {
		n := queue[0]
		queue = queue[1:]
		for _, m := range members(n) {
			if !used[m] {
				used[m] = true
				queue = append(queue, m)
			}
		}
	}
	return used
}

// settingNames flattens a settings value (string, []string or []any) to the
// strings in it.
func settingNames(v any) []string {
	switch x := v.(type) {
	case string:
		return []string{x}
	case []string:
		return x
	case []any:
		var out []string
		for _, e := range x {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// vpnAddressRefs are the address objects referenced from VPN settings rather
// than from policies (FortiGate phase-2 selector names, SSL-VPN source
// addresses and tunnel pools, phase-1 mode-cfg address names).
func vpnAddressRefs(site *model.Site) map[string]bool {
	refs := map[string]bool{}
	add := func(settings map[string]any, keys ...string) {
		for _, k := range keys {
			for _, n := range settingNames(settings[k]) {
				refs[n] = true
			}
		}
	}
	for _, p1 := range append(append([]model.IPsec{}, site.VPN.IPsec...), site.VPN.Dialup...) {
		add(p1.Settings, "ipv4-name", "ipv6-name", "ipv4-split-include", "ipv6-split-include")
		for _, p2 := range p1.Phase2 {
			add(p2.Settings, "src-name", "dst-name", "src-name6", "dst-name6")
		}
	}
	add(site.VPN.SSL.Settings, "tunnel-ip-pools", "tunnel-ipv6-pools", "source-address", "source-address6")
	return refs
}

// isPredefinedService: FortiGate ships its predefined services with a
// category; services created by the admin are in category "Custom".
func isPredefinedService(s model.Service) bool {
	return s.Category != nil && *s.Category != "" && *s.Category != "Custom"
}

func checkObjectUnused(site *model.Site, _ *fwanalysis.Ctx, _ any) []model.Finding {
	var out []model.Finding
	vpnRefs := vpnAddressRefs(site)
	addrUsed := usedWithMembers(sortedKeys(site.Addresses),
		func(n string) bool { return len(site.Addresses[n].UsedIn) > 0 || vpnRefs[n] },
		func(n string) []string { return site.Addresses[n].Members })
	for _, name := range sortedKeys(site.Addresses) {
		a := site.Addresses[name]
		// builtins and address-list members ("LIST/member" — represented via
		// the list itself) are not independent objects
		if a.Kind == "builtin" || isAllAddr(name) || strings.Contains(name, "/") {
			continue
		}
		if !addrUsed[name] {
			out = append(out, fmtFinding("object:"+name, "%s object not used in any policy", a.Kind))
		}
	}
	svcUsed := usedWithMembers(sortedKeys(site.Services),
		func(n string) bool { return len(site.Services[n].UsedIn) > 0 },
		func(n string) []string { return site.Services[n].Members })
	for _, name := range sortedKeys(site.Services) {
		s := site.Services[name]
		if s.Kind == "builtin" || isAllSvc(name) || isPredefinedService(s) {
			continue
		}
		if !svcUsed[name] {
			out = append(out, fmtFinding("object:"+name, "%s not used in any policy", s.Kind))
		}
	}
	return out
}

// Network objects that are used in policies but are not part of any zone
// (no zone subnet matches them) make the zone map misleading.
func checkObjectNotInZone(site *model.Site, _ *fwanalysis.Ctx, p any) []model.Finding {
	params := p.(*noZoneParams)
	var out []model.Finding
	for _, name := range sortedKeys(site.Addresses) {
		a := site.Addresses[name]
		if a.Kind != "address" && a.Kind != "address6" {
			continue
		}
		isNet := a.Type == "ipmask" || a.Type == "iprange" || (a.IsNetwork != nil && *a.IsNetwork)
		if !isNet {
			continue
		}
		if params.OnlyUsed != nil && *params.OnlyUsed && len(a.UsedIn) == 0 {
			continue
		}
		if len(a.Zones) == 0 && len(a.UsedIn) > 0 {
			out = append(out, fmtFinding("object:"+name, "network object used in policies but not assigned to any zone"))
		}
	}
	return out
}

func checkZoneNoSubnets(site *model.Site, _ *fwanalysis.Ctx, p any) []model.Finding {
	params := p.(*skipKindsParams)
	skip := map[string]bool{}
	for _, k := range params.SkipKinds {
		skip[k] = true
	}
	var out []model.Finding
	for _, z := range site.Zones {
		if z == nil || skip[z.Kind] || len(z.Subnets) > 0 || isAnyIntf(z.Name) || z.Name == "router" {
			continue
		}
		out = append(out, fmtFinding("zone:"+z.Name, "zone has no subnets (kind %q)", z.Kind))
	}
	return out
}

func checkZoneUnused(site *model.Site, _ *fwanalysis.Ctx, _ any) []model.Finding {
	used := map[string]bool{}
	for _, p := range site.Policies {
		if p.Implicit {
			continue
		}
		for _, z := range append(append([]string{}, p.Srcintf...), p.Dstintf...) {
			if isAnyIntf(z) || z == "router" {
				continue
			}
			used[z] = true
		}
	}
	var out []model.Finding
	for _, z := range site.Zones {
		if z == nil || used[z.Name] || isAnyIntf(z.Name) || z.Name == "router" {
			continue
		}
		out = append(out, fmtFinding("zone:"+z.Name, "zone is not referenced by any policy"))
	}
	return out
}
