package audit

import (
	"strings"

	"fwreview/internal/fwanalysis"
	"fwreview/internal/model"
	"fwreview/internal/vendors"
)

// MikroTik settings checks (CIS RouterOS Benchmark style) over the raw tree.

func init() {
	RegisterCheck(CheckDef{Name: "mt_service_enabled", Category: CatSettings, DefaultSeverity: SevHigh,
		NewParams: func() any {
			return &mtServiceParams{Allowed: []string{"ssh", "winbox", "www-ssl", "api-ssl"}, Critical: []string{"telnet", "ftp", "www", "api"}}
		},
		Run: checkMtServices})
	RegisterCheck(CheckDef{Name: "mt_service_open", Category: CatSettings, DefaultSeverity: SevCritical,
		NewParams: func() any { return &struct{}{} },
		Run:       checkMtServicesOpen})
	RegisterCheck(CheckDef{Name: "mt_default_admin", Category: CatSettings, DefaultSeverity: SevHigh,
		NewParams: func() any { return &struct{}{} },
		Run:       checkMtDefaultAdmin})
	RegisterCheck(CheckDef{Name: "mt_user_group", Category: CatSettings, DefaultSeverity: SevInfo,
		NewParams: func() any { return &mtUserGroupParams{RequireGroup: "full"} },
		Run:       checkMtUserGroup})
	RegisterCheck(CheckDef{Name: "mt_snmp", Category: CatSettings, DefaultSeverity: SevMedium,
		NewParams: func() any { return &mtSNMPParams{PublicCommunity: "public"} },
		Run:       checkMtSNMP})
	RegisterCheck(CheckDef{Name: "mt_dns_open_resolver", Category: CatSettings, DefaultSeverity: SevMedium,
		NewParams: func() any { return &struct{}{} },
		Run:       checkMtDNS})
	RegisterCheck(CheckDef{Name: "mt_bandwidth_server", Category: CatSettings, DefaultSeverity: SevInfo,
		NewParams: func() any { return &struct{}{} },
		Run:       checkMtToolEnabled([]string{"tool", "bandwidth-server"}, "bandwidth server (amplification vector)")})
	RegisterCheck(CheckDef{Name: "mt_mac_server", Category: CatSettings, DefaultSeverity: SevInfo,
		NewParams: func() any { return &struct{}{} },
		Run:       checkMtMacServer})
}

type mtServiceParams struct {
	Allowed  []string `yaml:"allowed"`  // services that may stay enabled
	Critical []string `yaml:"critical"` // of those flagged, these are critical (plaintext/unauthenticated)
}

type mtUserGroupParams struct {
	RequireGroup string `yaml:"require_group"`
}

type mtSNMPParams struct {
	PublicCommunity string `yaml:"public_community"`
}

func mtYes(v string) bool { return strings.EqualFold(v, "yes") }

func mtEnabled(e map[string]string) bool { return !mtYes(e["disabled"]) }

// mtServiceDefaults are RouterOS's factory `/ip service` states: an export
// only prints what differs, so a service without a line keeps this state.
var mtServiceDefaults = []struct {
	name, port string
	disabled   bool
}{
	{"telnet", "23", false}, {"ftp", "21", false}, {"www", "80", false}, {"ssh", "22", false},
	{"www-ssl", "443", true}, {"api", "8728", false}, {"winbox", "8291", false}, {"api-ssl", "8729", false},
}

// mtServices returns the effective /ip service table: the factory defaults,
// overlaid with `set <name> …` lines and (older/synthetic) `add name=…`
// entries. explicit reports whether the export mentions the service.
func mtServices(raw any) (list []map[string]string, explicit map[string]bool) {
	sec := vendors.MtLookup(raw, "ip", "service")
	explicit = map[string]bool{}
	byName := map[string]map[string]string{}
	for _, d := range mtServiceDefaults {
		m := map[string]string{"name": d.name, "port": d.port}
		if d.disabled {
			m["disabled"] = "yes"
		}
		byName[d.name] = m
		list = append(list, m)
	}
	overlay := func(name string, kv map[string]string) {
		if name == "" {
			return
		}
		m := byName[name]
		if m == nil {
			m = map[string]string{"name": name}
			byName[name] = m
			list = append(list, m)
		}
		for k, v := range kv {
			m[k] = v
		}
		explicit[name] = true
	}
	for _, e := range sec.Entries {
		overlay(e["name"], e)
	}
	for _, n := range sortedKeys(sec.Named) {
		overlay(n, sec.Named[n])
	}
	return list, explicit
}

// checkMtServices flags enabled management services not in the allowed list.
func checkMtServices(site *model.Site, ctx *fwanalysis.Ctx, p any) []model.Finding {
	params := p.(*mtServiceParams)
	allowed := lowerSet(params.Allowed)
	critical := lowerSet(params.Critical)
	var out []model.Finding
	services, _ := mtServices(ctxRaw(ctx))
	for _, e := range services {
		name := e["name"]
		if name == "" || !mtEnabled(e) || allowed[name] {
			continue
		}
		f := fmtFinding("setting:ip/service/"+name, "management service %q is enabled (port %s)", name, e["port"])
		if critical[name] {
			f.Severity = SevCritical
		}
		out = append(out, f)
	}
	return out
}

// checkMtServicesOpen flags enabled services reachable from any address.
func checkMtServicesOpen(site *model.Site, ctx *fwanalysis.Ctx, _ any) []model.Finding {
	var out []model.Finding
	services, explicit := mtServices(ctxRaw(ctx))
	for _, e := range services {
		name := e["name"]
		// only services the export mentions: for the others the address is
		// the factory default and the input firewall is what protects them
		if name == "" || !mtEnabled(e) || !explicit[name] {
			continue
		}
		addr := e["address"]
		if addr == "" || addr == "0.0.0.0/0" || addr == "::/0" {
			out = append(out, model.Finding{
				Severity: SevCritical,
				Ref:      "setting:ip/service/" + name,
				Text:     "management service " + name + " is reachable from ANY address (address=" + addr + ")",
			})
		}
	}
	return out
}

func checkMtDefaultAdmin(site *model.Site, ctx *fwanalysis.Ctx, _ any) []model.Finding {
	var out []model.Finding
	for _, u := range vendors.MtLookup(ctxRaw(ctx), "user").Entries {
		if u["name"] == "admin" && mtEnabled(u) {
			out = append(out, fmtFinding("setting:user/admin", "default 'admin' account is enabled"))
		}
	}
	return out
}

func checkMtUserGroup(site *model.Site, ctx *fwanalysis.Ctx, p any) []model.Finding {
	params := p.(*mtUserGroupParams)
	var out []model.Finding
	for _, u := range vendors.MtLookup(ctxRaw(ctx), "user").Entries {
		if !mtEnabled(u) {
			continue
		}
		if u["group"] != params.RequireGroup {
			out = append(out, fmtFinding("setting:user/"+u["name"],
				"user %q is enabled with group %q (require %q)", u["name"], u["group"], params.RequireGroup))
		}
	}
	return out
}

func checkMtSNMP(site *model.Site, ctx *fwanalysis.Ctx, p any) []model.Finding {
	params := p.(*mtSNMPParams)
	raw := ctxRaw(ctx)
	s := vendors.MtLookup(raw, "snmp").Settings
	if !mtYes(s["enabled"]) {
		return nil
	}
	// communities: `/snmp community add name=… addresses=…` entries, the
	// default one edited with `set [ find default=yes ] name=… addresses=…`,
	// and the legacy `/snmp set community=…`
	cs := vendors.MtLookup(raw, "snmp", "community")
	comms := append([]map[string]string{}, cs.Entries...)
	if cs.Settings["name"] != "" || cs.Settings["addresses"] != "" {
		comms = append(comms, cs.Settings)
	}
	if c := s["community"]; c != "" {
		comms = append(comms, map[string]string{"name": c})
	}
	if len(comms) == 0 {
		return []model.Finding{fmtFinding("setting:snmp", "SNMP is enabled")}
	}
	var out []model.Finding
	for _, c := range comms {
		name := c["name"]
		if name == "" {
			name = "public" // the factory default community
		}
		f := fmtFinding("setting:snmp", "SNMP is enabled (community %q)", name)
		if params.PublicCommunity != "" && name == params.PublicCommunity {
			f.Severity = SevHigh
			f.Text = "SNMP is enabled with the well-known community '" + name + "'"
		}
		if a := c["addresses"]; a == "" || a == "0.0.0.0/0" || a == "::/0" {
			f.Text += " and answers any source address"
			if f.Severity == "" {
				f.Severity = SevMedium
			}
		}
		out = append(out, f)
	}
	return out
}

func checkMtDNS(site *model.Site, ctx *fwanalysis.Ctx, _ any) []model.Finding {
	s := vendors.MtLookup(ctxRaw(ctx), "ip", "dns").Settings
	if mtYes(s["allow-remote-requests"]) {
		return []model.Finding{fmtFinding("setting:ip/dns", "DNS allow-remote-requests=yes — the router is an open resolver")}
	}
	return nil
}

// checkMtToolEnabled returns a check for a `/... set enabled=yes` section.
func checkMtToolEnabled(path []string, what string) func(site *model.Site, ctx *fwanalysis.Ctx, p any) []model.Finding {
	return func(site *model.Site, ctx *fwanalysis.Ctx, _ any) []model.Finding {
		s := vendors.MtLookup(ctxRaw(ctx), path...).Settings
		if mtYes(s["enabled"]) {
			return []model.Finding{fmtFinding("setting:"+strings.Join(path, "/"), "%s is enabled", what)}
		}
		return nil
	}
}

func ctxRaw(ctx *fwanalysis.Ctx) any {
	if ctx == nil {
		return nil
	}
	return ctx.Raw
}

// checkMtMacServer: MAC telnet / MAC-Winbox answer on layer 2 on the
// interfaces in allowed-interface-list (default "all"). Explicit "all" is
// medium, a named list is info, "none" is fine; the older `enabled=yes` form
// is still honoured.
func checkMtMacServer(site *model.Site, ctx *fwanalysis.Ctx, _ any) []model.Finding {
	var out []model.Finding
	for _, c := range []struct {
		path []string
		what string
	}{
		{[]string{"tool", "mac-server"}, "MAC telnet server"},
		{[]string{"tool", "mac-server", "mac-winbox"}, "MAC-Winbox"},
	} {
		s := vendors.MtLookup(ctxRaw(ctx), c.path...).Settings
		ref := "setting:" + strings.Join(c.path, "/")
		switch list := s["allowed-interface-list"]; {
		case list == "all":
			f := fmtFinding(ref, "%s is allowed on all interfaces (allowed-interface-list=all)", c.what)
			f.Severity = SevMedium
			out = append(out, f)
		case list != "" && list != "none":
			out = append(out, fmtFinding(ref, "%s is allowed on interface list %s", c.what, list))
		case mtYes(s["enabled"]):
			out = append(out, fmtFinding(ref, "%s is enabled", c.what))
		}
	}
	return out
}
