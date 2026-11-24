package audit

import (
	"strings"

	"fwreview/internal/fwanalysis"
	"fwreview/internal/model"
	"fwreview/internal/vendors"
)

// MikroTik settings checks (CIS RouterOS Benchmark style) over the raw tree.

func init() {
	RegisterCheck(CheckDef{Name: "mt_service_enabled", Category: CatSettings, DefaultSeverity: SevSerious,
		NewParams: func() any {
			return &mtServiceParams{Allowed: []string{"ssh", "winbox", "www-ssl", "api-ssl"}, Critical: []string{"telnet", "ftp", "www", "api"}}
		},
		Run: checkMtServices})
	RegisterCheck(CheckDef{Name: "mt_service_open", Category: CatSettings, DefaultSeverity: SevCritical,
		NewParams: func() any { return &struct{}{} },
		Run:       checkMtServicesOpen})
	RegisterCheck(CheckDef{Name: "mt_default_admin", Category: CatSettings, DefaultSeverity: SevSerious,
		NewParams: func() any { return &struct{}{} },
		Run:       checkMtDefaultAdmin})
	RegisterCheck(CheckDef{Name: "mt_user_group", Category: CatSettings, DefaultSeverity: SevInfo,
		NewParams: func() any { return &mtUserGroupParams{RequireGroup: "full"} },
		Run:       checkMtUserGroup})
	RegisterCheck(CheckDef{Name: "mt_snmp", Category: CatSettings, DefaultSeverity: SevWarning,
		NewParams: func() any { return &mtSNMPParams{PublicCommunity: "public"} },
		Run:       checkMtSNMP})
	RegisterCheck(CheckDef{Name: "mt_dns_open_resolver", Category: CatSettings, DefaultSeverity: SevWarning,
		NewParams: func() any { return &struct{}{} },
		Run:       checkMtDNS})
	RegisterCheck(CheckDef{Name: "mt_bandwidth_server", Category: CatSettings, DefaultSeverity: SevInfo,
		NewParams: func() any { return &struct{}{} },
		Run:       checkMtToolEnabled([]string{"tool", "bandwidth-server"}, "bandwidth server (amplification vector)")})
	RegisterCheck(CheckDef{Name: "mt_mac_server", Category: CatSettings, DefaultSeverity: SevInfo,
		NewParams: func() any { return &struct{}{} },
		Run:       checkMtToolEnabled([]string{"tool", "mac-server"}, "MAC server (Winbox/telnet by MAC)")})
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

// checkMtServices flags enabled management services not in the allowed list.
func checkMtServices(site *model.Site, ctx *fwanalysis.Ctx, p any) []model.Finding {
	params := p.(*mtServiceParams)
	allowed := lowerSet(params.Allowed)
	critical := lowerSet(params.Critical)
	var out []model.Finding
	for _, e := range vendors.MtLookup(ctxRaw(ctx), "ip", "service").Entries {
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
	for _, e := range vendors.MtLookup(ctxRaw(ctx), "ip", "service").Entries {
		name := e["name"]
		if name == "" || !mtEnabled(e) {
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
	s := vendors.MtLookup(ctxRaw(ctx), "snmp").Settings
	if !mtYes(s["enabled"]) {
		return nil
	}
	f := fmtFinding("setting:snmp", "SNMP is enabled (community %q)", s["community"])
	if params.PublicCommunity != "" && s["community"] == params.PublicCommunity {
		f.Severity = SevSerious
		f.Text = "SNMP is enabled with the well-known community '" + s["community"] + "'"
	}
	return []model.Finding{f}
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
