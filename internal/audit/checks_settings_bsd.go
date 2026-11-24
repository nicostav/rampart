package audit

import (
	"strings"

	"fwreview/internal/fwanalysis"
	"fwreview/internal/model"
	"fwreview/internal/vendors"
)

// pfSense/OPNsense settings checks (CIS pfSense/OPNsense style) over the raw
// config.xml tree (Ctx.Raw via vendors.BsLookup). The rules carry
// `vendor: pfsense,opnsense`; on any other raw tree these find nothing.

func init() {
	RegisterCheck(CheckDef{Name: "bsd_webgui_http", Category: CatSettings, DefaultSeverity: SevHigh,
		NewParams: func() any { return &bsdWebguiParams{Deny: []string{"http"}} },
		Run:       checkBsWebguiHTTP})
	RegisterCheck(CheckDef{Name: "bsd_webgui_protocol_unset", Category: CatSettings, DefaultSeverity: SevLow,
		NewParams: func() any { return &struct{}{} },
		Run:       checkBsWebguiUnset})
	RegisterCheck(CheckDef{Name: "bsd_ssh_enabled", Category: CatSettings, DefaultSeverity: SevMedium,
		NewParams: func() any { return &struct{}{} },
		Run:       checkBsSSH})
	RegisterCheck(CheckDef{Name: "bsd_admin_default", Category: CatSettings, DefaultSeverity: SevHigh,
		NewParams: func() any { return &struct{}{} },
		Run:       checkBsAdminDefault})
	RegisterCheck(CheckDef{Name: "bsd_snmp_public", Category: CatSettings, DefaultSeverity: SevMedium,
		NewParams: func() any { return &bsdSNMPParams{PublicCommunity: "public"} },
		Run:       checkBsSNMP})
	RegisterCheck(CheckDef{Name: "bsd_dns_open_resolver", Category: CatSettings, DefaultSeverity: SevHigh,
		NewParams: func() any { return &struct{}{} },
		Run:       checkBsDNSOpen})
}

type bsdWebguiParams struct {
	Deny []string `yaml:"deny"` // protocols that must not be used for the web UI
}

type bsdSNMPParams struct {
	PublicCommunity string `yaml:"public_community"`
}

// bsCfg looks up a config section, tolerating generated exports that nest
// top-level sections (snmpd, dnsmasq, …) under <system>.
func bsCfg(raw any, path ...string) vendors.BsEntry {
	if e := vendors.BsLookup(raw, path...); e.Has() {
		return e
	}
	return vendors.BsLookup(raw, append([]string{"system"}, path...)...)
}

// bsFlag reports whether one of the named child elements exists and is not
// explicitly false ("0"/"no"/"false"/"off").
func bsFlag(e vendors.BsEntry, names ...string) bool {
	for _, n := range names {
		if e.Has(n) {
			t := strings.ToLower(e.Val(n))
			if t == "0" || t == "no" || t == "false" || t == "off" {
				return false
			}
			return true
		}
	}
	return false
}

// bsWebgui returns the web UI config element (pfSense <webgui>, OPNsense
// <webconfigurator>).
func bsWebgui(raw any) vendors.BsEntry {
	if e := vendors.BsLookup(raw, "system", "webgui"); e.Has() || e.Val("protocol") != "" {
		return e
	}
	return vendors.BsLookup(raw, "system", "webconfigurator")
}

func checkBsWebguiHTTP(site *model.Site, ctx *fwanalysis.Ctx, p any) []model.Finding {
	params := p.(*bsdWebguiParams)
	var out []model.Finding
	wg := bsWebgui(ctxRaw(ctx))
	proto := strings.ToLower(wg.Val("protocol"))
	for _, d := range params.Deny {
		if proto == strings.ToLower(d) {
			out = append(out, fmtFinding("setting:system/webgui/protocol",
				"webConfigurator uses plaintext %s (no TLS)", proto))
		}
	}
	return out
}

func checkBsWebguiUnset(site *model.Site, ctx *fwanalysis.Ctx, _ any) []model.Finding {
	var out []model.Finding
	wg := bsWebgui(ctxRaw(ctx))
	if wg.Has() && !wg.Has("protocol") {
		out = append(out, fmtFinding("setting:system/webgui/protocol",
			"webConfigurator protocol not set explicitly (pfSense default: http)"))
	}
	return out
}

func checkBsSSH(site *model.Site, ctx *fwanalysis.Ctx, _ any) []model.Finding {
	var out []model.Finding
	ssh := vendors.BsLookup(ctxRaw(ctx), "system", "ssh")
	if bsFlag(ssh, "enable", "enabled") {
		out = append(out, fmtFinding("setting:system/ssh", "SSH management access is enabled"))
	}
	return out
}

func checkBsAdminDefault(site *model.Site, ctx *fwanalysis.Ctx, _ any) []model.Finding {
	var out []model.Finding
	for _, u := range vendors.BsLookup(ctxRaw(ctx), "system").Kids("user") {
		if u.Val("name") == "admin" {
			out = append(out, fmtFinding("setting:system/user/admin", "default 'admin' account present"))
		}
	}
	return out
}

func checkBsSNMP(site *model.Site, ctx *fwanalysis.Ctx, p any) []model.Finding {
	params := p.(*bsdSNMPParams)
	var out []model.Finding
	snmp := bsCfg(ctxRaw(ctx), "snmpd")
	if !bsFlag(snmp, "enable", "enabled") {
		return out
	}
	// pfSense uses <rocommunity>, OPNsense <community>
	for _, k := range []string{"community", "rocommunity"} {
		if strings.EqualFold(snmp.Val(k), params.PublicCommunity) {
			out = append(out, fmtFinding("setting:snmpd/"+k,
				"SNMP enabled with the well-known community %q", params.PublicCommunity))
		}
	}
	return out
}

// DNS forwarder listening on all/WAN interfaces = open resolver risk.
func checkBsDNSOpen(site *model.Site, ctx *fwanalysis.Ctx, _ any) []model.Finding {
	var out []model.Finding
	dm := bsCfg(ctxRaw(ctx), "dnsmasq")
	if !bsFlag(dm, "enable", "enabled") {
		return out
	}
	for _, f := range strings.FieldsFunc(dm.Val("interface"), func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
		l := strings.ToLower(f)
		if l == "all" || l == "any" || l == "wan" || strings.HasPrefix(l, "wan") {
			out = append(out, fmtFinding("setting:dnsmasq/interface",
				"DNS forwarder (dnsmasq) listens on %q – open resolver risk", f))
			break
		}
	}
	return out
}
