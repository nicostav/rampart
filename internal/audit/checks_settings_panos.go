package audit

import (
	"strings"

	"fwreview/internal/fwanalysis"
	"fwreview/internal/model"
	"fwreview/internal/vendors"
)

// PAN-OS settings checks (CIS Palo Alto Firewall style) over the raw XML tree
// (Ctx.Raw via vendors.PanLookup). The rules carry `vendor: panos`; on any
// other raw tree these find nothing.

func init() {
	RegisterCheck(CheckDef{Name: "panos_mgmt_profile_cleartext", Category: CatSettings, DefaultSeverity: SevHigh,
		NewParams: func() any { return &panosMgmtParams{Deny: []string{"http", "telnet"}} },
		Run:       checkPanMgmtProfile})
	RegisterCheck(CheckDef{Name: "panos_mgmt_service_cleartext", Category: CatSettings, DefaultSeverity: SevHigh,
		NewParams: func() any { return &struct{}{} },
		Run:       checkPanMgmtService})
	RegisterCheck(CheckDef{Name: "panos_admin_default", Category: CatSettings, DefaultSeverity: SevHigh,
		NewParams: func() any { return &struct{}{} },
		Run:       checkPanAdminDefault})
	RegisterCheck(CheckDef{Name: "panos_snmp_public", Category: CatSettings, DefaultSeverity: SevMedium,
		NewParams: func() any { return &panosSNMPParams{PublicCommunity: "public"} },
		Run:       checkPanSNMP})
	RegisterCheck(CheckDef{Name: "panos_wan_zone_no_protection", Category: CatSettings, DefaultSeverity: SevMedium,
		NewParams: func() any { return &struct{}{} },
		Run:       checkPanWANZoneProtection})
}

type panosMgmtParams struct {
	Deny []string `yaml:"deny"` // management profile services that must not be enabled
}

type panosSNMPParams struct {
	PublicCommunity string `yaml:"public_community"`
}

// panDevice returns the first <devices><entry> of the raw tree.
func panDevice(raw any) vendors.BsEntry {
	if k := vendors.PanLookup(raw, "devices").Kids("entry"); len(k) > 0 {
		return k[0]
	}
	return vendors.BsEntry{}
}

// panYes reports an explicit "yes".
func panYes(e vendors.BsEntry, path ...string) bool {
	return strings.EqualFold(e.Val(path...), "yes")
}

// panKid descends through the first child of each name (empty when a hop is
// missing).
func panKid(e vendors.BsEntry, names ...string) vendors.BsEntry {
	for _, n := range names {
		k := e.Kids(n)
		if len(k) == 0 {
			return vendors.BsEntry{}
		}
		e = k[0]
	}
	return e
}

// Interface management profiles that enable plaintext management services.
func checkPanMgmtProfile(site *model.Site, ctx *fwanalysis.Ctx, p any) []model.Finding {
	params := p.(*panosMgmtParams)
	var out []model.Finding
	for _, e := range panKid(panDevice(ctxRaw(ctx)), "network", "profiles", "interface-management-profile").Kids("entry") {
		for _, svc := range params.Deny {
			if panYes(e, strings.ToLower(svc)) {
				out = append(out, fmtFinding("setting:network/profiles/interface-management-profile/"+e.Attr("name"),
					"management profile %q allows plaintext %s", e.Attr("name"), strings.ToLower(svc)))
			}
		}
	}
	return out
}

// Management-interface services: HTTP and Telnet must be disabled. Only
// judged when the <service> element exists (an export without it does not
// tell us the effective state).
func checkPanMgmtService(site *model.Site, ctx *fwanalysis.Ctx, _ any) []model.Finding {
	var out []model.Finding
	sys := panKid(panDevice(ctxRaw(ctx)), "deviceconfig", "system")
	if !sys.Has("service") {
		return out
	}
	for _, name := range []string{"disable-telnet", "disable-http"} {
		if !panYes(sys, "service", name) {
			out = append(out, fmtFinding("setting:deviceconfig/system/service/"+name,
				"management interface: %s is not set to yes (%s)", name, strings.TrimPrefix(name, "disable-")))
		}
	}
	return out
}

func checkPanAdminDefault(site *model.Site, ctx *fwanalysis.Ctx, _ any) []model.Finding {
	var out []model.Finding
	for _, u := range vendors.PanLookup(ctxRaw(ctx), "mgt-config", "users").Kids("entry") {
		if u.Attr("name") == "admin" {
			out = append(out, fmtFinding("setting:mgt-config/users/admin", "default 'admin' account present"))
		}
	}
	return out
}

func checkPanSNMP(site *model.Site, ctx *fwanalysis.Ctx, p any) []model.Finding {
	params := p.(*panosSNMPParams)
	var out []model.Finding
	sys := panKid(panDevice(ctxRaw(ctx)), "deviceconfig", "system")
	c := sys.Val("snmp-setting", "access-setting", "version", "v2c", "snmp-community-string")
	if c != "" && strings.EqualFold(c, params.PublicCommunity) {
		out = append(out, fmtFinding("setting:deviceconfig/system/snmp-setting",
			"SNMPv2c with the well-known community %q", params.PublicCommunity))
	}
	return out
}

// Internet-facing zones should carry a zone protection profile.
func checkPanWANZoneProtection(site *model.Site, ctx *fwanalysis.Ctx, _ any) []model.Finding {
	wan := map[string]bool{}
	for _, z := range site.Zones {
		if z != nil && z.Kind == "wan" {
			wan[z.Name] = true
		}
	}
	var out []model.Finding
	dev := panDevice(ctxRaw(ctx))
	for _, vs := range panKid(dev, "vsys").Kids("entry") {
		for _, z := range panKid(vs, "zone").Kids("entry") {
			name := z.Attr("name")
			if wan[name] && z.Val("zone-protection-profile") == "" {
				out = append(out, fmtFinding("zone:"+name, "internet-facing zone %q has no zone protection profile", name))
			}
		}
	}
	return out
}
