package audit

import (
	"strings"

	"fwreview/internal/fwanalysis"
	"fwreview/internal/model"
	"fwreview/internal/vendors"
)

// FortiGate settings checks (CIS FortiGate Benchmark style) over the raw tree.

func init() {
	RegisterCheck(CheckDef{Name: "fg_admin_default", Category: CatSettings, DefaultSeverity: SevSerious,
		NewParams: func() any { return &struct{}{} },
		Run:       checkFgAdminDefault})
	RegisterCheck(CheckDef{Name: "fg_admin_trusthost", Category: CatSettings, DefaultSeverity: SevCritical,
		NewParams: func() any { return &struct{}{} },
		Run:       checkFgAdminTrusthost})
	RegisterCheck(CheckDef{Name: "fg_intf_mgmt_access", Category: CatSettings, DefaultSeverity: SevSerious,
		NewParams: func() any {
			return &fgIntfParams{Deny: []string{"http", "telnet", "ftp"}}
		},
		Run: checkFgIntfMgmt})
}

type fgIntfParams struct {
	Deny []string `yaml:"deny"` // allowaccess protocols that must not be enabled
}

func fgVals(s map[string][]string, key string) []string { return s[key] }

func checkFgAdminDefault(site *model.Site, ctx *fwanalysis.Ctx, _ any) []model.Finding {
	var out []model.Finding
	for _, e := range vendors.FgLookup(ctxRaw(ctx), "system admin").Entries {
		if e.Name == "admin" {
			out = append(out, fmtFinding("setting:system/admin/admin", "default 'admin' account exists"))
		}
	}
	return out
}

// fgAdminTrusthost: an admin account without a trusthost restriction (or with
// the wildcard 0.0.0.0 0.0.0.0) can log in from anywhere.
func checkFgAdminTrusthost(site *model.Site, ctx *fwanalysis.Ctx, _ any) []model.Finding {
	var out []model.Finding
	for _, e := range vendors.FgLookup(ctxRaw(ctx), "system admin").Entries {
		th := fgVals(e.Settings, "trusthost")
		open := len(th) == 0 || (len(th) >= 2 && th[0] == "0.0.0.0" && th[1] == "0.0.0.0")
		if open {
			out = append(out, fmtFinding("setting:system/admin/"+e.Name,
				"admin account %q has no trusthost restriction (logins accepted from anywhere)", e.Name))
		}
	}
	return out
}

// fgIntfMgmt: interface allowaccess must not include plaintext mgmt protocols.
func checkFgIntfMgmt(site *model.Site, ctx *fwanalysis.Ctx, p any) []model.Finding {
	params := p.(*fgIntfParams)
	deny := lowerSet(params.Deny)
	var out []model.Finding
	for _, e := range vendors.FgLookup(ctxRaw(ctx), "system interface").Entries {
		var bad []string
		for _, a := range fgVals(e.Settings, "allowaccess") {
			if deny[strings.ToLower(a)] {
				bad = append(bad, a)
			}
		}
		if len(bad) > 0 {
			out = append(out, fmtFinding("setting:system/interface/"+e.Name,
				"interface %q allows management access via %s", e.Name, strings.Join(bad, ", ")))
		}
	}
	return out
}
