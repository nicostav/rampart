package audit

import (
	"regexp"
	"strconv"
	"strings"

	"fwreview/internal/fwanalysis"
	"fwreview/internal/model"
	"fwreview/internal/vendors"
)

// FortiGate settings checks (CIS FortiGate Benchmark style) over the raw tree.

func init() {
	RegisterCheck(CheckDef{Name: "fg_admin_default", Category: CatSettings, DefaultSeverity: SevHigh,
		NewParams: func() any { return &struct{}{} },
		Run:       checkFgAdminDefault})
	RegisterCheck(CheckDef{Name: "fg_admin_trusthost", Category: CatSettings, DefaultSeverity: SevCritical,
		NewParams: func() any { return &struct{}{} },
		Run:       checkFgAdminTrusthost})
	RegisterCheck(CheckDef{Name: "fg_intf_mgmt_access", Category: CatSettings, DefaultSeverity: SevHigh,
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

func init() {
	RegisterCheck(CheckDef{Name: "fg_intf_mgmt_exposed", Category: CatSettings, DefaultSeverity: SevHigh,
		NewParams: func() any {
			return &fgExposedParams{
				Protocols:    []string{"https", "ssh", "snmp", "fgfm"},
				WANPattern:   `(?i)wan|internet|untrust`,
				GuestPattern: `(?i)guest|visitor`,
			}
		},
		Run: checkFgIntfMgmtExposed})
	RegisterCheck(CheckDef{Name: "fg_sslvpn_settings", Category: CatSettings, DefaultSeverity: SevMedium,
		NewParams: func() any { return &struct{}{} },
		Run:       checkFgSSLVPNSettings})
	RegisterCheck(CheckDef{Name: "fg_admin_timeout", Category: CatSettings, DefaultSeverity: SevLow,
		NewParams: func() any { return &fgTimeoutParams{MaxMinutes: 15} },
		Run:       checkFgAdminTimeout})
}

type fgExposedParams struct {
	Protocols    []string `yaml:"protocols"`     // allowaccess values that must not be open on exposed interfaces
	WANPattern   string   `yaml:"wan_pattern"`   // interface/zone names (regexp) treated as Internet-facing
	GuestPattern string   `yaml:"guest_pattern"` // interface/zone names (regexp) treated as guest networks
}

type fgTimeoutParams struct {
	MaxMinutes int `yaml:"max_minutes"`
}

// fgIntfClass classifies an interface as "wan" (role wan, or its own/zone name
// looks Internet-facing), "guest" (name looks like guest/visitor) or "".
func fgIntfClass(e vendors.FgEntry, zoneNames []string, wanRe, guestRe *regexp.Regexp) string {
	names := append([]string{e.Name}, zoneNames...)
	if strings.EqualFold(strings.Join(fgVals(e.Settings, "role"), ""), "wan") {
		return "wan"
	}
	for _, n := range names {
		if wanRe != nil && wanRe.MatchString(n) {
			return "wan"
		}
	}
	for _, n := range names {
		if guestRe != nil && guestRe.MatchString(n) {
			return "guest"
		}
	}
	return ""
}

// checkFgIntfMgmtExposed: HTTPS/SSH/SNMP/fgfm administration must not be open
// on Internet-facing (high) or guest (medium) interfaces. Plaintext protocols
// on any interface are the job of fg-intf-mgmt-access.
func checkFgIntfMgmtExposed(site *model.Site, ctx *fwanalysis.Ctx, p any) []model.Finding {
	params := p.(*fgExposedParams)
	wanRe, _ := regexp.Compile(params.WANPattern)
	guestRe, _ := regexp.Compile(params.GuestPattern)
	deny := lowerSet(params.Protocols)
	raw := ctxRaw(ctx)
	zonesOf := map[string][]string{} // member interface -> zone names
	for _, z := range vendors.FgLookup(raw, "system zone").Entries {
		for _, m := range fgVals(z.Settings, "interface") {
			zonesOf[m] = append(zonesOf[m], z.Name)
		}
	}
	var out []model.Finding
	for _, e := range vendors.FgLookup(raw, "system interface").Entries {
		class := fgIntfClass(e, zonesOf[e.Name], wanRe, guestRe)
		if class == "" {
			continue
		}
		var bad []string
		for _, a := range fgVals(e.Settings, "allowaccess") {
			if deny[strings.ToLower(a)] {
				bad = append(bad, a)
			}
		}
		if len(bad) == 0 {
			continue
		}
		f := fmtFinding("setting:system/interface/"+e.Name,
			"%s interface %q allows administrative access via %s", map[string]string{"wan": "Internet-facing", "guest": "guest"}[class], e.Name, strings.Join(bad, ", "))
		if class == "guest" {
			f.Severity = SevMedium
		}
		out = append(out, f)
	}
	return out
}

// checkFgSSLVPNSettings: factory certificate, TLS < 1.2, no source
// restriction, and the portal sharing the HTTPS admin port on an interface
// that allows HTTPS administration.
func checkFgSSLVPNSettings(site *model.Site, ctx *fwanalysis.Ctx, _ any) []model.Finding {
	raw := ctxRaw(ctx)
	s := vendors.FgLookup(raw, "vpn ssl settings").Settings
	srcIf := fgVals(s, "source-interface")
	if len(s) == 0 || len(srcIf) == 0 { // not configured / not listening
		return nil
	}
	const ref = "setting:vpn/ssl/settings"
	var out []model.Finding
	if cert := strings.ToLower(strings.Join(fgVals(s, "servercert"), "")); strings.Contains(cert, "fortinet_factory") {
		out = append(out, fmtFinding(ref, "SSL-VPN uses the factory certificate (%s)", strings.Join(fgVals(s, "servercert"), "")))
	}
	for _, key := range []string{"ssl-min-proto-ver", "ssl-min-proto-version"} {
		switch v := strings.ToLower(strings.Join(fgVals(s, key), "")); v {
		case "sslv3", "tls1-0", "tls1-1":
			out = append(out, fmtFinding(ref, "SSL-VPN accepts %s (minimum protocol below TLS 1.2)", v))
		}
	}
	for _, a := range fgVals(s, "source-address") {
		if strings.EqualFold(a, "all") {
			out = append(out, fmtFinding(ref, "SSL-VPN accepts logins from any source address (no geo/address restriction) on %s", strings.Join(srcIf, ", ")))
			break
		}
	}
	port := strings.Join(fgVals(s, "port"), "")
	adminPort := strings.Join(fgVals(vendors.FgLookup(raw, "system global").Settings, "admin-sport"), "")
	if adminPort == "" {
		adminPort = "443"
	}
	if port != "" && port == adminPort {
		allowed := map[string]bool{}
		for _, e := range vendors.FgLookup(raw, "system interface").Entries {
			for _, a := range fgVals(e.Settings, "allowaccess") {
				if strings.EqualFold(a, "https") {
					allowed[e.Name] = true
				}
			}
		}
		for _, i := range srcIf {
			if allowed[i] {
				out = append(out, fmtFinding(ref, "SSL-VPN shares port %s with HTTPS administration on %s", port, i))
			}
		}
	}
	return out
}

// checkFgAdminTimeout: system global admintimeout (minutes) above the limit.
func checkFgAdminTimeout(site *model.Site, ctx *fwanalysis.Ctx, p any) []model.Finding {
	params := p.(*fgTimeoutParams)
	v := strings.Join(fgVals(vendors.FgLookup(ctxRaw(ctx), "system global").Settings, "admintimeout"), "")
	n, err := strconv.Atoi(v)
	if err != nil || n <= params.MaxMinutes {
		return nil
	}
	return []model.Finding{fmtFinding("setting:system/global",
		"admin session timeout is %d minutes (limit %d)", n, params.MaxMinutes)}
}
