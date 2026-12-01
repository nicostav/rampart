package audit

import (
	"strings"
	"testing"

	"fwreview/internal/fwanalysis"
	"fwreview/internal/vendors"
)

const fgAdminAccessSample = `
config system global
    set admintimeout 480
end
config system interface
    edit "wan1"
        set role wan
        set allowaccess https ssh ping
    next
    edit "wan2"
        set role wan
        set allowaccess ping
    next
    edit "vl900_wguest"
        set allowaccess https ping
    next
    edit "vl10_users"
        set allowaccess https ssh ping
    next
    edit "mgmt"
        set allowaccess https ssh
    next
    edit "guestport"
        set allowaccess snmp
    next
end
config system zone
    edit "Z_WIFI_GUEST"
        set interface "guestport"
    next
end
config vpn ssl settings
    set servercert "Fortinet_Factory"
    set ssl-min-proto-ver tls1-1
    set port 443
    set source-interface "wan1"
    set source-address "all"
end
`

func TestFgAdminAccessChecks(t *testing.T) {
	rs := defaultRules(t)
	site := testSite("fortigate", nil)
	ctx := &fwanalysis.Ctx{Obj: testCtx().Obj, Raw: vendors.ParseFgConfig(fgAdminAccessSample)}

	fs := runRuleCtx(t, rs, "fg-intf-mgmt-exposed", site, ctx)
	byRef := map[string]string{}
	for _, f := range fs {
		byRef[f.Ref] = f.Severity + "|" + f.Text
	}
	if len(fs) != 3 {
		t.Fatalf("want wan1, vl900_wguest and guestport only, got %v", keysOf(fs))
	}
	if s := byRef["setting:system/interface/wan1"]; !strings.HasPrefix(s, "high|") || !strings.Contains(s, "https, ssh") || strings.Contains(s, "ping") {
		t.Errorf("wan1: %q", s)
	}
	if s := byRef["setting:system/interface/vl900_wguest"]; !strings.HasPrefix(s, "medium|") || !strings.Contains(s, "https") {
		t.Errorf("guest interface by name: %q", s)
	}
	if s := byRef["setting:system/interface/guestport"]; !strings.HasPrefix(s, "medium|") || !strings.Contains(s, "snmp") {
		t.Errorf("guest interface by zone name: %q", s)
	}

	texts := strings.Join(keysOf(runRuleCtx(t, rs, "fg-sslvpn-settings", site, ctx)), "\n")
	for _, want := range []string{"factory certificate", "accepts tls1-1", "any source address", "shares port 443 with HTTPS administration on wan1"} {
		if !strings.Contains(texts, want) {
			t.Errorf("sslvpn: missing %q in\n%s", want, texts)
		}
	}

	fs = runRuleCtx(t, rs, "fg-admin-timeout", site, ctx)
	if len(fs) != 1 || !strings.Contains(fs[0].Text, "480") {
		t.Errorf("timeout: %v", keysOf(fs))
	}
}

func TestFgAdminAccessCleanConfig(t *testing.T) {
	rs := defaultRules(t)
	site := testSite("fortigate", nil)
	ctx := &fwanalysis.Ctx{Obj: testCtx().Obj, Raw: vendors.ParseFgConfig(`
config system global
    set admintimeout 10
    set admin-sport 8443
end
config system interface
    edit "wan1"
        set role wan
        set allowaccess ping
    next
end
config vpn ssl settings
    set servercert "corp-cert"
    set ssl-min-proto-ver tls1-2
    set port 443
    set source-interface "wan1"
    set source-address "G_GEO_ALLOWED"
end
`)}
	for _, k := range []string{"fg-intf-mgmt-exposed", "fg-sslvpn-settings", "fg-admin-timeout"} {
		if fs := runRuleCtx(t, rs, k, site, ctx); len(fs) != 0 {
			t.Errorf("%s flagged a clean config: %v", k, keysOf(fs))
		}
	}
	// SSL-VPN not configured (no source-interface): nothing to say
	ctx.Raw = vendors.ParseFgConfig("config vpn ssl settings\n    set servercert \"Fortinet_Factory\"\nend\n")
	if fs := runRuleCtx(t, rs, "fg-sslvpn-settings", site, ctx); len(fs) != 0 {
		t.Errorf("unconfigured SSL-VPN flagged: %v", keysOf(fs))
	}
}
