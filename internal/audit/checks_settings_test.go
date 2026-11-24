package audit

import (
	"strings"
	"testing"

	"fwreview/internal/fwanalysis"
	"fwreview/internal/model"
	"fwreview/internal/vendors"
)

const mtSettingsSample = `
/ip service
add name=telnet port=23 address=0.0.0.0/0 disabled=no
add name=ftp port=21 address=0.0.0.0/0 disabled=no
add name=ssh port=22 address=10.0.0.0/8 disabled=no
add name=winbox port=8291 address=0.0.0.0/0 disabled=yes
/snmp
set enabled=yes community=public
/ip dns
set allow-remote-requests=yes servers=8.8.8.8
/tool bandwidth-server
set enabled=yes
/user
add name=admin group=full disabled=no
add name=monitor group=read disabled=no
add name=old group=full disabled=yes
`

func TestMtSettingsChecks(t *testing.T) {
	rs := defaultRules(t)
	site := testSite("mikrotik", nil)
	ctx := &fwanalysis.Ctx{Obj: testCtx().Obj, Raw: vendors.ParseMtExport(mtSettingsSample)}

	fs := runRuleCtx(t, rs, "mt-service-enabled", site, ctx)
	texts := strings.Join(keysOf(fs), "\n")
	if !strings.Contains(texts, "telnet") || !strings.Contains(texts, "ftp") {
		t.Errorf("telnet/ftp should be flagged: %v", keysOf(fs))
	}
	if strings.Contains(texts, "ssh") || strings.Contains(texts, "winbox") {
		t.Errorf("allowed/disabled services must not be flagged: %v", keysOf(fs))
	}
	for _, f := range fs {
		if f.Severity != SevCritical {
			t.Errorf("telnet/ftp should be critical: %+v", f)
		}
	}

	fs = runRuleCtx(t, rs, "mt-service-open", site, ctx)
	texts = strings.Join(keysOf(fs), "\n")
	if !strings.Contains(texts, "telnet") || !strings.Contains(texts, "ftp") {
		t.Errorf("open telnet/ftp should be flagged: %v", keysOf(fs))
	}
	if strings.Contains(texts, "ssh") {
		t.Errorf("ssh restricted to 10.0.0.0/8 must not be 'open': %v", keysOf(fs))
	}

	fs = runRuleCtx(t, rs, "mt-default-admin", site, ctx)
	if len(fs) != 1 || !strings.Contains(fs[0].Ref, "admin") {
		t.Errorf("expected default admin finding, got %v", keysOf(fs))
	}

	fs = runRuleCtx(t, rs, "mt-user-group", site, ctx)
	if len(fs) != 1 || !strings.Contains(fs[0].Ref, "monitor") {
		t.Errorf("expected only 'monitor' group finding (old is disabled), got %v", keysOf(fs))
	}

	fs = runRuleCtx(t, rs, "mt-snmp", site, ctx)
	if len(fs) != 1 || fs[0].Severity != SevSerious {
		t.Errorf("public-community SNMP should be serious, got %v", keysOf(fs))
	}

	fs = runRuleCtx(t, rs, "mt-dns-open-resolver", site, ctx)
	if len(fs) != 1 {
		t.Errorf("expected open resolver finding, got %v", keysOf(fs))
	}
	fs = runRuleCtx(t, rs, "mt-bandwidth-server", site, ctx)
	if len(fs) != 1 {
		t.Errorf("expected bandwidth-server finding, got %v", keysOf(fs))
	}
	// mac-server not in sample -> no finding
	fs = runRuleCtx(t, rs, "mt-mac-server", site, ctx)
	if len(fs) != 0 {
		t.Errorf("expected no mac-server finding, got %v", keysOf(fs))
	}

	// vendor filter: none of these run for a fortigate site
	fgSite := testSite("fortigate", nil)
	for _, f := range Run(fgSite, ctx, rs) {
		if f.Category == CatSettings {
			t.Errorf("mikrotik settings rule ran for fortigate: %+v", f)
		}
	}
}

const fgSettingsSample = `
config system admin
    edit "admin"
        set trusthost 0.0.0.0 0.0.0.0
    next
    edit "ops"
        set trusthost 10.0.0.0 255.0.0.0
    next
end
config system interface
    edit "wan1"
        set allowaccess ping https ssh http telnet
    next
    edit "lan"
        set allowaccess ping https ssh
    next
end
`

func TestFgSettingsChecks(t *testing.T) {
	rs := defaultRules(t)
	site := testSite("fortigate", nil)
	ctx := &fwanalysis.Ctx{Obj: testCtx().Obj, Raw: vendors.ParseFgConfig(fgSettingsSample)}

	fs := runRuleCtx(t, rs, "fg-admin-default", site, ctx)
	if len(fs) != 1 || !strings.Contains(fs[0].Ref, "admin") {
		t.Errorf("expected default admin finding, got %v", keysOf(fs))
	}
	fs = runRuleCtx(t, rs, "fg-admin-trusthost", site, ctx)
	if len(fs) != 1 || !strings.Contains(fs[0].Ref, "admin") || strings.Contains(keysOf(fs)[0], "ops") {
		t.Errorf("expected only wildcard-trusthost admin flagged, got %v", keysOf(fs))
	}
	fs = runRuleCtx(t, rs, "fg-intf-mgmt-access", site, ctx)
	texts := strings.Join(keysOf(fs), "\n")
	if len(fs) != 1 || !strings.Contains(texts, "wan1") || !strings.Contains(texts, "http") {
		t.Errorf("expected wan1 http/telnet finding, got %v", keysOf(fs))
	}
}

// runRuleCtx is runRule with an explicit ctx (settings checks need Raw).
func runRuleCtx(t *testing.T, rs *Rules, key string, site *model.Site, ctx *fwanalysis.Ctx) []model.Finding {
	t.Helper()
	for i := range rs.List {
		if rs.List[i].Key == key {
			r := rs.List[i]
			out := r.def.Run(site, ctx, r.params)
			for j := range out {
				out[j].Key = r.Key
				if out[j].Severity == "" {
					out[j].Severity = r.Severity
				}
			}
			return out
		}
	}
	t.Fatalf("rule %s not found", key)
	return nil
}
