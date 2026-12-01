package audit

import (
	"strings"
	"testing"

	"fwreview/internal/fwanalysis"
	"fwreview/internal/vendors"
)

// A real RouterOS export prints `/ip service` as `set <name> …` lines and
// omits services that keep their factory state.
const mtRealServices = `
/ip service
set telnet address=10.0.0.0/8
set ftp disabled=yes
set www address=0.0.0.0/0
set ssh address=10.0.0.0/8
set api disabled=yes
set winbox address=10.0.0.0/8
/tool mac-server
set allowed-interface-list=none
/tool mac-server mac-winbox
set allowed-interface-list=all
`

func TestMtServicesFromSetLinesAndDefaults(t *testing.T) {
	rs := defaultRules(t)
	site := testSite("mikrotik", nil)
	ctx := &fwanalysis.Ctx{Obj: testCtx().Obj, Raw: vendors.ParseMtExport(mtRealServices)}

	fs := runRuleCtx(t, rs, "mt-service-enabled", site, ctx)
	got := map[string]string{}
	for _, f := range fs {
		got[f.Ref] = f.Severity
	}
	// telnet + www enabled (critical); ftp/api disabled; ssh/winbox/api-ssl allowed;
	// www-ssl is disabled by default
	if len(got) != 2 || got["setting:ip/service/telnet"] != SevCritical || got["setting:ip/service/www"] != SevCritical {
		t.Errorf("services enabled = %v", got)
	}

	open := runRuleCtx(t, rs, "mt-service-open", site, ctx)
	if len(open) != 1 || open[0].Ref != "setting:ip/service/www" {
		t.Errorf("only www is explicitly open to any address, got %v", keysOf(open))
	}

	mac := runRuleCtx(t, rs, "mt-mac-server", site, ctx)
	if len(mac) != 1 || mac[0].Ref != "setting:tool/mac-server/mac-winbox" || mac[0].Severity != SevMedium ||
		!strings.Contains(mac[0].Text, "all interfaces") {
		t.Errorf("mac-winbox on all interfaces expected, got %v", keysOf(mac))
	}
}

func TestMtServicesFactoryDefaultsWhenExportIsSilent(t *testing.T) {
	rs := defaultRules(t)
	site := testSite("mikrotik", nil)
	ctx := &fwanalysis.Ctx{Obj: testCtx().Obj, Raw: vendors.ParseMtExport("/ip service\n")}
	var refs []string
	for _, f := range runRuleCtx(t, rs, "mt-service-enabled", site, ctx) {
		refs = append(refs, f.Ref)
	}
	// factory: telnet, ftp, www, api enabled (ssh/winbox/api-ssl allowed, www-ssl off)
	if want := "setting:ip/service/api setting:ip/service/ftp setting:ip/service/telnet setting:ip/service/www"; !sameSet(refs, want) {
		t.Errorf("default-enabled services = %v", refs)
	}
	if fs := runRuleCtx(t, rs, "mt-service-open", site, ctx); len(fs) != 0 {
		t.Errorf("services without a line must not count as explicitly open: %v", keysOf(fs))
	}
}

func sameSet(got []string, want string) bool {
	w := strings.Fields(want)
	if len(got) != len(w) {
		return false
	}
	m := map[string]bool{}
	for _, g := range got {
		m[g] = true
	}
	for _, x := range w {
		if !m[x] {
			return false
		}
	}
	return true
}

func TestMtSNMPCommunities(t *testing.T) {
	rs := defaultRules(t)
	site := testSite("mikrotik", nil)
	ctx := &fwanalysis.Ctx{Obj: testCtx().Obj, Raw: vendors.ParseMtExport(`
/snmp
set enabled=yes
/snmp community
set [ find default=yes ] addresses=0.0.0.0/0 name=public
add addresses=10.0.0.0/8 name=monitoring
`)}
	fs := runRuleCtx(t, rs, "mt-snmp", site, ctx)
	texts := strings.Join(keysOf(fs), "\n")
	if len(fs) != 2 || !strings.Contains(texts, "well-known community 'public' and answers any source address") ||
		!strings.Contains(texts, `community "monitoring"`) {
		t.Errorf("snmp communities: %v", keysOf(fs))
	}
	for _, f := range fs {
		if strings.Contains(f.Text, "monitoring") && f.Severity == SevHigh {
			t.Errorf("restricted custom community must not be high: %v", f)
		}
	}
}
