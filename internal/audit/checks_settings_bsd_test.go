package audit

import (
	"os"
	"strings"
	"testing"

	"fwreview/internal/fwanalysis"
	"fwreview/internal/vendors"
)

const bsSettingsSample = `<?xml version="1.0"?>
<opnsense version="24.7">
  <system>
    <hostname>fw1</hostname>
    <webconfigurator><protocol>http</protocol></webconfigurator>
    <ssh><enable/></ssh>
    <user><name>admin</name><scope>system</scope></user>
    <user><name>ops</name><scope>system</scope></user>
  </system>
  <snmpd><enable/><community>public</community></snmpd>
  <dnsmasq><enable/><interface>all</interface></dnsmasq>
</opnsense>`

func bsCtx(t *testing.T, xml string) *fwanalysis.Ctx {
	t.Helper()
	raw, err := vendors.ParseBsXML(xml)
	if err != nil {
		t.Fatal(err)
	}
	return &fwanalysis.Ctx{Obj: testCtx().Obj, Raw: raw}
}

func TestBsSettingsChecks(t *testing.T) {
	rs := defaultRules(t)
	site := testSite("opnsense", nil)
	ctx := bsCtx(t, bsSettingsSample)

	fs := runRuleCtx(t, rs, "bsd-webgui-http", site, ctx)
	if len(fs) != 1 {
		t.Errorf("bsd-webgui-http: expected 1 finding, got %v", keysOf(fs))
	}
	fs = runRuleCtx(t, rs, "bsd-ssh-enabled", site, ctx)
	if len(fs) != 1 {
		t.Errorf("bsd-ssh-enabled: expected 1 finding, got %v", keysOf(fs))
	}
	fs = runRuleCtx(t, rs, "bsd-admin-default", site, ctx)
	if len(fs) != 1 || !strings.Contains(fs[0].Ref, "admin") {
		t.Errorf("bsd-admin-default: expected admin finding, got %v", keysOf(fs))
	}
	fs = runRuleCtx(t, rs, "bsd-snmp-public", site, ctx)
	if len(fs) != 1 {
		t.Errorf("bsd-snmp-public: expected 1 finding, got %v", keysOf(fs))
	}
	fs = runRuleCtx(t, rs, "bsd-dns-open-resolver", site, ctx)
	if len(fs) != 1 {
		t.Errorf("bsd-dns-open-resolver: expected 1 finding, got %v", keysOf(fs))
	}

	// vendor filter: none of the bsd rules run for a mikrotik site (Run applies
	// the vendor filter; runRuleCtx deliberately calls the check directly)
	mtSite := testSite("mikrotik", nil)
	for _, f := range Run(mtSite, ctx, rs) {
		if strings.HasPrefix(f.Key, "bsd-") {
			t.Errorf("bsd rule %s ran for a mikrotik site: %+v", f.Key, f)
		}
	}
	// …and they DO run for pfsense and opnsense sites
	for _, vendor := range []string{"pfsense", "opnsense"} {
		n := 0
		for _, f := range Run(testSite(vendor, nil), ctx, rs) {
			if strings.HasPrefix(f.Key, "bsd-") {
				n++
			}
		}
		if n != 5 {
			t.Errorf("vendor %s: expected 5 bsd findings, got %d", vendor, n)
		}
	}
	// and they no-op on a non-BSD raw tree even for a pfsense site
	mtRaw := &fwanalysis.Ctx{Obj: testCtx().Obj, Raw: vendors.ParseMtExport("/ip service\nset enabled=yes\n")}
	pfSite := testSite("pfsense", nil)
	if fs := runRuleCtx(t, rs, "bsd-ssh-enabled", pfSite, mtRaw); len(fs) != 0 {
		t.Errorf("bsd-ssh-enabled ran on a mikrotik raw tree: %v", fs)
	}
}

func TestBsRuleVendorList(t *testing.T) {
	rs := defaultRules(t)
	for _, r := range rs.List {
		if r.Key == "bsd-webgui-http" && (r.Vendor != "pfsense,opnsense" || len(r.Vendors) != 2) {
			t.Errorf("bsd-webgui-http vendor = %q %v", r.Vendor, r.Vendors)
		}
	}
	// a bad vendor name in a user rules file is rejected
	dir := t.TempDir()
	p := dir + "/rules.yaml"
	if err := os.WriteFile(p, []byte("rules:\n  - key: bad\n    check: policy_unnamed\n    vendor: notavendor\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rs2, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	// compile errors are surfaced as warnings (the last good set is kept)
	joined := strings.Join(rs2.Warnings, "\n")
	if !strings.Contains(joined, "bad vendor") {
		t.Errorf("expected a bad vendor warning, got %v", rs2.Warnings)
	}
}
