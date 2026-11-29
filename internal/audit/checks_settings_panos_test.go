package audit

import (
	"slices"
	"strings"
	"testing"

	"fwreview/internal/fwanalysis"
	"fwreview/internal/project"
	"fwreview/internal/vendors"
)

// panosRun builds a PAN-OS sample end-to-end and returns findings by rule key.
func panosRun(t *testing.T, file string) map[string][]string {
	t.Helper()
	rs := defaultRules(t)
	top, sites, err := project.BuildProject([]project.Spec{{Name: "S", Files: []string{file}}}, "auto")
	if err != nil {
		t.Fatal(err)
	}
	if top.Sites[0].Meta.Vendor != "panos" {
		t.Fatalf("vendor = %s", top.Sites[0].Meta.Vendor)
	}
	out := map[string][]string{}
	for _, f := range Run(&top.Sites[0], sites[0].Ctx, rs) {
		if f.Severity == "" || f.Category == "" || f.Title == "" {
			t.Errorf("incomplete finding %+v", f)
		}
		out[f.Key] = append(out[f.Key], f.Ref+" | "+f.Text)
	}
	return out
}

func refsOf(fs []string) []string {
	var out []string
	for _, f := range fs {
		out = append(out, strings.SplitN(f, " | ", 2)[0])
	}
	return out
}

func TestPanosAuditHQ(t *testing.T) {
	got := panosRun(t, "../../testdata/samples/panos_hq.xml")

	// generic policy rules fire on the normalized PAN-OS model
	if r := refsOf(got["policy-any-source-wan"]); !slices.Contains(r, "policy:temp-vendor-access") || !slices.Contains(r, "policy:allow-web-inbound") {
		t.Errorf("policy-any-source-wan = %v", r)
	}
	if r := refsOf(got["policy-all-service"]); !slices.Contains(r, "policy:temp-vendor-access") || !slices.Contains(r, "policy:allow-bern-to-lan") {
		t.Errorf("policy-all-service = %v", r)
	}
	// application-based rules are NOT "all services"
	if r := refsOf(got["policy-all-service"]); slices.Contains(r, "policy:allow-lan-to-dc") || slices.Contains(r, "policy:allow-gp-users") {
		t.Errorf("application-default rules flagged as ALL services: %v", r)
	}
	if r := refsOf(got["policy-not-logged"]); !slices.Equal(r, []string{"policy:temp-vendor-access"}) {
		t.Errorf("policy-not-logged = %v", r)
	}
	// security profiles feed the existing no-inspection check
	noInsp := refsOf(got["policy-no-inspection"])
	if !slices.Contains(noInsp, "policy:allow-lan-dns") || slices.Contains(noInsp, "policy:allow-lan-web") {
		t.Errorf("policy-no-inspection = %v", noInsp)
	}
	if r := refsOf(got["policy-disabled"]); !slices.Equal(r, []string{"policy:old-guest-open"}) {
		t.Errorf("policy-disabled = %v", r)
	}
	// destination-NAT object is used by the rule matching its pre-NAT address
	for _, r := range refsOf(got["object-unused"]) {
		if r == "object:nat:dmz-web-dnat" || r == "object:ip-pub-web" {
			t.Errorf("%s reported unused", r)
		}
	}

	// weak crypto only on the legacy route-based tunnel
	var weak []string
	for _, f := range got["vpn-weak-crypto"] {
		weak = append(weak, f)
		if strings.Contains(f, "tun-br") {
			t.Errorf("strong tunnel flagged: %s", f)
		}
	}
	joined := strings.Join(weak, "\n")
	for _, want := range []string{"3des", "sha1", "weak DH group 2", "PFS disabled"} {
		if !strings.Contains(joined, want) {
			t.Errorf("vpn-weak-crypto missing %q in:\n%s", want, joined)
		}
	}

	// PAN-OS settings checks
	if len(got["panos-admin-default"]) != 1 {
		t.Errorf("panos-admin-default = %v", got["panos-admin-default"])
	}
	prof := strings.Join(got["panos-mgmt-profile-cleartext"], "\n")
	if !strings.Contains(prof, "mgmt-admin") || !strings.Contains(prof, "http") || !strings.Contains(prof, "telnet") || strings.Contains(prof, "mgmt-ping-only") {
		t.Errorf("panos-mgmt-profile-cleartext = %v", got["panos-mgmt-profile-cleartext"])
	}
	svc := got["panos-mgmt-service-cleartext"]
	if len(svc) != 1 || !strings.Contains(svc[0], "disable-telnet") { // http is disabled in the sample
		t.Errorf("panos-mgmt-service-cleartext = %v", svc)
	}
	if len(got["panos-snmp-public"]) != 1 {
		t.Errorf("panos-snmp-public = %v", got["panos-snmp-public"])
	}
	if len(got["panos-wan-zone-no-protection"]) != 0 { // untrust has zpp-untrust
		t.Errorf("panos-wan-zone-no-protection = %v", got["panos-wan-zone-no-protection"])
	}
}

func TestPanosAuditBranch(t *testing.T) {
	got := panosRun(t, "../../testdata/samples/panos_branch.xml")
	// the branch has no zone protection profile on its internet-facing zone …
	if r := refsOf(got["panos-wan-zone-no-protection"]); !slices.Equal(r, []string{"zone:untrust"}) {
		t.Errorf("panos-wan-zone-no-protection = %v", r)
	}
	// … no management/SNMP/admin settings at all → those checks stay silent
	for _, k := range []string{"panos-admin-default", "panos-mgmt-profile-cleartext", "panos-mgmt-service-cleartext", "panos-snmp-public", "vpn-weak-crypto"} {
		if len(got[k]) != 0 {
			t.Errorf("%s fired on the branch: %v", k, got[k])
		}
	}
}

func TestPanosRulesVendorScoping(t *testing.T) {
	rs := defaultRules(t)
	_, sites, err := project.BuildProject([]project.Spec{{Name: "S", Files: []string{"../../testdata/samples/panos_hq.xml"}}}, "auto")
	if err != nil {
		t.Fatal(err)
	}
	ctx := sites[0].Ctx

	// panos rules do not run for other vendors, even over a PAN-OS raw tree
	for _, vendor := range []string{"pfsense", "opnsense", "fortigate", "mikrotik"} {
		for _, f := range Run(testSite(vendor, nil), ctx, rs) {
			if strings.HasPrefix(f.Key, "panos-") {
				t.Errorf("panos rule %s ran for a %s site", f.Key, vendor)
			}
		}
	}
	// and bsd rules do not run for panos although the raw tree type is shared
	n := 0
	for _, f := range Run(testSite("panos", nil), ctx, rs) {
		if strings.HasPrefix(f.Key, "bsd-") {
			t.Errorf("bsd rule %s ran for a panos site", f.Key)
		}
		if strings.HasPrefix(f.Key, "panos-") {
			n++
		}
	}
	if n == 0 {
		t.Error("no panos rules ran for a panos site")
	}
	// the settings checks no-op on foreign / missing raw trees
	mtRaw := &fwanalysis.Ctx{Obj: testCtx().Obj, Raw: vendors.ParseMtExport("/ip service\nset enabled=yes\n")}
	for _, k := range []string{"panos-admin-default", "panos-mgmt-profile-cleartext", "panos-mgmt-service-cleartext", "panos-snmp-public", "panos-wan-zone-no-protection"} {
		if fs := runRuleCtx(t, rs, k, testSite("panos", nil), mtRaw); len(fs) != 0 {
			t.Errorf("%s fired on a non-PAN-OS raw tree: %v", k, fs)
		}
		if fs := runRuleCtx(t, rs, k, testSite("panos", nil), nil); len(fs) != 0 {
			t.Errorf("%s fired without a ctx: %v", k, fs)
		}
	}
}
