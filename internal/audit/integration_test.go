package audit

import (
	"strings"
	"testing"

	"fwreview/internal/project"
)

// TestAuditOnRealSamples runs the default rule set over the real sample
// exports end-to-end (parse → ctx with Raw tree → audit).
func TestAuditOnRealSamples(t *testing.T) {
	rs := defaultRules(t)
	specs := []project.Spec{
		{Name: "HQ", Files: []string{"../../testdata/samples/mt_hq.rsc"}},
		{Name: "BR", Files: []string{"../../testdata/samples/mt_branch.rsc"}},
		{Name: "FGT", Files: []string{"../../testdata/samples/fgt_hq.txt"}},
	}
	top, sites, err := project.BuildProject(specs, "auto")
	if err != nil {
		t.Fatal(err)
	}
	if len(sites) != 3 {
		t.Fatalf("sites = %d", len(sites))
	}
	for i, sc := range sites {
		fs := Run(&top.Sites[i], sc.Ctx, rs)
		if sc.Ctx.Raw == nil {
			t.Errorf("site %s: Ctx.Raw not set", sc.ID)
		}
		t.Logf("site %s (%s): %d findings", sc.ID, top.Sites[i].Meta.Vendor, len(fs))
		for _, f := range fs {
			t.Logf("  %-8s %-8s %s | %s | %s", f.Severity, f.Category, f.Key, f.Ref, f.Text)
			if f.Key == "" || f.Severity == "" || f.Category == "" || f.Title == "" {
				t.Errorf("site %s: incomplete finding %+v", sc.ID, f)
			}
		}
	}
	// mt_hq.rsc has `add chain=forward action=accept protocol=tcp dst-port=443`
	// with no in-interface-list and no src-address -> any-source-wan must fire
	hq := Run(&top.Sites[0], sites[0].Ctx, rs)
	found := false
	for _, f := range hq {
		if f.Key == "policy-any-source-wan" {
			found = true
		}
	}
	if !found {
		t.Errorf("expected policy-any-source-wan on HQ sample")
	}
	// fgt sample: phase1 proposal aes256-sha256 must NOT be weak
	fgt := Run(&top.Sites[2], sites[2].Ctx, rs)
	for _, f := range fgt {
		if f.Key == "vpn-weak-crypto" {
			t.Errorf("aes256-sha256 flagged as weak: %+v", f)
		}
	}
	// severity sort
	for i := 1; i < len(hq); i++ {
		if sevRank[hq[i-1].Severity] > sevRank[hq[i].Severity] {
			t.Errorf("HQ findings not sorted by severity")
			break
		}
	}
	if !strings.Contains(strings.Join(keysOf(hq), " "), "policy:") {
		t.Errorf("expected policy refs on HQ sample")
	}
}
