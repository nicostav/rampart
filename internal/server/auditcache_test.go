package server

import (
	"os"
	"path/filepath"
	"testing"

	"fwreview/internal/audit"
)

func TestAuditFindingsMemoizedPerRulesVersion(t *testing.T) {
	st, fw := cacheFixture(t, "mt_hq.rsc")
	c := newParseCache()
	pr := c.parseFirewall(st, fw)
	if pr.err != nil {
		t.Fatal(pr.err)
	}
	rulesPath := filepath.Join(t.TempDir(), "rules.yaml")
	store := audit.NewStore(rulesPath)

	f1, rs1 := pr.findings(store)
	if len(f1) == 0 {
		t.Fatal("expected findings for the sample")
	}
	f2, _ := pr.findings(store)
	if &f1[0] != &f2[0] {
		t.Error("second call recomputed instead of reusing the memoized findings")
	}

	// a rule-set change must invalidate the memo
	if err := os.WriteFile(rulesPath, []byte("rules:\n  - key: policy-disabled\n    enabled: false\n  - key: policy-unnamed\n    enabled: false\n  - key: policy-all-service\n    enabled: false\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f3, rs3 := pr.findings(store)
	if rs3.Version == rs1.Version {
		t.Fatal("rules version did not change")
	}
	if len(f3) >= len(f1) {
		t.Errorf("findings not recomputed after rules change: %d -> %d", len(f1), len(f3))
	}

	// a fresh parse (after upload/delete) starts with an empty memo
	c.invalidate(fw.ID)
	if pr2 := c.parseFirewall(st, fw); pr2 == pr || pr2.auditRes != nil {
		t.Error("memo survived invalidation")
	}
}
