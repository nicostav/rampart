package audit

import (
	"strings"
	"testing"

	"rampart/internal/vendors"
)

// IPv6 rules are audited like IPv4 ones: the allow checks fire, and the
// shadow check compares IPv6 prefixes (a rule covered by an earlier IPv6 rule).
func TestIPv6RulesAreAudited(t *testing.T) {
	v, ok := vendors.Get("fortigate")
	if !ok {
		t.Fatal("fortigate vendor not registered")
	}
	site, ctx, err := v.Build([]string{"../../testdata/samples/fgt_hq_v6.txt"}, "")
	if err != nil {
		t.Fatal(err)
	}
	rs := defaultRules(t)
	has := func(key, ref string) *string {
		for _, f := range runRuleCtx(t, rs, key, site, ctx) {
			if f.Ref == ref {
				return &f.Related
			}
		}
		return nil
	}
	for _, c := range [][2]string{
		{"policy-all-service", "policy:v6-1"},
		{"policy-any-source-wan", "policy:v6-4"},
		{"policy-shadowed", "policy:v6-6"},
	} {
		if has(c[0], c[1]) == nil {
			t.Errorf("%s: no finding for %s", c[0], c[1])
		}
	}
	if rel := has("policy-shadowed", "policy:v6-6"); rel != nil && *rel != "policy:v6-5" {
		t.Errorf("v6-6 shadowed by %s, want policy:v6-5", *rel)
	}
	// texts shown to people use the config's number, not the internal v6- id
	for _, f := range runRuleCtx(t, rs, "policy-shadowed", site, ctx) {
		if strings.Contains(f.Text, "v6-") {
			t.Errorf("finding text shows the internal id: %q", f.Text)
		}
	}
	// the IPv4 rules next to them are not shadowed by IPv6 ones
	for _, f := range runRuleCtx(t, rs, "policy-shadowed", site, ctx) {
		if f.Ref != "policy:v6-6" {
			t.Errorf("unexpected shadow finding %s (by %s)", f.Ref, f.Related)
		}
	}
}
