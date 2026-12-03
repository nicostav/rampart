package fwanalysis

import "testing"

// An IPv6-only rule is not an IPv4 allow: it must not create a path.
func TestIPv6OnlyRuleCreatesNoPath(t *testing.T) {
	hq, br := twoSiteCtx()
	hq.Policies[0].Conditions = []string{"ipprotocol=inet6"}
	_, paths, _, err := LinkSites([]SiteCtx{{"HQ", hq}, {"BR", br}})
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) != 0 {
		t.Errorf("paths = %+v, want none", paths)
	}
}
