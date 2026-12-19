package fwanalysis

import (
	"net/netip"
	"rampart/internal/model"
	"testing"
)

// An IPv6-only rule is not an IPv4 allow: it must not create a path.
func TestIPv6OnlyRuleCreatesNoPath(t *testing.T) {
	hq, br := twoSiteCtx()
	hq.Policies[0].Family = model.FamilyIPv6
	_, paths, _, err := LinkSites([]SiteCtx{{"HQ", hq}, {"BR", br}})
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) != 0 {
		t.Errorf("paths = %+v, want none", paths)
	}
}

// A rule with an inverted match is not a plain allow either.
func TestNegatedRuleCreatesNoPath(t *testing.T) {
	hq, br := twoSiteCtx()
	hq.Policies[0].Conditions = []string{"negated=source"}
	_, paths, _, err := LinkSites([]SiteCtx{{"HQ", hq}, {"BR", br}})
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) != 0 {
		t.Errorf("paths = %+v, want none", paths)
	}
}

func TestTraceNegatedRuleIsUndecidable(t *testing.T) {
	hq, _ := twoSiteCtx()
	p := hq.Policies[0]
	p.Conditions = []string{"negated=source"}
	// the listed source does not contain this address, yet an inverted rule would match it
	st, why := matchPolicy(hq, hq.Obj.Addr(), p, "LAN", "ipsec:branch", traceFlow{src: netip.MustParseAddr("10.99.0.5"), dst: netip.MustParseAddr("10.20.0.5"), proto: "tcp", port: 443})
	if st != mMaybe {
		t.Errorf("state = %v (%s), want maybe", st, why)
	}
}

func TestInternetServiceRuleCreatesNoPath(t *testing.T) {
	hq, br := twoSiteCtx()
	hq.Policies[0].Conditions = []string{"internet-service=destination"}
	_, paths, _, err := LinkSites([]SiteCtx{{"HQ", hq}, {"BR", br}})
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) != 0 {
		t.Errorf("paths = %+v, want none", paths)
	}
}
