package fwanalysis

import (
	"net/netip"
	"strings"
	"testing"
)

func TestLinkMismatchReason(t *testing.T) {
	// mirrored selectors: no reason
	hq, br := twoSiteCtx()
	links, _, _, err := LinkSites([]SiteCtx{{"HQ", hq}, {"BR", br}})
	if err != nil || len(links) != 1 {
		t.Fatalf("links %v err %v", links, err)
	}
	if links[0].Mismatch != "" {
		t.Errorf("mirrored link has a mismatch reason: %q", links[0].Mismatch)
	}

	// HQ protects a /15 towards the branch, the branch expects only the /16
	hq, br = twoSiteCtx()
	hq.Tunnels[0].Remote = []netip.Prefix{pfx("10.20.0.0/15")}
	links, _, _, err = LinkSites([]SiteCtx{{"HQ", hq}, {"BR", br}})
	if err != nil || len(links) != 1 {
		t.Fatalf("links %v err %v", links, err)
	}
	l := links[0]
	if l.SelectorsMatch {
		t.Fatal("selectors differ but selectors_match is true")
	}
	for _, want := range []string{"HQ remote", "10.21.0.0/16", "BR local"} {
		if !strings.Contains(l.Mismatch, want) {
			t.Errorf("mismatch %q lacks %q", l.Mismatch, want)
		}
	}
}
