package fwanalysis

import (
	"net/netip"
	"testing"

	"rampart/internal/model"
)

// An earlier deny on the same tunnel must remove the path.
func TestEarlierDenyBlocksPath(t *testing.T) {
	hq, br := twoSiteCtx()
	deny := model.Policy{
		Seq: 1, ID: "1", Name: "deny all to branch", Srcintf: []string{"LAN"}, Dstintf: []string{"ipsec:branch"},
		Srcaddr: []string{"all"}, Dstaddr: []string{"all"}, Service: []string{"ALL"},
		Action: "deny", Status: "enable",
	}
	hq.Policies = append([]model.Policy{deny}, hq.Policies...)
	_, paths, _, err := LinkSites([]SiteCtx{{"HQ", hq}, {"BR", br}})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range paths {
		if p.FromSite == "HQ" {
			t.Errorf("path reported despite earlier deny: %+v", p)
		}
	}
}

// A tunnel with 0.0.0.0/0 selectors must not link to unrelated tunnels.
func TestCatchAllSelectorDoesNotLink(t *testing.T) {
	hq, br := twoSiteCtx()
	any4 := []netip.Prefix{pfx("0.0.0.0/0")}
	third := &Ctx{
		Obj:   &fakeObjects{addrs: map[string][]netip.Prefix{"all": any4}, order: []string{"all"}},
		Zones: map[string]*ZoneCtx{"ipsec:x": {Zone: &model.Zone{Name: "ipsec:x", Kind: "ipsec"}}},
		Tunnels: []Tunnel{{Name: "ipsec:x", Local: any4, Remote: any4,
			LocalNames:  []model.Selector{{Name: "all", Values: []string{"0.0.0.0/0"}}},
			RemoteNames: []model.Selector{{Name: "all", Values: []string{"0.0.0.0/0"}}}}},
	}
	links, _, _, err := LinkSites([]SiteCtx{{"HQ", hq}, {"BR", br}, {"X", third}})
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range links {
		t.Logf("link: %+v", l)
	}
	if len(links) != 1 {
		t.Errorf("%d links, want 1", len(links))
	}
}

// An earlier IPv6-only deny says nothing about IPv4 traffic: the path stays.
func TestEarlierIPv6DenyDoesNotBlockIPv4Path(t *testing.T) {
	hq, br := twoSiteCtx()
	deny := model.Policy{
		Seq: 1, ID: "1", Name: "deny v6", Srcintf: []string{"LAN"}, Dstintf: []string{"ipsec:branch"},
		Srcaddr: []string{"all"}, Dstaddr: []string{"all"}, Service: []string{"ALL"},
		Action: "deny", Status: "enable", Family: model.FamilyIPv6,
	}
	hq.Policies = append([]model.Policy{deny}, hq.Policies...)
	_, paths, _, err := LinkSites([]SiteCtx{{"HQ", hq}, {"BR", br}})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, p := range paths {
		found = found || p.FromSite == "HQ"
	}
	if !found {
		t.Error("IPv4 path removed by an IPv6-only deny")
	}
}
