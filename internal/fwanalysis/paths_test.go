package fwanalysis

import (
	"net/netip"
	"testing"

	"fwreview/internal/model"
)

// hand-built two-site ctx mirroring samples/mt_hq.rsc + samples/mt_branch.rsc
func twoSiteCtx() (hq, br *Ctx) {
	obj := func(addrs map[string][]netip.Prefix, order []string, svcs map[string][]Atom) *fakeObjects {
		return &fakeObjects{addrs: addrs, order: order, svcs: svcs}
	}
	all := []netip.Prefix{pfx("0.0.0.0/0")}
	hqObj := obj(
		map[string][]netip.Prefix{"all": all, "10.10.0.0/24": {pfx("10.10.0.0/24")}, "10.20.0.0/16": {pfx("10.20.0.0/16")}},
		[]string{"10.10.0.0/24", "10.20.0.0/16", "all"},
		map[string][]Atom{"ALL": {{"any", 0, 0}}},
	)
	brObj := obj(
		map[string][]netip.Prefix{"all": all, "10.10.0.0/24": {pfx("10.10.0.0/24")}, "10.20.0.0/16": {pfx("10.20.0.0/16")}},
		[]string{"10.10.0.0/24", "10.20.0.0/16", "all"},
		map[string][]Atom{"ALL": {{"any", 0, 0}}},
	)
	hqZone := &model.Zone{Name: "ipsec:branch", Kind: "ipsec", Info: []string{}}
	brZone := &model.Zone{Name: "ipsec:hq", Kind: "ipsec", Info: []string{}}
	hq = &Ctx{
		Obj: hqObj,
		Zones: map[string]*ZoneCtx{
			"LAN":          {Zone: &model.Zone{Name: "LAN"}, Subnets: []SubnetNets{{Name: "s", Values: []string{"10.10.0.0/24"}, Nets: []netip.Prefix{pfx("10.10.0.0/24")}}}},
			"ipsec:branch": {Zone: hqZone},
		},
		Tunnels: []Tunnel{{
			Name:        "ipsec:branch",
			Local:       []netip.Prefix{pfx("10.10.0.0/24")},
			Remote:      []netip.Prefix{pfx("10.20.0.0/16")},
			LocalNames:  []model.Selector{{Name: "10.10.0.0/24", Values: []string{"10.10.0.0/24"}}},
			RemoteNames: []model.Selector{{Name: "10.20.0.0/16", Values: []string{"10.20.0.0/16"}}},
		}},
		Policies: []model.Policy{{
			Seq: 2, ID: "2", Name: "LAN to Branch", Srcintf: []string{"LAN"}, Dstintf: []string{"ipsec:branch"},
			Srcaddr: []string{"all"}, Dstaddr: []string{"10.20.0.0/16"}, Service: []string{"ALL"},
			Action: "accept", Status: "enable", Logtraffic: "all",
		}},
	}
	br = &Ctx{
		Obj: brObj,
		Zones: map[string]*ZoneCtx{
			"(any)":    {Zone: &model.Zone{Name: "(any)"}},
			"ipsec:hq": {Zone: brZone},
		},
		Tunnels: []Tunnel{{
			Name:        "ipsec:hq",
			Local:       []netip.Prefix{pfx("10.20.0.0/16")},
			Remote:      []netip.Prefix{pfx("10.10.0.0/24")},
			LocalNames:  []model.Selector{{Name: "10.20.0.0/16", Values: []string{"10.20.0.0/16"}}},
			RemoteNames: []model.Selector{{Name: "10.10.0.0/24", Values: []string{"10.10.0.0/24"}}},
		}},
		Policies: []model.Policy{{
			Seq: 5, ID: "tunnel-5", Name: "to HQ", Srcintf: []string{"ipsec:hq"}, Dstintf: []string{"(any)"},
			Srcaddr: []string{"10.10.0.0/24"}, Dstaddr: []string{"all"}, Service: []string{"ALL"},
			Action: "accept", Status: "enable", Logtraffic: "all",
		}},
	}
	return hq, br
}

func TestLinkSites(t *testing.T) {
	hq, br := twoSiteCtx()
	links, paths, oneSided, err := LinkSites([]SiteCtx{{"HQ", hq}, {"BR", br}})
	if err != nil {
		t.Fatal(err)
	}
	if len(links) != 1 || !links[0].SelectorsMatch {
		t.Fatalf("links = %+v", links)
	}
	if len(paths) != 1 {
		t.Fatalf("paths = %+v", paths)
	}
	pt := paths[0]
	if pt.FromSite != "HQ" || pt.FromZone != "LAN" || pt.ToSite != "BR" || pt.ToZone != "(any)" {
		t.Errorf("path endpoints = %+v", pt)
	}
	if pt.Tunnel != "ipsec:branch ⇄ ipsec:hq" {
		t.Errorf("tunnel = %q", pt.Tunnel)
	}
	if !pt.Any || pt.Unknown || !pt.Logged || pt.Ports != "any service" {
		t.Errorf("path flags = %+v", pt)
	}
	if len(pt.Src) != 1 || pt.Src[0].CIDR != "10.10.0.0/24" {
		t.Errorf("src = %+v", pt.Src)
	}
	if len(oneSided) != 0 {
		t.Errorf("oneSided = %+v", oneSided)
	}
	// link_sites must append the Peer info to the shared zone (serialized JSON)
	found := false
	for _, s := range hq.Zones["ipsec:branch"].Zone.Info {
		if s == "Peer: BR, tunnel ipsec:hq (phase 2 selectors mirror each other)" {
			found = true
		}
	}
	if !found {
		t.Errorf("zone info = %v", hq.Zones["ipsec:branch"].Zone.Info)
	}
}
