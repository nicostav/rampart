package fwanalysis

import (
	"slices"
	"testing"

	"fwreview/internal/model"
)

func TestSubtractAtoms(t *testing.T) {
	tcp := func(lo, hi int) Atom { return Atom{"tcp", lo, hi} }
	for _, c := range []struct {
		a, b, want []Atom
	}{
		{[]Atom{tcp(443, 443), tcp(8443, 8443)}, []Atom{tcp(443, 443)}, []Atom{tcp(8443, 8443)}},
		{[]Atom{tcp(1, 100)}, []Atom{tcp(10, 20), tcp(50, 60)}, []Atom{tcp(1, 9), tcp(21, 49), tcp(61, 100)}},
		{[]Atom{tcp(443, 443)}, []Atom{{"udp", 443, 443}}, []Atom{tcp(443, 443)}}, // other protocol
		{[]Atom{tcp(443, 443)}, []Atom{tcp(1, 65535)}, nil},
		{[]Atom{tcp(443, 443)}, []Atom{{Proto: "any"}}, nil},
		{[]Atom{tcp(3389, 3389), tcp(5900, 5900)}, []Atom{tcp(3389, 3389)}, []Atom{tcp(5900, 5900)}},
	} {
		if got := SubtractAtoms(c.a, c.b); !slices.Equal(got, c.want) {
			t.Errorf("%v - %v = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}

// Two sites, one tunnel: HQ's rule allows tcp 443+8443 and RDP+VNC, the
// branch only accepts 443 and RDP. The rest of each rule can never be used.
func crossSites() []SiteCtx {
	hq := netCtx([]Tunnel{tun("ipsec:br", "10.10.0.0/16", "10.20.0.0/16")}, []model.Policy{
		{ID: "1", Name: "USERS_TO_ERP", Srcintf: []string{"LAN"}, Dstintf: []string{"ipsec:br"}, Srcaddr: []string{"10.10.0.0/24"},
			Dstaddr: []string{"10.20.0.0/16"}, Service: []string{"WEB_ERP"}, Action: "accept", Status: "enable"},
		{ID: "2", Name: "SUPPORT", Srcintf: []string{"LAN"}, Dstintf: []string{"ipsec:br"}, Srcaddr: []string{"10.10.0.0/24"},
			Dstaddr: []string{"10.20.0.0/16"}, Service: []string{"RDP_VNC"}, Action: "accept", Status: "enable"},
		{ID: "3", Name: "JUMP", Srcintf: []string{"LAN"}, Dstintf: []string{"ipsec:br"}, Srcaddr: []string{"10.10.0.0/24"},
			Dstaddr: []string{"10.20.0.0/16"}, Service: []string{"TELNET"}, Action: "accept", Status: "enable"},
		{ID: "5", Name: "WEB_OUT", Srcintf: []string{"LAN"}, Dstintf: []string{"ipsec:br"}, Srcaddr: []string{"10.10.50.0/24"},
			Dstaddr: []string{"10.20.0.0/16"}, Service: []string{"HTTPS"}, Action: "accept", Status: "enable"},
		{ID: "4", Name: "FULL", Srcintf: []string{"LAN"}, Dstintf: []string{"ipsec:br"}, Srcaddr: []string{"10.10.0.0/24"},
			Dstaddr: []string{"10.20.0.0/16"}, Service: []string{"ALL"}, Action: "accept", Status: "enable"},
	}, "10.10.0.0/16", "10.10.0.0/24", "10.10.50.0/24", "10.20.0.0/16")
	br := netCtx([]Tunnel{tun("ipsec:hq", "10.20.0.0/16", "10.10.0.0/16")}, []model.Policy{
		{ID: "11", Name: "ERP", Srcintf: []string{"ipsec:hq"}, Dstintf: []string{"LAN"}, Srcaddr: []string{"10.10.0.0/24"},
			Dstaddr: []string{"10.20.0.0/16"}, Service: []string{"HTTPS"}, Action: "accept", Status: "enable"},
		{ID: "12", Name: "RDP", Srcintf: []string{"ipsec:hq"}, Dstintf: []string{"LAN"}, Srcaddr: []string{"10.10.0.0/24"},
			Dstaddr: []string{"10.20.0.0/16"}, Service: []string{"RDP"}, Action: "accept", Status: "enable"},
		{ID: "13", Name: "ADMIN", Srcintf: []string{"ipsec:hq"}, Dstintf: []string{"LAN"}, Srcaddr: []string{"10.10.0.0/24"},
			Dstaddr: []string{"10.20.0.0/16"}, Service: []string{"TELNET"}, Action: "accept", Status: "enable"},
		// BR accepts 443+8443 from the tunnel, HQ only ever sends 443
		{ID: "15", Name: "WEB_IN", Srcintf: []string{"ipsec:hq"}, Dstintf: []string{"LAN"}, Srcaddr: []string{"10.10.50.0/24"},
			Dstaddr: []string{"10.20.0.0/16"}, Service: []string{"WEB_ERP"}, Action: "accept", Status: "enable"},
		// synthesized tunnel policy (selectors, ALL): must not hide partial rules
		{ID: "tunnel-9", Name: "IPsec tunnel hq", Srcintf: []string{"ipsec:hq"}, Dstintf: []string{"(any)"}, Srcaddr: []string{"10.10.0.0/16"},
			Dstaddr: []string{"10.20.0.0/16"}, Service: []string{"ALL"}, Action: "accept", Status: "enable", Tunnel: true},
	}, "10.10.0.0/16", "10.10.0.0/24", "10.10.50.0/24", "10.20.0.0/16")
	svc := map[string][]Atom{
		"HTTPS": {{"tcp", 443, 443}}, "WEB_ERP": {{"tcp", 443, 443}, {"tcp", 8443, 8443}},
		"RDP": {{"tcp", 3389, 3389}}, "RDP_VNC": {{"tcp", 3389, 3389}, {"tcp", 5900, 5900}},
		"TELNET": {{"tcp", 23, 23}},
	}
	for _, c := range []*Ctx{hq, br} {
		o := c.Obj.(*fakeObjects)
		for k, v := range svc {
			o.svcs[k] = v
		}
	}
	return []SiteCtx{{"HQ", hq}, {"BR", br}}
}

func TestLinkSitesCrossPartialRules(t *testing.T) {
	_, _, _, cross, err := LinkSitesCross(crossSites())
	if err != nil {
		t.Fatal(err)
	}
	left := map[string][]Atom{}
	for _, p := range cross.Partial {
		if p.Site == "HQ" {
			left[p.Policy.ID] = p.Left
		}
	}
	// ERP: 8443 unused; SUPPORT: VNC unused; TELNET/FULL: nothing left (ALL is skipped by design)
	if !slices.Equal(left["1"], []Atom{{"tcp", 8443, 8443}}) || !slices.Equal(left["2"], []Atom{{"tcp", 5900, 5900}}) {
		t.Errorf("partial rules = %v", left)
	}
	if _, ok := left["3"]; ok {
		t.Errorf("telnet is fully accepted on both ends, not partial: %v", left["3"])
	}
	if _, ok := left["4"]; ok {
		t.Errorf("ALL rules are not reported as partial: %v", left["4"])
	}
	// inbound direction: BR accepts 443+8443 from the tunnel, HQ only sends 443
	var inbound *PartialRule
	for i, p := range cross.Partial {
		if p.Site == "BR" && p.Policy.ID == "15" {
			inbound = &cross.Partial[i]
		}
		if p.Policy.ID == "tunnel-9" {
			t.Errorf("synthesized tunnel policies are never reported: %+v", p)
		}
	}
	if inbound == nil || !inbound.Inbound || !slices.Equal(inbound.Left, []Atom{{"tcp", 8443, 8443}}) {
		t.Errorf("inbound partial = %+v", inbound)
	}
}

func TestLinkSitesCrossPairs(t *testing.T) {
	_, _, _, cross, _ := LinkSitesCross(crossSites())
	var telnet *PairAtoms
	for i, p := range cross.Pairs {
		if p.FromSite == "HQ" && p.Out.ID == "3" && p.In.ID == "13" {
			telnet = &cross.Pairs[i]
		}
	}
	if telnet == nil || !slices.Equal(telnet.Atoms, []Atom{{"tcp", 23, 23}}) {
		t.Fatalf("telnet pair = %+v (all pairs: %d)", telnet, len(cross.Pairs))
	}
}

func TestLinkSitesCrossLinksAndVPN(t *testing.T) {
	sites := crossSites()
	sites[0].Ctx.Tunnels[0].Phase1 = "VPN_BR"
	sites[1].Ctx.Tunnels[0].Phase1 = "peer-hq"
	sites[0].Ctx.Data = &model.Site{VPN: model.VPN{IPsec: []model.IPsec{{Name: "VPN_BR"}}}}
	_, _, _, cross, err := LinkSitesCross(sites)
	if err != nil {
		t.Fatal(err)
	}
	if len(cross.Links) != 1 {
		t.Fatalf("links = %+v", cross.Links)
	}
	l := cross.Links[0]
	if l.SiteA != "HQ" || l.SiteB != "BR" || l.Phase1A != "VPN_BR" || l.Phase1B != "peer-hq" || !l.SelectorsMatchExact {
		t.Errorf("link = %+v", l)
	}
	if v := cross.VPN["HQ"]; v == nil || len(v.IPsec) != 1 {
		t.Errorf("vpn data of HQ = %+v", v)
	}
	if _, ok := cross.VPN["BR"]; ok {
		t.Error("a site without data must not appear in VPN")
	}
}
