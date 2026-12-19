package vendors

import (
	"strings"
	"testing"

	"rampart/internal/fwanalysis"
)

const (
	pfHQV6 = "../../testdata/samples/pf_hq_v6.xml"
	osBRV6 = "../../testdata/samples/opnsense_branch_v6.xml"
)

// The dual-stack samples are hand-written (not device exports). Their IPv4
// half equals pf_hq.xml, so the IPv4 analysis must not change when IPv6 data is present.
func TestPfSenseDualStackKeepsIPv4Analysis(t *testing.T) {
	v := mustVendor(t, "pfsense")
	v4, _, err := v.Build([]string{"../../testdata/samples/pf_hq.xml"}, "")
	if err != nil {
		t.Fatal(err)
	}
	dual, _, err := v.Build([]string{pfHQV6}, "")
	if err != nil {
		t.Fatal(err)
	}
	var v6, dualFam int
	var got []string
	for _, p := range dual.Policies {
		if p.Tunnel {
			continue
		}
		switch p.Family {
		case "ipv6":
			v6++
		case "dual":
			dualFam++
		default:
			got = append(got, p.ID+"/"+p.Action+"/"+p.Nat)
		}
		for _, f := range p.Flags {
			if f.Key == "zone-mismatch" {
				t.Errorf("policy %s: %s", p.ID, f.Text)
			}
		}
	}
	var want []string
	for _, p := range v4.Policies {
		if !p.Tunnel {
			want = append(want, p.ID+"/"+p.Action+"/"+p.Nat)
		}
	}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("IPv4 rules changed:\n got %v\nwant %v", got, want)
	}
	if v6 != 4 || dualFam != 1 {
		t.Errorf("IPv6 rules = %d, dual = %d; want 4 and 1", v6, dualFam)
	}
	// the interface keeps its IPv4 and its IPv6 prefix in one subnet object
	for _, z := range dual.Zones {
		if z.Name != "LAN" {
			continue
		}
		var all []string
		for _, s := range z.Subnets {
			all = append(all, s.Values...)
		}
		if len(all) != 2 || !strings.Contains(strings.Join(all, " "), "2001:db8:10::/64") || !strings.Contains(strings.Join(all, " "), "10.10.0.0/24") {
			t.Errorf("LAN subnets = %v, want the IPv4 and the IPv6 prefix", z.Subnets)
		}
	}
	// outbound NAT is an IPv4 matter: IPv6-only rules never get it
	for _, p := range dual.Policies {
		if p.Family == "ipv6" && p.Nat != "disable" {
			t.Errorf("IPv6 rule %s has NAT %q", p.ID, p.Nat)
		}
	}
}

func TestPfSenseIPv6Trace(t *testing.T) {
	v := mustVendor(t, "pfsense")
	_, hq, err := v.Build([]string{pfHQV6}, "")
	if err != nil {
		t.Fatal(err)
	}
	sites := []fwanalysis.SiteCtx{{ID: "A", Ctx: hq}}
	for _, c := range []struct {
		name, src, dst, proto string
		port                  int
		verdict, decisive     string
	}{
		{"lan to internet", "2001:db8:10::5", "2001:db8:abcd::1", "tcp", 443, "reachable", "1700000011"},
		{"unsolicited from wan", "2001:db8:9999::1", "2001:db8:10::5", "tcp", 23, "denied", "1700000015"},
		{"ipv4 stays on the ipv4 rules", "10.10.0.5", "8.8.8.8", "tcp", 443, "reachable", "1700000001"},
	} {
		res, err := fwanalysis.Trace(sites, fwanalysis.TraceQuery{FromSite: "A", Src: c.src, Dst: c.dst, Proto: c.proto, Port: c.port})
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		var got string
		if len(res.Hops) > 0 && res.Hops[0].Decisive != nil {
			got = res.Hops[0].Decisive.ID
		}
		if res.Verdict != c.verdict || got != c.decisive {
			t.Errorf("%s: verdict %s decisive %q, want %s %q (%s)", c.name, res.Verdict, got, c.verdict, c.decisive, res.Summary)
		}
	}
}

// One phase 1 carries both families; the paths are computed per family.
func TestBSDDualStackPaths(t *testing.T) {
	_, hq, err := mustVendor(t, "pfsense").Build([]string{pfHQV6}, "")
	if err != nil {
		t.Fatal(err)
	}
	_, br, err := mustVendor(t, "opnsense").Build([]string{osBRV6}, "")
	if err != nil {
		t.Fatal(err)
	}
	links, paths, _, err := fwanalysis.LinkSites([]fwanalysis.SiteCtx{{ID: "HQ", Ctx: hq}, {ID: "BR", Ctx: br}})
	if err != nil {
		t.Fatal(err)
	}
	if len(links) != 1 {
		t.Fatalf("links = %d, want 1", len(links))
	}
	var v4, v6 int
	for _, p := range paths {
		for _, s := range append(p.Src, p.Dst...) {
			if strings.Contains(s.CIDR, ":") != (p.Family == "ipv6") {
				t.Errorf("network %s in a path of family %q", s.CIDR, p.Family)
			}
		}
		if p.Family == "ipv6" {
			v6++
		} else {
			v4++
		}
	}
	if v4 == 0 || v6 == 0 {
		t.Errorf("paths: IPv4 %d, IPv6 %d; want both", v4, v6)
	}
}
