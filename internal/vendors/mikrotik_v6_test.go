package vendors

import (
	"strings"
	"testing"

	"rampart/internal/fwanalysis"
)

const (
	mtHQV6 = "../../testdata/samples/mt_hq_v6.rsc"
	mtBRV6 = "../../testdata/samples/mt_branch_v6.rsc"
)

// The dual-stack samples are hand-written (RouterOS syntax from the CLI
// reference, not a device export). Their IPv4 half equals mt_hq.rsc, so the IPv4
// analysis must not change when the /ipv6 sections are present.
func TestMikroTikDualStackKeepsIPv4Analysis(t *testing.T) {
	v := mustVendor(t, "mikrotik")
	v4, _, err := v.Build([]string{"../../testdata/samples/mt_hq.rsc"}, "")
	if err != nil {
		t.Fatal(err)
	}
	dual, _, err := v.Build([]string{mtHQV6}, "")
	if err != nil {
		t.Fatal(err)
	}
	// IPv4 filter rules come first and stay as they are; the IPv6 ones follow
	var v6 int
	for i, p := range dual.Policies {
		if p.Tunnel {
			continue
		}
		if p.Family == "ipv6" {
			v6++
			if !strings.HasPrefix(p.ID, "v6-") {
				t.Errorf("IPv6 rule id = %q, want a v6- prefix", p.ID)
			}
			if p.Nat != "disable" {
				t.Errorf("IPv6 rule %s picked up the IPv4 masquerade", p.ID)
			}
			continue
		}
		if i < len(v4.Policies) && (p.Name != v4.Policies[i].Name || p.Action != v4.Policies[i].Action) {
			t.Errorf("IPv4 policy %d = %q/%s, want %q/%s", i, p.Name, p.Action, v4.Policies[i].Name, v4.Policies[i].Action)
		}
		for _, f := range p.Flags {
			if f.Key == "zone-mismatch" {
				t.Errorf("policy %s: %s", p.ID, f.Text)
			}
		}
	}
	if v6 != 7 {
		t.Errorf("IPv6 rules = %d, want 7", v6)
	}
	for _, w := range dual.Meta.Warnings {
		if strings.Contains(w, "IPv6 firewall filter") {
			t.Errorf("the IPv6 filter table is analysed now, warning = %q", w)
		}
	}
	// the IPv6 interface address is a zone subnet next to the IPv4 one
	for _, z := range dual.Zones {
		if z.Name == "LAN" && len(z.Subnets) != 2 {
			t.Errorf("LAN subnets = %v, want the IPv4 and the IPv6 prefix", z.Subnets)
		}
	}
	// ICMPv6 is a known service, not an unknown one
	if s := dual.Services["ICMPV6"]; s.Kind != "service" {
		t.Errorf("ICMPV6 = %+v", s)
	}
}

func TestMikroTikIPv6Trace(t *testing.T) {
	v := mustVendor(t, "mikrotik")
	_, hq, err := v.Build([]string{mtHQV6}, "")
	if err != nil {
		t.Fatal(err)
	}
	sites := []fwanalysis.SiteCtx{{ID: "A", Ctx: hq}}
	for _, c := range []struct {
		name, src, dst, proto string
		port                  int
		verdict, decisive     string
	}{
		{"lan to internet", "2001:db8:10::5", "2001:db8:abcd::1", "tcp", 443, "reachable", "v6-2"},
		{"unsolicited from wan", "2001:db8:9999::1", "2001:db8:10::5", "tcp", 23, "denied", "v6-4"},
		{"ipv4 stays on the ipv4 rules", "10.10.0.5", "8.8.8.8", "tcp", 443, "reachable", "1"},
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

// The tunnel links once and the paths are computed per family.
func TestMikroTikDualStackPaths(t *testing.T) {
	v := mustVendor(t, "mikrotik")
	_, hq, err := v.Build([]string{mtHQV6}, "")
	if err != nil {
		t.Fatal(err)
	}
	_, br, err := v.Build([]string{mtBRV6}, "")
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
