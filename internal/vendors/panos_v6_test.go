package vendors

import (
	"strings"
	"testing"

	"rampart/internal/fwanalysis"
)

const (
	panHQV6 = "../../testdata/samples/panos_hq_v6.xml"
	panBRV6 = "../../testdata/samples/panos_branch_v6.xml"
)

// An export without IPv6 keeps its JSON: no rule gets a family.
func TestPanOSIPv4OnlyHasNoFamily(t *testing.T) {
	site, _, err := mustVendor(t, "panos").Build([]string{"../../testdata/samples/panos_hq.xml"}, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range site.Policies {
		if p.Family != "" {
			t.Errorf("policy %s has family %q in an IPv4-only export", p.ID, p.Family)
		}
	}
}

func TestPanOSDualStackFamilies(t *testing.T) {
	site, ctx, err := mustVendor(t, "panos").Build([]string{panHQV6}, "")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"allow-lan-web":        "dual", // group holding both families, destination any
		"allow-lan6-dns":       "ipv6",
		"allow-web6-inbound":   "ipv6",
		"allow-branch-to-lan":  "dual",
		"allow-lan6-to-branch": "ipv6",
		"allow-ping":           "dual", // any to any
		"intrazone-default":    "dual",
		"interzone-default":    "dual",
	}
	for _, p := range site.Policies {
		if w, ok := want[p.ID]; ok && p.Family != w {
			t.Errorf("%s family = %q, want %q", p.ID, p.Family, w)
		}
		if p.Family == "ipv6" && p.Nat != "disable" {
			t.Errorf("IPv6 rule %s picked up source NAT %q", p.ID, p.Nat)
		}
		for _, f := range p.Flags {
			if f.Key == "zone-mismatch" {
				t.Errorf("policy %s: %s", p.ID, f.Text)
			}
		}
	}
	// the interface keeps both prefixes, the link-local address is left out
	var sub string
	for _, z := range site.Zones {
		if z.Name == "trust" {
			for _, s := range z.Subnets {
				sub += strings.Join(s.Values, " ") + " "
			}
		}
	}
	if !strings.Contains(sub, "10.10.0.0/24") || !strings.Contains(sub, "2001:db8:10::/64") {
		t.Errorf("trust subnets = %q, want the IPv4 and the IPv6 interface prefix", sub)
	}
	if u := site.Addresses["ethernet1/1-subnet"]; strings.Contains(strings.Join(u.Values, " "), "fe80") {
		t.Errorf("link-local address listed: %v", u.Values)
	}
	// an IPv6 ip-range becomes prefixes
	var got []string
	for _, n := range ctx.Obj.Nets("rng-printers6") {
		got = append(got, n.String())
	}
	if strings.Join(got, ",") != "2001:db8:10::100/120" {
		t.Errorf("ip-range nets = %v", got)
	}
}

func TestPanOSIPv6Trace(t *testing.T) {
	_, hq, err := mustVendor(t, "panos").Build([]string{panHQV6}, "")
	if err != nil {
		t.Fatal(err)
	}
	sites := []fwanalysis.SiteCtx{{ID: "A", Ctx: hq}}
	for _, c := range []struct{ name, src, dst string }{
		{"lan6 to internet", "2001:db8:10::5", "2001:db8:abcd::1"},
		{"wan to web6", "2001:db8:9999::1", "2001:db8:10::80"},
		{"ipv4", "10.10.0.5", "8.8.8.8"},
	} {
		res, err := fwanalysis.Trace(sites, fwanalysis.TraceQuery{FromSite: "A", Src: c.src, Dst: c.dst, Proto: "tcp", Port: 443})
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		t.Logf("%s: %s / %s", c.name, res.Verdict, res.Summary)
		if c.name == "wan to web6" && res.Verdict != "reachable" {
			t.Errorf("wan to web6: %s / %s, want reachable via the published-server rule", res.Verdict, res.Summary)
		}
	}
}

// One tunnel carries an IPv4 and an IPv6 proxy-id; paths come out per family.
func TestPanOSDualStackPaths(t *testing.T) {
	_, hq, err := mustVendor(t, "panos").Build([]string{panHQV6}, "")
	if err != nil {
		t.Fatal(err)
	}
	_, br, err := mustVendor(t, "panos").Build([]string{panBRV6}, "")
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
