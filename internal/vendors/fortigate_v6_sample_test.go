package vendors

import (
	"strings"
	"testing"

	"rampart/internal/fwanalysis"
)

const fgtV6Sample = "../../testdata/samples/fgt_hq_v6.txt"

// The dual-stack sample is hand-written (FortiOS syntax from the CLI reference,
// not a device export). Its IPv4 half is the same as fgt_hq.txt, so the IPv4
// analysis must not change when the IPv6 sections are present.
func TestFortiGateDualStackSampleKeepsIPv4Analysis(t *testing.T) {
	v4, _, err := mustVendor(t, "fortigate").Build([]string{"../../testdata/samples/fgt_hq.txt"}, "")
	if err != nil {
		t.Fatal(err)
	}
	dual, _, err := mustVendor(t, "fortigate").Build([]string{fgtV6Sample}, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(dual.Policies) != len(v4.Policies)+8 {
		t.Fatalf("policies = %d, want the %d IPv4 ones plus 8 IPv6", len(dual.Policies), len(v4.Policies))
	}
	for i, p := range v4.Policies {
		d := dual.Policies[i]
		if d.Name != p.Name || d.Action != p.Action || d.Family != "" {
			t.Errorf("policy %d = %+v, want %+v", i, d, p)
		}
	}
	for _, p := range dual.Policies[len(v4.Policies):] {
		if p.Family != "ipv6" || !strings.HasPrefix(p.ID, "v6-") {
			t.Errorf("IPv6 policy %+v: want family ipv6 and a v6- id", p)
		}
		for _, f := range p.Flags {
			if f.Key == "zone-mismatch" {
				t.Errorf("IPv6 policy %s got an IPv4 zone-mismatch flag: %s", p.ID, f.Text)
			}
		}
	}
	// the zone graphs list IPv6 rules too; without them the IPv4 flows are unchanged
	want := map[string][]string{}
	for _, f := range v4.Flows {
		want[f.From+">"+f.To] = f.Policies
	}
	sawV6 := false
	for _, f := range dual.Flows {
		var ids []string
		for _, id := range f.Policies {
			if strings.HasPrefix(id, "v6-") {
				sawV6 = true
				continue
			}
			ids = append(ids, id)
		}
		if w, ok := want[f.From+">"+f.To]; len(ids) > 0 && (!ok || strings.Join(w, ",") != strings.Join(ids, ",")) {
			t.Errorf("flow %s>%s IPv4 policies = %v, want %v", f.From, f.To, ids, w)
		}
	}
	if !sawV6 {
		t.Error("no IPv6 policy in the flows")
	}
}

func mustVendor(t *testing.T, name string) Vendor {
	t.Helper()
	v, ok := Get(name)
	if !ok {
		t.Fatalf("%s not registered", name)
	}
	return v
}

func TestFortiGateAddress6Objects(t *testing.T) {
	v, _ := Get("fortigate")
	site, ctx, err := v.Build([]string{fgtV6Sample}, "")
	if err != nil {
		t.Fatal(err)
	}
	nets := func(name string) string {
		var s []string
		for _, n := range ctx.Obj.Nets(name) {
			s = append(s, n.String())
		}
		return strings.Join(s, ",")
	}
	for name, want := range map[string]string{
		"LAN6_NET":    "2001:db8:10::/64",
		"SRV6_RANGE":  "2001:db8:10::100/120", // ::100-::1ff
		"INTERNAL6":   "2001:db8:10::/64,2001:db8:10::100/120",
		"UPDATES6":    "",
		"REMOTE6_NET": "2001:db8:20::/48",
	} {
		if got := nets(name); got != want {
			t.Errorf("Nets(%s) = %q, want %q", name, got, want)
		}
	}
	// defined address6 objects are listed, used or not
	for _, n := range []string{"LAN6_NET", "UNUSED6", "INTERNAL6", "UPDATES6"} {
		a, ok := site.Addresses[n]
		if !ok {
			t.Errorf("address6 object %s missing from the catalogue", n)
		} else if n == "UNUSED6" && len(a.UsedIn) != 0 {
			t.Errorf("UNUSED6 used_in = %v", a.UsedIn)
		}
	}
	if a := site.Addresses["LAN6_NET"]; len(a.UsedIn) == 0 || a.Kind != "address6" {
		t.Errorf("LAN6_NET = %+v", a)
	}
}

// ippool6 is read like ippool, and a pool named by a policy counts as used.
func TestFortiGateIPPool6Used(t *testing.T) {
	v, _ := Get("fortigate")
	site, _, err := v.Build([]string{fgtV6Sample}, "")
	if err != nil {
		t.Fatal(err)
	}
	a, ok := site.Addresses["NPT6-POOL"]
	if !ok || a.Kind != "ippool" || len(a.UsedIn) != 1 || a.UsedIn[0] != "v6-6" {
		t.Errorf("NPT6-POOL = %+v", a)
	}
}

func TestFortiGateIPv6Trace(t *testing.T) {
	v, _ := Get("fortigate")
	_, ctx, err := v.Build([]string{fgtV6Sample}, "")
	if err != nil {
		t.Fatal(err)
	}
	sites := []fwanalysis.SiteCtx{{ID: "A", Ctx: ctx}}
	for _, c := range []struct {
		name, src, dst, proto string
		port                  int
		verdict, decisive     string
	}{
		{"lan to internet", "2001:db8:10::5", "2001:db8:abcd::1", "tcp", 443, "reachable", "v6-5"},
		{"telnet from wan is denied", "2001:db8:9999::1", "2001:db8:10::5", "tcp", 23, "denied", "v6-3"},
		{"https from wan to the web range", "2001:db8:9999::1", "2001:db8:10::150", "tcp", 443, "reachable", "v6-4"},
		{"ipv4 stays on the ipv4 rules", "10.10.0.5", "8.8.8.8", "tcp", 443, "reachable", "3"},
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
	if _, err := fwanalysis.Trace(sites, fwanalysis.TraceQuery{FromSite: "A", Src: "10.10.0.5", Dst: "2001:db8::1", Proto: "tcp", Port: 80}); err == nil {
		t.Error("a flow mixing IPv4 and IPv6 must be rejected")
	}
}

// Two dual-stack FortiGates: the tunnel links in both families, and the paths
// are computed once per family. The IPv4 paths are the same as without IPv6.
func TestFortiGateDualStackPaths(t *testing.T) {
	v, _ := Get("fortigate")
	_, hq, err := v.Build([]string{fgtV6Sample}, "")
	if err != nil {
		t.Fatal(err)
	}
	_, br, err := v.Build([]string{"../../testdata/samples/fgt_branch_v6.txt"}, "")
	if err != nil {
		t.Fatal(err)
	}
	links, paths, _, err := fwanalysis.LinkSites([]fwanalysis.SiteCtx{{ID: "HQ", Ctx: hq}, {ID: "BR", Ctx: br}})
	if err != nil {
		t.Fatal(err)
	}
	if len(links) != 1 || !links[0].SelectorsMatch {
		t.Fatalf("links = %+v, want one with mirrored selectors", links)
	}
	var v4, v6 int
	for _, p := range paths {
		switch p.Family {
		case "":
			v4++
			for _, s := range append(p.Src, p.Dst...) {
				if strings.Contains(s.CIDR, ":") {
					t.Errorf("IPv6 network %s in an IPv4 path", s.CIDR)
				}
			}
		case "ipv6":
			v6++
			for _, s := range append(p.Src, p.Dst...) {
				if !strings.Contains(s.CIDR, ":") {
					t.Errorf("IPv4 network %s in an IPv6 path", s.CIDR)
				}
			}
		}
	}
	if v4 != 2 || v6 == 0 {
		t.Errorf("paths: %d IPv4, %d IPv6; want 2 and some", v4, v6)
	}
	// the flow tester follows an IPv6 flow through the tunnel
	res, err := fwanalysis.Trace([]fwanalysis.SiteCtx{{ID: "HQ", Ctx: hq}, {ID: "BR", Ctx: br}},
		fwanalysis.TraceQuery{FromSite: "HQ", Src: "2001:db8:10::5", Dst: "2001:db8:20:1::9", Proto: "tcp", Port: 443})
	if err != nil || res.Verdict != "reachable" || len(res.Hops) != 2 {
		t.Errorf("trace = %+v, %v", res, err)
	}
	res, _ = fwanalysis.Trace([]fwanalysis.SiteCtx{{ID: "HQ", Ctx: hq}, {ID: "BR", Ctx: br}},
		fwanalysis.TraceQuery{FromSite: "HQ", Src: "2001:db8:10::5", Dst: "2001:db8:20:1::9", Proto: "tcp", Port: 22})
	if res == nil || res.Verdict != "denied" {
		t.Errorf("ssh over the tunnel should be denied at BR (https only): %+v", res)
	}
}
