package vendors

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"rampart/internal/fwanalysis"
	"rampart/internal/model"
)

const mtPDSample = "../../testdata/samples/mikrotik_lab_pd.rsc"

func zoneNamed(site *model.Site, name string) *model.Zone {
	for i := range site.Zones {
		if site.Zones[i].Name == name {
			return site.Zones[i]
		}
	}
	return nil
}

// A pool with a prefix in the export: the interface's subnet is that prefix.
func TestMikroTikFromPoolStaticPool(t *testing.T) {
	site, ctx, err := mustVendor(t, "mikrotik").Build([]string{mtPDSample}, "")
	if err != nil {
		t.Fatal(err)
	}
	z := zoneNamed(site, "pdlan")
	if z == nil {
		t.Fatal("zone pdlan missing")
	}
	var vals []string
	for _, s := range z.Subnets {
		vals = append(vals, strings.Join(s.Values, " "))
	}
	if !strings.Contains(strings.Join(vals, " | "), "2001:db8:100::/48") || !strings.Contains(strings.Join(vals, " | "), "10.10.30.0/24") {
		t.Errorf("pdlan subnets = %v, want the IPv4 subnet and the pool prefix", vals)
	}
	for _, w := range site.Meta.Warnings {
		if strings.Contains(w, "pool") {
			t.Errorf("unexpected pool warning with a defined pool: %s", w)
		}
	}
	// the rule that matches the pool prefix is not a zone mismatch
	for _, p := range site.Policies {
		if p.Name == "pdlan-v6-out" {
			for _, f := range p.Flags {
				if f.Key == "zone-mismatch" {
					t.Errorf("pdlan-v6-out flagged: %s", f.Text)
				}
			}
		}
	}
	// the flow tester finds the zone from a source inside the pool
	res, err := fwanalysis.Trace([]fwanalysis.SiteCtx{{ID: "A", Ctx: ctx}}, fwanalysis.TraceQuery{FromSite: "A", Src: "2001:db8:100::5", Dst: "2001:db8:abcd::1", Proto: "tcp", Port: 443})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Hops) == 0 || res.Hops[0].Ingress != "pdlan" || res.Hops[0].Verdict != "accept" {
		t.Errorf("trace: %s / %+v", res.Verdict, res.Hops)
	}
}

func buildRSC(t *testing.T, text string) *model.Site {
	t.Helper()
	p := filepath.Join(t.TempDir(), "r.rsc")
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	site, _, err := mustVendor(t, "mikrotik").Build([]string{p}, "")
	if err != nil {
		t.Fatal(err)
	}
	return site
}

// A pool filled by a DHCPv6 client has no prefix in the export: say so, invent nothing.
func TestMikroTikFromPoolDynamicPool(t *testing.T) {
	site := buildRSC(t, `/interface list
add name=wan
add name=lan
/interface list member
add interface=ether2 list=wan
add interface=ether3 list=lan
/ip address
add address=10.0.0.1/24 interface=ether3
/ipv6 dhcp-client
add interface=ether2 pool-name=pd request=prefix
/ipv6 address
add from-pool=pd interface=ether3
`)
	found := false
	for _, w := range site.Meta.Warnings {
		if strings.Contains(w, `pool "pd"`) && strings.Contains(w, "DHCPv6 prefix delegation on ether2") {
			found = true
		}
	}
	if !found {
		t.Errorf("no warning about the delegated pool: %v", site.Meta.Warnings)
	}
	if z := zoneNamed(site, "lan"); z != nil {
		for _, s := range z.Subnets {
			if strings.Contains(strings.Join(s.Values, " "), ":") {
				t.Errorf("an IPv6 subnet was invented for a delegated pool: %v", s.Values)
			}
		}
	}
}

// from-pool with an address suffix ("::1/64") must not become the prefix ::/64.
func TestMikroTikFromPoolWithSuffixIsNotAPrefix(t *testing.T) {
	site := buildRSC(t, `/ipv6 pool
add name=pd prefix=2001:db8:200::/48 prefix-length=56
/ipv6 address
add address=::1/64 from-pool=pd interface=ether3
`)
	for name, a := range site.Addresses {
		if strings.Contains(strings.Join(a.Values, " "), "::/64") && !strings.Contains(strings.Join(a.Values, " "), "2001:db8") {
			t.Errorf("bogus object %s: %v", name, a.Values)
		}
	}
}
