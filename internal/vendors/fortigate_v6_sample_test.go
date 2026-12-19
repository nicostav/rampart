package vendors

import (
	"strings"
	"testing"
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
	for _, f := range dual.Flows {
		for _, id := range f.Policies {
			if strings.HasPrefix(id, "v6-") {
				t.Errorf("IPv6 policy %s is in the IPv4 flows", id)
			}
		}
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
