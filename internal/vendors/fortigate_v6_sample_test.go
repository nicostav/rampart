package vendors

import (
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
	if len(dual.Policies) != len(v4.Policies) {
		t.Fatalf("policies = %d, want the %d IPv4 ones", len(dual.Policies), len(v4.Policies))
	}
	for i, p := range v4.Policies {
		d := dual.Policies[i]
		if d.Name != p.Name || d.Action != p.Action || d.Family != "" {
			t.Errorf("policy %d = %+v, want %+v", i, d, p)
		}
	}
	if len(dual.Zones) != len(v4.Zones) {
		t.Errorf("zones = %d, want %d", len(dual.Zones), len(v4.Zones))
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
