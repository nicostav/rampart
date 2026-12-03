package vendors

import (
	"slices"
	"testing"

	"fwreview/internal/model"
)

// FG-2: FortiOS writes `utm-status` (hyphen) and attaches profiles directly; a policy
// with security profiles must not be flagged "no-inspection".
func TestFortigatePolicyProfiles(t *testing.T) {
	const cfg = `FGT #
config firewall policy
    edit 1
        set name "bare"
        set srcintf "lan"
        set dstintf "wan1"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "HTTPS"
        set logtraffic all
    next
    edit 2
        set name "sensors"
        set srcintf "lan"
        set dstintf "wan1"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "HTTPS"
        set logtraffic all
        set ips-sensor "default"
    next
    edit 3
        set name "utm"
        set srcintf "lan"
        set dstintf "wan1"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "HTTPS"
        set logtraffic all
        set utm-status enable
        set av-profile "default"
    next
    edit 4
        set name "sslonly"
        set srcintf "lan"
        set dstintf "wan1"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "HTTPS"
        set logtraffic all
        set ssl-ssh-profile "certificate-inspection"
    next
end
`
	_, data := fgBuildText(t, cfg)
	want := map[string]bool{"bare": true, "sensors": false, "utm": false, "sslonly": true}
	n := 0
	for _, p := range data.Policies {
		w, ok := want[p.Name]
		if !ok {
			continue
		}
		n++
		got := slices.ContainsFunc(p.Flags, func(f model.Flag) bool { return f.Key == "no-inspection" })
		if got != w {
			t.Errorf("policy %q: no-inspection flag = %v, want %v", p.Name, got, w)
		}
		if !w && (p.UTMStatus == nil || *p.UTMStatus != "enable") {
			t.Errorf("policy %q: utm_status not enabled", p.Name)
		}
	}
	if n != len(want) {
		t.Fatalf("found %d of %d policies", n, len(want))
	}
}
