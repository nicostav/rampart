package vendors

import (
	"fmt"
	"slices"
	"strings"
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

// FG-1: multi-VDOM exports keep policies under `config vdom` / `edit <name>`.
func TestFortigateMultiVdom(t *testing.T) {
	const pol = `            config firewall policy
                edit 1
                    set name "%s-p"
                    set srcintf "lan"
                    set dstintf "wan1"
                    set srcaddr "all"
                    set dstaddr "all"
                    set action accept
                    set schedule "always"
                    set service "HTTPS"
                next
%s            end
`
	cfg := `config vdom
edit root
next
edit tenant
next
end
config global
config system global
    set hostname "FGT-MV"
end
end
config vdom
edit root
` + fmt.Sprintf(pol, "root", "") + `next
edit tenant
` + fmt.Sprintf(pol, "tenant1", `                edit 2
                    set name "tenant-p2"
                    set srcintf "lan"
                    set dstintf "wan1"
                    set srcaddr "all"
                    set dstaddr "all"
                    set action accept
                    set schedule "always"
                    set service "HTTPS"
                next
`) + `next
end
`
	_, data := fgBuildText(t, cfg)
	if len(data.Policies) != 2 {
		t.Fatalf("policies = %d, want the 2 of vdom tenant", len(data.Policies))
	}
	found := false
	for _, w := range data.Meta.Warnings {
		if strings.Contains(w, `analysed VDOM "tenant"`) && strings.Contains(w, "root (1 policies)") {
			found = true
		}
	}
	if !found {
		t.Errorf("warnings = %v", data.Meta.Warnings)
	}
}
