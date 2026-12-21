package audit

import (
	"slices"
	"testing"

	"rampart/internal/project"
)

// The OPNsense lab export has a weak site-to-site tunnel (site-c-weak) and healthy
// ones; a client-pool connection and a transport-mode connection are listed too, so
// their crypto is audited, and no false "zone without subnets" is raised for them.
func TestAuditOPNsenseSwanctlLab(t *testing.T) {
	rs := defaultRules(t)
	top, sites, err := project.BuildProject([]project.Spec{{Name: "S", Files: []string{"../../testdata/samples/opnsense_lab_ext.xml"}}}, "auto")
	if err != nil {
		t.Fatal(err)
	}
	var weak, noSubnets []string
	for _, f := range Run(&top.Sites[0], sites[0].Ctx, rs) {
		switch f.Key {
		case "vpn-weak-crypto":
			weak = append(weak, f.Ref)
		case "zone-no-subnets":
			noSubnets = append(noSubnets, f.Ref)
		}
	}
	if !slices.Contains(weak, "vpn:phase1 ipsec:site-c-weak") || !slices.Contains(weak, "vpn:phase2 ipsec:site-c-weak/site-c-weak-ipv4") {
		t.Errorf("weak crypto refs = %v, want site-c-weak phase 1 and 2", weak)
	}
	for _, r := range weak {
		if r == "vpn:phase1 ipsec:site-b" || r == "vpn:phase1 ipsec:roadwarrior" || r == "vpn:phase1 ipsec:host-transport" {
			t.Errorf("a healthy tunnel is reported: %s", r)
		}
	}
	for _, r := range noSubnets {
		if r == "zone:ipsec:roadwarrior" || r == "zone:ipsec:host-transport" {
			t.Errorf("false zone-no-subnets: %s", r)
		}
	}
}
