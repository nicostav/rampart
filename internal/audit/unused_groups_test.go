package audit

import (
	"strings"
	"testing"

	"fwreview/internal/model"
)

// Members of a group that a policy uses are in use, at any nesting depth;
// members of an unused group are not.
func TestObjectUnusedCountsGroupMembers(t *testing.T) {
	rs := defaultRules(t)
	site := testSite("fortigate", nil)
	addr := func(n, kind string, used []string, members ...string) model.Address {
		return model.Address{Name: n, Kind: kind, Type: kind, UsedIn: used, Members: members}
	}
	site.Addresses = map[string]model.Address{
		"G_USED":       addr("G_USED", "group", []string{"1"}, "G_INNER", "H_DIRECT"),
		"G_INNER":      addr("G_INNER", "group", nil, "H_DEEP"),
		"H_DIRECT":     addr("H_DIRECT", "address", nil),
		"H_DEEP":       addr("H_DEEP", "address", nil),
		"G_UNUSED":     addr("G_UNUSED", "group", nil, "H_ONLYUNUSED"),
		"H_ONLYUNUSED": addr("H_ONLYUNUSED", "address", nil),
		"H_ORPHAN":     addr("H_ORPHAN", "address", nil),
	}
	site.Services = map[string]model.Service{
		"SG_USED":  {Name: "SG_USED", Kind: "group", UsedIn: []string{"1"}, Members: []string{"TCP_HIGH"}},
		"TCP_HIGH": {Name: "TCP_HIGH", Kind: "service"},
		"TCP_9999": {Name: "TCP_9999", Kind: "service"},
	}
	got := strings.Join(keysOf(runRule(t, rs, "object-unused", site)), ";")
	for _, want := range []string{"object:G_UNUSED", "object:H_ONLYUNUSED", "object:H_ORPHAN", "object:TCP_9999"} {
		if !strings.Contains(got, want) {
			t.Errorf("%s should be reported unused: %s", want, got)
		}
	}
	for _, bad := range []string{"G_USED", "G_INNER", "H_DIRECT", "H_DEEP", "SG_USED", "TCP_HIGH"} {
		if strings.Contains(got, "object:"+bad+"|") {
			t.Errorf("%s is used via a group and must not be reported: %s", bad, got)
		}
	}
}

// Objects referenced from VPN settings (not policies) are in use, and the
// predefined (categorised) services are not the admin's to clean up.
func TestObjectUnusedVPNRefsAndPredefinedServices(t *testing.T) {
	rs := defaultRules(t)
	site := testSite("fortigate", nil)
	site.Addresses = map[string]model.Address{
		"G_P2_LOCAL": {Name: "G_P2_LOCAL", Kind: "group", Type: "group", Members: []string{"N_P2_A"}},
		"N_P2_A":     {Name: "N_P2_A", Kind: "address", Type: "ipmask"},
		"N_P2_DST":   {Name: "N_P2_DST", Kind: "address", Type: "ipmask"},
		"R_POOL":     {Name: "R_POOL", Kind: "address", Type: "iprange"},
		"N_FREE":     {Name: "N_FREE", Kind: "address", Type: "ipmask"},
	}
	site.VPN.IPsec = []model.IPsec{{Name: "P1", Phase2: []model.NamedSettings{{Name: "P2", Settings: map[string]any{
		"src-name": []any{"G_P2_LOCAL"}, "dst-name": []string{"N_P2_DST"}}}}}}
	site.VPN.SSL.Settings = map[string]any{"tunnel-ip-pools": []any{"R_POOL"}}
	pre, custom := "Network Services", "Custom"
	site.Services = map[string]model.Service{
		"TFTP":     {Name: "TFTP", Kind: "service", Category: &pre},
		"TCP_9999": {Name: "TCP_9999", Kind: "service", Category: &custom},
		"NOCAT":    {Name: "NOCAT", Kind: "service"},
	}
	got := strings.Join(keysOf(runRule(t, rs, "object-unused", site)), ";")
	for _, want := range []string{"object:N_FREE", "object:TCP_9999", "object:NOCAT"} {
		if !strings.Contains(got, want+"|") {
			t.Errorf("%s should be reported unused: %s", want, got)
		}
	}
	for _, bad := range []string{"G_P2_LOCAL", "N_P2_A", "N_P2_DST", "R_POOL", "TFTP"} {
		if strings.Contains(got, "object:"+bad+"|") {
			t.Errorf("%s must not be reported: %s", bad, got)
		}
	}
}
