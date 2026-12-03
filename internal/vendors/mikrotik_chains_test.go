package vendors

import (
	"strings"
	"testing"
)

// MT-2: jump/passthrough are not Deny rules, must not shadow later rules, and rules of a
// user chain are not forward rules.
func TestMikrotikJumpAndUserChains(t *testing.T) {
	site := buildText(t, "mikrotik", `/interface list
add name=WAN
add name=LAN
/interface list member
add interface=ether1 list=WAN
add interface=bridge list=LAN
/ip firewall filter
add action=jump chain=forward jump-target=custom comment=jumper
add action=passthrough chain=forward comment=counter
add action=accept chain=forward in-interface-list=LAN comment=lan-out
add action=accept chain=custom comment=in-custom
`)
	byName := map[string]int{}
	for i, p := range site.Policies {
		byName[p.Name] = i
	}
	jump := site.Policies[byName["jumper"]]
	if jump.Terminal() || strings.HasPrefix(jump.Summary, "Deny") {
		t.Errorf("jump treated as deny: terminal=%v summary=%q", jump.Terminal(), jump.Summary)
	}
	if !site.Policies[byName["in-custom"]].UserChain() {
		t.Error("custom chain rule not recognised")
	}
	found := false
	for _, w := range site.Meta.Warnings {
		if strings.Contains(w, `"custom"`) {
			found = true
		}
	}
	if !found {
		t.Errorf("no user-chain warning: %v", site.Meta.Warnings)
	}
}

// MT-3: a second /ip address on one interface must not overwrite the first.
func TestMikrotikSecondAddressOnInterface(t *testing.T) {
	site := buildText(t, "mikrotik", `/interface list
add name=LAN
/interface list member
add interface=bridge list=LAN
/ip address
add address=192.168.88.1/24 interface=bridge
add address=192.168.99.1/24 interface=bridge
/ip firewall filter
add action=accept chain=forward in-interface-list=LAN comment=r
`)
	var subnets []string
	for _, z := range site.Zones {
		if z.Name == "LAN" {
			for _, s := range z.Subnets {
				subnets = append(subnets, s.Values...)
			}
		}
	}
	joined := strings.Join(subnets, " ")
	if !strings.Contains(joined, "192.168.88.0/24") || !strings.Contains(joined, "192.168.99.0/24") {
		t.Errorf("LAN subnets = %v, want both /24", subnets)
	}
}
