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
