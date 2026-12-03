package audit

import (
	"testing"

	"fwreview/internal/model"
)

// MT-2: a RouterOS jump/passthrough rule matches without deciding, so it must not shadow
// the rules below it, and rules of a user chain are not forward rules.
func TestNonTerminalRuleDoesNotShadow(t *testing.T) {
	rs := defaultRules(t)
	base := model.Policy{Status: "enable", Chain: "forward", Srcintf: []string{"(any)"}, Dstintf: []string{"(any)"},
		Srcaddr: []string{"all"}, Dstaddr: []string{"all"}, Service: []string{"ALL"}}
	jump := base
	jump.Seq, jump.ID, jump.Name, jump.Action = 1, "1", "jumper", "jump"
	later := base
	later.Seq, later.ID, later.Name, later.Action = 2, "2", "later", "accept"
	later.Srcintf, later.Dstintf = []string{"LAN"}, []string{"WAN"}

	site := testSite("mikrotik", []model.Policy{jump, later})
	site.Addresses = map[string]model.Address{}
	if fs := runRule(t, rs, "policy-shadowed", site); len(fs) != 0 {
		t.Errorf("jump rule must not shadow later rules: %v", keysOf(fs))
	}

	// the same rule as a terminal deny does shadow
	jump.Action = "deny"
	site = testSite("mikrotik", []model.Policy{jump, later})
	site.Addresses = map[string]model.Address{}
	if fs := runRule(t, rs, "policy-shadowed", site); len(fs) != 1 {
		t.Errorf("terminal deny must shadow: %v", keysOf(fs))
	}

	// accept rule in a user chain: not an any-source/all-service finding
	uc := later
	uc.Chain = "custom"
	site = testSite("mikrotik", []model.Policy{uc})
	site.Addresses = map[string]model.Address{}
	if fs := runRule(t, rs, "policy-all-service", site); len(fs) != 0 {
		t.Errorf("user-chain rule reported as ALL-service allow: %v", keysOf(fs))
	}
}
