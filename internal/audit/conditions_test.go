package audit

import (
	"testing"

	"rampart/internal/model"
)

// MikroTik "defconf: accept established,related,untracked" matches only
// follow-up packets: it is not an any/any/ALL allow and covers no later rule.
func TestConnectionStateRulesAreNotBroadAllows(t *testing.T) {
	rs := defaultRules(t)
	est := model.Policy{Seq: 1, ID: "1", Name: "defconf: accept est,rel", Action: "accept", Status: "enable", Chain: "forward",
		Srcintf: []string{"(any)"}, Dstintf: []string{"(any)"}, Srcaddr: []string{"all"}, Dstaddr: []string{"all"}, Service: []string{"ALL"},
		Conditions: []string{"connection-state=established,related,untracked"}}
	later := model.Policy{Seq: 2, ID: "2", Name: "https", Action: "accept", Status: "enable", Chain: "forward",
		Srcintf: []string{"LAN"}, Dstintf: []string{"WAN"}, Srcaddr: []string{"web"}, Dstaddr: []string{"srv"}, Service: []string{"https"}}
	site := testSite("mikrotik", []model.Policy{est, later})
	site.Addresses = map[string]model.Address{}

	if fs := runRule(t, rs, "policy-shadowed", site); len(fs) != 0 {
		t.Errorf("est/rel rule must not shadow later rules: %v", keysOf(fs))
	}
	if fs := runRule(t, rs, "policy-all-service", site); len(fs) != 0 {
		t.Errorf("est/rel rule is not an ALL-service allow: %v", keysOf(fs))
	}
	if fs := runRule(t, rs, "policy-any-source-wan", site); len(fs) != 0 {
		t.Errorf("est/rel rule is not an any-source-from-WAN allow: %v", keysOf(fs))
	}

	// the same rule without the condition is broad and shadows
	plain := est
	plain.Conditions = nil
	site = testSite("mikrotik", []model.Policy{plain, later})
	if fs := runRule(t, rs, "policy-shadowed", site); len(fs) != 1 {
		t.Errorf("unconditional any/any/ALL must shadow: %v", keysOf(fs))
	}
	if fs := runRule(t, rs, "policy-all-service", site); len(fs) != 1 {
		t.Errorf("unconditional ALL rule must be reported: %v", keysOf(fs))
	}

	// connection-state=new keeps it a normal allow
	newOnly := est
	newOnly.Conditions = []string{"connection-state=new"}
	site = testSite("mikrotik", []model.Policy{newOnly})
	if fs := runRule(t, rs, "policy-all-service", site); len(fs) != 1 {
		t.Errorf("state=new ALL rule must still be reported: %v", keysOf(fs))
	}
}

// An exact duplicate that carries the same unmodelled conditions is still
// redundant; one without them is not covered.
func TestNarrowedRuleCoversOnlyRulesWithSameConditions(t *testing.T) {
	rs := defaultRules(t)
	orig := model.Policy{Seq: 1, ID: "1", Name: "smb", Action: "accept", Status: "enable", Chain: "forward",
		Srcintf: []string{"LAN"}, Dstintf: []string{"WAN"}, Srcaddr: []string{"web"}, Dstaddr: []string{"srv"}, Service: []string{"https"},
		Conditions: []string{"ipsec-policy=out,ipsec"}}
	dup := orig
	dup.Seq, dup.ID, dup.Name = 2, "2", "smb (copy)"
	plain := orig
	plain.Seq, plain.ID, plain.Conditions = 3, "3", nil
	fs := runRule(t, rs, "policy-shadowed", testSite("mikrotik", []model.Policy{orig, dup, plain}))
	if len(fs) != 1 || fs[0].Ref != "policy:2" {
		t.Errorf("want only the same-condition duplicate reported, got %v", keysOf(fs))
	} else if fs[0].Related != "policy:1" {
		t.Errorf("Related = %q, want the covering policy:1", fs[0].Related)
	}
}

func TestZoneScopedRuleCoversOnlyRulesWithSameScope(t *testing.T) {
	rs := defaultRules(t)
	zones := []string{"a", "b"}
	same := model.Policy{Seq: 1, ID: "1", Name: "intra", Action: "accept", Status: "enable",
		Srcintf: zones, Dstintf: zones, Srcaddr: []string{"all"}, Dstaddr: []string{"all"}, Service: []string{"ALL"}, ZoneScope: "same"}
	cross := same
	cross.Seq, cross.ID, cross.Name = 2, "2", "a to b"
	cross.Srcintf, cross.Dstintf, cross.ZoneScope = []string{"a"}, []string{"b"}, ""
	dup := same
	dup.Seq, dup.ID, dup.Name = 3, "3", "intra copy"
	fs := runRule(t, rs, "policy-shadowed", testSite("panos", []model.Policy{same, cross, dup}))
	if len(fs) != 1 || fs[0].Ref != "policy:3" {
		t.Errorf("want only the same-scope duplicate reported, got %v", keysOf(fs))
	}
}

func TestFamilyLimitedRuleCoversOnlyItsFamily(t *testing.T) {
	rs := defaultRules(t)
	all := model.Policy{Seq: 1, ID: "1", Name: "v4", Action: "accept", Status: "enable",
		Srcintf: []string{"a"}, Dstintf: []string{"b"}, Srcaddr: []string{"all"}, Dstaddr: []string{"all"}, Service: []string{"ALL"}}
	v6 := all
	v6.Seq, v6.ID, v6.Name, v6.Family = 2, "2", "v6 copy", model.FamilyIPv6
	dual := all
	dual.Seq, dual.ID, dual.Name, dual.Family = 3, "3", "dual copy", model.FamilyDual
	v4dup := all
	v4dup.Seq, v4dup.ID, v4dup.Name = 4, "4", "v4 copy"
	fs := runRule(t, rs, "policy-shadowed", testSite("pfsense", []model.Policy{all, v6, dual, v4dup}))
	if len(fs) != 1 || fs[0].Ref != "policy:4" {
		t.Errorf("an IPv4 rule must shadow only IPv4 rules, got %v", keysOf(fs))
	}
}
