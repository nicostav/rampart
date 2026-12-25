package diff

import (
	"testing"

	"rampart/internal/model"
)

func pol(id, name, src, dst, action string) model.Policy {
	return model.Policy{
		ID: id, Name: name, Srcintf: []string{"lan"}, Dstintf: []string{"wan"},
		Srcaddr: []string{src}, Dstaddr: []string{dst}, Service: []string{"HTTPS"},
		Action: action, Status: "enable",
	}
}

func site(ps ...model.Policy) model.Site { return model.Site{ID: "fw", Policies: ps} }

func TestIdenticalIsEmpty(t *testing.T) {
	s := site(pol("1", "a", "x", "y", "accept"), pol("2", "b", "x", "y", "deny"))
	r := Compare(Side{Site: s}, Side{Site: s})
	if !r.Identical() {
		t.Fatalf("expected identical, got %+v", r)
	}
}

func TestPolicyAddedRemovedChanged(t *testing.T) {
	a := site(pol("1", "web", "x", "y", "accept"), pol("2", "old", "x", "y", "accept"))
	b := site(pol("1", "web", "x", "z", "accept"), pol("3", "new", "x", "y", "deny"))
	r := Compare(Side{Site: a}, Side{Site: b})
	got := map[string]PolicyChange{}
	for _, c := range r.Policies {
		got[c.Name] = c
	}
	if c := got["web"]; c.Kind != Changed || len(c.Fields) != 1 || c.Fields[0].Field != "dstaddr" || c.Fields[0].New != "z" {
		t.Errorf("web: %+v", c)
	}
	if got["old"].Kind != Removed || got["new"].Kind != Added {
		t.Errorf("old/new: %+v %+v", got["old"], got["new"])
	}
}

func TestPolicyInsertDoesNotMoveOthers(t *testing.T) {
	a := site(pol("1", "a", "x", "y", "accept"), pol("2", "b", "x", "y", "accept"), pol("3", "c", "x", "y", "accept"))
	// a new rule in front shifts every positional id and position
	b := site(pol("1", "new", "n", "n", "deny"), pol("2", "a", "x", "y", "accept"), pol("3", "b", "x", "y", "accept"), pol("4", "c", "x", "y", "accept"))
	r := Compare(Side{Site: a}, Side{Site: b})
	if len(r.Policies) != 1 || r.Policies[0].Kind != Added || r.Policies[0].Name != "new" {
		t.Fatalf("want only the insert, got %+v", r.Policies)
	}
}

func TestPolicyMove(t *testing.T) {
	a := site(pol("1", "a", "x", "y", "accept"), pol("2", "b", "x", "y", "deny"), pol("3", "c", "x", "y", "accept"))
	b := site(pol("1", "b", "x", "y", "deny"), pol("2", "a", "x", "y", "accept"), pol("3", "c", "x", "y", "accept"))
	r := Compare(Side{Site: a}, Side{Site: b})
	if len(r.Policies) != 1 || !r.Policies[0].Moved || len(r.Policies[0].Fields) != 0 {
		t.Fatalf("want one pure move, got %+v", r.Policies)
	}
	if r.Summary().Moved != 1 {
		t.Errorf("moved count: %+v", r.Summary())
	}
}

func TestPolicyMatchedByIDWhenRenamed(t *testing.T) {
	a := site(pol("7", "old-name", "x", "y", "accept"))
	b := site(pol("7", "new-name", "x", "y", "accept"))
	r := Compare(Side{Site: a}, Side{Site: b})
	if len(r.Policies) != 1 || r.Policies[0].Kind != Changed || r.Policies[0].Fields[0].Field != "name" {
		t.Fatalf("want a rename, got %+v", r.Policies)
	}
}

func TestListOrderIsNotAChange(t *testing.T) {
	p, q := pol("1", "a", "x", "y", "accept"), pol("1", "a", "x", "y", "accept")
	p.Srcaddr, q.Srcaddr = []string{"b", "a"}, []string{"a", "b"}
	if r := Compare(Side{Site: site(p)}, Side{Site: site(q)}); !r.Identical() {
		t.Fatalf("%+v", r.Policies)
	}
}

func TestObjectsAndVPN(t *testing.T) {
	a := site()
	b := site()
	a.Addresses = map[string]model.Address{"net": {Name: "net", Kind: "address", Values: []string{"10.0.0.0/24"}}, "gone": {Name: "gone"}}
	b.Addresses = map[string]model.Address{"net": {Name: "net", Kind: "address", Values: []string{"10.0.1.0/24"}}, "fresh": {Name: "fresh"}}
	a.VPN.IPsec = []model.IPsec{{Name: "t1", Settings: map[string]any{"ike-version": []any{"2"}, "psk": "[redacted]"},
		Phase2: []model.NamedSettings{{Name: "p2", Settings: map[string]any{"keylifeseconds": []any{"3600"}}}}}}
	b.VPN.IPsec = []model.IPsec{{Name: "t1", Settings: map[string]any{"ike-version": []any{"2"}, "psk": "[redacted]"},
		Phase2: []model.NamedSettings{{Name: "p2", Settings: map[string]any{"keylifeseconds": []any{"7200"}}}}}}
	r := Compare(Side{Site: a}, Side{Site: b})
	if len(r.Addresses) != 3 {
		t.Fatalf("addresses: %+v", r.Addresses)
	}
	if len(r.VPN) != 1 || r.VPN[0].Name != "ipsec t1" || r.VPN[0].Fields[0].Field != "phase2 p2.keylifeseconds" ||
		r.VPN[0].Fields[0].Old != "3600" || r.VPN[0].Fields[0].New != "7200" {
		t.Fatalf("vpn: %+v", r.VPN)
	}
}

func TestFindingsFollowMovedPolicies(t *testing.T) {
	a := site(pol("1", "a", "x", "y", "accept"), pol("2", "b", "x", "y", "accept"))
	b := site(pol("1", "new", "n", "n", "deny"), pol("2", "a", "x", "y", "accept"), pol("3", "b", "x", "y", "accept"))
	fa := []model.Finding{{Key: "k", Severity: "high", Ref: "policy:2"}, {Key: "gone", Severity: "low", Ref: "object:o"}}
	fb := []model.Finding{{Key: "k", Severity: "high", Ref: "policy:3"}, {Key: "fresh", Severity: "critical", Ref: "object:p"}}
	r := Compare(Side{Site: a, Findings: fa}, Side{Site: b, Findings: fb})
	d := r.Findings
	if d.Unchanged != 1 || len(d.New) != 1 || d.New[0].Key != "fresh" || len(d.Resolved) != 1 || d.Resolved[0].Key != "gone" {
		t.Fatalf("%+v", d)
	}
	if d.Before["high"] != 1 || d.After["critical"] != 1 {
		t.Fatalf("counts: %+v %+v", d.Before, d.After)
	}
}

func TestPathsAndLinks(t *testing.T) {
	mk := func(dst, svc string) model.Path {
		return model.Path{FromSite: "A", FromZone: "lan", ToSite: "B", ToZone: "lan", Tunnel: "t",
			Src: []model.NetLabel{{CIDR: "10.1.0.0/24"}}, Dst: []model.NetLabel{{CIDR: dst}}, Services: []string{svc}}
	}
	a := []model.Path{mk("10.2.0.0/24", "HTTPS"), mk("10.3.0.0/24", "SSH")}
	b := []model.Path{mk("10.2.0.0/24", "ALL"), mk("10.4.0.0/24", "SSH")}
	got := diffPaths(a, b)
	kinds := map[string]int{}
	for _, c := range got {
		kinds[c.Kind]++
	}
	if kinds[Changed] != 1 || kinds[Added] != 1 || kinds[Removed] != 1 {
		t.Fatalf("%+v", got)
	}
	la := []model.Link{{A: model.LinkEnd{Site: "A", Tunnel: "t"}, B: model.LinkEnd{Site: "B", Tunnel: "t"}, SelectorsMatch: true}}
	lb := []model.Link{{A: model.LinkEnd{Site: "A", Tunnel: "t"}, B: model.LinkEnd{Site: "B", Tunnel: "t"}, SelectorsMatch: false, Mismatch: "x"}}
	lc := diffLinks(la, lb)
	if len(lc) != 1 || lc[0].Kind != Changed || !*lc[0].OldMatch || *lc[0].NewMatch {
		t.Fatalf("%+v", lc)
	}
}
