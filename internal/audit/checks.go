package audit

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"rampart/internal/fwanalysis"
	"rampart/internal/model"
)

// Shared helpers for the checks.

func isAnyIntf(z string) bool { return z == "(any)" || z == "any" }

func isAllAddr(a string) bool { return strings.EqualFold(a, "all") }

func isAllSvc(s string) bool { return strings.EqualFold(s, "all") }

func polRef(p model.Policy) string { return "policy:" + p.ID }

func enabledPolicy(p model.Policy) bool {
	return !p.Implicit && (p.Status == "" || p.Status == "enable")
}

func zoneKinds(site *model.Site) map[string]string {
	m := map[string]string{}
	for _, z := range site.Zones {
		if z != nil {
			m[z.Name] = z.Kind
		}
	}
	return m
}

// setCovers reports whether every element of sub is in cover; the any-marker
// "(any)"/"any" in cover covers everything.
func setCovers(cover, sub []string) bool {
	for _, c := range cover {
		if isAnyIntf(c) {
			return true
		}
	}
	set := map[string]bool{}
	for _, c := range cover {
		set[c] = true
	}
	for _, s := range sub {
		if !set[s] {
			return false
		}
	}
	return true
}

// netsCover reports whether every prefix of sub is contained in some prefix of
// cover (same IP version).
func netsCover(cover, sub []netip.Prefix) bool {
	for _, s := range sub {
		s = s.Masked()
		ok := false
		for _, c := range cover {
			if c.Addr().BitLen() == s.Addr().BitLen() && c.Bits() <= s.Bits() && c.Contains(s.Addr()) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

// atomsCover reports whether every atom of sub is contained in some atom of
// cover. nil atoms = unknown -> not covering (conservative).
func atomsCover(cover, sub []fwanalysis.Atom) bool {
	if cover == nil || sub == nil {
		return false
	}
	for _, b := range sub {
		ok := false
		for _, a := range cover {
			if (a.Proto == "any" || a.Proto == b.Proto) && a.Lo <= b.Lo && b.Hi <= a.Hi {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

// ifSet is a zone/interface list prepared for repeated coverage tests.
type ifSet struct {
	any bool
	m   map[string]struct{}
	n   int
}

func newIfSet(names []string) ifSet {
	s := ifSet{m: make(map[string]struct{}, len(names)), n: len(names)}
	for _, n := range names {
		if isAnyIntf(n) {
			s.any = true
		}
		s.m[n] = struct{}{}
	}
	return s
}

// covers is setCovers(cover, sub) with the cover side precomputed.
func (c ifSet) covers(sub []string) bool {
	if c.any {
		return true
	}
	for _, x := range sub {
		if _, ok := c.m[x]; !ok {
			return false
		}
	}
	return true
}

// addrSide is one resolved address side (src or dst) of a policy.
type addrSide struct {
	all    bool           // contains "all": as a cover it matches everything
	subBad bool           // as a sub: "all" or an unresolvable object -> no verdict
	nets   []netip.Prefix // collapsed nets of the names
}

// policyInfo is everything the coverage test needs about one policy, resolved once.
type policyInfo struct {
	pol              model.Policy
	srcIntf, dstIntf ifSet
	src, dst         addrSide
	svcAll           bool
	svcBad           bool // as a sub: "all" or an unknown service
	atoms            []fwanalysis.Atom
}

func newAddrSide(ctx *fwanalysis.Ctx, names []string) addrSide {
	a := addrSide{all: containsAll(names)}
	for _, n := range names {
		if isAllAddr(n) || len(ctx.Obj.Nets(n)) == 0 {
			a.subBad = true
		}
	}
	var nets []netip.Prefix
	for _, n := range names {
		nets = append(nets, ctx.Obj.Nets(n)...)
	}
	a.nets = fwanalysis.CollapseAll(nets) // both families: IPv6 rules are audited too
	return a
}

func newPolicyInfo(ctx *fwanalysis.Ctx, p model.Policy) *policyInfo {
	pi := &policyInfo{
		pol:     p,
		srcIntf: newIfSet(p.Srcintf), dstIntf: newIfSet(p.Dstintf),
		src: newAddrSide(ctx, p.Srcaddr), dst: newAddrSide(ctx, p.Dstaddr),
		svcAll: containsAllSvc(p.Service),
	}
	for _, n := range p.Service {
		if isAllSvc(n) {
			pi.svcBad = true
			continue
		}
		if _, ok := ctx.Obj.ServiceAtoms(n); !ok {
			pi.svcBad = true
		}
	}
	pi.atoms = fwanalysis.PolicyAtoms(ctx, p)
	return pi
}

// covers reports whether policy c matches a superset of the traffic policy s
// matches (first-match semantics): then s is shadowed/redundant. Unknown
// objects/services on either side disable the verdict (conservative).
func (c *policyInfo) covers(s *policyInfo) bool {
	// a rule with match conditions the model does not understand (e.g.
	// connection-state) matches less than its fields say: it only covers
	// rules that carry all of those conditions too
	for _, cond := range c.pol.Conditions {
		if !slices.Contains(s.pol.Conditions, cond) {
			return false
		}
	}
	// a rule limited to same-zone or cross-zone traffic only covers rules with
	// the same limit (its interface lists alone would over-cover)
	if !c.pol.FamilyCovers(s.pol) {
		return false
	}
	if c.pol.ZoneScope != "" && c.pol.ZoneScope != s.pol.ZoneScope {
		return false
	}
	if !c.srcIntf.covers(s.pol.Srcintf) || !c.dstIntf.covers(s.pol.Dstintf) {
		return false
	}
	for _, side := range [2][2]*addrSide{{&c.src, &s.src}, {&c.dst, &s.dst}} {
		cv, sb := side[0], side[1]
		if cv.all {
			continue
		}
		if sb.subBad || !netsCover(cv.nets, sb.nets) {
			return false
		}
	}
	if !c.svcAll {
		if s.svcBad || !atomsCover(c.atoms, s.atoms) {
			return false
		}
	}
	return true
}

func containsAll(names []string) bool {
	for _, n := range names {
		if isAllAddr(n) {
			return true
		}
	}
	return false
}

func containsAllSvc(names []string) bool {
	for _, n := range names {
		if isAllSvc(n) {
			return true
		}
	}
	return false
}

func fmtFinding(ref, format string, args ...any) model.Finding {
	return model.Finding{Ref: ref, Text: fmt.Sprintf(format, args...)}
}
