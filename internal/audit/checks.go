package audit

import (
	"fmt"
	"net/netip"
	"strings"

	"fwreview/internal/fwanalysis"
	"fwreview/internal/model"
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

// policyCovers reports whether policy cover matches a superset of the traffic
// policy sub matches (first-match semantics): then sub is shadowed/redundant.
// Unknown objects/services on either side disable the verdict (conservative).
func policyCovers(site *model.Site, ctx *fwanalysis.Ctx, cover, sub model.Policy) bool {
	if ctx == nil || ctx.Obj == nil {
		return false
	}
	if !setCovers(cover.Srcintf, sub.Srcintf) || !setCovers(cover.Dstintf, sub.Dstintf) {
		return false
	}
	for _, side := range []struct{ cover, sub []string }{
		{cover.Srcaddr, sub.Srcaddr}, {cover.Dstaddr, sub.Dstaddr},
	} {
		if containsAll(side.cover) {
			continue
		}
		for _, name := range side.sub {
			if isAllAddr(name) {
				return false // sub is wider than cover here
			}
			if len(ctx.Obj.Nets(name)) == 0 {
				return false // unknown object — cannot decide
			}
		}
		if !netsCover(fwanalysis.PolicyNets(ctx, side.cover), fwanalysis.PolicyNets(ctx, side.sub)) {
			return false
		}
	}
	if containsAllSvc(cover.Service) {
		// covers all services
	} else {
		for _, name := range sub.Service {
			if isAllSvc(name) {
				return false
			}
			if _, ok := ctx.Obj.ServiceAtoms(name); !ok {
				return false
			}
		}
		if !atomsCover(fwanalysis.PolicyAtoms(ctx, cover), fwanalysis.PolicyAtoms(ctx, sub)) {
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

func finding(ref, text string) model.Finding {
	return model.Finding{Ref: ref, Text: text}
}

func fmtFinding(ref, format string, args ...any) model.Finding {
	return model.Finding{Ref: ref, Text: fmt.Sprintf(format, args...)}
}
