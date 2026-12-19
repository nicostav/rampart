package fwanalysis

import (
	"net/netip"
	"slices"

	"rampart/internal/model"
)

// famOps is the network math of one address family, so the path analysis runs
// once per family over the same code. The IPv4 operations are the original
// IPv4-only helpers (IPv4 output is unchanged); the IPv6 ones use the
// family-agnostic math and drop every IPv4 prefix.
type famOps struct{ v6 bool }

var (
	famV4 = famOps{}
	famV6 = famOps{v6: true}
)

// famSuffix labels IPv6 results ("" for IPv4, whose output stays as it was).
func famSuffix(f famOps) string {
	if f.v6 {
		return " (IPv6)"
	}
	return ""
}

func (f famOps) String() string {
	if f.v6 {
		return model.FamilyIPv6
	}
	return ""
}

// keep drops the prefixes of the other family.
func (f famOps) keep(ps []netip.Prefix) []netip.Prefix {
	return slices.DeleteFunc(slices.Clone(ps), func(p netip.Prefix) bool { return p.Addr().Is4() == f.v6 })
}

// has reports whether the list holds a prefix of this family.
func (f famOps) has(ps []netip.Prefix) bool { return len(f.keep(ps)) > 0 }

func (f famOps) Intersect(a, b []netip.Prefix) []netip.Prefix {
	if !f.v6 {
		return Intersect(a, b)
	}
	return IntersectAll(f.keep(a), f.keep(b))
}

func (f famOps) Collapse(ps []netip.Prefix) []netip.Prefix {
	if !f.v6 {
		return Collapse(ps)
	}
	return CollapseAll(f.keep(ps))
}

// PolicyNets: an "any" address (a /0 of either family) means the whole space
// of this family, so a FortiGate policy6 naming `all` (stored as 0.0.0.0/0)
// still matches IPv6.
func (f famOps) PolicyNets(ctx *Ctx, names []string) []netip.Prefix {
	if !f.v6 {
		return PolicyNets(ctx, names)
	}
	var nets []netip.Prefix
	for _, n := range names {
		for _, p := range ctx.Obj.Nets(n) {
			if p.Bits() == 0 {
				p = netip.PrefixFrom(netip.IPv6Unspecified(), 0)
			}
			nets = append(nets, p)
		}
	}
	return CollapseAll(f.keep(nets))
}

func (f famOps) ZoneNets(ctx *Ctx, z string) []netip.Prefix {
	if !f.v6 {
		return ZoneNets(ctx, z)
	}
	return f.keep(ZoneNetsAll(ctx, z))
}

// matches reports whether a rule applies to this family.
func (f famOps) matches(p model.Policy) bool {
	if f.v6 {
		return p.MatchesIPv6()
	}
	return p.MatchesIPv4()
}

// catchAll: the tunnel's selectors are the whole space of this family on both sides.
func (f famOps) catchAll(t *Tunnel) bool {
	has0 := func(ps []netip.Prefix) bool {
		return slices.ContainsFunc(ps, func(p netip.Prefix) bool { return p.Addr().Is4() != f.v6 && p.Bits() == 0 })
	}
	return has0(t.Local) && has0(t.Remote)
}
