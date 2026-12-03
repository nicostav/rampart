package fwanalysis

import (
	"fmt"
	"math/bits"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"fwreview/internal/model"
)

// Port of vendors/base.py — network math and service atoms.

var byteUnits = map[string]float64{
	"B": 1, "kB": 1e3, "KB": 1e3, "MB": 1e6, "GB": 1e9, "TB": 1e12, "PB": 1e15,
}

var bytesRe = regexp.MustCompile(`^\s*([0-9.]+)\s*([kKMGTP]?B)\s*$`)

// ParseBytes parses "1.5 GB" style counters; nil == Python None.
func ParseBytes(text string) *float64 {
	m := bytesRe.FindStringSubmatch(text)
	if m == nil {
		return nil
	}
	v, err := strconv.ParseFloat(m[1], 64)
	if err != nil {
		return nil
	}
	u, ok := byteUnits[m[2]]
	if !ok {
		return nil
	}
	r := v * u
	return &r
}

// sameVersion mirrors Python's `a.version == b.version` (32 vs 128 bit).
func sameVersion(a, b netip.Prefix) bool {
	return a.Addr().BitLen() == b.Addr().BitLen()
}

// Overlaps is base.py overlaps().
func Overlaps(a, b []netip.Prefix) bool {
	for _, x := range a {
		for _, y := range b {
			if sameVersion(x, y) && x.Overlaps(y) {
				return true
			}
		}
	}
	return false
}

// Collapse is base.py collapse(): keep IPv4 only, sort, merge adjacent/sibling
// prefixes (and dedupe), like ipaddress.collapse_addresses.
func Collapse(ps []netip.Prefix) []netip.Prefix {
	var v4 []netip.Prefix
	for _, p := range ps {
		if p.Addr().BitLen() == 32 {
			v4 = append(v4, p.Masked())
		}
	}
	sort.Slice(v4, func(i, j int) bool {
		a, b := v4[i].Addr(), v4[j].Addr()
		if c := a.Compare(b); c != 0 {
			return c < 0
		}
		return v4[i].Bits() < v4[j].Bits()
	})
	var out []netip.Prefix
	for _, p := range v4 {
		if len(out) > 0 && out[len(out)-1].Bits() <= p.Bits() && out[len(out)-1].Contains(p.Addr()) {
			continue // duplicate of, or contained in, the previous prefix
		}
		for len(out) > 0 {
			last := out[len(out)-1]
			if parent, ok := mergeable(last, p); ok {
				out = out[:len(out)-1]
				p = parent
			} else {
				break
			}
		}
		out = append(out, p)
	}
	return out
}

// mergeable reports whether a and b are the two halves of one supernet.
func mergeable(a, b netip.Prefix) (netip.Prefix, bool) {
	if a.Bits() == 0 || a.Bits() != b.Bits() {
		return netip.Prefix{}, false
	}
	pa := netip.PrefixFrom(a.Addr(), a.Bits()-1).Masked()
	pb := netip.PrefixFrom(b.Addr(), b.Bits()-1).Masked()
	if pa != pb {
		return netip.Prefix{}, false
	}
	return pa, true
}

// Intersect is base.py intersect(): for each overlapping pair take the more
// specific prefix, then collapse.
func Intersect(a, b []netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	for _, x := range a {
		for _, y := range b {
			if sameVersion(x, y) && x.Overlaps(y) {
				if x.Bits() >= y.Bits() {
					out = append(out, x)
				} else {
					out = append(out, y)
				}
			}
		}
	}
	return Collapse(out)
}

// IntersectAtoms is base.py intersect_atoms(). nil result == Python None.
func IntersectAtoms(a, b []Atom) []Atom {
	if a == nil || b == nil {
		return nil
	}
	set := map[Atom]struct{}{}
	for _, x := range a {
		for _, y := range b {
			switch {
			case x.Proto == "any":
				set[y] = struct{}{}
			case y.Proto == "any":
				set[x] = struct{}{}
			case x.Proto == y.Proto && max(x.Lo, y.Lo) <= min(x.Hi, y.Hi):
				set[Atom{x.Proto, max(x.Lo, y.Lo), min(x.Hi, y.Hi)}] = struct{}{}
			}
		}
	}
	out := make([]Atom, 0, len(set))
	for a := range set {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Proto != out[j].Proto {
			return out[i].Proto < out[j].Proto
		}
		if out[i].Lo != out[j].Lo {
			return out[i].Lo < out[j].Lo
		}
		return out[i].Hi < out[j].Hi
	})
	return out
}

// AtomsText is base.py atoms_text(). nil atoms == Python None (unknown).
func AtomsText(atoms []Atom) string {
	if atoms == nil {
		return "unknown (service definition not in export)"
	}
	for _, a := range atoms {
		if a.Proto == "any" {
			return "any service"
		}
	}
	type group struct {
		label string
		vals  []string
	}
	var order []string
	by := map[string]*group{}
	for _, a := range atoms {
		label := strings.ToUpper(a.Proto)
		switch a.Proto {
		case "icmp":
			label = "ICMP type"
		case "icmp6":
			label = "ICMP6 type"
		case "ip":
			label = "IP protocol"
		}
		v := strconv.Itoa(a.Lo)
		if a.Lo != a.Hi {
			v = fmt.Sprintf("%d-%d", a.Lo, a.Hi)
		}
		g, ok := by[label]
		if !ok {
			g = &group{label: label}
			by[label] = g
			order = append(order, label)
		}
		g.vals = append(g.vals, v)
	}
	parts := make([]string, 0, len(order))
	for _, l := range order {
		parts = append(parts, l+" "+strings.Join(by[l].vals, ", "))
	}
	return strings.Join(parts, "; ")
}

// PolicyAtoms is base.py policy_atoms(). nil == unknown (Python None),
// empty non-nil == no services.
func PolicyAtoms(ctx *Ctx, p model.Policy) []Atom {
	out := []Atom{}
	for _, s := range p.Service {
		a, ok := ctx.Obj.ServiceAtoms(s)
		if !ok {
			return nil
		}
		out = append(out, a...)
	}
	return out
}

// PolicyNets is base.py policy_nets().
func PolicyNets(ctx *Ctx, names []string) []netip.Prefix {
	var nets []netip.Prefix
	for _, n := range names {
		nets = append(nets, ctx.Obj.Nets(n)...)
	}
	return Collapse(nets)
}

// ZoneNets is base.py zone_nets().
func ZoneNets(ctx *Ctx, z string) []netip.Prefix {
	zone := ctx.Zones[z]
	if zone == nil {
		return nil
	}
	var nets []netip.Prefix
	for _, s := range zone.Subnets {
		nets = append(nets, s.Nets...)
	}
	return Collapse(nets)
}

func addrToU32(a netip.Addr) uint32 {
	b := a.Unmap().As4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

func u32ToAddr(v uint32) netip.Addr {
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

// ToRanges is base.py to_ranges(): merge adjacent networks into (lo, hi).
func ToRanges(nets []netip.Prefix) [][2]uint32 {
	var ranges [][2]uint32
	for _, n := range Collapse(nets) {
		lo := addrToU32(n.Addr())
		hi := uint32(0xFFFFFFFF)
		if b := n.Bits(); b > 0 {
			hi = lo | ((uint32(1) << (32 - b)) - 1)
		}
		if len(ranges) > 0 && uint64(ranges[len(ranges)-1][1])+1 == uint64(lo) {
			ranges[len(ranges)-1][1] = hi
		} else {
			ranges = append(ranges, [2]uint32{lo, hi})
		}
	}
	return ranges
}

// SummarizeRange splits [lo, hi] into the minimal set of prefixes
// (ipaddress.summarize_address_range).
// RangeNets summarises the inclusive IPv4 range a..b into prefixes. The
// endpoints may come in either order. It reports false when either endpoint is
// invalid or not IPv4 (callers skip the entry instead of panicking on As4).
func RangeNets(a, b netip.Addr) ([]netip.Prefix, bool) {
	if !a.IsValid() || !b.IsValid() {
		return nil, false
	}
	a, b = a.Unmap(), b.Unmap()
	if !a.Is4() || !b.Is4() {
		return nil, false
	}
	lo, hi := addrToU32(a), addrToU32(b)
	if lo > hi {
		lo, hi = hi, lo
	}
	return SummarizeRange(lo, hi), true
}

func SummarizeRange(lo, hi uint32) []netip.Prefix {
	var out []netip.Prefix
	l, h := uint64(lo), uint64(hi)
	for l <= h {
		maxSize := uint(32)
		if l != 0 {
			maxSize = uint(bits.TrailingZeros64(l))
		}
		for maxSize > 0 && uint64(1)<<maxSize > h-l+1 {
			maxSize--
		}
		out = append(out, netip.PrefixFrom(u32ToAddr(uint32(l)), int(32-maxSize)))
		l += uint64(1) << maxSize
	}
	return out
}

// Labeler turns net lists into labelled ranges for one context. The index of
// address objects that cover exactly one range is built once, on first use,
// instead of re-collapsing every address object for every label call.
type Labeler struct {
	ctx   *Ctx
	exact map[[2]uint32][]string
	built bool
}

// NewLabeler returns a Labeler for ctx (the index is built lazily).
func NewLabeler(ctx *Ctx) *Labeler { return &Labeler{ctx: ctx} }

func (l *Labeler) index() {
	if l.built {
		return
	}
	l.built = true
	l.exact = map[[2]uint32][]string{}
	for _, name := range l.ctx.Obj.Addr().Order {
		r := ToRanges(l.ctx.Obj.Nets(name))
		if len(r) == 1 && r[0] != [2]uint32{0, 0xFFFFFFFF} {
			l.exact[r[0]] = append(l.exact[r[0]], name)
		}
	}
}

// Label is base.py label_nets().
func (l *Labeler) Label(nets []netip.Prefix) []model.NetLabel {
	l.index()
	out := []model.NetLabel{}
	for _, rng := range ToRanges(nets) {
		cidrs := SummarizeRange(rng[0], rng[1])
		var text string
		if len(cidrs) == 1 {
			text = cidrs[0].String()
		} else {
			text = u32ToAddr(rng[0]).String() + " – " + u32ToAddr(rng[1]).String()
		}
		text = strings.TrimSuffix(text, "/32")
		names := append([]string{}, l.exact[rng]...)
		sort.SliceStable(names, func(i, j int) bool {
			ci, cj := strings.Contains(names[i], "address"), strings.Contains(names[j], "address")
			if ci != cj {
				return ci // names containing "address" sort first (Python key)
			}
			return len(names[i]) < len(names[j])
		})
		out = append(out, model.NetLabel{CIDR: text, Names: nz(names)})
	}
	return out
}

// LabelNets is base.py label_nets() for a one-off call; loops that label many
// net lists of the same context should share a Labeler.
func LabelNets(ctx *Ctx, nets []netip.Prefix) []model.NetLabel {
	return NewLabeler(ctx).Label(nets)
}
