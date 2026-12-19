package fwanalysis

import (
	"math/bits"
	"net/netip"
	"sort"
)

// Family-agnostic network math (IPv4 and IPv6 behind one API).
//
// The long-standing helpers in nets.go (Collapse, Intersect, RangeNets, ToRanges,
// Labeler) stay IPv4-only on purpose: the analysis (paths, trace, shadow check,
// audit) is IPv4 and must not see IPv6 prefixes before it can reason about them.
// The *All variants here work on both families; IPv4 prefixes sort before IPv6
// ones. Callers opt in explicitly.

// IsV4 reports whether the prefix is IPv4 (an IPv4-mapped IPv6 prefix is not).
func IsV4(p netip.Prefix) bool { return p.Addr().Is4() }

// CollapseAll sorts the prefixes (IPv4 first), drops duplicates and contained
// prefixes and merges sibling halves into their supernet, like
// ipaddress.collapse_addresses, for both families.
func CollapseAll(ps []netip.Prefix) []netip.Prefix {
	all := make([]netip.Prefix, 0, len(ps))
	for _, p := range ps {
		if p.IsValid() {
			all = append(all, p.Masked())
		}
	}
	sort.Slice(all, func(i, j int) bool {
		a, b := all[i].Addr(), all[j].Addr()
		if c := a.Compare(b); c != 0 {
			return c < 0
		}
		return all[i].Bits() < all[j].Bits()
	})
	var out []netip.Prefix
	for _, p := range all {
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

// IntersectAll is Intersect for both families: for each overlapping pair of the
// same family take the more specific prefix, then collapse.
func IntersectAll(a, b []netip.Prefix) []netip.Prefix {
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
	return CollapseAll(out)
}

// SubtractAll returns the addresses of a that are not in b, as collapsed
// prefixes. Families never interact.
func SubtractAll(a, b []netip.Prefix) []netip.Prefix {
	b = CollapseAll(b)
	var out []netip.Prefix
	for _, x := range CollapseAll(a) {
		out = append(out, subtractPrefix(x, b)...)
	}
	return CollapseAll(out)
}

func subtractPrefix(x netip.Prefix, bs []netip.Prefix) []netip.Prefix {
	hit := false
	for _, y := range bs {
		if !sameVersion(x, y) || !x.Overlaps(y) {
			continue
		}
		if y.Bits() <= x.Bits() {
			return nil // y covers all of x
		}
		hit = true
	}
	if !hit {
		return []netip.Prefix{x}
	}
	// some y lies strictly inside x: split x into its two halves and recurse
	n := x.Bits() + 1
	lo := netip.PrefixFrom(x.Addr(), n)
	hi := netip.PrefixFrom(fromU128(toU128(x.Addr()).setBit(n-1, x.Addr().BitLen()), x.Addr().Is4()), n)
	return append(subtractPrefix(lo, bs), subtractPrefix(hi, bs)...)
}

// AddrRange is an inclusive address range of one family.
type AddrRange struct{ Lo, Hi netip.Addr }

// ToAddrRanges is ToRanges for both families: the collapsed prefixes with
// adjacent ones merged into ranges.
func ToAddrRanges(ps []netip.Prefix) []AddrRange {
	var out []AddrRange
	for _, p := range CollapseAll(ps) {
		lo, hi := p.Addr(), lastAddr(p)
		if n := len(out); n > 0 && out[n-1].Hi.BitLen() == hi.BitLen() && next(out[n-1].Hi) == lo {
			out[n-1].Hi = hi
		} else {
			out = append(out, AddrRange{lo, hi})
		}
	}
	return out
}

// SummarizeAddrRange splits the inclusive range lo..hi (either order, same
// family) into the minimal set of prefixes. It reports false for invalid or
// mixed-family endpoints.
func SummarizeAddrRange(lo, hi netip.Addr) ([]netip.Prefix, bool) {
	if !lo.IsValid() || !hi.IsValid() {
		return nil, false
	}
	lo, hi = lo.Unmap(), hi.Unmap()
	if lo.Is4() != hi.Is4() {
		return nil, false
	}
	if hi.Less(lo) {
		lo, hi = hi, lo
	}
	width := lo.BitLen()
	is4 := lo.Is4()
	l, h := toU128(lo), toU128(hi)
	var out []netip.Prefix
	for {
		// biggest block that starts at l (alignment) and stays inside l..h
		size := l.trailingZeros(width)
		if f := h.sub(l).floorLog2Plus1(); f < size {
			size = f
		}
		out = append(out, netip.PrefixFrom(fromU128(l, is4), width-size))
		end := l.addPow2(size)
		if end.carry { // ran past the top of the address space: l..h is covered
			break
		}
		if l = end.v; l.cmp(h) > 0 {
			break
		}
	}
	return out, true
}

// RangeNetsAll is RangeNets for both families.
func RangeNetsAll(a, b netip.Addr) ([]netip.Prefix, bool) { return SummarizeAddrRange(a, b) }

func lastAddr(p netip.Prefix) netip.Addr {
	a := toU128(p.Addr())
	host := p.Addr().BitLen() - p.Bits()
	return fromU128(a.orLowBits(host), p.Addr().Is4())
}

func next(a netip.Addr) netip.Addr { return a.Next() }

// u128 is an unsigned 128-bit integer; IPv4 addresses live in the low 32 bits.
type u128 struct{ hi, lo uint64 }

func toU128(a netip.Addr) u128 {
	if a.Is4() {
		b := a.As4()
		return u128{lo: uint64(b[0])<<24 | uint64(b[1])<<16 | uint64(b[2])<<8 | uint64(b[3])}
	}
	b := a.As16()
	var u u128
	for i := 0; i < 8; i++ {
		u.hi = u.hi<<8 | uint64(b[i])
		u.lo = u.lo<<8 | uint64(b[8+i])
	}
	return u
}

func fromU128(u u128, is4 bool) netip.Addr {
	if is4 {
		return netip.AddrFrom4([4]byte{byte(u.lo >> 24), byte(u.lo >> 16), byte(u.lo >> 8), byte(u.lo)})
	}
	var b [16]byte
	for i := 7; i >= 0; i-- {
		b[i] = byte(u.hi >> (8 * (7 - i)))
		b[8+i] = byte(u.lo >> (8 * (7 - i)))
	}
	return netip.AddrFrom16(b)
}

func (a u128) cmp(b u128) int {
	switch {
	case a.hi != b.hi:
		if a.hi < b.hi {
			return -1
		}
		return 1
	case a.lo != b.lo:
		if a.lo < b.lo {
			return -1
		}
		return 1
	}
	return 0
}

// sub returns a-b for a >= b.
func (a u128) sub(b u128) u128 {
	lo, borrow := bits.Sub64(a.lo, b.lo, 0)
	hi, _ := bits.Sub64(a.hi, b.hi, borrow)
	return u128{hi, lo}
}

// setBit sets bit i of a width-bit address, counted from the most significant
// bit (i = 0).
func (a u128) setBit(i, width int) u128 {
	pos := uint(width - 1 - i) // from the least significant end
	if pos < 64 {
		a.lo |= 1 << pos
	} else {
		a.hi |= 1 << (pos - 64)
	}
	return a
}

// orLowBits sets the n least significant bits.
func (a u128) orLowBits(n int) u128 {
	switch {
	case n <= 0:
	case n < 64:
		a.lo |= 1<<uint(n) - 1
	case n == 64:
		a.lo = ^uint64(0)
	case n < 128:
		a.lo = ^uint64(0)
		a.hi |= 1<<uint(n-64) - 1
	default:
		a.lo, a.hi = ^uint64(0), ^uint64(0)
	}
	return a
}

// trailingZeros counts the trailing zero bits, at most width.
func (a u128) trailingZeros(width int) int {
	n := 0
	if a.lo != 0 {
		n = bits.TrailingZeros64(a.lo)
	} else if a.hi != 0 {
		n = 64 + bits.TrailingZeros64(a.hi)
	} else {
		n = 128
	}
	return min(n, width)
}

// floorLog2Plus1 returns floor(log2(d+1)) for a difference d = hi-lo, i.e. the
// exponent of the largest power of two that is <= the range size d+1.
func (d u128) floorLog2Plus1() int {
	if d.hi == ^uint64(0) && d.lo == ^uint64(0) {
		return 128 // the whole address space, size 2^128
	}
	s := d.addOne()
	if s.hi != 0 {
		return 64 + bits.Len64(s.hi) - 1
	}
	return bits.Len64(s.lo) - 1
}

func (a u128) addOne() u128 {
	lo, c := bits.Add64(a.lo, 1, 0)
	hi, _ := bits.Add64(a.hi, 0, c)
	return u128{hi, lo}
}

type u128Sum struct {
	v     u128
	carry bool
}

// addPow2 returns a + 2^k and whether it overflowed 128 bits.
func (a u128) addPow2(k int) u128Sum {
	var b u128
	switch {
	case k < 64:
		b.lo = 1 << uint(k)
	case k < 128:
		b.hi = 1 << uint(k-64)
	default:
		return u128Sum{a, true}
	}
	lo, c := bits.Add64(a.lo, b.lo, 0)
	hi, c2 := bits.Add64(a.hi, b.hi, c)
	return u128Sum{u128{hi, lo}, c2 != 0}
}

// ZoneNetsAll is ZoneNets for both families (the flow tester uses it; the
// path analysis stays on the IPv4-only ZoneNets).
func ZoneNetsAll(ctx *Ctx, z string) []netip.Prefix {
	zone := ctx.Zones[z]
	if zone == nil {
		return nil
	}
	var nets []netip.Prefix
	for _, s := range zone.Subnets {
		nets = append(nets, s.Nets...)
	}
	return CollapseAll(nets)
}
