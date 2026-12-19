package fwanalysis

import (
	"math/rand"
	"net/netip"
	"slices"
	"testing"
)

// The tests compare the prefix math with brute force on small address spaces:
// every address of 10.0.0.0/24 resp. 2001:db8::/120 is a bit in a set.

type space struct {
	base netip.Prefix
	n    int // addresses: 256 for both test spaces
}

var (
	spaceV4 = space{netip.MustParsePrefix("10.0.0.0/24"), 256}
	spaceV6 = space{netip.MustParsePrefix("2001:db8::/120"), 256}
)

func (s space) addr(i int) netip.Addr {
	if s.base.Addr().Is4() {
		b := s.base.Addr().As4()
		b[3] = byte(i)
		return netip.AddrFrom4(b)
	}
	b := s.base.Addr().As16()
	b[15] = byte(i)
	return netip.AddrFrom16(b)
}

func (s space) randPrefix(r *rand.Rand) netip.Prefix {
	bits := s.base.Bits() + r.Intn(s.base.Addr().BitLen()-s.base.Bits()+1) // base..host
	return netip.PrefixFrom(s.addr(r.Intn(s.n)), bits).Masked()
}

func (s space) covered(ps []netip.Prefix) []bool {
	set := make([]bool, s.n)
	for _, p := range ps {
		for i := range set {
			if p.Contains(s.addr(i)) {
				set[i] = true
			}
		}
	}
	return set
}

// minimalCover is the unique minimal prefix list covering exactly the set.
func (s space) minimalCover(set []bool) []netip.Prefix {
	var rec func(lo, size int) []netip.Prefix
	rec = func(lo, size int) []netip.Prefix {
		all, none := true, true
		for i := lo; i < lo+size; i++ {
			all = all && set[i]
			none = none && !set[i]
		}
		switch {
		case none:
			return nil
		case all:
			bits := s.base.Addr().BitLen() - log2(size)
			return []netip.Prefix{netip.PrefixFrom(s.addr(lo), bits)}
		}
		return append(rec(lo, size/2), rec(lo+size/2, size/2)...)
	}
	return rec(0, s.n)
}

func log2(n int) int {
	k := 0
	for 1<<k < n {
		k++
	}
	return k
}

func randPrefixes(r *rand.Rand, s space, max int) []netip.Prefix {
	var out []netip.Prefix
	for i, n := 0, r.Intn(max+1); i < n; i++ {
		out = append(out, s.randPrefix(r))
	}
	return out
}

func TestCollapseAllMatchesBruteForce(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	for _, s := range []space{spaceV4, spaceV6} {
		for it := 0; it < 500; it++ {
			in := randPrefixes(r, s, 8)
			got := CollapseAll(in)
			want := s.minimalCover(s.covered(in))
			if !slices.Equal(got, want) && !(len(got) == 0 && len(want) == 0) {
				t.Fatalf("%v: CollapseAll(%v) = %v, want %v", s.base, in, got, want)
			}
		}
	}
}

// For IPv4 input the new function must equal the long-standing Collapse, and the
// old one must keep dropping IPv6.
func TestCollapseAllEqualsCollapseOnIPv4(t *testing.T) {
	r := rand.New(rand.NewSource(2))
	wide := space{netip.MustParsePrefix("0.0.0.0/0"), 0}
	for it := 0; it < 2000; it++ {
		var in []netip.Prefix
		for i, n := 0, r.Intn(10); i < n; i++ {
			a := netip.AddrFrom4([4]byte{byte(r.Intn(3) + 9), byte(r.Intn(3)), byte(r.Intn(4)), byte(r.Intn(256))})
			in = append(in, netip.PrefixFrom(a, 8+r.Intn(25))) // unmasked on purpose
		}
		if got, want := CollapseAll(in), Collapse(in); !slices.Equal(got, want) {
			t.Fatalf("CollapseAll(%v) = %v, Collapse = %v", in, got, want)
		}
	}
	_ = wide
	mixed := []netip.Prefix{netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("10.0.0.0/8")}
	if got := Collapse(mixed); len(got) != 1 || got[0].String() != "10.0.0.0/8" {
		t.Errorf("Collapse must stay IPv4-only: %v", got)
	}
	if got := CollapseAll(mixed); len(got) != 2 || got[0].String() != "10.0.0.0/8" || got[1].String() != "2001:db8::/32" {
		t.Errorf("CollapseAll = %v, want IPv4 first then IPv6", got)
	}
}

func TestIntersectAndSubtractAllMatchBruteForce(t *testing.T) {
	r := rand.New(rand.NewSource(3))
	for _, s := range []space{spaceV4, spaceV6} {
		for it := 0; it < 500; it++ {
			a, b := randPrefixes(r, s, 5), randPrefixes(r, s, 5)
			ca, cb := s.covered(a), s.covered(b)
			and, minus := make([]bool, s.n), make([]bool, s.n)
			for i := range ca {
				and[i], minus[i] = ca[i] && cb[i], ca[i] && !cb[i]
			}
			if got, want := s.covered(IntersectAll(a, b)), and; !slices.Equal(got, want) {
				t.Fatalf("%v: IntersectAll(%v,%v) wrong", s.base, a, b)
			}
			sub := SubtractAll(a, b)
			if got := s.covered(sub); !slices.Equal(got, minus) {
				t.Fatalf("%v: SubtractAll(%v,%v) = %v wrong", s.base, a, b, sub)
			}
			if want := s.minimalCover(minus); !slices.Equal(sub, want) && !(len(sub) == 0 && len(want) == 0) {
				t.Fatalf("%v: SubtractAll(%v,%v) = %v, want collapsed %v", s.base, a, b, sub, want)
			}
		}
	}
}

func TestFamiliesDoNotInteract(t *testing.T) {
	v4, v6 := netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")
	if got := IntersectAll([]netip.Prefix{v4}, []netip.Prefix{v6}); len(got) != 0 {
		t.Errorf("IntersectAll across families = %v", got)
	}
	if got := SubtractAll([]netip.Prefix{v4, v6}, []netip.Prefix{v6}); len(got) != 1 || got[0] != v4 {
		t.Errorf("SubtractAll = %v, want only the IPv4 default", got)
	}
}

func TestSummarizeAddrRange(t *testing.T) {
	cases := []struct {
		lo, hi string
		want   []string
	}{
		{"10.0.0.0", "10.0.0.255", []string{"10.0.0.0/24"}},
		{"10.0.0.1", "10.0.0.6", []string{"10.0.0.1/32", "10.0.0.2/31", "10.0.0.4/31", "10.0.0.6/32"}},
		{"0.0.0.0", "255.255.255.255", []string{"0.0.0.0/0"}},
		{"255.255.255.255", "255.255.255.254", []string{"255.255.255.254/31"}}, // reversed
		{"2001:db8::", "2001:db8::ffff", []string{"2001:db8::/112"}},
		{"2001:db8::1", "2001:db8::4", []string{"2001:db8::1/128", "2001:db8::2/127", "2001:db8::4/128"}},
		{"::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", []string{"::/0"}},
		{"ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", []string{"ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe/127"}},
		{"::1", "::1", []string{"::1/128"}},
		{"8000::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", []string{"8000::/1"}},
	}
	for _, c := range cases {
		got, ok := SummarizeAddrRange(netip.MustParseAddr(c.lo), netip.MustParseAddr(c.hi))
		var gs []string
		for _, p := range got {
			gs = append(gs, p.String())
		}
		if !ok || !slices.Equal(gs, c.want) {
			t.Errorf("%s-%s = %v (%v), want %v", c.lo, c.hi, gs, ok, c.want)
		}
	}
	if _, ok := SummarizeAddrRange(netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("::1")); ok {
		t.Error("mixed families accepted")
	}
	if _, ok := SummarizeAddrRange(netip.Addr{}, netip.MustParseAddr("::1")); ok {
		t.Error("invalid address accepted")
	}
}

func TestSummarizeAddrRangeMatchesOldIPv4(t *testing.T) {
	r := rand.New(rand.NewSource(4))
	for it := 0; it < 2000; it++ {
		lo, hi := r.Uint32(), r.Uint32()
		if lo > hi {
			lo, hi = hi, lo
		}
		if it%2 == 0 {
			hi = lo + uint32(r.Intn(1000)) // short ranges, may wrap below
			if hi < lo {
				hi = 0xFFFFFFFF
			}
		}
		want := SummarizeRange(lo, hi)
		got, ok := SummarizeAddrRange(u32ToAddr(lo), u32ToAddr(hi))
		if !ok || !slices.Equal(got, want) {
			t.Fatalf("%v-%v = %v, want %v", u32ToAddr(lo), u32ToAddr(hi), got, want)
		}
	}
}

func TestToAddrRanges(t *testing.T) {
	ps := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/25"), netip.MustParsePrefix("10.0.0.128/26"), netip.MustParsePrefix("10.0.0.192/26"),
		netip.MustParsePrefix("10.0.2.0/24"),
		netip.MustParsePrefix("2001:db8::/33"), netip.MustParsePrefix("2001:db8:8000::/33"),
	}
	got := ToAddrRanges(ps)
	want := []AddrRange{
		{netip.MustParseAddr("10.0.0.0"), netip.MustParseAddr("10.0.0.255")},
		{netip.MustParseAddr("10.0.2.0"), netip.MustParseAddr("10.0.2.255")},
		{netip.MustParseAddr("2001:db8::"), netip.MustParseAddr("2001:db8:ffff:ffff:ffff:ffff:ffff:ffff")},
	}
	if !slices.Equal(got, want) {
		t.Errorf("ToAddrRanges = %v, want %v", got, want)
	}
	// an IPv4 range must not merge into the IPv6 range that follows it
	edge := ToAddrRanges([]netip.Prefix{netip.MustParsePrefix("255.255.255.0/24"), netip.MustParsePrefix("::/128")})
	if len(edge) != 2 {
		t.Errorf("families merged: %v", edge)
	}
}

// FuzzSummarizeAddrRange checks that any range is covered exactly, by
// non-overlapping prefixes that are aligned and sorted, and never panics.
func FuzzSummarizeAddrRange(f *testing.F) {
	f.Add([]byte{10, 0, 0, 1}, []byte{10, 0, 0, 6})
	f.Add(make([]byte, 16), slices.Repeat([]byte{0xff}, 16))
	f.Add(slices.Repeat([]byte{0xff}, 4), make([]byte, 4))
	f.Fuzz(func(t *testing.T, a, b []byte) {
		lo, ok1 := netip.AddrFromSlice(a)
		hi, ok2 := netip.AddrFromSlice(b)
		if !ok1 || !ok2 {
			return
		}
		got, ok := SummarizeAddrRange(lo, hi)
		if lo.Unmap().Is4() != hi.Unmap().Is4() {
			if ok {
				t.Fatal("mixed families accepted")
			}
			return
		}
		lo, hi = lo.Unmap(), hi.Unmap()
		if hi.Less(lo) {
			lo, hi = hi, lo
		}
		if !ok || len(got) == 0 {
			t.Fatalf("no result for %v-%v", lo, hi)
		}
		if got[0].Addr() != lo || lastAddr(got[len(got)-1]) != hi {
			t.Fatalf("%v-%v not covered exactly: %v", lo, hi, got)
		}
		for i, p := range got {
			if p.Masked() != p {
				t.Fatalf("unaligned prefix %v", p)
			}
			if i > 0 && lastAddr(got[i-1]).Next() != p.Addr() {
				t.Fatalf("gap or overlap between %v and %v", got[i-1], p)
			}
		}
	})
}

func TestLabelNetsIPv6(t *testing.T) {
	obj := &fakeObjects{
		addrs: map[string][]netip.Prefix{
			"LAN6": {pfx("2001:db8:1::/64")},
			"all6": {pfx("::/0")},
		},
		order: []string{"LAN6", "all6"},
		svcs:  map[string][]Atom{},
	}
	ctx := &Ctx{Obj: obj, Zones: map[string]*ZoneCtx{}}
	got := LabelNets(ctx, []netip.Prefix{pfx("2001:db8:1::/64"), pfx("10.0.0.1/32")})
	if len(got) != 2 || got[0].CIDR != "10.0.0.1" || got[1].CIDR != "2001:db8:1::/64" || len(got[1].Names) != 1 || got[1].Names[0] != "LAN6" {
		t.Errorf("LabelNets = %+v", got)
	}
	// a host is shown without /128; the whole space never names an object
	got = LabelNets(ctx, []netip.Prefix{pfx("2001:db8::1/128"), pfx("::/0")})
	if got[0].CIDR != "::/0" || len(got[0].Names) != 0 {
		t.Errorf("whole space = %+v", got)
	}
}
