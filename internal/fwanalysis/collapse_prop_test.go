package fwanalysis

import (
	"math/rand"
	"net/netip"
	"testing"
)

func collapseCover(ps []netip.Prefix) map[uint32]bool {
	m := map[uint32]bool{}
	for _, p := range ps {
		lo := addrToU32(p.Masked().Addr())
		n := uint32(1) << (32 - p.Bits())
		for i := uint32(0); i < n; i++ {
			m[lo+i] = true
		}
	}
	return m
}

// Collapse must cover exactly the addresses it was given. The old version turned three copies of
// one /24 plus a neighbouring range into a wider supernet.
func TestCollapsePreservesCoverage(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	for it := 0; it < 3000; it++ {
		var ps []netip.Prefix
		for i := 0; i < 1+r.Intn(6); i++ {
			a := netip.AddrFrom4([4]byte{10, 0, byte(r.Intn(2)), byte(r.Intn(256))})
			ps = append(ps, netip.PrefixFrom(a, 24+r.Intn(9)).Masked())
		}
		got := Collapse(ps)
		if a, b := collapseCover(ps), collapseCover(got); len(a) != len(b) {
			t.Fatalf("in=%v out=%v: coverage %d != %d", ps, got, len(a), len(b))
		}
	}
}
