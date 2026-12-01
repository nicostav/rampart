package fwanalysis

import (
	"slices"
	"sort"

	"fwreview/internal/model"
)

// Cross-site facts collected while paths are computed. The audit turns them
// into findings (see audit.RunCross); fwanalysis stays free of any policy.

// PairAtoms is the union of the services that pass end to end between one
// outbound policy on FromSite and one inbound policy on ToSite.
type PairAtoms struct {
	FromSite, ToSite string
	Out, In          model.PolRef
	Atoms            []Atom // nil == unknown
}

// PartialRule is an outbound policy that is paired with the peer, yet part of
// the services it allows can never pass because the peer's matching inbound
// policies do not accept them.
type PartialRule struct {
	Site, PeerSite string
	Policy         model.PolRef
	Left           []Atom
	Via            []model.PolRef // the peer policies it does pair with
	// Inbound: Policy is an inbound rule that accepts more than the peer's
	// matching outbound policies ever send (otherwise: an outbound rule that
	// allows more than the peer's inbound policies accept)
	Inbound bool
}

// CrossLink is one linked tunnel pair (both ends carry the other's networks).
type CrossLink struct {
	SiteA, SiteB        string
	TunnelA, TunnelB    string
	Phase1A, Phase1B    string // vpn.ipsec entry names ("" when unknown)
	SelectorsMatchExact bool
}

// CrossInfo is everything cross-site checks need.
type CrossInfo struct {
	Pairs   []PairAtoms
	Partial []PartialRule
	Links   []CrossLink
	// VPN is each site's vpn section (site id -> data), to read phase 1/2
	// settings of a link's tunnels
	VPN map[string]*model.VPN
}

// SubtractAtoms returns what is left of a after removing b (same protocol,
// port ranges). A "any" atom in b removes everything; "any" in a is returned
// untouched unless b has "any" too.
func SubtractAtoms(a, b []Atom) []Atom {
	for _, y := range b {
		if y.Proto == "any" {
			return nil
		}
	}
	var out []Atom
	for _, x := range a {
		if x.Proto == "any" {
			out = append(out, x)
			continue
		}
		segs := [][2]int{{x.Lo, x.Hi}}
		for _, y := range b {
			if y.Proto != x.Proto {
				continue
			}
			var next [][2]int
			for _, s := range segs {
				if y.Hi < s[0] || y.Lo > s[1] {
					next = append(next, s)
					continue
				}
				if y.Lo > s[0] {
					next = append(next, [2]int{s[0], y.Lo - 1})
				}
				if y.Hi < s[1] {
					next = append(next, [2]int{y.Hi + 1, s[1]})
				}
			}
			segs = next
		}
		for _, s := range segs {
			out = append(out, Atom{x.Proto, s[0], s[1]})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Proto != out[j].Proto {
			return out[i].Proto < out[j].Proto
		}
		return out[i].Lo < out[j].Lo
	})
	return out
}

// crossCollector gathers CrossInfo during ComputePaths.
type crossCollector struct {
	info  *CrossInfo
	pairs map[[4]string]*PairAtoms
}

func newCrossCollector(info *CrossInfo) *crossCollector {
	if info == nil {
		return nil
	}
	return &crossCollector{info: info, pairs: map[[4]string]*PairAtoms{}}
}

func (c *crossCollector) addPair(x, y string, out, in model.PolRef, atoms []Atom) {
	if c == nil {
		return
	}
	k := [4]string{x, out.ID, y, in.ID}
	p := c.pairs[k]
	if p == nil {
		p = &PairAtoms{FromSite: x, ToSite: y, Out: out, In: in, Atoms: []Atom{}}
		c.pairs[k] = p
	}
	if atoms == nil || p.Atoms == nil {
		p.Atoms = nil
		return
	}
	p.Atoms = append(p.Atoms, atoms...)
}

// finish writes the aggregated pairs (stable order) into the info.
func (c *crossCollector) finish() {
	if c == nil {
		return
	}
	keys := make([][4]string, 0, len(c.pairs))
	for k := range c.pairs {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b [4]string) int {
		for i := range a {
			if a[i] != b[i] {
				if a[i] < b[i] {
					return -1
				}
				return 1
			}
		}
		return 0
	})
	c.info.Pairs = c.info.Pairs[:0]
	for _, k := range keys {
		c.info.Pairs = append(c.info.Pairs, *c.pairs[k])
	}
}
