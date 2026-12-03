package fwanalysis

import (
	"net/netip"
	"reflect"
	"testing"

	"fwreview/internal/model"
)

func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }

func TestParseBytes(t *testing.T) {
	cases := map[string]float64{"1 B": 1, "10kB": 1e4, "2 MB": 2e6, "1.5 GB": 1.5e9, "3TB": 3e12, "0 B": 0}
	for in, want := range cases {
		got := ParseBytes(in)
		if got == nil || *got != want {
			t.Errorf("ParseBytes(%q) = %v, want %v", in, got, want)
		}
	}
	for _, in := range []string{"", "abc", "12 XB"} {
		if got := ParseBytes(in); got != nil {
			t.Errorf("ParseBytes(%q) = %v, want nil", in, *got)
		}
	}
}

func TestCollapse(t *testing.T) {
	// merge chain + dedupe + IPv6 filtered out (Python keeps only version 4)
	got := Collapse([]netip.Prefix{pfx("10.0.1.0/24"), pfx("10.0.0.0/24"), pfx("10.0.0.0/24"), pfx("2001:db8::/32"), pfx("10.0.2.0/24"), pfx("192.168.0.0/16")})
	want := []netip.Prefix{pfx("10.0.0.0/23"), pfx("10.0.2.0/24"), pfx("192.168.0.0/16")}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Collapse = %v, want %v", got, want)
	}
}

func TestIntersect(t *testing.T) {
	got := Intersect([]netip.Prefix{pfx("10.0.0.0/8")}, []netip.Prefix{pfx("10.1.0.0/16"), pfx("172.16.0.0/12")})
	want := []netip.Prefix{pfx("10.1.0.0/16")}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Intersect = %v, want %v", got, want)
	}
}

func TestIntersectAtoms(t *testing.T) {
	if got := IntersectAtoms(nil, []Atom{{"tcp", 80, 80}}); got != nil {
		t.Errorf("nil atoms must stay nil (unknown), got %v", got)
	}
	got := IntersectAtoms(
		[]Atom{{"tcp", 80, 90}, {"udp", 53, 53}},
		[]Atom{{"tcp", 85, 100}, {"any", 0, 0}},
	)
	// verified against Python vendors.base.intersect_atoms
	want := []Atom{{"tcp", 80, 90}, {"tcp", 85, 90}, {"udp", 53, 53}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("IntersectAtoms = %v, want %v", got, want)
	}
	if got := IntersectAtoms([]Atom{{"tcp", 1, 10}}, []Atom{{"tcp", 20, 30}}); got == nil || len(got) != 0 {
		t.Errorf("disjoint = %v, want empty non-nil", got)
	}
}

func TestAtomsText(t *testing.T) {
	if got := AtomsText(nil); got != "unknown (service definition not in export)" {
		t.Errorf("nil -> %q", got)
	}
	if got := AtomsText([]Atom{{"any", 0, 0}}); got != "any service" {
		t.Errorf("any -> %q", got)
	}
	got := AtomsText([]Atom{{"tcp", 443, 443}, {"tcp", 80, 90}, {"icmp", 8, 8}})
	want := "TCP 443, 80-90; ICMP type 8"
	if got != want {
		t.Errorf("AtomsText = %q, want %q", got, want)
	}
}

func TestToRangesAndSummarize(t *testing.T) {
	got := ToRanges([]netip.Prefix{pfx("10.0.0.0/25"), pfx("10.0.0.128/25"), pfx("10.0.1.5/32")})
	want := [][2]uint32{{0x0A000000, 0x0A0000FF}, {0x0A000105, 0x0A000105}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ToRanges = %x, want %x", got, want)
	}
	s := SummarizeRange(0x0A000000, 0x0A0000FF)
	if len(s) != 1 || s[0] != pfx("10.0.0.0/24") {
		t.Errorf("SummarizeRange = %v", s)
	}
	s = SummarizeRange(0x0A000001, 0x0A000105)
	// verified against Python ipaddress.summarize_address_range(10.0.0.1, 10.0.1.5)
	wantS := []netip.Prefix{pfx("10.0.0.1/32"), pfx("10.0.0.2/31"), pfx("10.0.0.4/30"), pfx("10.0.0.8/29"), pfx("10.0.0.16/28"), pfx("10.0.0.32/27"), pfx("10.0.0.64/26"), pfx("10.0.0.128/25"), pfx("10.0.1.0/30"), pfx("10.0.1.4/31")}
	if !reflect.DeepEqual(s, wantS) {
		t.Errorf("SummarizeRange = %v, want %v", s, wantS)
	}
}

// fakeObjects implements Objects for LabelNets/Summarize tests.
type fakeObjects struct {
	addrs map[string][]netip.Prefix
	order []string
	svcs  map[string][]Atom
}

func (f *fakeObjects) DescribeAddress(name string) any { return nil }
func (f *fakeObjects) Resolve(name string) []Resolved  { return nil }
func (f *fakeObjects) Nets(name string) []netip.Prefix { return f.addrs[name] }
func (f *fakeObjects) ServiceAtoms(name string) ([]Atom, bool) {
	a, ok := f.svcs[name]
	return a, ok
}
func (f *fakeObjects) DescribeService(name string) model.Service { return model.Service{Name: name} }
func (f *fakeObjects) Addr() AddrCatalog {
	m := map[string]model.Address{}
	for _, n := range f.order {
		m[n] = model.Address{Name: n}
	}
	return AddrCatalog{Order: f.order, M: m}
}

func TestLabelNets(t *testing.T) {
	obj := &fakeObjects{
		addrs: map[string][]netip.Prefix{
			"LAN-NETS":    {pfx("10.10.0.0/24")},
			"address-obj": {pfx("10.10.0.0/24")},
			"all":         {pfx("0.0.0.0/0")},
		},
		order: []string{"LAN-NETS", "address-obj", "all"},
		svcs:  map[string][]Atom{},
	}
	ctx := &Ctx{Obj: obj, Zones: map[string]*ZoneCtx{}}
	got := LabelNets(ctx, []netip.Prefix{pfx("10.10.0.0/24")})
	if len(got) != 1 || got[0].CIDR != "10.10.0.0/24" {
		t.Fatalf("LabelNets = %+v", got)
	}
	// "address" substring sorts first, then by length (stable otherwise)
	if !reflect.DeepEqual(got[0].Names, []string{"address-obj", "LAN-NETS"}) {
		t.Errorf("names = %v", got[0].Names)
	}
	// /32 is stripped; ranges use an en dash
	got = LabelNets(ctx, []netip.Prefix{pfx("10.0.0.5/32")})
	if got[0].CIDR != "10.0.0.5" {
		t.Errorf("host cidr = %q", got[0].CIDR)
	}
	got = LabelNets(ctx, []netip.Prefix{pfx("10.0.0.1/32"), pfx("10.0.0.2/32")})
	if got[0].CIDR != "10.0.0.1 – 10.0.0.2" {
		t.Errorf("range cidr = %q", got[0].CIDR)
	}
}

func TestSummarize(t *testing.T) {
	p := model.Policy{
		Action: "accept", Srcaddr: []string{"all"}, Dstaddr: []string{"all"},
		Srcintf: []string{"(any)"}, Dstintf: []string{"router"}, Service: []string{"ALL"},
		Nat: "disable", Groups: []string{}, Users: []string{},
	}
	want := "Allow any address in (any) to reach any address in router on any service."
	if got := Summarize(p); got != want {
		t.Errorf("Summarize = %q, want %q", got, want)
	}
	p.Nat = "enable"
	p.Poolname = []string{"Internet NAT"}
	want = "Allow any address in (any) to reach any address in router on any service, source NAT to Internet NAT."
	if got := Summarize(p); got != want {
		t.Errorf("Summarize = %q, want %q", got, want)
	}
}

// P-2: a prefix contained in another is absorbed, duplicates collapse to one.
func TestCollapseAbsorbsContained(t *testing.T) {
	got := Collapse([]netip.Prefix{pfx("10.1.0.0/16"), pfx("10.0.0.0/8"), pfx("10.0.0.0/8"), pfx("10.2.3.4/32"), pfx("192.168.0.0/25"), pfx("192.168.0.128/25")})
	want := []netip.Prefix{pfx("10.0.0.0/8"), pfx("192.168.0.0/24")}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("Collapse = %v, want %v", got, want)
	}
}
