package fwanalysis

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"testing"

	"fwreview/internal/model"
)

// bigPair builds two sites joined by one tunnel with nOut outbound policies
// on x and nIn inbound policies on y, nObj address objects each, and several
// zones per policy, so ComputePaths has real work to do.
func bigPair(nOut, nIn, nObj int) (cx, cy *Ctx) {
	mk := func(side int) (*fakeObjects, []string) {
		addrs := map[string][]netip.Prefix{"all": {pfx("0.0.0.0/0")}}
		order := []string{}
		for i := 0; i < nObj; i++ {
			n := fmt.Sprintf("o%d", i)
			addrs[n] = []netip.Prefix{pfx(fmt.Sprintf("10.%d.%d.0/24", 10*side+i%10, i%50))}
			order = append(order, n)
		}
		order = append(order, "all")
		svcs := map[string][]Atom{"ALL": {{"any", 0, 0}}}
		for i := 0; i < 6; i++ {
			svcs[fmt.Sprintf("s%d", i)] = []Atom{{"tcp", 80 + i, 80 + i}}
		}
		return &fakeObjects{addrs: addrs, order: order, svcs: svcs}, order
	}
	ox, _ := mk(0)
	oy, _ := mk(0)
	zones := func(prefix string) map[string]*ZoneCtx {
		m := map[string]*ZoneCtx{}
		for i := 0; i < 6; i++ {
			n := fmt.Sprintf("%s%d", prefix, i)
			m[n] = &ZoneCtx{Zone: &model.Zone{Name: n}, Subnets: []SubnetNets{{Nets: []netip.Prefix{pfx(fmt.Sprintf("10.%d.0.0/16", i))}}}}
		}
		return m
	}
	tun := func(name string) Tunnel {
		return Tunnel{Name: name, Local: []netip.Prefix{pfx("10.0.0.0/8")}, Remote: []netip.Prefix{pfx("10.0.0.0/8")}}
	}
	cx = &Ctx{Obj: ox, Zones: zones("x"), Tunnels: []Tunnel{tun("tx")}}
	cy = &Ctx{Obj: oy, Zones: zones("y"), Tunnels: []Tunnel{tun("ty")}}
	svc := func(i int) []string {
		if i%3 == 0 {
			return []string{"ALL"}
		}
		return []string{fmt.Sprintf("s%d", i%6), fmt.Sprintf("s%d", (i+1)%6)}
	}
	for i := 0; i < nOut; i++ {
		cx.Policies = append(cx.Policies, model.Policy{
			Seq: i + 1, ID: fmt.Sprint(i + 1), Action: "accept", Status: "enable", Logtraffic: "all",
			Srcintf: []string{fmt.Sprintf("x%d", i%6), fmt.Sprintf("x%d", (i+1)%6)}, Dstintf: []string{"tx"},
			Srcaddr: []string{fmt.Sprintf("o%d", i%nObj), "o1"}, Dstaddr: []string{fmt.Sprintf("o%d", (i*7)%nObj), "all"}, Service: svc(i),
		})
	}
	for i := 0; i < nIn; i++ {
		cy.Policies = append(cy.Policies, model.Policy{
			Seq: i + 1, ID: fmt.Sprint(i + 1), Action: "accept", Status: "enable", Logtraffic: "all",
			Srcintf: []string{"ty"}, Dstintf: []string{fmt.Sprintf("y%d", i%6), fmt.Sprintf("y%d", (i+2)%6)},
			Srcaddr: []string{"all"}, Dstaddr: []string{fmt.Sprintf("o%d", (i*3)%nObj), "all"}, Service: svc(i + 1),
		})
	}
	return cx, cy
}

// TestComputePathsFingerprint pins the exact output of ComputePaths on a
// synthetic pair so refactors of the hot loops cannot change results.
func TestComputePathsFingerprint(t *testing.T) {
	cx, cy := bigPair(40, 40, 60)
	paths, lonely := ComputePaths("X", cx, "tx", "Y", cy, "ty")
	if len(paths) < 100 {
		t.Fatalf("fixture too small: %d paths", len(paths))
	}
	b, _ := json.Marshal(struct {
		P []model.Path
		L []model.OneSided
	}{paths, lonely})
	sum := sha256.Sum256(b)
	if got := hex.EncodeToString(sum[:]); got != pathsFingerprint {
		t.Fatalf("ComputePaths output changed: %s (%d paths, %d lonely)", got, len(paths), len(lonely))
	}
}

func BenchmarkComputePaths(b *testing.B) {
	cx, cy := bigPair(150, 150, 400)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ComputePaths("X", cx, "tx", "Y", cy, "ty")
	}
}

func TestComputePathsCap(t *testing.T) {
	old := MaxPaths
	MaxPaths = 25
	t.Cleanup(func() { MaxPaths = old })
	cx, cy := bigPair(40, 40, 60)
	paths, _ := ComputePaths("X", cx, "tx", "Y", cy, "ty")
	if len(paths) != 25 {
		t.Fatalf("paths = %d, want the cap (25)", len(paths))
	}
}

func TestLabelerMatchesLabelNets(t *testing.T) {
	cx, _ := bigPair(1, 1, 80)
	l := NewLabeler(cx)
	for _, nets := range [][]netip.Prefix{
		{pfx("10.0.0.0/24")}, {pfx("10.1.1.0/24"), pfx("10.2.2.0/24")}, {pfx("10.0.0.5/32")}, nil,
	} {
		a, b := l.Label(nets), LabelNets(cx, nets)
		if fmt.Sprint(a) != fmt.Sprint(b) {
			t.Errorf("Labeler %v != LabelNets %v", a, b)
		}
	}
}
