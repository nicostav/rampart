package audit

import (
	"fmt"
	"math/rand"
	"net/netip"
	"strings"
	"testing"

	"fwreview/internal/fwanalysis"
	"fwreview/internal/model"
)

// refPolicyCovers is the pre-optimisation implementation, kept as the
// reference the precomputed version must agree with on every pair.
func refPolicyCovers(ctx *fwanalysis.Ctx, cover, sub model.Policy) bool {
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
				return false
			}
			if len(ctx.Obj.Nets(name)) == 0 {
				return false
			}
		}
		if !netsCover(fwanalysis.PolicyNets(ctx, side.cover), fwanalysis.PolicyNets(ctx, side.sub)) {
			return false
		}
	}
	if !containsAllSvc(cover.Service) {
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

func synthCtx() *fwanalysis.Ctx {
	f := &fakeObjects{addr: map[string][]netip.Prefix{}, svc: map[string][]fwanalysis.Atom{}, svcOK: map[string]bool{}}
	for i := 0; i < 24; i++ {
		f.addr[fmt.Sprintf("n%d", i)] = []netip.Prefix{netip.MustParsePrefix(fmt.Sprintf("10.%d.0.0/%d", i%6, 16+(i%3)*4))}
	}
	f.addr["multi"] = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("192.168.0.0/16")}
	f.svc["ALL"] = []fwanalysis.Atom{{Proto: "any"}}
	f.svcOK["ALL"] = true
	for i := 0; i < 8; i++ {
		n := fmt.Sprintf("s%d", i)
		f.svc[n] = []fwanalysis.Atom{{Proto: "tcp", Lo: 80 + i*100, Hi: 80 + i*100 + i*50}}
		f.svcOK[n] = true
	}
	// "unk" address/service stay unresolved on purpose
	return &fwanalysis.Ctx{Obj: f}
}

func synthPolicies(n int, seed int64) []model.Policy {
	r := rand.New(rand.NewSource(seed))
	pick := func(opts []string, max int) []string {
		k := 1 + r.Intn(max)
		var out []string
		for i := 0; i < k; i++ {
			out = append(out, opts[r.Intn(len(opts))])
		}
		return out
	}
	ifs := []string{"WAN", "LAN", "DMZ", "VPN", "(any)"}
	addrs := []string{"all", "multi", "unk"}
	for i := 0; i < 24; i++ {
		addrs = append(addrs, fmt.Sprintf("n%d", i))
	}
	svcs := []string{"ALL", "unk"}
	for i := 0; i < 8; i++ {
		svcs = append(svcs, fmt.Sprintf("s%d", i))
	}
	out := make([]model.Policy, n)
	for i := range out {
		st := "enable"
		if r.Intn(10) == 0 {
			st = "disable"
		}
		act := "accept"
		if r.Intn(3) == 0 {
			act = "deny"
		}
		out[i] = model.Policy{
			Seq: i + 1, ID: fmt.Sprint(i + 1), Action: act, Status: st, Chain: []string{"forward", "input"}[r.Intn(2)],
			Srcintf: pick(ifs, 2), Dstintf: pick(ifs, 2),
			Srcaddr: pick(addrs, 3), Dstaddr: pick(addrs, 3), Service: pick(svcs, 3),
		}
	}
	return out
}

func TestShadowMatchesReference(t *testing.T) {
	ctx := synthCtx()
	pols := synthPolicies(400, 1)
	infos := make([]*policyInfo, len(pols))
	for i := range pols {
		infos[i] = newPolicyInfo(ctx, pols[i])
	}
	hits := 0
	for i := range pols {
		for j := range pols {
			want := refPolicyCovers(ctx, pols[i], pols[j])
			if got := infos[i].covers(infos[j]); got != want {
				t.Fatalf("pair (%d,%d): precomputed=%v reference=%v\ncover=%+v\nsub=%+v", i, j, got, want, pols[i], pols[j])
			}
			if want {
				hits++
			}
		}
	}
	if hits < 50 {
		t.Fatalf("generator too weak: only %d covering pairs", hits)
	}
}

// refShadowed is the old O(n^2) checkPolicyShadowed with per-pair resolution.
func refShadowed(ctx *fwanalysis.Ctx, pols []model.Policy) [][2]string {
	var out [][2]string
	for i := range pols {
		sub := pols[i]
		if !enabledPolicy(sub) {
			continue
		}
		for j := 0; j < i; j++ {
			c := pols[j]
			if !enabledPolicy(c) || c.Chain != sub.Chain {
				continue
			}
			if refPolicyCovers(ctx, c, sub) {
				out = append(out, [2]string{sub.ID, c.ID})
				break
			}
		}
	}
	return out
}

func TestCheckShadowedMatchesReference(t *testing.T) {
	ctx := synthCtx()
	pols := synthPolicies(300, 7)
	site := testSite("fortigate", pols)
	got := checkPolicyShadowed(site, ctx, nil)
	want := refShadowed(ctx, pols)
	if len(got) != len(want) || len(want) < 10 {
		t.Fatalf("findings %d, reference %d", len(got), len(want))
	}
	for i, w := range want { // w = "<sub>|<cover>"
		if got[i].Ref != "policy:"+w[0] || !strings.Contains(got[i].Text, "policy "+w[1]) {
			t.Fatalf("finding %d: %+v, reference %v", i, got[i], w)
		}
	}
}

func benchShadowed(b *testing.B, n int, ref bool) {
	ctx := synthCtx()
	pols := synthPolicies(n, 3)
	site := testSite("fortigate", pols)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if ref {
			refShadowed(ctx, pols)
		} else {
			checkPolicyShadowed(site, ctx, nil)
		}
	}
}

func BenchmarkShadowedNew1k(b *testing.B) { benchShadowed(b, 1000, false) }
func BenchmarkShadowedRef1k(b *testing.B) { benchShadowed(b, 1000, true) }
func BenchmarkShadowedNew5k(b *testing.B) { benchShadowed(b, 5000, false) }
