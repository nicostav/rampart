package vendors

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"fwreview/internal/fwanalysis"
)

const fgtHostile = `config firewall address
    edit "R6"
        set type iprange
        set start-ip 2001:db8::1
        set end-ip 2001:db8::9
    next
    edit "RBAD"
        set type iprange
        set start-ip not-an-ip
    next
    edit "RSWAP"
        set type iprange
        set start-ip 10.0.0.9
        set end-ip 10.0.0.0
    next
    edit "BADNET"
        set subnet 10.0.0.0 255.0.255.0
    next
    edit "ANY"
        set subnet 0.0.0.0 0.0.0.0
    next
end
config firewall vip
    edit "V1"
        set mappedip "2001:db8::1-2001:db8::5"
    next
end
`

// Hostile address definitions must neither panic nor widen to "any".
func TestFortiGateHostileAddresses(t *testing.T) {
	ctx, site := fgBuildText(t, fgtHostile)
	nets := func(name string) int { return len(ctx.Obj.Nets(name)) }
	if n := nets("R6"); n != 0 {
		t.Errorf("IPv6 range gave %d nets", n)
	}
	if n := nets("RBAD"); n != 0 {
		t.Errorf("garbage range gave %d nets", n)
	}
	if n := nets("RSWAP"); n == 0 {
		t.Error("swapped range lost its nets")
	}
	if n := nets("BADNET"); n != 0 {
		t.Errorf("unreadable subnet matches %d nets, must match nothing", n)
	}
	if d := ctx.Obj.DescribeAddress("ANY").(*addrDesc); len(d.Nets) != 1 || d.Nets[0].Bits() != 0 {
		t.Errorf("0.0.0.0/0 must stay a single /0 net, got %v", d.Nets)
	}
	w := strings.Join(site.Meta.Warnings, "\n")
	if !strings.Contains(w, `"BADNET"`) {
		t.Errorf("no warning for the unreadable subnet: %q", w)
	}
}

func TestMikroTikHostilePool(t *testing.T) {
	f := filepath.Join(t.TempDir(), "mt.rsc")
	rsc := "/ip pool\nadd name=p6 ranges=2001:db8::1-2001:db8::9\nadd name=pbad ranges=x-y\nadd name=pok ranges=10.0.0.1-10.0.0.9\n"
	if err := os.WriteFile(f, []byte(rsc), 0o600); err != nil {
		t.Fatal(err)
	}
	v, _ := Get("mikrotik")
	_, ctx, err := v.Build([]string{f}, "")
	if err != nil {
		t.Fatal(err)
	}
	if n := len(ctx.Obj.Nets("p6")) + len(ctx.Obj.Nets("pbad")); n != 0 {
		t.Errorf("bad pools gave %d nets", n)
	}
	if len(ctx.Obj.Nets("pok")) == 0 {
		t.Error("valid pool lost its nets")
	}
}

// The built context is cached and shared between requests: looking up names
// that were never registered must not write to it. Run with -race.
func TestMikroTikLookupsDoNotMutate(t *testing.T) {
	f := filepath.Join(t.TempDir(), "mt.rsc")
	if err := os.WriteFile(f, []byte("/ip firewall address-list\nadd list=a address=10.0.0.0/8\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	v, _ := Get("mikrotik")
	_, ctx, err := v.Build([]string{f}, "")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for _, n := range []string{"192.168.1.0/24", "172.16.0.0/12", "a"} {
				ctx.Obj.Nets(n)
				ctx.Obj.Resolve(n)
			}
			_ = i
		}()
	}
	wg.Wait()
}

func TestRangeNets(t *testing.T) {
	if _, ok := fwanalysis.RangeNets(mustAddr("::1"), mustAddr("::2")); ok {
		t.Error("IPv6 accepted")
	}
	if _, ok := fwanalysis.RangeNets(mustAddr("10.0.0.1"), mustAddr("10.0.0.1").Prev().Prev()); !ok {
		t.Error("reversed range rejected")
	}
}

func mustAddr(s string) netip.Addr { return netip.MustParseAddr(s) }
