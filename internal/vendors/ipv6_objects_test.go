package vendors

import (
	"os"
	"path/filepath"
	"testing"

	"rampart/internal/fwanalysis"
)

func buildCtx(t *testing.T, vendor, text string) *fwanalysis.Ctx {
	t.Helper()
	f := filepath.Join(t.TempDir(), "cfg.txt")
	if err := os.WriteFile(f, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	v, _ := Get(vendor)
	_, ctx, err := v.Build([]string{f}, "")
	if err != nil {
		t.Fatal(err)
	}
	return ctx
}

// IPv6 prefixes in address objects and interface addresses must stay out of the
// IPv4 analysis until it can reason about them: PolicyNets and ZoneNets are IPv4.
func TestIPv6ObjectsDoNotReachIPv4Analysis(t *testing.T) {
	pf := buildCtx(t, "pfsense", `<?xml version="1.0"?>
<pfsense><system><hostname>x</hostname></system>
<interfaces>
 <lan><enable>1</enable><if>igb1</if><descr>LAN</descr><ipaddr>10.10.0.1</ipaddr><subnet>24</subnet><ipaddrv6>2001:db8:1::1</ipaddrv6><subnetv6>64</subnetv6></lan>
</interfaces>
<aliases>
 <alias><name>V6NET</name><type>network</type><address>2001:db8:2::/64</address></alias>
 <alias><name>MIXED</name><type>network</type><address>10.20.0.0/24 2001:db8:3::/64</address></alias>
</aliases>
<filter><rule><type>pass</type><interface>lan</interface><ipprotocol>inet6</ipprotocol>
 <source><any/></source><destination><address>V6NET</address></destination><descr>v6</descr></rule></filter></pfsense>`)
	if got := fwanalysis.PolicyNets(pf, []string{"V6NET"}); len(got) != 0 {
		t.Errorf("pfSense IPv6 alias leaked into PolicyNets: %v", got)
	}
	if got := fwanalysis.PolicyNets(pf, []string{"MIXED"}); len(got) != 1 || got[0].String() != "10.20.0.0/24" {
		t.Errorf("pfSense mixed alias = %v, want only the IPv4 part", got)
	}
	for z := range pf.Zones {
		for _, n := range fwanalysis.ZoneNets(pf, z) {
			if !n.Addr().Is4() {
				t.Errorf("pfSense zone %s has IPv6 subnet %v", z, n)
			}
		}
	}

	mt := buildCtx(t, "mikrotik", "/system identity\nset name=R\n/interface list\nadd name=LAN\n/ip firewall address-list\nadd address=2001:db8::/32 list=V6\nadd address=10.0.0.0/24 list=V6\n")
	if got := fwanalysis.PolicyNets(mt, []string{"V6"}); len(got) != 1 || got[0].String() != "10.0.0.0/24" {
		t.Errorf("MikroTik address-list = %v, want only the IPv4 part", got)
	}
}
