package vendors

import (
	"os"
	"path/filepath"
	"testing"

	"fwreview/internal/model"
)

func buildText(t *testing.T, vendor, text string) *model.Site {
	t.Helper()
	f := filepath.Join(t.TempDir(), "cfg.txt")
	if err := os.WriteFile(f, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	v, ok := Get(vendor)
	if !ok {
		t.Fatalf("%s not registered", vendor)
	}
	site, _, err := v.Build([]string{f}, "")
	if err != nil {
		t.Fatal(err)
	}
	return site
}

// MT-1: a WAN zone's uplink subnet must not make internet addresses "outside the zone".
func TestMikrotikWanZoneNoMismatch(t *testing.T) {
	site := buildText(t, "mikrotik", `/interface list
add name=WAN
add name=LAN
/interface list member
add interface=ether1 list=WAN
add interface=bridge list=LAN
/ip address
add address=192.0.2.2/29 interface=ether1
add address=10.0.0.1/24 interface=bridge
/ip firewall address-list
add address=8.8.8.0/24 list=dns
add address=10.0.0.0/24 list=lan-net
/ip firewall filter
add action=accept chain=forward out-interface-list=WAN dst-address-list=dns src-address-list=lan-net in-interface-list=LAN
add action=accept chain=forward in-interface-list=LAN out-interface-list=LAN dst-address-list=dns
`)
	for _, p := range site.Policies {
		for _, f := range p.Flags {
			if f.Key != "zone-mismatch" {
				continue
			}
			// the second rule (LAN -> LAN, internet address) is a real mismatch
			if p.Seq == 1 {
				t.Errorf("WAN rule flagged: %s", f.Text)
			}
		}
	}
	var lanMismatch bool
	for _, p := range site.Policies {
		if p.Seq == 2 {
			for _, f := range p.Flags {
				if f.Key == "zone-mismatch" {
					lanMismatch = true
				}
			}
		}
	}
	if !lanMismatch {
		t.Error("LAN zone mismatch no longer detected")
	}
}
