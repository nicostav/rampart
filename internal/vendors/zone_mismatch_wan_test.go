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

// BS-2: a rule on the shared ipsec interface applies to every tunnel; its address must
// fit the union of the tunnels, not each one.
func TestBsSharedIpsecRuleChecksUnion(t *testing.T) {
	p2 := func(remote string) string {
		return `<phase2><protocol>esp</protocol><localid><type>network</type><address>10.10.0.0/24</address></localid>
 <remoteid><type>network</type><address>` + remote + `</address></remoteid></phase2>`
	}
	xml := `<?xml version="1.0"?>
<pfsense><system><hostname>x</hostname></system>
<interfaces>
 <wan><enable>1</enable><if>igb0</if><descr>WAN</descr><ipaddr>198.51.100.2</ipaddr><subnet>29</subnet></wan>
 <lan><enable>1</enable><if>igb1</if><descr>LAN</descr><ipaddr>10.10.0.1</ipaddr><subnet>24</subnet></lan>
</interfaces>
<filter>
 <rule><type>pass</type><interface>ipsec</interface><ipprotocol>inet</ipprotocol>
  <source><address>10.20.5.0/24</address></source><destination><network>lan</network></destination><descr>inside union</descr></rule>
 <rule><type>pass</type><interface>ipsec</interface><ipprotocol>inet</ipprotocol>
  <source><address>172.16.0.0/24</address></source><destination><network>lan</network></destination><descr>outside all</descr></rule>
</filter>
<ipsec>
 <phase1><descr>a</descr><remote-gateway>198.51.100.20</remote-gateway>` + p2("10.20.0.0/16") + `</phase1>
 <phase1><descr>b</descr><remote-gateway>198.51.100.30</remote-gateway>` + p2("10.30.0.0/16") + `</phase1>
</ipsec>
</pfsense>`
	site := buildText(t, "pfsense", xml)
	flagged := map[string]bool{}
	for _, p := range site.Policies {
		for _, f := range p.Flags {
			if f.Key == "zone-mismatch" {
				flagged[p.Name] = true
				t.Logf("%s: %s", p.Name, f.Text)
			}
		}
	}
	if flagged["inside union"] {
		t.Error("address inside tunnel A's selector flagged against tunnel B")
	}
	if !flagged["outside all"] {
		t.Error("address outside every tunnel not flagged")
	}
}
