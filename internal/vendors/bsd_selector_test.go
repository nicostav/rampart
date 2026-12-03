package vendors

import (
	"slices"
	"testing"
)

// BS-12: phase-2 selector id types and how they resolve to networks.
func TestBsSelectorTypes(t *testing.T) {
	tree, err := parseBsXML(`<pfsense><interfaces>
 <lan><enable>1</enable><if>igb1</if><ipaddr>10.10.0.1</ipaddr><subnet>24</subnet></lan>
</interfaces><ipsec>
 <a><type>lan</type></a>
 <b><type>network</type><address>10.20.0.0</address><netbits>16</netbits></b>
 <c><type>address</type><address>192.0.2.7</address></c>
 <d><type>network</type></d>
 <e><type>mobile</type></e>
</ipsec></pfsense>`)
	if err != nil {
		t.Fatal(err)
	}
	o := newBsObjects(tree)
	sel := func(k string) string {
		nets, _, _ := bsSelector(tree.at("ipsec", k), o)
		if len(nets) == 0 {
			return ""
		}
		return nets[0].String()
	}
	for k, want := range map[string]string{
		"a": "10.10.0.0/24", // interface name -> its subnet
		"b": "10.20.0.0/16", // address + netbits
		"c": "192.0.2.7/32", // single address
		"d": "",             // network without a value: no nets, not 0.0.0.0/0
		"e": "",             // mobile client: no nets
	} {
		if got := sel(k); got != want {
			t.Errorf("selector %s = %q, want %q", k, got, want)
		}
	}
}

// BS-11: a phase 1 without a remote gateway is shown as a dynamic peer.
func TestBsDynamicPeerGateway(t *testing.T) {
	site := buildText(t, "pfsense", `<?xml version="1.0"?>
<pfsense><system><hostname>x</hostname></system>
<interfaces><wan><enable>1</enable><if>igb0</if><ipaddr>198.51.100.2</ipaddr><subnet>29</subnet></wan></interfaces>
<ipsec><phase1><ikeid>1</ikeid><descr>roadwarrior</descr><interface>wan</interface></phase1></ipsec>
</pfsense>`)
	for _, z := range site.Zones {
		if z.Name == "ipsec:roadwarrior" {
			if !slices.Contains(z.Info, "IPsec tunnel to dynamic peer") {
				t.Errorf("info = %v", z.Info)
			}
			return
		}
	}
	t.Fatalf("no ipsec:roadwarrior zone in %d zones", len(site.Zones))
}
