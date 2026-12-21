package vendors

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"rampart/internal/model"
)

const opnLabExt = "../../testdata/samples/opnsense_lab_ext.xml"

func infoOf(site *model.Site, zone string) string {
	for _, z := range site.Zones {
		if z.Name == zone {
			return strings.Join(z.Info, " | ")
		}
	}
	return ""
}

// The OPNsense lab export: WAN by DHCPv6 (/56 requested), a LAN that tracks the WAN prefix.
func TestOPNsenseDelegatedPrefixInfo(t *testing.T) {
	site, _, err := mustVendor(t, "opnsense").Build([]string{opnLabExt}, "")
	if err != nil {
		t.Fatal(err)
	}
	if got := infoOf(site, "wan"); !strings.Contains(got, "DHCPv6") || !strings.Contains(got, "/56") {
		t.Errorf("wan info = %q, want DHCPv6 and the /56 delegation size", got)
	}
	got := infoOf(site, "pdlan")
	if !strings.Contains(got, "tracked from interface wan") || !strings.Contains(got, "prefix id 0") {
		t.Errorf("pdlan info = %q, want the tracked interface and prefix id", got)
	}
	// nothing is invented: the zone keeps only its IPv4 subnet
	for _, z := range site.Zones {
		if z.Name != "pdlan" {
			continue
		}
		for _, s := range z.Subnets {
			if strings.Contains(strings.Join(s.Values, " "), ":") {
				t.Errorf("an IPv6 subnet was invented for a tracked interface: %v", s.Values)
			}
		}
	}
	var warned bool
	for _, w := range site.Meta.Warnings {
		if strings.Contains(w, "Interface pdlan tracks the IPv6 prefix delegated to wan") {
			warned = true
		}
	}
	if !warned {
		t.Errorf("no warning for the tracked interface: %v", site.Meta.Warnings)
	}
	// the IPv6 rule on the delegated prefix is not flagged as a zone mismatch
	for _, p := range site.Policies {
		if p.Name == "pdlan-v6-out" {
			for _, f := range p.Flags {
				if f.Key == "zone-mismatch" {
					t.Errorf("pdlan-v6-out flagged: %s", f.Text)
				}
			}
		}
	}
}

// pfSense uses the same keys: DHCPv6 on the WAN, track interface on a LAN.
func TestPfSenseDelegatedPrefixInfo(t *testing.T) {
	xml := `<?xml version="1.0"?>
<pfsense>
  <system><hostname>pf</hostname></system>
  <interfaces>
    <wan><if>em0</if><ipaddr>dhcp</ipaddr><ipaddrv6>dhcp6</ipaddrv6><dhcp6-ia-pd-len>4</dhcp6-ia-pd-len><descr>WAN</descr></wan>
    <lan><if>em1</if><ipaddr>192.168.1.1</ipaddr><subnet>24</subnet><ipaddrv6>track6</ipaddrv6><track6-interface>wan</track6-interface><track6-prefix-id>1</track6-prefix-id><descr>LAN</descr></lan>
  </interfaces>
  <filter>
    <rule><type>pass</type><interface>lan</interface><ipprotocol>inet6</ipprotocol><source><any/></source><destination><any/></destination><descr>v6 out</descr></rule>
    <rule><type>pass</type><interface>wan</interface><ipprotocol>inet</ipprotocol><source><any/></source><destination><any/></destination><descr>wan in</descr></rule>
  </filter>
</pfsense>`
	p := filepath.Join(t.TempDir(), "pf.xml")
	if err := os.WriteFile(p, []byte(xml), 0o600); err != nil {
		t.Fatal(err)
	}
	site, _, err := mustVendor(t, "pfsense").Build([]string{p}, "")
	if err != nil {
		t.Fatal(err)
	}
	if got := infoOf(site, "WAN"); !strings.Contains(got, "/60") {
		t.Errorf("WAN info = %q, want a /60 request (delegation size 4)", got)
	}
	if got := infoOf(site, "LAN"); !strings.Contains(got, "prefix id 1") {
		t.Errorf("LAN info = %q", got)
	}
}
