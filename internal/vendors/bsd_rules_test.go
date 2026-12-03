package vendors

import (
	"slices"
	"strings"
	"testing"

	"fwreview/internal/model"
)

const bsRulesHead = `<?xml version="1.0"?>
<pfsense><system><hostname>x</hostname></system>
<interfaces>
 <wan><enable>1</enable><if>igb0</if><descr>WAN</descr><ipaddr>198.51.100.2</ipaddr><subnet>29</subnet></wan>
 <lan><enable>1</enable><if>igb1</if><descr>LAN</descr><ipaddr>10.10.0.1</ipaddr><subnet>24</subnet></lan>
</interfaces>
<filter>
`

func bsPolicy(t *testing.T, s *model.Site, name string) model.Policy {
	t.Helper()
	for _, p := range s.Policies {
		if p.Name == name {
			return p
		}
	}
	t.Fatalf("policy %q not found", name)
	return model.Policy{}
}

// BS-4: classic pfSense <source><not/></source> inverts the match and must be flagged.
func TestBsClassicNegation(t *testing.T) {
	site := buildText(t, "pfsense", bsRulesHead+`
 <rule><type>pass</type><interface>lan</interface><ipprotocol>inet</ipprotocol>
  <source><not/><address>10.99.0.0/24</address></source><destination><any/></destination><descr>neg</descr></rule>
 <rule><type>pass</type><interface>lan</interface><ipprotocol>inet</ipprotocol>
  <source><address>10.99.0.0/24</address></source><destination><any/></destination><descr>plain</descr></rule>
</filter></pfsense>`)
	has := func(p model.Policy) bool {
		return slices.ContainsFunc(p.Flags, func(f model.Flag) bool { return f.Key == "negated" })
	}
	if !has(bsPolicy(t, site, "neg")) {
		t.Error("negated source not flagged")
	}
	if has(bsPolicy(t, site, "plain")) {
		t.Error("plain rule flagged as negated")
	}
}

// BS-3: ipprotocol=inet6 rules are marked and left out of the IPv4 analysis.
func TestBsIPv6RuleMarked(t *testing.T) {
	site := buildText(t, "pfsense", bsRulesHead+`
 <rule><type>pass</type><interface>lan</interface><ipprotocol>inet6</ipprotocol>
  <source><any/></source><destination><any/></destination><descr>v6</descr></rule>
 <rule><type>pass</type><interface>lan</interface><ipprotocol>inet46</ipprotocol>
  <source><any/></source><destination><any/></destination><descr>both</descr></rule>
</filter></pfsense>`)
	if !bsPolicy(t, site, "v6").IPv6Only() {
		t.Error("inet6 rule not marked IPv6-only")
	}
	if bsPolicy(t, site, "both").IPv6Only() {
		t.Error("inet46 rule marked IPv6-only")
	}
}

// BS-5/6: floating rules without quick, source ports, gateways and schedules narrow a rule.
func TestBsExtraConditions(t *testing.T) {
	site := buildText(t, "pfsense", bsRulesHead+`
 <rule><type>block</type><interface>lan,wan</interface><floating>yes</floating><ipprotocol>inet</ipprotocol>
  <source><any/></source><destination><any/></destination><descr>float</descr></rule>
 <rule><type>pass</type><interface>lan</interface><floating>yes</floating><quick>yes</quick><ipprotocol>inet</ipprotocol>
  <source><any/><port>1024-65535</port></source><destination><any/></destination><gateway>GW1</gateway><sched>work</sched><descr>q</descr></rule>
 <rule><type>pass</type><interface>lan</interface><ipprotocol>inet</ipprotocol>
  <source><any/></source><destination><any/></destination><descr>plain</descr></rule>
</filter></pfsense>`)
	f := bsPolicy(t, site, "float")
	if !slices.Contains(f.Conditions, "floating=yes") || !slices.Contains(f.Conditions, "quick=no") {
		t.Errorf("float = %v", f.Conditions)
	}
	q := bsPolicy(t, site, "q")
	for _, want := range []string{"floating=yes", "src-port=1024-65535", "gateway=GW1", "schedule=work"} {
		if !slices.Contains(q.Conditions, want) {
			t.Errorf("q missing %s: %v", want, q.Conditions)
		}
	}
	if slices.Contains(q.Conditions, "quick=no") {
		t.Error("quick floating rule marked quick=no")
	}
	if bsPolicy(t, site, "plain").Narrowed() {
		t.Error("plain rule narrowed")
	}
}

// BS-13/14: "wanip" is the firewall's address, and virtual IPs add subnets to the zone.
func TestBsInterfaceAddressAndVirtualIP(t *testing.T) {
	cfg := `<?xml version="1.0"?>
<pfsense><system><hostname>x</hostname></system>
<interfaces>
 <wan><enable>1</enable><if>igb0</if><descr>WAN</descr><ipaddr>198.51.100.2</ipaddr><subnet>29</subnet></wan>
 <lan><enable>1</enable><if>igb1</if><descr>LAN</descr><ipaddr>10.10.0.1</ipaddr><subnet>24</subnet></lan>
</interfaces>
<virtualip><vip><mode>ipalias</mode><interface>lan</interface><subnet>10.77.0.1</subnet><subnet_bits>24</subnet_bits></vip></virtualip>
<filter>
 <rule><type>pass</type><interface>wan</interface><ipprotocol>inet</ipprotocol><protocol>tcp</protocol>
  <source><any/></source><destination><network>wanip</network><port>443</port></destination><descr>to-fw</descr></rule>
</filter></pfsense>`
	site := buildText(t, "pfsense", cfg)
	p := bsPolicy(t, site, "to-fw")
	if len(p.Dstaddr) != 1 || p.Dstaddr[0] != "wan-address" {
		t.Fatalf("dstaddr = %v", p.Dstaddr)
	}
	a := site.Addresses["wan-address"]
	if len(a.Values) != 1 || !strings.Contains(a.Values[0], "198.51.100.2/32") {
		t.Errorf("wan-address = %+v", a)
	}
	for _, z := range site.Zones {
		if z.Name == "LAN" {
			found := false
			for _, s := range z.Subnets {
				found = found || strings.Contains(strings.Join(s.Values, " "), "10.77.0.0/24")
			}
			if !found {
				t.Errorf("LAN subnets = %+v", z.Subnets)
			}
		}
	}
}
