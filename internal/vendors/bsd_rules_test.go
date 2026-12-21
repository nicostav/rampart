package vendors

import (
	"slices"
	"strings"
	"testing"

	"rampart/internal/model"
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
	if p := bsPolicy(t, site, "v6"); p.Family != model.FamilyIPv6 || len(p.Conditions) != 0 {
		t.Errorf("inet6 rule: family=%q conditions=%v", p.Family, p.Conditions)
	}
	if p := bsPolicy(t, site, "both"); p.IPv6Only() || p.Family != model.FamilyDual || !p.MatchesIPv4() {
		t.Errorf("inet46 rule: family=%q", p.Family)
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

// BS-7/9/15/16/17: gateway uplink is WAN, disabled interfaces make no zone, undefined port
// alias is named, Latin-1 exports parse, bsIsTrue spellings.
func TestBsUplinkDisabledAliasCharset(t *testing.T) {
	cfg := `<?xml version="1.0" encoding="ISO-8859-1"?>
<pfsense><system><hostname>x</hostname></system>
<interfaces>
 <opt1><enable>1</enable><if>igb0</if><descr>Uplink</descr><ipaddr>198.51.100.2</ipaddr><subnet>29</subnet><gateway>GW</gateway></opt1>
 <lan><enable>1</enable><if>igb1</if><descr>LAN</descr><ipaddr>10.10.0.1</ipaddr><subnet>24</subnet></lan>
 <opt2><if>igb2</if><descr>Old</descr><ipaddr>10.50.0.1</ipaddr><subnet>24</subnet></opt2>
</interfaces>
<filter>
 <rule><type>pass</type><interface>lan</interface><ipprotocol>inet</ipprotocol><protocol>tcp</protocol>
  <source><any/></source><destination><any/><port>NOPORTS</port></destination><descr>pa</descr></rule>
</filter></pfsense>`
	site := buildText(t, "pfsense", cfg)
	kinds := map[string]string{}
	for _, z := range site.Zones {
		kinds[z.Name] = z.Kind
	}
	if kinds["Uplink"] != "wan" {
		t.Errorf("kinds = %v", kinds)
	}
	if _, ok := kinds["Old"]; ok {
		t.Errorf("disabled interface made a zone: %v", kinds)
	}
	if p := bsPolicy(t, site, "pa"); !strings.Contains(p.Service[0], "not defined") {
		t.Errorf("service = %v", p.Service)
	}
	for text, want := range map[string]bool{"0": false, "no": false, "false": false, "yes": true, "1": true} {
		n := &bsNode{Children: []*bsNode{{Name: "enable", Text: text}}}
		if bsIsTrue(n, "enable") != want {
			t.Errorf("bsIsTrue(%q) != %v", text, want)
		}
	}
}

// BS-8: a floating rule whose destination matches no interface subnet is assumed to go to the WAN, with a warning.
func TestBsUnknownDestinationWarns(t *testing.T) {
	site := buildText(t, "pfsense", bsRulesHead+`
 <rule><type>pass</type><interface>lan,wan</interface><floating>yes</floating><quick>yes</quick><ipprotocol>inet</ipprotocol>
  <source><any/></source><destination><address>172.30.0.0/16</address></destination><descr>far</descr></rule>
</filter></pfsense>`)
	if !slices.ContainsFunc(site.Meta.Warnings, func(w string) bool {
		return strings.Contains(w, "assumed to be on the internet (WAN) side") && strings.Contains(w, "far")
	}) {
		t.Errorf("no WAN-guess warning: %v", site.Meta.Warnings)
	}
}
