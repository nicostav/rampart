package vendors

import (
	"slices"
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
