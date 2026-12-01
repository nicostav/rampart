package audit

import (
	"net/netip"
	"strings"
	"testing"

	"fwreview/internal/fwanalysis"
	"fwreview/internal/model"
	"fwreview/internal/vendors"
)

func atomsCtx(svc map[string][]fwanalysis.Atom, raw any) *fwanalysis.Ctx {
	ok := map[string]bool{}
	for k := range svc {
		ok[k] = true
	}
	return &fwanalysis.Ctx{Obj: &fakeObjects{addr: map[string][]netip.Prefix{}, svc: svc, svcOK: ok}, Raw: raw}
}

func TestObjectUnresolved(t *testing.T) {
	rs := defaultRules(t)
	site := testSite("opnsense", nil)
	site.Addresses = map[string]model.Address{
		"OUTER":       {Name: "OUTER", Kind: "group", Members: []string{"OUTER/GOOD", "OUTER/GHOST", "MISSING"}},
		"OUTER/GOOD":  {Name: "OUTER/GOOD", Kind: "address"},
		"OUTER/GHOST": {Name: "OUTER/GHOST", Kind: "unknown"},
		"FINE":        {Name: "FINE", Kind: "group", Members: []string{"FINE/a"}},
		"FINE/a":      {Name: "FINE/a", Kind: "address"},
	}
	texts := strings.Join(keysOf(runRule(t, rs, "object-unresolved", site)), "\n")
	for _, want := range []string{`"GHOST"`, `"MISSING"`} {
		if !strings.Contains(texts, want) {
			t.Errorf("missing %s in\n%s", want, texts)
		}
	}
	if strings.Contains(texts, "FINE") || strings.Contains(texts, `"GOOD"`) {
		t.Errorf("resolved groups flagged:\n%s", texts)
	}
}

func TestServiceBroadRange(t *testing.T) {
	rs := defaultRules(t)
	site := testSite("fortigate", nil)
	pre := "General"
	site.Services = map[string]model.Service{
		"HIGH":    {Name: "HIGH", Kind: "service"},
		"HTTPS":   {Name: "HTTPS", Kind: "service"},
		"ALL_TCP": {Name: "ALL_TCP", Kind: "service", Category: &pre},
		"INNER":   {Name: "INNER", Kind: "group", Members: []string{"HIGH", "HTTPS"}},
		"OUTER":   {Name: "OUTER", Kind: "group", Members: []string{"INNER"}},
		"SAFE":    {Name: "SAFE", Kind: "group", Members: []string{"HTTPS"}},
	}
	ctx := atomsCtx(map[string][]fwanalysis.Atom{
		"HIGH":    {{Proto: "tcp", Lo: 1024, Hi: 65535}},
		"HTTPS":   {{Proto: "tcp", Lo: 443, Hi: 443}},
		"ALL_TCP": {{Proto: "tcp", Lo: 1, Hi: 65535}},
		"EPHEM":   {{Proto: "tcp", Lo: 49152, Hi: 65535}}, // IANA ephemeral range (16384 ports): standard, not "very wide"
		"RTP":     {{Proto: "udp", Lo: 10000, Hi: 20000}},
	}, nil)
	site.Services["EPHEM"] = model.Service{Name: "EPHEM", Kind: "service"}
	site.Services["RTP"] = model.Service{Name: "RTP", Kind: "service"}
	texts := strings.Join(keysOf(runRuleCtx(t, rs, "service-broad-range", site, ctx)), "\n")
	for _, want := range []string{"object:HIGH|service covers TCP 1024-65535", "object:INNER|service group includes \"HIGH\"", "object:OUTER|service group includes \"HIGH\""} {
		if !strings.Contains(texts, want) {
			t.Errorf("missing %q in\n%s", want, texts)
		}
	}
	for _, bad := range []string{"object:HTTPS", "object:SAFE", "object:ALL_TCP", "object:EPHEM", "object:RTP"} {
		if strings.Contains(texts, bad) {
			t.Errorf("%s must not be flagged:\n%s", bad, texts)
		}
	}
}

func TestPolicyCleartextService(t *testing.T) {
	rs := defaultRules(t)
	mk := func(id string, svc ...string) model.Policy {
		return model.Policy{Seq: 1, ID: id, Action: "accept", Status: "enable", Srcintf: []string{"LAN"}, Dstintf: []string{"SRV"},
			Srcaddr: []string{"all"}, Dstaddr: []string{"all"}, Service: svc}
	}
	est := mk("5", "TELNET")
	est.Conditions = []string{"connection-state=established,related"}
	deny := mk("6", "TELNET")
	deny.Action = "deny"
	site := testSite("fortigate", []model.Policy{mk("1", "TELNET", "HTTPS"), mk("2", "HTTPS"), mk("3", "LDAP_GRP"), mk("4", "ALL"), est, deny})
	ctx := atomsCtx(map[string][]fwanalysis.Atom{
		"TELNET":   {{Proto: "tcp", Lo: 23, Hi: 23}},
		"HTTPS":    {{Proto: "tcp", Lo: 443, Hi: 443}},
		"LDAP_GRP": {{Proto: "tcp", Lo: 389, Hi: 389}, {Proto: "udp", Lo: 161, Hi: 162}},
		"ALL":      {{Proto: "any"}},
	}, nil)
	got := map[string]string{}
	sev := map[string]string{}
	for _, f := range runRuleCtx(t, rs, "policy-cleartext-service", site, ctx) {
		got[f.Ref] = f.Text
		sev[f.Ref] = f.Severity
	}
	// telnet is medium (default rule severity); ldap/snmp alone are low
	if sev["policy:1"] != SevMedium || sev["policy:3"] != SevLow {
		t.Errorf("severities = %v (want telnet policy default/medium, ldap-only policy low)", sev)
	}
	if len(got) != 2 || !strings.Contains(got["policy:1"], "telnet (tcp/23)") || strings.Contains(got["policy:1"], "443") ||
		!strings.Contains(got["policy:3"], "ldap (tcp/389)") || !strings.Contains(got["policy:3"], "snmp (udp/161)") {
		t.Errorf("cleartext findings = %v", got)
	}
}

func TestNatAllPortsAndCleartextFortiGate(t *testing.T) {
	rs := defaultRules(t)
	site := testSite("fortigate", nil)
	ctx := &fwanalysis.Ctx{Obj: testCtx().Obj, Raw: vendors.ParseFgConfig(`
config firewall vip
    edit "VIP_FULL"
        set extip 203.0.113.13
        set mappedip "172.16.30.10"
    next
    edit "VIP_TELNET"
        set extip 203.0.113.14
        set mappedip "172.16.30.11"
        set portforward enable
        set extport 2323
        set mappedport 23
    next
    edit "VIP_TELNET_STD"
        set extip 203.0.113.15
        set mappedip "172.16.30.12"
        set portforward enable
        set extport 23
        set mappedport 23
    next
    edit "VIP_HTTPS"
        set extip 203.0.113.16
        set mappedip "172.16.30.13"
        set portforward enable
        set extport 443
        set mappedport 443
    next
end
`)}
	all := runRuleCtx(t, rs, "nat-all-ports", site, ctx)
	if len(all) != 1 || all[0].Ref != "object:VIP_FULL" {
		t.Errorf("all-ports: %v", keysOf(all))
	}
	clear := runRuleCtx(t, rs, "nat-cleartext-forward", site, ctx)
	refs := ""
	for _, f := range clear {
		refs += f.Ref + " "
	}
	// only the forward whose external port is a cleartext port is a hit
	if len(clear) != 1 || !strings.Contains(refs, "object:VIP_TELNET_STD") {
		t.Errorf("cleartext forward: %v", keysOf(clear))
	}
}

func TestNatMikroTikAndBsd(t *testing.T) {
	rs := defaultRules(t)
	mt := testSite("mikrotik", nil)
	mctx := &fwanalysis.Ctx{Obj: testCtx().Obj, Raw: vendors.ParseMtExport(`
/ip firewall nat
add action=dst-nat chain=dstnat comment=nas dst-port=21 protocol=tcp to-addresses=10.0.0.5 in-interface-list=WAN
add action=dst-nat chain=dstnat comment=whole-host dst-address=203.0.113.9 to-addresses=10.0.0.6
add action=dst-nat chain=dstnat comment=web dst-port=443 protocol=tcp to-addresses=10.0.0.7 src-address=198.51.100.0/24
add action=masquerade chain=srcnat out-interface-list=WAN
`)}
	if fs := runRuleCtx(t, rs, "nat-all-ports", mt, mctx); len(fs) != 1 || !strings.Contains(fs[0].Text, "whole-host") {
		t.Errorf("mt all-ports: %v", keysOf(fs))
	}
	if fs := runRuleCtx(t, rs, "nat-cleartext-forward", mt, mctx); len(fs) != 1 || !strings.Contains(fs[0].Text, "ftp (tcp/21)") ||
		!strings.Contains(fs[0].Text, "no source restriction") {
		t.Errorf("mt cleartext: %v", keysOf(fs))
	}

	raw, err := vendors.ParseBsXML(`<pfsense><nat>
  <rule><interface>wan</interface><protocol>tcp</protocol><destination><port>23</port></destination><target>10.0.0.9</target><descr>tn</descr></rule>
  <rule><interface>wan</interface><protocol>tcp</protocol><destination><port>443</port></destination><target>10.0.0.10</target><descr>web</descr></rule>
  <rule><interface>wan</interface><target>10.0.0.11</target><descr>everything</descr></rule>
  <rule><interface>wan</interface><protocol>tcp</protocol><destination><port>21</port></destination><target>10.0.0.12</target><descr>off</descr><disabled/></rule>
  <onetoone><external>203.0.113.50</external><descr>mapped host</descr></onetoone>
</nat></pfsense>`)
	if err != nil {
		t.Fatal(err)
	}
	bs := testSite("pfsense", nil)
	bctx := &fwanalysis.Ctx{Obj: testCtx().Obj, Raw: raw}
	all := keysOf(runRuleCtx(t, rs, "nat-all-ports", bs, bctx))
	if len(all) != 2 || !strings.Contains(strings.Join(all, "\n"), "everything") || !strings.Contains(strings.Join(all, "\n"), "mapped host") {
		t.Errorf("bsd all-ports: %v", all)
	}
	if fs := runRuleCtx(t, rs, "nat-cleartext-forward", bs, bctx); len(fs) != 1 || !strings.Contains(fs[0].Text, "telnet") {
		t.Errorf("bsd cleartext: %v", keysOf(fs))
	}
}

func TestMtFasttrackAndSrcnatIPsec(t *testing.T) {
	rs := defaultRules(t)
	site := testSite("mikrotik", nil)
	ipsec := "/ip ipsec policy\nadd dst-address=10.1.0.0/16 src-address=10.2.0.0/16 peer=p tunnel=yes\n"
	run := func(text string) *fwanalysis.Ctx {
		return &fwanalysis.Ctx{Obj: testCtx().Obj, Raw: vendors.ParseMtExport(text)}
	}
	bad := run(ipsec + `/ip firewall filter
add action=fasttrack-connection chain=forward connection-state=established,related
add action=accept chain=forward connection-state=established,related
/ip firewall nat
add action=masquerade chain=srcnat out-interface-list=WAN comment=wan-masq
`)
	if fs := runRuleCtx(t, rs, "mt-fasttrack-ipsec", site, bad); len(fs) != 1 || fs[0].Ref != "policy:1" {
		t.Errorf("fasttrack: %v", keysOf(fs))
	}
	if fs := runRuleCtx(t, rs, "mt-srcnat-ipsec-exemption", site, bad); len(fs) != 1 || !strings.Contains(fs[0].Ref, "wan-masq") {
		t.Errorf("srcnat: %v", keysOf(fs))
	}
	good := run(ipsec + `/ip firewall filter
add action=accept chain=forward ipsec-policy=in,ipsec
add action=accept chain=forward ipsec-policy=out,ipsec
add action=fasttrack-connection chain=forward connection-state=established,related
/ip firewall nat
add action=accept chain=srcnat dst-address-list=VPN_NETS
add action=masquerade chain=srcnat out-interface-list=WAN
`)
	for _, k := range []string{"mt-fasttrack-ipsec", "mt-srcnat-ipsec-exemption"} {
		if fs := runRuleCtx(t, rs, k, site, good); len(fs) != 0 {
			t.Errorf("%s flagged an exempted config: %v", k, keysOf(fs))
		}
	}
	// no IPsec on the router: nothing to protect
	none := run("/ip firewall filter\nadd action=fasttrack-connection chain=forward\n/ip firewall nat\nadd action=masquerade chain=srcnat\n")
	for _, k := range []string{"mt-fasttrack-ipsec", "mt-srcnat-ipsec-exemption"} {
		if fs := runRuleCtx(t, rs, k, site, none); len(fs) != 0 {
			t.Errorf("%s flagged a router without IPsec: %v", k, keysOf(fs))
		}
	}
}

func TestBsdFloatingNoQuick(t *testing.T) {
	rs := defaultRules(t)
	pf, err := vendors.ParseBsXML(`<pfsense><filter>
  <rule><tracker>11</tracker><floating>yes</floating><descr>float no quick</descr></rule>
  <rule><tracker>12</tracker><floating>yes</floating><quick>yes</quick><descr>float quick</descr></rule>
  <rule><tracker>13</tracker><descr>interface rule</descr></rule>
  <rule><tracker>14</tracker><floating>yes</floating><descr>off</descr><disabled/></rule>
</filter></pfsense>`)
	if err != nil {
		t.Fatal(err)
	}
	fs := runRuleCtx(t, rs, "bsd-floating-no-quick", testSite("pfsense", nil), &fwanalysis.Ctx{Obj: testCtx().Obj, Raw: pf})
	if len(fs) != 1 || fs[0].Ref != "policy:11" {
		t.Errorf("pfsense: %v", keysOf(fs))
	}
	op, err := vendors.ParseBsXML(`<opnsense><OPNsense><Firewall><Filter><rules>
  <rule uuid="aaa"><enabled>1</enabled><quick>0</quick><interface>lan,opt1</interface><description>no quick</description></rule>
  <rule uuid="bbb"><enabled>1</enabled><quick>1</quick><interface>lan,opt1</interface><description>quick</description></rule>
  <rule uuid="ccc"><enabled>1</enabled><interface>lan</interface><description>plain</description></rule>
  <rule uuid="ddd"><enabled>0</enabled><quick>0</quick><interface>lan</interface><description>off</description></rule>
</rules></Filter></Firewall></OPNsense></opnsense>`)
	if err != nil {
		t.Fatal(err)
	}
	fs = runRuleCtx(t, rs, "bsd-floating-no-quick", testSite("opnsense", nil), &fwanalysis.Ctx{Obj: testCtx().Obj, Raw: op})
	if len(fs) != 1 || fs[0].Ref != "policy:aaa" {
		t.Errorf("opnsense: %v", keysOf(fs))
	}
}
