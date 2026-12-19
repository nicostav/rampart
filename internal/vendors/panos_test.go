package vendors

import (
	"os"
	"slices"
	"strings"
	"testing"

	"rampart/internal/fwanalysis"
	"rampart/internal/model"
)

const (
	panHQ = "../../testdata/samples/panos_hq.xml"
	panBR = "../../testdata/samples/panos_branch.xml"
)

func panBuildFile(t *testing.T, path string) (*model.Site, *fwanalysis.Ctx) {
	t.Helper()
	v, ok := Get(panosVendor)
	if !ok {
		t.Fatal("panos not registered")
	}
	site, ctx, err := v.Build([]string{path}, "")
	if err != nil {
		t.Fatal(err)
	}
	return site, ctx
}

func panPolicy(t *testing.T, s *model.Site, id string) model.Policy {
	t.Helper()
	for _, p := range s.Policies {
		if p.ID == id {
			return p
		}
	}
	t.Fatalf("policy %q not found", id)
	return model.Policy{}
}

func panZone(t *testing.T, s *model.Site, name string) *model.Zone {
	t.Helper()
	for _, z := range s.Zones {
		if z.Name == name {
			return z
		}
	}
	t.Fatalf("zone %q not found (have %v)", name, func() (n []string) {
		for _, z := range s.Zones {
			n = append(n, z.Name)
		}
		return
	}())
	return nil
}

func TestPanosDetect(t *testing.T) {
	for _, f := range []string{panHQ, panBR} {
		if d, err := Detect([]string{f}); err != nil || d != panosVendor {
			t.Errorf("Detect(%s) = %q, %v; want panos", f, d, err)
		}
	}
	// no other vendor claims a PAN-OS export, and panos claims no other export
	b, _ := os.ReadFile(panHQ)
	for name, v := range registry {
		if name != panosVendor && v.Sniff(string(b)) {
			t.Errorf("vendor %s sniffed a PAN-OS export", name)
		}
	}
	for _, f := range []string{"pf_hq.xml", "opnsense_branch.xml", "fgt_hq.txt", "mt_hq.rsc",
		"config-fw-bern-01-pfsense.xml", "config-fw-zrh-01-opnsense.xml"} {
		raw, err := os.ReadFile("../../testdata/samples/" + f)
		if err != nil {
			t.Fatal(err)
		}
		if registry[panosVendor].Sniff(string(raw)) {
			t.Errorf("panos sniffed %s", f)
		}
	}
	// without the urldb attribute the device tree is required
	if !registry[panosVendor].Sniff(`<config version="9.1.0"><devices><entry name="localhost.localdomain"/></devices></config>`) {
		t.Error("panos should sniff a config without urldb that has <devices>")
	}
	if registry[panosVendor].Sniff(`<config version="1"><other/></config>`) {
		t.Error("panos must not sniff a <config> without devices/urldb")
	}
}

func TestPanosZonesAndInterfaces(t *testing.T) {
	s, _ := panBuildFile(t, panHQ)
	if s.Meta.Hostname != "fw-hq-01" || s.Meta.Vendor != panosVendor {
		t.Errorf("meta = %+v", s.Meta)
	}
	want := map[string]string{"untrust": "wan", "trust": "internal", "dmz": "internal", "guest": "internal",
		"gp-vpn": "sslvpn", "ipsec:tun-br": "ipsec", "ipsec:tun-dc": "ipsec"}
	for name, kind := range want {
		if z := panZone(t, s, name); z.Kind != kind {
			t.Errorf("zone %s kind = %s, want %s", name, z.Kind, kind)
		}
	}
	// the zone made only of IPsec tunnel interfaces is replaced by per-tunnel zones
	for _, z := range s.Zones {
		if z.Name == "vpn" {
			t.Error("pure-IPsec zone 'vpn' should be replaced by ipsec:<tunnel> zones")
		}
	}
	// interface subnets, incl. a sub-interface unit (ethernet1/4.60)
	trust := panZone(t, s, "trust")
	if len(trust.Subnets) != 1 || trust.Subnets[0].Values[0] != "10.10.0.0/16 (subnet of interface ethernet1/2)" {
		t.Errorf("trust subnets = %+v", trust.Subnets)
	}
	if g := panZone(t, s, "guest"); len(g.Subnets) != 1 || !strings.HasPrefix(g.Subnets[0].Values[0], "10.10.60.0/24") {
		t.Errorf("guest (sub-interface) subnets = %+v", g.Subnets)
	}
	// GlobalProtect pool is the SSL zone's subnet
	if gp := panZone(t, s, "gp-vpn"); len(gp.Subnets) != 1 || gp.Subnets[0].Values[0] != "10.10.200.0/24" {
		t.Errorf("gp-vpn subnets = %+v", gp.Subnets)
	}
	// route-based tunnel: remote selector comes from the static route via tun interface
	dc := panZone(t, s, "ipsec:tun-dc")
	if len(dc.Subnets) != 1 || dc.Subnets[0].Values[0] != "10.99.0.0/16" {
		t.Errorf("tun-dc subnets = %+v", dc.Subnets)
	}
}

func TestPanosObjectsAndServices(t *testing.T) {
	s, ctx := panBuildFile(t, panHQ)
	a := s.Addresses
	if a["Net-LAN"].Type != "ipmask" || a["rng-printers"].Type != "iprange" || a["fqdn-updates"].Type != "fqdn" ||
		a["wild-legacy"].Type != "wildcard" || a["grp-dynamic-quarantine"].Type != "dynamic" ||
		a["ebl-block"].Type != "dynamic" || a["grp-dns-servers"].Kind != "group" {
		t.Errorf("address types wrong: %+v", a)
	}
	if _, ok := a["Net-RFC1918-10"]; !ok {
		t.Error("shared object missing")
	}
	// ip-range summarized to prefixes; group resolves to its members
	if n := ctx.Obj.Nets("rng-printers"); len(n) == 0 {
		t.Error("ip-range produced no nets")
	}
	if n := ctx.Obj.Nets("grp-dns-servers"); len(n) != 2 {
		t.Errorf("group nets = %v", n)
	}

	svc := s.Services
	if svc["svc-web-alt"].Values[0] != "TCP 8000-8100, 8443" {
		t.Errorf("svc-web-alt = %v", svc["svc-web-alt"].Values)
	}
	if g := svc["grp-mgmt"]; g.Kind != "group" || !slices.Equal(g.Members, []string{"svc-ssh", "svc-rdp"}) || g.Values[0] != "TCP 22, 3389" {
		t.Errorf("grp-mgmt = %+v", g)
	}
	if svc["service-https"].Values[0] != "TCP 443" {
		t.Errorf("predefined service-https = %v", svc["service-https"].Values)
	}
	// App-ID services have no derivable ports → unknown atoms
	if _, ok := ctx.Obj.ServiceAtoms("app-default:web-browsing,ssl"); ok {
		t.Error("App-ID service must have unknown atoms")
	}
	if atoms, ok := ctx.Obj.ServiceAtoms("ALL"); !ok || len(atoms) != 1 || atoms[0].Proto != "any" {
		t.Errorf("ALL atoms = %v %v", atoms, ok)
	}
}

func TestPanosPolicies(t *testing.T) {
	s, _ := panBuildFile(t, panHQ)

	web := panPolicy(t, s, "allow-lan-web")
	if web.Action != "accept" || web.Logtraffic != "all" || web.Nat != "enable" ||
		!slices.Equal(web.Service, []string{"app-default:web-browsing,ssl"}) ||
		web.UTMStatus == nil || *web.UTMStatus != "enable" || web.Comments != "Web access for staff" {
		t.Errorf("allow-lan-web = %+v", web)
	}
	if !strings.Contains(web.Poolname[0], "ethernet1/1") {
		t.Errorf("source NAT pool = %v", web.Poolname)
	}

	// negate-source, multiple from-zones, profiles list
	ntp := panPolicy(t, s, "allow-lan-ntp-not-guest")
	if !slices.Equal(ntp.Srcintf, []string{"trust", "dmz"}) {
		t.Errorf("ntp srcintf = %v", ntp.Srcintf)
	}
	if !hasFlag(ntp, "negated") || hasFlag(ntp, "zone-mismatch") {
		t.Errorf("ntp flags = %+v", ntp.Flags)
	}
	if ntp.UTMStatus == nil || *ntp.UTMStatus != "enable" {
		t.Error("profiles list should count as inspection")
	}

	// drop action, "any" zones
	bad := panPolicy(t, s, "block-bad-feed")
	if bad.Action != "deny" || !slices.Equal(bad.Srcintf, []string{"(any)"}) {
		t.Errorf("block-bad-feed = %+v", bad)
	}

	// pre-NAT destination: no zone-mismatch flag although 203.0.113.3 is outside dmz
	inb := panPolicy(t, s, "allow-web-inbound")
	if hasFlag(inb, "zone-mismatch") || !hasFlag(inb, "any-source") || inb.Nat != "disable" {
		t.Errorf("allow-web-inbound = %+v", inb)
	}
	if vip := s.Addresses["nat:dmz-web-dnat"]; vip.Kind != "vip" || !slices.Contains(vip.UsedIn, "allow-web-inbound") {
		t.Errorf("destination NAT object = %+v", vip)
	}

	// service any + application any, no log-end, no profiles
	tmp := panPolicy(t, s, "temp-vendor-access")
	if !slices.Equal(tmp.Service, []string{"ALL"}) || tmp.Logtraffic != "disable" ||
		!hasFlag(tmp, "all-service") || !hasFlag(tmp, "log") || !hasFlag(tmp, "no-inspection") {
		t.Errorf("temp-vendor-access = %+v", tmp)
	}

	// disabled rule, intrazone rule type
	if old := panPolicy(t, s, "old-guest-open"); old.Status != "disable" || !hasFlag(old, "disabled") {
		t.Errorf("old-guest-open = %+v", old)
	}
	if ia := panPolicy(t, s, "dmz-intra"); !slices.Equal(ia.Srcintf, ia.Dstintf) {
		t.Errorf("intrazone rule must keep src==dst zones, got %v -> %v", ia.Srcintf, ia.Dstintf)
	}

	// users: GlobalProtect group is recorded, "any" is not
	if gp := panPolicy(t, s, "allow-gp-users"); !slices.Equal(gp.Users, []string{`corp\vpn-users`}) {
		t.Errorf("gp users = %v", gp.Users)
	}

	// implicit default rules honour the exported overrides
	inter := panPolicy(t, s, "interzone-default")
	intra := panPolicy(t, s, "intrazone-default")
	if !inter.Implicit || inter.Action != "deny" || inter.Logtraffic != "all" || !intra.Implicit || intra.Action != "accept" {
		t.Errorf("implicit rules: %+v / %+v", inter, intra)
	}
	// zone relation: defaults and typed rules carry it, ordinary rules do not
	if inter.ZoneScope != "different" || intra.ZoneScope != "same" {
		t.Errorf("default rule scopes: inter=%q intra=%q", inter.ZoneScope, intra.ZoneScope)
	}
	if got := panPolicy(t, s, "dmz-intra").ZoneScope; got != "same" {
		t.Errorf("dmz-intra scope = %q, want same", got)
	}
	if got := panPolicy(t, s, "deny-guest-to-lan"); got.ZoneScope != "different" || got.Action != "deny" {
		t.Errorf("deny-guest-to-lan = scope %q action %q, want different/deny", got.ZoneScope, got.Action)
	}
	if got := panPolicy(t, s, "deny-guest-isolation"); got.ZoneScope != "same" || got.Action != "deny" {
		t.Errorf("deny-guest-isolation = scope %q action %q, want same/deny", got.ZoneScope, got.Action)
	}
	if got := panPolicy(t, s, "allow-lan-dns").ZoneScope; got != "" {
		t.Errorf("universal rule scope = %q, want empty", got)
	}
	for _, f := range s.Flows {
		if slices.Contains(f.Policies, "interzone-default") || slices.Contains(f.Policies, "intrazone-default") {
			t.Errorf("implicit rules must not appear in flows: %+v", f)
		}
	}
}

func hasFlag(p model.Policy, key string) bool {
	for _, f := range p.Flags {
		if f.Key == key {
			return true
		}
	}
	return false
}

// A shared "vpn" zone holding two tunnels: each rule only references the
// tunnel whose remote selectors cover the rule's address.
func TestPanosTunnelZoneNarrowing(t *testing.T) {
	s, ctx := panBuildFile(t, panHQ)
	cases := map[string][2][]string{
		"allow-lan-to-bern": {{"trust"}, {"ipsec:tun-br"}},
		"allow-lan-to-dc":   {{"trust"}, {"ipsec:tun-dc"}},
		"allow-bern-to-lan": {{"ipsec:tun-br"}, {"trust"}},
	}
	for id, want := range cases {
		p := panPolicy(t, s, id)
		if !slices.Equal(p.Srcintf, want[0]) || !slices.Equal(p.Dstintf, want[1]) {
			t.Errorf("%s: %v -> %v, want %v -> %v", id, p.Srcintf, p.Dstintf, want[0], want[1])
		}
		if hasFlag(p, "zone-mismatch") {
			t.Errorf("%s: unexpected zone-mismatch", id)
		}
	}
	// implicit rules are not part of the cross-site policy list
	for _, p := range ctx.Policies {
		if p.Implicit {
			t.Errorf("implicit policy %s in ctx.Policies", p.ID)
		}
	}
}

func TestPanosIPsec(t *testing.T) {
	s, ctx := panBuildFile(t, panHQ)
	if len(s.VPN.IPsec) != 2 || len(ctx.Tunnels) != 2 {
		t.Fatalf("ipsec = %d, tunnels = %d", len(s.VPN.IPsec), len(ctx.Tunnels))
	}
	br := s.VPN.IPsec[0]
	if br.Name != "ipsec:tun-br" || len(br.Phase2) != 1 || br.Phase2[0].Name != "lan-to-bern" {
		t.Errorf("tun-br = %+v", br)
	}
	for k, want := range map[string]string{"ike-version": "ikev2", "ike-encryption": "aes-256-cbc", "ike-hash": "sha256",
		"ike-dh-group": "group14", "tunnel-interface": "tunnel.1"} {
		if br.Settings[k] != want {
			t.Errorf("tun-br settings[%s] = %v, want %s", k, br.Settings[k], want)
		}
	}
	if br.Phase2[0].Settings["esp-encryption"] != "aes-256-cbc" || br.Phase2[0].Settings["pfs-dh-group"] != "group14" {
		t.Errorf("tun-br phase2 = %+v", br.Phase2[0].Settings)
	}
	tn := ctx.TunnelByName("ipsec:tun-br")
	if tn == nil || len(tn.Local) != 1 || tn.Local[0].String() != "10.10.0.0/16" || tn.Remote[0].String() != "10.20.0.0/24" {
		t.Errorf("tunnel selectors = %+v", tn)
	}
	// route-based tunnel without proxy-id: one synthetic phase 2, local = any
	dc := s.VPN.IPsec[1]
	if len(dc.Phase2) != 1 || dc.Phase2[0].Name != "route-based" || dc.Phase2[0].Settings["pfs-dh-group"] != "none" {
		t.Errorf("tun-dc = %+v", dc)
	}
	if td := ctx.TunnelByName("ipsec:tun-dc"); td == nil || td.Local[0].Bits() != 0 || td.Remote[0].String() != "10.99.0.0/16" {
		t.Errorf("tun-dc selectors = %+v", td)
	}
	// GlobalProtect shows up as portals
	var names []string
	for _, p := range s.VPN.SSL.Portals {
		names = append(names, p.Name)
	}
	if !slices.Equal(names, []string{"gateway:gp-gateway", "portal:gp-portal"}) {
		t.Errorf("portals = %v", names)
	}
}

func TestPanosLinkSites(t *testing.T) {
	_, hq := panBuildFile(t, panHQ)
	_, br := panBuildFile(t, panBR)
	links, paths, oneSided, err := fwanalysis.LinkSites([]fwanalysis.SiteCtx{
		{ID: "HQ", Ctx: hq.CloneForLinking()}, {ID: "BR", Ctx: br.CloneForLinking()}})
	if err != nil {
		t.Fatal(err)
	}
	if len(links) != 1 || !links[0].SelectorsMatch || links[0].A.Tunnel != "ipsec:tun-br" || links[0].B.Tunnel != "ipsec:tun-hq" {
		t.Fatalf("links = %+v", links)
	}
	if len(paths) != 2 || len(oneSided) != 0 {
		t.Fatalf("paths = %d, one-sided = %d", len(paths), len(oneSided))
	}
	for _, p := range paths {
		if p.FromZone != "trust" || p.ToZone != "trust" {
			t.Errorf("path zones = %s -> %s", p.FromZone, p.ToZone)
		}
	}
	// HQ→BR is limited to the management ports (no-App-ID service group)
	if paths[0].Ports != "TCP 22, 3389" || paths[1].Ports != "any service" {
		t.Errorf("path ports = %q / %q", paths[0].Ports, paths[1].Ports)
	}
}

func TestPanosSecretsNotInOutput(t *testing.T) {
	b, err := os.ReadFile(panHQ)
	if err != nil {
		t.Fatal(err)
	}
	src := strings.Replace(string(b), "<key>-AQ==SYNTHETIC0PSK0BRANCH0NOT0REAL==</key>",
		"<key>MARK-PAN-PSK</key><passphrase>MARK-PAN-PASS</passphrase>", 1)
	src = strings.Replace(src, "<ikev2>\n                  <ike-crypto-profile>ike-aes256-sha256-g14</ike-crypto-profile>",
		"<ikev2>\n                  <ike-crypto-profile>ike-aes256-sha256-g14</ike-crypto-profile><ppk-secret>MARK-PAN-PPK</ppk-secret>", 1)
	if !strings.Contains(src, "MARK-PAN-PPK") {
		t.Fatal("fixture did not inject the nested secret")
	}
	assertNoLeak(t, panosVendor, "panos.xml", src,
		[]string{"MARK-PAN-PSK", "MARK-PAN-PASS", "MARK-PAN-PPK", "SYNTHETIC0PSK0DATACENTER", "NOT0A0REAL0HASH"})
}

func TestPanosBuildErrors(t *testing.T) {
	v := registry[panosVendor]
	build := func(xml string) error {
		_, _, err := v.Build([]string{writeTemp(t, "x.xml", xml)}, "")
		return err
	}
	if err := build(`<pfsense><system/></pfsense>`); err == nil || !strings.Contains(err.Error(), "not a PAN-OS") {
		t.Errorf("wrong root: %v", err)
	}
	if err := build(`<config version="10.2.0"><shared/></config>`); err == nil || !strings.Contains(err.Error(), "<devices>") {
		t.Errorf("no devices: %v", err)
	}
	if err := build(`<config version="10.2.0"><devices><entry name="localhost.localdomain"><device-group><entry name="dg1"/></device-group></entry></devices></config>`); err == nil ||
		!strings.Contains(err.Error(), "Panorama") {
		t.Errorf("panorama export: %v", err)
	}
	if err := build(`<config version="10.2.0"><devices><entry name="localhost.localdomain"/></devices></config>`); err == nil || !strings.Contains(err.Error(), "vsys") {
		t.Errorf("no vsys: %v", err)
	}
	if err := build(`<config version="10.2.0"`); err == nil {
		t.Error("malformed XML must fail")
	}
}

func TestPanosMultiVsysWarning(t *testing.T) {
	src := `<config version="10.2.0" urldb="x"><devices><entry name="localhost.localdomain"><vsys>
	  <entry name="vsys2"><zone><entry name="other"/></zone></entry>
	  <entry name="vsys1"><zone><entry name="trust"/></zone></entry></vsys></entry></devices></config>`
	v := registry[panosVendor]
	s, _, err := v.Build([]string{writeTemp(t, "x.xml", src)}, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Meta.Warnings) != 1 || !strings.Contains(s.Meta.Warnings[0], "vsys1") || !strings.Contains(s.Meta.Warnings[0], "vsys2") {
		t.Errorf("warnings = %v", s.Meta.Warnings)
	}
	var names []string
	for _, z := range s.Zones {
		names = append(names, z.Name)
	}
	if !slices.Contains(names, "trust") || slices.Contains(names, "other") {
		t.Errorf("zones = %v (vsys1 must win over document order)", names)
	}
}

func TestPanosCountersIgnoredWithWarning(t *testing.T) {
	v := registry[panosVendor]
	s, _, err := v.Build([]string{panHQ}, writeTemp(t, "c.json", "[]"))
	if err != nil {
		t.Fatal(err)
	}
	if s.Meta.Counters || len(s.Meta.Warnings) != 1 || !strings.Contains(s.Meta.Warnings[0], "counter") {
		t.Errorf("meta = %+v", s.Meta)
	}
}

// PA-2/3/6: conditions the model has no field for, ignored rulebases, missing IKE gateway.
func TestPanosConditionsAndIgnoredTables(t *testing.T) {
	src := `<config version="10.2.0" urldb="x"><devices><entry name="localhost.localdomain">
<network><tunnel><ipsec><entry name="tun1"><auto-key><ike-gateway><entry name="gone"/></ike-gateway></auto-key></entry></ipsec></tunnel></network>
<vsys><entry name="vsys1"><zone><entry name="trust"/><entry name="untrust"/></zone>
<rulebase>
 <security><rules>
  <entry name="web"><from><member>trust</member></from><to><member>untrust</member></to>
   <source><member>any</member></source><destination><member>any</member></destination>
   <application><member>any</member></application><service><member>any</member></service>
   <category><member>social-networking</member></category><schedule>work</schedule><action>allow</action></entry>
  <entry name="plain"><from><member>trust</member></from><to><member>untrust</member></to>
   <source><member>any</member></source><destination><member>any</member></destination>
   <application><member>any</member></application><service><member>any</member></service>
   <category><member>any</member></category><action>allow</action></entry>
 </rules></security>
 <pbf><rules><entry name="p1"/><entry name="p2"/></rules></pbf>
 <decryption><rules><entry name="d1"/></rules></decryption>
</rulebase></entry></vsys></entry></devices></config>`
	v := registry[panosVendor]
	s, _, err := v.Build([]string{writeTemp(t, "x.xml", src)}, "")
	if err != nil {
		t.Fatal(err)
	}
	if c := panPolicy(t, s, "web").Conditions; !slices.Contains(c, "category=social-networking") || !slices.Contains(c, "schedule=work") {
		t.Errorf("web conditions = %v", c)
	}
	if panPolicy(t, s, "plain").Narrowed() {
		t.Error("category any must not narrow the rule")
	}
	all := strings.Join(s.Meta.Warnings, "|")
	for _, want := range []string{"2 policy-based forwarding rules", "1 decryption rules", `IKE gateway "gone"`} {
		if !strings.Contains(all, want) {
			t.Errorf("missing warning %q in %v", want, s.Meta.Warnings)
		}
	}
}

// A static route may name an address object as destination; the route-based
// tunnel must still get its remote selector from it.
func TestPanosStaticRouteWithAddressObject(t *testing.T) {
	raw, err := os.ReadFile(panHQ)
	if err != nil {
		t.Fatal(err)
	}
	txt := strings.Replace(string(raw), "<destination>10.99.0.0/16</destination>", "<destination>Net-DC</destination>", 1)
	if txt == string(raw) {
		t.Fatal("sample changed: route destination not found")
	}
	path := t.TempDir() + "/hq.xml"
	if err := os.WriteFile(path, []byte(txt), 0o600); err != nil {
		t.Fatal(err)
	}
	_, ctx := panBuildFile(t, path)
	if td := ctx.TunnelByName("ipsec:tun-dc"); td == nil || len(td.Remote) != 1 || td.Remote[0].String() != "10.99.0.0/16" {
		t.Errorf("tun-dc selectors = %+v", td)
	}
}
