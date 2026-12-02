package vendors

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"fwreview/internal/fwanalysis"
	"fwreview/internal/model"
)

func TestBsSniff(t *testing.T) {
	pf, _ := Get(pfsenseVendor)
	op, _ := Get(opnsenseVendor)
	if pf == nil || op == nil {
		t.Fatal("pfsense/opnsense vendors not registered")
	}
	pfXML := `<?xml version="1.0"?>` + "\n" + `<pfsense version="24.11"><system><hostname>x</hostname></system></pfsense>`
	opXML := `<?xml version="1.0"?>` + "\n" + `<opnsense version="24.7"><system><hostname>x</hostname></system></opnsense>`
	if !pf.Sniff(pfXML) || pf.Sniff(opXML) {
		t.Error("pfsense sniff wrong")
	}
	if !op.Sniff(opXML) || op.Sniff(pfXML) {
		t.Error("opnsense sniff wrong")
	}
	fgtText, _ := os.ReadFile("../../testdata/samples/fgt_hq.txt")
	if pf.Sniff(string(fgtText)) || op.Sniff(string(fgtText)) {
		t.Error("bsd sniffs must not match a FortiGate export")
	}
	// Detect picks the right vendor per sample file
	if d, _ := Detect([]string{"../../testdata/samples/pf_hq.xml"}); d != pfsenseVendor {
		t.Errorf("Detect(pf_hq.xml) = %q, want pfsense", d)
	}
	if d, _ := Detect([]string{"../../testdata/samples/opnsense_branch.xml"}); d != opnsenseVendor {
		t.Errorf("Detect(opnsense_branch.xml) = %q, want opnsense", d)
	}
}

func TestBsTreeParse(t *testing.T) {
	root, err := parseBsXML(`<?xml version="1.0"?>
<pfsense version="24.11">
  <filter>
    <rule><tracker>1</tracker><type>pass</type><log/></rule>
    <rule><tracker>2</tracker><type>block</type><disabled/></rule>
  </filter>
</pfsense>`)
	if err != nil {
		t.Fatal(err)
	}
	if root.Name != "pfsense" || root.Attrs["version"] != "24.11" {
		t.Errorf("root = %s %v", root.Name, root.Attrs)
	}
	rules := root.at("filter").kids("rule")
	if len(rules) != 2 {
		t.Fatalf("rules = %d", len(rules))
	}
	if rules[0].val("tracker") != "1" || !rules[0].has("log") || rules[0].val("log") != "" {
		t.Error("rule 1: empty <log/> element must exist with empty text")
	}
	if !rules[1].has("disabled") || !bsIsTrue(rules[1], "disabled") {
		t.Error("rule 2: <disabled/> must count as true")
	}
	if root.at("filter").val("missing") != "" || root.at("nope").has("x") {
		t.Error("missing paths must be empty/false (nil-safe)")
	}
}

func buildSample(t *testing.T, flavor, file string) (*fwanalysis.SiteCtx, *model.Site) {
	t.Helper()
	v, ok := Get(flavor)
	if !ok {
		t.Fatalf("vendor %s not registered", flavor)
	}
	data, ctx, err := v.Build([]string{file}, "")
	if err != nil {
		t.Fatal(err)
	}
	return &fwanalysis.SiteCtx{ID: data.Meta.Hostname, Ctx: ctx}, data
}

func TestBsBuildPfSense(t *testing.T) {
	sc, data := buildSample(t, pfsenseVendor, "../../testdata/samples/pf_hq.xml")
	ctx := sc.Ctx
	if data.Meta.Vendor != "pfsense" {
		t.Errorf("vendor = %q", data.Meta.Vendor)
	}
	if data.Meta.Hostname != "pf-hq.example.com" {
		t.Errorf("hostname = %q", data.Meta.Hostname)
	}
	zoneKind := map[string]string{}
	for _, z := range data.Zones {
		zoneKind[z.Name] = z.Kind
	}
	for name, kind := range map[string]string{"WAN uplink": "wan", "LAN": "internal", "DMZ": "internal", "ipsec:to-branch": "ipsec"} {
		if zoneKind[name] != kind {
			t.Errorf("zone %s kind = %q, want %q", name, zoneKind[name], kind)
		}
	}
	// 6 filter rules + 2 synthesized tunnel policies
	if len(data.Policies) != 8 {
		t.Errorf("policies = %d, want 8", len(data.Policies))
	}
	// phase-2 selectors became a tunnel
	if len(ctx.Tunnels) != 1 {
		t.Fatalf("tunnels = %d", len(ctx.Tunnels))
	}
	tn := ctx.Tunnels[0]
	if tn.Name != "ipsec:to-branch" || len(tn.Local) != 1 || tn.Local[0].String() != "10.10.0.0/24" || tn.Remote[0].String() != "10.20.0.0/16" {
		t.Errorf("tunnel = %+v", tn)
	}
	// secrets redacted
	psk, _ := data.VPN.IPsec[0].Settings["pre-shared-key"].(string)
	if psk != redacted {
		t.Errorf("pre-shared-key = %v, want redacted", data.VPN.IPsec[0].Settings["pre-shared-key"])
	}
	// services: literal + ports alias
	svc := data.Services["WEB_PORTS"]
	atoms, ok := ctx.Obj.ServiceAtoms("WEB_PORTS")
	if !ok || len(atoms) != 2 {
		t.Errorf("WEB_PORTS atoms = %v ok=%v", atoms, ok)
	}
	if svc.Kind != "service" {
		t.Errorf("WEB_PORTS kind = %q", svc.Kind)
	}
	// alias group
	if a := data.Addresses["MULTI-HOSTS"]; a.Kind != "group" || len(a.Members) != 2 {
		t.Errorf("MULTI-HOSTS = %+v", a)
	}
	// NAT heuristic: lan→wan pass got the manual hybrid rule
	var lanWAN *struct {
		nat  string
		pool []string
	}
	_ = lanWAN
	for _, p := range data.Policies {
		if p.ID == "1700000001" && (p.Nat != "enable" || len(p.Poolname) == 0) {
			t.Errorf("rule 1700000001 nat = %s %v, want enable with pool", p.Nat, p.Poolname)
		}
	}
	// flags: any-source on the wan pass rule
	found := false
	for _, p := range data.Policies {
		if p.ID == "1700000003" {
			for _, f := range p.Flags {
				if f.Key == "any-source" {
					found = true
				}
			}
		}
	}
	if !found {
		t.Error("wan pass rule missing any-source flag")
	}
}

func TestBsBuildOpnsense(t *testing.T) {
	_, data := buildSample(t, opnsenseVendor, "../../testdata/samples/opnsense_branch.xml")
	if len(data.VPN.Wireguard) != 1 || data.VPN.Wireguard[0].Name != "wg0" {
		t.Fatalf("wireguard = %+v", data.VPN.Wireguard)
	}
	wg := data.VPN.Wireguard[0]
	if wg.Settings["private-key"] != redacted {
		t.Errorf("private-key = %v", wg.Settings["private-key"])
	}
	if len(wg.Peers) != 1 || wg.Peers[0].Settings["preshared-key"] != redacted {
		t.Errorf("peers = %+v", wg.Peers)
	}
	kind := ""
	for _, z := range data.Zones {
		if z.Name == "Roadwarrior WG" {
			kind = z.Kind
		}
	}
	if kind != "wireguard" {
		t.Errorf("wg0 zone kind = %q", kind)
	}
}

func TestBsLinkSitesS2S(t *testing.T) {
	hq, _ := buildSample(t, pfsenseVendor, "../../testdata/samples/pf_hq.xml")
	br, _ := buildSample(t, opnsenseVendor, "../../testdata/samples/opnsense_branch.xml")
	hq.ID, br.ID = "HQ", "BR"
	links, paths, oneSided, err := fwanalysis.LinkSites([]fwanalysis.SiteCtx{*hq, *br})
	if err != nil {
		t.Fatal(err)
	}
	if len(links) != 1 || !links[0].SelectorsMatch {
		t.Fatalf("links = %+v", links)
	}
	if len(paths) == 0 {
		t.Error("no end-to-end paths through the S2S tunnel")
	}
	if len(oneSided) != 0 {
		t.Errorf("one_sided = %+v", oneSided)
	}
}

func TestBsCountersByTracker(t *testing.T) {
	dir := t.TempDir()
	counters := filepath.Join(dir, "counters.json")
	rows := []map[string]any{
		{"tracker": "1700000003", "action": "pass", "bytes": "1.5 GB", "packets": 1234},
		{"tracker": "1700000005", "action": "block", "bytes": 0},
	}
	raw, _ := json.Marshal(rows)
	if err := os.WriteFile(counters, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	v, _ := Get(pfsenseVendor)
	data, _, err := v.Build([]string{"../../testdata/samples/pf_hq.xml"}, counters)
	if err != nil {
		t.Fatal(err)
	}
	if !data.Meta.Counters {
		t.Error("counters flag not set")
	}
	for _, p := range data.Policies {
		if p.ID == "1700000003" {
			v, ok := p.BytesNumVal()
			if !ok || v <= 0 {
				t.Errorf("rule 1700000003 bytes_num = %v ok=%v", v, ok)
			}
		}
	}
	// trackers that match nothing → warning
	rows[0]["tracker"] = "9999999999"
	rows[1]["tracker"] = "8888888888"
	raw, _ = json.Marshal(rows)
	os.WriteFile(counters, raw, 0o644)
	data2, _, err := v.Build([]string{"../../testdata/samples/pf_hq.xml"}, counters)
	if err != nil {
		t.Fatal(err)
	}
	if len(data2.Meta.Warnings) == 0 {
		t.Error("expected a counters warning for unmatched trackers")
	}
}

// TestBsUserSamplesS2S parses the generated sample pair (classic pfSense
// shape + OPNsense MVC shape, connected by S2S IPsec) and asserts the
// cross-site link is found. Frozen copies live in testdata/samples (the
// originals in samples/ are generated and may be regenerated).
func TestBsUserSamplesS2S(t *testing.T) {
	bernFile := "../../testdata/samples/config-fw-bern-01-pfsense.xml"
	zrhFile := "../../testdata/samples/config-fw-zrh-01-opnsense.xml"
	if _, err := os.Stat(bernFile); err != nil {
		t.Skip("generated sample pair not present")
	}
	if d, _ := Detect([]string{bernFile}); d != pfsenseVendor {
		t.Errorf("Detect(bern) = %q", d)
	}
	if d, _ := Detect([]string{zrhFile}); d != opnsenseVendor {
		t.Errorf("Detect(zrh) = %q", d)
	}
	bern, bernData := buildSample(t, pfsenseVendor, bernFile)
	zrh, zrhData := buildSample(t, opnsenseVendor, zrhFile)
	bern.ID, zrh.ID = "BERN", "ZRH"

	// both shapes parsed: pfSense classic rules + OPNsense MVC rules
	if len(bernData.Policies) < 14 {
		t.Errorf("BERN policies = %d, want >= 14 (14 filter rules + tunnel policies)", len(bernData.Policies))
	}
	if len(zrhData.Policies) < 10 {
		t.Errorf("ZRH policies = %d, want >= 10 (10 MVC rules + tunnel policies)", len(zrhData.Policies))
	}
	// WEB_PORTS port alias (type "port") resolved in both
	for _, d := range []*model.Site{bernData, zrhData} {
		if s, ok := d.Services["WEB_PORTS"]; !ok || s.Kind != "service" {
			t.Errorf("WEB_PORTS service missing/unknown in %s: %+v", d.Meta.Hostname, s)
		}
	}
	// nested PSK redacted (pfSense <authentication><pre-shared-key>)
	auth, _ := bernData.VPN.IPsec[0].Settings["authentication"].(map[string]any)
	if auth["pre-shared-key"] != redacted {
		t.Errorf("nested pre-shared-key = %v, want redacted", auth["pre-shared-key"])
	}

	// the S2S tunnel links both ways with matching selectors
	links, paths, oneSided, err := fwanalysis.LinkSites([]fwanalysis.SiteCtx{*bern, *zrh})
	if err != nil {
		t.Fatal(err)
	}
	if len(links) != 1 || !links[0].SelectorsMatch {
		t.Fatalf("links = %+v", links)
	}
	if len(paths) == 0 || len(oneSided) != 0 {
		t.Errorf("paths = %d, one_sided = %d %+v", len(paths), len(oneSided), oneSided)
	}
	// phase-2 selector with type "lan" resolved to the lan subnet
	tn := bern.Ctx.Tunnels[0]
	var hasLan bool
	for _, p := range tn.Local {
		if p.String() == "10.20.0.0/24" { // bern lan subnet
			hasLan = true
		}
	}
	if !hasLan {
		t.Errorf("tunnel local selectors = %v, want bern lan 10.20.0.0/24", tn.Local)
	}
}

func TestBsServiceAtoms(t *testing.T) {
	sc, _ := buildSample(t, pfsenseVendor, "../../testdata/samples/pf_hq.xml")
	obj := sc.Ctx.Obj.(*bsObjects)
	// literal range + tcp/udp split
	a := bsPortAtoms([]string{"tcp"}, bsPortFields("80,443,1024:65535"))
	if len(a) != 3 || a[2].Lo != 1024 || a[2].Hi != 65535 {
		t.Errorf("port atoms = %+v", a)
	}
	a = bsPortAtoms(bsSplitProto("tcp/udp"), bsPortFields("53"))
	if len(a) != 2 || a[0].Proto != "tcp" || a[1].Proto != "udp" {
		t.Errorf("tcp/udp atoms = %+v", a)
	}
	// registerService: icmp + alias + ALL
	if n := obj.registerService("icmp", "", "8"); n != "ICMP" {
		t.Errorf("icmp name = %q", n)
	}
	atoms, ok := obj.ServiceAtoms("ICMP")
	if !ok || len(atoms) != 1 || atoms[0].Lo != 8 || atoms[0].Hi != 8 {
		t.Errorf("icmp atoms = %v", atoms)
	}
	if n := obj.registerService("", "", ""); n != "ALL" {
		t.Errorf("ALL name = %q", n)
	}
	if n := obj.registerService("gre", "", ""); n != "GRE" {
		t.Errorf("gre name = %q", n)
	}
	atoms, ok = obj.ServiceAtoms("GRE")
	if !ok || atoms[0].Proto != "gre" {
		t.Errorf("gre atoms = %v", atoms)
	}
	if !slices.Contains(obj.svcO, "WEB_PORTS") {
		t.Error("WEB_PORTS not registered as service")
	}
}
