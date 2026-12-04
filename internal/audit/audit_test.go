package audit

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"fwreview/internal/fwanalysis"
	"fwreview/internal/model"
)

// ---- fake Objects implementation for check tests ----

type fakeObjects struct {
	addr  map[string][]netip.Prefix
	svc   map[string][]fwanalysis.Atom
	svcOK map[string]bool
}

func (f *fakeObjects) DescribeAddress(name string) any           { return nil }
func (f *fakeObjects) DescribeService(name string) model.Service { return model.Service{Name: name} }
func (f *fakeObjects) Resolve(name string) []fwanalysis.Resolved { return nil }
func (f *fakeObjects) Nets(name string) []netip.Prefix           { return f.addr[name] }
func (f *fakeObjects) ServiceAtoms(name string) ([]fwanalysis.Atom, bool) {
	if !f.svcOK[name] {
		return nil, false
	}
	return f.svc[name], true
}
func (f *fakeObjects) Addr() fwanalysis.AddrCatalog {
	return fwanalysis.AddrCatalog{M: map[string]model.Address{}}
}

func pfx(s string) netip.Prefix {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		panic(err)
	}
	return p
}

func testCtx() *fwanalysis.Ctx {
	return &fwanalysis.Ctx{Obj: &fakeObjects{
		addr: map[string][]netip.Prefix{
			"web": {pfx("10.1.0.0/16")},
			"srv": {pfx("10.2.0.0/24")},
		},
		svc: map[string][]fwanalysis.Atom{
			"ALL":   {{Proto: "any"}},
			"https": {{Proto: "tcp", Lo: 443, Hi: 443}},
			"http":  {{Proto: "tcp", Lo: 80, Hi: 80}},
		},
		svcOK: map[string]bool{"ALL": true, "https": true, "http": true},
	}}
}

func testSite(vendor string, policies []model.Policy) *model.Site {
	return &model.Site{
		Meta:      model.Meta{Vendor: vendor, Hostname: "test"},
		Policies:  policies,
		Zones:     []*model.Zone{{Name: "WAN", Kind: "wan"}, {Name: "LAN", Kind: "internal"}},
		Addresses: map[string]model.Address{},
		Services:  map[string]model.Service{"ALL": {Name: "ALL", Kind: "service"}, "https": {Name: "https", Kind: "service"}},
	}
}

func keysOf(fs []model.Finding) []string {
	out := make([]string, 0, len(fs))
	for _, f := range fs {
		out = append(out, f.Key+"|"+f.Ref+"|"+f.Text)
	}
	return out
}

// ---- loader tests ----

func TestLoadDefaults(t *testing.T) {
	rs, err := Load("")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(rs.List) == 0 {
		t.Fatal("no rules loaded")
	}
	if len(rs.Warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", rs.Warnings)
	}
	for _, r := range rs.List {
		if !r.Enabled {
			t.Errorf("default rule %s disabled", r.Key)
		}
		if _, ok := sevRank[r.Severity]; !ok {
			t.Errorf("rule %s bad severity %q", r.Key, r.Severity)
		}
		if r.def == nil || r.params == nil {
			t.Errorf("rule %s not compiled", r.Key)
		}
	}
	// version stable across loads
	rs2, _ := Load("")
	if rs.Version != rs2.Version {
		t.Errorf("version not stable: %s vs %s", rs.Version, rs2.Version)
	}
}

func TestLoadOverrideMerge(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rules.yaml")
	override := `
rules:
  - key: policy-any-source-wan
    severity: medium      # override severity only
  - key: policy-disabled
    enabled: false         # disable a default rule
  - key: custom-min-dh
    check: vpn_weak_crypto
    vendor: any
    category: vpn
    severity: critical
    title: "Custom DH floor"
    params:
      min_dh_group: 19
      weak_enc: [des]
      weak_hash: [md5]
      require_pfs: true
`
	if err := os.WriteFile(path, []byte(override), 0o644); err != nil {
		t.Fatal(err)
	}
	rs, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	byKey := map[string]Rule{}
	for _, r := range rs.List {
		byKey[r.Key] = r
	}
	if got := byKey["policy-any-source-wan"].Severity; got != "medium" {
		t.Errorf("severity override not applied: %q", got)
	}
	if byKey["policy-any-source-wan"].Check != "policy_any_source_wan" {
		t.Errorf("merge lost check field: %q", byKey["policy-any-source-wan"].Check)
	}
	if byKey["policy-disabled"].Enabled {
		t.Error("enabled:false not applied")
	}
	c := byKey["custom-min-dh"]
	if c.Severity != "critical" || c.Title != "Custom DH floor" {
		t.Errorf("new rule not compiled right: %+v", c)
	}
	params, ok := c.params.(*weakCryptoParams)
	if !ok || params.MinDHGroup != 19 {
		t.Errorf("params not decoded into check struct: %+v", c.params)
	}
}

func TestLoadInvalid(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(bad, []byte("rules:\n  - key: x\n    check: no_such_check\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rs, err := Load(bad)
	if err != nil {
		t.Fatalf("unknown check should be a warning, not a load error: %v", err)
	}
	if len(rs.Warnings) == 0 {
		t.Error("expected warning for unknown check")
	}
	for _, r := range rs.List {
		if r.Key == "x" {
			t.Error("rule with unknown check should be skipped")
		}
	}
	// broken yaml is a hard error
	if err := os.WriteFile(bad, []byte("rules: [unclosed"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(bad); err == nil {
		t.Error("expected error for broken yaml")
	}
	// unknown field (typo) is a hard error thanks to KnownFields
	if err := os.WriteFile(bad, []byte("rules:\n  - key: x\n    check: policy_unnamed\n    severty: info\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(bad); err == nil {
		t.Error("expected error for unknown field 'severty'")
	}
	// bad severity -> warning + skip
	if err := os.WriteFile(bad, []byte("rules:\n  - key: y\n    check: policy_unnamed\n    severity: fatal\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rs, err = Load(bad)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(rs.Warnings) == 0 {
		t.Error("expected warning for bad severity")
	}
}

func TestStoreHotReload(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rules.yaml")
	os.WriteFile(path, []byte("rules:\n  - key: policy-disabled\n    enabled: false\n"), 0o644)
	s := NewStore(path)
	r1 := s.Get()
	if r1 == nil {
		t.Fatal("no rules")
	}
	v1 := r1.Version
	// change the file -> version must change on next Get
	os.WriteFile(path, []byte("rules:\n  - key: policy-disabled\n    enabled: true\n    severity: medium\n# changed\n"), 0o644)
	r2 := s.Get()
	if r2.Version == v1 {
		t.Error("store did not reload after file change")
	}
	// broken file -> keep last good, warning surfaced
	os.WriteFile(path, []byte("rules: [broken"), 0o644)
	r3 := s.Get()
	if r3 == nil {
		t.Fatal("rules lost after broken file")
	}
	if len(r3.Warnings) == 0 || !strings.Contains(r3.Warnings[0], "broken") && !strings.Contains(strings.Join(r3.Warnings, " "), "rules file") {
		t.Errorf("expected load error as warning, got %v", r3.Warnings)
	}
}

func TestRunVendorFilter(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rules.yaml")
	os.WriteFile(path, []byte("rules:\n  - key: mt-only\n    check: policy_unnamed\n    vendor: mikrotik\n"), 0o644)
	rs, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	pol := []model.Policy{{Seq: 1, ID: "1", Action: "accept", Status: "enable", Srcintf: []string{"WAN"}, Dstintf: []string{"LAN"}, Srcaddr: []string{"all"}, Dstaddr: []string{"srv"}, Service: []string{"https"}}}
	fg := Run(testSite("fortigate", pol), testCtx(), rs)
	for _, f := range fg {
		if f.Key == "mt-only" {
			t.Error("mikrotik-only rule ran for fortigate site")
		}
	}
	mt := Run(testSite("mikrotik", pol), testCtx(), rs)
	found := false
	for _, f := range mt {
		if f.Key == "mt-only" {
			found = true
			if f.Severity != SevInfo || f.Category != CatPolicy || f.Title == "" {
				t.Errorf("finding fields not filled from rule: %+v", f)
			}
		}
	}
	if !found {
		t.Error("mikrotik-only rule did not run for mikrotik site")
	}
}

// ---- check tests ----

func runRule(t *testing.T, rs *Rules, key string, site *model.Site) []model.Finding {
	t.Helper()
	for i := range rs.List {
		if rs.List[i].Key == key {
			r := rs.List[i]
			out := r.def.Run(site, testCtx(), r.params)
			for j := range out {
				out[j].Key = r.Key
			}
			return out
		}
	}
	t.Fatalf("rule %s not found", key)
	return nil
}

func defaultRules(t *testing.T) *Rules {
	t.Helper()
	rs, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

func TestPolicyShadowed(t *testing.T) {
	rs := defaultRules(t)
	cover := model.Policy{Seq: 1, ID: "1", Name: "wide", Action: "accept", Status: "enable",
		Srcintf: []string{"(any)"}, Dstintf: []string{"LAN"}, Srcaddr: []string{"all"}, Dstaddr: []string{"srv"}, Service: []string{"ALL"}}
	sub := model.Policy{Seq: 2, ID: "2", Name: "narrow", Action: "accept", Status: "enable",
		Srcintf: []string{"WAN"}, Dstintf: []string{"LAN"}, Srcaddr: []string{"web"}, Dstaddr: []string{"srv"}, Service: []string{"https"}}
	other := model.Policy{Seq: 3, ID: "3", Name: "elsewhere", Action: "accept", Status: "enable",
		Srcintf: []string{"DMZ"}, Dstintf: []string{"DMZ"}, Srcaddr: []string{"web"}, Dstaddr: []string{"srv"}, Service: []string{"https"}}
	site := testSite("mikrotik", []model.Policy{cover, sub, other})
	fs := runRule(t, rs, "policy-shadowed", site)
	if len(fs) != 1 || fs[0].Ref != "policy:2" {
		t.Fatalf("expected exactly policy:2 shadowed, got %v", keysOf(fs))
	}
	if !strings.HasPrefix(fs[0].Text, "shadowed:") {
		t.Errorf("same-action cover must say shadowed, not redundant: %q", fs[0].Text)
	}
	// different action -> "shadowed"
	denyCover := cover
	denyCover.Action = "deny"
	denyCover.ID = "9"
	site2 := testSite("mikrotik", []model.Policy{denyCover, sub})
	fs = runRule(t, rs, "policy-shadowed", site2)
	if len(fs) != 1 || !strings.Contains(fs[0].Text, "shadowed") {
		t.Fatalf("expected shadowed finding, got %v", keysOf(fs))
	}
	// unknown service in the sub rule (cover without ALL) -> conservative, no verdict
	bad := sub
	bad.Service = []string{"mystery"}
	narrowCover := cover
	narrowCover.Service = []string{"https"}
	site3 := testSite("mikrotik", []model.Policy{narrowCover, bad})
	fs = runRule(t, rs, "policy-shadowed", site3)
	if len(fs) != 0 {
		t.Fatalf("unknown service must not produce shadow verdict, got %v", keysOf(fs))
	}
	// cover ALL services does cover even an unknown sub service
	site4 := testSite("mikrotik", []model.Policy{cover, bad})
	fs = runRule(t, rs, "policy-shadowed", site4)
	if len(fs) != 1 {
		t.Fatalf("ALL-service cover should shadow unknown-service sub, got %v", keysOf(fs))
	}
}

func TestPolicyAnySourceWAN(t *testing.T) {
	rs := defaultRules(t)
	p := model.Policy{Seq: 1, ID: "1", Action: "accept", Status: "enable",
		Srcintf: []string{"WAN"}, Dstintf: []string{"LAN"}, Srcaddr: []string{"all"}, Dstaddr: []string{"srv"}, Service: []string{"https"}}
	fs := runRule(t, rs, "policy-any-source-wan", testSite("fortigate", []model.Policy{p}))
	if len(fs) != 1 || fs[0].Ref != "policy:1" {
		t.Fatalf("expected one any-source-wan finding, got %v", keysOf(fs))
	}
	// "(any)" source interface also includes the WAN zone
	p2 := p
	p2.Srcintf = []string{"(any)"}
	fs = runRule(t, rs, "policy-any-source-wan", testSite("mikrotik", []model.Policy{p2}))
	if len(fs) != 1 {
		t.Fatalf("(any) srcintf with WAN zone should fire, got %v", keysOf(fs))
	}
	// no WAN zone on the site -> never fires
	site := testSite("mikrotik", []model.Policy{p})
	site.Zones = []*model.Zone{{Name: "LAN", Kind: "internal"}}
	fs = runRule(t, rs, "policy-any-source-wan", site)
	if len(fs) != 0 {
		t.Fatalf("no WAN zone -> no finding, got %v", keysOf(fs))
	}
}

func TestPolicyUnknownObject(t *testing.T) {
	rs := defaultRules(t)
	p := model.Policy{Seq: 1, ID: "7", Action: "accept", Status: "enable",
		Srcintf: []string{"WAN"}, Dstintf: []string{"LAN"}, Srcaddr: []string{"ghost"}, Dstaddr: []string{"all"}, Service: []string{"nosvc"}}
	fs := runRule(t, rs, "policy-unknown-object", testSite("mikrotik", []model.Policy{p}))
	if len(fs) != 1 || !strings.Contains(fs[0].Text, "ghost") || !strings.Contains(fs[0].Text, "nosvc") {
		t.Fatalf("expected unknown object finding, got %v", keysOf(fs))
	}
}

func TestObjectAndZoneChecks(t *testing.T) {
	rs := defaultRules(t)
	isNet := true
	site := testSite("mikrotik", []model.Policy{{
		Seq: 1, ID: "1", Action: "accept", Status: "enable",
		Srcintf: []string{"LAN"}, Dstintf: []string{"WAN"}, Srcaddr: []string{"used-obj"}, Dstaddr: []string{"all"}, Service: []string{"https"},
	}})
	site.Addresses = map[string]model.Address{
		"all":      {Name: "all", Kind: "builtin", Type: "any"},
		"used-obj": {Name: "used-obj", Kind: "address", Type: "ipmask", IsNetwork: &isNet, UsedIn: []string{"1"}, Zones: []string{"LAN"}},
		"orphan":   {Name: "orphan", Kind: "address", Type: "ipmask", Values: []string{"192.0.2.0/24"}},
		"nozone":   {Name: "nozone", Kind: "address", Type: "ipmask", IsNetwork: &isNet, UsedIn: []string{"1"}},
	}
	site.Services = map[string]model.Service{
		"https":  {Name: "https", Kind: "service", UsedIn: []string{"1"}},
		"oldsvc": {Name: "oldsvc", Kind: "service"},
	}
	site.Zones = []*model.Zone{
		{Name: "LAN", Kind: "internal", Subnets: []model.ZoneSubnet{{Name: "lan", Values: []string{"10.0.0.0/8"}}}},
		{Name: "WAN", Kind: "wan"}, // no subnets
		{Name: "DMZ", Kind: "internal", Subnets: []model.ZoneSubnet{{Name: "dmz", Values: []string{"172.16.0.0/12"}}}}, // unused
	}
	fs := runRule(t, rs, "object-unused", site)
	texts := strings.Join(keysOf(fs), ";")
	if !strings.Contains(texts, "object:orphan") || !strings.Contains(texts, "object:oldsvc") {
		t.Errorf("expected orphan + oldsvc unused, got %v", keysOf(fs))
	}
	if strings.Contains(texts, "object:all") || strings.Contains(texts, "used-obj") {
		t.Errorf("builtin/used objects must not be flagged: %v", keysOf(fs))
	}
	fs = runRule(t, rs, "object-not-in-zone", site)
	if len(fs) != 1 || fs[0].Ref != "object:nozone" {
		t.Errorf("expected only nozone, got %v", keysOf(fs))
	}
	fs = runRule(t, rs, "zone-no-subnets", site)
	if len(fs) != 1 || fs[0].Ref != "zone:WAN" {
		t.Errorf("expected only WAN no-subnets, got %v", keysOf(fs))
	}
	fs = runRule(t, rs, "zone-unused", site)
	if len(fs) != 1 || fs[0].Ref != "zone:DMZ" {
		t.Errorf("expected only DMZ unused, got %v", keysOf(fs))
	}
}

func TestVPNWeakCrypto(t *testing.T) {
	rs := defaultRules(t)
	site := testSite("mikrotik", nil)
	site.VPN.IPsecProposals = []model.NamedSettings{{
		Name: "weak",
		Settings: map[string]any{
			"enc-algorithms":  "3des,aes-256-cbc",
			"auth-algorithms": "md5,sha256",
			"pfs-group":       "modp1024",
		},
	}}
	site.VPN.IPsec = []model.IPsec{{
		Name:     "hq",
		Settings: map[string]any{"proposal": "aes256-sha1 2", "pfs": "disable"},
	}}
	fs := runRule(t, rs, "vpn-weak-crypto", site)
	texts := strings.Join(keysOf(fs), "\n")
	for _, want := range []string{"weak encryption algorithm '3des'", "weak hash algorithm 'md5'", "weak DH group modp1024", "weak hash algorithm 'sha1'", "weak DH group 2", "PFS disabled"} {
		if !strings.Contains(texts, want) {
			t.Errorf("missing finding %q in:\n%s", want, texts)
		}
	}
	if strings.Contains(texts, "aes-256") || strings.Contains(texts, "sha256'") {
		t.Errorf("strong algorithms must not be flagged:\n%s", texts)
	}
	// strong config -> no findings
	site2 := testSite("mikrotik", nil)
	site2.VPN.IPsecProposals = []model.NamedSettings{{
		Name: "strong",
		Settings: map[string]any{
			"enc-algorithms":  "aes-256-gcm",
			"auth-algorithms": "sha256",
			"pfs-group":       "modp2048",
		},
	}}
	if fs := runRule(t, rs, "vpn-weak-crypto", site2); len(fs) != 0 {
		t.Errorf("strong proposal flagged: %v", keysOf(fs))
	}
}

func TestWireGuardPSK(t *testing.T) {
	rs := defaultRules(t)
	site := testSite("mikrotik", nil)
	site.VPN.Wireguard = []model.Wireguard{{
		Name: "wg1",
		Peers: []model.WireguardPeer{
			{Name: "peer-with", Settings: map[string]any{"preshared-key": "[redacted]"}},
			{Name: "peer-without", Settings: map[string]any{"public-key": "abc"}},
		},
	}}
	fs := runRule(t, rs, "vpn-wg-no-psk", site)
	if len(fs) != 1 || !strings.Contains(fs[0].Ref, "peer-without") {
		t.Fatalf("expected only peer-without flagged, got %v", keysOf(fs))
	}
}

func TestRunSortsBySeverity(t *testing.T) {
	rs := defaultRules(t)
	p := model.Policy{Seq: 1, ID: "1", Action: "accept", Status: "enable",
		Srcintf: []string{"WAN"}, Dstintf: []string{"LAN"}, Srcaddr: []string{"all"}, Dstaddr: []string{"all"}, Service: []string{"ALL"}}
	site := testSite("fortigate", []model.Policy{p})
	fs := Run(site, testCtx(), rs)
	if len(fs) == 0 {
		t.Fatal("no findings")
	}
	for i := 1; i < len(fs); i++ {
		if sevRank[fs[i-1].Severity] > sevRank[fs[i].Severity] {
			t.Errorf("not sorted by severity: %v", keysOf(fs))
			break
		}
	}
	if fs[0].Severity != SevCritical {
		t.Errorf("most severe first expected, got %v", keysOf(fs))
	}
}
