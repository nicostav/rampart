package audit

import (
	"strings"
	"testing"

	"fwreview/internal/fwanalysis"
	"fwreview/internal/model"
)

func TestRunCross(t *testing.T) {
	rs := defaultRules(t)
	ref := func(site, id, name string) model.PolRef { return model.PolRef{Site: site, ID: id, Name: name} }
	info := &fwanalysis.CrossInfo{
		Partial: []fwanalysis.PartialRule{{Site: "HQ", PeerSite: "BR", Policy: ref("HQ", "1", "USERS_TO_ERP"),
			Left: []fwanalysis.Atom{{Proto: "tcp", Lo: 8443, Hi: 8443}}, Via: []model.PolRef{ref("BR", "11", "ERP")}},
			{Site: "BR", PeerSite: "HQ", Policy: ref("BR", "40", "WEB_IN"), Inbound: true,
				Left: []fwanalysis.Atom{{Proto: "tcp", Lo: 5900, Hi: 5900}}, Via: []model.PolRef{ref("HQ", "9", "WEB_OUT")}}},
		Pairs: []fwanalysis.PairAtoms{
			{FromSite: "HQ", ToSite: "BR", Out: ref("HQ", "3", "JUMP"), In: ref("BR", "13", "ADMIN"), Atoms: []fwanalysis.Atom{{Proto: "tcp", Lo: 23, Hi: 23}}},
			{FromSite: "HQ", ToSite: "BR", Out: ref("HQ", "5", "WEB"), In: ref("BR", "15", "WEB"), Atoms: []fwanalysis.Atom{{Proto: "tcp", Lo: 443, Hi: 443}}},
			{FromSite: "HQ", ToSite: "BR", Out: ref("HQ", "6", "ALL"), In: ref("BR", "16", "ALL"), Atoms: []fwanalysis.Atom{{Proto: "any"}}},
			{FromSite: "HQ", ToSite: "BR", Out: ref("HQ", "7", "UNK"), In: ref("BR", "17", "UNK"), Atoms: nil},
			{FromSite: "BR", ToSite: "HQ", Out: ref("BR", "20", "LDAP"), In: ref("HQ", "30", "LDAP"), Atoms: []fwanalysis.Atom{{Proto: "tcp", Lo: 389, Hi: 389}}},
		},
	}
	got := RunCross(info, rs)
	if brTexts := strings.Join(keysOf(got["BR"]), "\n"); len(got["BR"]) != 1 ||
		!strings.Contains(brTexts, "policy:40|accepts TCP 5900 from HQ, but the matching policies there (#9 WEB_OUT) never send it") {
		t.Errorf("BR should only have the inbound partial rule (LDAP is the low tier, handled per firewall): %v", keysOf(got["BR"]))
	}
	texts := strings.Join(keysOf(got["HQ"]), "\n")
	for _, want := range []string{
		"cross-partial-rule|policy:1|allows TCP 8443 towards BR, but the matching policies there (#11 ERP) do not accept it",
		"cross-cleartext-end-to-end|policy:3|cleartext telnet (tcp/23) is accepted on both ends and passes end to end to BR (#13 ADMIN)",
	} {
		if !strings.Contains(texts, want) {
			t.Errorf("missing %q in\n%s", want, texts)
		}
	}
	if len(got["HQ"]) != 2 {
		t.Errorf("only the partial rule and the telnet pair expected, got\n%s", texts)
	}
	// cross rules never run in a single-firewall audit
	for _, f := range Run(testSite("fortigate", nil), testCtx(), rs) {
		if strings.HasPrefix(f.Key, "cross-") {
			t.Errorf("cross rule ran in a single-firewall audit: %v", f)
		}
	}
}

func vpnWith(entries ...model.IPsec) *model.VPN { return &model.VPN{IPsec: entries} }

func TestCrossVPNLifetime(t *testing.T) {
	rs := defaultRules(t)
	// FortiGate (list values, keylife) <-> pfSense/OPNsense (string lifetime): 86400 vs 28800
	// MikroTik (profile-lifetime 8h) <-> pfSense: 28800 vs 28800 -> equal
	// phase 2: each side states one value and they differ
	info := &fwanalysis.CrossInfo{
		Links: []fwanalysis.CrossLink{
			{SiteA: "HQ", SiteB: "BR1", Phase1A: "VPN_BR1", Phase1B: "ipsec:to HQ"},
			{SiteA: "BR2", SiteB: "BR1", Phase1A: "peer-hq", Phase1B: "ipsec:to HQ"},
			{SiteA: "HQ", SiteB: "BR2", Phase1A: "VPN_NOLIFE", Phase1B: "peer-x"},
			{SiteA: "HQ", SiteB: "BR2", Phase1A: "missing", Phase1B: "peer-x"},
		},
		VPN: map[string]*model.VPN{
			"HQ": vpnWith(
				model.IPsec{Name: "VPN_BR1", Settings: map[string]any{"keylife": []any{"86400"}},
					Phase2: []model.NamedSettings{{Name: "p2", Settings: map[string]any{"keylifeseconds": []any{"43200"}}}}},
				model.IPsec{Name: "VPN_NOLIFE", Settings: map[string]any{"proposal": []any{"aes256-sha256"}}}),
			"BR1": vpnWith(model.IPsec{Name: "ipsec:to HQ", Settings: map[string]any{"lifetime": "28800"},
				Phase2: []model.NamedSettings{{Name: "a", Settings: map[string]any{"lifetime": "3600"}}}}),
			"BR2": vpnWith(
				model.IPsec{Name: "peer-hq", Settings: map[string]any{"profile-lifetime": "8h"}},
				model.IPsec{Name: "peer-x", Settings: map[string]any{"profile-lifetime": "1d"}}),
		},
	}
	got := RunCross(info, rs)
	hq := strings.Join(keysOf(got["HQ"]), "\n")
	for _, want := range []string{
		"cross-vpn-lifetime|vpn:phase1 VPN_BR1|IKE SA lifetime differs from peer BR1: 86400s (1d) here, 28800s (8h) there",
		"cross-vpn-lifetime|vpn:phase1 VPN_BR1|IPsec SA (phase 2) lifetime differs from peer BR1: 43200s (12h) here, 3600s (1h) there",
	} {
		if !strings.Contains(hq, want) {
			t.Errorf("HQ missing %q in\n%s", want, hq)
		}
	}
	br1 := strings.Join(keysOf(got["BR1"]), "\n")
	if !strings.Contains(br1, "28800s (8h) here, 86400s (1d) there") {
		t.Errorf("BR1 should see the mirrored finding:\n%s", br1)
	}
	// 8h == 28800: the MikroTik/pfSense link is consistent; unknown lifetime / unknown phase 1 are skipped
	if len(got["BR2"]) != 0 || len(got["HQ"]) != 2 || len(got["BR1"]) != 2 {
		t.Errorf("unexpected findings: HQ=%d BR1=%d BR2=%v", len(got["HQ"]), len(got["BR1"]), keysOf(got["BR2"]))
	}
}

func TestParseLifetime(t *testing.T) {
	for in, want := range map[string]int{"86400": 86400, "8h": 28800, "1d": 86400, "1h30m": 5400, "45s": 45, "1w": 604800} {
		if got, ok := parseLifetime(in); !ok || got != want {
			t.Errorf("parseLifetime(%q) = %d,%v want %d", in, got, ok, want)
		}
	}
	for _, bad := range []string{"", "abc", "0", "8x", "1d foo"} {
		if _, ok := parseLifetime(bad); ok {
			t.Errorf("parseLifetime(%q) should fail", bad)
		}
	}
}

// the MikroTik profile settings are plain strings in the peer entry: the weak
// crypto rule must flag them like any other vendor's phase 1
func TestWeakCryptoSeesMikrotikProfile(t *testing.T) {
	rs := defaultRules(t)
	site := testSite("mikrotik", nil)
	site.VPN.IPsec = []model.IPsec{{Name: "peer-a", Settings: map[string]any{
		"exchange-mode": "main", "profile-dh-group": "modp1024", "profile-enc-algorithm": "3des", "profile-hash-algorithm": "sha1"}}}
	texts := strings.Join(keysOf(runRule(t, rs, "vpn-weak-crypto", site)), "\n")
	for _, want := range []string{"weak encryption algorithm '3des'", "weak hash algorithm 'sha1'", "weak DH group modp1024"} {
		if !strings.Contains(texts, want) {
			t.Errorf("missing %q in\n%s", want, texts)
		}
	}
}
