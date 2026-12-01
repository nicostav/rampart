package audit

import (
	"strings"
	"testing"

	"fwreview/internal/model"
)

func l(v ...string) []any {
	out := make([]any, len(v))
	for i, s := range v {
		out[i] = s
	}
	return out
}

// FortiGate stores every setting as a list. The check used to read plain
// strings only, so FortiGate tunnels were never looked at.
func TestVPNWeakCryptoFortiGateLists(t *testing.T) {
	rs := defaultRules(t)
	site := testSite("fortigate", nil)
	site.VPN.IPsec = []model.IPsec{
		{Name: "VPN_PARTNER",
			Settings: map[string]any{"ike-version": l("1"), "mode": l("aggressive"),
				"proposal": l("aes128-sha1", "3des-sha1"), "dhgrp": l("5", "2"), "psksecret": "[redacted]"},
			Phase2: []model.NamedSettings{{Name: "VPN_PARTNER_P2", Settings: map[string]any{
				"proposal": l("3des-sha1"), "pfs": l("disable"), "src-subnet": l("10.10.12.11", "255.255.255.255")}}}},
		{Name: "VPN_BR1",
			Settings: map[string]any{"ike-version": l("2"), "proposal": l("aes256-sha256", "aes256gcm-prfsha384"), "dhgrp": l("14", "19")},
			Phase2: []model.NamedSettings{{Name: "VPN_BR1_P2", Settings: map[string]any{
				"proposal": l("aes256-sha256"), "dhgrp": l("14")}}}},
	}
	texts := strings.Join(keysOf(runRule(t, rs, "vpn-weak-crypto", site)), "\n")
	for _, want := range []string{
		"vpn:phase1 VPN_PARTNER|weak encryption algorithm '3des'",
		"vpn:phase1 VPN_PARTNER|weak hash algorithm 'sha1'",
		"vpn:phase1 VPN_PARTNER|weak DH group 5",
		"vpn:phase1 VPN_PARTNER|weak DH group 2",
		"vpn:phase1 VPN_PARTNER|IKE aggressive mode",
		"vpn:phase2 VPN_PARTNER/VPN_PARTNER_P2|PFS disabled",
	} {
		if !strings.Contains(texts, want) {
			t.Errorf("missing %q in:\n%s", want, texts)
		}
	}
	if strings.Contains(texts, "VPN_BR1") {
		t.Errorf("strong tunnel must not be flagged:\n%s", texts)
	}

	// string-style vendors (MikroTik exchange-mode, pfSense mode) too
	site2 := testSite("mikrotik", nil)
	site2.VPN.IPsec = []model.IPsec{{Name: "peer", Settings: map[string]any{"exchange-mode": "aggressive"}}}
	if fs := runRule(t, rs, "vpn-weak-crypto", site2); len(fs) != 1 || !strings.Contains(fs[0].Text, "aggressive") {
		t.Errorf("aggressive exchange-mode not flagged: %v", keysOf(fs))
	}
	site3 := testSite("mikrotik", nil)
	site3.VPN.IPsec = []model.IPsec{{Name: "peer", Settings: map[string]any{"exchange-mode": "main"}}}
	if fs := runRule(t, rs, "vpn-weak-crypto", site3); len(fs) != 0 {
		t.Errorf("main mode flagged: %v", keysOf(fs))
	}
}

// pfSense/OPNsense nest the algorithm as a map ({"name": "3des"}).
func TestVPNWeakCryptoNestedMaps(t *testing.T) {
	rs := defaultRules(t)
	site := testSite("opnsense", nil)
	site.VPN.IPsec = []model.IPsec{{Name: "legacy",
		Settings: map[string]any{"encryption-algorithm": map[string]any{"name": "3des"}, "hash-algorithm": "sha1", "mode": "main"},
		Phase2: []model.NamedSettings{{Name: "p2", Settings: map[string]any{
			"encryption-algorithm-option": map[string]any{"name": "aes", "keylen": "256"},
			"localid":                     map[string]any{"address": "10.20.0.0", "netbits": "16", "type": "network"}}}}}}
	texts := strings.Join(keysOf(runRule(t, rs, "vpn-weak-crypto", site)), "\n")
	if !strings.Contains(texts, "vpn:phase1 legacy|weak encryption algorithm '3des' in encryption-algorithm") {
		t.Errorf("nested 3des not flagged:\n%s", texts)
	}
	if strings.Contains(texts, "phase2") {
		t.Errorf("strong nested phase 2 flagged:\n%s", texts)
	}
}

// A weak algorithm is reported even when stronger ones are offered next to it.
func TestVPNWeakCryptoReportedAlongsideStrong(t *testing.T) {
	rs := defaultRules(t)
	site := testSite("fortigate", nil)
	site.VPN.IPsec = []model.IPsec{{Name: "mixed",
		Settings: map[string]any{"proposal": l("aes256gcm-prfsha384", "aes256-sha256", "3des-sha1"), "dhgrp": l("20", "14", "2")}}}
	texts := strings.Join(keysOf(runRule(t, rs, "vpn-weak-crypto", site)), "\n")
	for _, want := range []string{"weak encryption algorithm '3des'", "weak hash algorithm 'sha1'", "weak DH group 2"} {
		if !strings.Contains(texts, want) {
			t.Errorf("missing %q next to strong proposals:\n%s", want, texts)
		}
	}
}
