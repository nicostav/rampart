package vendors

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestIsSecretKey(t *testing.T) {
	secret := []string{
		"psksecret", "psksecret-remote", "ppk-secret", "passwd", "password", "auth-pwd",
		"pre-shared-key", "preshared_key", "private-key", "private_key", "secret",
		"tls", "tls-static-key", "auth-key", "key", "passphrase", "snmp-community",
		"Auth-Token", "xauth-password", "pass", "ipv4/subnet/auth-pwd",
	}
	for _, k := range secret {
		if !isSecretKey(k) {
			t.Errorf("%q should be treated as secret", k)
		}
	}
	plain := []string{
		"public-key", "pubkey", "name", "remote-gw", "passive", "bypass", "keylife",
		"key-size", "keepalive", "persistent-keepalive", "proposal", "interface",
		"exchange-mode", "dhgrp", "endpoint-address", "peer", "mode", "tls-min-version", "tls-ciphers",
	}
	for _, k := range plain {
		if isSecretKey(k) {
			t.Errorf("%q must stay visible", k)
		}
	}
}

func TestRedactSecretsNested(t *testing.T) {
	m := map[string]any{
		"name":           "x",
		"authentication": map[string]any{"pre-shared-key": "S1", "method": "psk-ish"},
		"list":           []any{map[string]any{"passwd": "S2", "id": "1"}},
	}
	redactSecrets(m)
	b, _ := json.Marshal(m)
	for _, s := range []string{"S1", "S2"} {
		if strings.Contains(string(b), `"`+s+`"`) {
			t.Errorf("%s leaked: %s", s, b)
		}
	}
	if !strings.Contains(string(b), `"method":"psk-ish"`) && !strings.Contains(string(b), `"method":"[redacted]"`) {
		t.Errorf("unexpected: %s", b)
	}
}

// assertNoLeak builds the config with every marker injected and fails when a
// marker value appears anywhere in the serialized output.
func assertNoLeak(t *testing.T, vendor, file, content string, markers []string) {
	t.Helper()
	v, ok := Get(vendor)
	if !ok {
		t.Fatalf("vendor %s not registered", vendor)
	}
	data, _, err := v.Build([]string{writeTemp(t, file, content)}, "")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range markers {
		if strings.Contains(string(raw), m) {
			t.Errorf("%s: secret %q reached the serialized output", vendor, m)
		}
	}
	if !strings.Contains(string(raw), redacted) {
		t.Errorf("%s: no redacted placeholder in output; markers were not parsed at all", vendor)
	}
}

func TestNoSecretsInOutputMikrotik(t *testing.T) {
	markers := []string{"MARK-MT-PASSPHRASE", "MARK-MT-PPK", "SECRET-PRIVATE-KEY", "SECRET-PSK", "SECRET-EAP", "MARK-MT-PW"}
	src := strings.Replace(mtVPNSample, "exchange-mode=ike2", "exchange-mode=ike2 passphrase=MARK-MT-PASSPHRASE ppk-secret=MARK-MT-PPK", 1)
	src = strings.Replace(src, "secret=SECRET-EAP", "secret=SECRET-EAP password=MARK-MT-PW", 1)
	assertNoLeak(t, "mikrotik", "mt.rsc", src, markers)
}

func TestNoSecretsInOutputFortigate(t *testing.T) {
	markers := []string{"SECRET-PSK-S2S", "SECRET-PSK-DIALUP", "MARK-FG-REMOTE", "MARK-FG-PPK", "MARK-FG-PASSWD", "MARK-FG-NESTED"}
	src := strings.Replace(fgVPNSample, "set psksecret SECRET-PSK-S2S",
		"set psksecret SECRET-PSK-S2S\n        set psksecret-remote MARK-FG-REMOTE\n        set ppk-secret MARK-FG-PPK\n        set passwd MARK-FG-PASSWD", 1)
	src = strings.Replace(src, "edit \"subnet\"\n                set subnet 10.99.0.0 255.255.255.0",
		"edit \"subnet\"\n                set subnet 10.99.0.0 255.255.255.0\n                set auth-pwd MARK-FG-NESTED", 1)
	if !strings.Contains(src, "MARK-FG-NESTED") {
		t.Fatal("test fixture did not inject the nested secret")
	}
	assertNoLeak(t, "fortigate", "fgt.txt", src, markers)
}

func TestNoSecretsInOutputBSD(t *testing.T) {
	for flavor, file := range map[string]string{"pfsense": "pf_hq.xml", "opnsense": "opnsense_branch.xml"} {
		b, err := os.ReadFile("../../testdata/samples/" + file)
		if err != nil {
			t.Fatal(err)
		}
		src := strings.Replace(string(b), "<pre-shared-key>",
			"<passphrase>MARK-BS-PASS</passphrase><ppk-secret>MARK-BS-PPK</ppk-secret><pre-shared-key>", 1)
		assertNoLeak(t, flavor, file, src, []string{"SUPER-SECRET-PSK", "MARK-BS-PASS", "MARK-BS-PPK"})
	}
}

// P-10: an IPv6 dotted-style mask with a hole is not a prefix.
func TestParseFortiCIDRIPv6NonContiguous(t *testing.T) {
	if _, ok := parseFortiCIDR("2001:db8::", "ffff:ffff::"); !ok {
		t.Error("contiguous mask rejected")
	}
	if p, ok := parseFortiCIDR("2001:db8::", "ffff:0:ffff::"); ok {
		t.Errorf("non-contiguous mask accepted as %v", p)
	}
}
