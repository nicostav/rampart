package vendors

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeTemp writes content to a temp file and returns its path (Build takes paths).
func writeTemp(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

const mtVPNSample = `# RouterOS v7 export with WireGuard + IPsec dialup (synthetic)
/system identity
set name=MT-WG
/interface list
add name=LAN
/interface list member
add list=LAN interface=bridge-lan
/ip address
add address=10.10.0.1/24 interface=bridge-lan comment="LAN subnet"
/ip pool
add name=vpn-pool ranges=10.99.0.2-10.99.0.50
/interface wireguard
add name=wg1 listen-port=13231 private-key=SECRET-PRIVATE-KEY mtu=1420 comment="roadwarrior"
/interface wireguard peer
add interface=wg1 public-key=PEER-PUB-KEY-1 allowed-address=10.99.0.2/32 endpoint-address=198.51.100.7 endpoint-port=13231 persistent-keepalive=25s preshared-key=SECRET-PSK comment="alice-laptop"
add interface=wg1 public-key=PEER-PUB-KEY-2 allowed-address=10.99.0.3/32 comment="bob-phone" disabled=yes
/ip ipsec mode-config
add name=mc-rw address-pool=vpn-pool split-include=10.10.0.0/24
/ip ipsec peer
add name=peer-hq address=203.0.113.10/32 exchange-mode=ike2
/ip ipsec policy
add dst-address=10.20.0.0/16 src-address=10.10.0.0/24 peer=peer-hq tunnel=yes group=hq comment="to Branch"
add template=yes group=rw dst-address=0.0.0.0/0 src-address=10.10.0.0/24 comment="rw template"
/ip ipsec identity
add peer=peer-hq remote-id=fqdn:branch.example.com mode-config=mc-rw policy-template-group=rw secret=SECRET-EAP comment="roadwarriors"
/ip firewall filter
add chain=forward in-interface=wg1 out-interface-list=LAN action=accept comment="WG clients to LAN"
add chain=forward action=drop comment="default drop"
`

func TestMikrotikWireguardAndDialup(t *testing.T) {
	v, ok := Get("mikrotik")
	if !ok {
		t.Fatal("mikrotik vendor not registered")
	}
	data, _, err := v.Build([]string{writeTemp(t, "mt_wg.rsc", mtVPNSample)}, "")
	if err != nil {
		t.Fatal(err)
	}

	// WireGuard interface + peers, secrets redacted
	if len(data.VPN.Wireguard) != 1 {
		t.Fatalf("want 1 wireguard interface, got %d", len(data.VPN.Wireguard))
	}
	wg := data.VPN.Wireguard[0]
	if wg.Name != "wg1" {
		t.Errorf("wg name = %q", wg.Name)
	}
	if got := wg.Settings["private-key"]; got != redacted {
		t.Errorf("private-key = %v, want redacted", got)
	}
	if got := wg.Settings["listen-port"]; got != "13231" {
		t.Errorf("listen-port = %v", got)
	}
	if len(wg.Peers) != 1 {
		t.Fatalf("want 1 enabled peer (disabled skipped), got %d", len(wg.Peers))
	}
	p := wg.Peers[0]
	if p.Name != "alice-laptop" {
		t.Errorf("peer name = %q", p.Name)
	}
	if got := p.Settings["preshared-key"]; got != redacted {
		t.Errorf("preshared-key = %v, want redacted", got)
	}
	if got := p.Settings["allowed-address"]; got != "10.99.0.2/32" {
		t.Errorf("allowed-address = %v", got)
	}

	// dialup: one mode-config with one identity (secret redacted) + template phase2
	if len(data.VPN.Dialup) != 1 {
		t.Fatalf("want 1 dialup entry, got %d", len(data.VPN.Dialup))
	}
	d := data.VPN.Dialup[0]
	if d.Name != "mc-rw" {
		t.Errorf("dialup name = %q", d.Name)
	}
	if got := d.Settings["address-pool"]; got != "vpn-pool" {
		t.Errorf("mode-config address-pool = %v", got)
	}
	if len(d.Identities) != 1 {
		t.Fatalf("want 1 identity, got %d", len(d.Identities))
	}
	id := d.Identities[0]
	if id.Name != "fqdn:branch.example.com" {
		t.Errorf("identity name = %q", id.Name)
	}
	if got := id.Settings["secret"]; got != redacted {
		t.Errorf("identity secret = %v, want redacted", got)
	}
	if len(d.Phase2) != 1 || d.Phase2[0].Settings["template"] != "yes" {
		t.Errorf("template policy not attached to dialup phase2: %+v", d.Phase2)
	}

	// site-to-site peer stays in vpn.ipsec
	if len(data.VPN.IPsec) != 1 || data.VPN.IPsec[0].Name != "peer-hq" {
		t.Errorf("ipsec = %+v", data.VPN.IPsec)
	}

	// wg1 used in a filter rule becomes a zone of kind wireguard
	var wgZone bool
	for _, z := range data.Zones {
		if z.Name == "wg1" {
			wgZone = z.Kind == "wireguard"
		}
	}
	if !wgZone {
		t.Errorf("zone wg1 missing or wrong kind: %+v", data.Zones)
	}

	// JSON: new sections present, no secret material anywhere
	raw, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	for _, want := range []string{`"wireguard"`, `"dialup"`, `"identities"`, redacted} {
		if !strings.Contains(s, want) {
			t.Errorf("JSON missing %q", want)
		}
	}
	for _, secret := range []string{"SECRET-PRIVATE-KEY", "SECRET-PSK", "SECRET-EAP"} {
		if strings.Contains(s, secret) {
			t.Errorf("JSON leaks secret %q", secret)
		}
	}
}

const fgVPNSample = `FGT-WG #
config firewall address
    edit "LAN_NET"
        set type ipmask
        set subnet 10.10.0.0 255.255.255.0
    next
    edit "REMOTE_NET"
        set type ipmask
        set subnet 10.20.0.0 255.255.0.0
    next
end
config firewall ippool
    edit "vpn-pool"
        set startip 10.99.0.2
        set endip 10.99.0.50
    next
end
config vpn ipsec phase1-interface
    edit "s2s"
        set interface "wan1"
        set remote-gw 198.51.100.20
        set psksecret SECRET-PSK-S2S
    next
    edit "dialup"
        set type dynamic
        set interface "wan1"
        set mode-cfg enable
        set assign-ip enable
        set ippool "vpn-pool"
        set psksecret SECRET-PSK-DIALUP
    next
end
config vpn ipsec phase2-interface
    edit "s2s-p2"
        set phase1name "s2s"
        set src-name "LAN_NET"
        set dst-name "REMOTE_NET"
    next
    edit "dialup-p2"
        set phase1name "dialup"
        set src-subnet 0.0.0.0 0.0.0.0
        set dst-subnet 10.99.0.0 255.255.255.0
    next
end
config vpn ipsec mode-cfg
    edit 1
        set type subnet
        config ipv4
            edit "subnet"
                set subnet 10.99.0.0 255.255.255.0
            next
        end
    next
end
config firewall policy
    edit 1
        set name "dialup-in"
        set srcintf "dialup"
        set dstintf "lan"
        set srcaddr "all"
        set dstaddr "LAN_NET"
        set action accept
        set service "ALL"
    next
end
`

func TestFortigateDialupAndModeCfg(t *testing.T) {
	v, ok := Get("fortigate")
	if !ok {
		t.Fatal("fortigate vendor not registered")
	}
	data, _, err := v.Build([]string{writeTemp(t, "fgt_wg.txt", fgVPNSample)}, "")
	if err != nil {
		t.Fatal(err)
	}

	// site-to-site phase1 stays in vpn.ipsec, dialup goes to vpn.dialup
	if len(data.VPN.IPsec) != 1 || data.VPN.IPsec[0].Name != "s2s" {
		t.Fatalf("ipsec = %+v", data.VPN.IPsec)
	}
	if got := data.VPN.IPsec[0].Settings["psksecret"]; got != redacted {
		t.Errorf("s2s psksecret = %v, want redacted", got)
	}
	if len(data.VPN.Dialup) != 1 || data.VPN.Dialup[0].Name != "dialup" {
		t.Fatalf("dialup = %+v", data.VPN.Dialup)
	}
	d := data.VPN.Dialup[0]
	if got := d.Settings["psksecret"]; got != redacted {
		t.Errorf("dialup psksecret = %v, want redacted", got)
	}
	if len(d.Phase2) != 1 || d.Phase2[0].Name != "dialup-p2" {
		t.Errorf("dialup phase2 = %+v", d.Phase2)
	}

	// mode-cfg pools, nested config flattened
	if len(data.VPN.IPsecModeCfg) != 1 {
		t.Fatalf("ipsec_modecfg = %+v", data.VPN.IPsecModeCfg)
	}
	mc := data.VPN.IPsecModeCfg[0]
	sub, ok := mc.Settings["ipv4/subnet"].(string)
	if !ok || !strings.Contains(sub, "10.99.0.0 255.255.255.0") {
		t.Errorf("mode-cfg ipv4/subnet = %v", mc.Settings["ipv4/subnet"])
	}

	// dialup phase1 used as a policy interface becomes a zone (kind ipsec) with info
	var found bool
	for _, z := range data.Zones {
		if z.Name == "dialup" {
			found = z.Kind == "ipsec" && len(z.Info) > 0
		}
	}
	if !found {
		t.Errorf("zone dialup missing/wrong: %+v", data.Zones)
	}

	raw, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	for _, want := range []string{`"dialup"`, `"ipsec_modecfg"`} {
		if !strings.Contains(s, want) {
			t.Errorf("JSON missing %q", want)
		}
	}
	for _, secret := range []string{"SECRET-PSK-S2S", "SECRET-PSK-DIALUP"} {
		if strings.Contains(s, secret) {
			t.Errorf("JSON leaks secret %q", secret)
		}
	}
}

// TestVPNOmittedWhenAbsent guards the frozen golden contract: configs without
// dialup/wireguard must not emit the new keys at all (omitempty + Normalize).
func TestVPNOmittedWhenAbsent(t *testing.T) {
	v, _ := Get("mikrotik")
	data, _, err := v.Build([]string{writeTemp(t, "mt_plain.rsc", `# plain
/system identity
set name=MT-PLAIN
/interface list
add name=LAN
/ip firewall filter
add chain=forward action=drop comment="default drop"
`)}, "")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"dialup"`, `"wireguard"`, `"ipsec_modecfg"`, `"identities"`} {
		if strings.Contains(string(raw), key) {
			t.Errorf("vpn key %s present although config has no such section", key)
		}
	}
}
