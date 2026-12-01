package vendors

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestMtUnmodelledConditions(t *testing.T) {
	e := map[string]string{
		"chain": "forward", "action": "accept", "protocol": "tcp", "dst-port": "443",
		"connection-state": "established,related", "packet-mark": "voip", "comment": "x",
	}
	got := mtUnmodelledConditions(e)
	want := []string{"connection-state=established,related", "packet-mark=voip"}
	if !slices.Equal(got, want) {
		t.Errorf("conditions = %v, want %v", got, want)
	}
	if got := mtUnmodelledConditions(map[string]string{"chain": "input", "action": "drop"}); got != nil {
		t.Errorf("no conditions expected, got %v", got)
	}
}

// The IKE (phase 1) crypto and lifetime live in the peer's profile: they must
// reach vpn.ipsec so the audit can see them, and the tunnel must know its peer.
func TestMikrotikPeerProfileSettingsAndPhase1(t *testing.T) {
	f := filepath.Join(t.TempDir(), "mt.rsc")
	text := `/ip ipsec profile
add dh-group=modp1024 enc-algorithm=3des hash-algorithm=sha1 lifetime=8h name=prof-legacy
add dh-group=modp2048 enc-algorithm=aes-256 hash-algorithm=sha256 name=prof-strong
/ip ipsec peer
add address=192.0.2.1/32 exchange-mode=main name=peer-a profile=prof-legacy
add address=192.0.2.2/32 name=peer-b profile=missing-profile
/ip ipsec policy
add dst-address=10.1.0.0/16 src-address=10.2.0.0/16 peer=peer-a tunnel=yes
`
	if err := os.WriteFile(f, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	v, ok := Get("mikrotik")
	if !ok {
		t.Fatal("mikrotik vendor not registered")
	}
	data, ctx, err := v.Build([]string{f}, "")
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]map[string]any{}
	for _, p := range data.VPN.IPsec {
		byName[p.Name] = p.Settings
	}
	a := byName["peer-a"]
	if a["profile-dh-group"] != "modp1024" || a["profile-enc-algorithm"] != "3des" || a["profile-lifetime"] != "8h" {
		t.Errorf("peer-a settings lack the profile: %v", a)
	}
	if _, has := byName["peer-b"]["profile-dh-group"]; has {
		t.Errorf("peer with an unknown profile must not get profile keys: %v", byName["peer-b"])
	}
	if len(ctx.Tunnels) != 1 || ctx.Tunnels[0].Phase1 != "peer-a" {
		t.Errorf("tunnels = %+v, want Phase1 peer-a", ctx.Tunnels)
	}
}
