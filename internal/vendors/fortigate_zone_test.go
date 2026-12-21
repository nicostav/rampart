package vendors

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"rampart/internal/fwanalysis"
	"rampart/internal/model"
)

func fgBuildText(t *testing.T, text string) (*fwanalysis.Ctx, *model.Site) {
	t.Helper()
	f := filepath.Join(t.TempDir(), "fgt.conf")
	if err := os.WriteFile(f, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	v, ok := Get(fortigateVendor)
	if !ok {
		t.Fatal("fortigate vendor not registered")
	}
	data, ctx, err := v.Build([]string{f}, "")
	if err != nil {
		t.Fatal(err)
	}
	return ctx, data
}

func fgZoneKinds(data *model.Site) map[string]string {
	kinds := map[string]string{}
	for _, z := range data.Zones {
		kinds[z.Name] = z.Kind
	}
	return kinds
}

// A FortiGate policy names the zone, not the member tunnel interface. HQ below reaches its tunnel only
// through the zone Z_VPN_BR, while the branch uses the tunnel interface directly (like fgt_hq.txt).
const fgZoneHQ = `FGT-HQ #
config firewall address
    edit "N_HQ"
        set type ipmask
        set subnet 10.10.0.0 255.255.0.0
    next
    edit "N_BR"
        set type ipmask
        set subnet 10.20.0.0 255.255.0.0
    next
end
config vpn ipsec phase1-interface
    edit "VPN_BR"
        set interface "wan1"
        set remote-gw 198.51.100.20
        set proposal aes256-sha256
    next
end
config vpn ipsec phase2-interface
    edit "p2"
        set phase1name "VPN_BR"
        set src-name "N_HQ"
        set dst-name "N_BR"
    next
end
config system zone
    edit "Z_VPN_BR"
        set interface "VPN_BR"
    next
end
config firewall policy
    edit 1
        set name "HQ_TO_BR"
        set srcintf "lan"
        set dstintf "Z_VPN_BR"
        set srcaddr "N_HQ"
        set dstaddr "N_BR"
        set action accept
        set service "ALL"
        set logtraffic all
    next
    edit 2
        set name "BR_TO_HQ"
        set srcintf "Z_VPN_BR"
        set dstintf "lan"
        set srcaddr "N_BR"
        set dstaddr "N_HQ"
        set action accept
        set service "ALL"
        set logtraffic all
    next
end
`

const fgZonePeer = `FGT-BR #
config firewall address
    edit "N_HQ"
        set type ipmask
        set subnet 10.10.0.0 255.255.0.0
    next
    edit "N_BR"
        set type ipmask
        set subnet 10.20.0.0 255.255.0.0
    next
end
config vpn ipsec phase1-interface
    edit "vpn1"
        set interface "wan1"
        set remote-gw 203.0.113.10
        set proposal aes256-sha256
    next
end
config vpn ipsec phase2-interface
    edit "p2"
        set phase1name "vpn1"
        set src-name "N_BR"
        set dst-name "N_HQ"
    next
end
config firewall policy
    edit 1
        set name "br-to-hq"
        set srcintf "lan"
        set dstintf "vpn1"
        set srcaddr "N_BR"
        set dstaddr "N_HQ"
        set action accept
        set service "ALL"
        set logtraffic all
    next
    edit 2
        set name "hq-to-br"
        set srcintf "vpn1"
        set dstintf "lan"
        set srcaddr "N_HQ"
        set dstaddr "N_BR"
        set action accept
        set service "ALL"
        set logtraffic all
    next
end
`

func TestFortigateTunnelZoneLinksPolicies(t *testing.T) {
	hqCtx, hq := fgBuildText(t, fgZoneHQ)
	brCtx, _ := fgBuildText(t, fgZonePeer)

	if len(hqCtx.Tunnels) != 1 || hqCtx.Tunnels[0].Name != "Z_VPN_BR" {
		t.Fatalf("tunnels = %+v, want one tunnel named after its zone Z_VPN_BR", hqCtx.Tunnels)
	}
	if k := fgZoneKinds(hq)["Z_VPN_BR"]; k != "ipsec" {
		t.Errorf("zone Z_VPN_BR kind = %q, want ipsec", k)
	}
	if len(hq.VPN.IPsec) != 1 || hq.VPN.IPsec[0].Name != "VPN_BR" {
		t.Errorf("the VPN tab must keep the phase-1 name VPN_BR: %+v", hq.VPN.IPsec)
	}

	links, paths, oneSided, err := fwanalysis.LinkSites([]fwanalysis.SiteCtx{{ID: "HQ", Ctx: hqCtx}, {ID: "BR", Ctx: brCtx}})
	if err != nil {
		t.Fatal(err)
	}
	if len(links) != 1 || !links[0].SelectorsMatch {
		t.Fatalf("links = %+v, want one matching link", links)
	}
	// both directions: HQ→BR and BR→HQ, each through exactly one policy pair
	dirs := map[string]int{}
	for _, p := range paths {
		dirs[p.FromSite+">"+p.ToSite]++
	}
	if dirs["HQ>BR"] != 1 || dirs["BR>HQ"] != 1 {
		t.Errorf("paths per direction = %v, want one each", dirs)
	}
	if len(oneSided) != 0 {
		t.Errorf("one-sided = %+v, want none: every policy has its counterpart", oneSided)
	}
}

func TestFortigateMultiTunnelZoneExpands(t *testing.T) {
	cfg := strings.Replace(fgZoneHQ, `config system zone
    edit "Z_VPN_BR"
        set interface "VPN_BR"
    next
end`, `config vpn ipsec phase1-interface
    edit "VPN_B2"
        set interface "wan2"
        set remote-gw 192.0.2.30
    next
end
config system zone
    edit "Z_VPN_ALL"
        set interface "VPN_BR" "VPN_B2"
    next
end`, 1)
	cfg = strings.ReplaceAll(cfg, `"Z_VPN_BR"`, `"Z_VPN_ALL"`)
	ctx, data := fgBuildText(t, cfg)

	for _, p := range data.Policies {
		if p.Name == "HQ_TO_BR" && !slices.Equal(p.Dstintf, []string{"VPN_BR", "VPN_B2"}) {
			t.Errorf("dstintf = %v, want the zone replaced by its tunnels", p.Dstintf)
		}
		if p.Name == "BR_TO_HQ" && !slices.Equal(p.Srcintf, []string{"VPN_BR", "VPN_B2"}) {
			t.Errorf("srcintf = %v, want the zone replaced by its tunnels", p.Srcintf)
		}
	}
	kinds := fgZoneKinds(data)
	if kinds["VPN_BR"] != "ipsec" || kinds["VPN_B2"] != "ipsec" {
		t.Errorf("zone kinds = %v, want both tunnels as ipsec zones", kinds)
	}
	if _, still := kinds["Z_VPN_ALL"]; still {
		t.Error("the multi-tunnel zone itself should no longer appear: policies address its tunnels")
	}
	names := []string{}
	for _, tn := range ctx.Tunnels {
		names = append(names, tn.Name)
	}
	if !slices.Contains(names, "VPN_BR") {
		t.Errorf("tunnels = %v, want VPN_BR kept under its own name", names)
	}
}

func TestFortigateMixedTunnelZoneWarns(t *testing.T) {
	cfg := strings.Replace(fgZoneHQ, `set interface "VPN_BR"
    next
end
config firewall policy`, `set interface "VPN_BR" "port5"
    next
end
config firewall policy`, 1)
	if cfg == fgZoneHQ {
		t.Fatal("test config was not rewritten")
	}
	ctx, data := fgBuildText(t, cfg)
	if len(ctx.Tunnels) != 1 || ctx.Tunnels[0].Name != "VPN_BR" {
		t.Errorf("a zone that mixes a tunnel with other interfaces must not rename the tunnel: %+v", ctx.Tunnels)
	}
	found := false
	for _, w := range data.Meta.Warnings {
		if strings.Contains(w, "Z_VPN_BR") && strings.Contains(w, "together with other interfaces") {
			found = true
		}
	}
	if !found {
		t.Errorf("warnings = %v, want one about the mixed zone Z_VPN_BR", data.Meta.Warnings)
	}
	if k := fgZoneKinds(data)["Z_VPN_BR"]; k == "ipsec" {
		t.Errorf("mixed zone must not be classified as ipsec")
	}
}

func TestFortigateZoneIntrazoneAllow(t *testing.T) {
	_, site := fgBuildText(t, `config system interface
    edit "port1"
        set ip 10.0.0.1 255.255.255.0
    next
    edit "port2"
        set ip 10.0.1.1 255.255.255.0
    next
end
config system zone
    edit "OPEN"
        set intrazone allow
        set interface "port1" "port2"
    next
    edit "CLOSED"
        set interface "port3"
    next
end
config firewall policy
    edit 1
        set srcintf "OPEN"
        set dstintf "CLOSED"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set service "ALL"
    next
end
`)
	got := map[string]bool{}
	for _, z := range site.Zones {
		got[z.Name] = z.IntrazoneAllow
	}
	if !got["OPEN"] || got["CLOSED"] {
		t.Errorf("zones = %v", got)
	}
}
