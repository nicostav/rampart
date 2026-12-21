package vendors

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"rampart/internal/fwanalysis"
	"rampart/internal/model"
)

// The lab export: a VTI, a connection with a client pool and EAP, a transport-mode connection.
func TestSwanctlLabVTIPoolTransport(t *testing.T) {
	site, ctx, err := mustVendor(t, "opnsense").Build([]string{opnLabExt}, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range site.Meta.Warnings {
		if strings.Contains(w, "Pools are not analysed") || strings.Contains(w, "VTIs are not analysed") {
			t.Errorf("stale warning: %s", w)
		}
	}
	tunnel := func(name string) *fwanalysis.Tunnel {
		for i := range ctx.Tunnels {
			if ctx.Tunnels[i].Name == name {
				return &ctx.Tunnels[i]
			}
		}
		return nil
	}
	// VTI: the tunnel is the interface zone (its label), not an ipsec: pseudo-zone
	vt := tunnel("sitevti")
	if vt == nil || vt.Phase1 != "ipsec:site-vti" {
		t.Fatalf("VTI tunnel = %+v, want one named after the interface zone sitevti", vt)
	}
	if z := zoneNamed(site, "sitevti"); z == nil || z.Kind != "ipsec" {
		t.Errorf("zone sitevti = %+v, want kind ipsec", z)
	}
	if zoneNamed(site, "ipsec:site-vti") != nil {
		t.Error("the VTI also has an ipsec: pseudo-zone")
	}
	var vti *model.IPsec
	for i := range site.VPN.IPsec {
		if site.VPN.IPsec[i].Name == "ipsec:site-vti" {
			vti = &site.VPN.IPsec[i]
		}
	}
	if vti == nil || vti.Settings["vti_interface"] != "ipsec11" || vti.Settings["vti_tunnel_local"] != "169.254.100.1" {
		t.Errorf("VTI entry = %+v", vti)
	}
	// its catch-all selectors are not networks of the zone
	for _, s := range zoneNamed(site, "sitevti").Subnets {
		if strings.Contains(strings.Join(s.Values, " "), "0.0.0.0/0") {
			t.Errorf("catch-all selector became a zone network: %v", s.Values)
		}
	}

	// client pool: display-only (vpn.dialup), the pool is the zone's network, no tunnel
	if tunnel("ipsec:roadwarrior") != nil {
		t.Error("a remote-access connection became a tunnel to link")
	}
	if len(site.VPN.Dialup) != 1 || site.VPN.Dialup[0].Name != "ipsec:roadwarrior" {
		t.Fatalf("vpn.dialup = %+v", site.VPN.Dialup)
	}
	for _, e := range site.VPN.IPsec {
		if e.Name == "ipsec:roadwarrior" {
			t.Error("roadwarrior is also listed as a site-to-site tunnel")
		}
	}
	z := zoneNamed(site, "ipsec:roadwarrior")
	if z == nil || len(z.Subnets) != 1 || !strings.Contains(strings.Join(z.Subnets[0].Values, " "), "10.99.0.0/24") {
		t.Errorf("roadwarrior zone = %+v, want the pool 10.99.0.0/24 as its network", z)
	}
	rem, _ := site.VPN.Dialup[0].Settings["remote"].([]any)
	if len(rem) != 1 || rem[0].(map[string]any)["auth"] != "eap-mschapv2" {
		t.Errorf("remote auth = %v, want eap-mschapv2", site.VPN.Dialup[0].Settings["remote"])
	}

	// transport only: crypto listed (and audited), but no tunnel and no zone
	if tunnel("ipsec:host-transport") != nil || zoneNamed(site, "ipsec:host-transport") != nil {
		t.Error("a transport-only connection became a tunnel or zone")
	}
	var found bool
	for _, e := range site.VPN.IPsec {
		if e.Name == "ipsec:host-transport" && len(e.Phase2) == 1 && e.Phase2[0].Settings["mode"] == "transport" {
			found = true
		}
	}
	if !found {
		t.Error("the transport connection is not listed under vpn.ipsec with its child")
	}
}

const swanExtMinimal = `<?xml version="1.0"?>
<opnsense>
  <system><hostname>fw</hostname></system>
  <interfaces>
    <wan><if>vtnet0</if><descr>WAN</descr><ipaddr>198.51.100.2</ipaddr><subnet>24</subnet><enable>1</enable></wan>
    <lan><if>vtnet1</if><descr>LAN</descr><ipaddr>10.10.10.1</ipaddr><subnet>24</subnet><enable>1</enable></lan>
    <ipsec7><if>ipsec7</if><descr>vtilink</descr><enable>1</enable><type>none</type></ipsec7>
  </interfaces>
  <OPNsense>
    <Gateways><gateway_item><name>vti_gw</name><interface>ipsec7</interface><gateway>169.254.7.2</gateway><disabled>0</disabled></gateway_item></Gateways>
    <IPsec><preSharedKeys><preSharedKey><ident>a</ident><Key>SUPERSECRETPSK</Key></preSharedKey></preSharedKeys></IPsec>
    <Swanctl>
      <Connections>
        <Connection uuid="V"><enabled>1</enabled><proposals>aes256-sha256-modp2048</proposals><version>2</version><local_addrs>198.51.100.2</local_addrs><remote_addrs>203.0.113.7</remote_addrs><description>vticonn</description></Connection>
        <Connection uuid="R"><enabled>1</enabled><proposals>aes256-sha256-modp2048</proposals><version>2</version><local_addrs>198.51.100.2</local_addrs><pools>rw</pools><description>rwconn</description></Connection>
      </Connections>
      <locals><local><enabled>1</enabled><connection>R</connection><auth>psk</auth><id>198.51.100.2</id><eap_id>EAPSECRETNAME</eap_id></local></locals>
      <remotes><remote><enabled>1</enabled><connection>R</connection><auth>eap-mschapv2</auth><eap_id>EAPSECRETNAME</eap_id></remote></remotes>
      <children>
        <child><enabled>1</enabled><connection>V</connection><reqid>7</reqid><esp_proposals>aes256-sha256-modp2048</esp_proposals><mode>tunnel</mode><local_ts>0.0.0.0/0</local_ts><remote_ts>0.0.0.0/0</remote_ts><description>vti-child</description></child>
        <child><enabled>1</enabled><connection>R</connection><esp_proposals>3des-sha1</esp_proposals><mode>tunnel</mode><local_ts>10.10.10.0/24</local_ts><description>rw-child</description></child>
      </children>
      <Pools><Pool><enabled>1</enabled><name>rw</name><addrs>10.99.0.0/24, 2001:db8:99::/64</addrs></Pool></Pools>
      <VTIs><VTI><enabled>1</enabled><reqid>7</reqid><local>198.51.100.2</local><remote>203.0.113.7</remote><tunnel_local>169.254.7.1</tunnel_local><tunnel_remote>169.254.7.2</tunnel_remote><description>vticonn</description></VTI></VTIs>
    </Swanctl>
  </OPNsense>
  <staticroutes>
    <route><network>172.20.0.0/16</network><gateway>vti_gw</gateway><enabled>1</enabled></route>
    <route><network>172.21.0.0/16</network><gateway>other_gw</gateway><enabled>1</enabled></route>
    <route><network>172.22.0.0/16</network><gateway>vti_gw</gateway><disabled>1</disabled></route>
  </staticroutes>
  <ipsec><enable>1</enable></ipsec>
</opnsense>`

func buildSwanMinimal(t *testing.T) *model.Site {
	t.Helper()
	p := filepath.Join(t.TempDir(), "o.xml")
	if err := os.WriteFile(p, []byte(swanExtMinimal), 0o600); err != nil {
		t.Fatal(err)
	}
	site, _, err := mustVendor(t, "opnsense").Build([]string{p}, "")
	if err != nil {
		t.Fatal(err)
	}
	return site
}

// The networks behind a VTI are the enabled static routes whose gateway is on its interface.
func TestSwanctlVTIRoutes(t *testing.T) {
	site := buildSwanMinimal(t)
	z := zoneNamed(site, "vtilink")
	if z == nil {
		t.Fatal("zone vtilink missing")
	}
	if len(z.Subnets) != 1 || strings.Join(z.Subnets[0].Values, " ") != "172.20.0.0/16" {
		t.Errorf("vtilink subnets = %+v, want only 172.20.0.0/16 (other gateway and disabled route left out)", z.Subnets)
	}
	if z.SubnetSource != "static routes via the VTI" {
		t.Errorf("subnet source = %q", z.SubnetSource)
	}
}

// A pool may hold both families; a pool connection's weak crypto is audited like any other.
func TestSwanctlPoolBothFamiliesAndCryptoListed(t *testing.T) {
	site := buildSwanMinimal(t)
	z := zoneNamed(site, "ipsec:rwconn")
	if z == nil || len(z.Subnets) != 1 || !strings.Contains(strings.Join(z.Subnets[0].Values, " "), "2001:db8:99::/64") {
		t.Fatalf("rwconn zone = %+v", z)
	}
	if len(site.VPN.Dialup) != 1 || len(site.VPN.Dialup[0].Phase2) != 1 || site.VPN.Dialup[0].Phase2[0].Settings["esp_proposals"] != "3des-sha1" {
		t.Errorf("dialup entry lacks the child with its crypto: %+v", site.VPN.Dialup)
	}
}

func TestSwanctlExtSecretsNeverInOutput(t *testing.T) {
	site := buildSwanMinimal(t)
	b, _ := json.Marshal(site)
	for _, secret := range []string{"SUPERSECRETPSK", "EAPSECRETNAME"} {
		if strings.Contains(string(b), secret) {
			t.Errorf("secret %q reached the output", secret)
		}
	}
}
