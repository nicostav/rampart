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

const swanctlSample = "../../testdata/samples/opnsense_swanctl.xml"

// swanctlMinimal is one enabled connection with two children (IPv4 and IPv6), a
// disabled connection, a disabled child, a child in transport mode and a PSK
// that must never reach the output.
const swanctlMinimal = `<?xml version="1.0"?>
<opnsense>
  <system><hostname>fw</hostname></system>
  <interfaces><wan><if>vtnet0</if><descr>WAN</descr><ipaddr>198.51.100.2</ipaddr><subnet>24</subnet></wan>
  <lan><if>vtnet1</if><descr>LAN</descr><ipaddr>10.10.10.1</ipaddr><subnet>24</subnet></lan></interfaces>
  <OPNsense>
    <IPsec><preSharedKeys><preSharedKey><ident>a</ident><Key>SUPERSECRETPSK</Key></preSharedKey></preSharedKeys></IPsec>
    <Swanctl>
      <Connections>
        <Connection uuid="C1"><enabled>1</enabled><proposals>aes256-sha256-modp2048</proposals><aggressive>1</aggressive>
          <version>1</version><local_addrs>198.51.100.2</local_addrs><remote_addrs>198.51.100.3</remote_addrs><description>site-b</description></Connection>
        <Connection uuid="C2"><enabled>0</enabled><proposals>3des-md5-modp1024</proposals><remote_addrs>203.0.113.9</remote_addrs><description>off</description></Connection>
      </Connections>
      <locals><local uuid="L1"><enabled>1</enabled><connection>C1</connection><auth>psk</auth><id>198.51.100.2</id><eap_id>EAPSECRET</eap_id></local></locals>
      <remotes><remote uuid="R1"><enabled>1</enabled><connection>C1</connection><auth>psk</auth><id>198.51.100.3</id></remote></remotes>
      <children>
        <child uuid="K1"><enabled>1</enabled><connection>C1</connection><esp_proposals>aes256-sha256-modp2048</esp_proposals><mode>tunnel</mode>
          <local_ts>10.10.10.0/24, 10.10.20.0/24</local_ts><remote_ts>192.0.2.0/24</remote_ts><description>v4</description></child>
        <child uuid="K2"><enabled>1</enabled><connection>C1</connection><esp_proposals>aes256-sha256</esp_proposals><mode>tunnel</mode>
          <local_ts>2001:db8:0:10::/64</local_ts><remote_ts>2001:db8:1:10::/64</remote_ts><description>v6</description></child>
        <child uuid="K3"><enabled>0</enabled><connection>C1</connection><esp_proposals>3des-sha1</esp_proposals><local_ts>1.1.1.0/24</local_ts><remote_ts>2.2.2.0/24</remote_ts><description>off-child</description></child>
        <child uuid="K4"><enabled>1</enabled><connection>C1</connection><esp_proposals>aes256-sha256-modp2048</esp_proposals><mode>transport</mode><local_ts>3.3.3.3/32</local_ts><remote_ts>4.4.4.4/32</remote_ts><description>transport</description></child>
        <child uuid="K5"><enabled>1</enabled><connection>C2</connection><esp_proposals>3des-sha1</esp_proposals><mode>tunnel</mode><local_ts>5.5.5.0/24</local_ts><remote_ts>6.6.6.0/24</remote_ts><description>other</description></child>
      </children>
      <Pools/><VTIs/><SPDs/>
    </Swanctl>
  </OPNsense>
  <ipsec><enable>1</enable></ipsec>
</opnsense>`

func buildMinimalSwanctl(t *testing.T) (*model.Site, *fwanalysis.Ctx) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "opn.xml")
	if err := os.WriteFile(p, []byte(swanctlMinimal), 0o600); err != nil {
		t.Fatal(err)
	}
	site, ctx, err := mustVendor(t, "opnsense").Build([]string{p}, "")
	if err != nil {
		t.Fatal(err)
	}
	return site, ctx
}

func TestSwanctlConnectionsAndChildren(t *testing.T) {
	site, ctx := buildMinimalSwanctl(t)
	if len(site.VPN.IPsec) != 1 || site.VPN.IPsec[0].Name != "ipsec:site-b" {
		t.Fatalf("vpn.ipsec = %+v, want only the enabled connection ipsec:site-b", site.VPN.IPsec)
	}
	e := site.VPN.IPsec[0]
	if e.Settings["proposals"] != "aes256-sha256-modp2048" || e.Settings["remote_addrs"] != "198.51.100.3" {
		t.Errorf("settings = %v", e.Settings)
	}
	if e.Settings["mode"] != "aggressive" {
		t.Errorf("aggressive=1 must surface as mode: aggressive, got %v", e.Settings["mode"])
	}
	// phase 2: the enabled tunnel children of this connection only
	var names []string
	for _, p2 := range e.Phase2 {
		names = append(names, p2.Name)
	}
	if strings.Join(names, ",") != "v4,v6,transport" {
		t.Errorf("phase 2 = %v, want v4,v6,transport (a transport child is listed, so its crypto is audited; the disabled child and the other connection's child are left out)", names)
	}
	// PFS: only a proposal that ends with a DH group has it
	if _, has := e.Phase2[0].Settings["pfs_group"]; has {
		t.Errorf("child with modp2048 must not be marked pfs_group none: %v", e.Phase2[0].Settings)
	}
	if e.Phase2[1].Settings["pfs_group"] != "none" {
		t.Errorf("child without DH group: pfs_group = %v, want none", e.Phase2[1].Settings["pfs_group"])
	}
	// selectors: comma lists, both families
	var tn *fwanalysis.Tunnel
	for i := range ctx.Tunnels {
		if ctx.Tunnels[i].Name == "ipsec:site-b" {
			tn = &ctx.Tunnels[i]
		}
	}
	if tn == nil {
		t.Fatalf("tunnel ipsec:site-b missing: %+v", ctx.Tunnels)
	}
	var local, remote []string
	for _, n := range tn.Local {
		local = append(local, n.String())
	}
	for _, n := range tn.Remote {
		remote = append(remote, n.String())
	}
	if strings.Join(local, " ") != "10.10.10.0/24 10.10.20.0/24 2001:db8:0:10::/64" ||
		strings.Join(remote, " ") != "192.0.2.0/24 2001:db8:1:10::/64" {
		t.Errorf("selectors local %v remote %v", local, remote)
	}
	// the zone exists and carries the peer
	var found bool
	for _, z := range site.Zones {
		if z.Name == "ipsec:site-b" {
			found = true
			if !strings.Contains(strings.Join(z.Info, " "), "198.51.100.3") {
				t.Errorf("zone info %v lacks the peer address", z.Info)
			}
		}
	}
	if !found {
		t.Error("zone ipsec:site-b missing")
	}
	if strings.Contains(strings.Join(site.Meta.Warnings, " "), "Swanctl") {
		// pools/VTIs/SPDs are empty here: no warning expected
		t.Errorf("unexpected Swanctl warning: %v", site.Meta.Warnings)
	}
	var sawTransport bool
	for _, w := range site.Meta.Warnings {
		if strings.Contains(w, "transport") {
			sawTransport = true
		}
	}
	if !sawTransport {
		t.Errorf("a transport-mode child must raise a warning, got %v", site.Meta.Warnings)
	}
}

func TestSwanctlSecretsNeverInOutput(t *testing.T) {
	site, _ := buildMinimalSwanctl(t)
	b, _ := json.Marshal(site)
	for _, secret := range []string{"SUPERSECRETPSK", "EAPSECRET"} {
		if strings.Contains(string(b), secret) {
			t.Errorf("secret %q reached the output", secret)
		}
	}
}

// The real OPNsense 26.x export: two connections, one with an IPv4 and an
// IPv6 child, one deliberately weak.
func TestSwanctlRealExport(t *testing.T) {
	site, ctx, err := mustVendor(t, "opnsense").Build([]string{swanctlSample}, "")
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]int{}
	for _, e := range site.VPN.IPsec {
		names[e.Name] = len(e.Phase2)
	}
	if names["ipsec:site-b"] != 2 || names["ipsec:site-c-weak"] != 1 || len(names) != 2 {
		t.Fatalf("vpn.ipsec phase 2 counts = %v, want site-b 2, site-c-weak 1", names)
	}
	var zones []string
	for _, z := range site.Zones {
		if strings.HasPrefix(z.Name, "ipsec:") {
			zones = append(zones, z.Name)
		}
	}
	if len(zones) != 2 {
		t.Errorf("tunnel zones = %v", zones)
	}
	var v6 bool
	for _, tn := range ctx.Tunnels {
		if tn.Name != "ipsec:site-b" {
			continue
		}
		for _, n := range tn.Local {
			v6 = v6 || n.Addr().Is6()
		}
	}
	if !v6 {
		t.Error("site-b has an IPv6 child but no IPv6 selector")
	}
	b, _ := json.Marshal(site)
	if strings.Contains(string(b), "<Key>") {
		t.Error("raw key element in output")
	}
}

// The two lab firewalls link through the Swanctl tunnel: one link, paths in
// both families.
func TestSwanctlPairLinks(t *testing.T) {
	_, a, err := mustVendor(t, "opnsense").Build([]string{swanctlSample}, "")
	if err != nil {
		t.Fatal(err)
	}
	_, b, err := mustVendor(t, "opnsense").Build([]string{"../../testdata/samples/opnsense_swanctl_peer.xml"}, "")
	if err != nil {
		t.Fatal(err)
	}
	links, paths, _, err := fwanalysis.LinkSites([]fwanalysis.SiteCtx{{ID: "A", Ctx: a}, {ID: "B", Ctx: b}})
	if err != nil {
		t.Fatal(err)
	}
	// site-b mirrors on both ends (both families).
	matched := 0
	for _, l := range links {
		if l.A.Tunnel == "ipsec:site-b" && l.B.Tunnel == "ipsec:site-b" {
			matched++
			if !l.SelectorsMatch {
				t.Error("site-b selectors mirror each other but selectors_match is false")
			}
			if len(l.A.Local) != 2 || len(l.A.Remote) != 2 {
				t.Errorf("site-b link carries %d local / %d remote selectors, want 2 and 2 (IPv4 and IPv6)", len(l.A.Local), len(l.A.Remote))
			}
		}
	}
	if matched != 1 {
		t.Fatalf("matched site-b links = %d, want 1 (links: %d)", matched, len(links))
	}
	// site-c-weak points at 203.0.113.20, not at B (198.51.100.3): its overlap with
	// site-b's selectors must not make a link.
	if len(links) != 1 {
		t.Errorf("links = %d, want only the site-b link (site-c-weak has another peer)", len(links))
	}
	var v4, v6 int
	for _, p := range paths {
		if p.Family == "ipv6" {
			v6++
		} else {
			v4++
		}
	}
	t.Logf("paths: IPv4 %d, IPv6 %d", v4, v6)
}
