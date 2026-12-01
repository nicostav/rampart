package vendors

import (
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// Real pfSense/OPNsense exports store a phase-2 network as <address>10.20.0.0</address><netbits>16</netbits>.
// bsSelector used to ignore <netbits>, which turned every such network into a /32 host.
func TestBsSelectorNetbits(t *testing.T) {
	root, err := parseBsXML(`<opnsense><ipsec>
  <phase2><localid><type>network</type><address>10.20.0.0</address><netbits>16</netbits></localid></phase2>
  <phase2><localid><type>address</type><address>10.20.5.7</address></localid></phase2>
  <phase2><localid><type>network</type><address>10.30.0.0/24</address><netbits>16</netbits></localid></phase2>
  <phase2><localid><type>network</type><address>10.40.0.0</address><netbits>99</netbits></localid></phase2>
  <phase2><localid><type>network</type><address>10.50.7.9</address><netbits>16</netbits></localid></phase2>
  <phase2><localid><type>network</type><address>2001:db8:1::</address><netbits>48</netbits></localid></phase2>
</ipsec></opnsense>`)
	if err != nil {
		t.Fatal(err)
	}
	o := newBsObjects(root)
	p2 := root.at("ipsec").kids("phase2")
	for i, want := range []struct {
		prefix, name string
		values       []string
	}{
		{"10.20.0.0/16", "10.20.0.0/16", []string{"10.20.0.0/16"}},          // network + netbits
		{"10.20.5.7/32", "10.20.5.7", []string{"10.20.5.7/32 (host)"}},      // type address: still a host
		{"10.30.0.0/24", "10.30.0.0/24", []string{"10.30.0.0/24"}},          // prefix in <address> wins over netbits
		{"10.40.0.0/32", "10.40.0.0", []string{"10.40.0.0/32 (host)"}},      // invalid netbits are ignored
		{"10.50.0.0/16", "10.50.7.9/16", []string{"10.50.0.0/16"}},          // host bits are masked off
		{"2001:db8:1::/48", "2001:db8:1::/48", []string{"2001:db8:1::/48"}}, // IPv6
	} {
		nets, name, values := bsSelector(p2[i].kids("localid")[0], o)
		if len(nets) != 1 || nets[0] != netip.MustParsePrefix(want.prefix) {
			t.Errorf("case %d: nets = %v, want %s", i, nets, want.prefix)
		}
		if name != want.name {
			t.Errorf("case %d: name = %q, want %q", i, name, want.name)
		}
		if !slices.Equal(values, want.values) {
			t.Errorf("case %d: values = %v, want %v", i, values, want.values)
		}
	}
}

// A legacy OPNsense tunnel with two phase-2 entries sharing one local network (the Valdoran shape):
// the tunnel's selectors must be the real networks, not /32 hosts.
func TestBsBuildPhase2Netbits(t *testing.T) {
	cfg := `<?xml version="1.0"?>
<opnsense version="24.7">
  <system><hostname>br1</hostname></system>
  <interfaces>
    <wan><if>vtnet0</if><enable>1</enable><ipaddr>198.51.100.20</ipaddr><subnet>24</subnet></wan>
    <lan><if>vtnet1</if><enable>1</enable><ipaddr>10.20.0.1</ipaddr><subnet>16</subnet></lan>
  </interfaces>
  <ipsec>
    <phase1><ikeid>1</ikeid><descr>Tunnel to HQ</descr><remote-gateway>203.0.113.10</remote-gateway></phase1>
    <phase2><ikeid>1</ikeid><uniqid>a1</uniqid><descr>HQ internal</descr>
      <localid><type>network</type><address>10.20.0.0</address><netbits>16</netbits></localid>
      <remoteid><type>network</type><address>10.10.0.0</address><netbits>16</netbits></remoteid></phase2>
    <phase2><ikeid>1</ikeid><uniqid>a2</uniqid><descr>HQ DMZ</descr>
      <localid><type>network</type><address>10.20.0.0</address><netbits>16</netbits></localid>
      <remoteid><type>network</type><address>172.16.0.0</address><netbits>16</netbits></remoteid></phase2>
  </ipsec>
  <filter/>
</opnsense>`
	f := filepath.Join(t.TempDir(), "config.xml")
	if err := os.WriteFile(f, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	sc, _ := buildSample(t, opnsenseVendor, f)
	if len(sc.Ctx.Tunnels) != 1 {
		t.Fatalf("tunnels = %d", len(sc.Ctx.Tunnels))
	}
	tn := sc.Ctx.Tunnels[0]
	for _, n := range tn.Local {
		if n.Bits() != 16 {
			t.Errorf("local selector %s, want a /16", n)
		}
	}
	var remote []string
	for _, n := range tn.Remote {
		remote = append(remote, n.String())
	}
	slices.Sort(remote)
	if !slices.Equal(remote, []string{"10.10.0.0/16", "172.16.0.0/16"}) {
		t.Errorf("remote selectors = %v", remote)
	}
}
