package vendors

import (
	"net/netip"
	"testing"

	"rampart/internal/fwanalysis"
)

func TestMtEndpointAddrs(t *testing.T) {
	for _, c := range []struct {
		in   string
		want string
	}{
		{"203.0.113.20/32", "203.0.113.20"},
		{"203.0.113.20", "203.0.113.20"},
		{"2001:db8::1/128", "2001:db8::1"},
		{"203.0.113.0/24", ""}, // a subnet is a dial-in range, not an endpoint
		{"vpn.example.net", ""},
		{"", ""},
	} {
		got := ""
		for _, a := range mtEndpointAddrs(c.in) {
			got += a.String()
		}
		if got != c.want {
			t.Errorf("mtEndpointAddrs(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// Two lab routers share the site-b tunnel; the first has a second tunnel
// (site-c-weak) to a peer that is not in the review. It must not link to
// site-b just because the selectors overlap.
func TestMikroTikLabPairLinks(t *testing.T) {
	_, a, err := mustVendor(t, "mikrotik").Build([]string{"../../testdata/samples/mikrotik_lab.rsc"}, "")
	if err != nil {
		t.Fatal(err)
	}
	_, b, err := mustVendor(t, "mikrotik").Build([]string{"../../testdata/samples/mikrotik_lab_peer.rsc"}, "")
	if err != nil {
		t.Fatal(err)
	}
	var weak *fwanalysis.Tunnel
	for i := range a.Tunnels {
		if a.Tunnels[i].Name == "ipsec:site-c-weak" {
			weak = &a.Tunnels[i]
		}
	}
	if weak == nil || len(weak.RemoteAddrs) != 1 || weak.RemoteAddrs[0] != netip.MustParseAddr("203.0.113.20") {
		t.Fatalf("site-c-weak remote endpoint = %+v", weak)
	}
	if len(weak.LocalAddrs) == 0 {
		t.Error("no local endpoints: the router's own addresses should stand in")
	}
	links, _, _, err := fwanalysis.LinkSites([]fwanalysis.SiteCtx{{ID: "A", Ctx: a}, {ID: "B", Ctx: b}})
	if err != nil {
		t.Fatal(err)
	}
	if len(links) != 1 || links[0].A.Tunnel != "ipsec:site-b" || !links[0].SelectorsMatch {
		t.Fatalf("links = %+v, want only the mirrored site-b link", links)
	}
}
