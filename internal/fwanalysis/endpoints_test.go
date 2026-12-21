package fwanalysis

import (
	"net/netip"
	"testing"
)

func addrs(s ...string) []netip.Addr {
	var out []netip.Addr
	for _, a := range s {
		out = append(out, netip.MustParseAddr(a))
	}
	return out
}

// Selectors that only overlap are linked only when the endpoints do not
// contradict each other; mirrored selectors always link (NAT).
func TestLinkSitesEndpoints(t *testing.T) {
	for _, c := range []struct {
		name       string
		aLoc, aRem []netip.Addr
		bLoc, bRem []netip.Addr
		widenA     bool // selectors overlap but do not mirror
		want       int
	}{
		{"mirrored, endpoints agree", addrs("1.1.1.1"), addrs("2.2.2.2"), addrs("2.2.2.2"), addrs("1.1.1.1"), false, 1},
		{"mirrored, endpoints disagree (NAT)", addrs("10.0.0.1"), addrs("2.2.2.2"), addrs("10.9.9.9"), addrs("1.1.1.1"), false, 1},
		{"overlap, endpoints agree", addrs("1.1.1.1"), addrs("2.2.2.2"), addrs("2.2.2.2"), addrs("1.1.1.1"), true, 1},
		{"overlap, peer is someone else", addrs("1.1.1.1"), addrs("9.9.9.9"), addrs("2.2.2.2"), addrs("1.1.1.1"), true, 0},
		{"overlap, other side names another peer", addrs("1.1.1.1"), addrs("2.2.2.2"), addrs("2.2.2.2"), addrs("7.7.7.7"), true, 0},
		{"overlap, endpoints unknown", nil, nil, nil, nil, true, 1},
		{"overlap, one side unknown", addrs("1.1.1.1"), addrs("9.9.9.9"), nil, nil, true, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			hq, br := twoSiteCtx()
			if c.widenA {
				hq.Tunnels[0].Remote = []netip.Prefix{pfx("10.20.0.0/15")}
				hq.Tunnels[0].RemoteNames = nil
			}
			hq.Tunnels[0].LocalAddrs, hq.Tunnels[0].RemoteAddrs = c.aLoc, c.aRem
			br.Tunnels[0].LocalAddrs, br.Tunnels[0].RemoteAddrs = c.bLoc, c.bRem
			links, _, _, err := LinkSites([]SiteCtx{{"HQ", hq}, {"BR", br}})
			if err != nil {
				t.Fatal(err)
			}
			if len(links) != c.want {
				t.Errorf("links = %d, want %d", len(links), c.want)
			}
		})
	}
}
