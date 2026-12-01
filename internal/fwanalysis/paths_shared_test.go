package fwanalysis

import (
	"net/netip"
	"testing"

	"fwreview/internal/model"
)

// netCtx builds a minimal site ctx whose address objects are named after
// their CIDR (plus "all").
func netCtx(tunnels []Tunnel, policies []model.Policy, cidrs ...string) *Ctx {
	addrs := map[string][]netip.Prefix{"all": {pfx("0.0.0.0/0")}}
	order := []string{}
	for _, c := range cidrs {
		addrs[c] = []netip.Prefix{pfx(c)}
		order = append(order, c)
	}
	order = append(order, "all")
	zones := map[string]*ZoneCtx{"LAN": {Zone: &model.Zone{Name: "LAN"}}, "(any)": {Zone: &model.Zone{Name: "(any)"}}}
	for _, t := range tunnels {
		zones[t.Name] = &ZoneCtx{Zone: &model.Zone{Name: t.Name, Kind: "ipsec"}}
	}
	return &Ctx{
		Obj:      &fakeObjects{addrs: addrs, order: order, svcs: map[string][]Atom{"ALL": {{"any", 0, 0}}}},
		Zones:    zones,
		Tunnels:  tunnels,
		Policies: policies,
	}
}

func tun(name, local, remote string) Tunnel {
	return Tunnel{Name: name, Local: []netip.Prefix{pfx(local)}, Remote: []netip.Prefix{pfx(remote)},
		LocalNames: []model.Selector{{Name: local, Values: []string{local}}}, RemoteNames: []model.Selector{{Name: remote, Values: []string{remote}}}}
}

func accept(id string, src, dst string, srcintf, dstintf []string) model.Policy {
	return model.Policy{ID: id, Name: id, Srcintf: srcintf, Dstintf: dstintf, Srcaddr: []string{src}, Dstaddr: []string{dst},
		Service: []string{"ALL"}, Action: "accept", Status: "enable"}
}

func oneSidedIDs(l []model.OneSided) map[string]int {
	out := map[string]int{}
	for _, o := range l {
		out[o.Policy.ID]++
	}
	return out
}

// An hub with one rule set on a shared interface (OPNsense enc0 expands to
// every tunnel zone) must not report rules meant for one tunnel as one-sided
// on the other tunnels, but a rule that matches no tunnel stays reported.
func TestSharedTunnelInterfaceRulesStayWithTheirTunnel(t *testing.T) {
	both := []string{"ipsec:hq", "ipsec:br2"}
	hub := netCtx(
		[]Tunnel{tun("ipsec:hq", "10.20.0.0/16", "10.10.0.0/16"), tun("ipsec:br2", "10.20.0.0/16", "10.30.0.0/16")},
		[]model.Policy{
			accept("hq-rule", "10.10.0.0/16", "10.20.0.0/16", both, []string{"(any)"}),
			accept("br2-rule", "10.30.0.0/16", "10.20.0.0/16", both, []string{"(any)"}),
			accept("dead", "172.16.0.0/12", "10.20.0.0/16", both, []string{"(any)"}),
		},
		"10.10.0.0/16", "10.20.0.0/16", "10.30.0.0/16", "172.16.0.0/12")
	hq := netCtx([]Tunnel{tun("ipsec:hub", "10.10.0.0/16", "10.20.0.0/16")},
		[]model.Policy{accept("hq-out", "10.10.0.0/16", "10.20.0.0/16", []string{"LAN"}, []string{"ipsec:hub"})},
		"10.10.0.0/16", "10.20.0.0/16")
	br2 := netCtx([]Tunnel{tun("ipsec:hub", "10.30.0.0/16", "10.20.0.0/16")},
		[]model.Policy{accept("br2-out", "10.30.0.0/16", "10.20.0.0/16", []string{"LAN"}, []string{"ipsec:hub"})},
		"10.30.0.0/16", "10.20.0.0/16")

	paths, one := ComputePaths("HQ", hq, "ipsec:hub", "HUB", hub, "ipsec:hq")
	if len(paths) != 1 || paths[0].In.ID != "hq-rule" {
		t.Errorf("hq paths = %+v", paths)
	}
	if got := oneSidedIDs(one); len(got) != 1 || got["dead"] != 1 {
		t.Errorf("hq one-sided = %v, want only dead", got)
	}
	paths, one = ComputePaths("BR2", br2, "ipsec:hub", "HUB", hub, "ipsec:br2")
	if len(paths) != 1 || paths[0].In.ID != "br2-rule" {
		t.Errorf("br2 paths = %+v", paths)
	}
	if got := oneSidedIDs(one); len(got) != 1 || got["dead"] != 1 {
		t.Errorf("br2 one-sided = %v, want only dead", got)
	}
}

// A rule that names only its own tunnel is dead there even if its networks
// belong to another tunnel: nothing is skipped for single-tunnel interfaces.
func TestSingleTunnelRuleOnWrongNetworksStillReported(t *testing.T) {
	hub := netCtx(
		[]Tunnel{tun("ipsec:hq", "10.20.0.0/16", "10.10.0.0/16"), tun("ipsec:br2", "10.20.0.0/16", "10.30.0.0/16")},
		[]model.Policy{accept("misplaced", "10.30.0.0/16", "10.20.0.0/16", []string{"ipsec:hq"}, []string{"(any)"})},
		"10.10.0.0/16", "10.20.0.0/16", "10.30.0.0/16")
	hq := netCtx([]Tunnel{tun("ipsec:hub", "10.10.0.0/16", "10.20.0.0/16")}, nil, "10.10.0.0/16", "10.20.0.0/16")
	_, one := ComputePaths("HQ", hq, "ipsec:hub", "HUB", hub, "ipsec:hq")
	if got := oneSidedIDs(one); got["misplaced"] != 1 {
		t.Errorf("one-sided = %v, want misplaced reported", got)
	}
}

// Policies with "any" as interface reach the tunnel, but only when their
// networks overlap its selectors; unrelated any-interface rules are ignored.
func TestAnyInterfacePolicyReachesTunnel(t *testing.T) {
	hq := netCtx([]Tunnel{tun("ipsec:br", "10.10.0.0/16", "10.20.0.0/16")},
		[]model.Policy{
			accept("any-out", "10.10.0.0/16", "10.20.0.0/16", []string{"LAN"}, []string{"any"}),
			accept("internet", "10.10.0.0/16", "8.8.8.8/32", []string{"LAN"}, []string{"any"}),
		}, "10.10.0.0/16", "10.20.0.0/16", "8.8.8.8/32")
	br := netCtx([]Tunnel{tun("ipsec:hq", "10.20.0.0/16", "10.10.0.0/16")},
		[]model.Policy{accept("in", "10.10.0.0/16", "10.20.0.0/16", []string{"ipsec:hq"}, []string{"LAN"})},
		"10.10.0.0/16", "10.20.0.0/16")
	paths, one := ComputePaths("HQ", hq, "ipsec:br", "BR", br, "ipsec:hq")
	if len(paths) != 1 || paths[0].Out.ID != "any-out" {
		t.Errorf("paths = %+v", paths)
	}
	if len(one) != 0 {
		t.Errorf("one-sided = %v, want none (internet rule is not a tunnel rule)", oneSidedIDs(one))
	}
}

// A reply-only rule (connection-state without new) opens no new connections,
// so it must not create paths or be reported one-sided.
func TestReplyOnlyRulesAreIgnoredForPaths(t *testing.T) {
	est := accept("est", "all", "all", []string{"(any)"}, []string{"(any)"})
	est.Conditions = []string{"connection-state=established,related"}
	hq := netCtx([]Tunnel{tun("ipsec:br", "10.10.0.0/16", "10.20.0.0/16")}, []model.Policy{est}, "10.10.0.0/16", "10.20.0.0/16")
	br := netCtx([]Tunnel{tun("ipsec:hq", "10.20.0.0/16", "10.10.0.0/16")}, []model.Policy{est}, "10.10.0.0/16", "10.20.0.0/16")
	paths, one := ComputePaths("HQ", hq, "ipsec:br", "BR", br, "ipsec:hq")
	if len(paths) != 0 || len(one) != 0 {
		t.Errorf("paths = %d, one-sided = %v", len(paths), oneSidedIDs(one))
	}
}
