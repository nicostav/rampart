package fwanalysis

import (
	"net/netip"
	"strings"
	"testing"

	"fwreview/internal/model"
)

// traceCtx: zones LAN (lanNet) and WAN (kind wan, no subnets), objects named
// after their CIDR, services ALL / HTTPS (tcp 443) / WEB (tcp 80,443).
func traceCtx(lanNet string, tunnels []Tunnel, policies []model.Policy, cidrs ...string) *Ctx {
	c := netCtx(tunnels, policies, cidrs...)
	f := c.Obj.(*fakeObjects)
	f.svcs["HTTPS"] = []Atom{{"tcp", 443, 443}}
	f.svcs["HTTP"] = []Atom{{"tcp", 80, 80}}
	f.svcs["WEB"] = []Atom{{"tcp", 80, 80}, {"tcp", 443, 443}}
	c.Zones["LAN"].Subnets = []SubnetNets{{Name: "lan", Nets: []netip.Prefix{pfx(lanNet)}}}
	c.Zones["WAN"] = &ZoneCtx{Zone: &model.Zone{Name: "WAN", Kind: "wan"}}
	delete(c.Zones, "(any)")
	return c
}

func rule(id, action, src, dst string, svc string, srcintf, dstintf []string) model.Policy {
	p := accept(id, src, dst, srcintf, dstintf)
	p.Action = action
	p.Service = []string{svc}
	return p
}

func statuses(h TraceHop) map[string]string {
	out := map[string]string{}
	for _, p := range h.Policies {
		out[p.ID] = p.Status
	}
	return out
}

func TestTraceSingleSiteShadowing(t *testing.T) {
	lan, wan := []string{"LAN"}, []string{"WAN"}
	c := traceCtx("10.1.0.0/24", nil, []model.Policy{
		rule("1", "accept", "10.9.0.0/24", "all", "ALL", lan, wan), // other source: skipped
		rule("2", "deny", "10.1.0.0/24", "all", "HTTP", lan, wan),  // wrong port: skipped
		rule("3", "accept", "10.1.0.0/24", "all", "WEB", lan, wan), // decisive
		rule("4", "deny", "all", "all", "HTTPS", lan, wan),         // shadowed, opposite
		rule("5", "accept", "all", "all", "ALL", lan, wan),         // shadowed, same
		rule("6", "accept", "all", "all", "ALL", wan, lan),         // wrong direction
	}, "10.1.0.0/24", "10.9.0.0/24")
	res, err := Trace([]SiteCtx{{"A", c}}, TraceQuery{FromSite: "A", Src: "10.1.0.5", Dst: "8.8.8.8", Proto: "tcp", Port: 443})
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict != VerdictReachable || len(res.Hops) != 1 {
		t.Fatalf("result = %+v", res)
	}
	h := res.Hops[0]
	if h.Ingress != "LAN" || h.Egress != "WAN" || h.Decisive == nil || h.Decisive.ID != "3" {
		t.Fatalf("hop = %+v", h)
	}
	want := map[string]string{"1": TraceSkipped, "2": TraceSkipped, "3": TraceDecisive, "4": TraceShadowed, "5": TraceShadowed, "6": TraceSkipped}
	got := statuses(h)
	for id, st := range want {
		if got[id] != st {
			t.Errorf("policy %s = %q, want %q (%+v)", id, got[id], st, h.Policies)
		}
	}
	for _, p := range h.Policies {
		switch p.ID {
		case "4":
			if !p.Opposite || p.ShadowedBy != "3" {
				t.Errorf("policy 4 = %+v", p)
			}
		case "5":
			if p.Opposite {
				t.Errorf("policy 5 must not be opposite: %+v", p)
			}
		}
	}
	// the list is complete and in rule order, then the default rule
	if len(h.Policies) != 6 {
		t.Errorf("policies = %d", len(h.Policies))
	}
}

func TestTraceImplicitDenyAndDefaultAccept(t *testing.T) {
	c := traceCtx("10.1.0.0/24", nil, []model.Policy{
		rule("1", "accept", "10.1.0.0/24", "all", "HTTPS", []string{"LAN"}, []string{"WAN"}),
	}, "10.1.0.0/24")
	res, _ := Trace([]SiteCtx{{"A", c}}, TraceQuery{FromSite: "A", Src: "10.1.0.5", Dst: "8.8.8.8", Proto: "udp", Port: 53})
	if res.Verdict != VerdictDenied || !res.Hops[0].Decisive.Implicit {
		t.Fatalf("result = %+v", res)
	}
	c.Data = &model.Site{Meta: model.Meta{Vendor: "mikrotik"}}
	res, _ = Trace([]SiteCtx{{"A", c}}, TraceQuery{FromSite: "A", Src: "10.1.0.5", Dst: "8.8.8.8", Proto: "udp", Port: 53})
	if res.Verdict != VerdictReachable || res.Hops[0].Decisive.Name != "Default accept" {
		t.Fatalf("mikrotik result = %+v", res)
	}
}

func TestTraceMaybeRules(t *testing.T) {
	lan, wan := []string{"LAN"}, []string{"WAN"}
	unknown := rule("1", "deny", "all", "all", "NOSUCH", lan, wan)
	c := traceCtx("10.1.0.0/24", nil, []model.Policy{unknown,
		rule("2", "accept", "all", "all", "ALL", lan, wan)}, "10.1.0.0/24")
	res, _ := Trace([]SiteCtx{{"A", c}}, TraceQuery{FromSite: "A", Src: "10.1.0.5", Dst: "8.8.8.8", Proto: "tcp", Port: 22})
	h := res.Hops[0]
	if statuses(h)["1"] != TraceMaybe || h.Decisive.ID != "2" || !h.Uncertain || !res.Uncertain {
		t.Fatalf("hop = %+v", h)
	}
	// identity rules cannot be decided either
	u := rule("1", "accept", "all", "all", "ALL", lan, wan)
	u.Groups = []string{"staff"}
	c = traceCtx("10.1.0.0/24", nil, []model.Policy{u}, "10.1.0.0/24")
	res, _ = Trace([]SiteCtx{{"A", c}}, TraceQuery{FromSite: "A", Src: "10.1.0.5", Dst: "8.8.8.8", Proto: "tcp", Port: 22})
	if statuses(res.Hops[0])["1"] != TraceMaybe || res.Verdict != VerdictDenied || !res.Uncertain {
		t.Fatalf("result = %+v", res)
	}
}

func TestTraceConditions(t *testing.T) {
	lan, wan := []string{"LAN"}, []string{"WAN"}
	est := rule("1", "accept", "all", "all", "ALL", lan, wan)
	est.Conditions = []string{"connection-state=established,related"}
	c := traceCtx("10.1.0.0/24", nil, []model.Policy{est}, "10.1.0.0/24")
	res, _ := Trace([]SiteCtx{{"A", c}}, TraceQuery{FromSite: "A", Src: "10.1.0.5", Dst: "8.8.8.8", Proto: "tcp", Port: 22})
	if statuses(res.Hops[0])["1"] != TraceSkipped || res.Verdict != VerdictDenied {
		t.Fatalf("result = %+v", res)
	}
}

// HQ LAN 10.10/24 <-> BR LAN 10.20/16 over one tunnel.
func traceSites(hqPol, brPol []model.Policy, brRemote string) []SiteCtx {
	hq := traceCtx("10.10.0.0/24", []Tunnel{tun("ipsec:br", "10.10.0.0/24", "10.20.0.0/16")}, hqPol, "10.10.0.0/24", "10.20.0.0/16")
	br := traceCtx("10.20.0.0/16", []Tunnel{tun("ipsec:hq", "10.20.0.0/16", brRemote)}, brPol, "10.20.0.0/16", "10.10.0.0/24")
	return []SiteCtx{{"HQ", hq}, {"BR", br}}
}

func TestTraceThroughTunnel(t *testing.T) {
	sites := traceSites(
		[]model.Policy{rule("h1", "accept", "10.10.0.0/24", "10.20.0.0/16", "HTTPS", []string{"LAN"}, []string{"ipsec:br"})},
		[]model.Policy{
			rule("b1", "deny", "10.10.0.0/24", "10.20.0.7", "ALL", []string{"ipsec:hq"}, []string{"LAN"}), // other host: skipped
			rule("b2", "accept", "10.10.0.0/24", "10.20.0.0/16", "HTTPS", []string{"ipsec:hq"}, []string{"LAN"}),
		}, "10.10.0.0/24")
	q := TraceQuery{FromSite: "HQ", Src: "10.10.0.5", Dst: "10.20.3.4", Proto: "tcp", Port: 443}
	res, err := Trace(sites, q)
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict != VerdictReachable || len(res.Hops) != 2 {
		t.Fatalf("result = %+v", res)
	}
	if h := res.Hops[0]; h.Site != "HQ" || h.Tunnel != "ipsec:br" || h.Decisive.ID != "h1" {
		t.Errorf("hop 0 = %+v", h)
	}
	if h := res.Hops[1]; h.Site != "BR" || h.Ingress != "ipsec:hq" || h.Egress != "LAN" || h.Decisive.ID != "b2" {
		t.Errorf("hop 1 = %+v", h)
	}

	// the peer firewall drops a different port: the trace ends there
	q.Port = 22
	sites[0].Ctx.Policies[0].Service = []string{"ALL"}
	res, _ = Trace(sites, q)
	if res.Verdict != VerdictDenied || len(res.Hops) != 2 || !strings.Contains(res.Summary, "denied at BR") {
		t.Fatalf("result = %+v", res)
	}
}

func TestTraceTunnelFailures(t *testing.T) {
	hqPol := []model.Policy{rule("h1", "accept", "all", "all", "ALL", []string{"LAN"}, []string{"ipsec:br"})}
	brPol := []model.Policy{rule("b1", "accept", "all", "all", "ALL", []string{"ipsec:hq"}, []string{"LAN"})}
	q := TraceQuery{FromSite: "HQ", Src: "10.10.0.5", Dst: "10.20.3.4", Proto: "tcp", Port: 443}

	// no peer loaded
	res, _ := Trace(traceSites(hqPol, brPol, "10.10.0.0/24")[:1], q)
	if res.Verdict != VerdictNoRoute || !strings.Contains(res.Summary, "no peer") {
		t.Fatalf("no peer: %+v", res)
	}
	// source outside the phase 2 selector
	q2 := q
	q2.Src = "10.10.0.5"
	sites := traceSites(hqPol, brPol, "10.10.0.0/24")
	sites[0].Ctx.Tunnels[0].Local = []netip.Prefix{pfx("10.10.0.0/28")}
	q2.Src = "10.10.0.200"
	res, _ = Trace(sites, q2)
	if res.Verdict != VerdictDenied || !strings.Contains(res.Summary, "selectors") {
		t.Fatalf("selector: %+v", res)
	}
	// the peer's selectors do not cover the source
	sites = traceSites(hqPol, brPol, "10.10.0.0/24")
	sites[1].Ctx.Tunnels[0].Remote = []netip.Prefix{pfx("10.10.0.0/28")}
	sites[0].Ctx.Tunnels[0].Local = []netip.Prefix{pfx("10.10.0.0/24")}
	q2.Src = "10.10.0.200"
	res, _ = Trace(sites, q2)
	if res.Verdict != VerdictNoRoute || !strings.Contains(res.Summary, "peer has no matching phase 2") {
		t.Fatalf("peer selector: %+v", res)
	}
}

func TestTraceInputErrors(t *testing.T) {
	c := traceCtx("10.1.0.0/24", nil, nil, "10.1.0.0/24")
	sites := []SiteCtx{{"A", c}}
	ok := TraceQuery{FromSite: "A", Src: "10.1.0.5", Dst: "8.8.8.8", Proto: "tcp", Port: 80}
	for name, mod := range map[string]func(*TraceQuery){
		"bad src":   func(q *TraceQuery) { q.Src = "nope" },
		"ipv6":      func(q *TraceQuery) { q.Dst = "2001:db8::1" },
		"bad proto": func(q *TraceQuery) { q.Proto = "gre" },
		"no port":   func(q *TraceQuery) { q.Port = 0 },
		"bad site":  func(q *TraceQuery) { q.FromSite = "Z" },
	} {
		q := ok
		mod(&q)
		if _, err := Trace(sites, q); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
	if _, err := Trace(sites, ok); err != nil {
		t.Fatal(err)
	}
}

func TestTraceMaybeServiceDescription(t *testing.T) {
	lan, wan := []string{"LAN"}, []string{"WAN"}
	c := traceCtx("10.1.0.0/24", nil, []model.Policy{rule("1", "accept", "all", "all", "app-default:ssl,web-browsing", lan, wan)}, "10.1.0.0/24")
	c.Data = &model.Site{Services: map[string]model.Service{
		"app-default:ssl,web-browsing": {Name: "app-default:ssl,web-browsing", Values: []string{"Default ports of applications: ssl, web-browsing"}},
	}}
	res, _ := Trace([]SiteCtx{{"A", c}}, TraceQuery{FromSite: "A", Src: "10.1.0.5", Dst: "8.8.8.8", Proto: "tcp", Port: 443})
	got := res.Hops[0].Policies[0].Reason
	if res.Hops[0].Policies[0].Status != TraceMaybe || !strings.Contains(got, "ssl, web-browsing") {
		t.Fatalf("policy = %+v", res.Hops[0].Policies[0])
	}
}

func TestTraceZoneScope(t *testing.T) {
	scoped := func(id, action, scope string) model.Policy {
		p := rule(id, action, "all", "all", "ALL", []string{"(any)"}, []string{"(any)"})
		p.ZoneScope = scope
		return p
	}
	c := traceCtx("10.1.0.0/24", nil, []model.Policy{scoped("intra", "accept", "same"), scoped("inter", "deny", "different")}, "10.1.0.0/24")
	// LAN -> WAN crosses zones: the "different" rule decides, the "same" rule does not match
	res, _ := Trace([]SiteCtx{{"A", c}}, TraceQuery{FromSite: "A", Src: "10.1.0.5", Dst: "8.8.8.8", Proto: "tcp", Port: 443})
	h := res.Hops[0]
	if res.Verdict != VerdictDenied || h.Decisive == nil || h.Decisive.ID != "inter" {
		t.Fatalf("cross-zone: %+v", res)
	}
	if got := statuses(h)["intra"]; got != TraceSkipped {
		t.Errorf("intra = %q, want skipped", got)
	}
	// LAN -> LAN stays in one zone: the "same" rule decides
	res, _ = Trace([]SiteCtx{{"A", c}}, TraceQuery{FromSite: "A", Src: "10.1.0.5", Dst: "10.1.0.9", Proto: "tcp", Port: 443})
	if h := res.Hops[0]; h.Decisive == nil || h.Decisive.ID != "intra" {
		t.Fatalf("same-zone: %+v", res.Hops[0])
	}
}

// AN-5/FG-16: a zone with `intrazone allow` passes traffic between its own members.
func TestTraceIntrazoneAllow(t *testing.T) {
	c := traceCtx("10.1.0.0/24", nil, nil, "10.1.0.0/24")
	q := TraceQuery{FromSite: "A", Src: "10.1.0.5", Dst: "10.1.0.9", Proto: "tcp", Port: 22}
	res, err := Trace([]SiteCtx{{"A", c}}, q)
	if err != nil || res.Verdict != VerdictDenied {
		t.Fatalf("default zone: %+v %v", res, err)
	}
	c.Zones["LAN"].Zone.IntrazoneAllow = true
	res, err = Trace([]SiteCtx{{"A", c}}, q)
	if err != nil || res.Verdict != VerdictReachable || res.Hops[0].Decisive.Name != "Intrazone allow" {
		t.Fatalf("intrazone allow: %+v %v", res, err)
	}
}

// AN-6: a range owned by two zones is reported as ambiguous.
func TestTraceZoneTieIsNoted(t *testing.T) {
	c := traceCtx("10.1.0.0/24", nil, nil, "10.1.0.0/24")
	c.Zones["DMZ"] = &ZoneCtx{Zone: &model.Zone{Name: "DMZ"}, Subnets: []SubnetNets{{Name: "x", Nets: []netip.Prefix{pfx("10.1.0.0/24")}}}}
	res, err := Trace([]SiteCtx{{"A", c}}, TraceQuery{FromSite: "A", Src: "10.1.0.5", Dst: "8.8.8.8", Proto: "tcp", Port: 1})
	if err != nil || !strings.Contains(res.Hops[0].IngressHow, "ambiguous: LAN") {
		t.Fatalf("how = %q err %v", res.Hops[0].IngressHow, err)
	}
}
