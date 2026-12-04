package fwanalysis

import (
	"strings"
	"testing"

	"fwreview/internal/model"
)

// rawRule builds a MikroTik raw-table rule the way the parser does (prepended before the filter rules).
func rawRule(id, chain, action, src string, srcintf []string) model.Policy {
	p := rule(id, action, src, "all", "ALL", srcintf, []string{"(any)"})
	p.Chain = model.RawChainPrefix + chain
	return p
}

func traceRaw(t *testing.T, c *Ctx, src string) TraceHop {
	t.Helper()
	res, err := Trace([]SiteCtx{{"A", c}}, TraceQuery{FromSite: "A", Src: src, Dst: "10.1.0.5", Proto: "tcp", Port: 443})
	if err != nil || len(res.Hops) == 0 {
		t.Fatalf("trace: %v %+v", err, res)
	}
	return res.Hops[0]
}

func rawTraceCtx(raw ...model.Policy) *Ctx {
	wan, lan := []string{"WAN"}, []string{"LAN"}
	filter := []model.Policy{rule("f1", "accept", "all", "10.1.0.0/24", "ALL", wan, lan)}
	for i := range filter {
		filter[i].Chain = "forward"
	}
	return traceCtx("10.1.0.0/24", nil, append(raw, filter...), "10.1.0.0/24", "203.0.113.0/24", "198.51.100.0/24")
}

// A raw drop decides the packet before the filter rules, which then show as shadowed.
func TestTraceRawDropIsDecisive(t *testing.T) {
	c := rawTraceCtx(rawRule("raw-1", "prerouting", "deny", "203.0.113.0/24", []string{"WAN"}))
	h := traceRaw(t, c, "203.0.113.9")
	if h.Verdict != "deny" || h.Decisive == nil || h.Decisive.ID != "raw-1" {
		t.Fatalf("verdict %q decisive %+v", h.Verdict, h.Decisive)
	}
	if got := statuses(h)["f1"]; got != TraceShadowed {
		t.Errorf("filter accept = %q, want shadowed", got)
	}
	// another source is not dropped
	h = traceRaw(t, c, "198.51.100.9")
	if h.Verdict != "accept" || statuses(h)["raw-1"] != TraceSkipped {
		t.Errorf("other source: verdict %q statuses %v", h.Verdict, statuses(h))
	}
}

// A raw accept only leaves the raw table: it never allows the packet and the filter rules still decide.
func TestTraceRawAcceptDoesNotAllow(t *testing.T) {
	wan, lan := []string{"WAN"}, []string{"LAN"}
	deny := rule("f1", "deny", "all", "10.1.0.0/24", "ALL", wan, lan)
	deny.Chain = "forward"
	c := traceCtx("10.1.0.0/24", nil, []model.Policy{
		rawRule("raw-1", "prerouting", model.ActionRawAccept, "203.0.113.0/24", wan),
		rawRule("raw-2", "prerouting", "deny", "203.0.113.0/24", wan), // never reached: raw-1 left the table
		deny,
	}, "10.1.0.0/24", "203.0.113.0/24")
	h := traceRaw(t, c, "203.0.113.9")
	st := statuses(h)
	if st["raw-1"] != TracePass || h.Verdict != "deny" || h.Decisive.ID != "f1" {
		t.Fatalf("statuses %v verdict %q decisive %+v", st, h.Verdict, h.Decisive)
	}
	if _, listed := st["raw-2"]; listed {
		t.Errorf("rule after a matching raw accept must not be evaluated: %v", st)
	}
}

// notrack ends the raw table and makes the result uncertain (filter rules for new connections may not see it).
func TestTraceRawNotrackIsUncertain(t *testing.T) {
	c := rawTraceCtx(rawRule("raw-1", "prerouting", model.ActionRawNotrack, "203.0.113.0/24", []string{"WAN"}))
	h := traceRaw(t, c, "203.0.113.9")
	if !h.Uncertain || !strings.Contains(strings.Join(h.Notes, "|"), "connection tracking") {
		t.Errorf("uncertain %v notes %v", h.Uncertain, h.Notes)
	}
}

// A jump into a custom raw chain is followed; return goes back to the caller.
func TestTraceRawJumpFollowed(t *testing.T) {
	wan := []string{"WAN"}
	jump := rawRule("raw-1", "prerouting", "jump", "all", wan)
	jump.JumpTarget = "bl"
	c := rawTraceCtx(
		jump,
		rawRule("raw-2", "bl", "deny", "203.0.113.0/24", []string{"(any)"}),
		rawRule("raw-3", "prerouting", "deny", "198.51.100.0/24", wan),
	)
	h := traceRaw(t, c, "203.0.113.9")
	if h.Decisive == nil || h.Decisive.ID != "raw-2" {
		t.Fatalf("decisive %+v", h.Decisive)
	}
	// the chain is walked and returns, the next prerouting rule decides
	h = traceRaw(t, c, "198.51.100.9")
	if h.Decisive == nil || h.Decisive.ID != "raw-3" || statuses(h)["raw-2"] != TraceSkipped {
		t.Errorf("decisive %+v statuses %v", h.Decisive, statuses(h))
	}
}

// A jump loop must end, not hang.
func TestTraceRawJumpLoopTerminates(t *testing.T) {
	a := rawRule("raw-1", "prerouting", "jump", "all", []string{"WAN"})
	a.JumpTarget = "loop"
	b := rawRule("raw-2", "loop", "jump", "all", []string{"(any)"})
	b.JumpTarget = "loop"
	h := traceRaw(t, rawTraceCtx(a, b), "203.0.113.9")
	if !h.Uncertain {
		t.Errorf("a too deep jump chain must mark the hop uncertain: %v", h.Notes)
	}
}

// Raw rules are not evaluated for traffic arriving decrypted from a tunnel; the hop says so.
func TestTraceRawSkippedForTunnelIngress(t *testing.T) {
	c := rawTraceCtx(rawRule("raw-1", "prerouting", "deny", "all", []string{"(any)"}))
	c.Zones["ipsec:x"] = &ZoneCtx{Zone: &model.Zone{Name: "ipsec:x", Kind: "ipsec"}}
	h := TraceHop{}
	evaluateHop(c, &h, "ipsec:x", "LAN", traceFlow{})
	if _, listed := statuses(h)["raw-1"]; listed || !strings.Contains(strings.Join(h.Notes, "|"), "raw rules not evaluated") {
		t.Errorf("statuses %v notes %v", statuses(h), h.Notes)
	}
}

// Raw output rules are about the router itself: not part of the forwarding trace.
func TestTraceRawOutputIgnored(t *testing.T) {
	c := rawTraceCtx(rawRule("raw-1", "output", "deny", "all", []string{"router"}))
	h := traceRaw(t, c, "203.0.113.9")
	if _, listed := statuses(h)["raw-1"]; listed || h.Verdict != "accept" {
		t.Errorf("statuses %v verdict %q", statuses(h), h.Verdict)
	}
}

// An earlier raw prerouting drop that covers a forward accept removes the path; a raw accept does not.
func TestRawDropBlocksPath(t *testing.T) {
	build := func(raw model.Policy) []model.Path {
		hq, br := twoSiteCtx()
		hq.Policies = append([]model.Policy{raw}, hq.Policies...)
		_, paths, _, err := LinkSites([]SiteCtx{{"HQ", hq}, {"BR", br}})
		if err != nil {
			t.Fatal(err)
		}
		return paths
	}
	count := func(paths []model.Path) int {
		n := 0
		for _, p := range paths {
			if p.FromSite == "HQ" {
				n++
			}
		}
		return n
	}
	drop := model.Policy{ID: "raw-1", Chain: model.ChainRawPrerouting, Srcintf: []string{"LAN"}, Dstintf: []string{"(any)"},
		Srcaddr: []string{"all"}, Dstaddr: []string{"all"}, Service: []string{"ALL"}, Action: "deny", Status: "enable"}
	accept := drop
	accept.Action = model.ActionRawAccept
	if count(build(accept)) == 0 {
		t.Fatal("test setup: a raw accept must leave the path in place, got none")
	}
	if n := count(build(drop)); n != 0 {
		t.Errorf("%d HQ paths despite an earlier raw drop of all LAN traffic", n)
	}
}

func TestSummarizeRaw(t *testing.T) {
	p := rawRule("raw-1", "prerouting", "deny", "BOGONS", []string{"WAN"})
	p.Srcaddr = []string{"BOGONS"}
	want := "Drop BOGONS to any address on any service arriving on WAN before connection tracking and the filter rules."
	if got := Summarize(p); got != want {
		t.Errorf("got %q", got)
	}
}
