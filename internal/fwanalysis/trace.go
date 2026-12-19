package fwanalysis

import (
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"

	"rampart/internal/model"
)

// Flow tester: follows one packet (src ip -> dst ip, proto, port) through the
// firewalls of a review. At every hop all policies that sit on the way are
// listed in rule order, with the decisive one marked and every later policy
// that would also have matched shown as shadowed.
//
// Deliberately approximate, and the result says so: routing is derived from
// zone subnets and phase 2 selectors (no FIB), NAT is not simulated, only the
// forwarding chain is evaluated, and rules whose match cannot be decided from
// the export (identity, schedule, unknown services, FQDNs, conditions the
// model does not carry) are reported as "maybe", never as a silent match.

// Hop/result vocabulary (also the JSON the UI renders).
const (
	TraceDecisive = "decisive" // first full match, sets the hop's verdict
	TraceShadowed = "shadowed" // matches too, but sits behind the decisive rule
	TraceSkipped  = "skipped"  // does not match; Reason says why
	TraceMaybe    = "maybe"    // cannot be decided from the export
	TracePass     = "passthrough"

	VerdictReachable  = "reachable"
	VerdictDenied     = "denied"
	VerdictNoRoute    = "no_route"   // no peer / no way to continue
	VerdictIncomplete = "incomplete" // input or export too ambiguous to decide

	// maxTraceHops bounds the walk through tunnels (loops are cut earlier).
	maxTraceHops = 16
)

// TraceQuery is one flow to test. Ports are destination ports; for icmp Port
// is the ICMP type, or -1 for "any".
type TraceQuery struct {
	FromSite string `json:"from_site"`
	SrcZone  string `json:"src_zone,omitempty"` // empty: derived from Src
	DstZone  string `json:"dst_zone,omitempty"` // only used when no zone/tunnel owns Dst
	Src      string `json:"src"`
	Dst      string `json:"dst"`
	Proto    string `json:"proto"` // tcp | udp | icmp | sctp
	Port     int    `json:"port"`
}

// TracePolicy is one policy as evaluated at a hop.
type TracePolicy struct {
	ID          string `json:"id"`
	Seq         int    `json:"seq"`
	Name        string `json:"name"`
	Action      string `json:"action"`
	Status      string `json:"status"`
	Reason      string `json:"reason,omitempty"`
	ShadowedBy  string `json:"shadowed_by,omitempty"` // id of the decisive policy
	Opposite    bool   `json:"opposite,omitempty"`    // shadowed rule has the other action
	Synthesized bool   `json:"synthesized,omitempty"` // built from phase 2 selectors, not a rule of the export
	Implicit    bool   `json:"implicit,omitempty"`
	Summary     string `json:"summary,omitempty"`
}

// TraceHop is one firewall on the way.
type TraceHop struct {
	Site       string        `json:"site"`
	Ingress    string        `json:"ingress"`
	IngressHow string        `json:"ingress_how,omitempty"`
	Egress     string        `json:"egress,omitempty"`
	EgressHow  string        `json:"egress_how,omitempty"`
	Tunnel     string        `json:"tunnel,omitempty"` // tunnel the packet leaves through
	Verdict    string        `json:"verdict"`          // accept | deny | ""(stopped before policies)
	Decisive   *TracePolicy  `json:"decisive,omitempty"`
	Policies   []TracePolicy `json:"policies"`
	Uncertain  bool          `json:"uncertain,omitempty"`
	Stop       string        `json:"stop,omitempty"` // why the trace ended at this hop
	Notes      []string      `json:"notes,omitempty"`
}

// TraceResult is the whole walk.
type TraceResult struct {
	Verdict   string     `json:"verdict"`
	Summary   string     `json:"summary"`
	Uncertain bool       `json:"uncertain,omitempty"`
	Hops      []TraceHop `json:"hops"`
	Notes     []string   `json:"notes,omitempty"`
}

type matchState int

const (
	mNo matchState = iota
	mMaybe
	mYes
)

// Trace runs the flow through the given sites. Errors are for malformed
// input only; "denied" and "no route" are results.
func Trace(sites []SiteCtx, q TraceQuery) (*TraceResult, error) {
	src, err := parseTraceAddr(q.Src, "source")
	if err != nil {
		return nil, err
	}
	dst, err := parseTraceAddr(q.Dst, "destination")
	if err != nil {
		return nil, err
	}
	proto := strings.ToLower(strings.TrimSpace(q.Proto))
	switch proto {
	case "tcp", "udp", "sctp":
		if q.Port < 1 || q.Port > 65535 {
			return nil, fmt.Errorf("port must be 1-65535")
		}
	case "icmp":
		if q.Port > 255 {
			return nil, fmt.Errorf("icmp type must be 0-255 (or -1 for any)")
		}
	default:
		return nil, fmt.Errorf("protocol must be tcp, udp, sctp or icmp")
	}
	byID := map[string]*Ctx{}
	for _, s := range sites {
		if s.Ctx != nil {
			byID[s.ID] = s.Ctx
		}
	}
	if byID[q.FromSite] == nil {
		return nil, fmt.Errorf("unknown start site %q", q.FromSite)
	}

	if src.Is4() != dst.Is4() {
		return nil, fmt.Errorf("source and destination must be the same IP family")
	}
	f := traceFlow{src: src, dst: dst, proto: proto, port: q.Port}
	res := &TraceResult{Hops: []TraceHop{}, Notes: []string{
		"Routing is derived from zone subnets and VPN selectors (no routing table). NAT is not simulated, only the forwarding path is evaluated.",
	}}
	siteID, ingress, how := q.FromSite, q.SrcZone, "chosen by the user"
	visited := map[string]bool{}
	for len(res.Hops) < maxTraceHops {
		c := byID[siteID]
		if ingress == "" {
			z, h, err := ingressZone(c, src)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", siteID, err)
			}
			ingress, how = z, h
		} else if len(res.Hops) == 0 && c.Zones[ingress] == nil {
			return nil, fmt.Errorf("%s has no zone %q", siteID, ingress)
		}
		key := siteID + "\x00" + ingress
		if visited[key] {
			res.finish(VerdictNoRoute, fmt.Sprintf("routing loop: %s is reached again through %s", siteID, ingress))
			return res, nil
		}
		visited[key] = true

		hop := TraceHop{Site: siteID, Ingress: ingress, IngressHow: how, Policies: []TracePolicy{}}
		eg := chooseEgress(c, ingress, f, q.DstZone)
		hop.Egress, hop.EgressHow = eg.zone, eg.how
		if eg.zone == "" {
			hop.Stop = eg.how
			res.Hops = append(res.Hops, hop)
			res.finish(VerdictIncomplete, siteID+": "+eg.how)
			return res, nil
		}
		evaluateHop(c, &hop, ingress, eg.zone, f)
		res.Hops = append(res.Hops, hop)
		last := &res.Hops[len(res.Hops)-1]
		if last.Uncertain {
			res.Uncertain = true
		}
		if last.Verdict != "accept" {
			by := "the implicit default"
			if d := last.Decisive; d != nil && !d.Implicit {
				by = fmt.Sprintf("policy #%s %q", model.PolicyNum(d.ID), d.Name)
			}
			res.finish(VerdictDenied, fmt.Sprintf("denied at %s by %s (%s → %s)", siteID, by, ingress, eg.zone))
			return res, nil
		}
		if eg.tun == nil {
			res.finish(VerdictReachable, fmt.Sprintf("delivered by %s into zone %s", siteID, eg.zone))
			return res, nil
		}

		// leaving through a tunnel: phase 2 selectors, then the peer
		t := eg.tun
		last.Tunnel = t.Name
		if !containsAddr(t.Local, src) || !containsAddr(t.Remote, dst) {
			last.Stop = fmt.Sprintf("%s → %s is not covered by the phase 2 selectors of tunnel %s – the packet is not sent through it",
				src, dst, t.Name)
			res.finish(VerdictDenied, siteID+": "+last.Stop)
			return res, nil
		}
		peerID, pt, why := findPeer(sites, siteID, t, f)
		if pt == nil {
			last.Stop = why
			res.finish(VerdictNoRoute, siteID+": "+why)
			return res, nil
		}
		siteID, ingress, how = peerID, pt.Name, "tunnel "+t.Name+" from "+last.Site
	}
	res.finish(VerdictNoRoute, fmt.Sprintf("stopped after %d hops", maxTraceHops))
	return res, nil
}

func (r *TraceResult) finish(verdict, summary string) {
	r.Verdict, r.Summary = verdict, summary
	if verdict == VerdictReachable && r.Uncertain {
		r.Summary += " (some rules could not be evaluated, see 'maybe' rows)"
	}
}

type traceFlow struct {
	src, dst netip.Addr
	proto    string
	port     int
}

func parseTraceAddr(s, what string) (netip.Addr, error) {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return netip.Addr{}, fmt.Errorf("%s is not an IP address", what)
	}
	return a.Unmap().WithZone(""), nil
}

func containsAddr(ps []netip.Prefix, a netip.Addr) bool {
	_, ok := longestMatch(ps, a)
	return ok
}

// longestMatch returns the most specific prefix containing a.
func longestMatch(ps []netip.Prefix, a netip.Addr) (netip.Prefix, bool) {
	var best netip.Prefix
	found := false
	for _, p := range ps {
		if p.Contains(a) && (!found || p.Bits() > best.Bits()) {
			best, found = p, true
		}
	}
	return best, found
}

// zoneFor returns the zone whose subnets hold a most specifically.
func zoneFor(c *Ctx, a netip.Addr) (zone string, bits int) {
	names := make([]string, 0, len(c.Zones))
	for n := range c.Zones {
		names = append(names, n)
	}
	sort.Strings(names)
	bits = -1
	for _, n := range names {
		if p, ok := longestMatch(ZoneNetsAll(c, n), a); ok && p.Bits() > bits {
			zone, bits = n, p.Bits()
		}
	}
	return zone, bits
}

// tieNote names the other zones that hold a equally specifically (a range owned by two zones,
// e.g. FortiGate secondaryip): the pick is alphabetical, so say so.
func tieNote(c *Ctx, a netip.Addr, zone string, bits int) string {
	var others []string
	for n := range c.Zones {
		if n == zone {
			continue
		}
		if p, ok := longestMatch(ZoneNetsAll(c, n), a); ok && p.Bits() == bits {
			others = append(others, n)
		}
	}
	if len(others) == 0 {
		return ""
	}
	sort.Strings(others)
	return fmt.Sprintf(" (ambiguous: %s also holds it, picked alphabetically; choose the zone to be sure)", strings.Join(others, ", "))
}

func wanZones(c *Ctx) []string {
	var out []string
	for n, z := range c.Zones {
		if z != nil && z.Zone != nil && z.Zone.Kind == "wan" {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

// ingressZone derives the arrival zone of the source address.
func ingressZone(c *Ctx, src netip.Addr) (zone, how string, err error) {
	if z, b := zoneFor(c, src); z != "" {
		return z, "source " + src.String() + " is in a subnet of this zone" + tieNote(c, src, z, b), nil
	}
	// zones without subnets in the export (FortiGate): the policies that name
	// the address as their source say where it lives
	switch cand := zonesByPolicy(c, src, true); len(cand) {
	case 1:
		return cand[0], "policies name " + src.String() + " as a source in this zone", nil
	case 0:
	default:
		return "", "", fmt.Errorf("source %s could be in several zones (%s): choose the source zone", src, strings.Join(cand, ", "))
	}
	if w := wanZones(c); len(w) == 1 {
		return w[0], "source " + src.String() + " is in no known subnet or policy address, assumed to come from the WAN zone", nil
	}
	return "", "", fmt.Errorf("source %s is in no known zone subnet: choose the source zone", src)
}

// zonesByPolicy lists the zones whose policies name an address holding ip (as
// source with the source interfaces, or as destination with the destination
// interfaces). Match-all addresses (0.0.0.0/0) say nothing and are ignored.
func zonesByPolicy(c *Ctx, ip netip.Addr, source bool) []string {
	seen := map[string]bool{}
	for _, p := range c.Policies {
		if p.Tunnel || p.Status == "disable" {
			continue
		}
		names, intfs := p.Dstaddr, p.Dstintf
		if source {
			names, intfs = p.Srcaddr, p.Srcintf
		}
		for _, n := range names {
			for _, pf := range c.Obj.Nets(n) {
				if pf.Bits() == 0 || !pf.Contains(ip) {
					continue
				}
				for _, z := range intfs {
					if !isAnyIntf([]string{z}) && c.Zones[z] != nil {
						seen[z] = true
					}
				}
			}
		}
	}
	out := make([]string, 0, len(seen))
	for z := range seen {
		out = append(out, z)
	}
	sort.Strings(out)
	return out
}

type egressChoice struct {
	zone string
	tun  *Tunnel
	how  string // explanation, or the reason zone is empty
}

// chooseEgress decides where the packet leaves: a tunnel whose remote
// selectors hold the destination, a local zone holding it, else WAN.
func chooseEgress(c *Ctx, ingress string, f traceFlow, forced string) egressChoice {
	var tun *Tunnel
	tunBits := -1
	for i := range c.Tunnels {
		t := &c.Tunnels[i]
		if t.Name == ingress { // never back out of the tunnel it came in through
			continue
		}
		p, ok := longestMatch(t.Remote, f.dst)
		if !ok {
			continue
		}
		better := tun == nil
		if !better {
			// prefer the more specific selector, then a tunnel that also owns the source
			switch {
			case p.Bits() > tunBits:
				better = true
			case p.Bits() == tunBits && containsAddr(t.Local, f.src) && !containsAddr(tun.Local, f.src):
				better = true
			}
		}
		if better {
			tun, tunBits = t, p.Bits()
		}
	}
	zone, zoneBits := zoneFor(c, f.dst)
	switch {
	case tun != nil && tunBits >= zoneBits:
		return egressChoice{zone: tun.Name, tun: tun,
			how: fmt.Sprintf("destination %s is in the remote selectors of tunnel %s", f.dst, tun.Name)}
	case zone != "":
		return egressChoice{zone: zone, how: fmt.Sprintf("destination %s is in a subnet of this zone", f.dst) + tieNote(c, f.dst, zone, zoneBits)}
	}
	if forced != "" && c.Zones[forced] != nil {
		return egressChoice{zone: forced, how: "destination zone chosen by the user"}
	}
	// zones without subnets in the export: policies naming the destination
	var cand []string
	for _, z := range zonesByPolicy(c, f.dst, false) {
		if z != ingress {
			cand = append(cand, z)
		}
	}
	switch len(cand) {
	case 1:
		return egressChoice{zone: cand[0], how: fmt.Sprintf("policies name %s as a destination in this zone", f.dst)}
	default:
		if len(cand) > 1 {
			return egressChoice{how: fmt.Sprintf("destination %s could be in several zones (%s): choose the destination zone", f.dst, strings.Join(cand, ", "))}
		}
	}
	if w := wanZones(c); len(w) == 1 {
		return egressChoice{zone: w[0], how: fmt.Sprintf("destination %s is in no local subnet or tunnel, assumed reachable via the WAN zone", f.dst)}
	}
	return egressChoice{how: fmt.Sprintf("cannot tell where %s lies: no zone or tunnel owns it and there is not exactly one WAN zone (choose the destination zone)", f.dst)}
}

// findPeer picks the tunnel on another loaded site that terminates t and
// whose own selectors cover the flow.
func findPeer(sites []SiteCtx, from string, t *Tunnel, f traceFlow) (string, *Tunnel, string) {
	var linked []string
	for _, s := range sites {
		if s.ID == from || s.Ctx == nil {
			continue
		}
		for i := range s.Ctx.Tunnels {
			pt := &s.Ctx.Tunnels[i]
			if len(IntersectAll(t.Local, pt.Remote)) == 0 || len(IntersectAll(t.Remote, pt.Local)) == 0 {
				continue
			}
			if containsAddr(pt.Remote, f.src) && containsAddr(pt.Local, f.dst) {
				return s.ID, pt, ""
			}
			linked = append(linked, s.ID+"/"+pt.Name)
		}
	}
	if len(linked) > 0 {
		return "", nil, fmt.Sprintf("tunnel %s ends at %s, but its selectors do not cover %s → %s – the peer has no matching phase 2 and drops the packet",
			t.Name, strings.Join(linked, ", "), f.src, f.dst)
	}
	return "", nil, fmt.Sprintf("tunnel %s has no peer among the firewalls of this review – add the remote firewall to follow the packet", t.Name)
}

// hopPolicies is the ordered rule list a hop evaluates: the exported rules of
// the forwarding path, then the vendor's implicit rules.
func hopPolicies(c *Ctx) (raw, rules, implicit []model.Policy, ignored int) {
	for _, p := range c.Policies {
		if p.Raw() {
			// prerouting and custom (jump target) chains are evaluated first; raw output
			// is traffic from the router itself
			if p.Chain == model.ChainRawOutput {
				ignored++
			} else {
				raw = append(raw, p)
			}
			continue
		}
		if p.Chain == "input" || p.Chain == "output" || p.UserChain() {
			ignored++
			continue
		}
		rules = append(rules, p)
	}
	if c.Data != nil {
		for _, p := range c.Data.Policies {
			if p.Implicit {
				implicit = append(implicit, p)
			}
		}
	}
	return raw, rules, implicit, ignored
}

// maxRawJumpDepth bounds jump chains in the raw table (RouterOS allows loops to be written).
const maxRawJumpDepth = 8

func evaluateHop(c *Ctx, hop *TraceHop, ingress, egress string, f traceFlow) {
	rawRules, rules, implicit, ignored := hopPolicies(c)
	if ignored > 0 {
		hop.Notes = append(hop.Notes, fmt.Sprintf("%d input/output/user-chain rules ignored (traffic to or from the router itself, or reached only by a jump)", ignored))
	}
	var cat AddrCatalog
	if c.Obj != nil {
		cat = c.Obj.Addr()
	}
	var decisive *TracePolicy
	var uncertainBefore []string
	add := func(p model.Policy, isImplicit bool) matchState {
		st, why := matchPolicy(c, cat, p, ingress, egress, f)
		tp := TracePolicy{ID: p.ID, Seq: p.Seq, Name: p.Name, Action: p.Action, Reason: why,
			Synthesized: p.Tunnel, Implicit: isImplicit, Summary: p.Summary}
		if tp.Name == "" {
			tp.Name = "(no name)"
		}
		switch {
		case st == mNo:
			tp.Status = TraceSkipped
		case decisive != nil:
			tp.Status = TraceShadowed
			tp.ShadowedBy = decisive.ID
			tp.Opposite = verdictOf(p.Action) != "" && verdictOf(p.Action) != verdictOf(decisive.Action)
			if st == mMaybe {
				tp.Reason = "might also match: " + why
			}
		case st == mMaybe:
			tp.Status = TraceMaybe
			uncertainBefore = append(uncertainBefore, fmt.Sprintf("#%s", model.PolicyNum(p.ID)))
		case verdictOf(p.Action) == "":
			tp.Status = TracePass
			tp.Reason = "matches, action " + p.Action + " does not decide the packet"
			if p.Action == model.ActionRawAccept || p.Action == model.ActionRawNotrack {
				tp.Reason = "matches, leaves the raw table; the filter chains still apply"
			}
		default:
			tp.Status = TraceDecisive
			cp := tp
			decisive = &cp
			if len(uncertainBefore) > 0 {
				hop.Uncertain = true
				hop.Notes = append(hop.Notes, "undecidable rules before the decisive one: "+strings.Join(uncertainBefore, ", "))
			}
		}
		if p.Tunnel {
			const note = "synthesized from the VPN selectors, not a rule of the export"
			if tp.Reason == "" {
				tp.Reason = note
			} else {
				tp.Reason += " (" + note + ")"
			}
		}
		hop.Policies = append(hop.Policies, tp)
		return st
	}
	// RouterOS raw table: runs before connection tracking and the filter chains. A drop decides
	// the packet; accept and notrack only leave the raw table.
	if len(rawRules) > 0 {
		if zc := c.Zones[ingress]; zc != nil && zc.Zone != nil && zc.Zone.Kind == "ipsec" {
			hop.Notes = append(hop.Notes, "raw rules not evaluated: the packet arrives decrypted from a tunnel, and it is not certain that raw prerouting sees it again")
		} else {
			var runRaw func(chain string, depth int) bool // true: the raw stage is over
			runRaw = func(chain string, depth int) bool {
				for _, p := range rawRules {
					if p.RawChain() != chain {
						continue
					}
					if add(p, false) != mYes {
						continue
					}
					switch {
					case decisive != nil, p.Action == model.ActionRawAccept:
						return true
					case p.Action == model.ActionRawNotrack:
						hop.Uncertain = true
						hop.Notes = append(hop.Notes, fmt.Sprintf("raw rule #%s disables connection tracking for this packet: filter rules that match connection-state=new will not see it", p.ID))
						return true
					case p.Action == "return":
						return false
					case p.Action == "jump" && p.JumpTarget != "":
						if depth >= maxRawJumpDepth {
							hop.Uncertain = true
							hop.Notes = append(hop.Notes, "raw jump chain too deep, not followed further")
							return true
						}
						if runRaw(p.JumpTarget, depth+1) {
							return true
						}
					}
				}
				return false
			}
			runRaw("prerouting", 0)
		}
	}
	for _, p := range rules {
		add(p, false)
	}
	for _, p := range implicit {
		add(p, true)
	}
	if decisive == nil {
		// nothing matched, not even an implicit rule of the export
		d := TracePolicy{ID: "", Name: "Implicit deny", Action: "deny", Status: TraceDecisive, Implicit: true,
			Reason: "no policy matches, the firewall drops the packet"}
		if zc := c.Zones[ingress]; ingress == egress && zc != nil && zc.Zone != nil && zc.Zone.IntrazoneAllow {
			d = TracePolicy{Name: "Intrazone allow", Action: "accept", Status: TraceDecisive, Implicit: true,
				Reason: "the zone allows traffic between its own members (set intrazone allow)"}
		} else if c.Data != nil && c.Data.Meta.Vendor == "mikrotik" {
			d = TracePolicy{Name: "Default accept", Action: "accept", Status: TraceDecisive, Implicit: true,
				Reason: "RouterOS forwards what no filter rule matches"}
		}
		hop.Policies = append(hop.Policies, d)
		decisive = &d
		if len(uncertainBefore) > 0 {
			hop.Uncertain = true
			hop.Notes = append(hop.Notes, "undecidable rules before the default: "+strings.Join(uncertainBefore, ", "))
		}
	}
	hop.Decisive = decisive
	hop.Verdict = verdictOf(decisive.Action)
	if hop.Verdict == "" {
		hop.Verdict = "deny"
	}
	for _, p := range hop.Policies {
		if p.Status == TraceDecisive && !p.Implicit {
			for _, pol := range rules {
				if pol.ID == p.ID && pol.Seq == p.Seq && pol.Nat == "enable" && hop.Verdict == "accept" {
					hop.Notes = append(hop.Notes, "source NAT applies here (not simulated)")
				}
			}
		}
	}
}

// verdictOf maps a policy action to accept/deny, "" for non-terminal actions
// (RouterOS log, passthrough, jump, ...).
func verdictOf(action string) string {
	switch strings.ToLower(action) {
	case "accept", "allow":
		return "accept"
	case "deny", "drop", "reject", "block":
		return "deny"
	}
	return ""
}

var traceProtoNum = map[string]int{"icmp": 1, "tcp": 6, "udp": 17, "sctp": 132}

// matchPolicy tests one policy against the flow. The reason is the first
// failing criterion for mNo and the undecidable criterion for mMaybe.
func matchPolicy(c *Ctx, cat AddrCatalog, p model.Policy, ingress, egress string, f traceFlow) (matchState, string) {
	if p.Status == "disable" {
		return mNo, "rule is disabled"
	}
	if f.src.Is4() && !p.MatchesIPv4() {
		return mNo, "IPv6-only rule, the flow is IPv4"
	}
	if !f.src.Is4() && !p.MatchesIPv6() {
		return mNo, "IPv4-only rule, the flow is IPv6"
	}
	if !p.NewConnections() {
		return mNo, "only matches established/related traffic, not the first packet"
	}
	// rules that only cover traffic within one zone or between two zones
	switch {
	case p.ZoneScope == "same" && ingress != egress:
		return mNo, "only for traffic within one zone"
	case p.ZoneScope == "different" && ingress == egress:
		return mNo, "only for traffic between two zones"
	}
	if !intfMatch(p.Srcintf, ingress) {
		return mNo, fmt.Sprintf("source interface %s is not %s", strings.Join(p.Srcintf, ", "), ingress)
	}
	if !intfMatch(p.Dstintf, egress) {
		return mNo, fmt.Sprintf("destination interface %s is not %s", strings.Join(p.Dstintf, ", "), egress)
	}
	if p.InternetService() {
		return mMaybe, "internet-service match (addresses of the Internet Service Database are not in the export)"
	}
	if p.Negated() {
		// the fields list what is excluded, not what matches: neither "in the list" nor
		// "not in the list" says whether the packet matches
		return mMaybe, "inverted match (" + strings.Join(slices.DeleteFunc(slices.Clone(p.Conditions), func(c string) bool { return !strings.HasPrefix(c, "negated=") }), ", ") + ") cannot be evaluated"
	}
	var maybe []string
	for _, side := range []struct {
		label string
		names []string
		ip    netip.Addr
	}{{"source", p.Srcaddr, f.src}, {"destination", p.Dstaddr, f.dst}} {
		st, why := addrMatch(c, cat, side.names, side.ip)
		switch st {
		case mNo:
			return mNo, fmt.Sprintf("%s %s is not in %s", side.label, side.ip, why)
		case mMaybe:
			maybe = append(maybe, side.label+" "+why)
		}
	}
	switch st := serviceMatch(c, p, f); st {
	case mNo:
		return mNo, fmt.Sprintf("%s %s is not in service %s", strings.ToUpper(f.proto), portText(f), strings.Join(p.Service, ", "))
	case mMaybe:
		maybe = append(maybe, serviceMaybeText(c, p))
	}
	if len(p.Groups)+len(p.Users) > 0 {
		maybe = append(maybe, "only for user/group "+strings.Join(slices.Concat(p.Groups, p.Users), ", "))
	}
	if s := p.Schedule; s != "" && s != "always" {
		maybe = append(maybe, "schedule "+s)
	}
	var cond []string
	for _, cd := range p.Conditions {
		if !strings.HasPrefix(cd, "connection-state=") {
			cond = append(cond, cd)
		}
	}
	if len(cond) > 0 {
		maybe = append(maybe, "other conditions: "+strings.Join(cond, ", "))
	}
	if len(maybe) > 0 {
		return mMaybe, strings.Join(maybe, "; ")
	}
	return mYes, ""
}

func portText(f traceFlow) string {
	if f.port < 0 {
		return "(any type)"
	}
	return fmt.Sprint(f.port)
}

func intfMatch(list []string, zone string) bool {
	return len(list) == 0 || isAnyIntf(list) || contains(list, zone)
}

// addrMatch checks an address list. For mNo the returned text names the list.
func addrMatch(c *Ctx, cat AddrCatalog, names []string, ip netip.Addr) (matchState, string) {
	if len(names) == 0 {
		return mYes, ""
	}
	unresolved := ""
	for _, n := range names {
		nets := c.Obj.Nets(n)
		// "all"/"any" is stored as 0.0.0.0/0 but matches either family: the
		// rule's own family was checked before
		if containsAddr(nets, ip) || slices.ContainsFunc(nets, func(p netip.Prefix) bool { return p.Bits() == 0 }) {
			return mYes, ""
		}
		if unresolved == "" {
			for _, leaf := range c.Obj.Resolve(n) {
				if a, ok := cat.M[leaf.Name]; ok && (a.Type == "fqdn" || a.Kind == "unknown") {
					unresolved = fmt.Sprintf("%s (%s is unresolved)", n, leaf.Name)
					break
				}
			}
		}
	}
	if unresolved != "" {
		return mMaybe, unresolved
	}
	return mNo, strings.Join(names, ", ")
}

func serviceMatch(c *Ctx, p model.Policy, f traceFlow) matchState {
	atoms := PolicyAtoms(c, p)
	if atoms == nil {
		return mMaybe
	}
	for _, a := range atoms {
		if atomMatches(a, f) {
			return mYes
		}
	}
	return mNo
}

func atomMatches(a Atom, f traceFlow) bool {
	switch a.Proto {
	case "any":
		return true
	case "ip":
		n := traceProtoNum[f.proto]
		return a.Lo <= n && n <= a.Hi
	case f.proto:
		if f.proto == "icmp" && f.port < 0 {
			return true
		}
		return a.Lo <= f.port && f.port <= a.Hi
	}
	return false
}

// serviceMaybeText explains why the service cannot be compared with a port:
// the vendor's own description of it when the export has one (PAN-OS: which
// applications, default ports or any port), else its name.
func serviceMaybeText(c *Ctx, p model.Policy) string {
	var parts []string
	for _, n := range p.Service {
		if atoms, ok := c.Obj.ServiceAtoms(n); ok && atoms != nil {
			continue
		}
		desc := ""
		if c.Data != nil {
			if sv, ok := c.Data.Services[n]; ok && len(sv.Values) > 0 && sv.Values[0] != "" {
				desc = sv.Values[0]
			}
		}
		if desc == "" {
			desc = "not defined in the export"
		}
		parts = append(parts, desc)
	}
	if len(parts) == 0 {
		return "service cannot be evaluated"
	}
	return strings.Join(parts, "; ")
}
