package fwanalysis

import (
	"fmt"
	"log"
	"net/netip"
	"slices"
	"strings"

	"rampart/internal/model"
)

// Port of vendors/base.py — cross-site linking, end-to-end paths, summaries.

// PolRef is base.py pol_ref().
func PolRef(site string, p model.Policy) model.PolRef {
	name := p.Name
	if name == "" {
		name = "(no name)"
	}
	var b *model.Maybe
	if p.Bytes != nil {
		b = p.Bytes
	} else {
		b = &model.Maybe{} // key present, null — like Python p.get("bytes")
	}
	return model.PolRef{
		Site:     site,
		ID:       p.ID,
		Name:     name,
		Log:      p.Logtraffic,
		Services: nz(p.Service),
		Bytes:    b,
	}
}

func contains(s []string, v string) bool { return slices.Contains(s, v) }

// except returns the list without v, preserving order.
func except(s []string, v string) []string {
	out := []string{}
	for _, x := range s {
		if x != v {
			out = append(out, x)
		}
	}
	return out
}

func equalPrefixes(a, b []netip.Prefix) bool { return slices.Equal(a, b) }

// selectorMismatch names, in one line, what the two ends of a link disagree on:
// the networks one side protects that the other side's matching selector does
// not contain.
func selectorMismatch(idA string, a *Tunnel, idB string, b *Tunnel) string {
	list := func(ps []netip.Prefix) string {
		const max = 4
		var s []string
		for i, p := range ps {
			if i == max {
				s = append(s, fmt.Sprintf("+%d more", len(ps)-max))
				break
			}
			s = append(s, p.String())
		}
		return strings.Join(s, ", ")
	}
	var parts []string
	for _, d := range []struct {
		own, peer, what, otherWhat string
		have, expected             []netip.Prefix
	}{
		{idA, idB, "local", "remote", a.Local, b.Remote},
		{idB, idA, "remote", "local", b.Remote, a.Local},
		{idB, idA, "local", "remote", b.Local, a.Remote},
		{idA, idB, "remote", "local", a.Remote, b.Local},
	} {
		if only := SubtractAll(d.have, d.expected); len(only) > 0 {
			parts = append(parts, fmt.Sprintf("%s %s %s has no match in %s %s", d.own, d.what, list(only), d.peer, d.otherWhat))
		}
	}
	if len(parts) == 0 {
		return "selectors are not identical on both sides"
	}
	return strings.Join(parts, "; ")
}

// endpointsConflict reports whether the IKE endpoints of two tunnels rule out
// that they are the two ends of one tunnel: what one side calls its peer must
// share an address with what the other side calls itself, wherever both state
// concrete addresses. Unknown endpoints (hostnames, dynamic peers, vendors that
// do not fill them) never conflict. The caller applies this only when the
// selectors do not mirror each other, so a firewall behind NAT (its own
// address differs from the one its peer dials) still links by selectors.
func endpointsConflict(a, b *Tunnel) bool {
	disjoint := func(x, y []netip.Addr) bool {
		if len(x) == 0 || len(y) == 0 {
			return false
		}
		for _, p := range x {
			if slices.Contains(y, p) {
				return false
			}
		}
		return true
	}
	return disjoint(a.RemoteAddrs, b.LocalAddrs) || disjoint(b.RemoteAddrs, a.LocalAddrs)
}

// LinkSites is base.py link_sites().
func LinkSites(sites []SiteCtx) (links []model.Link, paths []model.Path, oneSided []model.OneSided, err error) {
	links, paths, oneSided, _, err = LinkSitesCross(sites)
	return
}

// LinkSitesCross is LinkSites plus the cross-site facts the audit needs
// (per policy pair services, rules that are only partly usable).
func LinkSitesCross(sites []SiteCtx) (links []model.Link, paths []model.Path, oneSided []model.OneSided, cross *CrossInfo, err error) {
	cross = &CrossInfo{VPN: map[string]*model.VPN{}}
	for _, st := range sites {
		if st.Ctx != nil && st.Ctx.Data != nil {
			cross.VPN[st.ID] = &st.Ctx.Data.VPN
		}
	}
	col := newCrossCollector(cross)
	links, paths, oneSided = []model.Link{}, []model.Path{}, []model.OneSided{}
	for i, xa := range sites {
		for _, xb := range sites[i+1:] {
			for _, ta := range xa.Ctx.Tunnels {
				for _, tb := range xb.Ctx.Tunnels {
					sa, sb := &ta, &tb
					// a catch-all (0.0.0.0/0 both ways, the FortiOS default selector) overlaps every
					// other tunnel without saying they belong together: pair it only with another one.
					// The tunnels are linked per address family; the paths run once per linked family.
					var fams []famOps
					for _, f := range []famOps{famV4, famV6} {
						if f.catchAll(sa) != f.catchAll(sb) {
							continue
						}
						if len(f.Intersect(sa.Local, sb.Remote)) > 0 && len(f.Intersect(sa.Remote, sb.Local)) > 0 {
							fams = append(fams, f)
						}
					}
					if len(fams) == 0 {
						continue
					}
					exact := equalPrefixes(CollapseAll(sa.Local), CollapseAll(sb.Remote)) &&
						equalPrefixes(CollapseAll(sa.Remote), CollapseAll(sb.Local))
					if !exact && endpointsConflict(sa, sb) {
						continue // overlapping selectors only, and the peers are not each other
					}
					mismatch := ""
					if !exact {
						mismatch = selectorMismatch(xa.ID, sa, xb.ID, sb)
					}
					links = append(links, model.Link{
						A:              model.LinkEnd{Site: xa.ID, Tunnel: sa.Name, Local: nz(sa.LocalNames), Remote: nz(sa.RemoteNames)},
						B:              model.LinkEnd{Site: xb.ID, Tunnel: sb.Name, Local: nz(sb.LocalNames), Remote: nz(sb.RemoteNames)},
						SelectorsMatch: exact,
						Mismatch:       mismatch,
					})
					cross.Links = append(cross.Links, CrossLink{SiteA: xa.ID, SiteB: xb.ID, TunnelA: sa.Name, TunnelB: sb.Name,
						Phase1A: sa.Phase1, Phase1B: sb.Phase1, SelectorsMatchExact: exact})
					for _, side := range []struct {
						c           *Ctx
						t, peer, pt string
					}{{xa.Ctx, sa.Name, xb.ID, sb.Name}, {xb.Ctx, sb.Name, xa.ID, sa.Name}} {
						if z := side.c.Zones[side.t]; z != nil && z.Zone != nil {
							msg := fmt.Sprintf("Peer: %s, tunnel %s", side.peer, side.pt)
							if exact {
								msg += " (phase 2 selectors mirror each other)"
							} else {
								msg += " (phase 2 selectors differ!)"
							}
							z.Zone.Info = append(z.Zone.Info, msg)
						}
					}
					for _, dir := range []struct {
						x, y   string
						cx, cy *Ctx
						tx, ty string
					}{{xa.ID, xb.ID, xa.Ctx, xb.Ctx, sa.Name, sb.Name},
						{xb.ID, xa.ID, xb.Ctx, xa.Ctx, sb.Name, sa.Name}} {
						for _, f := range fams {
							pNew, oNew := computePaths(f, dir.x, dir.cx, dir.tx, dir.y, dir.cy, dir.ty, col)
							paths = append(paths, pNew...)
							oneSided = append(oneSided, oNew...)
						}
					}
				}
			}
		}
	}
	col.finish()
	return links, paths, oneSided, cross, nil
}

// MaxPaths caps the paths one ComputePaths call emits: paths are the product
// of out-policies x in-policies x zones, so a large hostile export could
// otherwise exhaust memory. Normal sites stay far below it.
var MaxPaths = 50000

// ComputePaths is base.py compute_paths().
func ComputePaths(x string, cx *Ctx, tx string, y string, cy *Ctx, ty string) (paths []model.Path, lonely []model.OneSided) {
	return computePaths(famV4, x, cx, tx, y, cy, ty, nil)
}

func computePaths(f famOps, x string, cx *Ctx, tx string, y string, cy *Ctx, ty string, col *crossCollector) (paths []model.Path, lonely []model.OneSided) {
	paths, lonely = []model.Path{}, []model.OneSided{}
	ta := cx.TunnelByName(tx)
	tb := cy.TunnelByName(ty)
	if ta == nil || tb == nil {
		return paths, lonely
	}
	selSrc := f.Intersect(ta.Local, tb.Remote)
	selDst := f.Intersect(ta.Remote, tb.Local)
	var outs, ins []model.Policy
	for i, p := range cx.Policies {
		if p.Action == "accept" && p.Status != "disable" && p.ZoneScope != "same" && p.NewConnections() && f.matches(p) && !p.UserChain() && !p.Negated() && !p.InternetService() && reachesTunnel(p.Dstintf, p.Srcintf, tx) &&
			!belongsToOtherTunnel(f, cx, p, p.Dstintf, tx, true) && !deniedEarlier(f, cx, i, p) {
			outs = append(outs, p)
		}
	}
	for j, p := range cy.Policies {
		if p.Action == "accept" && p.Status != "disable" && p.ZoneScope != "same" && p.NewConnections() && f.matches(p) && !p.UserChain() && !p.Negated() && !p.InternetService() && reachesTunnel(p.Srcintf, p.Dstintf, ty) &&
			!belongsToOtherTunnel(f, cy, p, p.Srcintf, ty, false) && !deniedEarlier(f, cy, j, p) {
			ins = append(ins, p)
		}
	}
	// Everything that depends on one policy or one zone only is resolved once
	// here, not inside the policy x policy x zone loops below.
	zoneNets := func(c *Ctx) func(string) []netip.Prefix {
		memo := map[string][]netip.Prefix{}
		return func(z string) []netip.Prefix {
			if n, ok := memo[z]; ok {
				return n
			}
			n := f.ZoneNets(c, z)
			memo[z] = n
			return n
		}
	}
	zoneX, zoneY := zoneNets(cx), zoneNets(cy)
	lblX, lblY := NewLabeler(cx), NewLabeler(cy)
	type inPol struct {
		p        model.Policy
		src, dst []netip.Prefix
		svc      []Atom
		zones    []string
	}
	inRes := make([]inPol, len(ins))
	for i, pi := range ins {
		inRes[i] = inPol{
			p: pi, src: f.PolicyNets(cy, pi.Srcaddr), dst: f.PolicyNets(cy, pi.Dstaddr),
			svc: PolicyAtoms(cy, pi), zones: except(pi.Dstintf, ty),
		}
	}
	usedIn := map[string]bool{}
	// inbound side of the cross-site analysis: services each inbound policy
	// accepts vs. what the (explicit, non-synthesized) outbound policies send
	inAtoms := map[string][]Atom{}
	inUnknown := map[string]bool{}
	inOuts := map[string][]model.Policy{}
	for _, po := range outs {
		found := false
		var matched []model.Policy // inbound policies this one pairs with
		var matchedAtoms []Atom    // union of the services that pass
		atomsUnknown := false
		poSrc := f.PolicyNets(cx, po.Srcaddr)
		poDst := f.PolicyNets(cx, po.Dstaddr)
		poSvc := PolicyAtoms(cx, po)
		dstSel := f.Intersect(poDst, selDst)
		for _, zx := range except(po.Srcintf, tx) {
			src0 := f.Intersect(poSrc, selSrc)
			if zn := zoneX(zx); len(zn) > 0 {
				src0 = f.Intersect(src0, zn)
			}
			dst0 := dstSel
			if len(src0) == 0 || len(dst0) == 0 {
				continue
			}
			for k := range inRes {
				ip := &inRes[k]
				pi := ip.p
				src := f.Intersect(src0, ip.src)
				dstIn := f.Intersect(dst0, ip.dst)
				svc := IntersectAtoms(poSvc, ip.svc)
				if len(src) == 0 || len(dstIn) == 0 || (svc != nil && len(svc) == 0) {
					continue
				}
				var names []string
				switch {
				case contains(po.Service, "ALL"):
					names = pi.Service
				case contains(pi.Service, "ALL"):
					names = po.Service
				default:
					names = sortedIntersect(po.Service, pi.Service)
					if len(names) == 0 {
						names = []string{"(ports overlap)"}
					}
				}
				for _, zy := range ip.zones {
					dst := dstIn
					if zn := zoneY(zy); len(zn) > 0 {
						dst = f.Intersect(dst, zn)
					}
					if len(dst) == 0 {
						continue
					}
					found = true
					usedIn[pi.ID] = true
					// synthesized tunnel policies (selectors, ALL) say nothing
					// about what a rule's author intended: leave them out
					if !po.Tunnel && !pi.Tunnel {
						if !slices.ContainsFunc(matched, func(m model.Policy) bool { return m.ID == pi.ID }) {
							matched = append(matched, pi)
						}
						if svc == nil {
							atomsUnknown = true
							inUnknown[pi.ID] = true
						} else {
							matchedAtoms = append(matchedAtoms, svc...)
							inAtoms[pi.ID] = append(inAtoms[pi.ID], svc...)
						}
						if !slices.ContainsFunc(inOuts[pi.ID], func(m model.Policy) bool { return m.ID == po.ID }) {
							inOuts[pi.ID] = append(inOuts[pi.ID], po)
						}
						col.addPair(x, y, PolRef(x, po), PolRef(y, pi), svc)
					}
					paths = append(paths, model.Path{
						FromSite: x, FromZone: zx, ToSite: y, ToZone: zy,
						Tunnel:   tx + " ⇄ " + ty,
						Family:   f.String(),
						Src:      lblX.Label(src),
						Dst:      lblY.Label(dst),
						Services: nz(names),
						Ports:    AtomsText(svc),
						Any:      svc != nil && hasAnyAtom(svc),
						Unknown:  svc == nil,
						Groups:   nz(slices.Concat(po.Groups, po.Users)),
						Out:      PolRef(x, po),
						In:       PolRef(y, pi),
						Logged:   po.Logtraffic == "all" && pi.Logtraffic == "all",
					})
					if len(paths) >= MaxPaths {
						log.Printf("[!] ComputePaths %s -> %s: path limit %d reached, further paths omitted", x, y, MaxPaths)
						if z := cx.Zones[tx]; z != nil && z.Zone != nil {
							z.Zone.Info = append(z.Zone.Info, fmt.Sprintf("Path list to %s truncated at %d paths: the result is incomplete", y, MaxPaths))
						}
						return paths, lonely
					}
				}
			}
		}
		if found && col != nil && len(matched) > 0 && !atomsUnknown && poSvc != nil && !hasAnyAtom(poSvc) && !po.Tunnel {
			if left := SubtractAtoms(poSvc, matchedAtoms); len(left) > 0 {
				via := make([]model.PolRef, 0, len(matched))
				for _, m := range matched {
					via = append(via, PolRef(y, m))
				}
				col.info.Partial = append(col.info.Partial, PartialRule{Site: x, PeerSite: y, Policy: PolRef(x, po), Left: left, Via: via})
			}
		}
		if !found {
			lonely = append(lonely, model.OneSided{
				Site:      x,
				Policy:    PolRef(x, po),
				Direction: x + " → " + y,
				Family:    f.String(),
				Reason: fmt.Sprintf("No policy on %s accepts this traffic from tunnel %s "+
					"(or it cannot match the phase 2 selectors) – it is dropped there.", y, ty),
			})
		}
	}
	if col != nil {
		for k := range inRes {
			ip := &inRes[k]
			pi := ip.p
			if pi.Tunnel || inUnknown[pi.ID] || len(inOuts[pi.ID]) == 0 || ip.svc == nil || hasAnyAtom(ip.svc) {
				continue
			}
			if left := SubtractAtoms(ip.svc, inAtoms[pi.ID]); len(left) > 0 {
				via := make([]model.PolRef, 0, len(inOuts[pi.ID]))
				for _, o := range inOuts[pi.ID] {
					via = append(via, PolRef(x, o))
				}
				col.info.Partial = append(col.info.Partial, PartialRule{Site: y, PeerSite: x, Policy: PolRef(y, pi), Left: left, Via: via, Inbound: true})
			}
		}
	}
	for _, pi := range ins {
		if !usedIn[pi.ID] {
			lonely = append(lonely, model.OneSided{
				Site:      y,
				Policy:    PolRef(y, pi),
				Direction: x + " → " + y,
				Family:    f.String(),
				Reason: fmt.Sprintf("No policy on %s sends matching traffic into tunnel %s "+
					"– this inbound policy is never reached by traffic from that site.", x, tx),
			})
		}
	}
	return paths, lonely
}

// isAnyIntf reports whether an interface list names "any interface"
// (FortiGate "any", the "(any)" pseudo-zone of the other vendors).
func isAnyIntf(list []string) bool { return contains(list, "any") || contains(list, "(any)") }

// reachesTunnel reports whether an interface list covers the tunnel, either
// by naming it or by matching any interface. "any" does not count when the
// opposite side already names the tunnel: traffic that arrives through a
// tunnel is not sent back out of it.
func reachesTunnel(list, opposite []string, tunnel string) bool {
	return contains(list, tunnel) || (isAnyIntf(list) && !contains(opposite, tunnel))
}

// belongsToOtherTunnel reports whether a policy on an interface shared by
// several tunnels (any interface, or a list naming more than one tunnel —
// OPNsense/pfSense enc0 rules apply to every IPsec tunnel) is meant for
// another tunnel: its networks overlap another tunnel's selectors but not
// this one's. Such a policy is not checked against this tunnel at all, so it
// is neither paired nor reported as one-sided here. A policy that names only
// this tunnel is never skipped — it is dead on its own tunnel. outbound
// selects which selector side the policy's source/destination are matched
// against (outbound: src ~ Local, dst ~ Remote; inbound: the mirror image).
func belongsToOtherTunnel(f famOps, c *Ctx, p model.Policy, list []string, tunnel string, outbound bool) bool {
	named := 0
	for i := range c.Tunnels {
		if contains(list, c.Tunnels[i].Name) {
			named++
		}
	}
	viaAny := !contains(list, tunnel) // matches only because of "any"
	if !viaAny && named < 2 {
		return false
	}
	src, dst := f.PolicyNets(c, p.Srcaddr), f.PolicyNets(c, p.Dstaddr)
	overlaps := func(t *Tunnel) bool {
		from, to := t.Local, t.Remote
		if !outbound {
			from, to = t.Remote, t.Local
		}
		return len(f.Intersect(src, from)) > 0 && len(f.Intersect(dst, to)) > 0
	}
	own := c.TunnelByName(tunnel)
	if own != nil && overlaps(own) {
		return false
	}
	if viaAny {
		// An any-interface policy that never touches this tunnel's networks
		// is ordinary traffic (internet, local, other tunnels), not a rule
		// for this tunnel.
		return true
	}
	for i := range c.Tunnels {
		t := &c.Tunnels[i]
		if t.Name != tunnel && overlaps(t) {
			return true
		}
	}
	return false
}

func sortedIntersect(a, b []string) []string {
	set := map[string]struct{}{}
	for _, x := range a {
		if contains(b, x) {
			set[x] = struct{}{}
		}
	}
	out := make([]string, 0, len(set))
	for x := range set {
		out = append(out, x)
	}
	slices.Sort(out)
	return out
}

func hasAnyAtom(atoms []Atom) bool {
	for _, a := range atoms {
		if a.Proto == "any" {
			return true
		}
	}
	return false
}

// summarizeRaw words a RouterOS raw rule: it acts before routing and connection
// tracking, so there is no destination zone and accept does not allow anything.
func summarizeRaw(p model.Policy, src, dst, svc string) string {
	in := ""
	if !isAnyIntf(p.Srcintf) {
		in = " arriving on " + strings.Join(p.Srcintf, ", ")
	}
	what := fmt.Sprintf("%s to %s on %s%s", src, dst, svc, in)
	switch p.Action {
	case "deny":
		return "Drop " + what + " before connection tracking and the filter rules."
	case model.ActionRawAccept:
		return "Skip the remaining raw rules for " + what + "; the filter rules still apply."
	case model.ActionRawNotrack:
		return "Do not track connections for " + what + "; the filter rules still apply."
	case "jump":
		return "Continue in raw chain " + p.JumpTarget + " for " + what + "."
	}
	return "Raw rule (action " + p.Action + ", does not decide) for " + what + "."
}

// Summarize is base.py summarize() — the plain-language policy summary.
func Summarize(p model.Policy) string {
	svc := strings.Join(p.Service, ", ")
	if contains(p.Service, "ALL") {
		svc = "any service"
	}
	src := strings.Join(p.Srcaddr, ", ")
	if slices.Equal(p.Srcaddr, []string{"all"}) {
		src = "any address"
	}
	dst := strings.Join(p.Dstaddr, ", ")
	if slices.Equal(p.Dstaddr, []string{"all"}) {
		dst = "any address"
	}
	if p.Raw() {
		return summarizeRaw(p, src, dst, svc)
	}
	verb := "Deny"
	switch {
	case p.Action == "accept":
		verb = "Allow"
	case !p.Terminal():
		verb = "Match (action " + p.Action + ", does not decide) for"
	}
	text := fmt.Sprintf("%s %s in %s to reach %s in %s on %s",
		verb, src, strings.Join(p.Srcintf, ", "), dst, strings.Join(p.Dstintf, ", "), svc)
	who := slices.Concat(p.Groups, p.Users)
	if len(who) > 0 {
		text += fmt.Sprintf(", only for users in %s", strings.Join(who, ", "))
	}
	if p.Nat == "enable" {
		if len(p.Poolname) > 0 {
			text += fmt.Sprintf(", source NAT to %s", strings.Join(p.Poolname, ", "))
		} else {
			text += ", with source NAT"
		}
	}
	return text + "."
}

// deniedEarlier reports whether an earlier plain deny rule (same chain, no extra
// match conditions) covers everything the accept rule at index i matches: its
// interfaces, addresses and services are all supersets, so the packet never
// reaches the accept. Partial overlaps are not subtracted (the accept stays).
func deniedEarlier(f famOps, c *Ctx, i int, acc model.Policy) bool {
	var accSrc, accDst []netip.Prefix
	var accSvc []Atom
	loaded := false
	for _, d := range c.Policies[:i] {
		// a raw prerouting drop sees the packet before every filter chain
		if d.Action != "deny" || d.Status == "disable" || !f.matches(d) || d.Narrowed() || d.UserChain() || (d.Chain != acc.Chain && d.Chain != model.ChainRawPrerouting) || d.ZoneScope != "" {
			continue
		}
		if !intfCovers(d.Srcintf, acc.Srcintf) || !intfCovers(d.Dstintf, acc.Dstintf) {
			continue
		}
		if !loaded {
			accSrc, accDst, accSvc = f.PolicyNets(c, acc.Srcaddr), f.PolicyNets(c, acc.Dstaddr), PolicyAtoms(c, acc)
			loaded = true
		}
		if accSvc == nil || len(accSrc) == 0 || len(accDst) == 0 {
			return false
		}
		if !netsCover(f, f.PolicyNets(c, d.Srcaddr), accSrc) || !netsCover(f, f.PolicyNets(c, d.Dstaddr), accDst) {
			continue
		}
		dSvc := PolicyAtoms(c, d)
		if dSvc == nil {
			continue
		}
		if len(SubtractAtoms(accSvc, dSvc)) == 0 {
			return true
		}
	}
	return false
}

// intfCovers: every interface of inner is matched by outer.
func intfCovers(outer, inner []string) bool {
	if isAnyIntf(outer) {
		return true
	}
	if len(inner) == 0 || isAnyIntf(inner) {
		return false
	}
	for _, z := range inner {
		if !contains(outer, z) {
			return false
		}
	}
	return true
}

// netsCover: inner is entirely inside outer (empty outer = matches nothing).
func netsCover(f famOps, outer, inner []netip.Prefix) bool {
	if len(outer) == 0 {
		return false
	}
	return equalPrefixes(f.Collapse(f.Intersect(outer, inner)), f.Collapse(inner))
}
