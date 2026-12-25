package diff

import (
	"sort"
	"strings"

	"rampart/internal/model"
)

// ---- audit findings ----

func sevRank(s string) int {
	switch s {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	case "low":
		return 3
	}
	return 4
}

// follow rewrites a policy ref of the old version to the id the same rule has
// in the new version, so a rule that only moved (and got another positional
// id) keeps its findings.
func follow(ref string, idMap map[string]string) string {
	if id, ok := strings.CutPrefix(ref, "policy:"); ok {
		if n, ok := idMap[id]; ok {
			return "policy:" + n
		}
	}
	return ref
}

// findingKey identifies a finding across versions: the rule, what it points at
// and the related object. The text is not part of it (it embeds counts and
// ids); findings without any ref are told apart by their text.
func findingKey(f model.Finding, idMap map[string]string) string {
	ref, rel := f.Ref, f.Related
	if idMap != nil {
		ref, rel = follow(ref, idMap), follow(rel, idMap)
	}
	k := f.Key + "|" + ref + "|" + rel
	if ref == "" && rel == "" {
		k += "|" + f.Text
	}
	return k
}

func countSev(fs []model.Finding) map[string]int {
	m := map[string]int{}
	for _, f := range fs {
		m[f.Severity]++
	}
	return m
}

func diffFindings(a, b []model.Finding, idMap map[string]string) FindingsDelta {
	d := FindingsDelta{
		New: []model.Finding{}, Resolved: []model.Finding{},
		Before: countSev(a), After: countSev(b),
	}
	inB := map[string]int{}
	for _, f := range b {
		inB[findingKey(f, nil)]++
	}
	inA := map[string]int{}
	for _, f := range a {
		k := findingKey(f, idMap)
		inA[k]++
		if inB[k] > 0 {
			inB[k]--
			d.Unchanged++
		} else {
			d.Resolved = append(d.Resolved, f)
		}
	}
	for _, f := range b {
		k := findingKey(f, nil)
		if inA[k] > 0 {
			inA[k]--
			continue
		}
		d.New = append(d.New, f)
	}
	byRank := func(fs []model.Finding) {
		sort.SliceStable(fs, func(i, j int) bool { return sevRank(fs[i].Severity) < sevRank(fs[j].Severity) })
	}
	byRank(d.New)
	byRank(d.Resolved)
	return d
}

// ---- paths ----

func netsOf(ls []model.NetLabel) []string {
	var out []string
	for _, n := range ls {
		s := n.CIDR
		if len(n.Names) > 0 {
			s += " (" + strings.Join(n.Names, ", ") + ")"
		}
		out = append(out, s)
	}
	return out
}

func cidrsOf(ls []model.NetLabel) string {
	var c []string
	for _, n := range ls {
		c = append(c, n.CIDR)
	}
	sort.Strings(c)
	return strings.Join(c, ",")
}

func pathKey(p model.Path) string {
	return strings.Join([]string{p.FromSite, p.FromZone, p.ToSite, p.ToZone, p.Tunnel, p.Family,
		cidrsOf(p.Src), cidrsOf(p.Dst)}, "|")
}

func pathServices(p model.Path) string {
	if p.Any {
		return "any"
	}
	s := list(p.Services)
	if p.Ports != "" && s == "" {
		s = p.Ports
	}
	if p.Unknown {
		if s != "" {
			s += " + "
		}
		s += "unknown"
	}
	return s
}

func pathChange(kind string, p model.Path) PathChange {
	return PathChange{
		Kind: kind, Family: p.Family,
		FromSite: p.FromSite, FromZone: p.FromZone, ToSite: p.ToSite, ToZone: p.ToZone, Tunnel: p.Tunnel,
		Src: netsOf(p.Src), Dst: netsOf(p.Dst),
	}
}

func diffPaths(a, b []model.Path) []PathChange {
	out := []PathChange{}
	inA := map[string][]model.Path{}
	for _, p := range a {
		inA[pathKey(p)] = append(inA[pathKey(p)], p)
	}
	for _, p := range b {
		k := pathKey(p)
		q := inA[k]
		if len(q) == 0 {
			c := pathChange(Added, p)
			c.NewServices = pathServices(p)
			out = append(out, c)
			continue
		}
		old := q[0]
		inA[k] = q[1:]
		if os, ns := pathServices(old), pathServices(p); os != ns {
			c := pathChange(Changed, p)
			c.OldServices, c.NewServices = os, ns
			out = append(out, c)
		}
	}
	for _, p := range a {
		k := pathKey(p)
		if q := inA[k]; len(q) > 0 {
			inA[k] = q[1:]
			c := pathChange(Removed, p)
			c.OldServices = pathServices(p)
			out = append(out, c)
		}
	}
	return out
}

// ---- links ----

func linkKey(l model.Link) string {
	return l.A.Site + "/" + l.A.Tunnel + "|" + l.B.Site + "/" + l.B.Tunnel
}

func bptr(b bool) *bool { return &b }

func diffLinks(a, b []model.Link) []LinkChange {
	out := []LinkChange{}
	inA := map[string]model.Link{}
	for _, l := range a {
		inA[linkKey(l)] = l
	}
	seen := map[string]bool{}
	for _, l := range b {
		k := linkKey(l)
		seen[k] = true
		lc := LinkChange{A: l.A.Site + "/" + l.A.Tunnel, B: l.B.Site + "/" + l.B.Tunnel, Mismatch: l.Mismatch}
		old, ok := inA[k]
		switch {
		case !ok:
			lc.Kind, lc.NewMatch = Added, bptr(l.SelectorsMatch)
			out = append(out, lc)
		case old.SelectorsMatch != l.SelectorsMatch:
			lc.Kind, lc.OldMatch, lc.NewMatch = Changed, bptr(old.SelectorsMatch), bptr(l.SelectorsMatch)
			out = append(out, lc)
		}
	}
	for _, l := range a {
		if !seen[linkKey(l)] {
			out = append(out, LinkChange{Kind: Removed, A: l.A.Site + "/" + l.A.Tunnel,
				B: l.B.Site + "/" + l.B.Tunnel, Mismatch: l.Mismatch, OldMatch: bptr(l.SelectorsMatch)})
		}
	}
	return out
}
