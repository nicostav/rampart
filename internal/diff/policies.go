package diff

import (
	"sort"
	"strings"

	"rampart/internal/model"
)

// policyFields are the compared fields of a rule. Seq, id, counters, flags
// and the summary text are left out: they are derived, positional or change
// without the rule changing.
func policyFields(p model.Policy) map[string]string {
	f := map[string]string{
		"name":       p.Name,
		"chain":      p.Chain,
		"status":     p.Status,
		"action":     p.Action,
		"srcintf":    list(p.Srcintf),
		"dstintf":    list(p.Dstintf),
		"srcaddr":    list(p.Srcaddr),
		"dstaddr":    list(p.Dstaddr),
		"service":    list(p.Service),
		"schedule":   p.Schedule,
		"groups":     list(p.Groups),
		"users":      list(p.Users),
		"nat":        p.Nat,
		"poolname":   list(p.Poolname),
		"logtraffic": p.Logtraffic,
		"utm_status": ptr(p.UTMStatus),
		"comments":   p.Comments,
		"conditions": list(p.Conditions),
		"family":     p.Family,
		"zone_scope": p.ZoneScope,
		"jump":       p.JumpTarget,
	}
	if p.Profiles != nil && p.Profiles.Val != nil {
		f["profiles"] = jsonStr(p.Profiles.Val)
	}
	for k, v := range f { // empty and absent are the same thing
		if v == "" {
			delete(f, k)
		}
	}
	return f
}

func policySig(f map[string]string) string {
	var b strings.Builder
	for _, k := range sortedKeys(f) {
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(f[k])
		b.WriteByte(0)
	}
	return b.String()
}

// similar counts how many of the fields that decide what a rule matches are
// equal (interfaces, addresses, services, action).
func similar(a, b map[string]string) int {
	n := 0
	for _, k := range []string{"srcintf", "dstintf", "srcaddr", "dstaddr", "service", "action"} {
		if a[k] == b[k] {
			n++
		}
	}
	return n
}

// matchPolicies pairs rules of the two versions: identical rules first, then
// rules with the same name, then rules with the same id that still look alike
// (FortiGate ids are stable, so an edited and renamed rule is still found).
// The result maps an index of a to the index of b, or -1.
func matchPolicies(a, b []model.Policy, fa, fb []map[string]string) []int {
	match := make([]int, len(a))
	for i := range match {
		match[i] = -1
	}
	usedB := make([]bool, len(b))

	// pass 1: identical content
	bySig := map[string][]int{}
	for j := range b {
		s := policySig(fb[j])
		bySig[s] = append(bySig[s], j)
	}
	for i := range a {
		s := policySig(fa[i])
		if q := bySig[s]; len(q) > 0 {
			match[i], usedB[q[0]] = q[0], true
			bySig[s] = q[1:]
		}
	}

	// pass 2: same chain and name
	byName := map[string][]int{}
	for j := range b {
		if !usedB[j] && b[j].Name != "" {
			k := b[j].Chain + "\x00" + b[j].Name
			byName[k] = append(byName[k], j)
		}
	}
	for i := range a {
		if match[i] >= 0 || a[i].Name == "" {
			continue
		}
		k := a[i].Chain + "\x00" + a[i].Name
		if q := byName[k]; len(q) > 0 {
			match[i], usedB[q[0]] = q[0], true
			byName[k] = q[1:]
		}
	}

	// pass 3: same chain and id, and mostly the same match conditions
	byID := map[string]int{}
	for j := range b {
		if !usedB[j] {
			byID[b[j].Chain+"\x00"+b[j].ID] = j
		}
	}
	for i := range a {
		if match[i] >= 0 {
			continue
		}
		j, ok := byID[a[i].Chain+"\x00"+a[i].ID]
		if !ok || usedB[j] || similar(fa[i], fb[j]) < 3 {
			continue
		}
		match[i], usedB[j] = j, true
	}
	return match
}

// movedSet returns the matched pairs (as indexes into a) that are out of
// order: the longest increasing subsequence of the b positions, taken in the
// order of a, stays put; everything else moved.
func movedSet(match []int) map[int]bool {
	var idx []int // indexes into a of matched rules, in a order
	for i, j := range match {
		if j >= 0 {
			idx = append(idx, i)
		}
	}
	n := len(idx)
	tails := make([]int, 0, n) // tails[k] = position in idx ending an increasing run of length k+1
	prev := make([]int, n)
	for p := 0; p < n; p++ {
		v := match[idx[p]]
		k := sort.Search(len(tails), func(k int) bool { return match[idx[tails[k]]] >= v })
		if k > 0 {
			prev[p] = tails[k-1]
		} else {
			prev[p] = -1
		}
		if k == len(tails) {
			tails = append(tails, p)
		} else {
			tails[k] = p
		}
	}
	stay := map[int]bool{}
	if len(tails) > 0 {
		for p := tails[len(tails)-1]; p >= 0; p = prev[p] {
			stay[idx[p]] = true
		}
	}
	moved := map[int]bool{}
	for _, i := range idx {
		if !stay[i] {
			moved[i] = true
		}
	}
	return moved
}

// diffPolicies returns the changes plus a map from old policy id to the id of
// the same rule in the new version (used to follow audit findings).
func diffPolicies(a, b []model.Policy) ([]PolicyChange, map[string]string) {
	fa := make([]map[string]string, len(a))
	fb := make([]map[string]string, len(b))
	for i, p := range a {
		fa[i] = policyFields(p)
	}
	for j, p := range b {
		fb[j] = policyFields(p)
	}
	match := matchPolicies(a, b, fa, fb)
	moved := movedSet(match)

	idMap := map[string]string{}
	matchedB := make([]int, len(b)) // index in a, or -1
	for j := range matchedB {
		matchedB[j] = -1
	}
	for i, j := range match {
		if j >= 0 {
			matchedB[j] = i
			idMap[a[i].ID] = b[j].ID
		}
	}

	var out []PolicyChange
	for j, p := range b {
		i := matchedB[j]
		if i < 0 {
			out = append(out, PolicyChange{Kind: Added, NewID: p.ID, Name: p.Name, NewPos: j + 1})
			continue
		}
		fc := fieldDiff(fa[i], fb[j])
		if len(fc) == 0 && !moved[i] {
			continue
		}
		out = append(out, PolicyChange{
			Kind: Changed, OldID: a[i].ID, NewID: p.ID, Name: p.Name,
			OldPos: i + 1, NewPos: j + 1, Moved: moved[i], Fields: fc,
		})
	}
	for i, p := range a {
		if match[i] < 0 {
			out = append(out, PolicyChange{Kind: Removed, OldID: p.ID, Name: p.Name, OldPos: i + 1})
		}
	}
	return out, idMap
}
