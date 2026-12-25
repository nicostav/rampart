// Package diff compares two parsed versions of one firewall config. It works
// on the normalized model (and the audit findings and cross-site paths derived
// from it), not on text, so reordered lines, renumbered ids and exports from a
// different day do not show up as changes. It is pure: no I/O, no parsing.
package diff

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"rampart/internal/model"
)

// Side is one version of a config: the parsed site plus what was derived from
// it. Findings, Links and Paths are optional (nil = not computed, the matching
// section of the result is then empty). Links and Paths only exist when the
// site was linked with peer sites.
type Side struct {
	Label    string // e.g. the file name, shown in the report
	Site     model.Site
	Findings []model.Finding
	Links    []model.Link
	Paths    []model.Path
}

// Change kinds.
const (
	Added   = "added"
	Removed = "removed"
	Changed = "changed"
)

// FieldChange is one differing field of a matched item.
type FieldChange struct {
	Field string `json:"field"`
	Old   string `json:"old"`
	New   string `json:"new"`
}

// Change is one object (address, service, zone, VPN entry) that exists in only
// one version or differs between them.
type Change struct {
	Kind   string        `json:"kind"` // added | removed | changed
	Name   string        `json:"name"`
	Fields []FieldChange `json:"fields,omitempty"`
}

// PolicyChange is one policy that was added, removed, edited or moved.
// Positions are 1-based indexes in the policy list of the respective version
// (the order of rules decides what they match).
type PolicyChange struct {
	Kind   string        `json:"kind"` // added | removed | changed
	OldID  string        `json:"old_id,omitempty"`
	NewID  string        `json:"new_id,omitempty"`
	Name   string        `json:"name"`
	OldPos int           `json:"old_pos,omitempty"`
	NewPos int           `json:"new_pos,omitempty"`
	Moved  bool          `json:"moved,omitempty"`
	Fields []FieldChange `json:"fields,omitempty"`
}

// Counts is the tally of one section.
type Counts struct {
	Added   int `json:"added"`
	Removed int `json:"removed"`
	Changed int `json:"changed"`
}

// FindingsDelta is the audit delta: what the change made better or worse.
type FindingsDelta struct {
	New       []model.Finding `json:"new"`
	Resolved  []model.Finding `json:"resolved"`
	Unchanged int             `json:"unchanged"`
	// Before / After count the findings of each version per severity.
	Before map[string]int `json:"before"`
	After  map[string]int `json:"after"`
}

// PathChange is an end-to-end path (traffic allowed through a tunnel) that
// appeared, disappeared or was widened/narrowed (same networks, other services).
type PathChange struct {
	Kind     string `json:"kind"`
	Family   string `json:"family,omitempty"`
	FromSite string `json:"from_site"`
	FromZone string `json:"from_zone"`
	ToSite   string `json:"to_site"`
	ToZone   string `json:"to_zone"`
	Tunnel   string `json:"tunnel"`
	// Src and Dst are the networks, "cidr (names)" as in the path tables.
	Src         []string `json:"src"`
	Dst         []string `json:"dst"`
	OldServices string   `json:"old_services,omitempty"`
	NewServices string   `json:"new_services,omitempty"`
}

// LinkChange is a tunnel link between two sites that appeared, disappeared or
// whose selectors started/stopped mirroring each other.
type LinkChange struct {
	Kind     string `json:"kind"`
	A        string `json:"a"` // "site/tunnel"
	B        string `json:"b"`
	Mismatch string `json:"mismatch,omitempty"` // the reason now (new side), or before for removed links
	OldMatch *bool  `json:"old_match,omitempty"`
	NewMatch *bool  `json:"new_match,omitempty"`
}

// Meta says what was compared.
type Meta struct {
	OldLabel string `json:"old_label"`
	NewLabel string `json:"new_label"`
	Site     string `json:"site"`
	Vendor   string `json:"vendor"`
	OldDate  string `json:"old_date,omitempty"` // config date (else upload date)
	NewDate  string `json:"new_date,omitempty"`
}

// Result is the full comparison.
type Result struct {
	Meta      Meta           `json:"meta"`
	Policies  []PolicyChange `json:"policies"`
	Addresses []Change       `json:"addresses"`
	Services  []Change       `json:"services"`
	Zones     []Change       `json:"zones"`
	VPN       []Change       `json:"vpn"`
	Findings  FindingsDelta  `json:"findings"`
	Paths     []PathChange   `json:"paths"`
	Links     []LinkChange   `json:"links"`
}

// Summary tallies the sections for the overview and the CLI.
type Summary struct {
	Policies  Counts `json:"policies"`
	Moved     int    `json:"moved"`
	Addresses Counts `json:"addresses"`
	Services  Counts `json:"services"`
	Zones     Counts `json:"zones"`
	VPN       Counts `json:"vpn"`
	Paths     Counts `json:"paths"`
	Links     Counts `json:"links"`
	NewFind   int    `json:"new_findings"`
	ResFind   int    `json:"resolved_findings"`
}

// Summary computes the per-section counts.
func (r *Result) Summary() Summary {
	var s Summary
	for _, c := range r.Policies {
		bump(&s.Policies, c.Kind)
		if c.Moved {
			s.Moved++
		}
	}
	for _, c := range r.Addresses {
		bump(&s.Addresses, c.Kind)
	}
	for _, c := range r.Services {
		bump(&s.Services, c.Kind)
	}
	for _, c := range r.Zones {
		bump(&s.Zones, c.Kind)
	}
	for _, c := range r.VPN {
		bump(&s.VPN, c.Kind)
	}
	for _, c := range r.Paths {
		bump(&s.Paths, c.Kind)
	}
	for _, c := range r.Links {
		bump(&s.Links, c.Kind)
	}
	s.NewFind, s.ResFind = len(r.Findings.New), len(r.Findings.Resolved)
	return s
}

func bump(c *Counts, kind string) {
	switch kind {
	case Added:
		c.Added++
	case Removed:
		c.Removed++
	default:
		c.Changed++
	}
}

// Identical reports whether the two versions do not differ in anything the
// comparison looks at.
func (r *Result) Identical() bool {
	return len(r.Policies)+len(r.Addresses)+len(r.Services)+len(r.Zones)+len(r.VPN)+
		len(r.Paths)+len(r.Links)+len(r.Findings.New)+len(r.Findings.Resolved) == 0
}

// Compare diffs two versions of one site. It never modifies its input.
func Compare(a, b Side) *Result {
	r := &Result{
		Meta: Meta{
			OldLabel: a.Label, NewLabel: b.Label,
			Site: b.Site.ID, Vendor: b.Site.Meta.Vendor,
			OldDate: siteDate(a.Site), NewDate: siteDate(b.Site),
		},
	}
	var idMap map[string]string
	r.Policies, idMap = diffPolicies(a.Site.Policies, b.Site.Policies)
	r.Addresses = diffAddresses(a.Site.Addresses, b.Site.Addresses)
	r.Services = diffServices(a.Site.Services, b.Site.Services)
	r.Zones = diffZones(a.Site.Zones, b.Site.Zones)
	r.VPN = diffVPN(a.Site.VPN, b.Site.VPN)
	r.Findings = diffFindings(a.Findings, b.Findings, idMap)
	r.Paths = diffPaths(a.Paths, b.Paths)
	r.Links = diffLinks(a.Links, b.Links)
	return r
}

func siteDate(s model.Site) string {
	if s.Meta.ConfigDate != "" {
		return s.Meta.ConfigDate
	}
	return s.Meta.UploadedAt
}

// ---- generic helpers ----

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// fieldDiff compares two flat field maps; the result is sorted by field name.
func fieldDiff(a, b map[string]string) []FieldChange {
	seen := map[string]bool{}
	var out []FieldChange
	for _, k := range sortedKeys(a) {
		seen[k] = true
		if b[k] != a[k] || !has(b, k) {
			out = append(out, FieldChange{Field: k, Old: a[k], New: b[k]})
		}
	}
	for _, k := range sortedKeys(b) {
		if !seen[k] {
			out = append(out, FieldChange{Field: k, Old: "", New: b[k]})
		}
	}
	return out
}

func has(m map[string]string, k string) bool { _, ok := m[k]; return ok }

// list renders a string list in config order. Order inside a rule's address
// or service list carries no meaning, so it is sorted for the comparison.
func list(v []string) string {
	if len(v) == 0 {
		return ""
	}
	c := append([]string{}, v...)
	sort.Strings(c)
	return strings.Join(c, ", ")
}

// plain keeps the given order (for values where it matters, e.g. selectors).
func plain(v []string) string { return strings.Join(v, ", ") }

func ptr(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// flatten turns a settings tree into dotted key -> string pairs. Lists are
// rendered as JSON so that nested values still compare exactly.
func flatten(prefix string, v any, out map[string]string) {
	switch t := v.(type) {
	case map[string]any:
		for k, x := range t {
			key := k
			if prefix != "" {
				key = prefix + "." + k
			}
			flatten(key, x, out)
		}
	case nil:
		if prefix != "" {
			out[prefix] = ""
		}
	case string:
		out[prefix] = t
	case []any:
		if len(t) == 1 { // FortiGate stores every value as a one-element list
			if s, ok := t[0].(string); ok {
				out[prefix] = s
				return
			}
		}
		out[prefix] = jsonStr(t)
	default:
		out[prefix] = jsonStr(t)
	}
}

func jsonStr(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprint(v)
	}
	return string(b)
}

func settingsMap(prefix string, s map[string]any, out map[string]string) {
	for k, v := range s {
		key := k
		if prefix != "" {
			key = prefix + "." + k
		}
		flatten(key, v, out)
	}
}

// diffNamed compares two name -> flat fields maps.
func diffNamed(a, b map[string]map[string]string) []Change {
	var out []Change
	for _, n := range sortedKeys(a) {
		if bf, ok := b[n]; ok {
			if fc := fieldDiff(a[n], bf); len(fc) > 0 {
				out = append(out, Change{Kind: Changed, Name: n, Fields: fc})
			}
		} else {
			out = append(out, Change{Kind: Removed, Name: n})
		}
	}
	for _, n := range sortedKeys(b) {
		if _, ok := a[n]; !ok {
			out = append(out, Change{Kind: Added, Name: n})
		}
	}
	return out
}
