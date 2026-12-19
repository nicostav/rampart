// Package audit runs the general firewall config audit: a configurable set of
// checks (rules) over the normalized model.Site plus the parser context.
//
// Rules are data, not code: the built-in set lives in rules.default.yaml
// (embedded) and can be overridden/extended/disabled by a user-supplied YAML
// file (e.g. /data/rules.yaml in the Docker volume). Each rule names a
// registered check function (the logic, in Go) plus its parameters; the YAML
// carries key, vendor, category, severity, enabled, title, a CIS-style
// reference and the check params. Findings are model.Finding values and are
// deliberately NOT part of the data.json payload (golden contract frozen).
package audit

import (
	"sort"
	"strings"

	"rampart/internal/fwanalysis"
	"rampart/internal/model"
)

// Severity levels (order = display rank).
const (
	SevCritical = "critical"
	SevHigh     = "high"
	SevMedium   = "medium"
	SevLow      = "low"
	SevInfo     = "info"
)

var sevRank = map[string]int{SevCritical: 0, SevHigh: 1, SevMedium: 2, SevLow: 3, SevInfo: 4}

// Valid categories.
const (
	CatPolicy   = "policy"
	CatObject   = "object"
	CatZone     = "zone"
	CatVPN      = "vpn"
	CatSettings = "settings"
	CatHygiene  = "hygiene"
)

var categories = map[string]bool{
	CatPolicy: true, CatObject: true, CatZone: true,
	CatVPN: true, CatSettings: true, CatHygiene: true,
}

// CheckDef is a registered check: the logic lives in Go, the configuration
// (severity, enabled, params, title) comes from YAML.
type CheckDef struct {
	Name            string
	Category        string // default category for rules using this check
	DefaultSeverity string
	NewParams       func() any // returns a pointer to the check's params struct
	Run             func(site *model.Site, ctx *fwanalysis.Ctx, params any) []model.Finding
	// RunCross is set instead of Run for checks over several linked
	// firewalls (see RunCross); such a rule is skipped by Run.
	RunCross func(info *fwanalysis.CrossInfo, params any) []CrossFinding
}

var registry = map[string]*CheckDef{}

// RegisterCheck registers a check. Called from each checks_*.go init().
func RegisterCheck(def CheckDef) {
	if def.NewParams == nil {
		def.NewParams = func() any { return &struct{}{} }
	}
	registry[def.Name] = &def
}

// CheckNames returns the sorted registered check names.
func CheckNames() []string {
	out := make([]string, 0, len(registry))
	for n := range registry {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// Run executes all enabled rules matching the site's vendor and returns the
// findings sorted by severity, category, key, ref.
func Run(site *model.Site, ctx *fwanalysis.Ctx, rs *Rules) []model.Finding {
	var out []model.Finding
	if site == nil || rs == nil {
		return out
	}
	vendor := site.Meta.Vendor
	for i := range rs.List {
		r := &rs.List[i]
		if !r.Enabled {
			continue
		}
		if !r.matchesVendor(vendor) || r.def.Run == nil {
			continue
		}
		for _, f := range r.def.Run(site, ctx, r.params) {
			f.Key = r.Key
			if f.Severity == "" {
				f.Severity = r.Severity // checks may override (e.g. per-service)
			}
			f.Category = r.Category
			if f.Title == "" {
				f.Title = r.Title
			}
			if f.CIS == "" {
				f.CIS = r.CIS
			}
			out = append(out, f)
		}
	}
	TagFamily(out, site.Policies)
	SortFindings(out)
	return out
}

// TagFamily sets Finding.Family on the findings that point at an IPv6 or
// dual-stack policy (ref `policy:<id>`).
func TagFamily(fs []model.Finding, policies []model.Policy) {
	fam := map[string]string{}
	for _, p := range policies {
		if p.MatchesIPv6() {
			fam[p.ID] = p.Family
		}
	}
	if len(fam) == 0 {
		return
	}
	for i := range fs {
		if id, ok := strings.CutPrefix(fs[i].Ref, "policy:"); ok {
			fs[i].Family = fam[id]
		}
	}
}

// SortFindings orders findings by severity, category, key, ref, text.
func SortFindings(out []model.Finding) {
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if sevRank[a.Severity] != sevRank[b.Severity] {
			return sevRank[a.Severity] < sevRank[b.Severity]
		}
		if a.Category != b.Category {
			return a.Category < b.Category
		}
		if a.Key != b.Key {
			return a.Key < b.Key
		}
		if a.Ref != b.Ref {
			return a.Ref < b.Ref
		}
		return a.Text < b.Text
	})
}

// CrossFinding is a finding of a cross-site check, for the site it belongs to
// (site ids as used in the review).
type CrossFinding struct {
	Site    string
	Finding model.Finding
}

// RunCross runs the enabled cross-site rules over the facts collected by
// fwanalysis.LinkSitesCross and returns the findings per site id (sorted).
func RunCross(info *fwanalysis.CrossInfo, rs *Rules) map[string][]model.Finding {
	out := map[string][]model.Finding{}
	if info == nil || rs == nil {
		return out
	}
	for i := range rs.List {
		r := &rs.List[i]
		if !r.Enabled || r.def.RunCross == nil {
			continue
		}
		for _, cf := range r.def.RunCross(info, r.params) {
			f := cf.Finding
			f.Key = r.Key
			if f.Severity == "" {
				f.Severity = r.Severity
			}
			f.Category = r.Category
			if f.Title == "" {
				f.Title = r.Title
			}
			if f.CIS == "" {
				f.CIS = r.CIS
			}
			out[cf.Site] = append(out[cf.Site], f)
		}
	}
	for _, fs := range out {
		SortFindings(fs)
	}
	return out
}
