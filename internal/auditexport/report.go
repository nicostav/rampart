// Package auditexport renders audit findings as JSON, CSV or PDF. The web UI
// (POST /api/audit/export) and the CLI (`rampart audit --csv|--pdf|--json`) share
// it, so every format is produced and tested in one place.
package auditexport

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strings"

	"rampart/internal/model"
)

// Formats lists the supported export formats.
var Formats = []string{"json", "csv", "pdf"}

// Site is one firewall's findings.
type Site struct {
	Site       string          `json:"site"`
	Vendor     string          `json:"vendor"`
	ConfigDate string          `json:"config_date,omitempty"`
	Findings   []model.Finding `json:"findings"`
	// Data is the parsed site; the PDF uses it to name what a finding refers
	// to (policy name, object type, zone kind), like the UI's audit table.
	Data *model.Site `json:"-"`
}

var kindLabel = map[string]string{"internal": "internal", "wan": "WAN", "ipsec": "IPsec tunnel", "sslvpn": "SSL-VPN", "wireguard": "WireGuard"}

// RefLabel is the reference as the UI's audit table shows it: policy:<id>
// gets the policy name, object:<name> its type, zone:<name> its kind. Other
// refs, or any ref when data is nil or has no match, are returned unchanged.
// Same logic as auditRefLink in web/static/app.js.
func RefLabel(ref string, d *model.Site) string {
	kind, val, ok := strings.Cut(ref, ":")
	if d == nil || !ok || val == "" {
		return ref
	}
	switch kind {
	case "policy":
		for _, p := range d.Policies {
			if p.ID != val {
				continue
			}
			// shown as the config numbers it ("policy:4"); an IPv6 rule says so
			shown := "policy:" + model.PolicyNum(p.ID)
			if p.IPv6Only() {
				shown += " (IPv6)"
			}
			switch {
			case p.Name != "":
				return shown + " · " + p.Name
			case p.Chain != "":
				return shown + " · " + p.Chain + " rule"
			}
			return shown + " · (no name)"
		}
	case "object":
		if a, ok := d.Addresses[val]; ok {
			return ref + " · " + orStr(a.Type, a.Kind)
		}
		if s, ok := d.Services[val]; ok {
			return ref + " · " + s.Kind
		}
	case "zone":
		for _, z := range d.Zones {
			if z != nil && z.Name == val {
				return ref + " · " + orStr(kindLabel[z.Kind], z.Kind)
			}
		}
	}
	return ref
}

// Report is what gets rendered. Filter describes what was applied (for the
// PDF header and the JSON envelope); Sites already hold the filtered findings.
type Report struct {
	Generated     string   `json:"generated"`
	Version       string   `json:"rampart_version,omitempty"`
	RulesVersion  string   `json:"rules_version,omitempty"`
	RulesWarnings []string `json:"rules_warnings,omitempty"`
	Filter        Filter   `json:"filter"`
	Sites         []Site   `json:"sites"`
}

// Filter mirrors the filters of the UI's audit table: exact severity and
// category, and a case-insensitive substring over the finding text.
type Filter struct {
	Severity string `json:"severity,omitempty"`
	Category string `json:"category,omitempty"`
	Search   string `json:"search,omitempty"`
	// Family: "ipv6" = findings on IPv6 or dual-stack policies, "ipv4" = findings
	// on policies that match IPv4 (a dual-stack rule matches both).
	Family string `json:"family,omitempty"`
}

// Empty reports whether no filter is set.
func (f Filter) Empty() bool {
	return f.Severity == "" && f.Category == "" && f.Search == "" && f.Family == ""
}

// String is the human description used in the PDF header.
func (f Filter) String() string {
	var p []string
	if f.Severity != "" {
		p = append(p, "severity "+f.Severity)
	}
	if f.Category != "" {
		p = append(p, "category "+f.Category)
	}
	if f.Family != "" {
		p = append(p, "family "+f.Family)
	}
	if f.Search != "" {
		p = append(p, fmt.Sprintf("search %q", f.Search))
	}
	if len(p) == 0 {
		return "none"
	}
	return strings.Join(p, ", ")
}

// Match is the same predicate as renderAudit in web/static/app.js.
func (f Filter) Match(x model.Finding) bool {
	if f.Severity != "" && x.Severity != f.Severity {
		return false
	}
	if f.Category != "" && x.Category != f.Category {
		return false
	}
	switch f.Family {
	case "ipv6":
		if x.Family == "" {
			return false
		}
	case "ipv4":
		if !strings.HasPrefix(x.Ref, "policy:") || x.Family == "ipv6" {
			return false
		}
	}
	if f.Search != "" {
		hay := strings.ToLower(x.Key + " " + x.Title + " " + x.Text + " " + x.Ref + " " + x.CIS + " " + x.Category)
		if !strings.Contains(hay, strings.ToLower(strings.TrimSpace(f.Search))) {
			return false
		}
	}
	return true
}

// Apply returns the findings that match; the result is never nil (stable JSON).
func (f Filter) Apply(in []model.Finding) []model.Finding {
	out := make([]model.Finding, 0, len(in))
	for _, x := range in {
		if f.Match(x) {
			out = append(out, x)
		}
	}
	return out
}

// Total is the number of findings over all sites.
func (r *Report) Total() int {
	n := 0
	for _, s := range r.Sites {
		n += len(s.Findings)
	}
	return n
}

// Counts returns findings per severity over all sites.
func (r *Report) Counts() map[string]int {
	c := map[string]int{}
	for _, s := range r.Sites {
		for _, f := range s.Findings {
			c[f.Severity]++
		}
	}
	return c
}

// ValidFormat reports whether f is a supported format.
func ValidFormat(f string) bool {
	for _, x := range Formats {
		if x == f {
			return true
		}
	}
	return false
}

// ContentType and Extension of a format.
func ContentType(format string) string {
	switch format {
	case "csv":
		return "text/csv; charset=utf-8"
	case "pdf":
		return "application/pdf"
	default:
		return "application/json; charset=utf-8"
	}
}

func Extension(format string) string {
	if ValidFormat(format) {
		return format
	}
	return "json"
}

// Write renders the report in the given format.
func Write(w io.Writer, format string, r *Report) error {
	switch format {
	case "json":
		return WriteJSON(w, r)
	case "csv":
		return WriteCSV(w, r)
	case "pdf":
		return WritePDF(w, r)
	}
	return fmt.Errorf("unknown export format %q", format)
}

// WriteJSON writes the report as indented JSON. The shape is a superset of the
// output `rampart audit --json` always had (rules_version, rules_warnings, sites).
func WriteJSON(w io.Writer, r *Report) error {
	for i := range r.Sites {
		if r.Sites[i].Findings == nil {
			r.Sites[i].Findings = []model.Finding{}
		}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", " ")
	return enc.Encode(r)
}

// CSVHeader is the column order of the CSV export.
var CSVHeader = []string{"site", "vendor", "severity", "category", "rule", "title", "detail", "reference", "related", "cis", "family"}

// WriteCSV writes one row per finding. Configs are untrusted input, so cells
// that a spreadsheet would read as a formula get a leading apostrophe.
func WriteCSV(w io.Writer, r *Report) error {
	cw := csv.NewWriter(w)
	if err := cw.Write(CSVHeader); err != nil {
		return err
	}
	for _, s := range r.Sites {
		for _, f := range s.Findings {
			row := []string{s.Site, s.Vendor, f.Severity, f.Category, f.Key, f.Title, f.Text, f.Ref, f.Related, f.CIS, f.Family}
			for i := range row {
				row[i] = SafeCell(row[i])
			}
			if err := cw.Write(row); err != nil {
				return err
			}
		}
	}
	cw.Flush()
	return cw.Error()
}

// SafeCell neutralises spreadsheet formula injection (OWASP "CSV injection").
func SafeCell(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	return s
}

var unsafeFileChars = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// FileName builds the download name: rampart-audit-<scope>-<date>.<ext>. scope
// is a site id or "review"; the date is the first 10 chars of Generated.
func FileName(scope, generated, format string) string {
	scope = strings.Trim(unsafeFileChars.ReplaceAllString(scope, "-"), "-.")
	if scope == "" {
		scope = "report"
	}
	if len(scope) > 40 {
		scope = scope[:40]
	}
	date := ""
	if len(generated) >= 10 {
		date = "-" + unsafeFileChars.ReplaceAllString(generated[:10], "")
	}
	return "rampart-audit-" + scope + date + "." + Extension(format)
}
