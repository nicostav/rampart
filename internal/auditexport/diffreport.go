package auditexport

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"rampart/internal/diff"
	"rampart/internal/model"
)

// DiffReport is a config comparison ready to be rendered: the result of
// diff.Compare plus the facts the header shows. Same three formats as the
// audit report, shared by the server and `rampart diff`.
type DiffReport struct {
	Generated    string       `json:"generated"`
	Version      string       `json:"rampart_version,omitempty"`
	RulesVersion string       `json:"rules_version,omitempty"`
	Summary      diff.Summary `json:"summary"`
	*diff.Result
}

// NewDiffReport fills the summary from the result.
func NewDiffReport(res *diff.Result, generated, version, rulesVersion string) *DiffReport {
	return &DiffReport{Generated: generated, Version: version, RulesVersion: rulesVersion, Summary: res.Summary(), Result: res}
}

// WriteDiff renders the comparison in the given format.
func WriteDiff(w io.Writer, format string, r *DiffReport) error {
	switch format {
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", " ")
		return enc.Encode(r.normalized())
	case "csv":
		return writeDiffCSV(w, r)
	case "pdf":
		return writeDiffPDF(w, r)
	}
	return fmt.Errorf("unknown export format %q", format)
}

// normalized makes every list a JSON array (never null).
func (r *DiffReport) normalized() *DiffReport {
	c := *r
	res := *r.Result
	if res.Policies == nil {
		res.Policies = []diff.PolicyChange{}
	}
	for _, p := range []*[]diff.Change{&res.Addresses, &res.Services, &res.Zones, &res.VPN} {
		if *p == nil {
			*p = []diff.Change{}
		}
	}
	if res.Paths == nil {
		res.Paths = []diff.PathChange{}
	}
	if res.Links == nil {
		res.Links = []diff.LinkChange{}
	}
	if res.Findings.New == nil {
		res.Findings.New = []model.Finding{}
	}
	if res.Findings.Resolved == nil {
		res.Findings.Resolved = []model.Finding{}
	}
	c.Result = &res
	return &c
}

// CompareFileName builds the download name: rampart-compare-<scope>-<date>.<ext>.
func CompareFileName(scope, generated, format string) string {
	return strings.Replace(FileName(scope, generated, format), "rampart-audit-", "rampart-compare-", 1)
}

// ---- flat rows (CSV and PDF) ----

// diffRow is one line of the report: what happened to which item, and how.
type diffRow struct {
	Section string
	Change  string // added | removed | changed | moved | new | resolved
	Item    string
	Detail  string
	Fields  []diff.FieldChange
}

func fieldsText(fc []diff.FieldChange) string {
	var p []string
	for _, f := range fc {
		p = append(p, fmt.Sprintf("%s: %s → %s", f.Field, orDash(f.Old), orDash(f.New)))
	}
	return strings.Join(p, "; ")
}

func orDash(s string) string {
	if s == "" {
		return "(none)"
	}
	return s
}

func policyLabel(c diff.PolicyChange) string {
	id := c.NewID
	if c.Kind == diff.Removed {
		id = c.OldID
	}
	l := "policy " + model.PolicyNum(id)
	if c.Name != "" {
		l += " · " + c.Name
	}
	return l
}

func (r *DiffReport) rows() []diffRow {
	var out []diffRow
	for _, c := range r.Policies {
		row := diffRow{Section: "policy", Change: c.Kind, Item: policyLabel(c), Fields: c.Fields}
		if c.Moved {
			row.Detail = fmt.Sprintf("moved from position %d to %d", c.OldPos, c.NewPos)
			if len(c.Fields) == 0 {
				row.Change = "moved"
			}
		}
		out = append(out, row)
	}
	objs := func(section string, cs []diff.Change) {
		for _, c := range cs {
			out = append(out, diffRow{Section: section, Change: c.Kind, Item: c.Name, Fields: c.Fields})
		}
	}
	objs("address", r.Addresses)
	objs("service", r.Services)
	objs("zone", r.Zones)
	objs("vpn", r.VPN)
	for _, c := range r.Paths {
		d := fmt.Sprintf("%s → %s", strings.Join(c.Src, ", "), strings.Join(c.Dst, ", "))
		switch c.Kind {
		case diff.Changed:
			d += fmt.Sprintf("; services: %s → %s", orDash(c.OldServices), orDash(c.NewServices))
		case diff.Added:
			d += "; services: " + orDash(c.NewServices)
		default:
			d += "; services: " + orDash(c.OldServices)
		}
		if c.Family != "" {
			d = "IPv6 " + d
		}
		out = append(out, diffRow{Section: "path", Change: c.Kind,
			Item: fmt.Sprintf("%s/%s → %s/%s via %s", c.FromSite, c.FromZone, c.ToSite, c.ToZone, c.Tunnel), Detail: d})
	}
	for _, c := range r.Links {
		d := c.Mismatch
		if c.OldMatch != nil && c.NewMatch != nil {
			d = fmt.Sprintf("selectors match: %t → %t", *c.OldMatch, *c.NewMatch)
			if c.Mismatch != "" {
				d += "; " + c.Mismatch
			}
		}
		out = append(out, diffRow{Section: "link", Change: c.Kind, Item: c.A + " ↔ " + c.B, Detail: d})
	}
	finds := func(change string, fs []model.Finding) {
		for _, f := range fs {
			item := f.Title
			if item == "" {
				item = f.Key
			}
			if f.Ref != "" {
				item += " [" + f.Ref + "]"
			}
			out = append(out, diffRow{Section: "finding", Change: change,
				Item: strings.ToUpper(f.Severity) + " " + item, Detail: f.Text})
		}
	}
	finds("new", r.Findings.New)
	finds("resolved", r.Findings.Resolved)
	return out
}

// DiffCSVHeader is the column order of the comparison CSV.
var DiffCSVHeader = []string{"section", "change", "item", "field", "old", "new", "detail"}

// writeDiffCSV writes one row per changed field (or one row for an item
// without field changes). Configs are untrusted: cells go through SafeCell.
func writeDiffCSV(w io.Writer, r *DiffReport) error {
	cw := csv.NewWriter(w)
	if err := cw.Write(DiffCSVHeader); err != nil {
		return err
	}
	put := func(cells ...string) error {
		for i := range cells {
			cells[i] = SafeCell(cells[i])
		}
		return cw.Write(cells)
	}
	for _, row := range r.rows() {
		if len(row.Fields) == 0 {
			if err := put(row.Section, row.Change, row.Item, "", "", "", row.Detail); err != nil {
				return err
			}
			continue
		}
		for _, f := range row.Fields {
			if err := put(row.Section, row.Change, row.Item, f.Field, f.Old, f.New, row.Detail); err != nil {
				return err
			}
		}
	}
	cw.Flush()
	return cw.Error()
}

// ---- PDF ----

var changeColor = map[string][3]float64{
	"added": {0.10, 0.50, 0.20}, "new": {0.70, 0.05, 0.10},
	"removed": {0.70, 0.05, 0.10}, "resolved": {0.10, 0.50, 0.20},
	"changed": {0.65, 0.45, 0.00}, "moved": {0.15, 0.40, 0.65},
}

const (
	dColChange = 56.0
	dColItem   = 230.0
)

var dColDetail = pageW - 2*margin - dColChange - dColItem

func (l *layout) diffHeader(title string) {
	l.cur.text("F2", 11, margin, l.y-12, black, title)
	l.y -= 20
	l.cur.text("F2", bodySize, margin+4, l.y-leading, grey, "Change")
	l.cur.text("F2", bodySize, margin+dColChange, l.y-leading, grey, "Item")
	l.cur.text("F2", bodySize, margin+dColChange+dColItem, l.y-leading, grey, "Details")
	l.y -= leading + 4
	l.cur.line(margin, l.y, pageW-margin, l.y, 0.6, rule)
	l.y -= 3
}

func writeDiffPDF(w io.Writer, r *DiffReport) error {
	l := &layout{}
	l.newPage()

	const logoSize = 40.0
	l.cur.logo(margin, l.y-logoSize, logoSize)
	l.cur.text("F2", 20, margin+logoSize+12, l.y-22, black, "Rampart")
	l.cur.text("F1", 11, margin+logoSize+12, l.y-38, grey, "Config comparison report")
	l.y -= logoSize + 10
	l.cur.line(margin, l.y, pageW-margin, l.y, 0.8, rule)
	l.y -= 8
	ver := func(label, date string) string {
		if date != "" {
			return label + " (config from " + date + ")"
		}
		return label
	}
	facts := [][2]string{
		{"Generated", r.Generated},
		{"Site", orStr(r.Meta.Site, "-") + " (" + r.Meta.Vendor + ")"},
		{"Old version", ver(r.Meta.OldLabel, r.Meta.OldDate)},
		{"New version", ver(r.Meta.NewLabel, r.Meta.NewDate)},
	}
	if r.RulesVersion != "" {
		facts = append(facts, [2]string{"Rule set", r.RulesVersion})
	}
	if r.Version != "" {
		facts = append(facts, [2]string{"Rampart", r.Version})
	}
	for _, f := range facts {
		l.cur.text("F2", bodySize, margin, l.y-leading, grey, f[0])
		l.cur.text("F1", bodySize, margin+70, l.y-leading, black, f[1])
		l.y -= leading + 2
	}
	l.y -= 14

	// overview: one line per section
	s := r.Summary
	l.cur.text("F2", 11, margin, l.y-12, black, "Overview")
	l.y -= 22
	sum := func(name string, c diff.Counts, extra string) {
		if !l.need(leading * 3) {
			l.newPage()
		}
		l.cur.text("F1", bodySize, margin+4, l.y-leading, black, name)
		l.cur.text("F1", bodySize, margin+110, l.y-leading, changeColor["added"], fmt.Sprintf("+%d added", c.Added))
		l.cur.text("F1", bodySize, margin+180, l.y-leading, changeColor["removed"], fmt.Sprintf("-%d removed", c.Removed))
		l.cur.text("F1", bodySize, margin+260, l.y-leading, changeColor["changed"], fmt.Sprintf("~%d changed", c.Changed))
		if extra != "" {
			l.cur.text("F1", bodySize, margin+340, l.y-leading, grey, extra)
		}
		l.y -= leading + 2
	}
	mv := ""
	if s.Moved > 0 {
		mv = fmt.Sprintf("%d moved", s.Moved)
	}
	sum("Policies", s.Policies, mv)
	sum("Address objects", s.Addresses, "")
	sum("Services", s.Services, "")
	sum("Zones", s.Zones, "")
	sum("VPN", s.VPN, "")
	sum("End-to-end paths", s.Paths, "")
	sum("Tunnel links", s.Links, "")
	l.cur.text("F2", bodySize, margin+4, l.y-leading, black, "Findings")
	l.cur.text("F1", bodySize, margin+110, l.y-leading, changeColor["new"], fmt.Sprintf("%d new", s.NewFind))
	l.cur.text("F1", bodySize, margin+180, l.y-leading, changeColor["resolved"], fmt.Sprintf("%d resolved", s.ResFind))
	l.cur.text("F1", bodySize, margin+260, l.y-leading, grey, fmt.Sprintf("%d unchanged", r.Findings.Unchanged))
	l.y -= leading + 4
	for _, sev := range sevOrder {
		b, a := r.Findings.Before[sev], r.Findings.After[sev]
		if b == 0 && a == 0 {
			continue
		}
		l.cur.text("F2", bodySize, margin+14, l.y-leading, sevColor(sev), strings.ToUpper(sev))
		l.cur.text("F1", bodySize, margin+110, l.y-leading, black, fmt.Sprintf("%d → %d", b, a))
		l.y -= leading + 1
	}
	l.y -= 16

	if r.Identical() {
		l.cur.text("F1", bodySize, margin, l.y-leading, grey, "The two versions do not differ.")
		return finishDiffPDF(w, l, r)
	}

	titles := map[string]string{
		"finding": "Audit findings", "policy": "Policies", "address": "Address objects", "service": "Services",
		"zone": "Zones", "vpn": "VPN", "path": "End-to-end paths", "link": "Tunnel links",
	}
	rows := r.rows()
	// findings first (the headline), then the rest in model order
	for _, section := range []string{"finding", "path", "link", "policy", "address", "service", "zone", "vpn"} {
		var sel []diffRow
		for _, row := range rows {
			if row.Section == section {
				sel = append(sel, row)
			}
		}
		if len(sel) == 0 {
			continue
		}
		if !l.need(5 * leading) {
			l.newPage()
		}
		l.diffHeader(titles[section])
		for i, row := range sel {
			detail := row.Detail
			if ft := fieldsText(row.Fields); ft != "" {
				detail = strings.TrimSpace(strings.Join([]string{detail, ft}, "; "))
				detail = strings.TrimPrefix(detail, "; ")
			}
			itemLines := capLines(wrap(row.Item, dColItem-8, bodySize))
			detLines := capLines(wrap(detail, dColDetail-4, bodySize))
			n := max(len(itemLines), len(detLines), 1)
			rowH := float64(n)*leading + 8
			if !l.need(rowH) {
				l.newPage()
				l.diffHeader(titles[section])
			}
			if i%2 == 1 {
				l.cur.rect(margin, l.y-rowH+2, pageW-2*margin, rowH, zebra)
			}
			top := l.y - 3
			l.cur.text("F2", bodySize, margin+4, top-leading+2, changeColor[row.Change], strings.ToUpper(row.Change))
			for k, ln := range itemLines {
				l.cur.text("F1", bodySize, margin+dColChange, top-leading*float64(k+1)+2, black, ln)
			}
			for k, ln := range detLines {
				l.cur.text("F1", bodySize, margin+dColChange+dColItem, top-leading*float64(k+1)+2, grey, ln)
			}
			l.y -= rowH
		}
		l.y -= 18
	}
	return finishDiffPDF(w, l, r)
}

func finishDiffPDF(w io.Writer, l *layout, r *DiffReport) error {
	for i, p := range l.pages {
		foot := fmt.Sprintf("Page %d of %d", i+1, len(l.pages))
		p.text("F1", 7.5, pageW-margin-textWidth(foot, 7.5), margin-4, grey, foot)
		p.text("F1", 7.5, margin, margin-4, grey, "Rampart config comparison")
	}
	return emitPDF(w, l.pages, r.Generated)
}
