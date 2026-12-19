package auditexport

import (
	"bytes"
	"compress/zlib"
	"encoding/csv"
	"encoding/json"
	"io"
	"regexp"
	"strings"
	"testing"

	"rampart/internal/model"
)

func sample() *Report {
	return &Report{
		Generated: "2026-12-15 10:00:00 UTC",
		Version:   "dev",
		Sites: []Site{{
			Site: "HQ", Vendor: "mikrotik",
			Findings: []model.Finding{
				{Key: "a", Severity: "high", Category: "policy", Title: "Any to any", Text: "rule 3, \"quoted\", with\nnewline", Ref: "policy:3"},
				{Key: "b", Severity: "low", Category: "object", Title: "Unused", Text: "=HYPERLINK(\"http://x\")", Ref: "object:x"},
			},
		}, {Site: "BR", Vendor: "fortigate"}},
	}
}

func TestFilter(t *testing.T) {
	in := sample().Sites[0].Findings
	cases := []struct {
		f    Filter
		want int
	}{
		{Filter{}, 2},
		{Filter{Severity: "high"}, 1},
		{Filter{Category: "object"}, 1},
		{Filter{Search: "HYPERLINK"}, 1},
		{Filter{Search: " any "}, 1},
		{Filter{Severity: "high", Category: "object"}, 0},
	}
	for _, c := range cases {
		if got := len(c.f.Apply(in)); got != c.want {
			t.Errorf("%+v: %d findings, want %d", c.f, got, c.want)
		}
	}
	if out := (Filter{Severity: "info"}).Apply(in); out == nil {
		t.Error("Apply must return a non-nil slice")
	}
}

func TestCSV(t *testing.T) {
	var b bytes.Buffer
	if err := WriteCSV(&b, sample()); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&b).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 || strings.Join(rows[0], ",") != strings.Join(CSVHeader, ",") {
		t.Fatalf("rows: %v", rows)
	}
	if rows[1][6] != "rule 3, \"quoted\", with\nnewline" {
		t.Errorf("quoting lost: %q", rows[1][6])
	}
	if !strings.HasPrefix(rows[2][6], "'=") {
		t.Errorf("formula not neutralised: %q", rows[2][6])
	}
}

func TestSafeCell(t *testing.T) {
	for _, s := range []string{"=1+1", "+1", "-1", "@SUM(A1)", "\tx", "\rx"} {
		if got := SafeCell(s); got != "'"+s {
			t.Errorf("SafeCell(%q) = %q", s, got)
		}
	}
	for _, s := range []string{"", "plain", "a=b"} {
		if SafeCell(s) != s {
			t.Errorf("SafeCell(%q) changed", s)
		}
	}
}

func TestJSON(t *testing.T) {
	var b bytes.Buffer
	if err := WriteJSON(&b, sample()); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Sites []struct {
			Site     string
			Findings []model.Finding
		}
	}
	if err := json.Unmarshal(b.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Sites) != 2 || len(got.Sites[0].Findings) != 2 {
		t.Fatalf("got %+v", got)
	}
	if !strings.Contains(b.String(), `"findings": []`) {
		t.Error("a site without findings must encode [] not null")
	}
}

func TestFileName(t *testing.T) {
	cases := map[string]string{
		"HQ":            "rampart-audit-HQ-2026-12-15.csv",
		"../../etc/x":   "rampart-audit-etc-x-2026-12-15.csv",
		"a b\"c;d\r\ne": "rampart-audit-a-b-c-d-e-2026-12-15.csv",
		"":              "rampart-audit-report-2026-12-15.csv",
	}
	for in, want := range cases {
		if got := FileName(in, "2026-12-15 10:00:00 UTC", "csv"); got != want {
			t.Errorf("FileName(%q) = %q, want %q", in, got, want)
		}
	}
	if got := FileName("x", "", "bogus"); got != "rampart-audit-x.json" {
		t.Errorf("unknown format: %q", got)
	}
}

// pdfText returns the decoded content streams so the tests can look for text.
func pdfText(t *testing.T, data []byte) string {
	t.Helper()
	var all strings.Builder
	re := regexp.MustCompile(`(?s)stream\n(.*?)\nendstream`)
	for _, m := range re.FindAllSubmatch(data, -1) {
		zr, err := zlib.NewReader(bytes.NewReader(m[1]))
		if err != nil {
			t.Fatalf("content stream is not zlib: %v", err)
		}
		raw, _ := io.ReadAll(zr)
		// hex strings <48656c6c6f> -> text
		for _, h := range regexp.MustCompile(`<([0-9a-f]*)> Tj`).FindAllSubmatch(raw, -1) {
			for i := 0; i+1 < len(h[1]); i += 2 {
				var c byte
				for _, d := range h[1][i : i+2] {
					c <<= 4
					if d >= 'a' {
						c |= d - 'a' + 10
					} else {
						c |= d - '0'
					}
				}
				all.WriteByte(c)
			}
			all.WriteByte('\n')
		}
	}
	return all.String()
}

func TestPDFStructure(t *testing.T) {
	var b bytes.Buffer
	if err := WritePDF(&b, sample()); err != nil {
		t.Fatal(err)
	}
	data := b.Bytes()
	if !bytes.HasPrefix(data, []byte("%PDF-1.4")) || !bytes.HasSuffix(data, []byte("%%EOF\n")) {
		t.Fatal("missing PDF header/trailer")
	}
	// the xref offsets must point at "<n> 0 obj"
	m := regexp.MustCompile(`startxref\n(\d+)\n`).FindSubmatch(data)
	if m == nil {
		t.Fatal("no startxref")
	}
	var xref int
	for _, c := range m[1] {
		xref = xref*10 + int(c-'0')
	}
	if !bytes.HasPrefix(data[xref:], []byte("xref\n")) {
		t.Fatalf("startxref does not point at xref table: %q", data[xref:xref+10])
	}
	entries := regexp.MustCompile(`(\d{10}) 00000 n `).FindAllSubmatch(data[xref:], -1)
	for i, e := range entries {
		off := 0
		for _, c := range e[1] {
			off = off*10 + int(c-'0')
		}
		if !bytes.HasPrefix(data[off:], []byte(strings.TrimSpace(itoa(i+1))+" 0 obj")) {
			t.Errorf("xref entry %d points at %q", i+1, data[off:off+12])
		}
	}
	txt := pdfText(t, data)
	for _, want := range []string{"Rampart", "Config audit report", "Overview", "All sites", "TOTAL", "CRITICAL", "HQ (mikrotik)", "2 findings", "BR (fortigate)", "Any to any", "No findings.", "Page 1 of 1"} {
		if !strings.Contains(txt, want) {
			t.Errorf("PDF text lacks %q", want)
		}
	}
}

func TestRefLabel(t *testing.T) {
	d := &model.Site{
		Policies:  []model.Policy{{ID: "3", Name: "Allow web"}, {ID: "4", Chain: "forward"}, {ID: "5"}},
		Addresses: map[string]model.Address{"net": {Type: "ipmask", Kind: "address"}},
		Zones:     []*model.Zone{{Name: "wan1", Kind: "wan"}},
	}
	for ref, want := range map[string]string{
		"policy:3":        "policy:3 · Allow web",
		"policy:4":        "policy:4 · forward rule",
		"policy:5":        "policy:5 · (no name)",
		"policy:9":        "policy:9",
		"object:net":      "object:net · ipmask",
		"zone:wan1":       "zone:wan1 · WAN",
		"setting:ip/http": "setting:ip/http",
		"":                "",
	} {
		if got := RefLabel(ref, d); got != want {
			t.Errorf("RefLabel(%q) = %q, want %q", ref, got, want)
		}
	}
	if RefLabel("policy:3", nil) != "policy:3" {
		t.Error("nil data must leave the ref unchanged")
	}
}

func TestPDFHasLogo(t *testing.T) {
	var b bytes.Buffer
	if err := WritePDF(&b, sample()); err != nil {
		t.Fatal(err)
	}
	data := b.Bytes()
	if !bytes.Contains(data, []byte("/Subtype /Image /Width 256 /Height 256")) || !bytes.Contains(data, []byte("/SMask 7 0 R")) {
		t.Error("logo image missing")
	}
	if lg := loadLogo(); lg == nil || len(lg.rgb) != 256*256*3 || len(lg.alpha) != 256*256 {
		t.Fatal("embedded logo does not decode to 256x256")
	}
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func TestPDFPaginationAndHostileText(t *testing.T) {
	r := &Report{Generated: "x", Sites: []Site{{Site: "S", Vendor: "v"}}}
	for i := 0; i < 400; i++ {
		r.Sites[0].Findings = append(r.Sites[0].Findings, model.Finding{
			Key: "k", Severity: "medium", Category: "policy",
			Title: "T", Text: strings.Repeat("word ", 40) + "))) ( \\ \x00 ünï 日本 " + strings.Repeat("A", 300),
			Ref: "policy:" + strings.Repeat("9", 200),
		})
	}
	var b bytes.Buffer
	if err := WritePDF(&b, r); err != nil {
		t.Fatal(err)
	}
	txt := pdfText(t, b.Bytes())
	if !strings.Contains(txt, "Page 2 of ") {
		t.Error("expected several pages")
	}
	if !strings.Contains(txt, "Severity") {
		t.Error("table header missing")
	}
	// text goes out as hex strings, so parentheses/backslashes can't break the stream
	if strings.Count(b.String(), "endobj") < 6 {
		t.Error("too few objects")
	}
}

func TestWriteUnknownFormat(t *testing.T) {
	if err := Write(io.Discard, "xml", sample()); err == nil {
		t.Error("want error for unknown format")
	}
}

func TestRefLabelShowsConfigNumberForIPv6Policy(t *testing.T) {
	d := &model.Site{Policies: []model.Policy{{ID: "v6-4", Name: "web6", Family: model.FamilyIPv6}, {ID: "4", Name: "web"}}}
	if got := RefLabel("policy:v6-4", d); got != "policy:4 (IPv6) · web6" {
		t.Errorf("IPv6 label = %q", got)
	}
	if got := RefLabel("policy:4", d); got != "policy:4 · web" {
		t.Errorf("IPv4 label = %q", got)
	}
}

func TestFilterFamily(t *testing.T) {
	v4 := model.Finding{Ref: "policy:1"}
	v6 := model.Finding{Ref: "policy:v6-1", Family: "ipv6"}
	dual := model.Finding{Ref: "policy:2", Family: "dual"}
	obj := model.Finding{Ref: "object:x"}
	for _, c := range []struct {
		fam  string
		f    model.Finding
		want bool
	}{
		{"ipv6", v4, false}, {"ipv6", v6, true}, {"ipv6", dual, true}, {"ipv6", obj, false},
		{"ipv4", v4, true}, {"ipv4", v6, false}, {"ipv4", dual, true}, {"ipv4", obj, false},
		{"", obj, true},
	} {
		if got := (Filter{Family: c.fam}).Match(c.f); got != c.want {
			t.Errorf("family %q on %+v = %v, want %v", c.fam, c.f, got, c.want)
		}
	}
}
