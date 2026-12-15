package auditexport

import (
	"bytes"
	"compress/zlib"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

// A small, dependency-free PDF writer for the audit report: A4 landscape, the
// built-in Helvetica fonts (WinAnsi), word-wrapped table rows, a repeating table
// header and "page x of y" footers. It only needs what a findings table needs;
// anything outside Latin-1 plus a few typographic marks is written as "?".

const (
	pageW, pageH = 842.0, 595.0 // A4 landscape, points
	margin       = 36.0
	bodySize     = 8.0
	leading      = 10.0
	maxCellLines = 30 // a finding's text is cut here so a row always fits a page
)

// column layout (points); the finding column takes what the others leave
var (
	colSev  = 52.0
	colCat  = 58.0
	colRef  = 190.0
	colFind = pageW - 2*margin - colSev - colCat - colRef
)

// Helvetica advance widths for 0x20..0x7E, per 1000 em.
var helvWidths = [95]int{
	278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, // space ! " # $ % & ' ( ) * + , - . /
	556, 556, 556, 556, 556, 556, 556, 556, 556, 556, // 0-9
	278, 278, 584, 584, 584, 556, 1015, // : ; < = > ? @
	667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, // A-Z
	278, 278, 278, 469, 556, 333, // [ \ ] ^ _ `
	556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, // a-z
	334, 260, 334, 584, // { | } ~
}

// winAnsi maps a rune to its WinAnsi byte and advance width.
func winAnsi(r rune) (byte, int) {
	switch {
	case r >= 32 && r <= 126:
		return byte(r), helvWidths[r-32]
	case r >= 160 && r <= 255:
		return byte(r), 556
	}
	switch r {
	case '–':
		return 0x96, 556
	case '—':
		return 0x97, 1000
	case '‘':
		return 0x91, 222
	case '’':
		return 0x92, 222
	case '“':
		return 0x93, 333
	case '”':
		return 0x94, 333
	case '•':
		return 0x95, 350
	case '…':
		return 0x85, 1000
	case '€':
		return 0x80, 556
	case '\t', '\n', '\r':
		return ' ', 278
	}
	return '?', 556
}

func textWidth(s string, size float64) float64 {
	w := 0
	for _, r := range s {
		_, a := winAnsi(r)
		w += a
	}
	return float64(w) * size / 1000
}

// hexText encodes s as a PDF hex string in WinAnsi.
func hexText(s string) string {
	var b strings.Builder
	b.WriteByte('<')
	for _, r := range s {
		c, _ := winAnsi(r)
		fmt.Fprintf(&b, "%02x", c)
	}
	b.WriteByte('>')
	return b.String()
}

// wrap breaks text into lines no wider than width. Explicit newlines are kept;
// words longer than a line are split.
func wrap(text string, width, size float64) []string {
	var out []string
	for _, para := range strings.Split(text, "\n") {
		cur := ""
		flush := func() {
			out = append(out, cur)
			cur = ""
		}
		for _, word := range strings.Fields(para) {
			for textWidth(word, size) > width { // hard-split an over-long token
				n := 0
				w := 0.0
				for i, r := range word {
					_, a := winAnsi(r)
					cw := float64(a) * size / 1000
					if w+cw > width && i > 0 {
						break
					}
					w += cw
					n = i + utf8.RuneLen(r)
				}
				if cur != "" {
					flush()
				}
				out = append(out, word[:n])
				word = word[n:]
			}
			switch {
			case cur == "":
				cur = word
			case textWidth(cur+" "+word, size) <= width:
				cur += " " + word
			default:
				flush()
				cur = word
			}
		}
		if cur != "" || para == "" {
			flush()
		}
	}
	return out
}

func capLines(lines []string) []string {
	if len(lines) <= maxCellLines {
		return lines
	}
	out := append([]string{}, lines[:maxCellLines]...)
	out[maxCellLines-1] += " …"
	return out
}

// page collects the drawing operators of one page.
type page struct{ buf bytes.Buffer }

func (p *page) text(font string, size, x, y float64, rgb [3]float64, s string) {
	fmt.Fprintf(&p.buf, "BT /%s %.1f Tf %.2f %.2f %.2f rg %.2f %.2f Td %s Tj ET\n", font, size, rgb[0], rgb[1], rgb[2], x, y, hexText(s))
}

func (p *page) line(x1, y1, x2, y2, width float64, rgb [3]float64) {
	fmt.Fprintf(&p.buf, "%.2f %.2f %.2f RG %.2f w %.2f %.2f m %.2f %.2f l S\n", rgb[0], rgb[1], rgb[2], width, x1, y1, x2, y2)
}

var (
	black = [3]float64{0.1, 0.1, 0.1}
	grey  = [3]float64{0.45, 0.45, 0.45}
	rule  = [3]float64{0.75, 0.75, 0.75}
)

func sevColor(sev string) [3]float64 {
	switch sev {
	case "critical":
		return [3]float64{0.70, 0.05, 0.10}
	case "high":
		return [3]float64{0.80, 0.30, 0.05}
	case "medium":
		return [3]float64{0.65, 0.45, 0.00}
	case "low":
		return [3]float64{0.15, 0.40, 0.65}
	}
	return grey
}

type layout struct {
	pages []*page
	cur   *page
	y     float64
}

func (l *layout) newPage() {
	l.cur = &page{}
	l.pages = append(l.pages, l.cur)
	l.y = pageH - margin
}

func (l *layout) need(h float64) bool { return l.y-h >= margin+14 } // 14 = footer band

func (l *layout) tableHeader() {
	if !l.need(2*leading + 4) {
		l.newPage()
	}
	x := margin
	for _, c := range []struct {
		t string
		w float64
	}{{"Severity", colSev}, {"Category", colCat}, {"Finding", colFind}, {"Reference", colRef}} {
		l.cur.text("F2", bodySize, x, l.y-leading, grey, c.t)
		x += c.w
	}
	l.y -= leading + 4
	l.cur.line(margin, l.y, pageW-margin, l.y, 0.6, rule)
	l.y -= 3
}

// WritePDF renders the report.
func WritePDF(w io.Writer, r *Report) error {
	l := &layout{}
	l.newPage()

	l.cur.text("F2", 16, margin, l.y-16, black, "Rampart - config audit")
	l.y -= 26
	meta := []string{
		"Generated: " + r.Generated,
		fmt.Sprintf("Sites: %d    Findings: %d (%s)", len(r.Sites), r.Total(), countText(r.Counts())),
		"Filter: " + r.Filter.String(),
	}
	if r.RulesVersion != "" {
		meta = append(meta, "Rule set: "+r.RulesVersion)
	}
	if r.Version != "" {
		meta = append(meta, "Rampart "+r.Version)
	}
	for _, m := range meta {
		l.cur.text("F1", bodySize+1, margin, l.y-leading, black, m)
		l.y -= leading + 1
	}
	for _, wn := range r.RulesWarnings {
		for _, ln := range wrap("Rule warning: "+wn, pageW-2*margin, bodySize) {
			l.cur.text("F1", bodySize, margin, l.y-leading, sevColor("high"), ln)
			l.y -= leading
		}
	}
	l.y -= 10

	for _, s := range r.Sites {
		if !l.need(5 * leading) {
			l.newPage()
		}
		head := fmt.Sprintf("%s", s.Site)
		if s.Vendor != "" {
			head += " (" + s.Vendor + ")"
		}
		head += fmt.Sprintf(" - %d findings", len(s.Findings))
		if s.ConfigDate != "" {
			head += " - config from " + s.ConfigDate
		}
		l.cur.text("F2", 11, margin, l.y-12, black, head)
		l.y -= 20
		if len(s.Findings) == 0 {
			l.cur.text("F1", bodySize, margin, l.y-leading, grey, "No findings.")
			l.y -= leading + 12
			continue
		}
		l.tableHeader()
		for _, f := range s.Findings {
			findLines := []string{}
			titleLines := wrap(orStr(f.Title, f.Key), colFind-8, bodySize*1.07)
			textLines := wrap(f.Text, colFind-8, bodySize)
			findLines = append(titleLines, textLines...)
			findLines = capLines(findLines)
			refLines := capLines(wrap(f.Ref, colRef-6, bodySize))
			catLines := wrap(f.Category, colCat-4, bodySize)
			n := max(len(findLines), len(refLines), len(catLines), 1)
			rowH := float64(n)*leading + 5
			if !l.need(rowH) {
				l.newPage()
				l.tableHeader()
			}
			x := margin
			l.cur.text("F2", bodySize, x, l.y-leading, sevColor(f.Severity), strings.ToUpper(f.Severity))
			x += colSev
			for i, ln := range catLines {
				l.cur.text("F1", bodySize, x, l.y-leading*float64(i+1), black, ln)
			}
			x += colCat
			for i, ln := range findLines {
				font := "F1"
				if i < len(titleLines) {
					font = "F2"
				}
				l.cur.text(font, bodySize, x, l.y-leading*float64(i+1), black, ln)
			}
			x += colFind
			for i, ln := range refLines {
				l.cur.text("F1", bodySize, x, l.y-leading*float64(i+1), grey, ln)
			}
			l.y -= rowH
			l.cur.line(margin, l.y+1.5, pageW-margin, l.y+1.5, 0.3, rule)
		}
		l.y -= 14
	}

	// footers need the page count, so they are added last
	for i, p := range l.pages {
		foot := fmt.Sprintf("Page %d of %d", i+1, len(l.pages))
		p.text("F1", 7.5, pageW-margin-textWidth(foot, 7.5), margin-4, grey, foot)
		p.text("F1", 7.5, margin, margin-4, grey, "Rampart config audit")
	}
	return emitPDF(w, l.pages, r.Generated)
}

func orStr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func countText(c map[string]int) string {
	var p []string
	for _, s := range []string{"critical", "high", "medium", "low", "info"} {
		if c[s] > 0 {
			p = append(p, fmt.Sprintf("%d %s", c[s], s))
		}
	}
	if len(p) == 0 {
		return "none"
	}
	return strings.Join(p, ", ")
}

// emitPDF serialises the objects: 1 catalog, 2 pages, 3/4 fonts, 5 info, then
// a content stream + page object per page.
func emitPDF(w io.Writer, pages []*page, generated string) error {
	var out bytes.Buffer
	var offsets []int
	obj := func(body string) {
		offsets = append(offsets, out.Len())
		fmt.Fprintf(&out, "%d 0 obj\n%s\nendobj\n", len(offsets), body)
	}
	out.WriteString("%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")

	kids := make([]string, len(pages))
	for i := range pages {
		kids[i] = fmt.Sprintf("%d 0 R", 6+2*i+1)
	}
	obj("<< /Type /Catalog /Pages 2 0 R >>")
	obj(fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", strings.Join(kids, " "), len(pages)))
	obj("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
	obj("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
	obj(fmt.Sprintf("<< /Title %s /Producer (Rampart) /Creator (Rampart) >>", hexText("Rampart config audit "+generated)))

	for i, p := range pages {
		var z bytes.Buffer
		zw := zlib.NewWriter(&z)
		if _, err := zw.Write(p.buf.Bytes()); err != nil {
			return err
		}
		if err := zw.Close(); err != nil {
			return err
		}
		offsets = append(offsets, out.Len())
		fmt.Fprintf(&out, "%d 0 obj\n<< /Length %d /Filter /FlateDecode >>\nstream\n", len(offsets), z.Len())
		out.Write(z.Bytes())
		out.WriteString("\nendstream\nendobj\n")
		obj(fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.0f %.0f] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents %d 0 R >>", pageW, pageH, 6+2*i))
	}

	xref := out.Len()
	fmt.Fprintf(&out, "xref\n0 %d\n0000000000 65535 f \n", len(offsets)+1)
	for _, o := range offsets {
		fmt.Fprintf(&out, "%010d 00000 n \n", o)
	}
	fmt.Fprintf(&out, "trailer\n<< /Size %d /Root 1 0 R /Info 5 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(offsets)+1, xref)
	_, err := w.Write(out.Bytes())
	return err
}
