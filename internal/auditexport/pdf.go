package auditexport

import (
	"bytes"
	"compress/zlib"
	_ "embed"
	"fmt"
	"image/color"
	"image/png"
	"io"
	"strings"
	"unicode/utf8"
)

// logo.png is a copy of web/static/assets/rampart-logo-mark-light.png (dark
// arms for a white page); keep it in sync when the mark changes.
//
//go:embed logo.png
var logoPNG []byte

// logoImage is the decoded mark as RGB plus a separate alpha channel (PDF
// soft mask), downscaled 2x: it is drawn at about 36pt.
type logoImage struct {
	w, h       int
	rgb, alpha []byte
}

func loadLogo() *logoImage {
	img, err := png.Decode(bytes.NewReader(logoPNG))
	if err != nil {
		return nil
	}
	b := img.Bounds()
	w, h := b.Dx()/2, b.Dy()/2
	l := &logoImage{w: w, h: h, rgb: make([]byte, 0, w*h*3), alpha: make([]byte, 0, w*h)}
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			var r, g, bl, a int
			for dy := 0; dy < 2; dy++ {
				for dx := 0; dx < 2; dx++ {
					c := color.NRGBAModel.Convert(img.At(b.Min.X+2*x+dx, b.Min.Y+2*y+dy)).(color.NRGBA)
					r, g, bl, a = r+int(c.R), g+int(c.G), bl+int(c.B), a+int(c.A)
				}
			}
			l.rgb = append(l.rgb, byte(r/4), byte(g/4), byte(bl/4))
			l.alpha = append(l.alpha, byte(a/4))
		}
	}
	return l
}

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

func (p *page) rect(x, y, w, h float64, rgb [3]float64) {
	fmt.Fprintf(&p.buf, "%.2f %.2f %.2f rg %.2f %.2f %.2f %.2f re f\n", rgb[0], rgb[1], rgb[2], x, y, w, h)
}

func (p *page) logo(x, y, size float64) {
	fmt.Fprintf(&p.buf, "q %.2f 0 0 %.2f %.2f %.2f cm /Logo Do Q\n", size, size, x, y)
}

var (
	zebra = [3]float64{0.955, 0.96, 0.955}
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
	for i, c := range []struct {
		t string
		w float64
	}{{"Severity", colSev}, {"Category", colCat}, {"Finding", colFind}, {"Reference", colRef}} {
		off := 0.0
		if i == 0 {
			off = 4 // the severity cell is inset like the body rows
		}
		l.cur.text("F2", bodySize, x+off, l.y-leading, grey, c.t)
		x += c.w
	}
	l.y -= leading + 4
	l.cur.line(margin, l.y, pageW-margin, l.y, 0.6, rule)
	l.y -= 3
}

var sevOrder = []string{"critical", "high", "medium", "low", "info"}

// rightText draws s so that it ends at x.
func (p *page) rightText(font string, size, x, y float64, rgb [3]float64, s string) {
	p.text(font, size, x-textWidth(s, size), y, rgb, s)
}

// summary draws the overview table: one row per site with the finding count
// per severity, plus a total row. It always fits on the first page for up to
// ~25 sites; more sites continue on a new page.
func (l *layout) summary(r *Report) {
	const (
		rowH   = 15.0
		numW   = 58.0
		nameW  = 190.0
		vendW  = 110.0
		tableW = nameW + vendW + numW*6
	)
	need := rowH * 3
	if !l.need(need) {
		l.newPage()
	}
	l.cur.text("F2", 11, margin, l.y-12, black, "Overview")
	l.y -= 20
	head := func() {
		l.cur.text("F2", bodySize, margin+6, l.y-11, grey, "Site")
		l.cur.text("F2", bodySize, margin+nameW+6, l.y-11, grey, "Vendor")
		x := margin + nameW + vendW
		for _, sev := range sevOrder {
			l.cur.rightText("F2", bodySize, x+numW-8, l.y-11, sevColor(sev), strings.ToUpper(sev))
			x += numW
		}
		l.cur.rightText("F2", bodySize, x+numW-8, l.y-11, grey, "TOTAL")
		l.y -= rowH
		l.cur.line(margin, l.y, margin+tableW, l.y, 0.6, rule)
	}
	head()
	totals := map[string]int{}
	for i, s := range r.Sites {
		if !l.need(rowH * 2) {
			l.newPage()
			head()
		}
		if i%2 == 1 {
			l.cur.rect(margin, l.y-rowH, tableW, rowH, zebra)
		}
		c := map[string]int{}
		for _, f := range s.Findings {
			c[f.Severity]++
		}
		name := s.Site
		for textWidth(name, bodySize) > nameW-12 && len(name) > 1 {
			name = name[:len(name)-1]
		}
		l.cur.text("F1", bodySize, margin+6, l.y-11, black, name)
		l.cur.text("F1", bodySize, margin+nameW+6, l.y-11, grey, s.Vendor)
		x := margin + nameW + vendW
		for _, sev := range sevOrder {
			col, font := grey, "F1"
			if c[sev] > 0 {
				col, font = sevColor(sev), "F2"
			}
			l.cur.rightText(font, bodySize, x+numW-8, l.y-11, col, fmt.Sprint(c[sev]))
			totals[sev] += c[sev]
			x += numW
		}
		l.cur.rightText("F2", bodySize, x+numW-8, l.y-11, black, fmt.Sprint(len(s.Findings)))
		l.y -= rowH
	}
	l.cur.line(margin, l.y, margin+tableW, l.y, 0.6, rule)
	l.cur.text("F2", bodySize, margin+6, l.y-11, black, "All sites")
	x := margin + nameW + vendW
	for _, sev := range sevOrder {
		l.cur.rightText("F2", bodySize, x+numW-8, l.y-11, black, fmt.Sprint(totals[sev]))
		x += numW
	}
	l.cur.rightText("F2", bodySize, x+numW-8, l.y-11, black, fmt.Sprint(r.Total()))
	l.y -= rowH + 18
}

// WritePDF renders the report.
func WritePDF(w io.Writer, r *Report) error {
	l := &layout{}
	l.newPage()

	// header: logo, title, then the facts in two aligned columns
	const logoSize = 40.0
	l.cur.logo(margin, l.y-logoSize, logoSize)
	l.cur.text("F2", 20, margin+logoSize+12, l.y-22, black, "Rampart")
	l.cur.text("F1", 11, margin+logoSize+12, l.y-38, grey, "Config audit report")
	l.y -= logoSize + 10
	l.cur.line(margin, l.y, pageW-margin, l.y, 0.8, rule)
	l.y -= 8
	facts := [][2]string{
		{"Generated", r.Generated},
		{"Sites", fmt.Sprint(len(r.Sites))},
		{"Filter", r.Filter.String()},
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
	for _, wn := range r.RulesWarnings {
		for _, ln := range wrap("Rule warning: "+wn, pageW-2*margin, bodySize) {
			l.cur.text("F1", bodySize, margin, l.y-leading, sevColor("high"), ln)
			l.y -= leading
		}
	}
	l.y -= 16

	l.summary(r)

	for _, s := range r.Sites {
		if !l.need(6 * leading) {
			l.newPage()
		}
		l.cur.line(margin, l.y, pageW-margin, l.y, 0.8, rule)
		l.y -= 6
		head := s.Site
		if s.Vendor != "" {
			head += " (" + s.Vendor + ")"
		}
		l.cur.text("F2", 12, margin, l.y-13, black, head)
		sub := fmt.Sprintf("%d findings", len(s.Findings))
		if s.ConfigDate != "" {
			sub += " - config from " + s.ConfigDate
		}
		l.cur.rightText("F1", bodySize, pageW-margin, l.y-12, grey, sub)
		l.y -= 26
		if len(s.Findings) == 0 {
			l.cur.text("F1", bodySize, margin, l.y-leading, grey, "No findings.")
			l.y -= leading + 16
			continue
		}
		l.tableHeader()
		for i, f := range s.Findings {
			titleLines := wrap(orStr(f.Title, f.Key), colFind-8, bodySize*1.07)
			findLines := capLines(append(titleLines, wrap(f.Text, colFind-8, bodySize)...))
			refLines := capLines(wrap(RefLabel(f.Ref, s.Data), colRef-6, bodySize))
			catLines := wrap(f.Category, colCat-4, bodySize)
			n := max(len(findLines), len(refLines), len(catLines), 1)
			rowH := float64(n)*leading + 8
			if !l.need(rowH) {
				l.newPage()
				l.tableHeader()
			}
			if i%2 == 1 {
				l.cur.rect(margin, l.y-rowH+2, pageW-2*margin, rowH, zebra)
			}
			top := l.y - 3
			x := margin + 4
			l.cur.text("F2", bodySize, x, top-leading+2, sevColor(f.Severity), strings.ToUpper(f.Severity))
			x = margin + colSev
			for i, ln := range catLines {
				l.cur.text("F1", bodySize, x, top-leading*float64(i+1)+2, black, ln)
			}
			x += colCat
			for i, ln := range findLines {
				font := "F1"
				if i < len(titleLines) {
					font = "F2"
				}
				l.cur.text(font, bodySize, x, top-leading*float64(i+1)+2, black, ln)
			}
			x += colFind
			for i, ln := range refLines {
				l.cur.text("F1", bodySize, x, top-leading*float64(i+1)+2, grey, ln)
			}
			l.y -= rowH
		}
		l.y -= 18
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
	for _, s := range sevOrder {
		if c[s] > 0 {
			p = append(p, fmt.Sprintf("%d %s", c[s], s))
		}
	}
	if len(p) == 0 {
		return "none"
	}
	return strings.Join(p, ", ")
}

// emitPDF serialises the objects: 1 catalog, 2 pages, 3/4 fonts, 5 info,
// 6/7 the logo (RGB + soft mask), then a content stream + page object per page.
func emitPDF(w io.Writer, pages []*page, generated string) error {
	var out bytes.Buffer
	var offsets []int
	obj := func(body string) {
		offsets = append(offsets, out.Len())
		fmt.Fprintf(&out, "%d 0 obj\n%s\nendobj\n", len(offsets), body)
	}
	flate := func(b []byte) ([]byte, error) {
		var z bytes.Buffer
		zw := zlib.NewWriter(&z)
		if _, err := zw.Write(b); err != nil {
			return nil, err
		}
		if err := zw.Close(); err != nil {
			return nil, err
		}
		return z.Bytes(), nil
	}
	stream := func(dict string, data []byte) {
		offsets = append(offsets, out.Len())
		fmt.Fprintf(&out, "%d 0 obj\n<< %s /Length %d /Filter /FlateDecode >>\nstream\n", len(offsets), dict, len(data))
		out.Write(data)
		out.WriteString("\nendstream\nendobj\n")
	}
	out.WriteString("%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")

	const first = 8 // object number of the first page's content stream
	kids := make([]string, len(pages))
	for i := range pages {
		kids[i] = fmt.Sprintf("%d 0 R", first+2*i+1)
	}
	obj("<< /Type /Catalog /Pages 2 0 R >>")
	obj(fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", strings.Join(kids, " "), len(pages)))
	obj("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
	obj("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
	obj(fmt.Sprintf("<< /Title %s /Producer (Rampart) /Creator (Rampart) >>", hexText("Rampart config audit "+generated)))

	// objects 6 and 7 always exist so the numbering is fixed; without a
	// decodable logo they are a 1x1 transparent pixel
	lg := loadLogo()
	if lg == nil {
		lg = &logoImage{w: 1, h: 1, rgb: []byte{255, 255, 255}, alpha: []byte{0}}
	}
	rgbZ, err := flate(lg.rgb)
	if err != nil {
		return err
	}
	alphaZ, err := flate(lg.alpha)
	if err != nil {
		return err
	}
	stream(fmt.Sprintf("/Type /XObject /Subtype /Image /Width %d /Height %d /ColorSpace /DeviceRGB /BitsPerComponent 8 /SMask 7 0 R", lg.w, lg.h), rgbZ)
	stream(fmt.Sprintf("/Type /XObject /Subtype /Image /Width %d /Height %d /ColorSpace /DeviceGray /BitsPerComponent 8", lg.w, lg.h), alphaZ)

	for i, p := range pages {
		z, err := flate(p.buf.Bytes())
		if err != nil {
			return err
		}
		stream("", z)
		obj(fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.0f %.0f] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> /XObject << /Logo 6 0 R >> >> /Contents %d 0 R >>", pageW, pageH, first+2*i))
	}

	xref := out.Len()
	fmt.Fprintf(&out, "xref\n0 %d\n0000000000 65535 f \n", len(offsets)+1)
	for _, o := range offsets {
		fmt.Fprintf(&out, "%010d 00000 n \n", o)
	}
	fmt.Fprintf(&out, "trailer\n<< /Size %d /Root 1 0 R /Info 5 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(offsets)+1, xref)
	_, err = w.Write(out.Bytes())
	return err
}
