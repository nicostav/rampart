package vendors

import (
	"strings"
	"testing"
	"time"
)

func TestParseBsXMLDepthLimit(t *testing.T) {
	deep := strings.Repeat("<a>", maxBsDepth+1) + strings.Repeat("</a>", maxBsDepth+1)
	if _, err := parseBsXML(deep); err == nil || !strings.Contains(err.Error(), "nested deeper") {
		t.Fatalf("depth %d: err = %v, want a nesting error", maxBsDepth+1, err)
	}
	ok := strings.Repeat("<a>", maxBsDepth) + strings.Repeat("</a>", maxBsDepth)
	if _, err := parseBsXML(ok); err != nil {
		t.Fatalf("depth %d must still parse: %v", maxBsDepth, err)
	}
	// a hostile unclosed run of 5M open tags must fail fast, not build 5M nodes
	start := time.Now()
	if _, err := parseBsXML(strings.Repeat("<a>", 5_000_000)); err == nil {
		t.Fatal("expected an error for 5M nested elements")
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("took %v", d)
	}
}

func TestParseBsXMLNodeLimit(t *testing.T) {
	old := maxBsNodes
	maxBsNodes = 1000
	t.Cleanup(func() { maxBsNodes = old })
	flat := "<pfsense>" + strings.Repeat("<a/>", 1000) + "</pfsense>" // 1001 elements
	if _, err := parseBsXML(flat); err == nil || !strings.Contains(err.Error(), "more than") {
		t.Fatalf("err = %v, want an element-count error", err)
	}
	if _, err := parseBsXML("<pfsense>" + strings.Repeat("<a/>", 998) + "</pfsense>"); err != nil {
		t.Fatalf("under the limit must parse: %v", err)
	}
}

// Text split into many chunks by comments used to be appended with Text += (quadratic).
func TestParseBsXMLSplitTextIsLinear(t *testing.T) {
	const n = 300_000
	doc := "<r><a>" + strings.Repeat("x<!--c-->", n) + "</a></r>"
	start := time.Now()
	root, err := parseBsXML(doc)
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("took %v", d)
	}
	if got := root.val("a"); len(got) != n {
		t.Fatalf("text length = %d, want %d", len(got), n)
	}
}

func TestParseBsXMLAttrsAndText(t *testing.T) {
	root, err := parseBsXML(`<pfsense version="24.11"><system><hostname> fw </hostname><x/></system></pfsense>`)
	if err != nil {
		t.Fatal(err)
	}
	if root.Attrs["version"] != "24.11" {
		t.Errorf("attrs = %v", root.Attrs)
	}
	if root.at("system", "x").Attrs["anything"] != "" { // nil map read is safe
		t.Error("unexpected attr")
	}
	if got := root.val("system", "hostname"); got != "fw" {
		t.Errorf("hostname = %q", got)
	}
	if !root.has("system", "x") {
		t.Error("empty elements must still exist")
	}
}
