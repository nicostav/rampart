package vendors

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

// Behaviour of the logical-line joiners must stay identical to the original
// string-concatenation implementation.

func TestMtLogicalExportLines(t *testing.T) {
	cases := []struct {
		name, in string
		want     []string
	}{
		{"plain", "a\nb\r\nc", []string{"a", "b", "c"}},
		{"mid-token wrap, no space inserted",
			"add in-interface-list=\\\nCLIENT chain=input", []string{"add in-interface-list=CLIENT chain=input"}},
		{"multi-line continuation", "add a=1 \\\n  b=2 \\\n  c=3\nnext", []string{"add a=1 b=2 c=3", "next"}},
		{"escaped backslash is not a continuation", "x=\\\\\ny", []string{"x=\\\\", "y"}},
		{"trailing continuation at EOF", "add a=1 \\", []string{"add a=1 "}},
		{"empty", "", []string{""}},
	}
	for _, c := range cases {
		if got := mtLogicalExportLines(c.in); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestFgLogicalLines(t *testing.T) {
	cases := []struct {
		name, in string
		want     []string
	}{
		{"plain", "config a\r\nset x 1\nend", []string{"config a", "set x 1", "end"}},
		{"quoted string wrapped over lines", "set comment \"foo\nbar\"\nnext", []string{"set comment \"foo" + "bar\"", "next"}},
		{"escaped quote does not open a string", `set comment "a \" b"` + "\nnext", []string{`set comment "a \" b"`, "next"}},
		{"escaped quote across a join boundary", "set c \"x\\\n\"y\"\nnext", []string{"set c \"x\\\"y\"", "next"}},
		{"unterminated quote at EOF", "set c \"open\nmore", []string{"set c \"openmore"}},
	}
	for _, c := range cases {
		if got := fgLogicalLines(c.in); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

// Regression: both joiners were quadratic (measured ~6 s and ~22 s for 1 MB).
// 8 MB of hostile input must now finish in well under a second; the bound
// below is generous so slow CI machines do not flake.
func TestLogicalLinesLinearTime(t *testing.T) {
	const limit = 5 * time.Second
	mt := strings.Repeat("add chain=x \\\n", 8<<20/14)
	fg := "set a \"\n" + strings.Repeat("set comment x\n", 8<<20/14)

	start := time.Now()
	lines := mtLogicalExportLines(mt)
	if d := time.Since(start); d > limit {
		t.Errorf("mtLogicalExportLines took %v on 8 MB of continuations", d)
	}
	for _, l := range lines {
		if len(l) > maxLogicalLine+64 {
			t.Fatalf("joined RouterOS line of %d bytes exceeds the cap", len(l))
		}
	}

	start = time.Now()
	lines = fgLogicalLines(fg)
	if d := time.Since(start); d > limit {
		t.Errorf("fgLogicalLines took %v on 8 MB with an open quote", d)
	}
	for _, l := range lines {
		if len(l) > maxLogicalLine+64 {
			t.Fatalf("joined FortiOS line of %d bytes exceeds the cap", len(l))
		}
	}
}
