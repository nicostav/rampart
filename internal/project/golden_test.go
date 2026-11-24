package project

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"fwreview/internal/vendors"
)

// TestGolden compares `fwreview parse` output against the Python reference
// fixtures in testdata/golden. Skips until vendor parsers are registered
// (phase 2). The "generated" timestamps are normalized away before comparing.
func TestGolden(t *testing.T) {
	if len(vendors.Names()) == 0 {
		t.Skip("no vendor parsers registered yet (phase 2)")
	}
	cases := []struct {
		name       string
		siteArgs   [][]string
		configArgs []string
	}{
		{"fgt_single", nil, []string{"../../testdata/samples/fgt_hq.txt"}},
		{"mt_two_site", [][]string{{"HQ", "../../testdata/samples/mt_hq.rsc"}, {"BR", "../../testdata/samples/mt_branch.rsc"}}, nil},
		{"mixed_pair", [][]string{{"HQ", "../../testdata/samples/fgt_hq.txt"}, {"BR", "../../testdata/samples/mt_branch.rsc"}}, nil},
		// mt_anon has no Python reference (redacted real-world export added after
		// the Python removal) — its fixture is a Go CLI capture, see
		// testdata/golden/README.md. Guards the wireguard/dialup parsing.
		{"mt_anon", nil, []string{"../../testdata/samples/mikrotik-anon.rsc"}},
		// bs_two_site likewise has no Python reference (the BSD vendors were
		// added after the Python removal) — Go CLI capture, guards the
		// pfSense/OPNsense parsing incl. the S2S IPsec link between them.
		{"bs_two_site", [][]string{{"HQ", "../../testdata/samples/pf_hq.xml"}, {"BR", "../../testdata/samples/opnsense_branch.xml"}}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			specs, err := BuildSpecs(tc.siteArgs, tc.configArgs, "")
			if err != nil {
				t.Fatal(err)
			}
			top, _, err := BuildProject(specs, "auto")
			if err != nil {
				t.Fatal(err)
			}
			got, _ := json.Marshal(top)
			raw, err := os.ReadFile(filepath.Join("../../testdata/golden", tc.name+".json"))
			if err != nil {
				t.Fatal(err)
			}
			var g, w any
			if err := json.Unmarshal(raw, &g); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(got, &w); err != nil {
				t.Fatal(err)
			}
			stripGenerated(g)
			stripGenerated(w)
			if !reflect.DeepEqual(g, w) {
				gj, _ := json.MarshalIndent(g, "", " ")
				wj, _ := json.MarshalIndent(w, "", " ")
				os.WriteFile("/tmp/golden_"+tc.name+".json", gj, 0o644)
				os.WriteFile("/tmp/got_"+tc.name+".json", wj, 0o644)
				t.Errorf("output differs from Python golden fixture (see /tmp/golden_%s.json vs /tmp/got_%s.json)", tc.name, tc.name)
			}
		})
	}
}

func stripGenerated(v any) {
	normalize(v)
}

// normalize removes fields whose value is nondeterministic in the Python
// reference: "generated" timestamps, and the order of "used_in" lists (built
// from Python sets, whose iteration order depends on the hash seed).
func normalize(v any) {
	switch t := v.(type) {
	case map[string]any:
		if _, ok := t["generated"]; ok {
			t["generated"] = ""
		}
		if ui, ok := t["used_in"].([]any); ok {
			slices.SortFunc(ui, func(a, b any) int { return strings.Compare(fmt.Sprint(a), fmt.Sprint(b)) })
		}
		for _, x := range t {
			normalize(x)
		}
	case []any:
		for _, x := range t {
			normalize(x)
		}
	}
}
