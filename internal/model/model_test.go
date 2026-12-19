package model

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// TestGoldenFixturesUnmarshal loads every golden fixture produced by the
// Python reference implementation (testdata/golden/*.json) into the Go model
// types. It proves the schema contract is captured completely.
func TestGoldenFixturesUnmarshal(t *testing.T) {
	files, err := filepath.Glob("../../testdata/golden/*.json")
	if err != nil || len(files) == 0 {
		t.Fatalf("no golden fixtures found: %v", err)
	}
	for _, f := range files {
		t.Run(filepath.Base(f), func(t *testing.T) {
			raw, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			var top TopLevel
			if err := json.Unmarshal(raw, &top); err != nil {
				t.Fatalf("golden fixture does not fit the model: %v", err)
			}
			if len(top.Sites) == 0 {
				t.Fatal("no sites")
			}
			for _, s := range top.Sites {
				if s.ID == "" || s.Meta.Hostname == "" || s.Meta.Vendor == "" {
					t.Fatalf("site missing id/meta: %+v", s.Meta)
				}
			}
		})
	}
}

func TestPolicyFamily(t *testing.T) {
	v4, v6, dual := Policy{}, Policy{Family: FamilyIPv6}, Policy{Family: FamilyDual}
	for _, c := range []struct {
		p               Policy
		is4, is6, only6 bool
	}{{v4, true, false, false}, {v6, false, true, true}, {dual, true, true, false}} {
		if c.p.MatchesIPv4() != c.is4 || c.p.MatchesIPv6() != c.is6 || c.p.IPv6Only() != c.only6 {
			t.Errorf("%q: v4=%v v6=%v only6=%v", c.p.Family, c.p.MatchesIPv4(), c.p.MatchesIPv6(), c.p.IPv6Only())
		}
	}
	// a rule covers another only if it matches all of its families
	for _, c := range []struct {
		a, b Policy
		want bool
	}{{v4, v4, true}, {v4, v6, false}, {v4, dual, false}, {v6, v4, false}, {v6, v6, true},
		{dual, v4, true}, {dual, v6, true}, {dual, dual, true}} {
		if got := c.a.FamilyCovers(c.b); got != c.want {
			t.Errorf("%q covers %q = %v, want %v", c.a.Family, c.b.Family, got, c.want)
		}
	}
}
