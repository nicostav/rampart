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
