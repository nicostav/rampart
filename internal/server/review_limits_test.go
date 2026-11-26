package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"testing"
)

func TestReviewRejectsTooManyAndDuplicateIDs(t *testing.T) {
	_, _, ts := newTestServer(t)
	c := &client{t: t, base: ts.URL, jar: map[string]string{}}
	c.do("POST", "/api/login", map[string]string{"name": "admin", "password": "test-password-123"}, "")

	var many []string
	for i := 0; i <= maxReviewSites; i++ {
		many = append(many, fmt.Sprintf("%016x", i))
	}
	if code, _, _ := c.do("POST", "/api/review", map[string]any{"ids": many}, ""); code != http.StatusBadRequest {
		t.Fatalf("%d ids = %d, want 400", len(many), code)
	}

	_, raw, _ := c.do("POST", "/api/firewalls", map[string]string{"name": "HQ"}, "")
	var fw firewallJSON
	json.Unmarshal(raw, &fw)
	if code, _, _ := c.do("POST", "/api/review", map[string]any{"ids": []string{fw.ID, fw.ID}}, ""); code != http.StatusBadRequest {
		t.Fatalf("duplicate ids = %d, want 400", code)
	}
}

// Regression: site ids are firewall names; two firewalls with the same name
// collided in the audits map (one overwrote the other) and in link endpoints.
func TestReviewDisambiguatesSameNamedFirewalls(t *testing.T) {
	_, _, ts := newTestServer(t)
	c := &client{t: t, base: ts.URL, jar: map[string]string{}}
	c.do("POST", "/api/login", map[string]string{"name": "admin", "password": "test-password-123"}, "")
	hq, _ := os.ReadFile("../../testdata/samples/mt_hq.rsc")
	br, _ := os.ReadFile("../../testdata/samples/mt_branch.rsc")

	var ids []string
	for i, content := range []string{string(hq), string(br)} {
		_, raw, _ := c.do("POST", "/api/firewalls", map[string]string{"name": "fw"}, "") // same name twice
		var fw firewallJSON
		json.Unmarshal(raw, &fw)
		if code, raw := c.upload(t, fw.ID, "files", fmt.Sprintf("c%d.rsc", i), content); code != 200 {
			t.Fatalf("upload = %d %s", code, raw)
		}
		ids = append(ids, fw.ID)
	}
	code, raw, _ := c.do("POST", "/api/review", map[string]any{"ids": ids}, "")
	if code != 200 {
		t.Fatalf("review = %d %s", code, raw)
	}
	var top struct {
		Sites []struct {
			ID string `json:"id"`
		} `json:"sites"`
		Links []struct {
			A struct{ Site string } `json:"a"`
			B struct{ Site string } `json:"b"`
		} `json:"links"`
		Audits map[string][]any `json:"audits"`
	}
	if err := json.Unmarshal(raw, &top); err != nil {
		t.Fatal(err)
	}
	if len(top.Sites) != 2 || top.Sites[0].ID == top.Sites[1].ID {
		t.Fatalf("site ids not unique: %+v", top.Sites)
	}
	if len(top.Audits) != 2 {
		t.Fatalf("audits has %d entries, want one per firewall: %v", len(top.Audits), top.Audits)
	}
	for _, s := range top.Sites {
		if _, ok := top.Audits[s.ID]; !ok {
			t.Fatalf("no audit entry for site %q", s.ID)
		}
	}
}
