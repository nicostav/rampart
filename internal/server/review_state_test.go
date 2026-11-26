package server

import (
	"encoding/json"
	"os"
	"strings"
	"sync"
	"testing"
)

// peerLines collects every "Peer: …" zone info line in a payload that holds
// sites (either /api/review or /api/firewalls/{id}/data).
func peerLines(t *testing.T, raw []byte) []string {
	t.Helper()
	var p struct {
		Sites []struct {
			ID    string `json:"id"`
			Zones []struct {
				Info []string `json:"info"`
			} `json:"zones"`
		} `json:"sites"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, s := range p.Sites {
		for _, z := range s.Zones {
			for _, l := range z.Info {
				if strings.HasPrefix(l, "Peer:") {
					out = append(out, s.ID+": "+l)
				}
			}
		}
	}
	return out
}

// Regression: LinkSites appends "Peer: …" lines to the zones it links. Linking
// the cached per-firewall data made /api/review accumulate duplicate lines on
// every call, leak peer names into the single-firewall view and race with
// concurrent readers.
func TestReviewDoesNotMutateCachedData(t *testing.T) {
	_, _, ts := newTestServer(t)
	c := &client{t: t, base: ts.URL, jar: map[string]string{}}
	c.do("POST", "/api/login", map[string]string{"name": "admin", "password": "test-password-123"}, "")
	hq, _ := os.ReadFile("../../testdata/samples/mt_hq.rsc")
	br, _ := os.ReadFile("../../testdata/samples/mt_branch.rsc")
	ids := map[string]string{}
	for _, s := range []struct{ name, file, body string }{{"HQ", "hq.rsc", string(hq)}, {"BR", "br.rsc", string(br)}} {
		_, raw, _ := c.do("POST", "/api/firewalls", map[string]string{"name": s.name}, "")
		var fw firewallJSON
		json.Unmarshal(raw, &fw)
		if code, raw := c.upload(t, fw.ID, "files", s.file, s.body); code != 200 {
			t.Fatalf("upload %s = %d %s", s.name, code, raw)
		}
		ids[s.name] = fw.ID
	}
	review := func() []byte {
		code, raw, _ := c.do("POST", "/api/review", map[string][]string{"ids": {ids["HQ"], ids["BR"]}}, "")
		if code != 200 {
			t.Fatalf("review = %d %s", code, raw)
		}
		return raw
	}

	first := peerLines(t, review())
	if len(first) == 0 {
		t.Fatal("review of an S2S pair should annotate the tunnel zones with peer info")
	}
	if second := peerLines(t, review()); len(second) != len(first) {
		t.Fatalf("second review has %d peer lines, first had %d (cached zones were mutated):\n%v", len(second), len(first), second)
	}
	for name, id := range ids {
		_, raw, _ := c.do("GET", "/api/firewalls/"+id+"/data", nil, "")
		if got := peerLines(t, raw); len(got) != 0 {
			t.Fatalf("single-firewall view of %s carries review-only peer info: %v", name, got)
		}
	}

	// concurrent reviews and reads must be race-free (run with -race)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			c2 := &client{t: t, base: ts.URL, jar: map[string]string{"fw_session": c.jar["fw_session"]}}
			c2.do("POST", "/api/review", map[string][]string{"ids": {ids["HQ"], ids["BR"]}}, "")
		}()
		go func() {
			defer wg.Done()
			c2 := &client{t: t, base: ts.URL, jar: map[string]string{"fw_session": c.jar["fw_session"]}}
			c2.do("GET", "/api/firewalls/"+ids["HQ"]+"/data", nil, "")
		}()
	}
	wg.Wait()
}
