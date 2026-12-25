package server

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"

	"rampart/internal/diff"
)

// diffFixture uploads two versions of the HQ sample to one firewall: v1 is the
// sample, v2 (uploaded last, so active) adds an allow-all rule before the
// default drop and changes the HTTPS rule.
func diffFixture(t *testing.T) (c *client, st *Store, ids map[string]string, fwID string) {
	t.Helper()
	_, st, ts := newTestServer(t)
	c = &client{t: t, base: ts.URL, jar: map[string]string{}}
	c.do("POST", "/api/login", map[string]string{"name": "admin", "password": "test-password-123"}, "")
	ids = uploadSamplePair(t, c)
	fwID = ids["HQ"]
	hq, _ := os.ReadFile("../../testdata/samples/mt_hq.rsc")
	v2 := strings.Replace(string(hq), `add chain=forward action=accept protocol=tcp dst-port=443 comment="HTTPS out"`,
		`add chain=forward action=accept protocol=tcp dst-port=443,8443 comment="HTTPS out"`, 1)
	v2 = strings.Replace(v2, `add chain=forward action=drop comment="default drop"`,
		`add chain=forward action=accept comment="temporary allow all"`+"\n"+`add chain=forward action=drop comment="default drop"`, 1)
	if v2 == string(hq) {
		t.Fatal("fixture edit did not apply")
	}
	if code, raw := c.upload(t, fwID, "files", "hq-v2.rsc", v2); code != 200 {
		t.Fatalf("upload v2 = %d %s", code, raw)
	}
	return c, st, ids, fwID
}

func getDiff(c *client, fwID string, q url.Values) (int, []byte, http.Header) {
	return c.do("GET", "/api/firewalls/"+fwID+"/diff?"+q.Encode(), nil, "")
}

func TestFirewallDiff(t *testing.T) {
	c, st, ids, fwID := diffFixture(t)
	before, _ := st.GetFirewall(fwID)

	code, raw, h := getDiff(c, fwID, url.Values{"from": {"hq.rsc"}}) // to = active (hq-v2.rsc)
	if code != 200 {
		t.Fatalf("diff = %d %s", code, raw)
	}
	if !strings.HasPrefix(h.Get("Content-Type"), "application/json") || h.Get("Content-Disposition") != "" {
		t.Errorf("headers: %v", h)
	}
	var res struct {
		diff.Result
		Summary diff.Summary `json:"summary"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		t.Fatal(err)
	}
	if res.Meta.OldLabel != "hq.rsc" || res.Meta.NewLabel != "hq-v2.rsc" || res.Meta.Site != "HQ" {
		t.Errorf("meta: %+v", res.Meta)
	}
	var added, changed int
	for _, p := range res.Policies {
		switch {
		case p.Kind == diff.Added && p.Name == "temporary allow all":
			added++
		case p.Kind == diff.Changed && p.Name == "HTTPS out":
			changed++
		}
	}
	if added != 1 || changed != 1 || len(res.Policies) != 2 {
		t.Fatalf("policies: %+v", res.Policies)
	}
	if res.Summary.Policies.Added != 1 || res.Summary.Policies.Changed != 1 {
		t.Errorf("summary: %+v", res.Summary)
	}
	if len(res.Findings.New) == 0 {
		t.Errorf("an allow-all rule should raise new findings: %+v", res.Findings)
	}

	// the comparison is read-only: the active file and the vendor are untouched
	after, _ := st.GetFirewall(fwID)
	if after.ActiveFile != before.ActiveFile || after.Vendor != before.Vendor {
		t.Errorf("firewall row changed: %+v -> %+v", before, after)
	}

	// swapped: the same changes read backwards
	_, raw, _ = getDiff(c, fwID, url.Values{"from": {"hq-v2.rsc"}, "to": {"hq.rsc"}})
	var rev diff.Result
	json.Unmarshal(raw, &rev)
	if len(rev.Policies) != 2 || len(rev.Findings.Resolved) == 0 {
		t.Errorf("reverse: %+v", rev)
	}

	// with the branch as peer, the HQ side still compares (paths/links keyed by the site)
	code, raw, _ = getDiff(c, fwID, url.Values{"from": {"hq.rsc"}, "peers": {ids["BR"]}})
	if code != 200 {
		t.Fatalf("diff with peer = %d %s", code, raw)
	}

	// csv and pdf downloads
	code, raw, h = getDiff(c, fwID, url.Values{"from": {"hq.rsc"}, "format": {"csv"}})
	if code != 200 || !strings.HasPrefix(h.Get("Content-Disposition"), `attachment; filename="rampart-compare-`) {
		t.Fatalf("csv = %d %v", code, h)
	}
	rows, err := csv.NewReader(bytes.NewReader(raw)).ReadAll()
	if err != nil || len(rows) < 3 || rows[0][0] != "section" {
		t.Fatalf("csv rows: %v %v", err, rows)
	}
	code, raw, h = getDiff(c, fwID, url.Values{"from": {"hq.rsc"}, "format": {"pdf"}})
	if code != 200 || h.Get("Content-Type") != "application/pdf" || !bytes.HasPrefix(raw, []byte("%PDF-")) {
		t.Fatalf("pdf = %d %v", code, h)
	}
}

func TestFirewallDiffValidation(t *testing.T) {
	c, _, ids, fwID := diffFixture(t)
	for name, q := range map[string]url.Values{
		"no from":          {},
		"unknown file":     {"from": {"nope.rsc"}},
		"path in name":     {"from": {"../hq.rsc"}},
		"same file":        {"from": {"hq.rsc"}, "to": {"hq.rsc"}},
		"bad format":       {"from": {"hq.rsc"}, "format": {"xml"}},
		"peer is the site": {"from": {"hq.rsc"}, "peers": {fwID}},
	} {
		if code, raw, _ := getDiff(c, fwID, q); code != http.StatusBadRequest {
			t.Errorf("%s = %d %s", name, code, raw)
		}
	}
	if code, _, _ := getDiff(c, "nosuchfirewall", url.Values{"from": {"hq.rsc"}}); code != http.StatusNotFound {
		t.Errorf("unknown firewall = %d", code)
	}
	// an unknown peer id is the same 404 as a foreign one
	if code, _, _ := getDiff(c, fwID, url.Values{"from": {"hq.rsc"}, "peers": {"0123456789abcdef"}}); code != http.StatusNotFound {
		t.Errorf("unknown peer = %d", code)
	}
	_ = ids

	// not signed in
	anon := &client{t: t, base: c.base, jar: map[string]string{}}
	if code, _, _ := getDiff(anon, fwID, url.Values{"from": {"hq.rsc"}}); code != http.StatusUnauthorized {
		t.Errorf("anonymous = %d", code)
	}
}

// Peers go through the review authorization: a peer the caller cannot read is
// the same 404 as a missing one, and a readable peer of another tenant is
// refused (a comparison, like a review, never mixes tenants).
func TestFirewallDiffPeerAuthorization(t *testing.T) {
	f := newAuthzFixture(t)
	hq, _ := os.ReadFile("../../testdata/samples/mt_hq.rsc")
	fwID := f.firewall(t, f.t1)
	admin := f.clients["t1admin"]
	for _, name := range []string{"a.rsc", "b.rsc"} {
		if code, raw := admin.upload(t, fwID, "files", name, string(hq)+"\n# "+name+"\n"); code != 200 {
			t.Fatalf("upload %s = %d %s", name, code, raw)
		}
	}
	q := func(peer string) url.Values { return url.Values{"from": {"a.rsc"}, "to": {"b.rsc"}, "peers": {peer}} }
	foreign := f.firewall(t, f.t2)

	// a viewer may compare (read access)
	if code, raw, _ := getDiff(f.clients["t1viewer"], fwID, url.Values{"from": {"a.rsc"}, "to": {"b.rsc"}}); code != 200 {
		t.Errorf("viewer compare = %d %s", code, raw)
	}
	// a peer of a tenant the caller is not in: 404, indistinguishable from a missing peer
	if code, _, _ := getDiff(admin, fwID, q(foreign)); code != http.StatusNotFound {
		t.Errorf("unreadable peer = %d, want 404", code)
	}
	if code, _, _ := getDiff(admin, fwID, q("0123456789abcdef")); code != http.StatusNotFound {
		t.Errorf("missing peer = %d, want 404", code)
	}
	// readable, but in another tenant: refused
	if code, _, _ := getDiff(f.clients["multi"], fwID, q(foreign)); code != http.StatusBadRequest {
		t.Errorf("readable peer of another tenant = %d, want 400", code)
	}
	// a peer of the same tenant works
	same := f.firewall(t, f.t1)
	if code, raw := admin.upload(t, same, "files", "p.rsc", string(hq)); code != 200 {
		t.Fatalf("upload peer = %d %s", code, raw)
	}
	if code, raw, _ := getDiff(admin, fwID, q(same)); code != 200 {
		t.Errorf("same-tenant peer = %d %s", code, raw)
	}
}
