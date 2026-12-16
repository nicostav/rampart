package server

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestAuditExportEndpoint(t *testing.T) {
	_, _, ts := newTestServer(t)
	c := &client{t: t, base: ts.URL, jar: map[string]string{}}
	c.do("POST", "/api/login", map[string]string{"name": "admin", "password": "test-password-123"}, "")
	ids := uploadSamplePair(t, c)

	export := func(body map[string]any) (int, []byte, http.Header) {
		return c.do("POST", "/api/audit/export", body, "")
	}

	// validation
	if code, _, _ := export(map[string]any{"ids": []string{ids["HQ"]}, "format": "xml"}); code != http.StatusBadRequest {
		t.Errorf("bad format = %d", code)
	}
	if code, _, _ := export(map[string]any{"format": "csv"}); code != http.StatusBadRequest {
		t.Errorf("no ids = %d", code)
	}

	// single site, csv: only that site's rows, download headers set
	code, raw, h := export(map[string]any{"ids": []string{ids["HQ"]}, "format": "csv"})
	if code != 200 {
		t.Fatalf("csv = %d %s", code, raw)
	}
	if !strings.HasPrefix(h.Get("Content-Type"), "text/csv") || !strings.HasPrefix(h.Get("Content-Disposition"), `attachment; filename="rampart-audit-`) {
		t.Errorf("headers: %v", h)
	}
	if h.Get("X-Content-Type-Options") != "nosniff" {
		t.Error("nosniff missing")
	}
	rows, err := csv.NewReader(bytes.NewReader(raw)).ReadAll()
	if err != nil || len(rows) < 2 {
		t.Fatalf("csv rows = %d err %v", len(rows), err)
	}
	for _, r := range rows[1:] {
		if r[0] != "HQ" {
			t.Fatalf("single-site export contains site %q", r[0])
		}
	}
	all := len(rows) - 1

	// the filter narrows the export like the UI table does
	sev := rows[1][2]
	_, raw, _ = export(map[string]any{"ids": []string{ids["HQ"]}, "format": "csv", "filter": map[string]string{"severity": sev}})
	frows, _ := csv.NewReader(bytes.NewReader(raw)).ReadAll()
	if len(frows)-1 < 1 || len(frows)-1 > all {
		t.Errorf("filtered rows = %d of %d", len(frows)-1, all)
	}
	for _, r := range frows[1:] {
		if r[2] != sev {
			t.Errorf("filter severity %q leaked row %q", sev, r[2])
		}
	}

	// two sites, json: both present, filter echoed
	code, raw, h = export(map[string]any{"ids": []string{ids["HQ"], ids["BR"]}, "format": "json", "filter": map[string]string{"category": "policy"}})
	if code != 200 || !strings.Contains(h.Get("Content-Disposition"), "rampart-audit-review-") {
		t.Fatalf("json = %d %v", code, h)
	}
	var rep struct {
		Filter struct{ Category string }
		Sites  []struct {
			Site     string
			Findings []struct{ Category string }
		}
	}
	if err := json.Unmarshal(raw, &rep); err != nil || len(rep.Sites) != 2 || rep.Filter.Category != "policy" {
		t.Fatalf("json body: %v %s", err, raw)
	}
	for _, s := range rep.Sites {
		for _, f := range s.Findings {
			if f.Category != "policy" {
				t.Errorf("category filter leaked %q", f.Category)
			}
		}
	}

	// pdf
	code, raw, h = export(map[string]any{"ids": []string{ids["HQ"], ids["BR"]}, "format": "pdf"})
	if code != 200 || h.Get("Content-Type") != "application/pdf" || !bytes.HasPrefix(raw, []byte("%PDF-")) {
		t.Fatalf("pdf = %d %v", code, h)
	}
}
