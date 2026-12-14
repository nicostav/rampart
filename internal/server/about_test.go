package server

import (
	"encoding/json"
	"net/http"
	"testing"
)

func TestAbout(t *testing.T) {
	srv, _, ts := newTestServer(t)
	srv.SetVersion("1.2.3")
	c := &client{t: t, base: ts.URL, jar: map[string]string{}}

	if code, _, _ := c.do("GET", "/api/about", nil, ""); code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET /api/about = %d, want 401", code)
	}
	if code, raw, _ := c.do("POST", "/api/login", map[string]string{"name": "admin", "password": "test-password-123"}, ""); code != 200 {
		t.Fatalf("login = %d %s", code, raw)
	}
	code, raw, _ := c.do("GET", "/api/about", nil, "")
	if code != 200 {
		t.Fatalf("GET /api/about = %d %s", code, raw)
	}
	var got map[string]string
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got["name"] != "Rampart" || got["version"] != "1.2.3" || got["go_version"] == "" || got["rules_version"] == "" {
		t.Errorf("about = %v", got)
	}

	// an unstamped build reports "dev"
	srv.SetVersion("")
	_, raw, _ = c.do("GET", "/api/about", nil, "")
	if err := json.Unmarshal(raw, &got); err != nil || got["version"] != "dev" {
		t.Errorf("unstamped about = %s (err %v)", raw, err)
	}
}
