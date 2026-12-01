package server

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestUnknownPathServesStyled404(t *testing.T) {
	_, _, ts := newTestServer(t)
	get := func(path string) (int, string, string) {
		resp, err := http.Get(ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, resp.Header.Get("Content-Type"), string(b)
	}

	code, ct, body := get("/no/such/page")
	if code != http.StatusNotFound || !strings.HasPrefix(ct, "text/html") || !strings.Contains(body, "Page not found") {
		t.Fatalf("unknown page: %d %q %.60q", code, ct, body)
	}
	// API and static misses keep their own (non-HTML) 404
	if code, ct, _ := get("/api/nope"); code == http.StatusNotFound && strings.HasPrefix(ct, "text/html") {
		t.Fatalf("api 404 must not be the HTML page")
	}
	if code, ct, _ := get("/static/nope.js"); code != http.StatusNotFound || strings.HasPrefix(ct, "text/html") {
		t.Fatalf("static 404: %d %q", code, ct)
	}
}
