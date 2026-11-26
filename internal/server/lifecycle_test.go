package server

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	return &buf
}

func TestAPIUnknownPathAndMethodAreJSON(t *testing.T) {
	_, _, ts := newTestServer(t)
	c := &client{t: t, base: ts.URL, jar: map[string]string{}}
	code, _, _ := c.do("POST", "/api/login", map[string]string{"name": "admin", "password": "test-password-123"}, "")
	if code != 200 {
		t.Fatal("login failed")
	}
	for _, tc := range []struct {
		method, path string
		want         int
		code         string
	}{
		{"GET", "/api/nope", 404, "not_found"},
		{"PUT", "/api/firewalls", 405, "method_not_allowed"},
	} {
		code, body, h := c.do(tc.method, tc.path, nil, "")
		if code != tc.want || !strings.HasPrefix(h.Get("Content-Type"), "application/json") ||
			!strings.Contains(string(body), `"code":"`+tc.code+`"`) {
			t.Errorf("%s %s = %d %q %s", tc.method, tc.path, code, h.Get("Content-Type"), body)
		}
	}
	// GET /api/login is not a login route: it needs a session like any other
	code, _, _ = (&client{t: t, base: ts.URL, jar: map[string]string{}}).do("GET", "/api/login", nil, "")
	if code != 401 {
		t.Errorf("unauthenticated GET /api/login = %d, want 401", code)
	}
}

func TestStaticNoListingNoDataJSON(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "static", "sub"), 0o755)
	os.WriteFile(filepath.Join(dir, "static", "app.js"), []byte("x"), 0o644)
	os.WriteFile(filepath.Join(dir, "static", "data.json"), []byte(`{"secret":1}`), 0o644)
	st, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ts := httptest.NewServer(New(st, dir).Handler())
	defer ts.Close()
	for path, want := range map[string]int{
		"/static/app.js": 200, "/static/": 404, "/static/sub/": 404, "/static/sub": 404,
		"/static/data.json": 404, "/static/DATA.JSON": 404,
	} {
		resp, err := http.Get(ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != want || strings.Contains(string(body), "secret") {
			t.Errorf("GET %s = %d, want %d", path, resp.StatusCode, want)
		}
	}
}

func TestPanicRecoveredAndLogged(t *testing.T) {
	srv, _, _ := newTestServer(t)
	buf := captureLog(t)
	h := srv.accessLog(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { panic("boom") }))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/x", nil))
	if rec.Code != 500 || !strings.Contains(rec.Body.String(), "internal_error") {
		t.Fatalf("panic response = %d %s", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), "boom") {
		t.Error("panic value leaked to the client")
	}
	if !strings.Contains(buf.String(), "panic serving GET /x: boom") {
		t.Errorf("panic not logged: %s", buf)
	}
}

func TestAccessLog(t *testing.T) {
	_, _, ts := newTestServer(t)
	buf := captureLog(t)
	c := &client{t: t, base: ts.URL, jar: map[string]string{}}
	c.do("POST", "/api/login", map[string]string{"name": "admin", "password": "test-password-123"}, "")
	c.do("GET", "/api/firewalls?secret=1", nil, "")
	c.do("GET", "/healthz", nil, "")
	out := buf.String()
	if !strings.Contains(out, "GET /api/firewalls 200") || !strings.Contains(out, "user=admin") || !strings.Contains(out, "ip=127.0.0.1") {
		t.Errorf("access log line missing/incomplete:\n%s", out)
	}
	if strings.Contains(out, "secret=1") {
		t.Error("query string must not be logged")
	}
	if strings.Contains(out, "/healthz") {
		t.Error("healthz must not be logged")
	}
}

func TestPublicErrStripsPaths(t *testing.T) {
	st, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	s := New(st, "../../web")
	raw := errors.New(`open ` + st.DataDir + `/uploads/0123456789abcdef/cfg.rsc: permission denied; also "` + st.DataDir + `/fw-reviewer.db"`)
	got := s.publicErr(raw)
	if strings.Contains(got, st.DataDir) || strings.Contains(got, "uploads/") {
		t.Errorf("path leaked: %s", got)
	}
	if !strings.Contains(got, "cfg.rsc: permission denied") {
		t.Errorf("useful part lost: %s", got)
	}
}

func TestServerErrIsGenericAndLogged(t *testing.T) {
	buf := captureLog(t)
	rec := httptest.NewRecorder()
	serverErr(rec, httptest.NewRequest("DELETE", "/api/firewalls/x", nil), 500, "delete_failed", "could not delete firewall",
		errors.New("sqlite: disk I/O error at /data/fw-reviewer.db"))
	if strings.Contains(rec.Body.String(), "sqlite") || strings.Contains(rec.Body.String(), "/data") {
		t.Errorf("internal error text reached the client: %s", rec.Body)
	}
	if !strings.Contains(buf.String(), "disk I/O error") {
		t.Error("real error not logged")
	}
}

func TestGracefulShutdown(t *testing.T) {
	srv, _, _ := newTestServer(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, ln) }()
	url := "http://" + ln.Addr().String() + "/healthz"
	var ok bool
	for i := 0; i < 50 && !ok; i++ {
		if resp, err := http.Get(url); err == nil {
			resp.Body.Close()
			ok = resp.StatusCode == 200
		} else {
			time.Sleep(20 * time.Millisecond)
		}
	}
	if !ok {
		t.Fatal("server did not come up")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve returned %v after shutdown", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return after the context was cancelled")
	}
	if _, err := http.Get(url); err == nil {
		t.Error("listener still accepting after shutdown")
	}
}

func TestParseCacheBounded(t *testing.T) {
	old := maxCachedParses
	maxCachedParses = 3
	t.Cleanup(func() { maxCachedParses = old })
	c := newParseCache()
	c.mu.Lock()
	for _, id := range []string{"a", "b", "c", "d", "e"} {
		c.store(id, &parseResult{})
	}
	c.mu.Unlock()
	if len(c.m) != 3 || c.m["a"] != nil || c.m["b"] != nil || c.m["e"] == nil {
		t.Fatalf("cache = %d entries (%v), want the 3 newest", len(c.m), c.order)
	}
	c.invalidate("d")
	if _, ok := c.m["d"]; ok || len(c.order) != 2 {
		t.Errorf("invalidate left %v / %v", c.m, c.order)
	}
}

func TestParseBudgetAbandonsAndCachesTheError(t *testing.T) {
	st, fw := cacheFixture(t, "mt_hq.rsc")
	oldBudget := parseBudget
	parseBudget = 50 * time.Millisecond
	t.Cleanup(func() { parseBudget = oldBudget })

	c := newParseCache()
	release := make(chan struct{})
	var parses int32
	c.afterParse = func() {
		atomic.AddInt32(&parses, 1)
		<-release // a parse that never finishes within the budget
	}
	start := time.Now()
	pr := c.parseFirewall(st, fw)
	if pr.err == nil || !strings.Contains(pr.err.Error(), "took longer") {
		t.Fatalf("expected a budget error, got %+v", pr.err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("request waited %v for a 50ms budget", time.Since(start))
	}
	// the error is cached: further requests do not start another parse
	for i := 0; i < 3; i++ {
		if again := c.parseFirewall(st, fw); again != pr {
			t.Fatal("budget error not served from the cache")
		}
	}
	if n := atomic.LoadInt32(&parses); n != 1 {
		t.Errorf("parses started = %d, want 1", n)
	}
	// an upload (invalidate) allows a fresh parse; let the stuck one finish
	close(release)
	c.invalidate(fw.ID)
	c.afterParse = nil
	if pr2 := c.parseFirewall(st, fw); pr2.err != nil {
		t.Fatalf("parse after invalidation failed: %v", pr2.err)
	}
}
