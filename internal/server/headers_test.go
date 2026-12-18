package server

import (
	"net/http"
	"net/netip"
	"strings"
	"testing"
)

func rawDo(t *testing.T, method, url string, hdr map[string]string, cookie string) (int, http.Header) {
	t.Helper()
	req, _ := http.NewRequest(method, url, strings.NewReader(`{"name":"admin","password":"test-password-123"}`))
	req.Header.Set("Content-Type", "application/json")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	if cookie != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: cookie})
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode, resp.Header
}

func TestSecurityHeaders(t *testing.T) {
	_, _, ts := newTestServer(t)
	_, h := rawDo(t, "GET", ts.URL+"/login.html", nil, "")
	for _, k := range []string{"Content-Security-Policy", "Permissions-Policy", "Cross-Origin-Opener-Policy", "X-Frame-Options"} {
		if h.Get(k) == "" {
			t.Errorf("missing %s", k)
		}
	}
	if !strings.Contains(h.Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Error("CSP lacks frame-ancestors")
	}
	if h.Get("Strict-Transport-Security") != "" {
		t.Error("HSTS must not be sent over plain HTTP")
	}
}

func TestLoginPageHasNoInlineStyle(t *testing.T) {
	_, _, ts := newTestServer(t)
	resp, err := http.Get(ts.URL + "/login.html")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	buf := new(strings.Builder)
	b := make([]byte, 4096)
	for {
		n, e := resp.Body.Read(b)
		buf.Write(b[:n])
		if e != nil {
			break
		}
	}
	if strings.Contains(buf.String(), "style=") || strings.Contains(buf.String(), "<style") {
		t.Error("login.html has inline style; CSP style-src 'self' would block it")
	}
}

func TestCookieSecureBehindTrustedProxy(t *testing.T) {
	srv, _, ts := newTestServer(t)
	secure := func() bool {
		req, _ := http.NewRequest("POST", ts.URL+"/api/login", strings.NewReader(`{"name":"admin","password":"test-password-123"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Forwarded-Proto", "https")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		for _, c := range resp.Cookies() {
			if c.Name == sessionCookie {
				return c.Secure
			}
		}
		t.Fatal("no session cookie")
		return false
	}
	if secure() {
		t.Error("untrusted peer must not make the cookie Secure via X-Forwarded-Proto")
	}
	srv.trusted = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	if !secure() {
		t.Error("cookie not Secure behind trusted proxy announcing https")
	}
}

func TestCrossSiteWritesRejected(t *testing.T) {
	_, _, ts := newTestServer(t)
	for _, tc := range []struct {
		name string
		hdr  map[string]string
		want int
	}{
		{"cross-site fetch metadata", map[string]string{"Sec-Fetch-Site": "cross-site"}, 403},
		{"same-site fetch metadata", map[string]string{"Sec-Fetch-Site": "same-site"}, 403},
		{"foreign origin", map[string]string{"Origin": "https://evil.example"}, 403},
		{"same origin", map[string]string{"Sec-Fetch-Site": "same-origin"}, 200},
		{"matching origin", map[string]string{"Origin": ts.URL}, 200},
		{"no browser headers", nil, 200},
	} {
		for _, m := range []string{"POST", "PATCH", "DELETE"} {
			url := ts.URL + "/api/login"
			code, _ := rawDo(t, m, url, tc.hdr, "")
			if tc.want == 200 && m != "POST" {
				continue // login only accepts POST; just assert not 403
			}
			if tc.want == 403 && code != 403 {
				t.Errorf("%s %s: got %d, want 403", tc.name, m, code)
			}
			if tc.want == 200 && code == 403 {
				t.Errorf("%s %s: wrongly rejected", tc.name, m)
			}
		}
	}
	// GET is never blocked
	if code, _ := rawDo(t, "GET", ts.URL+"/login.html", map[string]string{"Sec-Fetch-Site": "cross-site"}, ""); code != 200 {
		t.Errorf("cross-site GET = %d", code)
	}
}

func TestHealthzUnauthenticated(t *testing.T) {
	_, st, ts := newTestServer(t)
	code, _ := rawDo(t, "GET", ts.URL+"/healthz", nil, "")
	if code != 200 {
		t.Fatalf("/healthz = %d", code)
	}
	st.Close() // a dead database must turn the probe red
	if code, _ := rawDo(t, "GET", ts.URL+"/healthz", nil, ""); code != 503 {
		t.Fatalf("/healthz with closed DB = %d, want 503", code)
	}
}

func TestParseCookieSecure(t *testing.T) {
	for in, want := range map[string]CookieSecure{
		"": CookieSecureAuto, "auto": CookieSecureAuto, " ALWAYS ": CookieSecureAlways, "never": CookieSecureNever,
	} {
		got, err := ParseCookieSecure(in)
		if err != nil || got != want {
			t.Errorf("ParseCookieSecure(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := ParseCookieSecure("yes"); err == nil {
		t.Error("ParseCookieSecure(\"yes\") accepted an invalid value")
	}
}

// The Secure flag follows FW_COOKIE_SECURE: auto = only for HTTPS requests,
// always = even over plain HTTP, never = even behind a trusted TLS proxy.
// The logout cookie follows the same rule, and HSTS stays tied to real HTTPS.
func TestCookieSecureModes(t *testing.T) {
	srv, _, ts := newTestServer(t)
	login := func(proto string) (secure bool, hsts string) {
		req, _ := http.NewRequest("POST", ts.URL+"/api/login", strings.NewReader(`{"name":"admin","password":"test-password-123"}`))
		req.Header.Set("Content-Type", "application/json")
		if proto != "" {
			req.Header.Set("X-Forwarded-Proto", proto)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		for _, c := range resp.Cookies() {
			if c.Name == sessionCookie {
				return c.Secure, resp.Header.Get("Strict-Transport-Security")
			}
		}
		t.Fatal("no session cookie")
		return
	}
	proxy := []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	for _, tc := range []struct {
		mode    CookieSecure
		trusted []netip.Prefix
		proto   string
		secure  bool
		hsts    bool
	}{
		{CookieSecureAuto, nil, "", false, false},
		{CookieSecureAuto, nil, "https", false, false},
		{CookieSecureAuto, proxy, "https", true, true},
		{CookieSecureAuto, proxy, "http", false, false},
		{CookieSecureAlways, nil, "", true, false},
		{CookieSecureAlways, proxy, "http", true, false},
		{CookieSecureNever, nil, "", false, false},
		{CookieSecureNever, proxy, "https", false, true},
	} {
		srv.SetCookieSecure(tc.mode)
		srv.SetTrustedProxies(tc.trusted)
		secure, hsts := login(tc.proto)
		if secure != tc.secure || (hsts != "") != tc.hsts {
			t.Errorf("mode=%s trusted=%v proto=%q: Secure=%v HSTS=%q; want Secure=%v HSTS=%v",
				tc.mode, len(tc.trusted) > 0, tc.proto, secure, hsts, tc.secure, tc.hsts)
		}
	}
}
