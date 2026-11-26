package server

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func reqFrom(remote string, xff ...string) *http.Request {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = remote
	for _, v := range xff {
		r.Header.Add("X-Forwarded-For", v)
	}
	return r
}

func TestClientIP(t *testing.T) {
	trusted, err := ParseTrustedProxies("172.16.0.0/12, 10.0.0.5")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name    string
		trusted bool
		r       *http.Request
		want    string
	}{
		{"no proxies configured: header ignored", false, reqFrom("203.0.113.9:5555", "1.2.3.4"), "203.0.113.9"},
		{"untrusted peer: header ignored", true, reqFrom("203.0.113.9:5555", "1.2.3.4"), "203.0.113.9"},
		{"trusted peer: client from header", true, reqFrom("172.18.0.2:5555", "198.51.100.7"), "198.51.100.7"},
		{"spoofed left-most entry is not used", true, reqFrom("172.18.0.2:5555", "6.6.6.6, 198.51.100.7"), "198.51.100.7"},
		{"trusted hops in the chain are skipped", true, reqFrom("172.18.0.2:5555", "198.51.100.7, 10.0.0.5"), "198.51.100.7"},
		{"multiple header lines are joined", true, reqFrom("172.18.0.2:5555", "6.6.6.6", "198.51.100.7"), "198.51.100.7"},
		{"trusted peer without header: peer", true, reqFrom("172.18.0.2:5555"), "172.18.0.2"},
		{"garbage hop: fall back to peer", true, reqFrom("172.18.0.2:5555", "not-an-ip"), "172.18.0.2"},
		{"ipv6 client", true, reqFrom("10.0.0.5:1", "2001:db8::1"), "2001:db8::1"},
	}
	for _, c := range cases {
		s := &Server{}
		if c.trusted {
			s.SetTrustedProxies(trusted)
		}
		if got := s.clientIP(c.r); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestParseTrustedProxies(t *testing.T) {
	if p, err := ParseTrustedProxies(""); err != nil || len(p) != 0 {
		t.Fatalf("empty = %v, %v", p, err)
	}
	if _, err := ParseTrustedProxies("10.0.0.0/8,nonsense"); err == nil {
		t.Fatal("expected an error for an invalid entry")
	}
}

// Regression: rotating X-Forwarded-For must not reset the login rate limit.
func TestLoginRateLimitIgnoresSpoofedForwardedFor(t *testing.T) {
	_, _, ts := newTestServer(t)
	post := func(xff string) int {
		req, _ := http.NewRequest("POST", ts.URL+"/api/login",
			strings.NewReader(`{"name":"admin","password":"wrong-wrong"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Forwarded-For", xff)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	for i := 0; i < 10; i++ {
		if code := post(fmt.Sprintf("198.51.100.%d", i)); code != http.StatusUnauthorized {
			t.Fatalf("attempt %d = %d, want 401", i, code)
		}
	}
	if code := post("198.51.100.250"); code != http.StatusTooManyRequests {
		t.Fatalf("11th attempt with a fresh spoofed IP = %d, want 429", code)
	}
}
