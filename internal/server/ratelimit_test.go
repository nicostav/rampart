package server

import (
	"fmt"
	"net/http"
	"testing"
	"time"
)

func TestLimiterBoundedAndSwept(t *testing.T) {
	rl := newRateLimiter(3, 50*time.Millisecond)
	rl.maxKeys = 100
	for i := 0; i < 1000; i++ {
		rl.fail(fmt.Sprintf("ip:%d", i))
	}
	if n := len(rl.fails); n > 100 {
		t.Fatalf("limiter holds %d keys, cap is 100", n)
	}
	time.Sleep(60 * time.Millisecond)
	if !rl.allow("ip:x") {
		t.Fatal("unknown key must be allowed")
	}
	rl.sweep(time.Now(), true)
	if n := len(rl.fails); n != 0 {
		t.Fatalf("expired keys not removed: %d left", n)
	}
	// allow() on an unknown key must not create an entry
	rl.allow("ip:y")
	if len(rl.fails) != 0 {
		t.Fatal("allow() created an entry")
	}
}

func TestLimiterBlocksAfterMax(t *testing.T) {
	rl := newRateLimiter(2, time.Minute)
	rl.fail("k")
	rl.fail("k")
	rl.fail("k")
	if rl.allow("k") {
		t.Fatal("expected block after max failures")
	}
	if len(rl.fails["k"]) != 2 {
		t.Fatalf("failure list grew past max: %d", len(rl.fails["k"]))
	}
}

func TestLoginPerUserThrottleAcrossIPs(t *testing.T) {
	srv, _, ts := newTestServer(t)
	srv.limiter = newRateLimiter(1000, time.Minute) // isolate the per-user limiter
	c := &client{t: t, base: ts.URL, jar: map[string]string{}}
	bad := map[string]string{"name": "admin", "password": "wrong"}
	var last int
	// Vary case/whitespace to prove the username key is normalised.
	names := []string{"admin", " admin", "ADMIN", "Admin "}
	for i := 0; i < 40; i++ {
		bad["name"] = names[i%len(names)]
		last, _, _ = c.do("POST", "/api/login", bad, "")
		if last == http.StatusTooManyRequests {
			return
		}
	}
	t.Fatalf("never throttled, last status %d", last)
}

func TestLoginTrimsName(t *testing.T) {
	_, _, ts := newTestServer(t)
	c := &client{t: t, base: ts.URL, jar: map[string]string{}}
	code, _, _ := c.do("POST", "/api/login", map[string]string{"name": "  admin  ", "password": "test-password-123"}, "")
	if code != http.StatusOK {
		t.Fatalf("login with padded name = %d", code)
	}
}

func TestTruncateUTF8(t *testing.T) {
	if got := truncate("aé", 2); got != "a" {
		t.Fatalf("got %q", got)
	}
	if got := truncate("abc", 5); got != "abc" {
		t.Fatalf("got %q", got)
	}
}
