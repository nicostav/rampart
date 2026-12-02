package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/scrypt"
)

// Password hashing: scrypt (x/crypto), stored as "scrypt$N$r$p$salt$hash" (hex).

// scryptN is the scrypt CPU/memory cost for new hashes (32 MiB at r=8). Only
// the test binary lowers it (see main_test.go): verifyPassword reads N from
// the stored hash, so hashes of any cost keep verifying.
var scryptN = productionScryptN

const productionScryptN = 1 << 15

// HashPassword hashes a password with scrypt (exported for init-admin).
func HashPassword(pw string) (string, error) {
	return hashPassword(pw)
}

func hashPassword(pw string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	dk, err := scrypt.Key([]byte(pw), salt, scryptN, 8, 1, 32)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("scrypt$%d$%d$%d$%s$%s", scryptN, 8, 1, hex.EncodeToString(salt), hex.EncodeToString(dk)), nil
}

// scryptSlots bounds concurrent scrypt runs (about 32 MiB each), so a burst of
// unauthenticated logins cannot exhaust the container's memory.
var scryptSlots = make(chan struct{}, 4)

const scryptWait = 5 * time.Second

// acquireScrypt waits for a free slot; false means the server is too busy or
// the client went away. Call releaseScrypt after the hash work.
func acquireScrypt(ctx context.Context) bool {
	select {
	case scryptSlots <- struct{}{}:
		return true
	default:
	}
	t := time.NewTimer(scryptWait)
	defer t.Stop()
	select {
	case scryptSlots <- struct{}{}:
		return true
	case <-t.C:
		return false
	case <-ctx.Done():
		return false
	}
}

func releaseScrypt() { <-scryptSlots }

func verifyPassword(pw, stored string) bool {
	parts := strings.Split(stored, "$")
	if len(parts) != 6 || parts[0] != "scrypt" {
		return false
	}
	n, err1 := strconv.Atoi(parts[1])
	r, err2 := strconv.Atoi(parts[2])
	p, err3 := strconv.Atoi(parts[3])
	if err1 != nil || err2 != nil || err3 != nil {
		return false
	}
	salt, err1 := hex.DecodeString(parts[4])
	want, err2 := hex.DecodeString(parts[5])
	if err1 != nil || err2 != nil {
		return false
	}
	dk, err := scrypt.Key([]byte(pw), salt, n, r, p, len(want))
	if err != nil {
		return false
	}
	return subtleEqual(dk, want)
}

func subtleEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var v byte
	for i := range a {
		v |= a[i] ^ b[i]
	}
	return v == 0
}

// ---- sessions ----

const sessionCookie = "fw_session"
const sessionTTL = 7 * 24 * time.Hour

func newToken() (string, string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	tok := hex.EncodeToString(b)
	sum := sha256.Sum256([]byte(tok))
	return tok, hex.EncodeToString(sum[:]), nil
}

// ---- login rate limiting (per client IP and per username) ----

// maxLimiterKeys bounds the limiter's memory: spoofed or rotating IPs and
// random usernames can otherwise add one entry per request.
const maxLimiterKeys = 10000

type rateLimiter struct {
	mu      sync.Mutex
	fails   map[string][]time.Time
	max     int
	window  time.Duration
	maxKeys int
	sweepAt time.Time
}

func newRateLimiter(max int, window time.Duration) *rateLimiter {
	return &rateLimiter{fails: map[string][]time.Time{}, max: max, window: window, maxKeys: maxLimiterKeys}
}

// prune drops expired timestamps for key and deletes the key when empty.
func (rl *rateLimiter) prune(key string, now time.Time) []time.Time {
	fs := rl.fails[key]
	kept := fs[:0]
	for _, t := range fs {
		if now.Sub(t) < rl.window {
			kept = append(kept, t)
		}
	}
	if len(kept) == 0 {
		delete(rl.fails, key)
		return nil
	}
	rl.fails[key] = kept
	return kept
}

// sweep removes every expired key; at most once per window/4.
func (rl *rateLimiter) sweep(now time.Time, force bool) {
	if !force && now.Before(rl.sweepAt) {
		return
	}
	rl.sweepAt = now.Add(rl.window / 4)
	for k := range rl.fails {
		rl.prune(k, now)
	}
}

func (rl *rateLimiter) allow(key string) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	now := time.Now()
	rl.sweep(now, false)
	return len(rl.prune(key, now)) < rl.max
}

// take checks the limit and records an attempt in one step, so parallel
// requests cannot all pass the check before any failure is counted. Callers
// refund the attempt when it turns out to be legitimate.
func (rl *rateLimiter) take(key string) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	now := time.Now()
	rl.sweep(now, false)
	if len(rl.prune(key, now)) >= rl.max {
		return false
	}
	rl.fails[key] = append(rl.fails[key], now)
	return true
}

// refund removes the most recent attempt recorded by take.
func (rl *rateLimiter) refund(key string) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	if fs := rl.fails[key]; len(fs) > 1 {
		rl.fails[key] = fs[:len(fs)-1]
	} else {
		delete(rl.fails, key)
	}
}

func (rl *rateLimiter) fail(key string) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	now := time.Now()
	if _, ok := rl.fails[key]; !ok && len(rl.fails) >= rl.maxKeys {
		rl.sweep(now, true)
		for k := range rl.fails { // still full: evict an arbitrary entry
			if len(rl.fails) < rl.maxKeys {
				break
			}
			delete(rl.fails, k)
		}
	}
	fs := rl.fails[key]
	if len(fs) >= rl.max { // already blocked; no need to grow
		return
	}
	rl.fails[key] = append(fs, now)
}

// limiterUserKey normalizes a login name for per-user throttling.
func limiterUserKey(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	if len(name) > 64 {
		name = name[:64]
	}
	return "user:" + name
}

// dummyHash is verified when the user does not exist so that unknown and
// known names cost the same scrypt work.
var dummyHash, _ = hashPassword("rampart-dummy-password")
