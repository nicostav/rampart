package server

import (
	"sync"
	"testing"
	"time"
)

// Parallel attempts must be counted before any of them finishes hashing.
func TestLimiterTakeIsAtomic(t *testing.T) {
	rl := newRateLimiter(10, time.Minute)
	var wg sync.WaitGroup
	var mu sync.Mutex
	granted := 0
	for range 200 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if rl.take("ip:1.2.3.4") {
				mu.Lock()
				granted++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if granted != 10 {
		t.Fatalf("granted %d attempts, want exactly 10", granted)
	}
}

func TestLimiterRefund(t *testing.T) {
	rl := newRateLimiter(2, time.Minute)
	rl.take("k")
	rl.take("k")
	if rl.take("k") {
		t.Fatal("third attempt should be blocked")
	}
	rl.refund("k")
	if !rl.take("k") {
		t.Fatal("refund should free one slot")
	}
}

func TestScryptSlotsBound(t *testing.T) {
	for range cap(scryptSlots) {
		if !acquireScrypt(t.Context()) {
			t.Fatal("slot should be free")
		}
	}
	ctx := t.Context()
	done := make(chan bool, 1)
	go func() { done <- acquireScrypt(ctx) }()
	select {
	case <-done:
		t.Fatal("acquired beyond the cap")
	case <-time.After(100 * time.Millisecond):
	}
	for range cap(scryptSlots) {
		releaseScrypt()
	}
	if !<-done {
		t.Fatal("waiter should get a slot once one is released")
	}
	releaseScrypt()
}
