package server

import (
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// cacheFixture creates a store with one MikroTik firewall whose single config
// file is a copy of the given sample.
func cacheFixture(t *testing.T, sample string) (*Store, *Firewall) {
	t.Helper()
	st, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	fw := Firewall{ID: "0123456789abcdef", Name: "HQ", Vendor: "mikrotik", Owner: "admin", Created: now(), ActiveFile: "cfg.rsc"}
	if err := st.CreateFirewall(fw); err != nil {
		t.Fatal(err)
	}
	writeSample(t, st, &fw, sample)
	if err := st.AddFile(fw.ID, "cfg.rsc", 1, "admin"); err != nil {
		t.Fatal(err)
	}
	if err := st.SetActiveFile(fw.ID, "cfg.rsc"); err != nil {
		t.Fatal(err)
	}
	return st, &fw
}

func writeSample(t *testing.T, st *Store, fw *Firewall, sample string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("../../testdata/samples", sample))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(st.uploadDir(fw.ID), "cfg.rsc"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func policyCount(t *testing.T, r *parseResult) int {
	t.Helper()
	if r.err != nil {
		t.Fatalf("parse error: %v", r.err)
	}
	return len(r.top.Sites[0].Policies)
}

// Regression: a parse that started before an invalidate (e.g. it read a file
// that was being replaced) used to store its result afterwards, so the stale
// data stayed cached until the next upload.
func TestParseCacheStaleParseNotCached(t *testing.T) {
	st, fw := cacheFixture(t, "mt_hq.rsc") // 7 policies
	c := newParseCache()

	reached, release := make(chan struct{}), make(chan struct{})
	var first atomic.Bool
	c.afterParse = func() {
		if first.CompareAndSwap(false, true) {
			close(reached)
			<-release // hold the first parse open after it has read the old file
		}
	}
	got := make(chan *parseResult, 1)
	go func() { got <- c.parseFirewall(st, fw) }()
	<-reached

	// the file is replaced and the cache invalidated while the parse is running
	writeSample(t, st, fw, "mt_branch.rsc") // 5 policies
	c.invalidate(fw.ID)
	close(release)

	if n := policyCount(t, <-got); n != 7 {
		t.Fatalf("the in-flight parse should have seen the old file: %d policies", n)
	}
	if n := policyCount(t, c.parseFirewall(st, fw)); n != 5 {
		t.Fatalf("stale result was cached across an invalidate: %d policies, want 5", n)
	}
}

// Concurrent requests for one firewall must share a single parse.
func TestParseCacheSingleflight(t *testing.T) {
	st, fw := cacheFixture(t, "mt_hq.rsc")
	c := newParseCache()
	var parses atomic.Int32
	c.afterParse = func() {
		parses.Add(1)
		time.Sleep(300 * time.Millisecond) // keep the first parse in flight while the others arrive
	}
	var wg sync.WaitGroup
	results := make([]*parseResult, 8)
	for i := range results {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = c.parseFirewall(st, fw)
		}()
	}
	wg.Wait()
	if n := parses.Load(); n != 1 {
		t.Fatalf("%d parses for 8 concurrent requests, want 1", n)
	}
	for _, r := range results {
		if policyCount(t, r) != 7 {
			t.Fatal("wrong result")
		}
	}
	// and the result is cached afterwards
	c.parseFirewall(st, fw)
	if n := parses.Load(); n != 1 {
		t.Fatalf("cached call re-parsed (%d parses)", n)
	}
}

// A parser panic on hostile input must become an error, not hang waiters or
// wedge the in-flight slot.
func TestParseCachePanicBecomesError(t *testing.T) {
	st, fw := cacheFixture(t, "mt_hq.rsc")
	c := newParseCache()
	c.afterParse = func() { panic("boom") }
	r := c.parseFirewall(st, fw)
	if r.err == nil {
		t.Fatal("expected an error result")
	}
	c.invalidate(fw.ID)
	c.afterParse = nil
	if n := policyCount(t, c.parseFirewall(st, fw)); n != 7 {
		t.Fatalf("cache wedged after a panic: %d policies", n)
	}
}

// The parsed site carries the upload date of the active file (subtitle
// fallback for configs without a date of their own) and, for a RouterOS
// export with a header date, that config date as well.
func TestParseResultMetaDates(t *testing.T) {
	st, fw := cacheFixture(t, "mt_hq.rsc") // synthetic sample: no header date
	c := newParseCache()
	r := c.parseFirewall(st, fw)
	if r.err != nil {
		t.Fatal(r.err)
	}
	m := r.top.Sites[0].Meta
	if want := time.Now().UTC().Format("2006-01-02"); m.UploadedAt != want {
		t.Errorf("uploaded_at = %q, want %q", m.UploadedAt, want)
	}
	if m.ConfigDate != "" {
		t.Errorf("config_date = %q, want empty for a file without header date", m.ConfigDate)
	}

	writeSample(t, st, fw, "mikrotik-anon.rsc") // header: "# 2026-11-23 … by RouterOS 7.25"
	c.invalidate(fw.ID)
	r = c.parseFirewall(st, fw)
	if r.err != nil {
		t.Fatal(r.err)
	}
	if got := r.top.Sites[0].Meta.ConfigDate; got != "2026-11-23" {
		t.Errorf("config_date = %q, want 2026-11-23", got)
	}
}

// A busy server answers with an error that is not cached.
func TestParseBusyIsNotCached(t *testing.T) {
	old, oldSlots := parseBudget, parseSlots
	parseBudget = 50 * time.Millisecond
	parseSlots = make(chan struct{}, 1)
	parseSlots <- struct{}{} // occupied, e.g. by an abandoned parse
	t.Cleanup(func() { parseBudget, parseSlots = old, oldSlots })

	c := newParseCache()
	fw := &Firewall{ID: "fw-busy"}
	r := c.parseFirewall(nil, fw)
	if r.err == nil || !r.transient {
		t.Fatalf("want transient busy error, got %+v", r)
	}
	c.mu.Lock()
	_, cached := c.m[fw.ID]
	c.mu.Unlock()
	if cached {
		t.Fatal("busy result was cached")
	}
}
