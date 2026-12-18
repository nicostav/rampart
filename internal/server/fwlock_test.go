package server

import (
	"encoding/json"
	"net/http"
	"os"
	"sync"
	"testing"
	"time"
)

func lockCount(s *Server) int {
	s.fwLocksMu.Lock()
	defer s.fwLocksMu.Unlock()
	return len(s.fwLocks)
}

// The lock table must not keep an entry per firewall ever locked, and the
// lock must still exclude while entries come and go.
func TestLockFWPrunesEntries(t *testing.T) {
	srv, _, _ := newTestServer(t)
	for i := 0; i < 100; i++ {
		srv.lockFW("fw" + string(rune('a'+i%26)))()
	}
	if n := lockCount(srv); n != 0 {
		t.Fatalf("%d lock entries left after unlock, want 0", n)
	}

	// parallel use of one id: never two holders at once, entry gone at the end
	var wg sync.WaitGroup
	holders, maxHolders := 0, 0
	var mu sync.Mutex
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			unlock := srv.lockFW("same")
			mu.Lock()
			holders++
			maxHolders = max(maxHolders, holders)
			mu.Unlock()
			time.Sleep(time.Millisecond)
			mu.Lock()
			holders--
			mu.Unlock()
			unlock()
		}()
	}
	wg.Wait()
	if maxHolders != 1 {
		t.Fatalf("up to %d holders at once, want 1", maxHolders)
	}
	if n := lockCount(srv); n != 0 {
		t.Fatalf("%d lock entries left, want 0", n)
	}
}

// An upload that waited for the lock while the firewall was deleted must fail
// with 404 and must not recreate the upload directory of the deleted firewall.
func TestUploadAfterDeleteLeavesNothingBehind(t *testing.T) {
	srv, st, ts := newTestServer(t)
	c := &client{t: t, base: ts.URL, jar: map[string]string{}}
	c.do("POST", "/api/login", map[string]string{"name": "admin", "password": "test-password-123"}, "")
	_, raw, _ := c.do("POST", "/api/firewalls", map[string]string{"name": "HQ"}, "")
	var fw firewallJSON
	json.Unmarshal(raw, &fw)

	type result struct {
		code int
		body []byte
	}
	run := func(f func() (int, []byte)) <-chan result {
		ch := make(chan result, 1)
		go func() { code, b := f(); ch <- result{code, b} }()
		return ch
	}

	unlock := srv.lockFW(fw.ID) // stand-in for a delete in progress
	up := run(func() (int, []byte) {
		return c.uploadMany(t, fw.ID, []uploadPart{{"cfg.rsc", "# x\n"}})
	})
	patch := run(func() (int, []byte) {
		code, b, _ := c.do("PATCH", "/api/firewalls/"+fw.ID, map[string]string{"name": "renamed"}, "")
		return code, b
	})
	time.Sleep(100 * time.Millisecond) // both requests are now waiting for the lock
	if err := st.DeleteFirewall(fw.ID); err != nil {
		t.Fatal(err)
	}
	unlock()

	for name, ch := range map[string]<-chan result{"upload": up, "patch": patch} {
		r := <-ch
		if r.code != http.StatusNotFound {
			t.Errorf("%s after delete = %d %s, want 404", name, r.code, r.body)
		}
	}
	if _, err := os.Stat(st.uploadDir(fw.ID)); !os.IsNotExist(err) {
		t.Errorf("upload dir of the deleted firewall exists again (stat err: %v)", err)
	}
	if n := lockCount(srv); n != 0 {
		t.Errorf("%d lock entries left, want 0", n)
	}
}
