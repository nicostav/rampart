package server

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// setLimits lowers the storage quotas for one test.
func setLimits(t *testing.T, file, files, bytes, fws int) {
	t.Helper()
	of, ofs, ob, ofw := maxFileBytes, maxFilesPerFirewall, maxBytesPerFirewall, maxFirewallsPerUser
	maxFileBytes, maxFilesPerFirewall, maxBytesPerFirewall, maxFirewallsPerUser = file, files, bytes, fws
	t.Cleanup(func() { maxFileBytes, maxFilesPerFirewall, maxBytesPerFirewall, maxFirewallsPerUser = of, ofs, ob, ofw })
}

func TestUploadFileSizeLimit(t *testing.T) {
	setLimits(t, 100, 50, 1<<20, 100)
	st, c, id := loggedInFirewall(t)
	if code, raw := c.uploadMany(t, id, []uploadPart{{"cfg.rsc", "OLD"}}); code != 200 {
		t.Fatalf("small upload = %d %s", code, raw)
	}
	code, raw := c.uploadMany(t, id, []uploadPart{{"cfg.rsc", strings.Repeat("x", 101)}})
	if code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized file = %d %s, want 413", code, raw)
	}
	// nothing was stored or damaged
	if got, _ := os.ReadFile(filepath.Join(st.uploadDir(id), "cfg.rsc")); string(got) != "OLD" {
		t.Fatalf("existing file changed: %q", got)
	}
	if left := tempLeftovers(t, st.uploadDir(id)); len(left) != 0 {
		t.Fatalf("temp files left behind: %v", left)
	}
	// exactly at the limit is fine
	if code, raw := c.uploadMany(t, id, []uploadPart{{"cfg.rsc", strings.Repeat("x", 100)}}); code != 200 {
		t.Fatalf("file of exactly the limit = %d %s", code, raw)
	}
}

func TestUploadFileCountQuota(t *testing.T) {
	setLimits(t, 1<<20, 3, 1<<20, 100)
	_, c, id := loggedInFirewall(t)
	for _, n := range []string{"a.rsc", "b.rsc", "c.rsc"} {
		if code, raw := c.uploadMany(t, id, []uploadPart{{n, "x"}}); code != 200 {
			t.Fatalf("upload %s = %d %s", n, code, raw)
		}
	}
	if code, _ := c.uploadMany(t, id, []uploadPart{{"d.rsc", "x"}}); code != http.StatusTooManyRequests {
		t.Fatalf("4th file = %d, want 429", code)
	}
	// replacing an existing name does not add a file
	if code, raw := c.uploadMany(t, id, []uploadPart{{"a.rsc", "y"}}); code != 200 {
		t.Fatalf("replace = %d %s", code, raw)
	}
}

func TestUploadByteQuota(t *testing.T) {
	setLimits(t, 80, 50, 100, 100)
	_, c, id := loggedInFirewall(t)
	if code, raw := c.uploadMany(t, id, []uploadPart{{"a.rsc", strings.Repeat("x", 60)}}); code != 200 {
		t.Fatalf("first = %d %s", code, raw)
	}
	if code, _ := c.uploadMany(t, id, []uploadPart{{"b.rsc", strings.Repeat("x", 60)}}); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("second file over the firewall quota = %d, want 413", code)
	}
	// replacing a.rsc frees its old bytes first: 80 fits, 81 does not
	if code, raw := c.uploadMany(t, id, []uploadPart{{"a.rsc", strings.Repeat("y", 80)}}); code != 200 {
		t.Fatalf("replace within quota = %d %s", code, raw)
	}
}

func TestFirewallQuotaPerUser(t *testing.T) {
	setLimits(t, 1<<20, 50, 1<<20, 2)
	_, st, ts := newTestServer(t)
	hash, _ := HashPassword("bob-password-1")
	st.CreateUser("bob", hash, false)
	bob := &client{t: t, base: ts.URL, jar: map[string]string{}}
	bob.do("POST", "/api/login", map[string]string{"name": "bob", "password": "bob-password-1"}, "")
	for i, want := range []int{http.StatusCreated, http.StatusCreated, http.StatusTooManyRequests} {
		if code, _, _ := bob.do("POST", "/api/firewalls", map[string]string{"name": "fw"}, ""); code != want {
			t.Fatalf("bob firewall #%d = %d, want %d", i+1, code, want)
		}
	}
	admin := &client{t: t, base: ts.URL, jar: map[string]string{}}
	admin.do("POST", "/api/login", map[string]string{"name": "admin", "password": "test-password-123"}, "")
	for i := 0; i < 3; i++ {
		if code, _, _ := admin.do("POST", "/api/firewalls", map[string]string{"name": "fw"}, ""); code != http.StatusCreated {
			t.Fatalf("admin firewall #%d = %d (admins are exempt)", i+1, code)
		}
	}
}

// Regression: ParseMultipartForm buffered 32 MB in RAM and spilled the rest to
// os.TempDir(), which does not exist in the scratch image, so uploads between
// 32 and 64 MB failed. Parts are now streamed into the firewall's own directory.
func TestUploadLargeBatchNeedsNoTempDir(t *testing.T) {
	if testing.Short() {
		t.Skip("moves ~34 MB")
	}
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "does-not-exist"))
	_, c, id := loggedInFirewall(t)
	// 2x17 MB > the old 32 MB in-memory limit. Named *.json (counters files) so
	// the upload is not also parsed as a config: this test is about the transfer.
	big := strings.Repeat("a", 17<<20)
	code, raw := c.uploadMany(t, id, []uploadPart{{"one.json", big}, {"two.json", big}})
	if code != 200 {
		t.Fatalf("2x17 MB upload = %d %.200s", code, raw)
	}
	var resp struct {
		Saved []string `json:"saved"`
	}
	json.Unmarshal(raw, &resp)
	if len(resp.Saved) != 2 {
		t.Fatalf("saved = %v", resp.Saved)
	}
}
