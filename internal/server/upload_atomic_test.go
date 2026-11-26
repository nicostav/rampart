package server

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type uploadPart struct{ name, content string }

func (c *client) uploadMany(t *testing.T, fwID string, parts []uploadPart) (int, []byte) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for _, p := range parts {
		fw, _ := mw.CreateFormFile("files", p.name)
		fw.Write([]byte(p.content))
	}
	mw.Close()
	code, raw, _ := c.do("POST", "/api/firewalls/"+fwID+"/upload", buf.Bytes(), mw.FormDataContentType())
	return code, raw
}

func loggedInFirewall(t *testing.T) (*Store, *client, string) {
	t.Helper()
	_, st, ts := newTestServer(t)
	c := &client{t: t, base: ts.URL, jar: map[string]string{}}
	c.do("POST", "/api/login", map[string]string{"name": "admin", "password": "test-password-123"}, "")
	_, raw, _ := c.do("POST", "/api/firewalls", map[string]string{"name": "HQ"}, "")
	var fw firewallJSON
	json.Unmarshal(raw, &fw)
	return st, c, fw.ID
}

func tempLeftovers(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".upload-") {
			out = append(out, e.Name())
		}
	}
	return out
}

// Regression: a batch failing at file N used to return early after files 1..N-1
// were already stored, with no audit entry, no cache invalidation and no
// active-file update.
func TestUploadPartialBatchIsRecorded(t *testing.T) {
	st, c, id := loggedInFirewall(t)
	sample, _ := os.ReadFile("../../testdata/samples/mt_hq.rsc")

	// make the second file's destination impossible: a directory of that name
	if err := os.MkdirAll(filepath.Join(st.uploadDir(id), "blocked.rsc"), 0o755); err != nil {
		t.Fatal(err)
	}
	// prime the cache with "no config yet" so a missing invalidation is visible
	if code, _, _ := c.do("GET", "/api/firewalls/"+id+"/data", nil, ""); code != http.StatusUnprocessableEntity {
		t.Fatalf("data before upload = %d, want 422", code)
	}

	code, raw := c.uploadMany(t, id, []uploadPart{{"good.rsc", string(sample)}, {"blocked.rsc", "x"}})
	if code != http.StatusInternalServerError {
		t.Fatalf("upload = %d %s, want 500", code, raw)
	}
	var resp struct {
		Error string   `json:"error"`
		Saved []string `json:"saved"`
	}
	json.Unmarshal(raw, &resp)
	if len(resp.Saved) != 1 || resp.Saved[0] != "good.rsc" || resp.Error == "" {
		t.Fatalf("response = %s", raw)
	}
	if strings.Contains(resp.Error, st.DataDir) {
		t.Fatalf("error leaks a filesystem path: %s", resp.Error)
	}
	// the saved file is stored, listed, active, parsed (cache was invalidated), audited
	if _, err := os.Stat(filepath.Join(st.uploadDir(id), "good.rsc")); err != nil {
		t.Fatalf("good.rsc not stored: %v", err)
	}
	_, raw, _ = c.do("GET", "/api/firewalls/"+id, nil, "")
	var fw firewallJSON
	json.Unmarshal(raw, &fw)
	if fw.ActiveFile != "good.rsc" || fw.FilesLen != 1 {
		t.Fatalf("firewall after partial batch = %+v", fw)
	}
	if code, raw, _ := c.do("GET", "/api/firewalls/"+id+"/data", nil, ""); code != 200 {
		t.Fatalf("data after partial batch = %d %s (stale cache?)", code, raw)
	}
	var audited int
	if err := st.db.QueryRow("SELECT COUNT(*) FROM audit WHERE action = 'upload' AND detail LIKE ?", "%good.rsc%").Scan(&audited); err != nil || audited != 1 {
		t.Fatalf("upload audit entries = %d (%v), want 1", audited, err)
	}
	if left := tempLeftovers(t, st.uploadDir(id)); len(left) != 0 {
		t.Fatalf("temp files left behind: %v", left)
	}
}

// Concurrent uploads of the same name must leave exactly one complete version.
func TestUploadSameNameConcurrentIsNeverMixed(t *testing.T) {
	st, c, id := loggedInFirewall(t)
	const size = 1 << 20
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c2 := &client{t: t, base: c.base, jar: map[string]string{"fw_session": c.jar["fw_session"]}}
			content := strings.Repeat(string(rune('a'+i)), size) // each upload is one repeated letter
			c2.uploadMany(t, id, []uploadPart{{"cfg.rsc", content}})
		}()
	}
	wg.Wait()
	got, err := os.ReadFile(filepath.Join(st.uploadDir(id), "cfg.rsc"))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != size || bytes.Count(got, got[:1]) != size {
		t.Fatalf("file is a mix of uploads (len %d)", len(got))
	}
	if left := tempLeftovers(t, st.uploadDir(id)); len(left) != 0 {
		t.Fatalf("temp files left behind: %v", left)
	}
	files, _ := st.ListFiles(id)
	if len(files) != 1 || files[0].Size != size {
		t.Fatalf("DB rows = %+v", files)
	}
}

// A new upload of an existing name replaces it only once complete; the old
// content must survive anything that fails before the rename.
func TestSaveUploadKeepsOldFileOnFailure(t *testing.T) {
	st, c, id := loggedInFirewall(t)
	if code, raw := c.uploadMany(t, id, []uploadPart{{"cfg.rsc", "OLD CONTENT"}}); code != 200 {
		t.Fatalf("first upload = %d %s", code, raw)
	}
	// block the temp file creation: make the directory unwritable (skipped when
	// running as root, where permissions are not enforced)
	dir := st.uploadDir(id)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0o755) })
	if os.Geteuid() == 0 {
		t.Skip("permissions are not enforced for root")
	}
	code, _ := c.uploadMany(t, id, []uploadPart{{"cfg.rsc", "NEW CONTENT"}})
	if code != http.StatusInternalServerError {
		t.Fatalf("upload into a read-only dir = %d, want 500", code)
	}
	got, err := os.ReadFile(filepath.Join(dir, "cfg.rsc"))
	if err != nil || string(got) != "OLD CONTENT" {
		t.Fatalf("previous file damaged: %q, %v", got, err)
	}
}
