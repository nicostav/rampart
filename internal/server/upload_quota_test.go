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
	of, ofs, ob, ofw := maxFileBytes, maxFilesPerFirewall, maxBytesPerFirewall, maxFirewallsPerTenant
	maxFileBytes, maxFilesPerFirewall, maxBytesPerFirewall, maxFirewallsPerTenant = file, files, bytes, fws
	t.Cleanup(func() {
		maxFileBytes, maxFilesPerFirewall, maxBytesPerFirewall, maxFirewallsPerTenant = of, ofs, ob, ofw
	})
}

// rsc returns a parseable RouterOS config of exactly n bytes (n >= 54): uploads that
// do not parse are refused once a firewall has a working config.
func rsc(n int) string {
	const head = "/system identity\n/interface list\n/ip firewall filter\n#"
	return head + strings.Repeat("x", n-len(head))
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
	if code, raw := c.uploadMany(t, id, []uploadPart{{"cfg.rsc", rsc(100)}}); code != 200 {
		t.Fatalf("file of exactly the limit = %d %s", code, raw)
	}
}

func TestUploadFileCountQuota(t *testing.T) {
	setLimits(t, 1<<20, 3, 1<<20, 100)
	_, c, id := loggedInFirewall(t)
	for _, n := range []string{"a.rsc", "b.rsc", "c.rsc"} {
		if code, raw := c.uploadMany(t, id, []uploadPart{{n, rsc(60)}}); code != 200 {
			t.Fatalf("upload %s = %d %s", n, code, raw)
		}
	}
	if code, _ := c.uploadMany(t, id, []uploadPart{{"d.rsc", rsc(60)}}); code != http.StatusTooManyRequests {
		t.Fatalf("4th file = %d, want 429", code)
	}
	// replacing an existing name does not add a file
	if code, raw := c.uploadMany(t, id, []uploadPart{{"a.rsc", rsc(60)}}); code != 200 {
		t.Fatalf("replace = %d %s", code, raw)
	}
}

func TestUploadByteQuota(t *testing.T) {
	setLimits(t, 80, 50, 100, 100)
	_, c, id := loggedInFirewall(t)
	if code, raw := c.uploadMany(t, id, []uploadPart{{"a.rsc", rsc(60)}}); code != 200 {
		t.Fatalf("first = %d %s", code, raw)
	}
	if code, _ := c.uploadMany(t, id, []uploadPart{{"b.rsc", strings.Repeat("x", 60)}}); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("second file over the firewall quota = %d, want 413", code)
	}
	// replacing a.rsc frees its old bytes first: 80 fits, 81 does not
	if code, raw := c.uploadMany(t, id, []uploadPart{{"a.rsc", rsc(80)}}); code != 200 {
		t.Fatalf("replace within quota = %d %s", code, raw)
	}
}

// The firewall quota is per tenant: shared by its members, independent of other tenants.
func TestFirewallQuotaPerTenant(t *testing.T) {
	setLimits(t, 1<<20, 50, 1<<20, 2)
	_, st, ts := newTestServer(t)
	hash, _ := HashPassword("bob-password-1")
	bobU, _ := st.CreateUser("bob", hash, false)
	carolU, _ := st.CreateUser("carol", hash, false)
	tn, _ := st.CreateTenant("team")
	st.SetMember(tn.ID, bobU.ID, RoleTenantAdmin)
	st.SetMember(tn.ID, carolU.ID, RoleEditor)
	login := func(name string) *client {
		c := &client{t: t, base: ts.URL, jar: map[string]string{}}
		c.do("POST", "/api/login", map[string]string{"name": name, "password": "bob-password-1"}, "")
		return c
	}
	bob, carol := login("bob"), login("carol")
	for i, want := range []int{http.StatusCreated, http.StatusCreated, http.StatusTooManyRequests} {
		if code, _, _ := bob.do("POST", "/api/firewalls", map[string]string{"name": "fw"}, ""); code != want {
			t.Fatalf("bob firewall #%d = %d, want %d", i+1, code, want)
		}
	}
	if code, _, _ := carol.do("POST", "/api/firewalls", map[string]string{"name": "fw"}, ""); code != http.StatusTooManyRequests {
		t.Fatalf("carol (same tenant) = %d, want 429: the quota is shared", code)
	}
	// another tenant has its own budget
	admin := &client{t: t, base: ts.URL, jar: map[string]string{}}
	admin.do("POST", "/api/login", map[string]string{"name": "admin", "password": "test-password-123"}, "")
	for i, want := range []int{http.StatusCreated, http.StatusCreated, http.StatusTooManyRequests} {
		if code, _, _ := admin.do("POST", "/api/firewalls", map[string]string{"name": "fw"}, ""); code != want {
			t.Fatalf("admin firewall #%d = %d, want %d", i+1, code, want)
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

// A file that does not parse must not replace a working config: the batch is
// rolled back, replaced files are restored, the active file stays.
func TestUploadRejectedWhenItDoesNotParse(t *testing.T) {
	st, c, _ := loggedInFirewall(t)
	_, raw, _ := c.do("POST", "/api/firewalls", map[string]string{"name": "PF", "vendor": "pfsense"}, "")
	var fwj firewallJSON
	json.Unmarshal(raw, &fwj)
	id := fwj.ID
	goodB, err := os.ReadFile("../../testdata/samples/pf_hq.xml")
	if err != nil {
		t.Fatal(err)
	}
	good, bad := string(goodB), "<pfsense><unclosed"
	if code, raw := c.uploadMany(t, id, []uploadPart{{"cfg.xml", good}}); code != 200 {
		t.Fatalf("good upload = %d %s", code, raw)
	}
	// a new, unparseable file
	if code, raw := c.uploadMany(t, id, []uploadPart{{"junk.xml", bad}}); code != http.StatusUnprocessableEntity {
		t.Fatalf("junk = %d %s, want 422", code, raw)
	}
	var n int
	st.db.QueryRow("SELECT COUNT(*) FROM audit WHERE action = 'upload-rejected' AND detail LIKE ?", id+"%").Scan(&n)
	if n != 1 {
		t.Errorf("upload-rejected audit rows = %d, want 1 (with the reason)", n)
	}
	if _, err := os.Stat(filepath.Join(st.uploadDir(id), "junk.xml")); err == nil {
		t.Error("rejected file left on disk")
	}
	// the same name as the working file: old content must come back
	if code, raw := c.uploadMany(t, id, []uploadPart{{"cfg.xml", bad}}); code != http.StatusUnprocessableEntity {
		t.Fatalf("overwrite with junk = %d %s, want 422", code, raw)
	}
	if got, _ := os.ReadFile(filepath.Join(st.uploadDir(id), "cfg.xml")); string(got) != good {
		t.Fatalf("working config damaged: %.40q", got)
	}
	files, _ := st.ListFiles(id)
	if len(files) != 1 || files[0].Name != "cfg.xml" || files[0].Size != int64(len(good)) {
		t.Fatalf("files after rejects = %+v", files)
	}
	if fw, _ := st.GetFirewall(id); fw.ActiveFile != "cfg.xml" {
		t.Errorf("active = %q", fw.ActiveFile)
	}
	if left := tempLeftovers(t, st.uploadDir(id)); len(left) != 0 {
		t.Errorf("temp files left: %v", left)
	}
	// a parseable replacement still works
	if code, raw := c.uploadMany(t, id, []uploadPart{{"cfg.xml", good + "\n"}}); code != 200 {
		t.Fatalf("good replacement = %d %s", code, raw)
	}
}

// The first upload of a firewall is kept even when it does not parse, so the
// error can be seen and fixed (nothing is there to protect).
func TestFirstUploadKeptWhenItDoesNotParse(t *testing.T) {
	st, c, id := loggedInFirewall(t)
	code, raw := c.uploadMany(t, id, []uploadPart{{"cfg.rsc", "garbage"}})
	if code != 200 || !strings.Contains(string(raw), `"ok":false`) {
		t.Fatalf("first junk upload = %d %s", code, raw)
	}
	if files, _ := st.ListFiles(id); len(files) != 1 {
		t.Fatalf("files = %+v", files)
	}
	var n int
	st.db.QueryRow("SELECT COUNT(*) FROM audit WHERE action = 'upload-parse-error' AND detail LIKE ?", id+"%cfg.rsc%").Scan(&n)
	if n != 1 {
		t.Errorf("upload-parse-error audit rows = %d, want 1", n)
	}
}

// A config of another vendor parses as an "empty" export for the lenient
// parsers, so the vendor mismatch must be caught explicitly.
func TestUploadOfAnotherVendorIsRejected(t *testing.T) {
	_, c, id := loggedInFirewall(t)
	if code, raw := c.uploadMany(t, id, []uploadPart{{"cfg.rsc", rsc(100)}}); code != 200 {
		t.Fatalf("mikrotik upload = %d %s", code, raw)
	}
	xml, err := os.ReadFile("../../testdata/samples/opnsense_branch.xml")
	if err != nil {
		t.Fatal(err)
	}
	code, raw := c.uploadMany(t, id, []uploadPart{{"other.xml", string(xml)}})
	if code != http.StatusUnprocessableEntity || !strings.Contains(string(raw), "looks like opnsense") {
		t.Fatalf("opnsense on mikrotik = %d %s, want 422 with the reason", code, raw)
	}
}
