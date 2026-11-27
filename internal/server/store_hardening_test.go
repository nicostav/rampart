package server

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func openTestStore(t *testing.T) *Store {
	t.Helper()
	st, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func pragma(t *testing.T, st *Store, name string) string {
	t.Helper()
	var v string
	if err := st.db.QueryRow("PRAGMA " + name).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestStorePragmas(t *testing.T) {
	st := openTestStore(t)
	if v := pragma(t, st, "foreign_keys"); v != "1" {
		t.Errorf("foreign_keys = %s", v)
	}
	if v := pragma(t, st, "busy_timeout"); v != "5000" {
		t.Errorf("busy_timeout = %s", v)
	}
	if v := pragma(t, st, "journal_mode"); v != "wal" {
		t.Errorf("journal_mode = %s", v)
	}
}

func TestForeignKeysEnforced(t *testing.T) {
	st := openTestStore(t)
	if err := st.CreateSession("h", 9999, time.Now().Add(time.Hour)); err == nil {
		t.Fatal("session for a nonexistent user was accepted")
	}
	if err := st.AddFile("nope", "x.rsc", 1, "u"); err == nil {
		t.Fatal("file for a nonexistent firewall was accepted")
	}
}

func TestMigrateFromLegacyDB(t *testing.T) {
	dir := t.TempDir()
	// a database from before active_file and before schema_version
	legacy, err := sql.Open("sqlite", filepath.Join(dir, "fw-reviewer.db"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = legacy.Exec(`
CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE NOT NULL, pass_hash TEXT NOT NULL, is_admin INTEGER NOT NULL DEFAULT 0, created TEXT NOT NULL);
CREATE TABLE sessions (token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), expires TEXT NOT NULL);
CREATE TABLE firewalls (id TEXT PRIMARY KEY, name TEXT NOT NULL, vendor TEXT NOT NULL DEFAULT 'auto', owner TEXT NOT NULL, created TEXT NOT NULL);
CREATE TABLE files (firewall_id TEXT NOT NULL REFERENCES firewalls(id) ON DELETE CASCADE, name TEXT NOT NULL, size INTEGER NOT NULL, uploaded_by TEXT NOT NULL, uploaded_at TEXT NOT NULL, PRIMARY KEY (firewall_id, name));
CREATE TABLE audit (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, user TEXT NOT NULL, action TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '');
INSERT INTO firewalls(id,name,vendor,owner,created) VALUES ('fw1','HQ','mikrotik','admin','2024-01-01T00:00:00Z');`)
	if err != nil {
		t.Fatal(err)
	}
	legacy.Close()

	for i := 0; i < 2; i++ { // second open: migrations must be idempotent
		st, err := OpenStore(dir)
		if err != nil {
			t.Fatalf("open #%d: %v", i+1, err)
		}
		fw, err := st.GetFirewall("fw1")
		if err != nil || fw == nil || fw.Name != "HQ" || fw.ActiveFile != "" {
			t.Fatalf("legacy firewall lost or wrong: %+v %v", fw, err)
		}
		var v int
		st.db.QueryRow("SELECT version FROM schema_version").Scan(&v)
		if v != len(migrations) {
			t.Errorf("schema_version = %d, want %d", v, len(migrations))
		}
		var n int
		st.db.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name LIKE 'idx_%'").Scan(&n)
		if n != 7 { // 4 baseline + memberships(user), firewalls(tenant), audit(tenant)
			t.Errorf("indexes = %d, want 7", n)
		}
		st.Close()
	}
}

func TestOpenRejectsNewerSchema(t *testing.T) {
	dir := t.TempDir()
	st, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	st.db.Exec("UPDATE schema_version SET version = 999")
	st.Close()
	if _, err := OpenStore(dir); err == nil || !strings.Contains(err.Error(), "newer") {
		t.Fatalf("expected a newer-schema error, got %v", err)
	}
}

func TestHousekeeping(t *testing.T) {
	st := openTestStore(t)
	u, err := st.CreateUser("bob", "h", false)
	if err != nil {
		t.Fatal(err)
	}
	st.CreateSession("expired", u.ID, time.Now().Add(-time.Hour))
	st.CreateSession("valid", u.ID, time.Now().Add(time.Hour))

	oldRows, oldAge := auditMaxRows, auditMaxAge
	auditMaxRows, auditMaxAge = 5, 24*time.Hour
	t.Cleanup(func() { auditMaxRows, auditMaxAge = oldRows, oldAge })
	st.db.Exec("INSERT INTO audit(ts,user,action,detail) VALUES (?,?,?,?)",
		time.Now().Add(-48*time.Hour).UTC().Format(time.RFC3339), "x", "ancient", "")
	for i := 0; i < 20; i++ {
		st.Audit("u", "act", "d")
	}
	if err := st.Housekeeping(); err != nil {
		t.Fatal(err)
	}
	var s, a int
	st.db.QueryRow("SELECT COUNT(*) FROM sessions").Scan(&s)
	st.db.QueryRow("SELECT COUNT(*) FROM audit").Scan(&a)
	if s != 1 {
		t.Errorf("sessions after purge = %d, want 1", s)
	}
	if a != 5 {
		t.Errorf("audit rows = %d, want the 5 most recent", a)
	}
}

func TestAuditFieldsTruncated(t *testing.T) {
	st := openTestStore(t)
	st.Audit(strings.Repeat("u", 500), strings.Repeat("a", 500), strings.Repeat("é", 2000))
	var user, action, detail string
	st.db.QueryRow("SELECT user, action, detail FROM audit").Scan(&user, &action, &detail)
	if len(user) != maxAuditUser || len(action) != maxAuditAction || len(detail) > maxAuditDetail {
		t.Errorf("lengths %d/%d/%d", len(user), len(action), len(detail))
	}
}

func seedFW(t *testing.T, st *Store, id string, files ...string) {
	t.Helper()
	if err := st.CreateFirewall(Firewall{ID: id, Name: id, Vendor: "mikrotik", Owner: "admin", Created: now()}); err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if err := os.WriteFile(filepath.Join(st.uploadDir(id), f), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := st.AddFile(id, f, 1, "admin"); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDeleteFirewallRemovesRowsAndFiles(t *testing.T) {
	st := openTestStore(t)
	seedFW(t, st, "fwa", "a.rsc", "c.json")
	seedFW(t, st, "fwb", "b.rsc")
	if err := st.DeleteFirewall("fwa"); err != nil {
		t.Fatal(err)
	}
	if fw, _ := st.GetFirewall("fwa"); fw != nil {
		t.Error("firewall row remains")
	}
	if fs, _ := st.ListFiles("fwa"); len(fs) != 0 {
		t.Error("file rows remain")
	}
	if _, err := os.Stat(st.uploadDir("fwa")); !os.IsNotExist(err) {
		t.Error("upload dir remains")
	}
	if fs, _ := st.ListFiles("fwb"); len(fs) != 1 {
		t.Error("other firewall affected")
	}
}

func TestDeleteFileMissingOnDiskAndRepoint(t *testing.T) {
	st := openTestStore(t)
	seedFW(t, st, "fwa", "a.rsc", "b.rsc", "z.JSON")
	st.SetActiveFile("fwa", "a.rsc")
	os.Remove(filepath.Join(st.uploadDir("fwa"), "a.rsc")) // already gone from disk
	if err := st.DeleteFile("fwa", "a.rsc"); err != nil {
		t.Fatalf("ENOENT must be ignored: %v", err)
	}
	fw, _ := st.GetFirewall("fwa")
	if fw.ActiveFile != "b.rsc" {
		t.Errorf("active = %q, want b.rsc", fw.ActiveFile)
	}
	// only the (uppercase) counters file is left besides b: deleting b must
	// not re-point to z.JSON
	if err := st.DeleteFile("fwa", "b.rsc"); err != nil {
		t.Fatal(err)
	}
	fw, _ = st.GetFirewall("fwa")
	if fw.ActiveFile != "" {
		t.Errorf("active = %q, a .JSON counters file must never become the active config", fw.ActiveFile)
	}
}

func TestIsCountersNameCaseInsensitive(t *testing.T) {
	for n, want := range map[string]bool{"a.json": true, "a.JSON": true, "a.Json": true, "a.rsc": false, "json": false, "a.json.rsc": false} {
		if isCountersName(n) != want {
			t.Errorf("isCountersName(%q) != %v", n, want)
		}
	}
}

func TestListAllFiles(t *testing.T) {
	st := openTestStore(t)
	seedFW(t, st, "fwa", "b.rsc", "a.rsc")
	seedFW(t, st, "fwb", "c.rsc")
	all, err := st.ListAllFiles()
	if err != nil {
		t.Fatal(err)
	}
	if len(all["fwa"]) != 2 || all["fwa"][0].Name != "a.rsc" || len(all["fwb"]) != 1 {
		t.Errorf("unexpected: %+v", all)
	}
}

func TestPermissionsTightened(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "uploads", "fw1"), 0o755)
	os.WriteFile(filepath.Join(dir, "uploads", "fw1", "cfg.rsc"), []byte("x"), 0o644)
	os.Chmod(dir, 0o755)
	st, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	for path, want := range map[string]os.FileMode{
		dir:                                  0o700,
		filepath.Join(dir, "uploads"):        0o700,
		filepath.Join(dir, "uploads", "fw1"): 0o700,
		filepath.Join(dir, "uploads", "fw1", "cfg.rsc"): 0o600,
		filepath.Join(dir, "fw-reviewer.db"):            0o600,
	} {
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := fi.Mode().Perm(); got != want {
			t.Errorf("%s = %o, want %o", path, got, want)
		}
	}
	// directories created later are private too
	if err := st.CreateFirewall(Firewall{ID: "fw2", Name: "x", Vendor: "mikrotik", Owner: "a", Created: now()}); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(st.uploadDir("fw2")); fi.Mode().Perm() != 0o700 {
		t.Errorf("new upload dir = %o", fi.Mode().Perm())
	}
}
