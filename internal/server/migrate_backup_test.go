package server

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// legacyDB creates a database from before schema_version existed, holding one firewall.
func legacyDB(t *testing.T, dir string) {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(dir, "rampart.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	_, err = db.Exec(`
CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE NOT NULL, pass_hash TEXT NOT NULL, is_admin INTEGER NOT NULL DEFAULT 0, created TEXT NOT NULL);
CREATE TABLE sessions (token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), expires TEXT NOT NULL);
CREATE TABLE firewalls (id TEXT PRIMARY KEY, name TEXT NOT NULL, vendor TEXT NOT NULL DEFAULT 'auto', owner TEXT NOT NULL, created TEXT NOT NULL);
CREATE TABLE files (firewall_id TEXT NOT NULL REFERENCES firewalls(id) ON DELETE CASCADE, name TEXT NOT NULL, size INTEGER NOT NULL, uploaded_by TEXT NOT NULL, uploaded_at TEXT NOT NULL, PRIMARY KEY (firewall_id, name));
CREATE TABLE audit (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, user TEXT NOT NULL, action TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '');
INSERT INTO firewalls(id,name,vendor,owner,created) VALUES ('fw1','HQ','mikrotik','admin','2024-01-01T00:00:00Z');`)
	if err != nil {
		t.Fatal(err)
	}
}

func backupFiles(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(filepath.Join(dir, backupDirName))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out
}

func TestMigrationBackupOfLegacyDB(t *testing.T) {
	dir := t.TempDir()
	legacyDB(t, dir)
	st, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()

	want := fmt.Sprintf("rampart-v0-before-v%d.db", len(migrations))
	if got := backupFiles(t, dir); len(got) != 1 || got[0] != want {
		t.Fatalf("backups = %v, want [%s]", got, want)
	}
	path := filepath.Join(dir, backupDirName, want)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("backup mode = %v, want 0600", info.Mode().Perm())
	}
	// the copy is the pre-migration state: it has the data but not the new tables
	bk, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer bk.Close()
	var name string
	if err := bk.QueryRow("SELECT name FROM firewalls WHERE id = 'fw1'").Scan(&name); err != nil || name != "HQ" {
		t.Fatalf("backup lost the firewall: %q %v", name, err)
	}
	var tenants int
	bk.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE name = 'memberships'").Scan(&tenants)
	if tenants != 0 {
		t.Error("backup already contains migrated tables")
	}

	// nothing pending on the next start: no new backup
	st, err = OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	if got := backupFiles(t, dir); len(got) != 1 {
		t.Errorf("backups after a start without migration = %v", got)
	}
}

func TestMigrationBackupSkippedForFreshDB(t *testing.T) {
	dir := t.TempDir()
	st, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	if got := backupFiles(t, dir); len(got) != 0 {
		t.Fatalf("fresh database was backed up: %v", got)
	}
}

func TestMigrationBackupFromOlderVersion(t *testing.T) {
	dir := t.TempDir()
	st, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	// pretend the database is one step behind this build
	if _, err := st.db.Exec("UPDATE schema_version SET version = ?", len(migrations)-1); err != nil {
		t.Fatal(err)
	}
	st.Close()
	st, err = OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	want := fmt.Sprintf("rampart-v%d-before-v%d.db", len(migrations)-1, len(migrations))
	if got := backupFiles(t, dir); len(got) != 1 || got[0] != want {
		t.Fatalf("backups = %v, want [%s]", got, want)
	}
}

// If the backup cannot be written the migration must not run.
func TestMigrationAbortsWithoutBackup(t *testing.T) {
	dir := t.TempDir()
	legacyDB(t, dir)
	// a regular file where the backup directory should be
	if err := os.WriteFile(filepath.Join(dir, backupDirName), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := OpenStore(dir)
	if err == nil || !strings.Contains(err.Error(), "refusing to migrate without a backup") {
		t.Fatalf("OpenStore error = %v, want a refusal to migrate without a backup", err)
	}
	db, err := sql.Open("sqlite", filepath.Join(dir, "rampart.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	db.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE name IN ('memberships', 'tenants')").Scan(&n)
	if n != 0 {
		t.Error("database was migrated although the backup failed")
	}
}

func TestPruneBackupsKeepsNewest(t *testing.T) {
	dir := t.TempDir()
	base := time.Now().Add(-time.Hour)
	for i := 0; i < 6; i++ {
		p := filepath.Join(dir, fmt.Sprintf("rampart-v%d-before-v9.db", i))
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		mt := base.Add(time.Duration(i) * time.Minute)
		os.Chtimes(p, mt, mt)
	}
	other := filepath.Join(dir, "notes.txt") // not a backup: left alone
	os.WriteFile(other, []byte("x"), 0o600)
	pruneBackups(dir)
	ents, _ := os.ReadDir(dir)
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	want := []string{"notes.txt", "rampart-v3-before-v9.db", "rampart-v4-before-v9.db", "rampart-v5-before-v9.db"}
	if strings.Join(names, ",") != strings.Join(want, ",") {
		t.Fatalf("after prune: %v, want %v", names, want)
	}
}
