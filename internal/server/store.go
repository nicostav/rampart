package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// Store is the SQLite-backed metadata store. Uploaded config files live on
// disk under DataDir/uploads/<firewall_id>/ (they are never served over HTTP).
type Store struct {
	db      *sql.DB
	DataDir string
}

type User struct {
	ID       int64
	Name     string
	PassHash string
	// IsAdmin is the platform-level "system admin" flag (column is_admin):
	// manages tenants and users, but has no implicit access to firewall data.
	IsAdmin            bool
	Created            string
	Disabled           bool   // login and sessions rejected
	IsRoot             bool   // bootstrap account: only it can modify itself
	MustChangePassword bool   // forced change on next login
	LastLogin          string // RFC3339, "" = never
}

type Firewall struct {
	ID          string
	Name        string
	Vendor      string // "auto" or a forced vendor name
	ActiveFile  string // the one config file used for the review; "" only while no files exist
	Owner       string // legacy creator name; superseded by CreatedByID/TenantID
	Created     string
	TenantID    int64 // 0 = not assigned (legacy rows / pre-tenant callers)
	CreatedByID int64 // 0 = unknown
}

type FileEntry struct {
	Name       string `json:"name"`
	Size       int64  `json:"size"`
	UploadedBy string `json:"uploaded_by"`
	UploadedAt string `json:"uploaded_at"`
}

const schema = `
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT UNIQUE NOT NULL,
  pass_hash TEXT NOT NULL,
  is_admin INTEGER NOT NULL DEFAULT 0,
  created TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id),
  expires TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS firewalls (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  vendor TEXT NOT NULL DEFAULT 'auto',
  active_file TEXT NOT NULL DEFAULT '',
  owner TEXT NOT NULL,
  created TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS files (
  firewall_id TEXT NOT NULL REFERENCES firewalls(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  size INTEGER NOT NULL,
  uploaded_by TEXT NOT NULL,
  uploaded_at TEXT NOT NULL,
  PRIMARY KEY (firewall_id, name)
);
CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  user TEXT NOT NULL,
  action TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT ''
);
`

// Retention / size limits for the audit table and logged fields. Variables so
// tests can lower them.
var (
	auditMaxRows = 100000
	auditMaxAge  = 365 * 24 * time.Hour
)

const (
	maxAuditUser   = 64
	maxAuditAction = 64
	maxAuditDetail = 512
)

// sqliteDSN builds a file: URI with the pragmas every connection must have:
// foreign keys on (cascades and references are otherwise silently ignored),
// a busy timeout (the init-admin CLI may open the same DB while the server
// runs), and WAL with synchronous=NORMAL (durable across app crashes, much
// cheaper than the rollback-journal default).
func sqliteDSN(path string) string {
	esc := strings.NewReplacer("%", "%25", "?", "%3f", "#", "%23").Replace(path)
	return "file:" + esc + "?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)" +
		"&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)"
}

// migrations run in order; the highest applied number lives in schema_version.
// Every step must be idempotent: databases created before versioning existed
// start at 0 and already contain the tables of step 1.
var migrations = []func(tx *sql.Tx) error{
	// 1: baseline schema (+ active_file for DBs that predate it)
	func(tx *sql.Tx) error {
		if _, err := tx.Exec(schema); err != nil {
			return err
		}
		rows, err := tx.Query("PRAGMA table_info(firewalls)")
		if err != nil {
			return err
		}
		hasActive := false
		for rows.Next() {
			var cid, notnull, pk int
			var name, ctype string
			var dflt any
			if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err == nil && name == "active_file" {
				hasActive = true
			}
		}
		rows.Close()
		if !hasActive {
			_, err = tx.Exec("ALTER TABLE firewalls ADD COLUMN active_file TEXT NOT NULL DEFAULT ''")
		}
		return err
	},
	// 2: indexes for session expiry/lookup, owner counts, audit retention
	func(tx *sql.Tx) error {
		_, err := tx.Exec(`
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_firewalls_owner ON firewalls(owner);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit(ts);`)
		return err
	},
	// 3: tenants, memberships, account state, tenant-scoped firewalls/audit
	migrateTenants,
	// 4: key/value settings (scheduled backups)
	func(tx *sql.Tx) error {
		_, err := tx.Exec("CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
		return err
	},
}

// backupDirName is the directory (inside the data dir) that receives the
// automatic copy of the database taken before a schema migration.
const backupDirName = "backups"

// backupsKept is how many pre-migration copies are kept (newest first).
const backupsKept = 3

// hasUserData reports whether the database holds anything worth backing up:
// a versioned schema, or tables from before versioning existed. A brand-new
// database has only the schema_version table created by migrate itself.
func hasUserData(db *sql.DB, cur int) (bool, error) {
	if cur > 0 {
		return true, nil
	}
	var n int
	err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master
		WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name <> 'schema_version'`).Scan(&n)
	return n > 0, err
}

// backupBeforeMigration writes a consistent copy of the database (VACUUM INTO
// also covers the WAL) to dir/rampart-v<from>-before-v<to>.db, mode 0600, and
// keeps only the newest backupsKept copies. Uploaded files are not copied:
// migrations only change the database. The backup contains password hashes,
// like the database itself.
func backupBeforeMigration(db *sql.DB, dir string, from, to int) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	path := filepath.Join(dir, fmt.Sprintf("rampart-v%d-before-v%d.db", from, to))
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err // VACUUM INTO refuses to overwrite
	}
	if _, err := db.Exec("VACUUM INTO ?", path); err != nil {
		os.Remove(path)
		return err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return err
	}
	log.Printf("[+] database schema v%d -> v%d: backup written to %s", from, to, path)
	pruneBackups(dir)
	return nil
}

// pruneBackups removes all but the newest backupsKept pre-migration copies.
func pruneBackups(dir string) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	type bf struct {
		name string
		mod  time.Time
	}
	var all []bf
	for _, e := range ents {
		if !e.Type().IsRegular() || !strings.HasPrefix(e.Name(), "rampart-v") || !strings.HasSuffix(e.Name(), ".db") {
			continue
		}
		if info, err := e.Info(); err == nil {
			all = append(all, bf{e.Name(), info.ModTime()})
		}
	}
	sort.Slice(all, func(i, j int) bool { return all[i].mod.After(all[j].mod) })
	for _, b := range all[min(len(all), backupsKept):] {
		if err := os.Remove(filepath.Join(dir, b.name)); err != nil {
			log.Printf("[!] old backup %s not removed: %v", b.name, err)
		}
	}
}

func migrate(db *sql.DB, backupDir string) error {
	if _, err := db.Exec("CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL)"); err != nil {
		return err
	}
	var cur int
	err := db.QueryRow("SELECT version FROM schema_version LIMIT 1").Scan(&cur)
	hasRow := err == nil
	if err != nil && err != sql.ErrNoRows {
		return err
	}
	if cur > len(migrations) {
		return fmt.Errorf("database schema version %d is newer than this build supports (%d)", cur, len(migrations))
	}
	if cur < len(migrations) {
		existing, err := hasUserData(db, cur)
		if err != nil {
			return err
		}
		if existing {
			if err := backupBeforeMigration(db, backupDir, cur, len(migrations)); err != nil {
				return fmt.Errorf("refusing to migrate without a backup: %w", err)
			}
		}
	}
	for v := cur; v < len(migrations); v++ {
		tx, err := db.Begin()
		if err != nil {
			return err
		}
		if err := migrations[v](tx); err != nil {
			tx.Rollback()
			return fmt.Errorf("migration %d: %w", v+1, err)
		}
		if hasRow {
			_, err = tx.Exec("UPDATE schema_version SET version = ?", v+1)
		} else {
			_, err = tx.Exec("INSERT INTO schema_version(version) VALUES (?)", v+1)
			hasRow = true
		}
		if err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

func OpenStore(dataDir string) (*Store, error) {
	if err := os.MkdirAll(filepath.Join(dataDir, "uploads"), 0o700); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", sqliteDSN(filepath.Join(dataDir, "rampart.db")))
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // one connection: the pragmas above apply to it, no write contention inside the process
	if err := migrate(db, filepath.Join(dataDir, backupDirName)); err != nil {
		db.Close()
		return nil, fmt.Errorf("schema: %w", err)
	}
	st := &Store{db: db, DataDir: dataDir}
	st.tightenPerms()
	return st, nil
}

// tightenPerms makes the data directory private: uploads are firewall configs
// (with secrets). New files are created restrictively already; this pass also
// fixes volumes created by older versions. Best effort: failures are logged.
func (s *Store) tightenPerms() {
	chmod := func(path string, mode fs.FileMode) {
		if err := os.Chmod(path, mode); err != nil && !errors.Is(err, fs.ErrNotExist) {
			log.Printf("[!] chmod %s: %v", path, err)
		}
	}
	chmod(s.DataDir, 0o700)
	for _, f := range []string{"rampart.db", "rampart.db-wal", "rampart.db-shm"} {
		chmod(filepath.Join(s.DataDir, f), 0o600)
	}
	bk := filepath.Join(s.DataDir, backupDirName)
	chmod(bk, 0o700)
	if files, err := os.ReadDir(bk); err == nil {
		for _, f := range files {
			if f.Type().IsRegular() {
				chmod(filepath.Join(bk, f.Name()), 0o600)
			}
		}
	}
	up := filepath.Join(s.DataDir, "uploads")
	chmod(up, 0o700)
	dirs, err := os.ReadDir(up)
	if err != nil {
		return
	}
	for _, d := range dirs {
		if !d.IsDir() {
			continue
		}
		dp := filepath.Join(up, d.Name())
		chmod(dp, 0o700)
		files, _ := os.ReadDir(dp)
		for _, f := range files {
			if f.Type().IsRegular() {
				chmod(filepath.Join(dp, f.Name()), 0o600)
			}
		}
	}
}

// Housekeeping removes expired sessions and applies the audit retention
// (max age and max rows). Called periodically by the server.
func (s *Store) Housekeeping() error {
	if _, err := s.db.Exec("DELETE FROM sessions WHERE expires < ?", now()); err != nil {
		return err
	}
	cutoff := time.Now().UTC().Add(-auditMaxAge).Format(time.RFC3339)
	if _, err := s.db.Exec("DELETE FROM audit WHERE ts < ?", cutoff); err != nil {
		return err
	}
	_, err := s.db.Exec("DELETE FROM audit WHERE id <= (SELECT COALESCE(MAX(id),0) FROM audit) - ?", auditMaxRows)
	return err
}

// isCountersName is the single rule for the per-firewall counters file: any
// *.json (case-insensitive) is a counters file, everything else is a config.
// sqlNotCounters is the same rule for queries over files f.
func isCountersName(name string) bool { return strings.HasSuffix(strings.ToLower(name), ".json") }

const sqlNotCounters = "lower(f.name) NOT LIKE '%.json'"

// Ping checks that the database answers.
func (s *Store) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

func (s *Store) Close() error { return s.db.Close() }

func now() string { return time.Now().UTC().Format(time.RFC3339) }

// ---- users ----

func (s *Store) UserCount() (int, error) {
	var n int
	err := s.db.QueryRow("SELECT COUNT(*) FROM users").Scan(&n)
	return n, err
}

// userCols is the column list scanned by scanUser (prefix is a table alias
// such as "u." or "").
func userCols(prefix string) string {
	p := prefix
	return p + "id, " + p + "name, " + p + "pass_hash, " + p + "is_admin, " + p + "created, " +
		p + "disabled, " + p + "is_root, " + p + "must_change_password, " + p + "last_login"
}

func userDests(u *User) []any {
	return []any{&u.ID, &u.Name, &u.PassHash, &u.IsAdmin, &u.Created,
		&u.Disabled, &u.IsRoot, &u.MustChangePassword, &u.LastLogin}
}

func (s *Store) UserByName(name string) (*User, error) {
	u := &User{}
	err := s.db.QueryRow("SELECT "+userCols("")+" FROM users WHERE name = ?", name).Scan(userDests(u)...)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return u, err
}

func (s *Store) CreateUser(name, passHash string, admin bool) (*User, error) {
	created := now()
	res, err := s.db.Exec("INSERT INTO users(name, pass_hash, is_admin, created) VALUES (?,?,?,?)",
		name, passHash, admin, created)
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	return &User{ID: id, Name: name, PassHash: passHash, IsAdmin: admin, Created: created}, nil
}

// TouchLogin records a successful login time. Best effort.
func (s *Store) TouchLogin(userID int64) {
	if _, err := s.db.Exec("UPDATE users SET last_login = ? WHERE id = ?", now(), userID); err != nil {
		log.Printf("[!] last_login update failed: %v", err)
	}
}

// ---- sessions ----

func (s *Store) CreateSession(tokenHash string, userID int64, expires time.Time) error {
	_, err := s.db.Exec("INSERT INTO sessions(token_hash, user_id, expires) VALUES (?,?,?)",
		tokenHash, userID, expires.UTC().Format(time.RFC3339))
	return err
}

func (s *Store) SessionUser(tokenHash string) (*User, error) {
	u := &User{}
	var exp string
	// disabled accounts never resolve to a user, so existing sessions die at once
	err := s.db.QueryRow(`SELECT `+userCols("u.")+`, s.expires
	                      FROM sessions s JOIN users u ON u.id = s.user_id
	                      WHERE s.token_hash = ? AND u.disabled = 0`, tokenHash).
		Scan(append(userDests(u), &exp)...)
	if err == nil {
		if t, perr := time.Parse(time.RFC3339, exp); perr != nil || time.Now().UTC().After(t) {
			s.db.Exec("DELETE FROM sessions WHERE token_hash = ?", tokenHash)
			return nil, sql.ErrNoRows
		}
	}
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return u, err
}

func (s *Store) DeleteSession(tokenHash string) error {
	_, err := s.db.Exec("DELETE FROM sessions WHERE token_hash = ?", tokenHash)
	return err
}

// ---- firewalls ----

// fwCols/fwDests: tenant_id and created_by_id are nullable in SQL (legacy
// rows), so they are scanned through COALESCE into 0.
const fwCols = "id, name, vendor, active_file, owner, created, COALESCE(tenant_id,0), COALESCE(created_by_id,0)"

func fwDests(f *Firewall) []any {
	return []any{&f.ID, &f.Name, &f.Vendor, &f.ActiveFile, &f.Owner, &f.Created, &f.TenantID, &f.CreatedByID}
}

func (s *Store) ListFirewalls() ([]Firewall, error) {
	rows, err := s.db.Query("SELECT " + fwCols + " FROM firewalls ORDER BY created")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Firewall
	for rows.Next() {
		var f Firewall
		if err := rows.Scan(fwDests(&f)...); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// CountFirewallsByTenant returns how many firewalls the tenant holds.
func (s *Store) CountFirewallsByTenant(tenantID int64) (int, error) {
	var n int
	err := s.db.QueryRow("SELECT COUNT(*) FROM firewalls WHERE tenant_id = ?", tenantID).Scan(&n)
	return n, err
}

func (s *Store) CreateFirewall(f Firewall) error {
	_, err := s.db.Exec("INSERT INTO firewalls(id, name, vendor, owner, created, tenant_id, created_by_id) VALUES (?,?,?,?,?,?,?)",
		f.ID, f.Name, f.Vendor, f.Owner, f.Created, nullID(f.TenantID), nullID(f.CreatedByID))
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.uploadDir(f.ID), 0o700); err != nil {
		s.db.Exec("DELETE FROM firewalls WHERE id = ?", f.ID) // do not leave a row without a directory
		return err
	}
	return nil
}

func (s *Store) GetFirewall(id string) (*Firewall, error) {
	f := &Firewall{}
	err := s.db.QueryRow("SELECT "+fwCols+" FROM firewalls WHERE id = ?", id).Scan(fwDests(f)...)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return f, err
}

func (s *Store) UpdateFirewall(id, name, vendor, activeFile string) error {
	_, err := s.db.Exec("UPDATE firewalls SET name = ?, vendor = ?, active_file = ? WHERE id = ?",
		name, vendor, activeFile, id)
	return err
}

// DeleteFirewall removes the rows in one transaction, then the files. The DB
// goes first: a failure while removing files leaves an unlisted orphan
// directory (logged), never a listed firewall whose files are gone.
func (s *Store) DeleteFirewall(id string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec("DELETE FROM files WHERE firewall_id = ?", id); err != nil {
		return err
	}
	if _, err := tx.Exec("DELETE FROM firewalls WHERE id = ?", id); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if err := os.RemoveAll(s.uploadDir(id)); err != nil {
		log.Printf("[!] firewall %s deleted but its upload dir could not be removed: %v", id, err)
	}
	return nil
}

func (s *Store) uploadDir(fwID string) string {
	return filepath.Join(s.DataDir, "uploads", fwID)
}

// ---- files ----

func (s *Store) AddFile(fwID, name string, size int64, by string) error {
	_, err := s.db.Exec("INSERT OR REPLACE INTO files(firewall_id, name, size, uploaded_by, uploaded_at) VALUES (?,?,?,?,?)",
		fwID, name, size, by, now())
	return err
}

// ListAllFiles returns every firewall's files in one query (avoids one query
// per firewall on the dashboard), keyed by firewall id, each ordered by name.
func (s *Store) ListAllFiles() (map[string][]FileEntry, error) {
	rows, err := s.db.Query("SELECT firewall_id, name, size, uploaded_by, uploaded_at FROM files ORDER BY firewall_id, name")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]FileEntry{}
	for rows.Next() {
		var id string
		var f FileEntry
		if err := rows.Scan(&id, &f.Name, &f.Size, &f.UploadedBy, &f.UploadedAt); err != nil {
			return nil, err
		}
		out[id] = append(out[id], f)
	}
	return out, rows.Err()
}

func (s *Store) ListFiles(fwID string) ([]FileEntry, error) {
	rows, err := s.db.Query("SELECT name, size, uploaded_by, uploaded_at FROM files WHERE firewall_id = ? ORDER BY name", fwID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FileEntry
	for rows.Next() {
		var f FileEntry
		if err := rows.Scan(&f.Name, &f.Size, &f.UploadedBy, &f.UploadedAt); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// SetActiveFile points the firewall's review at one uploaded config file.
func (s *Store) SetActiveFile(fwID, name string) error {
	_, err := s.db.Exec("UPDATE firewalls SET active_file = ? WHERE id = ?", name, fwID)
	return err
}

// DeleteFile removes the DB row (and re-points the active config) in one
// transaction, then the file; a missing file is fine and a failed removal is
// logged, since the row — the source of truth — is already gone.
func (s *Store) DeleteFile(fwID, name string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec("DELETE FROM files WHERE firewall_id = ? AND name = ?", fwID, name); err != nil {
		return err
	}
	// there is always exactly one active file while config files exist:
	// deleting the active one re-points to the first remaining config file
	if _, err := tx.Exec(`UPDATE firewalls SET active_file = COALESCE(
		(SELECT f.name FROM files f WHERE f.firewall_id = firewalls.id AND `+sqlNotCounters+` ORDER BY f.name LIMIT 1), '')
		WHERE id = ? AND active_file = ?`, fwID, name); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(s.uploadDir(fwID), name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		log.Printf("[!] file %s/%s removed from the DB but not from disk: %v", fwID, name, err)
	}
	return nil
}

// ---- audit ----

// Audit records a platform-level event (no tenant: logins, user and tenant
// administration). Only system admins see these.
func (s *Store) Audit(user, action, detail string) { s.AuditIn(0, user, action, detail) }

// AuditIn records an event that belongs to a tenant (firewall, file and
// membership changes), so that the tenant's admins can see it too.
func (s *Store) AuditIn(tenantID int64, user, action, detail string) {
	if _, err := s.db.Exec("INSERT INTO audit(ts, user, action, detail, tenant_id) VALUES (?,?,?,?,?)", now(),
		truncate(user, maxAuditUser), truncate(action, maxAuditAction), truncate(detail, maxAuditDetail),
		nullID(tenantID)); err != nil {
		log.Printf("[!] audit write failed (%s %s): %v", action, user, err)
	}
}

// AuditEntry is one row of the audit log as served to admins.
type AuditEntry struct {
	ID       int64  `json:"id"`
	TS       string `json:"ts"`
	User     string `json:"user"`
	Action   string `json:"action"`
	Detail   string `json:"detail"`
	TenantID int64  `json:"tenant_id"` // 0 = platform event
}

// AuditFilter selects audit rows. Visibility is part of the filter, not an
// afterthought: unless All is set, only rows of TenantIDs are returned (and
// none at all when the list is empty).
type AuditFilter struct {
	All       bool
	TenantIDs []int64
	User      string
	Action    string
	Since     string // RFC3339, inclusive
	Before    int64  // rows with id < Before (keyset pagination), 0 = newest
	Limit     int
}

const (
	auditDefaultLimit = 100
	auditMaxLimit     = 500
)

// ListAudit returns matching rows, newest first.
func (s *Store) ListAudit(f AuditFilter) ([]AuditEntry, error) {
	if !f.All && len(f.TenantIDs) == 0 {
		return []AuditEntry{}, nil
	}
	var where []string
	var args []any
	// (the empty non-All case returned above; All + tenants is just a filter)
	if len(f.TenantIDs) > 0 {
		ph := strings.TrimSuffix(strings.Repeat("?,", len(f.TenantIDs)), ",")
		where = append(where, "tenant_id IN ("+ph+")")
		for _, id := range f.TenantIDs {
			args = append(args, id)
		}
	}
	if f.User != "" {
		where = append(where, "user = ?")
		args = append(args, f.User)
	}
	if f.Action != "" {
		where = append(where, "action = ?")
		args = append(args, f.Action)
	}
	if f.Since != "" {
		where = append(where, "ts >= ?")
		args = append(args, f.Since)
	}
	if f.Before > 0 {
		where = append(where, "id < ?")
		args = append(args, f.Before)
	}
	limit := f.Limit
	if limit <= 0 {
		limit = auditDefaultLimit
	}
	if limit > auditMaxLimit {
		limit = auditMaxLimit
	}
	q := "SELECT id, ts, user, action, detail, COALESCE(tenant_id,0) FROM audit"
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY id DESC LIMIT ?"
	args = append(args, limit)
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuditEntry{}
	for rows.Next() {
		var e AuditEntry
		if err := rows.Scan(&e.ID, &e.TS, &e.User, &e.Action, &e.Detail, &e.TenantID); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
