package server

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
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
	IsAdmin  bool
	Created  string
}

type Firewall struct {
	ID         string
	Name       string
	Vendor     string // "auto" or a forced vendor name
	ActiveFile string // the one config file used for the review; "" only while no files exist
	Owner      string
	Created    string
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

func OpenStore(dataDir string) (*Store, error) {
	if err := os.MkdirAll(filepath.Join(dataDir, "uploads"), 0o755); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", filepath.Join(dataDir, "fw-reviewer.db"))
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // sqlite: single writer; fine for a LAN tool
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("schema: %w", err)
	}
	// migrate: add active_file to DBs created before it existed
	rows, err := db.Query("PRAGMA table_info(firewalls)")
	if err != nil {
		db.Close()
		return nil, fmt.Errorf("pragma: %w", err)
	}
	hasActive := false
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull int
		var dflt any
		var pk int
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err == nil && name == "active_file" {
			hasActive = true
		}
	}
	rows.Close()
	if !hasActive {
		if _, err := db.Exec("ALTER TABLE firewalls ADD COLUMN active_file TEXT NOT NULL DEFAULT ''"); err != nil {
			db.Close()
			return nil, fmt.Errorf("migrate active_file: %w", err)
		}
	}
	return &Store{db: db, DataDir: dataDir}, nil
}

func (s *Store) Close() error { return s.db.Close() }

func now() string { return time.Now().UTC().Format(time.RFC3339) }

// ---- users ----

func (s *Store) UserCount() (int, error) {
	var n int
	err := s.db.QueryRow("SELECT COUNT(*) FROM users").Scan(&n)
	return n, err
}

func (s *Store) UserByName(name string) (*User, error) {
	u := &User{}
	err := s.db.QueryRow("SELECT id, name, pass_hash, is_admin, created FROM users WHERE name = ?",
		name).Scan(&u.ID, &u.Name, &u.PassHash, &u.IsAdmin, &u.Created)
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

// ---- sessions ----

func (s *Store) CreateSession(tokenHash string, userID int64, expires time.Time) error {
	_, err := s.db.Exec("INSERT INTO sessions(token_hash, user_id, expires) VALUES (?,?,?)",
		tokenHash, userID, expires.UTC().Format(time.RFC3339))
	if err == nil {
		s.db.Exec("DELETE FROM sessions WHERE expires < ?", now())
	}
	return err
}

func (s *Store) SessionUser(tokenHash string) (*User, error) {
	u := &User{}
	var exp string
	err := s.db.QueryRow(`SELECT u.id, u.name, u.pass_hash, u.is_admin, u.created, s.expires
	                      FROM sessions s JOIN users u ON u.id = s.user_id
	                      WHERE s.token_hash = ?`, tokenHash).
		Scan(&u.ID, &u.Name, &u.PassHash, &u.IsAdmin, &u.Created, &exp)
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

func (s *Store) ListFirewalls() ([]Firewall, error) {
	rows, err := s.db.Query("SELECT id, name, vendor, active_file, owner, created FROM firewalls ORDER BY created")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Firewall
	for rows.Next() {
		var f Firewall
		if err := rows.Scan(&f.ID, &f.Name, &f.Vendor, &f.ActiveFile, &f.Owner, &f.Created); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// CountFirewallsByOwner returns how many firewalls the named user owns.
func (s *Store) CountFirewallsByOwner(owner string) (int, error) {
	var n int
	err := s.db.QueryRow("SELECT COUNT(*) FROM firewalls WHERE owner = ?", owner).Scan(&n)
	return n, err
}

func (s *Store) CreateFirewall(f Firewall) error {
	_, err := s.db.Exec("INSERT INTO firewalls(id, name, vendor, owner, created) VALUES (?,?,?,?,?)",
		f.ID, f.Name, f.Vendor, f.Owner, f.Created)
	if err != nil {
		return err
	}
	return os.MkdirAll(s.uploadDir(f.ID), 0o755)
}

func (s *Store) GetFirewall(id string) (*Firewall, error) {
	f := &Firewall{}
	err := s.db.QueryRow("SELECT id, name, vendor, active_file, owner, created FROM firewalls WHERE id = ?",
		id).Scan(&f.ID, &f.Name, &f.Vendor, &f.ActiveFile, &f.Owner, &f.Created)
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

func (s *Store) DeleteFirewall(id string) error {
	if _, err := s.db.Exec("DELETE FROM files WHERE firewall_id = ?", id); err != nil {
		return err
	}
	if _, err := s.db.Exec("DELETE FROM firewalls WHERE id = ?", id); err != nil {
		return err
	}
	return os.RemoveAll(s.uploadDir(id))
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

func (s *Store) DeleteFile(fwID, name string) error {
	if _, err := s.db.Exec("DELETE FROM files WHERE firewall_id = ? AND name = ?", fwID, name); err != nil {
		return err
	}
	// there is always exactly one active file while config files exist:
	// deleting the active one re-points to the first remaining config file
	if _, err := s.db.Exec(`UPDATE firewalls SET active_file = COALESCE(
		(SELECT f.name FROM files f WHERE f.firewall_id = firewalls.id AND f.name NOT LIKE '%.json' ORDER BY f.name LIMIT 1), '')
		WHERE id = ? AND active_file = ?`, fwID, name); err != nil {
		return err
	}
	return os.Remove(filepath.Join(s.uploadDir(fwID), name))
}

// ---- audit ----

func (s *Store) Audit(user, action, detail string) {
	s.db.Exec("INSERT INTO audit(ts, user, action, detail) VALUES (?,?,?,?)", now(), user, action, detail)
}
