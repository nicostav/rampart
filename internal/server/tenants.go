package server

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// Tenant roles (memberships.role), lowest to highest privilege. System admins
// are a platform flag on the user, not a tenant role.
const (
	RoleViewer      = "viewer"       // read-only: review, audit findings, data
	RoleEditor      = "editor"       // viewer + create firewalls, upload, change active config
	RoleTenantAdmin = "tenant_admin" // editor + delete firewalls, manage memberships
)

var roleRank = map[string]int{RoleViewer: 1, RoleEditor: 2, RoleTenantAdmin: 3}

// ValidRole reports whether r is a known tenant role.
func ValidRole(r string) bool { _, ok := roleRank[r]; return ok }

// RoleAtLeast reports whether have grants everything want does ("" = no access).
func RoleAtLeast(have, want string) bool {
	return roleRank[have] > 0 && roleRank[have] >= roleRank[want]
}

var (
	ErrTenantExists    = errors.New("tenant already exists")
	ErrTenantNotEmpty  = errors.New("tenant still has firewalls")
	ErrLastTenantAdmin = errors.New("a tenant must keep at least one tenant admin")
	ErrBadRole         = errors.New("unknown tenant role")
	ErrMemberExists    = errors.New("already a member")
	ErrNoSuchMember    = errors.New("no such member")
)

type Tenant struct {
	ID      int64  `json:"id"`
	Name    string `json:"name"`
	Created string `json:"created"`
}

// Member is one row of a tenant's membership list. SystemAdmin lets callers
// show (and protect) break-glass memberships of platform admins.
type Member struct {
	UserID      int64  `json:"user_id"`
	Name        string `json:"name"`
	Role        string `json:"role"`
	SystemAdmin bool   `json:"system_admin"`
	Disabled    bool   `json:"disabled"`
}

// TenantRole is a tenant together with the caller's role in it.
type TenantRole struct {
	Tenant
	Role string `json:"role"`
}

// nullID maps the "unset" zero id to SQL NULL.
func nullID(id int64) any {
	if id == 0 {
		return nil
	}
	return id
}

func hasColumn(tx *sql.Tx, table, col string) (bool, error) {
	rows, err := tx.Query("PRAGMA table_info(" + table + ")")
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var cid, notnull, pk int
		var name, ctype string
		var dflt any
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return false, err
		}
		if name == col {
			return true, nil
		}
	}
	return false, rows.Err()
}

// migrateTenants (migration 3) adds the tenant model and backfills it so that
// nobody gains or loses access on upgrade:
//   - admins (is_admin) become system admins; the oldest one is the root account;
//   - firewalls owned by admins (or unknown owners) go to the "Default" tenant;
//   - every non-admin user gets a personal tenant (named after them, tenant
//     admin) that receives the firewalls they own — a single shared tenant would
//     let non-admins see each other's firewalls, which they could not before;
//   - every system admin is also tenant admin of all migrated tenants, which
//     preserves their previous read access; it can be dropped afterwards.
//
// Idempotent: every step checks before it changes anything.
func migrateTenants(tx *sql.Tx) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS tenants (
		   id INTEGER PRIMARY KEY AUTOINCREMENT,
		   name TEXT UNIQUE NOT NULL,
		   created TEXT NOT NULL
		 )`,
		`CREATE TABLE IF NOT EXISTS memberships (
		   tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
		   user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		   role TEXT NOT NULL CHECK (role IN ('viewer','editor','tenant_admin')),
		   PRIMARY KEY (tenant_id, user_id)
		 )`,
		`CREATE INDEX IF NOT EXISTS idx_memberships_user ON memberships(user_id)`,
	}
	for _, q := range stmts {
		if _, err := tx.Exec(q); err != nil {
			return err
		}
	}
	add := []struct{ table, col, ddl string }{
		{"users", "disabled", "INTEGER NOT NULL DEFAULT 0"},
		{"users", "is_root", "INTEGER NOT NULL DEFAULT 0"},
		{"users", "must_change_password", "INTEGER NOT NULL DEFAULT 0"},
		{"users", "last_login", "TEXT NOT NULL DEFAULT ''"},
		{"users", "created_by", "INTEGER"},
		{"firewalls", "tenant_id", "INTEGER REFERENCES tenants(id)"},
		{"firewalls", "created_by_id", "INTEGER"},
		{"audit", "tenant_id", "INTEGER"},
	}
	for _, a := range add {
		ok, err := hasColumn(tx, a.table, a.col)
		if err != nil {
			return err
		}
		if !ok {
			if _, err := tx.Exec("ALTER TABLE " + a.table + " ADD COLUMN " + a.col + " " + a.ddl); err != nil {
				return err
			}
		}
	}
	for _, q := range []string{
		`CREATE INDEX IF NOT EXISTS idx_firewalls_tenant ON firewalls(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_audit_tenant ON audit(tenant_id)`,
	} {
		if _, err := tx.Exec(q); err != nil {
			return err
		}
	}

	ts := now()
	tenantID := func(name string) (int64, error) {
		if _, err := tx.Exec("INSERT OR IGNORE INTO tenants(name, created) VALUES (?,?)", name, ts); err != nil {
			return 0, err
		}
		var id int64
		err := tx.QueryRow("SELECT id FROM tenants WHERE name = ?", name).Scan(&id)
		return id, err
	}
	defID, err := tenantID("Default")
	if err != nil {
		return err
	}

	type urow struct {
		id    int64
		name  string
		admin bool
	}
	var users []urow
	rows, err := tx.Query("SELECT id, name, is_admin FROM users ORDER BY id")
	if err != nil {
		return err
	}
	for rows.Next() {
		var u urow
		if err := rows.Scan(&u.id, &u.name, &u.admin); err != nil {
			rows.Close()
			return err
		}
		users = append(users, u)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}

	// root = oldest admin, unless one is already flagged
	var roots int
	if err := tx.QueryRow("SELECT COUNT(*) FROM users WHERE is_root = 1").Scan(&roots); err != nil {
		return err
	}
	if roots == 0 {
		if _, err := tx.Exec("UPDATE users SET is_root = 1 WHERE id = (SELECT MIN(id) FROM users WHERE is_admin = 1)"); err != nil {
			return err
		}
	}

	personal := map[string]int64{} // user name -> personal tenant id
	migrated := []int64{defID}
	for _, u := range users {
		if u.admin {
			continue
		}
		name := u.name
		if strings.EqualFold(name, "Default") {
			name = u.name + " (personal)"
		}
		id, err := tenantID(name)
		if err != nil {
			return err
		}
		personal[u.name] = id
		migrated = append(migrated, id)
		if _, err := tx.Exec("INSERT OR IGNORE INTO memberships(tenant_id, user_id, role) VALUES (?,?,?)",
			id, u.id, RoleTenantAdmin); err != nil {
			return err
		}
	}
	for _, u := range users {
		if !u.admin {
			continue
		}
		for _, tid := range migrated {
			if _, err := tx.Exec("INSERT OR IGNORE INTO memberships(tenant_id, user_id, role) VALUES (?,?,?)",
				tid, u.id, RoleTenantAdmin); err != nil {
				return err
			}
		}
	}

	// firewalls: only rows without a tenant yet (idempotent)
	for _, u := range users {
		tid := defID
		if !u.admin {
			tid = personal[u.name]
		}
		if _, err := tx.Exec(`UPDATE firewalls SET tenant_id = ?, created_by_id = ?
		                      WHERE tenant_id IS NULL AND owner = ?`, tid, u.id, u.name); err != nil {
			return err
		}
	}
	// owner no longer matches any user: park in Default
	if _, err := tx.Exec("UPDATE firewalls SET tenant_id = ? WHERE tenant_id IS NULL", defID); err != nil {
		return err
	}
	return nil
}

// CreateBootstrapAdmin creates the first account: system admin and root, and
// tenant admin of the "Default" tenant (as the migration does for existing
// admins) so a single-user install can create and review firewalls right away.
// The Default membership can be dropped later for strict separation.
func (s *Store) CreateBootstrapAdmin(name, passHash string) (*User, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	created := now()
	res, err := tx.Exec("INSERT INTO users(name, pass_hash, is_admin, is_root, created) VALUES (?,?,1,1,?)",
		name, passHash, created)
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	var def int64
	if err := tx.QueryRow("SELECT id FROM tenants WHERE name = 'Default'").Scan(&def); err != nil {
		return nil, err
	}
	if _, err := tx.Exec("INSERT INTO memberships(tenant_id, user_id, role) VALUES (?,?,?)",
		def, id, RoleTenantAdmin); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &User{ID: id, Name: name, PassHash: passHash, IsAdmin: true, IsRoot: true, Created: created}, nil
}

// ---- tenants ----

func (s *Store) CreateTenant(name string) (*Tenant, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, errors.New("tenant name required")
	}
	created := now()
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if taken, err := tenantNameTaken(tx, name, 0); err != nil {
		return nil, err
	} else if taken {
		return nil, ErrTenantExists
	}
	res, err := tx.Exec("INSERT INTO tenants(name, created) VALUES (?,?)", name, created)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return nil, ErrTenantExists
		}
		return nil, err
	}
	id, _ := res.LastInsertId()
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &Tenant{ID: id, Name: name, Created: created}, nil
}

// tenantNameTaken: tenant names are unique case-insensitively, like user
// names (the column's own UNIQUE is case-sensitive; changing it would need a
// table rebuild and could fail on existing data). except = the tenant being
// renamed.
func tenantNameTaken(tx *sql.Tx, name string, except int64) (bool, error) {
	var taken bool
	err := tx.QueryRow("SELECT COUNT(*) > 0 FROM tenants WHERE name = ? COLLATE NOCASE AND id != ?", name, except).Scan(&taken)
	return taken, err
}

func (s *Store) GetTenant(id int64) (*Tenant, error) {
	t := &Tenant{}
	err := s.db.QueryRow("SELECT id, name, created FROM tenants WHERE id = ?", id).Scan(&t.ID, &t.Name, &t.Created)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return t, err
}

func (s *Store) ListTenants() ([]Tenant, error) {
	rows, err := s.db.Query("SELECT id, name, created FROM tenants ORDER BY name COLLATE NOCASE")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Tenant{}
	for rows.Next() {
		var t Tenant
		if err := rows.Scan(&t.ID, &t.Name, &t.Created); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Store) RenameTenant(id int64, name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return errors.New("tenant name required")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if taken, err := tenantNameTaken(tx, name, id); err != nil {
		return err
	} else if taken {
		return ErrTenantExists
	}
	if _, err := tx.Exec("UPDATE tenants SET name = ? WHERE id = ?", name, id); err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return ErrTenantExists
		}
		return err
	}
	return tx.Commit()
}

// DeleteTenant removes an empty tenant (memberships cascade). Tenants that
// still hold firewalls are refused: deleting one must never silently destroy
// uploaded configs.
func (s *Store) DeleteTenant(id int64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var n int
	if err := tx.QueryRow("SELECT COUNT(*) FROM firewalls WHERE tenant_id = ?", id).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return ErrTenantNotEmpty
	}
	if _, err := tx.Exec("DELETE FROM tenants WHERE id = ?", id); err != nil {
		return err
	}
	return tx.Commit()
}

// TenantsForUser lists the tenants a user is a member of, with their role.
func (s *Store) TenantsForUser(userID int64) ([]TenantRole, error) {
	rows, err := s.db.Query(`SELECT t.id, t.name, t.created, m.role
	  FROM memberships m JOIN tenants t ON t.id = m.tenant_id
	  WHERE m.user_id = ? ORDER BY t.name COLLATE NOCASE`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TenantRole{}
	for rows.Next() {
		var t TenantRole
		if err := rows.Scan(&t.ID, &t.Name, &t.Created, &t.Role); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// ---- memberships ----

// MemberRole returns the user's role in the tenant, "" if not a member.
func (s *Store) MemberRole(tenantID, userID int64) (string, error) {
	var role string
	err := s.db.QueryRow("SELECT role FROM memberships WHERE tenant_id = ? AND user_id = ?",
		tenantID, userID).Scan(&role)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return role, err
}

func (s *Store) ListMembers(tenantID int64) ([]Member, error) {
	rows, err := s.db.Query(`SELECT u.id, u.name, m.role, u.is_admin, u.disabled
	  FROM memberships m JOIN users u ON u.id = m.user_id
	  WHERE m.tenant_id = ? ORDER BY u.name COLLATE NOCASE`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Member{}
	for rows.Next() {
		var m Member
		if err := rows.Scan(&m.UserID, &m.Name, &m.Role, &m.SystemAdmin, &m.Disabled); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// SetMember adds the user to the tenant or changes their role. Demoting the
// last tenant admin is refused.
func (s *Store) SetMember(tenantID, userID int64, role string) error {
	if !ValidRole(role) {
		return ErrBadRole
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if role != RoleTenantAdmin {
		if err := guardLastTenantAdmin(tx, tenantID, userID); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`INSERT INTO memberships(tenant_id, user_id, role) VALUES (?,?,?)
	  ON CONFLICT(tenant_id, user_id) DO UPDATE SET role = excluded.role`, tenantID, userID, role); err != nil {
		return err
	}
	return tx.Commit()
}

// AddMember inserts a new membership and refuses to overwrite one. The target
// is re-checked inside the transaction: it must still exist and, unless
// allowSystemAdmin, must not be a system admin (the caller's permission check
// happened earlier and could be stale).
func (s *Store) AddMember(tenantID, userID int64, role string, allowSystemAdmin bool) error {
	if !ValidRole(role) {
		return ErrBadRole
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var isAdmin bool
	err = tx.QueryRow("SELECT is_admin FROM users WHERE id = ?", userID).Scan(&isAdmin)
	if err == sql.ErrNoRows || (err == nil && isAdmin && !allowSystemAdmin) {
		return ErrNoSuchUser
	}
	if err != nil {
		return err
	}
	var exists bool
	if err := tx.QueryRow("SELECT COUNT(*) > 0 FROM memberships WHERE tenant_id = ? AND user_id = ?",
		tenantID, userID).Scan(&exists); err != nil {
		return err
	}
	if exists {
		return ErrMemberExists
	}
	if _, err := tx.Exec("INSERT INTO memberships(tenant_id, user_id, role) VALUES (?,?,?)",
		tenantID, userID, role); err != nil {
		return err
	}
	return tx.Commit()
}

// UpdateMemberRole changes the role of an existing membership only (it never
// creates one, so a concurrent removal cannot be undone by a late PATCH).
// Demoting the last tenant admin is refused.
func (s *Store) UpdateMemberRole(tenantID, userID int64, role string) error {
	if !ValidRole(role) {
		return ErrBadRole
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if role != RoleTenantAdmin {
		if err := guardLastTenantAdmin(tx, tenantID, userID); err != nil {
			return err
		}
	}
	res, err := tx.Exec("UPDATE memberships SET role = ? WHERE tenant_id = ? AND user_id = ?", role, tenantID, userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNoSuchMember
	}
	return tx.Commit()
}

// RemoveMember drops a membership. Removing the last tenant admin is refused.
func (s *Store) RemoveMember(tenantID, userID int64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := guardLastTenantAdmin(tx, tenantID, userID); err != nil {
		return err
	}
	if _, err := tx.Exec("DELETE FROM memberships WHERE tenant_id = ? AND user_id = ?", tenantID, userID); err != nil {
		return err
	}
	return tx.Commit()
}

// guardLastTenantAdmin fails if userID is currently the tenant's only tenant
// admin (i.e. the pending change would leave the tenant without one).
func guardLastTenantAdmin(tx *sql.Tx, tenantID, userID int64) error {
	var isAdmin bool
	if err := tx.QueryRow("SELECT COUNT(*) > 0 FROM memberships WHERE tenant_id = ? AND user_id = ? AND role = ?",
		tenantID, userID, RoleTenantAdmin).Scan(&isAdmin); err != nil {
		return err
	}
	if !isAdmin {
		return nil
	}
	var admins int
	if err := tx.QueryRow("SELECT COUNT(*) FROM memberships WHERE tenant_id = ? AND role = ?",
		tenantID, RoleTenantAdmin).Scan(&admins); err != nil {
		return err
	}
	if admins <= 1 {
		return fmt.Errorf("%w", ErrLastTenantAdmin)
	}
	return nil
}
