package server

import (
	"database/sql"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"
)

var (
	ErrUserExists      = errors.New("user already exists")
	ErrNoSuchUser      = errors.New("no such user")
	ErrLastSystemAdmin = errors.New("there must always be at least one active system admin")
)

const maxUserName = 64

// validUserName: non-empty, at most 64 characters, no control/format/odd-space
// characters. Cross-script homoglyphs (Cyrillic "а") are not detected.
func validUserName(n string) bool {
	if n == "" || utf8.RuneCountInString(n) > maxUserName {
		return false
	}
	for _, r := range n {
		// control and format characters (zero-width, bidi overrides), line/paragraph
		// separators and non-ASCII spaces make names that look alike or render
		// misleadingly in member lists and the audit log
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Zl, r) ||
			unicode.Is(unicode.Zp, r) || (unicode.Is(unicode.Zs, r) && r != ' ') {
			return false
		}
	}
	return true
}

// UserInfo is the admin-facing view of an account (never the hash).
type UserInfo struct {
	ID                 int64        `json:"id"`
	Name               string       `json:"name"`
	SystemAdmin        bool         `json:"system_admin"`
	Root               bool         `json:"root"`
	Disabled           bool         `json:"disabled"`
	MustChangePassword bool         `json:"must_change_password"`
	LastLogin          string       `json:"last_login"`
	Created            string       `json:"created"`
	Tenants            []TenantRole `json:"tenants"`
}

// NewUser describes an account to create, optionally with a first membership.
type NewUser struct {
	Name        string
	PassHash    string
	SystemAdmin bool
	CreatedBy   int64  // 0 = unknown
	TenantID    int64  // 0 = no membership
	Role        string // required when TenantID != 0
}

func (s *Store) UserByID(id int64) (*User, error) {
	u := &User{}
	err := s.db.QueryRow("SELECT "+userCols("")+" FROM users WHERE id = ?", id).Scan(userDests(u)...)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return u, err
}

// ListUsers returns every account with its memberships (system admin view).
func (s *Store) ListUsers() ([]UserInfo, error) {
	rows, err := s.db.Query(`SELECT id, name, is_admin, is_root, disabled, must_change_password, last_login, created
	  FROM users ORDER BY name COLLATE NOCASE`)
	if err != nil {
		return nil, err
	}
	out := []UserInfo{}
	idx := map[int64]int{}
	for rows.Next() {
		var u UserInfo
		if err := rows.Scan(&u.ID, &u.Name, &u.SystemAdmin, &u.Root, &u.Disabled, &u.MustChangePassword, &u.LastLogin, &u.Created); err != nil {
			rows.Close()
			return nil, err
		}
		u.Tenants = []TenantRole{}
		idx[u.ID] = len(out)
		out = append(out, u)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	mr, err := s.db.Query(`SELECT m.user_id, t.id, t.name, t.created, m.role
	  FROM memberships m JOIN tenants t ON t.id = m.tenant_id ORDER BY t.name COLLATE NOCASE`)
	if err != nil {
		return nil, err
	}
	defer mr.Close()
	for mr.Next() {
		var uid int64
		var tr TenantRole
		if err := mr.Scan(&uid, &tr.ID, &tr.Name, &tr.Created, &tr.Role); err != nil {
			return nil, err
		}
		if i, ok := idx[uid]; ok {
			out[i].Tenants = append(out[i].Tenants, tr)
		}
	}
	return out, mr.Err()
}

// CreateAccount creates a user (and, if requested, their first membership) in
// one transaction. Names are unique case-insensitively, so nobody can register
// "Admin" next to "admin". The account must change its password at first login.
func (s *Store) CreateAccount(nu NewUser) (*User, error) {
	if nu.TenantID != 0 && !ValidRole(nu.Role) {
		return nil, ErrBadRole
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var taken bool
	if err := tx.QueryRow("SELECT COUNT(*) > 0 FROM users WHERE name = ? COLLATE NOCASE", nu.Name).Scan(&taken); err != nil {
		return nil, err
	}
	if taken {
		return nil, ErrUserExists
	}
	created := now()
	res, err := tx.Exec(`INSERT INTO users(name, pass_hash, is_admin, created, must_change_password, created_by)
	  VALUES (?,?,?,?,1,?)`, nu.Name, nu.PassHash, nu.SystemAdmin, created, nullID(nu.CreatedBy))
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return nil, ErrUserExists
		}
		return nil, err
	}
	id, _ := res.LastInsertId()
	if nu.TenantID != 0 {
		if _, err := tx.Exec("INSERT INTO memberships(tenant_id, user_id, role) VALUES (?,?,?)",
			nu.TenantID, id, nu.Role); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &User{ID: id, Name: nu.Name, PassHash: nu.PassHash, IsAdmin: nu.SystemAdmin,
		Created: created, MustChangePassword: true}, nil
}

// guardLastSystemAdmin fails if user id is currently an active system admin
// and the only one — i.e. if removing that status would leave none.
func guardLastSystemAdmin(tx *sql.Tx, id int64) error {
	var active bool
	if err := tx.QueryRow("SELECT COUNT(*) > 0 FROM users WHERE id = ? AND is_admin = 1 AND disabled = 0", id).Scan(&active); err != nil {
		return err
	}
	if !active {
		return nil
	}
	var n int
	if err := tx.QueryRow("SELECT COUNT(*) FROM users WHERE is_admin = 1 AND disabled = 0").Scan(&n); err != nil {
		return err
	}
	if n <= 1 {
		return ErrLastSystemAdmin
	}
	return nil
}

// SetUserFlags changes the system-admin and/or disabled flag (nil = keep).
// Demoting or disabling the last active system admin is refused. Disabling
// also drops the user's sessions (SessionUser already rejects disabled users;
// this just cleans up).
func (s *Store) SetUserFlags(id int64, admin, disabled *bool) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var curAdmin, curDisabled bool
	err = tx.QueryRow("SELECT is_admin, disabled FROM users WHERE id = ?", id).Scan(&curAdmin, &curDisabled)
	if err == sql.ErrNoRows {
		return ErrNoSuchUser
	}
	if err != nil {
		return err
	}
	newAdmin, newDisabled := curAdmin, curDisabled
	if admin != nil {
		newAdmin = *admin
	}
	if disabled != nil {
		newDisabled = *disabled
	}
	if !(newAdmin && !newDisabled) {
		if err := guardLastSystemAdmin(tx, id); err != nil {
			return err
		}
	}
	if _, err := tx.Exec("UPDATE users SET is_admin = ?, disabled = ? WHERE id = ?", newAdmin, newDisabled, id); err != nil {
		return err
	}
	if newDisabled {
		if _, err := tx.Exec("DELETE FROM sessions WHERE user_id = ?", id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// SetPassword stores a new hash and the must-change flag, and revokes the
// user's sessions except the one whose token hash is keepToken ("" = none).
func (s *Store) SetPassword(id int64, passHash string, mustChange bool, keepToken string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.Exec("UPDATE users SET pass_hash = ?, must_change_password = ? WHERE id = ?", passHash, mustChange, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNoSuchUser
	}
	if _, err := tx.Exec("DELETE FROM sessions WHERE user_id = ? AND token_hash != ?", id, keepToken); err != nil {
		return err
	}
	return tx.Commit()
}

// DeleteUser removes the account, its sessions and (by cascade) memberships.
// Refused when it would leave the platform without an active system admin or a
// tenant without a tenant admin. Audit history keeps the name as text.
func (s *Store) DeleteUser(id int64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var exists bool
	if err := tx.QueryRow("SELECT COUNT(*) > 0 FROM users WHERE id = ?", id).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return ErrNoSuchUser
	}
	if err := guardLastSystemAdmin(tx, id); err != nil {
		return err
	}
	rows, err := tx.Query("SELECT tenant_id FROM memberships WHERE user_id = ? AND role = ?", id, RoleTenantAdmin)
	if err != nil {
		return err
	}
	var tids []int64
	for rows.Next() {
		var t int64
		if err := rows.Scan(&t); err != nil {
			rows.Close()
			return err
		}
		tids = append(tids, t)
	}
	rows.Close()
	for _, t := range tids {
		if err := guardLastTenantAdmin(tx, t, id); err != nil {
			return err
		}
	}
	if _, err := tx.Exec("DELETE FROM sessions WHERE user_id = ?", id); err != nil {
		return err
	}
	if _, err := tx.Exec("DELETE FROM users WHERE id = ?", id); err != nil {
		return err
	}
	return tx.Commit()
}

// TenantCounts returns per-tenant firewall and member counts.
func (s *Store) TenantCounts() (firewalls, members map[int64]int, err error) {
	firewalls, members = map[int64]int{}, map[int64]int{}
	for q, dst := range map[string]map[int64]int{
		"SELECT tenant_id, COUNT(*) FROM firewalls WHERE tenant_id IS NOT NULL GROUP BY tenant_id": firewalls,
		"SELECT tenant_id, COUNT(*) FROM memberships GROUP BY tenant_id":                           members,
	} {
		rows, err := s.db.Query(q)
		if err != nil {
			return nil, nil, err
		}
		for rows.Next() {
			var id int64
			var n int
			if err := rows.Scan(&id, &n); err != nil {
				rows.Close()
				return nil, nil, err
			}
			dst[id] = n
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, nil, err
		}
	}
	return firewalls, members, nil
}
