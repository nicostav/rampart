package server

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Tenant, membership and user administration (phase 3 of
// docs/user-management-plan.md). Who may do what:
//
//	system admin   tenants CRUD, user CRUD/disable/reset, memberships of any tenant;
//	               NO access to firewall data
//	tenant admin   memberships of their own tenant (existing users by exact name),
//	               creating users inside their own tenant; cannot touch the
//	               memberships of system admins
//	everyone       change their own password

const (
	maxPasswordLen = 256
	minPasswordLen = 8
)

func parseID(s string) (int64, bool) {
	id, err := strconv.ParseInt(s, 10, 64)
	return id, err == nil && id > 0
}

// readJSON decodes a small JSON body; it writes the 400 itself.
func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(v); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return false
	}
	return true
}

func forbidden(w http.ResponseWriter, msg string) {
	writeErrCode(w, http.StatusForbidden, "forbidden", msg)
}

func dbErr(w http.ResponseWriter) { writeErr(w, http.StatusInternalServerError, "db error") }

// tempPassword returns a random one-time password (no look-alike characters).
func tempPassword() (string, error) {
	const alphabet = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	out := make([]byte, 20)
	for i := range out {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
		if err != nil {
			return "", err
		}
		out[i] = alphabet[n.Int64()]
	}
	return string(out), nil
}

func validPassword(pw string) bool { return len(pw) >= minPasswordLen && len(pw) <= maxPasswordLen }

// ValidPassword applies the same length rule to the recovery CLI as the API uses.
func ValidPassword(pw string) bool { return validPassword(pw) }

// ---- tenants (system admin) ----

type tenantView struct {
	Tenant
	Role          string `json:"role,omitempty"`           // caller's role, if a member
	FirewallCount *int   `json:"firewall_count,omitempty"` // system admin view only
	MemberCount   *int   `json:"member_count,omitempty"`
}

// GET /api/tenants — system admins see every tenant (with counts, no data),
// everyone else the tenants they belong to.
func (s *Server) handleListTenants(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	mine, err := s.Store.TenantsForUser(u.ID)
	if err != nil {
		dbErr(w)
		return
	}
	out := []tenantView{}
	if !u.IsAdmin {
		for _, t := range mine {
			out = append(out, tenantView{Tenant: t.Tenant, Role: t.Role})
		}
		writeJSON(w, http.StatusOK, map[string]any{"tenants": out})
		return
	}
	all, err := s.Store.ListTenants()
	if err != nil {
		dbErr(w)
		return
	}
	fwc, mc, err := s.Store.TenantCounts()
	if err != nil {
		dbErr(w)
		return
	}
	role := map[int64]string{}
	for _, t := range mine {
		role[t.ID] = t.Role
	}
	for _, t := range all {
		f, m := fwc[t.ID], mc[t.ID]
		out = append(out, tenantView{Tenant: t, Role: role[t.ID], FirewallCount: &f, MemberCount: &m})
	}
	writeJSON(w, http.StatusOK, map[string]any{"tenants": out})
}

func validTenantName(n string) bool { return validUserName(n) } // same rules: 1..64 chars, no control chars

func (s *Server) handleCreateTenant(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name string `json:"name"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	name := strings.TrimSpace(body.Name)
	if !validTenantName(name) {
		writeErr(w, http.StatusBadRequest, "tenant name required (max 64 characters)")
		return
	}
	t, err := s.Store.CreateTenant(name)
	if errors.Is(err, ErrTenantExists) {
		writeErrCode(w, http.StatusConflict, "exists", "tenant already exists")
		return
	}
	if err != nil {
		dbErr(w)
		return
	}
	s.Store.AuditIn(t.ID, currentUser(r).Name, "tenant-create", t.Name)
	writeJSON(w, http.StatusCreated, t)
}

// tenantFromPath loads {tid}; it writes the 404/500 itself.
func (s *Server) tenantFromPath(w http.ResponseWriter, r *http.Request) *Tenant {
	id, ok := parseID(r.PathValue("tid"))
	if !ok {
		writeErr(w, http.StatusNotFound, "no such tenant")
		return nil
	}
	t, err := s.Store.GetTenant(id)
	if err != nil {
		dbErr(w)
		return nil
	}
	if t == nil {
		writeErr(w, http.StatusNotFound, "no such tenant")
		return nil
	}
	return t
}

func (s *Server) handleRenameTenant(w http.ResponseWriter, r *http.Request) {
	t := s.tenantFromPath(w, r)
	if t == nil {
		return
	}
	var body struct {
		Name string `json:"name"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	name := strings.TrimSpace(body.Name)
	if !validTenantName(name) {
		writeErr(w, http.StatusBadRequest, "tenant name required (max 64 characters)")
		return
	}
	switch err := s.Store.RenameTenant(t.ID, name); {
	case errors.Is(err, ErrTenantExists):
		writeErrCode(w, http.StatusConflict, "exists", "tenant already exists")
		return
	case err != nil:
		dbErr(w)
		return
	}
	s.Store.AuditIn(t.ID, currentUser(r).Name, "tenant-rename", t.Name+" -> "+name)
	t.Name = name
	writeJSON(w, http.StatusOK, t)
}

func (s *Server) handleDeleteTenant(w http.ResponseWriter, r *http.Request) {
	t := s.tenantFromPath(w, r)
	if t == nil {
		return
	}
	switch err := s.Store.DeleteTenant(t.ID); {
	case errors.Is(err, ErrTenantNotEmpty):
		writeErrCode(w, http.StatusConflict, "tenant_not_empty", "tenant still has firewalls: delete them first")
		return
	case err != nil:
		dbErr(w)
		return
	}
	s.Store.AuditIn(t.ID, currentUser(r).Name, "tenant-delete", t.Name)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// ---- memberships ----

// manageTenant loads {tid} and authorizes membership management: system admins
// may manage any tenant (that is platform administration, not data access),
// everyone else must be tenant admin of it. Non-members get 404.
func (s *Server) manageTenant(w http.ResponseWriter, r *http.Request) *Tenant {
	t := s.tenantFromPath(w, r)
	if t == nil {
		return nil
	}
	u := currentUser(r)
	if u.IsAdmin {
		return t
	}
	role, err := s.tenantRole(u, t.ID)
	if err != nil {
		dbErr(w)
		return nil
	}
	if role == "" {
		writeErr(w, http.StatusNotFound, "no such tenant")
		return nil
	}
	if !Can(role, ActManageMembers) {
		forbidden(w, "insufficient permissions")
		return nil
	}
	return t
}

func (s *Server) handleListMembers(w http.ResponseWriter, r *http.Request) {
	t := s.manageTenant(w, r)
	if t == nil {
		return
	}
	ms, err := s.Store.ListMembers(t.ID)
	if err != nil {
		dbErr(w)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tenant": t, "members": ms})
}

func (s *Server) memberErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrLastTenantAdmin):
		writeErrCode(w, http.StatusConflict, "last_tenant_admin", err.Error())
	case errors.Is(err, ErrBadRole):
		writeErr(w, http.StatusBadRequest, "role must be one of viewer, editor, tenant_admin")
	case errors.Is(err, ErrMemberExists):
		writeErrCode(w, http.StatusConflict, "exists", "already a member (change the role instead)")
	case errors.Is(err, ErrNoSuchUser):
		writeErr(w, http.StatusNotFound, "no such user")
	case errors.Is(err, ErrNoSuchMember):
		writeErr(w, http.StatusNotFound, "no such member")
	default:
		dbErr(w)
	}
}

// POST /api/tenants/{tid}/members {name, role} — adds an EXISTING user by exact
// name. For tenant admins a system admin's account is indistinguishable from a
// missing one (no probing); only a system admin can add a system admin.
func (s *Server) handleAddMember(w http.ResponseWriter, r *http.Request) {
	t := s.manageTenant(w, r)
	if t == nil {
		return
	}
	actor := currentUser(r)
	var body struct {
		Name string `json:"name"`
		Role string `json:"role"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	if !ValidRole(body.Role) {
		s.memberErr(w, ErrBadRole)
		return
	}
	target, err := s.Store.UserByName(strings.TrimSpace(body.Name))
	if err != nil {
		dbErr(w)
		return
	}
	if target == nil || (target.IsAdmin && !actor.IsAdmin) {
		writeErr(w, http.StatusNotFound, "no such user")
		return
	}
	if target.IsRoot && target.ID != actor.ID {
		forbidden(w, "the root account can only be modified by itself")
		return
	}
	// the store re-checks "not already a member" and "not a system admin
	// (unless the actor is one)" inside its transaction
	if err := s.Store.AddMember(t.ID, target.ID, body.Role, actor.IsAdmin); err != nil {
		s.memberErr(w, err)
		return
	}
	s.Store.AuditIn(t.ID, actor.Name, "member-add", "tenant="+t.Name+" user="+target.Name+" role="+body.Role)
	writeJSON(w, http.StatusCreated, Member{UserID: target.ID, Name: target.Name, Role: body.Role,
		SystemAdmin: target.IsAdmin, Disabled: target.Disabled})
}

// memberTarget resolves {uid} to a current member of t and enforces that only
// system admins touch the membership of a system admin. Writes the error.
func (s *Server) memberTarget(w http.ResponseWriter, r *http.Request, t *Tenant) (*User, bool) {
	uid, ok := parseID(r.PathValue("uid"))
	if !ok {
		writeErr(w, http.StatusNotFound, "no such member")
		return nil, false
	}
	target, err := s.Store.UserByID(uid)
	if err != nil {
		dbErr(w)
		return nil, false
	}
	var role string
	if target != nil {
		if role, err = s.Store.MemberRole(t.ID, target.ID); err != nil {
			dbErr(w)
			return nil, false
		}
	}
	if target == nil || role == "" {
		writeErr(w, http.StatusNotFound, "no such member")
		return nil, false
	}
	if target.IsAdmin && !currentUser(r).IsAdmin {
		forbidden(w, "the membership of a system admin can only be changed by a system admin")
		return nil, false
	}
	if target.IsRoot && target.ID != currentUser(r).ID {
		forbidden(w, "the root account can only be modified by itself")
		return nil, false
	}
	return target, true
}

func (s *Server) handleUpdateMember(w http.ResponseWriter, r *http.Request) {
	t := s.manageTenant(w, r)
	if t == nil {
		return
	}
	target, ok := s.memberTarget(w, r, t)
	if !ok {
		return
	}
	var body struct {
		Role string `json:"role"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	if err := s.Store.UpdateMemberRole(t.ID, target.ID, body.Role); err != nil {
		s.memberErr(w, err)
		return
	}
	s.Store.AuditIn(t.ID, currentUser(r).Name, "member-update", "tenant="+t.Name+" user="+target.Name+" role="+body.Role)
	writeJSON(w, http.StatusOK, Member{UserID: target.ID, Name: target.Name, Role: body.Role,
		SystemAdmin: target.IsAdmin, Disabled: target.Disabled})
}

func (s *Server) handleRemoveMember(w http.ResponseWriter, r *http.Request) {
	t := s.manageTenant(w, r)
	if t == nil {
		return
	}
	target, ok := s.memberTarget(w, r, t)
	if !ok {
		return
	}
	if err := s.Store.RemoveMember(t.ID, target.ID); err != nil {
		s.memberErr(w, err)
		return
	}
	s.Store.AuditIn(t.ID, currentUser(r).Name, "member-remove", "tenant="+t.Name+" user="+target.Name)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// ---- users ----

// GET /api/users — system admins only; tenant admins find users by exact name.
func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	us, err := s.Store.ListUsers()
	if err != nil {
		dbErr(w)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": us})
}

// POST /api/users {name, password, admin?, tenant_id?, role?}
//
// System admin: any account, optionally a system admin, optionally with a first
// membership (role defaults to viewer). Tenant admin: tenant_id required and
// must be their own tenant, never a system admin. The new account has to
// change the given password at first login.
func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	actor := currentUser(r)
	var body struct {
		Name     string `json:"name"`
		Password string `json:"password"`
		Admin    bool   `json:"admin"`
		TenantID int64  `json:"tenant_id"`
		Role     string `json:"role"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	name := strings.TrimSpace(body.Name)
	if !validUserName(name) || !validPassword(body.Password) {
		writeErr(w, http.StatusBadRequest, "name required (max 64 characters), password "+
			strconv.Itoa(minPasswordLen)+"-"+strconv.Itoa(maxPasswordLen)+" characters")
		return
	}
	role := body.Role
	if body.TenantID != 0 && role == "" {
		role = RoleViewer // least privilege by default
	}
	if body.TenantID != 0 && !ValidRole(role) {
		s.memberErr(w, ErrBadRole)
		return
	}
	if !actor.IsAdmin {
		if body.Admin {
			forbidden(w, "only a system admin can create a system admin")
			return
		}
		if body.TenantID == 0 {
			writeErrCode(w, http.StatusBadRequest, "tenant_required", "tenant_id required")
			return
		}
		arole, err := s.tenantRole(actor, body.TenantID)
		if err != nil {
			dbErr(w)
			return
		}
		if arole == "" {
			writeErr(w, http.StatusNotFound, "no such tenant")
			return
		}
		if !Can(arole, ActManageMembers) {
			forbidden(w, "insufficient permissions")
			return
		}
		// each account costs a scrypt hash and a name, and 409 on a taken name is
		// an existence probe: bound what a tenant admin can do per hour
		key := "create:" + strconv.FormatInt(actor.ID, 10)
		if !s.createLimiter.allow(key) {
			writeErr(w, http.StatusTooManyRequests, "too many accounts created, try again later")
			return
		}
		s.createLimiter.fail(key)
	} else if body.TenantID != 0 {
		if t, err := s.Store.GetTenant(body.TenantID); err != nil {
			dbErr(w)
			return
		} else if t == nil {
			writeErr(w, http.StatusNotFound, "no such tenant")
			return
		}
	}
	hash, err := HashPassword(body.Password)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "hash error")
		return
	}
	nu, err := s.Store.CreateAccount(NewUser{Name: name, PassHash: hash, SystemAdmin: body.Admin,
		CreatedBy: actor.ID, TenantID: body.TenantID, Role: role})
	switch {
	case errors.Is(err, ErrUserExists):
		writeErrCode(w, http.StatusConflict, "exists", "user already exists")
		return
	case err != nil:
		writeErr(w, http.StatusInternalServerError, "could not create user")
		return
	}
	detail := name
	if body.TenantID != 0 {
		detail += " tenant=" + strconv.FormatInt(body.TenantID, 10) + " role=" + role
	}
	s.Store.AuditIn(body.TenantID, actor.Name, "user-create", detail)
	resp := map[string]any{"id": nu.ID, "name": nu.Name, "admin": nu.IsAdmin, "must_change_password": true}
	if body.TenantID != 0 {
		resp["tenant_id"], resp["role"] = body.TenantID, role
	}
	writeJSON(w, http.StatusCreated, resp)
}

// userTarget loads {id} and applies the root rule: only root itself may modify
// the root account. Writes the error.
func (s *Server) userTarget(w http.ResponseWriter, r *http.Request) (*User, bool) {
	id, ok := parseID(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "no such user")
		return nil, false
	}
	target, err := s.Store.UserByID(id)
	if err != nil {
		dbErr(w)
		return nil, false
	}
	if target == nil {
		writeErr(w, http.StatusNotFound, "no such user")
		return nil, false
	}
	if target.IsRoot && target.ID != currentUser(r).ID {
		forbidden(w, "the root account can only be modified by itself")
		return nil, false
	}
	return target, true
}

func (s *Server) userErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrLastSystemAdmin):
		writeErrCode(w, http.StatusConflict, "last_system_admin", err.Error())
	case errors.Is(err, ErrLastTenantAdmin):
		writeErrCode(w, http.StatusConflict, "last_tenant_admin", err.Error())
	case errors.Is(err, ErrNoSuchUser):
		writeErr(w, http.StatusNotFound, "no such user")
	default:
		dbErr(w)
	}
}

// PATCH /api/users/{id} {system_admin?, disabled?}. Accounts are not renamed:
// names are kept as text in the audit log and in upload history.
func (s *Server) handlePatchUser(w http.ResponseWriter, r *http.Request) {
	actor := currentUser(r)
	target, ok := s.userTarget(w, r)
	if !ok {
		return
	}
	var body struct {
		SystemAdmin *bool `json:"system_admin"`
		Disabled    *bool `json:"disabled"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	if body.SystemAdmin == nil && body.Disabled == nil {
		writeErr(w, http.StatusBadRequest, "nothing to change")
		return
	}
	if target.ID == actor.ID {
		if body.Disabled != nil && *body.Disabled {
			forbidden(w, "you cannot disable your own account")
			return
		}
		if body.SystemAdmin != nil && !*body.SystemAdmin {
			forbidden(w, "you cannot remove your own system admin role")
			return
		}
	}
	if err := s.Store.SetUserFlags(target.ID, body.SystemAdmin, body.Disabled); err != nil {
		s.userErr(w, err)
		return
	}
	var parts []string
	if body.SystemAdmin != nil {
		parts = append(parts, "system_admin="+strconv.FormatBool(*body.SystemAdmin))
	}
	if body.Disabled != nil {
		parts = append(parts, "disabled="+strconv.FormatBool(*body.Disabled))
	}
	s.Store.Audit(actor.Name, "user-update", target.Name+" "+strings.Join(parts, " "))
	nu, _ := s.Store.UserByID(target.ID)
	writeJSON(w, http.StatusOK, map[string]any{"id": nu.ID, "name": nu.Name,
		"system_admin": nu.IsAdmin, "disabled": nu.Disabled})
}

// POST /api/users/{id}/reset-password — sets a random one-time password that
// is returned exactly once; all of the user's sessions are revoked and the
// account must change it at next login.
func (s *Server) handleResetPassword(w http.ResponseWriter, r *http.Request) {
	actor := currentUser(r)
	target, ok := s.userTarget(w, r)
	if !ok {
		return
	}
	if target.ID == actor.ID {
		forbidden(w, "use change password for your own account")
		return
	}
	pw, err := tempPassword()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "token error")
		return
	}
	hash, err := HashPassword(pw)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "hash error")
		return
	}
	if err := s.Store.SetPassword(target.ID, hash, true, ""); err != nil {
		s.userErr(w, err)
		return
	}
	s.Store.Audit(actor.Name, "user-reset-password", target.Name)
	writeJSON(w, http.StatusOK, map[string]any{"name": target.Name, "password": pw, "must_change_password": true})
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	actor := currentUser(r)
	target, ok := s.userTarget(w, r)
	if !ok {
		return
	}
	if target.ID == actor.ID {
		forbidden(w, "you cannot delete your own account")
		return
	}
	if err := s.Store.DeleteUser(target.ID); err != nil {
		s.userErr(w, err)
		return
	}
	s.Store.Audit(actor.Name, "user-delete", target.Name)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// GET /api/audit?tenant_id=&user=&action=&since=&before=&limit= — newest first.
// System admins see every event (platform and all tenants); a tenant admin sees
// the events of the tenants they administer (never platform events such as
// logins). With tenant_id the result is narrowed to that tenant; a tenant admin
// may only name one they administer (404 for non-members, 403 for lower roles).
// Pagination: pass next_before from the previous page as before.
func (s *Server) handleAuditLog(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	q := r.URL.Query()
	f := AuditFilter{User: q.Get("user"), Action: q.Get("action")}
	if v := q.Get("since"); v != "" {
		ts, err := time.Parse(time.RFC3339, v)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "since must be an RFC3339 timestamp")
			return
		}
		f.Since = ts.UTC().Format(time.RFC3339) // stored timestamps are UTC ...Z: compare like with like
	}
	if v := q.Get("before"); v != "" {
		n, ok := parseID(v)
		if !ok {
			writeErr(w, http.StatusBadRequest, "bad before")
			return
		}
		f.Before = n
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			writeErr(w, http.StatusBadRequest, "bad limit")
			return
		}
		f.Limit = n
	}
	mine, err := s.Store.TenantsForUser(u.ID)
	if err != nil {
		dbErr(w)
		return
	}
	if v := q.Get("tenant_id"); v != "" {
		id, ok := parseID(v)
		if !ok {
			writeErr(w, http.StatusBadRequest, "bad tenant_id")
			return
		}
		if !u.IsAdmin {
			role := ""
			for _, t := range mine {
				if t.ID == id {
					role = t.Role
				}
			}
			if role == "" {
				writeErr(w, http.StatusNotFound, "no such tenant")
				return
			}
			if !Can(role, ActViewAudit) {
				forbidden(w, "insufficient permissions")
				return
			}
		}
		f.TenantIDs = []int64{id}
		f.All = u.IsAdmin
	} else if u.IsAdmin {
		f.All = true
	} else {
		for _, t := range mine {
			if Can(t.Role, ActViewAudit) {
				f.TenantIDs = append(f.TenantIDs, t.ID)
			}
		}
		if len(f.TenantIDs) == 0 {
			forbidden(w, "insufficient permissions")
			return
		}
	}
	entries, err := s.Store.ListAudit(f)
	if err != nil {
		dbErr(w)
		return
	}
	resp := map[string]any{"entries": entries}
	if lim := f.Limit; (lim <= 0 && len(entries) == auditDefaultLimit) || (lim > 0 && len(entries) == min(lim, auditMaxLimit)) {
		resp["next_before"] = entries[len(entries)-1].ID
	}
	writeJSON(w, http.StatusOK, resp)
}

// POST /api/me/password {current, new} — allowed while a password change is
// pending. The current password is throttled like logins (it is a password
// oracle for whoever holds the session). Other sessions are revoked.
func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	key := limiterUserKey(u.Name)
	if !s.userLimiter.allow(key) {
		writeErr(w, http.StatusTooManyRequests, "too many attempts, try again later")
		return
	}
	var body struct {
		Current string `json:"current"`
		New     string `json:"new"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	if !acquireScrypt(r.Context()) {
		writeErr(w, http.StatusServiceUnavailable, "server busy, try again shortly")
		return
	}
	currentOK := verifyPassword(body.Current, u.PassHash)
	releaseScrypt()
	if !currentOK {
		s.userLimiter.fail(key)
		s.Store.Audit(u.Name, "password-change-failed", s.clientIP(r))
		writeErrCode(w, http.StatusForbidden, "bad_password", "current password is wrong")
		return
	}
	if !validPassword(body.New) || body.New == body.Current {
		writeErr(w, http.StatusBadRequest, "new password must be "+strconv.Itoa(minPasswordLen)+"-"+
			strconv.Itoa(maxPasswordLen)+" characters and differ from the current one")
		return
	}
	hash, err := HashPassword(body.New)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "hash error")
		return
	}
	keep := ""
	if c, err := r.Cookie(sessionCookie); err == nil {
		keep = sha256Sum(c.Value)
	}
	if err := s.Store.SetPassword(u.ID, hash, false, keep); err != nil {
		dbErr(w)
		return
	}
	s.Store.Audit(u.Name, "password-change", s.clientIP(r))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
