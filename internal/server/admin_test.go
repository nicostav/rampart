package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"testing"
)

func (f *authzFixture) login(t *testing.T, name, pw string) *client {
	t.Helper()
	c := &client{t: t, base: f.ts, jar: map[string]string{}}
	if code, raw, _ := c.do("POST", "/api/login", map[string]string{"name": name, "password": pw}, ""); code != 200 {
		t.Fatalf("login %s = %d %s", name, code, raw)
	}
	return c
}

func status(c *client, method, path string, body any) int {
	code, _, _ := c.do(method, path, body, "")
	return code
}

func decode[T any](t *testing.T, raw []byte) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("decode %s: %v", raw, err)
	}
	return v
}

func (f *authzFixture) tenantPath(tn *Tenant, suffix string) string {
	return "/api/tenants/" + itoa(tn.ID) + suffix
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

func (f *authzFixture) uid(t *testing.T, name string) string {
	return itoa(mustUser(t, f.st, name).ID)
}

func TestTenantCRUD(t *testing.T) {
	f := newAuthzFixture(t)
	sys := f.clients["sysadmin"]

	// only system admins create / rename / delete tenants
	for _, u := range []string{"t1admin", "t1editor", "outsider"} {
		if code := status(f.clients[u], "POST", "/api/tenants", map[string]string{"name": "x"}); code != http.StatusForbidden {
			t.Errorf("%s create tenant = %d, want 403", u, code)
		}
	}
	code, raw, _ := sys.do("POST", "/api/tenants", map[string]string{"name": "  Globex  "}, "")
	if code != http.StatusCreated {
		t.Fatalf("create = %d %s", code, raw)
	}
	gx := decode[Tenant](t, raw)
	if gx.Name != "Globex" {
		t.Errorf("name not trimmed: %q", gx.Name)
	}
	if code := status(sys, "POST", "/api/tenants", map[string]string{"name": "Globex"}); code != http.StatusConflict {
		t.Errorf("duplicate = %d, want 409", code)
	}
	if code := status(sys, "POST", "/api/tenants", map[string]string{"name": "  "}); code != http.StatusBadRequest {
		t.Errorf("empty name = %d, want 400", code)
	}
	if code := status(sys, "POST", "/api/tenants", map[string]string{"name": strings.Repeat("x", 65)}); code != http.StatusBadRequest {
		t.Errorf("65-char name = %d, want 400", code)
	}
	if code := status(sys, "PATCH", f.tenantPath(&gx, ""), map[string]string{"name": "one"}); code != http.StatusConflict {
		t.Errorf("rename onto an existing name = %d, want 409", code)
	}
	if code := status(sys, "PATCH", f.tenantPath(&gx, ""), map[string]string{"name": "Globex Inc"}); code != 200 {
		t.Errorf("rename = %d", code)
	}

	// listing: system admin sees everything with counts; others only their tenants
	f.firewall(t, f.t1)
	_, raw, _ = sys.do("GET", "/api/tenants", nil, "")
	all := decode[struct{ Tenants []tenantView }](t, raw).Tenants
	var sawT1 bool
	for _, tv := range all {
		if tv.ID == f.t1.ID {
			sawT1 = true
			if tv.FirewallCount == nil || *tv.FirewallCount != 1 || tv.MemberCount == nil || *tv.MemberCount != 4 {
				t.Errorf("tenant one counts = %v/%v, want 1 firewall / 4 members", tv.FirewallCount, tv.MemberCount)
			}
		}
	}
	if !sawT1 || len(all) < 4 { // Default, one, two, Globex Inc
		t.Errorf("system admin sees %d tenants (one: %v)", len(all), sawT1)
	}
	_, raw, _ = f.clients["multi"].do("GET", "/api/tenants", nil, "")
	mine := decode[struct{ Tenants []tenantView }](t, raw).Tenants
	if len(mine) != 2 || mine[0].FirewallCount != nil || mine[0].Role == "" {
		t.Errorf("multi's tenants = %+v", mine)
	}

	// a tenant with firewalls cannot be deleted; an empty one can
	if code := status(sys, "DELETE", f.tenantPath(f.t1, ""), nil); code != http.StatusConflict {
		t.Errorf("delete non-empty tenant = %d, want 409", code)
	}
	if code := status(f.clients["t1admin"], "DELETE", f.tenantPath(&gx, ""), nil); code != http.StatusForbidden {
		t.Errorf("tenant admin deleting a tenant = %d, want 403", code)
	}
	if code := status(sys, "DELETE", f.tenantPath(&gx, ""), nil); code != 200 {
		t.Errorf("delete empty tenant = %d", code)
	}
	if code := status(sys, "DELETE", f.tenantPath(&gx, ""), nil); code != http.StatusNotFound {
		t.Errorf("delete twice = %d, want 404", code)
	}
}

func TestMembershipManagement(t *testing.T) {
	f := newAuthzFixture(t)
	sys, ta := f.clients["sysadmin"], f.clients["t1admin"]
	members := f.tenantPath(f.t1, "/members")

	// who may even look at / manage the member list
	for u, want := range map[string]int{"t1admin": 200, "sysadmin": 200, "t1editor": 403, "t1viewer": 403, "t2admin": 404, "outsider": 404} {
		if code := status(f.clients[u], "GET", members, nil); code != want {
			t.Errorf("%s GET members = %d, want %d", u, code, want)
		}
	}

	// tenant admin adds an existing user by exact name
	if code := status(ta, "POST", members, map[string]string{"name": "outsider", "role": "viewer"}); code != http.StatusCreated {
		t.Fatalf("add outsider = %d", code)
	}
	if code := status(f.clients["outsider"], "GET", "/api/tenants", nil); code != 200 {
		t.Fatal("outsider cannot list tenants")
	}
	if code := status(ta, "POST", members, map[string]string{"name": "outsider", "role": "editor"}); code != http.StatusConflict {
		t.Errorf("add twice = %d, want 409", code)
	}
	if code := status(ta, "POST", members, map[string]string{"name": "nobody", "role": "viewer"}); code != http.StatusNotFound {
		t.Errorf("unknown user = %d, want 404", code)
	}
	if code := status(ta, "POST", members, map[string]string{"name": "OUTSIDER", "role": "viewer"}); code != http.StatusNotFound {
		t.Errorf("non-exact name = %d, want 404", code)
	}
	if code := status(ta, "POST", members, map[string]string{"name": "t2admin", "role": "god"}); code != http.StatusBadRequest {
		t.Errorf("bad role = %d, want 400", code)
	}
	// a system admin account is indistinguishable from a missing one for tenant admins
	if code := status(ta, "POST", members, map[string]string{"name": "sysadmin", "role": "viewer"}); code != http.StatusNotFound {
		t.Errorf("tenant admin adding a system admin = %d, want 404", code)
	}
	// ...and tenant admins cannot manage other tenants
	if code := status(ta, "POST", f.tenantPath(f.t2, "/members"), map[string]string{"name": "outsider", "role": "viewer"}); code != http.StatusNotFound {
		t.Errorf("foreign tenant = %d, want 404", code)
	}

	// role change and removal by the tenant admin
	outsiderID := f.uid(t, "outsider")
	if code := status(ta, "PATCH", members+"/"+outsiderID, map[string]string{"role": "editor"}); code != 200 {
		t.Errorf("promote = %d", code)
	}
	if r, _ := f.st.MemberRole(f.t1.ID, mustUser(t, f.st, "outsider").ID); r != RoleEditor {
		t.Errorf("role after PATCH = %q", r)
	}
	if code := status(ta, "PATCH", members+"/"+outsiderID, map[string]string{"role": "god"}); code != http.StatusBadRequest {
		t.Errorf("PATCH bad role = %d, want 400", code)
	}
	if code := status(ta, "DELETE", members+"/"+outsiderID, nil); code != 200 {
		t.Errorf("remove = %d", code)
	}
	if code := status(ta, "DELETE", members+"/"+outsiderID, nil); code != http.StatusNotFound {
		t.Errorf("remove twice = %d, want 404", code)
	}

	// break-glass: a system admin adds itself; tenant admins see it but cannot touch it
	if code := status(sys, "POST", members, map[string]string{"name": "sysadmin", "role": "tenant_admin"}); code != http.StatusCreated {
		t.Fatalf("system admin self-add = %d", code)
	}
	_, raw, _ := ta.do("GET", members, nil, "")
	var sawSys bool
	for _, m := range decode[struct{ Members []Member }](t, raw).Members {
		if m.Name == "sysadmin" {
			sawSys = m.SystemAdmin
		}
	}
	if !sawSys {
		t.Error("tenant admin does not see the system admin's membership (or it is not flagged)")
	}
	sysID := f.uid(t, "sysadmin")
	if code := status(ta, "PATCH", members+"/"+sysID, map[string]string{"role": "viewer"}); code != http.StatusForbidden {
		t.Errorf("tenant admin editing a system admin's membership = %d, want 403", code)
	}
	if code := status(ta, "DELETE", members+"/"+sysID, nil); code != http.StatusForbidden {
		t.Errorf("tenant admin removing a system admin's membership = %d, want 403", code)
	}
	if code := status(sys, "PATCH", members+"/"+sysID, map[string]string{"role": "viewer"}); code != 200 {
		t.Errorf("system admin editing own membership = %d", code)
	}
	if code := status(sys, "DELETE", members+"/"+sysID, nil); code != 200 {
		t.Errorf("system admin leaving = %d", code)
	}
	// system admins can manage memberships of tenants they are not in (no data access)
	if code := status(sys, "POST", f.tenantPath(f.t2, "/members"), map[string]string{"name": "outsider", "role": "viewer"}); code != http.StatusCreated {
		t.Errorf("system admin adds to a foreign tenant = %d", code)
	}
	if code := status(sys, "GET", "/api/firewalls/"+f.firewall(t, f.t2), nil); code != http.StatusNotFound {
		t.Errorf("…but still cannot read its firewalls = %d, want 404", code)
	}
}

func TestLastTenantAdminProtectedOverAPI(t *testing.T) {
	f := newAuthzFixture(t)
	solo := f.t1 // t1admin is its only tenant admin
	ta := f.clients["t1admin"]
	id := f.uid(t, "t1admin")
	if code := status(ta, "DELETE", f.tenantPath(solo, "/members/"+id), nil); code != http.StatusConflict {
		t.Errorf("removing the last tenant admin = %d, want 409", code)
	}
	if code := status(ta, "PATCH", f.tenantPath(solo, "/members/"+id), map[string]string{"role": "viewer"}); code != http.StatusConflict {
		t.Errorf("demoting the last tenant admin = %d, want 409", code)
	}
}

func TestCreateUserByTenantAdminAndForcedPasswordChange(t *testing.T) {
	f := newAuthzFixture(t)
	ta := f.clients["t1admin"]

	code, raw, _ := ta.do("POST", "/api/users", map[string]any{"name": "newbie", "password": "first-password", "tenant_id": f.t1.ID, "role": "editor"}, "")
	if code != http.StatusCreated {
		t.Fatalf("tenant admin creates a user = %d %s", code, raw)
	}
	nu := mustUser(t, f.st, "newbie")
	if r, _ := f.st.MemberRole(f.t1.ID, nu.ID); r != RoleEditor || !nu.MustChangePassword || nu.IsAdmin {
		t.Errorf("new user: role=%q must_change=%v admin=%v", r, nu.MustChangePassword, nu.IsAdmin)
	}
	var createdBy int64
	f.st.db.QueryRow("SELECT COALESCE(created_by,0) FROM users WHERE id = ?", nu.ID).Scan(&createdBy)
	if createdBy != mustUser(t, f.st, "t1admin").ID {
		t.Errorf("created_by = %d", createdBy)
	}

	// default role is the least privilege
	if code := status(ta, "POST", "/api/users", map[string]any{"name": "lowly", "password": "first-password", "tenant_id": f.t1.ID}); code != http.StatusCreated {
		t.Fatal("create without role failed")
	}
	if r, _ := f.st.MemberRole(f.t1.ID, mustUser(t, f.st, "lowly").ID); r != RoleViewer {
		t.Errorf("default role = %q, want viewer", r)
	}

	// what a tenant admin may not do
	for name, c := range map[string]struct {
		client *client
		body   map[string]any
		want   int
	}{
		"system admin flag":  {ta, map[string]any{"name": "a1", "password": "first-password", "tenant_id": f.t1.ID, "admin": true}, 403},
		"foreign tenant":     {ta, map[string]any{"name": "a2", "password": "first-password", "tenant_id": f.t2.ID}, 404},
		"missing tenant":     {ta, map[string]any{"name": "a3", "password": "first-password", "tenant_id": 99999}, 404},
		"no tenant":          {ta, map[string]any{"name": "a4", "password": "first-password"}, 400},
		"editor may not":     {f.clients["t1editor"], map[string]any{"name": "a5", "password": "first-password", "tenant_id": f.t1.ID}, 403},
		"viewer may not":     {f.clients["t1viewer"], map[string]any{"name": "a6", "password": "first-password", "tenant_id": f.t1.ID}, 403},
		"duplicate":          {ta, map[string]any{"name": "newbie", "password": "first-password", "tenant_id": f.t1.ID}, 409},
		"duplicate any case": {ta, map[string]any{"name": "NewBie", "password": "first-password", "tenant_id": f.t1.ID}, 409},
		"short password":     {ta, map[string]any{"name": "a7", "password": "short", "tenant_id": f.t1.ID}, 400},
		"control char name":  {ta, map[string]any{"name": "a\x00b", "password": "first-password", "tenant_id": f.t1.ID}, 400},
		"long name":          {ta, map[string]any{"name": strings.Repeat("n", 65), "password": "first-password", "tenant_id": f.t1.ID}, 400},
		"bad role":           {ta, map[string]any{"name": "a8", "password": "first-password", "tenant_id": f.t1.ID, "role": "root"}, 400},
	} {
		if code := status(c.client, "POST", "/api/users", c.body); code != c.want {
			t.Errorf("%s: POST /api/users = %d, want %d", name, code, c.want)
		}
	}
	if u, _ := f.st.UserByName("a1"); u != nil {
		t.Error("rejected request still created a user")
	}

	// system admin: plain user, system admin, and a user with a first membership
	sys := f.clients["sysadmin"]
	if code := status(sys, "POST", "/api/users", map[string]any{"name": "sa2", "password": "first-password", "admin": true}); code != http.StatusCreated {
		t.Errorf("sys creates system admin = %d", code)
	}
	if code := status(sys, "POST", "/api/users", map[string]any{"name": "m2", "password": "first-password", "tenant_id": 99999}); code != http.StatusNotFound {
		t.Errorf("sys creates into a missing tenant = %d, want 404", code)
	}

	// forced change: login works, everything else is blocked until the password changes
	c := f.login(t, "newbie", "first-password")
	code, raw, _ = c.do("GET", "/api/me", nil, "")
	if code != 200 || !decode[struct {
		M bool `json:"must_change_password"`
	}](t, raw).M {
		t.Fatalf("/api/me = %d %s", code, raw)
	}
	for _, p := range [][2]string{{"GET", "/api/firewalls"}, {"GET", "/api/tenants"}, {"POST", "/api/firewalls"}, {"GET", "/api/users"}} {
		code, raw, _ := c.do(p[0], p[1], nil, "")
		if code != http.StatusForbidden || !strings.Contains(string(raw), "password_change_required") {
			t.Errorf("%s %s while password change pending = %d %s", p[0], p[1], code, raw)
		}
	}
	if code := status(c, "POST", "/api/me/password", map[string]string{"current": "WRONG-password", "new": "second-password"}); code != http.StatusForbidden {
		t.Errorf("wrong current password = %d, want 403", code)
	}
	if code := status(c, "POST", "/api/me/password", map[string]string{"current": "first-password", "new": "short"}); code != http.StatusBadRequest {
		t.Errorf("short new password = %d, want 400", code)
	}
	if code := status(c, "POST", "/api/me/password", map[string]string{"current": "first-password", "new": "first-password"}); code != http.StatusBadRequest {
		t.Errorf("unchanged password = %d, want 400", code)
	}
	if code := status(c, "POST", "/api/me/password", map[string]string{"current": "first-password", "new": "second-password"}); code != 200 {
		t.Fatalf("change password = %d", code)
	}
	if code := status(c, "GET", "/api/firewalls", nil); code != 200 {
		t.Errorf("after the change the account must work, got %d", code)
	}
	fresh := &client{t: t, base: f.ts, jar: map[string]string{}}
	if code := status(fresh, "POST", "/api/login", map[string]string{"name": "newbie", "password": "first-password"}); code != http.StatusUnauthorized {
		t.Errorf("old password still works: %d", code)
	}
}

func TestChangePasswordRevokesOtherSessionsAndThrottles(t *testing.T) {
	f := newAuthzFixture(t)
	a := f.clients["t1editor"]
	b := f.login(t, "t1editor", "pw-pw-pw-pw")
	if code := status(a, "POST", "/api/me/password", map[string]string{"current": "pw-pw-pw-pw", "new": "brand-new-pw"}); code != 200 {
		t.Fatalf("change = %d", code)
	}
	if code := status(a, "GET", "/api/firewalls", nil); code != 200 {
		t.Errorf("the session that changed the password must survive, got %d", code)
	}
	if code := status(b, "GET", "/api/firewalls", nil); code != http.StatusUnauthorized {
		t.Errorf("other session after a password change = %d, want 401", code)
	}
	// the current password is not a free oracle: failures are throttled
	var last int
	for i := 0; i < 21; i++ {
		last = status(a, "POST", "/api/me/password", map[string]string{"current": "nope-nope-nope", "new": "whatever-new-pw"})
	}
	if last != http.StatusTooManyRequests {
		t.Errorf("21st wrong current password = %d, want 429", last)
	}
}

func TestUserPatchRulesAndSessionRevocation(t *testing.T) {
	f := newAuthzFixture(t)
	sys := f.clients["sysadmin"]
	root := f.login(t, "admin", "test-password-123")
	f.st.db.Exec("UPDATE users SET is_root = 1 WHERE name = 'admin'")
	adminID, sysID := f.uid(t, "admin"), f.uid(t, "sysadmin")

	// only system admins
	if code := status(f.clients["t1admin"], "PATCH", "/api/users/"+sysID, map[string]any{"disabled": true}); code != http.StatusForbidden {
		t.Errorf("tenant admin PATCH user = %d, want 403", code)
	}
	if code := status(f.clients["t1admin"], "GET", "/api/users", nil); code != http.StatusForbidden {
		t.Errorf("tenant admin GET /api/users = %d, want 403 (no user enumeration)", code)
	}
	// root is protected from other system admins, in every route
	for _, p := range [][2]string{{"PATCH", "/api/users/" + adminID}, {"DELETE", "/api/users/" + adminID}, {"POST", "/api/users/" + adminID + "/reset-password"}} {
		if code := status(sys, p[0], p[1], map[string]any{"disabled": true}); code != http.StatusForbidden {
			t.Errorf("system admin %s %s on root = %d, want 403", p[0], p[1], code)
		}
	}
	// nobody locks themselves out
	if code := status(root, "PATCH", "/api/users/"+adminID, map[string]any{"disabled": true}); code != http.StatusForbidden {
		t.Errorf("self-disable = %d, want 403", code)
	}
	if code := status(root, "PATCH", "/api/users/"+adminID, map[string]any{"system_admin": false}); code != http.StatusForbidden {
		t.Errorf("self-demote = %d, want 403", code)
	}
	if code := status(root, "DELETE", "/api/users/"+adminID, nil); code != http.StatusForbidden {
		t.Errorf("self-delete = %d, want 403", code)
	}
	if code := status(root, "POST", "/api/users/"+adminID+"/reset-password", nil); code != http.StatusForbidden {
		t.Errorf("self reset = %d, want 403", code)
	}
	if code := status(root, "PATCH", "/api/users/"+sysID, map[string]any{}); code != http.StatusBadRequest {
		t.Errorf("empty patch = %d, want 400", code)
	}
	if code := status(root, "PATCH", "/api/users/99999", map[string]any{"disabled": true}); code != http.StatusNotFound {
		t.Errorf("unknown user = %d, want 404", code)
	}

	// disabling kills open sessions at once and blocks login; enabling restores
	victim := f.clients["t1admin"]
	vid := f.uid(t, "t1admin")
	if code := status(sys, "PATCH", "/api/users/"+vid, map[string]any{"disabled": true}); code != 200 {
		t.Fatalf("disable = %d", code)
	}
	if code := status(victim, "GET", "/api/firewalls", nil); code != http.StatusUnauthorized {
		t.Errorf("open session of a disabled user = %d, want 401", code)
	}
	nobody := &client{t: t, base: f.ts, jar: map[string]string{}}
	if code := status(nobody, "POST", "/api/login", map[string]string{"name": "t1admin", "password": "pw-pw-pw-pw"}); code != http.StatusUnauthorized {
		t.Errorf("login while disabled = %d, want 401", code)
	}
	if code := status(sys, "PATCH", "/api/users/"+vid, map[string]any{"disabled": false}); code != 200 {
		t.Fatalf("enable = %d", code)
	}
	f.login(t, "t1admin", "pw-pw-pw-pw")

	// promotion takes effect immediately for an open session, and is reversible
	ed := f.clients["t1editor"]
	eid := f.uid(t, "t1editor")
	if code := status(ed, "GET", "/api/users", nil); code != http.StatusForbidden {
		t.Fatalf("precondition: editor is not a system admin (%d)", code)
	}
	if code := status(sys, "PATCH", "/api/users/"+eid, map[string]any{"system_admin": true}); code != 200 {
		t.Fatalf("promote = %d", code)
	}
	code, raw, _ := ed.do("GET", "/api/users", nil, "")
	if code != 200 {
		t.Fatalf("promoted user GET /api/users = %d", code)
	}
	users := decode[struct{ Users []UserInfo }](t, raw).Users
	var sawEditor bool
	for _, u := range users {
		if u.Name == "t1editor" {
			sawEditor = u.SystemAdmin && len(u.Tenants) == 1 && u.Tenants[0].Role == RoleEditor
		}
		if strings.Contains(string(raw), "pass_hash") || strings.Contains(string(raw), "scrypt$") {
			t.Fatal("user list leaks password hashes")
		}
	}
	if !sawEditor {
		t.Errorf("user list wrong: %s", raw)
	}
	if code := status(sys, "PATCH", "/api/users/"+eid, map[string]any{"system_admin": false}); code != 200 {
		t.Fatalf("demote = %d", code)
	}
	if code := status(ed, "GET", "/api/users", nil); code != http.StatusForbidden {
		t.Errorf("demoted user still system admin: %d", code)
	}
	// and a system admin's flag does not give data access
	if code := status(sys, "GET", "/api/firewalls/"+f.firewall(t, f.t1), nil); code != http.StatusNotFound {
		t.Errorf("system admin read of a firewall = %d, want 404", code)
	}
}

func TestResetPassword(t *testing.T) {
	f := newAuthzFixture(t)
	sys := f.clients["sysadmin"]
	victim := f.clients["t1viewer"]
	id := f.uid(t, "t1viewer")

	if code := status(f.clients["t1admin"], "POST", "/api/users/"+id+"/reset-password", nil); code != http.StatusForbidden {
		t.Errorf("tenant admin reset = %d, want 403", code)
	}
	code, raw, h := sys.do("POST", "/api/users/"+id+"/reset-password", nil, "")
	if code != 200 {
		t.Fatalf("reset = %d %s", code, raw)
	}
	if h.Get("Cache-Control") != "no-store" {
		t.Error("the one-time password response must not be cacheable")
	}
	tmp := decode[struct{ Password string }](t, raw).Password
	if len(tmp) < 16 {
		t.Fatalf("temporary password too short: %q", tmp)
	}
	if code := status(victim, "GET", "/api/firewalls", nil); code != http.StatusUnauthorized {
		t.Errorf("old session after reset = %d, want 401", code)
	}
	fresh := &client{t: t, base: f.ts, jar: map[string]string{}}
	if code := status(fresh, "POST", "/api/login", map[string]string{"name": "t1viewer", "password": "pw-pw-pw-pw"}); code != http.StatusUnauthorized {
		t.Errorf("old password after reset = %d, want 401", code)
	}
	c := f.login(t, "t1viewer", tmp)
	if code := status(c, "GET", "/api/firewalls", nil); code != http.StatusForbidden {
		t.Errorf("work before changing the temporary password = %d, want 403", code)
	}
	if code := status(c, "POST", "/api/me/password", map[string]string{"current": tmp, "new": "chosen-by-user"}); code != 200 {
		t.Fatalf("change temp password = %d", code)
	}
	if code := status(c, "GET", "/api/firewalls", nil); code != 200 {
		t.Errorf("after changing = %d", code)
	}
	// every reset yields a different password, and the log never contains it
	_, raw2, _ := sys.do("POST", "/api/users/"+id+"/reset-password", nil, "")
	if decode[struct{ Password string }](t, raw2).Password == tmp {
		t.Error("reset passwords repeat")
	}
	var leaked int
	f.st.db.QueryRow("SELECT COUNT(*) FROM audit WHERE detail LIKE ? OR detail LIKE ?", "%"+tmp+"%", "%scrypt$%").Scan(&leaked)
	if leaked != 0 {
		t.Error("a password or hash ended up in the audit log")
	}
}

func TestDeleteUserOverAPI(t *testing.T) {
	f := newAuthzFixture(t)
	sys := f.clients["sysadmin"]
	if code := status(f.clients["t1admin"], "DELETE", "/api/users/"+f.uid(t, "t1viewer"), nil); code != http.StatusForbidden {
		t.Errorf("tenant admin delete user = %d, want 403", code)
	}
	vid := mustUser(t, f.st, "t1viewer").ID
	if code := status(sys, "DELETE", "/api/users/"+itoa(vid), nil); code != 200 {
		t.Fatalf("delete = %d", code)
	}
	if u, _ := f.st.UserByName("t1viewer"); u != nil {
		t.Error("user still exists")
	}
	if r, _ := f.st.MemberRole(f.t1.ID, vid); r != "" {
		t.Error("membership survived the user")
	}
	if code := status(f.clients["t1viewer"], "GET", "/api/firewalls", nil); code != http.StatusUnauthorized {
		t.Errorf("deleted user's session = %d, want 401", code)
	}
	// tenant two has two admins (t2admin, multi): the second-to-last may go, the last may not
	if code := status(sys, "DELETE", "/api/users/"+f.uid(t, "t2admin"), nil); code != 200 {
		t.Errorf("delete one of two tenant admins = %d", code)
	}
	if code := status(sys, "DELETE", "/api/users/"+f.uid(t, "multi"), nil); code != http.StatusConflict {
		t.Errorf("delete the last tenant admin = %d, want 409", code)
	}
}

func TestAdminActionsAreAudited(t *testing.T) {
	f := newAuthzFixture(t)
	sys, ta := f.clients["sysadmin"], f.clients["t1admin"]
	status(sys, "POST", "/api/tenants", map[string]string{"name": "Audited"})
	status(ta, "POST", "/api/users", map[string]any{"name": "aud", "password": "first-password", "tenant_id": f.t1.ID})
	status(ta, "POST", f.tenantPath(f.t1, "/members"), map[string]string{"name": "outsider", "role": "viewer"})
	status(sys, "PATCH", "/api/users/"+f.uid(t, "outsider"), map[string]any{"disabled": true})
	for _, want := range []struct{ user, action string }{
		{"sysadmin", "tenant-create"}, {"t1admin", "user-create"}, {"t1admin", "member-add"}, {"sysadmin", "user-update"},
	} {
		var n int
		f.st.db.QueryRow("SELECT COUNT(*) FROM audit WHERE user = ? AND action = ?", want.user, want.action).Scan(&n)
		if n != 1 {
			t.Errorf("audit rows for %s/%s = %d, want 1", want.user, want.action, n)
		}
	}
}

// The "last active system admin" rules cannot be hit through the API (the
// actor is always a surviving system admin), so they are checked on the store,
// which is also what a future CLI recovery command would use.
func TestStoreLastSystemAdminGuard(t *testing.T) {
	st := openTestStore(t)
	a, _ := st.CreateUser("a", "h", true)
	b, _ := st.CreateUser("b", "h", true)
	no, yes := false, true

	if err := st.SetUserFlags(a.ID, nil, &yes); err != nil {
		t.Fatalf("disable one of two: %v", err)
	}
	// a is disabled, so b is the only ACTIVE system admin
	if err := st.SetUserFlags(b.ID, &no, nil); !errors.Is(err, ErrLastSystemAdmin) {
		t.Errorf("demote the last active system admin: %v", err)
	}
	if err := st.SetUserFlags(b.ID, nil, &yes); !errors.Is(err, ErrLastSystemAdmin) {
		t.Errorf("disable the last active system admin: %v", err)
	}
	if err := st.DeleteUser(b.ID); !errors.Is(err, ErrLastSystemAdmin) {
		t.Errorf("delete the last active system admin: %v", err)
	}
	// re-enabling a makes b free to go
	if err := st.SetUserFlags(a.ID, nil, &no); err != nil {
		t.Fatal(err)
	}
	if err := st.SetUserFlags(b.ID, &no, nil); err != nil {
		t.Errorf("demote with another active admin present: %v", err)
	}
	if err := st.SetUserFlags(9999, &yes, nil); !errors.Is(err, ErrNoSuchUser) {
		t.Errorf("unknown user: %v", err)
	}
	if err := st.DeleteUser(9999); !errors.Is(err, ErrNoSuchUser) {
		t.Errorf("delete unknown user: %v", err)
	}
	if err := st.SetPassword(9999, "h", false, ""); !errors.Is(err, ErrNoSuchUser) {
		t.Errorf("password of unknown user: %v", err)
	}
}

func TestValidUserName(t *testing.T) {
	for name, want := range map[string]bool{
		"alice": true, "Zoë Müller": true, "a": true, strings.Repeat("x", 64): true,
		"": false, strings.Repeat("x", 65): false, "bad\x00": false, "tab\there": false, "new\nline": false,
	} {
		if got := validUserName(name); got != want {
			t.Errorf("validUserName(%q) = %v, want %v", name, got, want)
		}
	}
}
