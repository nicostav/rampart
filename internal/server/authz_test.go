package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
)

func TestCanMatrix(t *testing.T) {
	type row struct {
		role string
		want map[Action]bool
	}
	rows := []row{
		{"", map[Action]bool{ActRead: false, ActWrite: false, ActCreate: false, ActDelete: false, ActManageMembers: false, ActViewAudit: false}},
		{RoleViewer, map[Action]bool{ActRead: true, ActWrite: false, ActCreate: false, ActDelete: false, ActManageMembers: false, ActViewAudit: false}},
		{RoleEditor, map[Action]bool{ActRead: true, ActWrite: true, ActCreate: true, ActDelete: false, ActManageMembers: false, ActViewAudit: false}},
		{RoleTenantAdmin, map[Action]bool{ActRead: true, ActWrite: true, ActCreate: true, ActDelete: true, ActManageMembers: true, ActViewAudit: true}},
		{"bogus", map[Action]bool{ActRead: false, ActWrite: false, ActCreate: false, ActDelete: false, ActManageMembers: false, ActViewAudit: false}},
	}
	for _, r := range rows {
		for act, want := range r.want {
			if got := Can(r.role, act); got != want {
				t.Errorf("Can(%q, %d) = %v, want %v", r.role, act, got, want)
			}
		}
	}
	if Can(RoleTenantAdmin, Action(99)) {
		t.Error("unknown action must never be allowed")
	}
}

type authzFixture struct {
	st      *Store
	ts      string
	t1, t2  *Tenant
	clients map[string]*client
}

// newAuthzFixture builds two tenants and one user per interesting situation:
//
//	sysadmin  system admin, member of nothing
//	t1admin / t1editor / t1viewer   roles in tenant 1 only
//	t2admin   tenant admin of tenant 2 only (foreign to tenant 1)
//	multi     viewer in tenant 1, tenant admin in tenant 2
//	outsider  member of nothing
func newAuthzFixture(t *testing.T) *authzFixture {
	t.Helper()
	_, st, ts := newTestServer(t)
	hash, _ := HashPassword("pw-pw-pw-pw")
	f := &authzFixture{st: st, ts: ts.URL, clients: map[string]*client{}}
	f.t1, _ = st.CreateTenant("one")
	f.t2, _ = st.CreateTenant("two")
	add := func(name string, admin bool, memberships map[*Tenant]string) {
		u, err := st.CreateUser(name, hash, admin)
		if err != nil {
			t.Fatal(err)
		}
		for tn, role := range memberships {
			if err := st.SetMember(tn.ID, u.ID, role); err != nil {
				t.Fatal(err)
			}
		}
		c := &client{t: t, base: ts.URL, jar: map[string]string{}}
		if code, raw, _ := c.do("POST", "/api/login", map[string]string{"name": name, "password": "pw-pw-pw-pw"}, ""); code != 200 {
			t.Fatalf("login %s = %d %s", name, code, raw)
		}
		f.clients[name] = c
	}
	add("sysadmin", true, nil)
	add("t1admin", false, map[*Tenant]string{f.t1: RoleTenantAdmin})
	add("t1editor", false, map[*Tenant]string{f.t1: RoleEditor})
	add("t1viewer", false, map[*Tenant]string{f.t1: RoleViewer})
	add("t2admin", false, map[*Tenant]string{f.t2: RoleTenantAdmin})
	add("multi", false, map[*Tenant]string{f.t1: RoleViewer, f.t2: RoleTenantAdmin})
	add("outsider", false, nil)
	return f
}

// firewall creates a fresh firewall in the tenant (a new one per request, as
// some of the requests under test delete it).
func (f *authzFixture) firewall(t *testing.T, tn *Tenant) string {
	t.Helper()
	id := newID()
	if err := f.st.CreateFirewall(Firewall{ID: id, Name: "fw-" + id[:4], Vendor: "mikrotik",
		Owner: "x", Created: now(), TenantID: tn.ID}); err != nil {
		t.Fatal(err)
	}
	return id
}

// TestFirewallAuthorizationMatrix: every firewall endpoint × every kind of
// caller. "allowed" means the permission check passed (the request may still
// fail later on validation, e.g. no multipart body or no files uploaded).
func TestFirewallAuthorizationMatrix(t *testing.T) {
	f := newAuthzFixture(t)

	const (
		deny404 = "404" // not a member of the firewall's tenant: invisible
		deny403 = "403" // member, but the role is too low
		allow   = "ok"
	)
	type ep struct {
		name         string
		method, path string // path has %s for the firewall id
		body         any
	}
	eps := []ep{
		{"get", "GET", "/api/firewalls/%s", nil},
		{"files", "GET", "/api/firewalls/%s/files", nil},
		{"data", "GET", "/api/firewalls/%s/data", nil},
		{"audit", "GET", "/api/firewalls/%s/audit", nil},
		{"diff", "GET", "/api/firewalls/%s/diff?from=a.rsc&to=b.rsc", nil},
		{"review", "POST", "/api/review", "review"},
		{"auditexport", "POST", "/api/audit/export", "auditexport"},
		{"trace", "POST", "/api/trace", "trace"},
		{"patch", "PATCH", "/api/firewalls/%s", map[string]string{"name": "renamed"}},
		{"upload", "POST", "/api/firewalls/%s/upload", map[string]string{}},
		{"delete-file", "DELETE", "/api/firewalls/%s/files/x.rsc", nil},
		{"delete", "DELETE", "/api/firewalls/%s", nil},
	}
	// expectation per endpoint for callers whose role in tenant 1 is: none / viewer / editor / admin
	type want struct{ none, viewer, editor, admin string }
	exp := map[string]want{
		"get":         {deny404, allow, allow, allow},
		"files":       {deny404, allow, allow, allow},
		"data":        {deny404, allow, allow, allow},
		"audit":       {deny404, allow, allow, allow},
		"diff":        {deny404, allow, allow, allow},
		"review":      {deny404, allow, allow, allow},
		"auditexport": {deny404, allow, allow, allow},
		"trace":       {deny404, allow, allow, allow},
		"patch":       {deny404, deny403, allow, allow},
		"upload":      {deny404, deny403, allow, allow},
		"delete-file": {deny404, deny403, allow, allow},
		"delete":      {deny404, deny403, deny403, allow},
	}
	// caller -> role in tenant 1
	callers := []struct{ name, role string }{
		{"sysadmin", "none"}, // platform admin: no implicit access
		{"outsider", "none"},
		{"t2admin", "none"}, // admin elsewhere ≠ admin here
		{"t1viewer", "viewer"},
		{"multi", "viewer"}, // admin in tenant 2 must not leak into tenant 1
		{"t1editor", "editor"},
		{"t1admin", "admin"},
	}
	pick := func(w want, role string) string {
		switch role {
		case "viewer":
			return w.viewer
		case "editor":
			return w.editor
		case "admin":
			return w.admin
		}
		return w.none
	}
	for _, e := range eps {
		for _, c := range callers {
			id := f.firewall(t, f.t1)
			path := e.path
			if e.path != "/api/review" && e.path != "/api/trace" && e.path != "/api/audit/export" {
				path = fmt.Sprintf(e.path, id)
			}
			body := e.body
			if body == "review" {
				body = map[string]any{"ids": []string{id}}
			}
			if body == "auditexport" {
				body = map[string]any{"ids": []string{id}, "format": "csv"}
			}
			if body == "trace" {
				body = map[string]any{"ids": []string{id}, "from": id, "src": "10.0.0.1", "dst": "10.0.0.2", "proto": "tcp", "port": 80}
			}
			code, raw, _ := f.clients[c.name].do(e.method, path, body, "")
			got := allow
			switch code {
			case http.StatusNotFound:
				got = deny404
			case http.StatusForbidden:
				got = deny403
			}
			// the nonexistent-id answer must equal the "not a member" answer
			if want := pick(exp[e.name], c.role); got != want {
				t.Errorf("%s %s as %s (role %s) = %d %s; want %s", e.method, e.name, c.name, c.role, code, raw, want)
			}
		}
	}
}

func TestFirewallListIsTenantScoped(t *testing.T) {
	f := newAuthzFixture(t)
	fw1 := f.firewall(t, f.t1)
	fw2 := f.firewall(t, f.t2)
	list := func(user string) map[string]firewallJSON {
		code, raw, _ := f.clients[user].do("GET", "/api/firewalls", nil, "")
		if code != 200 {
			t.Fatalf("list as %s = %d", user, code)
		}
		var l struct {
			Firewalls []firewallJSON `json:"firewalls"`
		}
		json.Unmarshal(raw, &l)
		m := map[string]firewallJSON{}
		for _, fw := range l.Firewalls {
			m[fw.ID] = fw
		}
		return m
	}
	cases := []struct {
		user string
		want []string
	}{
		{"sysadmin", nil}, {"outsider", nil},
		{"t1viewer", []string{fw1}}, {"t1admin", []string{fw1}},
		{"t2admin", []string{fw2}}, {"multi", []string{fw1, fw2}},
	}
	for _, c := range cases {
		got := list(c.user)
		if len(got) != len(c.want) {
			t.Errorf("%s sees %d firewalls, want %d", c.user, len(got), len(c.want))
		}
		for _, id := range c.want {
			if _, ok := got[id]; !ok {
				t.Errorf("%s does not see %s", c.user, id)
			}
		}
	}
	// the list reports the caller's role per firewall
	m := list("multi")
	if m[fw1].Role != RoleViewer || m[fw2].Role != RoleTenantAdmin || m[fw1].Tenant != "one" {
		t.Errorf("multi's roles/tenants wrong: %+v / %+v", m[fw1], m[fw2])
	}
}

func TestReviewRejectsAnyForeignFirewall(t *testing.T) {
	f := newAuthzFixture(t)
	mine := f.firewall(t, f.t1)
	foreign := f.firewall(t, f.t2)
	// t1viewer may review its own firewall but one foreign id poisons the request
	code, _, _ := f.clients["t1viewer"].do("POST", "/api/review", map[string]any{"ids": []string{mine, foreign}}, "")
	if code != http.StatusNotFound {
		t.Fatalf("review with a foreign id = %d, want 404", code)
	}
}

func TestReviewRejectsMixedTenants(t *testing.T) {
	f := newAuthzFixture(t)
	fw1 := f.firewall(t, f.t1)
	fw2 := f.firewall(t, f.t2)
	// "multi" may read both, but a review never spans tenants
	code, _, _ := f.clients["multi"].do("POST", "/api/review", map[string]any{"ids": []string{fw1, fw2}}, "")
	if code != http.StatusBadRequest {
		t.Fatalf("mixed-tenant review = %d, want 400", code)
	}
	// enumeration: a caller who cannot read one id still gets the plain 404,
	// never the tenant-mismatch answer (which would confirm the id exists)
	code, _, _ = f.clients["t1viewer"].do("POST", "/api/review", map[string]any{"ids": []string{fw1, fw2}}, "")
	if code != http.StatusNotFound {
		t.Fatalf("foreign id in review = %d, want 404", code)
	}
}

func TestCreateFirewallTenantSelection(t *testing.T) {
	f := newAuthzFixture(t)
	create := func(user string, body map[string]any) (int, firewallJSON) {
		body["name"] = "new"
		code, raw, _ := f.clients[user].do("POST", "/api/firewalls", body, "")
		var fw firewallJSON
		json.Unmarshal(raw, &fw)
		return code, fw
	}
	// single eligible tenant: implicit
	if code, fw := create("t1editor", map[string]any{}); code != http.StatusCreated || fw.TenantID != f.t1.ID || fw.Role != RoleEditor {
		t.Errorf("editor implicit tenant = %d %+v", code, fw)
	}
	// viewers, system admins and outsiders cannot create anywhere
	for _, u := range []string{"t1viewer", "sysadmin", "outsider"} {
		if code, _ := create(u, map[string]any{}); code != http.StatusForbidden {
			t.Errorf("%s create = %d, want 403", u, code)
		}
	}
	// explicit tenant the caller is not in: 404 (no oracle); one they only view: 403
	if code, _ := create("t1editor", map[string]any{"tenant_id": f.t2.ID}); code != http.StatusNotFound {
		t.Errorf("create in foreign tenant = %d, want 404", code)
	}
	if code, _ := create("t1editor", map[string]any{"tenant_id": 999999}); code != http.StatusNotFound {
		t.Errorf("create in nonexistent tenant = %d, want 404", code)
	}
	if code, _ := create("multi", map[string]any{"tenant_id": f.t1.ID}); code != http.StatusForbidden {
		t.Errorf("viewer-only tenant create = %d, want 403", code)
	}
	// multi can create in tenant 2 (only eligible tenant → implicit)
	if code, fw := create("multi", map[string]any{}); code != http.StatusCreated || fw.TenantID != f.t2.ID {
		t.Errorf("multi implicit = %d %+v", code, fw)
	}
	// several eligible tenants: tenant_id is required
	f.st.SetMember(f.t1.ID, mustUser(t, f.st, "multi").ID, RoleEditor)
	if code, _ := create("multi", map[string]any{}); code != http.StatusBadRequest {
		t.Errorf("ambiguous tenant = %d, want 400", code)
	}
	if code, fw := create("multi", map[string]any{"tenant_id": f.t1.ID}); code != http.StatusCreated || fw.TenantID != f.t1.ID {
		t.Errorf("explicit tenant = %d %+v", code, fw)
	}
}

func mustUser(t *testing.T, st *Store, name string) *User {
	t.Helper()
	u, err := st.UserByName(name)
	if err != nil || u == nil {
		t.Fatalf("user %s: %v", name, err)
	}
	return u
}

func TestSystemAdminOnlyRoutesAndMe(t *testing.T) {
	f := newAuthzFixture(t)
	body := map[string]string{"name": "newbie", "password": "newbie-password"}
	// tenant admins may only create users inside their tenant: tenant_id is required
	if code, _, _ := f.clients["t1admin"].do("POST", "/api/users", body, ""); code != http.StatusBadRequest {
		t.Errorf("tenant admin POST /api/users without tenant_id = %d, want 400", code)
	}
	if code, _, _ := f.clients["sysadmin"].do("POST", "/api/users", body, ""); code != http.StatusCreated {
		t.Errorf("system admin POST /api/users = %d, want 201", code)
	}
	code, raw, _ := f.clients["multi"].do("GET", "/api/me", nil, "")
	var me struct {
		ID      int64        `json:"id"`
		Admin   bool         `json:"admin"`
		Tenants []TenantRole `json:"tenants"`
	}
	json.Unmarshal(raw, &me)
	if code != 200 || me.Admin || len(me.Tenants) != 2 || me.ID != mustUser(t, f.st, "multi").ID {
		t.Errorf("/api/me for multi = %d %s", code, raw)
	}
	// the admin page is served like the other top-level pages (the API enforces access)
	for _, page := range []string{"/admin.html", "/dashboard.html", "/login.html"} {
		if code := status(f.clients["outsider"], "GET", page, nil); code != 200 {
			t.Errorf("GET %s = %d, want 200", page, code)
		}
	}
}

// A disabled user is locked out of an already-open session at once.
func TestDisabledUserSessionDies(t *testing.T) {
	f := newAuthzFixture(t)
	c := f.clients["t1admin"]
	if code, _, _ := c.do("GET", "/api/firewalls", nil, ""); code != 200 {
		t.Fatalf("before = %d", code)
	}
	f.st.db.Exec("UPDATE users SET disabled = 1 WHERE name = 't1admin'")
	if code, _, _ := c.do("GET", "/api/firewalls", nil, ""); code != http.StatusUnauthorized {
		t.Fatalf("session of a disabled user = %d, want 401", code)
	}
	fresh := &client{t: t, base: f.ts, jar: map[string]string{}}
	if code, _, _ := fresh.do("POST", "/api/login", map[string]string{"name": "t1admin", "password": "pw-pw-pw-pw"}, ""); code != http.StatusUnauthorized {
		t.Fatalf("login of a disabled user = %d, want 401", code)
	}
}
