package server

import (
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func tenantByName(t *testing.T, st *Store, name string) *Tenant {
	t.Helper()
	ts, err := st.ListTenants()
	if err != nil {
		t.Fatal(err)
	}
	for i := range ts {
		if ts[i].Name == name {
			return &ts[i]
		}
	}
	t.Fatalf("tenant %q not found in %+v", name, ts)
	return nil
}

// TestMigrateTenantsBackfill: a pre-tenant database must come out with no
// access gained or lost — in particular non-admins must not share a tenant.
func TestMigrateTenantsBackfill(t *testing.T) {
	dir := t.TempDir()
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
INSERT INTO users(name,pass_hash,is_admin,created) VALUES ('root','h',1,'2024-01-01T00:00:00Z');
INSERT INTO users(name,pass_hash,is_admin,created) VALUES ('adm2','h',1,'2024-01-02T00:00:00Z');
INSERT INTO users(name,pass_hash,is_admin,created) VALUES ('alice','h',0,'2024-01-03T00:00:00Z');
INSERT INTO users(name,pass_hash,is_admin,created) VALUES ('bob','h',0,'2024-01-04T00:00:00Z');
INSERT INTO users(name,pass_hash,is_admin,created) VALUES ('Default','h',0,'2024-01-05T00:00:00Z');
INSERT INTO firewalls(id,name,vendor,owner,created) VALUES ('fwroot','R','mikrotik','root','2024-01-01T00:00:00Z');
INSERT INTO firewalls(id,name,vendor,owner,created) VALUES ('fwalice','A','mikrotik','alice','2024-01-01T00:00:00Z');
INSERT INTO firewalls(id,name,vendor,owner,created) VALUES ('fwghost','G','mikrotik','deleted-user','2024-01-01T00:00:00Z');`)
	if err != nil {
		t.Fatal(err)
	}
	legacy.Close()

	for i := 0; i < 2; i++ { // second open proves idempotency (no duplicates, no changes)
		st, err := OpenStore(dir)
		if err != nil {
			t.Fatalf("open #%d: %v", i+1, err)
		}
		def := tenantByName(t, st, "Default")
		alice := tenantByName(t, st, "alice")
		bob := tenantByName(t, st, "bob")
		dflt := tenantByName(t, st, "Default (personal)") // user named Default must not collide

		fwTenant := func(id string) int64 {
			fw, err := st.GetFirewall(id)
			if err != nil || fw == nil {
				t.Fatalf("firewall %s: %v", id, err)
			}
			return fw.TenantID
		}
		if got := fwTenant("fwroot"); got != def.ID {
			t.Errorf("admin-owned firewall in tenant %d, want Default %d", got, def.ID)
		}
		if got := fwTenant("fwalice"); got != alice.ID {
			t.Errorf("alice's firewall in tenant %d, want her personal tenant %d", got, alice.ID)
		}
		if got := fwTenant("fwghost"); got != def.ID {
			t.Errorf("orphaned firewall in tenant %d, want Default %d", got, def.ID)
		}
		fw, _ := st.GetFirewall("fwalice")
		alU, _ := st.UserByName("alice")
		if fw.CreatedByID != alU.ID {
			t.Errorf("created_by_id = %d, want %d", fw.CreatedByID, alU.ID)
		}

		role := func(tid int64, user string) string {
			u, _ := st.UserByName(user)
			r, err := st.MemberRole(tid, u.ID)
			if err != nil {
				t.Fatal(err)
			}
			return r
		}
		// isolation: bob is not a member of alice's tenant nor of Default
		if r := role(alice.ID, "bob"); r != "" {
			t.Errorf("bob in alice's tenant as %q", r)
		}
		if r := role(def.ID, "alice"); r != "" {
			t.Errorf("alice in Default as %q (would expose admin firewalls)", r)
		}
		if r := role(bob.ID, "bob"); r != RoleTenantAdmin {
			t.Errorf("bob in own tenant = %q, want tenant_admin", r)
		}
		// admins keep their old read access everywhere
		for _, tid := range []int64{def.ID, alice.ID, bob.ID, dflt.ID} {
			for _, a := range []string{"root", "adm2"} {
				if r := role(tid, a); r != RoleTenantAdmin {
					t.Errorf("admin %s in tenant %d = %q, want tenant_admin", a, tid, r)
				}
			}
		}
		// root = oldest admin, exactly one
		var roots int
		st.db.QueryRow("SELECT COUNT(*) FROM users WHERE is_root = 1").Scan(&roots)
		r, _ := st.UserByName("root")
		a2, _ := st.UserByName("adm2")
		if roots != 1 || !r.IsRoot || a2.IsRoot {
			t.Errorf("root flags wrong: roots=%d root=%v adm2=%v", roots, r.IsRoot, a2.IsRoot)
		}
		st.Close()
	}
}

func TestTenantCRUDAndInvariants(t *testing.T) {
	st := openTestStore(t)
	a, _ := st.CreateUser("ann", "h", false)
	b, _ := st.CreateUser("ben", "h", false)

	tn, err := st.CreateTenant("  Acme  ")
	if err != nil || tn.Name != "Acme" {
		t.Fatalf("create: %+v %v", tn, err)
	}
	if _, err := st.CreateTenant("Acme"); !errors.Is(err, ErrTenantExists) {
		t.Fatalf("duplicate tenant: %v", err)
	}
	if err := st.SetMember(tn.ID, a.ID, "root"); !errors.Is(err, ErrBadRole) {
		t.Fatalf("bad role: %v", err)
	}
	if err := st.SetMember(tn.ID, a.ID, RoleTenantAdmin); err != nil {
		t.Fatal(err)
	}
	if err := st.SetMember(tn.ID, b.ID, RoleViewer); err != nil {
		t.Fatal(err)
	}
	// last tenant admin cannot be demoted or removed
	if err := st.SetMember(tn.ID, a.ID, RoleEditor); !errors.Is(err, ErrLastTenantAdmin) {
		t.Fatalf("demote last admin: %v", err)
	}
	if err := st.RemoveMember(tn.ID, a.ID); !errors.Is(err, ErrLastTenantAdmin) {
		t.Fatalf("remove last admin: %v", err)
	}
	// with a second admin both are fine
	if err := st.SetMember(tn.ID, b.ID, RoleTenantAdmin); err != nil {
		t.Fatal(err)
	}
	if err := st.SetMember(tn.ID, a.ID, RoleEditor); err != nil {
		t.Fatalf("demote with another admin present: %v", err)
	}
	if r, _ := st.MemberRole(tn.ID, a.ID); r != RoleEditor {
		t.Errorf("role = %q", r)
	}
	if err := st.RemoveMember(tn.ID, a.ID); err != nil {
		t.Fatal(err)
	}
	if ms, _ := st.ListMembers(tn.ID); len(ms) != 1 || ms[0].Name != "ben" {
		t.Errorf("members = %+v", ms)
	}
	if trs, _ := st.TenantsForUser(b.ID); len(trs) < 1 {
		t.Errorf("TenantsForUser = %+v", trs)
	}

	// non-empty tenant cannot be deleted; empty one can (memberships cascade)
	if err := st.CreateFirewall(Firewall{ID: "0123456789abcdef", Name: "fw", Vendor: "mikrotik", Owner: "ben",
		Created: now(), TenantID: tn.ID, CreatedByID: b.ID}); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteTenant(tn.ID); !errors.Is(err, ErrTenantNotEmpty) {
		t.Fatalf("delete non-empty tenant: %v", err)
	}
	if err := st.DeleteFirewall("0123456789abcdef"); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteTenant(tn.ID); err != nil {
		t.Fatal(err)
	}
	if r, _ := st.MemberRole(tn.ID, b.ID); r != "" {
		t.Errorf("membership survived tenant deletion: %q", r)
	}
}

func TestCreateBootstrapAdmin(t *testing.T) {
	st := openTestStore(t)
	u, err := st.CreateBootstrapAdmin("root", "h")
	if err != nil {
		t.Fatal(err)
	}
	got, _ := st.UserByName("root")
	if !got.IsAdmin || !got.IsRoot || got.ID != u.ID {
		t.Fatalf("bootstrap admin flags wrong: %+v", got)
	}
	if r, _ := st.MemberRole(tenantByName(t, st, "Default").ID, u.ID); r != RoleTenantAdmin {
		t.Fatalf("bootstrap admin role in Default = %q, want tenant_admin", r)
	}
	if _, err := st.CreateBootstrapAdmin("root", "h"); err == nil {
		t.Fatal("duplicate bootstrap admin accepted")
	}
}

func TestRoleAtLeast(t *testing.T) {
	cases := []struct {
		have, want string
		ok         bool
	}{
		{RoleTenantAdmin, RoleEditor, true}, {RoleEditor, RoleEditor, true}, {RoleViewer, RoleEditor, false},
		{"", RoleViewer, false}, {"bogus", RoleViewer, false}, {RoleViewer, RoleViewer, true},
	}
	for _, c := range cases {
		if got := RoleAtLeast(c.have, c.want); got != c.ok {
			t.Errorf("RoleAtLeast(%q,%q) = %v", c.have, c.want, got)
		}
	}
}

func TestDisabledUserSessionAndLogin(t *testing.T) {
	st := openTestStore(t)
	u, _ := st.CreateUser("dan", "h", false)
	st.CreateSession("tok", u.ID, time.Now().Add(time.Hour))
	if got, err := st.SessionUser("tok"); err != nil || got == nil {
		t.Fatalf("active session: %v %v", got, err)
	}
	if _, err := st.db.Exec("UPDATE users SET disabled = 1 WHERE id = ?", u.ID); err != nil {
		t.Fatal(err)
	}
	if got, _ := st.SessionUser("tok"); got != nil {
		t.Fatal("session of a disabled user still resolves")
	}
}
