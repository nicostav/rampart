package server

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// root can only be modified by itself — that includes its tenant memberships.
func TestRootMembershipProtectedFromOtherSystemAdmins(t *testing.T) {
	f := newAuthzFixture(t)
	sys := f.clients["sysadmin"]
	f.st.db.Exec("UPDATE users SET is_root = 1 WHERE name = 'admin'")
	root := mustUser(t, f.st, "admin")
	if err := f.st.SetMember(f.t1.ID, root.ID, RoleViewer); err != nil {
		t.Fatal(err)
	}
	m := f.tenantPath(f.t1, "/members/"+itoa(root.ID))
	if code := status(sys, "PATCH", m, map[string]string{"role": "editor"}); code != http.StatusForbidden {
		t.Errorf("system admin PATCH root membership = %d, want 403", code)
	}
	if code := status(sys, "DELETE", m, nil); code != http.StatusForbidden {
		t.Errorf("system admin DELETE root membership = %d, want 403", code)
	}
	if code := status(sys, "POST", f.tenantPath(f.t2, "/members"), map[string]string{"name": "admin", "role": "viewer"}); code != http.StatusForbidden {
		t.Errorf("system admin adding root to a tenant = %d, want 403", code)
	}
	if r, _ := f.st.MemberRole(f.t1.ID, root.ID); r != RoleViewer {
		t.Errorf("root membership changed to %q", r)
	}
	// root itself may manage its own membership
	rc := f.login(t, "admin", "test-password-123")
	if code := status(rc, "POST", f.tenantPath(f.t2, "/members"), map[string]string{"name": "admin", "role": "viewer"}); code != http.StatusCreated {
		t.Errorf("root adding itself = %d, want 201", code)
	}
}

func TestTenantNamesUniqueCaseInsensitively(t *testing.T) {
	f := newAuthzFixture(t)
	sys := f.clients["sysadmin"]
	if code := status(sys, "POST", "/api/tenants", map[string]string{"name": strings.ToUpper(f.t1.Name)}); code != http.StatusConflict {
		t.Errorf("create %q = %d, want 409", strings.ToUpper(f.t1.Name), code)
	}
	if code := status(sys, "PATCH", f.tenantPath(f.t2, ""), map[string]string{"name": strings.ToLower(f.t1.Name)}); code != http.StatusConflict {
		t.Errorf("rename to case variant = %d, want 409", code)
	}
	// renaming a tenant to a case variant of its own name is fine
	if code := status(sys, "PATCH", f.tenantPath(f.t1, ""), map[string]string{"name": strings.ToUpper(f.t1.Name)}); code != http.StatusOK {
		t.Errorf("rename to own case variant = %d, want 200", code)
	}
}

// since is compared with UTC "…Z" timestamps: an offset must be normalised.
func TestAuditSinceNormalisedToUTC(t *testing.T) {
	f := auditFixture(t)
	sys := f.clients["sysadmin"]
	f.st.db.Exec(`INSERT INTO audit(ts, user, action, detail) VALUES ('2026-01-01T10:00:00Z','x','since-probe','')`)
	// 23:30+14:00 == 09:30Z, i.e. before the row: it must be included.
	// (As raw text "2026-01-01T23:30…" sorts after "2026-01-01T10:00…" and would hide it.)
	_, p := getAudit(t, sys, "?action=since-probe&since="+url.QueryEscape("2026-01-01T23:30:00+14:00"))
	if len(p.Entries) != 1 {
		t.Errorf("since with offset = %d entries, want 1", len(p.Entries))
	}
	// 10:30Z is after the row: excluded
	_, p = getAudit(t, sys, "?action=since-probe&since="+url.QueryEscape("2026-01-01T10:30:00Z"))
	if len(p.Entries) != 0 {
		t.Errorf("since after the row = %d entries, want 0", len(p.Entries))
	}
}

func TestValidUserNameRejectsInvisibleAndOddSpaces(t *testing.T) {
	for _, n := range []string{"ad\u200bmin", "a\u202eb", "a\u00a0b", "a\u2028b", "\ufeffadmin"} {
		if validUserName(n) {
			t.Errorf("validUserName(%q) = true, want false", n)
		}
	}
	if !validUserName("Anna Meier") {
		t.Error("plain space inside a name must stay valid")
	}
}

func TestMemberStoreOperationsAreStrict(t *testing.T) {
	f := newAuthzFixture(t)
	out, sys := mustUser(t, f.st, "outsider"), mustUser(t, f.st, "sysadmin")
	if err := f.st.UpdateMemberRole(f.t1.ID, out.ID, RoleViewer); !errors.Is(err, ErrNoSuchMember) {
		t.Errorf("UpdateMemberRole on a non-member = %v, want ErrNoSuchMember (no resurrection)", err)
	}
	if r, _ := f.st.MemberRole(f.t1.ID, out.ID); r != "" {
		t.Errorf("non-member became %q", r)
	}
	if err := f.st.AddMember(f.t1.ID, sys.ID, RoleViewer, false); !errors.Is(err, ErrNoSuchUser) {
		t.Errorf("AddMember(system admin, allow=false) = %v, want ErrNoSuchUser", err)
	}
	if err := f.st.AddMember(f.t1.ID, out.ID, RoleViewer, false); err != nil {
		t.Fatal(err)
	}
	if err := f.st.AddMember(f.t1.ID, out.ID, RoleTenantAdmin, false); !errors.Is(err, ErrMemberExists) {
		t.Errorf("duplicate AddMember = %v, want ErrMemberExists (no silent role change)", err)
	}
	if r, _ := f.st.MemberRole(f.t1.ID, out.ID); r != RoleViewer {
		t.Errorf("role = %q after rejected duplicate add", r)
	}
}

func TestTenantAdminAccountCreationIsThrottled(t *testing.T) {
	f := newAuthzFixture(t)
	ta := f.clients["t1admin"]
	var last int
	for i := 0; i < 31; i++ {
		last = status(ta, "POST", "/api/users", map[string]any{
			"name": "bulk" + itoa(int64(i)), "password": "first-password", "tenant_id": f.t1.ID, "role": "viewer"})
		if i < 30 && last != http.StatusCreated {
			t.Fatalf("create #%d = %d, want 201", i, last)
		}
	}
	if last != http.StatusTooManyRequests {
		t.Errorf("31st creation = %d, want 429", last)
	}
	// system admins are exempt
	if code := status(f.clients["sysadmin"], "POST", "/api/users", map[string]any{"name": "sysmade", "password": "first-password"}); code != http.StatusCreated {
		t.Errorf("system admin create = %d, want 201", code)
	}
}
