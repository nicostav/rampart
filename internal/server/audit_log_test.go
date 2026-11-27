package server

import (
	"net/http"
	"net/url"
	"strconv"
	"testing"
)

type auditPage struct {
	Entries    []AuditEntry `json:"entries"`
	NextBefore int64        `json:"next_before"`
}

func getAudit(t *testing.T, c *client, query string) (int, auditPage) {
	t.Helper()
	code, raw, _ := c.do("GET", "/api/audit"+query, nil, "")
	var p auditPage
	if code == http.StatusOK {
		p = decode[auditPage](t, raw)
	}
	return code, p
}

func tenantsOf(es []AuditEntry) map[int64]int {
	m := map[int64]int{}
	for _, e := range es {
		m[e.TenantID]++
	}
	return m
}

// fixture with events in both tenants plus platform events (the logins that
// newAuthzFixture performed).
func auditFixture(t *testing.T) *authzFixture {
	f := newAuthzFixture(t)
	for _, c := range []struct {
		user string
		tn   *Tenant
	}{{"t1admin", f.t1}, {"t1admin", f.t1}, {"t2admin", f.t2}} {
		if code := status(f.clients[c.user], "POST", "/api/firewalls", map[string]any{"name": "fw", "tenant_id": c.tn.ID}); code != http.StatusCreated {
			t.Fatalf("setup firewall = %d", code)
		}
	}
	return f
}

func TestAuditLogVisibility(t *testing.T) {
	f := auditFixture(t)

	// system admin: everything, including platform events (tenant 0)
	code, p := getAudit(t, f.clients["sysadmin"], "")
	by := tenantsOf(p.Entries)
	if code != 200 || by[0] == 0 || by[f.t1.ID] != 2 || by[f.t2.ID] != 1 {
		t.Fatalf("system admin sees %v (code %d), want platform + 2×t1 + 1×t2", by, code)
	}
	if _, p := getAudit(t, f.clients["sysadmin"], "?tenant_id="+itoa(f.t1.ID)); len(p.Entries) != 2 || tenantsOf(p.Entries)[f.t1.ID] != 2 {
		t.Errorf("system admin narrowed to tenant 1 sees %v", tenantsOf(p.Entries))
	}

	// tenant admin: only its own tenant, never platform events or other tenants
	code, p = getAudit(t, f.clients["t1admin"], "")
	by = tenantsOf(p.Entries)
	if code != 200 || len(by) != 1 || by[f.t1.ID] != 2 {
		t.Errorf("t1admin sees %v (code %d), want only 2×t1", by, code)
	}
	for _, e := range p.Entries {
		if e.Action == "login" {
			t.Error("a tenant admin sees platform login events")
		}
	}
	if code, _ := getAudit(t, f.clients["t1admin"], "?tenant_id="+itoa(f.t2.ID)); code != http.StatusNotFound {
		t.Errorf("t1admin asking for tenant 2 = %d, want 404", code)
	}
	if code, p := getAudit(t, f.clients["t1admin"], "?tenant_id="+itoa(f.t1.ID)); code != 200 || len(p.Entries) != 2 {
		t.Errorf("t1admin asking for tenant 1 = %d (%d entries)", code, len(p.Entries))
	}

	// lower roles, outsiders and the like
	for _, u := range []string{"t1editor", "t1viewer", "outsider"} {
		if code, _ := getAudit(t, f.clients[u], ""); code != http.StatusForbidden {
			t.Errorf("%s GET /api/audit = %d, want 403", u, code)
		}
	}
	if code, _ := getAudit(t, f.clients["t1viewer"], "?tenant_id="+itoa(f.t1.ID)); code != http.StatusForbidden {
		t.Errorf("viewer naming its tenant = %d, want 403", code)
	}
	if code, _ := getAudit(t, f.clients["outsider"], "?tenant_id="+itoa(f.t1.ID)); code != http.StatusNotFound {
		t.Errorf("outsider naming a tenant = %d, want 404", code)
	}

	// viewer in tenant 1, admin in tenant 2: only tenant 2's log
	code, p = getAudit(t, f.clients["multi"], "")
	if by = tenantsOf(p.Entries); code != 200 || len(by) != 1 || by[f.t2.ID] != 1 {
		t.Errorf("multi sees %v (code %d), want only 1×t2", by, code)
	}
	if code, _ := getAudit(t, f.clients["multi"], "?tenant_id="+itoa(f.t1.ID)); code != http.StatusForbidden {
		t.Errorf("multi asking for its viewer tenant = %d, want 403", code)
	}
}

func TestAuditLogFiltersAndPagination(t *testing.T) {
	f := auditFixture(t)
	sys := f.clients["sysadmin"]

	if _, p := getAudit(t, sys, "?action=firewall-create"); len(p.Entries) != 3 {
		t.Errorf("action filter = %d entries, want 3", len(p.Entries))
	}
	if _, p := getAudit(t, sys, "?action=firewall-create&user=t2admin"); len(p.Entries) != 1 || p.Entries[0].User != "t2admin" {
		t.Errorf("action+user filter = %+v", p.Entries)
	}
	if _, p := getAudit(t, sys, "?since="+url.QueryEscape("2999-01-01T00:00:00Z")); len(p.Entries) != 0 {
		t.Errorf("since in the future = %d entries", len(p.Entries))
	}
	for _, q := range []string{"?since=yesterday", "?before=x", "?before=0", "?limit=0", "?limit=abc", "?tenant_id=abc"} {
		if code, _ := getAudit(t, sys, q); code != http.StatusBadRequest {
			t.Errorf("GET /api/audit%s = %d, want 400", q, code)
		}
	}

	// newest first, and pages neither overlap nor skip
	_, all := getAudit(t, sys, "?limit=500")
	if len(all.Entries) < 5 {
		t.Fatalf("only %d entries", len(all.Entries))
	}
	for i := 1; i < len(all.Entries); i++ {
		if all.Entries[i].ID >= all.Entries[i-1].ID {
			t.Fatal("entries are not newest-first")
		}
	}
	var got []int64
	q := "?limit=2"
	for pages := 0; pages < 100; pages++ {
		_, p := getAudit(t, sys, q)
		for _, e := range p.Entries {
			got = append(got, e.ID)
		}
		if p.NextBefore == 0 {
			break
		}
		q = "?limit=2&before=" + strconv.FormatInt(p.NextBefore, 10)
	}
	if len(got) != len(all.Entries) {
		t.Fatalf("paged %d entries, want %d", len(got), len(all.Entries))
	}
	for i, id := range got {
		if id != all.Entries[i].ID {
			t.Fatalf("page order differs at %d: %d vs %d", i, id, all.Entries[i].ID)
		}
	}
}

// Events of a tenant's firewalls and memberships carry the tenant; account and
// platform administration does not.
func TestAuditEventsAreTagged(t *testing.T) {
	f := newAuthzFixture(t)
	ta := f.clients["t1admin"]
	fwID := ""
	_, raw, _ := ta.do("POST", "/api/firewalls", map[string]any{"name": "fw"}, "")
	fwID = decode[firewallJSON](t, raw).ID
	status(ta, "PATCH", "/api/firewalls/"+fwID, map[string]string{"name": "renamed"})
	status(ta, "POST", f.tenantPath(f.t1, "/members"), map[string]string{"name": "outsider", "role": "viewer"})
	status(ta, "DELETE", "/api/firewalls/"+fwID, nil)
	status(f.clients["sysadmin"], "PATCH", "/api/users/"+f.uid(t, "outsider"), map[string]any{"disabled": true})

	want := map[string]int64{
		"firewall-create": f.t1.ID, "firewall-update": f.t1.ID, "firewall-delete": f.t1.ID,
		"member-add": f.t1.ID, "user-update": 0, "login": 0,
	}
	_, p := getAudit(t, f.clients["sysadmin"], "?limit=500")
	seen := map[string]bool{}
	for _, e := range p.Entries {
		if tid, ok := want[e.Action]; ok {
			seen[e.Action] = true
			if e.TenantID != tid {
				t.Errorf("%s event has tenant %d, want %d", e.Action, e.TenantID, tid)
			}
		}
	}
	for a := range want {
		if !seen[a] {
			t.Errorf("no %s event recorded", a)
		}
	}
}
