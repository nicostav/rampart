package server

import "net/http"

// Action is something a user can try to do inside a tenant. Authorization is
// "role in the firewall's tenant" → allowed actions; there are no per-firewall
// grants and no implicit access for system admins (the platform flag manages
// tenants and users only — to read configs a system admin must be a member).
type Action int

const (
	ActRead          Action = iota // review, data, audit findings, list files
	ActWrite                       // upload, delete file, active config, rename, vendor
	ActCreate                      // create a firewall in the tenant
	ActDelete                      // delete a firewall
	ActManageMembers               // add/change/remove memberships of the tenant
	ActViewAudit                   // read the tenant's audit log
)

// actionMin is the lowest tenant role that may perform each action.
var actionMin = map[Action]string{
	ActRead:          RoleViewer,
	ActWrite:         RoleEditor,
	ActCreate:        RoleEditor,
	ActDelete:        RoleTenantAdmin,
	ActManageMembers: RoleTenantAdmin,
	ActViewAudit:     RoleTenantAdmin,
}

// Can reports whether a tenant role may perform the action ("" = non-member).
func Can(role string, a Action) bool {
	min, ok := actionMin[a]
	return ok && RoleAtLeast(role, min)
}

// tenantRole is the caller's role in a tenant ("" = not a member).
func (s *Server) tenantRole(u *User, tenantID int64) (string, error) {
	if u == nil || tenantID == 0 {
		return "", nil // firewalls without a tenant are reachable by nobody
	}
	return s.Store.MemberRole(tenantID, u.ID)
}

// requireSystemAdmin guards platform-level routes (tenant and user admin).
func (s *Server) requireSystemAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if u := currentUser(r); u == nil || !u.IsAdmin {
			writeErrCode(w, http.StatusForbidden, "forbidden", "system admin only")
			return
		}
		next(w, r)
	}
}
