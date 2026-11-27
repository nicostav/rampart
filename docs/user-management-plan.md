# User management & tenants — plan

Status: all seven phases are implemented on `feature/user-management` (unmerged). This
file is the design record; the operator view is in
[operations.md](operations.md#users-tenants-and-permissions).

## Model

Two levels of roles.

| Level | Role | Scope |
|---|---|---|
| Platform | **system admin** (`users.is_admin`) | Creates/disables tenants and users, assigns memberships, sees the full audit log, edits `rules.yaml`. **No access to any firewall, config or review data.** |
| Tenant | **tenant_admin** | editor + delete firewalls + manage memberships of their tenant; sees the tenant's audit log |
| Tenant | **editor** | viewer + create firewalls, upload configs, change the active config |
| Tenant | **viewer** | read-only: review, audit findings, data |

- A user can be a member of several tenants (one role per tenant).
- All members of a tenant see all its firewalls; the role decides what they may do. No per-firewall grants, no owner concept (only `created_by`).
- `/api/review` links sites **only within one tenant**.
- A system admin who needs to read configs adds themself to a tenant. That membership is visible to the tenant's admins but they **cannot edit or remove it** (only a system admin can), and it is audit-logged.

### Permission matrix

| Action | system admin | tenant admin | editor | viewer |
|---|---|---|---|---|
| Create/disable tenants and users | ✅ | ❌ | ❌ | ❌ |
| Create users | everywhere | own tenant only | ❌ | ❌ |
| Manage memberships | ✅ | own tenant (not system admins) | ❌ | ❌ |
| View configs, review, findings | ❌ | ✅ | ✅ | ✅ |
| Upload configs, change active config | ❌ | ✅ | ✅ | ❌ |
| Create firewalls | ❌ | ✅ | ✅ | ❌ |
| Delete firewalls | ❌ | ✅ | ❌ | ❌ |
| View audit log | all | own tenant | ❌ | ❌ |

Tenant admins create users only inside their tenant and add existing users
**only by exact username** (no user listing/search across the platform).

### Invariants (server-side, tested)

- At least one active system admin always exists.
- Every tenant keeps at least one tenant admin (`ErrLastTenantAdmin`).
- The root account (`is_root`, the bootstrap admin) can only be modified by itself.
- Nobody can disable, demote, reset or delete **their own** account; nobody grants more
  than they hold (`tenant_admin` is the top tenant role).
- Disabling a user or resetting a password revokes sessions at once (`SessionUser` also
  filters `disabled = 0`). Role and membership changes need no revocation: they are read
  live on every request.
- Root's tenant memberships are protected like the account itself: only root may add,
  change or remove them.
- Tenant admins can create at most 30 accounts per hour (system admins are exempt).
- Tenant names, like user names, are unique case-insensitively. User names reject control,
  format (zero-width, bidi) and non-ASCII space characters; cross-script homoglyphs are not
  detected.
- Accepted limits of "no data access for system admins": it is a policy on the data
  routes, not a cryptographic barrier. A system admin can create a user with a tenant role
  or reset a tenant member's password (both audit-logged) and the global audit log
  shows firewall names and file names. Name-taken (409) on account creation reveals that
  an account exists.
- Audit rows written before migration 3 have no tenant and are visible to system admins only.
- Resources outside the caller's tenants answer 404, not 403.
- Users are disabled, not deleted; a tenant that still has firewalls cannot be deleted.

## Migration 3 (done)

Backfill keeps everyone's access exactly as before:

- admins stay system admins; the oldest is flagged root;
- firewalls owned by admins (or by unknown owners) → tenant **Default**;
- **deviation from the original "everything into Default" idea:** every non-admin
  user gets a **personal tenant** (their name, tenant admin) that receives the
  firewalls they own. A single shared Default would have let non-admins see each
  other's firewalls, which was impossible before;
- every system admin is tenant admin of all migrated tenants (keeps their old read
  access; can be dropped later for strict separation).

## Phases

1. **Schema + store** — migration 3, tenants/memberships store API, user state
   columns, disabled login/session handling. *(done)*
2. **Authorization core** *(done)* — `canAccess` is replaced by `Can(role, Action)` over
   the caller's role in the firewall's tenant (`authz.go`); `getFW` takes the required
   action (404 for non-members, 403 for a too-low role); `requireSystemAdmin` guards
   `POST /api/users`; the firewall list, create and review are membership-scoped;
   `/api/review` authorizes every id before parsing any; `is_admin` no longer implies
   firewall access. Firewall creation takes an optional `tenant_id` (implicit when the
   caller has exactly one eligible tenant) and the quota is now **per tenant**
   (`maxFirewallsPerTenant`) — both pulled forward from phase 4 because creation cannot
   work without them. The bootstrap admin (`CreateBootstrapAdmin`) is root + tenant
   admin of Default so single-user installs work out of the box. Covered by
   `authz_test.go`: endpoint × caller matrix with cross-tenant negatives (system admin,
   foreign tenant admin, multi-tenant user), tenant-scoped list, tenant selection on
   create, disabled sessions.
   *Deliberately deferred:* restricting one review to a single tenant — a user who is a
   member of several can already read all of them, so mixing leaks nothing; it is a UI
   concern for phase 5.
3. **Tenant & user admin API** *(done)* — see the route table below. Rules as built:
   - `tenant_admin` is the top tenant role, so "nobody grants more than they hold" holds
     by construction; system admins may explicitly add themselves (break-glass). Instead
     of a vague "no self role change": nobody can disable, demote, reset or delete
     **their own** account.
   - Tenant admins add users **by exact username only**; a system admin's account looks
     like "no such user" to them. Existing system-admin memberships are visible in the
     member list (`system_admin: true`) but PATCH/DELETE on them is 403 for tenant admins.
   - Accounts created through the API start with `must_change_password`; the server
     blocks every call except `GET /api/me` and `POST /api/me/password` until it is
     changed (403 `password_change_required`). Reset generates a random one-time password
     (returned once, never logged) and revokes all sessions. Changing a password revokes
     the user's other sessions; the current-password check is throttled like logins.
   - User names are unique case-insensitively (no "Admin" next to "admin"), max 64
     characters, no control characters. Accounts are not renamed (names live on as text in
     audit/upload history).
   - Root can only be modified by itself; the last active system admin and the last
     tenant admin of a tenant cannot be demoted/disabled/removed/deleted (store-level
     checks in one transaction; the system-admin guard is unreachable through the API —
     the actor always survives — and is tested on the store, which is what the phase 7
     recovery CLI will use).
   - Deleting a user is allowed (system admin, not self/root, guards above); disabling is
     the reversible alternative.

   | Route | Who |
   |---|---|
   | `GET/POST /api/tenants`, `PATCH/DELETE /api/tenants/{tid}` | list: everyone (own tenants; system admin: all + counts); write: system admin |
   | `GET/POST /api/tenants/{tid}/members`, `PATCH/DELETE …/members/{uid}` | tenant admin of `{tid}`, or any system admin |
   | `GET /api/users`, `PATCH/DELETE /api/users/{id}`, `POST /api/users/{id}/reset-password` | system admin |
   | `POST /api/users` | system admin (anything, optional first membership); tenant admin (own tenant only, `tenant_id` required, never a system admin) |
   | `POST /api/me/password` | the user themself |
4. **Remaining tenant scoping** *(done)* — audit rows carry `tenant_id` (`AuditIn`):
   firewall/file/membership/tenant events belong to a tenant; sign-ins, user and
   password administration are platform events (`tenant_id` NULL).
5. **UI** *(done)* — shared `static/common.js` (helpers, top bar, dialogs, password
   change); the dashboard is role-aware (tenant filter and column when in several
   tenants, tenant picker in "Add firewall", viewers read-only, editors cannot delete,
   empty-state notes — a system admin sees why there is no data); new
   `admin.html`/`admin.js` with Tenants (members dialog with exact-name add, "Add me"
   break-glass, create user in the tenant), Users (system admin) and Audit log.
   System-admin rows in a member list are badged and locked for tenant admins. The forced
   password change is a non-dismissable dialog shown by any page that makes an API call
   (`password_change_required`); `index.html` redirects to the dashboard for it. Checked
   end to end in a real browser against the Docker image (system admin, tenant admin,
   editor in two tenants, viewer, forced change); there is no automated browser test.
6. **Audit viewer** *(done)* — `GET /api/audit` (`tenant_id`, `user`, `action`, `since`,
   `before`, `limit`; keyset pagination, newest first). System admins see everything;
   tenant admins only the tenants they administer, never platform events (404 for tenants
   they are not in, 403 for lower roles). Visibility is part of the SQL filter
   (`AuditFilter`). Note: `/api/firewalls/{id}/audit` is the unrelated config-audit
   findings endpoint.
7. **CLI + docs** *(done)* — `fwreview list-users`, `reset-password` (new password from
   `FW_NEW_PASSWORD`, never argv; revokes sessions, forces a change, does not re-enable)
   and `set-system-admin [-off]` (grant also enables the account). They validate their
   arguments before opening the store, share the store guards (the last active system
   admin cannot be revoked) and log as user `cli`. `docs/operations.md` has the operator
   section (roles, rules, upgrade behaviour, `docker exec` recovery commands), the README
   links to it, `AGENTS.md` documents the authorization model and the traps.

## Notes / follow-ups

- `firewalls.tenant_id` and `created_by_id` are nullable in SQL (SQLite `ALTER ADD COLUMN`).
  The API always sets a tenant; a row without one (`TenantID == 0`) is reachable by
  nobody (`tenantRole` returns no role), so it is invisible rather than exposed.
- `firewalls.owner` and `files.uploaded_by` stay as legacy text for display/history.
- The auth design does not assume passwords are the only login method (OIDC/TOTP later).
