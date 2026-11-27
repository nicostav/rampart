# User management & tenants — plan

Status: in progress on `feature/user-management`. Phase 1 (schema + store) is done.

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
- Nobody changes their own role; nobody grants more than they hold.
- Disabling a user, changing a role or resetting a password revokes sessions at once
  (`SessionUser` already filters `disabled = 0`).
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
2. **Authorization core** — replace `canAccess` with a `(user, tenant, firewall) → role`
   resolver; `requireSystemAdmin` / `requireTenantRole` middleware; invariants;
   role × action × tenant matrix test incl. cross-tenant negatives; system-admin
   `is_admin` no longer implies firewall access.
3. **Tenant & user admin API** — tenants CRUD, users (list/create/patch/disable),
   memberships (visible-but-protected system-admin rows), password reset
   (`must_change_password`) and self-service change, session revocation.
4. **Scope existing endpoints to a tenant** — firewall list/get/files/data/audit/review,
   firewall creation takes a tenant, per-tenant quota replaces `maxFirewallsPerUser`,
   `/api/me` returns memberships.
5. **UI** — tenant switcher, Tenants page (system admin), Users/memberships page,
   forced password change, viewer-mode hiding of write controls.
6. **Audit viewer** — `audit.tenant_id` is populated; platform-wide vs tenant-scoped views.
7. **CLI + docs** — `fwreview reset-password` / `set-system-admin` for lock-out recovery,
   update `docs/operations.md` and `AGENTS.md`.

## Notes / follow-ups

- `firewalls.tenant_id` and `created_by_id` are nullable in SQL (SQLite `ALTER ADD COLUMN`);
  phase 4 makes the Go layer reject firewalls without a tenant.
- `firewalls.owner` and `files.uploaded_by` stay as legacy text for display/history.
- The auth design does not assume passwords are the only login method (OIDC/TOTP later).
