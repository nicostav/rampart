# AGENTS.md — fw-reviewer

Multi-user web app (Go rewrite on `feature/go-upload-server`) that parses firewall
config exports (multi-vendor), derives zones/flows, and serves a review UI.
**Status: the Go rewrite is complete** (plan phases 0–6 done: model/fwanalysis →
vendor parsers → server → UI → Python removal → Docker; the Python app is deleted).
**Done:** general config audit on `feature/config-audit` (unmerged, unpushed):
YAML-configurable rule set (embedded defaults + hot-reloaded `/data/rules.yaml`),
policy/object/zone/VPN + CIS-style settings checks, severities
critical|high|medium|low|info, served via `/api/firewalls/<id>/audit` + `audits` in
`/api/review`, CLI `fwreview audit`, UI Audit section (see `internal/audit` below).
**Done (unmerged):** multi-tenant user management on `feature/user-management` — tenants,
per-tenant roles, user/tenant admin API + UI, audit log viewer, recovery CLI; design,
rules and phase status in `docs/user-management-plan.md`, operator view in
`docs/operations.md`. Only automated browser tests are missing (UI was verified by hand
against the Docker image).
**Done (unmerged):** Palo Alto PAN-OS vendor (`panos`) on `feature/panos-vendor` — XML export
of one firewall, policies/zones/objects/IPsec/GlobalProtect/NAT, PAN-OS settings checks.
The sample pair is hand-written (no real export was available), so verify field layouts
against a real device export before trusting edge cases; no hit counters, no Panorama.
Next work = improvements on top of this. **Branching rule: never commit directly to
`main`** — each improvement lands on its own new feature branch off the current tip
(the Go rewrite itself landed via `feature/go-upload-server`, since merged into `main`).
Do not push.
The **app runs only inside the Docker container** (see Dockerfile; compose files are examples) —
do not run the Go binary on the host; use `docker build --network=host` (sandbox) and
`docker run` / `scripts/smoke.sh` for verification.
The image ships **no sample data** — real configs are uploaded per firewall via UI/API.
Frontend is vanilla JS/CSS in `web/` with **no build step** — edit files directly.
Design system sources live in `design/` (never served; only `web/` is).

Layout: `cmd/fwreview` (CLI: `parse`/`audit`/`serve`/`init-admin` + recovery `list-users`/`reset-password`/`set-system-admin`), `internal/{model,fwanalysis,vendors,project,server}`,
`web/` (login.html, dashboard.html, admin.html, index.html + static/), `data/` runtime (gitignored),
`samples/`, `testdata/golden/` (Python-reference fixtures).

## Run / verify

**The image is the product** (published to Docker Hub as `nicostav/rampart`, amd64+arm64, by `.woodpecker/publish.yaml` on `v*` tags — see `RELEASING.md`; locally still built from the checkout); compose files are examples.
The image defaults to `FW_ADDR=0.0.0.0:8000`, has its own `HEALTHCHECK`, and takes `FW_ADMIN_PASSWORD`,
`FW_ADMIN_NAME`, `FW_TRUSTED_PROXIES`, `FW_ADDR`, `TZ` from the environment. Hardening flags
(`--read-only --cap-drop ALL …`) are passed by whoever runs it, not baked in.

```bash
scripts/smoke.sh                                                # build rampart:smoke + end-to-end check via docker run (host net default; SMOKE_NETWORK=bridge)
cp .env.example .env && vim .env                                # set FW_ADMIN_PASSWORD (first start auto-creates admin)
docker compose -f docker-compose.yml -f compose.dev.yaml up -d --build   # dev: builds here, host networking (sandbox has no bridge/veth)
docker compose logs -f rampart
# docker-compose.yml alone = image-based example (bridge, 127.0.0.1:8000, needs `docker build -t rampart:latest .`)
# Other devices: own reverse proxy + FW_TRUSTED_PROXIES=<proxy> (operator's job), or the example stack
#   deploy/caddy/compose.yaml (Caddy at a fixed address on its own network; bridge networking required — can't run in this sandbox)
# Backup / reset: all state is in the named volume `rampart_data` (/data) —
#   backup: docker stop rampart && docker run --rm -v rampart_data:/data -v "$PWD":/backup alpine tar czf /backup/fw-data.tgz /data && docker start rampart
#   reset:  docker rm -f rampart && docker volume rm rampart_data  # wipes users, firewalls, uploads
```

Go checks (compile/tests only — never run the server binary on the host):

```bash
gofmt -l . && go build ./... && go vet ./... && go test ./...   # CI runs the same (see .woodpecker/); golden tests compare to testdata/golden/*.json
node --check web/static/app.js web/static/dashboard.js web/static/login.js
go run ./cmd/fwreview parse -s HQ samples/mt_hq.rsc -s BR samples/mt_branch.rsc   # CLI parse (no server)
```

CI: Woodpecker pipelines in `.woodpecker/` (lint.yaml = gofmt/vet/build/`go test -race`/staticcheck/govulncheck + `node --check`,
docker-build.yaml = image build via kaniko + Trivy scan, no privileged mode needed; publish.yaml = tag-triggered scan-then-push of both archs (kaniko builds, crane pushes/merges; arm64 is cross-compiled via `TARGETARCH`, since kaniko can't run foreign-arch stages; the crane step overrides the entrypoint because that image has no /bin/sh); scan.yaml = weekly cron scan of `latest`; the Dockerfile only runs `go test` with `--build-arg RUN_TESTS=1`, and base images are pinned by digest). Enable the repo once in
the Woodpecker app on git.disroot.org; in Forgejo protect branches by requiring the status
checks `lint` and `docker-build`. Keep `gofmt -l .` empty — it is enforced in CI.

Golden fixtures (`testdata/golden/*.json`, captured from the Python app) are the frozen
reference — re-baseline only deliberately via the Go CLI, see `testdata/golden/README.md`.

`samples/` holds synthetic exports (mt_hq.rsc, mt_branch.rsc, fgt_hq.txt, pf_hq.xml, opnsense_branch.xml — the latter two a pfSense↔OPNsense S2S pair; panos_hq.xml / panos_branch.xml — a hand-written PAN-OS S2S pair, schema from the docs, NOT from a real device; tests read frozen copies in `testdata/samples/`) plus `config-fw-bern-01-pfsense.xml` / `config-fw-zrh-01-opnsense.xml` (generated pfSense-classic + OPNsense-MVC shapes, also an S2S pair; the parser supports both rule/alias layouts — use them read-only, they may be regenerated).
`web/static/data.json` is generated by `parse --build-only` — never hand-edit it; it is gitignored and NOT baked into the image (the server derives data from uploads via `/api/...`; data.json is only the pure-static CLI fallback in `app.js`).
The server sends `Cache-Control: no-store` plus `X-Content-Type-Options`/`X-Frame-Options`/`Referrer-Policy`, binds per `-addr` (default 127.0.0.1), and uploads under `data/uploads/` are never served. Do not git push.

## Architecture

- `cmd/fwreview` — CLI (`parse` / `serve` / `init-admin`); `parse` does per-site vendor detection and writes the `data.json` payload. `users.go` holds the recovery commands (`list-users`, `reset-password` with the password in `FW_NEW_PASSWORD`, `set-system-admin [-off]`): thin wrappers over store methods, validated **before** the store is opened (opening creates the data dir), audit-logged as user `cli`.
- `internal/model` — the **data contract**: the normalized JSON schema the frontend renders (field tags match the Python reference `vendors/base.py`, kept for the golden tests).
- `internal/fwanalysis` — cross-site analysis: `link_sites`, tunnel matching, end-to-end `compute_paths` (Go port of `vendors/base.py`), plus network math (`nets.go`). `ComputePaths` scopes policies to a tunnel (`reachesTunnel`/`belongsToOtherTunnel`, `paths.go`): an interface list naming the tunnel counts, and so does `any`/`(any)` (unless the opposite side names the tunnel). Rules on an interface shared by several tunnels (OPNsense/pfSense `enc0` expands to every tunnel zone) or matched only via `any` are skipped for a tunnel — neither paired nor reported one-sided — when their networks overlap another tunnel's selectors but not this one's; an `any` rule overlapping no selector of this tunnel is skipped too (ordinary traffic). A rule naming only one tunnel is never skipped, so dead rules on their own tunnel are still reported. Not modelled: rules whose destination is the firewall itself (`(self)` = interface subnets).
- `internal/vendors/<name>.go` — per-vendor parsers with `Build(files, counters)` + `Sniff(text)`, registered via `vendors.Register` in `init()` (`registry.go`); `mtree.go`/`fgtree.go` are the config-text tree readers, `bsdtree.go` the pfSense/OPNsense `config.xml` (XML) reader — `bsd.go`/`bsd_build.go`/`bsd_objects.go` register **two** vendors (`pfsense`, `opnsense`) on one implementation (same schema; root element picks the flavor). `rawview.go` exposes `MtLookup`/`FgLookup`/`BsLookup` over `Ctx.Raw` for the audit checks.
  - PAN-OS specifics (`panos.go`/`panos_build.go`/`panos_objects.go`): reuses the `bsNode` XML reader (lists are `<entry name>` / `<member>`: `panEntries`/`panMembers`); one device, one vsys (`vsys1` else first, rest → warning), Panorama exports are rejected; `Ctx.Raw` is that tree (`vendors.PanLookup`). A zone made only of IPsec tunnel interfaces is replaced by `ipsec:<tunnel>` pseudo-zones and rules naming it are *narrowed* to the tunnels whose proxy-id/route selectors cover the rule address (else a shared `vpn` zone gives false mismatches/paths); route-based tunnels without proxy-ids take the static routes via the tunnel interface as remote selector. Rules match apps, not ports: `application-default`/`any`+apps become synthesized `app-default:…`/`app:…` services with *unknown* atoms; only service any + app any is `ALL`. Rules match the **pre-NAT** destination against the post-NAT zone, so destination-NAT addresses are exempt from the zone-mismatch flag and mark the `nat:<rule>` vip object used. `settings` maps are comma-joined flat strings (the weak-crypto audit only reads top-level strings: `ike-encryption`, `ike-hash`, `ike-dh-group`, `esp-*`, `pfs-dh-group`=`none` when PFS is off). No counters yet (warning when a counters file is given).
  - pfSense/OPNsense aliases: an address alias may list other aliases by name (any definition order); such entries become lazily resolved group members (`bsd_objects.go`, `nestable`), not unresolved FQDNs — otherwise rules using the outer alias match no network and never pair into paths.
  - MikroTik unmodelled match conditions: filter keys that narrow a rule but are not in the normalized fields (`connection-state`, `packet-mark`, `tcp-flags`, `src-port`, … see `mtUnmodelledKeys`) are kept on `model.Policy.Conditions` (`key=value`, `omitempty` in data.json). A `Narrowed()` rule covers only rules carrying the same conditions in the shadow check; `Policy.NewConnections()` is false for connection-state sets without `new` (the defconf "accept established,related,untracked"), and such rules are skipped by the all-service / any-source-wan audit checks and by `ComputePaths` — otherwise they look like any/any/ALL allows and shadow the whole chain. Other vendors do not set `Conditions` yet. The Policies table shows them under the rule name ("Also matches: …"). `model.Finding.Related` carries a second ref; `policy-shadowed` sets it to the covering policy, and the Policies table's Findings column renders a clickable "shadowed by #N" chip from the audit findings (`shadowIndex()` in `app.js`; server mode only, static mode has no audits).
  - MikroTik specifics: zones = interface(-list) names + `ipsec:<peer>` pseudo-zones; `!LIST` negations are expanded to the concrete zone set (raw kept in `srcintf_raw`); services synthesized from protocol/dst-port; missing interface sides are inferred from address objects (no local match ⇒ WAN). `/interface wireguard` interfaces — and interface lists consisting only of them — are zones of kind `wireguard`. The VPN tab shows `vpn.ipsec` + `vpn.ipsec_proposals` + `vpn.dialup` (mode-configs with their `/ip ipsec identity` clients + template policies) + `vpn.wireguard` (peers from `/interface wireguard peer` **and** `peers` — exports print both). FortiGate: dynamic/mode-cfg phase1-interfaces go to `vpn.dialup`, `config vpn ipsec mode-cfg` to `vpn.ipsec_modecfg` (nested blocks flattened, e.g. key `ipv4/subnet`). Secret values (`private-key`, `preshared-key`, `secret`, `psksecret`) are redacted to `[redacted]` in the JSON. Dialup/WireGuard are display-only — only IPsec phase-2 selectors join `LinkSites`.
  - FortiGate zones (`config system zone`, `fortigate_build.go`): policies name the zone, never its member interface, so a zone made only of IPsec tunnel interfaces must be tied to its tunnel or the site gets no end-to-end paths and every tunnel rule looks one-sided. One tunnel in the zone ⇒ the tunnel is analysed under the **zone's name** (policies unchanged, zone kind `ipsec`; `vpn.ipsec` keeps the phase-1 name, so link/path tunnel names read `Z_VPN_x`); several tunnels ⇒ the zone is replaced by its member tunnels in the policies' interface lists; a zone mixing a tunnel with other interfaces only adds a warning. (`any` interfaces: see the `fwanalysis` bullet.)
- `internal/project` — the per-site loop (`BuildSpecs`/`BuildProject`) producing the top-level data.json payload shared by the CLI and the HTTP server.
- `internal/audit` — the **config audit** (feature branch `feature/config-audit`): rules are YAML data — embedded `rules.default.yaml` merged with an optional `/data/rules.yaml` in the Docker volume (hot-reloaded, `enabled:false`/severity/params overrides by `key`; a broken file keeps the last good set and surfaces a warning). Checks are Go funcs registered by name (`checks_*.go`); `fwanalysis.Ctx.Raw` carries the raw config tree (`vendors.MtLookup`/`FgLookup`/`BsLookup` read it). The rule `vendor:` field accepts `any`, any registered vendor name, or a comma list (e.g. `pfsense,opnsense`); bsd settings checks live in `checks_settings_bsd.go`, PAN-OS ones (`vendor: panos`) in `checks_settings_panos.go` (the generic policy/object/zone/vpn rules apply to PAN-OS unchanged). `object-unused` counts members of a used group (any nesting depth) as used (`usedWithMembers`), while `used_in` in data.json stays the direct policy usage. It also counts address objects referenced from VPN settings as used (`vpnAddressRefs`: phase-2 `src-name`/`dst-name`, SSL-VPN `tunnel-ip-pools`/`source-address`, phase-1 `ipv4-name`/split-include) and skips FortiGate predefined services (a category other than `Custom`, `isPredefinedService`). Findings (`model.Finding`) are **not** part of data.json — served via `GET /api/firewalls/{id}/audit` and the `audits` map in `POST /api/review`, CLI `fwreview audit`. UI: the Audit section in `web/index.html` (`#…/audit` hash section).
- `internal/server` — auth (sessions, rate-limited login, admin bootstrap), firewall CRUD, upload API, parse cache, audit log; serves the static UI from `web/`. **Authorization model** (`authz.go`, `tenants.go`, `users.go`, `admin.go`): firewalls belong to a **tenant**; a user's **role in that tenant** (`viewer` < `editor` < `tenant_admin`, `memberships` table) decides via `Can(role, Action)`; non-members get 404 (same as a missing id), too-low roles 403. `users.is_admin` means **system admin** (platform: tenants, users, full audit log) and gives **no** firewall access — only membership does (break-glass = joining a tenant, visible to its admins, who cannot edit it). `getFW(w, r, action)` is the single gate for firewall routes; `/api/review` authorizes every id before parsing any. Invariants live in store transactions (`guardLastTenantAdmin`, `guardLastSystemAdmin`) so the API and the CLI share them; root (`is_root`) is only modifiable by itself. New/reset accounts have `must_change_password`: `requireAuth` blocks everything except `GET /api/me` and `POST /api/me/password` until changed. Names are unique case-insensitively. Audit rows carry `tenant_id` (`AuditIn`; plain `Audit` = platform event) and `GET /api/audit` filters visibility in SQL (`AuditFilter`) — note `/api/firewalls/{id}/audit` is the unrelated config-audit endpoint. Migration 3 (`migrateTenants`) backfills so nobody gains or loses access (admins → system admin + tenant admin everywhere; admin-owned firewalls → "Default"; each non-admin gets a personal tenant). Tests: `authz_test.go` (endpoint × caller matrix), `admin_test.go`, `audit_log_test.go`, `tenants_test.go`.
- **Adding a vendor** = new `internal/vendors/<name>.go` with `Build()` + `Sniff()` + `Register` in `init()`, plus the vendor lists in `web/static/dashboard.js` (`VENDOR_TYPES`) and the `#new-vendor` select in `web/dashboard.html`, the README table, and synthetic samples (+ copies in `testdata/samples/`). Keep the data.json schema unchanged, or update `web/static/app.js` in the same change.
- `web/index.html` element IDs are the frontend contract; `web/static/app.js` renders the network map in 3 switchable views (Flows=Sankey / Zone map / Matrix) + policy/object/VPN tables + multi-site overview, fed by `/api/review` / `/api/firewalls/<id>/data` (static `data.json` fallback in pure-static mode). `login.html` + `dashboard.html` + `admin.html` (Tenants / Users / Audit log, hash sections; tabs are added by role) are the multi-user pages. `web/static/common.js` is shared by dashboard and admin (`$`, `el`, `api`, `toast`, roles, top bar, `confirmDialog`, password dialog) — `dashboard.js`/`admin.js` must not redeclare those (classic scripts share one global scope: a second `const $` is a SyntaxError). Pages are whitelisted in `server.go` (add new top-level pages there). The UI hides what the role cannot do, but the server is the authority.
- App shell layout (`style.css`): a **sticky top bar** (fixed 56px, constant slots) plus a **context sidebar** that exists only inside a site view (index) and always shows the same 4 section links — only the active state changes, so nothing jumps when switching context. Overview and dashboard run with `.app-body.no-sidebar` (full-width content).
  - Top bar slots: brand (Nodath company logo mark + product wordmark **"Rampart"**) · `.tabs` (underline tab bar; **"Firewalls" is always the first tab**, then on index the view tabs Overview / Site x — constant position on every page) · right side: one-line context subtitle + Log out.
  - Fonts are self-hosted (`web/static/fonts.css`, `font-display: swap`); the latin woff2 faces are `<link rel="preload">`ed in every page head so the top bar never flashes the fallback font on navigation.
  - Adding a firewall = "Add firewall" button on the dashboard opening a design-system **Dialog** (`.dialog-overlay` scrim + `.dialog` panel; closes on Cancel / Escape / scrim click). The type select has **no "auto"** — pick the vendor explicitly (fortigate / mikrotik / opnsense / panos / pfsense, kept in sync with `web/static/dashboard.js` `VENDOR_TYPES`; the server validates against `vendors.Names()`).
  - Dashboard rows: a **"Review"** button opens that firewall's config review; Manage configs/Rename/Delete are hidden behind a **"⋯" menu** (the Manage configs dialog shows the uploaded files as a sortable table with per-file use/remove actions plus a dropzone to add more, and picks the **active config** via `PATCH active_file` — there is always exactly one active config per firewall: a fresh upload becomes active automatically, deleting the active file re-points to the first remaining one, and only that one file is parsed (`parsecache.go`); `""` is only valid while no files exist) (`.menu`, fixed-positioned by JS so the table's `overflow:auto` can't clip it; closes on outside click / Escape / scroll). **Vendor is always fixed**: create/PATCH validate against `vendors.Names()` (no "auto" accepted); a legacy/empty "auto" row is auto-detected on the next parse and persisted (`parsecache.go`), shown disabled as "… (fixed on parse)" until then.

## Hard-earned gotchas (don't rediscover these)

- RouterOS export wraps lines with trailing `\`, sometimes **mid-token** (`in-interface-list=\` ⏎ `CLIENT`). Join continuations with **no** inserted space — `internal/vendors/mtree.go: mtLogicalExportLines`. A space here silently empties the key and zones fall back to `(any)`.
- FortiGate predefined service `ALL` must map to "any" in `service_atoms` (it's not in `firewall service custom`).
- Frontend: render synchronously, not only via `requestAnimationFrame` — rAF is paused in hidden tabs and the view renders empty.
- Findings/flags are shown **only in the tables**, never as markings in the graphics (user preference).
- Zone click = filter; in the Sankey, left-column click = outgoing only, right-column = incoming only (`state.zoneSide`); clicking empty graphic space clears the filter; picking a zone scrolls `#map` into view (`scroll-margin-top: 72px` clears the 56px sticky top bar).
- Edge lines in the zone map are drawn *under* the zone boxes (`#edges z-index: 0`) with endpoints trimmed 3px inside the border — prevents gaps at box corners. Zone boxes are square-cornered on purpose.
- CSP is `script-src 'self'; style-src 'self'`: no inline handlers or `style=` attributes in HTML (setting `el.style.x` from JS is fine). Build DOM with `textContent`, never `innerHTML` — user/tenant names are untrusted.
- A forced password change must work from any page: it is handled in `common.js` `api()` (any `password_change_required` 403 opens the blocking dialog), not by redirect logic per page.
- Tests that need firewalls as the test `admin` rely on `newTestServer` adding that system admin to "Default" as tenant admin — a bare system admin has no data access by design.
- `go test ./internal/server` prints a recovered `panic("boom")` trace from `TestParseCachePanicBecomesError`; that is the test, not a failure.
- In shell commands, `pkill -f "fwreview serve"` matches the invoking shell itself — use a bracket pattern like `pkill -f "[f]wreview serve"`.
