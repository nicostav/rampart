# Rampart → Nodath design system v2

The spec for restyling `web/` to design system v2. The rules behind it are in `design/README.md` (sections "What changed in v2" and "Visual foundations"). The target look is in `reference/screenshots/*.png` (dark and light, 1440px wide) and the clickable `reference/Rampart v2 mockups.html`. Open it in a normal browser; it loads Google Fonts, which the app itself must not do.

The mockups use simplified markup and some placeholder data (on the audit screen, the medium and low counts are made up). Match their **look**. Keep the app's markup, class names, data and behaviour unless a change below requires otherwise.

## Hard constraints (unchanged from AGENTS.md)

- No build step, vanilla JS/CSS. Edit `web/static/style.css` and, only where needed, the markup that `app.js`, `dashboard.js`, `admin.js` and the HTML files generate.
- CSP is `default-src 'self'; style-src 'self'; …`. That means no Google Fonts, no `<style>` blocks, no `style="…"` attributes in HTML strings. Setting `el.style.x` from JS is fine. Fonts are self-hosted: `web/static/fonts.css` and `web/static/fonts/`.
- Keep every class name that JS queries or toggles. Search `app.js` before removing or renaming a class.
- Keep both themes working: `[data-theme="light"]`, toggled by `theme.js`.

## 1. Tokens: the `:root` and `[data-theme="light"]` blocks in style.css

Replace the palette with the v2 values from `design/tokens.css`. Keep the app's semantic aliases (`--page`, `--surface-1/2/3`, `--text-primary`, `--muted`, `--critical`, `--series-*` …) but point them at the v2 tokens, so most rules change without being touched:

| v1 / app alias | v2 |
| --- | --- |
| `--bg`, `--page` | `--bg` (#121212 / light #f5f5f4) |
| `--bg-elev-1`, `--bg-elev-2`, `--surface-1`, `--surface-2` | `--surface` (#1a1a1a / #ffffff) |
| `--bg-elev-3`, `--bg-elev-4`, `--surface-3` | `--surface-hover` (#222222 / #ececea) |
| `--brand-link`, `--brand-link-hover` | `--brand-ink`, `--brand-ink-hover` |
| `--brand-glow` | remove. Focus = `--brand` edge + 1px ring (see §3) |
| `--text-muted` #6a6a6a | #8f8f8f / light #646462 (the old value failed contrast) |
| `--border-strong` #262626 | #6b6b6b / light #858583 (now meets 3:1 for control edges) |
| `--error` | #f05252 / light #c81e1e |
| `--radius-pill`, `--radius-md`, `--radius-lg` | remove. Use `--radius-none` (0) or `--radius-sm` (2px) |
| `--font-display` (Space Grotesk) | `--font-sans` (Inter) for UI, `--font-serif` (Source Serif 4) for titles |
| `--space-*` | v2 scale is 4/8/12/16/24/32/48/64. The app's v1 names (`--space-3` = 16px …) differ: either keep the app's own spacing values or remap carefully. Don't silently shrink every gap. |

`--series-*` (zone colours) stay as they are.

## 2. Type

- `body`: `14px/20px var(--font-sans)`, `font-variant-numeric: tabular-nums`.
- Page and section titles (the `h1`/`h2` in `.section-head`, `.dash-toolbar h2`, `.load-error h2`, dialog titles, the site name in the sidebar): `var(--font-serif)`, weight 500. Page title 28px/34px, section heading 20px/26px.
- The top-bar wordmark "Rampart" stays sans (Inter 600, 15px).
- Identifiers (policy/object/zone names, IPs, ports, refs, timestamps): `var(--font-mono)` 13px. Already mostly true via `.mono` and `code`.
- No uppercase mono "eyebrow" labels above headings.

## 3. Shapes and controls

- Every `--radius-pill`, `--radius-md`, `--radius-lg` use → `--radius-none` for containers, `--radius-sm` (2px) for controls. Radios stay round.
- `button.primary` / `.btn-primary`: solid `--brand`, `--text-on-brand`, 2px radius, weight 500, 32px tall. Hover `filter: brightness(1.08)`.
- Default `button`: transparent background, `--border-strong` edge, `--text`. Hover `--surface-hover`.
- `button.ghost`: no border, `--text-light`.
- `input`, `select`, `.select-btn`, `.filterbox`: 32px, `--bg` fill, `--border-strong` edge, 2px radius.
- Focus (`:focus-visible`, `input:focus`, `.filterbox:focus-within`, `.select-btn[aria-expanded]`, `.chip:focus-visible`, `#matrix td.mx:hover`): `border-color: var(--brand); box-shadow: inset 0 0 0 1px var(--brand)`, or `outline: 2px solid var(--brand)` where there is no border. No translucent glow.
- Checkbox: 14px, 2px radius, `--brand` fill when checked.

## 4. Containers: the main change

- `.card` stops being a box: no background, no border frame, no radius, no padding. It becomes a ruled section: `border-top: 1px solid var(--border); padding-top: 12px`, with `48px` between consecutive sections. The heading sits on the rule.
- `.table-wrap`: drop its border and radius, so a table is never framed inside a framed card. Keep its scroll and `max-height` behaviour.
- Tables (`#policies table`, `.trace-table`, `.admin-table`, `.member-table`, `.file-table`, the firewall list `#fw-table`, audit table): header row on `--surface` with 12px/500 `--text-light` labels and hairlines top and bottom; rows divided by `--border` hairlines; row hover `--surface-hover`; numbers right-aligned.
- `.dialog`, `.menu`, `.select-menu`, tooltip: `--surface` fill, `--border-strong` edge, radius 0, no `box-shadow` (remove the one on line ~245).
- `.login-card`: same rules as `.dialog`.
- `.dropzone`: keep the dashed edge but square it (radius 0).

## 5. Status and objects

- `.flag.sev-*` (audit severities) and `.badge` tones: no outline and no pill. Use a 7px square in the tone colour (`::before`), then the uppercase mono word in the tone colour. `.sev-medium` / `.sev-low` / `.sev-info` use `--text-muted` for the square and `--text-light` for the word. Drop the `color-mix()`.
- `.chip`, `.zone` chips, `.ftoken`, object/service tags: 2px radius, `--border` edge, mono 12px; a kind suffix (GROUP, SVC, VIP…) in 10px uppercase `--text-muted`.
- Zone swatches (`.zone-swatch`, `.mx-swatch`): square, radius 0.
- `#warnings .warn-box`: remove the 3px left border (a template tell). Use `--surface` fill, `--border-strong` edge and a leading `--warning` square marker with the existing "WARNING" word.

## 6. Shell

- `.topbar`: 48px tall (update every `56px` that depends on it: `.sidebar` `top`/`height`, `scroll-margin-top`), `--surface` fill, bottom hairline. Tabs: 13px/500, active = `--text-strong` with a 2px `--brand` underline.
- `.sidebar`: 200px wide, `--surface`, right hairline. Add the firewall name (serif 15px) and vendor/hostname (mono 11px muted) at the top, above a hairline, if the data is at hand. Otherwise skip it.
- `.side-nav a`: no radius, no background; `border-left: 2px solid transparent`; `.active` = `--brand-ink` text plus a `--brand` left bar, with no `--brand-subtle` wash.
- `.topbar-side a` hover: `--surface-hover`, no radius.

## 7. Screens

- **Dashboard / firewall list** (`dashboard.html`, `dashboard.js`): serif page title "Firewalls" with a muted count, actions on the right (tenant select, "Open review N", primary "Add firewall"), table directly on the page. Vendor as mono text. If adding a Findings / Worst column needs new data from the API, don't add it; leave a note instead.
- **Policies**: dense table, zone names with square swatches, objects as tags with kind suffix, ACCEPT/DENY as mono words in `--success`/`--error`, notes as 12px muted second lines.
- **Audit**: severity markers as above. Counts per severity shown as plain text (serif number + marker word) above the filters, not as stat cards. References as `--brand-ink` mono links.
- **Trace** (`setupTrace`/`drawTrace`): the form on one line of labelled fields with the primary Trace button. `.trace-verdict` loses its 4px coloured left border: render it as a heading line with a Badge. `.trace-hop`: no box. A hop is a header line (step number in mono muted, firewall name in serif 18px, path in mono) on a `--border-strong` rule, then its table. `.trace-step`: plain mono text, no circle. Decisive row: `--brand-subtle` background plus `inset 2px 0 0 var(--brand)` on the first cell (replaces the 4px). Rows after the match in `--text-muted` with a small "AFTER MATCH" mono label. `.trace-decisive` box: same treatment, no 4px left border.
- **Overview / topology** (`.firewall`, `.topo-node`, `.topo-pill`, `.topo-edge`): square nodes (`rx` 0) on `--surface` with a 1px `--border-strong` stroke; name in serif; connection labels as plain mono text on a `--bg` knock-out rect, not pills.
- **"What can reach what"** flows (`.flow`, `.pol-mid`, `.zl`): rows divided by hairlines instead of framed boxes (line ~394 has a framed `.zl` box, so unframe it).
- **Admin** (`admin.html`, `admin.js`) and **login**: same rules. The role badge (line ~546) becomes a Badge as in §5.

## 8. Fonts

The export replaces `web/static/fonts.css` and adds Inter and Source Serif 4 (400/500/600, latin and latin-ext) under `web/static/fonts/`, with their OFL licence texts. IBM Plex Mono stays. Delete the `SpaceGrotesk-*.woff2` files once nothing references them. Check that the Dockerfile and `.dockerignore` copy the new files, and add a third-party notice if the repo keeps one.

## Acceptance checklist

- [ ] No `radius-pill`, `radius-md`, `radius-lg`, `brand-glow`, `bg-elev-*` or `Space Grotesk` left in `web/` (`grep -rn` comes back empty).
- [ ] No framed box inside another framed box on any screen.
- [ ] No `border-left` wider than 2px used as a coloured accent.
- [ ] Both themes checked on: dashboard, admin (tenants, users, audit log), login, 404, overview, network, policies, objects, VPN, audit, trace, every dialog and menu.
- [ ] Contrast: body text ≥ 4.5:1, control edges and focus ≥ 3:1 in both themes (the v2 token values already meet this; don't introduce new colours).
- [ ] `node --check web/static/*.js` passes; `scripts/smoke.sh` passes; nothing broke in filtering, sorting, trace, upload or dialogs.
- [ ] Screenshots of each screen in both themes, side by side with `reference/screenshots/`.
