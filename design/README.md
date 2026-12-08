# Nodath Design System

**Company name: Nodath.** From "Node," plus the Roman legal maxim *nemo dat quod non habet* ("no one gives what they do not have") — fitting for an infrastructure/dev-tooling brand.

## Source material

- `uploads/supabase-inspired-design-system.md` — the original brief (v1). Kept for history; v2 departs from it on shape, type and layout.
- The Rampart web app (`nicostav/rampart`, branch `docs/release-prep`: `web/static/style.css` and the screenshots in `assets/`) — the first real product on this system. v2 is tuned for its screens: dense tables, config objects, audit findings, packet traces.
- Real logo files (see Logo).

## What changed in v2, and why

v1 followed the brief closely and ended up looking like the common AI-generated dev-tool template: pill buttons and badges, 16px-rounded cards, a five-step gray elevation ladder, a chartreuse glow, Space Grotesk with uppercase mono eyebrows, and content boxed inside boxes. v2 keeps the colours and the logo and changes everything that produced that look:

| v1 | v2 |
| --- | --- |
| Pills (9999px) on primary buttons, badges, switches | `radius-sm` 2px on controls, `radius-none` on everything else |
| Cards: elev-2 fill, 16px radius, hairline frame | Ruled sections: a serif heading on a hairline, content on the page ground |
| Five background rungs (`bg` → `bg-elev-4`) | Two planes: `bg` and `surface`, plus `surface-hover` as a state |
| `brand-glow` focus ring and button border | Solid `brand` edge plus a 1px inset ring |
| Space Grotesk everywhere | Inter for UI and data, Source Serif 4 for titles and headings, IBM Plex Mono for identifiers |
| Outlined pill status badges | Square marker + mono word |
| Dark only | Dark (primary) and light, both checked for contrast |

Removed tokens and their replacements, for code that used v1 names: `bg-elev-1`/`bg-elev-2` → `surface`; `bg-elev-3`/`bg-elev-4` → `surface-hover`; `brand-link`/`brand-link-hover` → `brand-ink`/`brand-ink-hover`; `brand-glow` → none (use `brand`); `radius-pill`/`radius-md`/`radius-lg` → `radius-sm` or `radius-none`; `font-display` → `font-sans` (UI) or `font-serif` (titles).

## Logo

Assets live in `assets/`:
- `nodath-logo-primary-lockup.png` — mark + white wordmark, horizontal. Default lockup on dark surfaces.
- `nodath-logo-stacked.png` — app-icon style, mark + wordmark stacked on a filled dark square. Use for app icons / square contexts.
- `nodath-logo-mark.png` — mark only, transparent background.
- `nodath-wordmark-white.png` / `nodath-wordmark-accent.png` — text-only wordmark, white for dark surfaces, chartreuse accent for light surfaces or accent placements.
- `nodath-favicon-32.png` / `nodath-favicon-64.png` — favicon-sized app icons.

See the "Logo Lockups" specimen card (Brand group) for all variants side by side.

## Company/product context

Nodath is a network and security tooling company. Its first product on this system is **Rampart**, a multi-vendor firewall review tool (FortiGate, OPNsense/pfSense, MikroTik, PAN-OS): upload configs, read policies and objects, audit them, trace a flow across sites and tunnels. The audience is network engineers and auditors who read dense tables for hours. The system serves that: legibility and density first, character from type and restraint, not from decoration.

## Content fundamentals

- **Voice:** direct, technical, unembellished. Sentences state what the system does, not how it feels about itself. No exclamation points, no "just" or "simply," no rhetorical questions.
- **Person:** second person ("you") for product copy and docs; first person plural ("we") only in company-facing copy (about, changelog).
- **Casing:** sentence case for headings and buttons ("Deploy your first project," not "Deploy Your First Project"). Monospace status words (CRITICAL, ACCEPT, DENY) are UPPERCASE with slight letter-spacing; there are no decorative uppercase eyebrows above headings.
- **Emoji:** never used in UI copy. Status/state is conveyed with color + monospace text (`BUILDING`, `FAILED`, `LIVE`), not emoji or decorative icons.
- **Numbers/units:** technical precision — exact build times, version numbers, counts — not rounded marketing stats.
- Example button copy: `Deploy` / `View logs` / `Copy` — verb-first, lowercase after the first word, no punctuation.
- Example status copy: `BUILD #1042 — DEPLOYED` in monospace, `main@a3f9c1` for a commit ref.

## Visual foundations

- **Planes, not boxes.** Two grounds: `bg` for the page and `surface` for the top bar, sidebar, table header row and dialogs. Content — tables, forms, traces — sits directly on `bg`. Never put a framed panel on the page and a framed table inside it; at most one container level, and usually none.
- **Rules carry structure.** Sections are separated by a `border` hairline with a serif heading on it, and by space (`space-7` between sections, `space-5` between a heading and its content). Rows are divided by hairlines. A `border-strong` edge is for controls only.
- **Corners:** `radius-none` for anything that contains (sections, tables, dialogs, menus, toasts, diagram nodes); `radius-sm` (2px) for controls. No pills anywhere. Radio is the one circle.
- **Colour:** neutral grounds, one accent. `brand` fills at most 2–3 element types per screen: the primary button, the active nav/tab bar, checked controls, the decisive row marker in a trace. `brand-ink` is the text form (links, active nav label, ACCEPT). `success`/`warning`/`error` mean state only and always come with a word. `logo-evergreen` and `logo-teal` stay in the logo and the cover.
- **Type:** Source Serif 4 for the page `title` and section `heading` — the one place the system has a voice. Inter for everything a user reads to work: `body` (14px) in the app, `body-lg` (16px) for prose, `label` for headers and fields, `caption` for meta. IBM Plex Mono (`code`) for zones, IPs, object and policy names, config values; `label-mono` for verdict words. Tables always use tabular figures. No uppercase eyebrows above headings.
- **Layout:** left-aligned, on a column grid; page title top-left, filters on one line under it, the table full-width beneath. App shell: a 48px `surface` top bar with text navigation (active item: `text-strong` with a 2px `brand` underline) and, on firewall pages, a 200px `surface` sidebar (active item: 2px `brand` bar on the left edge and `brand-ink` label). No centered heroes, no feature-card grids.
- **Depth:** none. No shadows, no blur, no gradients, no glow. A dialog is separated by its scrim and its `border-strong` frame.
- **Status markers:** a 7px square in the tone colour before an uppercase mono word (Badge). Zone colours in Rampart use the same square swatch.
- **Motion:** 120ms ease-out on colour and position changes only. Nothing bounces or scales.
- **Hover/press:** rows and menu items step to `surface-hover`; secondary buttons fill `surface-hover`; primary brightens slightly; links go to `brand-ink-hover`. Interactive section headings underline.
- **Imagery:** none in the product. Diagrams (site/tunnel maps) use square nodes with a `border-strong` frame, hairline or 2px state-coloured edges, and plain-text labels on the lines — no pill labels.

## Iconography

- Few icons. Rampart's UI is text-first: navigation, filters and actions are words. Where an icon is needed (theme toggle, sort arrows, row menu), use Lucide outline icons at 16px, `text-light`, 1.5px stroke. Pin the CDN version (e.g. `lucide@0.469.0`); `@latest` is not allowed.
- No emoji, no decorative icons beside headings, no icon-on-top feature tiles.

## Open flags

1. **Fonts are hosted** (Google Fonts): Inter, Source Serif 4, IBM Plex Mono — chosen by you for v2. Rampart self-hosts its faces; it would need Inter and Source Serif 4 woff2 files added under `web/static/fonts/`.
2. **The v1 kits are out of date.** `ui_kits/dashboard`, `ui_kits/marketing-site`, `ui_kits/mobile-app`, `slides/` and `paper/` were written for v1 (deployment-platform content, card grids, a centered hero). They pick up the new tokens but not the new layout rules. The Rampart screens under the *Rampart* group are the reference for v2.
3. **Light theme** values are derived from Rampart's shipped light theme, adjusted to pass contrast; re-check against real screens.

## Index

- `tokens.json` — every colour (dark and light), type style, spacing, radius and border width, each with a usage note; `tokens.css` is compiled from it. Use the `--name`s it declares (`--font-sans`, `--font-serif`, `--font-mono` for families).
- `components/` — one folder per component (guidelines `README.md`, types, live `preview.html`); sources in `components/src/`: `core/` (Button, Badge, Tag, Card), `forms/` (Input, Select, Checkbox, Radio, Switch), `feedback/` (Toast, Tooltip, Dialog), `navigation/` (Tabs), `data/` (Table).
- `components/bundle.js` — the components as `window.NorthgridDesignSystem_b9d65c` (needs React 18); `components/bundle.css` loads the three Google faces; `components/index.d.ts` lists every component's props.
- `components/Rampart*/preview.html` — full-screen Rampart mockups in v2: firewall list, policies, audit, flow trace, site overview.
- `components/LogoLockups/preview.html` — every logo variant side by side.
- `assets/` — logo files (mark, wordmark, lockups, favicons).
- `tokens/*.css`, `styles.css` — plain CSS copies of the tokens for projects that don't load `tokens.css`.
- `ui_kits/`, `slides/`, `paper/` — v1 layouts (see Open flags).
- `uploads/supabase-inspired-design-system.md` — the original v1 brief.
