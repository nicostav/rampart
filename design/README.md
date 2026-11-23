# Nodath Design System

**Company name: Nodath.** From "Node," plus the Roman legal maxim *nemo dat quod non habet* ("no one gives what they do not have") — fitting for an infrastructure/dev-tooling brand.

## Source material

- `uploads/supabase-inspired-design-system.md` — the design brief this system is built from. No Figma file, codebase, or slide deck was attached; every color, type, and shape decision below traces back to that brief plus the choices made in the intake questionnaire (font pairing, logo treatment, light mode, product surfaces).
- Real logo files were supplied later (see Logo below). Icons are still sourced from Lucide (CDN), not drawn by hand.

## Logo

Assets live in `assets/`:
- `nodath-logo-primary-lockup.png` — mark + white wordmark, horizontal. Default lockup on dark surfaces.
- `nodath-logo-stacked.png` — app-icon style, mark + wordmark stacked on a filled dark square. Use for app icons / square contexts.
- `nodath-logo-mark.png` — mark only, transparent background.
- `nodath-wordmark-white.png` / `nodath-wordmark-accent.png` — text-only wordmark, white for dark surfaces, chartreuse accent for light surfaces or accent placements.
- `nodath-favicon-32.png` / `nodath-favicon-64.png` — favicon-sized app icons.

See the "Logo Lockups" specimen card (Brand group) for all variants side by side.

## Company/product context

Nodath is a developer-tooling / infrastructure SaaS company (brief: "operates in the tech area"). The design system targets a dark-mode-only, cold, infrastructural aesthetic — closer to Vercel/Raycast/Supabase in spirit than a consumer brand. Product surfaces covered by this system: a marketing website, a CI/CD-style dashboard app, a mobile app, slide templates, and a print/paper template.

## Content fundamentals

- **Voice:** direct, technical, unembellished. Sentences state what the system does, not how it feels about itself. No exclamation points, no "just" or "simply," no rhetorical questions.
- **Person:** second person ("you") for product copy and docs; first person plural ("we") only in company-facing copy (about, changelog).
- **Casing:** sentence case for headings and buttons ("Deploy your first project," not "Deploy Your First Project"). Monospace labels (status tags, eyebrow text) are UPPERCASE with slight letter-spacing.
- **Emoji:** never used in UI copy. Status/state is conveyed with color + monospace text (`BUILDING`, `FAILED`, `LIVE`), not emoji or decorative icons.
- **Numbers/units:** technical precision — exact build times, version numbers, counts — not rounded marketing stats.
- Example button copy: `Deploy` / `View logs` / `Copy` — verb-first, lowercase after the first word, no punctuation.
- Example status copy: `BUILD #1042 — DEPLOYED` in monospace, `main@a3f9c1` for a commit ref.

## Visual foundations

- **Color:** pure achromatic near-black canvas (`--bg` #000 through `--bg-elev-4` #222) — no hue in any surface. A single accent, chartreuse `--brand` (#95c623), for primary actions, links, and focus rings only. Never used for backgrounds, decoration, or more than 2–3 element types on a screen. Status colors (success/warning/error) are independent and only used for state, not branding.
- **Type:** Space Grotesk (geometric, rounded-terminal sans) for all display/UI text; IBM Plex Mono for code, technical labels, and short uppercase eyebrow text (0.06em letter-spacing). This is a Google Fonts substitution for the brief's reference (Circular + SF Mono) — see Typography specimen for the flag.
- **Spacing:** 8px base scale — 4/8/16/24/32/48/64/96.
- **Radius:** primary CTAs are full pills (9999px). Secondary controls and nav elements use 6px. Cards and tiles use 16px. Nothing in between — the jump from pill to hairline-radius is intentional and reads as a hierarchy signal.
- **Depth:** no drop shadows anywhere. Elevation is entirely the gray surface ladder (bg → elev-4) plus a single 1px hairline border (`--border`, ~9% white). Higher elevation = lighter gray + optionally a slightly stronger border, never a shadow.
- **Backgrounds:** flat color only. No gradients, no photography, no textures, no illustration patterns in UI chrome. The one exception is the logo lockup area, which may use the evergreen/teal/chartreuse trio — kept out of chrome entirely.
- **Animation:** minimal and functional — short opacity/color fades on hover and focus (150–200ms, ease-out). No bounces, no springs, no decorative motion. Motion communicates state change, not personality.
- **Hover state:** subtle lightening — fill steps up one rung on the surface ladder (elev-2 → elev-3), or accent text brightens slightly (`--brand-link-hover`). Never a shadow or scale change.
- **Press/active state:** fill steps to the darkest/most-pressed rung (`--bg-elev-4`) or accent dims slightly. No scale/shrink transforms.
- **Borders:** always hairline (1px), always low-contrast (`--border` at ~9% white opacity, or `--border-strong` #262626 for a firmer line). Borders replace shadows as the primary separation device.
- **Transparency/blur:** used sparingly — `--brand-glow` (chartreuse at 30% opacity) as a focus-ring/border highlight is the main use. No frosted-glass panels or backdrop blur.
- **Imagery:** no product photography exists in this system yet. If added, should stay cool/neutral (not warm), matching the achromatic canvas — flag any warm or saturated imagery as off-brief.
- **Cards:** `--bg-elev-2` fill, 16px radius, 1px `--border` hairline, no shadow. Hover raises fill to `--bg-elev-3`.
- **Layout:** dashboard/app surfaces use a fixed left sidebar + scrolling main content. Marketing surfaces are full-width sections, generous vertical rhythm (48–96px between sections).

## Iconography

- No icon font, sprite, or SVG set was provided in source material. This system uses **Lucide** (MIT-licensed, CDN-linked: `https://unpkg.com/lucide@latest`) as a substitution — flagged here since it wasn't confirmed against a real codebase. Lucide's stroke weight (~2px) and rounded caps suit the geometric/rounded-terminal type pairing.
- Icons render at `--text-body` (16px) or `--text-headline-md` (24px) sizes, stroke color = `--text-light` by default, `--brand` when interactive/active.
- No emoji, no unicode-character icons, no filled/glyph icon style — outline only, consistent with the hairline-border visual language.
- No illustrations, no photography, no background patterns exist in the source material — none were invented for this system.

## Open flags for the user

1. **Fonts are a substitution**: Space Grotesk + IBM Plex Mono stand in for the brief's Circular/SF Mono reference (chosen from your answer). Loaded from Google Fonts CDN — no local font files were provided.
2. **Icons are a substitution**: Lucide (CDN) — no icon set was provided in source material.
3. **`bg-elev-4` and `brand-subtle`** were marked "approx" in the source brief — worth re-verifying in a color tool against real screens.
4. UI kits, slides, and paper template are original layouts built from the brief's rules (no source screens existed to copy) — they are not "recreations" in the strict sense the design-system process usually implies, since nothing existed to recreate.

## Index

- `styles.css` — root stylesheet, import list only.
- `tokens/` — `colors.css`, `typography.css`, `spacing.css`, `fonts.css` (Google Fonts import).
- `components/` — reusable primitives, one folder each (`components/Button/` …: guidelines `README.md`, types, live `preview.html`); sources in `components/src/`: `core/` (Button, Badge, Tag, Card), `forms/` (Input, Select, Checkbox, Radio, Switch), `feedback/` (Toast, Tooltip, Dialog), `navigation/` (Tabs).
- `ui_kits/marketing-site/`, `ui_kits/dashboard/`, `ui_kits/mobile-app/` — click-through product recreations.
- `slides/` — title, content, quote, comparison slide templates.
- `paper/` — printable report/paper template.
- `archived/guidelines/` — specimen cards populating the Design System tab (Type, Colors, Spacing, Brand groups).
- `assets/` — logo files (mark, wordmark, lockups, favicons); icons loaded via CDN, documented above.
- `assets/notes/SKILL.from-standalone.md` — portable skill file for use in Claude Code.
- `tokens.json` — every color, type style, spacing, radius and the other custom properties (`--text-*`, `--lh-*`, `--letter-mono`, `--border-w`), each with a usage note; `tokens.css` is compiled from it. Use the `--name`s it declares.
- `components/bundle.js` — the components as `window.NorthgridDesignSystem_b9d65c` (needs React 18 on the page); `components/bundle.css` loads Space Grotesk and IBM Plex Mono; `components/index.d.ts` lists every component's props.
- `components/LogoLockups/preview.html` — the "Logo Lockups" card: every logo variant side by side.
