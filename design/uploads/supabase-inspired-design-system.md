# Design System Brief — Inspired by Supabase (Achromatic Base + Custom Accent)

**Company name: [PLACEHOLDER — insert once decided]**

Structural DNA kept from Supabase: dark surface ladder for elevation (no drop shadows), a single restrained accent color, pill-shaped primary buttons vs. modest-radius secondary elements, geometric-sans + monospace type pairing.

**Resolution on the palette question:** the UI canvas is achromatic gray (this is what actually produces the "cold infrastructure" feel — a teal-tinted canvas reads as organic/moody regardless of accent). Your chartreuse (`#95c623`) is the single accent, used sparingly, same restraint logic as Supabase's green. Evergreen and dark-teal move to the **logo/brand mark only** — that's where a richer, warmer color story can live without fighting the neutral, cold UI. This is a standard pattern (Raycast: neutral gray canvas + one red punctuation color; the palette's other personality lives in illustration/marks, not the base chrome).

## The prompt (paste this to a designer, or an AI design/dev tool)

> Design a dark-mode-first developer/SaaS interface for [COMPANY NAME]. Use a pure achromatic near-black canvas with a layered gray surface ladder for elevation instead of drop shadows — cold, neutral, technical. Reserve a single accent color, chartreuse/yellow-green (#95c623), for primary actions, links, and focus states only — never used decoratively or spread across multiple elements. Typography: a geometric, rounded-terminal sans-serif for display text, monospace companion for code snippets and short technical labels (uppercase, slightly letter-spaced). Primary CTA buttons are fully pill-shaped; secondary elements and cards use a modest 6–16px radius. Borders are hairline (1px), low-contrast, not shadows. The logo/brand mark is the one place allowed a richer palette — incorporating deep evergreen (#002626) and dark teal (#0e4749) alongside the chartreuse accent — but this palette stays out of the UI chrome itself. Overall feel: cold, precise, infrastructural.

## Color tokens

**Backgrounds (achromatic surface ladder)**
| Token | Value | Use |
|---|---|---|
| bg | #000000 | page background |
| bg-elev-1 | #0a0a0a | first raise |
| bg-elev-2 | #111111 | cards, panels |
| bg-elev-3 | #1a1a1a | raised/hover cards |
| bg-elev-4 | ~#222222 *(approx)* | active/pressed state |

*Standard, low-risk neutral ladder — this pattern is common enough (Vercel-style) that these values are safe to use close to as-is; less need to re-verify than the teal-tinted version from before.*

**Brand (single accent — the only color in the base UI)**
| Token | Value | Use |
|---|---|---|
| brand | #95c623 | primary CTA fill, logo appearance in UI, key signal |
| brand-link | #95c623 (or ~10% darker, e.g. #7fac1e, if too bright against gray body text) | text links |
| brand-glow | rgba(149,198,35,0.3) | border highlight / focus ring |
| brand-subtle | ~#1c1f14 *(approx — accent mixed ~10% into near-black)* | rare subtle bg wash behind accent-colored text |

**Text (neutral, no palette tint — keeps the "cold" read consistent)**
| Token | Value | Use |
|---|---|---|
| text-strong | #ffffff | headlines |
| text | #fafafa | body |
| text-light | #b4b4b4 | secondary body |
| text-muted | #6a6a6a | captions, disabled |
| text-on-brand | #0a0a0a | text sitting on the chartreuse CTA |

**Borders / hairlines**
| Token | Value |
|---|---|
| border | rgba(255,255,255,0.08–0.1) |
| border-strong | #262626 |

**Status colors — independent, standard choices**
| success | #22C55E |
| warning | #F59E0B |
| error | #EF4444 |

**Logo/brand-mark-only palette** *(does not appear in UI chrome — buttons, backgrounds, links, etc.)*
| evergreen | #002626 |
| dark-teal | #0e4749 |
| chartreuse | #95c623 *(same as UI accent — the one color that bridges both worlds)* |

Use these three together only in the logomark itself (as a gradient, or as distinct shapes/strokes within the mark) — this is the one place the "evergreen/nature" story gets to exist. The chartreuse being shared between the logo and the UI accent is what ties the two together without importing the teal into the interface.

## Typography

- **Display/headline font:** geometric, rounded-terminal sans-serif (Circular is the reference; free equivalents: Inter, General Sans, Satoshi)
- **Monospace companion:** "Source Code Pro" / "SF Mono" / Menlo — code snippets, technical labels, uppercase eyebrow text, ~1.2px letter-spacing
- **Scale (approximate):**
  - Display: 72px / 1.0 line-height
  - Headline-lg: 36px
  - Headline-md: 24px
  - Body: 16px
  - Label/caption: 13–14px

## Shape & spacing

- **Radius hierarchy:** primary CTA = pill (`9999px`); secondary/nav = 6px; cards/tiles = 16px
- **Spacing scale (8px base):** 4 / 8 / 16 / 24 / 32 / 48 / 64 / 96px
- **Depth:** gray surface-ladder + hairline borders only — no drop shadows, no colored surfaces

## Component notes

- **Primary button:** `brand` (chartreuse) fill, `text-on-brand` (near-black) text, pill radius, border in `brand-glow`
- **Secondary button:** `bg-elev-2` fill, light gray border, standard text color, 6px radius
- **Code blocks:** dark gray surface, monospace font, usually no border needed
- **Links:** `brand-link`, no underline by default; underline on hover
- **Logo lockup:** the one element allowed the full evergreen/teal/chartreuse palette — everywhere else in the product, it renders as chartreuse-on-transparent or white-on-transparent depending on context

## Open items — resolve before final build
1. **Company name.** With the UI now neutral/cold and the palette's "nature" story contained to the logo, the name has more freedom — it no longer needs to fight or match an evergreen-toned interface. Still worth deciding whether the logo's nature-toned palette should be echoed anywhere in naming/copy, or treated as a purely visual Easter egg.
2. **Verify `bg-elev-4` and `brand-subtle`** in an actual color tool — marked approx, hand-interpolated.
3. **Confirm chartreuse frequency in practice** — once you have real screens, check that it isn't creeping onto more than 2-3 element types (CTA, links, focus rings). This is the single easiest way for this system to drift off-brief.
4. **Logo concept** — a gradient across the three palette colors, or three distinct color-coded shapes/strokes, both work; direction only, not a final concept.
5. **Light mode**, if needed — a neutral achromatic light ladder (off-white to white) with the same chartreuse accent; should be straightforward given the base is already neutral.
