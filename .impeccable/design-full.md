---
name: offrig
description: Two-ink Risograph Scientific Plate design system for offrig.dev and its Starlight documentation.
colors:
  cobalt-field: "#0e4cf5"
  cobalt-ink: "#1b4dff"
  coral-vermilion: "#ff4f38"
  coral-link: "#c8321e"
  overprint-indigo: "#141b52"
  paper-light: "#f8f8f8"
  surface-light: "#ffffff"
  surface-alt-light: "#f0f2f6"
  carbon-ink: "#101319"
  slate-muted-light: "#525763"
  rule-light: "#d5d9e2"
  paper-dark: "#111318"
  surface-dark: "#171b23"
  surface-alt-dark: "#1d222d"
  cobalt-field-dark: "#0e2457"
  cobalt-ink-dark: "#6c94ff"
  coral-ink-dark: "#ff7a68"
  coral-vermilion-dark: "#ff5e47"
  overprint-indigo-dark: "#17245e"
  chalk-ink: "#f4f6f9"
  slate-muted-dark: "#a4acc0"
  rule-dark: "#2a3040"
typography:
  display:
    fontFamily: "Miranda Sans, -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif"
    fontSize: "4.35cqi"
    fontWeight: 700
    lineHeight: 1.07
    letterSpacing: "-0.028em"
  headline:
    fontFamily: "Miranda Sans, -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif"
    fontSize: "2.85rem"
    fontWeight: 700
    lineHeight: 1.08
    letterSpacing: "-0.028em"
  title:
    fontFamily: "Miranda Sans, -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif"
    fontSize: "1.38rem"
    fontWeight: 700
    lineHeight: 1.2
    letterSpacing: "-0.022em"
  body:
    fontFamily: "Miranda Sans, -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif"
    fontSize: "1rem"
    fontWeight: 400
    lineHeight: 1.6
    letterSpacing: "0em"
  code:
    fontFamily: "JetBrains Mono, ui-monospace, SFMono-Regular, Menlo, monospace"
    fontSize: "0.88rem"
    fontWeight: 400
    lineHeight: 1.65
    letterSpacing: "0em"
rounded:
  none: "0px"
  sm: "4px"
  md: "6px"
  pill: "999px"
spacing:
  xs: "8px"
  sm: "16px"
  md: "24px"
  lg: "48px"
  xl: "96px"
components:
  command-box:
    backgroundColor: "{colors.surface-light}"
    textColor: "{colors.carbon-ink}"
    typography: "{typography.code}"
    rounded: "{rounded.md}"
    padding: "0 14px 0 18px"
  button-coral-cta:
    backgroundColor: "{colors.coral-vermilion}"
    textColor: "{colors.carbon-ink}"
    typography: "{typography.body}"
    rounded: "{rounded.md}"
    padding: "12px 20px"
  nav-utility-link:
    textColor: "{colors.chalk-ink}"
    typography: "{typography.body}"
  tab-active:
    textColor: "{colors.carbon-ink}"
    typography: "{typography.body}"
---

# Design System: offrig

## Overview

**Creative North Star: "The Risograph Scientific Plate"**

`offrig.dev` translates mid-century scientific textbook plates and Japanese two-ink risograph printing onto the modern web. Rather than defaulting to dark-neon SaaS cards or dense telemetry dashboards, the interface pairs calm, generous gallery paper with committed fields of saturated cobalt ink, high-contrast chalk linework, and coral-vermilion overprint registers.

Both light and dark themes are first-class print editions synced across `/` and `/docs` via Starlight's `starlight-theme` storage key: light mode prints carbon, cobalt, and coral onto gallery-white stock; dark mode prints chalk, luminous cobalt, and screen-print coral onto matte print-black and deep midnight-cobalt stock.

**Key Characteristics:**
- Gallery-grade negative space and architectural two-field splits over card grids
- Strictly two chromatic inks (cobalt + coral-vermilion) plus their deep-indigo multiply overprint
- Self-hosted variable geometric sans (`Miranda Sans`) paired with `JetBrains Mono` reserved strictly for commands, flags, paths, and TOML/JSON
- Locked **Cantilevered Strata** geometric brand mark (`site/src/assets/offrig-mark.svg`) expressing Layer-0 Base, Layer-1 Deps, and offloaded Layer-2 Sandbox

## Colors

A committed two-ink risograph palette with dedicated light-stock and dark-stock print registers defined in `site/src/styles/tokens.css`, verified at ≥4.5:1 WCAG AA contrast across light and dark surfaces.

### Primary
- **Plate Cobalt Field** (`cobalt-field` / `cobalt-field-dark`): Owns full-bleed architectural diagram fields and closing action bands; switches from vibrant risograph cobalt in light mode to deep midnight-cobalt in dark mode so light and dark diagram plates integrate seamlessly with zero border seams.
- **Registration Cobalt Ink** (`cobalt-ink` / `cobalt-ink-dark`): Primary interactive link color, focus rings, Provider markers, and Layer-1 Deps Snapshot bars.

### Secondary
- **Fluorescent Coral-Vermilion** (`coral-vermilion` / `coral-vermilion-dark`): Graphic fill reserved for active compute (`Sandbox` layer, `Write-back` return arc, closing CTA background overprinted with carbon `#101319` ink).
- **Coral Ink Register** (`coral-link` / `coral-ink-dark`): Accessible text register for `Quickstart →` and `exit 124` conflict warnings (≥5.0:1 on light and dark paper).
- **Overprint Indigo** (`overprint-indigo` / `overprint-indigo-dark`): Where cobalt and coral inks intersect inside the Cantilevered Strata mark and risograph halftone diagrams.

### Neutral
- **Gallery Paper & Print-Black Stock** (`paper-light` / `paper-dark`): Page canvas grounds.
- **Elevated Surfaces** (`surface-light`, `surface-alt-light` / `surface-dark`, `surface-alt-dark`): Flat command inputs, trace shells, and sidebar rails separated by crisp 1px hairlines.
- **Carbon & Chalk Ink** (`carbon-ink`, `slate-muted-light` / `chalk-ink`, `slate-muted-dark`): Primary and secondary readable text with ≥4.5:1 contrast across both themes.
- **Registration Hairlines** (`rule-light` / `rule-dark`): Structural horizontal and vertical dividers.

**The Two-Ink Discipline Rule.** Never introduce third accent hues (no teal, purple gradients, or amber badges). Every chromatic decision resolves to cobalt, coral-vermilion, or their indigo overprint.

## Typography

**Display Font:** `Miranda Sans` (self-hosted variable WOFF2, fallback `-apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif`)
**Body Font:** `Miranda Sans`
**Label/Mono Font:** `JetBrains Mono` (self-hosted variable WOFF2, fallback `ui-monospace, SFMono-Regular, Menlo, monospace`)

**Character:** Geometric grotesque headlines carry tight display tracking (`-0.028em`) and confident weight contrast (`700` vs `400`), while `JetBrains Mono` is reserved strictly for shell commands, CLI flags, file paths, exit codes, and TOML recipes.

### Hierarchy
- **Display** (`700`, `4.35cqi` desktop / `clamp(2.15rem, 8.8vw, 3.1rem)` mobile, line-height `1.07`): Opening hero thesis only.
- **Headline** (`700`, `clamp(1.9rem, 3.2vw, 2.85rem)`, line-height `1.08`): Section openers on `/` and page titles on `/docs`.
- **Title** (`700`, `1.12rem`–`1.38rem`, line-height `1.2`): Sub-headings and editorial bridge columns.
- **Body** (`400`, `1rem`, line-height `1.6`–`1.68`): Calm prose constrained to `44ch`–`72ch` measure.
- **Code** (`400`–`600`, `0.84rem`–`0.92rem`, `tabular-nums`): CLI invocations, Provider setup commands, and TOML blocks.

**The Zero-Eyebrow Rule.** Never stack uppercase tracked kickers or decorative `01 / 02 / 03` labels above headings. Let the heading carry its own structural weight.

## Layout

Desktop `/` opens on a full-bleed `1376:768` two-field horizontal split (`50%` gallery paper left, `50%` cobalt risograph plate right) using container query units (`cqi`) so the opening composition scales proportionally from `1280px` through `1600px`. Below `960px`, the hero stacks vertically into a paper action band directly above the full-width labeled cobalt diagram plate.

Below-the-fold sections on `/` alternate rhythm across a `1240px` max-width plate grid separated by `1px` hairlines with generous vertical breathing room (`clamp(3.75rem, 6.5vw, 6.25rem)`). Starlight `/docs` uses a calm `48rem` reading column framed by the left journey sidebar and right table of contents.

## Elevation & Depth

This system is **strictly flat**. Depth is conveyed through material contrast (gallery paper vs. saturated cobalt ink fields), crisp `1px` hairlines, and risograph halftone overprint inside illustration plates—never drop shadows, blurred glassmorphism, or neon glows.

**The Flat-Print Rule.** Do not add `box-shadow` elevation or `backdrop-filter: blur()` decoration to containers, tables, or buttons. Separate surfaces with `1px` hairlines or deliberate field-color transitions.

## Shapes

- **Architectural fields and section bands:** Sharp `0px` corners flush to viewport edges.
- **Interactive controls & technical frames** (install command box, trace shell, strata plate, copy buttons, docs copy-Markdown button): Crisp technical `4px`–`6px` radii.
- **Brand mark geometry:** Cantilevered Strata (`site/src/assets/offrig-mark.svg`) uses three parallel `dx/dy = 0.55` slanted slabs representing Base, Deps, and offloaded Sandbox.

## Components

### Install Command Switcher
- **Character:** Tactile copyable setup control anchored directly under the hero headline.
- **Structure:** Minimal text tabs (`Agent prompt` first and default, followed by `install.sh`, `Homebrew`, `Cargo`) with a `2px` bottom rule under the active tab, paired with a `6px`-rounded bordered panel (`Miranda Sans` prompt text with a clickable `JetBrains Mono` `/install-offrig/SKILL.md` link and a `"Paste into your coding agent"` hint when `Agent prompt` is selected; single-line `JetBrains Mono` command box for CLI tabs, word-wrapped on narrow mobile screens) and an inline copy icon button that flips to cobalt with a check state for `1.8s`.

### Provider Registry Table
- **Character:** Scannable architectural ledger rather than equal-size feature cards.
- **Structure:** Full-width `1.5px` top rule, `1px` row dividers, skewed risograph square swatch (`cobalt` or `coral`), monospace Provider slug, one-line compute summary, bordered setup command snippet, and `Guide →` link.

### Guarded Write-back Trace Shell
- **Character:** Quiet, bounded illustrative CLI proof panel demonstrating `exit 0` vs. `exit 124` conflict protection without walls of terminal logs.
- **Structure:** `6px` bordered frame with `surface-alt` header bar, three accessible `role="tab"` triggers (Live recording, Clean Run, Conflict Guard), right-aligned exit status indicator (`cobalt` for `exit 0`, `coral-link` for `exit 124`), and `min-height: clamp(280px, 34vw, 440px)` (`220px` on mobile) monospace body so toggling states causes zero layout shift.

### Navigation & Theme Switcher
- **Character:** Uncluttered utility chrome synced across `/` and `/docs`.
- **Structure:** Top-left Cantilevered Strata SVG mark + bold lowercase `offrig` wordmark; top-right `Docs`, `GitHub`, and single-click Light/Dark toggle writing Starlight's `starlight-theme` key. On `/docs`, `PageTitle.astro` adds a monospace `Copy Markdown` button beside each page heading.

## Do's and Don'ts

### Do:
- **Do** use canonical `GLOSSARY.md` terms (**Rig**, **Provider**, **Sandbox**, **Worker**, **Worktree**, **Run**, **Snapshot**, **Write-back**, **Shim**) everywhere.
- **Do** self-host fonts under `site/public/fonts/` and embed generation provenance in every shipping raster under `site/public/`.
- **Do** honor `prefers-reduced-motion: reduce` and keep all sections visible at `opacity: 1` by default.
- **Do** match diagram plate background hexes (`#0e4cf5` light / `#0e2457` dark) exactly to `--riso-cobalt-field` so plates never show rectangular seams.

### Don't:
- **Don't** hardcode provider counts (like "5 Providers") in headlines or taglines—keep copy provider-agnostic.
- **Don't** fabricate benchmarks, customer logos, testimonials, or SaaS pricing tiers.
- **Don't** use drop shadows, glassmorphic blur, gradient text, eyebrow kickers, or generic icon-card grids.
- **Don't** swap themes with CSS `filter: invert()`; always use the dedicated dark-stock tokens and `hero-diagram-dark.png` plate.
