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

<!-- impeccable:design-map -->
Name: offrig
Colors: primary: cobalt-field #0e4cf5; secondary: coral-vermilion #ff4f38; neutral: paper-light #f8f8f8; primary: cobalt-ink #1b4dff; secondary: overprint-indigo #141b52; neutral: paper-dark #111318
Fonts: Miranda Sans (display, headline, title, body); JetBrains Mono (code)
Spacing: xs 8px, sm 16px, md 24px, lg 48px, xl 96px
Radius: none 0px, sm 4px, md 6px, pill 999px
North Star: "The Risograph Scientific Plate"
Rules:
- The Two-Ink Discipline Rule. Never introduce third accent hues (no teal, purple gradients, or amber badges).
- The Zero-Eyebrow Rule. Never stack uppercase tracked kickers or decorative `01 / 02 / 03` labels above headings.
- The Flat-Print Rule. Do not add `box-shadow` elevation or `backdrop-filter: blur()` decoration to containers, tables, or buttons.
Don't:
- Don't hardcode provider counts (like "5 Providers") in headlines or taglines—keep copy provider-agnostic.
- Don't fabricate benchmarks, customer logos, testimonials, or SaaS pricing tiers.
- Don't use drop shadows, glassmorphic blur, gradient text, eyebrow kickers, or generic icon-card grids.
- Don't swap themes with CSS `filter: invert()`; always use the dedicated dark-stock tokens and `hero-diagram-dark.png` plate.
Do:
- Do use canonical `GLOSSARY.md` terms (Rig, Provider, Sandbox, Worker, Worktree, Run, Snapshot, Write-back, Shim) everywhere.
- Do self-host fonts under `site/public/fonts/` and embed generation provenance in every shipping raster under `site/public/`.
- Do honor `prefers-reduced-motion: reduce` and keep all sections visible at `opacity: 1` by default.
- Do match diagram plate background hexes (`#0e4cf5` light / `#0e2457` dark) exactly to `--riso-cobalt-field` so plates never show rectangular seams.
Map: site/src/assets/offrig-mark.svg
Map: site/src/styles/tokens.css
Map: install.sh
Map: GLOSSARY.md
Map: site/public/fonts/
Map: site/public/
Full: .impeccable/design-full.md (read a section when you need its detail)
