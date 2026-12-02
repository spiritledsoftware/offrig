---
version: 1
slug: "site-src-pages-index-astro"
primary_target: "site/src/pages/index.astro"
related_targets: []
---

# Landing Page (`offrig.dev` — `/`)

- **Scope:** Primary landing page at `/` inside `site/` (Astro + Starlight), handing off to `/docs`.
- **Mode:** Persuade (comp-led build path).
- **Approved Comp:** `.impeccable/mocks/comp-3.png` (Two-Field Cobalt Split).
- **Approved Copy Adjustment:** Never hardcode `"5 Providers"` in headlines, taglines, or captions (new **Providers** will be added over time). Use `"Zero control plane · Provider-agnostic · Guarded Write-back"` in the lower-left hero line and provider-agnostic section headings (e.g., `"Bring your own compute"` / `"One CLI, every Provider"`), while showcasing the currently shipped **Providers** (`local`, `ssh`, `daytona`, `boat`, `cloudflare`).
- **Audience:** Developers offloading heavy local builds/tests (`cargo`, `pnpm`, `pytest`) and developers running parallel coding agents across git **Worktrees**.
- **Primary action:** Copy and run the install command (`brew install spiritledsoftware/tap/offrig`, switchable to `curl -fsSL https://offrig.dev/install.sh | bash` and `cargo install --locked offrig`), or click `Quickstart ->` into `/docs`.
- **Proof:** Strictly shipped `v0.2.0` mechanics — 3-layer CoW **Snapshots** (**Base**, **Deps**, per-**Worktree** **Sandbox**), shipped **Providers** (`local`, `ssh`, `daytona`, `boat`, `cloudflare` with one-command `offrig rig deploy`), real CLI **Run** + atomic local-edit conflict protection (`exit 124` guarded **Write-back**), load-aware **Shims**, and the local trust boundary (`offrig.toml` isolation + `ctime` secret scan). Zero fabricated benchmarks, logos, testimonials, or pricing.
- **Constraints:** Light and dark modes first-class (synced with Starlight `/docs`), locked **Cantilevered Strata** mark (`.impeccable/brand/offrig-mark.svg`), canonical `GLOSSARY.md` vocabulary everywhere, `prefers-reduced-motion` support.

## Direction contract

- **THESIS:** An asymmetric two-field Risograph Scientific Plate pairing a calm gallery-white typographic action column (~50/50 or 44/56 split) with a full-bleed saturated cobalt-blue (`#1B4DFF`) risograph cutaway plate printed in chalk-white linework and coral-vermilion halftone overprint, refusing both dark-neon SaaS templates and copy-heavy feature walls.
- **OWN-WORLD:** Gallery-white uncoated paper stock (`#F8F9FA`) and matte print-black dark stock (`#111318`), deep carbon/chalk ink (`#111318` / `#F4F6F9`), committed saturated cobalt-blue risograph ink field (`#1B4DFF`, deep twilight-cobalt `#132B78` / `#18359A` in dark mode) with luminous coral-vermilion (`#FF4F38` / `#FF5E47`) halftone overprint (`#141B52` / `#17245E`), bold geometric grotesque display type, calm architectural negative space, crisp hairline registration rules, and the Cantilevered Strata mark.
- **STORY:** Skeptical developers immediately see that their local **Worktree** remains the source of truth with zero hosted control plane, grasp the 3-layer CoW **Snapshot** stack across pluggable **Providers** plus guarded **Write-back** (`exit 124`), and copy the install command or enter `/docs` Quickstart in seconds.
- **FIRST VIEWPORT:** Full-viewport two-field split: left gallery-white paper field (~50% width) anchors the Cantilevered Strata mark + lowercase `offrig` at top-left, the bold grotesque display headline ("Offload compute. Keep your Worktree.") in the upper-middle third, the copyable install command switcher (`Homebrew` · `install.sh` · `Cargo` + copyable command box) and coral-vermilion `Quickstart ->` link directly beneath, and the quiet bottom micro-line (`Zero control plane · Provider-agnostic · Guarded Write-back`); right full-bleed saturated cobalt-blue (`#1B4DFF`) risograph plate carries `Docs`, `GitHub`, and the Light/Dark theme toggle in chalk-white at top-right over the monumental chalk-white + coral-vermilion isometric offload cutaway plate (`Worktree` -> `Base` / `Deps` / `Sandbox` -> `local`, `ssh`, `daytona`, `boat`, `cloudflare` + sweeping coral `Write-back` arc).
- **FORM:** Risograph Scientific Plate — Two-Field Cobalt Split (position 4 on grounded candidate list, `seed:9fc3d8c1acdfdb6f`, degraded roll without catalog challengers).
- **FINISH:** unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, DESIGN.md, and every shipping raster carrying its provenance
