# offrig Marketing Studio

Remotion project for the `offrig` launch videos and static technical explainer plate.

## Compositions

- `OffrigDemo` (1920x1080, 30fps, 28s) — Full kinetic launch demo with 120 BPM synthesized audio.
- `OffrigClip` (1920x1080, 30fps, 16s) — Tight cut sized under Discord's 10 MB upload cap.
- `OffrigExplainerCard` (1600x900 still) — Risograph Scientific Plate architecture card.

## Setup & Rendering

Generated WAV stems (`public/audio/*.wav`) and rendered outputs (`../out/`) are gitignored. Regenerate the audio stems before previewing or rendering:

```bash
npm install
npm run audio
```

Preview interactively in Remotion Studio:

```bash
npm run dev
```

Render outputs to `marketing/out/`:

```bash
npm run render:x
npm run render:discord
npm run render:card
```

Lint and typecheck:

```bash
npm run lint
```
