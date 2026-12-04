import {
  AbsoluteFill,
  Easing,
  interpolate,
  useCurrentFrame,
} from "remotion";
import { BrandMark } from "../components/BrandMark";
import { FONTS, RISO } from "../theme";

const CHAOS_PANES = [
  {
    title: "worktree/main",
    cmd: "$ cargo test --workspace",
    err: "Blocking waiting for file lock on target/",
    top: 40,
    left: 50,
    rot: -2.2,
    start: 30,
  },
  {
    title: "worktree/feat-auth",
    cmd: "$ pnpm test --run",
    err: "Event loop stalled: 6,410ms",
    top: 70,
    left: 690,
    rot: 1.8,
    start: 33,
  },
  {
    title: "worktree/fix-sync",
    cmd: "$ cargo clippy --all-targets",
    err: "Blocking waiting for file lock on target/",
    top: 90,
    left: 1210,
    rot: -1.6,
    start: 36,
  },
  {
    title: "worktree/agent-e2e",
    cmd: "$ playwright test --workers=8",
    err: "Worker #4 killed (SIGKILL · OOM)",
    top: 290,
    left: 140,
    rot: 2.1,
    start: 39,
  },
  {
    title: "worktree/api-v2",
    cmd: "$ next build",
    err: "FATAL: JS heap out of memory",
    top: 310,
    left: 820,
    rot: -2.4,
    start: 42,
  },
  {
    title: "worktree/mcp-tools",
    cmd: "$ cargo build --release",
    err: "rustc (16 threads) · CPU 100%",
    top: 340,
    left: 1280,
    rot: 1.5,
    start: 45,
  },
  {
    title: "worktree/sql-migrate",
    cmd: "$ docker compose up --build",
    err: "VM memory limit exceeded",
    top: 520,
    left: 40,
    rot: -1.9,
    start: 48,
  },
  {
    title: "worktree/docs-site",
    cmd: "$ pnpm --dir site build",
    err: "Thermal throttling: 98°C",
    top: 550,
    left: 560,
    rot: 2.5,
    start: 51,
  },
  {
    title: "worktree/perf-bench",
    cmd: "$ cargo bench",
    err: "Swapping 38.4 GB to SSD...",
    top: 560,
    left: 1120,
    rot: -2.0,
    start: 54,
  },
  {
    title: "worktree/wasm-core",
    cmd: "$ wasm-pack build",
    err: "Editor LSP disconnected",
    top: 170,
    left: 380,
    rot: 1.4,
    start: 57,
  },
  {
    title: "worktree/cli-flags",
    cmd: "$ cargo nextest run",
    err: "Load average: 47.82 39.14 28.40",
    top: 420,
    left: 430,
    rot: -1.4,
    start: 60,
  },
  {
    title: "worktree/ci-lint",
    cmd: "$ eslint . && tsc --noEmit",
    err: "Fans: 7,200 RPM · 0.0% idle",
    top: 660,
    left: 840,
    rot: 1.9,
    start: 63,
  },
] as const;

export const SceneChaosHook: React.FC = () => {
  const frame = useCurrentFrame();

  // Beat 1 (0..14): Rapid Exponential Escalation — 4 -> 8 -> 16 AGENTS.
  if (frame < 15) {
    const stage = frame < 4 ? 0 : frame < 8 ? 1 : 2;
    const countLabel = stage === 0 ? "4 AGENTS." : stage === 1 ? "8 AGENTS." : "16 AGENTS.";
    const stageStart = stage === 0 ? 0 : stage === 1 ? 4 : 8;
    const sf = frame - stageStart;
    const scale = interpolate(sf, [0, 4], [1.26, 1], {
      extrapolateLeft: "clamp",
      extrapolateRight: "clamp",
      easing: Easing.bezier(0.16, 1, 0.3, 1),
      output: "perceptual-scale",
    });

    return (
      <AbsoluteFill
        style={{
          backgroundColor: stage === 2 ? RISO.paperDark : RISO.ink,
          color: stage === 2 ? RISO.coralDark : RISO.chalk,
          fontFamily: FONTS.sans,
          alignItems: "center",
          justifyContent: "center",
        }}
      >
        <div
          style={{
            fontSize: stage === 2 ? 250 : 210,
            fontWeight: 700,
            letterSpacing: "-0.048em",
            lineHeight: 0.94,
            scale,
          }}
        >
          {countLabel}
        </div>
      </AbsoluteFill>
    );
  }

  // Beat 2 (15..29): Violent Coral Slam — "1 LAPTOP."
  if (frame < 30) {
    const f = frame - 15;
    const scale = interpolate(f, [0, 6], [1.32, 1], {
      extrapolateLeft: "clamp",
      extrapolateRight: "clamp",
      easing: Easing.bezier(0.16, 1, 0.3, 1),
      output: "perceptual-scale",
    });
    const jitterX = Math.sin(f * 3.8) * (f < 10 ? 16 : 5);
    const jitterY = Math.cos(f * 4.9) * (f < 10 ? 10 : 3);
    return (
      <AbsoluteFill
        style={{
          backgroundColor: RISO.coralBright,
          color: RISO.ink,
          fontFamily: FONTS.sans,
          alignItems: "center",
          justifyContent: "center",
        }}
      >
        <div
          style={{
            fontSize: 255,
            fontWeight: 700,
            letterSpacing: "-0.048em",
            lineHeight: 0.94,
            scale,
            translate: `${jitterX}px ${jitterY}px`,
          }}
        >
          1 LAPTOP.
        </div>
      </AbsoluteFill>
    );
  }

  // Beat 3-6 (30..85): Full-Viewport 12-Pane Swarm Meltdown + OOM Catastrophe
  if (frame < 86) {
    const f = frame - 30;
    const intensity = interpolate(f, [0, 55], [0.25, 1], {
      extrapolateLeft: "clamp",
      extrapolateRight: "clamp",
    });
    const cpu = Math.min(100, Math.round(84 + intensity * 16));
    const temp = Math.min(101, Math.round(78 + intensity * 23));
    const swapGb = (4.2 + intensity * 34.2).toFixed(1);
    const shakeX = Math.sin(frame * 2.2) * intensity * 12;
    const shakeY = Math.cos(frame * 2.7) * intensity * 8;
    const zoom = 1 + intensity * 0.06;
    const redPulse = 0.08 + intensity * 0.1;

    const alertVisible = frame >= 68;
    const alertScale = interpolate(frame, [68, 74], [1.32, 1], {
      extrapolateLeft: "clamp",
      extrapolateRight: "clamp",
      easing: Easing.bezier(0.16, 1, 0.3, 1),
      output: "perceptual-scale",
    });

    return (
      <AbsoluteFill
        style={{
          backgroundColor: RISO.paperDark,
          overflow: "hidden",
          fontFamily: FONTS.sans,
        }}
      >
        {/* Thermal Coral Pulse Backdrop */}
        <AbsoluteFill
          style={{
            backgroundColor: `rgba(255, 79, 56, ${redPulse})`,
          }}
        />

        {/* Shaking & Zooming 12-Window Overload Swarm */}
        <AbsoluteFill
          style={{
            perspective: "1400px",
            translate: `${shakeX}px ${shakeY}px`,
            scale: zoom,
          }}
        >
          <div
            style={{
              position: "absolute",
              inset: 0,
              transform: "rotateX(8deg) rotateY(-5deg)",
              transformStyle: "preserve-3d",
            }}
          >
            {CHAOS_PANES.map((pane) => {
              if (frame < pane.start) return null;
              const pf = frame - pane.start;
              const pop = interpolate(pf, [0, 5], [1.2, 1], {
                extrapolateLeft: "clamp",
                extrapolateRight: "clamp",
                easing: Easing.bezier(0.16, 1, 0.3, 1),
                output: "perceptual-scale",
              });
              return (
                <div
                  key={pane.title}
                  style={{
                    position: "absolute",
                    top: pane.top,
                    left: pane.left,
                    width: 610,
                    backgroundColor: RISO.surfaceDark,
                    border: `2px solid ${RISO.coralDark}`,
                    borderRadius: 6,
                    overflow: "hidden",
                    scale: pop,
                    rotate: `${pane.rot}deg`,
                  }}
                >
                  <div
                    style={{
                      height: 44,
                      padding: "0 18px",
                      backgroundColor: RISO.surfaceAltDark,
                      borderBottom: `1px solid ${RISO.ruleDark}`,
                      display: "flex",
                      justifyContent: "space-between",
                      alignItems: "center",
                      fontFamily: FONTS.mono,
                      fontSize: 18,
                    }}
                  >
                    <span style={{ color: RISO.chalk, fontWeight: 600 }}>
                      {pane.title}
                    </span>
                    <span style={{ color: RISO.coralDark, fontWeight: 600 }}>
                      OOM · THROTTLED
                    </span>
                  </div>
                  <div
                    style={{
                      padding: "16px 18px 20px",
                      fontFamily: FONTS.mono,
                      fontSize: 19,
                      lineHeight: 1.55,
                    }}
                  >
                    <div style={{ color: RISO.chalk, fontWeight: 600 }}>
                      {pane.cmd}
                    </div>
                    <div style={{ color: RISO.coralDark, marginTop: 6 }}>
                      {pane.err}
                    </div>
                    <div style={{ color: RISO.inkMutedDark, marginTop: 4 }}>
                      CPU {cpu}% · {temp}°C · swap {swapGb} GB
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        </AbsoluteFill>

        {/* Top Telemetry Strip Screaming Thermal Redline */}
        <div
          style={{
            position: "absolute",
            top: 0,
            left: 0,
            right: 0,
            height: 76,
            backgroundColor: RISO.ink,
            borderBottom: `2px solid ${RISO.coralBright}`,
            padding: "0 48px",
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            fontFamily: FONTS.mono,
            fontSize: 28,
            fontWeight: 600,
            color: RISO.coralBright,
          }}
        >
          <span>CPU {cpu}%</span>
          <span>TEMP {temp}°C</span>
          <span>SWAP {swapGb} GB</span>
          <span>FANS 7,200 RPM</span>
        </div>

        {/* Catastrophic OOM System Slam (f=68..85) */}
        {alertVisible && (
          <AbsoluteFill
            style={{
              alignItems: "center",
              justifyContent: "center",
              backgroundColor: "rgba(16, 19, 25, 0.55)",
            }}
          >
            <div
              style={{
                backgroundColor: RISO.coralBright,
                color: RISO.ink,
                border: `4px solid ${RISO.chalk}`,
                borderRadius: 8,
                padding: "46px 68px",
                textAlign: "center",
                scale: alertScale,
              }}
            >
              <div
                style={{
                  fontFamily: FONTS.mono,
                  fontSize: 30,
                  fontWeight: 600,
                  marginBottom: 14,
                }}
              >
                16 CONCURRENT WORKTREES · SWAP {swapGb} GB
              </div>
              <div
                style={{
                  fontSize: 108,
                  fontWeight: 700,
                  letterSpacing: "-0.04em",
                  lineHeight: 0.96,
                }}
              >
                OUT OF MEMORY.
              </div>
            </div>
          </AbsoluteFill>
        )}

        {/* Full-Width Bottom Redline Bar */}
        <div
          style={{
            position: "absolute",
            left: 0,
            right: 0,
            bottom: 0,
            height: 22,
            backgroundColor: RISO.surfaceAltDark,
          }}
        >
          <div
            style={{
              width: `${cpu}%`,
              height: "100%",
              backgroundColor: RISO.coralBright,
            }}
          />
        </div>
      </AbsoluteFill>
    );
  }

  // Frames 86..89: Dramatic 4-frame dead-black vacuum before the drop
  if (frame < 90) {
    return <AbsoluteFill style={{ backgroundColor: RISO.ink }} />;
  }

  // Beat 7 (90..104): MASSIVE DROP — "OFFLOAD IT." on Ice-Cold Gallery Paper
  if (frame < 105) {
    const f = frame - 90;
    const scale = interpolate(f, [0, 8], [1.26, 1], {
      extrapolateLeft: "clamp",
      extrapolateRight: "clamp",
      easing: Easing.bezier(0.16, 1, 0.3, 1),
      output: "perceptual-scale",
    });
    const slabX = interpolate(f, [0, 8], [-160, 0], {
      extrapolateLeft: "clamp",
      extrapolateRight: "clamp",
      easing: Easing.bezier(0.16, 1, 0.3, 1),
    });

    return (
      <AbsoluteFill
        style={{
          backgroundColor: RISO.paper,
          color: RISO.ink,
          fontFamily: FONTS.sans,
          alignItems: "center",
          justifyContent: "center",
          flexDirection: "column",
          gap: 36,
        }}
      >
        <div style={{ translate: `${slabX}px 0px` }}>
          <BrandMark size={136} theme="light" />
        </div>
        <div
          style={{
            fontSize: 215,
            fontWeight: 700,
            letterSpacing: "-0.042em",
            lineHeight: 0.94,
            scale,
          }}
        >
          OFFLOAD IT.
        </div>
      </AbsoluteFill>
    );
  }

  // Beat 8 (105..119): Saturated Cobalt Wipe — "KEEP YOUR WORKTREE."
  const f = frame - 105;
  const wipeX = interpolate(f, [0, 7], [100, 0], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
    easing: Easing.bezier(0.16, 1, 0.3, 1),
  });
  const textScale = interpolate(f, [2, 10], [1.14, 1], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
    easing: Easing.bezier(0.16, 1, 0.3, 1),
    output: "perceptual-scale",
  });

  return (
    <AbsoluteFill style={{ backgroundColor: RISO.paper }}>
      <AbsoluteFill
        style={{
          backgroundColor: RISO.cobaltField,
          color: RISO.chalk,
          fontFamily: FONTS.sans,
          alignItems: "center",
          justifyContent: "center",
          translate: `${wipeX}% 0px`,
          padding: "0 100px",
          textAlign: "center",
        }}
      >
        <div
          style={{
            fontSize: 164,
            fontWeight: 700,
            letterSpacing: "-0.038em",
            lineHeight: 1.0,
            scale: textScale,
          }}
        >
          KEEP YOUR
          <br />
          WORKTREE.
        </div>
      </AbsoluteFill>
    </AbsoluteFill>
  );
};
