import { Audio } from "@remotion/media";
import { useEffect, useState } from "react";
import {
  AbsoluteFill,
  Easing,
  interpolate,
  Sequence,
  staticFile,
  useCurrentFrame,
  useDelayRender,
} from "remotion";
import { BrandMark } from "../components/BrandMark";
import { ensureFontsLoaded } from "../fonts";
import { ClosingPlate } from "../overdrive/ClosingPlate";
import { IsoStrataCanvas } from "../overdrive/IsoStrataCanvas";
import { OscilloscopeCanvas } from "../overdrive/OscilloscopeCanvas";
import { PROVIDERS } from "../overdrive/providers";
import { RisoPlateCanvas } from "../overdrive/RisoPlateCanvas";
import { FONTS, RISO } from "../theme";

const WORKTREES = [
  "main · cargo test",
  "feat/auth · pnpm build",
  "fix/sync · cargo clippy",
  "agent-e2e · playwright",
  "api-v2 · next build",
  "docs-site · astro build",
] as const;

const BLOCKED_ITEMS = [
  { item: ".env & API keys", err: "missing on cloud runner" },
  { item: "Local MCP servers", err: "unreachable from sandbox" },
  { item: "SSH & git credentials", err: "auth prompt stalled" },
] as const;

/** Act 1 (0..104): Split-plate Two-Trap dilemma on gallery paper */
const ActTwoTraps: React.FC = () => {
  const frame = useCurrentFrame();

  const heat = interpolate(frame, [0, 88], [0.22, 1], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
  });
  const cpu = Math.round(74 + heat * 25);
  const swapGb = (9.4 + heat * 29.0).toFixed(1);
  const temp = Math.round(76 + heat * 22);

  const rightOp = interpolate(frame, [18, 32], [0, 1], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
  });
  const rightY = interpolate(frame, [18, 36], [20, 0], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
    easing: Easing.bezier(0.16, 1, 0.3, 1),
  });

  const localHotSeries = (t: number) =>
    Math.min(99, 68 + t * 0.36 + Math.sin(t * 0.45) * 4.5);

  return (
    <AbsoluteFill style={{ fontFamily: FONTS.sans, color: RISO.ink }}>
      <RisoPlateCanvas stock="paper" halftone="corner" seed={11} />

      {/* Center vertical registration divider */}
      <div
        style={{
          position: "absolute",
          left: "50%",
          top: 56,
          bottom: 56,
          width: 1.5,
          backgroundColor: RISO.ruleStrong,
          opacity: 0.24,
        }}
      />

      <div
        style={{
          position: "absolute",
          inset: "72px 88px",
          display: "grid",
          gridTemplateColumns: "1fr 1fr",
          gap: 96,
        }}
      >
        {/* Left field: Local agents melting laptop */}
        <div
          style={{
            display: "flex",
            flexDirection: "column",
            justifyContent: "space-between",
          }}
        >
          <div>
            <h1
              style={{
                margin: 0,
                fontSize: 64,
                fontWeight: 700,
                letterSpacing: "-0.032em",
                lineHeight: 1.06,
              }}
            >
              Local agents melt
              <br />
              <span style={{ color: RISO.coralLink }}>your laptop.</span>
            </h1>
            <p
              style={{
                margin: "18px 0 0",
                fontSize: 25,
                lineHeight: 1.45,
                color: RISO.inkMuted,
              }}
            >
              Parallel builds across git Worktrees exhaust CPU and RAM.
            </p>
          </div>

          {/* Schematic Worktree saturation stack */}
          <div
            style={{
              border: `1.5px solid ${RISO.ink}`,
              borderRadius: 6,
              backgroundColor: RISO.surface,
              overflow: "hidden",
            }}
          >
            <div
              style={{
                padding: "14px 20px",
                backgroundColor: RISO.coralSoft,
                borderBottom: `1px solid ${RISO.rule}`,
                display: "flex",
                justifyContent: "space-between",
                fontFamily: FONTS.mono,
                fontSize: 19,
                fontWeight: 600,
                color: RISO.coralLink,
                fontVariantNumeric: "tabular-nums",
              }}
            >
              <span>CPU {cpu}%</span>
              <span>SWAP {swapGb} GB</span>
              <span>{temp}°C</span>
            </div>

            <div style={{ padding: "16px 20px", display: "grid", gap: 10 }}>
              {WORKTREES.map((wt, idx) => {
                const active = frame >= idx * 8;
                const fillPct = active
                  ? interpolate(frame, [idx * 8, idx * 8 + 26], [35, 96], {
                      extrapolateLeft: "clamp",
                      extrapolateRight: "clamp",
                    })
                  : 0;
                return (
                  <div
                    key={wt}
                    style={{
                      display: "grid",
                      gridTemplateColumns: "290px 1fr",
                      alignItems: "center",
                      gap: 16,
                      opacity: active ? 1 : 0.25,
                    }}
                  >
                    <span
                      style={{
                        fontFamily: FONTS.mono,
                        fontSize: 18,
                        color: RISO.ink,
                      }}
                    >
                      {wt}
                    </span>
                    <div
                      style={{
                        height: 16,
                        backgroundColor: RISO.surfaceAlt,
                        border: `1px solid ${RISO.rule}`,
                        borderRadius: 2,
                        overflow: "hidden",
                      }}
                    >
                      <div
                        style={{
                          width: `${fillPct}%`,
                          height: "100%",
                          backgroundColor: RISO.coralBright,
                        }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>

            <div
              style={{
                borderTop: `1px solid ${RISO.rule}`,
                padding: "8px 10px 6px",
                backgroundColor: RISO.paper,
              }}
            >
              <OscilloscopeCanvas
                width={790}
                height={118}
                localSeries={localHotSeries}
                theme="paper"
                windowFrames={90}
              />
            </div>
          </div>

          <div
            style={{
              fontFamily: FONTS.mono,
              fontSize: 20,
              color: RISO.coralLink,
              fontWeight: 600,
            }}
          >
            SIGKILL · OOM killer active · editor LSP stalled
          </div>
        </div>

        {/* Right field: Cloud agents cut off from local keys & MCP */}
        <div
          style={{
            display: "flex",
            flexDirection: "column",
            justifyContent: "space-between",
            opacity: rightOp,
            translate: `0px ${rightY}px`,
          }}
        >
          <div>
            <h1
              style={{
                margin: 0,
                fontSize: 64,
                fontWeight: 700,
                letterSpacing: "-0.032em",
                lineHeight: 1.06,
              }}
            >
              Cloud agents lose
              <br />
              <span style={{ color: RISO.cobalt }}>your keys.</span>
            </h1>
            <p
              style={{
                margin: "18px 0 0",
                fontSize: 25,
                lineHeight: 1.45,
                color: RISO.inkMuted,
              }}
            >
              Remote runners stall without local connectors, secrets, or dotfiles.
            </p>
          </div>

          {/* Severed boundary schematic */}
          <div
            style={{
              border: `1.5px solid ${RISO.ink}`,
              borderRadius: 6,
              backgroundColor: RISO.surface,
              padding: "28px 28px",
              display: "flex",
              flexDirection: "column",
              gap: 20,
            }}
          >
            <div
              style={{
                display: "flex",
                justifyContent: "space-between",
                alignItems: "center",
                fontFamily: FONTS.mono,
                fontSize: 19,
                paddingBottom: 14,
                borderBottom: `1px solid ${RISO.rule}`,
              }}
            >
              <span style={{ color: RISO.ink, fontWeight: 600 }}>
                Laptop (keys · MCP · git)
              </span>
              <span style={{ color: RISO.coralLink, fontWeight: 600 }}>
                ✕ severed
              </span>
              <span style={{ color: RISO.cobalt, fontWeight: 600 }}>
                Cloud runner
              </span>
            </div>

            {BLOCKED_ITEMS.map((row, idx) => {
              const rowOp = interpolate(
                frame,
                [36 + idx * 14, 48 + idx * 14],
                [0.2, 1],
                {
                  extrapolateLeft: "clamp",
                  extrapolateRight: "clamp",
                },
              );
              return (
                <div
                  key={row.item}
                  style={{
                    opacity: rowOp,
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    padding: "18px 20px",
                    backgroundColor: RISO.surfaceAlt,
                    border: `1px solid ${RISO.rule}`,
                    borderRadius: 4,
                    fontFamily: FONTS.mono,
                    fontSize: 20,
                  }}
                >
                  <span style={{ fontWeight: 600, color: RISO.ink }}>
                    {row.item}
                  </span>
                  <span style={{ color: RISO.coralLink, fontWeight: 600 }}>
                    {row.err}
                  </span>
                </div>
              );
            })}
          </div>

          <div
            style={{
              fontFamily: FONTS.mono,
              fontSize: 20,
              color: RISO.inkMuted,
            }}
          >
            Permission denied · re-auth loop · remote IDE lock-in
          </div>
        </div>
      </div>
    </AbsoluteFill>
  );
};

/** Act 2 (105..224): Trust Boundary Cleave — Local paper vs Remote cobalt */
const ActTrustBoundary: React.FC = () => {
  const frame = useCurrentFrame();

  const cleaveX = interpolate(frame, [0, 22], [100, 0], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
    easing: Easing.bezier(0.16, 1, 0.3, 1),
  });

  const packetProgress = interpolate(frame, [38, 92], [0, 1], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
    easing: Easing.bezier(0.22, 1, 0.36, 1),
  });

  const cmd = "offrig cargo test -p offrig-protocol";
  const typedLen = Math.min(
    cmd.length,
    Math.floor(
      interpolate(frame, [26, 62], [0, cmd.length], {
        extrapolateLeft: "clamp",
        extrapolateRight: "clamp",
      }),
    ),
  );

  return (
    <AbsoluteFill style={{ fontFamily: FONTS.sans, overflow: "hidden" }}>
      {/* Left 46%: Local Trust Boundary on Gallery Paper */}
      <div
        style={{
          position: "absolute",
          left: 0,
          top: 0,
          bottom: 0,
          width: "46%",
          backgroundColor: RISO.paper,
          color: RISO.ink,
          overflow: "hidden",
        }}
      >
        <RisoPlateCanvas
          width={884}
          height={1080}
          stock="paper"
          halftone="none"
          showRegistration={false}
          seed={21}
        />
        <div
          style={{
            position: "relative",
            zIndex: 2,
            height: "100%",
            padding: "76px 68px",
            display: "flex",
            flexDirection: "column",
            justifyContent: "space-between",
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 16 }}>
            <BrandMark size={44} theme="light" />
            <span
              style={{
                fontSize: 34,
                fontWeight: 700,
                letterSpacing: "-0.03em",
              }}
            >
              offrig
            </span>
          </div>

          <div>
            <h2
              style={{
                margin: 0,
                fontSize: 64,
                fontWeight: 700,
                letterSpacing: "-0.032em",
                lineHeight: 1.06,
              }}
            >
              Keep the trust
              <br />
              boundary local.
            </h2>

            <div
              style={{
                marginTop: 34,
                display: "flex",
                flexDirection: "column",
                gap: 14,
              }}
            >
              {[
                { name: "Git Worktree", note: "source of truth" },
                { name: "Editor & dotfiles", note: "stays on laptop" },
                { name: "Local MCP servers", note: "direct access" },
                { name: ".env & SSH keys", note: "never baked into Snapshots" },
              ].map((entry) => (
                <div
                  key={entry.name}
                  style={{
                    display: "flex",
                    justifyContent: "space-between",
                    alignItems: "center",
                    padding: "16px 20px",
                    backgroundColor: RISO.surface,
                    border: `1.5px solid ${RISO.rule}`,
                    borderRadius: 6,
                  }}
                >
                  <span style={{ fontSize: 23, fontWeight: 700 }}>
                    {entry.name}
                  </span>
                  <span
                    style={{
                      fontFamily: FONTS.mono,
                      fontSize: 17,
                      color: RISO.cobalt,
                      fontWeight: 600,
                    }}
                  >
                    {entry.note}
                  </span>
                </div>
              ))}
            </div>
          </div>

          <div
            style={{
              fontFamily: FONTS.mono,
              fontSize: 20,
              color: RISO.inkMuted,
            }}
          >
            Local laptop CPU: 4% · fans quiet
          </div>
        </div>
      </div>

      {/* Right 54%: Remote Compute Field on Plate Cobalt */}
      <div
        style={{
          position: "absolute",
          right: 0,
          top: 0,
          bottom: 0,
          width: "54%",
          backgroundColor: RISO.cobaltField,
          color: RISO.chalk,
          translate: `${cleaveX}% 0px`,
          overflow: "hidden",
        }}
      >
        <RisoPlateCanvas
          width={1036}
          height={1080}
          stock="cobalt"
          halftone="corner"
          showRegistration={false}
          seed={22}
        />

        <div
          style={{
            position: "relative",
            zIndex: 2,
            height: "100%",
            padding: "76px 76px",
            display: "flex",
            flexDirection: "column",
            justifyContent: "space-between",
          }}
        >
          <div
            style={{
              fontFamily: FONTS.mono,
              fontSize: 20,
              color: RISO.chalkMuted,
              textAlign: "right",
            }}
          >
            Remote Compute Field · zero control plane
          </div>

          <div>
            <h2
              style={{
                margin: 0,
                fontSize: 64,
                fontWeight: 700,
                letterSpacing: "-0.032em",
                lineHeight: 1.06,
              }}
            >
              Offload the
              <br />
              heavy builds.
            </h2>

            {/* Live command + delta transfer rail */}
            <div
              style={{
                marginTop: 38,
                backgroundColor: RISO.paperDark,
                border: `1.5px solid ${RISO.chalkRule}`,
                borderRadius: 6,
                padding: "26px 28px",
                fontFamily: FONTS.mono,
                fontSize: 25,
                lineHeight: 1.65,
              }}
            >
              <div style={{ fontWeight: 600 }}>
                <span style={{ color: RISO.coralDark }}>$ </span>
                <span style={{ color: RISO.cobaltDark }}>
                  {cmd.slice(0, Math.min(6, typedLen))}
                </span>
                <span>{cmd.slice(6, typedLen)}</span>
              </div>
              {frame >= 64 && (
                <div style={{ color: RISO.inkMutedDark, fontSize: 20, marginTop: 10 }}>
                  offrig: rig=instavm sandbox=feat-sync (Deps Snapshot warm)
                </div>
              )}
              {frame >= 78 && (
                <div style={{ color: RISO.cobaltDark, fontSize: 20, marginTop: 4 }}>
                  offrig: pushed Worktree delta → Sandbox (4 files)
                </div>
              )}
              {frame >= 94 && (
                <div style={{ color: RISO.chalk, fontSize: 20, marginTop: 4 }}>
                  Running unittests src/lib.rs — 42 passed; 0 failed
                </div>
              )}
            </div>

            {/* Visual delta transfer wire */}
            <div style={{ marginTop: 30 }}>
              <div
                style={{
                  display: "flex",
                  justifyContent: "space-between",
                  fontFamily: FONTS.mono,
                  fontSize: 18,
                  color: RISO.chalkMuted,
                  marginBottom: 10,
                }}
              >
                <span>Worktree delta (4 files)</span>
                <span>Remote Sandbox (4 vCPU)</span>
              </div>
              <div
                style={{
                  height: 8,
                  backgroundColor: "rgba(248, 249, 252, 0.22)",
                  borderRadius: 4,
                  position: "relative",
                  overflow: "hidden",
                }}
              >
                <div
                  style={{
                    position: "absolute",
                    left: `${packetProgress * 78}%`,
                    width: "22%",
                    height: "100%",
                    backgroundColor: RISO.coralBright,
                    borderRadius: 4,
                  }}
                />
              </div>
            </div>
          </div>

          <div
            style={{
              fontFamily: FONTS.mono,
              fontSize: 20,
              color: RISO.chalkMuted,
            }}
          >
            PTY signal parity · streamed stdout · exit-code fidelity
          </div>
        </div>
      </div>

      {/* Crisp center trust-boundary seam */}
      <div
        style={{
          position: "absolute",
          left: "46%",
          top: 0,
          bottom: 0,
          width: 2,
          backgroundColor: RISO.ink,
          zIndex: 5,
        }}
      />
    </AbsoluteFill>
  );
};

/** Act 3 (225..479): Extruded 3D Isometric Strata + Provider Ledger on Cobalt Field */
const ActStrataField: React.FC = () => {
  const frame = useCurrentFrame();

  // Calmly cycle through all 9 Providers along bottom ledger (28 frames each, no luminance flash)
  const providerIdx = Math.min(
    PROVIDERS.length - 1,
    Math.floor(Math.max(0, frame - 90) / 18),
  );
  const activeProvider = PROVIDERS[providerIdx];

  const statements = [
    {
      title: "Install dependencies once.",
      body: "Base Snapshot and lockfile-keyed Deps Snapshot keep target/, node_modules/, and .venv/ warm remotely.",
      at: 18,
    },
    {
      title: "Fork across parallel Worktrees.",
      body: "Each Worktree gets an isolated copy-on-write Sandbox with its own bundled offrigd Worker.",
      at: 64,
    },
    {
      title: "Bring your own compute.",
      body: "One Rust Provider trait connects Docker, SSH, Tailscale, Firecracker microVMs, and cloud Sandboxes.",
      at: 112,
    },
  ] as const;

  return (
    <AbsoluteFill style={{ fontFamily: FONTS.sans, color: RISO.chalk }}>
      <RisoPlateCanvas stock="cobalt" halftone="band" seed={33} />

      <div
        style={{
          position: "relative",
          zIndex: 2,
          height: "100%",
          padding: "64px 88px 56px",
          display: "flex",
          flexDirection: "column",
          justifyContent: "space-between",
        }}
      >
        {/* Top bar */}
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 16 }}>
            <BrandMark size={42} theme="cobalt" />
            <span
              style={{
                fontSize: 32,
                fontWeight: 700,
                letterSpacing: "-0.03em",
              }}
            >
              offrig
            </span>
          </div>
          <span
            style={{
              fontFamily: FONTS.mono,
              fontSize: 20,
              color: RISO.chalkMuted,
            }}
          >
            Copy-on-write Snapshots · Remote-only dependency paths
          </span>
        </div>

        {/* Center split: True 3D Isometric Canvas left + Editorial statements right */}
        <div
          style={{
            display: "grid",
            gridTemplateColumns: "960px 1fr",
            alignItems: "center",
            gap: 48,
            flex: 1,
          }}
        >
          <div style={{ marginLeft: -36 }}>
            <IsoStrataCanvas
              width={980}
              height={720}
              startFrame={0}
              sandboxLabels={["main", "feat/auth", "fix/sync"]}
              theme="cobalt"
              showProviderBadge={activeProvider.slug}
            />
          </div>

          <div style={{ display: "flex", flexDirection: "column", gap: 38 }}>
            {statements.map((st) => {
              const op = interpolate(frame, [st.at, st.at + 16], [0, 1], {
                extrapolateLeft: "clamp",
                extrapolateRight: "clamp",
              });
              const ty = interpolate(frame, [st.at, st.at + 18], [20, 0], {
                extrapolateLeft: "clamp",
                extrapolateRight: "clamp",
                easing: Easing.bezier(0.16, 1, 0.3, 1),
              });
              return (
                <div
                  key={st.title}
                  style={{ opacity: op, translate: `0px ${ty}px` }}
                >
                  <div
                    style={{
                      fontSize: 42,
                      fontWeight: 700,
                      letterSpacing: "-0.028em",
                      lineHeight: 1.1,
                    }}
                  >
                    {st.title}
                  </div>
                  <div
                    style={{
                      marginTop: 10,
                      fontSize: 22,
                      lineHeight: 1.48,
                      color: RISO.chalkMuted,
                    }}
                  >
                    {st.body}
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {/* Bottom calm Provider ledger strip (all 9 shipped Providers including InstaVM) */}
        <div
          style={{
            borderTop: `1px solid ${RISO.chalkRule}`,
            paddingTop: 18,
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            gap: 24,
          }}
        >
          <div style={{ display: "flex", gap: 10, flexWrap: "nowrap" }}>
            {PROVIDERS.map((p, i) => {
              const isCurrent = i === providerIdx;
              return (
                <span
                  key={p.slug}
                  style={{
                    fontFamily: FONTS.mono,
                    fontSize: 17,
                    fontWeight: 600,
                    padding: "6px 12px",
                    borderRadius: 4,
                    backgroundColor: isCurrent
                      ? RISO.coralBright
                      : "rgba(20, 27, 82, 0.55)",
                    color: isCurrent ? RISO.ink : RISO.chalk,
                    border: `1px solid ${isCurrent ? RISO.coralBright : RISO.chalkRule}`,
                  }}
                >
                  {p.slug}
                </span>
              );
            })}
          </div>

          <div
            style={{
              fontFamily: FONTS.mono,
              fontSize: 19,
              color: RISO.chalk,
              whiteSpace: "nowrap",
            }}
          >
            <span style={{ color: RISO.coralBright }}>$ </span>
            {activeProvider.cmd}
          </div>
        </div>
      </div>
    </AbsoluteFill>
  );
};

/** Act 4 (480..644): Guarded Write-back exit 124 + Local Idle Oscilloscope */
const ActGuardedWriteback: React.FC = () => {
  const frame = useCurrentFrame();

  const stampScale = interpolate(frame, [32, 44], [1.18, 1], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
    easing: Easing.bezier(0.16, 1, 0.3, 1),
    output: "perceptual-scale",
  });
  const stampOp = interpolate(frame, [30, 36], [0, 1], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
  });

  const cleanOp = interpolate(frame, [78, 94], [0, 1], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
  });

  const localCalm = (t: number) => 4 + Math.sin(t * 0.25) * 1.4;
  const remoteWork = (t: number) =>
    t < 20 ? 18 + t * 3.5 : 88 + Math.sin(t * 0.35) * 7;

  return (
    <AbsoluteFill style={{ fontFamily: FONTS.sans, color: RISO.ink }}>
      <RisoPlateCanvas stock="paper" halftone="corner" seed={44} />

      <div
        style={{
          position: "relative",
          zIndex: 2,
          height: "100%",
          padding: "74px 92px",
          display: "flex",
          flexDirection: "column",
          justifyContent: "space-between",
        }}
      >
        <div>
          <h2
            style={{
              margin: 0,
              fontSize: 66,
              fontWeight: 700,
              letterSpacing: "-0.032em",
              lineHeight: 1.05,
            }}
          >
            Your local Worktree stays safe.
          </h2>
          <p
            style={{
              margin: "14px 0 0",
              fontSize: 26,
              color: RISO.inkMuted,
            }}
          >
            Atomic Write-back checks every modified file before touching disk.
          </p>
        </div>

        {/* Two-column proof ledger */}
        <div
          style={{
            display: "grid",
            gridTemplateColumns: "1fr 1fr",
            gap: 48,
            flex: 1,
            marginTop: 40,
            marginBottom: 24,
          }}
        >
          {/* Left: Conflict Guard exit 124 letterpress stamp */}
          <div
            style={{
              backgroundColor: RISO.surface,
              border: `1.5px solid ${RISO.ink}`,
              borderRadius: 6,
              padding: "34px 36px",
              display: "flex",
              flexDirection: "column",
              justifyContent: "space-between",
            }}
          >
            <div
              style={{
                display: "flex",
                justifyContent: "space-between",
                fontFamily: FONTS.mono,
                fontSize: 19,
                paddingBottom: 16,
                borderBottom: `1px solid ${RISO.rule}`,
              }}
            >
              <span style={{ fontWeight: 600 }}>$ offrig pnpm run codegen</span>
              <span style={{ color: RISO.coralLink, fontWeight: 600 }}>
                conflict detected
              </span>
            </div>

            <div
              style={{
                padding: "16px 20px",
                backgroundColor: RISO.surfaceAlt,
                border: `1px solid ${RISO.rule}`,
                borderRadius: 4,
                fontFamily: FONTS.mono,
                fontSize: 18,
                lineHeight: 1.6,
                color: RISO.inkMuted,
              }}
            >
              <div>
                pre-Run sha256:{" "}
                <span style={{ color: RISO.ink }}>a8f3c1e2 (src/api/schema.ts)</span>
              </div>
              <div>
                local on disk:{" "}
                <span style={{ color: RISO.coralLink, fontWeight: 600 }}>
                  d41e09b7 (modified during Run)
                </span>
              </div>
            </div>

            <div
              style={{
                opacity: stampOp,
                scale: stampScale,
                padding: "28px 32px",
                backgroundColor: RISO.coralBright,
                color: RISO.ink,
                borderRadius: 6,
                border: `2px solid ${RISO.ink}`,
              }}
            >
              <div
                style={{
                  fontFamily: FONTS.mono,
                  fontSize: 82,
                  fontWeight: 600,
                  letterSpacing: "-0.036em",
                  lineHeight: 0.96,
                }}
              >
                exit 124
              </div>
              <div
                style={{
                  marginTop: 12,
                  fontSize: 28,
                  fontWeight: 700,
                  letterSpacing: "-0.02em",
                }}
              >
                Write-back aborted. Local Worktree untouched.
              </div>
            </div>

            <div
              style={{
                fontFamily: FONTS.mono,
                fontSize: 19,
                color: RISO.inkMuted,
                lineHeight: 1.55,
              }}
            >
              <span style={{ color: RISO.coralLink, fontWeight: 600 }}>
                reason:
              </span>{" "}
              src/api/schema.ts edited locally during Run
              <br />
              recover via{" "}
              <span style={{ color: RISO.ink, fontWeight: 600 }}>
                offrig sync pull --conflict keep-local
              </span>
            </div>
          </div>

          {/* Right: Clean Run exit 0 + Live Local vs Remote Oscilloscope */}
          <div
            style={{
              opacity: cleanOp,
              backgroundColor: RISO.surface,
              border: `1.5px solid ${RISO.cobalt}`,
              borderRadius: 6,
              padding: "34px 36px",
              display: "flex",
              flexDirection: "column",
              justifyContent: "space-between",
            }}
          >
            <div
              style={{
                display: "flex",
                justifyContent: "space-between",
                fontFamily: FONTS.mono,
                fontSize: 19,
                paddingBottom: 16,
                borderBottom: `1px solid ${RISO.rule}`,
              }}
            >
              <span style={{ fontWeight: 600 }}>$ offrig cargo test</span>
              <span style={{ color: RISO.cobalt, fontWeight: 600 }}>
                exit 0 · applied
              </span>
            </div>

            <div
              style={{
                padding: "16px 20px",
                backgroundColor: RISO.cobaltSoft,
                border: `1px solid ${RISO.cobalt}`,
                borderRadius: 4,
                fontFamily: FONTS.mono,
                fontSize: 19,
                color: RISO.cobalt,
                fontWeight: 600,
                display: "flex",
                justifyContent: "space-between",
              }}
            >
              <span>42 tests passed · 0 conflicts</span>
              <span>Write-back applied</span>
            </div>

            <div
              style={{
                border: `1px solid ${RISO.rule}`,
                borderRadius: 4,
                backgroundColor: RISO.paper,
                padding: "12px 12px 6px",
              }}
            >
              <div
                style={{
                  display: "flex",
                  justifyContent: "space-between",
                  fontFamily: FONTS.mono,
                  fontSize: 16,
                  marginBottom: 6,
                  padding: "0 8px",
                }}
              >
                <span style={{ color: RISO.ink, fontWeight: 600 }}>
                  ● Local laptop CPU: 4%
                </span>
                <span style={{ color: RISO.cobalt, fontWeight: 600 }}>
                  ● Remote Sandbox CPU: 92%
                </span>
              </div>
              <OscilloscopeCanvas
                width={730}
                height={200}
                localSeries={localCalm}
                remoteSeries={remoteWork}
                theme="paper"
                windowFrames={120}
              />
            </div>

            <div
              style={{
                fontFamily: FONTS.mono,
                fontSize: 19,
                color: RISO.inkMuted,
                display: "flex",
                justifyContent: "space-between",
              }}
            >
              <span>offrig shim install cargo pnpm</span>
              <span style={{ color: RISO.cobalt, fontWeight: 600 }}>
                offrig mcp · 19 tools
              </span>
            </div>
          </div>
        </div>
      </div>
    </AbsoluteFill>
  );
};

export const V1LivingPlate: React.FC = () => {
  const { delayRender, continueRender, cancelRender } = useDelayRender();
  const [handle] = useState(() => delayRender("Loading V1LivingPlate fonts"));

  useEffect(() => {
    ensureFontsLoaded()
      .then(() => continueRender(handle))
      .catch((err) => cancelRender(err));
  }, [handle, continueRender, cancelRender]);

  return (
    <AbsoluteFill style={{ backgroundColor: RISO.paper }}>
      <Audio src={staticFile("audio/v1-living-plate.wav")} volume={0.95} />

      <Sequence name="Act 1: Two Traps" durationInFrames={105}>
        <ActTwoTraps />
      </Sequence>

      <Sequence name="Act 2: Trust Boundary" from={105} durationInFrames={120}>
        <ActTrustBoundary />
      </Sequence>

      <Sequence name="Act 3: 3D CoW Strata" from={225} durationInFrames={255}>
        <ActStrataField />
      </Sequence>

      <Sequence name="Act 4: Guarded Write-back" from={480} durationInFrames={165}>
        <ActGuardedWriteback />
      </Sequence>

      <Sequence name="Act 5: Editorial Close" from={645} durationInFrames={135}>
        <ClosingPlate />
      </Sequence>
    </AbsoluteFill>
  );
};
