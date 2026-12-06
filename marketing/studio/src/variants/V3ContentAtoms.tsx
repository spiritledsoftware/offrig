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
import { getProviderSpec } from "../overdrive/providers";
import { RisoPlateCanvas } from "../overdrive/RisoPlateCanvas";
import { TerminalLine, VectorTerminal } from "../overdrive/VectorTerminal";
import { FONTS, RISO } from "../theme";

function useOffrigFonts(label: string): void {
  const { delayRender, continueRender, cancelRender } = useDelayRender();
  const [handle] = useState(() => delayRender(label));

  useEffect(() => {
    ensureFontsLoaded()
      .then(() => continueRender(handle))
      .catch((err) => cancelRender(err));
  }, [handle, continueRender, cancelRender]);
}

/* ============================================================================
 * ATOM A (14s / 420f): The Hybrid Trust-Boundary Split
 * Designed for X threads on cloud agents losing local keys/MCPs & laptop RAM.
 * ========================================================================== */

const AtomHybridHook: React.FC = () => {
  const frame = useCurrentFrame();
  const rightOp = interpolate(frame, [14, 28], [0, 1], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
  });

  return (
    <AbsoluteFill style={{ fontFamily: FONTS.sans, color: RISO.ink }}>
      <RisoPlateCanvas stock="paper" halftone="corner" seed={301} />
      <div
        style={{
          position: "absolute",
          left: "50%",
          top: 64,
          bottom: 64,
          width: 1.5,
          backgroundColor: RISO.ruleStrong,
          opacity: 0.22,
        }}
      />
      <div
        style={{
          position: "relative",
          zIndex: 2,
          height: "100%",
          padding: "110px 92px",
          display: "grid",
          gridTemplateColumns: "1fr 1fr",
          gap: 112,
          alignItems: "center",
        }}
      >
        <div>
          <div
            style={{
              fontSize: 78,
              fontWeight: 700,
              letterSpacing: "-0.034em",
              lineHeight: 1.04,
            }}
          >
            Local agents
            <br />
            <span style={{ color: RISO.coralLink }}>melt laptop RAM.</span>
          </div>
          <div
            style={{
              marginTop: 28,
              fontFamily: FONTS.mono,
              fontSize: 24,
              color: RISO.coralLink,
              fontWeight: 600,
            }}
          >
            CPU 100% · swap 38.4 GB · SIGKILL
          </div>
        </div>

        <div style={{ opacity: rightOp }}>
          <div
            style={{
              fontSize: 78,
              fontWeight: 700,
              letterSpacing: "-0.034em",
              lineHeight: 1.04,
            }}
          >
            Cloud agents
            <br />
            <span style={{ color: RISO.cobalt }}>lose your keys.</span>
          </div>
          <div
            style={{
              marginTop: 28,
              fontFamily: FONTS.mono,
              fontSize: 24,
              color: RISO.inkMuted,
            }}
          >
            missing .env · no local MCP · auth blocked
          </div>
        </div>
      </div>
    </AbsoluteFill>
  );
};

const AtomHybridSolution: React.FC = () => {
  const frame = useCurrentFrame();
  const slideX = interpolate(frame, [0, 16], [80, 0], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
    easing: Easing.bezier(0.16, 1, 0.3, 1),
  });

  const lines: readonly TerminalLine[] = [
    {
      text: "offrig: rig=instavm sandbox=feat-sync (Deps Snapshot warm)",
      tone: "muted",
      atFrame: 56,
    },
    {
      text: "offrig: pushed Worktree delta -> Sandbox (4 files)",
      tone: "cobalt",
      atFrame: 80,
    },
    {
      text: "   Running unittests src/lib.rs (42 passed; 0 failed)",
      tone: "chalk",
      atFrame: 112,
      bold: true,
    },
    {
      text: "offrig: Write-back applied (0 conflicts) · exit 0",
      tone: "cobalt",
      atFrame: 145,
      bold: true,
    },
  ];

  return (
    <AbsoluteFill style={{ fontFamily: FONTS.sans }}>
      <div
        style={{
          position: "absolute",
          left: 0,
          top: 0,
          bottom: 0,
          width: "44%",
          backgroundColor: RISO.paper,
          color: RISO.ink,
          padding: "70px 64px",
          display: "flex",
          flexDirection: "column",
          justifyContent: "space-between",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 14 }}>
          <BrandMark size={40} theme="light" />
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

        <div>
          <h2
            style={{
              margin: 0,
              fontSize: 58,
              fontWeight: 700,
              letterSpacing: "-0.032em",
              lineHeight: 1.06,
            }}
          >
            Keep agents and keys local.
          </h2>
          <div
            style={{
              marginTop: 30,
              display: "flex",
              flexDirection: "column",
              gap: 12,
              fontFamily: FONTS.mono,
              fontSize: 20,
            }}
          >
            {[
              "Git Worktree stays authoritative",
              "Local MCP servers stay connected",
              ".env & SSH keys stay on laptop",
              "Local CPU idles at 4%",
            ].map((row) => (
              <div
                key={row}
                style={{
                  padding: "14px 18px",
                  backgroundColor: RISO.surface,
                  border: `1.5px solid ${RISO.rule}`,
                  borderRadius: 6,
                }}
              >
                {row}
              </div>
            ))}
          </div>
        </div>

        <div
          style={{
            fontFamily: FONTS.mono,
            fontSize: 19,
            color: RISO.cobalt,
            fontWeight: 600,
          }}
        >
          offrig mcp · 19 stdio tools
        </div>
      </div>

      <div
        style={{
          position: "absolute",
          right: 0,
          top: 0,
          bottom: 0,
          width: "56%",
          backgroundColor: RISO.cobaltField,
          color: RISO.chalk,
          padding: "70px 68px",
          display: "flex",
          flexDirection: "column",
          justifyContent: "space-between",
          translate: `${slideX}px 0px`,
        }}
      >
        <h2
          style={{
            margin: 0,
            fontSize: 58,
            fontWeight: 700,
            letterSpacing: "-0.032em",
            lineHeight: 1.06,
          }}
        >
          Offload the heavy builds.
        </h2>

        <div style={{ height: 520 }}>
          <VectorTerminal
            title="~/src/offrig (worktree/feat-sync)"
            statusLabel={frame >= 145 ? "exit 0" : "remote Sandbox"}
            statusTone="cobalt"
            command="offrig cargo test -p offrig-protocol"
            typeStartFrame={16}
            typeEndFrame={50}
            lines={lines}
            fontSize={22}
          />
        </div>

        <div
          style={{
            fontFamily: FONTS.mono,
            fontSize: 17,
            color: RISO.chalkMuted,
            whiteSpace: "nowrap",
          }}
        >
          Docker · SSH · Tailscale · InstaVM · Boat · Modal · E2B · Daytona · Sprites
        </div>
      </div>
    </AbsoluteFill>
  );
};

export const V3AtomHybrid: React.FC = () => {
  useOffrigFonts("Loading V3AtomHybrid fonts");
  return (
    <AbsoluteFill style={{ backgroundColor: RISO.paper }}>
      <Audio src={staticFile("audio/v3-atom-hybrid.wav")} volume={0.95} />
      <Sequence name="Hook" durationInFrames={75}>
        <AtomHybridHook />
      </Sequence>
      <Sequence name="Hybrid Split" from={75} durationInFrames={250}>
        <AtomHybridSolution />
      </Sequence>
      <Sequence name="Close" from={325} durationInFrames={95}>
        <ClosingPlate
          compact
          headlineTop="Keep keys and MCPs local."
          headlineBottom="Offload heavy builds."
          primaryCmd="brew install spiritledsoftware/tap/offrig"
        />
      </Sequence>
    </AbsoluteFill>
  );
};

/* ============================================================================
 * ATOM B (14s / 420f): Guarded Write-back (exit 124)
 * Built for skeptical HN / Reddit / Discord engineers.
 * ========================================================================== */

const AtomExit124Body: React.FC = () => {
  const frame = useCurrentFrame();
  const savedLocal = frame >= 100;
  const aborted = frame >= 150;

  const stampScale = interpolate(frame, [150, 162], [1.14, 1], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
    easing: Easing.bezier(0.16, 1, 0.3, 1),
    output: "perceptual-scale",
  });

  const lines: readonly TerminalLine[] = [
    {
      text: "offrig: rig=ssh sandbox=feat-api (Deps Snapshot warm)",
      tone: "muted",
      atFrame: 56,
    },
    {
      text: "   Generating client types -> src/api/schema.ts",
      tone: "chalk",
      atFrame: 84,
    },
    {
      text: "offrig: checking local Worktree hashes before Write-back...",
      tone: "muted",
      atFrame: 132,
    },
    {
      text: "error: Write-back aborted (exit 124): src/api/schema.ts changed locally",
      tone: "coral",
      atFrame: 150,
      bold: true,
    },
    {
      text: "  Local Worktree left unchanged.",
      tone: "cobalt",
      atFrame: 170,
      bold: true,
    },
    {
      text: "  recover: offrig sync pull --conflict keep-local | overwrite",
      tone: "muted",
      atFrame: 196,
    },
  ];

  return (
    <AbsoluteFill style={{ fontFamily: FONTS.sans, color: RISO.chalk }}>
      <RisoPlateCanvas stock="dark" halftone="corner" seed={302} />
      <div
        style={{
          position: "relative",
          zIndex: 2,
          height: "100%",
          padding: "60px 76px",
          display: "flex",
          flexDirection: "column",
          justifyContent: "space-between",
          gap: 28,
        }}
      >
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "baseline",
          }}
        >
          <h1
            style={{
              margin: 0,
              fontSize: 60,
              fontWeight: 700,
              letterSpacing: "-0.032em",
              lineHeight: 1.05,
            }}
          >
            What if you edit a file locally mid-Run?
          </h1>
          <div style={{ display: "flex", alignItems: "center", gap: 14 }}>
            <BrandMark size={38} theme="dark" />
            <span style={{ fontSize: 30, fontWeight: 700 }}>offrig</span>
          </div>
        </div>

        <div
          style={{
            flex: 1,
            display: "grid",
            gridTemplateColumns: "1.1fr 0.9fr",
            gap: 32,
            minHeight: 0,
          }}
        >
          <VectorTerminal
            title="~/src/app (worktree/feat-api)"
            statusLabel={aborted ? "exit 124" : "running"}
            statusTone={aborted ? "coral" : "cobalt"}
            command="offrig pnpm run codegen"
            typeStartFrame={16}
            typeEndFrame={44}
            lines={lines}
            fontSize={22}
            highlightLineIndex={aborted ? 3 : undefined}
          />

          <div
            style={{
              display: "flex",
              flexDirection: "column",
              justifyContent: "space-between",
              gap: 22,
            }}
          >
            <div
              style={{
                padding: "26px 28px",
                backgroundColor: RISO.surfaceDark,
                border: `1.5px solid ${savedLocal ? RISO.coralDark : RISO.ruleDark}`,
                borderRadius: 6,
                fontFamily: FONTS.mono,
                fontSize: 20,
                lineHeight: 1.6,
              }}
            >
              <div
                style={{
                  color: savedLocal ? RISO.coralDark : RISO.inkMutedDark,
                  fontWeight: 600,
                  marginBottom: 10,
                }}
              >
                {savedLocal
                  ? "Local editor saved src/api/schema.ts"
                  : "Local Worktree clean"}
              </div>
              <div style={{ color: RISO.chalk }}>
                {savedLocal
                  ? "Local SHA256 diverged from pre-Run baseline."
                  : "Baseline checksum recorded before Run start."}
              </div>
            </div>

            {aborted ? (
              <div
                style={{
                  flex: 1,
                  backgroundColor: RISO.coralBright,
                  color: RISO.ink,
                  borderRadius: 6,
                  padding: "36px 36px",
                  display: "flex",
                  flexDirection: "column",
                  justifyContent: "center",
                  scale: stampScale,
                }}
              >
                <div
                  style={{
                    fontFamily: FONTS.mono,
                    fontSize: 96,
                    fontWeight: 600,
                    letterSpacing: "-0.036em",
                    lineHeight: 0.95,
                  }}
                >
                  exit 124
                </div>
                <div
                  style={{
                    marginTop: 14,
                    fontSize: 32,
                    fontWeight: 700,
                    letterSpacing: "-0.02em",
                    lineHeight: 1.15,
                  }}
                >
                  Write-back aborted.
                  <br />
                  Local Worktree untouched.
                </div>
              </div>
            ) : (
              <div
                style={{
                  flex: 1,
                  backgroundColor: RISO.surfaceDark,
                  border: `1.5px solid ${RISO.ruleDark}`,
                  borderRadius: 6,
                  padding: "36px",
                  display: "flex",
                  alignItems: "center",
                  fontFamily: FONTS.mono,
                  fontSize: 22,
                  color: RISO.inkMutedDark,
                }}
              >
                Awaiting remote Run exit before guarded Write-back...
              </div>
            )}
          </div>
        </div>
      </div>
    </AbsoluteFill>
  );
};

export const V3AtomExit124: React.FC = () => {
  useOffrigFonts("Loading V3AtomExit124 fonts");
  return (
    <AbsoluteFill style={{ backgroundColor: RISO.paperDark }}>
      <Audio src={staticFile("audio/v3-atom-exit124.wav")} volume={0.95} />
      <Sequence name="Exit 124 Proof" durationInFrames={325}>
        <AtomExit124Body />
      </Sequence>
      <Sequence name="Close" from={325} durationInFrames={95}>
        <ClosingPlate
          compact
          headlineTop="Atomic guarded Write-back."
          headlineBottom="Your Worktree stays safe."
        />
      </Sequence>
    </AbsoluteFill>
  );
};

/* ============================================================================
 * ATOM C (14s / 420f): Load-Aware PATH Shims
 * Built for threads about keeping quick tests local and spilling heavy ones.
 * ========================================================================== */

const AtomShimsBody: React.FC = () => {
  const frame = useCurrentFrame();
  const spilled = frame >= 148;
  const offlineFallback = frame >= 240;

  const localCurve = (t: number) => {
    if (t < 148) return 22 + (t / 148) * 56;
    if (t < 240) return 78 - Math.min(34, (t - 148) * 0.55);
    return 38 + Math.sin(t * 0.25) * 4;
  };
  const remoteCurve = (t: number) => {
    if (t < 148) return 0;
    if (t < 240) return Math.min(92, 10 + (t - 148) * 2.2);
    return Math.max(0, 92 - (t - 240) * 4);
  };

  return (
    <AbsoluteFill style={{ fontFamily: FONTS.sans, color: RISO.ink }}>
      <RisoPlateCanvas stock="paper" halftone="corner" seed={303} />
      <div
        style={{
          position: "relative",
          zIndex: 2,
          height: "100%",
          padding: "64px 86px",
          display: "flex",
          flexDirection: "column",
          justifyContent: "space-between",
        }}
      >
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "flex-start",
          }}
        >
          <div>
            <h1
              style={{
                margin: 0,
                fontSize: 64,
                fontWeight: 700,
                letterSpacing: "-0.032em",
                lineHeight: 1.05,
              }}
            >
              Keep fast tests local.
              <br />
              <span style={{ color: spilled ? RISO.coralLink : RISO.cobalt }}>
                Spill heavy ones under load.
              </span>
            </h1>
          </div>
          <div style={{ display: "flex", alignItems: "center", gap: 14 }}>
            <BrandMark size={42} theme="light" />
            <span style={{ fontSize: 32, fontWeight: 700 }}>offrig</span>
          </div>
        </div>

        {/* Live load threshold oscilloscope */}
        <div
          style={{
            backgroundColor: RISO.surface,
            border: `1.5px solid ${RISO.ink}`,
            borderRadius: 6,
            padding: "28px 32px",
          }}
        >
          <div
            style={{
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              fontFamily: FONTS.mono,
              fontSize: 22,
              fontWeight: 600,
              marginBottom: 16,
            }}
          >
            <span>
              Host CPU: {Math.round(localCurve(frame))}% · Remote Rig:{" "}
              {Math.round(remoteCurve(frame))}%
            </span>
            <span
              style={{
                padding: "8px 18px",
                borderRadius: 4,
                backgroundColor: offlineFallback
                  ? RISO.surfaceAlt
                  : spilled
                    ? RISO.coralBright
                    : RISO.cobaltField,
                color: offlineFallback
                  ? RISO.ink
                  : spilled
                    ? RISO.ink
                    : RISO.chalk,
                border: offlineFallback ? `1.5px solid ${RISO.ink}` : "none",
              }}
            >
              {offlineFallback
                ? "Rig offline → local fallback"
                : spilled
                  ? "→ spilled to rig=homelab-ssh"
                  : "● running locally"}
            </span>
          </div>

          <OscilloscopeCanvas
            width={1680}
            height={320}
            localSeries={localCurve}
            remoteSeries={remoteCurve}
            thresholdPct={70}
            theme="paper"
            windowFrames={210}
          />
        </div>

        <div
          style={{
            padding: "24px 32px",
            backgroundColor: RISO.paperDark,
            color: RISO.chalk,
            borderRadius: 6,
            fontFamily: FONTS.mono,
            fontSize: 26,
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
          }}
        >
          <span>
            <span style={{ color: RISO.coralDark }}>$ </span>
            offrig shim install cargo pnpm
          </span>
          <span style={{ color: RISO.cobaltDark, fontSize: 21 }}>
            zero workflow changes · pre-start local fallback
          </span>
        </div>
      </div>
    </AbsoluteFill>
  );
};

export const V3AtomShims: React.FC = () => {
  useOffrigFonts("Loading V3AtomShims fonts");
  return (
    <AbsoluteFill style={{ backgroundColor: RISO.paper }}>
      <Audio src={staticFile("audio/v3-atom-shims.wav")} volume={0.95} />
      <Sequence name="Load-Aware Shims" durationInFrames={325}>
        <AtomShimsBody />
      </Sequence>
      <Sequence name="Close" from={325} durationInFrames={95}>
        <ClosingPlate
          compact
          headlineTop="Local when idle."
          headlineBottom="Remote under load."
          primaryCmd="offrig shim install cargo pnpm"
        />
      </Sequence>
    </AbsoluteFill>
  );
};

/* ============================================================================
 * ATOM D (14s / 420f): Parameterized Provider Co-Marketing Spotlight
 * Swap providerSlug ("instavm", "boat", "ssh", "modal", etc.) to render a
 * bespoke 14s clip ready to DM or quote-tweet with that Provider's team.
 * ========================================================================== */

export interface ProviderAtomProps {
  readonly providerSlug?: string;
}

const AtomProviderSetup: React.FC<{ readonly providerSlug: string }> = ({
  providerSlug,
}) => {
  const spec = getProviderSpec(providerSlug);
  const lines: readonly TerminalLine[] = [
    {
      text: `offrig: registered Rig "${spec.slug}" (provider=${spec.slug})`,
      tone: "cobalt",
      atFrame: 56,
      bold: true,
    },
    {
      text: `offrig: verified connectivity · ready for Base & Deps Snapshots`,
      tone: "muted",
      atFrame: 72,
    },
  ];

  return (
    <AbsoluteFill style={{ fontFamily: FONTS.sans, color: RISO.ink }}>
      <RisoPlateCanvas stock="paper" halftone="corner" seed={304} />
      <div
        style={{
          position: "relative",
          zIndex: 2,
          height: "100%",
          padding: "76px 96px",
          display: "flex",
          flexDirection: "column",
          justifyContent: "space-between",
        }}
      >
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 18 }}>
            <BrandMark size={50} theme="light" />
            <span
              style={{
                fontSize: 42,
                fontWeight: 700,
                letterSpacing: "-0.03em",
              }}
            >
              offrig + {spec.name}
            </span>
          </div>
          <span
            style={{
              fontFamily: FONTS.mono,
              fontSize: 21,
              color: RISO.cobalt,
              fontWeight: 600,
            }}
          >
            {spec.compute}
          </span>
        </div>

        <div>
          <h1
            style={{
              margin: 0,
              fontSize: 66,
              fontWeight: 700,
              letterSpacing: "-0.032em",
              lineHeight: 1.06,
              maxWidth: "24ch",
            }}
          >
            {spec.spotlightHeadline}
          </h1>
          <p
            style={{
              margin: "18px 0 0",
              fontSize: 27,
              color: RISO.inkMuted,
            }}
          >
            {spec.spotlightDetail}
          </p>
        </div>

        <div style={{ height: 290 }}>
          <VectorTerminal
            title={`~/src/project · ${spec.name} Provider`}
            statusLabel="MIT · zero control plane"
            statusTone="cobalt"
            command={spec.cmd}
            typeStartFrame={8}
            typeEndFrame={48}
            lines={lines}
            fontSize={24}
          />
        </div>
      </div>
    </AbsoluteFill>
  );
};

const AtomProviderFork: React.FC<{ readonly providerSlug: string }> = ({
  providerSlug,
}) => {
  const spec = getProviderSpec(providerSlug);
  const frame = useCurrentFrame();

  const bullets = [
    {
      title: "Build Base and Deps Snapshot once.",
      detail: "Warm target/, node_modules/, and .venv/ stay cached remotely.",
      at: 18,
    },
    {
      title: "Fork per local git Worktree.",
      detail: `Parallel ${spec.name} Sandboxes run cargo test and pnpm build side by side.`,
      at: 64,
    },
    {
      title: "Guarded Write-back (exit 124).",
      detail: "Local Worktree stays authoritative with zero silent overwrites.",
      at: 112,
    },
  ] as const;

  return (
    <AbsoluteFill style={{ fontFamily: FONTS.sans, color: RISO.chalk }}>
      <RisoPlateCanvas stock="cobalt" halftone="band" seed={305} />
      <div
        style={{
          position: "relative",
          zIndex: 2,
          height: "100%",
          padding: "64px 88px",
          display: "grid",
          gridTemplateColumns: "980px 1fr",
          gap: 44,
          alignItems: "center",
        }}
      >
        <div style={{ marginLeft: -32 }}>
          <IsoStrataCanvas
            width={1000}
            height={780}
            startFrame={0}
            sandboxLabels={["main", "feat/auth", "fix/sync"]}
            theme="cobalt"
            showProviderBadge={spec.slug}
          />
        </div>

        <div style={{ display: "flex", flexDirection: "column", gap: 36 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 16 }}>
            <BrandMark size={44} theme="cobalt" />
            <span
              style={{
                fontSize: 38,
                fontWeight: 700,
                letterSpacing: "-0.03em",
              }}
            >
              offrig + {spec.name}
            </span>
          </div>

          {bullets.map((b) => {
            const op = interpolate(frame, [b.at, b.at + 16], [0, 1], {
              extrapolateLeft: "clamp",
              extrapolateRight: "clamp",
            });
            const ty = interpolate(frame, [b.at, b.at + 18], [18, 0], {
              extrapolateLeft: "clamp",
              extrapolateRight: "clamp",
              easing: Easing.bezier(0.16, 1, 0.3, 1),
            });
            return (
              <div
                key={b.title}
                style={{ opacity: op, translate: `0px ${ty}px` }}
              >
                <div
                  style={{
                    fontSize: 36,
                    fontWeight: 700,
                    letterSpacing: "-0.026em",
                    lineHeight: 1.12,
                  }}
                >
                  {b.title}
                </div>
                <div
                  style={{
                    marginTop: 8,
                    fontSize: 22,
                    color: RISO.chalkMuted,
                    lineHeight: 1.45,
                  }}
                >
                  {b.detail}
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </AbsoluteFill>
  );
};

export const V3AtomProvider: React.FC<ProviderAtomProps> = ({
  providerSlug = "instavm",
}) => {
  useOffrigFonts("Loading V3AtomProvider fonts");
  const spec = getProviderSpec(providerSlug);
  return (
    <AbsoluteFill style={{ backgroundColor: RISO.paper }}>
      <Audio src={staticFile("audio/v3-atom-provider.wav")} volume={0.95} />
      <Sequence name="Provider Setup" durationInFrames={95}>
        <AtomProviderSetup providerSlug={spec.slug} />
      </Sequence>
      <Sequence name="Snapshot Fork" from={95} durationInFrames={230}>
        <AtomProviderFork providerSlug={spec.slug} />
      </Sequence>
      <Sequence name="Close" from={325} durationInFrames={95}>
        <ClosingPlate
          compact
          headlineTop={`offrig + ${spec.name}.`}
          headlineBottom="Keep your Worktree."
          primaryCmd={spec.cmd}
          secondaryCmd={`offrig.dev/docs/providers/${spec.slug}  ·  brew install spiritledsoftware/tap/offrig`}
        />
      </Sequence>
    </AbsoluteFill>
  );
};
