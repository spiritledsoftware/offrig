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
import { OscilloscopeCanvas } from "../overdrive/OscilloscopeCanvas";
import { RisoPlateCanvas } from "../overdrive/RisoPlateCanvas";
import { TerminalLine, VectorTerminal } from "../overdrive/VectorTerminal";
import { FONTS, RISO } from "../theme";

/** Act 1 (0..95): Clean 2x2 local agent contention documentary */
const ActLocalBottleneck: React.FC = () => {
  const frame = useCurrentFrame();

  const load = interpolate(frame, [0, 84], [72, 99], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
  });
  const swap = (8.6 + ((load - 72) / 27) * 27.8).toFixed(1);
  const temp = Math.round(74 + ((load - 72) / 27) * 24);

  const panes: readonly {
    readonly title: string;
    readonly cmd: string;
    readonly lines: readonly TerminalLine[];
    readonly status: string;
    readonly statusTone: "coral" | "muted";
  }[] = [
    {
      title: "worktree/main · claude",
      cmd: "cargo test --workspace",
      status: frame >= 28 ? "LOCKED" : "RUNNING",
      statusTone: frame >= 28 ? "coral" : "muted",
      lines: [
        { text: "   Compiling offrig-core v0.8.0", tone: "muted", atFrame: 8 },
        {
          text: "   Blocking waiting for file lock on target/",
          tone: "coral",
          atFrame: 28,
        },
        { text: "   rustc (16 threads) · CPU 100%", tone: "muted", atFrame: 46 },
      ],
    },
    {
      title: "worktree/feat-auth · codex",
      cmd: "pnpm build && pnpm test",
      status: frame >= 44 ? "OOM" : "RUNNING",
      statusTone: frame >= 44 ? "coral" : "muted",
      lines: [
        { text: "   Building TypeScript workspace...", tone: "muted", atFrame: 12 },
        { text: "   Event loop stalled: 6,410ms", tone: "coral", atFrame: 32 },
        { text: "   FATAL: JS heap out of memory", tone: "coral", atFrame: 44 },
      ],
    },
    {
      title: "worktree/fix-sync · opencode",
      cmd: "cargo clippy --all-targets",
      status: frame >= 52 ? "THROTTLED" : "RUNNING",
      statusTone: frame >= 52 ? "coral" : "muted",
      lines: [
        {
          text: "   Blocking waiting for file lock on target/",
          tone: "coral",
          atFrame: 22,
        },
        { text: "   Thermal throttling active: 98°C", tone: "coral", atFrame: 52 },
      ],
    },
    {
      title: "worktree/agent-e2e · t3-code",
      cmd: "playwright test --workers=8",
      status: frame >= 60 ? "SIGKILL" : "RUNNING",
      statusTone: frame >= 60 ? "coral" : "muted",
      lines: [
        { text: "   Running 64 browser specs...", tone: "muted", atFrame: 18 },
        {
          text: "   Worker #4 killed (SIGKILL · OOM)",
          tone: "coral",
          atFrame: 60,
        },
      ],
    },
  ];

  return (
    <AbsoluteFill
      style={{
        backgroundColor: RISO.paper,
        color: RISO.ink,
        fontFamily: FONTS.sans,
      }}
    >
      <RisoPlateCanvas stock="paper" halftone="none" showRegistration={false} seed={51} />

      {/* Top editorial documentary header */}
      <div
        style={{
          position: "relative",
          zIndex: 2,
          height: "100%",
          padding: "46px 64px 48px",
          display: "flex",
          flexDirection: "column",
          gap: 24,
        }}
      >
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "baseline",
            borderBottom: `1.5px solid ${RISO.ink}`,
            paddingBottom: 18,
          }}
        >
          <h1
            style={{
              margin: 0,
              fontSize: 54,
              fontWeight: 700,
              letterSpacing: "-0.032em",
              lineHeight: 1.04,
            }}
          >
            Four local agents. One laptop.
          </h1>
          <div
            style={{
              fontFamily: FONTS.mono,
              fontSize: 23,
              fontWeight: 600,
              color: RISO.coralLink,
              fontVariantNumeric: "tabular-nums",
              display: "flex",
              gap: 28,
            }}
          >
            <span>CPU {Math.round(load)}%</span>
            <span>SWAP {swap} GB</span>
            <span>{temp}°C</span>
          </div>
        </div>

        {/* Crisp 2x2 terminal grid */}
        <div
          style={{
            flex: 1,
            display: "grid",
            gridTemplateColumns: "1fr 1fr",
            gridTemplateRows: "1fr 1fr",
            gap: 20,
          }}
        >
          {panes.map((p) => (
            <VectorTerminal
              key={p.title}
              title={p.title}
              statusLabel={p.status}
              statusTone={p.statusTone}
              command={p.cmd}
              typeStartFrame={0}
              typeEndFrame={8}
              lines={p.lines}
              fontSize={21}
            />
          ))}
        </div>
      </div>
    </AbsoluteFill>
  );
};

/** Act 2 (96..404): Silence cut -> Real parallel offloaded Runs with macro zoom pullback */
const ActParallelRuns: React.FC = () => {
  const frame = useCurrentFrame();

  // Subtle horizontal paper-edge wipe on entry (f=0..14)
  const entryX = interpolate(frame, [0, 14], [60, 0], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
    easing: Easing.bezier(0.16, 1, 0.3, 1),
  });

  // Macro camera starts zoomed into primary terminal (f=0..150), then smoothly pulls back to reveal 2nd parallel Worktree
  const splitReveal = interpolate(frame, [140, 178], [0, 1], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
    easing: Easing.bezier(0.16, 1, 0.3, 1),
  });

  const leftWidthPct = interpolate(splitReveal, [0, 1], [100, 52], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
  });
  const rightOp = interpolate(splitReveal, [0.15, 1], [0, 1], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
  });

  const run1Done = frame >= 234;
  const run2Done = frame >= 274;

  const localSeries = (t: number) => 3.5 + Math.sin(t * 0.22) * 1.2;
  const remoteSeries = (t: number) => {
    if (t < 64) return 4;
    if (t < 82) return 4 + ((t - 64) / 18) * 86;
    if (t < 276) return 90 + Math.sin(t * 0.38) * 6;
    return Math.max(8, 90 - (t - 276) * 2.5);
  };

  const run1Lines: readonly TerminalLine[] = [
    {
      text: "offrig: rig=instavm sandbox=feat-sync (Deps Snapshot warm)",
      tone: "muted",
      atFrame: 88,
    },
    {
      text: "offrig: pushed Worktree delta -> Sandbox (4 files, 18 KB)",
      tone: "cobalt",
      atFrame: 106,
    },
    {
      text: "   Compiling offrig-protocol (/work/crates/offrig-protocol)",
      tone: "chalk",
      atFrame: 124,
    },
    {
      text: "   Finished `test` profile [unoptimized + debuginfo] in 4.12s",
      tone: "muted",
      atFrame: 162,
    },
    {
      text: "   Running unittests src/lib.rs (42 passed; 0 failed)",
      tone: "chalk",
      atFrame: 192,
      bold: true,
    },
    {
      text: "offrig: Write-back applied (0 conflicts) · exit 0",
      tone: "cobalt",
      atFrame: 234,
      bold: true,
    },
  ];

  const run2Lines: readonly TerminalLine[] = [
    {
      text: "offrig: rig=instavm sandbox=feat-auth (forked from Deps Snapshot)",
      tone: "muted",
      atFrame: 176,
    },
    {
      text: "offrig: pushed Worktree delta -> Sandbox (6 files, 31 KB)",
      tone: "cobalt",
      atFrame: 194,
    },
    {
      text: "   vite v6.2 building for production...",
      tone: "chalk",
      atFrame: 212,
    },
    {
      text: "   dist/assets/index.js  148.2 kB | built in 2.84s",
      tone: "chalk",
      atFrame: 244,
      bold: true,
    },
    {
      text: "offrig: Write-back applied (0 conflicts) · exit 0",
      tone: "cobalt",
      atFrame: 274,
      bold: true,
    },
  ];

  return (
    <AbsoluteFill
      style={{
        backgroundColor: RISO.paperDark,
        color: RISO.chalk,
        fontFamily: FONTS.sans,
      }}
    >
      <RisoPlateCanvas stock="dark" halftone="none" showRegistration={false} seed={52} />

      <div
        style={{
          position: "relative",
          zIndex: 2,
          height: "100%",
          padding: "46px 64px 52px",
          display: "flex",
          flexDirection: "column",
          gap: 24,
          translate: `${entryX}px 0px`,
        }}
      >
        {/* Top live telemetry bar: Local quiet vs Remote working */}
        <div
          style={{
            display: "grid",
            gridTemplateColumns: "375px 1fr 340px",
            alignItems: "center",
            gap: 28,
            padding: "16px 28px",
            backgroundColor: RISO.surfaceDark,
            border: `1.5px solid ${RISO.ruleDark}`,
            borderRadius: 6,
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 16 }}>
            <BrandMark size={40} theme="dark" />
            <div>
              <div
                style={{
                  fontSize: 28,
                  fontWeight: 700,
                  letterSpacing: "-0.028em",
                  lineHeight: 1.05,
                }}
              >
                Fans silent.
              </div>
              <div
                style={{
                  fontFamily: FONTS.mono,
                  fontSize: 16,
                  color: RISO.inkMutedDark,
                  marginTop: 4,
                }}
              >
                Local CPU 4% · Worktree local
              </div>
            </div>
          </div>

          <OscilloscopeCanvas
            width={1060}
            height={84}
            localSeries={localSeries}
            remoteSeries={remoteSeries}
            theme="dark"
            windowFrames={150}
          />

          <div
            style={{
              textAlign: "right",
              fontFamily: FONTS.mono,
              fontSize: 18,
              lineHeight: 1.5,
              fontVariantNumeric: "tabular-nums",
            }}
          >
            <div style={{ color: RISO.cobaltDark, fontWeight: 600 }}>
              Remote Sandboxes: {frame >= 74 && !run2Done ? "92% CPU" : "idle"}
            </div>
            <div style={{ color: RISO.inkMutedDark }}>
              {splitReveal > 0.4 ? "2 parallel Worktrees" : "1 active Worktree"}
            </div>
          </div>
        </div>

        {/* Dynamic macro terminal stage */}
        <div
          style={{
            flex: 1,
            display: "flex",
            gap: 24,
            minHeight: 0,
          }}
        >
          <div style={{ width: `${leftWidthPct}%`, height: "100%", flexShrink: 0 }}>
            <VectorTerminal
              title="~/src/offrig (worktree/feat-sync)"
              statusLabel={run1Done ? "exit 0" : "streaming · instavm"}
              statusTone="cobalt"
              command="offrig cargo test -p offrig-protocol"
              typeStartFrame={40}
              typeEndFrame={82}
              lines={run1Lines}
              fontSize={splitReveal > 0.5 ? 21 : 25}
            />
          </div>

          {splitReveal > 0.05 && (
            <div style={{ flex: 1, height: "100%", opacity: rightOp }}>
              <VectorTerminal
                title="~/src/offrig (worktree/feat-auth)"
                statusLabel={run2Done ? "exit 0" : "streaming · instavm"}
                statusTone="cobalt"
                command="offrig pnpm build"
                typeStartFrame={146}
                typeEndFrame={170}
                lines={run2Lines}
                fontSize={21}
              />
            </div>
          )}
        </div>
      </div>
    </AbsoluteFill>
  );
};

/** Act 3 (405..554): Real mid-Run local edit -> exit 124 conflict protection */
const ActConflictProof: React.FC = () => {
  const frame = useCurrentFrame();
  const savedLocally = frame >= 46;
  const aborted = frame >= 68;

  const lines: readonly TerminalLine[] = [
    {
      text: "offrig: rig=instavm sandbox=feat-sync (Deps Snapshot warm)",
      tone: "muted",
      atFrame: 24,
    },
    {
      text: "   Generating OpenAPI client -> src/api/schema.ts",
      tone: "chalk",
      atFrame: 40,
    },
    {
      text: "offrig: verifying local Worktree checksums before Write-back...",
      tone: "muted",
      atFrame: 56,
    },
    {
      text: "error: Write-back aborted (exit 124): conflict on src/api/schema.ts",
      tone: "coral",
      atFrame: 68,
      bold: true,
    },
    {
      text: "  local file modified at 08:14:02 while remote Run was active",
      tone: "chalk",
      atFrame: 78,
    },
    {
      text: "  Local Worktree left unchanged.",
      tone: "cobalt",
      atFrame: 88,
      bold: true,
    },
    {
      text: "  hint: offrig sync pull --conflict keep-local | overwrite",
      tone: "muted",
      atFrame: 102,
    },
  ];

  return (
    <AbsoluteFill
      style={{
        backgroundColor: RISO.paperDark,
        color: RISO.chalk,
        fontFamily: FONTS.sans,
      }}
    >
      <RisoPlateCanvas stock="dark" halftone="corner" showRegistration={false} seed={53} />

      <div
        style={{
          position: "relative",
          zIndex: 2,
          height: "100%",
          padding: "56px 72px",
          display: "flex",
          flexDirection: "column",
          gap: 30,
        }}
      >
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "baseline",
          }}
        >
          <h2
            style={{
              margin: 0,
              fontSize: 54,
              fontWeight: 700,
              letterSpacing: "-0.032em",
              lineHeight: 1.06,
            }}
          >
            Edited a file locally mid-Run?
          </h2>
          <span
            style={{
              fontFamily: FONTS.mono,
              fontSize: 24,
              fontWeight: 600,
              color: aborted ? RISO.coralDark : RISO.inkMutedDark,
            }}
          >
            {aborted ? "exit 124 · Worktree untouched" : "checking checksums"}
          </span>
        </div>

        <div
          style={{
            flex: 1,
            display: "grid",
            gridTemplateColumns: "40% 60%",
            gap: 28,
          }}
        >
          {/* Left: Local editor pane saving a file mid-Run */}
          <div
            style={{
              backgroundColor: RISO.surfaceDark,
              border: `1.5px solid ${savedLocally ? RISO.coralDark : RISO.ruleDark}`,
              borderRadius: 6,
              overflow: "hidden",
              display: "flex",
              flexDirection: "column",
              fontFamily: FONTS.mono,
            }}
          >
            <div
              style={{
                height: 50,
                padding: "0 22px",
                backgroundColor: RISO.surfaceAltDark,
                borderBottom: `1px solid ${RISO.ruleDark}`,
                display: "flex",
                justifyContent: "space-between",
                alignItems: "center",
                fontSize: 17,
              }}
            >
              <span style={{ fontWeight: 600 }}>src/api/schema.ts (local editor)</span>
              <span
                style={{
                  color: savedLocally ? RISO.coralDark : RISO.inkMutedDark,
                  fontWeight: 600,
                }}
              >
                {savedLocally ? "saved 08:14:02" : "editing"}
              </span>
            </div>

            <div
              style={{
                padding: "28px 26px",
                fontSize: 20,
                lineHeight: 1.75,
                color: RISO.inkMutedDark,
              }}
            >
              <div>export interface RunReport &#123;</div>
              <div style={{ paddingLeft: 24 }}>exitCode: number;</div>
              <div style={{ paddingLeft: 24 }}>rig: string;</div>
              <div
                style={{
                  paddingLeft: 24,
                  color: savedLocally ? RISO.chalk : RISO.inkMutedDark,
                  backgroundColor: savedLocally
                    ? "rgba(255, 79, 56, 0.14)"
                    : "transparent",
                  borderRadius: 4,
                }}
              >
                + writeBackMode: &quot;guarded&quot;;
              </div>
              <div>&#125;</div>

              {savedLocally && (
                <div
                  style={{
                    marginTop: 40,
                    padding: "16px 20px",
                    borderRadius: 4,
                    backgroundColor: RISO.coralSoftDark,
                    border: `1px solid ${RISO.coralDark}`,
                    color: RISO.chalk,
                    fontSize: 18,
                  }}
                >
                  Local edit saved while remote codegen was still running.
                </div>
              )}
            </div>
          </div>

          {/* Right: Terminal showing real exit 124 abort */}
          <VectorTerminal
            title="~/src/offrig (worktree/feat-sync)"
            statusLabel={aborted ? "exit 124" : "running"}
            statusTone={aborted ? "coral" : "cobalt"}
            command="offrig pnpm run codegen"
            typeStartFrame={4}
            typeEndFrame={20}
            lines={lines}
            fontSize={22}
            highlightLineIndex={aborted ? 3 : undefined}
          />
        </div>
      </div>
    </AbsoluteFill>
  );
};

/** Act 4 (555..659): Load-aware Shims + Native MCP on Gallery Paper */
const ActShimsAndMcp: React.FC = () => {
  const frame = useCurrentFrame();
  const spilled = frame >= 45;

  const localCurve = (t: number) => {
    if (t < 45) return 26 + (t / 45) * 52;
    return 78 - Math.min(34, (t - 45) * 0.9);
  };
  const remoteCurve = (t: number) =>
    t < 45 ? 4 : Math.min(86, 12 + (t - 45) * 2.4);

  return (
    <AbsoluteFill
      style={{
        backgroundColor: RISO.paper,
        color: RISO.ink,
        fontFamily: FONTS.sans,
      }}
    >
      <RisoPlateCanvas stock="paper" halftone="corner" seed={54} />

      <div
        style={{
          position: "relative",
          zIndex: 2,
          height: "100%",
          padding: "64px 80px",
          display: "grid",
          gridTemplateColumns: "1.15fr 0.85fr",
          gap: 44,
        }}
      >
        {/* Left: Load-aware PATH Shims */}
        <div
          style={{
            display: "flex",
            flexDirection: "column",
            justifyContent: "space-between",
          }}
        >
          <div>
            <h2
              style={{
                margin: 0,
                fontSize: 56,
                fontWeight: 700,
                letterSpacing: "-0.032em",
                lineHeight: 1.06,
              }}
            >
              Runs local when idle.
              <br />
              <span style={{ color: spilled ? RISO.coralLink : RISO.cobalt }}>
                Spills remote under load.
              </span>
            </h2>
            <p
              style={{
                margin: "14px 0 0",
                fontSize: 23,
                color: RISO.inkMuted,
              }}
            >
              Opt-in PATH Shims spill automatically above your CPU or RAM threshold.
            </p>
          </div>

          <div
            style={{
              backgroundColor: RISO.surface,
              border: `1.5px solid ${RISO.ink}`,
              borderRadius: 6,
              padding: "22px 24px",
            }}
          >
            <div
              style={{
                display: "flex",
                justifyContent: "space-between",
                fontFamily: FONTS.mono,
                fontSize: 18,
                fontWeight: 600,
                marginBottom: 10,
              }}
            >
              <span>Host CPU vs Remote Rig</span>
              <span style={{ color: spilled ? RISO.coralLink : RISO.cobalt }}>
                {spilled
                  ? "→ spilled to rig=homelab-ssh"
                  : "● running locally"}
              </span>
            </div>
            <OscilloscopeCanvas
              width={900}
              height={230}
              localSeries={localCurve}
              remoteSeries={remoteCurve}
              thresholdPct={70}
              theme="paper"
              windowFrames={95}
            />
          </div>

          <div
            style={{
              padding: "20px 26px",
              backgroundColor: RISO.paperDark,
              color: RISO.chalk,
              borderRadius: 6,
              fontFamily: FONTS.mono,
              fontSize: 23,
              display: "flex",
              justifyContent: "space-between",
            }}
          >
            <span>
              <span style={{ color: RISO.coralDark }}>$ </span>
              offrig shim install cargo pnpm
            </span>
            <span style={{ color: RISO.inkMutedDark }}>offline local fallback</span>
          </div>
        </div>

        {/* Right: Native stdio MCP server */}
        <div
          style={{
            backgroundColor: RISO.paperDark,
            color: RISO.chalk,
            border: `1.5px solid ${RISO.ink}`,
            borderRadius: 6,
            padding: "42px 40px",
            display: "flex",
            flexDirection: "column",
            justifyContent: "space-between",
          }}
        >
          <div>
            <h2
              style={{
                margin: 0,
                fontSize: 48,
                fontWeight: 700,
                letterSpacing: "-0.03em",
                lineHeight: 1.08,
              }}
            >
              Built-in MCP server for coding agents.
            </h2>
            <div
              style={{
                marginTop: 28,
                padding: "18px 22px",
                backgroundColor: RISO.surfaceAltDark,
                border: `1px solid ${RISO.ruleDark}`,
                borderRadius: 6,
                fontFamily: FONTS.mono,
                fontSize: 32,
                fontWeight: 600,
              }}
            >
              <span style={{ color: RISO.coralDark }}>$ </span>offrig mcp
            </div>
          </div>

          <div
            style={{
              display: "flex",
              flexDirection: "column",
              gap: 14,
              fontFamily: FONTS.mono,
              fontSize: 20,
            }}
          >
            {[
              "19 stdio MCP tools + offrig skill install",
              "Bounded head+tail output & OOM diagnostics",
              "Local keys, .env, and MCP servers stay local",
              "Works with Claude Code, Codex, OpenCode",
            ].map((item) => (
              <div
                key={item}
                style={{
                  padding: "14px 18px",
                  border: `1px solid ${RISO.ruleDark}`,
                  borderRadius: 4,
                  backgroundColor: RISO.surfaceDark,
                }}
              >
                {item}
              </div>
            ))}
          </div>

          <div
            style={{
              fontFamily: FONTS.mono,
              fontSize: 18,
              color: RISO.cobaltDark,
            }}
          >
            offrig.dev/llms.txt · --read-only mode
          </div>
        </div>
      </div>
    </AbsoluteFill>
  );
};

export const V2MacroTerminal: React.FC = () => {
  const { delayRender, continueRender, cancelRender } = useDelayRender();
  const [handle] = useState(() => delayRender("Loading V2MacroTerminal fonts"));

  useEffect(() => {
    ensureFontsLoaded()
      .then(() => continueRender(handle))
      .catch((err) => cancelRender(err));
  }, [handle, continueRender, cancelRender]);

  return (
    <AbsoluteFill style={{ backgroundColor: RISO.paperDark }}>
      <Audio src={staticFile("audio/v2-macro-terminal.wav")} volume={0.95} />

      <Sequence name="Act 1: Local Bottleneck" durationInFrames={96}>
        <ActLocalBottleneck />
      </Sequence>

      <Sequence name="Act 2: Parallel Runs" from={96} durationInFrames={309}>
        <ActParallelRuns />
      </Sequence>

      <Sequence name="Act 3: Exit 124 Proof" from={405} durationInFrames={150}>
        <ActConflictProof />
      </Sequence>

      <Sequence name="Act 4: Shims & MCP" from={555} durationInFrames={105}>
        <ActShimsAndMcp />
      </Sequence>

      <Sequence name="Act 5: Closing Plate" from={660} durationInFrames={120}>
        <ClosingPlate
          headlineTop="Keep keys and MCPs local."
          headlineBottom="Offload the heavy builds."
          primaryCmd="brew install spiritledsoftware/tap/offrig"
          secondaryCmd="curl -fsSL https://offrig.dev/install.sh | bash  ·  cargo install --locked offrig"
        />
      </Sequence>
    </AbsoluteFill>
  );
};
