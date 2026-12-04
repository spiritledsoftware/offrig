import {
  AbsoluteFill,
  Easing,
  interpolate,
  useCurrentFrame,
} from "remotion";
import { BrandMark } from "../components/BrandMark";
import { FONTS, RISO } from "../theme";

const CMD = "offrig cargo test -p offrig-protocol";

const OUTPUT_LINES = [
  { text: "offrig: rig=cf sandbox=feat-sync (Deps Snapshot warm)", tone: "muted", at: 32 },
  { text: "offrig: pushed Worktree delta -> Sandbox (4 files)", tone: "cobalt", at: 44 },
  { text: "   Compiling offrig-protocol (/work/crates/offrig-protocol)", tone: "chalk", at: 54 },
  { text: "   Running unittests src/lib.rs — 42 passed; 0 failed", tone: "chalk", at: 66 },
  { text: "offrig: Write-back applied (0 conflicts)", tone: "cobalt", at: 76 },
] as const;

export const SceneKineticRun: React.FC<{ readonly compact?: boolean }> = ({
  compact = false,
}) => {
  const frame = useCurrentFrame();

  // In compact mode (120f): Clean Run 0..64, Flash 65..74, Shield 75..119
  // In master mode (180f): Clean Run 0..99, Flash 100..119, Shield 120..179
  const flashStart = compact ? 65 : 100;
  const shieldStart = compact ? 75 : 120;

  // Whip Flash: "EDITED LOCALLY MID-RUN?"
  if (frame >= flashStart && frame < shieldStart) {
    const f = frame - flashStart;
    const scale = interpolate(f, [0, 6], [1.18, 1], {
      extrapolateLeft: "clamp",
      extrapolateRight: "clamp",
      easing: Easing.bezier(0.16, 1, 0.3, 1),
      output: "perceptual-scale",
    });
    return (
      <AbsoluteFill
        style={{
          backgroundColor: RISO.paper,
          color: RISO.ink,
          fontFamily: FONTS.sans,
          alignItems: "center",
          justifyContent: "center",
          textAlign: "center",
          padding: "0 110px",
        }}
      >
        <div
          style={{
            fontSize: 138,
            fontWeight: 700,
            letterSpacing: "-0.038em",
            lineHeight: 1.02,
            scale,
          }}
        >
          EDITED LOCALLY
          <br />
          <span style={{ color: RISO.coralLink }}>MID-RUN?</span>
        </div>
      </AbsoluteFill>
    );
  }

  // Dramatic Coral Shield Slam: EXIT 124 — ZERO SILENT OVERWRITES
  if (frame >= shieldStart) {
    const f = frame - shieldStart;
    const slamScale = interpolate(f, [0, 8], [1.28, 1], {
      extrapolateLeft: "clamp",
      extrapolateRight: "clamp",
      easing: Easing.bezier(0.16, 1, 0.3, 1),
      output: "perceptual-scale",
    });
    const shakeX = f < 8 ? Math.sin(f * 4.2) * (8 - f) * 2.2 : 0;

    return (
      <AbsoluteFill
        style={{
          backgroundColor: RISO.coralBright,
          color: RISO.ink,
          fontFamily: FONTS.sans,
          padding: "84px 110px",
          display: "flex",
          flexDirection: "column",
          justifyContent: "space-between",
          translate: `${shakeX}px 0px`,
        }}
      >
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            fontFamily: FONTS.mono,
            fontSize: 26,
            fontWeight: 600,
          }}
        >
          <span>$ offrig pnpm run codegen</span>
          <span
            style={{
              padding: "8px 18px",
              backgroundColor: RISO.ink,
              color: RISO.chalk,
              borderRadius: 4,
            }}
          >
            GUARDED WRITE-BACK
          </span>
        </div>

        <div style={{ scale: slamScale }}>
          <div
            style={{
              fontFamily: FONTS.mono,
              fontSize: 220,
              fontWeight: 600,
              letterSpacing: "-0.05em",
              lineHeight: 0.92,
            }}
          >
            EXIT 124
          </div>
          <div
            style={{
              marginTop: 22,
              fontSize: 92,
              fontWeight: 700,
              letterSpacing: "-0.032em",
              lineHeight: 1.0,
            }}
          >
            ZERO SILENT OVERWRITES.
          </div>
        </div>

        <div
          style={{
            padding: "22px 28px",
            backgroundColor: RISO.ink,
            color: RISO.chalk,
            borderRadius: 6,
            fontFamily: FONTS.mono,
            fontSize: 25,
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
          }}
        >
          <span>
            <span style={{ color: RISO.coralDark }}>aborted:</span>{" "}
            src/api/schema.ts changed locally during Run
          </span>
          <span style={{ color: RISO.cobaltDark, fontWeight: 600 }}>
            Local Worktree untouched
          </span>
        </div>
      </AbsoluteFill>
    );
  }

  // Part A: 3D Camera Zoom into Live Terminal Run
  const camScale = interpolate(frame, [0, 22], [1.34, 1], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
    easing: Easing.bezier(0.16, 1, 0.3, 1),
  });
  const camRotX = interpolate(frame, [0, 22], [14, 0], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
    easing: Easing.bezier(0.16, 1, 0.3, 1),
  });
  const camRotY = interpolate(frame, [0, 22], [-7, 0], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
    easing: Easing.bezier(0.16, 1, 0.3, 1),
  });

  const typingEnd = compact ? 22 : 28;
  const typedLen = Math.min(
    CMD.length,
    Math.floor(
      interpolate(frame, [4, typingEnd], [0, CMD.length], {
        extrapolateLeft: "clamp",
        extrapolateRight: "clamp",
      }),
    ),
  );
  const typed = CMD.slice(0, typedLen);

  const stampFrame = compact ? 45 : 78;
  const stamped = frame >= stampFrame;
  const stampScale = interpolate(frame, [stampFrame, stampFrame + 8], [1.3, 1], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
    easing: Easing.bezier(0.16, 1, 0.3, 1),
    output: "perceptual-scale",
  });

  // Animated packet zip across the top sync bridge
  const packetPos = ((frame - 26) * 5.5) % 100;
  const packetActive = frame >= 26 && frame < stampFrame;

  return (
    <AbsoluteFill
      style={{
        backgroundColor: RISO.paper,
        color: RISO.ink,
        fontFamily: FONTS.sans,
        padding: "64px 96px",
        display: "flex",
        flexDirection: "column",
        justifyContent: "space-between",
        overflow: "hidden",
      }}
    >
      {/* Top Live Telemetry Bridge */}
      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          gap: 32,
        }}
      >
        <div
          style={{
            display: "flex",
            alignItems: "center",
            gap: 18,
            padding: "14px 24px",
            border: `1.5px solid ${RISO.cobalt}`,
            borderRadius: 6,
            backgroundColor: RISO.cobaltSoft,
            fontFamily: FONTS.mono,
            fontSize: 24,
            fontWeight: 600,
            color: RISO.cobalt,
            flexShrink: 0,
          }}
        >
          <span>LOCAL CPU</span>
          <span style={{ fontSize: 32 }}>3%</span>
          <span style={{ fontSize: 19, opacity: 0.78 }}>· FANS SILENT</span>
        </div>

        {/* Live Delta Sync Wire */}
        <div
          style={{
            flex: 1,
            display: "flex",
            flexDirection: "column",
            gap: 8,
          }}
        >
          <div
            style={{
              display: "flex",
              justifyContent: "space-between",
              fontFamily: FONTS.mono,
              fontSize: 18,
              color: RISO.inkMuted,
            }}
          >
            <span>Local Worktree</span>
            <span style={{ color: RISO.cobalt, fontWeight: 600 }}>
              {stamped
                ? "← Write-back verified"
                : packetActive
                  ? "→ Delta sync + streamed TTY"
                  : "Ready"}
            </span>
            <span>Remote Sandbox (cf · 4 vCPU)</span>
          </div>
          <div
            style={{
              height: 6,
              backgroundColor: RISO.rule,
              borderRadius: 3,
              position: "relative",
              overflow: "hidden",
            }}
          >
            {packetActive && (
              <div
                style={{
                  position: "absolute",
                  left: `${packetPos}%`,
                  width: 140,
                  height: "100%",
                  backgroundColor: RISO.cobalt,
                }}
              />
            )}
            {stamped && (
              <div
                style={{
                  width: "100%",
                  height: "100%",
                  backgroundColor: RISO.cobalt,
                }}
              />
            )}
          </div>
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: 14 }}>
          <BrandMark size={44} theme="light" />
          <span style={{ fontSize: 34, fontWeight: 700, letterSpacing: "-0.03em" }}>
            offrig
          </span>
        </div>
      </div>

      {/* 3D Zooming Terminal Frame */}
      <div
        style={{
          flex: 1,
          marginTop: 34,
          perspective: "1800px",
          display: "flex",
          alignItems: "stretch",
        }}
      >
        <div
          style={{
            flex: 1,
            backgroundColor: RISO.paperDark,
            border: `2px solid ${RISO.ink}`,
            borderRadius: 8,
            overflow: "hidden",
            display: "flex",
            flexDirection: "column",
            position: "relative",
            transform: `scale(${camScale}) rotateX(${camRotX}deg) rotateY(${camRotY}deg)`,
          }}
        >
          {/* Crisp Terminal Header */}
          <div
            style={{
              height: 64,
              padding: "0 32px",
              backgroundColor: RISO.surfaceAltDark,
              borderBottom: `1px solid ${RISO.ruleDark}`,
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              fontFamily: FONTS.mono,
              fontSize: 22,
            }}
          >
            <span style={{ color: RISO.chalk, fontWeight: 600 }}>
              ~/src/offrig (worktree/feat-sync)
            </span>
            <span style={{ color: RISO.cobaltDark, fontWeight: 600 }}>
              {stamped ? "exit 0" : "streaming"}
            </span>
          </div>

          {/* Terminal Output */}
          <div
            style={{
              flex: 1,
              padding: "46px 52px",
              fontFamily: FONTS.mono,
              fontSize: 31,
              lineHeight: 1.75,
              color: RISO.chalk,
              display: "flex",
              flexDirection: "column",
              gap: 10,
            }}
          >
            <div style={{ fontSize: 40, fontWeight: 600, marginBottom: 14 }}>
              <span style={{ color: RISO.coralDark }}>$ </span>
              <span style={{ color: RISO.cobaltDark }}>
                {typed.slice(0, Math.min(6, typed.length))}
              </span>
              <span>{typed.slice(6)}</span>
              {typedLen < CMD.length && (
                <span
                  style={{
                    display: "inline-block",
                    width: 18,
                    height: 38,
                    backgroundColor: RISO.coralBright,
                    marginLeft: 4,
                    verticalAlign: "text-bottom",
                  }}
                />
              )}
            </div>

            {OUTPUT_LINES.map((line) => {
              const trigger = compact ? Math.round(line.at * 0.58) : line.at;
              if (frame < trigger) return null;
              const color =
                line.tone === "cobalt"
                  ? RISO.cobaltDark
                  : line.tone === "muted"
                    ? RISO.inkMutedDark
                    : RISO.chalk;
              return (
                <div
                  key={line.text}
                  style={{
                    color,
                    fontWeight: line.tone === "cobalt" ? 600 : 400,
                  }}
                >
                  {line.text}
                </div>
              );
            })}
          </div>

          {/* Kinetic EXIT 0 Stamp Overlay */}
          {stamped && (
            <div
              style={{
                position: "absolute",
                right: 48,
                bottom: 44,
                backgroundColor: RISO.cobaltField,
                color: RISO.chalk,
                border: `2px solid ${RISO.chalk}`,
                borderRadius: 6,
                padding: "24px 36px",
                scale: stampScale,
                display: "flex",
                flexDirection: "column",
                alignItems: "flex-end",
              }}
            >
              <div
                style={{
                  fontFamily: FONTS.mono,
                  fontSize: 72,
                  fontWeight: 600,
                  lineHeight: 0.95,
                  letterSpacing: "-0.04em",
                }}
              >
                EXIT 0
              </div>
              <div
                style={{
                  marginTop: 8,
                  fontFamily: FONTS.mono,
                  fontSize: 22,
                  color: RISO.chalkMuted,
                }}
              >
                WRITE-BACK APPLIED
              </div>
            </div>
          )}
        </div>
      </div>
    </AbsoluteFill>
  );
};
