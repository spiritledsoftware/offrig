import {
  AbsoluteFill,
  Easing,
  interpolate,
  useCurrentFrame,
} from "remotion";
import { FONTS, RISO } from "../theme";

export const SceneAgentsKinetic: React.FC = () => {
  const frame = useCurrentFrame();

  // First Half (0..59): Elastic Load-Aware Shims — RUNS LOCAL. SPILLS REMOTE.
  if (frame < 60) {
    const loadPct = interpolate(frame, [4, 42], [24, 92], {
      extrapolateLeft: "clamp",
      extrapolateRight: "clamp",
      easing: Easing.bezier(0.22, 1, 0.36, 1),
    });
    const spilled = frame >= 30;
    const snapScale = interpolate(frame, [30, 38], [1.14, 1], {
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
          padding: "82px 110px",
          display: "flex",
          flexDirection: "column",
          justifyContent: "space-between",
        }}
      >
        <div
          style={{
            fontSize: 126,
            fontWeight: 700,
            letterSpacing: "-0.036em",
            lineHeight: 0.98,
          }}
        >
          <span style={{ color: RISO.cobalt }}>RUNS LOCAL.</span>
          <br />
          <span style={{ color: spilled ? RISO.coralBright : RISO.inkMuted }}>
            SPILLS REMOTE.
          </span>
        </div>

        {/* Giant Live Load Spillover Meter */}
        <div
          style={{
            border: `2px solid ${RISO.ink}`,
            borderRadius: 8,
            padding: "36px 40px",
            backgroundColor: RISO.surface,
          }}
        >
          <div
            style={{
              display: "flex",
              justifyContent: "space-between",
              alignItems: "baseline",
              fontFamily: FONTS.mono,
              marginBottom: 22,
            }}
          >
            <span style={{ fontSize: 30, fontWeight: 600 }}>
              HOST LOAD: {Math.round(loadPct)}%
            </span>
            <span
              style={{
                fontSize: 34,
                fontWeight: 600,
                padding: "8px 20px",
                borderRadius: 4,
                backgroundColor: spilled ? RISO.coralBright : RISO.cobaltField,
                color: spilled ? RISO.ink : RISO.chalk,
                scale: spilled ? snapScale : 1,
              }}
            >
              {spilled ? "→ SPILLED TO REMOTE RIG" : "● RUNNING LOCALLY"}
            </span>
          </div>

          <div
            style={{
              height: 44,
              backgroundColor: RISO.surfaceAlt,
              border: `1.5px solid ${RISO.ruleStrong}`,
              borderRadius: 4,
              position: "relative",
              overflow: "hidden",
            }}
          >
            <div
              style={{
                width: `${loadPct}%`,
                height: "100%",
                backgroundColor: spilled ? RISO.coralBright : RISO.cobalt,
              }}
            />
            <div
              style={{
                position: "absolute",
                left: "70%",
                top: 0,
                bottom: 0,
                width: 4,
                backgroundColor: RISO.ink,
              }}
            />
          </div>
        </div>

        <div
          style={{
            padding: "24px 32px",
            backgroundColor: RISO.ink,
            color: RISO.chalk,
            borderRadius: 6,
            fontFamily: FONTS.mono,
            fontSize: 30,
            fontWeight: 600,
            display: "flex",
            justifyContent: "space-between",
          }}
        >
          <span>
            <span style={{ color: RISO.coralDark }}>$ </span>offrig shim install
            cargo pnpm
          </span>
          <span style={{ color: RISO.inkMutedDark }}>
            offline local fallback
          </span>
        </div>
      </AbsoluteFill>
    );
  }

  // Second Half (60..119): Native MCP Server & Agent Skill
  const f = frame - 60;
  const cmdScale = interpolate(f, [0, 9], [1.2, 1], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
    easing: Easing.bezier(0.16, 1, 0.3, 1),
    output: "perceptual-scale",
  });

  const badges = [
    { label: "19 MCP TOOLS", bg: RISO.cobaltField, fg: RISO.chalk, at: 15 },
    { label: "BOUNDED OUTPUT", bg: RISO.surfaceAltDark, fg: RISO.chalk, at: 26 },
    { label: "SECRET REDACTION", bg: RISO.coralBright, fg: RISO.ink, at: 37 },
  ] as const;

  return (
    <AbsoluteFill
      style={{
        backgroundColor: RISO.paperDark,
        color: RISO.chalk,
        fontFamily: FONTS.sans,
        padding: "88px 110px",
        display: "flex",
        flexDirection: "column",
        justifyContent: "space-between",
      }}
    >
      <div
        style={{
          fontFamily: FONTS.mono,
          fontSize: 28,
          color: RISO.cobaltDark,
          fontWeight: 600,
        }}
      >
        BUILT-IN STDIO MCP SERVER FOR CODING AGENTS
      </div>

      <div
        style={{
          fontFamily: FONTS.mono,
          fontSize: 162,
          fontWeight: 600,
          letterSpacing: "-0.045em",
          lineHeight: 1,
          scale: cmdScale,
        }}
      >
        <span style={{ color: RISO.coralDark }}>$ </span>offrig mcp
      </div>

      <div
        style={{
          display: "grid",
          gridTemplateColumns: "repeat(3, 1fr)",
          gap: 24,
        }}
      >
        {badges.map((b) => {
          const op = interpolate(f, [b.at, b.at + 6], [0, 1], {
            extrapolateLeft: "clamp",
            extrapolateRight: "clamp",
          });
          const s = interpolate(f, [b.at, b.at + 8], [1.14, 1], {
            extrapolateLeft: "clamp",
            extrapolateRight: "clamp",
            easing: Easing.bezier(0.16, 1, 0.3, 1),
            output: "perceptual-scale",
          });
          return (
            <div
              key={b.label}
              style={{
                backgroundColor: b.bg,
                color: b.fg,
                border: `1.5px solid ${RISO.chalkRule}`,
                borderRadius: 6,
                padding: "32px 26px",
                textAlign: "center",
                fontFamily: FONTS.mono,
                fontSize: 30,
                fontWeight: 600,
                opacity: op,
                scale: s,
              }}
            >
              {b.label}
            </div>
          );
        })}
      </div>

      <div
        style={{
          paddingTop: 24,
          borderTop: `1px solid ${RISO.ruleDark}`,
          display: "flex",
          justifyContent: "space-between",
          fontFamily: FONTS.mono,
          fontSize: 28,
          color: RISO.inkMutedDark,
        }}
      >
        <span style={{ color: RISO.chalk }}>
          <span style={{ color: RISO.cobaltDark }}>$ </span>offrig skill install
        </span>
        <span>--read-only mode · offrig.dev/llms.txt</span>
      </div>
    </AbsoluteFill>
  );
};
