import { interpolate, useCurrentFrame } from "remotion";
import { FONTS, RISO } from "../theme";

export interface TerminalLine {
  readonly text: string;
  readonly tone?: "chalk" | "muted" | "cobalt" | "coral";
  readonly atFrame: number;
  readonly bold?: boolean;
}

interface VectorTerminalProps {
  readonly title: string;
  readonly statusLabel: string;
  readonly statusTone?: "cobalt" | "coral" | "muted";
  readonly command: string;
  readonly typeStartFrame?: number;
  readonly typeEndFrame?: number;
  readonly lines: readonly TerminalLine[];
  readonly startFrame?: number;
  readonly fontSize?: number;
  readonly highlightLineIndex?: number;
}

/**
 * Resolution-independent vector terminal surface obeying DESIGN.md's Flat-Print Rule:
 * 1px hairlines, crisp JetBrains Mono tabular output, zero drop shadows or blurry capture.
 */
export const VectorTerminal: React.FC<VectorTerminalProps> = ({
  title,
  statusLabel,
  statusTone = "cobalt",
  command,
  typeStartFrame = 4,
  typeEndFrame = 28,
  lines,
  startFrame = 0,
  fontSize = 24,
  highlightLineIndex,
}) => {
  const frame = useCurrentFrame();
  const f = Math.max(0, frame - startFrame);

  const typedLen = Math.min(
    command.length,
    Math.floor(
      interpolate(f, [typeStartFrame, typeEndFrame], [0, command.length], {
        extrapolateLeft: "clamp",
        extrapolateRight: "clamp",
      }),
    ),
  );
  const typed = command.slice(0, typedLen);
  const isTyping = f >= typeStartFrame && typedLen < command.length;

  const statusColor =
    statusTone === "coral"
      ? RISO.coralDark
      : statusTone === "cobalt"
        ? RISO.cobaltDark
        : RISO.inkMutedDark;

  const isOffrigCmd = typed.startsWith("offrig");

  return (
    <div
      style={{
        width: "100%",
        height: "100%",
        backgroundColor: RISO.paperDark,
        border: `1.5px solid ${RISO.ruleDark}`,
        borderRadius: 6,
        overflow: "hidden",
        display: "flex",
        flexDirection: "column",
        fontFamily: FONTS.mono,
      }}
    >
      {/* Crisp flat header rail */}
      <div
        style={{
          height: 50,
          padding: "0 22px",
          backgroundColor: RISO.surfaceAltDark,
          borderBottom: `1px solid ${RISO.ruleDark}`,
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          fontSize: Math.max(15, Math.round(fontSize * 0.72)),
          fontVariantNumeric: "tabular-nums",
          flexShrink: 0,
        }}
      >
        <span style={{ color: RISO.chalk, fontWeight: 600 }}>{title}</span>
        <span style={{ color: statusColor, fontWeight: 600 }}>
          {statusLabel}
        </span>
      </div>

      {/* Output body */}
      <div
        style={{
          flex: 1,
          padding: "26px 30px",
          fontSize,
          lineHeight: 1.62,
          color: RISO.chalk,
          fontVariantNumeric: "tabular-nums",
          display: "flex",
          flexDirection: "column",
          gap: 6,
        }}
      >
        <div
          style={{
            fontSize: Math.round(fontSize * 1.12),
            fontWeight: 600,
            marginBottom: 8,
            whiteSpace: "pre",
          }}
        >
          <span style={{ color: RISO.coralDark }}>$ </span>
          {isOffrigCmd ? (
            <>
              <span style={{ color: RISO.cobaltDark }}>
                {typed.slice(0, 6)}
              </span>
              <span>{typed.slice(6)}</span>
            </>
          ) : (
            <span>{typed}</span>
          )}
          {isTyping && (
            <span
              style={{
                display: "inline-block",
                width: Math.round(fontSize * 0.5),
                height: Math.round(fontSize * 1.05),
                backgroundColor: RISO.coralBright,
                marginLeft: 3,
                verticalAlign: "text-bottom",
              }}
            />
          )}
        </div>

        {lines.map((line, idx) => {
          if (f < line.atFrame) return null;
          const color =
            line.tone === "cobalt"
              ? RISO.cobaltDark
              : line.tone === "coral"
                ? RISO.coralDark
                : line.tone === "muted"
                  ? RISO.inkMutedDark
                  : RISO.chalk;
          const isHighlighted = highlightLineIndex === idx;
          return (
            <div
              key={`${idx}-${line.text}`}
              style={{
                color,
                fontWeight: line.bold || line.tone === "coral" ? 600 : 400,
                backgroundColor: isHighlighted
                  ? "rgba(255, 79, 56, 0.12)"
                  : "transparent",
                padding: isHighlighted ? "4px 10px" : "0px",
                marginLeft: isHighlighted ? -10 : 0,
                borderRadius: isHighlighted ? 4 : 0,
                whiteSpace: "pre-wrap",
              }}
            >
              {line.text}
            </div>
          );
        })}
      </div>
    </div>
  );
};
