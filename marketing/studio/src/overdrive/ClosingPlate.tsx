import { Easing, interpolate, useCurrentFrame } from "remotion";
import { BrandMark } from "../components/BrandMark";
import { FONTS, RISO } from "../theme";

interface ClosingPlateProps {
  readonly startFrame?: number;
  readonly headlineTop?: string;
  readonly headlineBottom?: string;
  readonly primaryCmd?: string;
  readonly secondaryCmd?: string;
  readonly compact?: boolean;
}

/**
 * Editorial Risograph closing plate shared across Overdrive variants.
 * Obeys Zero-Eyebrow, Flat-Print, and Two-Ink Discipline rules.
 */
export const ClosingPlate: React.FC<ClosingPlateProps> = ({
  startFrame = 0,
  headlineTop = "Offload compute.",
  headlineBottom = "Keep your Worktree.",
  primaryCmd = "curl -fsSL https://offrig.dev/install.sh | bash",
  secondaryCmd = "brew install spiritledsoftware/tap/offrig  ·  cargo install --locked offrig",
  compact = false,
}) => {
  const frame = useCurrentFrame();
  const f = Math.max(0, frame - startFrame);

  const revealY = interpolate(f, [0, 18], [26, 0], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
    easing: Easing.bezier(0.16, 1, 0.3, 1),
  });
  const revealOp = interpolate(f, [0, 12], [0, 1], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
  });
  const cmdOp = interpolate(f, [10, 22], [0, 1], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
  });

  return (
    <div
      style={{
        position: "absolute",
        inset: 0,
        backgroundColor: RISO.cobaltField,
        color: RISO.chalk,
        fontFamily: FONTS.sans,
        padding: compact ? "74px 104px" : "88px 116px",
        display: "flex",
        flexDirection: "column",
        justifyContent: "space-between",
      }}
    >
      {/* Top lockup */}
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 20 }}>
          <BrandMark size={compact ? 58 : 66} theme="cobalt" />
          <span
            style={{
              fontSize: compact ? 48 : 54,
              fontWeight: 700,
              letterSpacing: "-0.03em",
              lineHeight: 1,
            }}
          >
            offrig
          </span>
        </div>

        <div
          style={{
            fontFamily: FONTS.mono,
            fontSize: 22,
            color: RISO.chalkMuted,
          }}
        >
          MIT open source · Zero control plane
        </div>
      </div>

      {/* Main editorial thesis & install bar */}
      <div style={{ translate: `0px ${revealY}px`, opacity: revealOp }}>
        <div
          style={{
            fontSize: compact ? 92 : 104,
            fontWeight: 700,
            letterSpacing: "-0.032em",
            lineHeight: 1.03,
          }}
        >
          {headlineTop}
          <br />
          {headlineBottom}
        </div>

        <div
          style={{
            marginTop: compact ? 38 : 48,
            display: "flex",
            alignItems: "center",
            gap: 20,
            opacity: cmdOp,
          }}
        >
          <div
            style={{
              backgroundColor: RISO.surface,
              color: RISO.ink,
              borderRadius: 6,
              padding: compact ? "22px 30px" : "24px 34px",
              fontFamily: FONTS.mono,
              fontSize: compact ? 27 : 30,
              fontWeight: 600,
            }}
          >
            <span style={{ color: RISO.cobalt }}>$ </span>
            {primaryCmd}
          </div>

          <div
            style={{
              backgroundColor: RISO.coralBright,
              color: RISO.ink,
              borderRadius: 6,
              padding: compact ? "22px 34px" : "24px 38px",
              fontSize: compact ? 27 : 30,
              fontWeight: 700,
            }}
          >
            offrig.dev →
          </div>
        </div>

        <div
          style={{
            marginTop: 22,
            fontFamily: FONTS.mono,
            fontSize: 22,
            color: RISO.chalkMuted,
            opacity: cmdOp,
          }}
        >
          {secondaryCmd}
        </div>
      </div>

      {/* Bottom registration rail */}
      <div
        style={{
          paddingTop: 20,
          borderTop: `1px solid ${RISO.chalkRule}`,
          display: "flex",
          justifyContent: "space-between",
          fontFamily: FONTS.mono,
          fontSize: 21,
          color: RISO.chalkMuted,
        }}
      >
        <span>github.com/spiritledsoftware/offrig</span>
        <span>offrig.dev/docs · offrig.dev/llms.txt</span>
      </div>
    </div>
  );
};
