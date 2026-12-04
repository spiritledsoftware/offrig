import {
  AbsoluteFill,
  Easing,
  interpolate,
  useCurrentFrame,
} from "remotion";
import { BrandMark } from "../components/BrandMark";
import { FONTS, RISO } from "../theme";

export const SceneClosingSlam: React.FC = () => {
  const frame = useCurrentFrame();

  // Frames 0..29: Iconic Cantilevered Strata Center Slam
  if (frame < 30) {
    const s1 = interpolate(frame, [0, 8], [-220, 0], {
      extrapolateLeft: "clamp",
      extrapolateRight: "clamp",
      easing: Easing.bezier(0.16, 1, 0.3, 1),
    });
    const s2 = interpolate(frame, [4, 12], [-220, 0], {
      extrapolateLeft: "clamp",
      extrapolateRight: "clamp",
      easing: Easing.bezier(0.16, 1, 0.3, 1),
    });
    const s3 = interpolate(frame, [8, 16], [260, 0], {
      extrapolateLeft: "clamp",
      extrapolateRight: "clamp",
      easing: Easing.bezier(0.16, 1, 0.3, 1),
    });
    const wordOp = interpolate(frame, [10, 18], [0, 1], {
      extrapolateLeft: "clamp",
      extrapolateRight: "clamp",
    });

    return (
      <AbsoluteFill
        style={{
          backgroundColor: RISO.cobaltField,
          color: RISO.chalk,
          fontFamily: FONTS.sans,
          alignItems: "center",
          justifyContent: "center",
          flexDirection: "row",
          gap: 44,
        }}
      >
        <svg width={210} height={210} viewBox="0 0 64 64" fill="none">
          <g transform={`translate(${s1 * 0.25}, 0)`}>
            <polygon
              fill="#f8f9fc"
              points="10.71,40.5 36.91,40.5 30.2,52.7 4,52.7"
            />
          </g>
          <g transform={`translate(${s2 * 0.25}, 0)`}>
            <polygon
              fill="#f8f9fc"
              points="19.9,23.8 46.1,23.8 38.4,37.8 12.2,37.8"
            />
            <polygon
              fill="#141B52"
              points="26.7,23.8 46.1,23.8 43.4,28.7 24,28.7"
            />
          </g>
          <g transform={`translate(${s3 * 0.25}, 0)`}>
            <polygon
              fill="#FF4F38"
              points="33.58,11.3 59.78,11.3 52.9,23.8 26.7,23.8"
            />
          </g>
        </svg>
        <div
          style={{
            fontSize: 185,
            fontWeight: 700,
            letterSpacing: "-0.042em",
            lineHeight: 1,
            opacity: wordOp,
          }}
        >
          offrig
        </div>
      </AbsoluteFill>
    );
  }

  // Frames 30..119: High-Contrast Install Finale
  const f = frame - 30;
  const heroY = interpolate(f, [0, 12], [32, 0], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
    easing: Easing.bezier(0.16, 1, 0.3, 1),
  });
  const cmdScale = interpolate(f, [4, 14], [1.08, 1], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
    easing: Easing.bezier(0.16, 1, 0.3, 1),
    output: "perceptual-scale",
  });

  return (
    <AbsoluteFill
      style={{
        backgroundColor: RISO.cobaltField,
        color: RISO.chalk,
        fontFamily: FONTS.sans,
        padding: "88px 116px",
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
        <div style={{ display: "flex", alignItems: "center", gap: 22 }}>
          <BrandMark size={70} theme="cobalt" />
          <span
            style={{
              fontSize: 58,
              fontWeight: 700,
              letterSpacing: "-0.032em",
              lineHeight: 1,
            }}
          >
            offrig
          </span>
        </div>

        <div
          style={{
            fontFamily: FONTS.mono,
            fontSize: 25,
            color: RISO.chalkMuted,
          }}
        >
          MIT open source · Zero control plane
        </div>
      </div>

      <div style={{ translate: `0px ${heroY}px` }}>
        <div
          style={{
            fontSize: 112,
            fontWeight: 700,
            letterSpacing: "-0.035em",
            lineHeight: 1.02,
          }}
        >
          Offload compute.
          <br />
          Keep your Worktree.
        </div>

        <div
          style={{
            marginTop: 50,
            display: "flex",
            alignItems: "center",
            gap: 24,
            scale: cmdScale,
          }}
        >
          <div
            style={{
              backgroundColor: RISO.surface,
              color: RISO.ink,
              borderRadius: 6,
              padding: "28px 36px",
              fontFamily: FONTS.mono,
              fontSize: 32,
              fontWeight: 600,
            }}
          >
            <span style={{ color: RISO.cobalt }}>$ </span>
            curl -fsSL https://offrig.dev/install.sh | bash
          </div>

          <div
            style={{
              backgroundColor: RISO.coralBright,
              color: RISO.ink,
              borderRadius: 6,
              padding: "28px 40px",
              fontSize: 32,
              fontWeight: 700,
            }}
          >
            offrig.dev →
          </div>
        </div>

        <div
          style={{
            marginTop: 26,
            fontFamily: FONTS.mono,
            fontSize: 25,
            color: RISO.chalkMuted,
          }}
        >
          brew install spiritledsoftware/tap/offrig &nbsp;·&nbsp; cargo install
          --locked offrig
        </div>
      </div>

      <div
        style={{
          paddingTop: 24,
          borderTop: `1px solid ${RISO.chalkRule}`,
          display: "flex",
          justifyContent: "space-between",
          fontFamily: FONTS.mono,
          fontSize: 24,
          color: RISO.chalkMuted,
        }}
      >
        <span>github.com/spiritledsoftware/offrig</span>
        <span>offrig.dev/docs · offrig.dev/llms.txt</span>
      </div>
    </AbsoluteFill>
  );
};
