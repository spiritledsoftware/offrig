import {
  AbsoluteFill,
  Easing,
  interpolate,
  useCurrentFrame,
} from "remotion";
import { BrandMark } from "../components/BrandMark";
import { FONTS, RISO } from "../theme";

export const SceneStrata3D: React.FC<{ readonly compact?: boolean }> = ({
  compact = false,
}) => {
  const frame = useCurrentFrame();

  const l0At = 0;
  const l1At = compact ? 15 : 30;
  const l2At = compact ? 30 : 60;
  const copy1At = compact ? 34 : 105;
  const copy2At = compact ? 42 : 120;
  const copy3At = compact ? 50 : 135;

  const l0Y = interpolate(frame, [l0At, l0At + 14], [-180, 0], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
    easing: Easing.spring({ damping: 180, stiffness: 220 }),
  });
  const l0Op = interpolate(frame, [l0At, l0At + 6], [0, 1], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
  });

  const l1Y = interpolate(frame, [l1At, l1At + 14], [-220, 0], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
    easing: Easing.spring({ damping: 180, stiffness: 220 }),
  });
  const l1Op = interpolate(frame, [l1At, l1At + 6], [0, 1], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
  });

  const forkProgress = interpolate(frame, [l2At, l2At + 22], [0, 1], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
    easing: Easing.bezier(0.16, 1, 0.3, 1),
  });
  const l2Op = interpolate(frame, [l2At, l2At + 6], [0, 1], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
  });

  // Gentle camera drift on the isometric stage
  const rotZ = interpolate(frame, [0, compact ? 60 : 180], [-36, -28], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
  });

  const slabs = [
          { name: "main", dx: -255 * forkProgress, dy: -55 * forkProgress, dz: 195 },
          { name: "feat/auth", dx: 0, dy: -15 * forkProgress, dz: 235 },
          { name: "+14 more", dx: 255 * forkProgress, dy: 25 * forkProgress, dz: 195 },
  ] as const;

  return (
    <AbsoluteFill
      style={{
        backgroundColor: RISO.cobaltField,
        color: RISO.chalk,
        fontFamily: FONTS.sans,
        overflow: "hidden",
      }}
    >
      {/* Top Minimal Brand Bar */}
      <div
        style={{
          position: "absolute",
          top: 56,
          left: 88,
          right: 88,
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          zIndex: 10,
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 16 }}>
          <BrandMark size={44} theme="cobalt" />
          <span style={{ fontSize: 34, fontWeight: 700, letterSpacing: "-0.03em" }}>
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
          THREE-LAYER COPY-ON-WRITE SNAPSHOTS
        </div>
      </div>

      {/* Left: Real 3D Isometric Cantilevered Strata */}
      <div
        style={{
          position: "absolute",
          left: -40,
          top: 60,
          width: 1120,
          height: 980,
          perspective: "1800px",
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
        }}
      >
        <div
          style={{
            width: 480,
            height: 480,
            position: "relative",
            transformStyle: "preserve-3d",
            transform: `rotateX(56deg) rotateZ(${rotZ}deg) translateY(70px)`,
          }}
        >
          {/* Layer 0: Base Snapshot */}
          <div
            style={{
              position: "absolute",
              inset: 0,
              backgroundColor: "rgba(20, 27, 82, 0.55)",
              border: `3px solid ${RISO.chalk}`,
              transform: `translateZ(${l0Y}px)`,
              opacity: l0Op,
              display: "flex",
              flexDirection: "column",
              justifyContent: "flex-end",
              padding: 30,
              fontFamily: FONTS.mono,
            }}
          >
            <div style={{ fontSize: 28, fontWeight: 600, color: RISO.chalk }}>
              LAYER 0 · BASE SNAPSHOT
            </div>
            <div style={{ fontSize: 20, color: RISO.chalkMuted, marginTop: 6 }}>
              OS + mise.toml toolchains
            </div>
          </div>

          {/* Layer 1: Deps Snapshot (Overprint Indigo) */}
          <div
            style={{
              position: "absolute",
              inset: 0,
              backgroundColor: RISO.overprint,
              border: `3px solid ${RISO.chalk}`,
              transform: `translateZ(${95 + l1Y}px)`,
              opacity: l1Op,
              display: "flex",
              flexDirection: "column",
              justifyContent: "flex-end",
              padding: 30,
              fontFamily: FONTS.mono,
            }}
          >
            <div style={{ fontSize: 28, fontWeight: 600, color: RISO.chalk }}>
              LAYER 1 · DEPS SNAPSHOT
            </div>
            <div style={{ fontSize: 20, color: RISO.chalkMuted, marginTop: 6 }}>
              target/ · node_modules/ · .venv/
            </div>
          </div>

          {/* Layer 2: 3 Parallel Coral-Vermilion Sandboxes Forking in 3D */}
          {slabs.map((sb) => (
            <div
              key={sb.name}
              style={{
                position: "absolute",
                width: 224,
                height: 224,
                left: 128,
                top: 128,
                backgroundColor: RISO.coralBright,
                backgroundImage:
                  "radial-gradient(rgba(20, 27, 82, 0.32) 2px, transparent 2px)",
                backgroundSize: "12px 12px",
                border: `3px solid ${RISO.chalk}`,
                transform: `translate3d(${sb.dx}px, ${sb.dy}px, ${sb.dz}px)`,
                opacity: l2Op,
                padding: 20,
                display: "flex",
                flexDirection: "column",
                justifyContent: "space-between",
                color: RISO.ink,
                fontFamily: FONTS.mono,
              }}
            >
              <div style={{ fontSize: 20, fontWeight: 600 }}>SANDBOX</div>
              <div>
                <div style={{ fontSize: 26, fontWeight: 600 }}>{sb.name}</div>
                <div style={{ fontSize: 16, marginTop: 4 }}>offrigd Worker</div>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Right: Kinetic Punchline Stack */}
      <div
        style={{
          position: "absolute",
          right: 88,
          top: 230,
          width: 790,
          display: "flex",
          flexDirection: "column",
          gap: 36,
        }}
      >
        {[
          { text: "WARM CACHES.", at: copy1At, accent: false },
          { text: "ZERO COLD INSTALLS.", at: copy2At, accent: false },
          { text: "PARALLEL WORKTREES.", at: copy3At, accent: true },
        ].map((item) => {
          const op = interpolate(frame, [item.at, item.at + 8], [0, 1], {
            extrapolateLeft: "clamp",
            extrapolateRight: "clamp",
          });
          const tx = interpolate(frame, [item.at, item.at + 10], [80, 0], {
            extrapolateLeft: "clamp",
            extrapolateRight: "clamp",
            easing: Easing.bezier(0.16, 1, 0.3, 1),
          });
          return (
            <div
              key={item.text}
              style={{
                opacity: op,
                translate: `${tx}px 0px`,
                padding: item.accent ? "22px 30px" : "0px",
                backgroundColor: item.accent ? RISO.coralBright : "transparent",
                color: item.accent ? RISO.ink : RISO.chalk,
                borderRadius: item.accent ? 6 : 0,
                fontSize: 78,
                fontWeight: 700,
                letterSpacing: "-0.032em",
                lineHeight: 0.98,
              }}
            >
              {item.text}
            </div>
          );
        })}

        {/* Monospace Technical Sub-line */}
        <div
          style={{
            marginTop: 12,
            paddingTop: 22,
            borderTop: `1px solid ${RISO.chalkRule}`,
            fontFamily: FONTS.mono,
            fontSize: 23,
            color: RISO.chalkMuted,
            opacity: interpolate(frame, [l2At, l2At + 12], [0, 1], {
              extrapolateLeft: "clamp",
              extrapolateRight: "clamp",
            }),
          }}
        >
          offrig snap save · rollback · ctime secret scan
        </div>
      </div>
    </AbsoluteFill>
  );
};
