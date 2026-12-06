import { Audio } from "@remotion/media";
import { useEffect, useState } from "react";
import {
  AbsoluteFill,
  Easing,
  Img,
  interpolate,
  Sequence,
  staticFile,
  useCurrentFrame,
  useDelayRender,
} from "remotion";
import { BrandMark } from "../components/BrandMark";
import { ensureFontsLoaded } from "../fonts";
import { ClosingPlate } from "../overdrive/ClosingPlate";
import { FONTS, RISO } from "../theme";

const REMOTE_NODES = [
  { label: "ssh", cx: 1132, cy: 82, at: 62 },
  { label: "instavm", cx: 1222, cy: 128, at: 73 },
  { label: "boat", cx: 1308, cy: 178, at: 83 },
  { label: "modal", cx: 1400, cy: 232, at: 94 },
  { label: "cloudflare", cx: 1490, cy: 286, at: 104 },
] as const;

/** Corner print registration crosshairs matching scientific Risograph plates */
const RegistrationMarks: React.FC<{ readonly stroke: string }> = ({
  stroke,
}) => (
  <svg
    width={1920}
    height={1080}
    viewBox="0 0 1920 1080"
    style={{ position: "absolute", inset: 0, pointerEvents: "none" }}
  >
    {[
      [40, 40],
      [1880, 40],
      [40, 1040],
      [1880, 1040],
    ].map(([cx, cy]) => (
      <g key={`${cx}-${cy}`} stroke={stroke} strokeWidth={1.2} fill="none">
        <circle cx={cx} cy={cy} r={8} />
        <line x1={cx - 15} y1={cy} x2={cx + 15} y2={cy} />
        <line x1={cx} y1={cy - 15} x2={cx} y2={cy + 15} />
      </g>
    ))}
  </svg>
);

/** Plate 1 (0..108f / 0.0..4.5s @ 24fps): Overloaded Laptop on Gallery Paper */
const PlateHeat: React.FC = () => {
  const frame = useCurrentFrame();

  // Gentle editorial rostrum camera zoom + subtle 12fps stop-motion registration breath
  const zoom = interpolate(frame, [0, 108], [1.0, 1.045], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
  });
  const step12 = Math.floor(frame / 2);
  const jx = ((step12 * 17) % 3 - 1) * 0.55;
  const jy = ((step12 * 29) % 3 - 1) * 0.55;

  const heatT = interpolate(frame, [0, 96], [0, 1], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
  });
  const cpu = Math.round(78 + heatT * 22);
  const swap = (12.4 + heatT * 25.8).toFixed(1);
  const temp = Math.round(79 + heatT * 19);

  const headOp = interpolate(frame, [4, 16], [0, 1], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
  });
  const headY = interpolate(frame, [4, 20], [18, 0], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
    easing: Easing.bezier(0.16, 1, 0.3, 1),
  });

  // Expanding SVG coral halftone pulse rings echoing the illustrated thermal ripples
  const pulse1 = (frame % 36) / 36;
  const pulse2 = ((frame + 18) % 36) / 36;

  return (
    <AbsoluteFill
      style={{
        backgroundColor: RISO.paper,
        color: RISO.ink,
        fontFamily: FONTS.sans,
        overflow: "hidden",
      }}
    >
      <div
        style={{
          position: "absolute",
          inset: 0,
          transform: `scale(${zoom}) translate(${jx}px, ${jy}px)`,
        }}
      >
        <Img
          src={staticFile("plates/riso-plate-1-heat.png")}
          style={{ width: "100%", height: "100%", objectFit: "cover" }}
        />

        {/* Animated dashed thermal ripple overlays radiating from overloaded laptop */}
        <svg
          width={1920}
          height={1080}
          viewBox="0 0 1920 1080"
          style={{ position: "absolute", inset: 0, pointerEvents: "none" }}
        >
          {[pulse1, pulse2].map((p, idx) => (
            <ellipse
              key={idx}
              cx={1265}
              cy={615}
              rx={280 + p * 310}
              ry={165 + p * 180}
              fill="none"
              stroke={RISO.coralBright}
              strokeWidth={2}
              strokeDasharray="10 10"
              opacity={(1 - p) * 0.52}
            />
          ))}
        </svg>
      </div>

      <RegistrationMarks stroke="rgba(16, 19, 25, 0.24)" />

      {/* Top-left lockup */}
      <div
        style={{
          position: "absolute",
          top: 72,
          left: 88,
          display: "flex",
          alignItems: "center",
          gap: 16,
        }}
      >
        <BrandMark size={42} theme="light" />
        <span
          style={{ fontSize: 34, fontWeight: 700, letterSpacing: "-0.03em" }}
        >
          offrig
        </span>
      </div>

      {/* Left open-paper editorial thesis */}
      <div
        style={{
          position: "absolute",
          top: 290,
          left: 88,
          maxWidth: 620,
          opacity: headOp,
          translate: `0px ${headY}px`,
          display: "flex",
          flexDirection: "column",
          gap: 24,
        }}
      >
        <h1
          style={{
            margin: 0,
            fontSize: 72,
            fontWeight: 700,
            letterSpacing: "-0.034em",
            lineHeight: 1.03,
          }}
        >
          Parallel agents
          <br />
          <span style={{ color: RISO.coralLink }}>melt one laptop.</span>
        </h1>
        <p
          style={{
            margin: 0,
            fontSize: 26,
            lineHeight: 1.45,
            color: RISO.inkMuted,
            maxWidth: "28ch",
          }}
        >
          Running concurrent builds across local git Worktrees exhausts CPU and RAM.
        </p>

        <div
          style={{
            marginTop: 14,
            paddingTop: 20,
            borderTop: `1.5px solid ${RISO.rule}`,
            fontFamily: FONTS.mono,
            fontSize: 21,
            fontWeight: 600,
            color: RISO.coralLink,
            fontVariantNumeric: "tabular-nums",
            display: "flex",
            flexDirection: "column",
            gap: 8,
          }}
        >
          <span>
            CPU {cpu}% · SWAP {swap} GB · {temp}°C
          </span>
          <span style={{ color: RISO.inkMuted, fontWeight: 400, fontSize: 18 }}>
            16 concurrent local git Worktrees
          </span>
        </div>
      </div>
    </AbsoluteFill>
  );
};

/** Plate 2 (108..288f / 4.5..12.0s @ 24fps): Offload Architecture on Midnight-Cobalt */
const PlateArchitecture: React.FC = () => {
  const frame = useCurrentFrame();

  // Crisp risograph drum vertical reveal on entry (f=0..12)
  const wipePct = interpolate(frame, [0, 12], [100, 0], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
    easing: Easing.bezier(0.16, 1, 0.3, 1),
  });

  const zoom = interpolate(frame, [0, 180], [1.0, 1.035], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
  });

  // Command typing synced to f=12..44 (5.0..6.3s global)
  const cmd = "offrig cargo test --workspace";
  const typedLen = Math.min(
    cmd.length,
    Math.floor(
      interpolate(frame, [12, 44], [0, cmd.length], {
        extrapolateLeft: "clamp",
        extrapolateRight: "clamp",
      }),
    ),
  );
  const typed = cmd.slice(0, typedLen);

  // Sweeping coral Write-back return pulse traveling along the exact illustrated arrow arc (f=126..165)
  const arcT = interpolate(frame, [126, 164], [0, 1], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
    easing: Easing.bezier(0.22, 1, 0.36, 1),
  });
  // Quadratic Bezier glued dead-center along the illustrated coral return arrow: P0(1338, 392) -> P1(1615, 865) -> P2(764, 962)
  const inv = 1 - arcT;
  const arcX = inv * inv * 1338 + 2 * inv * arcT * 1615 + arcT * arcT * 764;
  const arcY = inv * inv * 392 + 2 * inv * arcT * 865 + arcT * arcT * 962;
  const arcVisible = frame >= 126 && frame <= 170;

  return (
    <AbsoluteFill
      style={{
        backgroundColor: RISO.cobaltFieldDark,
        color: RISO.chalk,
        fontFamily: FONTS.sans,
        overflow: "hidden",
        clipPath: `inset(0% 0% ${wipePct}% 0%)`,
      }}
    >
      <div
        style={{
          position: "absolute",
          inset: 0,
          transform: `scale(${zoom})`,
          transformOrigin: "58% 48%",
        }}
      >
        <Img
          src={staticFile("plates/poc3-riso-plate.png")}
          style={{ width: "100%", height: "100%", objectFit: "cover" }}
        />

        {/* Pixel-locked animated signal overlays directly over the illustrated artwork */}
        <svg
          width={1920}
          height={1080}
          viewBox="0 0 1920 1080"
          style={{ position: "absolute", inset: 0, pointerEvents: "none" }}
        >
          {/* 5 Remote microVM compute nodes illuminating sequentially */}
          {REMOTE_NODES.map((node, idx) => {
            if (frame < node.at) return null;
            const dt = frame - node.at;
            const ringR = interpolate(dt, [0, 16], [6, 26], {
              extrapolateLeft: "clamp",
              extrapolateRight: "clamp",
            });
            const ringOp = interpolate(dt, [0, 16], [0.95, 0.35], {
              extrapolateLeft: "clamp",
              extrapolateRight: "clamp",
            });
            const lblOp = interpolate(dt, [0, 8], [0, 1], {
              extrapolateLeft: "clamp",
              extrapolateRight: "clamp",
            });
            return (
              <g key={node.label}>
                <circle
                  cx={node.cx}
                  cy={node.cy}
                  r={5.5}
                  fill={RISO.coralBright}
                />
                <circle
                  cx={node.cx}
                  cy={node.cy}
                  r={ringR}
                  fill="none"
                  stroke={RISO.coralBright}
                  strokeWidth={1.8}
                  opacity={ringOp}
                />
                {idx === 4 && (
                  <g opacity={lblOp} fontFamily={FONTS.mono} fontSize={16} fontWeight={600}>
                    <line
                      x1={node.cx + 18}
                      y1={node.cy}
                      x2={node.cx + 68}
                      y2={node.cy}
                      stroke="rgba(248, 249, 252, 0.58)"
                      strokeWidth={1.3}
                    />
                    <text x={node.cx + 78} y={node.cy - 4} fill={RISO.chalk}>
                      instavm · ssh · boat
                    </text>
                    <text x={node.cx + 78} y={node.cy + 18} fill={RISO.chalkMuted}>
                      modal · cloudflare · e2b
                    </text>
                  </g>
                )}
              </g>
            );
          })}

          {/* Luminous comet traveling down the sweeping coral Write-back return arc */}
          {arcVisible && (
            <g>
              <circle
                cx={arcX}
                cy={arcY}
                r={18}
                fill={RISO.coralBright}
                opacity={0.34}
              />
              <circle cx={arcX} cy={arcY} r={7.5} fill="#ffffff" />
            </g>
          )}

          {/* Write-back verified pin appearing as the return arc reaches the laptop */}
          {frame >= 142 && (
            <g
              fontFamily={FONTS.mono}
              fontSize={18}
              fontWeight={600}
              opacity={interpolate(frame, [142, 152], [0, 1], {
                extrapolateLeft: "clamp",
                extrapolateRight: "clamp",
              })}
            >
              <circle cx={1354} cy={796} r={5} fill={RISO.coralBright} />
              <line
                x1={1360}
                y1={796}
                x2={1470}
                y2={796}
                stroke="rgba(255, 118, 96, 0.78)"
                strokeWidth={1.4}
              />
              <rect
                x={1470}
                y={770}
                width={344}
                height={52}
                rx={6}
                fill="rgba(14, 22, 52, 0.92)"
                stroke={RISO.coralBright}
                strokeWidth={1.5}
              />
              <text x={1492} y={802} fill={RISO.coralDark}>
                Write-back · exit 0 applied
              </text>
            </g>
          )}
        </svg>
      </div>

      <RegistrationMarks stroke="rgba(248, 249, 252, 0.30)" />

      {/* Top-left lockup */}
      <div
        style={{
          position: "absolute",
          top: 70,
          left: 88,
          display: "flex",
          alignItems: "center",
          gap: 16,
        }}
      >
        <BrandMark size={44} theme="cobalt" />
        <span
          style={{ fontSize: 36, fontWeight: 700, letterSpacing: "-0.03em" }}
        >
          offrig
        </span>
      </div>

      {/* Upper-left headline & live typed command in clean midnight-cobalt sky */}
      <div
        style={{
          position: "absolute",
          top: 156,
          left: 88,
          display: "flex",
          flexDirection: "column",
          gap: 16,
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
          Offload compute.
          <br />
          Keep your Worktree.
        </h2>
        <div
          style={{
            fontFamily: FONTS.mono,
            fontSize: 22,
            color: RISO.chalk,
            fontWeight: 600,
          }}
        >
          <span style={{ color: RISO.coralDark }}>$ </span>
          <span style={{ color: RISO.cobaltDark }}>
            {typed.slice(0, Math.min(6, typed.length))}
          </span>
          <span>{typed.slice(6)}</span>
          {typedLen < cmd.length && (
            <span
              style={{
                display: "inline-block",
                width: 11,
                height: 22,
                backgroundColor: RISO.coralBright,
                marginLeft: 3,
                verticalAlign: "text-bottom",
              }}
            />
          )}
        </div>
        {frame >= 54 && (
          <div
            style={{
              fontFamily: FONTS.mono,
              fontSize: 18,
              color: RISO.chalkMuted,
              opacity: interpolate(frame, [54, 64], [0, 1], {
                extrapolateLeft: "clamp",
                extrapolateRight: "clamp",
              }),
            }}
          >
            Local CPU 3% · keys, .env, and MCP servers stay local
          </div>
        )}
      </div>

      <div
        style={{
          position: "absolute",
          bottom: 64,
          right: 90,
          fontFamily: FONTS.mono,
          fontSize: 19,
          color: RISO.chalkMuted,
        }}
      >
        Deps Snapshot warm · Copy-on-write per Worktree
      </div>
    </AbsoluteFill>
  );
};

/** Plate 3 (288..365f / 12.0..15.2s @ 24fps): Precision Caliper exit 124 Guard */
const PlateGuard: React.FC = () => {
  const frame = useCurrentFrame();

  const wipePct = interpolate(frame, [0, 10], [100, 0], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
    easing: Easing.bezier(0.16, 1, 0.3, 1),
  });

  const zoom = interpolate(frame, [0, 77], [1.0, 1.03], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
  });

  // Precision double-latch stamp locks in at f=20 (12.83s global)
  const stamped = frame >= 20;
  const stampScale = interpolate(frame, [20, 29], [1.14, 1], {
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
        overflow: "hidden",
        clipPath: `inset(0% 0% ${wipePct}% 0%)`,
      }}
    >
      <div
        style={{
          position: "absolute",
          inset: 0,
          transform: `scale(${zoom})`,
        }}
      >
        <Img
          src={staticFile("plates/riso-plate-3-guard.png")}
          style={{ width: "100%", height: "100%", objectFit: "cover" }}
        />
      </div>

      <RegistrationMarks stroke="rgba(16, 19, 25, 0.24)" />

      <div
        style={{
          position: "absolute",
          top: 72,
          left: 88,
          display: "flex",
          alignItems: "center",
          gap: 16,
        }}
      >
        <BrandMark size={42} theme="light" />
        <span
          style={{ fontSize: 34, fontWeight: 700, letterSpacing: "-0.03em" }}
        >
          offrig
        </span>
      </div>

      {/* Left open-paper guarded Write-back proof */}
      <div
        style={{
          position: "absolute",
          top: 256,
          left: 88,
          maxWidth: 640,
          display: "flex",
          flexDirection: "column",
          gap: 26,
        }}
      >
        <h2
          style={{
            margin: 0,
            fontSize: 68,
            fontWeight: 700,
            letterSpacing: "-0.034em",
            lineHeight: 1.04,
          }}
        >
          Never overwrites
          <br />
          <span style={{ color: RISO.cobalt }}>local edits.</span>
        </h2>

        <p
          style={{
            margin: 0,
            fontSize: 25,
            lineHeight: 1.46,
            color: RISO.inkMuted,
            maxWidth: "30ch",
          }}
        >
          If you edit a synced file mid-Run, Write-back halts cleanly before touching your disk.
        </p>

        {stamped && (
          <div
            style={{
              marginTop: 8,
              padding: "24px 30px",
              backgroundColor: RISO.coralBright,
              color: RISO.ink,
              border: `2px solid ${RISO.ink}`,
              borderRadius: 6,
              scale: stampScale,
              width: "fit-content",
            }}
          >
            <div
              style={{
                fontFamily: FONTS.mono,
                fontSize: 58,
                fontWeight: 600,
                letterSpacing: "-0.034em",
                lineHeight: 0.96,
              }}
            >
              exit 124
            </div>
            <div
              style={{
                marginTop: 10,
                fontFamily: FONTS.mono,
                fontSize: 19,
                fontWeight: 600,
              }}
            >
              Write-back aborted · Local Worktree untouched
            </div>
          </div>
        )}
      </div>
    </AbsoluteFill>
  );
};

export const OffrigRisoFilm: React.FC = () => {
  const { delayRender, continueRender, cancelRender } = useDelayRender();
  const [handle] = useState(() => delayRender("Loading OffrigRisoFilm fonts"));

  useEffect(() => {
    ensureFontsLoaded()
      .then(() => continueRender(handle))
      .catch((err) => cancelRender(err));
  }, [handle, continueRender, cancelRender]);

  return (
    <AbsoluteFill style={{ backgroundColor: RISO.paper }}>
      <Audio src={staticFile("audio/riso-film.wav")} volume={0.94} />

      <Sequence name="Plate 1: Thermal Strain" durationInFrames={108}>
        <PlateHeat />
      </Sequence>

      <Sequence name="Plate 2: Offload Strata" from={108} durationInFrames={180}>
        <PlateArchitecture />
      </Sequence>

      <Sequence name="Plate 3: Exit 124 Guard" from={288} durationInFrames={77}>
        <PlateGuard />
      </Sequence>

      <Sequence name="Plate 4: Cobalt Close" from={365} durationInFrames={67}>
        <ClosingPlate
          headlineTop="Offload compute."
          headlineBottom="Keep your Worktree."
          primaryCmd="curl -fsSL https://offrig.dev/install.sh | bash"
          secondaryCmd="brew install spiritledsoftware/tap/offrig  ·  cargo install --locked offrig"
        />
      </Sequence>
    </AbsoluteFill>
  );
};
