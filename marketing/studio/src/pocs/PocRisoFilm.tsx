import { useEffect, useState } from "react";
import { AbsoluteFill, Img, staticFile, useDelayRender } from "remotion";
import { BrandMark } from "../components/BrandMark";
import { ensureFontsLoaded } from "../fonts";
import { FONTS, RISO } from "../theme";

/**
 * PoC 3 — Direction 3: Living Editorial Risograph Film
 * Bespoke illustrator-grade 16:9 widescreen Japanese two-ink Risograph artwork
 * composited with editorial stop-motion print framing, aligned vector callouts,
 * and crisp typography matching offrig.dev's DESIGN.md world.
 */
export const PocRisoFilm: React.FC = () => {
  const { delayRender, continueRender, cancelRender } = useDelayRender();
  const [handle] = useState(() => delayRender("Loading PocRisoFilm fonts"));

  useEffect(() => {
    ensureFontsLoaded()
      .then(() => continueRender(handle))
      .catch((err) => cancelRender(err));
  }, [handle, continueRender, cancelRender]);

  return (
    <AbsoluteFill
      style={{
        backgroundColor: RISO.cobaltFieldDark,
        color: RISO.chalk,
        fontFamily: FONTS.sans,
        overflow: "hidden",
      }}
    >
      {/* Bespoke generated 16:9 museum-grade Risograph illustration plate */}
      <Img
        src={staticFile("plates/poc3-riso-plate.png")}
        style={{
          position: "absolute",
          inset: 0,
          width: "100%",
          height: "100%",
          objectFit: "cover",
        }}
      />

      {/* Scientific print registration marks & pixel-aligned schematic overlays */}
      <svg
        width={1920}
        height={1080}
        viewBox="0 0 1920 1080"
        style={{ position: "absolute", inset: 0, pointerEvents: "none" }}
      >
        {[
          [42, 42],
          [1878, 42],
          [42, 1038],
          [1878, 1038],
        ].map(([cx, cy]) => (
          <g
            key={`${cx}-${cy}`}
            stroke="rgba(248, 249, 252, 0.34)"
            strokeWidth={1.2}
            fill="none"
          >
            <circle cx={cx} cy={cy} r={8} />
            <line x1={cx - 15} y1={cy} x2={cx + 15} y2={cy} />
            <line x1={cx} y1={cy - 15} x2={cx} y2={cy + 15} />
          </g>
        ))}

        {/* Editorial vector leader callouts pinned directly to the illustrated nodes */}
        <g fontFamily={FONTS.mono} fontSize={18} fontWeight={600}>
          {/* Rightmost microVM node active pulse */}
          <circle cx={1490} cy={286} r={5.5} fill={RISO.coralBright} />
          <circle
            cx={1490}
            cy={286}
            r={16}
            fill="none"
            stroke={RISO.coralBright}
            strokeWidth={1.6}
            opacity={0.78}
          />
          <line
            x1={1506}
            y1={286}
            x2={1586}
            y2={286}
            stroke="rgba(248,249,252,0.58)"
            strokeWidth={1.25}
          />
          <text x={1598} y={292} fill={RISO.chalk}>
            Sandbox · instavm
          </text>

          {/* Leader callout anchored directly to the sweeping coral Write-back return arc */}
          <circle cx={1354} cy={796} r={5} fill={RISO.coralBright} />
          <line
            x1={1360}
            y1={796}
            x2={1470}
            y2={796}
            stroke="rgba(255, 118, 96, 0.72)"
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
            Write-back · exit 124 guard
          </text>
        </g>
      </svg>

      {/* Top-left crisp editorial brand lockup */}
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
          style={{
            fontSize: 36,
            fontWeight: 700,
            letterSpacing: "-0.03em",
            color: RISO.chalk,
          }}
        >
          offrig
        </span>
      </div>

      {/* Upper-left headline tucked cleanly in open midnight-cobalt sky above laptop */}
      <div
        style={{
          position: "absolute",
          top: 158,
          left: 88,
          display: "flex",
          flexDirection: "column",
          gap: 16,
        }}
      >
        <h1
          style={{
            margin: 0,
            fontSize: 58,
            fontWeight: 700,
            letterSpacing: "-0.032em",
            lineHeight: 1.06,
            color: RISO.chalk,
          }}
        >
          Offload compute.
          <br />
          Keep your Worktree.
        </h1>
        <div
          style={{
            fontFamily: FONTS.mono,
            fontSize: 20,
            color: RISO.chalkMuted,
          }}
        >
          <span style={{ color: RISO.coralDark }}>$ </span>
          offrig cargo test --workspace
        </div>
      </div>

      {/* Bottom-right quiet print register (zero overlap with illustrated laptop) */}
      <div
        style={{
          position: "absolute",
          bottom: 66,
          right: 92,
          fontFamily: FONTS.mono,
          fontSize: 19,
          color: RISO.chalkMuted,
        }}
      >
        offrig.dev · MIT open source · Zero control plane
      </div>
    </AbsoluteFill>
  );
};
