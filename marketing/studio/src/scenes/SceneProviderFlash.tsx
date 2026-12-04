import {
  AbsoluteFill,
  Easing,
  interpolate,
  useCurrentFrame,
} from "remotion";
import { FONTS, RISO } from "../theme";

const PROVIDERS = [
  {
    slug: "LOCAL",
    sub: "Docker · OrbStack · Podman",
    cmd: "offrig rig add local --provider local",
    accent: RISO.cobaltDark,
  },
  {
    slug: "SSH",
    sub: "Your Linux Box · Tailscale",
    cmd: "offrig rig add box --provider ssh --host dev@box.ts.net",
    accent: RISO.coralDark,
  },
  {
    slug: "CLOUDFLARE",
    sub: "Self-Hosted Containers Gateway",
    cmd: "offrig rig deploy edge --provider cloudflare",
    accent: RISO.cobaltDark,
  },
  {
    slug: "MODAL",
    sub: "Serverless CPU · GPU · KVM",
    cmd: "offrig rig add modal --provider modal",
    accent: RISO.coralDark,
  },
  {
    slug: "E2B",
    sub: "Hosted & BYOC Firecracker MicroVMs",
    cmd: "offrig rig add e2b --provider e2b",
    accent: RISO.cobaltDark,
  },
  {
    slug: "DAYTONA",
    sub: "Managed Cloud Sandboxes",
    cmd: "offrig rig add cloud --provider daytona",
    accent: RISO.coralDark,
  },
  {
    slug: "BOAT",
    sub: "KVM MicroVMs + Isolated SSH",
    cmd: "offrig rig add vm --provider boat",
    accent: RISO.cobaltDark,
  },
  {
    slug: "SPRITES",
    sub: "Fly Scale-to-Zero Firecracker VMs",
    cmd: "offrig rig add sprites --provider sprites",
    accent: RISO.coralDark,
  },
] as const;

export const SceneProviderFlash: React.FC<{ readonly compact?: boolean }> = ({
  compact = false,
}) => {
  const frame = useCurrentFrame();

  // Master opens with 30-frame punchline on steady dark-stock canvas
  const reelStart = compact ? 0 : 30;

  if (frame < reelStart) {
    const isSecond = frame >= 15;
    const f = isSecond ? frame - 15 : frame;
    const scale = interpolate(f, [0, 7], [1.12, 1], {
      extrapolateLeft: "clamp",
      extrapolateRight: "clamp",
      easing: Easing.bezier(0.16, 1, 0.3, 1),
      output: "perceptual-scale",
    });

    return (
      <AbsoluteFill
        style={{
          backgroundColor: RISO.paperDark,
          color: RISO.chalk,
          fontFamily: FONTS.sans,
          alignItems: "center",
          justifyContent: "center",
          textAlign: "center",
          padding: "0 100px",
        }}
      >
        <div
          style={{
            fontSize: 158,
            fontWeight: 700,
            letterSpacing: "-0.04em",
            lineHeight: 0.98,
            scale,
          }}
        >
          {isSecond ? (
            <>
              BRING YOUR OWN
              <br />
              <span style={{ color: RISO.cobaltDark }}>COMPUTE.</span>
            </>
          ) : (
            <>
              ZERO CONTROL
              <br />
              <span style={{ color: RISO.coralDark }}>PLANE.</span>
            </>
          )}
        </div>
      </AbsoluteFill>
    );
  }

  // Steady dark-stock kinetic Provider reel (no full-screen luminance strobing)
  const reelFrame = frame - reelStart;
  const totalReelFrames = compact ? 60 : 90;
  const perProvider = totalReelFrames / PROVIDERS.length;
  const idx = Math.min(
    PROVIDERS.length - 1,
    Math.floor(reelFrame / perProvider),
  );
  const localF = reelFrame - idx * perProvider;
  const p = PROVIDERS[idx];

  const slideY = interpolate(localF, [0, 4], [28, 0], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
    easing: Easing.bezier(0.16, 1, 0.3, 1),
  });
  const op = interpolate(localF, [0, 3], [0.45, 1], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
  });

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
      {/* Top Bar + Quiet Provider Strip */}
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          fontFamily: FONTS.mono,
          fontSize: 24,
          fontWeight: 600,
        }}
      >
        <span style={{ color: RISO.inkMutedDark }}>
          ONE CLI · EVERY PROVIDER
        </span>
        <div style={{ display: "flex", gap: 14, alignItems: "center" }}>
          {PROVIDERS.map((item, i) => (
            <span
              key={item.slug}
              style={{
                padding: "6px 12px",
                borderRadius: 4,
                fontSize: 18,
                backgroundColor:
                  i === idx ? p.accent : RISO.surfaceAltDark,
                color: i === idx ? RISO.ink : RISO.inkMutedDark,
              }}
            >
              {item.slug.toLowerCase()}
            </span>
          ))}
        </div>
      </div>

      {/* Center Kinetic Provider Callout */}
      <div style={{ translate: `0px ${slideY}px`, opacity: op }}>
        <div
          style={{
            display: "inline-flex",
            alignItems: "center",
            gap: 24,
          }}
        >
          <span
            style={{
              width: 22,
              height: 144,
              backgroundColor: p.accent,
              transform: "skewX(-18deg)",
              display: "inline-block",
              flexShrink: 0,
            }}
          />
          <div
            style={{
              fontFamily: FONTS.mono,
              fontSize: 196,
              fontWeight: 600,
              letterSpacing: "-0.05em",
              lineHeight: 0.92,
              color: RISO.chalk,
            }}
          >
            {p.slug}
          </div>
        </div>
        <div
          style={{
            marginTop: 26,
            paddingLeft: 46,
            fontSize: 52,
            fontWeight: 700,
            letterSpacing: "-0.024em",
            color: RISO.inkMutedDark,
          }}
        >
          {p.sub}
        </div>
      </div>

      {/* Bottom Setup Command */}
      <div
        style={{
          paddingTop: 24,
          borderTop: `1.5px solid ${RISO.ruleDark}`,
          fontFamily: FONTS.mono,
          fontSize: 28,
          fontWeight: 600,
          color: RISO.chalk,
        }}
      >
        <span style={{ color: p.accent }}>$ </span>
        {p.cmd}
      </div>
    </AbsoluteFill>
  );
};
