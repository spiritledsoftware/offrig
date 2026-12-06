import { useEffect, useRef } from "react";
import { Easing, interpolate, useCurrentFrame } from "remotion";
import { RISO } from "../theme";

interface IsoStrataCanvasProps {
  readonly width?: number;
  readonly height?: number;
  readonly startFrame?: number;
  readonly sandboxLabels?: readonly [string, string, string];
  readonly theme?: "cobalt" | "dark";
  readonly showProviderBadge?: string;
}

interface Vec3 {
  readonly x: number;
  readonly y: number;
  readonly z: number;
}

function projectIso(
  p: Vec3,
  yawRad: number,
  pitchRad: number,
  cx: number,
  cy: number,
  scale: number,
): { readonly x: number; readonly y: number } {
  const cosY = Math.cos(yawRad);
  const sinY = Math.sin(yawRad);
  const rx = p.x * cosY - p.y * sinY;
  const ry = p.x * sinY + p.y * cosY;

  const cosP = Math.cos(pitchRad);
  const sinP = Math.sin(pitchRad);

  const sx = rx * scale;
  const sy = (ry * sinP - p.z * cosP) * scale;
  return { x: cx + sx, y: cy + sy };
}

function drawPoly(
  ctx: CanvasRenderingContext2D,
  pts: readonly { readonly x: number; readonly y: number }[],
  fill: string,
  stroke?: string,
  lineWidth = 2,
): void {
  ctx.beginPath();
  pts.forEach((pt, idx) => {
    if (idx === 0) ctx.moveTo(pt.x, pt.y);
    else ctx.lineTo(pt.x, pt.y);
  });
  ctx.closePath();
  ctx.fillStyle = fill;
  ctx.fill();
  if (stroke) {
    ctx.strokeStyle = stroke;
    ctx.lineWidth = lineWidth;
    ctx.lineJoin = "miter";
    ctx.stroke();
  }
}

interface SlabParams {
  readonly cx: number;
  readonly cy: number;
  readonly z: number;
  readonly w: number;
  readonly d: number;
  readonly h: number;
  readonly topFill: string;
  readonly leftFill: string;
  readonly rightFill: string;
  readonly stroke: string;
  readonly halftoneTop?: boolean;
  readonly overprintBand?: boolean;
  readonly label?: string;
  readonly subLabel?: string;
  readonly labelColor?: string;
}

function drawExtrudedSlab(
  ctx: CanvasRenderingContext2D,
  s: SlabParams,
  yaw: number,
  pitch: number,
  originX: number,
  originY: number,
  scale: number,
): void {
  const hw = s.w / 2;
  const hd = s.d / 2;
  const z0 = s.z;
  const z1 = s.z + s.h;

  const proj = (x: number, y: number, z: number) =>
    projectIso({ x, y, z }, yaw, pitch, originX, originY, scale);

  // Top face corners (counter-clockwise looking down)
  const t0 = proj(s.cx - hw, s.cy - hd, z1);
  const t1 = proj(s.cx + hw, s.cy - hd, z1);
  const t2 = proj(s.cx + hw, s.cy + hd, z1);
  const t3 = proj(s.cx - hw, s.cy + hd, z1);

  // Bottom face corners
  const b1 = proj(s.cx + hw, s.cy - hd, z0);
  const b2 = proj(s.cx + hw, s.cy + hd, z0);
  const b3 = proj(s.cx - hw, s.cy + hd, z0);

  // Front-left face (y = cy + hd)
  drawPoly(ctx, [t3, t2, b2, b3], s.leftFill, s.stroke, 2);
  // Front-right face (x = cx + hw)
  drawPoly(ctx, [t2, t1, b1, b2], s.rightFill, s.stroke, 2);
  // Top face
  drawPoly(ctx, [t0, t1, t2, t3], s.topFill, s.stroke, 2.2);

  // Authentic risograph halftone dot screen clipped to top face
  if (s.halftoneTop) {
    ctx.save();
    ctx.beginPath();
    ctx.moveTo(t0.x, t0.y);
    ctx.lineTo(t1.x, t1.y);
    ctx.lineTo(t2.x, t2.y);
    ctx.lineTo(t3.x, t3.y);
    ctx.closePath();
    ctx.clip();

    const minX = Math.min(t0.x, t1.x, t2.x, t3.x);
    const maxX = Math.max(t0.x, t1.x, t2.x, t3.x);
    const minY = Math.min(t0.y, t1.y, t2.y, t3.y);
    const maxY = Math.max(t0.y, t1.y, t2.y, t3.y);

    ctx.fillStyle = "rgba(20, 27, 82, 0.28)";
    for (let x = minX; x <= maxX; x += 10) {
      for (let y = minY; y <= maxY; y += 10) {
        ctx.beginPath();
        ctx.arc(x, y, 1.7, 0, Math.PI * 2);
        ctx.fill();
      }
    }
    ctx.restore();
  }

  // Overprint indigo ink register band across the front edge of Deps Snapshot
  if (s.overprintBand) {
    const bandT0 = proj(s.cx - hw, s.cy + hd * 0.25, z1);
    const bandT1 = proj(s.cx + hw, s.cy + hd * 0.25, z1);
    drawPoly(ctx, [bandT0, bandT1, t2, t3], RISO.overprint, undefined, 0);
  }

  // Crisp engineering callout centered on the top face
  if (s.label) {
    const center = proj(s.cx, s.cy, z1);
    ctx.save();
    ctx.translate(center.x, center.y);
    ctx.fillStyle = s.labelColor ?? RISO.chalk;
    ctx.font = '600 20px "JetBrains Mono", monospace';
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.fillText(s.label, 0, s.subLabel ? -11 : 0);
    if (s.subLabel) {
      ctx.font = '400 15px "JetBrains Mono", monospace';
      ctx.globalAlpha = 0.85;
      ctx.fillText(s.subLabel, 0, 13);
    }
    ctx.restore();
  }
}

/**
 * True orthographic 3D extruded isometric Risograph Strata Canvas:
 * Renders Base Snapshot -> Deps Snapshot -> 3 parallel forked coral Sandboxes
 * with real 3D geometry, depth sorting, halftone dot screening, and CoW fork traces.
 */
export const IsoStrataCanvas: React.FC<IsoStrataCanvasProps> = ({
  width = 1040,
  height = 820,
  startFrame = 0,
  sandboxLabels = ["main", "feat/auth", "fix/sync"],
  theme = "cobalt",
  showProviderBadge,
}) => {
  const frame = useCurrentFrame();
  const ref = useRef<HTMLCanvasElement | null>(null);
  const f = Math.max(0, frame - startFrame);

  useEffect(() => {
    const canvas = ref.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    ctx.clearRect(0, 0, width, height);

    const originX = width * 0.43;
    const originY = height * 0.60;
    const scale = Math.min(width, height) * 0.00205;

    // Gentle deterministic orthographic camera orbit
    const yaw = interpolate(f, [0, 260], [-0.74, -0.58], {
      extrapolateLeft: "clamp",
      extrapolateRight: "clamp",
    });
    const pitch = 0.62;

    // Animated slab drops & copy-on-write fork expansion
    const baseZ = interpolate(f, [0, 22], [-120, 0], {
      extrapolateLeft: "clamp",
      extrapolateRight: "clamp",
      easing: Easing.bezier(0.16, 1, 0.3, 1),
    });
    const baseOp = interpolate(f, [0, 10], [0, 1], {
      extrapolateLeft: "clamp",
      extrapolateRight: "clamp",
    });

    const depsZ = interpolate(f, [22, 46], [200, 56], {
      extrapolateLeft: "clamp",
      extrapolateRight: "clamp",
      easing: Easing.bezier(0.16, 1, 0.3, 1),
    });
    const depsOp = interpolate(f, [22, 32], [0, 1], {
      extrapolateLeft: "clamp",
      extrapolateRight: "clamp",
    });

    const forkT = interpolate(f, [52, 92], [0, 1], {
      extrapolateLeft: "clamp",
      extrapolateRight: "clamp",
      easing: Easing.bezier(0.16, 1, 0.3, 1),
    });
    const sbOp = interpolate(f, [50, 62], [0, 1], {
      extrapolateLeft: "clamp",
      extrapolateRight: "clamp",
    });

    // Subtle ground drafting ellipse & isometric axis guides
    const proj = (x: number, y: number, z: number) =>
      projectIso({ x, y, z }, yaw, pitch, originX, originY, scale);

    ctx.save();
    ctx.strokeStyle =
      theme === "cobalt"
        ? "rgba(248, 249, 252, 0.22)"
        : "rgba(108, 148, 255, 0.22)";
    ctx.lineWidth = 1.25;
    ctx.setLineDash([5, 6]);
    const ax0 = proj(-260, 0, 0);
    const ax1 = proj(260, 0, 0);
    const ay0 = proj(0, -260, 0);
    const ay1 = proj(0, 260, 0);
    ctx.beginPath();
    ctx.moveTo(ax0.x, ax0.y);
    ctx.lineTo(ax1.x, ax1.y);
    ctx.moveTo(ay0.x, ay0.y);
    ctx.lineTo(ay1.x, ay1.y);
    ctx.stroke();
    ctx.setLineDash([]);
    ctx.restore();

    // 1. Base Snapshot Slab (bottom)
    if (baseOp > 0.01) {
      ctx.save();
      ctx.globalAlpha = baseOp;
      drawExtrudedSlab(
        ctx,
        {
          cx: 0,
          cy: 0,
          z: baseZ,
          w: 290,
          d: 290,
          h: 28,
          topFill: theme === "cobalt" ? "#142c8a" : "#1a2238",
          leftFill: "#0d1a52",
          rightFill: "#09133d",
          stroke: RISO.chalk,
        },
        yaw,
        pitch,
        originX,
        originY,
        scale,
      );
      ctx.restore();
    }

    // 2. Deps Snapshot Slab (middle, overprint indigo)
    if (depsOp > 0.01) {
      ctx.save();
      ctx.globalAlpha = depsOp;
      drawExtrudedSlab(
        ctx,
        {
          cx: 0,
          cy: 0,
          z: depsZ,
          w: 270,
          d: 270,
          h: 32,
          topFill: RISO.overprint,
          leftFill: "#0f1540",
          rightFill: "#0b1033",
          stroke: RISO.chalk,
          overprintBand: true,
        },
        yaw,
        pitch,
        originX,
        originY,
        scale,
      );
      ctx.restore();
    }

    // Scientific-plate leader callouts for Base & Deps Snapshots (zero overlap with fork lines)
    const drawLeader = (
      anchor: { readonly x: number; readonly y: number },
      elbowX: number,
      elbowY: number,
      endX: number,
      align: "left" | "right",
      title: string,
      sub: string,
      alpha: number,
    ) => {
      if (alpha <= 0.02) return;
      ctx.save();
      ctx.globalAlpha = alpha;
      ctx.strokeStyle = RISO.chalk;
      ctx.lineWidth = 1.6;
      ctx.beginPath();
      ctx.moveTo(anchor.x, anchor.y);
      ctx.lineTo(elbowX, elbowY);
      ctx.lineTo(endX, elbowY);
      ctx.stroke();

      ctx.fillStyle = RISO.chalk;
      ctx.beginPath();
      ctx.arc(anchor.x, anchor.y, 4, 0, Math.PI * 2);
      ctx.fill();

      const textX = align === "right" ? endX - 12 : endX + 12;
      ctx.textAlign = align;
      ctx.textBaseline = "middle";
      ctx.font = '600 19px "JetBrains Mono", monospace';
      ctx.fillText(title, textX, elbowY - 9);
      ctx.font = '400 15px "JetBrains Mono", monospace';
      ctx.fillStyle = RISO.chalkMuted;
      ctx.fillText(sub, textX, elbowY + 13);
      ctx.restore();
    };

    const baseCorner = proj(-145, 145, baseZ + 14);
    drawLeader(
      baseCorner,
      baseCorner.x - 36,
      baseCorner.y + 42,
      baseCorner.x - 74,
      "right",
      "Base Snapshot",
      "OS + mise.toml",
      baseOp,
    );

    const depsCorner = proj(135, 135, depsZ + 16);
    drawLeader(
      depsCorner,
      depsCorner.x + 28,
      depsCorner.y + 42,
      depsCorner.x + 58,
      "left",
      "Deps Snapshot",
      "target/ · node_modules/",
      depsOp,
    );

    // 3. Copy-on-Write vertical fork risers + 3 Parallel Coral Sandboxes
    if (sbOp > 0.01) {
      const sbCoords: readonly {
        readonly name: string;
        readonly cx: number;
        readonly cy: number;
        readonly z: number;
      }[] = [
        {
          name: sandboxLabels[0],
          cx: -145 * forkT,
          cy: -120 * forkT,
          z: 122 + 26 * forkT,
        },
        {
          name: sandboxLabels[1],
          cx: 15 * forkT,
          cy: 5 * forkT,
          z: 144 + 34 * forkT,
        },
        {
          name: sandboxLabels[2],
          cx: 165 * forkT,
          cy: 125 * forkT,
          z: 122 + 26 * forkT,
        },
      ];

      // Draw crisp chalk copy-on-write trace lines from Deps top to each Sandbox bottom
      ctx.save();
      ctx.globalAlpha = sbOp * 0.9;
      ctx.strokeStyle = RISO.chalk;
      ctx.lineWidth = 2;
      const depsTop = proj(0, 0, depsZ + 32);
      for (const sb of sbCoords) {
        const sbBot = proj(sb.cx, sb.cy, sb.z);
        ctx.beginPath();
        ctx.moveTo(depsTop.x, depsTop.y);
        ctx.lineTo(sbBot.x, sbBot.y);
        ctx.stroke();

        // Crisp dot joint
        ctx.fillStyle = RISO.coralBright;
        ctx.beginPath();
        ctx.arc(sbBot.x, sbBot.y, 4.5, 0, Math.PI * 2);
        ctx.fill();
      }
      ctx.restore();

      // Depth-sort Sandboxes back-to-front by (cx + cy)
      const sorted = [...sbCoords].sort((a, b) => a.cx + a.cy - (b.cx + b.cy));

      ctx.save();
      ctx.globalAlpha = sbOp;
      for (const sb of sorted) {
        drawExtrudedSlab(
          ctx,
          {
            cx: sb.cx,
            cy: sb.cy,
            z: sb.z,
            w: 138,
            d: 138,
            h: 26,
            topFill: RISO.coralBright,
            leftFill: "#d93c26",
            rightFill: "#b52d1a",
            stroke: RISO.chalk,
            halftoneTop: true,
            label: sb.name,
            subLabel: showProviderBadge ?? "Sandbox",
            labelColor: RISO.ink,
          },
          yaw,
          pitch,
          originX,
          originY,
          scale,
        );
      }
      ctx.restore();
    }
  }, [width, height, f, sandboxLabels, theme, showProviderBadge]);

  return (
    <canvas
      ref={ref}
      width={width}
      height={height}
      style={{
        width,
        height,
        display: "block",
      }}
    />
  );
};
