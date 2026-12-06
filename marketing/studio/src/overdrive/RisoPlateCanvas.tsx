import { useEffect, useRef } from "react";
import { RISO } from "../theme";

export type PlateStock = "paper" | "dark" | "cobalt";

interface RisoPlateCanvasProps {
  readonly width?: number;
  readonly height?: number;
  readonly stock?: PlateStock;
  readonly halftone?: "none" | "corner" | "band";
  readonly showRegistration?: boolean;
  readonly seed?: number;
}

const STOCK_BG: Record<PlateStock, string> = {
  paper: RISO.paper,
  dark: RISO.paperDark,
  cobalt: RISO.cobaltField,
};

const STOCK_RULE: Record<PlateStock, string> = {
  paper: "rgba(16, 19, 25, 0.16)",
  dark: "rgba(244, 246, 249, 0.14)",
  cobalt: "rgba(248, 249, 252, 0.24)",
};

const STOCK_DOT: Record<PlateStock, string> = {
  paper: "rgba(27, 77, 255, 0.085)",
  dark: "rgba(108, 148, 255, 0.085)",
  cobalt: "rgba(20, 27, 82, 0.32)",
};

function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/**
 * Deterministic Risograph Scientific Plate canvas background:
 * - Authentic angled 15-degree risograph halftone screen in corner/band zones
 * - Subtle cotton paper fiber speckles (seeded, zero frame-to-frame flicker)
 * - Japanese scientific print crop & registration marks along margins
 */
export const RisoPlateCanvas: React.FC<RisoPlateCanvasProps> = ({
  width = 1920,
  height = 1080,
  stock = "paper",
  halftone = "corner",
  showRegistration = true,
  seed = 101,
}) => {
  const ref = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    const canvas = ref.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    ctx.clearRect(0, 0, width, height);
    ctx.fillStyle = STOCK_BG[stock];
    ctx.fillRect(0, 0, width, height);

    // 1. Subtle deterministic paper-stock fiber speckling
    const rng = mulberry32(seed);
    const fiberCount = Math.floor((width * height) / 4200);
    ctx.fillStyle =
      stock === "paper"
        ? "rgba(16, 19, 25, 0.028)"
        : stock === "dark"
          ? "rgba(244, 246, 249, 0.022)"
          : "rgba(248, 249, 252, 0.032)";
    for (let i = 0; i < fiberCount; i++) {
      const x = rng() * width;
      const y = rng() * height;
      const w = rng() < 0.7 ? 1.5 : 3.2;
      const h = rng() < 0.7 ? 1.5 : 1.0;
      ctx.fillRect(x, y, w, h);
    }

    // 2. Authentic 15-degree rotated risograph halftone dot screen
    if (halftone !== "none") {
      ctx.save();
      ctx.fillStyle = STOCK_DOT[stock];
      const angle = (15 * Math.PI) / 180;
      const cos = Math.cos(angle);
      const sin = Math.sin(angle);
      const spacing = 14;
      const diag = Math.hypot(width, height);
      const cx = width / 2;
      const cy = height / 2;

      for (let gx = -diag / 2; gx <= diag / 2; gx += spacing) {
        for (let gy = -diag / 2; gy <= diag / 2; gy += spacing) {
          const px = cx + gx * cos - gy * sin;
          const py = cy + gx * sin + gy * cos;
          if (px < -10 || px > width + 10 || py < -10 || py > height + 10) {
            continue;
          }

          let weight = 0;
          if (halftone === "corner") {
            const nx = px / width;
            const ny = py / height;
            const dTopRight = Math.hypot(1 - nx, ny);
            weight = Math.max(0, 1 - dTopRight * 1.85);
          } else if (halftone === "band") {
            const ny = py / height;
            weight = Math.max(0, 1 - Math.abs(ny - 0.86) * 4.5);
          }

          if (weight > 0.08) {
            const r = 1.1 + weight * 2.4;
            ctx.beginPath();
            ctx.arc(px, py, r, 0, Math.PI * 2);
            ctx.fill();
          }
        }
      }
      ctx.restore();
    }

    // 3. Scientific print registration marks & margin hairlines
    if (showRegistration) {
      const m = 34;
      ctx.strokeStyle = STOCK_RULE[stock];
      ctx.lineWidth = 1;

      const corners: readonly [number, number][] = [
        [m, m],
        [width - m, m],
        [m, height - m],
        [width - m, height - m],
      ];

      for (const [rx, ry] of corners) {
        ctx.beginPath();
        ctx.arc(rx, ry, 7, 0, Math.PI * 2);
        ctx.stroke();

        ctx.beginPath();
        ctx.moveTo(rx - 13, ry);
        ctx.lineTo(rx + 13, ry);
        ctx.moveTo(rx, ry - 13);
        ctx.lineTo(rx, ry + 13);
        ctx.stroke();
      }

      // Subtle ruler ticks on top and bottom margins
      ctx.beginPath();
      for (let x = 160; x <= width - 160; x += 120) {
        const tickLen = x % 360 === 0 ? 10 : 5;
        ctx.moveTo(x, 18);
        ctx.lineTo(x, 18 + tickLen);
        ctx.moveTo(x, height - 18);
        ctx.lineTo(x, height - 18 - tickLen);
      }
      ctx.stroke();
    }
  }, [width, height, stock, halftone, showRegistration, seed]);

  return (
    <canvas
      ref={ref}
      width={width}
      height={height}
      style={{
        position: "absolute",
        inset: 0,
        width: "100%",
        height: "100%",
        display: "block",
        pointerEvents: "none",
      }}
    />
  );
};
