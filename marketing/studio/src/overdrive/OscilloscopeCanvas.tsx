import { useEffect, useRef } from "react";
import { useCurrentFrame } from "remotion";
import { RISO } from "../theme";

interface OscilloscopeCanvasProps {
  readonly width: number;
  readonly height: number;
  /** Local CPU 0..100 at any frame t */
  readonly localSeries: (t: number) => number;
  /** Optional Remote Sandbox CPU 0..100 at any frame t */
  readonly remoteSeries?: (t: number) => number;
  /** Optional horizontal spillover threshold 0..100 */
  readonly thresholdPct?: number;
  readonly theme?: "paper" | "dark";
  readonly windowFrames?: number;
  readonly startFrame?: number;
}

/**
 * Deterministic 60fps-smooth scientific oscilloscope plotting Local Laptop CPU
 * vs Remote Sandbox CPU with risograph two-ink discipline (cobalt + coral-vermilion).
 */
export const OscilloscopeCanvas: React.FC<OscilloscopeCanvasProps> = ({
  width,
  height,
  localSeries,
  remoteSeries,
  thresholdPct,
  theme = "dark",
  windowFrames = 140,
  startFrame = 0,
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

    const padX = 16;
    const padY = 14;
    const innerW = width - padX * 2;
    const innerH = height - padY * 2;

    // Crisp engineering reference grid (25%, 50%, 75%)
    ctx.strokeStyle =
      theme === "dark" ? "rgba(244, 246, 249, 0.1)" : "rgba(16, 19, 25, 0.1)";
    ctx.lineWidth = 1;
    for (const pct of [25, 50, 75]) {
      const y = padY + innerH * (1 - pct / 100);
      ctx.beginPath();
      ctx.moveTo(padX, y);
      ctx.lineTo(width - padX, y);
      ctx.stroke();
    }

    // Optional spillover threshold rule
    if (thresholdPct !== undefined) {
      const ty = padY + innerH * (1 - thresholdPct / 100);
      ctx.save();
      ctx.strokeStyle = theme === "dark" ? RISO.coralDark : RISO.coralLink;
      ctx.lineWidth = 1.5;
      ctx.setLineDash([7, 5]);
      ctx.beginPath();
      ctx.moveTo(padX, ty);
      ctx.lineTo(width - padX, ty);
      ctx.stroke();
      ctx.setLineDash([]);
      ctx.fillStyle = theme === "dark" ? RISO.coralDark : RISO.coralLink;
      ctx.font = '600 13px "JetBrains Mono", monospace';
      ctx.fillText(`spill threshold ${thresholdPct}%`, padX + 8, ty - 7);
      ctx.restore();
    }

    const sampleSteps = 120;
    const drawCurve = (
      fn: (t: number) => number,
      stroke: string,
      fill: string,
      lineWidth: number,
    ) => {
      ctx.save();
      ctx.beginPath();
      let lastX = padX;
      let lastY = padY + innerH;

      for (let i = 0; i <= sampleSteps; i++) {
        const frac = i / sampleSteps;
        const sampleT = Math.max(0, f - (1 - frac) * windowFrames);
        const val = Math.max(0, Math.min(100, fn(sampleT)));
        const x = padX + frac * innerW;
        const y = padY + innerH * (1 - val / 100);
        if (i === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
        lastX = x;
        lastY = y;
      }

      ctx.strokeStyle = stroke;
      ctx.lineWidth = lineWidth;
      ctx.lineJoin = "round";
      ctx.stroke();

      // Subtle flat-print tint under curve
      ctx.lineTo(lastX, padY + innerH);
      ctx.lineTo(padX, padY + innerH);
      ctx.closePath();
      ctx.fillStyle = fill;
      ctx.fill();

      // Active sample bead at right edge
      ctx.fillStyle = stroke;
      ctx.beginPath();
      ctx.arc(lastX, lastY, 4.5, 0, Math.PI * 2);
      ctx.fill();
      ctx.restore();
    };

    if (remoteSeries) {
      drawCurve(
        remoteSeries,
        theme === "dark" ? RISO.cobaltDark : RISO.cobalt,
        theme === "dark"
          ? "rgba(108, 148, 255, 0.14)"
          : "rgba(27, 77, 255, 0.10)",
        2.5,
      );
    }

    const currentLocal = localSeries(f);
    const localHot =
      thresholdPct !== undefined
        ? currentLocal >= thresholdPct
        : currentLocal >= 75;
    drawCurve(
      localSeries,
      localHot
        ? RISO.coralBright
        : theme === "dark"
          ? RISO.chalk
          : RISO.ink,
      localHot
        ? "rgba(255, 79, 56, 0.16)"
        : theme === "dark"
          ? "rgba(248, 249, 252, 0.08)"
          : "rgba(16, 19, 25, 0.06)",
      3,
    );
  }, [
    width,
    height,
    f,
    localSeries,
    remoteSeries,
    thresholdPct,
    theme,
    windowFrames,
  ]);

  return (
    <canvas
      ref={ref}
      width={width}
      height={height}
      style={{
        width: "100%",
        height,
        display: "block",
      }}
    />
  );
};
