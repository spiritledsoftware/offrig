import { Audio } from "@remotion/media";
import { useEffect, useRef, useState } from "react";
import {
  AbsoluteFill,
  Easing,
  interpolate,
  staticFile,
  useCurrentFrame,
  useDelayRender,
} from "remotion";
import { BrandMark } from "../components/BrandMark";
import { ensureFontsLoaded } from "../fonts";
import { FONTS, RISO } from "../theme";

const W = 1920;
const H = 1080;

// Exact BrandMark shear angle (dx/dy = 6.71 / 12.2 = 0.55 -> 0.55 / (16/9) ≈ 0.31 in UV space)
const BLADE_SLOPE = 0.31;
const BLADE_HALF_SLOPE = BLADE_SLOPE * 0.5;

function hermite(u: number, p0: number, p1: number, v0: number, v1: number): number {
  const u2 = u * u;
  const u3 = u2 * u;
  return (
    (2 * u3 - 3 * u2 + 1) * p0 +
    (u3 - 2 * u2 + u) * v0 +
    (-2 * u3 + 3 * u2) * p1 +
    (u3 - u2) * v1
  );
}

/**
 * C1-continuous photonic blade trajectory (no dead stop, exact match to gen_hero_audio.py):
 * - 0.00..1.75s: parked just off left bezel (-0.22) on obsidian-vermilion thermal pressure
 * - 1.75..3.10s: fast cleave (-0.22 -> 0.56), slicing Beat 1 directly into Beat 2
 * - 3.10..5.70s: steady live 55/45 split-screen glide (0.56 -> 0.66) with active bow-shock & caustics
 * - 5.70..7.60s: sweeping acceleration off right edge (0.66 -> 1.38) -> full laminar cobalt field
 */
function computeBladePos(timeS: number): number {
  if (timeS <= 1.75) return -0.22;
  if (timeS < 3.1) {
    const u = (timeS - 1.75) / 1.35;
    return hermite(u, -0.22, 0.56, 0.2 * 1.35, 0.0385 * 1.35);
  }
  if (timeS < 5.7) {
    const u = (timeS - 3.1) / 2.6;
    return 0.56 + 0.1 * u;
  }
  if (timeS < 7.6) {
    const u = (timeS - 5.7) / 1.9;
    return hermite(u, 0.66, 1.38, 0.0385 * 1.9, 0.24 * 1.9);
  }
  return 1.38;
}

const VERT_SRC = `#version 300 es
in vec2 a_pos;
out vec2 v_uv;
void main() {
  v_uv = a_pos * 0.5 + 0.5;
  gl_Position = vec4(a_pos, 0.0, 1.0);
}
`;

// Real-Time WebGL2 GLSL Optical Fluid Shader (Linear-Light Two-Ink Optics):
// - Sculptural obsidian-to-vermilion C1 ridge convection (zero sRGB brown mud)
// - Bow-shock meniscus compression ahead of the advancing photonic blade
// - Cylindrical glass prism refraction with Two-Ink bichromatic dispersion & crest-coupled caustics
// - Eddy-straightening laminar wake resolving into 3 parallax cobalt layers + travelling Run packets
const FRAG_SRC = `#version 300 es
precision highp float;

in vec2 v_uv;
out vec4 outColor;

uniform float u_time;
uniform float u_bladePos;
uniform float u_bladeGlow;
uniform vec2 u_res;
uniform vec4 u_focusZone;
uniform float u_loopDip;

float hash(vec2 p) {
  p = fract(p * vec2(123.34, 456.21));
  p += dot(p, p + 45.32);
  return fract(p.x * p.y);
}

float noise(vec2 p) {
  vec2 i = floor(p);
  vec2 f = fract(p);
  f = f * f * (3.0 - 2.0 * f);
  float a = hash(i);
  float b = hash(i + vec2(1.0, 0.0));
  float c = hash(i + vec2(0.0, 1.0));
  float d = hash(i + vec2(1.0, 1.0));
  return mix(mix(a, b, f.x), mix(c, d, f.x), f.y);
}

// Smooth sculptural FBM for deep laminar swells
float fbmSmooth(vec2 p) {
  float v = 0.0;
  float a = 0.54;
  mat2 rot = mat2(0.80, 0.60, -0.60, 0.80);
  for (int i = 0; i < 4; i++) {
    v += a * noise(p);
    p = rot * p * 1.92 + vec2(1.7, 9.2);
    a *= 0.48;
  }
  return v;
}

// C1-smooth ridge octave: crisp glowing convective filaments with zero high-freq grain
float ridgeSmooth(vec2 p) {
  float n = noise(p) * 2.0 - 1.0;
  return 1.0 - sqrt(n * n + 0.035);
}

float fbmConvect(vec2 p) {
  float v = 0.0;
  float a = 0.56;
  mat2 rot = mat2(0.80, 0.60, -0.60, 0.80);
  for (int i = 0; i < 4; i++) {
    float layer = mix(noise(p), ridgeSmooth(p), 0.58);
    v += a * layer;
    p = rot * p * 1.96 + vec2(1.7, 9.2);
    a *= 0.47;
  }
  return v;
}

// Returns vec4(height, fineRidge, qWarp.x, qWarp.y) so eddies can untangle cleanly behind the blade
vec4 thermalFieldData(vec2 p, float t) {
  vec2 q = vec2(
    fbmConvect(p * 0.90 + vec2(t * 0.14, -t * 0.34)),
    fbmConvect(p * 0.90 + vec2(4.8 - t * 0.12, 1.6 - t * 0.28))
  );
  vec2 r = vec2(
    fbmConvect(p * 1.18 + 2.20 * q + vec2(1.2, 6.4 + t * 0.20)),
    fbmConvect(p * 1.18 + 2.20 * q + vec2(7.1, 2.3 - t * 0.24))
  );
  float baseH = fbmConvect(p * 1.08 + 1.95 * r);
  float ridge = ridgeSmooth(p * 1.42 + 1.85 * r);
  float fineRidge = ridgeSmooth(p * 2.45 + 1.45 * r + vec2(0.0, -t * 0.18));
  float h = mix(baseH, ridge, 0.48);
  return vec4(h, fineRidge, q.x, q.y);
}

vec3 srgbToLin(vec3 c) {
  return pow(max(c, 0.0), vec3(2.2));
}

vec3 linToSrgb(vec3 c) {
  return pow(max(c, 0.0), vec3(1.0 / 2.2));
}

vec3 acesFilm(vec3 x) {
  const float a = 2.51;
  const float b = 0.03;
  const float c = 2.43;
  const float d = 0.59;
  const float e = 0.14;
  return clamp((x * (a * x + b)) / (x * (c * x + d) + e), 0.0, 1.0);
}

void main() {
  vec2 uv = v_uv;
  float aspectX = u_res.x / u_res.y;
  vec2 aspect = vec2(aspectX, 1.0);
  vec2 p = (uv - 0.5) * aspect * 1.85;

  // Forward-slash photonic blade matching the exact BrandMark shear angle (0.31 in UV space):
  // bladeCoord < 0 -> calm laminar cobalt wake (left)
  // bladeCoord > 0 -> boiling obsidian-vermilion convection (right)
  float slope = 0.31;
  float diagX = uv.x - (uv.y - 0.5) * slope;
  float bladeCoord = diagX - u_bladePos;
  float calmMask = 1.0 - smoothstep(-0.022, 0.024, bladeCoord);

  // Isotropic world-space normal (left -> right across blade) and upward tangent
  vec2 bladeN = normalize(vec2(1.0, -slope * aspectX));
  vec2 bladeT = normalize(vec2(slope * aspectX, 1.0));

  // 1. Bow-shock compression ahead of blade (plumes visibly pile up & shear upward)
  float bowWave = exp(-max(bladeCoord, 0.0) * 10.5)
                * smoothstep(-0.010, 0.022, bladeCoord)
                * u_bladeGlow;
  vec2 pTherm = p - bladeN * bowWave * 0.22 + bladeT * bowWave * 0.30;

  // 2. Beveled cylindrical glass prism refraction (normalized derivative of Gaussian profile)
  float sigma = 0.024;
  float xNorm = bladeCoord / sigma;
  float lensGrad = xNorm * exp(-0.5 * xNorm * xNorm) * 1.6487 * u_bladeGlow;

  // Strictly Two-Ink bichromatic refraction (Coral vs. Cobalt refractive index split)
  vec2 pRefractCoral  = pTherm - bladeN * lensGrad * 0.052;
  vec2 pRefractCobalt = p      - bladeN * lensGrad * 0.088;

  // Sample thermal convection + finite-difference surface normal
  float eps = 0.008;
  vec4 tData = thermalFieldData(pRefractCoral, u_time);
  float hT = tData.x;
  float fineVein = tData.y;
  vec2 qWarp = tData.zw;
  float hTx = thermalFieldData(pRefractCoral + vec2(eps, 0.0), u_time).x;
  float hTy = thermalFieldData(pRefractCoral + vec2(0.0, eps), u_time).x;
  vec3 normT = normalize(vec3((hT - hTx) * 24.0, (hT - hTy) * 24.0, 1.0));

  vec3 lightDir = normalize(vec3(-0.32, 0.64, 0.70));
  vec3 viewDir  = vec3(0.0, 0.0, 1.0);
  vec3 halfVec  = normalize(lightDir + viewDir);

  // Strict Two-Ink linear-light palette (DESIGN.md)
  vec3 linObsidian = srgbToLin(vec3(0.035, 0.043, 0.067)); // #090b11
  vec3 linPaperDk  = srgbToLin(vec3(0.067, 0.075, 0.094)); // #111318
  vec3 linIndigo   = srgbToLin(vec3(0.078, 0.106, 0.322)); // #141b52 overprint indigo
  vec3 linDeepNavy = srgbToLin(vec3(0.055, 0.141, 0.341)); // #0e2457
  vec3 linCobalt   = srgbToLin(vec3(0.055, 0.298, 0.961)); // #0e4cf5
  vec3 linElecBlue = srgbToLin(vec3(0.106, 0.302, 1.000)); // #1b4dff
  vec3 linSky      = srgbToLin(vec3(0.424, 0.580, 1.000)); // #6c94ff
  vec3 linChalk    = srgbToLin(vec3(0.957, 0.965, 0.976)); // #f4f6f9
  vec3 linRuby     = vec3(0.38, 0.016, 0.006);             // pure high-chroma crimson (zero brown)
  vec3 linCoral    = srgbToLin(vec3(1.000, 0.310, 0.220)); // #ff4f38
  vec3 linCoralBr  = srgbToLin(vec3(1.000, 0.478, 0.408)); // #ff7a68
  vec3 linIncand   = srgbToLin(vec3(1.000, 0.953, 0.937)); // #fff3ef filament crest

  // 3. Linear-Light Obsidian-to-Vermilion Convection Plumes
  float diffT = max(dot(normT, lightDir), 0.0);
  float specT = pow(max(dot(normT, halfVec), 0.0), 40.0);
  float fresnelT = pow(1.0 - max(normT.z, 0.0), 2.8);

  // Boost local filament energy right at the bow-shock compression meniscus
  float hBoost = hT + bowWave * 0.24;

  // Deep obsidian/overprint-indigo troughs across ~55-60% of the canvas
  vec3 thermalCol = mix(linObsidian, linPaperDk, smoothstep(0.20, 0.46, hBoost));
  thermalCol += linIndigo * (1.0 - smoothstep(0.30, 0.58, hBoost)) * 0.36;
  // High-purity linear ruby -> #ff4f38 vermilion convection ridges
  thermalCol = mix(thermalCol, linRuby, smoothstep(0.38, 0.61, hBoost) * 0.92);
  thermalCol = mix(
    thermalCol,
    linCoral * 1.12,
    smoothstep(0.52, 0.75, hBoost) * (0.58 + 0.62 * diffT)
  );
  // Crisp molten-glass incandescent ridge veins
  float filamentCrest = smoothstep(0.66, 0.85, hBoost) * (0.65 + 0.55 * smoothstep(0.45, 0.80, fineVein));
  thermalCol = mix(thermalCol, linCoralBr * 1.32, clamp(filamentCrest * 0.78, 0.0, 1.0));
  thermalCol += linIncand * pow(clamp(filamentCrest, 0.0, 1.0), 2.1) * (0.52 + bowWave * 0.70);
  thermalCol += linCoral * fresnelT * (0.28 + bowWave * 0.42);
  thermalCol += linCoralBr * specT * 0.45;

  // 4. Eddy-Straightening Wake -> 3-Layer Anisotropic Laminar Plate Cobalt
  float wakeDecay = exp(min(bladeCoord, 0.0) * 6.2); // 1.0 at blade -> 0.0 in calm wake
  vec2 pLam = pRefractCobalt;

  // Subtle anamorphic fan so streamlines breathe spatially instead of flat horizontal blinds
  float yCurve = pLam.y * (1.0 + pLam.x * 0.085) + 0.075 * sin(pLam.x * 1.15 - u_time * 0.42);
  float yStream = yCurve + (qWarp.y - 0.5) * 0.48 * wakeDecay;

  // Layer 1 (Deep plate, 0.35x speed): broad #0b132b -> #141b52 sculptural swells
  float deepSwell = fbmSmooth(vec2(pLam.x * 0.40 - u_time * 0.18, yStream * 1.22));
  float deepSwellX = fbmSmooth(vec2((pLam.x + eps) * 0.40 - u_time * 0.18, yStream * 1.22));
  float deepSwellY = fbmSmooth(vec2(pLam.x * 0.40 - u_time * 0.18, (yStream + eps) * 1.22));

  // Layer 2 (Mid cobalt field, 1.0x speed): curved glass currents modulated longitudinally along x
  float xMod = 0.50 + 0.50 * sin(pLam.x * 0.92 - u_time * 0.84 + deepSwell * 2.4);
  float midRibbon = pow(
    sin(yStream * 6.2 + deepSwell * 2.1 - u_time * 0.24) * 0.5 + 0.5,
    3.2
  ) * (0.42 + 0.58 * xMod);
  float midRibbonY = pow(
    sin((yStream + eps) * 6.2 + deepSwellY * 2.1 - u_time * 0.24) * 0.5 + 0.5,
    3.2
  ) * (0.42 + 0.58 * xMod);

  vec3 normL = normalize(vec3(
    (deepSwell - deepSwellX) * 10.0,
    (deepSwell - deepSwellY) * 10.0 + (midRibbon - midRibbonY) * 6.5,
    1.0
  ));
  float diffL = max(dot(normL, lightDir), 0.0);
  float specL = pow(max(dot(normL, halfVec), 0.0), 48.0);

  vec3 laminarCol = mix(linObsidian * 1.35, linIndigo, smoothstep(0.20, 0.62, deepSwell));
  laminarCol = mix(laminarCol, linDeepNavy * 1.25, smoothstep(0.36, 0.78, deepSwell));
  laminarCol = mix(
    laminarCol,
    linCobalt * 0.95,
    clamp(midRibbon * (0.58 + 0.55 * diffL), 0.0, 1.0)
  );
  laminarCol += linElecBlue * midRibbon * xMod * 0.34;
  laminarCol += linSky * specL * 0.26;

  // Layer 3 (Foreground photonic filaments, 1.8x speed) + travelling longitudinal Run light packets
  float laneCoord = yStream * 4.4 + deepSwell * 0.45;
  float laneId = floor(laneCoord);
  float laneFrac = fract(laneCoord);
  float laneOffset = 0.22 + 0.56 * hash(vec2(laneId, 7.3));
  float threadMask = exp(-abs(laneFrac - laneOffset) * 26.0);
  float speed1 = 1.95 + 0.85 * hash(vec2(laneId, 1.9));
  float phase1 = hash(vec2(laneId, 3.1)) * 6.28318;
  float packet1 = smoothstep(0.55, 0.98, sin(pLam.x * 1.85 - u_time * speed1 + phase1));

  float lane2Coord = yStream * 8.4 - deepSwell * 0.30;
  float lane2Id = floor(lane2Coord);
  float lane2Frac = fract(lane2Coord);
  float lane2Offset = 0.20 + 0.60 * hash(vec2(lane2Id, 11.7));
  float fineMask = exp(-abs(lane2Frac - lane2Offset) * 38.0);
  float speed2 = 2.65 + 1.05 * hash(vec2(lane2Id, 5.1));
  float phase2 = hash(vec2(lane2Id, 9.3)) * 6.28318;
  float packet2 = smoothstep(0.64, 0.99, sin(pLam.x * 2.35 - u_time * speed2 + phase2));

  // Compute focus pocket mask early so foreground white Run packets dim gracefully behind active text
  vec2 fDelta = (uv - u_focusZone.xy) * vec2(aspectX, 1.0);
  float fMask = exp(-dot(fDelta, fDelta) / max(0.001, u_focusZone.z * u_focusZone.z)) * u_focusZone.w;
  float filamentPocket = 1.0 - fMask * 0.68;

  // Faint continuous optical guide rail + bright travelling Run packet pulses
  laminarCol += linSky * threadMask * (0.10 + 0.58 * packet1) * filamentPocket;
  laminarCol += linChalk * threadMask * pow(packet1, 2.4) * 0.42 * filamentPocket;
  laminarCol += linSky * fineMask * (0.05 + 0.38 * packet2) * filamentPocket;
  laminarCol += linChalk * fineMask * pow(packet2, 2.8) * 0.26 * filamentPocket;

  // Blend across the optical phase boundary
  vec3 color = mix(thermalCol, laminarCol, calmMask);

  // 5. Photonic Blade Core, Crest-Coupled Caustic Sparks & Asymmetric Two-Ink Dispersion
  // Keep cobalt halo strictly on the trailing calm side (bladeCoord <= 0) and coral compression
  // strictly on the leading thermal side (bladeCoord >= 0) to prevent any pink/magenta overlap!
  float causticHit = 0.72 + 0.85 * smoothstep(0.46, 0.74, hT);
  float dBlade = abs(bladeCoord);
  float bladeCore = exp(-dBlade * 270.0) * u_bladeGlow * causticHit;

  // Trailing cobalt dispersive wake strictly behind the blade (bladeCoord <= 0)
  float behindOnly = smoothstep(0.006, -0.005, bladeCoord);
  float trailTight = exp(-max(-bladeCoord, 0.0) * 34.0) * behindOnly * u_bladeGlow;
  float trailWide  = exp(-max(-bladeCoord, 0.0) * 9.5)  * behindOnly * u_bladeGlow;

  // Leading thermal compression meniscus strictly ahead of the blade (bladeCoord >= 0)
  float aheadOnly = smoothstep(-0.004, 0.005, bladeCoord);
  float leadCoral = exp(-max(bladeCoord - 0.002, 0.0) * 68.0) * aheadOnly * u_bladeGlow;
  float leadHot   = exp(-max(bladeCoord - 0.001, 0.0) * 165.0) * aheadOnly * u_bladeGlow;

  color += linChalk * bladeCore * 1.75;
  color += linSky * trailTight * (0.62 + 0.36 * causticHit);
  color += linCobalt * trailTight * 0.34;
  color += linElecBlue * trailWide * 0.30;
  color += linCoral * leadCoral * 0.65;
  color += linCoralBr * leadHot * causticHit * 0.52;
  color += linIncand * leadHot * causticHit * 0.35;

  // 6. Shader-side readability pocket behind active typography + dark instrument rail floor
  vec3 pocketTint = mix(linObsidian, linDeepNavy * 0.42, calmMask);
  color = mix(color, pocketTint, fMask * 0.48);
  float bottomRailFloor = smoothstep(0.14, 0.0, uv.y);
  color = mix(color, linObsidian, bottomRailFloor * 0.56);

  // 7. Softened optical vignette (retains deep edge richness without black crush)
  float dist = length((uv - 0.5) * vec2(1.18, 1.0));
  color *= smoothstep(1.42, 0.48, dist);

  // 8. Velvety obsidian exposure dip across loop seam (13.65..14.00s -> 0.00..0.24s)
  color *= (1.0 - u_loopDip * 0.88);

  // Filmic ACES curve in linear space -> sRGB encoding + refined deterministic grain
  color = acesFilm(color * 1.12);
  color = linToSrgb(color);

  float g = (hash(gl_FragCoord.xy + vec2(floor(u_time * 30.0) * 19.0, 11.0)) - 0.5) * 0.018;
  color += vec3(g);

  outColor = vec4(clamp(color, 0.0, 1.0), 1.0);
}
`;

function compileShader(
  gl: WebGL2RenderingContext,
  type: number,
  source: string,
): WebGLShader | null {
  const s = gl.createShader(type);
  if (!s) return null;
  gl.shaderSource(s, source);
  gl.compileShader(s);
  if (!gl.getShaderParameter(s, gl.COMPILE_STATUS)) {
    console.error("GLSL error:", gl.getShaderInfoLog(s));
    gl.deleteShader(s);
    return null;
  }
  return s;
}

interface GlState {
  readonly gl: WebGL2RenderingContext;
  readonly prog: WebGLProgram;
  readonly uTime: WebGLUniformLocation | null;
  readonly uBladePos: WebGLUniformLocation | null;
  readonly uBladeGlow: WebGLUniformLocation | null;
  readonly uRes: WebGLUniformLocation | null;
  readonly uFocusZone: WebGLUniformLocation | null;
  readonly uLoopDip: WebGLUniformLocation | null;
}

const ShaderCanvas: React.FC = () => {
  const frame = useCurrentFrame();
  const timeS = frame / 60;
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const glStateRef = useRef<GlState | null>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;

    if (!glStateRef.current) {
      const gl = canvas.getContext("webgl2", {
        antialias: true,
        preserveDrawingBuffer: true,
      });
      if (!gl) return;
      const vs = compileShader(gl, gl.VERTEX_SHADER, VERT_SRC);
      const fs = compileShader(gl, gl.FRAGMENT_SHADER, FRAG_SRC);
      if (!vs || !fs) return;
      const prog = gl.createProgram();
      if (!prog) return;
      gl.attachShader(prog, vs);
      gl.attachShader(prog, fs);
      gl.linkProgram(prog);
      gl.useProgram(prog);

      const buf = gl.createBuffer();
      gl.bindBuffer(gl.ARRAY_BUFFER, buf);
      gl.bufferData(
        gl.ARRAY_BUFFER,
        new Float32Array([-1, -1, 1, -1, -1, 1, 1, 1]),
        gl.STATIC_DRAW,
      );
      const loc = gl.getAttribLocation(prog, "a_pos");
      gl.enableVertexAttribArray(loc);
      gl.vertexAttribPointer(loc, 2, gl.FLOAT, false, 0, 0);

      glStateRef.current = {
        gl,
        prog,
        uTime: gl.getUniformLocation(prog, "u_time"),
        uBladePos: gl.getUniformLocation(prog, "u_bladePos"),
        uBladeGlow: gl.getUniformLocation(prog, "u_bladeGlow"),
        uRes: gl.getUniformLocation(prog, "u_res"),
        uFocusZone: gl.getUniformLocation(prog, "u_focusZone"),
        uLoopDip: gl.getUniformLocation(prog, "u_loopDip"),
      };
    }

    const st = glStateRef.current;
    if (!st) return;

    const bladePos = computeBladePos(timeS);

    // Subtle cobalt pre-glow on top-left bezel at 1.52..1.85s; full brilliance across sweep; exit 7.15..7.75s
    const bladeGlow = interpolate(
      timeS,
      [1.52, 1.85, 7.15, 7.75],
      [0, 1, 1, 0],
      {
        extrapolateLeft: "clamp",
        extrapolateRight: "clamp",
      },
    );

    // Shader-side focus readability pocket smoothly tracks active typography center (WebGL UV coords)
    const focusX = interpolate(
      timeS,
      [1.8, 2.8, 5.7, 6.4, 9.0, 9.6],
      [0.5, 0.28, 0.28, 0.34, 0.34, 0.5],
      { extrapolateLeft: "clamp", extrapolateRight: "clamp" },
    );
    const focusRadius = interpolate(
      timeS,
      [1.8, 2.8, 9.0, 9.6],
      [0.56, 0.44, 0.48, 0.56],
      { extrapolateLeft: "clamp", extrapolateRight: "clamp" },
    );
    const focusStrength = interpolate(
      timeS,
      [0.0, 2.5, 5.7, 5.98, 6.3, 9.1, 9.35, 9.8],
      [0.85, 0.9, 0.9, 0.55, 0.9, 0.9, 0.6, 0.95],
      { extrapolateLeft: "clamp", extrapolateRight: "clamp" },
    );

    // Velvety obsidian loop dip at 13.65..14.00s and 0.00..0.24s for seamless social loops
    let loopDip = 0;
    if (timeS < 0.24) {
      loopDip = interpolate(timeS, [0, 0.24], [0.76, 0], {
        extrapolateLeft: "clamp",
        extrapolateRight: "clamp",
        easing: Easing.out(Easing.quad),
      });
    } else if (timeS > 13.65) {
      loopDip = interpolate(timeS, [13.65, 14.0], [0, 0.76], {
        extrapolateLeft: "clamp",
        extrapolateRight: "clamp",
        easing: Easing.in(Easing.quad),
      });
    }

    const { gl } = st;
    gl.viewport(0, 0, W, H);
    gl.useProgram(st.prog);
    gl.uniform1f(st.uTime, timeS * 1.15);
    gl.uniform1f(st.uBladePos, bladePos);
    gl.uniform1f(st.uBladeGlow, bladeGlow);
    gl.uniform2f(st.uRes, W, H);
    gl.uniform4f(st.uFocusZone, focusX, 0.5, focusRadius, focusStrength);
    gl.uniform1f(st.uLoopDip, loopDip);
    gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);
    gl.finish();
  }, [frame, timeS]);

  return (
    <canvas
      ref={canvasRef}
      width={W}
      height={H}
      style={{
        position: "absolute",
        inset: 0,
        width: "100%",
        height: "100%",
        display: "block",
      }}
    />
  );
};

/**
 * 4-beat optical typography synced 1:1 to the diagonal WebGL photonic blade via CSS clip-path:
 * - Beat 1 (0.00..3.15s): Frame-0 thermal thesis physically cleaved away by the advancing blade
 * - Beat 2 (1.75..5.95s): Uncovered directly in the calm cobalt left wake + live 2-step Run proof
 * - Beat 3 (6.00..9.30s): Dedicated exit 124 Write-back caliper guarantee + Provider breadth
 * - Beat 4 (9.40..14.0s): Serene full-laminar closing lockup (zero crossfade ghosting)
 */
const ShaderOverlay: React.FC = () => {
  const frame = useCurrentFrame();
  const timeS = frame / 60;
  const bladePos = computeBladePos(timeS);

  // Exact top (y=0%) & bottom (y=100%) screen intersections of the WebGL diagonal blade
  const topX = (bladePos + BLADE_HALF_SLOPE) * 100;
  const botX = (bladePos - BLADE_HALF_SLOPE) * 100;
  const rightOfBladeClip = `polygon(${topX.toFixed(3)}% 0%, 200% 0%, 200% 100%, ${botX.toFixed(3)}% 100%)`;
  const leftOfBladeClip = `polygon(-100% 0%, ${topX.toFixed(3)}% 0%, ${botX.toFixed(3)}% 100%, -100% 100%)`;

  // Beat 1: Immediate Frame-0 visibility (0.00..3.15s), cleaved along diagonal + clean melt out before split hold
  const beat1Op = interpolate(timeS, [2.72, 3.15], [1, 0], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
  });

  // Beat 2: Uncovered by diagonal clip-path in left wake (1.75..5.95s); exits cleanly before Beat 3
  const beat2ExitOp = interpolate(timeS, [5.65, 5.95], [1, 0], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
  });
  const beat2ExitY = interpolate(timeS, [5.65, 5.95], [0, -10], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
  });
  const step1Op = interpolate(timeS, [2.58, 2.85], [0, 1], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
  });
  const step1Y = interpolate(timeS, [2.58, 2.88], [8, 0], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
    easing: Easing.out(Easing.cubic),
  });
  const step2Op = interpolate(timeS, [3.38, 3.68], [0, 1], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
  });
  const step2Y = interpolate(timeS, [3.38, 3.72], [8, 0], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
    easing: Easing.out(Easing.cubic),
  });
  // Subtle border pulse on the Beat 2 command plate as the photonic blade sweeps across it
  const platePulse = interpolate(timeS, [2.15, 2.55, 3.05], [0, 1, 0], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
  });
  const beat2Border =
    platePulse > 0.35
      ? `1px solid ${RISO.cobaltDark}`
      : `1px solid ${RISO.ruleDark}`;

  // Beat 3: Clean entrance 6.00..6.35s, clears completely by 9.30s (zero overlap with Beat 2 or 4)
  const beat3Op = interpolate(timeS, [6.0, 6.32, 9.0, 9.3], [0, 1, 1, 0], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
  });
  const beat3Y = interpolate(timeS, [6.0, 6.38], [14, 0], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
    easing: Easing.bezier(0.16, 1, 0.3, 1),
  });

  // Beat 4: Centered serene laminar closing lockup (9.40..14.00s)
  const beat4Op = interpolate(timeS, [9.4, 9.95], [0, 1], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
  });
  const beat4Y = interpolate(timeS, [9.4, 10.0], [14, 0], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
    easing: Easing.bezier(0.16, 1, 0.3, 1),
  });
  const loopDimOp = interpolate(timeS, [13.65, 14.0], [1, 0.28], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
    easing: Easing.in(Easing.quad),
  });

  // Bottom architectural instrument rail (0.00..9.25s, physically cleaved by blade)
  const railOp = interpolate(timeS, [8.92, 9.25], [0.94, 0], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
  });

  return (
    <AbsoluteFill style={{ pointerEvents: "none", fontFamily: FONTS.sans }}>
      {/* Beat 1 (0.00..3.15s): Frame-0 thermal hook, clipped away right-of-blade as it sweeps */}
      {timeS < 3.2 && beat1Op > 0.01 && (
        <div
          style={{
            position: "absolute",
            inset: 0,
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            clipPath: rightOfBladeClip,
            opacity: beat1Op,
          }}
        >
          <div
            style={{
              fontSize: 68,
              fontWeight: 700,
              letterSpacing: "-0.034em",
              lineHeight: 1.06,
              color: RISO.inkDark,
              textAlign: "center",
            }}
          >
            16 local agents. One throttling laptop.
          </div>
        </div>
      )}

      {/* Beat 2 (1.75..5.95s): Uncovered in left cobalt wake via exact diagonal clip-path */}
      {timeS >= 1.72 && timeS < 6.0 && beat2ExitOp > 0.01 && (
        <div
          style={{
            position: "absolute",
            inset: 0,
            clipPath: leftOfBladeClip,
            opacity: beat2ExitOp,
          }}
        >
          <div
            style={{
              position: "absolute",
              left: 96,
              top: "50%",
              transform: "translateY(-50%)",
              translate: `0px ${beat2ExitY}px`,
              maxWidth: 780,
              display: "flex",
              flexDirection: "column",
              gap: 20,
            }}
          >
            <div
              style={{
                fontSize: 58,
                fontWeight: 700,
                letterSpacing: "-0.034em",
                lineHeight: 1.06,
                color: RISO.inkDark,
              }}
            >
              Offload the Run.
              <br />
              Keep local keys &amp; MCP.
            </div>

            {/* Flat-Print instrument command plate (6px radius, matte #111318) */}
            <div
              style={{
                display: "inline-flex",
                alignItems: "center",
                gap: 14,
                padding: "15px 24px",
                borderRadius: 6,
                backgroundColor: "rgba(17, 19, 24, 0.90)",
                border: beat2Border,
                fontFamily: FONTS.mono,
                fontSize: 24,
                color: RISO.inkDark,
                width: "fit-content",
              }}
            >
              <span style={{ color: RISO.coralBright, fontWeight: 600 }}>$</span>
              <span>
                <strong style={{ color: RISO.cobaltDark, fontWeight: 600 }}>
                  offrig
                </strong>{" "}
                cargo test
              </span>
            </div>

            {/* Live 2-step Run progression */}
            <div
              style={{
                display: "flex",
                flexDirection: "column",
                gap: 8,
                fontFamily: FONTS.mono,
                fontSize: 19,
                lineHeight: 1.4,
              }}
            >
              <div
                style={{
                  opacity: step1Op,
                  translate: `0px ${step1Y}px`,
                  color: "#d4e2ff",
                }}
              >
                <span style={{ color: RISO.cobaltDark, marginRight: 10 }}>▸</span>
                Sandbox forked from warm Deps Snapshot
              </div>
              <div
                style={{
                  opacity: step2Op,
                  translate: `0px ${step2Y}px`,
                  color: RISO.inkDark,
                }}
              >
                <span style={{ color: RISO.cobaltDark, marginRight: 10 }}>✓</span>
                Streamed back · editor, git &amp; secrets stay local
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Beat 3 (6.00..9.30s): Dedicated Write-back caliper safety proof (zero overlap) */}
      {beat3Op > 0.01 && (
        <div
          style={{
            position: "absolute",
            left: 96,
            top: "50%",
            transform: "translateY(-50%)",
            translate: `0px ${beat3Y}px`,
            opacity: beat3Op,
            display: "flex",
            flexDirection: "column",
            gap: 20,
            maxWidth: 920,
          }}
        >
          <div
            style={{
              fontSize: 58,
              fontWeight: 700,
              letterSpacing: "-0.034em",
              lineHeight: 1.06,
              color: RISO.inkDark,
            }}
          >
            Never clobbers local edits.
          </div>

          <div
            style={{
              display: "inline-flex",
              alignItems: "center",
              gap: 14,
              padding: "16px 24px",
              borderRadius: 6,
              backgroundColor: "rgba(17, 19, 24, 0.92)",
              border: `1px solid ${RISO.cobaltDark}`,
              fontFamily: FONTS.mono,
              fontSize: 22,
              color: RISO.inkDark,
              width: "fit-content",
            }}
          >
            <span style={{ color: RISO.coralBright, fontWeight: 700 }}>
              exit 124
            </span>
            <span style={{ color: RISO.inkMutedDark }}>·</span>
            <span>Write-back aborts if you edited locally</span>
          </div>

          <div
            style={{
              fontFamily: FONTS.mono,
              fontSize: 19,
              color: RISO.inkMutedDark,
              letterSpacing: "0.01em",
            }}
          >
            Docker · SSH · Cloud Sandboxes · Zero control plane
          </div>
        </div>
      )}

      {/* Beat 4 (9.40..14.00s): Serene full-laminar cobalt closing lockup */}
      {beat4Op > 0.01 && (
        <div
          style={{
            position: "absolute",
            inset: 0,
            display: "flex",
            flexDirection: "column",
            alignItems: "center",
            justifyContent: "center",
            gap: 22,
            opacity: beat4Op * loopDimOp,
            translate: `0px ${beat4Y}px`,
            textAlign: "center",
          }}
        >
          <BrandMark size={74} theme="cobalt" />
          <div
            style={{
              fontSize: 76,
              fontWeight: 700,
              letterSpacing: "-0.034em",
              lineHeight: 1.03,
              color: RISO.inkDark,
            }}
          >
            Offload compute.
            <br />
            Keep your Worktree.
          </div>
          <div
            style={{
              marginTop: 10,
              display: "inline-flex",
              alignItems: "center",
              padding: "16px 38px",
              borderRadius: 6,
              backgroundColor: "rgba(17, 19, 24, 0.90)",
              border: `1px solid ${RISO.cobaltDark}`,
              fontFamily: FONTS.mono,
              fontSize: 34,
              fontWeight: 600,
              letterSpacing: "-0.015em",
              color: RISO.inkDark,
            }}
          >
            <span>offrig</span>
            <span style={{ color: RISO.coralBright }}>.</span>
            <span>dev</span>
          </div>
          <div
            style={{
              fontFamily: FONTS.mono,
              fontSize: 20,
              color: RISO.inkMutedDark,
              letterSpacing: "0.015em",
            }}
          >
            MIT open source · Client-side Rust CLI
          </div>
        </div>
      )}

      {/* Bottom architectural instrument rail — cleaved live by the diagonal photonic blade */}
      {railOp > 0.01 && (
        <>
          {/* Thermal (right-of-blade) rail layer */}
          <div
            style={{
              position: "absolute",
              inset: 0,
              clipPath: rightOfBladeClip,
              opacity: railOp,
            }}
          >
            <div
              style={{
                position: "absolute",
                bottom: 52,
                left: 84,
                right: 84,
                display: "flex",
                justifyContent: "space-between",
                fontFamily: FONTS.mono,
                fontSize: 18,
                letterSpacing: "0.02em",
                color: "#ffe8e2",
              }}
            >
              <span>
                LOCAL WORKTREE <span style={{ color: RISO.coralLinkDark }}>·</span>{" "}
                AUTHORITATIVE
              </span>
              <span>
                16 WORKTREES <span style={{ color: RISO.coralLinkDark }}>·</span>{" "}
                RAM SATURATED <span style={{ color: RISO.coralLinkDark }}>·</span>{" "}
                CPU THROTTLED
              </span>
            </div>
          </div>

          {/* Laminar (left-of-blade) rail layer */}
          <div
            style={{
              position: "absolute",
              inset: 0,
              clipPath: leftOfBladeClip,
              opacity: railOp,
            }}
          >
            <div
              style={{
                position: "absolute",
                bottom: 52,
                left: 84,
                right: 84,
                display: "flex",
                justifyContent: "space-between",
                fontFamily: FONTS.mono,
                fontSize: 18,
                letterSpacing: "0.02em",
                color: "#c6d8ff",
              }}
            >
              <span>LOCAL WORKTREE · AUTHORITATIVE</span>
              <span>REMOTE SANDBOXES · DEPS SNAPSHOT WARM</span>
            </div>
          </div>
        </>
      )}
    </AbsoluteFill>
  );
};

export const OffrigShader: React.FC = () => {
  const { delayRender, continueRender, cancelRender } = useDelayRender();
  const [handle] = useState(() => delayRender("Loading OffrigShader fonts"));

  useEffect(() => {
    ensureFontsLoaded()
      .then(() => continueRender(handle))
      .catch((err) => cancelRender(err));
  }, [handle, continueRender, cancelRender]);

  return (
    <AbsoluteFill style={{ backgroundColor: "#090b11" }}>
      <Audio src={staticFile("audio/shader-fluid.wav")} volume={0.94} />
      <ShaderCanvas />
      <ShaderOverlay />
    </AbsoluteFill>
  );
};
