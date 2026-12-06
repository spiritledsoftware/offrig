import { useEffect, useRef, useState } from "react";
import { AbsoluteFill, useDelayRender } from "remotion";
import { BrandMark } from "../components/BrandMark";
import { ensureFontsLoaded } from "../fonts";
import { FONTS } from "../theme";

const W = 1920;
const H = 1080;

const VERT_SRC = `#version 300 es
in vec2 a_pos;
out vec2 v_uv;
void main() {
  v_uv = a_pos * 0.5 + 0.5;
  gl_Position = vec4(a_pos, 0.0, 1.0);
}
`;

// Real per-pixel GPU Optical Thermal-to-Laminar Fluid Shader (WebGL2 GLSL)
// Left of diagonal cobalt blade: boiling incandescent coral-vermilion thermal turbulence
// Right of diagonal cobalt blade: glass-smooth laminar Plate Cobalt caustics & streamlines
const FRAG_SRC = `#version 300 es
precision highp float;

in vec2 v_uv;
out vec4 outColor;

uniform float u_time;
uniform vec2 u_res;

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

float fbm(vec2 p) {
  float v = 0.0;
  float a = 0.52;
  mat2 rot = mat2(0.80, 0.60, -0.60, 0.80);
  for (int i = 0; i < 6; i++) {
    v += a * noise(p);
    p = rot * p * 2.04 + vec2(1.7, 9.2);
    a *= 0.5;
  }
  return v;
}

// Height field for violent boiling coral thermal convection
float thermalHeight(vec2 p, float t) {
  vec2 q = vec2(
    fbm(p * 1.4 + vec2(0.0, -t * 0.45)),
    fbm(p * 1.4 + vec2(5.2, 1.3 - t * 0.35))
  );
  vec2 r = vec2(
    fbm(p * 2.1 + 3.4 * q + vec2(1.7, 9.2 + t * 0.25)),
    fbm(p * 2.1 + 3.4 * q + vec2(8.3, 2.8 - t * 0.30))
  );
  return fbm(p * 1.85 + 2.8 * r);
}

// Height field for calm glass-smooth laminar cobalt streamlines
float laminarHeight(vec2 p, float t) {
  float wave1 = sin(p.y * 8.5 + sin(p.x * 1.8 - t * 0.6) * 0.85) * 0.5 + 0.5;
  float wave2 = sin(p.y * 17.0 - p.x * 0.7 + t * 0.4) * 0.5 + 0.5;
  float gentle = fbm(vec2(p.x * 0.9 - t * 0.2, p.y * 2.4)) * 0.45;
  return wave1 * 0.48 + wave2 * 0.16 + gentle * 0.55;
}

void main() {
  vec2 uv = v_uv;
  vec2 aspect = vec2(u_res.x / u_res.y, 1.0);
  vec2 p = (uv - 0.5) * aspect * 2.0;

  // Diagonal cobalt optical blade slicing across the field
  float bladeCoord = (uv.x - 0.47) * 1.15 - (uv.y - 0.5) * 0.42;
  float splitMask = smoothstep(-0.025, 0.035, bladeCoord);

  // Subtle heat-refraction UV distortion on turbulent side
  float eps = 0.0045;
  float hT  = thermalHeight(p, u_time);
  float hTx = thermalHeight(p + vec2(eps, 0.0), u_time);
  float hTy = thermalHeight(p + vec2(0.0, eps), u_time);
  vec3 normT = normalize(vec3((hT - hTx) * 32.0, (hT - hTy) * 32.0, 1.0));

  float hL  = laminarHeight(p, u_time);
  float hLx = laminarHeight(p + vec2(eps, 0.0), u_time);
  float hLy = laminarHeight(p + vec2(0.0, eps), u_time);
  vec3 normL = normalize(vec3((hL - hLx) * 16.0, (hL - hLy) * 16.0, 1.0));

  vec3 lightDir = normalize(vec3(-0.35, 0.55, 0.75));
  vec3 viewDir  = vec3(0.0, 0.0, 1.0);
  vec3 halfVec  = normalize(lightDir + viewDir);

  // 1. Turbulent Thermal Coral Side (FLIR / liquid metal obsidian + coral-vermilion #ff4f38)
  float diffT = max(dot(normT, lightDir), 0.0);
  float specT = pow(max(dot(normT, halfVec), 0.0), 34.0);
  float ridgeT = smoothstep(0.32, 0.82, hT);
  float coreT  = smoothstep(0.66, 0.94, hT);

  vec3 colObsidian = vec3(0.028, 0.035, 0.055);
  vec3 colEmber    = vec3(0.46, 0.09, 0.07);
  vec3 colCoral    = vec3(1.0, 0.31, 0.22);       // #ff4f38
  vec3 colHot      = vec3(1.0, 0.78, 0.68);

  vec3 thermalCol = mix(colObsidian, colEmber, smoothstep(0.22, 0.55, hT));
  thermalCol = mix(thermalCol, colCoral, ridgeT * (0.58 + 0.55 * diffT));
  thermalCol = mix(thermalCol, colHot, coreT * 0.68);
  thermalCol += colHot * specT * 0.58;

  // 2. Calm Laminar Plate Cobalt Side (#0e4cf5 / #141b52 / #6c94ff glass caustics)
  float diffL = max(dot(normL, lightDir), 0.0);
  float specL = pow(max(dot(normL, halfVec), 0.0), 48.0);
  // Crisp silky laminar flow ribbons
  float ribbons = pow(sin(p.y * 13.0 + hL * 2.2) * 0.5 + 0.5, 6.0);

  vec3 colMidnight = vec3(0.035, 0.06, 0.16);
  vec3 colIndigo   = vec3(0.078, 0.106, 0.322);   // #141b52
  vec3 colCobalt   = vec3(0.055, 0.298, 0.961);   // #0e4cf5
  vec3 colSky      = vec3(0.424, 0.580, 1.0);     // #6c94ff

  vec3 laminarCol = mix(colMidnight, colIndigo, smoothstep(0.15, 0.65, hL));
  laminarCol = mix(laminarCol, colCobalt, smoothstep(0.32, 0.85, hL) * (0.45 + 0.65 * diffL));
  laminarCol += colSky * ribbons * 0.34;
  laminarCol += vec3(0.85, 0.91, 1.0) * specL * 0.48;

  // Blend smoothly across the diagonal optical separation blade
  vec3 color = mix(thermalCol, laminarCol, splitMask);

  // 3. Razor-sharp luminous Plate Cobalt Optical Blade + Chromatic Glow
  float bladeDist = abs(bladeCoord);
  float bladeCore = exp(-bladeDist * 190.0);
  float bladeHalo = exp(-bladeDist * 26.0);
  float bladeWide = exp(-bladeDist * 7.5);
  color += vec3(0.92, 0.96, 1.0) * bladeCore * 1.15;
  color += colSky * bladeHalo * 0.65;
  color += colCobalt * bladeWide * 0.30;

  // Subtle dark optical lens vignette
  float dist = length((uv - 0.5) * vec2(1.25, 1.0));
  color *= smoothstep(1.08, 0.26, dist);

  // Fine cinema film grain (deterministic per pixel)
  float g = (hash(gl_FragCoord.xy + vec2(u_time * 31.0, 17.0)) - 0.5) * 0.032;
  color += vec3(g);

  // Filmic ACES-inspired tone curve
  color = color / (color + vec3(0.85)) * 1.38;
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

/**
 * PoC 2 — Direction 2: Real WebGL2 GLSL Optical Thermal-to-Laminar Fluid Shader
 * Genuine per-pixel GPU fluid simulation & specular caustic optics (zero 2D polygons).
 */
export const PocGlslShader: React.FC = () => {
  const { delayRender, continueRender, cancelRender } = useDelayRender();
  const [handle] = useState(() => delayRender("Loading PocGlslShader"));
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    let cancelled = false;

    const run = async () => {
      await ensureFontsLoaded();
      if (cancelled) return;

      const canvas = canvasRef.current;
      if (canvas) {
        const gl = canvas.getContext("webgl2", {
          antialias: true,
          preserveDrawingBuffer: true,
        });
        if (gl) {
          const vs = compileShader(gl, gl.VERTEX_SHADER, VERT_SRC);
          const fs = compileShader(gl, gl.FRAGMENT_SHADER, FRAG_SRC);
          if (vs && fs) {
            const prog = gl.createProgram();
            if (prog) {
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

              gl.viewport(0, 0, W, H);
              gl.uniform1f(gl.getUniformLocation(prog, "u_time"), 4.2);
              gl.uniform2f(gl.getUniformLocation(prog, "u_res"), W, H);
              gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);
              gl.finish();
            }
          }
        }
      }
      continueRender(handle);
    };

    run().catch((err) => cancelRender(err));
    return () => {
      cancelled = true;
    };
  }, [handle, continueRender, cancelRender]);

  return (
    <AbsoluteFill style={{ backgroundColor: "#05070c" }}>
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

      {/* Minimal optical typography over the calm laminar cobalt zone */}
      <div
        style={{
          position: "absolute",
          right: 112,
          top: "50%",
          transform: "translateY(-50%)",
          display: "flex",
          flexDirection: "column",
          alignItems: "flex-end",
          gap: 20,
          textAlign: "right",
        }}
      >
        <BrandMark size={64} theme="cobalt" />
        <div
          style={{
            fontFamily: FONTS.sans,
            fontSize: 72,
            fontWeight: 700,
            letterSpacing: "-0.034em",
            lineHeight: 1.02,
            color: "#f4f6f9",
          }}
        >
          Turbulence offloaded.
          <br />
          Worktree calm.
        </div>
        <div
          style={{
            fontFamily: FONTS.mono,
            fontSize: 23,
            color: "rgba(230, 238, 255, 0.86)",
            letterSpacing: "0.02em",
          }}
        >
          offrig.dev
        </div>
      </div>

      {/* Whisper telemetry contrast across the optical divide */}
      <div
        style={{
          position: "absolute",
          bottom: 58,
          left: 84,
          right: 84,
          display: "flex",
          justifyContent: "space-between",
          fontFamily: FONTS.mono,
          fontSize: 19,
          fontVariantNumeric: "tabular-nums",
        }}
      >
        <span style={{ color: "rgba(255, 194, 182, 0.88)" }}>
          REMOTE SANDBOXES · 98% LOAD
        </span>
        <span style={{ color: "rgba(180, 206, 255, 0.9)" }}>
          LOCAL LAPTOP · 3% CPU · 0 RPM
        </span>
      </div>
    </AbsoluteFill>
  );
};
