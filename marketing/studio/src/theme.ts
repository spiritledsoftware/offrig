export const RISO = {
  // Light Stock
  paper: "#f8f8f8",
  surface: "#ffffff",
  surfaceAlt: "#f0f2f6",
  ink: "#101319",
  inkMuted: "#525763",
  rule: "#d5d9e2",
  ruleStrong: "#101319",

  // Dark Stock
  paperDark: "#111318",
  surfaceDark: "#171b23",
  surfaceAltDark: "#1d222d",
  inkDark: "#f4f6f9",
  inkMutedDark: "#a4acc0",
  ruleDark: "#2a3040",

  // Two-Ink Chromatic Registers (Cobalt + Coral-Vermilion + Overprint Indigo)
  cobaltField: "#0e4cf5",
  cobaltFieldDark: "#0e2457",
  cobalt: "#1b4dff",
  cobaltDark: "#6c94ff",
  cobaltSoft: "rgba(27, 77, 255, 0.08)",
  cobaltSoftDark: "rgba(108, 148, 255, 0.14)",

  coralBright: "#ff4f38",
  coralDark: "#ff5e47",
  coralLink: "#c8321e",
  coralLinkDark: "#ff7a68",
  coralSoft: "rgba(255, 79, 56, 0.09)",
  coralSoftDark: "rgba(255, 94, 71, 0.15)",

  overprint: "#141b52",
  overprintDark: "#17245e",
  chalk: "#f8f9fc",
  chalkMuted: "rgba(248, 249, 252, 0.82)",
  chalkRule: "rgba(248, 249, 252, 0.28)",
} as const;

export const FONTS = {
  sans: '"Miranda Sans", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif',
  mono: '"JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, monospace',
} as const;
