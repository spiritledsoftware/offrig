import { useEffect, useState } from "react";
import { AbsoluteFill, useDelayRender } from "remotion";
import { BrandMark } from "./components/BrandMark";
import { ensureFontsLoaded } from "./fonts";
import { FONTS, RISO } from "./theme";

const PROVIDERS = [
  { name: "local", note: "Docker / OrbStack / Podman", accent: "cobalt" },
  { name: "ssh", note: "BYO Linux VM / Tailscale", accent: "cobalt" },
  { name: "daytona", note: "Managed cloud Sandboxes", accent: "cobalt" },
  { name: "boat", note: "KVM microVMs + SSH", accent: "cobalt" },
  { name: "cloudflare", note: "Self-hosted Gateway", accent: "coral" },
  { name: "modal", note: "Serverless CPU / GPU", accent: "coral" },
  { name: "e2b", note: "Firecracker microVMs", accent: "coral" },
  { name: "sprites", note: "Fly scale-to-zero VMs", accent: "coral" },
] as const;

export const ExplainerCard: React.FC = () => {
  const { delayRender, continueRender, cancelRender } = useDelayRender();
  const [handle] = useState(() => delayRender("Loading ExplainerCard fonts"));

  useEffect(() => {
    ensureFontsLoaded()
      .then(() => continueRender(handle))
      .catch((err) => cancelRender(err));
  }, [handle, continueRender, cancelRender]);

  return (
    <AbsoluteFill
      style={{
        backgroundColor: RISO.paper,
        color: RISO.ink,
        fontFamily: FONTS.sans,
        display: "flex",
        flexDirection: "column",
      }}
    >
      {/* Top Header Plate */}
      <div
        style={{
          height: 112,
          padding: "0 48px",
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          borderBottom: `1.5px solid ${RISO.ruleStrong}`,
          backgroundColor: RISO.paper,
          flexShrink: 0,
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 16 }}>
          <BrandMark size={48} theme="light" />
          <span
            style={{
              fontSize: 40,
              fontWeight: 700,
              letterSpacing: "-0.032em",
              lineHeight: 1,
            }}
          >
            offrig
          </span>
          <div
            style={{
              width: 1,
              height: 36,
              backgroundColor: RISO.rule,
              marginLeft: 12,
              marginRight: 12,
            }}
          />
          <div
            style={{
              fontSize: 28,
              fontWeight: 700,
              letterSpacing: "-0.025em",
              lineHeight: 1.12,
            }}
          >
            Offload compute. Keep your Worktree.
          </div>
        </div>

        <div
          style={{
            display: "flex",
            alignItems: "center",
            gap: 18,
            fontFamily: FONTS.mono,
            fontSize: 16,
          }}
        >
          <span style={{ color: RISO.inkMuted }}>Zero control plane</span>
          <span style={{ color: RISO.rule }}>·</span>
          <span style={{ color: RISO.cobalt, fontWeight: 600 }}>MIT CLI</span>
        </div>
      </div>

      {/* Main 3-Column Architectural Flow */}
      <div
        style={{
          flex: 1,
          display: "grid",
          gridTemplateColumns: "470px 590px 1fr",
          minHeight: 0,
        }}
      >
        {/* Column 1: Local Worktree (Source of Truth) */}
        <div
          style={{
            padding: "32px 36px 28px 48px",
            borderRight: `1px solid ${RISO.rule}`,
            display: "flex",
            flexDirection: "column",
            justifyContent: "space-between",
            backgroundColor: RISO.paper,
          }}
        >
          <div>
            <h2
              style={{
                margin: 0,
                fontSize: 30,
                fontWeight: 700,
                letterSpacing: "-0.025em",
                lineHeight: 1.15,
              }}
            >
              Local Worktree
            </h2>
            <p
              style={{
                margin: "10px 0 0",
                fontSize: 16,
                lineHeight: 1.5,
                color: RISO.inkMuted,
              }}
            >
              Your editor, git history, and files stay on your laptop. Each
              linked git Worktree maps to its own isolated remote Sandbox.
            </p>

            {/* Parallel Worktrees schematic */}
            <div
              style={{
                marginTop: 22,
                border: `1px solid ${RISO.rule}`,
                borderRadius: 6,
                backgroundColor: RISO.surface,
                overflow: "hidden",
              }}
            >
              <div
                style={{
                  padding: "10px 14px",
                  backgroundColor: RISO.surfaceAlt,
                  borderBottom: `1px solid ${RISO.rule}`,
                  display: "flex",
                  justifyContent: "space-between",
                  fontFamily: FONTS.mono,
                  fontSize: 13,
                  color: RISO.inkMuted,
                }}
              >
                <span>Local daemon (offrig daemon)</span>
                <span style={{ color: RISO.cobalt, fontWeight: 600 }}>
                  yamux · ports
                </span>
              </div>
              {[
                { wt: "worktree/main", cmd: "offrig cargo test" },
                { wt: "worktree/feat-auth", cmd: "offrig pnpm test" },
                { wt: "worktree/fix-sync", cmd: "offrig mcp (agent)" },
              ].map((row, idx) => (
                <div
                  key={row.wt}
                  style={{
                    padding: "10px 14px",
                    borderTop: idx === 0 ? "none" : `1px solid ${RISO.rule}`,
                    display: "flex",
                    justifyContent: "space-between",
                    alignItems: "center",
                    fontFamily: FONTS.mono,
                    fontSize: 13.5,
                  }}
                >
                  <span style={{ fontWeight: 600, color: RISO.ink }}>
                    {row.wt}
                  </span>
                  <span style={{ color: RISO.cobalt }}>{row.cmd}</span>
                </div>
              ))}
            </div>

            {/* Entry points */}
            <div
              style={{
                marginTop: 20,
                display: "flex",
                flexDirection: "column",
                gap: 10,
              }}
            >
              <div
                style={{
                  padding: "11px 14px",
                  border: `1px solid ${RISO.rule}`,
                  borderRadius: 6,
                  backgroundColor: RISO.surface,
                }}
              >
                <div
                  style={{
                    fontFamily: FONTS.mono,
                    fontSize: 13.5,
                    fontWeight: 600,
                    color: RISO.ink,
                  }}
                >
                  offrig shim install cargo pnpm
                </div>
                <div
                  style={{
                    marginTop: 4,
                    fontSize: 14,
                    color: RISO.inkMuted,
                    lineHeight: 1.38,
                  }}
                >
                  Runs locally when idle; spills to a remote Rig under CPU, RAM,
                  or concurrency pressure.
                </div>
              </div>

              <div
                style={{
                  padding: "11px 14px",
                  border: `1px solid ${RISO.rule}`,
                  borderRadius: 6,
                  backgroundColor: RISO.surface,
                }}
              >
                <div
                  style={{
                    fontFamily: FONTS.mono,
                    fontSize: 13.5,
                    fontWeight: 600,
                    color: RISO.ink,
                  }}
                >
                  offrig mcp &amp;&amp; offrig skill install
                </div>
                <div
                  style={{
                    marginTop: 4,
                    fontSize: 14,
                    color: RISO.inkMuted,
                    lineHeight: 1.38,
                  }}
                >
                  Built-in stdio MCP server (19 tools, bounded output, secret
                  redaction) for coding agents.
                </div>
              </div>
            </div>
          </div>

          {/* Local Trust Boundary Callout */}
          <div
            style={{
              paddingTop: 14,
              borderTop: `1px solid ${RISO.rule}`,
              fontSize: 13.5,
              lineHeight: 1.45,
              color: RISO.inkMuted,
            }}
          >
            <strong style={{ color: RISO.ink }}>Local trust boundary:</strong>{" "}
            checked-in{" "}
            <code style={{ fontFamily: FONTS.mono, color: RISO.ink }}>
              offrig.toml
            </code>{" "}
            cannot run local secret commands, escape the Worktree root, or mount
            host Docker sockets.
          </div>
        </div>

        {/* Column 2: Saturated Cobalt Field — Three-Layer CoW Snapshots */}
        <div
          style={{
            backgroundColor: RISO.cobaltField,
            color: RISO.chalk,
            padding: "32px 36px 28px",
            display: "flex",
            flexDirection: "column",
            justifyContent: "space-between",
            position: "relative",
          }}
        >
          <div>
            <h2
              style={{
                margin: 0,
                fontSize: 30,
                fontWeight: 700,
                letterSpacing: "-0.025em",
                lineHeight: 1.15,
                color: RISO.chalk,
              }}
            >
              Three-Layer CoW Snapshots
            </h2>
            <p
              style={{
                margin: "10px 0 0",
                fontSize: 16,
                lineHeight: 1.48,
                color: RISO.chalkMuted,
              }}
            >
              Warm OS and dependency layers are shared across every Worktree.
              No cold installs when parallel agents spin up.
            </p>

            {/* Sync flow header strip */}
            <div
              style={{
                marginTop: 22,
                display: "flex",
                justifyContent: "space-between",
                alignItems: "center",
                padding: "10px 14px",
                border: `1px solid ${RISO.chalkRule}`,
                borderRadius: 6,
                fontFamily: FONTS.mono,
                fontSize: 13.5,
              }}
            >
              <span style={{ color: RISO.chalk }}>→ Delta push on Run</span>
              <span
                style={{
                  color: RISO.ink,
                  backgroundColor: RISO.coralBright,
                  padding: "3px 10px",
                  borderRadius: 4,
                  fontWeight: 600,
                  fontSize: 12.5,
                }}
              >
                ← Guarded Write-back
              </span>
            </div>

            {/* Strata Stack */}
            <div
              style={{
                marginTop: 18,
                display: "flex",
                flexDirection: "column",
                gap: 14,
              }}
            >
              {/* Layer 2: Parallel Coral Sandboxes */}
              <div
                style={{
                  border: `1.5px solid ${RISO.chalk}`,
                  borderRadius: 6,
                  padding: "14px 16px",
                  backgroundColor: RISO.coralBright,
                  color: RISO.ink,
                }}
              >
                <div
                  style={{
                    display: "flex",
                    justifyContent: "space-between",
                    alignItems: "baseline",
                    marginBottom: 10,
                  }}
                >
                  <span style={{ fontSize: 19, fontWeight: 700 }}>
                    Layer 2 · Per-Worktree Sandboxes
                  </span>
                  <span
                    style={{
                      fontFamily: FONTS.mono,
                      fontSize: 12.5,
                      fontWeight: 600,
                    }}
                  >
                    CoW fork
                  </span>
                </div>
                <div
                  style={{
                    display: "grid",
                    gridTemplateColumns: "repeat(3, 1fr)",
                    gap: 8,
                  }}
                >
                  {[
                    { name: "Sandbox A", wt: "main" },
                    { name: "Sandbox B", wt: "feat/auth" },
                    { name: "Sandbox C", wt: "--isolated" },
                  ].map((sb) => (
                    <div
                      key={sb.name}
                      style={{
                        backgroundColor: "rgba(16, 19, 25, 0.12)",
                        border: "1px solid rgba(16, 19, 25, 0.35)",
                        borderRadius: 4,
                        padding: "8px 10px",
                      }}
                    >
                      <div style={{ fontWeight: 700, fontSize: 14 }}>
                        {sb.name}
                      </div>
                      <div
                        style={{
                          fontFamily: FONTS.mono,
                          fontSize: 12,
                          marginTop: 2,
                        }}
                      >
                        {sb.wt}
                      </div>
                    </div>
                  ))}
                </div>
                <div
                  style={{
                    marginTop: 10,
                    fontFamily: FONTS.mono,
                    fontSize: 12.5,
                    fontWeight: 600,
                  }}
                >
                  offrigd Worker · cgroup v2 OOM guard · ctime secret scan
                </div>
              </div>

              {/* Layer 1: Deps Snapshot */}
              <div
                style={{
                  border: `1.5px solid ${RISO.chalk}`,
                  borderRadius: 6,
                  padding: "14px 16px",
                  backgroundColor: RISO.overprint,
                  color: RISO.chalk,
                }}
              >
                <div
                  style={{
                    display: "flex",
                    justifyContent: "space-between",
                    alignItems: "baseline",
                  }}
                >
                  <span style={{ fontSize: 18, fontWeight: 700 }}>
                    Layer 1 · Deps Snapshot
                  </span>
                  <span
                    style={{
                      fontFamily: FONTS.mono,
                      fontSize: 12.5,
                      color: RISO.chalkMuted,
                    }}
                  >
                    lockfile-keyed
                  </span>
                </div>
                <div
                  style={{
                    marginTop: 6,
                    fontFamily: FONTS.mono,
                    fontSize: 13,
                    color: RISO.chalkMuted,
                  }}
                >
                  Remote-only paths stay warm: target/ · node_modules/ · .venv/
                </div>
              </div>

              {/* Layer 0: Base Snapshot */}
              <div
                style={{
                  border: `1px solid ${RISO.chalkRule}`,
                  borderRadius: 6,
                  padding: "14px 16px",
                  backgroundColor: "rgba(20, 27, 82, 0.45)",
                  color: RISO.chalk,
                }}
              >
                <div
                  style={{
                    display: "flex",
                    justifyContent: "space-between",
                    alignItems: "baseline",
                  }}
                >
                  <span style={{ fontSize: 18, fontWeight: 700 }}>
                    Layer 0 · Base Snapshot
                  </span>
                  <span
                    style={{
                      fontFamily: FONTS.mono,
                      fontSize: 12.5,
                      color: RISO.chalkMuted,
                    }}
                  >
                    shared across repos
                  </span>
                </div>
                <div
                  style={{
                    marginTop: 6,
                    fontFamily: FONTS.mono,
                    fontSize: 13,
                    color: RISO.chalkMuted,
                  }}
                >
                  OS + mise.toml toolchains + packages · offrig snap save
                </div>
              </div>
            </div>
          </div>

          {/* Bottom Worker note */}
          <div
            style={{
              paddingTop: 14,
              borderTop: `1px solid ${RISO.chalkRule}`,
              display: "flex",
              justifyContent: "space-between",
              fontFamily: FONTS.mono,
              fontSize: 13,
              color: RISO.chalkMuted,
            }}
          >
            <span>Streamed stdout / stderr / TTY</span>
            <span>Exit-code parity + -p / -R ports</span>
          </div>
        </div>

        {/* Column 3: Provider-Agnostic Rigs & Guarded Write-back */}
        <div
          style={{
            padding: "32px 48px 28px 36px",
            display: "flex",
            flexDirection: "column",
            justifyContent: "space-between",
            backgroundColor: RISO.paper,
          }}
        >
          <div>
            <h2
              style={{
                margin: 0,
                fontSize: 30,
                fontWeight: 700,
                letterSpacing: "-0.025em",
                lineHeight: 1.15,
              }}
            >
              One CLI, every Provider
            </h2>
            <p
              style={{
                margin: "8px 0 0",
                fontSize: 15.5,
                lineHeight: 1.45,
                color: RISO.inkMuted,
              }}
            >
              Switch Rigs with{" "}
              <code style={{ fontFamily: FONTS.mono, color: RISO.ink }}>
                --rig &lt;name&gt;
              </code>
              . Client-driven over one narrow Provider seam.
            </p>

            {/* Flat 2x4 Provider Ledger */}
            <div
              style={{
                marginTop: 16,
                borderTop: `1.5px solid ${RISO.ruleStrong}`,
                borderBottom: `1px solid ${RISO.rule}`,
                display: "grid",
                gridTemplateColumns: "1fr 1fr",
              }}
            >
              {PROVIDERS.map((p, idx) => (
                <div
                  key={p.name}
                  style={{
                    padding: "9px 10px 9px 0",
                    paddingLeft: idx % 2 === 1 ? 14 : 0,
                    borderBottom:
                      idx < PROVIDERS.length - 2
                        ? `1px solid ${RISO.rule}`
                        : "none",
                    borderLeft:
                      idx % 2 === 1 ? `1px solid ${RISO.rule}` : "none",
                  }}
                >
                  <div
                    style={{
                      display: "flex",
                      alignItems: "center",
                      gap: 8,
                    }}
                  >
                    <span
                      style={{
                        width: 9,
                        height: 9,
                        backgroundColor:
                          p.accent === "coral"
                            ? RISO.coralBright
                            : RISO.cobalt,
                        transform: "skewX(-22deg)",
                        display: "inline-block",
                        flexShrink: 0,
                      }}
                    />
                    <span
                      style={{
                        fontFamily: FONTS.mono,
                        fontSize: 14,
                        fontWeight: 600,
                        color: RISO.ink,
                      }}
                    >
                      {p.name}
                    </span>
                  </div>
                  <div
                    style={{
                      marginTop: 3,
                      paddingLeft: 17,
                      fontSize: 13,
                      color: RISO.inkMuted,
                      lineHeight: 1.25,
                    }}
                  >
                    {p.note}
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Guarded Write-back Proof Box */}
          <div>
            <h3
              style={{
                margin: "0 0 10px",
                fontSize: 21,
                fontWeight: 700,
                letterSpacing: "-0.02em",
              }}
            >
              Guarded Write-back
            </h3>
            <div
              style={{
                border: `1px solid ${RISO.rule}`,
                borderRadius: 6,
                backgroundColor: RISO.surface,
                overflow: "hidden",
                fontFamily: FONTS.mono,
                fontSize: 13,
                lineHeight: 1.55,
              }}
            >
              <div
                style={{
                  padding: "8px 12px",
                  backgroundColor: RISO.surfaceAlt,
                  borderBottom: `1px solid ${RISO.rule}`,
                  display: "flex",
                  justifyContent: "space-between",
                }}
              >
                <span style={{ color: RISO.ink, fontWeight: 600 }}>
                  $ offrig cargo test -p offrig-protocol
                </span>
                <span style={{ color: RISO.cobalt, fontWeight: 600 }}>
                  exit 0
                </span>
              </div>
              <div style={{ padding: "10px 12px" }}>
                <div style={{ color: RISO.inkMuted }}>
                  offrig: Deps Snapshot warm · delta pushed
                </div>
                <div style={{ color: RISO.ink }}>
                  Running unittests src/lib.rs — ok
                </div>
                <div style={{ color: RISO.cobalt, fontWeight: 600 }}>
                  offrig: Write-back applied (0 conflicts)
                </div>
              </div>
              <div
                style={{
                  padding: "9px 12px",
                  borderTop: `1px solid ${RISO.rule}`,
                  backgroundColor: RISO.coralSoft,
                  display: "flex",
                  justifyContent: "space-between",
                  gap: 12,
                }}
              >
                <span style={{ color: RISO.coralLink, fontWeight: 600 }}>
                  Local edit mid-Run? Aborts safely — Worktree untouched.
                </span>
                <span
                  style={{
                    color: RISO.coralLink,
                    fontWeight: 600,
                    flexShrink: 0,
                  }}
                >
                  exit 124
                </span>
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Closing Carbon Install Band */}
      <div
        style={{
          height: 76,
          backgroundColor: RISO.ink,
          color: RISO.chalk,
          padding: "0 48px",
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          flexShrink: 0,
        }}
      >
        <div
          style={{
            display: "flex",
            alignItems: "center",
            gap: 24,
            fontFamily: FONTS.mono,
            fontSize: 15.5,
          }}
        >
          <span>
            <span style={{ color: RISO.coralDark }}>$</span> curl -fsSL
            https://offrig.dev/install.sh | bash
          </span>
          <span style={{ color: RISO.ruleDark }}>|</span>
          <span style={{ color: RISO.inkMutedDark }}>
            brew install spiritledsoftware/tap/offrig
          </span>
        </div>

        <div
          style={{
            display: "flex",
            alignItems: "center",
            gap: 16,
            fontFamily: FONTS.mono,
            fontSize: 16,
          }}
        >
          <span style={{ color: RISO.inkMutedDark }}>
            github.com/spiritledsoftware/offrig
          </span>
          <span
            style={{
              backgroundColor: RISO.coralBright,
              color: RISO.ink,
              fontWeight: 600,
              padding: "6px 14px",
              borderRadius: 4,
            }}
          >
            offrig.dev
          </span>
        </div>
      </div>
    </AbsoluteFill>
  );
};
