//! Declarative catalog, Draft 2020-12 `inputSchema`s, 4-hint `ToolAnnotations`, and strict
//! parameter parsing for all 19 `offrig_*` MCP tools (`ADR-0021`).

use std::collections::BTreeMap;
use std::sync::OnceLock;

use serde::Deserialize;
use serde_json::{Value, json};

use crate::cli::{ConflictPolicyArg, SnapBuildTarget, SnapKindArg};
use crate::mcp::output::OutputByteLimits;

/// Explicit 4-hint MCP `ToolAnnotations` declared on every `offrig_*` tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToolHints {
    pub read_only: bool,
    pub destructive: bool,
    pub idempotent: bool,
    pub open_world: bool,
}

/// Static descriptor for one MCP tool exposed by `offrig mcp`.
#[derive(Debug, Clone)]
pub struct ToolSpec {
    pub name: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    pub hints: ToolHints,
    pub input_schema: Value,
}

/// Cached slice of all 19 flat single-purpose `offrig_*` tools in canonical advertisement order.
pub fn all_tool_specs_cached() -> &'static [ToolSpec] {
    static SPECS: OnceLock<Vec<ToolSpec>> = OnceLock::new();
    SPECS.get_or_init(build_tool_specs).as_slice()
}

/// All 19 flat single-purpose `offrig_*` tools in canonical advertisement order.
pub fn all_tool_specs() -> Vec<ToolSpec> {
    all_tool_specs_cached().to_vec()
}

fn build_tool_specs() -> Vec<ToolSpec> {
    vec![
        // Execution & sync (2)
        ToolSpec {
            name: "offrig_run",
            title: "Run Command in Sandbox",
            description: "Run a command (direct argv array, never implicitly wrapped in a shell) inside the Worktree's persistent Sandbox or an ephemeral isolated fork, streaming bounded head+tail stdout/stderr, resource telemetry, OOM diagnostics, and automatic Write-back.",
            hints: ToolHints {
                read_only: false,
                destructive: true,
                idempotent: false,
                open_world: true,
            },
            input_schema: json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["cmd"],
                "properties": {
                    "cmd": {
                        "type": "array",
                        "minItems": 1,
                        "items": { "type": "string" },
                        "description": "Direct command argv array to execute inside the Sandbox (for example [\"cargo\", \"test\"])."
                    },
                    "cwd": {
                        "type": "string",
                        "description": "Local Worktree directory path (overrides --cwd and MCP roots)."
                    },
                    "rig": {
                        "type": "string",
                        "description": "Rig name (overrides --rig and layered config default_rig)."
                    },
                    "env": {
                        "type": "object",
                        "additionalProperties": { "type": "string" },
                        "description": "Literal KEY=VAL environment variables injected into the Run."
                    },
                    "pass_env": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Host environment variable names to pass through into the Run (equivalent to CLI `-e KEY`)."
                    },
                    "secrets": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Secret names referencing user-local [secrets.<NAME>] definitions (names only; values are resolved locally and redacted)."
                    },
                    "ports": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Sandbox loopback port forwards `[LOCAL:]REMOTE` (equivalent to CLI `-p`)."
                    },
                    "reverse_ports": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Reverse port forwards `[REMOTE:][localhost:]LOCAL` from laptop localhost into Sandbox localhost (equivalent to CLI `-R`)."
                    },
                    "no_ports": {
                        "type": "boolean",
                        "description": "Skip binding [run].ports from config for this Run (default: false)."
                    },
                    "isolated": {
                        "type": "boolean",
                        "description": "Run inside a fresh ephemeral Sandbox forked from the current Base/Deps Snapshot and delete it on exit (mutually exclusive with recreate)."
                    },
                    "recreate": {
                        "type": "boolean",
                        "description": "Reset the Worktree's persistent Sandbox from the current Base/Deps Snapshot before running (mutually exclusive with isolated)."
                    },
                    "ro": {
                        "type": "boolean",
                        "description": "Read-only mode: skip automatic source Write-back after the Run (may be combined with pull)."
                    },
                    "pull": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Glob patterns of remote files or Remote-only paths to pull back to the local Worktree after the Run."
                    },
                    "conflict": {
                        "type": "string",
                        "enum": ["fail", "overwrite", "keep-local"],
                        "description": "Write-back conflict policy when a synced file was edited both locally and remotely."
                    },
                    "report_file": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Path (relative to resolved cwd or absolute) where the redacted JSON summary RunReport is written atomically."
                    },
                    "timeout_secs": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Maximum Run duration in seconds (>= 1); sends SIGINT then SIGTERM on expiry and returns run_timeout."
                    },
                    "max_output_bytes": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Maximum captured bytes per stream (stdout/stderr independently) before UTF-8-safe 25% head / 75% tail truncation."
                    }
                }
            }),
        },
        ToolSpec {
            name: "offrig_sync_pull",
            title: "Pull Write-Back Changes",
            description: "Pull remote file changes from the Worktree's persistent Sandbox back to the local Worktree, recovering from Write-back conflicts (exit 124) or pulling matching Remote-only paths.",
            hints: ToolHints {
                read_only: false,
                destructive: true,
                idempotent: false,
                open_world: false,
            },
            input_schema: json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "cwd": {
                        "type": "string",
                        "description": "Local Worktree directory path."
                    },
                    "rig": {
                        "type": "string",
                        "description": "Rig name."
                    },
                    "conflict": {
                        "type": "string",
                        "enum": ["fail", "overwrite", "keep-local"],
                        "description": "Conflict policy for Write-back (`overwrite` forces remote changes; `keep-local` preserves local edits)."
                    },
                    "pull": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Additional glob patterns of remote files to pull back to the local Worktree."
                    }
                }
            }),
        },
        // Read-only inspection (8 — exact `--read-only` set)
        ToolSpec {
            name: "offrig_status",
            title: "Inspect Worktree Status",
            description: "Inspect the active Rig, Worktree layout, Environment hash, Base Snapshot and Deps Snapshot cache state, persistent Sandbox state, and drift flags.",
            hints: ToolHints {
                read_only: true,
                destructive: false,
                idempotent: true,
                open_world: false,
            },
            input_schema: json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "cwd": {
                        "type": "string",
                        "description": "Local Worktree directory path."
                    },
                    "rig": {
                        "type": "string",
                        "description": "Rig name."
                    }
                }
            }),
        },
        ToolSpec {
            name: "offrig_doctor",
            title: "Run Workstation & Rig Diagnostics",
            description: "Run read-only workstation and Rig diagnostics covering CLI version, config layers, Local daemon health, Worker sidecars, SSH client, Shims, and optional live Rig probes.",
            hints: ToolHints {
                read_only: true,
                destructive: false,
                idempotent: true,
                open_world: false,
            },
            input_schema: json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "cwd": {
                        "type": "string",
                        "description": "Optional local Worktree directory path for repository config inspection."
                    },
                    "rig": {
                        "type": "string",
                        "description": "Probe only the named Rig (mutually exclusive with all)."
                    },
                    "all": {
                        "type": "boolean",
                        "description": "Probe implicit local plus all configured Rigs (mutually exclusive with rig)."
                    },
                    "offline": {
                        "type": "boolean",
                        "description": "Skip all live Rig probes and run local workstation checks only."
                    }
                }
            }),
        },
        ToolSpec {
            name: "offrig_rig_list",
            title: "List Configured Rigs",
            description: "List all configured Rigs (plus implicit local) from user-global configuration without probing the network.",
            hints: ToolHints {
                read_only: true,
                destructive: false,
                idempotent: true,
                open_world: false,
            },
            input_schema: json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {}
            }),
        },
        ToolSpec {
            name: "offrig_rig_status",
            title: "Inspect Live Rig Status",
            description: "Probe live operational status, Provider capabilities, resource ceilings (max_cpu, max_memory_mib, max_disk_mib), and Sandbox/Snapshot counts for one Rig or all Rigs.",
            hints: ToolHints {
                read_only: true,
                destructive: false,
                idempotent: true,
                open_world: false,
            },
            input_schema: json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "name": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Rig name to probe (defaults to effective default_rig; mutually exclusive with all)."
                    },
                    "all": {
                        "type": "boolean",
                        "description": "Probe all configured Rigs plus implicit local (mutually exclusive with name)."
                    }
                }
            }),
        },
        ToolSpec {
            name: "offrig_sandbox_list",
            title: "List Sandboxes",
            description: "List Sandboxes managed by offrig on the active Rig for the current repository or across all repositories.",
            hints: ToolHints {
                read_only: true,
                destructive: false,
                idempotent: true,
                open_world: false,
            },
            input_schema: json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "cwd": {
                        "type": "string",
                        "description": "Local Worktree directory path."
                    },
                    "rig": {
                        "type": "string",
                        "description": "Rig name."
                    },
                    "all": {
                        "type": "boolean",
                        "description": "Include Sandboxes from all repositories and any ephemeral Sandboxes."
                    }
                }
            }),
        },
        ToolSpec {
            name: "offrig_sandbox_status",
            title: "Inspect Sandbox Status",
            description: "Show detailed status, resource limits, effective lock hash, and drift flags for the current Worktree's Sandbox or a named Sandbox.",
            hints: ToolHints {
                read_only: true,
                destructive: false,
                idempotent: true,
                open_world: false,
            },
            input_schema: json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "cwd": {
                        "type": "string",
                        "description": "Local Worktree directory path."
                    },
                    "rig": {
                        "type": "string",
                        "description": "Rig name."
                    },
                    "target": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Optional Sandbox name or ID prefix (defaults to the current Worktree's persistent Sandbox)."
                    }
                }
            }),
        },
        ToolSpec {
            name: "offrig_snap_list",
            title: "List Snapshots",
            description: "List Base Snapshots, Deps Snapshots, and Saved Snapshots on the active Rig.",
            hints: ToolHints {
                read_only: true,
                destructive: false,
                idempotent: true,
                open_world: false,
            },
            input_schema: json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "cwd": {
                        "type": "string",
                        "description": "Local Worktree directory path."
                    },
                    "rig": {
                        "type": "string",
                        "description": "Rig name."
                    },
                    "kind": {
                        "type": "string",
                        "enum": ["base", "deps", "saved"],
                        "description": "Optional Snapshot kind filter."
                    },
                    "all": {
                        "type": "boolean",
                        "description": "Include Deps Snapshots and Saved Snapshots across all repositories."
                    }
                }
            }),
        },
        ToolSpec {
            name: "offrig_snap_inspect",
            title: "Inspect Snapshot Metadata",
            description: "Inspect detailed metadata for one Snapshot resolved by Saved Snapshot name, tag, or ID prefix.",
            hints: ToolHints {
                read_only: true,
                destructive: false,
                idempotent: true,
                open_world: false,
            },
            input_schema: json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["target"],
                "properties": {
                    "cwd": {
                        "type": "string",
                        "description": "Local Worktree directory path."
                    },
                    "rig": {
                        "type": "string",
                        "description": "Rig name."
                    },
                    "target": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Saved Snapshot name, tag, or ID prefix."
                    }
                }
            }),
        },
        // Sandbox mutations (4)
        ToolSpec {
            name: "offrig_sandbox_resize",
            title: "Resize Sandbox Resources",
            description: "Live-resize CPU, memory (MiB), and/or disk (MiB) limits on the current Worktree's Sandbox or a named Sandbox (at least one of cpu, memory_mib, or disk_mib is required).",
            hints: ToolHints {
                read_only: false,
                destructive: false,
                idempotent: true,
                open_world: false,
            },
            input_schema: json!({
                "type": "object",
                "additionalProperties": false,
                "anyOf": [
                    { "required": ["cpu"] },
                    { "required": ["memory_mib"] },
                    { "required": ["disk_mib"] }
                ],
                "properties": {
                    "cwd": {
                        "type": "string",
                        "description": "Local Worktree directory path."
                    },
                    "rig": {
                        "type": "string",
                        "description": "Rig name."
                    },
                    "target": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Optional Sandbox name or ID prefix (defaults to the current Worktree's persistent Sandbox)."
                    },
                    "cpu": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "vCPU count (>= 1)."
                    },
                    "memory_mib": {
                        "type": "integer",
                        "minimum": 64,
                        "description": "Memory limit in MiB (>= 64)."
                    },
                    "disk_mib": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Disk limit in MiB (rejected on Providers without live disk resize)."
                    }
                }
            }),
        },
        ToolSpec {
            name: "offrig_sandbox_reset",
            title: "Reset Worktree Sandbox",
            description: "Ensure current Base Snapshot and Deps Snapshot exist, then delete and re-fork the current Worktree's persistent Sandbox cleanly.",
            hints: ToolHints {
                read_only: false,
                destructive: true,
                idempotent: false,
                open_world: false,
            },
            input_schema: json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "cwd": {
                        "type": "string",
                        "description": "Local Worktree directory path."
                    },
                    "rig": {
                        "type": "string",
                        "description": "Rig name."
                    }
                }
            }),
        },
        ToolSpec {
            name: "offrig_sandbox_stop",
            title: "Stop Sandbox",
            description: "Stop the current Worktree's persistent Sandbox or a single named Sandbox (idempotent).",
            hints: ToolHints {
                read_only: false,
                destructive: false,
                idempotent: true,
                open_world: false,
            },
            input_schema: json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "cwd": {
                        "type": "string",
                        "description": "Local Worktree directory path."
                    },
                    "rig": {
                        "type": "string",
                        "description": "Rig name."
                    },
                    "target": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Optional Sandbox name or ID prefix (defaults to the current Worktree's persistent Sandbox)."
                    }
                }
            }),
        },
        ToolSpec {
            name: "offrig_sandbox_rm",
            title: "Remove Sandbox",
            description: "Delete the current Worktree's persistent Sandbox or a single named Sandbox.",
            hints: ToolHints {
                read_only: false,
                destructive: true,
                idempotent: false,
                open_world: false,
            },
            input_schema: json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "cwd": {
                        "type": "string",
                        "description": "Local Worktree directory path."
                    },
                    "rig": {
                        "type": "string",
                        "description": "Rig name."
                    },
                    "target": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Optional Sandbox name or ID prefix (defaults to the current Worktree's persistent Sandbox)."
                    }
                }
            }),
        },
        // Snapshot mutations (5)
        ToolSpec {
            name: "offrig_snap_build",
            title: "Build Base and Deps Snapshots",
            description: "Build the Base Snapshot and/or Deps Snapshot for the current Worktree's Environment and lockfiles.",
            hints: ToolHints {
                read_only: false,
                destructive: false,
                idempotent: true,
                open_world: true,
            },
            input_schema: json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "cwd": {
                        "type": "string",
                        "description": "Local Worktree directory path."
                    },
                    "rig": {
                        "type": "string",
                        "description": "Rig name."
                    },
                    "target": {
                        "type": "string",
                        "enum": ["base", "deps", "all"],
                        "description": "Snapshot layer to build (`base`, `deps`, or `all`; default: `all`)."
                    },
                    "force": {
                        "type": "boolean",
                        "description": "Rebuild even when a cached Snapshot already exists."
                    },
                    "no_cache": {
                        "type": "boolean",
                        "description": "Disable image layer cache during Base Snapshot builds."
                    }
                }
            }),
        },
        ToolSpec {
            name: "offrig_snap_save",
            title: "Save Named Snapshot",
            description: "Capture a named Saved Snapshot from the current Worktree's persistent Sandbox after running the Worker's pre-snapshot secret scan (unless allow_secrets is explicitly true).",
            hints: ToolHints {
                read_only: false,
                destructive: false,
                idempotent: false,
                open_world: false,
            },
            input_schema: json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["name"],
                "properties": {
                    "cwd": {
                        "type": "string",
                        "description": "Local Worktree directory path."
                    },
                    "rig": {
                        "type": "string",
                        "description": "Rig name."
                    },
                    "name": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Saved Snapshot name (`[A-Za-z0-9][A-Za-z0-9._-]{0,63}`)."
                    },
                    "force": {
                        "type": "boolean",
                        "description": "Overwrite an existing Saved Snapshot with the same name."
                    },
                    "allow_secrets": {
                        "type": "boolean",
                        "description": "Skip the Worker pre-snapshot secret scan and emit a warning (default: false; only pass true with explicit user approval)."
                    }
                }
            }),
        },
        ToolSpec {
            name: "offrig_snap_rollback",
            title: "Rollback Sandbox to Saved Snapshot",
            description: "Non-interactively replace or restore the current Worktree's persistent Sandbox from a named Saved Snapshot.",
            hints: ToolHints {
                read_only: false,
                destructive: true,
                idempotent: false,
                open_world: false,
            },
            input_schema: json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["name"],
                "properties": {
                    "cwd": {
                        "type": "string",
                        "description": "Local Worktree directory path."
                    },
                    "rig": {
                        "type": "string",
                        "description": "Rig name."
                    },
                    "name": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Name of the Saved Snapshot to restore."
                    }
                }
            }),
        },
        ToolSpec {
            name: "offrig_snap_prune",
            title: "Prune Old Snapshots",
            description: "Prune old Deps Snapshots, unreferenced Base Snapshots, and intermediate Snapshots while protecting Saved Snapshots and active Sandboxes.",
            hints: ToolHints {
                read_only: false,
                destructive: true,
                idempotent: true,
                open_world: false,
            },
            input_schema: json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "cwd": {
                        "type": "string",
                        "description": "Local Worktree directory path."
                    },
                    "rig": {
                        "type": "string",
                        "description": "Rig name."
                    },
                    "keep": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Number of newest Deps Snapshots to keep per (repo, arch) (default: 2)."
                    },
                    "older_than": {
                        "type": "string",
                        "minLength": 2,
                        "description": "Only prune Snapshots older than `<pos_int><m|h|d|w>` (for example `7d`, `24h`)."
                    },
                    "dry_run": {
                        "type": "boolean",
                        "description": "Preview which Snapshots would be pruned without deleting them."
                    }
                }
            }),
        },
        ToolSpec {
            name: "offrig_snap_rm",
            title: "Remove Snapshot",
            description: "Delete one Snapshot by Saved Snapshot name, tag, or ID prefix (refuses if currently in use by any Sandbox).",
            hints: ToolHints {
                read_only: false,
                destructive: true,
                idempotent: false,
                open_world: false,
            },
            input_schema: json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["target"],
                "properties": {
                    "cwd": {
                        "type": "string",
                        "description": "Local Worktree directory path."
                    },
                    "rig": {
                        "type": "string",
                        "description": "Rig name."
                    },
                    "target": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Saved Snapshot name, tag, or ID prefix."
                    }
                }
            }),
        },
    ]
}

/// Filter tool descriptors for `tools/list` honoring `--read-only`.
pub fn list_tools_payload(read_only: bool) -> Value {
    let tools: Vec<Value> = all_tool_specs_cached()
        .iter()
        .filter(|spec| !read_only || spec.hints.read_only)
        .map(|spec| {
            json!({
                "name": spec.name,
                "title": spec.title,
                "description": spec.description,
                "inputSchema": spec.input_schema,
                "annotations": {
                    "title": spec.title,
                    "readOnlyHint": spec.hints.read_only,
                    "destructiveHint": spec.hints.destructive,
                    "idempotentHint": spec.hints.idempotent,
                    "openWorldHint": spec.hints.open_world
                }
            })
        })
        .collect();
    json!({ "tools": tools })
}

/// Build an MCP `CallToolResult` populating both `structuredContent` and a backwards-compatible
/// compact JSON `content[0].text` block (`MCP 2025-11-25` `SHOULD`).
pub fn build_call_tool_result(envelope: Value, is_error: bool) -> Result<Value, String> {
    let compact = serde_json::to_string(&envelope)
        .map_err(|err| format!("failed serializing tool envelope: {err}"))?;
    Ok(json!({
        "content": [
            {
                "type": "text",
                "text": compact
            }
        ],
        "structuredContent": envelope,
        "isError": is_error
    }))
}

/// Return `true` iff `name` is one of the 8 read-only inspection tools permitted under `--read-only`.
pub fn is_read_only_tool(name: &str) -> bool {
    all_tool_specs_cached()
        .iter()
        .any(|spec| spec.name == name && spec.hints.read_only)
}

// ---------------------------------------------------------------------------
// Strictly typed tool inputs (`#[serde(deny_unknown_fields)]` -> JSON-RPC -32602)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum McpConflictArg {
    Fail,
    Overwrite,
    KeepLocal,
}

impl McpConflictArg {
    pub fn to_cli(self) -> ConflictPolicyArg {
        match self {
            Self::Fail => ConflictPolicyArg::Fail,
            Self::Overwrite => ConflictPolicyArg::Overwrite,
            Self::KeepLocal => ConflictPolicyArg::KeepLocal,
        }
    }
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpSnapKindArg {
    Base,
    Deps,
    Saved,
}

impl McpSnapKindArg {
    pub fn to_cli(self) -> SnapKindArg {
        match self {
            Self::Base => SnapKindArg::Base,
            Self::Deps => SnapKindArg::Deps,
            Self::Saved => SnapKindArg::Saved,
        }
    }
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpSnapBuildTargetArg {
    Base,
    Deps,
    All,
}

impl McpSnapBuildTargetArg {
    pub fn to_cli(self) -> SnapBuildTarget {
        match self {
            Self::Base => SnapBuildTarget::Base,
            Self::Deps => SnapBuildTarget::Deps,
            Self::All => SnapBuildTarget::All,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunToolArgs {
    pub cmd: Vec<String>,
    pub cwd: Option<String>,
    pub rig: Option<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub pass_env: Vec<String>,
    #[serde(default)]
    pub secrets: Vec<String>,
    #[serde(default)]
    pub ports: Vec<String>,
    #[serde(default)]
    pub reverse_ports: Vec<String>,
    #[serde(default)]
    pub no_ports: bool,
    #[serde(default)]
    pub isolated: bool,
    #[serde(default)]
    pub recreate: bool,
    #[serde(default)]
    pub ro: bool,
    #[serde(default)]
    pub pull: Vec<String>,
    pub conflict: Option<McpConflictArg>,
    pub report_file: Option<String>,
    pub timeout_secs: Option<u64>,
    pub max_output_bytes: Option<usize>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncPullToolArgs {
    pub cwd: Option<String>,
    pub rig: Option<String>,
    pub conflict: Option<McpConflictArg>,
    #[serde(default)]
    pub pull: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusToolArgs {
    pub cwd: Option<String>,
    pub rig: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DoctorToolArgs {
    pub cwd: Option<String>,
    pub rig: Option<String>,
    #[serde(default)]
    pub all: bool,
    #[serde(default)]
    pub offline: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RigListToolArgs {}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RigStatusToolArgs {
    pub name: Option<String>,
    #[serde(default)]
    pub all: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxListToolArgs {
    pub cwd: Option<String>,
    pub rig: Option<String>,
    #[serde(default)]
    pub all: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxTargetToolArgs {
    pub cwd: Option<String>,
    pub rig: Option<String>,
    pub target: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxResetToolArgs {
    pub cwd: Option<String>,
    pub rig: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxResizeToolArgs {
    pub cwd: Option<String>,
    pub rig: Option<String>,
    pub target: Option<String>,
    pub cpu: Option<u32>,
    pub memory_mib: Option<u64>,
    pub disk_mib: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapListToolArgs {
    pub cwd: Option<String>,
    pub rig: Option<String>,
    pub kind: Option<McpSnapKindArg>,
    #[serde(default)]
    pub all: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapTargetToolArgs {
    pub cwd: Option<String>,
    pub rig: Option<String>,
    pub target: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapBuildToolArgs {
    pub cwd: Option<String>,
    pub rig: Option<String>,
    pub target: Option<McpSnapBuildTargetArg>,
    #[serde(default)]
    pub force: bool,
    #[serde(default)]
    pub no_cache: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapSaveToolArgs {
    pub cwd: Option<String>,
    pub rig: Option<String>,
    pub name: String,
    #[serde(default)]
    pub force: bool,
    #[serde(default)]
    pub allow_secrets: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapRollbackToolArgs {
    pub cwd: Option<String>,
    pub rig: Option<String>,
    pub name: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapPruneToolArgs {
    pub cwd: Option<String>,
    pub rig: Option<String>,
    pub keep: Option<usize>,
    pub older_than: Option<String>,
    #[serde(default)]
    pub dry_run: bool,
}

/// Validated typed call payload for one of the 19 `offrig_*` tools.
#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
pub enum ParsedToolCall {
    Run(RunToolArgs),
    SyncPull(SyncPullToolArgs),
    Status(StatusToolArgs),
    Doctor(DoctorToolArgs),
    RigList(RigListToolArgs),
    RigStatus(RigStatusToolArgs),
    SandboxList(SandboxListToolArgs),
    SandboxStatus(SandboxTargetToolArgs),
    SandboxResize(SandboxResizeToolArgs),
    SandboxReset(SandboxResetToolArgs),
    SandboxStop(SandboxTargetToolArgs),
    SandboxRm(SandboxTargetToolArgs),
    SnapList(SnapListToolArgs),
    SnapInspect(SnapTargetToolArgs),
    SnapBuild(SnapBuildToolArgs),
    SnapSave(SnapSaveToolArgs),
    SnapRollback(SnapRollbackToolArgs),
    SnapPrune(SnapPruneToolArgs),
    SnapRm(SnapTargetToolArgs),
}

/// Parse and validate `tools/call` arguments into a [`ParsedToolCall`].
///
/// Any `Err(msg)` maps directly to JSON-RPC `-32602` (`InvalidParams`).
pub fn parse_tool_call(
    name: &str,
    raw_args: Value,
    read_only: bool,
    output_limits: OutputByteLimits,
) -> Result<ParsedToolCall, String> {
    let Some(spec) = all_tool_specs_cached().iter().find(|s| s.name == name) else {
        return Err(format!("unknown MCP tool `{name}`"));
    };
    if read_only && !spec.hints.read_only {
        return Err(format!(
            "tool `{name}` is disabled because `offrig mcp` is running with `--read-only`"
        ));
    }
    let args_val = match raw_args {
        Value::Null => json!({}),
        Value::Object(_) => raw_args,
        other => {
            return Err(format!(
                "tool `{name}` arguments must be a JSON object, got {other}"
            ));
        }
    };

    fn de<T: for<'de> Deserialize<'de>>(name: &str, v: Value) -> Result<T, String> {
        serde_json::from_value(v).map_err(|err| format!("invalid arguments for `{name}`: {err}"))
    }

    match name {
        "offrig_run" => {
            let args: RunToolArgs = de(name, args_val)?;
            if args.cmd.is_empty() {
                return Err("`cmd` must be a non-empty array of strings".to_string());
            }
            if args.isolated && args.recreate {
                return Err("`isolated` and `recreate` are mutually exclusive".to_string());
            }
            if args.timeout_secs == Some(0) {
                return Err("`timeout_secs` must be >= 1".to_string());
            }
            if let Some(cap) = args.max_output_bytes {
                if cap == 0 {
                    return Err("`max_output_bytes` must be >= 1".to_string());
                }
                if cap > output_limits.ceiling_bytes {
                    return Err(format!(
                        "`max_output_bytes` ({cap}) exceeds active ceiling mcp_max_output_bytes ({} bytes); \
                         raise it via OFFRIG_MCP_MAX_OUTPUT_BYTES",
                        output_limits.ceiling_bytes
                    ));
                }
            }
            for (k, v) in &args.env {
                if k.is_empty() || k.contains('=') || k.contains('\0') {
                    return Err(format!(
                        "invalid `env` variable name `{}`",
                        k.replace('\0', "\\0")
                    ));
                }
                if v.contains('\0') {
                    return Err(format!("invalid `env` value for `{k}`: contains NUL byte"));
                }
            }
            for k in &args.pass_env {
                if k.is_empty() || k.contains('=') || k.contains('\0') {
                    return Err(format!(
                        "invalid `pass_env` variable name `{}`",
                        k.replace('\0', "\\0")
                    ));
                }
            }
            for s in &args.secrets {
                if s.is_empty() || s.contains('=') || s.contains('\0') {
                    return Err("invalid secret name in `secrets`".to_string());
                }
            }
            for p in &args.ports {
                if p.trim().is_empty() {
                    return Err("`ports` entries must not be empty".to_string());
                }
            }
            for rp in &args.reverse_ports {
                if rp.trim().is_empty() {
                    return Err("`reverse_ports` entries must not be empty".to_string());
                }
            }
            for g in &args.pull {
                if g.trim().is_empty() {
                    return Err("`pull` glob patterns must not be empty".to_string());
                }
            }
            if let Some(ref rf) = args.report_file
                && rf.trim().is_empty()
            {
                return Err("`report_file` must not be empty".to_string());
            }
            Ok(ParsedToolCall::Run(args))
        }
        "offrig_sync_pull" => {
            let args: SyncPullToolArgs = de(name, args_val)?;
            for g in &args.pull {
                if g.trim().is_empty() {
                    return Err("`pull` glob patterns must not be empty".to_string());
                }
            }
            Ok(ParsedToolCall::SyncPull(args))
        }
        "offrig_status" => Ok(ParsedToolCall::Status(de(name, args_val)?)),
        "offrig_doctor" => {
            let args: DoctorToolArgs = de(name, args_val)?;
            if args.rig.is_some() && args.all {
                return Err("`rig` and `all` are mutually exclusive on `offrig_doctor`".to_string());
            }
            Ok(ParsedToolCall::Doctor(args))
        }
        "offrig_rig_list" => Ok(ParsedToolCall::RigList(de(name, args_val)?)),
        "offrig_rig_status" => {
            let args: RigStatusToolArgs = de(name, args_val)?;
            if args.name.is_some() && args.all {
                return Err(
                    "`name` and `all` are mutually exclusive on `offrig_rig_status`".to_string(),
                );
            }
            if args.name.as_deref().is_some_and(str::is_empty) {
                return Err("`name` must not be empty".to_string());
            }
            Ok(ParsedToolCall::RigStatus(args))
        }
        "offrig_sandbox_list" => Ok(ParsedToolCall::SandboxList(de(name, args_val)?)),
        "offrig_sandbox_status" => {
            let args: SandboxTargetToolArgs = de(name, args_val)?;
            if args.target.as_deref().is_some_and(str::is_empty) {
                return Err("`target` must not be empty".to_string());
            }
            Ok(ParsedToolCall::SandboxStatus(args))
        }
        "offrig_sandbox_resize" => {
            let args: SandboxResizeToolArgs = de(name, args_val)?;
            if args.cpu.is_none() && args.memory_mib.is_none() && args.disk_mib.is_none() {
                return Err(
                    "specify at least one of `cpu`, `memory_mib`, or `disk_mib`".to_string()
                );
            }
            if args.cpu == Some(0) {
                return Err("`cpu` must be >= 1".to_string());
            }
            if args.memory_mib.is_some_and(|m| m < 64) {
                return Err("`memory_mib` must be >= 64".to_string());
            }
            if args.disk_mib == Some(0) {
                return Err("`disk_mib` must be >= 1".to_string());
            }
            if args.target.as_deref().is_some_and(str::is_empty) {
                return Err("`target` must not be empty".to_string());
            }
            Ok(ParsedToolCall::SandboxResize(args))
        }
        "offrig_sandbox_reset" => Ok(ParsedToolCall::SandboxReset(de(name, args_val)?)),
        "offrig_sandbox_stop" => {
            let args: SandboxTargetToolArgs = de(name, args_val)?;
            if args.target.as_deref().is_some_and(str::is_empty) {
                return Err("`target` must not be empty".to_string());
            }
            Ok(ParsedToolCall::SandboxStop(args))
        }
        "offrig_sandbox_rm" => {
            let args: SandboxTargetToolArgs = de(name, args_val)?;
            if args.target.as_deref().is_some_and(str::is_empty) {
                return Err("`target` must not be empty".to_string());
            }
            Ok(ParsedToolCall::SandboxRm(args))
        }
        "offrig_snap_list" => Ok(ParsedToolCall::SnapList(de(name, args_val)?)),
        "offrig_snap_inspect" => {
            let args: SnapTargetToolArgs = de(name, args_val)?;
            if args.target.trim().is_empty() {
                return Err("`target` must not be empty".to_string());
            }
            Ok(ParsedToolCall::SnapInspect(args))
        }
        "offrig_snap_build" => Ok(ParsedToolCall::SnapBuild(de(name, args_val)?)),
        "offrig_snap_save" => {
            let args: SnapSaveToolArgs = de(name, args_val)?;
            if args.name.trim().is_empty() {
                return Err("`name` must not be empty".to_string());
            }
            Ok(ParsedToolCall::SnapSave(args))
        }
        "offrig_snap_rollback" => {
            let args: SnapRollbackToolArgs = de(name, args_val)?;
            if args.name.trim().is_empty() {
                return Err("`name` must not be empty".to_string());
            }
            Ok(ParsedToolCall::SnapRollback(args))
        }
        "offrig_snap_prune" => {
            let args: SnapPruneToolArgs = de(name, args_val)?;
            if args.older_than.as_deref().is_some_and(|s| s.len() < 2) {
                return Err("`older_than` must be `<pos_int><m|h|d|w>`".to_string());
            }
            Ok(ParsedToolCall::SnapPrune(args))
        }
        "offrig_snap_rm" => {
            let args: SnapTargetToolArgs = de(name, args_val)?;
            if args.target.trim().is_empty() {
                return Err("`target` must not be empty".to_string());
            }
            Ok(ParsedToolCall::SnapRm(args))
        }
        _ => Err(format!("unknown MCP tool `{name}`")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_has_19_tools_with_8_read_only_tools_and_explicit_annotations() {
        let specs = all_tool_specs();
        assert_eq!(specs.len(), 19);
        let ro_count = specs.iter().filter(|s| s.hints.read_only).count();
        assert_eq!(ro_count, 8);

        let full = list_tools_payload(false);
        assert_eq!(full["tools"].as_array().unwrap().len(), 19);

        let ro_only = list_tools_payload(true);
        let ro_tools = ro_only["tools"].as_array().unwrap();
        assert_eq!(ro_tools.len(), 8);
        for t in ro_tools {
            assert_eq!(t["annotations"]["readOnlyHint"], true);
            assert_eq!(t["annotations"]["destructiveHint"], false);
            assert_eq!(t["annotations"]["idempotentHint"], true);
            assert_eq!(t["annotations"]["openWorldHint"], false);
        }
    }
}
