use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::config::SyncConflictPolicy;
use crate::error::OffrigError;

/// All 16 reserved management subcommands from `docs/architecture/overview.md`, `ADR-0021`, `ADR-0022`, and `ADR-0023`.
pub const RESERVED_SUBCOMMANDS: &[&str] = &[
    "run",
    "shell",
    "snap",
    "sandbox",
    "sync",
    "rig",
    "daemon",
    "init",
    "status",
    "doctor",
    "shim",
    "mcp",
    "skill",
    "update",
    "telemetry",
    "version",
];

/// CLI value enum for `--conflict <fail|overwrite|keep-local>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ConflictPolicyArg {
    Fail,
    Overwrite,
    #[value(name = "keep-local")]
    KeepLocal,
}

impl ConflictPolicyArg {
    pub fn to_policy(self) -> SyncConflictPolicy {
        match self {
            Self::Fail => SyncConflictPolicy::Fail,
            Self::Overwrite => SyncConflictPolicy::Overwrite,
            Self::KeepLocal => SyncConflictPolicy::KeepLocal,
        }
    }
}

/// Structured output format requested by `--json[=summary|stream]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum JsonMode {
    Summary,
    Stream,
}

/// Parsed **Run** flags (flags preceding `<cmd...>` or `--`).
#[derive(Debug, Default, Clone, PartialEq, Eq, Parser)]
#[command(
    name = "offrig",
    version,
    about = "Offload local commands onto snapshotted remote containers and VMs",
    override_usage = "offrig [OPTIONS] [--] <COMMAND>...\n       offrig run [OPTIONS] [--] <COMMAND>...\n       offrig <shell|snap|sandbox|sync|rig|daemon|init|status|doctor|shim|mcp|skill|update|telemetry|version> [ARGS]..."
)]
pub struct RunArgs {
    /// Target Rig name (overrides `offrig.local.toml`, `offrig.toml`, and `config.toml`).
    #[arg(long)]
    pub rig: Option<String>,

    /// Pass an environment variable (`KEY=VAL`, or `KEY` from the local environment).
    #[arg(short = 'e', long = "env", value_name = "KEY[=VAL]")]
    pub env: Vec<String>,

    /// Inject a local-only named secret defined under `[secrets.<NAME>]` (name-only, repeatable).
    #[arg(long = "secret", value_name = "NAME")]
    pub secret: Vec<String>,

    /// Forward a Sandbox loopback port to laptop localhost (`[LOCAL:]REMOTE`, repeatable).
    #[arg(short = 'p', long = "port", value_name = "[LOCAL:]REMOTE")]
    pub port: Vec<String>,

    /// Reverse-forward a laptop localhost port into Sandbox localhost (`[REMOTE:][localhost:]LOCAL`, repeatable).
    #[arg(short = 'R', long = "reverse-port", value_name = "[REMOTE:]LOCAL")]
    pub reverse_port: Vec<String>,

    /// Do not bind `[run].ports` from config for this Run.
    #[arg(long = "no-ports")]
    pub no_ports: bool,

    /// Emit structured JSON telemetry (`--json` / `--json=summary`, or `--json=stream` for NDJSON).
    #[arg(
        long = "json",
        value_name = "MODE",
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "summary"
    )]
    pub json: Option<JsonMode>,

    /// Stream output normally to the terminal and write the JSON summary envelope to `<PATH>`.
    #[arg(long = "report-file", value_name = "PATH")]
    pub report_file: Option<PathBuf>,

    /// Force PTY allocation for the remote Run.
    #[arg(short = 't', long = "tty", conflicts_with = "no_tty")]
    pub tty: bool,

    /// Disable PTY allocation (always use non-PTY pipes).
    #[arg(short = 'T', long = "no-tty", conflicts_with = "tty")]
    pub no_tty: bool,

    /// Run inside a fresh ephemeral Sandbox forked from the current Deps/Base Snapshot and delete it on exit.
    #[arg(long = "isolated", conflicts_with = "recreate")]
    pub isolated: bool,

    /// Reset the Worktree's persistent Sandbox from the current Base/Deps Snapshot before running.
    #[arg(long = "recreate", conflicts_with = "isolated")]
    pub recreate: bool,

    /// Read-only mode: skip automatic source Write-back after the Run (may be combined with `--pull`).
    #[arg(long = "ro")]
    pub ro: bool,

    /// Pull remote files matching `<GLOB>` back to the local Worktree after the Run (repeatable).
    #[arg(long = "pull", value_name = "GLOB")]
    pub pull: Vec<String>,

    /// Conflict policy for smart Write-back (`fail`, `overwrite`, or `keep-local`).
    #[arg(long = "conflict", value_enum)]
    pub conflict: Option<ConflictPolicyArg>,

    /// Bypass the Local daemon and run in-process.
    #[arg(long = "no-daemon")]
    pub no_daemon: bool,
}

/// Arguments for `offrig shell`.
#[derive(Debug, Default, Clone, PartialEq, Eq, Parser)]
#[command(
    name = "offrig shell",
    about = "Open an interactive shell inside the Worktree's Sandbox"
)]
pub struct ShellArgs {
    /// Target Rig name.
    #[arg(long)]
    pub rig: Option<String>,

    /// Pass an environment variable (`KEY=VAL`, or `KEY` from the local environment).
    #[arg(short = 'e', long = "env", value_name = "KEY[=VAL]")]
    pub env: Vec<String>,

    /// Inject a local-only named secret defined under `[secrets.<NAME>]` (name-only, repeatable).
    #[arg(long = "secret", value_name = "NAME")]
    pub secret: Vec<String>,

    /// Forward a Sandbox loopback port to laptop localhost (`[LOCAL:]REMOTE`, repeatable).
    #[arg(short = 'p', long = "port", value_name = "[LOCAL:]REMOTE")]
    pub port: Vec<String>,

    /// Reverse-forward a laptop localhost port into Sandbox localhost (`[REMOTE:][localhost:]LOCAL`, repeatable).
    #[arg(short = 'R', long = "reverse-port", value_name = "[REMOTE:]LOCAL")]
    pub reverse_port: Vec<String>,

    /// Do not bind `[run].ports` from config for this Run.
    #[arg(long = "no-ports")]
    pub no_ports: bool,

    /// Force PTY allocation even when local stdin is not a TTY.
    #[arg(short = 't', long = "tty")]
    pub tty: bool,

    /// Open the shell in a fresh ephemeral Sandbox deleted on exit.
    #[arg(long = "isolated", conflicts_with = "recreate")]
    pub isolated: bool,

    /// Reset the Worktree's persistent Sandbox before opening the shell.
    #[arg(long = "recreate", conflicts_with = "isolated")]
    pub recreate: bool,

    /// Skip syncing local Worktree files before opening the shell.
    #[arg(long = "no-sync")]
    pub no_sync: bool,

    /// Read-only mode: skip automatic source Write-back on clean shell exit.
    #[arg(long = "ro")]
    pub ro: bool,

    /// Pull remote files matching `<GLOB>` back to the local Worktree on clean exit (repeatable).
    #[arg(long = "pull", value_name = "GLOB")]
    pub pull: Vec<String>,

    /// Conflict policy for smart Write-back (`fail`, `overwrite`, or `keep-local`).
    #[arg(long = "conflict", value_enum)]
    pub conflict: Option<ConflictPolicyArg>,

    /// Bypass the Local daemon and run in-process.
    #[arg(long = "no-daemon")]
    pub no_daemon: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SnapKindArg {
    Base,
    Deps,
    Saved,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SnapBuildTarget {
    Base,
    Deps,
    All,
}

#[derive(Debug, Clone, PartialEq, Eq, Parser)]
#[command(name = "offrig snap", about = "Manage Base, Deps, and Saved Snapshots")]
pub struct SnapCli {
    #[command(subcommand)]
    pub command: SnapCommand,
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum SnapCommand {
    /// List Snapshots managed by offrig.
    Ls {
        /// Filter by Snapshot kind (`base`, `deps`, or `saved`).
        #[arg(long)]
        kind: Option<SnapKindArg>,
        /// Include Deps/Saved Snapshots across all repositories.
        #[arg(long)]
        all: bool,
        /// Emit schema_version 1 JSON output.
        #[arg(long)]
        json: bool,
        /// Target Rig name.
        #[arg(long)]
        rig: Option<String>,
    },
    /// Build Base and/or Deps Snapshots for the current Worktree.
    Build {
        /// Target layer to build (`base`, `deps`, or `all`).
        #[arg(value_enum, default_value_t = SnapBuildTarget::All)]
        target: SnapBuildTarget,
        /// Rebuild even when a cached Snapshot already exists.
        #[arg(long)]
        force: bool,
        /// Disable image layer cache during Base Snapshot builds.
        #[arg(long = "no-cache")]
        no_cache: bool,
        /// Target Rig name.
        #[arg(long)]
        rig: Option<String>,
    },
    /// Capture a named Saved Snapshot from the current Worktree's persistent Sandbox.
    Save {
        /// Snapshot name (`[A-Za-z0-9][A-Za-z0-9._-]{0,63}`).
        name: String,
        /// Overwrite an existing Saved Snapshot with the same name.
        #[arg(long)]
        force: bool,
        /// Allow saving without secret scan blocking (emits a warning and skips scanning).
        #[arg(long = "allow-secrets")]
        allow_secrets: bool,
        /// Target Rig name.
        #[arg(long)]
        rig: Option<String>,
    },
    /// Show detailed metadata for a Snapshot (by Saved name, tag, or ID prefix).
    Inspect {
        target: String,
        /// Emit schema_version 1 JSON output.
        #[arg(long)]
        json: bool,
        /// Target Rig name.
        #[arg(long)]
        rig: Option<String>,
    },
    /// Non-interactively replace the current Worktree's Sandbox with a fork of Saved Snapshot `<NAME>`.
    Rollback {
        name: String,
        /// Target Rig name.
        #[arg(long)]
        rig: Option<String>,
    },
    /// Prune old Deps, unreferenced Base, and intermediate Snapshots while protecting Saved and active Snapshots.
    Prune {
        /// Number of newest Deps Snapshots to keep per `(repo, arch)` (default: 2).
        #[arg(long, default_value_t = 2)]
        keep: usize,
        /// Only prune Snapshots older than `<pos_int><m|h|d|w>` (e.g. `7d`, `24h`).
        #[arg(long = "older-than")]
        older_than: Option<String>,
        /// Show what would be pruned without deleting anything.
        #[arg(long = "dry-run")]
        dry_run: bool,
        /// Emit schema_version 1 JSON output.
        #[arg(long)]
        json: bool,
        /// Target Rig name.
        #[arg(long)]
        rig: Option<String>,
    },
    /// Delete one Snapshot by Saved name, tag, or ID prefix (refuses if in use by any Sandbox).
    Rm {
        target: String,
        /// Target Rig name.
        #[arg(long)]
        rig: Option<String>,
    },
}

impl SnapCommand {
    pub fn rig(&self) -> Option<&str> {
        match self {
            Self::Ls { rig, .. }
            | Self::Build { rig, .. }
            | Self::Save { rig, .. }
            | Self::Inspect { rig, .. }
            | Self::Rollback { rig, .. }
            | Self::Prune { rig, .. }
            | Self::Rm { rig, .. } => rig.as_deref(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Parser)]
#[command(
    name = "offrig sandbox",
    about = "Manage persistent Worktree Sandboxes"
)]
pub struct SandboxCli {
    #[command(subcommand)]
    pub command: SandboxCommand,
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum SandboxCommand {
    /// List Sandboxes managed by offrig.
    Ls {
        /// Include Sandboxes from all repositories and any ephemeral Sandboxes.
        #[arg(long)]
        all: bool,
        /// Emit schema_version 1 JSON output.
        #[arg(long)]
        json: bool,
        /// Target Rig name.
        #[arg(long)]
        rig: Option<String>,
    },
    /// Show detailed status for the current Worktree's Sandbox or a named target.
    Status {
        target: Option<String>,
        /// Emit schema_version 1 JSON output.
        #[arg(long)]
        json: bool,
        /// Target Rig name.
        #[arg(long)]
        rig: Option<String>,
    },
    /// Stop the current Worktree's Sandbox, a named target, or `--all` Sandboxes (idempotent).
    Stop {
        #[arg(conflicts_with = "all")]
        target: Option<String>,
        /// Stop all managed persistent Sandboxes.
        #[arg(long, conflicts_with = "target")]
        all: bool,
        /// Target Rig name.
        #[arg(long)]
        rig: Option<String>,
    },
    /// Delete the current Worktree's Sandbox, a named target, or `--all` Sandboxes.
    Rm {
        #[arg(conflicts_with = "all")]
        target: Option<String>,
        /// Delete all managed persistent Sandboxes.
        #[arg(long, conflicts_with = "target")]
        all: bool,
        /// Target Rig name.
        #[arg(long)]
        rig: Option<String>,
    },
    /// Build/ensure target Snapshots first, then delete and re-fork the current Worktree's Sandbox.
    Reset {
        /// Target Rig name.
        #[arg(long)]
        rig: Option<String>,
    },
    /// Live-resize CPU and/or memory limits on the current Worktree's Sandbox or a named target.
    Resize {
        target: Option<String>,
        /// Target vCPU count (>= 1).
        #[arg(long)]
        cpu: Option<u32>,
        /// Target memory limit in MiB (>= 64).
        #[arg(long)]
        memory: Option<u64>,
        /// Target disk limit in MiB (rejected on Providers without live disk resize).
        #[arg(long)]
        disk: Option<u64>,
        /// Target Rig name.
        #[arg(long)]
        rig: Option<String>,
    },
    /// Hold `-p`/`-R` TCP port forwards open against the current Worktree's Sandbox until Ctrl-C or Hold cap.
    Forward {
        /// Forward a Sandbox loopback port to laptop localhost (`[LOCAL:]REMOTE`, repeatable).
        #[arg(short = 'p', long = "port", value_name = "[LOCAL:]REMOTE")]
        port: Vec<String>,
        /// Reverse-forward a laptop localhost port into Sandbox localhost (`[REMOTE:][localhost:]LOCAL`, repeatable).
        #[arg(short = 'R', long = "reverse-port", value_name = "[REMOTE:]LOCAL")]
        reverse_port: Vec<String>,
        /// Do not inherit `[run].ports` from config.
        #[arg(long = "no-ports")]
        no_ports: bool,
        /// Emit schema_version 1 NDJSON lifecycle events (`forward_ready`, `forward_closed`).
        #[arg(long)]
        json: bool,
        /// Bypass the Local daemon and run in-process.
        #[arg(long = "no-daemon")]
        no_daemon: bool,
        /// Target Rig name.
        #[arg(long)]
        rig: Option<String>,
    },
}

impl SandboxCommand {
    pub fn rig(&self) -> Option<&str> {
        match self {
            Self::Ls { rig, .. }
            | Self::Status { rig, .. }
            | Self::Stop { rig, .. }
            | Self::Rm { rig, .. }
            | Self::Reset { rig }
            | Self::Resize { rig, .. }
            | Self::Forward { rig, .. } => rig.as_deref(),
        }
    }
}

/// Arguments for `offrig init`.
#[derive(Debug, Clone, PartialEq, Eq, Parser)]
#[command(
    name = "offrig init",
    about = "Generate a starter offrig.toml from detected lockfiles and mise config"
)]
pub struct InitArgs {
    /// Overwrite an existing `offrig.toml`.
    #[arg(long)]
    pub force: bool,
    /// Print generated `offrig.toml` to stdout instead of writing a file.
    #[arg(long)]
    pub stdout: bool,
}

/// Arguments for `offrig status`.
#[derive(Debug, Clone, PartialEq, Eq, Parser)]
#[command(
    name = "offrig status",
    about = "Show active Rig, Worktree, Environment, Deps Snapshot, and Sandbox status"
)]
pub struct StatusArgs {
    /// Emit schema_version 1 JSON output.
    #[arg(long)]
    pub json: bool,
    /// Target Rig name.
    #[arg(long)]
    pub rig: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Parser)]
#[command(name = "offrig _loopback")]
struct LoopbackArgs {
    /// Path to the `offrigd` Worker binary (defaults to sibling `offrigd`, then `PATH`).
    #[arg(long)]
    worker: Option<PathBuf>,

    /// Command and arguments to execute.
    #[arg(required = true, last = true)]
    cmd: Vec<String>,
}

/// Arguments for `offrig daemon`.
#[derive(Debug, Clone, PartialEq, Eq, Parser)]
#[command(
    name = "offrig daemon",
    about = "Manage the per-user Local daemon (file watcher + warm connection pool)"
)]
pub struct DaemonCli {
    #[command(subcommand)]
    pub command: DaemonCommand,
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum DaemonCommand {
    /// Start the Local daemon in the background (idempotent).
    Start,
    /// Stop the running Local daemon cleanly (idempotent).
    Stop,
    /// Show Local daemon status, watched Worktrees, and pooled Worker sessions.
    Status {
        /// Emit schema_version 1 JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Internal foreground daemon entrypoint spawned by auto-start / `daemon start`.
    #[command(hide = true)]
    Run,
}

/// Arguments for `offrig sync`.
#[derive(Debug, Clone, PartialEq, Eq, Parser)]
#[command(
    name = "offrig sync",
    about = "Synchronize files between the local Worktree and its persistent Sandbox"
)]
pub struct SyncCli {
    #[command(subcommand)]
    pub command: SyncCommand,
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum SyncCommand {
    /// Pull remote modifications from the Worktree's persistent Sandbox back to the local Worktree.
    Pull {
        /// Overwrite locally modified files (shorthand for `--conflict=overwrite`).
        #[arg(long = "force", conflicts_with = "conflict")]
        force: bool,
        /// Conflict policy (`fail`, `overwrite`, or `keep-local`).
        #[arg(long = "conflict", value_enum)]
        conflict: Option<ConflictPolicyArg>,
        /// Additionally pull remote files matching `<GLOB>` (repeatable).
        #[arg(long = "pull", value_name = "GLOB")]
        pull: Vec<String>,
        /// Target Rig name.
        #[arg(long)]
        rig: Option<String>,
        /// Emit schema_version 1 JSON output.
        #[arg(long)]
        json: bool,
        /// Bypass the Local daemon and pull in-process.
        #[arg(long = "no-daemon")]
        no_daemon: bool,
    },
}

/// Provider kind accepted by `offrig rig add --provider <local|ssh|daytona|boat|cloudflare|modal|e2b|sprites|instavm>`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum RigProviderArg {
    #[default]
    Local,
    Ssh,
    Daytona,
    Boat,
    Cloudflare,
    Modal,
    E2b,
    Sprites,
    #[value(name = "instavm")]
    InstaVm,
}

impl RigProviderArg {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Ssh => "ssh",
            Self::Daytona => "daytona",
            Self::Boat => "boat",
            Self::Cloudflare => "cloudflare",
            Self::Modal => "modal",
            Self::E2b => "e2b",
            Self::Sprites => "sprites",
            Self::InstaVm => "instavm",
        }
    }
}

/// Arguments for `offrig rig`.
#[derive(Debug, Clone, PartialEq, Eq, Parser)]
#[command(
    name = "offrig rig",
    about = "Manage configured local, SSH, Daytona, Boat, Cloudflare, Modal, E2B, Fly Sprites, and InstaVM Rigs in ~/.config/offrig/config.toml"
)]
pub struct RigCli {
    #[command(subcommand)]
    pub command: RigCommand,
}

/// Arguments for `offrig rig add`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Args)]
pub struct RigAddArgs {
    /// Rig name (`[A-Za-z0-9][A-Za-z0-9_-]{0,63}`).
    pub name: String,
    /// Provider kind (`local`, `ssh`, `daytona`, `boat`, `cloudflare`, `modal`, `e2b`, `sprites`, or `instavm`).
    #[arg(long, value_enum)]
    pub provider: RigProviderArg,
    /// SSH destination (`[user@]host` or `~/.ssh/config` alias; required for `--provider ssh`).
    #[arg(long)]
    pub host: Option<String>,
    /// Explicit Docker/Podman Unix socket path (for `local` or `ssh`).
    #[arg(long)]
    pub socket: Option<String>,
    /// Allow `run.docker = "host"` socket mounting on this Rig (ADR-0005).
    #[arg(long = "allow-host-docker")]
    pub allow_host_docker: bool,
    /// Optional Rig-level idle timeout in minutes (`0` disables auto-stop on Boat/Modal; max `43200` on Boat, `1440` on Modal, `1..=1440` on E2B, `>= 1` on InstaVM).
    #[arg(long = "idle-minutes")]
    pub idle_minutes: Option<u64>,
    /// Environment variable holding API key (`--provider daytona`, `boat`, `e2b`, or `instavm`).
    #[arg(long = "api-key-env", conflicts_with = "api_key_file")]
    pub api_key_env: Option<String>,
    /// File path holding API key (`--provider daytona`, `boat`, `e2b`, or `instavm`).
    #[arg(long = "api-key-file", conflicts_with = "api_key_env")]
    pub api_key_file: Option<String>,
    /// REST API base URL (`--provider daytona`, `boat`, `e2b`, `sprites`, or `instavm`).
    #[arg(long = "api-url")]
    pub api_url: Option<String>,
    /// InstaVM SSH gateway host override (`--provider instavm`, default `instavm.dev`).
    #[arg(long = "ssh-host")]
    pub ssh_host: Option<String>,
    /// E2B deployment domain (`--provider e2b`, default `e2b.app`).
    #[arg(long)]
    pub domain: Option<String>,
    /// Explicit E2B sandbox data-plane base URL override (`--provider e2b`).
    #[arg(long = "sandbox-url")]
    pub sandbox_url: Option<String>,
    /// Retention window in days for paused E2B Sandboxes (`1..=36500`, `--provider e2b`; omit for indefinite).
    #[arg(long = "paused-retention-days")]
    pub paused_retention_days: Option<u64>,
    /// Daytona region/target identifier (`--provider daytona`, e.g. `us`).
    #[arg(long)]
    pub target: Option<String>,
    /// Daytona auto-stop interval in minutes (`--provider daytona`).
    #[arg(long = "auto-stop-minutes")]
    pub auto_stop_minutes: Option<u64>,
    /// Daytona auto-archive interval in days (`--provider daytona`).
    #[arg(long = "auto-archive-days")]
    pub auto_archive_days: Option<u64>,
    /// Boat organization wallet selector (`--provider boat`, sent via `X-Boat-Org`).
    #[arg(long)]
    pub org: Option<String>,
    /// Default Boat VM machine class (`--provider boat`: `small`, `default`, `large`, `xlarge`).
    #[arg(long = "machine-type")]
    pub machine_type: Option<String>,
    /// Withhold Boat account secrets/credentials from VMs (`--provider boat`, default `true`).
    #[arg(long = "no-env", num_args = 0..=1, default_missing_value = "true")]
    pub no_env: Option<bool>,
    /// Cloudflare Gateway base URL (`--provider cloudflare`, e.g. `https://offrig-gw.workers.dev`).
    #[arg(long)]
    pub url: Option<String>,
    /// Environment variable holding bearer token (`--provider cloudflare` or `--provider sprites`).
    #[arg(long = "token-env", conflicts_with = "token_file")]
    pub token_env: Option<String>,
    /// File path holding bearer token (`--provider cloudflare` or `--provider sprites`).
    #[arg(long = "token-file", conflicts_with = "token_env")]
    pub token_file: Option<String>,
    /// Environment variable holding Cloudflare Access client ID (`--provider cloudflare`).
    #[arg(
        long = "cf-access-client-id-env",
        conflicts_with = "cf_access_client_id_file"
    )]
    pub cf_access_client_id_env: Option<String>,
    /// File path holding Cloudflare Access client ID (`--provider cloudflare`).
    #[arg(
        long = "cf-access-client-id-file",
        conflicts_with = "cf_access_client_id_env"
    )]
    pub cf_access_client_id_file: Option<String>,
    /// Environment variable holding Cloudflare Access client secret (`--provider cloudflare`).
    #[arg(
        long = "cf-access-client-secret-env",
        conflicts_with = "cf_access_client_secret_file"
    )]
    pub cf_access_client_secret_env: Option<String>,
    /// File path holding Cloudflare Access client secret (`--provider cloudflare`).
    #[arg(
        long = "cf-access-client-secret-file",
        conflicts_with = "cf_access_client_secret_env"
    )]
    pub cf_access_client_secret_file: Option<String>,
    /// Default Sandbox disk size in MiB (`2048..=20480`, `--provider cloudflare`).
    #[arg(long = "default-disk-mib")]
    pub default_disk_mib: Option<u64>,
    /// Modal App name (`<= 51` chars, default `offrig`, `--provider modal`).
    #[arg(long)]
    pub app: Option<String>,
    /// Modal workspace environment name (`--provider modal`).
    #[arg(long = "modal-environment")]
    pub modal_environment: Option<String>,
    /// Modal `~/.modal.toml` profile name (`--provider modal`).
    #[arg(long)]
    pub profile: Option<String>,
    /// Modal gRPC control-plane URL (`--provider modal`, default `https://api.modal.com:443`).
    #[arg(long = "server-url")]
    pub server_url: Option<String>,
    /// Environment variable holding Modal token ID (`--provider modal`).
    #[arg(long = "token-id-env", conflicts_with = "token_id_file")]
    pub token_id_env: Option<String>,
    /// File path holding Modal token ID (`--provider modal`).
    #[arg(long = "token-id-file", conflicts_with = "token_id_env")]
    pub token_id_file: Option<String>,
    /// Environment variable holding Modal token secret (`--provider modal`).
    #[arg(long = "token-secret-env", conflicts_with = "token_secret_file")]
    pub token_secret_env: Option<String>,
    /// File path holding Modal token secret (`--provider modal`).
    #[arg(long = "token-secret-file", conflicts_with = "token_secret_env")]
    pub token_secret_file: Option<String>,
    /// Modal Sandbox isolation runtime (`gvisor` or `vm`, `--provider modal`).
    #[arg(long)]
    pub runtime: Option<String>,
    /// Modal GPU spec (repeatable for ordered fallback, e.g. `--gpu L4` or `--gpu H100 --gpu A100-80GB`, `--provider modal`).
    #[arg(long = "gpu", value_name = "SPEC")]
    pub gpu: Vec<String>,
    /// Modal cloud region preference (repeatable, e.g. `--region us-east`, `--provider modal`).
    #[arg(long = "region", value_name = "REGION")]
    pub region: Vec<String>,
    /// Target Linux CPU architecture (`x86_64` or `aarch64`, `--provider modal`).
    #[arg(long)]
    pub arch: Option<String>,
    /// Named Image / Snapshot retention TTL in days (`0` = no expiry, `--provider modal`).
    #[arg(long = "snapshot-ttl-days")]
    pub snapshot_ttl_days: Option<u64>,
    /// Also set `default_rig` to this Rig.
    #[arg(long)]
    pub default: bool,
    /// Skip probing the Rig before persisting to config.toml.
    #[arg(long = "no-probe")]
    pub no_probe: bool,
    /// Overwrite an existing `[rigs.<NAME>]` entry.
    #[arg(long)]
    pub force: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
#[allow(clippy::large_enum_variant)]
pub enum RigCommand {
    /// List configured Rigs (plus implicit `local`) without probing the network.
    Ls {
        /// Emit schema_version 1 JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Add or update a Rig in user-global config.toml.
    Add(Box<RigAddArgs>),
    /// Remove `[rigs.<NAME>]` from user-global config.toml.
    Rm {
        /// Rig name to remove.
        name: String,
        /// Allow removing the active `default_rig` (clearing `default_rig`).
        #[arg(long)]
        force: bool,
    },
    /// Show or update the global `default_rig`.
    Default {
        /// New default Rig name (omit to print current effective default).
        name: Option<String>,
    },
    /// Live operational status for one Rig (default) or `--all` Rigs.
    Status {
        /// Target Rig name (defaults to effective `default_rig` / `local`).
        #[arg(conflicts_with = "all")]
        name: Option<String>,
        /// Probe all configured Rigs (plus implicit `local`).
        #[arg(long, conflicts_with = "name")]
        all: bool,
        /// Emit schema_version 1 JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Ordered pass/warn/fail diagnostic checklist for a Rig.
    Doctor {
        /// Target Rig name (defaults to effective `default_rig` / `local`).
        name: Option<String>,
        /// Emit schema_version 1 JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Provision and deploy a managed remote Gateway and register it as a Rig.
    Deploy {
        /// Rig name (`[A-Za-z0-9][A-Za-z0-9_-]{0,63}`).
        name: String,
        /// Provider kind (currently `cloudflare`).
        #[arg(long, value_enum)]
        provider: RigProviderArg,
        /// Also set `default_rig` to this Rig.
        #[arg(long)]
        default: bool,
        /// Cloudflare Worker name (defaults to `offrig-gw-<name>`).
        #[arg(long = "worker-name")]
        worker_name: Option<String>,
        /// Explicit Cloudflare account ID (overrides `CLOUDFLARE_ACCOUNT_ID` and interactive picker).
        #[arg(long = "account-id")]
        account_id: Option<String>,
        /// Custom domain routed to this Cloudflare Gateway (sets `workers_dev = false`).
        #[arg(long = "custom-domain", conflicts_with = "route")]
        custom_domain: Option<String>,
        /// Explicit Workers route pattern (sets `workers_dev = false`).
        #[arg(long, conflicts_with = "custom_domain")]
        route: Option<String>,
        /// Environment variable holding a pre-created Cloudflare Gateway bearer token.
        #[arg(long = "token-env", conflicts_with = "token_file")]
        token_env: Option<String>,
        /// File path holding (or to receive) the Cloudflare Gateway bearer token.
        #[arg(long = "token-file", conflicts_with = "token_env")]
        token_file: Option<String>,
        /// Environment variable holding Cloudflare Access client ID.
        #[arg(
            long = "cf-access-client-id-env",
            conflicts_with = "cf_access_client_id_file"
        )]
        cf_access_client_id_env: Option<String>,
        /// File path holding Cloudflare Access client ID.
        #[arg(
            long = "cf-access-client-id-file",
            conflicts_with = "cf_access_client_id_env"
        )]
        cf_access_client_id_file: Option<String>,
        /// Environment variable holding Cloudflare Access client secret.
        #[arg(
            long = "cf-access-client-secret-env",
            conflicts_with = "cf_access_client_secret_file"
        )]
        cf_access_client_secret_env: Option<String>,
        /// File path holding Cloudflare Access client secret.
        #[arg(
            long = "cf-access-client-secret-file",
            conflicts_with = "cf_access_client_secret_env"
        )]
        cf_access_client_secret_file: Option<String>,
        /// Default Sandbox disk size in MiB (`2048..=20480`).
        #[arg(long = "default-disk-mib")]
        default_disk_mib: Option<u64>,
        /// Optional Rig-level idle timeout in minutes.
        #[arg(long = "idle-minutes")]
        idle_minutes: Option<u64>,
        /// Explicit digest-pinned OCI base image ref (`<registry>/<repo>@sha256:<64-hex>`).
        #[arg(long = "base-image", conflicts_with = "build_local")]
        base_image: Option<String>,
        /// Build and push the embedded Gateway Dockerfile locally via Docker/OrbStack/Podman.
        #[arg(long = "build-local", conflicts_with = "base_image")]
        build_local: bool,
        /// Overwrite an existing `[rigs.<NAME>]` entry or managed state.
        #[arg(long)]
        force: bool,
        /// Fail fast instead of opening interactive login or account prompts.
        #[arg(long = "non-interactive")]
        non_interactive: bool,
        /// Emit schema_version 1 JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Upgrade a managed remote Gateway to match the installed `offrig` CLI version.
    Upgrade {
        /// Rig name to upgrade.
        name: String,
        /// Explicit digest-pinned OCI base image ref (`<registry>/<repo>@sha256:<64-hex>`).
        #[arg(long = "base-image", conflicts_with = "build_local")]
        base_image: Option<String>,
        /// Rebuild and push the embedded Gateway Dockerfile locally via Docker/OrbStack/Podman.
        #[arg(long = "build-local", conflicts_with = "base_image")]
        build_local: bool,
        /// Redeploy even when the embedded Gateway digests already match.
        #[arg(long)]
        force: bool,
        /// Fail fast instead of opening interactive login or account prompts.
        #[arg(long = "non-interactive")]
        non_interactive: bool,
        /// Emit schema_version 1 JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Rotate the bearer token on a managed remote Gateway with edge-convergence verification.
    RotateToken {
        /// Rig name whose Gateway token should be rotated.
        name: String,
        /// Environment variable holding the replacement bearer token.
        #[arg(long = "token-env", conflicts_with = "token_file")]
        token_env: Option<String>,
        /// File path holding the replacement bearer token.
        #[arg(long = "token-file", conflicts_with = "token_env")]
        token_file: Option<String>,
        /// Skip waiting for edge propagation settlement after `wrangler secret put`.
        #[arg(long = "no-wait")]
        no_wait: bool,
        /// Fail fast instead of opening interactive login or account prompts.
        #[arg(long = "non-interactive")]
        non_interactive: bool,
        /// Emit schema_version 1 JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Tear down a managed remote Gateway (Cloudflare Worker + Container application) and unregister the Rig.
    Destroy {
        /// Rig name to destroy.
        name: String,
        /// Explicit Cloudflare Container application ID (escape hatch if `containers list --json` omits it).
        #[arg(long = "container-app-id")]
        container_app_id: Option<String>,
        /// Skip interactive typed confirmation prompt (required in non-interactive/`--json` mode).
        #[arg(long)]
        yes: bool,
        /// Allow destroying the active `default_rig` or a Gateway with running Sandboxes.
        #[arg(long)]
        force: bool,
        /// Fail fast instead of opening interactive prompts.
        #[arg(long = "non-interactive")]
        non_interactive: bool,
        /// Emit schema_version 1 JSON output.
        #[arg(long)]
        json: bool,
    },
}

/// Shell dialect accepted by `offrig shim env --shell <sh|bash|zsh|fish>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ShimShellArg {
    Sh,
    Bash,
    Zsh,
    Fish,
}

/// Arguments for `offrig shim`.
#[derive(Debug, Clone, PartialEq, Eq, Parser)]
#[command(
    name = "offrig shim",
    about = "Manage opt-in load-aware PATH Shims for developer and agent commands"
)]
pub struct ShimCli {
    #[command(subcommand)]
    pub command: ShimCommand,
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum ShimCommand {
    /// Install or refresh managed `# offrig-shim` wrapper scripts in `<shim_dir>`.
    Install {
        /// Overwrite existing non-offrig regular files or symlinks (never overwrites directories).
        #[arg(long)]
        force: bool,
        /// Command names to shim (e.g. `pnpm cargo`).
        #[arg(required = true, value_name = "CMD")]
        commands: Vec<String>,
    },
    /// Remove managed `# offrig-shim` wrapper scripts from `<shim_dir>`.
    Remove {
        /// Remove all managed `# offrig-shim` wrappers from `<shim_dir>`.
        #[arg(long, conflicts_with = "commands")]
        all: bool,
        /// Explicit command names to remove.
        #[arg(
            value_name = "CMD",
            required_unless_present = "all",
            conflicts_with = "all"
        )]
        commands: Vec<String>,
    },
    /// List installed Shims, PATH activation status, routing thresholds, and local fallback binaries.
    Ls {
        /// Emit schema_version 1 JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Print an idempotent shell snippet prepending `<shim_dir>` onto PATH.
    Env {
        /// Target shell (`sh`, `bash`, `zsh`, or `fish`; auto-detected from `$SHELL` if omitted).
        #[arg(long, value_enum)]
        shell: Option<ShimShellArg>,
    },
    /// Internal shim execution trampoline invoked by generated wrappers (pre-scanned before clap).
    #[command(hide = true)]
    Exec { command: String, args: Vec<String> },
}

/// Arguments for top-level `offrig doctor`.
#[derive(Debug, Clone, PartialEq, Eq, Parser)]
#[command(
    name = "offrig doctor",
    about = "Run read-only end-to-end workstation and Rig diagnostics"
)]
pub struct DoctorArgs {
    /// Probe only the named Rig.
    #[arg(long, value_name = "NAME", conflicts_with = "all")]
    pub rig: Option<String>,
    /// Probe implicit `local` plus all explicitly configured Rigs.
    #[arg(long, conflicts_with = "rig")]
    pub all: bool,
    /// Skip all live Rig probes (suitable for sandboxed checks such as Homebrew `test do`).
    #[arg(long)]
    pub offline: bool,
    /// Emit schema_version 1 JSON output.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for top-level `offrig mcp`.
#[derive(Debug, Clone, PartialEq, Eq, Parser)]
#[command(
    name = "offrig mcp",
    about = "Run the built-in stdio MCP server for coding agents"
)]
pub struct McpArgs {
    /// Default working directory for Worktree-scoped tools (overrides MCP roots and process cwd).
    #[arg(long, value_name = "PATH")]
    pub cwd: Option<PathBuf>,
    /// Default Rig name for tools (overrides config default; per-call `rig` still wins).
    #[arg(long, value_name = "NAME")]
    pub rig: Option<String>,
    /// Bypass the Local daemon and execute Runs / sync pulls in-process.
    #[arg(long = "no-daemon")]
    pub no_daemon: bool,
    /// Expose and permit only the 8 read-only inspection tools server-side.
    #[arg(long = "read-only")]
    pub read_only: bool,
}

/// Target coding-agent skill directory family for `offrig skill`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, ValueEnum)]
pub enum SkillAgentArg {
    Agents,
    Claude,
    Codex,
    Cursor,
}

impl SkillAgentArg {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Agents => "agents",
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Cursor => "cursor",
        }
    }

    pub fn dot_dir(self) -> &'static str {
        match self {
            Self::Agents => ".agents",
            Self::Claude => ".claude",
            Self::Codex => ".codex",
            Self::Cursor => ".cursor",
        }
    }
}

/// Arguments for top-level `offrig skill`.
#[derive(Debug, Clone, PartialEq, Eq, Parser)]
#[command(
    name = "offrig skill",
    about = "Install, inspect, and manage the bundled offrig coding-agent skill"
)]
pub struct SkillCli {
    #[command(subcommand)]
    pub command: SkillCommand,
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum SkillCommand {
    /// Install the bundled `offrig` skill into `~/.agents/skills/offrig` (or target agent/project/dir).
    Install {
        /// Target agent skill directory family (`agents`, `claude`, `codex`, `cursor`; repeatable, defaults to `agents`).
        #[arg(long = "agent", value_enum, conflicts_with = "dir")]
        agent: Vec<SkillAgentArg>,
        /// Install into the current Worktree root instead of `$HOME`.
        #[arg(long, conflicts_with = "dir")]
        project: bool,
        /// Explicit parent skills directory (installs into `<SKILLS_DIR>/offrig/`).
        #[arg(long, value_name = "SKILLS_DIR", conflicts_with_all = ["agent", "project"])]
        dir: Option<PathBuf>,
        /// Overwrite modified or outdated files in the target skill directory.
        #[arg(long)]
        force: bool,
        /// Emit schema_version 1 JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Remove the installed `offrig` skill directory (idempotent when absent).
    Remove {
        /// Target agent skill directory family (`agents`, `claude`, `codex`, `cursor`; repeatable, defaults to `agents`).
        #[arg(long = "agent", value_enum, conflicts_with = "dir")]
        agent: Vec<SkillAgentArg>,
        /// Remove from the current Worktree root instead of `$HOME`.
        #[arg(long, conflicts_with = "dir")]
        project: bool,
        /// Explicit parent skills directory (removes `<SKILLS_DIR>/offrig/`).
        #[arg(long, value_name = "SKILLS_DIR", conflicts_with_all = ["agent", "project"])]
        dir: Option<PathBuf>,
        /// Remove even when files were modified or extra files exist inside `<target>/offrig/`.
        #[arg(long)]
        force: bool,
        /// Emit schema_version 1 JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Print the bundled `SKILL.md` (or `--file <REL_PATH>`) or emit the full bundle as JSON.
    Show {
        /// Relative path inside the bundled skill (defaults to `SKILL.md`).
        #[arg(long, value_name = "REL_PATH")]
        file: Option<String>,
        /// Emit schema_version 1 JSON output with all bundled files and BLAKE3 digests.
        #[arg(long)]
        json: bool,
    },
    /// Check whether the bundled `offrig` skill is installed and up to date at target path(s).
    Status {
        /// Target agent skill directory family (`agents`, `claude`, `codex`, `cursor`; repeatable, defaults to `agents`).
        #[arg(long = "agent", value_enum, conflicts_with = "dir")]
        agent: Vec<SkillAgentArg>,
        /// Check the current Worktree root instead of `$HOME`.
        #[arg(long, conflicts_with = "dir")]
        project: bool,
        /// Explicit parent skills directory (checks `<SKILLS_DIR>/offrig/`).
        #[arg(long, value_name = "SKILLS_DIR", conflicts_with_all = ["agent", "project"])]
        dir: Option<PathBuf>,
        /// Emit schema_version 1 JSON output.
        #[arg(long)]
        json: bool,
    },
}

/// Arguments for top-level `offrig update` (`ADR-0022`).
#[derive(Debug, Clone, PartialEq, Eq, Parser)]
#[command(
    name = "offrig update",
    about = "Check for or install a new standalone release of offrig and its Linux offrigd sidecars"
)]
pub struct UpdateArgs {
    /// Check for updates without downloading or modifying any files (read-only, lock-free).
    #[arg(long, conflicts_with_all = ["force", "refresh_cache"])]
    pub check: bool,
    /// Install or check a specific release version tag (`vX.Y.Z` or `X.Y.Z`).
    #[arg(long, value_name = "TAG", conflicts_with = "refresh_cache")]
    pub version: Option<String>,
    /// Reinstall even when already on the target version (never bypasses managed-install or checksum checks).
    #[arg(long, conflicts_with_all = ["check", "refresh_cache"])]
    pub force: bool,
    /// Emit schema_version 1 JSON output.
    #[arg(long, conflicts_with = "refresh_cache")]
    pub json: bool,
    /// Internal detached background cache refresher for the passive TTY update notifier.
    #[arg(
        long = "refresh-cache",
        hide = true,
        conflicts_with_all = ["check", "version", "force", "json"]
    )]
    pub refresh_cache: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Parser)]
#[command(
    name = "offrig telemetry",
    about = "Inspect or configure anonymous CLI usage and crash telemetry",
    subcommand_negates_reqs = true
)]
pub struct TelemetryCli {
    /// Internal detached background spool flusher.
    #[arg(long = "flush", hide = true)]
    pub flush: bool,

    #[command(subcommand)]
    pub command: Option<TelemetrySubcommand>,
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum TelemetrySubcommand {
    /// Show current CLI telemetry status, anonymous ID, and spool info (read-only).
    Status {
        /// Emit schema_version 1 JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Enable CLI telemetry in `~/.config/offrig/config.toml`.
    Enable {
        /// Enable usage analytics (PostHog) only.
        #[arg(long = "usage-only", conflicts_with = "errors_only")]
        usage_only: bool,
        /// Enable crash/error reporting (Sentry) only.
        #[arg(long = "errors-only", conflicts_with = "usage_only")]
        errors_only: bool,
        /// Emit schema_version 1 JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Disable CLI telemetry in `~/.config/offrig/config.toml` and purge queued events.
    Disable {
        /// Disable usage analytics (PostHog) only.
        #[arg(long = "usage-only", conflicts_with = "errors_only")]
        usage_only: bool,
        /// Disable crash/error reporting (Sentry) only.
        #[arg(long = "errors-only", conflicts_with = "usage_only")]
        errors_only: bool,
        /// Emit schema_version 1 JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Rotate the random anonymous telemetry ID and purge unsent queued events.
    #[command(name = "reset-id")]
    ResetId {
        /// Emit schema_version 1 JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Print exact sample telemetry payloads for this host (no network or disk writes).
    Preview {
        /// Emit schema_version 1 JSON output.
        #[arg(long)]
        json: bool,
    },
}

/// Resolved `offrig telemetry` subcommand or hidden `--flush` action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TelemetryCommand {
    Status {
        json: bool,
    },
    Enable {
        usage_only: bool,
        errors_only: bool,
        json: bool,
    },
    Disable {
        usage_only: bool,
        errors_only: bool,
        json: bool,
    },
    ResetId {
        json: bool,
    },
    Preview {
        json: bool,
    },
    Flush,
}

/// Top-level parsed CLI dispatch result.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum ParsedCommand {
    Version,
    Help(String),
    Run {
        args: RunArgs,
        cmd: Vec<String>,
    },
    Shell(ShellArgs),
    Snap(SnapCommand),
    Sandbox(SandboxCommand),
    Sync(SyncCommand),
    Rig(RigCommand),
    Daemon(DaemonCommand),
    Init(InitArgs),
    Status(StatusArgs),
    Doctor(DoctorArgs),
    Shim(ShimCommand),
    Mcp(McpArgs),
    Skill(SkillCommand),
    Update(UpdateArgs),
    Telemetry(TelemetryCommand),
    Loopback {
        worker: Option<PathBuf>,
        cmd: Vec<String>,
    },
}

impl ParsedCommand {
    /// Returns `true` when this invocation requested machine-readable `--json` / `--json=stream` output.
    pub fn wants_json(&self) -> bool {
        match self {
            Self::Run { args, .. } => args.json.is_some(),
            Self::Rig(r) => matches!(
                r,
                RigCommand::Ls { json: true }
                    | RigCommand::Status { json: true, .. }
                    | RigCommand::Doctor { json: true, .. }
                    | RigCommand::Deploy { json: true, .. }
                    | RigCommand::Upgrade { json: true, .. }
                    | RigCommand::RotateToken { json: true, .. }
                    | RigCommand::Destroy { json: true, .. }
            ),
            Self::Doctor(args) => args.json,
            Self::Shim(ShimCommand::Ls { json: true }) => true,
            Self::Skill(s) => matches!(
                s,
                SkillCommand::Install { json: true, .. }
                    | SkillCommand::Remove { json: true, .. }
                    | SkillCommand::Show { json: true, .. }
                    | SkillCommand::Status { json: true, .. }
            ),
            Self::Update(args) => args.json,
            Self::Telemetry(t) => matches!(
                t,
                TelemetryCommand::Status { json: true }
                    | TelemetryCommand::Enable { json: true, .. }
                    | TelemetryCommand::Disable { json: true, .. }
                    | TelemetryCommand::ResetId { json: true }
                    | TelemetryCommand::Preview { json: true }
            ),
            Self::Status(args) => args.json,
            Self::Snap(s) => matches!(
                s,
                SnapCommand::Ls { json: true, .. }
                    | SnapCommand::Inspect { json: true, .. }
                    | SnapCommand::Prune { json: true, .. }
            ),
            Self::Sandbox(s) => matches!(
                s,
                SandboxCommand::Ls { json: true, .. }
                    | SandboxCommand::Status { json: true, .. }
                    | SandboxCommand::Forward { json: true, .. }
            ),
            Self::Sync(SyncCommand::Pull { json, .. }) => *json,
            Self::Daemon(DaemonCommand::Status { json }) => *json,
            Self::Version
            | Self::Help(_)
            | Self::Shell(_)
            | Self::Init(_)
            | Self::Mcp(_)
            | Self::Daemon(_)
            | Self::Shim(_)
            | Self::Loopback { .. } => false,
        }
    }
}

/// Error returned by CLI parsing, preserving any requested `--json` / `--report-file`
/// context so `main` can still emit a valid JSON error envelope on exit `125`.
#[derive(Debug)]
pub struct CliParseError {
    pub error: OffrigError,
    pub json_mode: Option<JsonMode>,
    pub report_file: Option<PathBuf>,
    pub rig: String,
    pub management_json: bool,
}

/// Parse an argv slice (`args[0]` = program name) using a deterministic pre-scanner
/// feeding `clap` so flags before `<cmd>` belong to `offrig` and every token from
/// `<cmd>` onward passes verbatim to the remote command.
pub fn parse_argv<I, S>(argv: I) -> Result<ParsedCommand, Box<CliParseError>>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let raw: Vec<String> = argv.into_iter().map(Into::into).collect();
    let tail = if raw.len() > 1 { &raw[1..] } else { &[] };
    parse_tokens(tail, false)
}

fn parse_subcommand_clap<T: Parser>(
    name: &str,
    tokens: &[String],
) -> Result<Result<T, String>, Box<CliParseError>> {
    let mut sub_argv = vec![name.to_string()];
    sub_argv.extend_from_slice(tokens);
    let wants_json = tokens.iter().any(|t| t == "--json");
    match T::try_parse_from(&sub_argv) {
        Ok(parsed) => Ok(Ok(parsed)),
        Err(err) => {
            if matches!(
                err.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) {
                Ok(Err(err.to_string()))
            } else {
                Err(Box::new(CliParseError {
                    error: OffrigError::Cli(err.to_string().trim().to_string()),
                    json_mode: None,
                    report_file: None,
                    rig: "local".to_string(),
                    management_json: wants_json,
                }))
            }
        }
    }
}

fn parse_tokens(
    tokens: &[String],
    inside_run_subcommand: bool,
) -> Result<ParsedCommand, Box<CliParseError>> {
    if tokens.is_empty() {
        return Ok(ParsedCommand::Help(render_top_level_help()));
    }

    let first = tokens[0].as_str();
    if !inside_run_subcommand {
        match first {
            "-h" | "--help" => return Ok(ParsedCommand::Help(render_top_level_help())),
            "-V" | "--version" | "version" => {
                if tokens.len() == 1 {
                    return Ok(ParsedCommand::Version);
                }
                if first == "version" {
                    return Err(Box::new(CliParseError {
                        error: OffrigError::Cli(format!(
                            "unexpected argument `{}` for `offrig version`",
                            tokens[1]
                        )),
                        json_mode: None,
                        report_file: None,
                        rig: "local".to_string(),
                        management_json: false,
                    }));
                }
                return Ok(ParsedCommand::Version);
            }
            "_loopback" => {
                return match parse_subcommand_clap::<LoopbackArgs>(
                    "offrig _loopback",
                    &tokens[1..],
                )? {
                    Ok(parsed) => Ok(ParsedCommand::Loopback {
                        worker: parsed.worker,
                        cmd: parsed.cmd,
                    }),
                    Err(help) => Ok(ParsedCommand::Help(help)),
                };
            }
            "run" => {
                return parse_tokens(&tokens[1..], true);
            }
            "shell" => {
                return match parse_subcommand_clap::<ShellArgs>("offrig shell", &tokens[1..])? {
                    Ok(args) => Ok(ParsedCommand::Shell(args)),
                    Err(help) => Ok(ParsedCommand::Help(help)),
                };
            }
            "snap" => {
                return match parse_subcommand_clap::<SnapCli>("offrig snap", &tokens[1..])? {
                    Ok(cli) => Ok(ParsedCommand::Snap(cli.command)),
                    Err(help) => Ok(ParsedCommand::Help(help)),
                };
            }
            "sandbox" => {
                return match parse_subcommand_clap::<SandboxCli>("offrig sandbox", &tokens[1..])? {
                    Ok(cli) => Ok(ParsedCommand::Sandbox(cli.command)),
                    Err(help) => Ok(ParsedCommand::Help(help)),
                };
            }
            "sync" => {
                return match parse_subcommand_clap::<SyncCli>("offrig sync", &tokens[1..])? {
                    Ok(cli) => Ok(ParsedCommand::Sync(cli.command)),
                    Err(help) => Ok(ParsedCommand::Help(help)),
                };
            }
            "rig" => {
                return match parse_subcommand_clap::<RigCli>("offrig rig", &tokens[1..])? {
                    Ok(cli) => Ok(ParsedCommand::Rig(cli.command)),
                    Err(help) => Ok(ParsedCommand::Help(help)),
                };
            }
            "daemon" => {
                return match parse_subcommand_clap::<DaemonCli>("offrig daemon", &tokens[1..])? {
                    Ok(cli) => Ok(ParsedCommand::Daemon(cli.command)),
                    Err(help) => Ok(ParsedCommand::Help(help)),
                };
            }
            "init" => {
                return match parse_subcommand_clap::<InitArgs>("offrig init", &tokens[1..])? {
                    Ok(args) => Ok(ParsedCommand::Init(args)),
                    Err(help) => Ok(ParsedCommand::Help(help)),
                };
            }
            "status" => {
                return match parse_subcommand_clap::<StatusArgs>("offrig status", &tokens[1..])? {
                    Ok(args) => Ok(ParsedCommand::Status(args)),
                    Err(help) => Ok(ParsedCommand::Help(help)),
                };
            }
            "doctor" => {
                return match parse_subcommand_clap::<DoctorArgs>("offrig doctor", &tokens[1..])? {
                    Ok(args) => Ok(ParsedCommand::Doctor(args)),
                    Err(help) => Ok(ParsedCommand::Help(help)),
                };
            }
            "shim" => {
                // Pre-scan `offrig shim exec <CMD> [--] [ARGS...]` before clap so wrapped
                // flags like `--help` or `--json` pass verbatim to `<CMD>`.
                if tokens.get(1).map(String::as_str) == Some("exec") {
                    let Some(cmd_name) = tokens.get(2) else {
                        return Err(Box::new(CliParseError {
                            error: OffrigError::Cli(
                                "`offrig shim exec` requires a command name (`offrig shim exec <CMD> -- [ARGS...]`)"
                                    .to_string(),
                            ),
                            json_mode: None,
                            report_file: None,
                            rig: "local".to_string(),
                            management_json: false,
                        }));
                    };
                    let tail = &tokens[3..];
                    let args = if tail.first().map(String::as_str) == Some("--") {
                        tail[1..].to_vec()
                    } else {
                        tail.to_vec()
                    };
                    return Ok(ParsedCommand::Shim(ShimCommand::Exec {
                        command: cmd_name.clone(),
                        args,
                    }));
                }
                return match parse_subcommand_clap::<ShimCli>("offrig shim", &tokens[1..])? {
                    Ok(cli) => Ok(ParsedCommand::Shim(cli.command)),
                    Err(help) => Ok(ParsedCommand::Help(help)),
                };
            }
            "mcp" => {
                return match parse_subcommand_clap::<McpArgs>("offrig mcp", &tokens[1..])? {
                    Ok(args) => Ok(ParsedCommand::Mcp(args)),
                    Err(help) => Ok(ParsedCommand::Help(help)),
                };
            }
            "skill" => {
                return match parse_subcommand_clap::<SkillCli>("offrig skill", &tokens[1..])? {
                    Ok(cli) => Ok(ParsedCommand::Skill(cli.command)),
                    Err(help) => Ok(ParsedCommand::Help(help)),
                };
            }
            "update" => {
                return match parse_subcommand_clap::<UpdateArgs>("offrig update", &tokens[1..])? {
                    Ok(args) => Ok(ParsedCommand::Update(args)),
                    Err(help) => Ok(ParsedCommand::Help(help)),
                };
            }
            "telemetry" => {
                return match parse_subcommand_clap::<TelemetryCli>(
                    "offrig telemetry",
                    &tokens[1..],
                )? {
                    Ok(cli) => match (cli.flush, cli.command) {
                        (true, Some(_)) => Err(Box::new(CliParseError {
                            error: OffrigError::Cli(
                                "`--flush` cannot be combined with a `telemetry` subcommand"
                                    .to_string(),
                            ),
                            json_mode: None,
                            report_file: None,
                            rig: "local".to_string(),
                            management_json: false,
                        })),
                        (true, None) => Ok(ParsedCommand::Telemetry(TelemetryCommand::Flush)),
                        (false, Some(sub)) => {
                            let cmd = match sub {
                                TelemetrySubcommand::Status { json } => {
                                    TelemetryCommand::Status { json }
                                }
                                TelemetrySubcommand::Enable {
                                    usage_only,
                                    errors_only,
                                    json,
                                } => TelemetryCommand::Enable {
                                    usage_only,
                                    errors_only,
                                    json,
                                },
                                TelemetrySubcommand::Disable {
                                    usage_only,
                                    errors_only,
                                    json,
                                } => TelemetryCommand::Disable {
                                    usage_only,
                                    errors_only,
                                    json,
                                },
                                TelemetrySubcommand::ResetId { json } => {
                                    TelemetryCommand::ResetId { json }
                                }
                                TelemetrySubcommand::Preview { json } => {
                                    TelemetryCommand::Preview { json }
                                }
                            };
                            Ok(ParsedCommand::Telemetry(cmd))
                        }
                        (false, None) => {
                            use clap::CommandFactory;
                            let mut cmd = TelemetryCli::command();
                            let mut buf = Vec::new();
                            let _ = cmd.write_help(&mut buf);
                            Ok(ParsedCommand::Help(
                                String::from_utf8_lossy(&buf).into_owned(),
                            ))
                        }
                    },
                    Err(help) => Ok(ParsedCommand::Help(help)),
                };
            }
            _ => {}
        }
    } else if matches!(first, "-h" | "--help") && tokens.len() == 1 {
        return Ok(ParsedCommand::Help(render_top_level_help()));
    }

    // Pre-scan flag tokens until `--` or the first positional `<cmd>` token.
    let mut flag_tokens: Vec<String> = Vec::new();
    let mut cmd_start: Option<usize> = None;
    let mut explicit_separator = false;
    let mut i = 0usize;

    while i < tokens.len() {
        let tok = tokens[i].as_str();
        if tok == "--" {
            explicit_separator = true;
            cmd_start = Some(i + 1);
            break;
        }
        if !tok.starts_with('-') || tok == "-" {
            cmd_start = Some(i);
            break;
        }

        // Known flags that take a separate value token when written without `=`.
        if matches!(
            tok,
            "--rig"
                | "-e"
                | "--env"
                | "--secret"
                | "-p"
                | "--port"
                | "-R"
                | "--reverse-port"
                | "--report-file"
                | "--pull"
                | "--conflict"
        ) {
            flag_tokens.push(tokens[i].clone());
            i += 1;
            if i < tokens.len() {
                flag_tokens.push(tokens[i].clone());
                i += 1;
            }
            continue;
        }

        // Short `-eFOO=BAR` or `--flag=value` or boolean / `--json` flags.
        flag_tokens.push(tokens[i].clone());
        i += 1;
    }

    let hint_ctx = sniff_error_context(&flag_tokens);

    // Check if `-h`/`--help` or `-V`/`--version` appeared among offrig flags before `<cmd>`.
    if flag_tokens.iter().any(|t| t == "-h" || t == "--help") {
        return Ok(ParsedCommand::Help(render_top_level_help()));
    }
    if !inside_run_subcommand
        && cmd_start.is_none()
        && flag_tokens.iter().any(|t| t == "-V" || t == "--version")
    {
        return Ok(ParsedCommand::Version);
    }

    let mut clap_argv = vec!["offrig".to_string()];
    clap_argv.extend(flag_tokens.iter().cloned());
    let run_args = match RunArgs::try_parse_from(&clap_argv) {
        Ok(args) => args,
        Err(err) => {
            if matches!(
                err.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) {
                return Ok(ParsedCommand::Help(err.to_string()));
            }
            return Err(Box::new(CliParseError {
                error: OffrigError::Cli(err.to_string().trim().to_string()),
                json_mode: hint_ctx.json_mode,
                report_file: hint_ctx.report_file,
                rig: hint_ctx.rig,
                management_json: false,
            }));
        }
    };

    let rig_for_err = run_args.rig.clone().unwrap_or_else(|| "local".to_string());

    let cmd: Vec<String> = match cmd_start {
        Some(idx) if idx < tokens.len() => tokens[idx..].to_vec(),
        _ => {
            return Err(Box::new(CliParseError {
                error: OffrigError::Cli(
                    "missing command to run (usage: `offrig [OPTIONS] [--] <COMMAND>...`)"
                        .to_string(),
                ),
                json_mode: run_args.json,
                report_file: run_args.report_file.clone(),
                rig: rig_for_err,
                management_json: false,
            }));
        }
    };

    // Guard reserved subcommands when Run flags preceded them without `--`.
    if !explicit_separator && !inside_run_subcommand {
        let first_cmd = cmd[0].as_str();
        if first_cmd == "run" {
            return Err(Box::new(CliParseError {
                error: OffrigError::Cli(
                    "place Run flags after `offrig run` (or omit `run`), e.g. `offrig run --json -- <cmd>` \
                     or `offrig --json -- <cmd>`."
                        .to_string(),
                ),
                json_mode: run_args.json,
                report_file: run_args.report_file.clone(),
                rig: rig_for_err,
                management_json: false,
            }));
        }
        if RESERVED_SUBCOMMANDS.contains(&first_cmd) {
            return Err(Box::new(CliParseError {
                error: OffrigError::Cli(format!(
                    "`{first_cmd}` is a reserved subcommand. Use `offrig [OPTIONS] -- {first_cmd} ...` \
                     to run a remote command named `{first_cmd}`."
                )),
                json_mode: run_args.json,
                report_file: run_args.report_file.clone(),
                rig: rig_for_err,
                management_json: false,
            }));
        }
        if let Some(suggestion) = suggest_reserved_subcommand_typo(first_cmd) {
            return Err(Box::new(CliParseError {
                error: OffrigError::Cli(format!(
                    "`{first_cmd}` looks like a typo for built-in subcommand `{suggestion}`. \
                     Run `offrig {suggestion} ...`, or use `offrig -- {first_cmd} ...` to offload a remote command named `{first_cmd}`."
                )),
                json_mode: run_args.json,
                report_file: run_args.report_file.clone(),
                rig: rig_for_err,
                management_json: false,
            }));
        }
    }

    // Validate `-t` vs `--json` conflict early so error envelopes stay consistent.
    if run_args.tty && run_args.json.is_some() {
        return Err(Box::new(CliParseError {
            error: OffrigError::Cli(
                "`--tty` (`-t`) cannot be combined with `--json` / `--json=stream`".to_string(),
            ),
            json_mode: run_args.json,
            report_file: run_args.report_file.clone(),
            rig: rig_for_err,
            management_json: false,
        }));
    }

    Ok(ParsedCommand::Run {
        args: run_args,
        cmd,
    })
}

/// Static, zero-dependency typo matcher for built-in subcommands. Never inspects `PATH`.
fn suggest_reserved_subcommand_typo(first_cmd: &str) -> Option<&'static str> {
    if first_cmd.contains('/') {
        return None;
    }

    let lower = first_cmd.to_ascii_lowercase();

    // 1. Real-binary allowlist (never block).
    if matches!(
        lower.as_str(),
        "jshell" | "rshell" | "spell" | "kill" | "pkill" | "xkill"
    ) {
        return None;
    }

    // 2. Case-only mismatch on `RESERVED_SUBCOMMANDS`.
    if let Some(&canonical) = RESERVED_SUBCOMMANDS
        .iter()
        .find(|&&cmd| cmd == lower.as_str())
    {
        return (canonical != first_cmd).then_some(canonical);
    }

    // 3. Curated alias/plural table.
    let alias = match lower.as_str() {
        "snapshot" | "snapshots" | "snaps" => Some("snap"),
        "sandboxes" => Some("sandbox"),
        "rigs" => Some("rig"),
        "shims" => Some("shim"),
        "daemons" => Some("daemon"),
        "shells" => Some("shell"),
        "statuses" => Some("status"),
        "doctors" => Some("doctor"),
        "versions" => Some("version"),
        "inits" => Some("init"),
        "syncs" => Some("sync"),
        "mcps" => Some("mcp"),
        "skills" => Some("skill"),
        "updates" => Some("update"),
        "telemetries" => Some("telemetry"),
        _ => None,
    };
    if alias.is_some() {
        return alias;
    }

    // 4. Damerau-Levenshtein distance == 1 against `RESERVED_SUBCOMMANDS` of length >= 5.
    RESERVED_SUBCOMMANDS
        .iter()
        .copied()
        .filter(|cmd| cmd.len() >= 5)
        .find(|cmd| is_damerau_levenshtein_one(lower.as_str(), cmd))
}

/// Returns `true` iff ASCII strings `a` and `b` have Damerau-Levenshtein distance == 1
/// (1 insertion, 1 deletion, 1 substitution, or 1 adjacent transposition).
fn is_damerau_levenshtein_one(a: &str, b: &str) -> bool {
    if !a.is_ascii() || !b.is_ascii() {
        return false;
    }
    let a = a.as_bytes();
    let b = b.as_bytes();

    if a.len() == b.len() {
        let Some(i) = a.iter().zip(b.iter()).position(|(x, y)| x != y) else {
            return false;
        };
        if a[i + 1..] == b[i + 1..] {
            return true;
        }
        return i + 1 < a.len() && a[i] == b[i + 1] && a[i + 1] == b[i] && a[i + 2..] == b[i + 2..];
    }

    if a.len().abs_diff(b.len()) == 1 {
        let (short, long) = if a.len() < b.len() { (a, b) } else { (b, a) };
        let i = short
            .iter()
            .zip(long.iter())
            .position(|(x, y)| x != y)
            .unwrap_or(short.len());
        return short[i..] == long[i + 1..];
    }

    false
}

struct ErrorContextHint {
    json_mode: Option<JsonMode>,
    report_file: Option<PathBuf>,
    rig: String,
}

/// Best-effort scan of pre-command flag tokens so even `clap` syntax errors still
/// emit valid JSON when the caller passed `--json` or `--json=stream`.
fn sniff_error_context(flags: &[String]) -> ErrorContextHint {
    let mut json_mode = None;
    let mut report_file = None;
    let mut rig = "local".to_string();
    let mut i = 0;
    while i < flags.len() {
        let f = flags[i].as_str();
        if f == "--json" || f == "--json=summary" {
            json_mode = Some(JsonMode::Summary);
        } else if f == "--json=stream" {
            json_mode = Some(JsonMode::Stream);
        } else if f == "--report-file" && i + 1 < flags.len() {
            report_file = Some(PathBuf::from(&flags[i + 1]));
            i += 1;
        } else if let Some(val) = f.strip_prefix("--report-file=") {
            report_file = Some(PathBuf::from(val));
        } else if f == "--rig" && i + 1 < flags.len() {
            rig = flags[i + 1].clone();
            i += 1;
        } else if let Some(val) = f.strip_prefix("--rig=") {
            rig = val.to_string();
        }
        i += 1;
    }
    ErrorContextHint {
        json_mode,
        report_file,
        rig,
    }
}

fn render_top_level_help() -> String {
    use clap::CommandFactory;
    let mut cmd = RunArgs::command();
    let mut buf = Vec::new();
    let _ = cmd.write_long_help(&mut buf);
    let mut text = String::from_utf8_lossy(&buf).into_owned();
    text.push_str("\nSubcommands:\n");
    text.push_str(
        "  run       Execute a command in the Worktree's Sandbox (same as direct offload)\n",
    );
    text.push_str("  shell     Open an interactive shell inside the Worktree's Sandbox\n");
    text.push_str("  snap      Manage Base, Deps, and Saved Snapshots (ls/build/save/inspect/rollback/prune/rm)\n");
    text.push_str(
        "  sandbox   Manage persistent Worktree Sandboxes (ls/status/stop/reset/rm/resize/forward)\n",
    );
    text.push_str("  sync      Pull remote changes back to the local Worktree (pull)\n");
    text.push_str(
        "  rig       Manage local, SSH, Daytona, Boat, Cloudflare, Modal, E2B, Sprites, and InstaVM Rigs (ls/add/rm/default/status/doctor)\n",
    );
    text.push_str("  daemon    Manage the Local daemon (start/stop/status)\n");
    text.push_str(
        "  init      Generate a starter offrig.toml from detected lockfiles and mise config\n",
    );
    text.push_str(
        "  status    Show active Rig, Worktree, Environment, Deps Snapshot, and Sandbox status\n",
    );
    text.push_str("  doctor    Run read-only end-to-end workstation and Rig diagnostics\n");
    text.push_str("  shim      Manage opt-in load-aware PATH Shims (install/remove/ls/env)\n");
    text.push_str("  mcp       Run the built-in stdio MCP server for coding agents\n");
    text.push_str(
        "  skill     Install, inspect, and manage the bundled offrig coding-agent skill\n",
    );
    text.push_str("  update    Check for or install a new standalone release of offrig\n");
    text.push_str("  telemetry Inspect or configure anonymous CLI usage and crash telemetry (status/enable/disable/reset-id/preview)\n");
    text.push_str("  version   Print CLI and wire protocol version information\n");
    text
}

/// Resolve `-e KEY[=VAL]` flags into remote `(KEY, VAL)` pairs (last flag wins;
/// unset `-e KEY` is silently omitted matching `docker run -e`; empty/invalid keys fail).
pub fn resolve_env_flags<F>(
    specs: &[String],
    mut lookup: F,
) -> Result<Vec<(String, String)>, OffrigError>
where
    F: FnMut(&str) -> Option<String>,
{
    let mut ordered: Vec<(String, String)> = Vec::new();
    for raw in specs {
        let (key, val_opt) = match raw.split_once('=') {
            Some((k, v)) => (k, Some(v.to_string())),
            None => (raw.as_str(), None),
        };
        if key.is_empty() || key.contains('\0') || key.contains('=') {
            // Never echo the value portion after `=` in case it carries a secret.
            let reason = if key.is_empty() {
                "empty variable name".to_string()
            } else {
                format!("invalid variable name `{}`", key.replace('\0', "\\0"))
            };
            return Err(OffrigError::Cli(format!(
                "invalid `-e` environment variable specification: {reason}"
            )));
        }
        if let Some(val) = val_opt.as_deref()
            && val.contains('\0')
        {
            return Err(OffrigError::Cli(format!(
                "invalid `-e` value for `{key}`: must not contain NUL bytes"
            )));
        }
        let resolved = match val_opt {
            Some(v) => Some(v),
            None => lookup(key),
        };
        if let Some(val) = resolved {
            if let Some(existing) = ordered.iter_mut().find(|(k, _)| k == key) {
                existing.1 = val;
            } else {
                ordered.push((key.to_string(), val));
            }
        }
    }
    Ok(ordered)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_direct_double_dash_run_and_m2_subcommands() {
        let direct = parse_argv([
            "offrig",
            "--json",
            "--isolated",
            "-e",
            "FOO=1",
            "ls",
            "-la",
            "--help",
        ])
        .unwrap();
        match direct {
            ParsedCommand::Run { args, cmd } => {
                assert_eq!(args.json, Some(JsonMode::Summary));
                assert!(args.isolated);
                assert!(!args.recreate);
                assert_eq!(args.rig, None);
                assert_eq!(args.env, vec!["FOO=1"]);
                assert_eq!(cmd, vec!["ls", "-la", "--help"]);
            }
            other => panic!("unexpected {other:?}"),
        }

        let explicit =
            parse_argv(["offrig", "--json=stream", "--", "status", "--verbose"]).unwrap();
        match explicit {
            ParsedCommand::Run { args, cmd } => {
                assert_eq!(args.json, Some(JsonMode::Stream));
                assert_eq!(cmd, vec!["status", "--verbose"]);
            }
            other => panic!("unexpected {other:?}"),
        }

        let sub = parse_argv([
            "offrig",
            "run",
            "-T",
            "--recreate",
            "--rig",
            "local",
            "cargo",
            "test",
            "--nocapture",
        ])
        .unwrap();
        match sub {
            ParsedCommand::Run { args, cmd } => {
                assert!(args.no_tty);
                assert!(args.recreate);
                assert_eq!(args.rig.as_deref(), Some("local"));
                assert_eq!(cmd, vec!["cargo", "test", "--nocapture"]);
            }
            other => panic!("unexpected {other:?}"),
        }

        assert!(matches!(
            parse_argv(["offrig", "status", "--json"]).unwrap(),
            ParsedCommand::Status(StatusArgs { json: true, .. })
        ));
        assert!(matches!(
            parse_argv(["offrig", "shell", "--isolated", "--no-sync"]).unwrap(),
            ParsedCommand::Shell(ShellArgs {
                isolated: true,
                no_sync: true,
                ..
            })
        ));
        assert!(matches!(
            parse_argv([
                "offrig",
                "snap",
                "prune",
                "--keep",
                "0",
                "--older-than",
                "7d",
                "--dry-run"
            ])
            .unwrap(),
            ParsedCommand::Snap(SnapCommand::Prune {
                keep: 0,
                dry_run: true,
                ..
            })
        ));
        assert!(matches!(
            parse_argv([
                "offrig", "sandbox", "resize", "--cpu", "4", "--memory", "2048"
            ])
            .unwrap(),
            ParsedCommand::Sandbox(SandboxCommand::Resize {
                cpu: Some(4),
                memory: Some(2048),
                ..
            })
        ));
        assert!(matches!(
            parse_argv(["offrig", "init", "--stdout"]).unwrap(),
            ParsedCommand::Init(InitArgs { stdout: true, .. })
        ));
        assert_eq!(
            parse_argv(["offrig", "version"]).unwrap(),
            ParsedCommand::Version
        );
    }

    #[test]
    fn guards_reserved_subcommands_conflicts_and_preserves_json_error_context() {
        let err = parse_argv(["offrig", "--json", "doctor"]).unwrap_err();
        assert_eq!(err.error.exit_code(), 125);
        assert!(err.error.to_string().contains("offrig [OPTIONS] -- doctor"));

        let err2 = parse_argv(["offrig", "--json", "shell"]).unwrap_err();
        assert_eq!(err2.json_mode, Some(JsonMode::Summary));
        assert!(err2.error.to_string().contains("offrig [OPTIONS] -- shell"));

        let err3 = parse_argv(["offrig", "--isolated", "--recreate", "echo"]).unwrap_err();
        assert_eq!(err3.error.exit_code(), 125);

        let err4 = parse_argv(["offrig", "--json", "--unknown-flag", "echo"]).unwrap_err();
        assert_eq!(err4.json_mode, Some(JsonMode::Summary));
        assert_eq!(err4.error.exit_code(), 125);
    }

    #[test]
    fn parses_m6_shim_and_doctor_subcommands_and_preserves_shim_exec_flags() {
        assert!(matches!(
            parse_argv(["offrig", "doctor", "--offline", "--json"]).unwrap(),
            ParsedCommand::Doctor(DoctorArgs {
                rig: None,
                all: false,
                offline: true,
                json: true,
            })
        ));
        assert!(matches!(
            parse_argv(["offrig", "doctor", "--rig", "box"]).unwrap(),
            ParsedCommand::Doctor(DoctorArgs {
                rig: Some(r),
                all: false,
                ..
            }) if r == "box"
        ));
        assert!(parse_argv(["offrig", "doctor", "--rig", "box", "--all"]).is_err());

        assert!(matches!(
            parse_argv(["offrig", "shim", "install", "--force", "pnpm", "cargo"]).unwrap(),
            ParsedCommand::Shim(ShimCommand::Install { force: true, commands })
                if commands == vec!["pnpm", "cargo"]
        ));
        assert!(matches!(
            parse_argv(["offrig", "shim", "remove", "--all"]).unwrap(),
            ParsedCommand::Shim(ShimCommand::Remove { all: true, commands }) if commands.is_empty()
        ));
        assert!(parse_argv(["offrig", "shim", "remove"]).is_err());
        assert!(parse_argv(["offrig", "shim", "remove", "--all", "pnpm"]).is_err());
        assert!(matches!(
            parse_argv(["offrig", "shim", "ls", "--json"]).unwrap(),
            ParsedCommand::Shim(ShimCommand::Ls { json: true })
        ));
        assert!(matches!(
            parse_argv(["offrig", "shim", "env", "--shell", "fish"]).unwrap(),
            ParsedCommand::Shim(ShimCommand::Env {
                shell: Some(ShimShellArg::Fish)
            })
        ));

        // Hidden `shim exec` pre-scans before clap so `--help` and `--json` pass verbatim.
        assert_eq!(
            parse_argv([
                "offrig", "shim", "exec", "pnpm", "--", "--help", "--json", "-V"
            ])
            .unwrap(),
            ParsedCommand::Shim(ShimCommand::Exec {
                command: "pnpm".to_string(),
                args: vec!["--help".to_string(), "--json".to_string(), "-V".to_string()],
            })
        );
        assert_eq!(
            parse_argv(["offrig", "shim", "exec", "cargo", "--help"]).unwrap(),
            ParsedCommand::Shim(ShimCommand::Exec {
                command: "cargo".to_string(),
                args: vec!["--help".to_string()],
            })
        );
        assert!(parse_argv(["offrig", "shim", "exec"]).is_err());

        // `shim` and `doctor` remain guarded when preceded by Run flags without `--`.
        assert!(parse_argv(["offrig", "--json", "shim"]).is_err());
        assert!(matches!(
            parse_argv(["offrig", "--", "shim", "foo"]).unwrap(),
            ParsedCommand::Run { cmd, .. } if cmd == vec!["shim", "foo"]
        ));
    }

    #[test]
    fn env_flag_resolution_handles_last_wins_unset_omit_and_validation() {
        let res = resolve_env_flags(
            &[
                "A=1".to_string(),
                "MISSING".to_string(),
                "PRESENT".to_string(),
                "A=2".to_string(),
            ],
            |k| (k == "PRESENT").then(|| "yes".to_string()),
        )
        .unwrap();
        assert_eq!(
            res,
            vec![
                ("A".to_string(), "2".to_string()),
                ("PRESENT".to_string(), "yes".to_string()),
            ]
        );
        let bad_err = resolve_env_flags(&["=TOP_SECRET_VALUE".to_string()], |_| None).unwrap_err();
        assert!(
            !bad_err.to_string().contains("TOP_SECRET_VALUE"),
            "error must never echo secret values: {bad_err}"
        );
        assert!(resolve_env_flags(&["".to_string()], |_| None).is_err());
    }

    #[test]
    fn parses_m3_daemon_sync_pull_and_writeback_flags() {
        let run = parse_argv([
            "offrig",
            "--ro",
            "--pull",
            "dist/**",
            "--pull",
            "*.log",
            "--conflict",
            "keep-local",
            "cargo",
            "test",
            "--ro",
        ])
        .unwrap();
        match run {
            ParsedCommand::Run { args, cmd } => {
                assert!(args.ro);
                assert_eq!(args.pull, vec!["dist/**", "*.log"]);
                assert_eq!(args.conflict, Some(ConflictPolicyArg::KeepLocal));
                assert_eq!(cmd, vec!["cargo", "test", "--ro"]);
            }
            other => panic!("unexpected {other:?}"),
        }

        assert!(matches!(
            parse_argv(["offrig", "daemon", "start"]).unwrap(),
            ParsedCommand::Daemon(DaemonCommand::Start)
        ));
        assert!(matches!(
            parse_argv(["offrig", "daemon", "stop"]).unwrap(),
            ParsedCommand::Daemon(DaemonCommand::Stop)
        ));
        assert!(matches!(
            parse_argv(["offrig", "daemon", "status", "--json"]).unwrap(),
            ParsedCommand::Daemon(DaemonCommand::Status { json: true })
        ));
        assert!(matches!(
            parse_argv(["offrig", "daemon", "run"]).unwrap(),
            ParsedCommand::Daemon(DaemonCommand::Run)
        ));

        assert!(matches!(
            parse_argv([
                "offrig",
                "sync",
                "pull",
                "--force",
                "--pull",
                "dist/**",
                "--json",
                "--no-daemon",
            ])
            .unwrap(),
            ParsedCommand::Sync(SyncCommand::Pull {
                force: true,
                conflict: None,
                json: true,
                no_daemon: true,
                ..
            })
        ));

        // `--force` and `--conflict` conflict cleanly.
        assert!(parse_argv(["offrig", "sync", "pull", "--force", "--conflict", "fail"]).is_err());

        // `sync` is reserved when preceded by Run flags without `--`, and allowed after `--`.
        let err = parse_argv(["offrig", "--json", "sync"]).unwrap_err();
        assert!(err.error.to_string().contains("offrig [OPTIONS] -- sync"));
        assert!(matches!(
            parse_argv(["offrig", "--", "sync"]).unwrap(),
            ParsedCommand::Run { cmd, .. } if cmd == vec!["sync"]
        ));
    }

    #[test]
    fn guards_near_miss_subcommand_typos_with_suggestions() {
        let cases = [
            (vec!["offrig", "snapshot", "--help"], "snapshot", "snap"),
            (
                vec!["offrig", "--rig", "daytona", "snapshot", "ls"],
                "snapshot",
                "snap",
            ),
            (vec!["offrig", "snaps"], "snaps", "snap"),
            (vec!["offrig", "snapshots"], "snapshots", "snap"),
            (vec!["offrig", "sandboxes"], "sandboxes", "sandbox"),
            (vec!["offrig", "rigs"], "rigs", "rig"),
            (vec!["offrig", "shims"], "shims", "shim"),
            (vec!["offrig", "daemons"], "daemons", "daemon"),
            (vec!["offrig", "shells"], "shells", "shell"),
            (vec!["offrig", "statuses"], "statuses", "status"),
            (vec!["offrig", "doctors"], "doctors", "doctor"),
            (vec!["offrig", "versions"], "versions", "version"),
            (vec!["offrig", "inits"], "inits", "init"),
            (vec!["offrig", "syncs"], "syncs", "sync"),
            (vec!["offrig", "mcps"], "mcps", "mcp"),
            (vec!["offrig", "skills"], "skills", "skill"),
            (vec!["offrig", "docter"], "docter", "doctor"),
            (vec!["offrig", "staus"], "staus", "status"),
            (vec!["offrig", "shlel"], "shlel", "shell"),
            (vec!["offrig", "sanbox"], "sanbox", "sandbox"),
            (vec!["offrig", "damon"], "damon", "daemon"),
            (vec!["offrig", "versoin"], "versoin", "version"),
            (vec!["offrig", "shellx"], "shellx", "shell"),
            (vec!["offrig", "Snap"], "Snap", "snap"),
            (vec!["offrig", "STATUS"], "STATUS", "status"),
        ];

        for (argv, typo, suggestion) in cases {
            let err = parse_argv(argv.iter().copied()).unwrap_err();
            assert_eq!(err.error.exit_code(), 125, "argv={argv:?}");
            assert_eq!(err.error.error_code(), "cli_error", "argv={argv:?}");
            assert!(!err.management_json, "argv={argv:?}");
            let expected = format!(
                "`{typo}` looks like a typo for built-in subcommand `{suggestion}`. \
                 Run `offrig {suggestion} ...`, or use `offrig -- {typo} ...` to offload a remote command named `{typo}`."
            );
            assert_eq!(err.error.to_string(), expected, "argv={argv:?}");
        }

        let rig_err = parse_argv(["offrig", "--rig", "daytona", "snapshot", "ls"]).unwrap_err();
        assert_eq!(rig_err.rig, "daytona");
    }

    #[test]
    fn subcommand_typo_error_never_echoes_trailing_args_and_preserves_envelope_context() {
        let secret_err =
            parse_argv(["offrig", "snapshot", "--token=super-secret-xyz"]).unwrap_err();
        let msg = secret_err.error.to_string();
        assert!(
            !msg.contains("super-secret-xyz") && !msg.contains("--token"),
            "typo error must never echo trailing arguments: {msg}"
        );
        assert_eq!(secret_err.error.exit_code(), 125);
        assert_eq!(secret_err.error.error_code(), "cli_error");

        let json_err = parse_argv(["offrig", "--json", "snapshot", "ls"]).unwrap_err();
        assert_eq!(json_err.json_mode, Some(JsonMode::Summary));
        assert_eq!(json_err.report_file, None);
        assert_eq!(json_err.rig, "local");
        assert!(!json_err.management_json);
        assert_eq!(json_err.error.exit_code(), 125);
        assert_eq!(json_err.error.error_code(), "cli_error");

        let stream_err = parse_argv(["offrig", "--json=stream", "snapshot", "ls"]).unwrap_err();
        assert_eq!(stream_err.json_mode, Some(JsonMode::Stream));
        assert_eq!(stream_err.rig, "local");
        assert!(!stream_err.management_json);
        assert_eq!(stream_err.error.exit_code(), 125);
        assert_eq!(stream_err.error.error_code(), "cli_error");

        let report_err = parse_argv([
            "offrig",
            "--rig",
            "daytona",
            "--report-file",
            "/tmp/r.json",
            "snapshot",
            "ls",
        ])
        .unwrap_err();
        assert_eq!(report_err.json_mode, None);
        assert_eq!(report_err.report_file, Some(PathBuf::from("/tmp/r.json")));
        assert_eq!(report_err.rig, "daytona");
        assert!(!report_err.management_json);
        assert_eq!(report_err.error.exit_code(), 125);
        assert_eq!(report_err.error.error_code(), "cli_error");
    }

    #[test]
    fn subcommand_typo_guard_allows_explicit_bypasses_and_paths() {
        assert!(matches!(
            parse_argv(["offrig", "--", "snapshot", "--help"]).unwrap(),
            ParsedCommand::Run { cmd, .. } if cmd == vec!["snapshot", "--help"]
        ));
        assert!(matches!(
            parse_argv(["offrig", "run", "snapshot", "--help"]).unwrap(),
            ParsedCommand::Run { cmd, .. } if cmd == vec!["snapshot", "--help"]
        ));
        assert!(matches!(
            parse_argv(["offrig", "run", "--", "snapshot", "--help"]).unwrap(),
            ParsedCommand::Run { cmd, .. } if cmd == vec!["snapshot", "--help"]
        ));
        assert_eq!(
            parse_argv(["offrig", "shim", "exec", "snapshot"]).unwrap(),
            ParsedCommand::Shim(ShimCommand::Exec {
                command: "snapshot".to_string(),
                args: Vec::new(),
            })
        );
        assert!(matches!(
            parse_argv(["offrig", "./snapshot"]).unwrap(),
            ParsedCommand::Run { cmd, .. } if cmd == vec!["./snapshot"]
        ));
        assert!(matches!(
            parse_argv(["offrig", "/usr/bin/snapshot"]).unwrap(),
            ParsedCommand::Run { cmd, .. } if cmd == vec!["/usr/bin/snapshot"]
        ));
    }

    #[test]
    fn subcommand_typo_guard_never_blocks_real_binaries_or_non_matches() {
        let safe_cmds = [
            "jshell", "rshell", "spell", "kill", "pkill", "xkill", "cp", "scp", "cmp", "rg", "dig",
            "bun", "rpm", "rsync", "nmap", "sb", "sh", "vim", "docker", "stat", "cargo", "pnpm",
            "git", "python", "help",
        ];

        for bin in safe_cmds {
            let parsed = parse_argv(["offrig", bin]).unwrap_or_else(|err| {
                panic!(
                    "expected `{bin}` to offload without typo guard error, got: {}",
                    err.error
                )
            });
            assert!(
                matches!(parsed, ParsedCommand::Run { ref cmd, .. } if cmd == &[bin]),
                "unexpected parsed result for `{bin}`: {parsed:?}"
            );
        }
    }

    #[test]
    fn parses_mcp_and_skill_subcommands_and_guards_reserved_names() {
        assert_eq!(RESERVED_SUBCOMMANDS.len(), 16);
        assert!(RESERVED_SUBCOMMANDS.contains(&"mcp"));
        assert!(RESERVED_SUBCOMMANDS.contains(&"skill"));
        assert!(RESERVED_SUBCOMMANDS.contains(&"update"));
        assert!(RESERVED_SUBCOMMANDS.contains(&"telemetry"));

        assert_eq!(
            parse_argv([
                "offrig",
                "mcp",
                "--cwd",
                "/tmp/work",
                "--rig",
                "daytona",
                "--no-daemon",
                "--read-only",
            ])
            .unwrap(),
            ParsedCommand::Mcp(McpArgs {
                cwd: Some(PathBuf::from("/tmp/work")),
                rig: Some("daytona".to_string()),
                no_daemon: true,
                read_only: true,
            })
        );

        assert_eq!(
            parse_argv([
                "offrig",
                "skill",
                "install",
                "--agent",
                "claude",
                "--agent",
                "codex",
                "--project",
                "--force",
                "--json",
            ])
            .unwrap(),
            ParsedCommand::Skill(SkillCommand::Install {
                agent: vec![SkillAgentArg::Claude, SkillAgentArg::Codex],
                project: true,
                dir: None,
                force: true,
                json: true,
            })
        );

        assert_eq!(
            parse_argv([
                "offrig",
                "skill",
                "remove",
                "--dir",
                "/tmp/skills",
                "--force"
            ])
            .unwrap(),
            ParsedCommand::Skill(SkillCommand::Remove {
                agent: Vec::new(),
                project: false,
                dir: Some(PathBuf::from("/tmp/skills")),
                force: true,
                json: false,
            })
        );
        assert_eq!(
            parse_argv([
                "offrig",
                "skill",
                "show",
                "--file",
                "references/troubleshooting-and-config.md",
                "--json",
            ])
            .unwrap(),
            ParsedCommand::Skill(SkillCommand::Show {
                file: Some("references/troubleshooting-and-config.md".to_string()),
                json: true,
            })
        );
        assert_eq!(
            parse_argv(["offrig", "skill", "status", "--json"]).unwrap(),
            ParsedCommand::Skill(SkillCommand::Status {
                agent: Vec::new(),
                project: false,
                dir: None,
                json: true,
            })
        );

        // `--dir` conflicts with `--agent` and `--project`.
        assert!(
            parse_argv([
                "offrig", "skill", "install", "--dir", "/tmp/s", "--agent", "claude"
            ])
            .is_err()
        );
        assert!(
            parse_argv(["offrig", "skill", "install", "--dir", "/tmp/s", "--project"]).is_err()
        );

        // `mcp` and `skill` are reserved when preceded by Run flags without `--`, and allowed after `--`.
        assert!(parse_argv(["offrig", "--json", "mcp"]).is_err());
        assert!(parse_argv(["offrig", "--json", "skill"]).is_err());
        assert!(matches!(
            parse_argv(["offrig", "--", "mcp", "--version"]).unwrap(),
            ParsedCommand::Run { cmd, .. } if cmd == vec!["mcp", "--version"]
        ));
        assert!(matches!(
            parse_argv(["offrig", "--", "skill", "test"]).unwrap(),
            ParsedCommand::Run { cmd, .. } if cmd == vec!["skill", "test"]
        ));
    }

    #[test]
    fn parses_update_subcommand_flags_typos_and_keeps_upgrade_offloadable() {
        assert_eq!(
            parse_argv(["offrig", "update"]).unwrap(),
            ParsedCommand::Update(UpdateArgs {
                check: false,
                version: None,
                force: false,
                json: false,
                refresh_cache: false,
            })
        );
        assert_eq!(
            parse_argv([
                "offrig",
                "update",
                "--check",
                "--version",
                "v0.5.0",
                "--json"
            ])
            .unwrap(),
            ParsedCommand::Update(UpdateArgs {
                check: true,
                version: Some("v0.5.0".to_string()),
                force: false,
                json: true,
                refresh_cache: false,
            })
        );
        assert_eq!(
            parse_argv(["offrig", "update", "--force", "--version", "0.4.0"]).unwrap(),
            ParsedCommand::Update(UpdateArgs {
                check: false,
                version: Some("0.4.0".to_string()),
                force: true,
                json: false,
                refresh_cache: false,
            })
        );
        assert_eq!(
            parse_argv(["offrig", "update", "--refresh-cache"]).unwrap(),
            ParsedCommand::Update(UpdateArgs {
                check: false,
                version: None,
                force: false,
                json: false,
                refresh_cache: true,
            })
        );

        // `--force` conflicts with `--check`; `--refresh-cache` conflicts with all user flags.
        assert!(parse_argv(["offrig", "update", "--check", "--force"]).is_err());
        assert!(parse_argv(["offrig", "update", "--refresh-cache", "--json"]).is_err());
        assert!(parse_argv(["offrig", "update", "--refresh-cache", "--check"]).is_err());

        // `updates` is caught as a typo for `update`, while `upgrade` remains directly offloadable.
        let typo_err = parse_argv(["offrig", "updates"]).unwrap_err();
        assert!(typo_err.error.to_string().contains("update"));
        assert!(matches!(
            parse_argv(["offrig", "upgrade", "--all"]).unwrap(),
            ParsedCommand::Run { cmd, .. } if cmd == vec!["upgrade", "--all"]
        ));
        assert!(parse_argv(["offrig", "--json", "update"]).is_err());
        assert!(matches!(
            parse_argv(["offrig", "--", "update", "deps"]).unwrap(),
            ParsedCommand::Run { cmd, .. } if cmd == vec!["update", "deps"]
        ));
    }

    #[test]
    fn parses_telemetry_subcommands_flush_typos_and_keeps_analytics_offloadable() {
        assert_eq!(
            parse_argv(["offrig", "telemetry", "status", "--json"]).unwrap(),
            ParsedCommand::Telemetry(TelemetryCommand::Status { json: true })
        );
        assert_eq!(
            parse_argv(["offrig", "telemetry", "enable", "--usage-only"]).unwrap(),
            ParsedCommand::Telemetry(TelemetryCommand::Enable {
                usage_only: true,
                errors_only: false,
                json: false,
            })
        );
        assert_eq!(
            parse_argv(["offrig", "telemetry", "disable", "--errors-only", "--json"]).unwrap(),
            ParsedCommand::Telemetry(TelemetryCommand::Disable {
                usage_only: false,
                errors_only: true,
                json: true,
            })
        );
        assert_eq!(
            parse_argv(["offrig", "telemetry", "reset-id"]).unwrap(),
            ParsedCommand::Telemetry(TelemetryCommand::ResetId { json: false })
        );
        assert_eq!(
            parse_argv(["offrig", "telemetry", "preview", "--json"]).unwrap(),
            ParsedCommand::Telemetry(TelemetryCommand::Preview { json: true })
        );
        assert_eq!(
            parse_argv(["offrig", "telemetry", "--flush"]).unwrap(),
            ParsedCommand::Telemetry(TelemetryCommand::Flush)
        );
        // `--usage-only` and `--errors-only` are mutually exclusive.
        assert!(
            parse_argv([
                "offrig",
                "telemetry",
                "disable",
                "--usage-only",
                "--errors-only"
            ])
            .is_err()
        );
        // `--flush` conflicts with subcommands.
        assert!(parse_argv(["offrig", "telemetry", "--flush", "status"]).is_err());
        // `telemetries` is caught as a typo for `telemetry`, while `analytics` stays offloadable.
        let typo_err = parse_argv(["offrig", "telemetries"]).unwrap_err();
        assert!(typo_err.error.to_string().contains("telemetry"));
        assert!(matches!(
            parse_argv(["offrig", "analytics", "run"]).unwrap(),
            ParsedCommand::Run { cmd, .. } if cmd == vec!["analytics", "run"]
        ));
    }

    #[test]
    fn parses_rig_add_args_defaults_conflicts_and_help() {
        // Omitting `<NAME>` or `--provider` must still fail clap parsing with exit code 125
        // despite `RigAddArgs` and `RigProviderArg` deriving `Default`.
        let missing_name = parse_argv(["offrig", "rig", "add", "--provider", "local"]).unwrap_err();
        assert_eq!(missing_name.error.exit_code(), 125);
        let missing_provider = parse_argv(["offrig", "rig", "add", "dev"]).unwrap_err();
        assert_eq!(missing_provider.error.exit_code(), 125);

        // Minimal `offrig rig add <NAME> --provider local` populates only `name` and `provider`.
        assert_eq!(
            parse_argv(["offrig", "rig", "add", "dev", "--provider", "local"]).unwrap(),
            ParsedCommand::Rig(RigCommand::Add(Box::new(RigAddArgs {
                name: "dev".to_string(),
                provider: RigProviderArg::Local,
                ..RigAddArgs::default()
            })))
        );

        // `--no-env` tri-state: omitted => None, bare => Some(true), `--no-env=false` => Some(false).
        assert_eq!(
            parse_argv(["offrig", "rig", "add", "b1", "--provider", "boat"]).unwrap(),
            ParsedCommand::Rig(RigCommand::Add(Box::new(RigAddArgs {
                name: "b1".to_string(),
                provider: RigProviderArg::Boat,
                no_env: None,
                ..RigAddArgs::default()
            })))
        );
        assert_eq!(
            parse_argv([
                "offrig",
                "rig",
                "add",
                "b2",
                "--provider",
                "boat",
                "--no-env"
            ])
            .unwrap(),
            ParsedCommand::Rig(RigCommand::Add(Box::new(RigAddArgs {
                name: "b2".to_string(),
                provider: RigProviderArg::Boat,
                no_env: Some(true),
                ..RigAddArgs::default()
            })))
        );
        assert_eq!(
            parse_argv([
                "offrig",
                "rig",
                "add",
                "b3",
                "--provider",
                "boat",
                "--no-env=false"
            ])
            .unwrap(),
            ParsedCommand::Rig(RigCommand::Add(Box::new(RigAddArgs {
                name: "b3".to_string(),
                provider: RigProviderArg::Boat,
                no_env: Some(false),
                ..RigAddArgs::default()
            })))
        );

        // Repeatable `--gpu` and `--region` preserve CLI order.
        assert_eq!(
            parse_argv([
                "offrig",
                "rig",
                "add",
                "m1",
                "--provider",
                "modal",
                "--gpu",
                "H100",
                "--gpu",
                "A100-80GB",
                "--region",
                "us-east",
                "--region",
                "eu-west",
            ])
            .unwrap(),
            ParsedCommand::Rig(RigCommand::Add(Box::new(RigAddArgs {
                name: "m1".to_string(),
                provider: RigProviderArg::Modal,
                gpu: vec!["H100".to_string(), "A100-80GB".to_string()],
                region: vec!["us-east".to_string(), "eu-west".to_string()],
                ..RigAddArgs::default()
            })))
        );

        // All 6 mutually exclusive `conflicts_with` flag pairs reject simultaneous usage.
        let conflict_pairs = [
            ("--api-key-env", "API_KEY", "--api-key-file", "/tmp/api.key"),
            ("--token-env", "TOK", "--token-file", "/tmp/tok"),
            (
                "--cf-access-client-id-env",
                "CF_ID",
                "--cf-access-client-id-file",
                "/tmp/cf.id",
            ),
            (
                "--cf-access-client-secret-env",
                "CF_SEC",
                "--cf-access-client-secret-file",
                "/tmp/cf.sec",
            ),
            (
                "--token-id-env",
                "MODAL_ID",
                "--token-id-file",
                "/tmp/modal.id",
            ),
            (
                "--token-secret-env",
                "MODAL_SEC",
                "--token-secret-file",
                "/tmp/modal.sec",
            ),
        ];
        for (env_flag, env_val, file_flag, file_val) in conflict_pairs {
            let err = parse_argv([
                "offrig",
                "rig",
                "add",
                "r",
                "--provider",
                "local",
                env_flag,
                env_val,
                file_flag,
                file_val,
            ])
            .unwrap_err();
            assert_eq!(
                err.error.exit_code(),
                125,
                "expected conflict between {env_flag} and {file_flag}"
            );
        }

        // `offrig rig --help` and `offrig rig add --help` preserve the variant doc comment and
        // flags without leaking `RigAddArgs`'s struct doc comment.
        let ParsedCommand::Help(rig_help) = parse_argv(["offrig", "rig", "--help"]).unwrap() else {
            panic!("expected Help for `offrig rig --help`");
        };
        assert!(
            rig_help.contains("Add or update a Rig in user-global config.toml"),
            "rig --help missing add summary:\n{rig_help}"
        );
        assert!(
            !rig_help.contains("Arguments for `offrig rig add`"),
            "rig --help leaked RigAddArgs doc comment:\n{rig_help}"
        );

        let ParsedCommand::Help(add_help) = parse_argv(["offrig", "rig", "add", "--help"]).unwrap()
        else {
            panic!("expected Help for `offrig rig add --help`");
        };
        assert!(
            add_help.contains("Add or update a Rig in user-global config.toml"),
            "rig add --help missing add summary:\n{add_help}"
        );
        assert!(
            !add_help.contains("Arguments for `offrig rig add`"),
            "rig add --help leaked RigAddArgs doc comment:\n{add_help}"
        );
        for expected_flag in [
            "--provider",
            "--no-env",
            "--gpu",
            "--region",
            "--no-probe",
            "--force",
        ] {
            assert!(
                add_help.contains(expected_flag),
                "rig add --help missing {expected_flag}:\n{add_help}"
            );
        }
    }
}
