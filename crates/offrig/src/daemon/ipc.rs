//! Binary Unix-socket IPC framing and MessagePack messages between the thin-client
//! `offrig` CLI and the **Local daemon** (`ADR-0011`).
//!
//! Wire envelope: `[kind: u8][len: u32 BE][payload]`, capped by `ProtocolLimits::max_frame_bytes`.
//! - `0x01`: MessagePack control frames (`DaemonHello` / `DaemonWelcome` / `DaemonRequest` /
//!   `DaemonClientControl` / `DaemonEvent`)
//! - `0x02`: Raw client `stdin` bytes (`<= 64 KiB`)
//! - `0x03`: Raw remote `stdout` bytes (`<= 64 KiB`)
//! - `0x04`: Raw remote `stderr` bytes (`<= 64 KiB`)

use offrig_protocol::{
    GitCredentialRequest, GitCredentialResponse, MAX_STDIO_CHUNK_BYTES, OomEvent, ProtocolLimits,
    PtySpec, RunSignalKind,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::config::{ResolvedConfig, SyncConflictPolicy};
use crate::error::OffrigError;
use crate::progress::ProgressEvent;
use crate::provider::ProviderRuntimeEnv;
use crate::secrets::SecretValue;
use crate::sync::index::WatchedWorktreeStatus;
use crate::sync::{SyncStats, WorktreeLayout};
use crate::telemetry::{RunReport, WritebackStats};
use crate::tunnels::{ForwardPortSpec, ReversePortSpec};

pub const DAEMON_IPC_VERSION: u32 = 1;

pub const IPC_KIND_CONTROL: u8 = 0x01;
pub const IPC_KIND_STDIN: u8 = 0x02;
pub const IPC_KIND_STDOUT: u8 = 0x03;
pub const IPC_KIND_STDERR: u8 = 0x04;

/// Initial client handshake sent immediately upon connecting to `daemon.sock`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonHello {
    pub ipc_version: u32,
    pub build_digest: String,
    #[serde(default)]
    pub allow_version_mismatch: bool,
}

/// Server handshake reply on `daemon.sock`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum DaemonWelcome {
    Ready {
        pid: u32,
        build_digest: String,
        protocol_version: u32,
    },
    VersionMismatchExiting,
    VersionMismatchBusy {
        active_runs: usize,
    },
    Error {
        code: String,
        message: String,
    },
}

/// Request payload for a proxied **Run** or `offrig shell` session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonRunRequest {
    pub layout: WorktreeLayout,
    pub config: ResolvedConfig,
    pub rig: String,
    /// True when the user explicitly passed `--rig <name>` on the CLI for this invocation.
    #[serde(default)]
    pub cli_rig_override: bool,
    /// Caller's provider runtime environment (`DOCKER_HOST`, `DAYTONA_API_URL`,
    /// `DAYTONA_TARGET`, and CLI-resolved memory-only `daytona_api_key`) so the
    /// **Local daemon** never depends on ambient env vars (`ADR-0011`, `ADR-0013`).
    #[serde(default)]
    pub provider_env: ProviderRuntimeEnv,
    pub cmd: Vec<String>,
    pub remote_env: Vec<(String, String)>,
    /// Pre-resolved `[run.env]` (without per-invocation `-e` overrides) evaluated in the
    /// CLI process so the **Local daemon** never reads its own ambient environment for
    /// Layer-1/Layer-2 `[deps]` commands (`ADR-0011`).
    #[serde(default)]
    pub deps_env: Vec<(String, String)>,
    /// CLI-resolved memory-only secrets (`[run].secrets` ∪ `--secret`), serialized strictly
    /// across the `0600` `daemon.sock` (`ADR-0005`, `ADR-0014`).
    #[serde(default, with = "crate::secrets::ipc_secret_vec_serde")]
    pub secrets: Vec<(String, SecretValue)>,
    /// CLI-resolved memory-only `[run].secrets` for Layer-1/Layer-2 `[deps]` commands.
    #[serde(default, with = "crate::secrets::ipc_secret_vec_serde")]
    pub deps_secrets: Vec<(String, SecretValue)>,
    /// Resolved forward TCP port mappings (`[run].ports` ∪ `-p`, unless `--no-ports`).
    #[serde(default)]
    pub forward_ports: Vec<ForwardPortSpec>,
    /// Resolved reverse TCP port mappings (`-R`).
    #[serde(default)]
    pub reverse_ports: Vec<ReversePortSpec>,
    pub pty: Option<PtySpec>,
    pub stdin_closed: bool,
    pub isolated: bool,
    pub recreate: bool,
    pub skip_sync: bool,
    pub ro: bool,
    pub pull_globs: Vec<String>,
    pub conflict_policy: SyncConflictPolicy,
    pub quiet: bool,
    /// Suppress stderr phase progress without disabling interactive git credentials or OOM warnings
    /// (set for `--json` modes and quiet **Shims**).
    #[serde(default)]
    pub suppress_progress: bool,
    pub capture_streams: bool,
    pub emit_stream_events: bool,
}

/// Request payload for foreground `offrig sandbox forward` (`ADR-0014`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonForwardRequest {
    pub layout: WorktreeLayout,
    pub config: ResolvedConfig,
    pub rig: String,
    /// True when the user explicitly passed `--rig <name>` on the CLI for this invocation.
    #[serde(default)]
    pub cli_rig_override: bool,
    #[serde(default)]
    pub provider_env: ProviderRuntimeEnv,
    pub forward_ports: Vec<ForwardPortSpec>,
    pub reverse_ports: Vec<ReversePortSpec>,
    pub json: bool,
}

/// Request payload for `offrig sync pull`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonSyncPullRequest {
    pub layout: WorktreeLayout,
    pub config: ResolvedConfig,
    pub rig: String,
    /// Caller's provider runtime environment (`DOCKER_HOST`, Daytona env fallbacks,
    /// and CLI-resolved memory-only `daytona_api_key`).
    #[serde(default)]
    pub provider_env: ProviderRuntimeEnv,
    pub pull_globs: Vec<String>,
    pub conflict_policy: SyncConflictPolicy,
    pub quiet: bool,
}

/// Primary command sent on `0x01` immediately after `DaemonWelcome::Ready`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum DaemonRequest {
    Run(Box<DaemonRunRequest>),
    SyncPull(Box<DaemonSyncPullRequest>),
    Forward(Box<DaemonForwardRequest>),
    InvalidateSandbox {
        rig: String,
        sandbox_id: Option<String>,
        worktree_hash: Option<String>,
    },
    Status,
    Stop,
}

/// Out-of-band control frames sent by the CLI on `0x01` while a `Run` or `Forward` is active.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "ctl", rename_all = "snake_case")]
pub enum DaemonClientControl {
    StdinEof,
    Signal {
        signal: RunSignalKind,
        /// `true` when this signal represents a forced local abort (skipping Write-back).
        #[serde(default)]
        forced_abort: bool,
    },
    ResizePty {
        cols: u16,
        rows: u16,
    },
    GitCredentialReply {
        callback_id: u64,
        response: GitCredentialResponse,
    },
    StopForward,
}

/// Summary of one warm pooled `WorkerSession` slot reported by `offrig daemon status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PooledSessionStatus {
    pub rig: String,
    pub sandbox_id: String,
    pub worktree_hash: String,
    pub connected: bool,
    pub active_runs: usize,
    pub idle_secs: u64,
}

/// `schema_version: 1` JSON envelope emitted by `offrig daemon status --json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonStatusReport {
    pub schema_version: u32,
    pub running: bool,
    pub pid: Option<u32>,
    pub socket_path: String,
    pub build_digest: Option<String>,
    pub uptime_secs: Option<u64>,
    pub idle_secs: Option<u64>,
    pub idle_timeout_secs: u64,
    pub active_runs: usize,
    pub active_tunnels: usize,
    pub pooled_sessions: Vec<PooledSessionStatus>,
    pub watched_worktrees: Vec<WatchedWorktreeStatus>,
}

/// Typed error classification sent across the **Local daemon** IPC channel.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DaemonErrorKind {
    WritebackConflict,
    CommandNotFound,
    CommandNotExecutable,
    Cli,
    Config,
    SandboxNotFound,
    ProviderUnavailable,
    #[default]
    Other,
}

impl DaemonErrorKind {
    pub fn from_error(err: &OffrigError) -> Self {
        match err {
            OffrigError::WritebackConflict { .. } => Self::WritebackConflict,
            OffrigError::Protocol(offrig_protocol::ProtocolError::Remote {
                code: offrig_protocol::ErrorCode::CommandNotFound,
                ..
            }) => Self::CommandNotFound,
            OffrigError::Protocol(offrig_protocol::ProtocolError::Remote {
                code: offrig_protocol::ErrorCode::CommandNotExecutable,
                ..
            }) => Self::CommandNotExecutable,
            OffrigError::Cli(_) => Self::Cli,
            OffrigError::Config(_) => Self::Config,
            OffrigError::Provider(crate::provider::ProviderError::SandboxNotFound(_)) => {
                Self::SandboxNotFound
            }
            other if other.is_provider_unavailable() => Self::ProviderUnavailable,
            _ => Self::Other,
        }
    }
}

/// Control events streamed from the **Local daemon** to the CLI on `0x01`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum DaemonEvent {
    Progress {
        #[serde(rename = "progress")]
        event: ProgressEvent,
    },
    Warning {
        message: String,
    },
    SyncComplete {
        sandbox: String,
        sync: SyncStats,
    },
    RunStarted {
        run_id: u64,
        sandbox: String,
    },
    OomEvent {
        sandbox: String,
        oom: OomEvent,
    },
    GitCredentialRequest {
        callback_id: u64,
        request: GitCredentialRequest,
    },
    WritebackComplete {
        sandbox: String,
        writeback: WritebackStats,
    },
    RunFinished {
        exit_code: u8,
        report: Box<RunReport>,
    },
    ForwardReady {
        sandbox: String,
        hold_cap_minutes: u64,
        forwards: Vec<ForwardPortSpec>,
        reverses: Vec<ReversePortSpec>,
    },
    ForwardClosed {
        sandbox: String,
        reason: String,
        hold_cap_minutes: Option<u64>,
    },
    SyncPullFinished {
        sandbox: String,
        writeback: WritebackStats,
    },
    Status(Box<DaemonStatusReport>),
    Ack,
    Error {
        #[serde(default)]
        kind: DaemonErrorKind,
        exit_code: u8,
        code: String,
        message: String,
        sandbox: Option<String>,
        sync: Option<SyncStats>,
        writeback: Option<WritebackStats>,
        remote_exit_code: Option<i32>,
    },
}

// ---------------------------------------------------------------------------
// 5-byte binary envelope framing helpers
// ---------------------------------------------------------------------------

pub async fn write_ipc_envelope<W>(
    writer: &mut W,
    kind: u8,
    payload: &[u8],
    limits: &ProtocolLimits,
) -> Result<(), OffrigError>
where
    W: AsyncWrite + Unpin,
{
    if payload.len() > limits.max_frame_bytes {
        return Err(OffrigError::Protocol(
            offrig_protocol::ProtocolError::LimitExceeded {
                limit: "max_frame_bytes",
                actual: payload.len(),
                max: limits.max_frame_bytes,
                env_var: offrig_protocol::ENV_MAX_FRAME_BYTES,
            },
        ));
    }
    let len = u32::try_from(payload.len())
        .map_err(|_| OffrigError::Sync("IPC payload exceeds u32 length".to_string()))?;
    let mut header = [0u8; 5];
    header[0] = kind;
    header[1..5].copy_from_slice(&len.to_be_bytes());
    writer.write_all(&header).await?;
    if !payload.is_empty() {
        writer.write_all(payload).await?;
    }
    writer.flush().await?;
    Ok(())
}

pub async fn write_ipc_control<W, T>(
    writer: &mut W,
    value: &T,
    limits: &ProtocolLimits,
) -> Result<(), OffrigError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let payload = rmp_serde::to_vec_named(value)
        .map_err(|err| OffrigError::Sync(format!("failed encoding daemon IPC frame: {err}")))?;
    write_ipc_envelope(writer, IPC_KIND_CONTROL, &payload, limits).await
}

pub async fn write_ipc_chunked<W>(
    writer: &mut W,
    kind: u8,
    data: &[u8],
    limits: &ProtocolLimits,
) -> Result<(), OffrigError>
where
    W: AsyncWrite + Unpin,
{
    for chunk in data.chunks(MAX_STDIO_CHUNK_BYTES) {
        write_ipc_envelope(writer, kind, chunk, limits).await?;
    }
    Ok(())
}

pub async fn read_ipc_envelope<R>(
    reader: &mut R,
    limits: &ProtocolLimits,
) -> Result<Option<(u8, Vec<u8>)>, OffrigError>
where
    R: AsyncRead + Unpin,
{
    let mut header = [0u8; 5];
    match reader.read_exact(&mut header[..1]).await {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(OffrigError::Io(err)),
    }
    reader.read_exact(&mut header[1..5]).await?;
    let kind = header[0];
    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    if len > limits.max_frame_bytes {
        return Err(OffrigError::Protocol(
            offrig_protocol::ProtocolError::LimitExceeded {
                limit: "max_frame_bytes",
                actual: len,
                max: limits.max_frame_bytes,
                env_var: offrig_protocol::ENV_MAX_FRAME_BYTES,
            },
        ));
    }
    const IPC_READ_CHUNK_BYTES: usize = 16 * 1024;
    if len == 0 {
        return Ok(Some((kind, Vec::new())));
    }
    let mut first_byte = [0u8; 1];
    reader.read_exact(&mut first_byte).await?;
    let mut payload = Vec::with_capacity(len.min(IPC_READ_CHUNK_BYTES));
    payload.push(first_byte[0]);
    let mut remaining = len - 1;
    if remaining > 0 {
        let mut scratch = vec![0u8; remaining.min(IPC_READ_CHUNK_BYTES)];
        while remaining > 0 {
            let to_read = remaining.min(scratch.len());
            let n = reader.read(&mut scratch[..to_read]).await?;
            if n == 0 {
                return Err(OffrigError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "unexpected EOF while reading daemon IPC payload",
                )));
            }
            payload.extend_from_slice(&scratch[..n]);
            remaining -= n;
        }
    }
    Ok(Some((kind, payload)))
}

pub async fn read_ipc_control<R, T>(
    reader: &mut R,
    limits: &ProtocolLimits,
) -> Result<T, OffrigError>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let Some((kind, payload)) = read_ipc_envelope(reader, limits).await? else {
        return Err(OffrigError::Sync(
            "Local daemon IPC connection closed unexpectedly".to_string(),
        ));
    };
    if kind != IPC_KIND_CONTROL {
        return Err(OffrigError::Sync(format!(
            "expected daemon IPC control frame (0x01), got 0x{kind:02x}"
        )));
    }
    offrig_protocol::decode_msgpack_bounded(&payload, limits).map_err(|err| match err {
        offrig_protocol::ProtocolError::LimitExceeded { .. } => OffrigError::Protocol(err),
        other => OffrigError::Sync(format!("malformed daemon IPC control frame: {other}")),
    })
}
