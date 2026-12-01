use std::fmt;

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::sync::{
    SyncPlanRequest, SyncPlanResponse, WritebackCommitRequest, WritebackCommitResponse,
    WritebackHashEntry, WritebackPlanRequest, WritebackPlanResponse,
};
use crate::{ErrorFrame, ProtocolError, ProtocolLimits};

/// Wire protocol version negotiated during `ServerHello` / `ClientHello`.
pub const PROTOCOL_VERSION: u32 = 1;

/// 8-byte sentinel emitted by `offrigd worker` before `ServerHello`.
pub const MAGIC_BANNER: [u8; 8] = *b"OFFRIG\x00\x01";

/// Maximum chunk size used when writing raw `0x03` stdio frames.
pub const MAX_STDIO_CHUNK_BYTES: usize = 64 * 1024;

/// 1-byte tag prefixing every `yamux` substream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum StreamTag {
    Control = 0x01,
    SyncBlob = 0x02,
    RunStdio = 0x03,
    GitCredential = 0x04,
    TcpForward = 0x05,
    TcpReverse = 0x06,
}

impl StreamTag {
    pub fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0x01 => Some(Self::Control),
            0x02 => Some(Self::SyncBlob),
            0x03 => Some(Self::RunStdio),
            0x04 => Some(Self::GitCredential),
            0x05 => Some(Self::TcpForward),
            0x06 => Some(Self::TcpReverse),
            _ => None,
        }
    }

    pub fn as_byte(self) -> u8 {
        self as u8
    }
}

/// Worker metadata sent immediately after `MAGIC_BANNER`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerHello {
    pub protocol_version: u32,
    pub worker_version: String,
    pub arch: String,
    pub pid: u32,
    pub manifest_digest: Option<[u8; 32]>,
    pub started_marker_ns: u64,
    #[serde(default)]
    pub applied_lock_hash: Option<String>,
    #[serde(default)]
    pub git_manifest_digest: Option<[u8; 32]>,
}

/// Client handshake reply sent after validating `ServerHello`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientHello {
    pub protocol_version: u32,
    pub client_version: String,
}

/// PTY dimensions requested for an interactive **Run**.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PtySpec {
    pub cols: u16,
    pub rows: u16,
}

/// POSIX signals that can be forwarded out-of-band to an active **Run**.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunSignalKind {
    Int,
    Term,
    Kill,
    Hup,
    Quit,
}

/// Memory-guard threshold level that triggered an OOM intervention.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OomTrigger {
    #[default]
    Soft,
    Hard,
}

/// Structured OOM intervention record emitted live on `0x03` and attached to `RunComplete`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OomEvent {
    pub pid: u32,
    pub comm: String,
    pub rss_bytes: u64,
    pub limit_bytes: u64,
    #[serde(default)]
    pub used_bytes: u64,
    pub signal: i32,
    #[serde(default)]
    pub trigger: OomTrigger,
    #[serde(default)]
    pub threshold_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<u64>,
    pub timestamp: String,
}

/// Cgroup v2 / `/proc/meminfo` memory-guard threshold configuration applied by `offrigd supervisor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryGuardConfig {
    pub enabled: bool,
    pub soft_pct: u8,
    pub hard_pct: u8,
    pub soft_min_mib: u64,
    pub hard_min_mib: u64,
}

impl Default for MemoryGuardConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            soft_pct: 90,
            hard_pct: 95,
            soft_min_mib: 512,
            hard_min_mib: 256,
        }
    }
}

/// Dynamic runtime lifecycle and memory-guard policy pushed via `0x01` `ConfigureRuntime`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimePolicy {
    pub idle_minutes: u64,
    pub hold_cap_minutes: u64,
    pub memory_guard: MemoryGuardConfig,
}

/// Redacted pre-snapshot secret match naming only the file path and logical secret name.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SecretMatch {
    pub path: String,
    pub secret_name: String,
}

/// Request payload for `0x01` `SecretScan`.
///
/// `Debug` intentionally redacts `extra_secrets` values, printing only secret names.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretScanRequest {
    #[serde(default)]
    pub force_full_scan: bool,
    #[serde(default)]
    pub extra_secrets: Vec<(String, String)>,
}

impl fmt::Debug for SecretScanRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<&str> = self.extra_secrets.iter().map(|(k, _)| k.as_str()).collect();
        f.debug_struct("SecretScanRequest")
            .field("force_full_scan", &self.force_full_scan)
            .field("extra_secrets", &names)
            .finish()
    }
}

/// Response payload for `0x01` `SecretScan`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretScanResponse {
    pub matches: Vec<SecretMatch>,
    pub files_scanned: u64,
    pub files_skipped_large: u64,
    pub full_scan: bool,
}

/// Outcome returned by a drop-cancellable `0x01` `AwaitHoldCap` RPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum HoldCapOutcome {
    Expired { hold_cap_minutes: u64 },
    Released,
}

/// Worker-initiated `0x04` `GitCredential` lookup request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitCredentialRequest {
    pub run_id: u64,
    pub protocol: String,
    pub host: String,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
}

impl GitCredentialRequest {
    /// Reject `\r`, `\n`, and `\0` in all fields to prevent `git-credential` line injection.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        validate_cred_field("protocol", &self.protocol)?;
        validate_cred_field("host", &self.host)?;
        if let Some(path) = &self.path {
            validate_cred_field("path", path)?;
        }
        if let Some(username) = &self.username {
            validate_cred_field("username", username)?;
        }
        Ok(())
    }
}

/// Client reply on a `0x04` `GitCredential` substream.
///
/// `Debug` intentionally redacts `password`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum GitCredentialResponse {
    Found { username: String, password: String },
    NotFound,
    Error { message: String },
}

impl fmt::Debug for GitCredentialResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Found { username, .. } => f
                .debug_struct("Found")
                .field("username", username)
                .field("password", &"[REDACTED]")
                .finish(),
            Self::NotFound => write!(f, "NotFound"),
            Self::Error { message } => f.debug_struct("Error").field("message", message).finish(),
        }
    }
}

impl GitCredentialResponse {
    /// Reject `\r`, `\n`, and `\0` in credential values to prevent `git-credential` line injection.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if let Self::Found { username, password } = self {
            validate_cred_field("username", username)?;
            validate_cred_field("password", password)?;
        }
        Ok(())
    }
}

fn validate_cred_field(field: &str, value: &str) -> Result<(), ProtocolError> {
    if value.contains(['\r', '\n', '\0']) {
        return Err(ProtocolError::InvalidFrame(format!(
            "git credential `{field}` contains forbidden CR, LF, or NUL byte"
        )));
    }
    Ok(())
}

/// Initial request frame on a client-initiated `0x05` `TcpForward` substream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcpForwardOpen {
    pub remote_port: u16,
}

/// Initial request frame on a Worker-initiated `0x06` `TcpReverse` substream.
///
/// Carries only the client-assigned `bind_id` (and informational `remote_port`);
/// the client looks up the trusted local target port from its own active table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcpReverseOpen {
    pub bind_id: u64,
    pub remote_port: u16,
}

/// Handshake acknowledgement returned before switching a `0x05`/`0x06` substream to raw TCP bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum TcpStreamAck {
    Ok,
    Error(ErrorFrame),
}

/// Unary request sent on a `0x01` Control RPC substream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ControlRequest {
    Ping,
    SyncPlan(SyncPlanRequest),
    RunSignal {
        run_id: u64,
        signal: RunSignalKind,
    },
    RunResizePty {
        run_id: u64,
        cols: u16,
        rows: u16,
    },
    SnapshotPrep {
        #[serde(default)]
        remote_only: Vec<String>,
        #[serde(default)]
        sync_include: Vec<String>,
    },
    RecordLockHash {
        lock_hash: String,
    },
    WritebackPlan(WritebackPlanRequest),
    WritebackHashPaths {
        paths: Vec<String>,
    },
    WritebackCommit(WritebackCommitRequest),
    ConfigureRuntime(RuntimePolicy),
    SecretScan(SecretScanRequest),
    ReverseForwardBind {
        bind_id: u64,
        remote_port: u16,
    },
    ReverseForwardUnbind {
        bind_id: u64,
    },
    SetForwardTunnelCount {
        count: u32,
    },
    AwaitHoldCap,
}

/// Unary response returned on a `0x01` Control RPC substream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ControlResponse {
    Pong,
    Ok,
    SyncPlan(SyncPlanResponse),
    SnapshotPrep {
        files_removed: u64,
        dirs_pruned: u64,
    },
    WritebackPlan(WritebackPlanResponse),
    WritebackHashPaths {
        entries: Vec<WritebackHashEntry>,
    },
    WritebackCommit(WritebackCommitResponse),
    SecretScan(SecretScanResponse),
    HoldCap(HoldCapOutcome),
    Error(ErrorFrame),
}

/// Initial request frame on a `0x03` Run substream.
///
/// `Debug` intentionally redacts `secrets` values, printing only secret names.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunStart {
    pub run_id: u64,
    pub argv: Vec<String>,
    pub cwd: Option<String>,
    pub env: Vec<(String, String)>,
    #[serde(default)]
    pub secrets: Vec<(String, String)>,
    #[serde(default)]
    pub git_credentials_enabled: bool,
    pub stdin_closed: bool,
    #[serde(default)]
    pub pty: Option<PtySpec>,
}

impl fmt::Debug for RunStart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let secret_names: Vec<&str> = self.secrets.iter().map(|(k, _)| k.as_str()).collect();
        f.debug_struct("RunStart")
            .field("run_id", &self.run_id)
            .field("argv", &self.argv)
            .field("cwd", &self.cwd)
            .field("env", &self.env)
            .field("secrets", &secret_names)
            .field("git_credentials_enabled", &self.git_credentials_enabled)
            .field("stdin_closed", &self.stdin_closed)
            .field("pty", &self.pty)
            .finish()
    }
}

/// Terminal completion frame sent by the Worker on a `0x03` Run substream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunComplete {
    pub exit_code: i32,
    pub signal: Option<i32>,
    #[serde(default)]
    pub peak_memory_bytes: Option<u64>,
    #[serde(default)]
    pub cpu_ms: Option<u64>,
    #[serde(default)]
    pub oom_events: Vec<OomEvent>,
}

/// Worker → Client binary envelope kinds for `0x02` `SyncBlob` substreams.
pub(crate) const SYNC_WORKER_ACK: u8 = 0x01;
pub(crate) const SYNC_WORKER_PULL_DATA: u8 = 0x02;

/// Client → Worker binary envelope kinds on a `0x03` Run substream after `RunStart`.
pub(crate) const RUN_CLIENT_STDIN: u8 = 0x01;
pub(crate) const RUN_CLIENT_STDIN_EOF: u8 = 0x02;

/// Worker → Client binary envelope kinds on a `0x03` Run substream.
pub(crate) const RUN_WORKER_STDOUT: u8 = 0x01;
pub(crate) const RUN_WORKER_STDERR: u8 = 0x02;
pub(crate) const RUN_WORKER_COMPLETE: u8 = 0x03;
pub(crate) const RUN_WORKER_OOM: u8 = 0x04;

/// Universal structured error envelope kind for non-`0x01` substreams.
pub(crate) const SUBSTREAM_ERROR_KIND: u8 = 0xFF;

pub(crate) async fn write_msgpack_frame<W, T>(
    writer: &mut W,
    value: &T,
    limits: &ProtocolLimits,
) -> Result<(), ProtocolError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let payload = rmp_serde::to_vec_named(value)?;
    let len = limits.check_frame_len(payload.len())?;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(&payload).await?;
    writer.flush().await?;
    Ok(())
}

pub(crate) async fn read_msgpack_frame<R, T>(
    reader: &mut R,
    limits: &ProtocolLimits,
) -> Result<T, ProtocolError>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    limits.check_frame_len(len)?;
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    Ok(rmp_serde::from_slice(&payload)?)
}

pub(crate) async fn write_envelope<W>(
    writer: &mut W,
    kind: u8,
    payload: &[u8],
    limits: &ProtocolLimits,
) -> Result<(), ProtocolError>
where
    W: AsyncWrite + Unpin,
{
    let len = limits.check_frame_len(payload.len())?;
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

pub(crate) async fn read_envelope<R>(
    reader: &mut R,
    limits: &ProtocolLimits,
) -> Result<Option<(u8, Vec<u8>)>, ProtocolError>
where
    R: AsyncRead + Unpin,
{
    let mut header = [0u8; 5];
    match reader.read_exact(&mut header[..1]).await {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(err.into()),
    }
    reader.read_exact(&mut header[1..5]).await?;
    let kind = header[0];
    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    limits.check_frame_len(len)?;
    let mut payload = vec![0u8; len];
    if len > 0 {
        reader.read_exact(&mut payload).await?;
    }
    Ok(Some((kind, payload)))
}

pub(crate) async fn write_chunked_envelope<W>(
    writer: &mut W,
    kind: u8,
    data: &[u8],
    limits: &ProtocolLimits,
) -> Result<(), ProtocolError>
where
    W: AsyncWrite + Unpin,
{
    for chunk in data.chunks(MAX_STDIO_CHUNK_BYTES) {
        write_envelope(writer, kind, chunk, limits).await?;
    }
    Ok(())
}

pub(crate) async fn write_substream_error<W>(
    writer: &mut W,
    error: &ErrorFrame,
    limits: &ProtocolLimits,
) -> Result<(), ProtocolError>
where
    W: AsyncWrite + Unpin,
{
    let payload = rmp_serde::to_vec_named(error)?;
    write_envelope(writer, SUBSTREAM_ERROR_KIND, &payload, limits).await
}
