//! Wire protocol, handshake, `yamux` session seam, and RPC framing shared by
//! `offrig` and `offrigd`.

mod driver;
mod error;
mod handshake;
mod limits;
mod remote_only;
mod server;
mod session;
mod sync;
mod wire;

pub use driver::Substream;
pub use error::{ErrorCode, ErrorFrame, ProtocolError};
pub use limits::{
    DEFAULT_MAX_CONCURRENT_STREAMS, DEFAULT_MAX_DECODED_COLLECTION_LEN,
    DEFAULT_MAX_DECODED_FRAME_BYTES, DEFAULT_MAX_FRAME_BYTES, DEFAULT_MAX_INFLIGHT_FRAME_BYTES,
    DEFAULT_MAX_PREAMBLE_BYTES, DEFAULT_MAX_WRITEBACK_ENTRIES, ENV_MAX_DECODED_COLLECTION_LEN,
    ENV_MAX_DECODED_FRAME_BYTES, ENV_MAX_FRAME_BYTES, ENV_MAX_INFLIGHT_FRAME_BYTES,
    ENV_MAX_PREAMBLE_BYTES, ENV_MAX_STREAMS, ENV_MAX_WRITEBACK_ENTRIES, ProtocolLimits,
};
pub use remote_only::{GlobRuleSet, RemoteOnlyMatch, RemoteOnlyRules};
pub use server::{
    RunResponder, RunStdinReader, SyncBlobReader, SyncBlobResponder, TcpTunnelResponder,
    WorkerHandler, WorkerOutbound, WorkerServer,
};
pub use session::{
    ClientInboundHandler, RunEvent, RunHandle, RunOutput, RunOutputSummary, RunStdin,
    SyncBlobPullEvent, SyncBlobPullReader, SyncBlobWriter, WorkerSession,
};
pub use sync::{
    BlobFileHeader, SnapshotPrepSummary, SyncBlobAck, SyncBlobDirection, SyncBlobStart,
    SyncCompression, SyncEntry, SyncEntryKind, SyncPlanRequest, SyncPlanResponse, SyncScope,
    WritebackChange, WritebackChangeKind, WritebackCommitEntry, WritebackCommitRequest,
    WritebackCommitResponse, WritebackHashEntry, WritebackPlanRequest, WritebackPlanResponse,
    compute_manifest_digest, normalize_file_mode, validate_git_relative_path,
    validate_relative_cwd, validate_relative_path, validate_relative_symlink_target,
    validate_safe_relative_path, validate_safe_symlink_target,
};
pub use wire::{
    ClientHello, ControlRequest, ControlResponse, GitCredentialRequest, GitCredentialResponse,
    HoldCapOutcome, MAGIC_BANNER, MAX_STDIO_CHUNK_BYTES, MemoryGuardConfig, OomEvent, OomTrigger,
    PROTOCOL_VERSION, PtySpec, RunComplete, RunSignalKind, RunStart, RuntimePolicy, SecretMatch,
    SecretScanRequest, SecretScanResponse, ServerHello, StreamTag, TcpForwardOpen, TcpReverseOpen,
    TcpStreamAck, decode_msgpack_bounded, read_exact_bounded_sync,
};
