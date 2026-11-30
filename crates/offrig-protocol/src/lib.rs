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
    DEFAULT_MAX_CONCURRENT_STREAMS, DEFAULT_MAX_FRAME_BYTES, DEFAULT_MAX_PREAMBLE_BYTES,
    ENV_MAX_FRAME_BYTES, ENV_MAX_PREAMBLE_BYTES, ENV_MAX_STREAMS, ProtocolLimits,
};
pub use remote_only::RemoteOnlyRules;
pub use server::{
    RunResponder, RunStdinReader, SyncBlobReader, SyncBlobResponder, WorkerHandler, WorkerServer,
};
pub use session::{
    RunEvent, RunHandle, RunOutput, RunOutputSummary, RunStdin, SyncBlobWriter, WorkerSession,
};
pub use sync::{
    BlobFileHeader, SnapshotPrepSummary, SyncBlobAck, SyncBlobStart, SyncCompression, SyncEntry,
    SyncEntryKind, SyncPlanRequest, SyncPlanResponse, compute_manifest_digest, normalize_file_mode,
    validate_relative_cwd, validate_relative_path, validate_relative_symlink_target,
};
pub use wire::{
    ClientHello, ControlRequest, ControlResponse, MAGIC_BANNER, MAX_STDIO_CHUNK_BYTES,
    PROTOCOL_VERSION, PtySpec, RunComplete, RunSignalKind, RunStart, ServerHello, StreamTag,
};
