//! Wire protocol, handshake, `yamux` session seam, and RPC framing shared by
//! `offrig` and `offrigd`.

mod driver;
mod error;
mod handshake;
mod limits;
mod server;
mod session;
mod wire;

pub use error::{ErrorCode, ErrorFrame, ProtocolError};
pub use limits::{
    DEFAULT_MAX_CONCURRENT_STREAMS, DEFAULT_MAX_FRAME_BYTES, DEFAULT_MAX_PREAMBLE_BYTES,
    ENV_MAX_FRAME_BYTES, ENV_MAX_PREAMBLE_BYTES, ENV_MAX_STREAMS, ProtocolLimits,
};
pub use server::{RunResponder, RunStdinReader, WorkerHandler, WorkerServer};
pub use session::{
    RunEvent, RunHandle, RunOutput, RunOutputSummary, RunStdin, WorkerSession, read_substream_error,
};
pub use wire::{
    ClientHello, ControlRequest, ControlResponse, MAGIC_BANNER, MAX_STDIO_CHUNK_BYTES,
    PROTOCOL_VERSION, RunComplete, RunStart, ServerHello, StreamTag,
};
