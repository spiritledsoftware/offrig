use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Structured error codes sent over the wire between `offrig` and `offrigd`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    ProtocolMismatch,
    UnsupportedSubstream,
    InvalidRequest,
    InvalidPath,
    SyncFailed,
    CommandNotFound,
    CommandNotExecutable,
    LimitExceeded,
    Internal,
}

/// Wire error frame sent on `0x01` Control RPC failures or unsupported/failed substreams.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorFrame {
    pub code: ErrorCode,
    pub message: String,
}

impl ErrorFrame {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

/// Errors produced by the `offrig-protocol` `WorkerSession` and `WorkerServer` seam.
#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("protocol version mismatch: client speaks v{client}, Worker speaks v{server}")]
    ProtocolMismatch { client: u32, server: u32 },

    #[error("{limit} limit exceeded ({actual} > {max}); raise it via {env_var}")]
    LimitExceeded {
        limit: &'static str,
        actual: usize,
        max: usize,
        env_var: &'static str,
    },

    #[error("invalid environment variable {env_var}={value:?}: {reason}")]
    InvalidLimitEnv {
        env_var: &'static str,
        value: String,
        reason: String,
    },

    #[error("Worker returned {code:?} error: {message}")]
    Remote { code: ErrorCode, message: String },

    #[error("malformed protocol frame: {0}")]
    InvalidFrame(String),

    #[error("handshake ended before magic banner was received")]
    UnexpectedHandshakeEof,

    #[error("session is closed")]
    SessionClosed,

    #[error("serialization error: {0}")]
    Encode(#[from] rmp_serde::encode::Error),

    #[error("deserialization error: {0}")]
    Decode(#[from] rmp_serde::decode::Error),

    #[error("multiplexer transport error: {0}")]
    Transport(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl From<ErrorFrame> for ProtocolError {
    fn from(frame: ErrorFrame) -> Self {
        Self::Remote {
            code: frame.code,
            message: frame.message,
        }
    }
}

impl ProtocolError {
    /// Convert a local protocol error into a structured wire `ErrorFrame`.
    pub fn to_error_frame(&self) -> ErrorFrame {
        let code = match self {
            Self::ProtocolMismatch { .. } => ErrorCode::ProtocolMismatch,
            Self::LimitExceeded { .. } => ErrorCode::LimitExceeded,
            Self::Remote { code, .. } => *code,
            Self::InvalidFrame(_) | Self::Decode(_) | Self::InvalidLimitEnv { .. } => {
                ErrorCode::InvalidRequest
            }
            Self::UnexpectedHandshakeEof
            | Self::SessionClosed
            | Self::Encode(_)
            | Self::Transport(_)
            | Self::Io(_) => ErrorCode::Internal,
        };
        ErrorFrame::new(code, self.to_string())
    }
}
