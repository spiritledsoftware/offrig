use std::io;

use offrig_protocol::{ErrorCode, ProtocolError};
use thiserror::Error;

use crate::provider::ProviderError;

/// Unified error type across the `offrig` CLI, `Provider` seam, `SyncEngine`,
/// and `WorkerSession`, mapped cleanly onto the exit-code contract (`125`–`127`).
#[derive(Debug, Error)]
pub enum OffrigError {
    #[error("{0}")]
    Cli(String),

    #[error("{0}")]
    Config(String),

    #[error(transparent)]
    Provider(#[from] ProviderError),

    #[error(transparent)]
    Protocol(#[from] ProtocolError),

    #[error("sync failed: {0}")]
    Sync(String),

    #[error("report file error: {0}")]
    ReportFile(String),

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

impl OffrigError {
    /// Exit code per `docs/architecture/overview.md`:
    /// - `126`: remote command found but not executable
    /// - `127`: remote command not found
    /// - `125`: all other `offrig`, config, **Provider**, sync, or transport errors
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::Protocol(ProtocolError::Remote {
                code: ErrorCode::CommandNotFound,
                ..
            }) => 127,
            Self::Protocol(ProtocolError::Remote {
                code: ErrorCode::CommandNotExecutable,
                ..
            }) => 126,
            _ => 125,
        }
    }

    /// Machine-readable error code emitted in `--json` / `--json=stream` / `--report-file`.
    pub fn error_code(&self) -> &'static str {
        match self {
            Self::Cli(_) => "cli_error",
            Self::Config(_) => "config_error",
            Self::Provider(err) => err.error_code(),
            Self::Protocol(ProtocolError::ProtocolMismatch { .. }) => "protocol_mismatch",
            Self::Protocol(ProtocolError::LimitExceeded { .. }) => "limit_exceeded",
            Self::Protocol(ProtocolError::Remote { code, .. }) => match code {
                ErrorCode::ProtocolMismatch => "protocol_mismatch",
                ErrorCode::UnsupportedSubstream => "unsupported_substream",
                ErrorCode::InvalidRequest => "invalid_request",
                ErrorCode::InvalidPath => "invalid_path",
                ErrorCode::SyncFailed => "sync_failed",
                ErrorCode::CommandNotFound => "command_not_found",
                ErrorCode::CommandNotExecutable => "command_not_executable",
                ErrorCode::LimitExceeded => "limit_exceeded",
                ErrorCode::Internal => "worker_internal_error",
            },
            Self::Protocol(_) => "protocol_error",
            Self::Sync(_) => "sync_error",
            Self::ReportFile(_) => "report_file_error",
            Self::Io(_) => "io_error",
        }
    }
}
