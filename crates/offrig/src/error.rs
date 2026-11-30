use std::io;

use offrig_protocol::{ErrorCode, ProtocolError};
use thiserror::Error;

use crate::provider::ProviderError;

/// Unified error type across the `offrig` CLI, `Provider` seam, `SyncEngine`,
/// and `WorkerSession`, mapped cleanly onto the exit-code contract (`124`–`127`).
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

    #[error(
        "Write-back aborted due to local edits on {} conflicting path(s): {} \
         (re-run `offrig sync pull --force` to overwrite local files or \
         `offrig sync pull --conflict=keep-local` to apply non-conflicting changes)",
        paths.len(),
        paths.join(", ")
    )]
    WritebackConflict {
        paths: Vec<String>,
        remote_exit_code: Option<i32>,
    },

    #[error("report file error: {0}")]
    ReportFile(String),

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

impl OffrigError {
    /// Exit code per `docs/architecture/overview.md`:
    /// - `124`: **Write-back** conflict aborted atomically (`--conflict=fail`)
    /// - `126`: remote command found but not executable
    /// - `127`: remote command not found
    /// - `125`: all other `offrig`, config, **Provider**, sync, or transport errors
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::WritebackConflict { .. } => 124,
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
            Self::WritebackConflict { .. } => "writeback_conflict",
            Self::ReportFile(_) => "report_file_error",
            Self::Io(_) => "io_error",
        }
    }
}
