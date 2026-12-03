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

    #[error("interrupted by signal ({signal})")]
    Interrupted { signal: &'static str, exit_code: u8 },

    #[error("internal error ({component}): {message}")]
    Internal {
        component: &'static str,
        message: String,
    },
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
            Self::Interrupted { exit_code, .. } => *exit_code,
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
            Self::Interrupted { .. } => "interrupted",
            Self::Internal { .. } => "internal_error",
        }
    }

    /// Classify whether this error represents an unexpected internal `offrig` bug eligible
    /// for Sentry error reporting (`ADR-0023`), returning `(component, error_code)`.
    ///
    /// Strictly excludes CLI/config/credential/Write-back/interrupt/I/O/network/remote-command
    /// errors so user and environment failures never reach Sentry.
    pub fn reportable_bug_kind(&self) -> Option<(&'static str, &'static str)> {
        match self {
            Self::Protocol(
                ProtocolError::InvalidFrame(_)
                | ProtocolError::Encode(_)
                | ProtocolError::Decode(_),
            ) => Some(("protocol", self.error_code())),
            Self::Protocol(ProtocolError::Remote {
                code:
                    ErrorCode::Internal
                    | ErrorCode::SyncFailed
                    | ErrorCode::UnsupportedSubstream
                    | ErrorCode::InvalidRequest,
                ..
            }) => Some(("worker", self.error_code())),
            Self::Provider(ProviderError::Other(_)) => Some(("provider", self.error_code())),
            Self::Internal { component, .. } => Some((component, "internal_error")),
            _ => None,
        }
    }

    /// Return `true` when this error reflects Rig, Provider, transport, sidecar, or I/O
    /// unavailability rather than config/CLI/remote-command/Write-back failure (`ADR-0015`).
    pub fn is_provider_unavailable(&self) -> bool {
        matches!(
            self,
            Self::Provider(
                ProviderError::DaemonUnreachable(_)
                    | ProviderError::Transport(_)
                    | ProviderError::Timeout { .. }
                    | ProviderError::WorkerSidecar(_)
            ) | Self::Protocol(
                ProtocolError::Io(_)
                    | ProtocolError::SessionClosed
                    | ProtocolError::Transport(_)
                    | ProtocolError::ProtocolMismatch { .. }
            ) | Self::Io(_)
        )
    }

    /// Redact any resolved secret values from this error's message while preserving its
    /// exit code and classification (`ADR-0005`, `ADR-0014`).
    pub fn redact_with(self, secret_values: &[&str]) -> Self {
        if secret_values.is_empty() {
            return self;
        }
        let redact = |s: String| crate::secrets::redact_secrets(&s, secret_values);
        match self {
            Self::Cli(msg) => Self::Cli(redact(msg)),
            Self::Config(msg) => Self::Config(redact(msg)),
            Self::Sync(msg) => Self::Sync(redact(msg)),
            Self::ReportFile(msg) => Self::ReportFile(redact(msg)),
            Self::Protocol(ProtocolError::Remote { code, message }) => {
                Self::Protocol(ProtocolError::Remote {
                    code,
                    message: redact(message),
                })
            }
            Self::WritebackConflict {
                paths,
                remote_exit_code,
            } => Self::WritebackConflict {
                paths: paths.into_iter().map(redact).collect(),
                remote_exit_code,
            },
            Self::Internal { component, message } => Self::Internal {
                component,
                message: redact(message),
            },
            Self::Provider(ProviderError::Other(msg)) => {
                Self::Provider(ProviderError::Other(redact(msg)))
            }
            other => {
                let raw = other.to_string();
                let cleaned = redact(raw.clone());
                if cleaned == raw {
                    other
                } else {
                    Self::Sync(cleaned)
                }
            }
        }
    }
}
