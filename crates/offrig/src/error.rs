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

    /// Redact any resolved secret values (raw + RFC 4648 base64) from this error's message
    /// while preserving its exact variant, exit code, and classification (`ADR-0005`, `ADR-0014`).
    pub fn redact_with(self, secret_values: &[&str]) -> Self {
        if secret_values.is_empty() {
            return self;
        }
        let redact = |s: String| crate::secrets::redact_secrets_with_base64(&s, secret_values);
        match self {
            Self::Cli(msg) => Self::Cli(redact(msg)),
            Self::Config(msg) => Self::Config(redact(msg)),
            Self::Sync(msg) => Self::Sync(redact(msg)),
            Self::ReportFile(msg) => Self::ReportFile(redact(msg)),
            Self::WritebackConflict {
                paths,
                remote_exit_code,
            } => Self::WritebackConflict {
                paths: paths.into_iter().map(redact).collect(),
                remote_exit_code,
            },
            Self::Interrupted { signal, exit_code } => Self::Interrupted { signal, exit_code },
            Self::Internal { component, message } => Self::Internal {
                component,
                message: redact(message),
            },
            Self::Io(io_err) => {
                let raw = io_err.to_string();
                let cleaned = crate::secrets::redact_secrets_with_base64(&raw, secret_values);
                if cleaned != raw {
                    Self::Io(io::Error::new(io_err.kind(), cleaned))
                } else {
                    Self::Io(io_err)
                }
            }
            Self::Provider(p) => Self::Provider(p.redact_with(secret_values)),
            Self::Protocol(proto) => Self::Protocol(match proto {
                ProtocolError::ProtocolMismatch { client, server } => {
                    ProtocolError::ProtocolMismatch { client, server }
                }
                ProtocolError::LimitExceeded {
                    limit,
                    actual,
                    max,
                    env_var,
                } => ProtocolError::LimitExceeded {
                    limit,
                    actual,
                    max,
                    env_var,
                },
                ProtocolError::InvalidLimitEnv {
                    env_var,
                    value,
                    reason,
                } => ProtocolError::InvalidLimitEnv {
                    env_var,
                    value: redact(value),
                    reason: redact(reason),
                },
                ProtocolError::Remote { code, message } => ProtocolError::Remote {
                    code,
                    message: redact(message),
                },
                ProtocolError::InvalidFrame(msg) => ProtocolError::InvalidFrame(redact(msg)),
                ProtocolError::UnexpectedHandshakeEof => ProtocolError::UnexpectedHandshakeEof,
                ProtocolError::SessionClosed => ProtocolError::SessionClosed,
                ProtocolError::Encode(e) => {
                    let raw = e.to_string();
                    let cleaned = crate::secrets::redact_secrets_with_base64(&raw, secret_values);
                    if cleaned == raw {
                        ProtocolError::Encode(e)
                    } else {
                        ProtocolError::InvalidFrame(cleaned)
                    }
                }
                ProtocolError::Decode(e) => {
                    let raw = e.to_string();
                    let cleaned = crate::secrets::redact_secrets_with_base64(&raw, secret_values);
                    if cleaned == raw {
                        ProtocolError::Decode(e)
                    } else {
                        ProtocolError::InvalidFrame(cleaned)
                    }
                }
                ProtocolError::Transport(msg) => ProtocolError::Transport(redact(msg)),
                ProtocolError::Io(io_err) => {
                    let raw = io_err.to_string();
                    let cleaned = crate::secrets::redact_secrets_with_base64(&raw, secret_values);
                    if cleaned != raw {
                        ProtocolError::Io(io::Error::new(io_err.kind(), cleaned))
                    } else {
                        ProtocolError::Io(io_err)
                    }
                }
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use offrig_protocol::{ErrorCode, ProtocolError};

    use super::OffrigError;
    use crate::provider::ProviderError;
    use crate::secrets::encode_base64_standard;

    #[test]
    fn redact_with_preserves_variants_classifications_and_redacts_raw_and_base64() {
        let secret = "sk_live_variant_secret_998877";
        let b64 = encode_base64_standard(secret.as_bytes());
        let leak = format!("failed with raw={secret} b64={b64}");

        struct Case<'a> {
            err: OffrigError,
            expect_unavail: bool,
            expect_bug: Option<(&'a str, &'a str)>,
            expect_code: &'a str,
        }

        let cases = vec![
            Case {
                err: OffrigError::Provider(ProviderError::Transport(leak.clone())),
                expect_unavail: true,
                expect_bug: None,
                expect_code: "transport_error",
            },
            Case {
                err: OffrigError::Provider(ProviderError::DaemonUnreachable(leak.clone())),
                expect_unavail: true,
                expect_bug: None,
                expect_code: "daemon_unreachable",
            },
            Case {
                err: OffrigError::Provider(ProviderError::Timeout {
                    limit: "provider_timeout",
                    timeout_secs: 30,
                    env_var: "OFFRIG_TIMEOUT",
                }),
                expect_unavail: true,
                expect_bug: None,
                expect_code: "timeout",
            },
            Case {
                err: OffrigError::Provider(ProviderError::WorkerSidecar(leak.clone())),
                expect_unavail: true,
                expect_bug: None,
                expect_code: "worker_sidecar_error",
            },
            Case {
                err: OffrigError::Provider(ProviderError::Other(leak.clone())),
                expect_unavail: false,
                expect_bug: Some(("provider", "provider_error")),
                expect_code: "provider_error",
            },
            Case {
                err: OffrigError::Protocol(ProtocolError::Transport(leak.clone())),
                expect_unavail: true,
                expect_bug: None,
                expect_code: "protocol_error",
            },
            Case {
                err: OffrigError::Protocol(ProtocolError::Io(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    leak.clone(),
                ))),
                expect_unavail: true,
                expect_bug: None,
                expect_code: "protocol_error",
            },
            Case {
                err: OffrigError::Protocol(ProtocolError::Remote {
                    code: ErrorCode::Internal,
                    message: leak.clone(),
                }),
                expect_unavail: false,
                expect_bug: Some(("worker", "worker_internal_error")),
                expect_code: "worker_internal_error",
            },
            Case {
                err: OffrigError::Protocol(ProtocolError::InvalidFrame(leak.clone())),
                expect_unavail: false,
                expect_bug: Some(("protocol", "protocol_error")),
                expect_code: "protocol_error",
            },
            Case {
                err: OffrigError::Io(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    leak.clone(),
                )),
                expect_unavail: true,
                expect_bug: None,
                expect_code: "io_error",
            },
        ];

        for Case {
            err,
            expect_unavail,
            expect_bug,
            expect_code,
        } in cases
        {
            let had_secret = err.to_string().contains(secret);
            let redacted = err.redact_with(&[secret]);
            let rendered = redacted.to_string();
            assert!(!rendered.contains(secret), "raw secret leaked: {rendered}");
            assert!(!rendered.contains(&b64), "base64 secret leaked: {rendered}");
            if had_secret {
                assert!(
                    rendered.contains("<redacted>"),
                    "expected redaction marker: {rendered}"
                );
            }
            assert_eq!(
                redacted.is_provider_unavailable(),
                expect_unavail,
                "is_provider_unavailable drifted for {expect_code}: {redacted:?}"
            );
            assert_eq!(
                redacted.reportable_bug_kind(),
                expect_bug,
                "reportable_bug_kind drifted for {expect_code}: {redacted:?}"
            );
            assert_eq!(
                redacted.error_code(),
                expect_code,
                "error_code drifted: {redacted:?}"
            );
        }

        // Verify exact inner `io::ErrorKind` is preserved on `OffrigError::Io` and `ProtocolError::Io`.
        let io_redacted = OffrigError::Io(io::Error::new(
            io::ErrorKind::PermissionDenied,
            leak.clone(),
        ))
        .redact_with(&[secret]);
        match io_redacted {
            OffrigError::Io(inner) => assert_eq!(inner.kind(), io::ErrorKind::PermissionDenied),
            other => panic!("expected OffrigError::Io, got {other:?}"),
        }
        let proto_io_redacted = OffrigError::Protocol(ProtocolError::Io(io::Error::new(
            io::ErrorKind::BrokenPipe,
            leak,
        )))
        .redact_with(&[secret]);
        match proto_io_redacted {
            OffrigError::Protocol(ProtocolError::Io(inner)) => {
                assert_eq!(inner.kind(), io::ErrorKind::BrokenPipe)
            }
            other => panic!("expected OffrigError::Protocol(Io), got {other:?}"),
        }
    }
}
