pub mod cli;
pub mod error;
pub mod loopback;
pub mod provider;
pub mod runner;
pub mod sync;
pub mod telemetry;

use std::process::ExitCode;
use std::sync::Arc;

use offrig_protocol::PROTOCOL_VERSION;

use crate::cli::{JsonMode, ParsedCommand, parse_argv};
use crate::error::OffrigError;
use crate::provider::docker::{DockerProvider, LocalDockerTransport};
use crate::runner::{RunIoConfig, emit_error_report, run_with_provider};
use crate::telemetry::ErrorEnvelopeContext;

/// Top-level CLI entrypoint executed by `main`.
pub async fn run_cli() -> ExitCode {
    let parsed = match parse_argv(std::env::args()) {
        Ok(cmd) => cmd,
        Err(err) => {
            emit_error_report(
                err.json_mode,
                err.report_file.as_deref(),
                ErrorEnvelopeContext::early(&err.rig, err.json_mode == Some(JsonMode::Summary)),
                &err.error,
            );
            return ExitCode::from(err.error.exit_code());
        }
    };

    match parsed {
        ParsedCommand::Version => {
            println!(
                "offrig {} (protocol v{PROTOCOL_VERSION})",
                env!("CARGO_PKG_VERSION")
            );
            ExitCode::SUCCESS
        }
        ParsedCommand::Help(text) => {
            print!("{text}");
            ExitCode::SUCCESS
        }
        ParsedCommand::Loopback { worker, cmd } => {
            match loopback::run_loopback(worker, cmd).await {
                Ok(code) => ExitCode::from(code),
                Err(err) => {
                    eprintln!("offrig: {err}");
                    ExitCode::from(err.exit_code())
                }
            }
        }
        ParsedCommand::Run { args, cmd } => {
            let early_ctx =
                || ErrorEnvelopeContext::early(&args.rig, args.json == Some(JsonMode::Summary));

            let cwd = match std::env::current_dir() {
                Ok(dir) => dir,
                Err(io_err) => {
                    let err = OffrigError::Io(io_err);
                    emit_error_report(args.json, args.report_file.as_deref(), early_ctx(), &err);
                    return ExitCode::from(err.exit_code());
                }
            };

            if args.rig != "local" {
                let err = OffrigError::Config(format!(
                    "unknown Rig `{}` (M1 supports `--rig local`; ssh and daytona Rigs land in M4)",
                    args.rig
                ));
                emit_error_report(args.json, args.report_file.as_deref(), early_ctx(), &err);
                return ExitCode::from(err.exit_code());
            }

            let transport = match LocalDockerTransport::discover().await {
                Ok(t) => Arc::new(t),
                Err(prov_err) => {
                    let err = OffrigError::Provider(prov_err);
                    emit_error_report(args.json, args.report_file.as_deref(), early_ctx(), &err);
                    return ExitCode::from(err.exit_code());
                }
            };

            let provider = match DockerProvider::new(transport) {
                Ok(p) => p,
                Err(prov_err) => {
                    let err = OffrigError::Provider(prov_err);
                    emit_error_report(args.json, args.report_file.as_deref(), early_ctx(), &err);
                    return ExitCode::from(err.exit_code());
                }
            };

            match run_with_provider(&provider, &args, &cmd, &cwd, RunIoConfig::detect()).await {
                Ok(res) => ExitCode::from(res.exit_code),
                Err(err) => {
                    emit_error_report(args.json, args.report_file.as_deref(), early_ctx(), &err);
                    ExitCode::from(err.exit_code())
                }
            }
        }
    }
}
