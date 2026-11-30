pub mod cli;
pub mod commands;
pub mod config;
pub mod error;
pub mod loopback;
pub mod provider;
pub mod runner;
pub mod snapshot;
pub mod sync;
pub mod telemetry;

use std::process::ExitCode;
use std::sync::Arc;

use offrig_protocol::PROTOCOL_VERSION;

use crate::cli::{JsonMode, ParsedCommand, SandboxCommand, SnapCommand, parse_argv};
use crate::commands::{emit_management_error, run_init, run_sandbox, run_snap, run_status};
use crate::config::ResolvedConfig;
use crate::error::OffrigError;
use crate::provider::docker::{DockerProvider, LocalDockerTransport};
use crate::runner::{
    RunIoConfig, emit_error_report, run_with_provider_and_config, shell_with_provider,
};
use crate::sync::WorktreeLayout;
use crate::telemetry::ErrorEnvelopeContext;

/// Top-level CLI entrypoint executed by `main`.
pub async fn run_cli() -> ExitCode {
    let parsed = match parse_argv(std::env::args()) {
        Ok(cmd) => cmd,
        Err(err) => {
            if err.management_json {
                emit_management_error(true, &err.error);
            } else {
                emit_error_report(
                    err.json_mode,
                    err.report_file.as_deref(),
                    ErrorEnvelopeContext::early(&err.rig, err.json_mode == Some(JsonMode::Summary)),
                    &err.error,
                );
            }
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
        ParsedCommand::Init(args) => {
            let cwd = match std::env::current_dir() {
                Ok(dir) => dir,
                Err(io_err) => {
                    let err = OffrigError::Io(io_err);
                    eprintln!("offrig: {err}");
                    return ExitCode::from(err.exit_code());
                }
            };
            match run_init(&args, &cwd) {
                Ok(output) => {
                    print!("{output}");
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("offrig: {err}");
                    ExitCode::from(err.exit_code())
                }
            }
        }
        ParsedCommand::Status(args) => {
            let cwd = match std::env::current_dir() {
                Ok(dir) => dir,
                Err(io_err) => {
                    let err = OffrigError::Io(io_err);
                    emit_management_error(args.json, &err);
                    return ExitCode::from(err.exit_code());
                }
            };
            let provider = match build_local_docker_provider_after_rig_check(
                &cwd,
                args.rig.as_deref(),
            )
            .await
            {
                Ok(p) => p,
                Err(err) => {
                    emit_management_error(args.json, &err);
                    return ExitCode::from(err.exit_code());
                }
            };
            match run_status(&provider, &args, &cwd).await {
                Ok(out) => {
                    print!("{out}");
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    emit_management_error(args.json, &err);
                    ExitCode::from(err.exit_code())
                }
            }
        }
        ParsedCommand::Snap(cmd) => {
            let wants_json = matches!(
                cmd,
                SnapCommand::Ls { json: true, .. }
                    | SnapCommand::Inspect { json: true, .. }
                    | SnapCommand::Prune { json: true, .. }
            );
            let cli_rig = match &cmd {
                SnapCommand::Ls { rig, .. }
                | SnapCommand::Build { rig, .. }
                | SnapCommand::Save { rig, .. }
                | SnapCommand::Inspect { rig, .. }
                | SnapCommand::Rollback { rig, .. }
                | SnapCommand::Prune { rig, .. }
                | SnapCommand::Rm { rig, .. } => rig.as_deref(),
            };
            let cwd = match std::env::current_dir() {
                Ok(dir) => dir,
                Err(io_err) => {
                    let err = OffrigError::Io(io_err);
                    emit_management_error(wants_json, &err);
                    return ExitCode::from(err.exit_code());
                }
            };
            let provider = match build_local_docker_provider_after_rig_check(&cwd, cli_rig).await {
                Ok(p) => p,
                Err(err) => {
                    emit_management_error(wants_json, &err);
                    return ExitCode::from(err.exit_code());
                }
            };
            match run_snap(&provider, &cmd, &cwd).await {
                Ok(out) => {
                    print!("{out}");
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    emit_management_error(wants_json, &err);
                    ExitCode::from(err.exit_code())
                }
            }
        }
        ParsedCommand::Sandbox(cmd) => {
            let wants_json = matches!(
                cmd,
                SandboxCommand::Ls { json: true, .. } | SandboxCommand::Status { json: true, .. }
            );
            let cli_rig = match &cmd {
                SandboxCommand::Ls { rig, .. }
                | SandboxCommand::Status { rig, .. }
                | SandboxCommand::Stop { rig, .. }
                | SandboxCommand::Rm { rig, .. }
                | SandboxCommand::Reset { rig }
                | SandboxCommand::Resize { rig, .. } => rig.as_deref(),
            };
            let cwd = match std::env::current_dir() {
                Ok(dir) => dir,
                Err(io_err) => {
                    let err = OffrigError::Io(io_err);
                    emit_management_error(wants_json, &err);
                    return ExitCode::from(err.exit_code());
                }
            };
            let provider = match build_local_docker_provider_after_rig_check(&cwd, cli_rig).await {
                Ok(p) => p,
                Err(err) => {
                    emit_management_error(wants_json, &err);
                    return ExitCode::from(err.exit_code());
                }
            };
            match run_sandbox(&provider, &cmd, &cwd).await {
                Ok(out) => {
                    print!("{out}");
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    emit_management_error(wants_json, &err);
                    ExitCode::from(err.exit_code())
                }
            }
        }
        ParsedCommand::Shell(args) => {
            let cwd = match std::env::current_dir() {
                Ok(dir) => dir,
                Err(io_err) => {
                    let err = OffrigError::Io(io_err);
                    eprintln!("offrig: {err}");
                    return ExitCode::from(err.exit_code());
                }
            };
            let io_cfg = RunIoConfig::detect();
            if !io_cfg.stdin_is_tty && !args.tty {
                let err = OffrigError::Cli(
                    "`offrig shell` requires an interactive TTY (pass `-t` to force PTY allocation)"
                        .to_string(),
                );
                eprintln!("offrig: {err}");
                return ExitCode::from(err.exit_code());
            }
            let provider = match build_local_docker_provider_after_rig_check(
                &cwd,
                args.rig.as_deref(),
            )
            .await
            {
                Ok(p) => p,
                Err(err) => {
                    eprintln!("offrig: {err}");
                    return ExitCode::from(err.exit_code());
                }
            };
            match shell_with_provider(&provider, &args, &cwd, io_cfg).await {
                Ok(code) => ExitCode::from(code),
                Err(err) => {
                    eprintln!("offrig: {err}");
                    ExitCode::from(err.exit_code())
                }
            }
        }
        ParsedCommand::Run { args, cmd } => {
            let early_rig = args.rig.clone().unwrap_or_else(|| "local".to_string());
            let early_ctx =
                |rig: &str| ErrorEnvelopeContext::early(rig, args.json == Some(JsonMode::Summary));

            let cwd = match std::env::current_dir() {
                Ok(dir) => dir,
                Err(io_err) => {
                    let err = OffrigError::Io(io_err);
                    emit_error_report(
                        args.json,
                        args.report_file.as_deref(),
                        early_ctx(&early_rig),
                        &err,
                    );
                    return ExitCode::from(err.exit_code());
                }
            };

            let layout = match WorktreeLayout::discover(&cwd) {
                Ok(l) => l,
                Err(err) => {
                    emit_error_report(
                        args.json,
                        args.report_file.as_deref(),
                        early_ctx(&early_rig),
                        &err,
                    );
                    return ExitCode::from(err.exit_code());
                }
            };
            let cfg = match ResolvedConfig::load(&layout.root) {
                Ok(c) => c,
                Err(err) => {
                    emit_error_report(
                        args.json,
                        args.report_file.as_deref(),
                        early_ctx(&early_rig),
                        &err,
                    );
                    return ExitCode::from(err.exit_code());
                }
            };
            let effective_rig = cfg.effective_rig(args.rig.as_deref());
            if let Err(err) = cfg.validate_m2_activation(&effective_rig) {
                emit_error_report(
                    args.json,
                    args.report_file.as_deref(),
                    early_ctx(&effective_rig),
                    &err,
                );
                return ExitCode::from(err.exit_code());
            }

            let transport = match LocalDockerTransport::discover().await {
                Ok(t) => Arc::new(t),
                Err(prov_err) => {
                    let err = OffrigError::Provider(prov_err);
                    emit_error_report(
                        args.json,
                        args.report_file.as_deref(),
                        early_ctx(&effective_rig),
                        &err,
                    );
                    return ExitCode::from(err.exit_code());
                }
            };

            let provider = match DockerProvider::new(transport) {
                Ok(p) => p,
                Err(prov_err) => {
                    let err = OffrigError::Provider(prov_err);
                    emit_error_report(
                        args.json,
                        args.report_file.as_deref(),
                        early_ctx(&effective_rig),
                        &err,
                    );
                    return ExitCode::from(err.exit_code());
                }
            };

            match run_with_provider_and_config(
                &provider,
                &cfg,
                &layout,
                &args,
                &cmd,
                RunIoConfig::detect(),
                false,
            )
            .await
            {
                Ok(res) => ExitCode::from(res.exit_code),
                Err(err) => {
                    emit_error_report(
                        args.json,
                        args.report_file.as_deref(),
                        early_ctx(&effective_rig),
                        &err,
                    );
                    ExitCode::from(err.exit_code())
                }
            }
        }
    }
}

async fn build_local_docker_provider_after_rig_check(
    cwd: &std::path::Path,
    cli_rig: Option<&str>,
) -> Result<DockerProvider, OffrigError> {
    let layout = WorktreeLayout::discover(cwd)?;
    let cfg = ResolvedConfig::load(&layout.root)?;
    let effective_rig = cfg.effective_rig(cli_rig);
    if effective_rig != "local" {
        return Err(OffrigError::Config(format!(
            "Rig `{effective_rig}` is not supported in M2 (only `--rig local` is implemented; \
             ssh and daytona Rigs land in M4)"
        )));
    }
    let transport = Arc::new(LocalDockerTransport::discover().await?);
    Ok(DockerProvider::new(transport)?)
}
