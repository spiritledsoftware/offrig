pub mod cli;
pub mod commands;
pub mod config;
pub mod daemon;
pub mod deploy;
pub mod error;
pub(crate) mod flock;
pub mod git_cred;
pub mod loopback;
pub mod mcp;
pub mod product_telemetry;
pub mod progress;
pub mod provider;
pub mod runner;
pub mod secrets;
pub mod shim;
pub mod snapshot;
pub mod sync;
pub mod telemetry;
pub mod tunnels;
pub mod update;

use std::process::ExitCode;
use std::sync::Arc;

use offrig_protocol::PROTOCOL_VERSION;

use crate::cli::{DaemonCommand, JsonMode, ParsedCommand, SandboxCommand, SyncCommand, parse_argv};
use crate::commands::doctor::run_doctor;
use crate::commands::rig::run_rig;
use crate::commands::skill::run_skill;
use crate::commands::{emit_management_error, run_init, run_sandbox, run_snap, run_status};
use crate::config::{ResolvedConfig, SyncConflictPolicy};
use crate::daemon::DaemonConfig;
use crate::daemon::client::{
    DaemonConnectOutcome, connect_or_start, format_daemon_status, query_daemon_status,
    start_daemon, stop_daemon,
};
use crate::daemon::ipc::DaemonSyncPullRequest;
use crate::daemon::pool::DefaultProviderFactory;
use crate::daemon::server::BoundDaemonServer;
use crate::error::OffrigError;
use crate::git_cred::DynamicSecretCollector;
use crate::provider::{Provider, ProviderRuntimeEnv, build_provider_for_rig};
use crate::runner::{
    RunIoConfig, SyncPullEnvelope, build_daemon_forward_request_with_cli, build_daemon_run_request,
    emit_error_report, forward_via_daemon_stream, forward_with_provider,
    populate_run_request_secrets, run_prepared_with_owned_provider_with_collector,
    run_via_daemon_stream_with_collector, shell_args_to_run_args, shell_trampoline_argv,
    sync_pull_via_daemon_stream, sync_pull_with_provider,
};
use crate::secrets::LocalSecretResolver;
use crate::sync::WorktreeLayout;
use crate::telemetry::{ErrorEnvelopeContext, TELEMETRY_SCHEMA_VERSION};

struct CliOutcome {
    exit_code: ExitCode,
    exit_code_u8: u8,
    interrupted: bool,
    meta: product_telemetry::CliExecutionMetadata,
}

impl CliOutcome {
    fn success() -> Self {
        Self {
            exit_code: ExitCode::SUCCESS,
            exit_code_u8: 0,
            interrupted: false,
            meta: product_telemetry::CliExecutionMetadata::default(),
        }
    }

    fn from_code(code: u8) -> Self {
        Self {
            exit_code: ExitCode::from(code),
            exit_code_u8: code,
            interrupted: false,
            meta: product_telemetry::CliExecutionMetadata::default(),
        }
    }

    fn from_remote_code(code: u8) -> Self {
        Self {
            exit_code: ExitCode::from(code),
            exit_code_u8: code,
            interrupted: code == 130,
            meta: product_telemetry::CliExecutionMetadata::default(),
        }
    }

    fn from_error(err: &OffrigError) -> Self {
        Self::from_error_with_secrets(err, &[])
    }

    fn from_error_with_secrets(err: &OffrigError, secret_values: &[&str]) -> Self {
        let worker_stderr_tail = product_telemetry::capture_worker_stderr_tail(err, secret_values);
        Self {
            exit_code: ExitCode::from(err.exit_code()),
            exit_code_u8: err.exit_code(),
            interrupted: matches!(err, OffrigError::Interrupted { .. }),
            meta: product_telemetry::CliExecutionMetadata {
                provider_kind: None,
                execution_mode: None,
                oom_killed: false,
                error_code: Some(err.error_code()),
                reportable_error: product_telemetry::capture_reportable_error(err, secret_values),
                worker_stderr_tail,
            },
        }
    }

    fn with_provider_kind(mut self, kind: Option<&'static str>) -> Self {
        self.meta.provider_kind = kind;
        self
    }

    fn with_execution_mode(mut self, mode: Option<&'static str>) -> Self {
        self.meta.execution_mode = mode;
        self
    }

    fn with_oom_killed(mut self, oom_killed: bool) -> Self {
        self.meta.oom_killed = oom_killed;
        self
    }
}

/// Top-level CLI entrypoint executed by `main`.
pub async fn run_cli() -> ExitCode {
    product_telemetry::install_panic_hook();
    let started = std::time::Instant::now();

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

    let notifier_eligible = update::notify::is_command_notifier_eligible(&parsed);
    let tel_ctx = product_telemetry::CliTelemetryContext::from_parsed(&parsed);
    product_telemetry::set_hard_excluded_command(tel_ctx.hard_excluded);
    let outcome = dispatch_parsed_command(parsed).await;
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    product_telemetry::finish_cli_telemetry(
        &tel_ctx,
        outcome.exit_code_u8,
        outcome.interrupted,
        duration_ms,
        &outcome.meta,
    );
    update::notify::maybe_emit_passive_update_notice(notifier_eligible, outcome.interrupted);
    outcome.exit_code
}

async fn dispatch_parsed_command(parsed: ParsedCommand) -> CliOutcome {
    let wants_json = parsed.wants_json();
    match parsed {
        ParsedCommand::Version => {
            println!(
                "offrig {} (protocol v{PROTOCOL_VERSION})",
                env!("CARGO_PKG_VERSION")
            );
            CliOutcome::success()
        }
        ParsedCommand::Help(text) => {
            print!("{text}");
            CliOutcome::success()
        }
        ParsedCommand::Loopback { worker, cmd } => {
            match loopback::run_loopback(worker, cmd).await {
                Ok(code) => CliOutcome::from_code(code),
                Err(err) => {
                    eprintln!("offrig: {err}");
                    CliOutcome::from_code(err.exit_code())
                }
            }
        }
        ParsedCommand::Daemon(cmd) => {
            let exit_code = handle_daemon_command(cmd).await;
            let code = if exit_code == ExitCode::SUCCESS {
                0
            } else {
                125
            };
            CliOutcome {
                exit_code,
                exit_code_u8: code,
                interrupted: false,
                meta: product_telemetry::CliExecutionMetadata::default(),
            }
        }
        ParsedCommand::Sync(cmd) => handle_sync_command(cmd).await,
        ParsedCommand::Rig(cmd) => match run_rig(&cmd).await {
            Ok(outcome) => {
                print!("{}", outcome.output);
                CliOutcome::from_code(outcome.exit_code)
            }
            Err(err) => {
                emit_management_error(wants_json, &err);
                CliOutcome::from_error(&err)
            }
        },
        ParsedCommand::Doctor(args) => match run_doctor(&args).await {
            Ok(outcome) => {
                print!("{}", outcome.output);
                CliOutcome::from_code(outcome.exit_code)
            }
            Err(err) => {
                emit_management_error(wants_json, &err);
                CliOutcome::from_error(&err)
            }
        },
        ParsedCommand::Shim(cmd) => match shim::run_shim(&cmd).await {
            Ok((out, code)) => {
                if !out.is_empty() {
                    print!("{out}");
                }
                CliOutcome::from_remote_code(code)
            }
            Err(err) => {
                emit_management_error(wants_json, &err);
                CliOutcome::from_error(&err)
            }
        },
        ParsedCommand::Mcp(args) => match mcp::run_mcp(&args).await {
            Ok(()) => CliOutcome::success(),
            Err(err) => {
                eprintln!("offrig mcp: {err}");
                CliOutcome::from_error(&err)
            }
        },
        ParsedCommand::Skill(cmd) => match run_skill(&cmd) {
            Ok(out) => {
                print!("{out}");
                CliOutcome::success()
            }
            Err(err) => {
                emit_management_error(wants_json, &err);
                CliOutcome::from_error(&err)
            }
        },
        ParsedCommand::Update(args) => match update::run_update(&args).await {
            Ok(outcome) => {
                if !outcome.stdout.is_empty() {
                    print!("{}", outcome.stdout);
                }
                if !outcome.stderr.is_empty() {
                    eprint!("{}", outcome.stderr);
                }
                CliOutcome::from_code(outcome.exit_code)
            }
            Err(err) => {
                emit_management_error(wants_json, &err);
                CliOutcome::from_error(&err)
            }
        },
        ParsedCommand::Telemetry(cmd) => {
            match product_telemetry::run_telemetry_command(&cmd).await {
                Ok(outcome) => {
                    if !outcome.stdout.is_empty() {
                        print!("{}", outcome.stdout);
                    }
                    if !outcome.stderr.is_empty() {
                        eprint!("{}", outcome.stderr);
                    }
                    CliOutcome::from_code(outcome.exit_code)
                }
                Err(err) => {
                    emit_management_error(wants_json, &err);
                    CliOutcome::from_error(&err)
                }
            }
        }
        ParsedCommand::Init(args) => {
            let cwd = match std::env::current_dir() {
                Ok(dir) => dir,
                Err(io_err) => {
                    let err = OffrigError::Io(io_err);
                    eprintln!("offrig: {err}");
                    return CliOutcome::from_error(&err);
                }
            };
            match run_init(&args, &cwd) {
                Ok(output) => {
                    print!("{output}");
                    CliOutcome::success()
                }
                Err(err) => {
                    eprintln!("offrig: {err}");
                    CliOutcome::from_error(&err)
                }
            }
        }
        ParsedCommand::Status(args) => {
            let cwd = match std::env::current_dir() {
                Ok(dir) => dir,
                Err(io_err) => {
                    let err = OffrigError::Io(io_err);
                    emit_management_error(wants_json, &err);
                    return CliOutcome::from_error(&err);
                }
            };
            let resolved = match build_provider_for_cwd_rig(&cwd, args.rig.as_deref()).await {
                Ok(r) => r,
                Err((err, provider_kind, secrets)) => {
                    let refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
                    let err = err.redact_with(&refs);
                    emit_management_error(wants_json, &err);
                    return CliOutcome::from_error_with_secrets(&err, &refs)
                        .with_provider_kind(provider_kind);
                }
            };
            let refs: Vec<&str> = resolved.secret_values.iter().map(String::as_str).collect();
            match run_status(resolved.provider.as_ref(), &args, &cwd).await {
                Ok(out) => {
                    print!("{out}");
                    CliOutcome::success().with_provider_kind(Some(resolved.provider_kind))
                }
                Err(err) => {
                    let err = err.redact_with(&refs);
                    emit_management_error(wants_json, &err);
                    CliOutcome::from_error_with_secrets(&err, &refs)
                        .with_provider_kind(Some(resolved.provider_kind))
                }
            }
        }
        ParsedCommand::Snap(cmd) => {
            let cli_rig = cmd.rig();
            let cwd = match std::env::current_dir() {
                Ok(dir) => dir,
                Err(io_err) => {
                    let err = OffrigError::Io(io_err);
                    emit_management_error(wants_json, &err);
                    return CliOutcome::from_error(&err);
                }
            };
            let resolved = match build_provider_for_cwd_rig(&cwd, cli_rig).await {
                Ok(r) => r,
                Err((err, provider_kind, secrets)) => {
                    let refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
                    let err = err.redact_with(&refs);
                    emit_management_error(wants_json, &err);
                    return CliOutcome::from_error_with_secrets(&err, &refs)
                        .with_provider_kind(provider_kind);
                }
            };
            let refs: Vec<&str> = resolved.secret_values.iter().map(String::as_str).collect();
            match run_snap(resolved.provider.as_ref(), &cmd, &cwd).await {
                Ok(out) => {
                    print!("{out}");
                    CliOutcome::success().with_provider_kind(Some(resolved.provider_kind))
                }
                Err(err) => {
                    let err = err.redact_with(&refs);
                    emit_management_error(wants_json, &err);
                    CliOutcome::from_error_with_secrets(&err, &refs)
                        .with_provider_kind(Some(resolved.provider_kind))
                }
            }
        }
        ParsedCommand::Sandbox(SandboxCommand::Forward {
            port,
            reverse_port,
            no_ports,
            json,
            no_daemon,
            rig,
        }) => handle_sandbox_forward(port, reverse_port, no_ports, json, no_daemon, rig).await,
        ParsedCommand::Sandbox(cmd) => {
            let cli_rig = cmd.rig();
            let cwd = match std::env::current_dir() {
                Ok(dir) => dir,
                Err(io_err) => {
                    let err = OffrigError::Io(io_err);
                    emit_management_error(wants_json, &err);
                    return CliOutcome::from_error(&err);
                }
            };
            let resolved = match build_provider_for_cwd_rig(&cwd, cli_rig).await {
                Ok(r) => r,
                Err((err, provider_kind, secrets)) => {
                    let refs: Vec<&str> = secrets.iter().map(String::as_str).collect();
                    let err = err.redact_with(&refs);
                    emit_management_error(wants_json, &err);
                    return CliOutcome::from_error_with_secrets(&err, &refs)
                        .with_provider_kind(provider_kind);
                }
            };
            let refs: Vec<&str> = resolved.secret_values.iter().map(String::as_str).collect();
            match run_sandbox(resolved.provider.as_ref(), &cmd, &cwd).await {
                Ok(out) => {
                    print!("{out}");
                    CliOutcome::success().with_provider_kind(Some(resolved.provider_kind))
                }
                Err(err) => {
                    let err = err.redact_with(&refs);
                    emit_management_error(wants_json, &err);
                    CliOutcome::from_error_with_secrets(&err, &refs)
                        .with_provider_kind(Some(resolved.provider_kind))
                }
            }
        }
        ParsedCommand::Shell(args) => {
            let cwd = match std::env::current_dir() {
                Ok(dir) => dir,
                Err(io_err) => {
                    let err = OffrigError::Io(io_err);
                    eprintln!("offrig: {err}");
                    return CliOutcome::from_error(&err);
                }
            };
            let io_cfg = RunIoConfig::detect();
            if !io_cfg.stdin_is_tty && !args.tty {
                let err = OffrigError::Cli(
                    "`offrig shell` requires an interactive TTY (pass `-t` to force PTY allocation)"
                        .to_string(),
                );
                eprintln!("offrig: {err}");
                return CliOutcome::from_error(&err);
            }
            let run_args = shell_args_to_run_args(&args);
            let cmd = shell_trampoline_argv();
            execute_cli_run(&cwd, &run_args, &cmd, io_cfg, args.no_sync).await
        }
        ParsedCommand::Run { args, cmd } => {
            let early_rig = args.rig.clone().unwrap_or_else(|| "local".to_string());
            let cwd = match std::env::current_dir() {
                Ok(dir) => dir,
                Err(io_err) => {
                    let err = OffrigError::Io(io_err);
                    emit_error_report(
                        args.json,
                        args.report_file.as_deref(),
                        ErrorEnvelopeContext::early(
                            &early_rig,
                            args.json == Some(JsonMode::Summary),
                        ),
                        &err,
                    );
                    return CliOutcome::from_error(&err);
                }
            };
            execute_cli_run(&cwd, &args, &cmd, RunIoConfig::detect(), false).await
        }
    }
}

async fn execute_cli_run(
    cwd: &std::path::Path,
    args: &crate::cli::RunArgs,
    cmd: &[String],
    io_cfg: RunIoConfig,
    skip_sync: bool,
) -> CliOutcome {
    let early_rig = args.rig.clone().unwrap_or_else(|| "local".to_string());
    let early_ctx =
        |rig: &str| ErrorEnvelopeContext::early(rig, args.json == Some(JsonMode::Summary));

    let layout = match WorktreeLayout::discover(cwd) {
        Ok(l) => l,
        Err(err) => {
            emit_error_report(
                args.json,
                args.report_file.as_deref(),
                early_ctx(&early_rig),
                &err,
            );
            return CliOutcome::from_error(&err);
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
            return CliOutcome::from_error(&err);
        }
    };
    let effective_rig = cfg.effective_rig(args.rig.as_deref());
    let rig_cfg = match cfg.validate_run_activation_with_cli(&effective_rig, args.rig.as_deref()) {
        Ok(r) => r,
        Err(err) => {
            emit_error_report(
                args.json,
                args.report_file.as_deref(),
                early_ctx(&effective_rig),
                &err,
            );
            return CliOutcome::from_error(&err);
        }
    };
    let provider_kind = Some(product_telemetry::events::provider_kind_str(
        &rig_cfg.provider,
    ));
    let provider_env = match ProviderRuntimeEnv::resolve_for_rig(&rig_cfg).await {
        Ok(env) => env,
        Err(err) => {
            emit_error_report(
                args.json,
                args.report_file.as_deref(),
                early_ctx(&effective_rig),
                &err,
            );
            return CliOutcome::from_error(&err).with_provider_kind(provider_kind);
        }
    };
    let provider_secret_values: Vec<String> = provider_env
        .secret_values()
        .into_iter()
        .map(str::to_owned)
        .collect();
    let mut daemon_req = match build_daemon_run_request(&cfg, &layout, args, cmd, io_cfg, skip_sync)
    {
        Ok(r) => r,
        Err(err) => {
            let refs: Vec<&str> = provider_secret_values.iter().map(String::as_str).collect();
            let err = err.redact_with(&refs);
            emit_error_report(
                args.json,
                args.report_file.as_deref(),
                early_ctx(&effective_rig),
                &err,
            );
            return CliOutcome::from_error_with_secrets(&err, &refs)
                .with_provider_kind(provider_kind);
        }
    };
    let secret_resolver = LocalSecretResolver::new();
    if let Err(err) =
        populate_run_request_secrets(&mut daemon_req, &args.secret, &secret_resolver).await
    {
        let refs: Vec<&str> = provider_secret_values.iter().map(String::as_str).collect();
        let err = err.redact_with(&refs);
        emit_error_report(
            args.json,
            args.report_file.as_deref(),
            early_ctx(&effective_rig),
            &err,
        );
        return CliOutcome::from_error_with_secrets(&err, &refs).with_provider_kind(provider_kind);
    }
    let mut secret_values: Vec<String> = daemon_req
        .secrets
        .iter()
        .map(|(_, v)| v.expose().to_string())
        .collect();
    secret_values.extend(provider_secret_values);
    daemon_req.provider_env = provider_env.clone();

    let mut execution_mode = if args.no_daemon {
        Some("no_daemon")
    } else {
        Some("daemon")
    };

    let dyn_secrets = DynamicSecretCollector::new();

    // Route through the Local daemon unless `--no-daemon` was passed.
    if !args.no_daemon {
        match DaemonConfig::from_env() {
            Ok(daemon_cfg) => match connect_or_start(&daemon_cfg, false).await {
                Ok(DaemonConnectOutcome::Connected { stream, .. }) => {
                    return match run_via_daemon_stream_with_collector(
                        stream,
                        args,
                        daemon_req,
                        io_cfg,
                        Arc::clone(&dyn_secrets),
                    )
                    .await
                    {
                        Ok(res) => CliOutcome::from_remote_code(res.exit_code)
                            .with_provider_kind(provider_kind)
                            .with_execution_mode(execution_mode)
                            .with_oom_killed(!res.report.telemetry.oom_events.is_empty()),
                        Err(err) => {
                            dyn_secrets.extend_into(&mut secret_values);
                            let refs: Vec<&str> =
                                secret_values.iter().map(String::as_str).collect();
                            let err = err.redact_with(&refs);
                            emit_error_report(
                                args.json,
                                args.report_file.as_deref(),
                                early_ctx(&effective_rig),
                                &err,
                            );
                            CliOutcome::from_error_with_secrets(&err, &refs)
                                .with_provider_kind(provider_kind)
                                .with_execution_mode(execution_mode)
                        }
                    };
                }
                Ok(DaemonConnectOutcome::FallbackBusy { active_runs }) => {
                    execution_mode = Some("fallback_busy");
                    if args.json.is_none() {
                        eprintln!(
                            "offrig: warning: older Local daemon is serving {active_runs} active Run(s); \
                             falling back to in-process execution (`--no-daemon`) for this Run"
                        );
                    }
                }
                Err(err) => {
                    let refs: Vec<&str> = secret_values.iter().map(String::as_str).collect();
                    let err = err.redact_with(&refs);
                    emit_error_report(
                        args.json,
                        args.report_file.as_deref(),
                        early_ctx(&effective_rig),
                        &err,
                    );
                    return CliOutcome::from_error_with_secrets(&err, &refs)
                        .with_provider_kind(provider_kind)
                        .with_execution_mode(execution_mode);
                }
            },
            Err(err) => {
                let refs: Vec<&str> = secret_values.iter().map(String::as_str).collect();
                let err = err.redact_with(&refs);
                emit_error_report(
                    args.json,
                    args.report_file.as_deref(),
                    early_ctx(&effective_rig),
                    &err,
                );
                return CliOutcome::from_error_with_secrets(&err, &refs)
                    .with_provider_kind(provider_kind)
                    .with_execution_mode(execution_mode);
            }
        }
    }

    // Direct in-process fallback (`--no-daemon` or busy older daemon).
    let provider = match build_provider_for_rig(&rig_cfg, &provider_env).await {
        Ok(p) => p,
        Err(err) => {
            let refs: Vec<&str> = secret_values.iter().map(String::as_str).collect();
            let err = err.redact_with(&refs);
            emit_error_report(
                args.json,
                args.report_file.as_deref(),
                early_ctx(&effective_rig),
                &err,
            );
            return CliOutcome::from_error_with_secrets(&err, &refs)
                .with_provider_kind(provider_kind)
                .with_execution_mode(execution_mode);
        }
    };

    match run_prepared_with_owned_provider_with_collector(
        provider,
        args,
        daemon_req,
        io_cfg,
        None,
        Arc::clone(&dyn_secrets),
    )
    .await
    {
        Ok(res) => CliOutcome::from_remote_code(res.exit_code)
            .with_provider_kind(provider_kind)
            .with_execution_mode(execution_mode)
            .with_oom_killed(!res.report.telemetry.oom_events.is_empty()),
        Err(err) => {
            dyn_secrets.extend_into(&mut secret_values);
            let refs: Vec<&str> = secret_values.iter().map(String::as_str).collect();
            let err = err.redact_with(&refs);
            emit_error_report(
                args.json,
                args.report_file.as_deref(),
                early_ctx(&effective_rig),
                &err,
            );
            CliOutcome::from_error_with_secrets(&err, &refs)
                .with_provider_kind(provider_kind)
                .with_execution_mode(execution_mode)
        }
    }
}

async fn handle_daemon_command(cmd: DaemonCommand) -> ExitCode {
    let wants_json = matches!(cmd, DaemonCommand::Status { json: true });
    let cfg = match DaemonConfig::from_env() {
        Ok(c) => c,
        Err(err) => {
            emit_management_error(wants_json, &err);
            return ExitCode::from(err.exit_code());
        }
    };

    match cmd {
        DaemonCommand::Start => match start_daemon(&cfg).await {
            Ok(pid) => {
                println!(
                    "Local daemon running (pid {pid}, socket {})",
                    cfg.paths.socket_path.display()
                );
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("offrig: {err}");
                ExitCode::from(err.exit_code())
            }
        },
        DaemonCommand::Stop => match stop_daemon(&cfg).await {
            Ok(true) => {
                println!("Stopped Local daemon.");
                ExitCode::SUCCESS
            }
            Ok(false) => {
                println!("Local daemon is not running.");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("offrig: {err}");
                ExitCode::from(err.exit_code())
            }
        },
        DaemonCommand::Status { json } => match query_daemon_status(&cfg).await {
            Ok(report) => {
                if json {
                    match serde_json::to_string_pretty(&report) {
                        Ok(text) => println!("{text}"),
                        Err(err) => {
                            let e = OffrigError::Sync(err.to_string());
                            emit_management_error(true, &e);
                            return ExitCode::from(e.exit_code());
                        }
                    }
                } else {
                    print!("{}", format_daemon_status(&report));
                }
                ExitCode::SUCCESS
            }
            Err(err) => {
                emit_management_error(json, &err);
                ExitCode::from(err.exit_code())
            }
        },
        DaemonCommand::Run => {
            let factory = Arc::new(DefaultProviderFactory::new());
            match BoundDaemonServer::bind(cfg, factory) {
                Ok(Some(server)) => match server.serve().await {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(err) => {
                        eprintln!("offrig daemon: {err}");
                        ExitCode::from(err.exit_code())
                    }
                },
                Ok(None) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("offrig daemon: {err}");
                    ExitCode::from(err.exit_code())
                }
            }
        }
    }
}

async fn handle_sync_command(cmd: SyncCommand) -> CliOutcome {
    match cmd {
        SyncCommand::Pull {
            force,
            conflict,
            pull,
            rig,
            json,
            no_daemon,
        } => {
            let cwd = match std::env::current_dir() {
                Ok(dir) => dir,
                Err(io_err) => {
                    let err = OffrigError::Io(io_err);
                    emit_management_error(json, &err);
                    return CliOutcome::from_error(&err);
                }
            };
            let layout = match WorktreeLayout::discover(&cwd) {
                Ok(l) => l,
                Err(err) => {
                    emit_management_error(json, &err);
                    return CliOutcome::from_error(&err);
                }
            };
            let cfg = match ResolvedConfig::load(&layout.root) {
                Ok(c) => c,
                Err(err) => {
                    emit_management_error(json, &err);
                    return CliOutcome::from_error(&err);
                }
            };
            let effective_rig = cfg.effective_rig(rig.as_deref());
            let rig_cfg = match cfg.resolve_active_rig(&effective_rig) {
                Ok(r) => r,
                Err(err) => {
                    emit_management_error(json, &err);
                    return CliOutcome::from_error(&err);
                }
            };
            let provider_kind = Some(product_telemetry::events::provider_kind_str(
                &rig_cfg.provider,
            ));
            let provider_env = match ProviderRuntimeEnv::resolve_for_rig(&rig_cfg).await {
                Ok(env) => env,
                Err(err) => {
                    emit_management_error(json, &err);
                    return CliOutcome::from_error(&err).with_provider_kind(provider_kind);
                }
            };
            let provider_secret_values: Vec<String> = provider_env
                .secret_values()
                .into_iter()
                .map(str::to_owned)
                .collect();

            let conflict_policy = if force {
                SyncConflictPolicy::Overwrite
            } else if let Some(c) = conflict {
                c.to_policy()
            } else {
                cfg.sync.conflict
            };

            let pull_result = if !no_daemon {
                match DaemonConfig::from_env() {
                    Ok(daemon_cfg) => match connect_or_start(&daemon_cfg, false).await {
                        Ok(DaemonConnectOutcome::Connected { stream, .. }) => {
                            let req = DaemonSyncPullRequest {
                                layout: layout.clone(),
                                config: cfg.clone(),
                                rig: effective_rig.clone(),
                                provider_env: provider_env.clone(),
                                pull_globs: pull.clone(),
                                conflict_policy,
                                quiet: json,
                            };
                            Some(sync_pull_via_daemon_stream(stream, req).await)
                        }
                        Ok(DaemonConnectOutcome::FallbackBusy { active_runs }) => {
                            if !json {
                                eprintln!(
                                    "offrig: warning: older Local daemon is serving {active_runs} active Run(s); \
                                     falling back to in-process pull (`--no-daemon`)"
                                );
                            }
                            None
                        }
                        Err(err) => Some(Err(err)),
                    },
                    Err(err) => Some(Err(err)),
                }
            } else {
                None
            };

            let result = match pull_result {
                Some(res) => res,
                None => match build_provider_for_rig(&rig_cfg, &provider_env).await {
                    Ok(provider) => {
                        sync_pull_with_provider(
                            provider.as_ref(),
                            &cfg,
                            &layout,
                            &effective_rig,
                            pull,
                            conflict_policy,
                            json,
                        )
                        .await
                    }
                    Err(err) => Err(err),
                },
            };

            match result {
                Ok((sandbox, writeback)) => {
                    if json {
                        let env = SyncPullEnvelope {
                            schema_version: TELEMETRY_SCHEMA_VERSION,
                            rig: effective_rig,
                            sandbox,
                            writeback,
                        };
                        if let Ok(text) = serde_json::to_string_pretty(&env) {
                            println!("{text}");
                        }
                    } else {
                        println!(
                            "Pulled {} written, {} deleted from Sandbox `{sandbox}` ({} ms)",
                            writeback.files_written, writeback.files_deleted, writeback.duration_ms
                        );
                    }
                    CliOutcome::success().with_provider_kind(provider_kind)
                }
                Err(err) => {
                    let refs: Vec<&str> =
                        provider_secret_values.iter().map(String::as_str).collect();
                    let err = err.redact_with(&refs);
                    emit_management_error(json, &err);
                    CliOutcome::from_error_with_secrets(&err, &refs)
                        .with_provider_kind(provider_kind)
                }
            }
        }
    }
}

async fn handle_sandbox_forward(
    port: Vec<String>,
    reverse_port: Vec<String>,
    no_ports: bool,
    json: bool,
    no_daemon: bool,
    rig: Option<String>,
) -> CliOutcome {
    let cwd = match std::env::current_dir() {
        Ok(dir) => dir,
        Err(io_err) => {
            let err = OffrigError::Io(io_err);
            emit_management_error(json, &err);
            return CliOutcome::from_error(&err);
        }
    };
    let layout = match WorktreeLayout::discover(&cwd) {
        Ok(l) => l,
        Err(err) => {
            emit_management_error(json, &err);
            return CliOutcome::from_error(&err);
        }
    };
    let cfg = match ResolvedConfig::load(&layout.root) {
        Ok(c) => c,
        Err(err) => {
            emit_management_error(json, &err);
            return CliOutcome::from_error(&err);
        }
    };
    let effective_rig = cfg.effective_rig(rig.as_deref());
    let rig_cfg = match cfg.validate_run_activation_with_cli(&effective_rig, rig.as_deref()) {
        Ok(r) => r,
        Err(err) => {
            emit_management_error(json, &err);
            return CliOutcome::from_error(&err);
        }
    };
    let provider_kind = Some(product_telemetry::events::provider_kind_str(
        &rig_cfg.provider,
    ));
    let provider_env = match ProviderRuntimeEnv::resolve_for_rig(&rig_cfg).await {
        Ok(env) => env,
        Err(err) => {
            emit_management_error(json, &err);
            return CliOutcome::from_error(&err).with_provider_kind(provider_kind);
        }
    };
    let provider_secret_values: Vec<String> = provider_env
        .secret_values()
        .into_iter()
        .map(str::to_owned)
        .collect();
    let mut fwd_req = match build_daemon_forward_request_with_cli(
        &cfg,
        &layout,
        &effective_rig,
        rig.as_deref(),
        &port,
        &reverse_port,
        no_ports,
        json,
    ) {
        Ok(r) => r,
        Err(err) => {
            let refs: Vec<&str> = provider_secret_values.iter().map(String::as_str).collect();
            let err = err.redact_with(&refs);
            emit_management_error(json, &err);
            return CliOutcome::from_error_with_secrets(&err, &refs)
                .with_provider_kind(provider_kind);
        }
    };
    fwd_req.provider_env = provider_env.clone();

    let daemon_res = if !no_daemon {
        match DaemonConfig::from_env() {
            Ok(daemon_cfg) => match connect_or_start(&daemon_cfg, false).await {
                Ok(DaemonConnectOutcome::Connected { stream, .. }) => {
                    Some(forward_via_daemon_stream(stream, fwd_req).await)
                }
                Ok(DaemonConnectOutcome::FallbackBusy { active_runs }) => {
                    if !json {
                        eprintln!(
                            "offrig: warning: older Local daemon is serving {active_runs} active Run(s); \
                             falling back to in-process forward (`--no-daemon`)"
                        );
                    }
                    None
                }
                Err(err) => Some(Err(err)),
            },
            Err(err) => Some(Err(err)),
        }
    } else {
        None
    };

    let result = match daemon_res {
        Some(res) => res,
        None => match build_provider_for_rig(&rig_cfg, &provider_env).await {
            Ok(provider) => {
                forward_with_provider(
                    provider.as_ref(),
                    &cfg,
                    &layout,
                    &effective_rig,
                    rig.as_deref(),
                    &port,
                    &reverse_port,
                    no_ports,
                    json,
                )
                .await
            }
            Err(err) => Err(err),
        },
    };

    match result {
        Ok(interrupted) => CliOutcome {
            exit_code: ExitCode::SUCCESS,
            exit_code_u8: 0,
            interrupted,
            meta: product_telemetry::CliExecutionMetadata {
                provider_kind,
                ..Default::default()
            },
        },
        Err(err) => {
            let refs: Vec<&str> = provider_secret_values.iter().map(String::as_str).collect();
            let err = err.redact_with(&refs);
            emit_management_error(json, &err);
            CliOutcome::from_error_with_secrets(&err, &refs).with_provider_kind(provider_kind)
        }
    }
}

struct ResolvedCwdProvider {
    provider: Arc<dyn Provider>,
    provider_kind: &'static str,
    secret_values: Vec<String>,
}

async fn build_provider_for_cwd_rig(
    cwd: &std::path::Path,
    cli_rig: Option<&str>,
) -> Result<ResolvedCwdProvider, (OffrigError, Option<&'static str>, Vec<String>)> {
    let layout = WorktreeLayout::discover(cwd).map_err(|e| (e, None, Vec::new()))?;
    let cfg = ResolvedConfig::load(&layout.root).map_err(|e| (e, None, Vec::new()))?;
    let effective_rig = cfg.effective_rig(cli_rig);
    let rig_cfg = cfg
        .resolve_active_rig(&effective_rig)
        .map_err(|e| (e, None, Vec::new()))?;
    let provider_kind = product_telemetry::events::provider_kind_str(&rig_cfg.provider);
    let provider_env = ProviderRuntimeEnv::resolve_for_rig(&rig_cfg)
        .await
        .map_err(|e| (e, Some(provider_kind), Vec::new()))?;
    let secret_values: Vec<String> = provider_env
        .secret_values()
        .into_iter()
        .map(str::to_owned)
        .collect();
    let provider = build_provider_for_rig(&rig_cfg, &provider_env)
        .await
        .map_err(|e| (e, Some(provider_kind), secret_values.clone()))?;
    Ok(ResolvedCwdProvider {
        provider,
        provider_kind,
        secret_values,
    })
}
