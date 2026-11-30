use std::path::PathBuf;

use clap::{Parser, ValueEnum};

use crate::error::OffrigError;

/// All 11 reserved management subcommands from `docs/architecture/overview.md`.
pub const RESERVED_SUBCOMMANDS: &[&str] = &[
    "run", "shell", "snap", "sandbox", "rig", "daemon", "init", "status", "doctor", "shim",
    "version",
];

/// Structured output format requested by `--json[=summary|stream]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum JsonMode {
    Summary,
    Stream,
}

/// Parsed **Run** flags (flags preceding `<cmd...>` or `--`).
#[derive(Debug, Clone, PartialEq, Eq, Parser)]
#[command(
    name = "offrig",
    version,
    about = "Offload local commands onto snapshotted remote containers and VMs",
    override_usage = "offrig [OPTIONS] [--] <COMMAND>...\n       offrig run [OPTIONS] [--] <COMMAND>...\n       offrig version"
)]
pub struct RunArgs {
    /// Target Rig name (defaults to `local` in M1).
    #[arg(long, default_value = "local")]
    pub rig: String,

    /// Pass an environment variable (`KEY=VAL`, or `KEY` from the local environment).
    #[arg(short = 'e', long = "env", value_name = "KEY[=VAL]")]
    pub env: Vec<String>,

    /// Emit structured JSON telemetry (`--json` / `--json=summary`, or `--json=stream` for NDJSON).
    #[arg(
        long = "json",
        value_name = "MODE",
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "summary"
    )]
    pub json: Option<JsonMode>,

    /// Stream output normally to the terminal and write the JSON summary envelope to `<PATH>`.
    #[arg(long = "report-file", value_name = "PATH")]
    pub report_file: Option<PathBuf>,

    /// Force PTY allocation for the remote Run.
    #[arg(short = 't', long = "tty", conflicts_with = "no_tty")]
    pub tty: bool,

    /// Disable PTY allocation (always use non-PTY pipes).
    #[arg(short = 'T', long = "no-tty", conflicts_with = "tty")]
    pub no_tty: bool,

    /// Bypass the Local daemon (accepted as a no-op in M1 for M3 script compatibility).
    #[arg(long = "no-daemon")]
    pub no_daemon: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Parser)]
#[command(name = "offrig _loopback")]
struct LoopbackArgs {
    /// Path to the `offrigd` Worker binary (defaults to sibling `offrigd`, then `PATH`).
    #[arg(long)]
    worker: Option<PathBuf>,

    /// Command and arguments to execute.
    #[arg(required = true, last = true)]
    cmd: Vec<String>,
}

/// Top-level parsed CLI dispatch result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedCommand {
    Version,
    Help(String),
    Run {
        args: RunArgs,
        cmd: Vec<String>,
    },
    Loopback {
        worker: Option<PathBuf>,
        cmd: Vec<String>,
    },
}

/// Error returned by CLI parsing, preserving any requested `--json` / `--report-file`
/// context so `main` can still emit a valid JSON error envelope on exit `125`.
#[derive(Debug)]
pub struct CliParseError {
    pub error: OffrigError,
    pub json_mode: Option<JsonMode>,
    pub report_file: Option<PathBuf>,
    pub rig: String,
}

/// Parse an argv slice (`args[0]` = program name) using a deterministic pre-scanner
/// feeding `clap` so flags before `<cmd>` belong to `offrig` and every token from
/// `<cmd>` onward passes verbatim to the remote command.
pub fn parse_argv<I, S>(argv: I) -> Result<ParsedCommand, Box<CliParseError>>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let raw: Vec<String> = argv.into_iter().map(Into::into).collect();
    let tail = if raw.len() > 1 { &raw[1..] } else { &[] };
    parse_tokens(tail, false)
}

fn parse_tokens(
    tokens: &[String],
    inside_run_subcommand: bool,
) -> Result<ParsedCommand, Box<CliParseError>> {
    if tokens.is_empty() {
        return Ok(ParsedCommand::Help(render_top_level_help()));
    }

    let first = tokens[0].as_str();
    if !inside_run_subcommand {
        match first {
            "-h" | "--help" => return Ok(ParsedCommand::Help(render_top_level_help())),
            "-V" | "--version" | "version" => {
                if tokens.len() == 1 {
                    return Ok(ParsedCommand::Version);
                }
                if first == "version" {
                    return Err(Box::new(CliParseError {
                        error: OffrigError::Cli(format!(
                            "unexpected argument `{}` for `offrig version`",
                            tokens[1]
                        )),
                        json_mode: None,
                        report_file: None,
                        rig: "local".to_string(),
                    }));
                }
                return Ok(ParsedCommand::Version);
            }
            "_loopback" => {
                let mut lb_argv = vec!["offrig _loopback".to_string()];
                lb_argv.extend_from_slice(&tokens[1..]);
                match LoopbackArgs::try_parse_from(&lb_argv) {
                    Ok(parsed) => {
                        return Ok(ParsedCommand::Loopback {
                            worker: parsed.worker,
                            cmd: parsed.cmd,
                        });
                    }
                    Err(err) => {
                        if matches!(
                            err.kind(),
                            clap::error::ErrorKind::DisplayHelp
                                | clap::error::ErrorKind::DisplayVersion
                        ) {
                            return Ok(ParsedCommand::Help(err.to_string()));
                        }
                        return Err(Box::new(CliParseError {
                            error: OffrigError::Cli(err.to_string().trim().to_string()),
                            json_mode: None,
                            report_file: None,
                            rig: "local".to_string(),
                        }));
                    }
                }
            }
            "run" => {
                return parse_tokens(&tokens[1..], true);
            }
            other if RESERVED_SUBCOMMANDS.contains(&other) => {
                return Err(Box::new(CliParseError {
                    error: OffrigError::Cli(format!(
                        "`offrig {other}` is a reserved subcommand and is not implemented yet. \
                         Use `offrig -- {other} ...` to run a remote command named `{other}`."
                    )),
                    json_mode: None,
                    report_file: None,
                    rig: "local".to_string(),
                }));
            }
            _ => {}
        }
    } else if matches!(first, "-h" | "--help") && tokens.len() == 1 {
        return Ok(ParsedCommand::Help(render_top_level_help()));
    }

    // Pre-scan flag tokens until `--` or the first positional `<cmd>` token.
    let mut flag_tokens: Vec<String> = Vec::new();
    let mut cmd_start: Option<usize> = None;
    let mut explicit_separator = false;
    let mut i = 0usize;

    while i < tokens.len() {
        let tok = tokens[i].as_str();
        if tok == "--" {
            explicit_separator = true;
            cmd_start = Some(i + 1);
            break;
        }
        if !tok.starts_with('-') || tok == "-" {
            cmd_start = Some(i);
            break;
        }

        // Known flags that take a separate value token when written without `=`.
        if matches!(tok, "--rig" | "-e" | "--env" | "--report-file") {
            flag_tokens.push(tokens[i].clone());
            i += 1;
            if i < tokens.len() {
                flag_tokens.push(tokens[i].clone());
                i += 1;
            }
            continue;
        }

        // Short `-eFOO=BAR` or `--flag=value` or boolean / `--json` flags.
        flag_tokens.push(tokens[i].clone());
        i += 1;
    }

    let hint_ctx = sniff_error_context(&flag_tokens);

    // Check if `-h`/`--help` or `-V`/`--version` appeared among offrig flags before `<cmd>`.
    if flag_tokens.iter().any(|t| t == "-h" || t == "--help") {
        return Ok(ParsedCommand::Help(render_top_level_help()));
    }
    if !inside_run_subcommand
        && cmd_start.is_none()
        && flag_tokens.iter().any(|t| t == "-V" || t == "--version")
    {
        return Ok(ParsedCommand::Version);
    }

    let mut clap_argv = vec!["offrig".to_string()];
    clap_argv.extend(flag_tokens.iter().cloned());
    let run_args = match RunArgs::try_parse_from(&clap_argv) {
        Ok(args) => args,
        Err(err) => {
            if matches!(
                err.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) {
                return Ok(ParsedCommand::Help(err.to_string()));
            }
            return Err(Box::new(CliParseError {
                error: OffrigError::Cli(err.to_string().trim().to_string()),
                json_mode: hint_ctx.json_mode,
                report_file: hint_ctx.report_file,
                rig: hint_ctx.rig,
            }));
        }
    };

    let cmd: Vec<String> = match cmd_start {
        Some(idx) if idx < tokens.len() => tokens[idx..].to_vec(),
        _ => {
            return Err(Box::new(CliParseError {
                error: OffrigError::Cli(
                    "missing command to run (usage: `offrig [OPTIONS] [--] <COMMAND>...`)"
                        .to_string(),
                ),
                json_mode: run_args.json,
                report_file: run_args.report_file.clone(),
                rig: run_args.rig.clone(),
            }));
        }
    };

    // Guard reserved subcommands when Run flags preceded them without `--`.
    if !explicit_separator && !inside_run_subcommand {
        let first_cmd = cmd[0].as_str();
        if first_cmd == "run" {
            return Err(Box::new(CliParseError {
                error: OffrigError::Cli(
                    "place Run flags after `offrig run` (or omit `run`), e.g. `offrig run --json -- <cmd>` \
                     or `offrig --json -- <cmd>`."
                        .to_string(),
                ),
                json_mode: run_args.json,
                report_file: run_args.report_file.clone(),
                rig: run_args.rig.clone(),
            }));
        }
        if RESERVED_SUBCOMMANDS.contains(&first_cmd) {
            return Err(Box::new(CliParseError {
                error: OffrigError::Cli(format!(
                    "`{first_cmd}` is a reserved subcommand. Use `offrig [OPTIONS] -- {first_cmd} ...` \
                     to run a remote command named `{first_cmd}`."
                )),
                json_mode: run_args.json,
                report_file: run_args.report_file.clone(),
                rig: run_args.rig.clone(),
            }));
        }
    }

    // Validate `-t` vs `--json` conflict early so error envelopes stay consistent.
    if run_args.tty && run_args.json.is_some() {
        return Err(Box::new(CliParseError {
            error: OffrigError::Cli(
                "`--tty` (`-t`) cannot be combined with `--json` / `--json=stream`".to_string(),
            ),
            json_mode: run_args.json,
            report_file: run_args.report_file.clone(),
            rig: run_args.rig.clone(),
        }));
    }

    Ok(ParsedCommand::Run {
        args: run_args,
        cmd,
    })
}

struct ErrorContextHint {
    json_mode: Option<JsonMode>,
    report_file: Option<PathBuf>,
    rig: String,
}

/// Best-effort scan of pre-command flag tokens so even `clap` syntax errors still
/// emit valid JSON when the caller passed `--json` or `--json=stream`.
fn sniff_error_context(flags: &[String]) -> ErrorContextHint {
    let mut json_mode = None;
    let mut report_file = None;
    let mut rig = "local".to_string();
    let mut i = 0;
    while i < flags.len() {
        let f = flags[i].as_str();
        if f == "--json" || f == "--json=summary" {
            json_mode = Some(JsonMode::Summary);
        } else if f == "--json=stream" {
            json_mode = Some(JsonMode::Stream);
        } else if f == "--report-file" && i + 1 < flags.len() {
            report_file = Some(PathBuf::from(&flags[i + 1]));
            i += 1;
        } else if let Some(val) = f.strip_prefix("--report-file=") {
            report_file = Some(PathBuf::from(val));
        } else if f == "--rig" && i + 1 < flags.len() {
            rig = flags[i + 1].clone();
            i += 1;
        } else if let Some(val) = f.strip_prefix("--rig=") {
            rig = val.to_string();
        }
        i += 1;
    }
    ErrorContextHint {
        json_mode,
        report_file,
        rig,
    }
}

fn render_top_level_help() -> String {
    use clap::CommandFactory;
    let mut cmd = RunArgs::command();
    let mut buf = Vec::new();
    let _ = cmd.write_long_help(&mut buf);
    let mut text = String::from_utf8_lossy(&buf).into_owned();
    text.push_str("\nReserved subcommands:\n");
    text.push_str(
        "  run       Execute a command in the Worktree's Sandbox (same as direct offload)\n",
    );
    text.push_str("  version   Print CLI and wire protocol version information\n");
    text.push_str(
        "  shell, snap, sandbox, rig, daemon, init, status, doctor, shim  (planned M2-M6)\n",
    );
    text
}

/// Resolve `-e KEY[=VAL]` flags into remote `(KEY, VAL)` pairs (last flag wins;
/// unset `-e KEY` is silently omitted matching `docker run -e`; empty/invalid keys fail).
pub fn resolve_env_flags<F>(
    specs: &[String],
    mut lookup: F,
) -> Result<Vec<(String, String)>, OffrigError>
where
    F: FnMut(&str) -> Option<String>,
{
    let mut ordered: Vec<(String, String)> = Vec::new();
    for raw in specs {
        let (key, val_opt) = match raw.split_once('=') {
            Some((k, v)) => (k, Some(v.to_string())),
            None => (raw.as_str(), None),
        };
        if key.is_empty() || key.contains('\0') || key.contains('=') {
            // Never echo the value portion after `=` in case it carries a secret.
            let reason = if key.is_empty() {
                "empty variable name".to_string()
            } else {
                format!("invalid variable name `{}`", key.replace('\0', "\\0"))
            };
            return Err(OffrigError::Cli(format!(
                "invalid `-e` environment variable specification: {reason}"
            )));
        }
        if let Some(val) = val_opt.as_deref()
            && val.contains('\0')
        {
            return Err(OffrigError::Cli(format!(
                "invalid `-e` value for `{key}`: must not contain NUL bytes"
            )));
        }
        let resolved = match val_opt {
            Some(v) => Some(v),
            None => lookup(key),
        };
        if let Some(val) = resolved {
            if let Some(existing) = ordered.iter_mut().find(|(k, _)| k == key) {
                existing.1 = val;
            } else {
                ordered.push((key.to_string(), val));
            }
        }
    }
    Ok(ordered)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_direct_double_dash_and_run_subcommand_forms() {
        let direct =
            parse_argv(["offrig", "--json", "-e", "FOO=1", "ls", "-la", "--help"]).unwrap();
        match direct {
            ParsedCommand::Run { args, cmd } => {
                assert_eq!(args.json, Some(JsonMode::Summary));
                assert_eq!(args.env, vec!["FOO=1"]);
                assert_eq!(cmd, vec!["ls", "-la", "--help"]);
            }
            other => panic!("unexpected {other:?}"),
        }

        let explicit =
            parse_argv(["offrig", "--json=stream", "--", "version", "--verbose"]).unwrap();
        match explicit {
            ParsedCommand::Run { args, cmd } => {
                assert_eq!(args.json, Some(JsonMode::Stream));
                assert_eq!(cmd, vec!["version", "--verbose"]);
            }
            other => panic!("unexpected {other:?}"),
        }

        let sub = parse_argv([
            "offrig",
            "run",
            "-T",
            "--rig",
            "local",
            "cargo",
            "test",
            "--nocapture",
        ])
        .unwrap();
        match sub {
            ParsedCommand::Run { args, cmd } => {
                assert!(args.no_tty);
                assert_eq!(args.rig, "local");
                assert_eq!(cmd, vec!["cargo", "test", "--nocapture"]);
            }
            other => panic!("unexpected {other:?}"),
        }

        assert_eq!(
            parse_argv(["offrig", "version"]).unwrap(),
            ParsedCommand::Version
        );
    }

    #[test]
    fn guards_reserved_subcommands_and_preserves_json_error_context() {
        let err = parse_argv(["offrig", "status"]).unwrap_err();
        assert_eq!(err.error.exit_code(), 125);
        assert!(err.error.to_string().contains("offrig -- status"));

        let err2 = parse_argv(["offrig", "--json", "shell"]).unwrap_err();
        assert_eq!(err2.json_mode, Some(JsonMode::Summary));
        assert!(err2.error.to_string().contains("offrig [OPTIONS] -- shell"));

        let err3 = parse_argv(["offrig", "--json", "--unknown-flag", "echo"]).unwrap_err();
        assert_eq!(err3.json_mode, Some(JsonMode::Summary));
        assert_eq!(err3.error.exit_code(), 125);
    }

    #[test]
    fn env_flag_resolution_handles_last_wins_unset_omit_and_validation() {
        let res = resolve_env_flags(
            &[
                "A=1".to_string(),
                "MISSING".to_string(),
                "PRESENT".to_string(),
                "A=2".to_string(),
            ],
            |k| (k == "PRESENT").then(|| "yes".to_string()),
        )
        .unwrap();
        assert_eq!(
            res,
            vec![
                ("A".to_string(), "2".to_string()),
                ("PRESENT".to_string(), "yes".to_string()),
            ]
        );
        let bad_err = resolve_env_flags(&["=TOP_SECRET_VALUE".to_string()], |_| None).unwrap_err();
        assert!(
            !bad_err.to_string().contains("TOP_SECRET_VALUE"),
            "error must never echo secret values: {bad_err}"
        );
        assert!(resolve_env_flags(&["".to_string()], |_| None).is_err());
    }
}
