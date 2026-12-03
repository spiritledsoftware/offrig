mod git_credential;
mod memory_guard;
mod secret_scan;
mod supervisor;
mod supervisor_ipc;
mod sync;
mod telemetry;
mod worker;

use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use offrig_protocol::PROTOCOL_VERSION;

fn main() -> ExitCode {
    install_panic_hook();
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("worker") => {
            let mut workspace: Option<PathBuf> = None;
            let mut state_dir: Option<PathBuf> = None;
            let mut runtime_dir: Option<PathBuf> = None;
            let mut scan_root: Option<PathBuf> = None;
            while let Some(arg) = args.next() {
                match arg.as_str() {
                    "--workspace" => match args.next() {
                        Some(dir) => workspace = Some(PathBuf::from(dir)),
                        None => {
                            eprintln!("offrigd worker: missing value for `--workspace`");
                            return ExitCode::from(2);
                        }
                    },
                    "--state-dir" => match args.next() {
                        Some(dir) => state_dir = Some(PathBuf::from(dir)),
                        None => {
                            eprintln!("offrigd worker: missing value for `--state-dir`");
                            return ExitCode::from(2);
                        }
                    },
                    "--runtime-dir" => match args.next() {
                        Some(dir) => runtime_dir = Some(PathBuf::from(dir)),
                        None => {
                            eprintln!("offrigd worker: missing value for `--runtime-dir`");
                            return ExitCode::from(2);
                        }
                    },
                    "--scan-root" => match args.next() {
                        Some(dir) => scan_root = Some(PathBuf::from(dir)),
                        None => {
                            eprintln!("offrigd worker: missing value for `--scan-root`");
                            return ExitCode::from(2);
                        }
                    },
                    other => {
                        eprintln!("offrigd worker: unexpected argument `{other}`");
                        return ExitCode::from(2);
                    }
                }
            }
            let rt = match tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(err) => {
                    eprintln!("offrigd worker: failed to start runtime: {err}");
                    return ExitCode::from(1);
                }
            };
            match rt.block_on(worker::run_stdio_worker(
                workspace,
                state_dir,
                runtime_dir,
                scan_root,
            )) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("offrigd worker: {err}");
                    ExitCode::from(1)
                }
            }
        }
        Some("supervisor") => match parse_supervisor_args(&mut args) {
            Ok(config) => supervisor::run_supervisor(config),
            Err(msg) => {
                eprintln!("offrigd supervisor: {msg}");
                ExitCode::from(2)
            }
        },
        Some("probe-supervisor") => match parse_probe_supervisor_args(&mut args) {
            Ok(p) => {
                supervisor::run_probe_supervisor(&p.socket, p.require_dind, p.json, p.timeout_secs)
            }
            Err(msg) => {
                eprintln!("offrigd probe-supervisor: {msg}");
                ExitCode::from(2)
            }
        },
        Some("secret-scan") => match parse_secret_scan_args(&mut args) {
            Ok(s) => {
                supervisor::run_secret_scan_cli(&s.socket, s.force_full, s.timeout_secs, s.json)
            }
            Err(msg) => {
                eprintln!("offrigd secret-scan: {msg}");
                ExitCode::from(2)
            }
        },
        Some("wait-ready") => match parse_wait_ready_args(&mut args) {
            Ok(w) => supervisor::run_wait_ready(
                w.ready.as_deref(),
                w.failed.as_deref(),
                w.socket.as_deref(),
                w.require_dind,
                w.timeout_secs,
            ),
            Err(msg) => {
                eprintln!("offrigd wait-ready: {msg}");
                ExitCode::from(2)
            }
        },
        Some("git-credential") => {
            let op = args.next();
            git_credential::run_git_credential(op.as_deref())
        }
        Some("--protocol-version") => {
            println!("{PROTOCOL_VERSION}");
            ExitCode::SUCCESS
        }
        Some("--fingerprint") => match compute_self_fingerprint() {
            Ok(fp) => {
                println!("{fp}");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("offrigd --fingerprint: {err}");
                ExitCode::from(1)
            }
        },
        Some("--replace") => {
            let Some(dest) = args.next() else {
                eprintln!("offrigd --replace: missing destination path");
                return ExitCode::from(2);
            };
            if let Some(extra) = args.next() {
                eprintln!("offrigd --replace: unexpected argument `{extra}`");
                return ExitCode::from(2);
            }
            match replace_self(Path::new(&dest)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("offrigd --replace: {err}");
                    ExitCode::from(1)
                }
            }
        }
        Some("--version" | "-V") => {
            println!("offrigd {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Some("--help" | "-h") => {
            println!("offrigd {}", env!("CARGO_PKG_VERSION"));
            println!();
            println!("Usage:");
            println!(
                "  offrigd worker [--workspace <dir>] [--state-dir <dir>] [--runtime-dir <dir>]"
            );
            println!(
                "  offrigd supervisor [--background] [--dind | --host-docker --upstream-socket <path>] [--runtime-dir <dir>] [--idle-minutes <n>] [--hold-cap-minutes <n>] [--socket-user <spec>]"
            );
            println!(
                "  offrigd probe-supervisor --socket <path> [--require-dind] [--json] [--timeout-secs <n>]"
            );
            println!(
                "  offrigd secret-scan --socket <path> [--force-full] [--timeout-secs <n>] [--json]"
            );
            println!(
                "  offrigd wait-ready [--socket <path> [--require-dind]] [--ready <path> --failed <path>] [--timeout-secs <n>]"
            );
            println!("  offrigd git-credential <get|store|erase>");
            println!("  offrigd --protocol-version");
            println!("  offrigd --fingerprint");
            println!("  offrigd --replace <dest>");
            println!("  offrigd --version");
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("offrigd: unknown argument `{other}` (run `offrigd --help`)");
            ExitCode::from(2)
        }
        None => {
            eprintln!("offrigd: missing subcommand (run `offrigd --help`)");
            ExitCode::from(2)
        }
    }
}

fn parse_supervisor_args(
    args: &mut impl Iterator<Item = String>,
) -> Result<supervisor::SupervisorConfig, String> {
    let mut dind = false;
    let mut host_docker = false;
    let mut background = false;
    let mut upstream_socket: Option<PathBuf> = None;
    let mut listen_socket: Option<PathBuf> = None;
    let mut ready_file: Option<PathBuf> = None;
    let mut failed_file: Option<PathBuf> = None;
    let mut socket_user: Option<String> = None;
    let mut runtime_dir: Option<PathBuf> = None;
    let mut scan_root: PathBuf = PathBuf::from("/");
    let mut idle_minutes: u64 = 0;
    let mut hold_cap_minutes: u64 = 60;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--dind" => dind = true,
            "--host-docker" => host_docker = true,
            "--background" => background = true,
            "--upstream-socket" => {
                let val = args
                    .next()
                    .ok_or_else(|| "missing value for `--upstream-socket`".to_string())?;
                upstream_socket = Some(PathBuf::from(val));
            }
            "--listen-socket" => {
                let val = args
                    .next()
                    .ok_or_else(|| "missing value for `--listen-socket`".to_string())?;
                listen_socket = Some(PathBuf::from(val));
            }
            "--ready-file" => {
                let val = args
                    .next()
                    .ok_or_else(|| "missing value for `--ready-file`".to_string())?;
                ready_file = Some(PathBuf::from(val));
            }
            "--failed-file" => {
                let val = args
                    .next()
                    .ok_or_else(|| "missing value for `--failed-file`".to_string())?;
                failed_file = Some(PathBuf::from(val));
            }
            "--socket-user" => {
                let val = args
                    .next()
                    .ok_or_else(|| "missing value for `--socket-user`".to_string())?;
                socket_user = Some(val);
            }
            "--runtime-dir" => {
                let val = args
                    .next()
                    .ok_or_else(|| "missing value for `--runtime-dir`".to_string())?;
                runtime_dir = Some(PathBuf::from(val));
            }
            "--scan-root" => {
                let val = args
                    .next()
                    .ok_or_else(|| "missing value for `--scan-root`".to_string())?;
                scan_root = PathBuf::from(val);
            }
            "--idle-minutes" => {
                let val = args
                    .next()
                    .ok_or_else(|| "missing value for `--idle-minutes`".to_string())?;
                idle_minutes = val
                    .parse::<u64>()
                    .map_err(|_| format!("invalid `--idle-minutes` value `{val}`"))?;
            }
            "--hold-cap-minutes" => {
                let val = args
                    .next()
                    .ok_or_else(|| "missing value for `--hold-cap-minutes`".to_string())?;
                hold_cap_minutes = val
                    .parse::<u64>()
                    .map_err(|_| format!("invalid `--hold-cap-minutes` value `{val}`"))?;
            }
            other => return Err(format!("unexpected argument `{other}`")),
        }
    }

    if dind && host_docker {
        return Err("`--dind` and `--host-docker` are mutually exclusive".to_string());
    }
    let mode = if dind {
        if upstream_socket.is_some() {
            return Err("`--upstream-socket` is only valid with `--host-docker`".to_string());
        }
        supervisor::SupervisorMode::Dind {
            listen_socket: listen_socket
                .unwrap_or_else(|| PathBuf::from(supervisor::DEFAULT_DOCKER_SOCKET)),
            ready_file: ready_file.unwrap_or_else(|| PathBuf::from(supervisor::DEFAULT_DIND_READY)),
            failed_file: failed_file
                .unwrap_or_else(|| PathBuf::from(supervisor::DEFAULT_DIND_FAILED)),
            socket_user: socket_user.clone(),
        }
    } else if host_docker {
        let upstream = upstream_socket
            .ok_or_else(|| "`--host-docker` requires `--upstream-socket <path>`".to_string())?;
        supervisor::SupervisorMode::HostDocker {
            upstream_socket: upstream,
            listen_socket: listen_socket
                .unwrap_or_else(|| PathBuf::from(supervisor::DEFAULT_DOCKER_SOCKET)),
            ready_file: ready_file
                .unwrap_or_else(|| PathBuf::from(supervisor::DEFAULT_HOST_DOCKER_READY)),
            failed_file: failed_file
                .unwrap_or_else(|| PathBuf::from(supervisor::DEFAULT_HOST_DOCKER_FAILED)),
            socket_user: socket_user.clone(),
        }
    } else {
        if upstream_socket.is_some()
            || listen_socket.is_some()
            || ready_file.is_some()
            || failed_file.is_some()
        {
            return Err("socket flags require `--dind` or `--host-docker`".to_string());
        }
        supervisor::SupervisorMode::Basic
    };

    Ok(supervisor::SupervisorConfig {
        mode,
        background,
        runtime_dir,
        scan_root,
        socket_user,
        initial_policy: supervisor::default_supervisor_policy(idle_minutes, hold_cap_minutes),
    })
}

struct ProbeSupervisorArgs {
    socket: PathBuf,
    require_dind: bool,
    json: bool,
    timeout_secs: u64,
}

fn parse_probe_supervisor_args(
    args: &mut impl Iterator<Item = String>,
) -> Result<ProbeSupervisorArgs, String> {
    let mut socket: Option<PathBuf> = None;
    let mut require_dind = false;
    let mut json = false;
    let mut timeout_secs: u64 = 2;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--socket" => {
                let val = args
                    .next()
                    .ok_or_else(|| "missing value for `--socket`".to_string())?;
                socket = Some(PathBuf::from(val));
            }
            "--require-dind" => require_dind = true,
            "--json" => json = true,
            "--timeout-secs" => {
                let val = args
                    .next()
                    .ok_or_else(|| "missing value for `--timeout-secs`".to_string())?;
                timeout_secs = val
                    .parse::<u64>()
                    .ok()
                    .filter(|&v| v > 0)
                    .ok_or_else(|| format!("invalid `--timeout-secs` value `{val}`"))?;
            }
            other => return Err(format!("unexpected argument `{other}`")),
        }
    }
    let socket = socket.ok_or_else(|| "missing required `--socket <path>`".to_string())?;
    Ok(ProbeSupervisorArgs {
        socket,
        require_dind,
        json,
        timeout_secs,
    })
}

struct SecretScanCliArgs {
    socket: PathBuf,
    force_full: bool,
    timeout_secs: u64,
    json: bool,
}

fn parse_secret_scan_args(
    args: &mut impl Iterator<Item = String>,
) -> Result<SecretScanCliArgs, String> {
    let mut socket: Option<PathBuf> = None;
    let mut force_full = false;
    let mut timeout_secs: u64 = 30;
    let mut json = false;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--socket" => {
                let val = args
                    .next()
                    .ok_or_else(|| "missing value for `--socket`".to_string())?;
                socket = Some(PathBuf::from(val));
            }
            "--force-full" => force_full = true,
            "--json" => json = true,
            "--timeout-secs" => {
                let val = args
                    .next()
                    .ok_or_else(|| "missing value for `--timeout-secs`".to_string())?;
                timeout_secs = val
                    .parse::<u64>()
                    .ok()
                    .filter(|&v| v > 0)
                    .ok_or_else(|| format!("invalid `--timeout-secs` value `{val}`"))?;
            }
            other => return Err(format!("unexpected argument `{other}`")),
        }
    }
    let socket = socket.ok_or_else(|| "missing required `--socket <path>`".to_string())?;
    Ok(SecretScanCliArgs {
        socket,
        force_full,
        timeout_secs,
        json,
    })
}

struct WaitReadyArgs {
    ready: Option<PathBuf>,
    failed: Option<PathBuf>,
    socket: Option<PathBuf>,
    require_dind: bool,
    timeout_secs: u64,
}

fn parse_wait_ready_args(args: &mut impl Iterator<Item = String>) -> Result<WaitReadyArgs, String> {
    let mut ready: Option<PathBuf> = None;
    let mut failed: Option<PathBuf> = None;
    let mut socket: Option<PathBuf> = None;
    let mut require_dind = false;
    let mut timeout_secs: u64 = 30;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--ready" => {
                let val = args
                    .next()
                    .ok_or_else(|| "missing value for `--ready`".to_string())?;
                ready = Some(PathBuf::from(val));
            }
            "--failed" => {
                let val = args
                    .next()
                    .ok_or_else(|| "missing value for `--failed`".to_string())?;
                failed = Some(PathBuf::from(val));
            }
            "--socket" => {
                let val = args
                    .next()
                    .ok_or_else(|| "missing value for `--socket`".to_string())?;
                socket = Some(PathBuf::from(val));
            }
            "--require-dind" => require_dind = true,
            "--timeout-secs" => {
                let val = args
                    .next()
                    .ok_or_else(|| "missing value for `--timeout-secs`".to_string())?;
                timeout_secs = val
                    .parse::<u64>()
                    .map_err(|_| format!("invalid `--timeout-secs` value `{val}`"))?;
            }
            other => return Err(format!("unexpected argument `{other}`")),
        }
    }

    if socket.is_none() && (ready.is_none() || failed.is_none()) {
        return Err(
            "requires either `--socket <path>` or `--ready <path> --failed <path>`".to_string(),
        );
    }
    Ok(WaitReadyArgs {
        ready,
        failed,
        socket,
        require_dind,
        timeout_secs,
    })
}

fn compute_self_fingerprint() -> Result<String, String> {
    let exe = std::env::current_exe().map_err(|err| format!("failed to locate self: {err}"))?;
    let mut file =
        File::open(&exe).map_err(|err| format!("failed to open `{}`: {err}", exe.display()))?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|err| format!("failed reading `{}`: {err}", exe.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(format!("{PROTOCOL_VERSION}:{}", hasher.finalize().to_hex()))
}

fn replace_self(dest: &Path) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|err| format!("failed to locate self: {err}"))?;
    fs::set_permissions(&exe, fs::Permissions::from_mode(0o755))
        .map_err(|err| format!("failed setting mode on `{}`: {err}", exe.display()))?;
    fs::rename(&exe, dest).map_err(|err| {
        format!(
            "failed atomically renaming `{}` -> `{}`: {err}",
            exe.display(),
            dest.display()
        )
    })?;
    Ok(())
}

const MAX_PANIC_MSG_BYTES: usize = 256;

fn install_panic_hook() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let loc = info.location().map(|l| (l.file(), l.line(), l.column()));
        let msg = if let Some(s) = info.payload().downcast_ref::<&str>() {
            *s
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.as_str()
        } else {
            "<non-string panic payload>"
        };
        let line = format_offrigd_panic_marker(loc, msg);
        eprintln!("{line}");
        default_hook(info);
    }));
}

fn format_offrigd_panic_marker(location: Option<(&str, u32, u32)>, raw_msg: &str) -> String {
    let loc_str = match location {
        Some((file, line, col)) => {
            let clean_file: String = file
                .chars()
                .filter(|c| !c.is_control() && !c.is_whitespace())
                .collect();
            let file_part = if clean_file.is_empty() {
                "unknown"
            } else {
                clean_file.as_str()
            };
            format!("{file_part}:{line}:{col}")
        }
        None => "unknown:0:0".to_string(),
    };
    let mut sanitized = String::with_capacity(raw_msg.len().min(MAX_PANIC_MSG_BYTES));
    let mut prev_space = false;
    for ch in raw_msg.chars() {
        let out_ch = if ch.is_control() || ch.is_whitespace() {
            ' '
        } else {
            ch
        };
        if out_ch == ' ' {
            if prev_space || sanitized.is_empty() {
                continue;
            }
            prev_space = true;
        } else {
            prev_space = false;
        }
        if sanitized.len() + out_ch.len_utf8() > MAX_PANIC_MSG_BYTES {
            break;
        }
        sanitized.push(out_ch);
    }
    let trimmed = sanitized.trim_end();
    format!("OFFRIGD_PANIC location={loc_str} msg={trimmed}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_offrigd_panic_marker_single_line_and_bounded() {
        let marker = format_offrigd_panic_marker(
            Some(("/src/crates/offrigd/src/worker.rs", 142, 9)),
            "unexpected EOF\n\twhile reading frame",
        );
        assert_eq!(
            marker,
            "OFFRIGD_PANIC location=/src/crates/offrigd/src/worker.rs:142:9 msg=unexpected EOF while reading frame"
        );

        let unknown = format_offrigd_panic_marker(None, "");
        assert_eq!(unknown, "OFFRIGD_PANIC location=unknown:0:0 msg=");

        // Multi-byte UTF-8 truncation respects char boundaries and 256B cap.
        let long_utf8 = "🔥".repeat(100);
        let bounded = format_offrigd_panic_marker(Some(("/src/a.rs", 1, 1)), &long_utf8);
        let msg_part = bounded.split_once(" msg=").unwrap().1;
        assert!(msg_part.len() <= MAX_PANIC_MSG_BYTES);
        assert!(msg_part.len() == 256);
    }
}
