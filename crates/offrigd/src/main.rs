mod supervisor;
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
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("worker") => {
            let mut workspace: Option<PathBuf> = None;
            let mut state_dir: Option<PathBuf> = None;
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
            match rt.block_on(worker::run_stdio_worker(workspace, state_dir)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("offrigd worker: {err}");
                    ExitCode::from(1)
                }
            }
        }
        Some("supervisor") => match parse_supervisor_args(&mut args) {
            Ok(mode) => supervisor::run_supervisor(mode),
            Err(msg) => {
                eprintln!("offrigd supervisor: {msg}");
                ExitCode::from(2)
            }
        },
        Some("wait-ready") => match parse_wait_ready_args(&mut args) {
            Ok((ready, failed, timeout_secs)) => {
                supervisor::run_wait_ready(&ready, &failed, timeout_secs)
            }
            Err(msg) => {
                eprintln!("offrigd wait-ready: {msg}");
                ExitCode::from(2)
            }
        },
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
            println!("  offrigd worker [--workspace <dir>] [--state-dir <dir>]");
            println!(
                "  offrigd supervisor [--dind | --host-docker --upstream-socket <path>] [--socket-user <spec>]"
            );
            println!("  offrigd wait-ready --ready <path> --failed <path> [--timeout-secs <n>]");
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
) -> Result<supervisor::SupervisorMode, String> {
    let mut dind = false;
    let mut host_docker = false;
    let mut upstream_socket: Option<PathBuf> = None;
    let mut listen_socket: Option<PathBuf> = None;
    let mut ready_file: Option<PathBuf> = None;
    let mut failed_file: Option<PathBuf> = None;
    let mut socket_user: Option<String> = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--dind" => dind = true,
            "--host-docker" => host_docker = true,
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
            other => return Err(format!("unexpected argument `{other}`")),
        }
    }

    if dind && host_docker {
        return Err("`--dind` and `--host-docker` are mutually exclusive".to_string());
    }
    if dind {
        if upstream_socket.is_some() {
            return Err("`--upstream-socket` is only valid with `--host-docker`".to_string());
        }
        Ok(supervisor::SupervisorMode::Dind {
            listen_socket: listen_socket
                .unwrap_or_else(|| PathBuf::from(supervisor::DEFAULT_DOCKER_SOCKET)),
            ready_file: ready_file.unwrap_or_else(|| PathBuf::from(supervisor::DEFAULT_DIND_READY)),
            failed_file: failed_file
                .unwrap_or_else(|| PathBuf::from(supervisor::DEFAULT_DIND_FAILED)),
            socket_user,
        })
    } else if host_docker {
        let upstream = upstream_socket
            .ok_or_else(|| "`--host-docker` requires `--upstream-socket <path>`".to_string())?;
        Ok(supervisor::SupervisorMode::HostDocker {
            upstream_socket: upstream,
            listen_socket: listen_socket
                .unwrap_or_else(|| PathBuf::from(supervisor::DEFAULT_DOCKER_SOCKET)),
            ready_file: ready_file
                .unwrap_or_else(|| PathBuf::from(supervisor::DEFAULT_HOST_DOCKER_READY)),
            failed_file: failed_file
                .unwrap_or_else(|| PathBuf::from(supervisor::DEFAULT_HOST_DOCKER_FAILED)),
            socket_user,
        })
    } else {
        if upstream_socket.is_some()
            || listen_socket.is_some()
            || ready_file.is_some()
            || failed_file.is_some()
            || socket_user.is_some()
        {
            return Err("socket flags require `--dind` or `--host-docker`".to_string());
        }
        Ok(supervisor::SupervisorMode::Basic)
    }
}

fn parse_wait_ready_args(
    args: &mut impl Iterator<Item = String>,
) -> Result<(PathBuf, PathBuf, u64), String> {
    let mut ready: Option<PathBuf> = None;
    let mut failed: Option<PathBuf> = None;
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

    let ready = ready.ok_or_else(|| "missing required `--ready <path>`".to_string())?;
    let failed = failed.ok_or_else(|| "missing required `--failed <path>`".to_string())?;
    Ok((ready, failed, timeout_secs))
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
