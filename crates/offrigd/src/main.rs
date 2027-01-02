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
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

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
            let mut drop_user: Option<String> = None;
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
                    "--drop-user" => match args.next() {
                        Some(spec) => drop_user = Some(spec),
                        None => {
                            eprintln!("offrigd worker: missing value for `--drop-user`");
                            return ExitCode::from(2);
                        }
                    },
                    other => {
                        eprintln!("offrigd worker: unexpected argument `{other}`");
                        return ExitCode::from(2);
                    }
                }
            }
            if let Some(spec) = drop_user
                && let Err(code) = drop_worker_privileges_and_reexec(
                    &spec,
                    workspace.as_deref(),
                    state_dir.as_deref(),
                    runtime_dir.as_deref(),
                    scan_root.as_deref(),
                )
            {
                return code;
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
            Ok(p) => supervisor::run_probe_supervisor(
                &p.socket,
                p.require_dind,
                p.match_self,
                p.expect_fingerprint.as_deref(),
                p.json,
                p.timeout_secs,
            ),
            Err(msg) => {
                eprintln!("offrigd probe-supervisor: {msg}");
                ExitCode::from(2)
            }
        },
        Some("stop-supervisor") => match parse_stop_supervisor_args(&mut args) {
            Ok(s) => supervisor::run_stop_supervisor(&s.socket, s.if_stale, s.timeout_secs),
            Err(msg) => {
                eprintln!("offrigd stop-supervisor: {msg}");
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
                w.match_self,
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
                "  offrigd worker [--workspace <dir>] [--state-dir <dir>] [--runtime-dir <dir>] [--drop-user <spec>]"
            );
            println!(
                "  offrigd supervisor [--background] [--dind | --host-docker --upstream-socket <path>] [--runtime-dir <dir>] [--idle-minutes <n>] [--hold-cap-minutes <n>] [--socket-user <spec>]"
            );
            println!(
                "  offrigd probe-supervisor --socket <path> [--require-dind] [--match-self] [--expect-fingerprint <fp>] [--json] [--timeout-secs <n>]"
            );
            println!("  offrigd stop-supervisor --socket <path> [--if-stale] [--timeout-secs <n>]");
            println!(
                "  offrigd secret-scan --socket <path> [--force-full] [--timeout-secs <n>] [--json]"
            );
            println!(
                "  offrigd wait-ready [--socket <path> [--require-dind] [--match-self]] [--ready <path> --failed <path>] [--timeout-secs <n>]"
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
    match_self: bool,
    expect_fingerprint: Option<String>,
    json: bool,
    timeout_secs: u64,
}

fn parse_probe_supervisor_args(
    args: &mut impl Iterator<Item = String>,
) -> Result<ProbeSupervisorArgs, String> {
    let mut socket: Option<PathBuf> = None;
    let mut require_dind = false;
    let mut match_self = false;
    let mut expect_fingerprint: Option<String> = None;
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
            "--match-self" => match_self = true,
            "--expect-fingerprint" => {
                let val = args
                    .next()
                    .ok_or_else(|| "missing value for `--expect-fingerprint`".to_string())?;
                expect_fingerprint = Some(val);
            }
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
        match_self,
        expect_fingerprint,
        json,
        timeout_secs,
    })
}

struct StopSupervisorArgs {
    socket: PathBuf,
    if_stale: bool,
    timeout_secs: u64,
}

fn parse_stop_supervisor_args(
    args: &mut impl Iterator<Item = String>,
) -> Result<StopSupervisorArgs, String> {
    let mut socket: Option<PathBuf> = None;
    let mut if_stale = false;
    let mut timeout_secs: u64 = 10;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--socket" => {
                let val = args
                    .next()
                    .ok_or_else(|| "missing value for `--socket`".to_string())?;
                socket = Some(PathBuf::from(val));
            }
            "--if-stale" => if_stale = true,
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
    Ok(StopSupervisorArgs {
        socket,
        if_stale,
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
    match_self: bool,
    timeout_secs: u64,
}

fn parse_wait_ready_args(args: &mut impl Iterator<Item = String>) -> Result<WaitReadyArgs, String> {
    let mut ready: Option<PathBuf> = None;
    let mut failed: Option<PathBuf> = None;
    let mut socket: Option<PathBuf> = None;
    let mut require_dind = false;
    let mut match_self = false;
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
            "--match-self" => match_self = true,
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
        match_self,
        timeout_secs,
    })
}

fn drop_worker_privileges_and_reexec(
    spec: &str,
    workspace: Option<&Path>,
    state_dir: Option<&Path>,
    runtime_dir: Option<&Path>,
    scan_root: Option<&Path>,
) -> Result<(), ExitCode> {
    let euid = rustix::process::geteuid().as_raw();
    if euid != 0 {
        eprintln!("offrigd worker: `--drop-user` requires root privileges (current euid={euid})");
        return Err(ExitCode::from(2));
    }

    let resolved = match supervisor::resolve_drop_user(spec) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("offrigd worker: failed resolving `--drop-user`: {err}");
            return Err(ExitCode::from(2));
        }
    };

    if resolved.uid == 0 {
        return Ok(());
    }

    let token_dirs: Vec<PathBuf> = if let Some(dir) = runtime_dir {
        vec![dir.to_path_buf()]
    } else {
        vec![
            PathBuf::from(supervisor_ipc::DEFAULT_ROOT_RUNTIME_DIR),
            PathBuf::from(supervisor_ipc::DEFAULT_NONROOT_RUNTIME_DIR),
            PathBuf::from("/tmp/offrig-run-0"),
        ]
    };
    let token = token_dirs.into_iter().find_map(|dir| {
        fs::read_to_string(dir.join(supervisor_ipc::SUPERVISOR_TOKEN_NAME))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    });

    #[cfg(target_os = "linux")]
    let res = drop_supplementary_groups_and_reexec(
        resolved.uid,
        resolved.gid,
        &resolved.supp_gids,
        rustix::thread::set_thread_groups,
        || {
            reexec_dropped_worker(
                &resolved,
                workspace,
                state_dir,
                runtime_dir,
                scan_root,
                token,
            )
        },
    );
    #[cfg(not(target_os = "linux"))]
    let res = reexec_dropped_worker(
        &resolved,
        workspace,
        state_dir,
        runtime_dir,
        scan_root,
        token,
    );

    if let Err(err) = res {
        eprintln!("offrigd worker: {err}");
        return Err(ExitCode::from(1));
    }
    Ok(())
}

#[cfg(any(target_os = "linux", test))]
fn drop_supplementary_groups_and_reexec<E, F, X>(
    uid: u32,
    gid: u32,
    supp_gids: &[u32],
    set_groups: F,
    reexec: X,
) -> Result<(), String>
where
    E: std::fmt::Display,
    F: FnOnce(&[rustix::process::Gid]) -> Result<(), E>,
    X: FnOnce() -> Result<(), String>,
{
    let gids: Vec<rustix::process::Gid> = supp_gids
        .iter()
        .copied()
        .map(rustix::process::Gid::from_raw)
        .collect();
    set_groups(&gids).map_err(|err| {
        format!("failed setting supplementary groups {supp_gids:?} for {uid}:{gid}: {err}")
    })?;
    reexec()
}

fn reexec_dropped_worker(
    resolved: &supervisor::ResolvedDropUser,
    workspace: Option<&Path>,
    state_dir: Option<&Path>,
    runtime_dir: Option<&Path>,
    scan_root: Option<&Path>,
    token: Option<String>,
) -> Result<(), String> {
    let exe = std::env::current_exe()
        .map_err(|err| format!("failed to locate self for `--drop-user`: {err}"))?;

    let mut cmd = Command::new(&exe);
    cmd.arg("worker");
    if let Some(dir) = workspace {
        cmd.arg("--workspace").arg(dir);
    }
    if let Some(dir) = state_dir {
        cmd.arg("--state-dir").arg(dir);
    }
    if let Some(dir) = runtime_dir {
        cmd.arg("--runtime-dir").arg(dir);
    }
    if let Some(dir) = scan_root {
        cmd.arg("--scan-root").arg(dir);
    }
    if let Some(tok) = token {
        cmd.env(supervisor_ipc::ENV_SUPERVISOR_TOKEN, tok);
    }
    if let Some(ref home) = resolved.home
        && !home.is_empty()
    {
        let current_home = std::env::var("HOME").ok();
        if current_home
            .as_deref()
            .is_none_or(|h| h.is_empty() || h == "/root")
        {
            cmd.env("HOME", home);
        }
    }
    cmd.gid(resolved.gid).uid(resolved.uid);

    let err = cmd.exec();
    Err(format!(
        "failed re-execing `{}` as {}:{}: {err}",
        exe.display(),
        resolved.uid,
        resolved.gid
    ))
}

pub(crate) fn compute_self_fingerprint() -> Result<String, String> {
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
    fn drop_supplementary_groups_fails_closed_before_reexec() {
        let mut seen_gids = Vec::new();
        let mut reexec_called = false;
        let err = drop_supplementary_groups_and_reexec(
            1000,
            1000,
            &[1000, 27],
            |gids| {
                seen_gids = gids.iter().map(|g| g.as_raw()).collect();
                Err(rustix::io::Errno::PERM)
            },
            || {
                reexec_called = true;
                Ok(())
            },
        )
        .expect_err("set_groups failure must fail closed");
        assert_eq!(seen_gids, vec![1000, 27]);
        assert!(!reexec_called, "must not re-exec when set_groups fails");
        assert!(err.contains("supplementary groups"), "err={err}");
        assert!(err.contains("1000:1000"), "err={err}");

        // Clearing root's supplementary groups (empty list) must also fail closed on error.
        let mut empty_seen = None;
        let mut empty_reexec = false;
        let err = drop_supplementary_groups_and_reexec(
            1000,
            1000,
            &[],
            |gids| {
                empty_seen = Some(gids.len());
                Err(rustix::io::Errno::PERM)
            },
            || {
                empty_reexec = true;
                Ok(())
            },
        )
        .expect_err("clearing supplementary groups must fail closed on error");
        assert_eq!(empty_seen, Some(0));
        assert!(!empty_reexec);
        assert!(err.contains("supplementary groups []"), "err={err}");

        // When set_groups succeeds, re-exec runs and its result is returned.
        let mut ok_reexec = false;
        let res = drop_supplementary_groups_and_reexec(
            1000,
            1000,
            &[1000],
            |_| Ok::<(), rustix::io::Errno>(()),
            || {
                ok_reexec = true;
                Ok(())
            },
        );
        assert!(res.is_ok());
        assert!(ok_reexec);
    }
}
