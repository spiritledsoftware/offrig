use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command as StdCommand, ExitCode, Stdio};
use std::time::{Duration, Instant};

use rustix::fs::{Gid, Uid, chown};
use rustix::io::Errno;
use rustix::process::{Pid, Signal, WaitOptions, kill_process, wait};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::signal::unix::{SignalKind, signal};

pub(crate) const DEFAULT_DOCKER_SOCKET: &str = "/var/run/docker.sock";
pub(crate) const DEFAULT_DIND_PIDFILE: &str = "/var/run/docker.pid";
pub(crate) const DEFAULT_DIND_LOG: &str = "/var/log/offrig-dockerd.log";
pub(crate) const DEFAULT_DIND_READY: &str = "/run/offrig/dind.ready";
pub(crate) const DEFAULT_DIND_FAILED: &str = "/run/offrig/dind.failed";
pub(crate) const DEFAULT_HOST_DOCKER_READY: &str = "/run/offrig/host-docker.ready";
pub(crate) const DEFAULT_HOST_DOCKER_FAILED: &str = "/run/offrig/host-docker.failed";

const DIND_BOOT_TIMEOUT: Duration = Duration::from_secs(120);
const DIND_RESTART_WINDOW: Duration = Duration::from_secs(60);
const DIND_MAX_RESTARTS_IN_WINDOW: usize = 3;
const DIND_SHUTDOWN_GRACE: Duration = Duration::from_secs(8);

/// Operating mode for PID-1 `offrigd supervisor` (`ADR-0008`, `ADR-0012`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SupervisorMode {
    Basic,
    Dind {
        listen_socket: PathBuf,
        ready_file: PathBuf,
        failed_file: PathBuf,
        socket_user: Option<String>,
    },
    HostDocker {
        upstream_socket: PathBuf,
        listen_socket: PathBuf,
        ready_file: PathBuf,
        failed_file: PathBuf,
        socket_user: Option<String>,
    },
}

/// Minimal PID-1 supervisor for `local`/`ssh` **Sandboxes** (`ADR-0008`, `ADR-0012`).
///
/// Reaps all reparented zombie children (`waitpid(-1, ..., WNOHANG)`) on every
/// `SIGCHLD`, optionally supervises `dockerd` (`--dind`) or bridges the host
/// Docker socket (`--host-docker`), and exits cleanly with code `0` on `SIGTERM`/`SIGINT`.
pub(crate) fn run_supervisor(mode: SupervisorMode) -> ExitCode {
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("offrigd supervisor: failed to start runtime: {err}");
            return ExitCode::from(1);
        }
    };

    rt.block_on(async {
        match mode {
            SupervisorMode::Basic => run_basic_supervisor().await,
            SupervisorMode::HostDocker {
                upstream_socket,
                listen_socket,
                ready_file,
                failed_file,
                socket_user,
            } => {
                run_host_docker_supervisor(
                    &upstream_socket,
                    &listen_socket,
                    &ready_file,
                    &failed_file,
                    socket_user.as_deref(),
                )
                .await
            }
            SupervisorMode::Dind {
                listen_socket,
                ready_file,
                failed_file,
                socket_user,
            } => {
                run_dind_supervisor(
                    &listen_socket,
                    &ready_file,
                    &failed_file,
                    socket_user.as_deref(),
                )
                .await
            }
        }
    })
}

async fn run_basic_supervisor() -> ExitCode {
    let (mut sigchld, mut sigterm, mut sigint) = match install_signals() {
        Ok(s) => s,
        Err(code) => return code,
    };
    reap_zombies();
    loop {
        tokio::select! {
            _ = sigchld.recv() => {
                reap_zombies();
            }
            _ = sigterm.recv() => {
                reap_zombies();
                return ExitCode::SUCCESS;
            }
            _ = sigint.recv() => {
                reap_zombies();
                return ExitCode::SUCCESS;
            }
        }
    }
}

async fn run_host_docker_supervisor(
    upstream_socket: &Path,
    listen_socket: &Path,
    ready_file: &Path,
    failed_file: &Path,
    socket_user: Option<&str>,
) -> ExitCode {
    let (mut sigchld, mut sigterm, mut sigint) = match install_signals() {
        Ok(s) => s,
        Err(code) => return code,
    };

    let _ = fs::remove_file(ready_file);
    let _ = fs::remove_file(failed_file);
    let _ = fs::remove_file(listen_socket);
    ensure_parent_dir(ready_file);
    ensure_parent_dir(failed_file);
    ensure_parent_dir(listen_socket);

    // Probe upstream socket connectivity first so misconfigured/unmounted sockets fail fast.
    if let Err(err) = UnixStream::connect(upstream_socket).await {
        write_marker_file(
            failed_file,
            &format!(
                "failed connecting to upstream host Docker socket `{}`: {err}\n",
                upstream_socket.display()
            ),
        );
        return idle_until_signal(&mut sigchld, &mut sigterm, &mut sigint).await;
    }

    let listener = match UnixListener::bind(listen_socket) {
        Ok(l) => l,
        Err(err) => {
            write_marker_file(
                failed_file,
                &format!(
                    "failed binding host-docker proxy socket `{}`: {err}\n",
                    listen_socket.display()
                ),
            );
            return idle_until_signal(&mut sigchld, &mut sigterm, &mut sigint).await;
        }
    };

    if let Err(err) = apply_socket_ownership_and_mode(listen_socket, socket_user) {
        let _ = fs::remove_file(listen_socket);
        write_marker_file(failed_file, &format!("{err}\n"));
        return idle_until_signal(&mut sigchld, &mut sigterm, &mut sigint).await;
    }

    write_marker_file(ready_file, "ready\n");
    reap_zombies();

    loop {
        tokio::select! {
            accepted = listener.accept() => {
                if let Ok((mut client, _)) = accepted {
                    let upstream_path = upstream_socket.to_path_buf();
                    tokio::spawn(async move {
                        if let Ok(mut upstream) = UnixStream::connect(&upstream_path).await {
                            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                        }
                    });
                }
            }
            _ = sigchld.recv() => {
                reap_zombies();
            }
            _ = sigterm.recv() => {
                break;
            }
            _ = sigint.recv() => {
                break;
            }
        }
    }

    let _ = fs::remove_file(listen_socket);
    let _ = fs::remove_file(ready_file);
    reap_zombies();
    ExitCode::SUCCESS
}

async fn run_dind_supervisor(
    listen_socket: &Path,
    ready_file: &Path,
    failed_file: &Path,
    socket_user: Option<&str>,
) -> ExitCode {
    let (mut sigchld, mut sigterm, mut sigint) = match install_signals() {
        Ok(s) => s,
        Err(code) => return code,
    };

    let _ = fs::remove_file(ready_file);
    let _ = fs::remove_file(failed_file);
    let _ = fs::remove_file(DEFAULT_DIND_PIDFILE);
    let _ = fs::remove_file(listen_socket);
    ensure_parent_dir(ready_file);
    ensure_parent_dir(failed_file);
    ensure_parent_dir(listen_socket);
    ensure_parent_dir(Path::new(DEFAULT_DIND_LOG));

    prepare_cgroup_v2_for_dind();

    let mut dockerd_pid: Option<u32> = match spawn_dockerd(listen_socket, true) {
        Ok(pid) => Some(pid),
        Err(err) => {
            write_marker_file(failed_file, &format!("failed spawning dockerd: {err}\n"));
            return idle_until_signal(&mut sigchld, &mut sigterm, &mut sigint).await;
        }
    };

    // Wait for initial dockerd `/_ping` readiness while still handling SIGCHLD & SIGTERM.
    let boot_deadline = Instant::now() + DIND_BOOT_TIMEOUT;
    let mut ping_tick = tokio::time::interval(Duration::from_millis(100));
    ping_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut initial_ready = false;

    loop {
        tokio::select! {
            _ = ping_tick.tick() => {
                if docker_unix_ping(listen_socket).await {
                    if let Err(err) = apply_socket_ownership_and_mode(listen_socket, socket_user) {
                        write_marker_file(failed_file, &format!("{err}\n"));
                    } else {
                        write_marker_file(ready_file, "ready\n");
                        initial_ready = true;
                    }
                    break;
                }
                if Instant::now() >= boot_deadline {
                    let tail = read_file_tail(Path::new(DEFAULT_DIND_LOG), 2048);
                    write_marker_file(
                        failed_file,
                        &format!(
                            "dind_boot_timeout exceeded after {}s waiting for dockerd at `{}` \
                             (inspect `{DEFAULT_DIND_LOG}` inside the Sandbox)\n{tail}",
                            DIND_BOOT_TIMEOUT.as_secs(),
                            listen_socket.display()
                        ),
                    );
                    break;
                }
            }
            _ = sigchld.recv() => {
                let exited = reap_zombies_with_pids();
                if let Some(dpid) = dockerd_pid
                    && exited.iter().any(|(pid, _)| *pid == dpid)
                {
                    dockerd_pid = None;
                    let tail = read_file_tail(Path::new(DEFAULT_DIND_LOG), 2048);
                    write_marker_file(
                        failed_file,
                        &format!("dockerd exited before becoming ready:\n{tail}"),
                    );
                    break;
                }
            }
            _ = sigterm.recv() => {
                shutdown_dockerd(dockerd_pid).await;
                let _ = fs::remove_file(ready_file);
                return ExitCode::SUCCESS;
            }
            _ = sigint.recv() => {
                shutdown_dockerd(dockerd_pid).await;
                let _ = fs::remove_file(ready_file);
                return ExitCode::SUCCESS;
            }
        }
    }

    let mut restart_times: VecDeque<Instant> = VecDeque::new();
    let mut pending_restart: Option<Instant> = None;
    let mut wait_ping_after_restart = false;
    let mut monitor_tick = tokio::time::interval(Duration::from_millis(200));
    monitor_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            _ = sigchld.recv() => {
                let exited = reap_zombies_with_pids();
                if let Some(dpid) = dockerd_pid
                    && exited.iter().any(|(pid, _)| *pid == dpid)
                {
                    dockerd_pid = None;
                    wait_ping_after_restart = false;
                    if initial_ready {
                        let now = Instant::now();
                        while let Some(&front) = restart_times.front() {
                            if now.duration_since(front) > DIND_RESTART_WINDOW {
                                restart_times.pop_front();
                            } else {
                                break;
                            }
                        }
                        if restart_times.len() < DIND_MAX_RESTARTS_IN_WINDOW {
                            let backoff_secs = 1u64 << restart_times.len();
                            restart_times.push_back(now);
                            pending_restart = Some(now + Duration::from_secs(backoff_secs));
                        } else if let Ok(mut log) = OpenOptions::new()
                            .create(true)
                            .append(true)
                            .open(DEFAULT_DIND_LOG)
                        {
                            use std::io::Write;
                            let _ = writeln!(
                                log,
                                "offrigd supervisor: dind_restart_budget exceeded ({} restarts in {}s); halting automatic dockerd restarts (run `offrig sandbox reset` to recover)",
                                DIND_MAX_RESTARTS_IN_WINDOW,
                                DIND_RESTART_WINDOW.as_secs()
                            );
                        }
                    }
                }
            }
            _ = monitor_tick.tick() => {
                if let Some(when) = pending_restart
                    && Instant::now() >= when
                {
                    pending_restart = None;
                    let _ = fs::remove_file(DEFAULT_DIND_PIDFILE);
                    let _ = fs::remove_file(listen_socket);
                    if let Ok(pid) = spawn_dockerd(listen_socket, false) {
                        dockerd_pid = Some(pid);
                        wait_ping_after_restart = true;
                    }
                }
                if wait_ping_after_restart && docker_unix_ping(listen_socket).await {
                    let _ = apply_socket_ownership_and_mode(listen_socket, socket_user);
                    wait_ping_after_restart = false;
                }
            }
            _ = sigterm.recv() => {
                break;
            }
            _ = sigint.recv() => {
                break;
            }
        }
    }

    shutdown_dockerd(dockerd_pid).await;
    let _ = fs::remove_file(ready_file);
    let _ = fs::remove_file(listen_socket);
    reap_zombies();
    ExitCode::SUCCESS
}

/// 1-RTT readiness helper (`offrigd wait-ready --ready <p> --failed <p> --timeout-secs <n>`).
pub(crate) fn run_wait_ready(ready: &Path, failed: &Path, timeout_secs: u64) -> ExitCode {
    let deadline = Instant::now() + Duration::from_secs(timeout_secs.max(1));
    loop {
        if ready.exists() {
            return ExitCode::SUCCESS;
        }
        if failed.exists() {
            let msg = fs::read_to_string(failed).unwrap_or_default();
            let trimmed = msg.trim();
            if trimmed.is_empty() {
                eprintln!("nested Docker initialization failed");
            } else {
                eprintln!("{trimmed}");
            }
            return ExitCode::from(1);
        }
        if Instant::now() >= deadline {
            eprintln!(
                "docker_ready_timeout exceeded after {}s waiting for `{}` (raise via `OFFRIG_DOCKER_TIMEOUT_SECS`)",
                timeout_secs.max(1),
                ready.display()
            );
            return ExitCode::from(1);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn install_signals() -> Result<
    (
        tokio::signal::unix::Signal,
        tokio::signal::unix::Signal,
        tokio::signal::unix::Signal,
    ),
    ExitCode,
> {
    let sigchld = signal(SignalKind::child()).map_err(|err| {
        eprintln!("offrigd supervisor: failed to listen for SIGCHLD: {err}");
        ExitCode::from(1)
    })?;
    let sigterm = signal(SignalKind::terminate()).map_err(|err| {
        eprintln!("offrigd supervisor: failed to listen for SIGTERM: {err}");
        ExitCode::from(1)
    })?;
    let sigint = signal(SignalKind::interrupt()).map_err(|err| {
        eprintln!("offrigd supervisor: failed to listen for SIGINT: {err}");
        ExitCode::from(1)
    })?;
    Ok((sigchld, sigterm, sigint))
}

async fn idle_until_signal(
    sigchld: &mut tokio::signal::unix::Signal,
    sigterm: &mut tokio::signal::unix::Signal,
    sigint: &mut tokio::signal::unix::Signal,
) -> ExitCode {
    loop {
        tokio::select! {
            _ = sigchld.recv() => { reap_zombies(); }
            _ = sigterm.recv() => { reap_zombies(); return ExitCode::SUCCESS; }
            _ = sigint.recv() => { reap_zombies(); return ExitCode::SUCCESS; }
        }
    }
}

/// Best-effort cgroup v2 init-subtree delegation for nested `dockerd` (`ADR-0012`).
fn prepare_cgroup_v2_for_dind() {
    let controllers_path = Path::new("/sys/fs/cgroup/cgroup.controllers");
    let Ok(controllers) = fs::read_to_string(controllers_path) else {
        return;
    };
    let procs_path = Path::new("/sys/fs/cgroup/cgroup.procs");
    let Ok(procs) = fs::read_to_string(procs_path) else {
        return;
    };
    let init_dir = Path::new("/sys/fs/cgroup/init");
    let _ = fs::create_dir_all(init_dir);
    let init_procs = init_dir.join("cgroup.procs");
    for line in procs.lines() {
        let pid = line.trim();
        if !pid.is_empty() {
            let _ = fs::write(&init_procs, pid);
        }
    }
    let subtree = Path::new("/sys/fs/cgroup/cgroup.subtree_control");
    for ctrl in controllers.split_whitespace() {
        let _ = fs::write(subtree, format!("+{ctrl}"));
    }
}

/// Spawn `dockerd` via `std::process::Command` (intentionally NOT `tokio::process::Child`,
/// which would race with PID-1 `waitpid(-1, WNOHANG)` zombie reaping).
fn spawn_dockerd(listen_socket: &Path, truncate_log: bool) -> Result<u32, String> {
    let log_file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(truncate_log)
        .append(!truncate_log)
        .open(DEFAULT_DIND_LOG)
        .map_err(|err| format!("failed opening `{DEFAULT_DIND_LOG}`: {err}"))?;
    let log_err = log_file
        .try_clone()
        .map_err(|err| format!("failed cloning log fd: {err}"))?;

    let host_arg = format!("--host=unix://{}", listen_socket.display());
    let child = StdCommand::new("dockerd")
        .args([
            host_arg.as_str(),
            "--data-root=/var/lib/docker",
            &format!("--pidfile={DEFAULT_DIND_PIDFILE}"),
            "--exec-opt=native.cgroupdriver=cgroupfs",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(log_err))
        .spawn()
        .map_err(|err| format!("failed launching `dockerd`: {err}"))?;
    Ok(child.id())
}

async fn shutdown_dockerd(dockerd_pid: Option<u32>) {
    let Some(raw_pid) = dockerd_pid else {
        return;
    };
    let Ok(pid_i32) = i32::try_from(raw_pid) else {
        return;
    };
    let Some(pid) = Pid::from_raw(pid_i32) else {
        return;
    };
    let _ = kill_process(pid, Signal::TERM);

    let deadline = Instant::now() + DIND_SHUTDOWN_GRACE;
    while Instant::now() < deadline {
        let exited = reap_zombies_with_pids();
        if exited.iter().any(|(p, _)| *p == raw_pid) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let _ = kill_process(pid, Signal::KILL);
    reap_zombies();
}

async fn docker_unix_ping(socket_path: &Path) -> bool {
    let Ok(stream) =
        tokio::time::timeout(Duration::from_millis(500), UnixStream::connect(socket_path)).await
    else {
        return false;
    };
    let Ok(mut stream) = stream else {
        return false;
    };
    if stream
        .write_all(b"GET /_ping HTTP/1.0\r\nHost: localhost\r\n\r\n")
        .await
        .is_err()
    {
        return false;
    }
    let mut buf = [0u8; 512];
    let Ok(Ok(n)) = tokio::time::timeout(Duration::from_millis(500), stream.read(&mut buf)).await
    else {
        return false;
    };
    let text = String::from_utf8_lossy(&buf[..n]);
    text.contains("200 OK") && text.contains("OK")
}

fn apply_socket_ownership_and_mode(
    socket_path: &Path,
    socket_user: Option<&str>,
) -> Result<(), String> {
    if let Some(spec) = socket_user
        && !spec.trim().is_empty()
    {
        let (uid, gid) = resolve_socket_owner(spec)?;
        chown(
            socket_path,
            Some(Uid::from_raw(uid)),
            Some(Gid::from_raw(gid)),
        )
        .map_err(|err| {
            format!(
                "failed chowning `{}` to {uid}:{gid}: {err}",
                socket_path.display()
            )
        })?;
    }
    fs::set_permissions(socket_path, fs::Permissions::from_mode(0o660)).map_err(|err| {
        format!(
            "failed setting 0660 permissions on `{}`: {err}",
            socket_path.display()
        )
    })?;
    Ok(())
}

/// Pure-Rust `--socket-user` resolver reading `/etc/passwd` and `/etc/group` directly
/// (zero `unsafe`, zero NSS/libc dependency).
pub(crate) fn resolve_socket_owner(spec: &str) -> Result<(u32, u32), String> {
    let passwd = fs::read_to_string("/etc/passwd").unwrap_or_default();
    let group = fs::read_to_string("/etc/group").unwrap_or_default();
    resolve_socket_owner_from_tables(spec, &passwd, &group)
}

pub(crate) fn resolve_socket_owner_from_tables(
    spec: &str,
    passwd_content: &str,
    group_content: &str,
) -> Result<(u32, u32), String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err("empty `--socket-user` specification".to_string());
    }

    let (user_part, group_part) = match trimmed.split_once(':') {
        Some((u, g)) => (u.trim(), Some(g.trim())),
        None => (trimmed, None),
    };

    let (uid, default_gid) = if let Ok(num_uid) = user_part.parse::<u32>() {
        let matched_gid = find_passwd_gid_by_uid(passwd_content, num_uid).unwrap_or(0);
        (num_uid, matched_gid)
    } else {
        find_passwd_uid_gid_by_name(passwd_content, user_part)
            .ok_or_else(|| format!("user `{user_part}` not found in /etc/passwd"))?
    };

    let gid = match group_part {
        None | Some("") => default_gid,
        Some(g) => {
            if let Ok(num_gid) = g.parse::<u32>() {
                num_gid
            } else {
                find_group_gid_by_name(group_content, g)
                    .ok_or_else(|| format!("group `{g}` not found in /etc/group"))?
            }
        }
    };

    Ok((uid, gid))
}

fn parse_passwd_line(line: &str) -> Option<(&str, u32, u32)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let mut fields = line.split(':');
    let uname = fields.next()?;
    let _pw = fields.next()?;
    let uid = fields.next()?.parse::<u32>().ok()?;
    let gid = fields.next()?.parse::<u32>().ok()?;
    Some((uname, uid, gid))
}

fn find_passwd_uid_gid_by_name(passwd: &str, name: &str) -> Option<(u32, u32)> {
    passwd
        .lines()
        .filter_map(parse_passwd_line)
        .find(|(uname, _, _)| *uname == name)
        .map(|(_, uid, gid)| (uid, gid))
}

fn find_passwd_gid_by_uid(passwd: &str, target_uid: u32) -> Option<u32> {
    passwd
        .lines()
        .filter_map(parse_passwd_line)
        .find(|(_, uid, _)| *uid == target_uid)
        .map(|(_, _, gid)| gid)
}

fn find_group_gid_by_name(group: &str, name: &str) -> Option<u32> {
    for line in group.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split(':');
        let gname = fields.next()?;
        let _pw = fields.next()?;
        let gid = fields.next()?.parse::<u32>().ok()?;
        if gname == name {
            return Some(gid);
        }
    }
    None
}

fn ensure_parent_dir(path: &Path) {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
}

fn write_marker_file(path: &Path, content: &str) {
    ensure_parent_dir(path);
    let tmp = path.with_extension("tmp");
    if fs::write(&tmp, content).is_ok() {
        let _ = fs::rename(&tmp, path);
    } else {
        let _ = fs::write(path, content);
    }
}

fn read_file_tail(path: &Path, max_bytes: usize) -> String {
    let Ok(bytes) = fs::read(path) else {
        return String::new();
    };
    let start = bytes.len().saturating_sub(max_bytes);
    String::from_utf8_lossy(&bytes[start..]).into_owned()
}

/// Drain every exited child across all process groups (`pid = -1`).
pub(crate) fn reap_zombies() -> usize {
    reap_zombies_with_pids().len()
}

fn reap_zombies_with_pids() -> Vec<(u32, i32)> {
    let mut reaped = Vec::new();
    loop {
        match wait(WaitOptions::NOHANG) {
            Ok(Some((pid, status))) => {
                let raw_pid = u32::try_from(pid.as_raw_nonzero().get()).unwrap_or(0);
                let code = status.exit_status().unwrap_or(1);
                reaped.push((raw_pid, code));
            }
            Ok(None) | Err(Errno::CHILD) => break,
            Err(Errno::INTR) => continue,
            Err(_) => break,
        }
    }
    reaped
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static DIR_SEQ: AtomicU64 = AtomicU64::new(1);

    struct ShortTempDir {
        path: PathBuf,
    }

    impl ShortTempDir {
        fn new(tag: &str) -> Self {
            let n = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = PathBuf::from(format!("/tmp/offrigd-sup-{tag}-{}-{n}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }
    }

    impl Drop for ShortTempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn parses_socket_user_specs_from_passwd_and_group_tables() {
        let passwd = "\
root:x:0:0:root:/root:/bin/bash
ubuntu:x:1000:1001:Ubuntu:/home/ubuntu:/bin/bash
node:x:1002:1002:Node:/home/node:/bin/sh
";
        let group = "\
root:x:0:
docker:x:999:ubuntu
staff:x:50:
";
        assert_eq!(
            resolve_socket_owner_from_tables("ubuntu", passwd, group).unwrap(),
            (1000, 1001)
        );
        assert_eq!(
            resolve_socket_owner_from_tables("ubuntu:docker", passwd, group).unwrap(),
            (1000, 999)
        );
        assert_eq!(
            resolve_socket_owner_from_tables("1000", passwd, group).unwrap(),
            (1000, 1001)
        );
        assert_eq!(
            resolve_socket_owner_from_tables("1000:staff", passwd, group).unwrap(),
            (1000, 50)
        );
        assert_eq!(
            resolve_socket_owner_from_tables("9999", passwd, group).unwrap(),
            (9999, 0)
        );
        assert_eq!(
            resolve_socket_owner_from_tables("9999:8888", passwd, group).unwrap(),
            (9999, 8888)
        );
        assert!(resolve_socket_owner_from_tables("nonexistent", passwd, group).is_err());
        assert!(resolve_socket_owner_from_tables("ubuntu:nogroup", passwd, group).is_err());
    }

    #[tokio::test]
    async fn host_docker_proxy_forwards_bidirectionally_and_sets_0660() {
        let tmp = ShortTempDir::new("proxy");
        let upstream_sock = tmp.path.join("upstream.sock");
        let listen_sock = tmp.path.join("docker.sock");
        let ready_file = tmp.path.join("host.ready");
        let failed_file = tmp.path.join("host.failed");

        // Echo upstream Unix socket server.
        let upstream_listener = UnixListener::bind(&upstream_sock).unwrap();
        let upstream_task = tokio::spawn(async move {
            loop {
                let Ok((mut conn, _)) = upstream_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    if let Ok(n) = conn.read(&mut buf).await
                        && n > 0
                    {
                        let _ = conn.write_all(b"ECHO:").await;
                        let _ = conn.write_all(&buf[..n]).await;
                    }
                });
            }
        });

        let listener = UnixListener::bind(&listen_sock).unwrap();
        apply_socket_ownership_and_mode(&listen_sock, None).unwrap();
        let mode = fs::metadata(&listen_sock).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o660);
        write_marker_file(&ready_file, "ready\n");
        assert_eq!(
            run_wait_ready(&ready_file, &failed_file, 2),
            ExitCode::SUCCESS
        );

        let up_clone = upstream_sock.clone();
        let proxy_task = tokio::spawn(async move {
            if let Ok((mut client, _)) = listener.accept().await
                && let Ok(mut upstream) = UnixStream::connect(&up_clone).await
            {
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            }
        });

        let mut client = UnixStream::connect(&listen_sock).await.unwrap();
        client.write_all(b"ping-docker").await.unwrap();
        client.shutdown().await.unwrap();
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"ECHO:ping-docker");

        let _ = proxy_task.await;
        upstream_task.abort();
    }
}
