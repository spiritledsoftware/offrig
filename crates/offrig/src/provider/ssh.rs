//! OpenSSH `-W <socket>` `DockerTransport` (`ADR-0003`) supporting Docker and
//! Podman hosts with zero host-side `offrig` daemon.

use std::collections::VecDeque;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use bollard::{API_DEFAULT_VERSION, Docker};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixListener;
use tokio::process::Command;
use tokio::sync::{OnceCell, watch};
use tokio::task::JoinHandle;

use crate::config::DEFAULT_SSH_DOCKER_SOCKET;
use crate::provider::{DockerTransport, ProviderError};

/// Environment variable overriding the `ssh` binary path (useful for tests or custom OpenSSH).
pub const ENV_OFFRIG_SSH_BIN: &str = "OFFRIG_SSH_BIN";
/// Environment variable overriding the `ssh-keygen` binary path (used by `BoatProvider`).
pub const ENV_OFFRIG_SSH_KEYGEN_BIN: &str = "OFFRIG_SSH_KEYGEN_BIN";
const SSH_STDERR_RING_LIMIT: usize = 4 * 1024;
const MAX_XDG_DIR_BYTES: usize = 40;
const CONTROL_PERSIST_SECS: u64 = 600;
const SERVER_ALIVE_INTERVAL_SECS: u64 = 15;
const SERVER_ALIVE_COUNT_MAX: u64 = 3;

static BRIDGE_NONCE: AtomicU64 = AtomicU64::new(1);

/// Resolve the SSH probe / connect timeout, honoring `OFFRIG_DOCKER_TIMEOUT_SECS`
/// (defaulting to `15s` for remote SSH Rigs).
pub fn ssh_probe_timeout() -> Result<Duration, ProviderError> {
    let secs = crate::provider::docker::parse_optional_timeout_env(
        crate::provider::docker::ENV_DOCKER_TIMEOUT_SECS,
    )?
    .unwrap_or(15);
    Ok(Duration::from_secs(secs))
}

/// Resolve the `ssh` binary to invoke (`OFFRIG_SSH_BIN` if non-empty, otherwise `"ssh"`).
pub fn resolve_ssh_bin() -> String {
    std::env::var(ENV_OFFRIG_SSH_BIN)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "ssh".to_string())
}

/// Resolve the `ssh-keygen` binary to invoke (`OFFRIG_SSH_KEYGEN_BIN` if non-empty,
/// otherwise `"ssh-keygen"`).
pub fn resolve_ssh_keygen_bin() -> String {
    std::env::var(ENV_OFFRIG_SSH_KEYGEN_BIN)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "ssh-keygen".to_string())
}

/// Resolve and verify a short, private (`0700`), user-owned, non-symlink directory for
/// OpenSSH `ControlPath` and local Unix bridge sockets (`sun_path <= 103` bytes on macOS).
pub fn ensure_ssh_socket_dir() -> Result<PathBuf, ProviderError> {
    let uid = rustix::process::getuid().as_raw();
    let dir = resolve_ssh_socket_dir_for(
        uid,
        cfg!(target_os = "linux"),
        std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .as_deref(),
    );

    verify_or_create_private_dir(&dir, uid)?;
    sweep_stale_bridge_sockets(&dir);
    Ok(dir)
}

fn resolve_ssh_socket_dir_for(uid: u32, is_linux: bool, xdg_runtime_dir: Option<&Path>) -> PathBuf {
    if is_linux
        && let Some(xdg) = xdg_runtime_dir
        && xdg.is_absolute()
    {
        let candidate = xdg.join("offrig-ssh");
        if candidate.as_os_str().len() <= MAX_XDG_DIR_BYTES {
            return candidate;
        }
    }
    PathBuf::from(format!("/tmp/offrig-ssh-{uid}"))
}

fn verify_or_create_private_dir(dir: &Path, expected_uid: u32) -> Result<(), ProviderError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(ProviderError::Transport(format!(
                    "refusing to use SSH socket directory `{}` because it is a symlink",
                    dir.display()
                )));
            }
            if !meta.is_dir() {
                return Err(ProviderError::Transport(format!(
                    "SSH socket path `{}` exists and is not a directory",
                    dir.display()
                )));
            }
            if meta.uid() != expected_uid {
                return Err(ProviderError::Transport(format!(
                    "refusing to use SSH socket directory `{}` owned by uid {} (expected {})",
                    dir.display(),
                    meta.uid(),
                    expected_uid
                )));
            }
            if (meta.mode() & 0o777) != 0o700 {
                fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|err| {
                    ProviderError::Transport(format!(
                        "failed setting 0700 permissions on SSH socket directory `{}`: {err}",
                        dir.display()
                    ))
                })?;
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(dir).map_err(|create_err| {
                ProviderError::Transport(format!(
                    "failed creating SSH socket directory `{}`: {create_err}",
                    dir.display()
                ))
            })?;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|perm_err| {
                ProviderError::Transport(format!(
                    "failed setting 0700 permissions on SSH socket directory `{}`: {perm_err}",
                    dir.display()
                ))
            })?;
            // Re-check symlink_metadata after creation to eliminate TOCTOU symlink races.
            let meta = fs::symlink_metadata(dir).map_err(|e| {
                ProviderError::Transport(format!(
                    "failed verifying SSH socket directory `{}`: {e}",
                    dir.display()
                ))
            })?;
            if meta.file_type().is_symlink() || !meta.is_dir() || meta.uid() != expected_uid {
                return Err(ProviderError::Transport(format!(
                    "SSH socket directory `{}` failed ownership/type verification",
                    dir.display()
                )));
            }
            Ok(())
        }
        Err(err) => Err(ProviderError::Transport(format!(
            "failed inspecting SSH socket directory `{}`: {err}",
            dir.display()
        ))),
    }
}

/// Best-effort cleanup of stale `b-<pid>-<nonce>.sock` files left behind by crashed processes.
fn sweep_stale_bridge_sockets(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let my_pid = std::process::id();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Some(rest) = name_str.strip_prefix("b-") else {
            continue;
        };
        let Some((pid_str, _)) = rest.split_once('-') else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        if pid == my_pid || pid == 0 {
            continue;
        }
        if !process_is_alive(pid) {
            let _ = fs::remove_file(entry.path());
        }
    }
}

fn process_is_alive(pid: u32) -> bool {
    let Ok(raw_i32) = i32::try_from(pid) else {
        return true;
    };
    let Some(rpid) = rustix::process::Pid::from_raw(raw_i32) else {
        return false;
    };
    match rustix::process::test_kill_process(rpid) {
        Ok(()) => true,
        Err(rustix::io::Errno::PERM) => true,
        Err(rustix::io::Errno::SRCH) => false,
        Err(_) => true,
    }
}

/// Build the OpenSSH `ControlPath` (`<dir>/cm-%C`), keeping total length well under
/// macOS's 104-byte `sun_path` limit (including OpenSSH's 16-byte atomic bind suffix).
pub fn ssh_control_path(socket_dir: &Path) -> PathBuf {
    socket_dir.join("cm-%C")
}

/// Build the shared OpenSSH base flags used by both `-W` tunnels and one-shot commands.
///
/// Intentionally does NOT pass `-o StrictHostKeyChecking=...` so user `~/.ssh/config`
/// policy is respected safely under `BatchMode=yes`.
fn build_ssh_base_args(control_path: &Path, connect_timeout_secs: u64) -> Vec<String> {
    vec![
        "-T".to_string(),
        "-e".to_string(),
        "none".to_string(),
        "-x".to_string(),
        "-a".to_string(),
        "-o".to_string(),
        "BatchMode=yes".to_string(),
        "-o".to_string(),
        "ClearAllForwardings=yes".to_string(),
        "-o".to_string(),
        format!("ConnectTimeout={}", connect_timeout_secs.max(1)),
        "-o".to_string(),
        format!("ServerAliveInterval={SERVER_ALIVE_INTERVAL_SECS}"),
        "-o".to_string(),
        format!("ServerAliveCountMax={SERVER_ALIVE_COUNT_MAX}"),
        "-o".to_string(),
        "ControlMaster=auto".to_string(),
        "-o".to_string(),
        format!("ControlPersist={CONTROL_PERSIST_SECS}"),
        "-o".to_string(),
        format!("ControlPath={}", control_path.display()),
    ]
}

/// Build the exact OpenSSH arguments for an `-W <remote_socket>` tunnel.
pub fn build_ssh_tunnel_args(
    host: &str,
    remote_socket: &str,
    control_path: &Path,
    connect_timeout_secs: u64,
) -> Vec<String> {
    let mut args = build_ssh_base_args(control_path, connect_timeout_secs);
    args.extend([
        "-W".to_string(),
        remote_socket.to_string(),
        "--".to_string(),
        host.to_string(),
    ]);
    args
}

/// Build OpenSSH arguments for a one-shot remote command sharing the same `ControlMaster`.
pub fn build_ssh_exec_args(
    host: &str,
    control_path: &Path,
    connect_timeout_secs: u64,
    remote_cmd: &str,
) -> Vec<String> {
    let mut args = build_ssh_base_args(control_path, connect_timeout_secs);
    args.extend(["--".to_string(), host.to_string(), remote_cmd.to_string()]);
    args
}

struct BridgeState {
    bridge_path: PathBuf,
    bridge_dev_ino: (u64, u64),
    shutdown_tx: watch::Sender<bool>,
    accept_task: JoinHandle<()>,
}

/// `DockerTransport` bridging `bollard::Docker::connect_with_unix` through a private
/// `0600` local Unix socket that spawns `ssh -W <remote_socket>` per accepted connection.
pub struct SshDockerTransport {
    host: String,
    remote_socket: String,
    ssh_bin: String,
    socket_dir_override: Option<PathBuf>,
    connect_timeout_secs: u64,
    stderr_ring: Arc<Mutex<VecDeque<u8>>>,
    bridge: OnceCell<BridgeState>,
}

impl SshDockerTransport {
    pub fn new(host: impl Into<String>, remote_socket: Option<String>) -> Self {
        Self::with_ssh_bin(host, remote_socket, resolve_ssh_bin(), None)
    }

    /// Construct with an explicit `ssh` binary path and optional socket directory override
    /// (for deterministic unit tests).
    pub fn with_ssh_bin(
        host: impl Into<String>,
        remote_socket: Option<String>,
        ssh_bin: impl Into<String>,
        socket_dir_override: Option<PathBuf>,
    ) -> Self {
        let connect_timeout_secs = ssh_probe_timeout().map(|d| d.as_secs()).unwrap_or(15);
        Self {
            host: host.into(),
            remote_socket: remote_socket.unwrap_or_else(|| DEFAULT_SSH_DOCKER_SOCKET.to_string()),
            ssh_bin: ssh_bin.into(),
            socket_dir_override,
            connect_timeout_secs,
            stderr_ring: Arc::new(Mutex::new(VecDeque::new())),
            bridge: OnceCell::new(),
        }
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn remote_socket(&self) -> &str {
        &self.remote_socket
    }

    /// Return the local bridge Unix socket path once started (useful in tests).
    pub fn active_bridge_path(&self) -> Option<&Path> {
        self.bridge.get().map(|b| b.bridge_path.as_path())
    }

    async fn ensure_bridge(&self) -> Result<&BridgeState, ProviderError> {
        self.bridge
            .get_or_try_init(|| async {
                let socket_dir = match &self.socket_dir_override {
                    Some(dir) => {
                        let uid = rustix::process::getuid().as_raw();
                        verify_or_create_private_dir(dir, uid)?;
                        dir.clone()
                    }
                    None => ensure_ssh_socket_dir()?,
                };

                let control_path = ssh_control_path(&socket_dir);
                let nonce = BRIDGE_NONCE.fetch_add(1, Ordering::Relaxed);
                let bridge_path = socket_dir.join(format!("b-{}-{nonce}.sock", std::process::id()));
                let _ = fs::remove_file(&bridge_path);

                let listener = UnixListener::bind(&bridge_path).map_err(|err| {
                    ProviderError::Transport(format!(
                        "failed binding SSH bridge socket `{}`: {err}",
                        bridge_path.display()
                    ))
                })?;

                fs::set_permissions(&bridge_path, fs::Permissions::from_mode(0o600)).map_err(
                    |err| {
                        let _ = fs::remove_file(&bridge_path);
                        ProviderError::Transport(format!(
                            "failed setting 0600 permissions on SSH bridge socket `{}`: {err}",
                            bridge_path.display()
                        ))
                    },
                )?;

                let meta = fs::symlink_metadata(&bridge_path).map_err(|err| {
                    let _ = fs::remove_file(&bridge_path);
                    ProviderError::Transport(format!(
                        "failed reading metadata for SSH bridge socket `{}`: {err}",
                        bridge_path.display()
                    ))
                })?;
                let bridge_dev_ino = (meta.dev(), meta.ino());

                let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
                let ssh_bin = self.ssh_bin.clone();
                let host = self.host.clone();
                let remote_socket = self.remote_socket.clone();
                let connect_timeout_secs = self.connect_timeout_secs;
                let stderr_ring = Arc::clone(&self.stderr_ring);

                let accept_task = tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            changed = shutdown_rx.changed() => {
                                if changed.is_err() || *shutdown_rx.borrow() {
                                    break;
                                }
                            }
                            accepted = listener.accept() => {
                                let Ok((stream, _addr)) = accepted else {
                                    break;
                                };
                                let conn_ssh_bin = ssh_bin.clone();
                                let conn_args = build_ssh_tunnel_args(
                                    &host,
                                    &remote_socket,
                                    &control_path,
                                    connect_timeout_secs,
                                );
                                let conn_ring = Arc::clone(&stderr_ring);
                                let conn_shutdown = shutdown_rx.clone();
                                tokio::spawn(async move {
                                    proxy_ssh_connection(
                                        stream,
                                        &conn_ssh_bin,
                                        &conn_args,
                                        conn_ring,
                                        conn_shutdown,
                                    )
                                    .await;
                                });
                            }
                        }
                    }
                });

                Ok(BridgeState {
                    bridge_path,
                    bridge_dev_ino,
                    shutdown_tx,
                    accept_task,
                })
            })
            .await
    }
}

impl Drop for SshDockerTransport {
    fn drop(&mut self) {
        if let Some(state) = self.bridge.take() {
            let _ = state.shutdown_tx.send(true);
            state.accept_task.abort();
            // Only unlink if the path still points to the same (dev, ino) we created.
            if let Ok(meta) = fs::symlink_metadata(&state.bridge_path)
                && (meta.dev(), meta.ino()) == state.bridge_dev_ino
            {
                let _ = fs::remove_file(&state.bridge_path);
            }
        }
    }
}

async fn proxy_ssh_connection(
    mut stream: tokio::net::UnixStream,
    ssh_bin: &str,
    args: &[String],
    stderr_ring: Arc<Mutex<VecDeque<u8>>>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut cmd = Command::new(ssh_bin);
    cmd.args(args)
        .env("OFFRIG_SHIM", "off")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            push_stderr_ring(
                &stderr_ring,
                format!("failed spawning `{ssh_bin}`: {err}\n").as_bytes(),
            );
            return;
        }
    };

    let Some(mut child_stdin) = child.stdin.take() else {
        return;
    };
    let Some(mut child_stdout) = child.stdout.take() else {
        return;
    };
    let child_stderr = child.stderr.take();

    let stderr_task = child_stderr.map(|mut err_pipe| {
        let ring = Arc::clone(&stderr_ring);
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            while let Ok(n) = err_pipe.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                push_stderr_ring(&ring, &buf[..n]);
            }
        })
    });

    let (mut sock_read, mut sock_write) = stream.split();
    let to_ssh = async {
        let res = tokio::io::copy(&mut sock_read, &mut child_stdin).await;
        let _ = child_stdin.shutdown().await;
        res
    };
    let from_ssh = async {
        let res = tokio::io::copy(&mut child_stdout, &mut sock_write).await;
        let _ = sock_write.shutdown().await;
        res
    };

    let pump = async {
        let _ = tokio::join!(to_ssh, from_ssh);
    };

    tokio::select! {
        _ = pump => {}
        _ = shutdown_rx.changed() => {
            let _ = child.kill().await;
        }
    }

    let _ = child.wait().await;
    if let Some(task) = stderr_task {
        let _ = tokio::time::timeout(Duration::from_millis(200), task).await;
    }
}

fn push_stderr_ring(ring: &Mutex<VecDeque<u8>>, bytes: &[u8]) {
    let Ok(mut guard) = ring.lock() else {
        return;
    };
    for &b in bytes {
        if guard.len() >= SSH_STDERR_RING_LIMIT {
            guard.pop_front();
        }
        guard.push_back(b);
    }
}

/// Format captured SSH stderr plus an actionable troubleshooting hint for common failure modes.
pub fn format_ssh_diagnostic(host: &str, remote_socket: &str, raw_stderr: &str) -> Option<String> {
    let trimmed = raw_stderr.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    let hint = if lower.contains("host key verification failed")
        || lower.contains("remote host identification has changed")
    {
        Some(format!(
            "hint: run `ssh {host}` interactively to verify or update the host key in `~/.ssh/known_hosts`"
        ))
    } else if lower.contains("permission denied") || lower.contains("too many authentication") {
        Some(format!(
            "hint: verify SSH key / `ssh-agent` / `~/.ssh/config` authentication for `{host}`"
        ))
    } else if lower.contains("administratively prohibited")
        || lower.contains("open failed")
        || lower.contains("streamlocal")
        || lower.contains("connect_to")
    {
        Some(format!(
            "hint: ensure remote `sshd` enables `AllowStreamLocalForwarding yes` and `{remote_socket}` exists and is accessible by the SSH user"
        ))
    } else if lower.contains("maxsessions") || lower.contains("channel setup") {
        Some(
            "hint: raise `MaxSessions` (e.g. `MaxSessions 32`) in the remote host's `sshd_config`"
                .to_string(),
        )
    } else {
        None
    };

    match hint {
        Some(h) => Some(format!("ssh stderr: {trimmed} ({h})")),
        None => Some(format!("ssh stderr: {trimmed}")),
    }
}

#[async_trait]
impl DockerTransport for SshDockerTransport {
    async fn connect(&self, timeout: Duration) -> Result<Docker, ProviderError> {
        let state = self.ensure_bridge().await?;
        let path_str = state.bridge_path.to_str().ok_or_else(|| {
            ProviderError::Transport(format!(
                "SSH bridge socket path `{}` is not valid UTF-8",
                state.bridge_path.display()
            ))
        })?;
        let secs = timeout.as_secs().max(1);
        Docker::connect_with_unix(path_str, secs, API_DEFAULT_VERSION)
            .map_err(|err| ProviderError::Transport(err.to_string()))
    }

    fn endpoint_description(&self) -> String {
        format!("ssh://{}{}", self.host, self.remote_socket)
    }

    fn is_local(&self) -> bool {
        false
    }

    fn host_docker_socket_path(&self) -> Option<String> {
        Some(self.remote_socket.clone())
    }

    fn last_transport_diagnostic(&self) -> Option<String> {
        let text = {
            let guard = self.stderr_ring.lock().ok()?;
            let bytes: Vec<u8> = guard.iter().copied().collect();
            String::from_utf8_lossy(&bytes).into_owned()
        };
        format_ssh_diagnostic(&self.host, &self.remote_socket, &text)
    }
}

/// Outcome of one-RTT remote Docker/Podman socket discovery over SSH (used by `offrig rig add`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteSocketProbeResult {
    pub accessible: Vec<String>,
    pub noperm: Vec<String>,
}

/// Probe the 4 standard remote Docker/Podman sockets over a single SSH command sharing
/// the `ControlMaster` connection:
/// 1. `/var/run/docker.sock`
/// 2. `$rdir/docker.sock`
/// 3. `$rdir/podman/podman.sock`
/// 4. `/run/podman/podman.sock`
pub async fn probe_remote_ssh_socket_candidates(
    ssh_bin: &str,
    host: &str,
    timeout: Duration,
) -> Result<RemoteSocketProbeResult, ProviderError> {
    let socket_dir = ensure_ssh_socket_dir()?;
    let control_path = ssh_control_path(&socket_dir);
    let script = concat!(
        "rdir=\"${XDG_RUNTIME_DIR:-/run/user/$(id -u)}\"; ",
        "for s in /var/run/docker.sock \"$rdir/docker.sock\" \"$rdir/podman/podman.sock\" /run/podman/podman.sock; do ",
        "if [ -S \"$s\" ]; then ",
        "if [ -r \"$s\" ] && [ -w \"$s\" ]; then printf 'OK:%s\\n' \"$s\"; ",
        "else printf 'NOPERM:%s\\n' \"$s\"; fi; ",
        "fi; ",
        "done"
    );
    let args = build_ssh_exec_args(host, &control_path, timeout.as_secs().max(1), script);
    let out = tokio::time::timeout(
        timeout,
        Command::new(ssh_bin)
            .args(&args)
            .env("OFFRIG_SHIM", "off")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output(),
    )
    .await
    .map_err(|_| ProviderError::Timeout {
        limit: "ssh_probe_timeout",
        timeout_secs: timeout.as_secs(),
        env_var: crate::provider::docker::ENV_DOCKER_TIMEOUT_SECS,
    })?
    .map_err(|err| ProviderError::Transport(format!("failed running `{ssh_bin}`: {err}")))?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let diag = format_ssh_diagnostic(host, DEFAULT_SSH_DOCKER_SOCKET, &stderr)
            .unwrap_or_else(|| format!("exit status {}", out.status));
        return Err(ProviderError::DaemonUnreachable(format!(
            "SSH probe to `{host}` failed: {diag}"
        )));
    }

    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut accessible = Vec::new();
    let mut noperm = Vec::new();
    for line in stdout.lines() {
        let line = line.trim();
        if let Some(path) = line.strip_prefix("OK:") {
            if !path.is_empty() && !accessible.iter().any(|p| p == path) {
                accessible.push(path.to_string());
            }
        } else if let Some(path) = line.strip_prefix("NOPERM:")
            && !path.is_empty()
            && !noperm.iter().any(|p| p == path)
        {
            noperm.push(path.to_string());
        }
    }
    Ok(RemoteSocketProbeResult { accessible, noperm })
}

/// Check that the configured `ssh` binary is executable and return its version string.
pub async fn check_ssh_binary(ssh_bin: &str) -> Result<String, String> {
    let out = Command::new(ssh_bin)
        .arg("-V")
        .env("OFFRIG_SHIM", "off")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .map_err(|err| format!("failed executing `{ssh_bin} -V`: {err}"))?;
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let line = combined
        .lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("")
        .trim()
        .to_string();
    if out.status.success() {
        Ok(if line.is_empty() {
            ssh_bin.to_string()
        } else {
            line
        })
    } else {
        Err(format!("`{ssh_bin} -V` exited with {}: {line}", out.status))
    }
}

/// Check that `ssh-keygen` is executable (`BoatProvider` uses it to lazily generate
/// its isolated ed25519 keypair under `<cache_dir>/boat_id_ed25519`).
pub async fn check_ssh_keygen_binary(keygen_bin: &str) -> Result<String, String> {
    let out = Command::new(keygen_bin)
        .arg("-?")
        .env("OFFRIG_SHIM", "off")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .map_err(|err| format!("failed executing `{keygen_bin}`: {err}"))?;
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if matches!(out.status.code(), Some(126) | Some(127)) {
        return Err(format!(
            "`{keygen_bin}` is not executable (status {})",
            out.status
        ));
    }
    if out.status.success() || combined.to_ascii_lowercase().contains("usage:") {
        Ok(keygen_bin.to_string())
    } else {
        let first = combined
            .lines()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("")
            .trim();
        Err(format!(
            "`{keygen_bin} -?` exited unexpectedly with status {}: {first}",
            out.status
        ))
    }
}

/// Check basic SSH connectivity (`ssh ... -- <host> true`) for `offrig rig doctor`.
pub async fn check_ssh_connectivity(
    ssh_bin: &str,
    host: &str,
    timeout: Duration,
) -> Result<(), String> {
    let socket_dir = ensure_ssh_socket_dir().map_err(|e| e.to_string())?;
    let control_path = ssh_control_path(&socket_dir);
    let args = build_ssh_exec_args(host, &control_path, timeout.as_secs().max(1), "true");
    let out = tokio::time::timeout(
        timeout,
        Command::new(ssh_bin)
            .args(&args)
            .env("OFFRIG_SHIM", "off")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output(),
    )
    .await
    .map_err(|_| {
        format!(
            "ssh_connectivity_timeout exceeded after {}s connecting to `{host}` (raise via {})",
            timeout.as_secs(),
            crate::provider::docker::ENV_DOCKER_TIMEOUT_SECS
        )
    })?
    .map_err(|err| format!("failed executing `{ssh_bin}`: {err}"))?;

    if out.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let diag = format_ssh_diagnostic(host, DEFAULT_SSH_DOCKER_SOCKET, &stderr)
            .unwrap_or_else(|| format!("exit status {}", out.status));
        Err(diag)
    }
}

/// Actively test the OpenSSH `-W <remote_socket>` stream-local tunnel by opening a `-W`
/// child and issuing a minimal `GET /_ping` HTTP/1.0 probe over stdio (`offrig rig doctor`).
pub async fn probe_ssh_socket_tunnel(
    ssh_bin: &str,
    host: &str,
    remote_socket: &str,
    timeout: Duration,
) -> Result<(), String> {
    let socket_dir = ensure_ssh_socket_dir().map_err(|e| e.to_string())?;
    let control_path = ssh_control_path(&socket_dir);
    let args = build_ssh_tunnel_args(host, remote_socket, &control_path, timeout.as_secs().max(1));

    let probe_fut = async {
        let mut child = Command::new(ssh_bin)
            .args(&args)
            .env("OFFRIG_SHIM", "off")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|err| format!("failed spawning `{ssh_bin}`: {err}"))?;

        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin
                .write_all(b"GET /_ping HTTP/1.0\r\nHost: localhost\r\n\r\n")
                .await;
            let _ = stdin.shutdown().await;
        }

        let mut stdout_buf = Vec::new();
        if let Some(mut stdout) = child.stdout.take() {
            let mut chunk = [0u8; 512];
            if let Ok(n) = stdout.read(&mut chunk).await {
                stdout_buf.extend_from_slice(&chunk[..n]);
            }
        }
        let mut stderr_buf = Vec::new();
        if let Some(mut stderr) = child.stderr.take() {
            let _ = tokio::time::timeout(
                Duration::from_millis(250),
                stderr.read_to_end(&mut stderr_buf),
            )
            .await;
        }
        let _ = child.kill().await;
        let _ = child.wait().await;

        let stdout_text = String::from_utf8_lossy(&stdout_buf);
        if stdout_text.starts_with("HTTP/") {
            Ok(())
        } else {
            let stderr_text = String::from_utf8_lossy(&stderr_buf);
            let diag = format_ssh_diagnostic(host, remote_socket, &stderr_text)
                .unwrap_or_else(|| format!("no HTTP response received over `-W {remote_socket}`"));
            Err(diag)
        }
    };

    tokio::time::timeout(timeout, probe_fut)
        .await
        .map_err(|_| {
            format!(
                "ssh_socket_tunnel_timeout exceeded after {}s probing `{remote_socket}` on `{host}` (raise via {})",
                timeout.as_secs(),
                crate::provider::docker::ENV_DOCKER_TIMEOUT_SECS
            )
        })?
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    use tokio::io::{AsyncBufReadExt, BufReader};

    use crate::provider::docker::DockerProvider;
    use crate::provider::{ContainerRuntimeKind, Provider, SnapshotFilter, TargetArch};

    static DIR_SEQ: AtomicU64 = AtomicU64::new(1);

    struct ShortTempDir {
        path: PathBuf,
    }

    impl ShortTempDir {
        fn new(tag: &str) -> Self {
            let n = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            // Keep under /tmp so macOS sun_path (104 bytes) always fits easily.
            let path = PathBuf::from(format!(
                "/tmp/offrig-ssh-t-{tag}-{}-{n}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            Self { path }
        }
    }

    impl Drop for ShortTempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn builds_exact_ssh_tunnel_args_and_macos_safe_control_path() {
        // Worst-case 32-bit UID on macOS.
        let dir = resolve_ssh_socket_dir_for(u32::MAX, false, Some(Path::new("/very/long/xdg")));
        assert_eq!(dir, PathBuf::from(format!("/tmp/offrig-ssh-{}", u32::MAX)));
        let cp = ssh_control_path(&dir);
        let cp_str = cp.to_str().unwrap();
        // Expand %C (40 hex chars) + 17-byte OpenSSH bind suffix must stay <= 103 bytes.
        let expanded_len = cp_str.len() - 2 + 40 + 17;
        assert!(
            expanded_len <= 103,
            "expanded ControlPath len {expanded_len} exceeds macOS sun_path limit"
        );

        // Linux short XDG_RUNTIME_DIR uses it; long XDG_RUNTIME_DIR falls back to /tmp.
        let linux_short = resolve_ssh_socket_dir_for(1000, true, Some(Path::new("/run/user/1000")));
        assert_eq!(linux_short, PathBuf::from("/run/user/1000/offrig-ssh"));
        let linux_long = resolve_ssh_socket_dir_for(
            1000,
            true,
            Some(Path::new("/var/run/very-long-runtime-directory-name")),
        );
        assert_eq!(linux_long, PathBuf::from("/tmp/offrig-ssh-1000"));

        let args = build_ssh_tunnel_args("dev@box", "/run/podman/podman.sock", &cp, 15);
        assert!(args.contains(&"-T".to_string()));
        assert!(args.contains(&"BatchMode=yes".to_string()));
        assert!(args.contains(&"ClearAllForwardings=yes".to_string()));
        assert!(args.contains(&"ControlMaster=auto".to_string()));
        assert!(args.contains(&"ControlPersist=600".to_string()));
        assert!(!args.iter().any(|a| a.contains("StrictHostKeyChecking")));
        let tail = &args[args.len() - 4..];
        assert_eq!(tail, ["-W", "/run/podman/podman.sock", "--", "dev@box"]);
    }

    #[test]
    fn formats_actionable_ssh_diagnostics() {
        let hk = format_ssh_diagnostic(
            "dev@box",
            "/var/run/docker.sock",
            "Host key verification failed.\n",
        )
        .unwrap();
        assert!(hk.contains("ssh dev@box"));

        let perm = format_ssh_diagnostic(
            "dev@box",
            "/var/run/docker.sock",
            "Permission denied (publickey).\n",
        )
        .unwrap();
        assert!(perm.contains("ssh-agent"));

        let fwd = format_ssh_diagnostic(
            "dev@box",
            "/run/podman/podman.sock",
            "channel 0: open failed: administratively prohibited: open failed\n",
        )
        .unwrap();
        assert!(fwd.contains("AllowStreamLocalForwarding"));
        assert!(fwd.contains("/run/podman/podman.sock"));
    }

    /// Spawn a tiny in-process HTTP/1.1 mock Podman daemon over a local Unix socket,
    /// and a stub `ssh` script that speaks `-W <socket>` by forwarding stdio to it.
    #[tokio::test]
    async fn ssh_transport_bridges_podman_negotiation_tags_rootless_and_cleans_up_on_drop() {
        let tmp = ShortTempDir::new("mock");
        let mock_sock = tmp.path.join("podman.sock");
        let args_log = tmp.path.join("ssh-args.log");
        let stub_ssh = tmp.path.join("stub-ssh.sh");

        // Stub ssh script: records args, handles `-W <sock>` via python3 Unix socket relay,
        // and handles one-shot socket probe script.
        let script = format!(
            r#"#!/bin/sh
printf '%s\n' "$@" >> "{args_log}"
prev=""
target_sock=""
for a in "$@"; do
  if [ "$prev" = "-W" ]; then
    target_sock="$a"
    break
  fi
  prev="$a"
done
if [ -n "$target_sock" ]; then
  exec python3 -c '
import os, socket, sys, threading
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.connect(sys.argv[1])
stdin_fd = sys.stdin.fileno()
stdout_fd = sys.stdout.fileno()
def in_to_sock():
    try:
        while True:
            data = os.read(stdin_fd, 65536)
            if not data:
                break
            sock.sendall(data)
    except OSError:
        pass
    finally:
        try:
            sock.shutdown(socket.SHUT_WR)
        except OSError:
            pass
threading.Thread(target=in_to_sock, daemon=True).start()
try:
    while True:
        data = sock.recv(65536)
        if not data:
            break
        view = memoryview(data)
        while view:
            n = os.write(stdout_fd, view)
            if n <= 0:
                break
            view = view[n:]
except OSError:
    pass
finally:
    try:
        sock.close()
    except OSError:
        pass
' "$target_sock"
fi
echo "OK:/run/user/1000/podman/podman.sock"
echo "NOPERM:/var/run/docker.sock"
"#,
            args_log = args_log.display()
        );
        fs::write(&stub_ssh, script).unwrap();
        fs::set_permissions(&stub_ssh, fs::Permissions::from_mode(0o755)).unwrap();

        // Start in-process mock Podman HTTP/1.1 Unix socket server.
        let listener = UnixListener::bind(&mock_sock).unwrap();
        let saw_negotiated_version = Arc::new(AtomicUsize::new(0));
        let saw_clone = Arc::clone(&saw_negotiated_version);
        let server_task = tokio::spawn(async move {
            loop {
                let Ok((mut conn, _)) = listener.accept().await else {
                    break;
                };
                let saw = Arc::clone(&saw_clone);
                tokio::spawn(async move {
                    let (r, mut w) = conn.split();
                    let mut reader = BufReader::new(r);
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    // Drain request headers.
                    loop {
                        let mut hdr = String::new();
                        match reader.read_line(&mut hdr).await {
                            Ok(0) | Err(_) => return,
                            Ok(_) if hdr == "\r\n" || hdr == "\n" => break,
                            Ok(_) => {}
                        }
                    }
                    let path = req_line.split_whitespace().nth(1).unwrap_or("/");
                    if path.ends_with("/version") || path == "/version" {
                        saw.fetch_add(1, Ordering::Relaxed);
                    }
                    let body = if path.ends_with("/version") || path == "/version" {
                        r#"{"Version":"5.2.0","ApiVersion":"1.41","Platform":{"Name":"Podman Engine"}}"#
                    } else if path.ends_with("/info") {
                        r#"{"Architecture":"x86_64","NCPU":8,"MemTotal":17179869184,"SwapLimit":false,"SecurityOptions":["name=seccomp","name=rootless"],"ServerVersion":"5.2.0"}"#
                    } else if path.contains("/images/json") {
                        r#"[{"Id":"sha256:abc","ParentId":"","RepoTags":["localhost/offrig/base:x86_64-1234567890ab"],"RepoDigests":[],"Created":1700000000,"Size":1234,"SharedSize":-1,"Labels":{"dev.offrig.managed":"true","dev.offrig.kind":"base","dev.offrig.env_hash":"1234567890ab","dev.offrig.arch":"x86_64"},"Containers":-1}]"#
                    } else {
                        "{}"
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = w.write_all(resp.as_bytes()).await;
                    let _ = w.flush().await;
                });
            }
        });

        let sock_dir = tmp.path.join("sdir");
        let transport = Arc::new(SshDockerTransport::with_ssh_bin(
            "dev@podbox",
            Some(mock_sock.to_string_lossy().into_owned()),
            stub_ssh.to_string_lossy().into_owned(),
            Some(sock_dir.clone()),
        ));
        let provider =
            DockerProvider::new(Arc::clone(&transport) as Arc<dyn DockerTransport>).unwrap();

        let caps = provider.probe().await.unwrap();
        assert_eq!(caps.arch, TargetArch::X86_64);
        assert_eq!(caps.runtime_kind, ContainerRuntimeKind::Podman);
        assert_eq!(caps.runtime_version.as_deref(), Some("5.2.0"));
        assert_eq!(caps.rootless, Some(true));
        assert!(!caps.supports_dind);
        assert!(caps.supports_host_docker);
        assert!(
            saw_negotiated_version.load(Ordering::Relaxed) >= 1,
            "expected /version negotiation call"
        );
        assert_eq!(
            provider.negotiated_client_version().await.unwrap(),
            bollard::ClientVersion {
                major_version: 1,
                minor_version: 41,
            }
        );

        // Verify Podman `localhost/` prefix stripped from `offrig/` tags.
        let snaps = provider
            .list_snapshots(&SnapshotFilter::default())
            .await
            .unwrap();
        assert_eq!(snaps.len(), 1);
        assert_eq!(snaps[0].tag, "offrig/base:x86_64-1234567890ab");

        // Verify bridge socket is 0600 inside 0700 dir.
        let bridge_path = transport.active_bridge_path().unwrap().to_path_buf();
        let dir_mode = fs::metadata(&sock_dir).unwrap().permissions().mode() & 0o777;
        let sock_mode = fs::metadata(&bridge_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(sock_mode, 0o600);

        // Verify Drop removes the bridge socket.
        drop(provider);
        drop(transport);
        assert!(
            !bridge_path.exists(),
            "bridge socket should be unlinked on Drop"
        );

        // Verify probe_remote_ssh_socket_candidates parses OK and NOPERM lines.
        let probe = probe_remote_ssh_socket_candidates(
            stub_ssh.to_str().unwrap(),
            "dev@podbox",
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert_eq!(probe.accessible, vec!["/run/user/1000/podman/podman.sock"]);
        assert_eq!(probe.noperm, vec!["/var/run/docker.sock"]);

        server_task.abort();
    }
}
