use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use offrig_protocol::GitCredentialResponse;
use serde::{Deserialize, Serialize};

pub(crate) const ENV_GIT_CRED_SOCK: &str = "OFFRIG_GIT_CRED_SOCK";
pub(crate) const ENV_RUN_ID: &str = "OFFRIG_RUN_ID";
pub(crate) const ENV_GIT_CRED_NONCE: &str = "OFFRIG_GIT_CRED_NONCE";
pub(crate) const ENV_GIT_CRED_TIMEOUT_SECS: &str = "OFFRIG_GIT_CRED_TIMEOUT_SECS";
pub(crate) const MAX_GIT_CRED_STDIN_BYTES: usize = 16 * 1024;
pub(crate) const DEFAULT_GIT_CRED_TIMEOUT_SECS: u64 = 30;
const MAX_IPC_FRAME_BYTES: usize = 256 * 1024;

/// Local Unix-socket request sent from `offrigd git-credential get` to `offrigd worker`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LocalGitCredRequest {
    pub run_id: u64,
    pub nonce: String,
    pub protocol: String,
    pub host: String,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
}

/// Constant-time byte-slice equality check for per-**Run** nonce validation.
pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Generate a 64-character lowercase hex nonce from `/dev/urandom`.
pub(crate) fn generate_random_nonce() -> io::Result<String> {
    let mut bytes = [0u8; 32];
    let mut f = std::fs::File::open("/dev/urandom")?;
    f.read_exact(&mut bytes)?;
    let mut hex = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

/// Build the 3-entry `GIT_CONFIG_*` and `OFFRIG_GIT_CRED_*` environment variables for a Run.
///
/// Appends to any existing `GIT_CONFIG_COUNT` in `existing_env` (falling back to inherited
/// process env) without touching `~/.gitconfig` or disk.
pub(crate) fn build_git_config_env(
    existing_env: &[(String, String)],
    exe_path: &Path,
    sock_path: &Path,
    run_id: u64,
    nonce: &str,
) -> Vec<(String, String)> {
    let base_count = existing_env
        .iter()
        .rev()
        .find(|(k, _)| k == "GIT_CONFIG_COUNT")
        .map(|(_, v)| v.clone())
        .or_else(|| std::env::var("GIT_CONFIG_COUNT").ok())
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);

    let exe_str = strip_linux_deleted_suffix(&exe_path.to_string_lossy());
    let quoted_exe = sh_single_quote(&exe_str);
    let helper_cmd = format!("!{quoted_exe} git-credential");

    vec![
        ("GIT_CONFIG_COUNT".to_string(), (base_count + 3).to_string()),
        (
            format!("GIT_CONFIG_KEY_{base_count}"),
            "credential.helper".to_string(),
        ),
        (format!("GIT_CONFIG_VALUE_{base_count}"), String::new()),
        (
            format!("GIT_CONFIG_KEY_{}", base_count + 1),
            "credential.helper".to_string(),
        ),
        (format!("GIT_CONFIG_VALUE_{}", base_count + 1), helper_cmd),
        (
            format!("GIT_CONFIG_KEY_{}", base_count + 2),
            "credential.useHttpPath".to_string(),
        ),
        (
            format!("GIT_CONFIG_VALUE_{}", base_count + 2),
            "true".to_string(),
        ),
        (
            ENV_GIT_CRED_SOCK.to_string(),
            sock_path.to_string_lossy().into_owned(),
        ),
        (ENV_RUN_ID.to_string(), run_id.to_string()),
        (ENV_GIT_CRED_NONCE.to_string(), nonce.to_string()),
    ]
}

fn strip_linux_deleted_suffix(raw: &str) -> String {
    raw.strip_suffix(" (deleted)").unwrap_or(raw).to_string()
}

fn sh_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Synchronous std-only entry point for `offrigd git-credential <op>` (no Tokio runtime).
pub(crate) fn run_git_credential(op: Option<&str>) -> ExitCode {
    match op {
        Some("get") => {}
        // `store`, `erase`, and unknown ops are intentionally no-ops (ephemeral credentials).
        Some("store") | Some("erase") | Some(_) | None => return ExitCode::SUCCESS,
    }

    let mut stdin_buf = Vec::new();
    let mut limited = io::stdin().take((MAX_GIT_CRED_STDIN_BYTES + 1) as u64);
    if let Err(err) = limited.read_to_end(&mut stdin_buf) {
        eprintln!("offrigd git-credential: failed reading stdin: {err}");
        return ExitCode::from(1);
    }
    if stdin_buf.len() > MAX_GIT_CRED_STDIN_BYTES {
        eprintln!(
            "offrigd git-credential: max_git_cred_stdin_bytes safety cap exceeded ({} > {MAX_GIT_CRED_STDIN_BYTES}; fixed internal limit)",
            stdin_buf.len()
        );
        return ExitCode::from(1);
    }

    let stdin_text = match std::str::from_utf8(&stdin_buf) {
        Ok(s) => s,
        Err(_) => {
            eprintln!("offrigd git-credential: stdin must be valid UTF-8");
            return ExitCode::from(1);
        }
    };
    let parsed = parse_git_credential_stdin(stdin_text);
    let (Some(protocol), Some(host)) = (parsed.protocol, parsed.host) else {
        // Missing protocol/host => nothing to look up.
        return ExitCode::SUCCESS;
    };

    let Ok(sock_path) = std::env::var(ENV_GIT_CRED_SOCK) else {
        return ExitCode::SUCCESS;
    };
    let Ok(run_id_raw) = std::env::var(ENV_RUN_ID) else {
        eprintln!("offrigd git-credential: missing {ENV_RUN_ID}");
        return ExitCode::from(1);
    };
    let Ok(run_id) = run_id_raw.parse::<u64>() else {
        eprintln!("offrigd git-credential: invalid {ENV_RUN_ID}");
        return ExitCode::from(1);
    };
    let Ok(nonce) = std::env::var(ENV_GIT_CRED_NONCE) else {
        eprintln!("offrigd git-credential: missing {ENV_GIT_CRED_NONCE}");
        return ExitCode::from(1);
    };
    let timeout_secs = std::env::var(ENV_GIT_CRED_TIMEOUT_SECS)
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(DEFAULT_GIT_CRED_TIMEOUT_SECS);

    let req = LocalGitCredRequest {
        run_id,
        nonce,
        protocol,
        host,
        path: parsed.path,
        username: parsed.username,
    };

    match query_worker_git_credential(
        Path::new(&sock_path),
        &req,
        Duration::from_secs(timeout_secs),
    ) {
        Ok(GitCredentialResponse::Found { username, password }) => {
            let mut stdout = io::stdout().lock();
            if writeln!(stdout, "username={username}\npassword={password}\n").is_err() {
                return ExitCode::from(1);
            }
            ExitCode::SUCCESS
        }
        Ok(GitCredentialResponse::NotFound) => ExitCode::SUCCESS,
        Ok(GitCredentialResponse::Error { message }) => {
            eprintln!("offrigd git-credential: {message}");
            ExitCode::from(1)
        }
        Err(msg) => {
            eprintln!("offrigd git-credential: {msg}");
            ExitCode::from(1)
        }
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
struct ParsedGitCredInput {
    protocol: Option<String>,
    host: Option<String>,
    path: Option<String>,
    username: Option<String>,
}

fn parse_git_credential_stdin(input: &str) -> ParsedGitCredInput {
    let mut parsed = ParsedGitCredInput::default();
    for line in input.lines() {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once('=') {
            if v.is_empty() {
                continue;
            }
            match k {
                "protocol" => parsed.protocol = Some(v.to_string()),
                "host" => parsed.host = Some(v.to_string()),
                "path" => parsed.path = Some(v.to_string()),
                "username" => parsed.username = Some(v.to_string()),
                _ => {}
            }
        }
    }
    parsed
}

fn query_worker_git_credential(
    sock_path: &Path,
    req: &LocalGitCredRequest,
    timeout: Duration,
) -> Result<GitCredentialResponse, String> {
    let mut stream = UnixStream::connect(sock_path)
        .map_err(|err| format!("failed connecting to worker git-credential socket: {err}"))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let payload = rmp_serde::to_vec_named(req)
        .map_err(|err| format!("failed encoding git-credential request: {err}"))?;
    let len = u32::try_from(payload.len())
        .map_err(|_| "git-credential request exceeds frame limit".to_string())?;
    stream
        .write_all(&len.to_be_bytes())
        .and_then(|()| stream.write_all(&payload))
        .and_then(|()| stream.flush())
        .map_err(|err| format!("failed sending git-credential request: {err}"))?;

    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).map_err(|err| {
        if err.kind() == io::ErrorKind::WouldBlock || err.kind() == io::ErrorKind::TimedOut {
            format!(
                "git_credential_timeout exceeded after {}s (raise via `{ENV_GIT_CRED_TIMEOUT_SECS}`)",
                timeout.as_secs()
            )
        } else {
            format!("failed reading git-credential response: {err}")
        }
    })?;
    let resp_len = u32::from_be_bytes(len_buf) as usize;
    if resp_len > MAX_IPC_FRAME_BYTES {
        return Err(format!(
            "max_git_cred_frame_bytes safety cap exceeded ({resp_len} > {MAX_IPC_FRAME_BYTES}; fixed internal limit)"
        ));
    }
    let mut resp_buf = vec![0u8; resp_len];
    stream
        .read_exact(&mut resp_buf)
        .map_err(|err| format!("failed reading git-credential response body: {err}"))?;
    let resp: GitCredentialResponse = rmp_serde::from_slice(&resp_buf)
        .map_err(|err| format!("failed decoding git-credential response: {err}"))?;
    resp.validate()
        .map_err(|err| format!("invalid git-credential response: {err}"))?;
    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_three_entry_git_config_env_appending_and_quoting_spaces_and_deleted_suffix() {
        let existing = vec![("GIT_CONFIG_COUNT".to_string(), "2".to_string())];
        let env = build_git_config_env(
            &existing,
            Path::new("/opt/my dir/o'clock/offrigd (deleted)"),
            Path::new("/run/offrig/git-cred-1.sock"),
            42,
            "abcdef",
        );
        let map: std::collections::HashMap<_, _> = env.into_iter().collect();
        assert_eq!(map.get("GIT_CONFIG_COUNT").map(String::as_str), Some("5"));
        assert_eq!(
            map.get("GIT_CONFIG_KEY_2").map(String::as_str),
            Some("credential.helper")
        );
        assert_eq!(map.get("GIT_CONFIG_VALUE_2").map(String::as_str), Some(""));
        assert_eq!(
            map.get("GIT_CONFIG_KEY_3").map(String::as_str),
            Some("credential.helper")
        );
        assert_eq!(
            map.get("GIT_CONFIG_VALUE_3").map(String::as_str),
            Some("!'/opt/my dir/o'\\''clock/offrigd' git-credential")
        );
        assert_eq!(
            map.get("GIT_CONFIG_KEY_4").map(String::as_str),
            Some("credential.useHttpPath")
        );
        assert_eq!(
            map.get("GIT_CONFIG_VALUE_4").map(String::as_str),
            Some("true")
        );
        assert_eq!(map.get(ENV_RUN_ID).map(String::as_str), Some("42"));
        assert_eq!(
            map.get(ENV_GIT_CRED_NONCE).map(String::as_str),
            Some("abcdef")
        );
    }

    #[test]
    fn parses_git_credential_stdin_and_constant_time_eq() {
        let parsed = parse_git_credential_stdin(
            "protocol=https\nhost=github.com\npath=org/repo.git\nusername=octocat\n\nignored=1\n",
        );
        assert_eq!(parsed.protocol.as_deref(), Some("https"));
        assert_eq!(parsed.host.as_deref(), Some("github.com"));
        assert_eq!(parsed.path.as_deref(), Some("org/repo.git"));
        assert_eq!(parsed.username.as_deref(), Some("octocat"));

        assert!(constant_time_eq(b"secret-nonce", b"secret-nonce"));
        assert!(!constant_time_eq(b"secret-nonce", b"secret-noncf"));
        assert!(!constant_time_eq(b"short", b"longer"));
    }
}
