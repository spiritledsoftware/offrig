use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use offrig_protocol::{ErrorCode, ProtocolError};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::consent::*;
use super::events::*;
use super::scrub::*;
use super::sink::*;
use super::spool::*;
use super::state::*;
use super::*;
use crate::cli::TelemetryCommand;
use crate::config::ENV_OFFRIG_CONFIG;
use crate::error::OffrigError;
use crate::provider::ProviderError;
use crate::update::origin::InstallOrigin;

static SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "offrig-telemetry-test-{label}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const TEST_PH_KEY: &str = "phc_test_key_123456";
const TEST_PH_HOST: &str = "https://us.i.posthog.com";
const TEST_SENTRY_DSN: &str = "https://abcdef123456@o12345.ingest.us.sentry.io/987654";

#[test]
fn do_not_track_honors_donottrack_sh_spec() {
    // Truthy / non-empty non-falsy values disable tracking.
    for val in ["1", "true", "TRUE", "yes", "on", "anything", " 1 "] {
        assert!(is_do_not_track(Some(val)), "expected DNT true for `{val}`");
    }
    // Empty, unset, and explicit falsy values do not disable tracking.
    assert!(!is_do_not_track(None));
    for val in ["", "   ", "0", "false", "FALSE", "no", "NO", "off", "OFF"] {
        assert!(
            !is_do_not_track(Some(val)),
            "expected DNT false for `{val}`"
        );
    }
}

#[test]
fn consent_precedence_matrix_is_strict_and_fail_closed() {
    let tmp = TempDir::new("consent-matrix");
    let release_exe = tmp.0.join("local/bin/offrig");
    fs::create_dir_all(release_exe.parent().unwrap()).unwrap();
    fs::write(&release_exe, b"bin").unwrap();

    let dev_exe = tmp.0.join("repo/target/debug/offrig");
    fs::create_dir_all(dev_exe.parent().unwrap()).unwrap();
    fs::write(&dev_exe, b"bin").unwrap();
    fs::write(tmp.0.join("repo/target/CACHEDIR.TAG"), b"Signature").unwrap();

    let state_dir = tmp.0.join("state");
    let cache_dir = tmp.0.join("cache");
    let cfg_path = tmp.0.join("config.toml");
    fs::write(&cfg_path, "").unwrap();

    let base_env = || {
        BTreeMap::from([
            (
                ENV_OFFRIG_CONFIG.to_string(),
                cfg_path.display().to_string(),
            ),
            (ENV_STATE_DIR.to_string(), state_dir.display().to_string()),
            (
                "OFFRIG_CACHE_DIR".to_string(),
                cache_dir.display().to_string(),
            ),
        ])
    };

    fn make_ctx<'a>(
        exe: &'a Path,
        state_dir: &'a Path,
        cache_dir: &'a Path,
        euid_root: bool,
        offline: bool,
    ) -> ConsentContext<'a> {
        ConsentContext {
            raw_exe: exe,
            euid_is_root: euid_root,
            state_dir: Some(state_dir),
            cache_dir: Some(cache_dir),
            offline,
            internal_helper: false,
        }
    }

    // 1. Official release binary with keys defaults to ON.
    let env = base_env();
    let d = evaluate_consent_with_compiled(
        &make_ctx(&release_exe, &state_dir, &cache_dir, false, false),
        Some(TEST_PH_KEY),
        Some(TEST_PH_HOST),
        Some(TEST_SENTRY_DSN),
        |k| env.get(k).cloned(),
    );
    assert!(d.enabled && d.usage_enabled && d.errors_enabled);
    assert_eq!(d.reason, "enabled");

    // 2. Missing compiled keys + no env override -> OFF (`not_configured`).
    let d = evaluate_consent_with_compiled(
        &make_ctx(&release_exe, &state_dir, &cache_dir, false, false),
        None,
        None,
        None,
        |k| env.get(k).cloned(),
    );
    assert!(!d.enabled);
    assert_eq!(d.reason, "not_configured");

    // 3. `doctor --offline` -> OFF.
    let d = evaluate_consent_with_compiled(
        &make_ctx(&release_exe, &state_dir, &cache_dir, false, true),
        Some(TEST_PH_KEY),
        Some(TEST_PH_HOST),
        Some(TEST_SENTRY_DSN),
        |k| env.get(k).cloned(),
    );
    assert!(!d.enabled);
    assert_eq!(d.reason, "offline_command");

    // 4. Sudo boundary (`euid == 0` + `SUDO_USER`) -> OFF.
    let mut sudo_env = base_env();
    sudo_env.insert("SUDO_USER".to_string(), "alice".to_string());
    let d = evaluate_consent_with_compiled(
        &make_ctx(&release_exe, &state_dir, &cache_dir, true, false),
        Some(TEST_PH_KEY),
        Some(TEST_PH_HOST),
        Some(TEST_SENTRY_DSN),
        |k| sudo_env.get(k).cloned(),
    );
    assert!(!d.enabled);
    assert_eq!(d.reason, "sudo_boundary");

    // 5. `DO_NOT_TRACK=1` beats `OFFRIG_TELEMETRY=1`.
    let mut dnt_env = base_env();
    dnt_env.insert(ENV_DO_NOT_TRACK.to_string(), "1".to_string());
    dnt_env.insert(ENV_OFFRIG_TELEMETRY.to_string(), "1".to_string());
    let d = evaluate_consent_with_compiled(
        &make_ctx(&release_exe, &state_dir, &cache_dir, false, false),
        Some(TEST_PH_KEY),
        Some(TEST_PH_HOST),
        Some(TEST_SENTRY_DSN),
        |k| dnt_env.get(k).cloned(),
    );
    assert!(!d.enabled);
    assert_eq!(d.reason, "do_not_track");

    // 6. `DO_NOT_TRACK=0` does NOT disable.
    let mut dnt0 = base_env();
    dnt0.insert(ENV_DO_NOT_TRACK.to_string(), "0".to_string());
    let d = evaluate_consent_with_compiled(
        &make_ctx(&release_exe, &state_dir, &cache_dir, false, false),
        Some(TEST_PH_KEY),
        Some(TEST_PH_HOST),
        Some(TEST_SENTRY_DSN),
        |k| dnt0.get(k).cloned(),
    );
    assert!(d.enabled);

    // 7. `OFFRIG_NO_TELEMETRY=1` beats `OFFRIG_TELEMETRY=1`.
    let mut opt_out = base_env();
    opt_out.insert(ENV_OFFRIG_NO_TELEMETRY.to_string(), "1".to_string());
    opt_out.insert(ENV_OFFRIG_TELEMETRY.to_string(), "1".to_string());
    let d = evaluate_consent_with_compiled(
        &make_ctx(&release_exe, &state_dir, &cache_dir, false, false),
        Some(TEST_PH_KEY),
        Some(TEST_PH_HOST),
        Some(TEST_SENTRY_DSN),
        |k| opt_out.get(k).cloned(),
    );
    assert!(!d.enabled);
    assert_eq!(d.reason, "env_opt_out");

    // 8. Invalid `OFFRIG_TELEMETRY=maybe` fails closed with warning.
    let mut invalid_env = base_env();
    invalid_env.insert(ENV_OFFRIG_TELEMETRY.to_string(), "maybe".to_string());
    let d = evaluate_consent_with_compiled(
        &make_ctx(&release_exe, &state_dir, &cache_dir, false, false),
        Some(TEST_PH_KEY),
        Some(TEST_PH_HOST),
        Some(TEST_SENTRY_DSN),
        |k| invalid_env.get(k).cloned(),
    );
    assert!(!d.enabled);
    assert_eq!(d.reason, "invalid_env");
    assert!(!d.warnings.is_empty());

    // 9. CI env vars disable by default, but `OFFRIG_TELEMETRY=1` overrides CI.
    for ci_var in ["CI", "GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE"] {
        let mut ci_env = base_env();
        ci_env.insert(ci_var.to_string(), "true".to_string());
        let d = evaluate_consent_with_compiled(
            &make_ctx(&release_exe, &state_dir, &cache_dir, false, false),
            Some(TEST_PH_KEY),
            Some(TEST_PH_HOST),
            Some(TEST_SENTRY_DSN),
            |k| ci_env.get(k).cloned(),
        );
        assert!(!d.enabled, "expected CI var {ci_var} to disable");
        assert_eq!(d.reason, "ci_environment");

        ci_env.insert(ENV_OFFRIG_TELEMETRY.to_string(), "1".to_string());
        let d2 = evaluate_consent_with_compiled(
            &make_ctx(&release_exe, &state_dir, &cache_dir, false, false),
            Some(TEST_PH_KEY),
            Some(TEST_PH_HOST),
            Some(TEST_SENTRY_DSN),
            |k| ci_env.get(k).cloned(),
        );
        assert!(d2.enabled);
        assert_eq!(d2.reason, "env_opt_in");
    }

    // 10. `InstallOrigin::CargoTarget` dev build disables even if config has `enabled = true`.
    fs::write(&cfg_path, "[telemetry]\nenabled = true\n").unwrap();
    let d = evaluate_consent_with_compiled(
        &make_ctx(&dev_exe, &state_dir, &cache_dir, false, false),
        Some(TEST_PH_KEY),
        Some(TEST_PH_HOST),
        Some(TEST_SENTRY_DSN),
        |k| env.get(k).cloned(),
    );
    assert!(!d.enabled);
    assert_eq!(d.reason, "dev_build");

    // 11. User-global `[telemetry]` channel opt-out works (`usage = false`, `errors = true`).
    fs::write(&cfg_path, "[telemetry]\nusage = false\n").unwrap();
    let d = evaluate_consent_with_compiled(
        &make_ctx(&release_exe, &state_dir, &cache_dir, false, false),
        Some(TEST_PH_KEY),
        Some(TEST_PH_HOST),
        Some(TEST_SENTRY_DSN),
        |k| env.get(k).cloned(),
    );
    assert!(d.enabled);
    assert!(!d.usage_enabled);
    assert!(d.errors_enabled);
    assert_eq!(d.reason, "errors_only");

    // 12. Invalid runtime endpoint override fails closed for that channel only and warns.
    fs::write(&cfg_path, "").unwrap();
    let mut bad_host = base_env();
    bad_host.insert(
        ENV_TELEMETRY_POSTHOG_HOST.to_string(),
        "http://evil.example.com".to_string(),
    );
    let d = evaluate_consent_with_compiled(
        &make_ctx(&release_exe, &state_dir, &cache_dir, false, false),
        Some(TEST_PH_KEY),
        Some(TEST_PH_HOST),
        Some(TEST_SENTRY_DSN),
        |k| bad_host.get(k).cloned(),
    );
    assert!(d.enabled);
    assert!(!d.usage_enabled);
    assert!(d.errors_enabled);
    assert!(
        d.warnings
            .iter()
            .any(|w| w.contains(ENV_TELEMETRY_POSTHOG_HOST))
    );
}

#[test]
fn scrubber_strips_secrets_tokens_urls_emails_ips_and_paths_and_caps_utf8() {
    let raw = "auth Bearer secret-jwt-123 and token=supersecret sk_live_abcd123456 phc_abcdef12345 \
               ghp_1234567890abcd github_pat_123456789 dtn_123456789 e2b_123456789 eyJhbGciOiJIUzI1NiJ9.payload \
               hit https://user:pass@example.com/v1?k=1 and git@github.com:org/private.git \
               by alice@example.com from 192.168.1.42 and [2001:db8::1] \
               in /Users/alice/secret-repo/src/main.rs ~/dotfiles/key `repo/secret/file.rs` C:\\Users\\alice\\key.pem \
               with my-raw-secret-val";
    let scrubbed = scrub_message(raw, &["my-raw-secret-val"], Some("/Users/alice"));

    for forbidden in [
        "secret-jwt-123",
        "supersecret",
        "sk_live_abcd123456",
        "phc_abcdef12345",
        "ghp_1234567890abcd",
        "github_pat_123456789",
        "dtn_123456789",
        "e2b_123456789",
        "eyJhbGciOiJIUzI1NiJ9",
        "example.com",
        "org/private.git",
        "alice@example.com",
        "192.168.1.42",
        "2001:db8::1",
        "/Users/alice",
        "dotfiles",
        "repo/secret/file.rs",
        "C:\\Users\\alice",
        "my-raw-secret-val",
    ] {
        assert!(
            !scrubbed.contains(forbidden),
            "scrubbed message still contained `{forbidden}`: {scrubbed}"
        );
    }

    // UTF-8 safe 512-byte cap & newline stripping.
    let long = format!("line1\n\tline2 {}", "🔥".repeat(200));
    let bounded = scrub_message(&long, &[], None);
    assert!(bounded.len() <= MAX_SCRUBBED_MESSAGE_BYTES);
    assert!(!bounded.contains('\n'));
    assert!(!bounded.contains('\t'));

    // Panic filename scrubbing preserves remapped `/src/...` and `/cargo/...` only.
    assert_eq!(
        scrub_panic_filename("/src/crates/offrig/src/lib.rs", Some("/Users/alice")),
        "/src/crates/offrig/src/lib.rs"
    );
    assert_eq!(
        scrub_panic_filename("/cargo/registry/src/foo.rs", Some("/Users/alice")),
        "/cargo/registry/src/foo.rs"
    );
    assert_eq!(
        scrub_panic_filename("/Users/alice/dev/offrig/src/lib.rs", Some("/Users/alice")),
        "<path>"
    );

    // Worker panic marker parsing.
    let parsed = parse_offrigd_panic_marker(
        "some log\nOFFRIGD_PANIC location=/src/crates/offrigd/src/worker.rs:88:12 msg=index out of bounds\n",
    )
    .unwrap();
    assert_eq!(parsed.file, "/src/crates/offrigd/src/worker.rs");
    assert_eq!(parsed.line, 88);
    assert_eq!(parsed.col, 12);
    assert_eq!(parsed.message, "index out of bounds");
}

#[test]
fn reportable_bug_kind_matches_exact_inclusion_exclusion_table() {
    // Included:
    assert_eq!(
        OffrigError::Protocol(ProtocolError::InvalidFrame("bad".into())).reportable_bug_kind(),
        Some(("protocol", "protocol_error"))
    );
    assert_eq!(
        OffrigError::Protocol(ProtocolError::Encode(rmp_serde::encode::Error::Syntax(
            "enc".into()
        )))
        .reportable_bug_kind(),
        Some(("protocol", "protocol_error"))
    );
    assert_eq!(
        OffrigError::Protocol(ProtocolError::Decode(rmp_serde::decode::Error::Syntax(
            "dec".into()
        )))
        .reportable_bug_kind(),
        Some(("protocol", "protocol_error"))
    );
    for code in [
        ErrorCode::Internal,
        ErrorCode::SyncFailed,
        ErrorCode::UnsupportedSubstream,
        ErrorCode::InvalidRequest,
    ] {
        let err = OffrigError::Protocol(ProtocolError::Remote {
            code,
            message: "boom".into(),
        });
        assert_eq!(err.reportable_bug_kind().map(|(c, _)| c), Some("worker"));
    }
    assert_eq!(
        OffrigError::Provider(ProviderError::Other("unexpected".into())).reportable_bug_kind(),
        Some(("provider", "provider_error"))
    );
    assert_eq!(
        OffrigError::Internal {
            component: "sync",
            message: "invariant".into()
        }
        .reportable_bug_kind(),
        Some(("sync", "internal_error"))
    );

    // Excluded:
    let excluded: Vec<OffrigError> = vec![
        OffrigError::Cli("bad arg".into()),
        OffrigError::Config("bad toml".into()),
        OffrigError::Sync("sync err".into()),
        OffrigError::ReportFile("io".into()),
        OffrigError::Io(std::io::Error::other("disk")),
        OffrigError::Interrupted {
            signal: "SIGINT",
            exit_code: 130,
        },
        OffrigError::WritebackConflict {
            paths: vec!["a.rs".into()],
            remote_exit_code: Some(0),
        },
        OffrigError::Provider(ProviderError::Unsupported {
            provider: "fake",
            operation: std::borrow::Cow::Borrowed("op"),
        }),
        OffrigError::Provider(ProviderError::DaemonUnreachable("x".into())),
        OffrigError::Provider(ProviderError::Transport("x".into())),
        OffrigError::Provider(ProviderError::Timeout {
            limit: "run",
            timeout_secs: 5,
            env_var: "T",
        }),
        OffrigError::Provider(ProviderError::InvalidEnv {
            env_var: "X",
            value: "bad".into(),
            reason: "nope".into(),
        }),
        OffrigError::Provider(ProviderError::InvalidResource("x".into())),
        OffrigError::Provider(ProviderError::ImageBuild("x".into())),
        OffrigError::Provider(ProviderError::WorkerSidecar("x".into())),
        OffrigError::Provider(ProviderError::SandboxNotFound("x".into())),
        OffrigError::Provider(ProviderError::SnapshotNotFound("x".into())),
        OffrigError::Provider(ProviderError::SnapshotInUse("x".into())),
        OffrigError::Protocol(ProtocolError::SessionClosed),
        OffrigError::Protocol(ProtocolError::Transport("eof".into())),
        OffrigError::Protocol(ProtocolError::Remote {
            code: ErrorCode::CommandNotFound,
            message: "nope".into(),
        }),
        OffrigError::Protocol(ProtocolError::Remote {
            code: ErrorCode::CommandNotExecutable,
            message: "nope".into(),
        }),
        OffrigError::Protocol(ProtocolError::Remote {
            code: ErrorCode::LimitExceeded,
            message: "limit".into(),
        }),
        OffrigError::Protocol(ProtocolError::Remote {
            code: ErrorCode::InvalidPath,
            message: "path".into(),
        }),
        OffrigError::Protocol(ProtocolError::Remote {
            code: ErrorCode::ProtocolMismatch,
            message: "ver".into(),
        }),
    ];
    for err in excluded {
        assert_eq!(
            err.reportable_bug_kind(),
            None,
            "expected `{err}` to be excluded from Sentry"
        );
    }
}

#[test]
fn sentry_event_omits_pii_fields_and_formats_3_line_envelope() {
    let ep = parse_sentry_dsn(TEST_SENTRY_DSN, false).unwrap();
    let ev = build_sentry_event_json(&SentryEventInput {
        event_id: "0123456789abcdef0123456789abcdef".to_string(),
        timestamp_unix: 1_750_000_000,
        anonymous_id: "11111111-2222-4333-8444-555555555555",
        level: "fatal",
        mechanism: "panic",
        handled: false,
        exception_type: "Panic",
        scrubbed_message: "boom at <path>",
        panic_location: Some(("/src/crates/offrig/src/lib.rs", 42, 7)),
        os: "macos",
        arch: "aarch64",
        install_origin: "standalone",
        command: Some("run"),
        provider_kind: Some("local"),
        execution_mode: Some("daemon"),
        component: "cli",
        error_code: Some("panic"),
        fingerprint: panic_fingerprint("cli", "/src/crates/offrig/src/lib.rs", 42),
    })
    .unwrap();

    let obj = ev.as_object().unwrap();
    assert!(!obj.contains_key("server_name"));
    assert!(!obj.contains_key("ip_address"));
    let user = obj["user"].as_object().unwrap();
    assert_eq!(user.len(), 1);
    assert_eq!(user["id"], "11111111-2222-4333-8444-555555555555");
    assert_eq!(
        obj["fingerprint"],
        serde_json::json!(["panic", "cli", "/src/crates/offrig/src/lib.rs:42"])
    );

    let env_bytes =
        format_sentry_envelope(&ep, "0123456789abcdef0123456789abcdef", &ev, 1_750_000_005)
            .unwrap();
    let text = String::from_utf8(env_bytes.bytes).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 3);
    let h1: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
    let h2: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
    assert_eq!(h1["event_id"], "0123456789abcdef0123456789abcdef");
    assert_eq!(h1["dsn"], ep.dsn);
    assert_eq!(h2["type"], "event");
    assert_eq!(h2["length"].as_u64().unwrap() as usize, lines[2].len());
}

#[test]
fn spool_compaction_preserves_crashes_over_posthog_and_prunes_expired() {
    let now = 1_750_000_000i64;
    let mut records = Vec::new();
    // 1 expired record (> 7d old)
    records.push(SpoolRecord::Sentry {
        queued_at_unix: now - MAX_EVENT_AGE_SECS - 10,
        event_id: "expired".to_string(),
        event: serde_json::json!({"expired": true}),
    });
    // 10 Sentry crashes
    for i in 0..10 {
        records.push(SpoolRecord::Sentry {
            queued_at_unix: now - 100,
            event_id: format!("crash-{i}"),
            event: serde_json::json!({"i": i}),
        });
    }
    // 220 PostHog events (exceeds MAX_SPOOL_EVENTS = 200)
    for i in 0..220 {
        records.push(SpoolRecord::Posthog {
            queued_at_unix: now - 50,
            event: serde_json::json!({"event": "cli_command_completed", "i": i}),
        });
    }

    let compacted = compact_records(records, now);
    assert_eq!(compacted.len(), MAX_SPOOL_EVENTS);
    let sentry_count = compacted.iter().filter(|r| r.is_sentry()).count();
    assert_eq!(
        sentry_count, 10,
        "all 10 fresh Sentry crashes must be preserved"
    );
    assert!(
        !compacted
            .iter()
            .any(|r| matches!(r, SpoolRecord::Sentry { event_id, .. } if event_id == "expired"))
    );
}

#[test]
fn rate_limit_header_parsing_and_backoff_progression() {
    assert_eq!(
        parse_sentry_rate_limits_str("120:transaction:org, 45:error;attachment:key"),
        Some(45)
    );
    assert_eq!(parse_sentry_rate_limits_str("90::org"), Some(90));
    assert_eq!(parse_sentry_rate_limits_str("300:replay:org"), None);

    assert_eq!(FlushState::next_backoff_secs(1, None), 300);
    assert_eq!(FlushState::next_backoff_secs(2, None), 900);
    assert_eq!(FlushState::next_backoff_secs(3, None), 3_600);
    assert_eq!(FlushState::next_backoff_secs(9, None), 3_600);
    assert_eq!(FlushState::next_backoff_secs(1, Some(120)), 120);
}

#[tokio::test]
async fn loopback_http_sink_verifies_framing_429_4xx_and_redirect_refusal() {
    let captured_requests = Arc::new(std::sync::Mutex::new(Vec::<(String, String, String)>::new()));
    let mode = Arc::new(std::sync::Mutex::new("ok"));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let cap_srv = Arc::clone(&captured_requests);
    let mode_srv = Arc::clone(&mode);
    let server = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let cap = Arc::clone(&cap_srv);
            let m = *mode_srv.lock().unwrap();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut header_end = None;
                let mut content_len = 0usize;
                loop {
                    let Ok(n) = stream.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if header_end.is_none()
                        && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        header_end = Some(pos + 4);
                        let headers_str = String::from_utf8_lossy(&buf[..pos]);
                        for line in headers_str.lines() {
                            if let Some((k, v)) = line.split_once(':')
                                && k.eq_ignore_ascii_case("content-length")
                            {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    if let Some(he) = header_end
                        && buf.len() >= he + content_len
                    {
                        break;
                    }
                }
                let he = header_end.unwrap_or(buf.len());
                let head = String::from_utf8_lossy(&buf[..he]).to_string();
                let body = String::from_utf8_lossy(&buf[he..]).to_string();
                let req_line = head.lines().next().unwrap_or("").to_string();
                cap.lock().unwrap().push((req_line, head, body));

                let response = match m {
                    "ok" => "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK",
                    "429" => {
                        "HTTP/1.1 429 Too Many Requests\r\nX-Sentry-Rate-Limits: 180:error:key\r\nRetry-After: 90\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    }
                    "400" => {
                        "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    }
                    "302" => {
                        "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    }
                    _ => {
                        "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    }
                };
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });

    let ph_ep = PostHogEndpoint {
        host: format!("http://{addr}"),
        api_key: TEST_PH_KEY.to_string(),
    };
    let sentry_ep = parse_sentry_dsn(&format!("http://pub123@{addr}/42"), true).unwrap();
    let sink = HttpTelemetrySink::new(
        Some(ph_ep.clone()),
        Some(sentry_ep.clone()),
        Duration::from_secs(2),
    )
    .unwrap();

    let tmp = TempDir::new("loopback-drain");
    let cache_dir = tmp.0.join("cache");
    let now = 1_750_000_000i64;

    append_spool_record(
        &cache_dir,
        &SpoolRecord::Posthog {
            queued_at_unix: now,
            event: serde_json::json!({"event": "cli_command_completed", "distinct_id": "id-1"}),
        },
        now,
    )
    .unwrap();
    append_spool_record(
        &cache_dir,
        &SpoolRecord::Sentry {
            queued_at_unix: now,
            event_id: "0123456789abcdef0123456789abcdef".to_string(),
            event: serde_json::json!({"event_id": "0123456789abcdef0123456789abcdef"}),
        },
        now,
    )
    .unwrap();

    let decision = ConsentDecision {
        enabled: true,
        usage_enabled: true,
        errors_enabled: true,
        reason: "enabled",
        endpoints: ResolvedEndpoints {
            posthog: Some(ph_ep.clone()),
            sentry: Some(sentry_ep.clone()),
            flush_timeout_secs: 2,
            runtime_override_active: true,
            compile_time_configured: CompileTimeConfigured {
                posthog: false,
                sentry: false,
            },
            warnings: vec![],
        },
        install_origin: InstallOrigin::Standalone,
        warnings: vec![],
    };

    // 1. 200 OK drains both records and verifies exact framing & headers.
    drain_spool_with_sink(&cache_dir, &decision, &sink, now).await;
    assert_eq!(read_spool_pending_count_readonly(&cache_dir), 0);
    {
        let reqs = captured_requests.lock().unwrap();
        assert_eq!(reqs.len(), 2);
        assert!(reqs[0].0.starts_with("POST /batch/ "));
        let ph_body: serde_json::Value = serde_json::from_str(&reqs[0].2).unwrap();
        assert_eq!(ph_body["api_key"], TEST_PH_KEY);
        assert_eq!(ph_body["historical_migration"], false);
        assert_eq!(ph_body["batch"].as_array().unwrap().len(), 1);

        assert!(reqs[1].0.starts_with("POST /api/42/envelope/ "));
        assert!(
            reqs[1]
                .1
                .to_ascii_lowercase()
                .contains("content-type: application/x-sentry-envelope")
        );
        assert!(reqs[1].1.contains("sentry_key=pub123"));
        assert_eq!(reqs[1].2.lines().count(), 3);
    }

    // 2. 429 retains records and sets per-channel backoff from X-Sentry-Rate-Limits (180s) & Retry-After (90s).
    *mode.lock().unwrap() = "429";
    append_spool_record(
        &cache_dir,
        &SpoolRecord::Posthog {
            queued_at_unix: now,
            event: serde_json::json!({"event": "cli_command_completed"}),
        },
        now,
    )
    .unwrap();
    append_spool_record(
        &cache_dir,
        &SpoolRecord::Sentry {
            queued_at_unix: now,
            event_id: "abcdefabcdefabcdefabcdefabcdefab".to_string(),
            event: serde_json::json!({"event_id": "abcdefabcdefabcdefabcdefabcdefab"}),
        },
        now,
    )
    .unwrap();
    drain_spool_with_sink(&cache_dir, &decision, &sink, now).await;
    assert_eq!(read_spool_pending_count_readonly(&cache_dir), 2);
    let fstate = read_flush_state(&cache_dir);
    assert_eq!(fstate.posthog_backoff_until_unix, Some(now + 90));
    assert_eq!(fstate.sentry_backoff_until_unix, Some(now + 180));

    // 3. 302 redirect is refused as PermanentFailure (no redirect followed, records dropped).
    *mode.lock().unwrap() = "302";
    let before_count = captured_requests.lock().unwrap().len();
    drain_spool_with_sink(&cache_dir, &decision, &sink, now + 200).await;
    assert_eq!(read_spool_pending_count_readonly(&cache_dir), 0);
    assert_eq!(captured_requests.lock().unwrap().len(), before_count + 2);

    // 4. 400 drops permanently.
    *mode.lock().unwrap() = "400";
    append_spool_record(
        &cache_dir,
        &SpoolRecord::Posthog {
            queued_at_unix: now + 300,
            event: serde_json::json!({"event": "cli_command_completed"}),
        },
        now + 300,
    )
    .unwrap();
    drain_spool_with_sink(&cache_dir, &decision, &sink, now + 300).await;
    assert_eq!(read_spool_pending_count_readonly(&cache_dir), 0);

    // 5. Consent re-check drops records for disabled channels without sending HTTP.
    *mode.lock().unwrap() = "ok";
    append_spool_record(
        &cache_dir,
        &SpoolRecord::Posthog {
            queued_at_unix: now + 400,
            event: serde_json::json!({"event": "cli_command_completed"}),
        },
        now + 400,
    )
    .unwrap();
    let disabled_decision = ConsentDecision {
        enabled: false,
        usage_enabled: false,
        errors_enabled: false,
        reason: "do_not_track",
        ..decision
    };
    let before_disabled = captured_requests.lock().unwrap().len();
    drain_spool_with_sink(&cache_dir, &disabled_decision, &sink, now + 400).await;
    assert_eq!(read_spool_pending_count_readonly(&cache_dir), 0);
    assert_eq!(captured_requests.lock().unwrap().len(), before_disabled);

    server.abort();
}

#[tokio::test]
async fn cli_telemetry_commands_status_disable_reset_id_preview_and_doctor() {
    let tmp = TempDir::new("cli-cmds");
    let exe = tmp.0.join("local/bin/offrig");
    fs::create_dir_all(exe.parent().unwrap()).unwrap();
    fs::write(&exe, b"bin").unwrap();
    let cfg_path = tmp.0.join("config.toml");
    fs::write(&cfg_path, "").unwrap();
    let state_dir = tmp.0.join("state");
    let cache_dir = tmp.0.join("cache");
    let now = 1_750_000_000i64;

    let env = BTreeMap::from([
        (
            ENV_OFFRIG_CONFIG.to_string(),
            cfg_path.display().to_string(),
        ),
        (ENV_STATE_DIR.to_string(), state_dir.display().to_string()),
        (
            "OFFRIG_CACHE_DIR".to_string(),
            cache_dir.display().to_string(),
        ),
    ]);

    // 1. `status` is strictly read-only: never creates state or cache dirs.
    let st = run_telemetry_command_with_env(
        &TelemetryCommand::Status { json: true },
        &exe,
        false,
        now,
        |k| env.get(k).cloned(),
    )
    .await
    .unwrap();
    assert_eq!(st.exit_code, 0);
    assert!(!state_dir.exists());
    assert!(!cache_dir.exists());
    let st_json: serde_json::Value = serde_json::from_str(&st.stdout).unwrap();
    assert_eq!(st_json["schema_version"], 1);
    assert!(st_json["anonymous_id"].is_null());

    // 2. `preview` produces valid sample payloads without creating state or spool.
    let pv = run_telemetry_command_with_env(
        &TelemetryCommand::Preview { json: true },
        &exe,
        false,
        now,
        |k| env.get(k).cloned(),
    )
    .await
    .unwrap();
    assert_eq!(pv.exit_code, 0);
    assert!(!state_dir.exists());
    assert!(!cache_dir.exists());
    let pv_json: serde_json::Value = serde_json::from_str(&pv.stdout).unwrap();
    assert_eq!(pv_json["posthog_event"]["event"], "cli_command_completed");
    assert_eq!(pv_json["sentry_event"]["platform"], "rust");
    assert!(pv_json["sentry_event"].get("server_name").is_none());

    // 3. `reset-id` rotates ID preserving `notice_shown_at_unix` and purges spool.
    let init = mark_notice_shown(&state_dir, now - 10).unwrap();
    append_spool_record(
        &cache_dir,
        &SpoolRecord::Posthog {
            queued_at_unix: now,
            event: serde_json::json!({"event": "cli_command_completed"}),
        },
        now,
    )
    .unwrap();
    let rot = run_telemetry_command_with_env(
        &TelemetryCommand::ResetId { json: true },
        &exe,
        false,
        now,
        |k| env.get(k).cloned(),
    )
    .await
    .unwrap();
    let rot_json: serde_json::Value = serde_json::from_str(&rot.stdout).unwrap();
    assert_ne!(
        rot_json["anonymous_id"].as_str().unwrap(),
        init.anonymous_id
    );
    assert_eq!(rot_json["notice_shown_at_unix"], now - 10);
    assert_eq!(rot_json["purged_events"], 1);
    assert_eq!(read_spool_pending_count_readonly(&cache_dir), 0);

    // 4. `disable --usage-only`, then `disable --errors-only` collapses to `enabled = false` and purges spool.
    fs::write(&cfg_path, "# user comment\n").unwrap();
    append_spool_record(
        &cache_dir,
        &SpoolRecord::Posthog {
            queued_at_unix: now,
            event: serde_json::json!({"event": "cli_command_completed"}),
        },
        now,
    )
    .unwrap();
    append_spool_record(
        &cache_dir,
        &SpoolRecord::Sentry {
            queued_at_unix: now,
            event_id: "11111111111141118111111111111111".to_string(),
            event: serde_json::json!({"event_id": "11111111111141118111111111111111"}),
        },
        now,
    )
    .unwrap();
    let dis_usage = run_telemetry_command_with_env(
        &TelemetryCommand::Disable {
            usage_only: true,
            errors_only: false,
            json: true,
        },
        &exe,
        false,
        now,
        |k| env.get(k).cloned(),
    )
    .await
    .unwrap();
    let du_json: serde_json::Value = serde_json::from_str(&dis_usage.stdout).unwrap();
    assert_eq!(du_json["config"]["enabled"], true);
    assert_eq!(du_json["config"]["usage"], false);
    assert_eq!(du_json["config"]["errors"], true);
    assert_eq!(du_json["purged_events"], 1);
    assert_eq!(read_spool_pending_count_readonly(&cache_dir), 1);

    let dis_err = run_telemetry_command_with_env(
        &TelemetryCommand::Disable {
            usage_only: false,
            errors_only: true,
            json: true,
        },
        &exe,
        false,
        now,
        |k| env.get(k).cloned(),
    )
    .await
    .unwrap();
    let de_json: serde_json::Value = serde_json::from_str(&dis_err.stdout).unwrap();
    assert_eq!(de_json["config"]["enabled"], false);
    assert_eq!(de_json["purged_events"], 1);
    let saved_toml = fs::read_to_string(&cfg_path).unwrap();
    assert!(saved_toml.contains("# user comment"));
    assert!(saved_toml.contains("enabled = false"));

    // 4b. `enable --usage-only` / `enable --errors-only` enforce strict channel-only toggles
    //     and purge queued events for the newly disabled channel.
    append_spool_record(
        &cache_dir,
        &SpoolRecord::Sentry {
            queued_at_unix: now,
            event_id: "22222222222242228222222222222222".to_string(),
            event: serde_json::json!({"event_id": "22222222222242228222222222222222"}),
        },
        now,
    )
    .unwrap();
    let en_usage = run_telemetry_command_with_env(
        &TelemetryCommand::Enable {
            usage_only: true,
            errors_only: false,
            json: true,
        },
        &exe,
        false,
        now,
        |k| env.get(k).cloned(),
    )
    .await
    .unwrap();
    let eu_json: serde_json::Value = serde_json::from_str(&en_usage.stdout).unwrap();
    assert_eq!(eu_json["config"]["enabled"], true);
    assert_eq!(eu_json["config"]["usage"], true);
    assert_eq!(eu_json["config"]["errors"], false);
    assert_eq!(read_spool_pending_count_readonly(&cache_dir), 0);

    append_spool_record(
        &cache_dir,
        &SpoolRecord::Posthog {
            queued_at_unix: now,
            event: serde_json::json!({"event": "cli_command_completed"}),
        },
        now,
    )
    .unwrap();
    let en_err = run_telemetry_command_with_env(
        &TelemetryCommand::Enable {
            usage_only: false,
            errors_only: true,
            json: true,
        },
        &exe,
        false,
        now,
        |k| env.get(k).cloned(),
    )
    .await
    .unwrap();
    let ee_json: serde_json::Value = serde_json::from_str(&en_err.stdout).unwrap();
    assert_eq!(ee_json["config"]["enabled"], true);
    assert_eq!(ee_json["config"]["usage"], false);
    assert_eq!(ee_json["config"]["errors"], true);
    assert_eq!(read_spool_pending_count_readonly(&cache_dir), 0);

    // 5. `doctor` telemetry check warns on corrupt `telemetry.json` and never fails.
    fs::write(state_dir.join(TELEMETRY_STATE_FILENAME), "{corrupt").unwrap();
    let chk = build_doctor_telemetry_check(Some(&exe), false, &mut |k| env.get(k).cloned());
    assert_eq!(chk.id, "telemetry");
    assert_eq!(chk.status, DoctorCheckStatus::Warn);
}

#[test]
fn scrub_message_redacts_base64_encoded_runtime_secrets_and_midline_worker_panic() {
    // Base64 of "super-secret-value-42" is "c3VwZXItc2VjcmV0LXZhbHVlLTQy"
    let raw = "failed authenticating with payload c3VwZXItc2VjcmV0LXZhbHVlLTQy and raw super-secret-value-42";
    let scrubbed = scrub_message(raw, &["super-secret-value-42"], None);
    assert!(
        !scrubbed.contains("super-secret-value-42"),
        "raw secret leaked: {scrubbed}"
    );
    assert!(
        !scrubbed.contains("c3VwZXItc2VjcmV0LXZhbHVlLTQy"),
        "base64 secret leaked: {scrubbed}"
    );

    // Mid-line provider-wrapped `OFFRIGD_PANIC` markers (e.g. Docker / E2B stderr wrapping).
    let docker_wrapped = "worker exited unexpectedly (stderr: OFFRIGD_PANIC location=/src/crates/offrigd/src/main.rs:88:5 msg=unexpected EOF on frame)";
    let marker = parse_offrigd_panic_marker(docker_wrapped).expect("should parse mid-line panic");
    assert_eq!(marker.file, "/src/crates/offrigd/src/main.rs");
    assert_eq!(marker.line, 88);
    assert_eq!(marker.col, 5);
    assert_eq!(marker.message, "unexpected EOF on frame");

    let e2b_wrapped = "command failed stderr=OFFRIGD_PANIC location=crates/offrigd/src/exec.rs:19:3 msg=boom (inner)";
    let marker2 = parse_offrigd_panic_marker(e2b_wrapped).expect("should parse stderr= panic");
    assert_eq!(marker2.file, "crates/offrigd/src/exec.rs");
    assert_eq!(marker2.line, 19);
    assert_eq!(marker2.col, 3);
    assert_eq!(marker2.message, "boom (inner)");

    // Nested-paren Provider error wrapping (e.g. sprites.rs `(exit=Some(101), stderr=...)`).
    let sprites_wrapped = "worker failed (exit=Some(101), stderr=OFFRIGD_PANIC location=/src/crates/offrigd/src/main.rs:42:9 msg=boom)";
    let marker3 =
        parse_offrigd_panic_marker(sprites_wrapped).expect("should parse nested-paren panic");
    assert_eq!(marker3.file, "/src/crates/offrigd/src/main.rs");
    assert_eq!(marker3.line, 42);
    assert_eq!(marker3.col, 9);
    assert_eq!(marker3.message, "boom");

    // `$HOME` containing whitespace must scrub the full path without leaking the trailing segment.
    let home_space = "failed reading /Users/Alice Smith/private-repo/secret.rs while syncing";
    let scrubbed_space = scrub_message(home_space, &[], Some("/Users/Alice Smith"));
    assert!(
        !scrubbed_space.contains("Alice")
            && !scrubbed_space.contains("Smith")
            && !scrubbed_space.contains("private-repo")
            && !scrubbed_space.contains("secret.rs"),
        "HOME with whitespace leaked: {scrubbed_space}"
    );
    assert!(scrubbed_space.contains("<path>"));

    // Trailing punctuation on whitespace `$HOME` scrubs cleanly, while dotted sibling paths
    // like `/Users/alice.bak/private-repo/secret.rs` still scrub the full absolute path.
    let trailing_punct = scrub_message(
        "missing /Users/Alice Smith. Also /Users/Alice Smith: denied",
        &[],
        Some("/Users/Alice Smith"),
    );
    assert_eq!(trailing_punct, "missing <path>. Also <path>: denied");

    let dotted_sibling = scrub_message(
        "failed reading /Users/alice.bak/private-repo/secret.rs",
        &[],
        Some("/Users/alice"),
    );
    assert_eq!(dotted_sibling, "failed reading <path>");
}

#[test]
fn first_run_tty_notice_grace_period_and_non_tty_default() {
    let tmp = TempDir::new("tty-notice");
    let exe = tmp.0.join("local/bin/offrig");
    fs::create_dir_all(exe.parent().unwrap()).unwrap();
    fs::write(&exe, b"bin").unwrap();
    let cfg_path = tmp.0.join("config.toml");
    fs::write(&cfg_path, "").unwrap();
    let state_dir = tmp.0.join("state");
    let cache_dir = tmp.0.join("cache");
    let now = 1_750_000_000i64;

    let env = BTreeMap::from([
        (
            ENV_OFFRIG_CONFIG.to_string(),
            cfg_path.display().to_string(),
        ),
        (ENV_STATE_DIR.to_string(), state_dir.display().to_string()),
        (
            "OFFRIG_CACHE_DIR".to_string(),
            cache_dir.display().to_string(),
        ),
        (
            ENV_TELEMETRY_POSTHOG_API_KEY.to_string(),
            TEST_PH_KEY.to_string(),
        ),
        (
            ENV_TELEMETRY_POSTHOG_HOST.to_string(),
            "https://us.i.posthog.com".to_string(),
        ),
    ]);

    // 1. Non-TTY non-CI invocation spools immediately and defers notice (`notice_shown_at_unix: None`).
    let non_tty_ctx = CliTelemetryContext {
        command: "rig.ls",
        json_mode: "summary",
        isolated: None,
        ro: None,
        usage_eligible: true,
        notice_eligible: false,
        hard_excluded: false,
        is_tty: false,
    };
    let notice = finish_cli_telemetry_with_env(
        &non_tty_ctx,
        0,
        false,
        12,
        &CliExecutionMetadata::default(),
        &exe,
        false,
        now,
        false,
        |k| env.get(k).cloned(),
    );
    assert!(notice.is_none(), "non-TTY run must not print notice");
    assert_eq!(read_spool_pending_count_readonly(&cache_dir), 1);
    let st_after_non_tty = read_state_file_readonly(&state_dir.join(TELEMETRY_STATE_FILENAME))
        .unwrap()
        .unwrap();
    assert!(
        st_after_non_tty.notice_shown_at_unix.is_none(),
        "non-TTY run must leave notice_shown_at_unix unset"
    );

    // 2. First interactive TTY run prints the 2-line notice, persists `notice_shown_at_unix`,
    //    and applies the grace period (spools zero new events).
    let tty_ctx = CliTelemetryContext {
        command: "run",
        json_mode: "none",
        isolated: Some(false),
        ro: Some(false),
        usage_eligible: true,
        notice_eligible: true,
        hard_excluded: false,
        is_tty: true,
    };
    let notice1 = finish_cli_telemetry_with_env(
        &tty_ctx,
        0,
        false,
        50,
        &CliExecutionMetadata::default(),
        &exe,
        false,
        now + 10,
        false,
        |k| env.get(k).cloned(),
    );
    assert_eq!(notice1, Some(FIRST_RUN_TTY_NOTICE));
    assert_eq!(
        read_spool_pending_count_readonly(&cache_dir),
        1,
        "first TTY notice run must not spool an event (grace period)"
    );
    let st_after_notice = read_state_file_readonly(&state_dir.join(TELEMETRY_STATE_FILENAME))
        .unwrap()
        .unwrap();
    assert_eq!(st_after_notice.notice_shown_at_unix, Some(now + 10));
    assert_eq!(st_after_notice.anonymous_id, st_after_non_tty.anonymous_id);

    // 3. Subsequent interactive TTY run spools `cli_command_completed` and does not reprint notice.
    let notice2 = finish_cli_telemetry_with_env(
        &tty_ctx,
        0,
        false,
        65,
        &CliExecutionMetadata::default(),
        &exe,
        false,
        now + 20,
        false,
        |k| env.get(k).cloned(),
    );
    assert!(notice2.is_none(), "second TTY run must not reprint notice");
    assert_eq!(read_spool_pending_count_readonly(&cache_dir), 2);
}

#[test]
fn spool_enforces_256_kib_byte_cap_and_drops_16_kib_single_items() {
    let tmp = TempDir::new("spool-byte-caps");
    let cache_dir = tmp.0.join("cache");
    let now = 1_750_000_000i64;

    // 1. Single item > 16 KiB is dropped on append.
    let huge = SpoolRecord::Posthog {
        queued_at_unix: now,
        event: serde_json::json!({"blob": "x".repeat(MAX_SINGLE_EVENT_BYTES + 128)}),
    };
    let append_res = append_spool_record(&cache_dir, &huge, now).unwrap();
    assert!(!append_res.appended, ">16 KiB record must be dropped");
    assert_eq!(read_spool_pending_count_readonly(&cache_dir), 0);

    // 2. Total bytes > 256 KiB evicts oldest PostHog records first while preserving Sentry records.
    let mut records = Vec::new();
    for i in 0..4 {
        records.push(SpoolRecord::Sentry {
            queued_at_unix: now - 100,
            event_id: format!("sentry-{i:02}"),
            event: serde_json::json!({"blob": "s".repeat(2_000), "i": i}),
        });
    }
    // 40 * ~8 KiB = ~320 KiB > 256 KiB (well under 200-event count cap).
    for i in 0..40 {
        records.push(SpoolRecord::Posthog {
            queued_at_unix: now - 50,
            event: serde_json::json!({"blob": "p".repeat(8_000), "i": i}),
        });
    }

    let compacted = compact_records(records, now);
    let total_bytes: usize = compacted
        .iter()
        .map(|r| serde_json::to_vec(r).unwrap().len() + 1)
        .sum();
    assert!(
        total_bytes <= MAX_SPOOL_BYTES,
        "compacted bytes {total_bytes} exceeded {MAX_SPOOL_BYTES}"
    );
    let sentry_count = compacted.iter().filter(|r| r.is_sentry()).count();
    assert_eq!(
        sentry_count, 4,
        "all Sentry records must survive 256 KiB cap"
    );
    assert!(
        compacted.len() < 44,
        "oldest PostHog records must be evicted under 256 KiB cap"
    );
}

#[tokio::test]
async fn drain_spool_skips_when_flock_is_held() {
    use std::os::unix::fs::OpenOptionsExt;

    let tmp = TempDir::new("flock-contention");
    let cache_dir = tmp.0.join("cache");
    let now = 1_750_000_000i64;

    append_spool_record(
        &cache_dir,
        &SpoolRecord::Posthog {
            queued_at_unix: now,
            event: serde_json::json!({"event": "cli_command_completed"}),
        },
        now,
    )
    .unwrap();

    // Hold exclusive flock on `telemetry-flush.lock` simulating another active flusher.
    let lock_file = fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .open(lock_path(&cache_dir))
        .unwrap();
    rustix::fs::flock(
        &lock_file,
        rustix::fs::FlockOperation::NonBlockingLockExclusive,
    )
    .unwrap();

    let sink = FakeTelemetrySink::new(SinkOutcome::Sent, SinkOutcome::Sent);
    let decision = ConsentDecision {
        enabled: true,
        usage_enabled: true,
        errors_enabled: true,
        reason: "enabled",
        endpoints: ResolvedEndpoints {
            posthog: Some(PostHogEndpoint {
                host: "https://us.i.posthog.com".to_string(),
                api_key: TEST_PH_KEY.to_string(),
            }),
            sentry: None,
            flush_timeout_secs: 3,
            runtime_override_active: true,
            compile_time_configured: CompileTimeConfigured {
                posthog: false,
                sentry: false,
            },
            warnings: vec![],
        },
        install_origin: InstallOrigin::Standalone,
        warnings: vec![],
    };

    drain_spool_with_sink(&cache_dir, &decision, &sink, now).await;
    assert_eq!(
        sink.posthog_batches.lock().unwrap().len(),
        0,
        "contended drain must not call sink"
    );
    assert_eq!(
        read_spool_pending_count_readonly(&cache_dir),
        1,
        "contended drain must leave spool untouched"
    );

    let _ = rustix::fs::flock(&lock_file, rustix::fs::FlockOperation::Unlock);
    drop(lock_file);
    drain_spool_with_sink(&cache_dir, &decision, &sink, now).await;
    assert_eq!(sink.posthog_batches.lock().unwrap().len(), 1);
    assert_eq!(read_spool_pending_count_readonly(&cache_dir), 0);
}

#[test]
fn zero_emission_runs_do_not_create_telemetry_state_file() {
    let tmp = TempDir::new("zero-emission");
    let exe = tmp.0.join("local/bin/offrig");
    fs::create_dir_all(exe.parent().unwrap()).unwrap();
    fs::write(&exe, b"bin").unwrap();
    let cfg_path = tmp.0.join("config.toml");
    // Usage disabled, errors enabled (errors-only mode).
    fs::write(
        &cfg_path,
        "[telemetry]\nenabled = true\nusage = false\nerrors = true\n",
    )
    .unwrap();
    let state_dir = tmp.0.join("state");
    let cache_dir = tmp.0.join("cache");
    let now = 1_750_000_000i64;

    let env = BTreeMap::from([
        (
            ENV_OFFRIG_CONFIG.to_string(),
            cfg_path.display().to_string(),
        ),
        (ENV_STATE_DIR.to_string(), state_dir.display().to_string()),
        (
            "OFFRIG_CACHE_DIR".to_string(),
            cache_dir.display().to_string(),
        ),
        (
            ENV_TELEMETRY_SENTRY_DSN.to_string(),
            TEST_SENTRY_DSN.to_string(),
        ),
    ]);

    // Clean command with no error under errors-only config must not mint `telemetry.json`.
    let clean_ctx = CliTelemetryContext {
        command: "rig.ls",
        json_mode: "summary",
        isolated: None,
        ro: None,
        usage_eligible: true,
        notice_eligible: false,
        hard_excluded: false,
        is_tty: false,
    };
    finish_cli_telemetry_with_env(
        &clean_ctx,
        0,
        false,
        10,
        &CliExecutionMetadata::default(),
        &exe,
        false,
        now,
        false,
        |k| env.get(k).cloned(),
    );
    assert!(
        !state_dir.exists(),
        "clean run with usage=false must not mint telemetry.json"
    );
    assert!(!cache_dir.exists());

    // `capture_worker_stderr_tail` ignores non-Worker error variants like `OffrigError::Config`.
    let cfg_err = OffrigError::Config(
        "bad value: OFFRIGD_PANIC location=/src/crates/offrigd/src/main.rs:1:1 msg=fake".into(),
    );
    assert!(capture_worker_stderr_tail(&cfg_err, &[]).is_none());
}
