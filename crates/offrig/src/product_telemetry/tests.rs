use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use super::consent::{
    ConsentContext, ENV_DO_NOT_TRACK, ENV_OFFRIG_NO_TELEMETRY, ENV_OFFRIG_TELEMETRY,
    ENV_TELEMETRY_POSTHOG_HOST, evaluate_consent_with_compiled,
};
use super::scrub::{
    MAX_SCRUBBED_MESSAGE_BYTES, parse_offrigd_panic_marker, scrub_message, scrub_panic_filename,
};
use super::state::ENV_STATE_DIR;
use crate::config::ENV_OFFRIG_CONFIG;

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
fn state_rmw_concurrent_load_or_init_and_mark_notice_shown_is_serialized() {
    use std::os::unix::fs::PermissionsExt;
    use std::sync::{Arc, Barrier};

    use super::state::{
        TELEMETRY_STATE_FILENAME, TELEMETRY_STATE_LOCK_FILENAME, load_or_init_state,
        mark_notice_shown, read_state_file_readonly,
    };

    const ROUNDS: usize = 32;
    const READERS_PER_ROUND: usize = 4;

    for round in 0..ROUNDS {
        let tmp = TempDir::new(&format!("state-lock-{round}"));
        let state_dir = tmp.0.join("state");
        let barrier = Arc::new(Barrier::new(READERS_PER_ROUND + 1));

        let mut handles = Vec::with_capacity(READERS_PER_ROUND + 1);
        for _ in 0..READERS_PER_ROUND {
            let dir = state_dir.clone();
            let b = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                b.wait();
                load_or_init_state(&dir, 1_700_000_000).expect("load_or_init_state")
            }));
        }
        {
            let dir = state_dir.clone();
            let b = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                b.wait();
                mark_notice_shown(&dir, 1_700_000_001).expect("mark_notice_shown")
            }));
        }

        let results: Vec<_> = handles
            .into_iter()
            .map(|h| h.join().expect("worker thread panicked"))
            .collect();

        let expected_id = &results[0].anonymous_id;
        for st in &results[1..] {
            assert_eq!(
                &st.anonymous_id, expected_id,
                "round {round}: concurrent callers minted distinct anonymous_id values"
            );
        }

        let on_disk = read_state_file_readonly(&state_dir.join(TELEMETRY_STATE_FILENAME))
            .expect("read final telemetry.json")
            .expect("telemetry.json must exist");
        assert_eq!(
            on_disk.anonymous_id, *expected_id,
            "round {round}: on-disk anonymous_id diverged from callers"
        );
        assert_eq!(
            on_disk.notice_shown_at_unix,
            Some(1_700_000_001),
            "round {round}: notice_shown_at_unix was clobbered back to None"
        );

        let state_mode = fs::symlink_metadata(state_dir.join(TELEMETRY_STATE_FILENAME))
            .expect("stat telemetry.json")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(state_mode, 0o600, "telemetry.json must be 0o600");

        let lock_mode = fs::symlink_metadata(state_dir.join(TELEMETRY_STATE_LOCK_FILENAME))
            .expect("stat telemetry-state.lock")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(lock_mode, 0o600, "telemetry-state.lock must be 0o600");
    }
}

#[test]
fn scrub_ips_redacts_ipv4_after_hex_separators_and_preserves_boundaries() {
    let cases = [
        // Issue #144: IPv4 preceded by hex/word tokens and `:` or `.`
        ("peer cafe:192.168.1.5 failed", "peer cafe:<ip> failed"),
        ("peer dead.10.0.0.1 failed", "peer dead.<ip> failed"),
        ("dead0.10.0.0.1", "dead0.<ip>"),
        ("node1.192.168.1.5", "node1.<ip>"),
        ("deadbeef:10.0.0.1:8080", "deadbeef:<ip>"),
        ("dead:beef:192.168.1.5", "dead:beef:<ip>"),
        ("foo:192.168.1.5", "foo:<ip>"),
        ("a.b.192.168.1.5", "a.b.<ip>"),
        // IPv4:port, adjacent IPv4/IPv6 literals, and port boundary guards
        ("dial 192.168.1.5:8080.", "dial <ip>."),
        ("192.168.1.5:10.0.0.1", "<ip>:<ip>"),
        ("192.168.1.5:8080bar", "<ip>:8080bar"),
        ("192.168.1.5:8080.1", "<ip>:8080.1"),
        (
            "192.168.1.5:8080: connection refused",
            "<ip>: connection refused",
        ),
        ("192.168.1.5:2001:db8::1", "<ip>:<ip>"),
        ("192.168.1.5:1234::1", "<ip>:<ip>"),
        ("192.168.1.5:fe80::1", "<ip>:<ip>"),
        // Valid IPv6 (including IPv4-mapped, label-prefixed, and trailing-delimiter forms)
        ("from ::ffff:192.168.1.5", "from <ip>"),
        ("listen [::1]:8080", "listen <ip>:8080"),
        ("link fe80::1%eth0", "link <ip>%eth0"),
        ("2001:db8::1:timeout", "<ip>:timeout"),
        ("2001:db8::1:error", "<ip>:error"),
        ("2001:db8::1:failed", "<ip>:failed"),
        ("2001:db8::1.local", "<ip>.local"),
        ("2001:db8::1.com", "<ip>.com"),
        ("192.168.1.5:2001:db8::1:error", "<ip>:<ip>:error"),
        ("host:2001:db8::1", "host:<ip>"),
        ("node:2001:db8::1", "node:<ip>"),
        ("ipv6:2001:db8::1", "ipv6:<ip>"),
        ("rig-1:::1", "rig-1:<ip>"),
        ("host:::1", "host:<ip>"),
        ("host:::ffff:192.168.1.5", "host:<ip>"),
        // Non-IP version numbers, 5-octet dotted numbers, non-IPv6 colons, and attached identifiers stay intact
        (
            "vers v1.2.3.4 1.2.3.4.5 10.0.0.1.2 999.1.2.3 999.1.2.3.4 192.168.1.5.0 dead0.1.2.3.4.5 1.2.3 foo192.168.1.5 192.168.1.5bar foo::1 a:b::foo 2001:db8::1foo 01:02:03:04:05:06:07:08:09",
            "vers v1.2.3.4 1.2.3.4.5 10.0.0.1.2 999.1.2.3 999.1.2.3.4 192.168.1.5.0 dead0.1.2.3.4.5 1.2.3 foo192.168.1.5 192.168.1.5bar foo::1 a:b::foo 2001:db8::1foo 01:02:03:04:05:06:07:08:09",
        ),
    ];

    for (raw, expected) in cases {
        assert_eq!(
            scrub_message(raw, &[], None),
            expected,
            "unexpected scrub_message output for `{raw}`"
        );
    }
}

#[test]
fn scrub_message_redacts_http_headers_and_prefixed_or_json_kv_secrets() {
    let cases = [
        ("Authorization: Token s3cr3t", &["s3cr3t"][..]),
        ("Proxy-Authorization: Custom abc", &["abc"][..]),
        ("Cookie: sid=123; csrf=456", &["sid=123", "csrf=456"][..]),
        (
            "Set-Cookie: sid=123; HttpOnly",
            &["sid=123", "HttpOnly"][..],
        ),
        (
            "CF-Access-Client-Secret: cf_super_secret",
            &["cf_super_secret"][..],
        ),
        ("\"Authorization\": \"Token s3cr3t\"", &["s3cr3t"][..]),
        ("auth_token=xyz", &["xyz"][..]),
        ("client_secret=xyz", &["xyz"][..]),
        ("db_password=xyz", &["xyz"][..]),
        ("{\"api_key\": \"xyz\"}", &["xyz"][..]),
    ];

    for (raw, forbidden_list) in cases {
        let scrubbed = scrub_message(raw, &[], None);
        assert!(
            scrubbed.contains("<redacted>"),
            "expected <redacted> in `{scrubbed}` for `{raw}`"
        );
        assert!(
            !scrubbed.contains("<redacted>>"),
            "malformed double-angle redaction in `{scrubbed}` for `{raw}`"
        );
        for forbidden in forbidden_list {
            assert!(
                !scrubbed.contains(forbidden),
                "scrubbed `{raw}` still leaked `{forbidden}`: `{scrubbed}`"
            );
        }
    }

    // Mid-word false positive guard and Rust `::` path guard stay intact.
    assert_eq!(
        scrub_message("notatoken=keepme", &[], None),
        "notatoken=keepme"
    );
    assert_eq!(
        scrub_message("foo::secret::bar", &[], None),
        "foo::secret::bar"
    );

    // Leading `<redacted>` from step 1 (`redact_secrets_with_base64`) must not bail out
    // early and leak trailing header/token suffixes.
    let continuation_cases = [
        (
            "Cookie: KNOWN_SECRET; csrf=SECRET_CSRF",
            &["KNOWN_SECRET"][..],
            &["KNOWN_SECRET", "SECRET_CSRF"][..],
            "Cookie: <redacted>",
        ),
        (
            "Cookie: sid=KNOWN_SECRET; csrf=SECRET_CSRF",
            &["KNOWN_SECRET"][..],
            &["KNOWN_SECRET", "SECRET_CSRF"][..],
            "Cookie: <redacted>",
        ),
        (
            "Authorization: KNOWN_SECRET extra_secret",
            &["KNOWN_SECRET"][..],
            &["KNOWN_SECRET", "extra_secret"][..],
            "Authorization: <redacted>",
        ),
        (
            "Bearer KNOWN_SECRET.jwt_sig",
            &["KNOWN_SECRET"][..],
            &["KNOWN_SECRET", "jwt_sig"][..],
            "Bearer <redacted>",
        ),
        (
            "token=KNOWN_SECRET_tail",
            &["KNOWN_SECRET"][..],
            &["KNOWN_SECRET", "_tail"][..],
            "token=<redacted>",
        ),
    ];
    for (raw, secrets, forbidden_list, expected) in continuation_cases {
        let scrubbed = scrub_message(raw, secrets, None);
        assert_eq!(
            scrubbed, expected,
            "unexpected continuation scrub for `{raw}`"
        );
        for forbidden in forbidden_list {
            assert!(
                !scrubbed.contains(forbidden),
                "scrubbed `{raw}` leaked `{forbidden}`: `{scrubbed}`"
            );
        }
    }

    // Quoted-parameter headers (`Digest`, `OAuth`, `Set-Cookie`) and quoted-message embedding.
    let digest = scrub_message(
        "Authorization: Digest username=\"alice\", nonce=\"dcd98b\", response=\"6629fae\"",
        &[],
        None,
    );
    assert_eq!(digest, "Authorization: <redacted>");

    let oauth = scrub_message("Authorization: OAuth oauth_signature=\"s3cr3t\"", &[], None);
    assert_eq!(oauth, "Authorization: <redacted>");

    let quoted_cookie = scrub_message("Set-Cookie: sid=\"s3cr3t\"; HttpOnly", &[], None);
    assert_eq!(quoted_cookie, "Set-Cookie: <redacted>");

    let embedded = scrub_message("msg=\"Authorization: Token s3cr3t\" ok", &[], None);
    assert_eq!(embedded, "msg=\"Authorization: <redacted>\" ok");

    // Multi-byte UTF-8 characters inside bearer/kv/header values must never panic on char boundaries.
    let utf8_cases = [
        ("Bearer héllo", "Bearer <redacted>"),
        ("password=pässwörd", "password=<redacted>"),
        ("Authorization: Token sêcrét", "Authorization: <redacted>"),
        ("Cookie: sid=\"sêcrét\"", "Cookie: <redacted>"),
        (
            "\"Authorization\": \"sê\\écrét\"",
            "\"Authorization\": \"<redacted>\"",
        ),
        ("password=\"päs\\éwörd\"", "password=\"<redacted>\""),
    ];
    for (raw, expected) in utf8_cases {
        assert_eq!(
            scrub_message(raw, &[], None),
            expected,
            "unexpected UTF-8 scrub output for `{raw}`"
        );
    }
}
