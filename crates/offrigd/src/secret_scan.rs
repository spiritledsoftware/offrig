use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use aho_corasick::AhoCorasick;
use offrig_protocol::{ErrorCode, ErrorFrame, SecretMatch, SecretScanResponse};

pub(crate) const MIN_SECRET_PATTERN_LEN: usize = 8;
pub(crate) const MAX_SECRET_WINDOW_LEN: usize = 256;
pub(crate) const DEFAULT_MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;
pub(crate) const DEFAULT_SCAN_TIMEOUT_SECS: u64 = 120;
pub(crate) const ENV_SECRET_SCAN_MAX_FILE_BYTES: &str = "OFFRIG_SECRET_SCAN_MAX_FILE_BYTES";
pub(crate) const ENV_SECRET_SCAN_TIMEOUT_SECS: &str = "OFFRIG_SECRET_SCAN_TIMEOUT_SECS";

const CHUNK_BYTES: usize = 64 * 1024;

const SKIP_PREFIXES: &[&str] = &[
    "proc",
    "sys",
    "dev",
    "run",
    "var/lib/docker",
    "var/lib/containerd",
    "usr/local/lib/offrig/offrigd",
    "var/cache/offrig/pnpm-store",
    "var/cache/offrig/cargo/registry/cache",
    "var/cache/offrig/uv",
    "var/cache/offrig/mise-cache",
];

const SYSTEM_LARGE_FILE_PREFIXES: &[&str] = &["usr/", "lib/", "lib64/", "bin/", "sbin/"];

/// RAM-only registry of injected secrets and minted git tokens held inside `offrigd supervisor`.
///
/// Never persisted to disk or logged. Stores a set of values per logical name so secret rotation
/// or multiple repo-scoped `git:<host>` tokens never evict earlier leaked values from pre-snapshot
/// scanning. Tracks the set of `(name, values)` entries verified by the last clean scan so
/// incremental `ctime >= started` scans stay sound.
#[derive(Default)]
pub(crate) struct SecretRegistry {
    entries: BTreeMap<String, BTreeSet<String>>,
    last_clean_snapshot: Option<BTreeMap<String, BTreeSet<String>>>,
}

impl SecretRegistry {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn register(&mut self, name: String, value: String) {
        if value.is_empty() {
            return;
        }
        self.entries.entry(name).or_default().insert(value);
    }

    pub(crate) fn effective_map(
        &self,
        extra_secrets: &[(String, String)],
    ) -> BTreeMap<String, BTreeSet<String>> {
        let mut combined = self.entries.clone();
        for (k, v) in extra_secrets {
            if !v.is_empty() {
                combined.entry(k.clone()).or_default().insert(v.clone());
            }
        }
        combined
    }

    /// Decide whether a full scan is required (first boot, forced, or any unseen/changed secret).
    pub(crate) fn needs_full_scan(
        &self,
        force_full_scan: bool,
        effective: &BTreeMap<String, BTreeSet<String>>,
    ) -> bool {
        if force_full_scan {
            return true;
        }
        match &self.last_clean_snapshot {
            None => true,
            Some(prev) => prev != effective,
        }
    }

    /// Record that `effective` passed a clean scan (0 matches).
    pub(crate) fn mark_clean(&mut self, effective: BTreeMap<String, BTreeSet<String>>) {
        // Retain all values in RAM for the remainder of this Sandbox boot.
        for (k, vals) in &effective {
            self.entries
                .entry(k.clone())
                .or_default()
                .extend(vals.iter().cloned());
        }
        self.last_clean_snapshot = Some(effective);
    }
}

/// Configurable parameters for a pure-Rust filesystem secret scan.
#[derive(Debug, Clone)]
pub(crate) struct SecretScanOptions {
    pub root: PathBuf,
    pub runtime_dir: Option<PathBuf>,
    pub started_ctime: Option<(i64, i64)>,
    pub full_scan: bool,
    pub max_file_bytes: u64,
    pub timeout: Duration,
}

impl SecretScanOptions {
    pub(crate) fn from_env(
        root: PathBuf,
        runtime_dir: Option<PathBuf>,
        started_ctime: Option<(i64, i64)>,
        full_scan: bool,
    ) -> Self {
        let max_file_bytes = std::env::var(ENV_SECRET_SCAN_MAX_FILE_BYTES)
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(DEFAULT_MAX_FILE_BYTES);
        let timeout_secs = std::env::var(ENV_SECRET_SCAN_TIMEOUT_SECS)
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(DEFAULT_SCAN_TIMEOUT_SECS);
        Self {
            root,
            runtime_dir,
            started_ctime,
            full_scan,
            max_file_bytes,
            timeout: Duration::from_secs(timeout_secs),
        }
    }
}

/// Execute a streaming `aho-corasick` scan over `options.root` without following symlinks.
pub(crate) fn run_secret_scan(
    secrets: &BTreeMap<String, BTreeSet<String>>,
    options: &SecretScanOptions,
) -> Result<SecretScanResponse, ErrorFrame> {
    let mut pattern_bytes: Vec<Vec<u8>> = Vec::new();
    let mut pattern_names: Vec<String> = Vec::new();
    let mut distinct_names: HashSet<String> = HashSet::new();

    for (name, values) in secrets {
        for value in values {
            let extracted = extract_secret_patterns(value);
            if extracted.is_empty() {
                continue;
            }
            distinct_names.insert(name.clone());
            for pat in extracted {
                pattern_bytes.push(pat);
                pattern_names.push(name.clone());
            }
        }
    }

    if pattern_bytes.is_empty() {
        return Ok(SecretScanResponse {
            matches: Vec::new(),
            files_scanned: 0,
            files_skipped_large: 0,
            full_scan: options.full_scan,
        });
    }

    let max_pat_len = pattern_bytes.iter().map(Vec::len).max().unwrap_or(1);
    let overlap = max_pat_len.saturating_sub(1);
    let ac = AhoCorasick::new(&pattern_bytes).map_err(|err| {
        ErrorFrame::new(
            ErrorCode::Internal,
            format!("failed building secret-scan automaton: {err}"),
        )
    })?;

    let total_secret_names = distinct_names.len();
    let deadline = Instant::now() + options.timeout;
    let runtime_rel = options.runtime_dir.as_deref().and_then(|rt| {
        rt.strip_prefix(&options.root)
            .ok()
            .map(normalize_rel_path)
            .or_else(|| {
                let canon_root = fs::canonicalize(&options.root).ok()?;
                let canon_rt = fs::canonicalize(rt).ok()?;
                canon_rt
                    .strip_prefix(&canon_root)
                    .ok()
                    .map(normalize_rel_path)
            })
    });

    let mut matches: BTreeSet<SecretMatch> = BTreeSet::new();
    let mut files_scanned = 0u64;
    let mut files_skipped_large = 0u64;
    let mut stack: Vec<(PathBuf, String)> = vec![(options.root.clone(), String::new())];
    let mut read_buf = vec![0u8; CHUNK_BYTES];
    let mut window = Vec::with_capacity(CHUNK_BYTES + overlap);

    while let Some((dir_path, rel_dir)) = stack.pop() {
        if Instant::now() >= deadline {
            return Err(ErrorFrame::new(
                ErrorCode::LimitExceeded,
                format!(
                    "secret_scan_timeout exceeded after {}s (raise via `{ENV_SECRET_SCAN_TIMEOUT_SECS}`)",
                    options.timeout.as_secs()
                ),
            ));
        }
        let Ok(entries) = fs::read_dir(&dir_path) else {
            continue;
        };
        for entry in entries.flatten() {
            let file_name = entry.file_name();
            let name_str = file_name.to_string_lossy();
            let rel_path = if rel_dir.is_empty() {
                name_str.into_owned()
            } else {
                format!("{rel_dir}/{name_str}")
            };
            if should_skip_path(&rel_path, runtime_rel.as_deref()) {
                continue;
            }
            let full_path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&full_path) else {
                continue;
            };
            let ftype = meta.file_type();
            if ftype.is_symlink() {
                continue;
            }
            if ftype.is_dir() {
                stack.push((full_path, rel_path));
                continue;
            }
            if !ftype.is_file() {
                continue;
            }

            if !options.full_scan
                && let Some((started_sec, started_nsec)) = options.started_ctime
                && (meta.ctime(), meta.ctime_nsec()) < (started_sec, started_nsec)
            {
                continue;
            }

            if meta.len() > options.max_file_bytes {
                if !is_system_large_file(&rel_path) {
                    files_skipped_large += 1;
                }
                continue;
            }

            let display_path = format!("/{rel_path}");
            match scan_single_file(
                &full_path,
                &ac,
                &pattern_names,
                total_secret_names,
                overlap,
                options.max_file_bytes,
                deadline,
                options.timeout,
                &mut read_buf,
                &mut window,
            )? {
                FileScanOutcome::Skipped => {}
                FileScanOutcome::Scanned(found_names) => {
                    files_scanned += 1;
                    for secret_name in found_names {
                        matches.insert(SecretMatch {
                            path: display_path.clone(),
                            secret_name,
                        });
                    }
                }
            }
        }
    }

    Ok(SecretScanResponse {
        matches: matches.into_iter().collect(),
        files_scanned,
        files_skipped_large,
        full_scan: options.full_scan,
    })
}

enum FileScanOutcome {
    Skipped,
    Scanned(BTreeSet<String>),
}

#[allow(clippy::too_many_arguments)]
fn scan_single_file(
    path: &Path,
    ac: &AhoCorasick,
    pattern_names: &[String],
    total_secret_names: usize,
    overlap: usize,
    max_file_bytes: u64,
    deadline: Instant,
    timeout: Duration,
    read_buf: &mut [u8],
    window: &mut Vec<u8>,
) -> Result<FileScanOutcome, ErrorFrame> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    opts.custom_flags(libc_o_nofollow_nonblock());
    let Ok(mut file) = opts.open(path) else {
        return Ok(FileScanOutcome::Skipped);
    };
    let Ok(meta) = file.metadata() else {
        return Ok(FileScanOutcome::Skipped);
    };
    if !meta.file_type().is_file() || meta.len() > max_file_bytes {
        return Ok(FileScanOutcome::Skipped);
    }

    window.clear();
    let mut found: BTreeSet<String> = BTreeSet::new();
    let mut total_read = 0u64;

    loop {
        if Instant::now() >= deadline {
            return Err(ErrorFrame::new(
                ErrorCode::LimitExceeded,
                format!(
                    "secret_scan_timeout exceeded after {}s (raise via `{ENV_SECRET_SCAN_TIMEOUT_SECS}`)",
                    timeout.as_secs()
                ),
            ));
        }
        let n = match file.read(read_buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        total_read = total_read.saturating_add(n as u64);
        window.extend_from_slice(&read_buf[..n]);

        for mat in ac.find_overlapping_iter(window.as_slice()) {
            let name = &pattern_names[mat.pattern().as_usize()];
            found.insert(name.clone());
            if found.len() >= total_secret_names {
                return Ok(FileScanOutcome::Scanned(found));
            }
        }

        if overlap > 0 && window.len() > overlap {
            let keep_from = window.len() - overlap;
            window.copy_within(keep_from.., 0);
            window.truncate(overlap);
        } else if overlap == 0 {
            window.clear();
        }

        if total_read >= max_file_bytes {
            break;
        }
    }

    Ok(FileScanOutcome::Scanned(found))
}

fn libc_o_nofollow_nonblock() -> i32 {
    use rustix::fs::OFlags;
    (OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32
}

fn normalize_rel_path(path: &Path) -> String {
    path.to_string_lossy()
        .trim_start_matches('/')
        .trim_end_matches('/')
        .to_string()
}

fn should_skip_path(rel_path: &str, runtime_rel: Option<&str>) -> bool {
    if let Some(rt) = runtime_rel
        && !rt.is_empty()
        && (rel_path == rt || rel_path.starts_with(&format!("{rt}/")))
    {
        return true;
    }
    for prefix in SKIP_PREFIXES {
        if rel_path == *prefix || rel_path.starts_with(&format!("{prefix}/")) {
            return true;
        }
    }
    false
}

fn is_system_large_file(rel_path: &str) -> bool {
    SYSTEM_LARGE_FILE_PREFIXES
        .iter()
        .any(|p| rel_path.starts_with(p))
}

/// Extract canonical raw + 0/1/2-offset alignment-invariant Base64 (plus URL-safe) patterns
/// for a single secret value.
pub(crate) fn extract_secret_patterns(value: &str) -> Vec<Vec<u8>> {
    let selected = select_representative_line(value);
    let raw = selected.as_bytes();
    if raw.len() < MIN_SECRET_PATTERN_LEN {
        return Vec::new();
    }
    let window = if raw.len() > MAX_SECRET_WINDOW_LEN {
        let start = (raw.len() - MAX_SECRET_WINDOW_LEN) / 2;
        &raw[start..start + MAX_SECRET_WINDOW_LEN]
    } else {
        raw
    };

    let mut patterns: BTreeSet<Vec<u8>> = BTreeSet::new();
    patterns.insert(window.to_vec());

    for offset in 0..3usize {
        let mut padded = Vec::with_capacity(offset + window.len());
        padded.resize(offset, 0u8);
        padded.extend_from_slice(window);

        let encoded = base64_encode_nopad(&padded);
        let drop_head = match offset {
            0 => 0,
            1 => 2,
            2 => 3,
            _ => unreachable!(),
        };
        let drop_tail = if padded.len().is_multiple_of(3) { 0 } else { 1 };
        if encoded.len() > drop_head + drop_tail {
            let core = &encoded[drop_head..encoded.len() - drop_tail];
            if core.len() >= MIN_SECRET_PATTERN_LEN {
                patterns.insert(core.as_bytes().to_vec());
                if core.contains('+') || core.contains('/') {
                    let url_safe: String = core
                        .chars()
                        .map(|c| match c {
                            '+' => '-',
                            '/' => '_',
                            other => other,
                        })
                        .collect();
                    patterns.insert(url_safe.into_bytes());
                }
            }
        }
    }

    patterns.into_iter().collect()
}

/// Strip PEM armor lines (`-----BEGIN ...-----` / `-----END ...-----`) and select the
/// middle-most longest non-empty line for multi-line secrets.
fn select_representative_line(value: &str) -> &str {
    if !value.contains('\n') && !value.contains('\r') {
        return value;
    }
    let candidates: Vec<&str> = value
        .lines()
        .map(str::trim)
        .filter(|line| {
            !line.is_empty()
                && !(line.starts_with("-----BEGIN ") && line.ends_with("-----"))
                && !(line.starts_with("-----END ") && line.ends_with("-----"))
        })
        .collect();
    if candidates.is_empty() {
        return "";
    }
    let max_len = candidates.iter().map(|l| l.len()).max().unwrap_or(0);
    let longest: Vec<&str> = candidates
        .into_iter()
        .filter(|l| l.len() == max_len)
        .collect();
    longest[longest.len() / 2]
}

const B64_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_encode_nopad(input: &[u8]) -> String {
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    let (chunks, rem) = input.as_chunks::<3>();
    for chunk in chunks {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        out.push(B64_STD[((n >> 18) & 0x3F) as usize] as char);
        out.push(B64_STD[((n >> 12) & 0x3F) as usize] as char);
        out.push(B64_STD[((n >> 6) & 0x3F) as usize] as char);
        out.push(B64_STD[(n & 0x3F) as usize] as char);
    }
    match rem.len() {
        1 => {
            let n = u32::from(rem[0]) << 16;
            out.push(B64_STD[((n >> 18) & 0x3F) as usize] as char);
            out.push(B64_STD[((n >> 12) & 0x3F) as usize] as char);
        }
        2 => {
            let n = (u32::from(rem[0]) << 16) | (u32::from(rem[1]) << 8);
            out.push(B64_STD[((n >> 18) & 0x3F) as usize] as char);
            out.push(B64_STD[((n >> 12) & 0x3F) as usize] as char);
            out.push(B64_STD[((n >> 6) & 0x3F) as usize] as char);
        }
        _ => {}
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SCAN_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

    struct ScanTempDir {
        root: PathBuf,
    }

    impl ScanTempDir {
        fn new(tag: &str) -> Self {
            let n = SCAN_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let root =
                std::env::temp_dir().join(format!("offrigd-scan-{tag}-{}-{n}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(&root).unwrap();
            Self { root }
        }
    }

    impl Drop for ScanTempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn base64_alignment_invariant_patterns_match_all_prefix_and_suffix_offsets() {
        let secret = "sk_live_9876543210_secret!";
        let patterns = extract_secret_patterns(secret);
        let ac = AhoCorasick::new(&patterns).unwrap();

        for prefix_len in 0..6 {
            for suffix_len in 0..6 {
                let mut payload = vec![b'X'; prefix_len];
                payload.extend_from_slice(secret.as_bytes());
                payload.extend(std::iter::repeat_n(b'Y', suffix_len));
                let b64 = base64_encode_nopad(&payload);
                assert!(
                    ac.is_match(b64.as_bytes()),
                    "missed std b64 for prefix={prefix_len} suffix={suffix_len}: {b64}"
                );
                let url_safe = b64.replace('+', "-").replace('/', "_");
                assert!(
                    ac.is_match(url_safe.as_bytes()),
                    "missed url-safe b64 for prefix={prefix_len} suffix={suffix_len}: {url_safe}"
                );
            }
        }
    }

    #[test]
    fn pem_armor_stripping_min_length_and_256_byte_window() {
        assert!(extract_secret_patterns("short7!").is_empty());

        let pem = "\
-----BEGIN PRIVATE KEY-----
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
MIDDLE_SECRET_BODY_LINE_1234567890_ABCDEFGHIJKLMNOPQRSTUVWX12345
ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ
-----END PRIVATE KEY-----
";
        let pats = extract_secret_patterns(pem);
        assert!(
            pats.iter()
                .any(|p| p == b"MIDDLE_SECRET_BODY_LINE_1234567890_ABCDEFGHIJKLMNOPQRSTUVWX12345")
        );

        let long_secret = format!("{}MIDDLE_MARKER_XYZ{}", "a".repeat(200), "b".repeat(200));
        let long_pats = extract_secret_patterns(&long_secret);
        assert!(long_pats.iter().any(|p| {
            p.len() == MAX_SECRET_WINDOW_LEN
                && p.windows(b"MIDDLE_MARKER_XYZ".len())
                    .any(|w| w == b"MIDDLE_MARKER_XYZ")
        }));
    }

    #[test]
    fn scans_across_chunk_boundaries_respects_ctime_skips_caches_and_symlinks() {
        let tmp = ScanTempDir::new("e2e");
        let secret = "offrig_test_secret_token_9999";

        // File straddling the 64 KiB chunk boundary.
        let boundary_file = tmp.root.join("tmp/leak");
        fs::create_dir_all(boundary_file.parent().unwrap()).unwrap();
        let mut boundary_bytes = vec![b'0'; CHUNK_BYTES - 10];
        boundary_bytes.extend_from_slice(secret.as_bytes());
        boundary_bytes.extend_from_slice(&[0u8, 0xff, 0xfe]); // binary bytes
        fs::write(&boundary_file, &boundary_bytes).unwrap();

        // Skipped canonical cache directory containing the secret must NOT trigger.
        let cached = tmp.root.join("var/cache/offrig/pnpm-store/secret.txt");
        fs::create_dir_all(cached.parent().unwrap()).unwrap();
        fs::write(&cached, secret).unwrap();

        // Symlink pointing to leak must NOT be followed or duplicated.
        symlink(&boundary_file, tmp.root.join("tmp/leak-link")).unwrap();

        // Large file exceeding cap increments files_skipped_large.
        let big = tmp.root.join("workspace/big.bin");
        fs::create_dir_all(big.parent().unwrap()).unwrap();
        fs::write(&big, vec![b'a'; 2048]).unwrap();

        let mut secrets: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        secrets
            .entry("API_KEY".to_string())
            .or_default()
            .insert(secret.to_string());

        let opts = SecretScanOptions {
            root: tmp.root.clone(),
            runtime_dir: Some(tmp.root.join("run/offrig")),
            started_ctime: None,
            full_scan: true,
            max_file_bytes: 1024 * 1024,
            timeout: Duration::from_secs(10),
        };
        let resp = run_secret_scan(&secrets, &opts).unwrap();
        assert_eq!(
            resp.matches,
            vec![SecretMatch {
                path: "/tmp/leak".to_string(),
                secret_name: "API_KEY".to_string(),
            }]
        );
        assert!(resp.full_scan);

        // Multi-value retention: registering a second token under the same name (e.g. rotated
        // secret or second repo-scoped `git:<host>` token) NEVER evicts the first token!
        let mut reg = SecretRegistry::new();
        let tok1 = "ghp_first_repo_token_11111111";
        let tok2 = "ghp_second_repo_token_22222222";
        reg.register("git:github.com".to_string(), tok1.to_string());
        reg.register("git:github.com".to_string(), tok2.to_string());
        let leak1 = tmp.root.join("tmp/tok1.txt");
        let leak2 = tmp.root.join("tmp/tok2.txt");
        fs::write(&leak1, tok1).unwrap();
        fs::write(&leak2, tok2).unwrap();
        let eff = reg.effective_map(&[]);
        let multi_resp = run_secret_scan(&eff, &opts).unwrap();
        assert!(
            multi_resp.matches.contains(&SecretMatch {
                path: "/tmp/tok1.txt".to_string(),
                secret_name: "git:github.com".to_string(),
            }),
            "matches={:?}",
            multi_resp.matches
        );
        assert!(
            multi_resp.matches.contains(&SecretMatch {
                path: "/tmp/tok2.txt".to_string(),
                secret_name: "git:github.com".to_string(),
            }),
            "matches={:?}",
            multi_resp.matches
        );
        let _ = fs::remove_file(&leak1);
        let _ = fs::remove_file(&leak2);

        // Incremental scan with started_ctime newer than file skips /tmp/leak.
        let meta = fs::metadata(&boundary_file).unwrap();
        let inc_opts = SecretScanOptions {
            started_ctime: Some((meta.ctime() + 10, 0)),
            full_scan: false,
            max_file_bytes: 1024, // causes big.bin (2048) if touched, but it's older than ctime
            ..opts.clone()
        };
        let inc_resp = run_secret_scan(&secrets, &inc_opts).unwrap();
        assert!(inc_resp.matches.is_empty());
        assert!(!inc_resp.full_scan);

        // Full scan with max_file_bytes = 1024 skips big.bin and reports files_skipped_large == 2 (leak + big).
        let cap_opts = SecretScanOptions {
            max_file_bytes: 1024,
            ..opts
        };
        let cap_resp = run_secret_scan(&secrets, &cap_opts).unwrap();
        assert_eq!(cap_resp.files_skipped_large, 2);
    }

    #[test]
    fn incremental_scan_catches_same_tick_ctime_and_skips_strictly_older() {
        let tmp = ScanTempDir::new("same-tick-ctime");
        let secret = "offrig_same_tick_secret_12345";

        let mut reg = SecretRegistry::new();
        reg.register("SECRET_A".to_string(), secret.to_string());
        let effective = reg.effective_map(&[]);
        reg.mark_clean(effective.clone());
        assert!(!reg.needs_full_scan(false, &effective));

        let leak_file = tmp.root.join("tmp/same_tick_leak.txt");
        fs::create_dir_all(leak_file.parent().unwrap()).unwrap();
        fs::write(&leak_file, secret).unwrap();
        let meta = fs::metadata(&leak_file).unwrap();
        let file_ctime = (meta.ctime(), meta.ctime_nsec());

        // Same-tick write (file ctime == started_ctime) must NOT be skipped.
        let same_tick_opts = SecretScanOptions {
            root: tmp.root.clone(),
            runtime_dir: None,
            started_ctime: Some(file_ctime),
            full_scan: false,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            timeout: Duration::from_secs(10),
        };
        let same_tick_resp = run_secret_scan(&effective, &same_tick_opts).unwrap();
        assert!(!same_tick_resp.full_scan);
        assert_eq!(same_tick_resp.files_scanned, 1);
        assert_eq!(
            same_tick_resp.matches,
            vec![SecretMatch {
                path: "/tmp/same_tick_leak.txt".to_string(),
                secret_name: "SECRET_A".to_string(),
            }]
        );

        // Strictly older file (file ctime < started_ctime) is still skipped.
        let newer_ctime = if file_ctime.1 >= 999_999_999 {
            (file_ctime.0 + 1, 0)
        } else {
            (file_ctime.0, file_ctime.1 + 1)
        };
        let older_opts = SecretScanOptions {
            started_ctime: Some(newer_ctime),
            ..same_tick_opts
        };
        let older_resp = run_secret_scan(&effective, &older_opts).unwrap();
        assert_eq!(older_resp.files_scanned, 0);
        assert!(older_resp.matches.is_empty());
    }

    #[test]
    fn scans_workspace_dotdirs_and_non_runtime_tmp_dirs_while_skipping_canonical_cache_and_runtime_dir()
     {
        let tmp = ScanTempDir::new("exact-skips");
        let secret = "offrig_exact_skip_boundary_secret_1234";
        let runtime_dir = tmp.root.join("tmp/offrig-run-1000");

        let must_detect = [
            "workspace/.pnpm-store/a",
            "workspace/.pnpm/a",
            "workspace/.bun/a",
            "workspace/tmp/offrig-run-1000/a",
            "tmp/offrig-run-other/a",
        ];
        for rel in must_detect {
            let p = tmp.root.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, secret).unwrap();
        }

        let must_skip = [
            tmp.root.join("var/cache/offrig/pnpm-store/a"),
            runtime_dir.join("a"),
        ];
        for p in must_skip {
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, secret).unwrap();
        }

        let mut secrets: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        secrets
            .entry("API_KEY".to_string())
            .or_default()
            .insert(secret.to_string());

        let opts = SecretScanOptions {
            root: tmp.root.clone(),
            runtime_dir: Some(runtime_dir),
            started_ctime: None,
            full_scan: true,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            timeout: Duration::from_secs(10),
        };
        let resp = run_secret_scan(&secrets, &opts).unwrap();
        let found_paths: BTreeSet<String> = resp.matches.into_iter().map(|m| m.path).collect();
        let expected_paths: BTreeSet<String> =
            must_detect.iter().map(|rel| format!("/{rel}")).collect();
        assert_eq!(found_paths, expected_paths);
    }
}
