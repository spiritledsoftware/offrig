//! Pure-Rust zero-`regex` pre-spool scrubber for Sentry error and panic payloads (`ADR-0023`).
//!
//! Always runs **before** any record touches `telemetry-queue.jsonl` on disk so raw error
//! messages containing secrets, URLs, emails, IPs, or local paths are never persisted.

use crate::secrets::redact_secrets_with_base64;

pub const MAX_SCRUBBED_MESSAGE_BYTES: usize = 512;

/// Best-effort parsed `OFFRIGD_PANIC` stderr marker emitted by `crates/offrigd`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerPanicMarker {
    pub file: String,
    pub line: u32,
    pub col: u32,
    pub message: String,
}

const SECRET_HEADER_KEYS: &[&str] = &[
    "authorization:",
    "proxy-authorization:",
    "cookie:",
    "set-cookie:",
    "x-api-key:",
    "x-access-token:",
    "cf-access-client-secret:",
    "cf-access-client-id:",
];

const SECRET_KV_KEYS: &[&str] = &[
    "token",
    "api_key",
    "apikey",
    "api-key",
    "password",
    "passwd",
    "secret",
    "access_token",
    "refresh_token",
    "private_key",
    "client_secret",
    "session_id",
    "cookie",
];

const TOKEN_PREFIXES: &[&str] = &[
    "sk_",
    "sk-",
    "pk_",
    "phc_",
    "phx_",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "github_pat_",
    "dtn_",
    "e2b_",
    "vcp_",
    "vca_",
    "vck_",
    "eyJ",
];

const URL_SCHEMES: &[&str] = &[
    "https://", "http://", "ssh://", "wss://", "ws://", "unix://", "file://",
];

/// Scrub an error or panic message in strict order before spooling:
/// 1. Runtime resolved secrets (raw + base64) via `crate::secrets::redact_secrets_with_base64`
/// 2. Auth headers (`Bearer`, `Basic`, `Authorization:`) & known token prefixes
/// 3. URLs/URIs & `git@host:path` → `<url>`
/// 4. Emails / `user@host` → `<addr>`
/// 5. IPv4 & IPv6 literals → `<ip>`
/// 6. `$HOME`, `~/...`, Unix/Windows/backtick-quoted paths → `<path>`
/// 7. Strip control chars/newlines and UTF-8-safely truncate to `<= 512` bytes.
pub fn scrub_message(raw: &str, secret_values: &[&str], home_dir: Option<&str>) -> String {
    let step1 = redact_secrets_with_base64(raw, secret_values);
    let step2 = scrub_auth_and_tokens(&step1);
    let step3 = scrub_urls(&step2);
    let step4 = scrub_emails(&step3);
    let step5 = scrub_ips(&step4);
    let step6 = scrub_paths(&step5, home_dir);
    sanitize_and_truncate(&step6, MAX_SCRUBBED_MESSAGE_BYTES)
}

/// Scrub a panic source filename while preserving compile-time `--remap-path-prefix`
/// paths (`/src/...` and `/cargo/...`). Any non-remapped absolute path is reduced to `<path>`.
pub fn scrub_panic_filename(raw_file: &str, _home_dir: Option<&str>) -> String {
    let cleaned: String = raw_file
        .chars()
        .filter(|c| !c.is_control() && !c.is_whitespace())
        .collect();
    if cleaned.is_empty() {
        return "unknown".to_string();
    }
    if cleaned.starts_with("/src/") || cleaned.starts_with("/cargo/") {
        return truncate_utf8(&cleaned, 256).to_string();
    }
    // Relative Rust source paths like `crates/offrig/src/lib.rs` (no `..`, no home prefix) are safe.
    if !cleaned.starts_with('/')
        && !cleaned.starts_with('~')
        && !looks_like_windows_drive_path(&cleaned)
        && !cleaned.starts_with("\\\\")
        && !cleaned.contains("..")
    {
        return truncate_utf8(&cleaned, 256).to_string();
    }
    "<path>".to_string()
}

/// Parse the first bounded `OFFRIGD_PANIC location=<file>:<line>:<col> msg=<msg>` marker line
/// from a Worker `stderr` tail (including when wrapped mid-line inside a Provider error string
/// like `... (stderr: OFFRIGD_PANIC location=... msg=...)`).
pub fn parse_offrigd_panic_marker(stderr_tail: &str) -> Option<WorkerPanicMarker> {
    const MARKER: &str = "OFFRIGD_PANIC location=";
    for line in stderr_tail.lines() {
        let trimmed = line.trim();
        let Some(idx) = trimmed.find(MARKER) else {
            continue;
        };
        let prefix = &trimmed[..idx];
        let mut rest = &trimmed[idx + MARKER.len()..];
        // Providers commonly wrap Worker stderr in `(stderr: ...)` or `(exit=Some(101), stderr=...)`;
        // strip a single matching trailing `)` when `prefix` has more `(` than `)`.
        let open_parens = prefix.bytes().filter(|&b| b == b'(').count();
        let close_parens = prefix.bytes().filter(|&b| b == b')').count();
        if open_parens > close_parens
            && let Some(stripped) = rest.strip_suffix(')')
        {
            rest = stripped;
        }
        let (loc_part, msg_part) = match rest.split_once(" msg=") {
            Some((l, m)) => (l, m),
            None => (rest, ""),
        };
        let mut rsplit = loc_part.rsplitn(3, ':');
        let col = rsplit
            .next()
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0);
        let line_no = rsplit
            .next()
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0);
        let file = rsplit.next().unwrap_or("unknown");
        return Some(WorkerPanicMarker {
            file: scrub_panic_filename(file, None),
            line: line_no,
            col,
            message: msg_part.to_string(),
        });
    }
    None
}

fn scrub_auth_and_tokens(input: &str) -> String {
    let mut s = input.to_string();

    // 1. Full HTTP/JSON header-value scrubbing before scheme/key-value passes so
    //    arbitrary schemes (`Token ...`, `Digest ...`, `AWS4-HMAC-SHA256 ...`) and
    //    multi-pair `Cookie:` / `Set-Cookie:` headers are fully redacted.
    for hdr in SECRET_HEADER_KEYS {
        s = replace_header_value_ci(&s, hdr, "<redacted>");
    }

    // 2. Redact `Bearer <tok>` and `Basic <tok>` case-insensitively.
    for scheme in ["bearer ", "basic "] {
        s = replace_prefixed_token_ci(&s, scheme, "<redacted>");
    }

    // 3. Redact underscore/hyphen-prefixed and colon/JSON key-value pairs.
    for key in SECRET_KV_KEYS {
        s = replace_secret_kv_ci(&s, key, "<redacted>");
    }

    // 4. Redact known secret/API key prefixes.
    for prefix in TOKEN_PREFIXES {
        s = replace_token_prefix(&s, prefix, "<redacted>");
    }

    s
}

fn replace_header_value_ci(
    input: &str,
    header_with_colon_lower: &str,
    replacement: &str,
) -> String {
    let name_lower = header_with_colon_lower.trim_end_matches(':');
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let lower = input.to_ascii_lowercase();
    let mut enclosing_quote: Option<u8> = None;
    let mut i = 0;
    while i < input.len() {
        if lower[i..].starts_with(name_lower) {
            let boundary_ok = i == 0
                || (!bytes[i - 1].is_ascii_alphanumeric()
                    && bytes[i - 1] != b'-'
                    && bytes[i - 1] != b'_');
            if boundary_ok {
                let mut j = i + name_lower.len();
                // Allow optional matching closing quote on JSON-quoted header names (`"Authorization": "..."`).
                let closed_key_quote = if i > 0
                    && (bytes[i - 1] == b'"' || bytes[i - 1] == b'\'')
                    && j < bytes.len()
                    && bytes[j] == bytes[i - 1]
                {
                    j += 1;
                    true
                } else {
                    false
                };
                while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b':' {
                    if closed_key_quote && enclosing_quote == Some(bytes[i - 1]) {
                        enclosing_quote = None;
                    }
                    j += 1;
                    while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                        j += 1;
                    }
                    out.push_str(&input[i..j]);
                    if closed_key_quote
                        && j < bytes.len()
                        && (bytes[j] == b'"' || bytes[j] == b'\'')
                    {
                        let q = bytes[j];
                        out.push(q as char);
                        j += 1;
                        let val_start = j;
                        while j < bytes.len() {
                            if bytes[j] == b'\\' && j + 1 < bytes.len() && bytes[j + 1].is_ascii() {
                                j += 2;
                                continue;
                            }
                            if bytes[j] == q {
                                break;
                            }
                            j += 1;
                        }
                        if j > val_start {
                            out.push_str(replacement);
                        }
                        if j < bytes.len() && bytes[j] == q {
                            out.push(q as char);
                            j += 1;
                        }
                        i = j;
                        continue;
                    } else {
                        let val_start = j;
                        if let Some(eq) = enclosing_quote {
                            while j < bytes.len() {
                                if bytes[j] == b'\\'
                                    && j + 1 < bytes.len()
                                    && bytes[j + 1].is_ascii()
                                    && !matches!(bytes[j + 1], b'\r' | b'\n')
                                {
                                    j += 2;
                                    continue;
                                }
                                if bytes[j] == eq || matches!(bytes[j], b'\r' | b'\n') {
                                    break;
                                }
                                j += 1;
                            }
                        } else {
                            while j < bytes.len() {
                                let b = bytes[j];
                                if matches!(b, b'\r' | b'\n' | b'}' | b']' | b')') {
                                    break;
                                }
                                if b == b'"' || b == b'\'' {
                                    // Consume balanced inline quoted parameters (`username="alice"`,
                                    // `sid="s3cr3t"`) up to the closing quote or line end so
                                    // quoted credentials never bypass header redaction.
                                    let inner_q = b;
                                    j += 1;
                                    while j < bytes.len() {
                                        if bytes[j] == b'\\'
                                            && j + 1 < bytes.len()
                                            && bytes[j + 1].is_ascii()
                                            && !matches!(bytes[j + 1], b'\r' | b'\n')
                                        {
                                            j += 2;
                                            continue;
                                        }
                                        if matches!(bytes[j], b'\r' | b'\n') {
                                            break;
                                        }
                                        if bytes[j] == inner_q {
                                            j += 1;
                                            break;
                                        }
                                        j += 1;
                                    }
                                    continue;
                                }
                                j += 1;
                            }
                        }
                        if j > val_start {
                            out.push_str(replacement);
                        }
                        i = j;
                        continue;
                    }
                }
            }
        }
        if enclosing_quote.is_some()
            && bytes[i] == b'\\'
            && i + 1 < bytes.len()
            && matches!(bytes[i + 1], b'"' | b'\'' | b'\\')
        {
            out.push('\\');
            out.push(bytes[i + 1] as char);
            i += 2;
            continue;
        }
        let ch = input[i..].chars().next().unwrap();
        if matches!(ch, '\r' | '\n') {
            enclosing_quote = None;
        } else if ch == '"' {
            enclosing_quote = match enclosing_quote {
                Some(b'"') => None,
                None => Some(b'"'),
                other => other,
            };
        } else if ch == '\'' {
            enclosing_quote = match enclosing_quote {
                Some(b'\'') => None,
                None if i == 0 || !bytes[i - 1].is_ascii_alphanumeric() => Some(b'\''),
                other => other,
            };
        }
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn replace_prefixed_token_ci(input: &str, prefix_lower: &str, replacement: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let lower = input.to_ascii_lowercase();
    let mut i = 0;
    while i < input.len() {
        if lower[i..].starts_with(prefix_lower) {
            let boundary_ok = i == 0 || !is_word_byte(bytes[i - 1]);
            if boundary_ok {
                let prefix_end = i + prefix_lower.len();
                out.push_str(&input[i..prefix_end]);
                let mut j = prefix_end;
                while j < bytes.len() && bytes[j] == b' ' {
                    out.push(' ');
                    j += 1;
                }
                let tok_start = j;
                while j < bytes.len() {
                    if bytes[j..].starts_with(replacement.as_bytes()) {
                        j += replacement.len();
                        continue;
                    }
                    if is_token_delimiter(bytes[j]) {
                        break;
                    }
                    j += 1;
                }
                if j > tok_start {
                    out.push_str(replacement);
                    i = j;
                    continue;
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn replace_secret_kv_ci(input: &str, key_lower: &str, replacement: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let lower = input.to_ascii_lowercase();
    let mut i = 0;
    while i < input.len() {
        if lower[i..].starts_with(key_lower) {
            let boundary_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
            if boundary_ok {
                let mut j = i + key_lower.len();
                if j < bytes.len() && (bytes[j] == b'"' || bytes[j] == b'\'') {
                    j += 1;
                }
                while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                    j += 1;
                }
                if j < bytes.len()
                    && (bytes[j] == b'=' || (bytes[j] == b':' && bytes.get(j + 1) != Some(&b':')))
                {
                    j += 1;
                    while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                        j += 1;
                    }
                    out.push_str(&input[i..j]);
                    // Handle optional quotes around secret value.
                    let quote = if j < bytes.len() && (bytes[j] == b'"' || bytes[j] == b'\'') {
                        let q = bytes[j];
                        out.push(q as char);
                        j += 1;
                        Some(q)
                    } else {
                        None
                    };
                    let val_start = j;
                    while j < bytes.len() {
                        if let Some(q) = quote {
                            if bytes[j] == b'\\' && j + 1 < bytes.len() && bytes[j + 1].is_ascii() {
                                j += 2;
                                continue;
                            }
                            if bytes[j] == q {
                                break;
                            }
                        } else {
                            if bytes[j..].starts_with(replacement.as_bytes()) {
                                j += replacement.len();
                                continue;
                            }
                            if is_token_delimiter(bytes[j]) || bytes[j] == b'&' {
                                break;
                            }
                        }
                        j += 1;
                    }
                    if j > val_start {
                        out.push_str(replacement);
                    }
                    if let Some(q) = quote
                        && j < bytes.len()
                        && bytes[j] == q
                    {
                        out.push(q as char);
                        j += 1;
                    }
                    i = j;
                    continue;
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn replace_token_prefix(input: &str, prefix: &str, replacement: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < input.len() {
        if input[i..].starts_with(prefix) {
            let boundary_ok = i == 0 || !is_word_byte(bytes[i - 1]);
            if boundary_ok {
                let mut j = i + prefix.len();
                while j < bytes.len() && is_secret_token_char(bytes[j]) {
                    j += 1;
                }
                // Require at least 4 chars after the prefix so ordinary short identifiers aren't touched.
                if j >= i + prefix.len() + 4 {
                    out.push_str(replacement);
                    i = j;
                    continue;
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn scrub_urls(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let lower = input.to_ascii_lowercase();
    let mut i = 0;
    while i < input.len() {
        let matched_scheme = URL_SCHEMES.iter().find(|sc| lower[i..].starts_with(*sc));
        if let Some(sc) = matched_scheme {
            let mut j = i + sc.len();
            while j < bytes.len() && !is_url_delimiter(bytes[j]) {
                j += 1;
            }
            // Strip trailing punctuation like `.` `,` `)` `]` that commonly wraps URLs in prose.
            while j > i + sc.len()
                && matches!(bytes[j - 1], b'.' | b',' | b';' | b')' | b']' | b'>')
            {
                j -= 1;
            }
            out.push_str("<url>");
            i = j;
            continue;
        }
        // `git@host:org/repo(.git)` SCP-style URLs
        if lower[i..].starts_with("git@") && (i == 0 || !is_word_byte(bytes[i - 1])) {
            let mut j = i + 4;
            let mut saw_colon = false;
            while j < bytes.len() && !is_url_delimiter(bytes[j]) {
                if bytes[j] == b':' {
                    saw_colon = true;
                }
                j += 1;
            }
            if saw_colon && j > i + 6 {
                out.push_str("<url>");
                i = j;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn scrub_emails(input: &str) -> String {
    // Scan whitespace/delimiter-separated spans for `local@host` (both email and SSH `user@host`).
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < input.len() {
        if bytes[i] == b'@' {
            // Walk back in `out` to find start of local part.
            let local_start = out
                .bytes()
                .rposition(|b| !is_email_local_byte(b))
                .map_or(0, |pos| pos + 1);
            let local_len = out.len() - local_start;
            let mut j = i + 1;
            while j < bytes.len() && is_host_byte(bytes[j]) {
                j += 1;
            }
            // Strip trailing punctuation from host.
            while j > i + 1 && matches!(bytes[j - 1], b'.' | b'-') {
                j -= 1;
            }
            let host = &input[i + 1..j];
            let local_str = &out[local_start..];
            // Skip Sentry release format like `offrig@0.5.0`.
            let looks_like_version =
                host.bytes().all(|b| b.is_ascii_digit() || b == b'.') && host.contains('.');
            if local_len > 0
                && !host.is_empty()
                && !looks_like_version
                && local_str != "offrig"
                && (host.contains('.') || host == "localhost" || host.len() >= 3)
            {
                out.truncate(local_start);
                out.push_str("<addr>");
                i = j;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn scrub_ips(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < input.len() {
        // Bracketed IPv6 `[::1]` or `[2001:db8::1]`
        if bytes[i] == b'['
            && let Some(rel_end) = input[i + 1..].find(']')
        {
            let inside = &input[i + 1..i + 1 + rel_end];
            if inside.contains(':') && inside.parse::<std::net::Ipv6Addr>().is_ok() {
                out.push_str("<ip>");
                i += rel_end + 2;
                continue;
            }
        }

        // Bare IPv6 (checked before IPv4 so IPv4-mapped IPv6 like `::ffff:192.168.1.5`
        // is redacted as a single `<ip>`).
        if let Some(end) = match_bare_ipv6(input, i) {
            out.push_str("<ip>");
            i = end;
            continue;
        }

        // IPv4 or IPv4:port.
        if let Some(end) = match_ipv4_or_port(input, i) {
            out.push_str("<ip>");
            i = end;
            continue;
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn match_bare_ipv6(input: &str, i: usize) -> Option<usize> {
    let bytes = input.as_bytes();
    let &first = bytes.get(i)?;
    // A bare IPv6 literal starts with a hex digit or `::`.
    let starts_ipv6 =
        first.is_ascii_hexdigit() || (first == b':' && bytes.get(i + 1) == Some(&b':'));
    if !starts_ipv6 {
        return None;
    }
    // Do not start mid-word or mid-IP-token, except after a `:` label separator
    // (e.g. `host:2001:db8::1`, `node:2001:db8::1`, `192.168.1.5:fe80::1`, `host:::1`)
    // where the preceding token is non-empty and not a 1..=4 hex-digit IPv6 hextet.
    let prev_ok = if i == 0 {
        true
    } else if bytes[i - 1] == b':' {
        let mut tok_start = i - 1;
        while tok_start > 0
            && (bytes[tok_start - 1].is_ascii_alphanumeric()
                || matches!(bytes[tok_start - 1], b'.' | b'-' | b'_'))
        {
            tok_start -= 1;
        }
        let prev_tok = &bytes[tok_start..i - 1];
        !prev_tok.is_empty() && !(prev_tok.len() <= 4 && prev_tok.iter().all(u8::is_ascii_hexdigit))
    } else {
        !is_ip_token_byte(bytes[i - 1]) && !bytes[i - 1].is_ascii_alphanumeric()
    };
    if !prev_ok {
        return None;
    }

    let mut j = i;
    while j < bytes.len() && is_ip_token_byte(bytes[j]) {
        j += 1;
    }
    // Trim trailing `.` or `:` so prose punctuation doesn't break parsing.
    let mut end = j;
    while end > i && matches!(bytes[end - 1], b'.' | b':') {
        // Keep `::` for IPv6 loopback/unspecified like `::` or `2001:db8::`.
        if bytes[end - 1] == b':' && end >= i + 2 && bytes[end - 2] == b':' {
            break;
        }
        end -= 1;
    }
    if end == j && end < bytes.len() && bytes[end].is_ascii_alphanumeric() {
        // If scanning stopped mid-word after consuming a hex prefix following a single
        // `:` or `.` separator (e.g. `2001:db8::1:error`, `2001:db8::1:failed`,
        // `2001:db8::1.com`), rewind to before that separator. Preserve `::` so Rust
        // paths like `a:b::foo` or `2001:db8::1foo` stay intact.
        let mut k = j;
        while k > i && bytes[k - 1].is_ascii_hexdigit() {
            k -= 1;
        }
        if k < j
            && k > i
            && matches!(bytes[k - 1], b':' | b'.')
            && !(bytes[k - 1] == b':' && k >= i + 2 && bytes[k - 2] == b':')
        {
            end = k - 1;
            while end > i && matches!(bytes[end - 1], b'.' | b':') {
                if bytes[end - 1] == b':' && end >= i + 2 && bytes[end - 2] == b':' {
                    break;
                }
                end -= 1;
            }
        } else {
            return None;
        }
    }
    let cand = &input[i..end];
    // Require at least two colons for bare IPv6 so `12:34` or `ab:cd` isn't mistaken.
    if cand.bytes().filter(|&b| b == b':').count() >= 2
        && cand.parse::<std::net::Ipv6Addr>().is_ok()
    {
        Some(end)
    } else {
        None
    }
}

fn match_ipv4_or_port(input: &str, i: usize) -> Option<usize> {
    let bytes = input.as_bytes();
    if !bytes.get(i).is_some_and(u8::is_ascii_digit) {
        return None;
    }
    // Reject IPv4 starts immediately following alphanumeric chars (`foo192.168.1.5`, `v1.2.3.4`,
    // `999.1.2.3`) or a numeric/version dot-segment (`1.2.3.4.5`, `10.0.0.1.2`, `999.1.2.3.4`,
    // `v1.2.3.4.5`), while allowing `:` (`cafe:192.168.1.5`, `foo:192.168.1.5`) and non-numeric
    // or alphanumeric/hex dot-segments (`dead.10.0.0.1`, `dead0.10.0.0.1`, `node1.192.168.1.5`).
    if i > 0 {
        let prev = bytes[i - 1];
        if prev.is_ascii_alphanumeric() {
            return None;
        }
        if prev == b'.' {
            let mut seg_start = i - 1;
            while seg_start > 0 && bytes[seg_start - 1].is_ascii_digit() {
                seg_start -= 1;
            }
            if seg_start < i - 1 {
                let purely_numeric =
                    seg_start == 0 || !bytes[seg_start - 1].is_ascii_alphanumeric();
                let version_prefix = seg_start >= 1
                    && matches!(bytes[seg_start - 1], b'v' | b'V')
                    && (seg_start == 1 || !bytes[seg_start - 2].is_ascii_alphanumeric());
                if purely_numeric || version_prefix {
                    return None;
                }
            }
        }
    }

    let mut j = i;
    while j < bytes.len() && (bytes[j].is_ascii_digit() || bytes[j] == b'.') {
        j += 1;
    }
    // Trim trailing `.` so prose punctuation (e.g. `192.168.1.5.`) doesn't break parsing.
    let mut end = j;
    while end > i && bytes[end - 1] == b'.' {
        end -= 1;
    }
    // Reject trailing alphanumeric chars directly attached to the last octet (`192.168.1.5bar`).
    if end == j && end < bytes.len() && bytes[end].is_ascii_alphanumeric() {
        return None;
    }
    if input[i..end].parse::<std::net::Ipv4Addr>().is_err() {
        return None;
    }

    // Consume an optional `:port` suffix (e.g. `192.168.1.5:8080`), unless the digits after `:`
    // are attached to letters (`192.168.1.5:8080bar`), another dotted number (`192.168.1.5:10.0.0.1`),
    // or a bare IPv6 literal (`192.168.1.5:2001:db8::1`).
    if end == j && end < bytes.len() && bytes[end] == b':' {
        let port_start = end + 1;
        let mut port_end = port_start;
        while port_end < bytes.len() && bytes[port_end].is_ascii_digit() {
            port_end += 1;
        }
        if port_end > port_start {
            let followed_by_alpha = port_end < bytes.len() && bytes[port_end].is_ascii_alphabetic();
            let followed_by_dot_digit = port_end + 1 < bytes.len()
                && bytes[port_end] == b'.'
                && bytes[port_end + 1].is_ascii_digit();
            let followed_by_ipv6 =
                bytes.get(port_end) == Some(&b':') && match_bare_ipv6(input, port_start).is_some();
            if !followed_by_alpha && !followed_by_dot_digit && !followed_by_ipv6 {
                return Some(port_end);
            }
        }
    }

    Some(end)
}

fn scrub_paths(input: &str, home_dir: Option<&str>) -> String {
    let mut s = input.to_string();

    // Exact $HOME prefix replacement first (if non-trivial).
    if let Some(home) = home_dir {
        let trimmed = home.trim_end_matches('/');
        if trimmed.len() >= 2 {
            s = replace_path_prefix(&s, trimmed);
        }
    }

    // Backtick-quoted paths like `` `foo/bar/baz.rs` `` -> `` `<path>` ``.
    s = scrub_backtick_paths(&s);

    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < s.len() {
        let prev_ok = i == 0 || is_path_boundary(bytes[i - 1]);

        // `~/...`
        if prev_ok && s[i..].starts_with("~/") {
            let end = consume_path(&s, i);
            out.push_str("<path>");
            i = end;
            continue;
        }

        // Windows drive paths `C:\...` or `C:/...`
        if prev_ok && looks_like_windows_drive_path(&s[i..]) {
            let end = consume_path(&s, i);
            out.push_str("<path>");
            i = end;
            continue;
        }

        // Windows UNC paths `\\server\share`
        if prev_ok
            && s[i..].starts_with("\\\\")
            && s.len() > i + 2
            && !bytes[i + 2].is_ascii_whitespace()
        {
            let end = consume_path(&s, i);
            out.push_str("<path>");
            i = end;
            continue;
        }

        // Unix absolute paths `/seg/seg...` (at least two segments, or single segment under common roots).
        if prev_ok && bytes[i] == b'/' {
            let end = consume_path(&s, i);
            let cand = &s[i..end];
            if cand.len() >= 3 && (cand[1..].contains('/') || is_sensitive_top_dir(cand)) {
                out.push_str("<path>");
                i = end;
                continue;
            }
        }

        let ch = s[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn replace_path_prefix(input: &str, prefix: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < input.len() {
        if input[i..].starts_with(prefix) {
            let after = i + prefix.len();
            if after == bytes.len()
                || bytes[after] == b'/'
                || bytes[after] == b'\\'
                || (matches!(bytes[after], b'.' | b':')
                    && bytes.get(after + 1).is_none_or(|&b| is_path_delimiter(b)))
                || is_path_delimiter(bytes[after])
            {
                let end = if after < bytes.len() && (bytes[after] == b'/' || bytes[after] == b'\\')
                {
                    consume_path(input, after)
                } else {
                    after
                };
                out.push_str("<path>");
                i = end;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn scrub_backtick_paths(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input.as_bytes()[i] == b'`'
            && let Some(rel_end) = input[i + 1..].find('`')
        {
            let inner = &input[i + 1..i + 1 + rel_end];
            if (inner.contains('/') || inner.contains('\\'))
                && !inner.contains(' ')
                && !inner.starts_with("<")
            {
                out.push_str("`<path>`");
                i += rel_end + 2;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn consume_path(s: &str, start: usize) -> usize {
    let bytes = s.as_bytes();
    let mut j = start;
    while j < bytes.len() && !is_path_delimiter(bytes[j]) {
        j += 1;
    }
    while j > start && matches!(bytes[j - 1], b'.' | b',' | b';' | b':' | b')' | b']') {
        j -= 1;
    }
    j
}

fn is_sensitive_top_dir(cand: &str) -> bool {
    matches!(
        cand,
        "/Users" | "/home" | "/root" | "/tmp" | "/var" | "/etc" | "/opt" | "/private"
    )
}

fn looks_like_windows_drive_path(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/')
}

fn sanitize_and_truncate(input: &str, max_bytes: usize) -> String {
    let mut out = String::with_capacity(input.len().min(max_bytes));
    let mut prev_space = false;
    for ch in input.chars() {
        let mapped = if ch.is_control() || ch.is_whitespace() {
            ' '
        } else {
            ch
        };
        if mapped == ' ' {
            if prev_space || out.is_empty() {
                continue;
            }
            prev_space = true;
        } else {
            prev_space = false;
        }
        if out.len() + mapped.len_utf8() > max_bytes {
            break;
        }
        out.push(mapped);
    }
    out.trim_end().to_string()
}

pub(crate) fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_token_delimiter(b: u8) -> bool {
    b.is_ascii_whitespace()
        || b.is_ascii_control()
        || matches!(
            b,
            b'"' | b'\'' | b'`' | b',' | b';' | b')' | b']' | b'}' | b'>'
        )
}

fn is_secret_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
}

fn is_url_delimiter(b: u8) -> bool {
    b.is_ascii_whitespace()
        || b.is_ascii_control()
        || matches!(b, b'"' | b'\'' | b'`' | b'<' | b'>' | b')' | b']' | b'}')
}

fn is_email_local_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+')
}

fn is_host_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')
}

fn is_ip_token_byte(b: u8) -> bool {
    b.is_ascii_hexdigit() || b == b'.' || b == b':'
}

fn is_path_boundary(b: u8) -> bool {
    b.is_ascii_whitespace()
        || b.is_ascii_control()
        || matches!(
            b,
            b'"' | b'\'' | b'`' | b'(' | b'[' | b'{' | b'=' | b':' | b',' | b';' | b'<'
        )
}

fn is_path_delimiter(b: u8) -> bool {
    b.is_ascii_whitespace()
        || b.is_ascii_control()
        || matches!(
            b,
            b'"' | b'\'' | b'`' | b'<' | b'>' | b')' | b']' | b'}' | b',' | b';'
        )
}
