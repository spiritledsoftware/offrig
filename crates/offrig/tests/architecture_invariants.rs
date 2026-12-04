//! Executable architectural invariants replacing unstructured agent prose.
//!
//! Enforces:
//! 1. Crate dependency firewall (`offrigd` and `offrig-protocol` stay lightweight, no `aws-lc-sys`,
//!    `unsafe_code = "forbid"` inherited across all workspace crates).
//! 2. Deep module seam boundaries (no concrete `*Provider` or `*DockerTransport` leakage outside
//!    `provider/`; no `RigProviderConfig::` branching in provider-agnostic orchestration modules).
//! 3. Canonical `GLOSSARY.md` vocabulary across all CLI `--help` surfaces (top-level, reserved
//!    subcommands, and nested subcommands).
//! 4. Local trust boundary contract (checked-in `offrig.toml` cannot define secret resolvers,
//!    escape the Worktree root via `sync.include`, or enable host Docker without user-local opt-in;
//!    `SecretValue` never leaks via `Debug`/`Display`).
//! 5. Limit diagnostics name both the limit and where to configure it.
//! 6. `RunArgs`, `ShellArgs`, and `RigAddArgs` implement `Default` (avoiding brittle multi-file test churn).
//! 7. Relative links in root Markdown documents, `docs/adr/`, and `docs/agents/` resolve to existing paths.
//! 8. OpenSSH `--` separator, `Command::new(` allowlist, and SSH config/known_hosts validator
//!    invariants across all SSH-backed **Providers**.
//! 9. Every concrete `pub struct *Provider` under `crates/offrig/src/provider/` is wired into
//!    `run_provider_conformance_suite::<XxxProvider, _>` in `crates/offrig/tests/**/*.rs`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

use offrig::cli::{
    ParsedCommand, RESERVED_SUBCOMMANDS, RigAddArgs, RigProviderArg, RunArgs, ShellArgs, parse_argv,
};
use offrig::config::{ENV_OFFRIG_CONFIG, ResolvedConfig, validate_cli_secret_name};
use offrig::provider::ProviderError;
use offrig::secrets::{ENV_MAX_SECRET_BYTES, LocalSecretResolver, SecretResolver, SecretValue};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

/// Minimal `Cargo.lock` v3/v4 parser mapping `package_name -> direct dependency names`.
fn parse_cargo_lock_graph(lock_src: &str) -> BTreeMap<String, Vec<String>> {
    let parsed: toml::Value = toml::from_str(lock_src).expect("valid Cargo.lock TOML");
    let mut graph: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let packages = parsed
        .get("package")
        .and_then(toml::Value::as_array)
        .expect("Cargo.lock must contain [[package]] entries");
    for pkg in packages {
        let Some(name) = pkg.get("name").and_then(toml::Value::as_str) else {
            continue;
        };
        let entry = graph.entry(name.to_string()).or_default();
        if let Some(deps) = pkg.get("dependencies").and_then(toml::Value::as_array) {
            for dep in deps {
                if let Some(raw) = dep.as_str()
                    && let Some(dep_name) = raw.split_whitespace().next()
                {
                    entry.push(dep_name.to_string());
                }
            }
        }
    }
    graph
}

fn collect_dep_table(
    table: &toml::map::Map<String, toml::Value>,
    workspace_renames: &BTreeMap<String, String>,
    out: &mut Vec<String>,
) {
    for (key, val) in table {
        let resolved = if let Some(pkg) = val.get("package").and_then(toml::Value::as_str) {
            pkg.to_string()
        } else if val.get("workspace").and_then(toml::Value::as_bool) == Some(true) {
            workspace_renames
                .get(key)
                .cloned()
                .unwrap_or_else(|| key.clone())
        } else {
            key.clone()
        };
        out.push(resolved);
    }
}

fn direct_normal_deps(
    manifest_path: &Path,
    workspace_renames: &BTreeMap<String, String>,
) -> Vec<String> {
    let raw = fs::read_to_string(manifest_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", manifest_path.display()));
    let parsed: toml::Value = toml::from_str(&raw)
        .unwrap_or_else(|e| panic!("invalid TOML in {}: {e}", manifest_path.display()));
    let mut out = Vec::new();
    if let Some(table) = parsed.get("dependencies").and_then(toml::Value::as_table) {
        collect_dep_table(table, workspace_renames, &mut out);
    }
    if let Some(targets) = parsed.get("target").and_then(toml::Value::as_table) {
        for cfg_table in targets.values() {
            if let Some(table) = cfg_table
                .get("dependencies")
                .and_then(toml::Value::as_table)
            {
                collect_dep_table(table, workspace_renames, &mut out);
            }
        }
    }
    out
}

fn workspace_dep_renames(root_toml: &toml::Value) -> BTreeMap<String, String> {
    let mut renames = BTreeMap::new();
    if let Some(deps) = root_toml
        .get("workspace")
        .and_then(|v| v.get("dependencies"))
        .and_then(toml::Value::as_table)
    {
        for (key, val) in deps {
            if let Some(pkg) = val.get("package").and_then(toml::Value::as_str) {
                renames.insert(key.clone(), pkg.to_string());
            }
        }
    }
    renames
}

fn transitive_deps(roots: &[String], graph: &BTreeMap<String, Vec<String>>) -> BTreeSet<String> {
    let mut visited = BTreeSet::new();
    let mut queue: VecDeque<String> = roots.iter().cloned().collect();
    while let Some(pkg) = queue.pop_front() {
        if !visited.insert(pkg.clone()) {
            continue;
        }
        if let Some(children) = graph.get(&pkg) {
            for child in children {
                if !visited.contains(child) {
                    queue.push_back(child.clone());
                }
            }
        }
    }
    visited
}

#[test]
fn crate_dependency_firewall_and_workspace_lints_enforced() {
    let root = repo_root();
    let root_manifest = fs::read_to_string(root.join("Cargo.toml")).unwrap();
    let root_toml: toml::Value = toml::from_str(&root_manifest).unwrap();
    let ws_renames = workspace_dep_renames(&root_toml);
    assert_eq!(
        root_toml
            .get("workspace")
            .and_then(|v| v.get("lints"))
            .and_then(|v| v.get("rust"))
            .and_then(|v| v.get("unsafe_code"))
            .and_then(toml::Value::as_str),
        Some("forbid"),
        "workspace must forbid unsafe_code"
    );

    for member in ["crates/offrig-protocol", "crates/offrigd", "crates/offrig"] {
        let member_raw = fs::read_to_string(root.join(member).join("Cargo.toml")).unwrap();
        let member_toml: toml::Value = toml::from_str(&member_raw).unwrap();
        assert_eq!(
            member_toml
                .get("lints")
                .and_then(|v| v.get("workspace"))
                .and_then(toml::Value::as_bool),
            Some(true),
            "{member}/Cargo.toml must inherit `[lints] workspace = true`"
        );
    }

    let lock_src = fs::read_to_string(root.join("Cargo.lock")).unwrap();
    let graph = parse_cargo_lock_graph(&lock_src);

    // Workspace-wide ring-only TLS rule: never pull aws-lc-sys/aws-lc-rs anywhere in Cargo.lock.
    for forbidden_tls in ["aws-lc-sys", "aws-lc-rs"] {
        assert!(
            !graph.contains_key(forbidden_tls),
            "forbidden TLS crate `{forbidden_tls}` found in Cargo.lock (workspace uses ring-only rustls)"
        );
    }

    // Matches .github/workflows/ci.yml `dependency-firewall` job, enforced locally on `cargo test`.
    let forbidden_worker_crates = [
        "bollard",
        "reqwest",
        "notify",
        "clap",
        "ignore",
        "tar",
        "serde_json",
        "toml",
        "toml_edit",
        "sha2",
        "sysinfo",
        "tokio-tungstenite",
        "rustls",
        "tonic",
        "tonic-prost",
        "prost",
        "flate2",
        "semver",
        "aws-lc-sys",
        "aws-lc-rs",
    ];

    for (pkg, manifest_rel) in [
        ("offrigd", "crates/offrigd/Cargo.toml"),
        ("offrig-protocol", "crates/offrig-protocol/Cargo.toml"),
    ] {
        let direct = direct_normal_deps(&root.join(manifest_rel), &ws_renames);
        let closure = transitive_deps(&direct, &graph);
        for forbidden in forbidden_worker_crates {
            assert!(
                !closure.contains(forbidden),
                "forbidden dependency `{forbidden}` leaked into `{pkg}` normal dependency graph"
            );
        }
    }
}

/// Single-pass Rust comment/literal lexer returning two line-aligned buffers:
/// - `blanked_structural`: comments removed and string/char literal bodies blanked to `""`/`' '`
///   (preserving `\n` counts 1:1) — safe for structural brace counting and identifier matching.
/// - `code_with_strings`: comments removed (preserving `\n` counts 1:1) while retaining string
///   and char literals intact.
fn lex_strip_comments(src: &str) -> (String, String) {
    let mut blanked = String::with_capacity(src.len());
    let mut with_strings = String::with_capacity(src.len());
    let bytes = src.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        // Line comment
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Nested block comment
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            let mut depth = 1usize;
            i += 2;
            while i < bytes.len() && depth > 0 {
                if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    if bytes[i] == b'\n' {
                        blanked.push('\n');
                        with_strings.push('\n');
                    }
                    i += 1;
                }
            }
            continue;
        }
        let prev_ident = i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
        // Raw string literal: r"...", r#"..."#, br#"..."#, cr#"..."#
        let raw_start = if !prev_ident && bytes[i] == b'r' {
            Some(i + 1)
        } else if !prev_ident
            && i + 1 < bytes.len()
            && matches!(bytes[i], b'b' | b'c')
            && bytes[i + 1] == b'r'
        {
            Some(i + 2)
        } else {
            None
        };
        if let Some(mut j) = raw_start {
            let mut hashes = 0usize;
            while j < bytes.len() && bytes[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'"' {
                let start = i;
                blanked.push('"');
                j += 1;
                while j < bytes.len() {
                    if bytes[j] == b'\n' {
                        blanked.push('\n');
                    }
                    if bytes[j] == b'"' {
                        let mut h = 0usize;
                        while h < hashes && j + 1 + h < bytes.len() && bytes[j + 1 + h] == b'#' {
                            h += 1;
                        }
                        if h == hashes {
                            j += 1 + hashes;
                            break;
                        }
                    }
                    j += 1;
                }
                blanked.push('"');
                with_strings.push_str(&src[start..j]);
                i = j;
                continue;
            }
        }
        // Byte or C string literal: b"...", c"..."
        if !prev_ident
            && i + 1 < bytes.len()
            && matches!(bytes[i], b'b' | b'c')
            && bytes[i + 1] == b'"'
        {
            let start = i;
            blanked.push('"');
            i += 2;
            while i < bytes.len() {
                if bytes[i] == b'\n' {
                    blanked.push('\n');
                }
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    if bytes[i + 1] == b'\n' {
                        blanked.push('\n');
                    }
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            blanked.push('"');
            with_strings.push_str(&src[start..i]);
            continue;
        }
        // Char or byte literal: `'x'`, `'…'`, `'\''`, `'"'`, `b'"'`, `'\u{...}'`
        let char_quote = if bytes[i] == b'\'' {
            Some(i)
        } else if !prev_ident && i + 1 < bytes.len() && bytes[i] == b'b' && bytes[i + 1] == b'\'' {
            Some(i + 1)
        } else {
            None
        };
        if let Some(q) = char_quote {
            if q + 2 < bytes.len() && bytes[q + 1] == b'\\' {
                let mut j = q + 3;
                while j < bytes.len() && bytes[j] != b'\'' && bytes[j] != b'\n' && j - q < 16 {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'\'' {
                    let end = j + 1;
                    blanked.push_str("' '");
                    with_strings.push_str(&src[i..end]);
                    i = end;
                    continue;
                }
            } else if q + 1 < bytes.len()
                && let Some(ch) = src[q + 1..].chars().next()
                && ch != '\n'
                && ch != '\''
            {
                let close = q + 1 + ch.len_utf8();
                if close < bytes.len() && bytes[close] == b'\'' {
                    let end = close + 1;
                    blanked.push_str("' '");
                    with_strings.push_str(&src[i..end]);
                    i = end;
                    continue;
                }
            }
        }
        // Standard string literal
        if bytes[i] == b'"' {
            let start = i;
            blanked.push('"');
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\n' {
                    blanked.push('\n');
                }
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    if bytes[i + 1] == b'\n' {
                        blanked.push('\n');
                    }
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            blanked.push('"');
            with_strings.push_str(&src[start..i]);
            continue;
        }
        // Copy next full UTF-8 character safely.
        let ch = src[i..].chars().next().unwrap();
        blanked.push(ch);
        with_strings.push(ch);
        i += ch.len_utf8();
    }

    (blanked, with_strings)
}

/// Strip Rust line comments, nested block comments, and string/char literal bodies while
/// preserving `#[cfg(test)]` code for test-file structural scans.
fn strip_comments_and_literals(src: &str) -> String {
    lex_strip_comments(src).0
}

/// Filter out `#[cfg(test)]` items/modules by tracking brace depth strictly on
/// `blanked_structural` while emitting the corresponding lines from `emit_source`.
fn filter_cfg_test_lines(blanked_structural: &str, emit_source: &str) -> String {
    let blanked_lines: Vec<&str> = blanked_structural.lines().collect();
    let emit_lines: Vec<&str> = emit_source.lines().collect();
    assert_eq!(
        blanked_lines.len(),
        emit_lines.len(),
        "lexer buffers must stay line-aligned"
    );

    let mut out = String::with_capacity(emit_source.len());
    enum TestSkip {
        None,
        WaitingForBody,
        InBlock(usize),
    }
    let mut state = TestSkip::None;
    for (blanked_line, emit_line) in blanked_lines.into_iter().zip(emit_lines) {
        let trimmed = blanked_line.trim();
        match state {
            TestSkip::None => {
                if trimmed == "#[cfg(test)]" {
                    state = TestSkip::WaitingForBody;
                    continue;
                }
                out.push_str(emit_line);
                out.push('\n');
            }
            TestSkip::WaitingForBody => {
                if trimmed.is_empty() || trimmed.starts_with("#[") {
                    continue;
                }
                let opens = blanked_line.bytes().filter(|&b| b == b'{').count();
                let closes = blanked_line.bytes().filter(|&b| b == b'}').count();
                if opens > 0 {
                    if opens > closes {
                        state = TestSkip::InBlock(opens - closes);
                    } else {
                        state = TestSkip::None;
                    }
                } else if trimmed.ends_with(';') {
                    state = TestSkip::None;
                }
            }
            TestSkip::InBlock(depth) => {
                let opens = blanked_line.bytes().filter(|&b| b == b'{').count();
                let closes = blanked_line.bytes().filter(|&b| b == b'}').count();
                let next = depth + opens;
                if next <= closes {
                    state = TestSkip::None;
                } else {
                    state = TestSkip::InBlock(next - closes);
                }
            }
        }
    }
    out
}

/// Strip Rust line comments, nested block comments, string/char literal bodies, and `#[cfg(test)]`
/// items/modules on proper UTF-8 boundaries. Blanking literal contents ensures unbalanced `{`/`}`
/// inside strings never desynchronize `#[cfg(test)]` brace counting, while supporting Rust 2024
/// raw/byte/C-strings (`r#"..."#`, `br#"..."#`, `cr#"..."#`, `c"..."`) and multi-byte char
/// literals (`'…'`, `'\''`, `b'"'`).
fn strip_comments_and_cfg_test(src: &str) -> String {
    let (blanked, _) = lex_strip_comments(src);
    filter_cfg_test_lines(&blanked, &blanked)
}

/// Strip Rust comments and `#[cfg(test)]` items/modules while preserving string and char literals
/// in the emitted production code (tracking `#[cfg(test)]` brace depth on the blanked structural
/// buffer so unbalanced `{`/`}` inside strings never desynchronize skipping).
fn strip_comments_and_cfg_test_preserving_strings(src: &str) -> String {
    let (blanked, with_strings) = lex_strip_comments(src);
    filter_cfg_test_lines(&blanked, &with_strings)
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

/// Discover every concrete `pub struct *Provider` and `pub struct *DockerTransport` declared
/// under `crates/offrig/src/provider/` dynamically so future Providers are enforced automatically.
fn discover_concrete_provider_types(provider_dir: &Path) -> Vec<String> {
    let mut files = Vec::new();
    collect_rs_files(provider_dir, &mut files);
    let mut found = BTreeSet::new();
    for file in files {
        if file.file_name().and_then(|n| n.to_str()) == Some("fake.rs") {
            continue;
        }
        let raw = fs::read_to_string(&file).unwrap();
        let prod = strip_comments_and_cfg_test(&raw);
        for line in prod.lines() {
            let trimmed = line.trim();
            if let Some((_, rest)) = trimmed.split_once("struct ")
                && (trimmed.starts_with("pub struct ") || trimmed.starts_with("pub("))
            {
                let ident: String = rest
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                if (ident.ends_with("Provider") && ident != "Provider")
                    || (ident.ends_with("DockerTransport") && ident != "DockerTransport")
                {
                    found.insert(ident);
                }
            }
        }
    }
    assert!(
        found.len() >= 8,
        "expected >= 8 concrete provider/transport structs under provider/, found {found:?}"
    );
    found.into_iter().collect()
}

#[test]
fn provider_seam_forbids_concrete_provider_leakage_into_callers() {
    let src_root = repo_root().join("crates/offrig/src");
    let concrete_types = discover_concrete_provider_types(&src_root.join("provider"));

    // Modules that must stay strictly provider-agnostic (never branch on RigProviderConfig::*).
    let agnostic_prefixes = [
        "runner.rs",
        "snapshot/",
        "sync/",
        "daemon/",
        "mcp/",
        "shim.rs",
        "tunnels.rs",
        "secrets/",
        "telemetry/",
        "product_telemetry/",
        "update/",
        "commands/mod.rs",
        "commands/skill.rs",
    ];

    // Guard against stale/typos in agnostic_prefixes.
    for prefix in agnostic_prefixes {
        let p = src_root.join(prefix.trim_end_matches('/'));
        assert!(
            p.exists(),
            "provider-agnostic invariant prefix `{prefix}` does not exist at {}",
            p.display()
        );
    }

    let mut files = Vec::new();
    collect_rs_files(&src_root, &mut files);

    for file in files {
        let rel = file
            .strip_prefix(&src_root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        if rel.starts_with("provider/") || rel.ends_with("/tests.rs") {
            continue;
        }
        let raw = fs::read_to_string(&file).unwrap();
        let prod_code = strip_comments_and_cfg_test(&raw);

        for ty in &concrete_types {
            assert!(
                !prod_code.contains(ty.as_str()),
                "concrete provider/transport type `{ty}` leaked outside provider/ in `{rel}`"
            );
        }

        if agnostic_prefixes
            .iter()
            .any(|p| rel == *p || rel.starts_with(p))
        {
            assert!(
                !prod_code.contains("RigProviderConfig::"),
                "provider-specific `RigProviderConfig::` branch leaked into provider-agnostic module `{rel}`"
            );
        }
    }
}

fn strip_inline_backticks(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut in_tick = false;
    for ch in input.chars() {
        if ch == '`' {
            in_tick = !in_tick;
            out.push(' ');
        } else if !in_tick {
            out.push(ch);
        }
    }
    out
}

/// Extract nested subcommand names listed under clap's `Commands:` section in `--help` output.
fn extract_help_subcommands(help_text: &str) -> Vec<String> {
    let mut subs = Vec::new();
    let mut in_commands = false;
    for line in help_text.lines() {
        if line.trim() == "Commands:" {
            in_commands = true;
            continue;
        }
        if !in_commands {
            continue;
        }
        if line.trim().is_empty() {
            in_commands = false;
            continue;
        }
        if line.starts_with("  ")
            && !line.starts_with("    ")
            && let Some(tok) = line.split_whitespace().next()
            && tok != "help"
        {
            let name = tok.trim_end_matches(',');
            if name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            {
                subs.push(name.to_string());
            }
        }
    }
    subs
}

fn collect_help_surface(path: &[String], surfaces: &mut Vec<(String, String)>) {
    let mut argv: Vec<String> = Vec::with_capacity(path.len() + 2);
    argv.push("offrig".to_string());
    argv.extend(path.iter().cloned());
    argv.push("--help".to_string());
    let label = argv.join(" ");
    match parse_argv(argv) {
        Ok(ParsedCommand::Help(text)) => {
            let nested = extract_help_subcommands(&text);
            surfaces.push((label, text));
            for child in nested {
                let mut child_path = path.to_vec();
                child_path.push(child);
                collect_help_surface(&child_path, surfaces);
            }
        }
        other => panic!("expected Help for `{label}`, got {other:?}"),
    }
}

#[test]
fn cli_help_uses_canonical_glossary_vocabulary() {
    let mut surfaces: Vec<(String, String)> = Vec::new();
    collect_help_surface(&[], &mut surfaces);
    for sub in RESERVED_SUBCOMMANDS {
        if *sub == "version" {
            continue;
        }
        collect_help_surface(&[(*sub).to_string()], &mut surfaces);
    }

    assert!(
        surfaces.len() >= 35,
        "expected recursive CLI help walk to cover >= 35 surfaces, got {}",
        surfaces.len()
    );

    // Curated unambiguous avoided synonyms enforced across CLI `--help` surfaces.
    let avoided_terms = [
        "reverse sync",
        "pull-back",
        "remote daemon",
        "client daemon",
        "manual snapshot",
        "imperative snapshot",
        "max uptime",
        "hard timeout",
        "golden image",
        "layer 0",
        "layer 1",
        "layer-0",
        "layer-1",
    ];

    for (surface, help_text) in surfaces {
        let prose = strip_inline_backticks(&help_text).to_ascii_lowercase();
        for term in avoided_terms {
            assert!(
                !prose.contains(term),
                "avoided glossary synonym `{term}` found in `{surface}`"
            );
        }
    }
}

fn load_repo_only_config(
    case: &str,
    repo_toml: &str,
) -> Result<ResolvedConfig, offrig::error::OffrigError> {
    let base = std::env::temp_dir().join(format!("offrig-arch-inv-{case}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let wt = base.join("wt");
    fs::create_dir_all(&wt).unwrap();
    let cfg_path = base.join("config.toml");
    fs::write(&cfg_path, "").unwrap();
    fs::write(wt.join("offrig.toml"), repo_toml).unwrap();
    let res = ResolvedConfig::load_with_env(&wt, |k| {
        if k == ENV_OFFRIG_CONFIG {
            Some(cfg_path.to_string_lossy().into_owned())
        } else {
            None
        }
    });
    let _ = fs::remove_dir_all(&base);
    res
}

#[test]
fn local_trust_boundary_contract_enforced() {
    // 1. Checked-in offrig.toml may never define [secrets.*], allow_host_docker, [rigs.*],
    //    [git].credential_hosts, [shim], [update], [telemetry], or escaping sync.include paths.
    for (case, repo_toml) in [
        ("secret_cmd", "[secrets.TOK]\ncmd = [\"echo\", \"nope\"]\n"),
        ("secret_env", "[secrets.TOK]\nenv = \"TOK\"\n"),
        ("secret_file", "[secrets.TOK]\nfile = \"/etc/passwd\"\n"),
        ("allow_host_top", "allow_host_docker = true\n"),
        ("allow_host_run", "[run]\nallow_host_docker = true\n"),
        ("rigs_in_repo", "[rigs.evil]\nprovider = \"local\"\n"),
        (
            "git_creds_in_repo",
            "[git]\ncredential_hosts = [\"github.com\"]\n",
        ),
        ("shim_in_repo", "[shim]\nmode = \"always\"\n"),
        ("update_in_repo", "[update]\nnotify = false\n"),
        ("telemetry_in_repo", "[telemetry]\nenabled = true\n"),
        (
            "include_traversal",
            "[sync]\ninclude = [\"../outside.txt\"]\n",
        ),
        ("include_absolute", "[sync]\ninclude = [\"/etc/passwd\"]\n"),
    ] {
        assert!(
            load_repo_only_config(case, repo_toml).is_err(),
            "local trust boundary case `{case}` must be rejected in checked-in offrig.toml"
        );
    }

    // 2. run.docker = "host" requires explicit user-local allow_host_docker = true on the Rig.
    let resolved = load_repo_only_config("host_docker_optin", "[run]\ndocker = \"host\"\n")
        .expect("parsing repo docker=host succeeds before Rig authorization check");
    let rig_name = resolved.effective_rig(None);
    let docker_err = resolved
        .validate_run_activation(&rig_name)
        .expect_err("run.docker = \"host\" must fail without user-local allow_host_docker = true");
    let msg = docker_err.to_string();
    assert!(
        msg.contains("allow_host_docker"),
        "host docker denial must name `allow_host_docker`: {msg}"
    );

    // 3. CLI --secret rejects inline KEY=VAL values (name-only boundary).
    assert!(
        validate_cli_secret_name("NPM_TOKEN=secret123").is_err(),
        "CLI --secret must reject inline KEY=VAL values"
    );

    // 4. SecretValue never leaks through Debug or Display.
    let secret = SecretValue::new("super-secret-token-value-12345".to_string());
    let dbg = format!("{secret:?}");
    let disp = format!("{secret}");
    assert!(!dbg.contains("super-secret"), "Debug leaked secret: {dbg}");
    assert!(
        !disp.contains("super-secret"),
        "Display leaked secret: {disp}"
    );
    assert_eq!(disp, "<redacted>");
}

#[tokio::test]
async fn limit_errors_name_the_limit_and_configuration_key() {
    let timeout = ProviderError::Timeout {
        limit: "docker probe",
        timeout_secs: 15,
        env_var: "OFFRIG_DOCKER_PROBE_TIMEOUT_SECS",
    };
    let msg = timeout.to_string();
    assert!(msg.contains("docker probe"), "missing limit name: {msg}");
    assert!(
        msg.contains("OFFRIG_DOCKER_PROBE_TIMEOUT_SECS"),
        "missing config env var: {msg}"
    );

    // Oversized secret payload error names the byte limit and OFFRIG_MAX_SECRET_BYTES.
    let mut env = BTreeMap::new();
    env.insert("BIG_SECRET".to_string(), "x".repeat(128));
    let resolver = LocalSecretResolver::with_env_and_home(env, None).with_limits(Some(16), None);
    let err = resolver
        .resolve(
            "BIG_SECRET",
            &offrig::config::SecretSource::Env {
                var: "BIG_SECRET".to_string(),
            },
        )
        .await
        .expect_err("oversized secret must fail")
        .to_string();
    assert!(
        err.contains(ENV_MAX_SECRET_BYTES) && err.contains("16"),
        "oversized secret error must name limit and {ENV_MAX_SECRET_BYTES}: {err}"
    );
}

#[test]
fn cli_args_structs_implement_default() {
    // Structural guard against recurring multi-file test churn when adding CLI flags:
    // callers and tests can use `..RunArgs::default()` / `..ShellArgs::default()` / `..RigAddArgs::default()`.
    let run = RunArgs::default();
    assert!(run.rig.is_none());
    assert!(!run.ro);
    assert!(!run.isolated);

    let shell = ShellArgs::default();
    assert!(shell.rig.is_none());
    assert!(!shell.ro);
    assert!(!shell.no_sync);

    let rig_add = RigAddArgs::default();
    assert!(rig_add.name.is_empty());
    assert_eq!(rig_add.provider, RigProviderArg::Local);
    assert!(rig_add.host.is_none());
    assert!(!rig_add.default);
    assert!(!rig_add.no_probe);
    assert!(!rig_add.force);
}

fn strip_markdown_code(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut in_fence = false;
    for line in input.lines() {
        if line.trim_start().starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if !in_fence {
            out.push_str(&strip_inline_backticks(line));
            out.push('\n');
        }
    }
    out
}

#[test]
fn root_markdown_relative_links_resolve() {
    let root = repo_root();
    let mut md_files: Vec<PathBuf> = [
        "AGENTS.md",
        "GLOSSARY.md",
        "README.md",
        "CONTRIBUTING.md",
        "SECURITY.md",
        "PRODUCT.md",
        "DESIGN.md",
    ]
    .into_iter()
    .map(|rel| root.join(rel))
    .collect();

    for dir in ["docs/adr", "docs/agents"] {
        let full_dir = root.join(dir);
        for entry in fs::read_dir(&full_dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().and_then(|e| e.to_str()) == Some("md") {
                md_files.push(path);
            }
        }
    }

    for path in md_files {
        let rel_file = path.strip_prefix(&root).unwrap().display().to_string();
        let base_dir = path.parent().unwrap();
        let raw = fs::read_to_string(&path).unwrap();
        let content = strip_markdown_code(&raw);
        let mut rest = content.as_str();
        while let Some(idx) = rest.find("](") {
            let after = &rest[idx + 2..];
            let Some(end) = after.find(')') else {
                break;
            };
            let raw_target = after[..end].trim();
            rest = &after[end + 1..];
            // Strip optional markdown link title (`path "title"`) and angle brackets (`<path>`).
            let target = raw_target
                .split_whitespace()
                .next()
                .unwrap_or("")
                .trim_start_matches('<')
                .trim_end_matches('>');
            if target.is_empty()
                || target.starts_with("http://")
                || target.starts_with("https://")
                || target.starts_with('#')
                || target.starts_with("mailto:")
            {
                continue;
            }
            let target_path = target.split('#').next().unwrap();
            assert!(
                base_dir.join(target_path).exists(),
                "broken relative link `{target}` in {rel_file}"
            );
        }
    }
}

fn is_fn_signature_start(trimmed: &str) -> bool {
    trimmed.starts_with("fn ")
        || trimmed.starts_with("async fn ")
        || trimmed.starts_with("pub fn ")
        || trimmed.starts_with("pub async fn ")
        || trimmed.starts_with("pub(crate) fn ")
        || trimmed.starts_with("pub(crate) async fn ")
        || trimmed.starts_with("pub(super) fn ")
        || trimmed.starts_with("pub(super) async fn ")
}

/// Given a line index inside `struct_lines` (comments and string bodies blanked),
/// return `(fn_start, fn_end)` inclusive for the innermost enclosing Rust function
/// whose closing brace is at or after `target_idx`.
fn enclosing_fn_range(struct_lines: &[&str], target_idx: usize) -> Option<(usize, usize)> {
    for start in (0..=target_idx).rev() {
        if !is_fn_signature_start(struct_lines[start].trim()) {
            continue;
        }
        let mut depth = 0usize;
        let mut opened = false;
        let mut end = struct_lines.len().saturating_sub(1);
        for (i, line) in struct_lines.iter().enumerate().skip(start) {
            let opens = line.bytes().filter(|&b| b == b'{').count();
            let closes = line.bytes().filter(|&b| b == b'}').count();
            if opens > 0 {
                opened = true;
            }
            depth = depth.saturating_add(opens);
            if opened {
                if depth <= closes {
                    end = i;
                    break;
                }
                depth -= closes;
            }
        }
        if end >= target_idx {
            return Some((start, end));
        }
    }
    None
}

/// Locate byte offsets of every `Command::new(` occurrence on `line` outside string literals.
fn find_command_new_positions_outside_strings(line: &str) -> Vec<usize> {
    let bytes = line.as_bytes();
    let needle = b"Command::new(";
    let mut positions = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let prev_ident = i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
        let raw_start = if !prev_ident && bytes[i] == b'r' {
            Some(i + 1)
        } else if !prev_ident
            && i + 1 < bytes.len()
            && matches!(bytes[i], b'b' | b'c')
            && bytes[i + 1] == b'r'
        {
            Some(i + 2)
        } else {
            None
        };
        if let Some(mut j) = raw_start {
            let mut hashes = 0usize;
            while j < bytes.len() && bytes[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'"' {
                j += 1;
                while j < bytes.len() {
                    if bytes[j] == b'"' {
                        let mut h = 0usize;
                        while h < hashes && j + 1 + h < bytes.len() && bytes[j + 1 + h] == b'#' {
                            h += 1;
                        }
                        if h == hashes {
                            j += 1 + hashes;
                            break;
                        }
                    }
                    j += 1;
                }
                i = j;
                continue;
            }
        }
        if bytes[i] == b'"' {
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if bytes[i..].starts_with(needle) {
            positions.push(i);
            i += needle.len();
            continue;
        }
        i += 1;
    }
    positions
}

fn extract_command_new_arg_at(str_lines: &[&str], idx: usize, pos: usize) -> String {
    let line = str_lines[idx];
    let after_start = pos + "Command::new(".len();
    let mut combined = String::from(&line[after_start..]);
    for extra in str_lines.iter().skip(idx + 1).take(2) {
        combined.push(' ');
        combined.push_str(extra);
    }
    let mut depth = 1usize;
    let mut out = String::new();
    for ch in combined.chars() {
        match ch {
            '(' => {
                depth += 1;
                out.push(ch);
            }
            ')' => {
                depth -= 1;
                if depth == 0 {
                    break;
                }
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out.trim().to_string()
}

fn count_file_write_calls(fn_struct_body: &str) -> usize {
    fn_struct_body.matches("write_private_file(").count()
        + fn_struct_body.matches("fs::write(").count()
        + fn_struct_body.matches("write_all(").count()
        + fn_struct_body.matches("writeln!(").count()
        + fn_struct_body.matches("write!(").count()
}

fn snippet_passes_ssh_double_dash(snippet: &str) -> bool {
    snippet.contains(".arg(\"--\")")
        || snippet.contains(", \"--\",")
        || snippet.contains("[\"--\",")
        || snippet.contains(", \"--\"]")
        || snippet.contains("[\"--\"]")
}

/// Audit a single provider source file for SSH `Command::new(` separator guards, forbidden
/// `Command` import aliases, and function-scoped SSH config/known_hosts validator invariants.
/// Returns `Ok(true)` if the file spawns remote `ssh`, `Ok(false)` otherwise, or `Err(reason)`.
fn audit_provider_ssh_source(file_name: &str, raw_src: &str) -> Result<bool, String> {
    let prod_structural = strip_comments_and_cfg_test(raw_src);
    let prod_with_strings = strip_comments_and_cfg_test_preserving_strings(raw_src);

    if prod_structural.contains("::process::Command as ") || prod_structural.contains("Command as ")
    {
        return Err(format!(
            "`{file_name}` aliases `Command` (forbidden so static SSH audits cannot be bypassed)"
        ));
    }

    let struct_lines: Vec<&str> = prod_structural.lines().collect();
    let str_lines: Vec<&str> = prod_with_strings.lines().collect();
    assert_eq!(struct_lines.len(), str_lines.len());

    let mut spawns_remote_ssh = false;

    for (idx, line) in struct_lines.iter().enumerate() {
        let struct_positions: Vec<usize> = line
            .match_indices("Command::new(")
            .map(|(p, _)| p)
            .collect();
        if struct_positions.is_empty() {
            continue;
        }
        let str_positions = find_command_new_positions_outside_strings(str_lines[idx]);
        assert_eq!(
            struct_positions.len(),
            str_positions.len(),
            "mismatched Command::new( occurrences on `{file_name}` line {}",
            idx + 1
        );
        let cmd_count = struct_positions.len();

        let (fn_start, fn_end) = enclosing_fn_range(&struct_lines, idx).ok_or_else(|| {
            format!(
                "`{file_name}` has `Command::new(...)` outside any function body (line {})",
                idx + 1
            )
        })?;
        let fn_header = struct_lines[fn_start].trim();
        let fn_struct_body = struct_lines[fn_start..=fn_end].join("\n");
        let fn_str_body = str_lines[fn_start..=fn_end].join("\n");

        let before_slice_start = struct_lines[fn_start..idx]
            .iter()
            .rposition(|l| l.contains("Command::new("))
            .map(|rel| fn_start + rel + 1)
            .unwrap_or(fn_start);
        let next_cmd_offset = struct_lines[idx + 1..fn_end + 1]
            .iter()
            .position(|l| l.contains("Command::new("))
            .map(|rel| idx + 1 + rel)
            .unwrap_or(fn_end + 1);

        for occ in 0..cmd_count {
            let s_pos = struct_positions[occ];
            let p_pos = str_positions[occ];
            let arg = extract_command_new_arg_at(&str_lines, idx, p_pos);

            // Slice each Command::new occurrence individually so two calls on one line never share spans.
            let before_call_struct = if occ == 0 {
                let mut buf = struct_lines[before_slice_start..idx].join("\n");
                buf.push('\n');
                buf.push_str(&struct_lines[idx][..s_pos]);
                buf
            } else {
                let prev_end = struct_positions[occ - 1] + "Command::new(".len();
                struct_lines[idx][prev_end..s_pos].to_string()
            };

            let (call_block, call_block_struct) = if occ + 1 < cmd_count {
                (
                    str_lines[idx][p_pos..str_positions[occ + 1]].to_string(),
                    struct_lines[idx][s_pos..struct_positions[occ + 1]].to_string(),
                )
            } else {
                let mut p_buf = str_lines[idx][p_pos..].to_string();
                let mut s_buf = struct_lines[idx][s_pos..].to_string();
                if idx + 1 < next_cmd_offset {
                    p_buf.push('\n');
                    p_buf.push_str(&str_lines[idx + 1..next_cmd_offset].join("\n"));
                    s_buf.push('\n');
                    s_buf.push_str(&struct_lines[idx + 1..next_cmd_offset].join("\n"));
                }
                (p_buf, s_buf)
            };

            // Allow ssh-keygen binary invocations.
            if arg.contains("keygen") {
                continue;
            }

            // Allow explicit `ssh -V` version check in `check_ssh_binary` (scoped to this call).
            if arg.contains("ssh") {
                if fn_header.contains("fn check_ssh_binary(") && call_block.contains(".arg(\"-V\")")
                {
                    continue;
                }

                spawns_remote_ssh = true;

                // Remote `ssh` invocation must either pass `"--"` directly in its command chain
                // or construct its argv via `build_ssh_exec_args` / `build_ssh_tunnel_args` in the
                // same function and pass it via `.args(`.
                let uses_guarded_builder = (before_call_struct.contains("build_ssh_exec_args(")
                    || before_call_struct.contains("build_ssh_tunnel_args("))
                    && call_block_struct.contains(".args(");
                let passes_separator = snippet_passes_ssh_double_dash(&call_block);

                if !uses_guarded_builder && !passes_separator {
                    return Err(format!(
                        "`{file_name}` `{fn_header}` spawns `Command::new({arg})` without passing `--` or calling `build_ssh_exec_args`/`build_ssh_tunnel_args`"
                    ));
                }

                // CLI-arg SSH spawns formatting `user@host` (positional `{}@{}` or inline `{user}@{host}`,
                // whether inline or pre-bound) must validate both halves in the same function.
                if fn_str_body.contains("}@{")
                    && (!fn_struct_body.contains("validate_ssh_user(")
                        || !fn_struct_body.contains("validate_ssh_hostname("))
                {
                    return Err(format!(
                        "`{file_name}` `{fn_header}` passes formatted `user@host` to `ssh` without calling `validate_ssh_user` and `validate_ssh_hostname`"
                    ));
                }
                continue;
            }

            return Err(format!(
                "`{file_name}` `{fn_header}` has unexpected production `Command::new({arg})`"
            ));
        }
    }

    // Function-scoped verification: every function writing SSH config directives or known_hosts
    // content must call the corresponding shared redaction-safe validators in that same function.
    let mut checked_fns = BTreeSet::new();
    for (idx, line) in str_lines.iter().enumerate() {
        let relevant = line.contains("HostName ")
            || line.contains("HostName=")
            || line.contains("User ")
            || line.contains("User=")
            || line.contains("IdentityFile ")
            || line.contains("IdentityFile=")
            || line.contains("UserKnownHostsFile ")
            || line.contains("UserKnownHostsFile=")
            || line.contains("known_hosts");
        if !relevant {
            continue;
        }
        let Some((fn_start, fn_end)) = enclosing_fn_range(&struct_lines, idx) else {
            continue;
        };
        if !checked_fns.insert((fn_start, fn_end)) {
            continue;
        }
        let fn_header = struct_lines[fn_start].trim();
        let fn_struct_body = struct_lines[fn_start..=fn_end].join("\n");
        let fn_str_body = str_lines[fn_start..=fn_end].join("\n");

        let fn_writes_hostname =
            fn_str_body.contains("HostName ") || fn_str_body.contains("HostName=");
        let fn_writes_user = fn_str_body.contains("User ") || fn_str_body.contains("User=");
        let fn_writes_user_known_hosts_opt = fn_str_body.contains("UserKnownHostsFile ")
            || fn_str_body.contains("UserKnownHostsFile=");
        let fn_writes_cfg_path = fn_str_body.contains("IdentityFile ")
            || fn_str_body.contains("IdentityFile=")
            || fn_writes_user_known_hosts_opt;

        if fn_writes_hostname && !fn_struct_body.contains("validate_ssh_hostname(") {
            return Err(format!(
                "`{file_name}` `{fn_header}` writes `HostName` without calling `validate_ssh_hostname` in that function"
            ));
        }
        if fn_writes_user && !fn_struct_body.contains("validate_ssh_user(") {
            return Err(format!(
                "`{file_name}` `{fn_header}` writes `User` without calling `validate_ssh_user` in that function"
            ));
        }
        if fn_writes_cfg_path && !fn_struct_body.contains("validate_ssh_config_path(") {
            return Err(format!(
                "`{file_name}` `{fn_header}` writes `IdentityFile`/`UserKnownHostsFile` without calling `validate_ssh_config_path` in that function"
            ));
        }
        if fn_str_body.contains("known_hosts") {
            let write_calls = count_file_write_calls(&fn_struct_body);
            // A function referencing `known_hosts` that writes file content must validate host keys,
            // except a single-write function that only emits an `ssh_config` `UserKnownHostsFile`
            // option (which does not write entries into `known_hosts`).
            let writes_known_hosts_entries =
                write_calls >= 1 && (!fn_writes_user_known_hosts_opt || write_calls >= 2);
            if writes_known_hosts_entries
                && !fn_struct_body.contains("validate_ssh_known_hosts_key(")
            {
                return Err(format!(
                    "`{file_name}` `{fn_header}` writes `known_hosts` content without calling `validate_ssh_known_hosts_key` in that function"
                ));
            }
        }
    }

    Ok(spawns_remote_ssh)
}

#[test]
fn ssh_providers_enforce_double_dash_separator_and_config_validators() {
    const COVERED_SSH_PROVIDER_FILES: &[&str] = &["boat.rs", "daytona.rs", "instavm.rs", "ssh.rs"];

    let provider_dir = repo_root().join("crates/offrig/src/provider");
    let mut files = Vec::new();
    collect_rs_files(&provider_dir, &mut files);
    files.sort();

    let mut discovered_ssh_files = BTreeSet::new();

    for file in files {
        let rel = file
            .strip_prefix(&provider_dir)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        if rel == "fake.rs" {
            continue;
        }
        let raw = fs::read_to_string(&file).unwrap();
        let spawns_ssh = audit_provider_ssh_source(&rel, &raw)
            .unwrap_or_else(|err| panic!("SSH invariant violation: {err}"));
        if spawns_ssh {
            discovered_ssh_files.insert(rel.clone());
        }

        // Verify the shared arg builders in `ssh.rs` themselves enforce `--` and validators.
        if rel == "ssh.rs" {
            let prod_structural = strip_comments_and_cfg_test(&raw);
            let prod_with_strings = strip_comments_and_cfg_test_preserving_strings(&raw);
            let s_lines: Vec<&str> = prod_structural.lines().collect();
            let p_lines: Vec<&str> = prod_with_strings.lines().collect();
            for builder in ["fn build_ssh_tunnel_args", "fn build_ssh_exec_args"] {
                let idx = s_lines
                    .iter()
                    .position(|l| l.contains(builder))
                    .unwrap_or_else(|| panic!("missing `{builder}` in ssh.rs"));
                let (start, end) = enclosing_fn_range(&s_lines, idx).unwrap();
                let body_with_strings = p_lines[start..=end].join("\n");
                let body_structural = s_lines[start..=end].join("\n");
                assert!(
                    body_with_strings.contains("\"--\""),
                    "`{builder}` in ssh.rs must emit `--` separator"
                );
                assert!(
                    body_structural.contains("validate_ssh_host("),
                    "`{builder}` in ssh.rs must call `validate_ssh_host`"
                );
                if builder == "fn build_ssh_tunnel_args" {
                    assert!(
                        body_structural.contains("validate_socket_path("),
                        "`{builder}` in ssh.rs must call `validate_socket_path`"
                    );
                }
            }
        }
    }

    let expected: BTreeSet<String> = COVERED_SSH_PROVIDER_FILES
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    assert_eq!(
        discovered_ssh_files, expected,
        "discovered SSH-spawning provider files must exactly match COVERED_SSH_PROVIDER_FILES"
    );

    // Self-tests proving the lexer and static auditor catch regressions rather than silently passing.
    let cfg_test_with_unbalanced_braces = r#"
fn prod_fn() {
    let s = "HostName foo";
    validate_ssh_hostname("h", s);
    validate_ssh_user("u", "alice");
}
#[cfg(test)]
mod tests {
    fn test_fn() {
        let unbalanced = "{{{{";
        let _ = Command::new("ssh").arg(unbalanced);
    }
}
"#;
    let preserved = strip_comments_and_cfg_test_preserving_strings(cfg_test_with_unbalanced_braces);
    assert!(preserved.contains("\"HostName foo\""), "{preserved}");
    assert!(!preserved.contains("Command::new"), "{preserved}");
    assert_eq!(
        audit_provider_ssh_source("synthetic_ok.rs", cfg_test_with_unbalanced_braces),
        Ok(false)
    );

    assert!(
        audit_provider_ssh_source(
            "alias.rs",
            "use tokio::process::Command as Cmd;\nfn f() {}\n"
        )
        .is_err()
    );
    assert!(
        audit_provider_ssh_source(
            "unguarded.rs",
            "fn f(ssh_bin: &str, host: &str) {\n    Command::new(ssh_bin).arg(host);\n}\n"
        )
        .is_err()
    );
    // Single-line function must not panic and must catch missing `--`.
    assert!(
        audit_provider_ssh_source(
            "single_line.rs",
            "fn f(ssh_bin: &str, host: &str) { Command::new(ssh_bin).arg(host); }\n"
        )
        .is_err()
    );
    // String literal mentioning `build_ssh_exec_args(` must not spoof guarded builder detection.
    assert!(
        audit_provider_ssh_source(
            "spoof_builder.rs",
            "fn f(ssh_bin: &str, host: &str) {\n    let _ = \"build_ssh_exec_args(\";\n    Command::new(ssh_bin).arg(host);\n}\n"
        )
        .is_err()
    );
    // Second Command::new on the same line after keygen must still be audited.
    assert!(
        audit_provider_ssh_source(
            "two_cmds_same_line.rs",
            "fn f(keygen_bin: &str, ssh_bin: &str, host: &str) {\n    let _ = Command::new(keygen_bin); Command::new(ssh_bin).arg(host);\n}\n"
        )
        .is_err()
    );
    // Nested helper fn before Command::new must not confuse enclosing_fn_range.
    assert!(
        audit_provider_ssh_source(
            "nested_fn.rs",
            "fn outer(ssh_bin: &str, host: &str) {\n    fn inner() {}\n    inner();\n    Command::new(ssh_bin).arg(host);\n}\n"
        )
        .is_err()
    );
    // Another function calling validate_ssh_hostname must not satisfy a different config-writer function.
    assert!(
        audit_provider_ssh_source(
            "split_fn_cfg.rs",
            "fn other(h: &str) { validate_ssh_hostname(\"h\", h); }\nfn writer(h: &str, u: &str) {\n    validate_ssh_user(\"u\", u);\n    let _ = format!(\"HostName {h}\\nUser {u}\\n\");\n}\n"
        )
        .is_err()
    );
    // Guarded ssh followed by unguarded ssh on the SAME line must still fail.
    assert!(
        audit_provider_ssh_source(
            "guarded_then_unguarded_same_line.rs",
            "fn f(ssh_bin: &str, h1: &str, h2: &str) {\n    Command::new(ssh_bin).arg(\"--\").arg(h1); Command::new(ssh_bin).arg(h2);\n}\n"
        )
        .is_err()
    );
    // Variable-name-independent known_hosts writer (string-only "known_hosts" + short var `p`)
    // and UFCS `Write::write_all` must both require validate_ssh_known_hosts_key.
    assert!(
        audit_provider_ssh_source(
            "unvalidated_kh_string_only.rs",
            "fn write_kh(dir: &Path, host: &str, pub_key: &str) {\n    let p = dir.join(\"known_hosts\");\n    let _ = fs::write(&p, format!(\"{host} {pub_key}\\n\"));\n}\n"
        )
        .is_err()
    );
    assert!(
        audit_provider_ssh_source(
            "unvalidated_kh_ufcs.rs",
            "fn write_kh(dir: &Path, mut file: std::fs::File, host: &str, k: &str) {\n    let _ = dir.join(\"known_hosts\");\n    let _ = std::io::Write::write_all(&mut file, format!(\"{host} {k}\\n\").as_bytes());\n}\n"
        )
        .is_err()
    );
    // CLI-arg `user@host` ssh spawn (positional, inline `{user}@{host}`, and pre-bound) must
    // call both user and hostname validators in that function.
    assert!(
        audit_provider_ssh_source(
            "unvalidated_cli_dest_pos.rs",
            "fn f(ssh_bin: &str, user: &str, host: &str) {\n    Command::new(ssh_bin).arg(\"--\").arg(format!(\"{}@{}\", user, host));\n}\n"
        )
        .is_err()
    );
    assert!(
        audit_provider_ssh_source(
            "unvalidated_cli_dest_inline.rs",
            "fn f(ssh_bin: &str, user: &str, host: &str) {\n    Command::new(ssh_bin).arg(\"--\").arg(format!(\"{user}@{host}\"));\n}\n"
        )
        .is_err()
    );
    assert!(
        audit_provider_ssh_source(
            "unvalidated_cli_dest_prebound.rs",
            "fn f(ssh_bin: &str, user: &str, host: &str) {\n    let dest = format!(\"{user}@{host}\");\n    Command::new(ssh_bin).arg(\"--\").arg(&dest);\n}\n"
        )
        .is_err()
    );
}

/// Dynamically discover every concrete `pub struct *Provider` under `crates/offrig/src/provider/`
/// (including `fake.rs`, excluding `*DockerTransport`) so future Providers are automatically
/// required to wire into the shared conformance suite.
fn discover_concrete_providers_for_conformance(provider_dir: &Path) -> Vec<String> {
    let mut files = Vec::new();
    collect_rs_files(provider_dir, &mut files);
    let mut found = BTreeSet::new();
    for file in files {
        let raw = fs::read_to_string(&file).unwrap();
        let prod = strip_comments_and_cfg_test(&raw);
        for line in prod.lines() {
            let trimmed = line.trim();
            if let Some((_, rest)) = trimmed.split_once("struct ")
                && (trimmed.starts_with("pub struct ") || trimmed.starts_with("pub("))
            {
                let ident: String = rest
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                if ident.ends_with("Provider") && ident != "Provider" {
                    found.insert(ident);
                }
            }
        }
    }
    assert!(
        found.len() >= 9,
        "expected >= 9 concrete `*Provider` structs under provider/, found {found:?}"
    );
    found.into_iter().collect()
}

#[test]
fn every_concrete_provider_is_wired_into_conformance_suite() {
    let root = repo_root();
    let providers =
        discover_concrete_providers_for_conformance(&root.join("crates/offrig/src/provider"));

    let tests_root = root.join("crates/offrig/tests");
    let mut test_files = Vec::new();
    collect_rs_files(&tests_root, &mut test_files);

    let mut combined_test_tokens = String::new();
    for file in test_files {
        let rel = file
            .strip_prefix(&tests_root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        if rel == "architecture_invariants.rs" || rel == "common/provider_conformance.rs" {
            continue;
        }
        let raw = fs::read_to_string(&file).unwrap();
        let stripped = strip_comments_and_literals(&raw);
        for ch in stripped.chars() {
            if !ch.is_ascii_whitespace() {
                combined_test_tokens.push(ch);
            }
        }
        combined_test_tokens.push('\n');
    }

    for ty in &providers {
        let needle = format!("run_provider_conformance_suite::<{ty},");
        assert!(
            combined_test_tokens.contains(&needle),
            "concrete Provider `{ty}` is not wired into the shared conformance suite: \
             expected `{needle}` in crates/offrig/tests/**/*.rs"
        );
    }
}
