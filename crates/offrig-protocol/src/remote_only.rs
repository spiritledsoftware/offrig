//! Built-in **Remote-only path** matcher shared by `offrig` and `offrigd`.
//!
//! Zero external dependencies so `offrigd` stays tiny and matches the exact
//! built-in rules defined in `docs/architecture/protocol-and-sync.md`.

/// Path segments that mark a path as a built-in **Remote-only path** at any depth.
const ANY_DEPTH_SEGMENTS: &[&str] = &[
    "node_modules",
    ".pnpm-store",
    ".venv",
    ".turbo",
    ".next",
    ".nuxt",
    ".svelte-kit",
    ".cache",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".gradle",
    ".terraform",
    ".zig-cache",
    ".dart_tool",
    ".wrangler",
    ".parcel-cache",
    ".nx",
    ".expo",
    ".tox",
    ".nox",
];

/// Zero-dependency matcher for the 24 built-in **Remote-only paths**.
#[derive(Debug, Default, Clone, Copy)]
pub struct RemoteOnlyRules;

impl RemoteOnlyRules {
    /// Returns `true` if the POSIX relative path (e.g. `node_modules/pkg/index.js`,
    /// `target/debug/app`, `crates/target/foo`) matches any built-in **Remote-only path**.
    pub fn is_remote_only(rel_path: &str) -> bool {
        let trimmed = rel_path.trim_matches('/');
        if trimmed.is_empty() {
            return false;
        }
        let mut segments = trimmed.split('/');
        let Some(first) = segments.next() else {
            return false;
        };
        if first == "target" || ANY_DEPTH_SEGMENTS.contains(&first) {
            return true;
        }
        if let Some(second) = segments.next() {
            if second == "target" || ANY_DEPTH_SEGMENTS.contains(&second) {
                return true;
            }
            for seg in segments {
                if ANY_DEPTH_SEGMENTS.contains(&seg) {
                    return true;
                }
            }
        }
        false
    }
}
