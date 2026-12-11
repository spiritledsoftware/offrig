//! Compiled zero-dependency glob and **Remote-only path** matchers shared by
//! `offrig` and `offrigd`.
//!
//! [`GlobRuleSet`] evaluates ordered POSIX glob rules with last-match-wins `!`
//! negation. [`RemoteOnlyRules`] layers configured `sync.remote_only` rules on
//! top of the 24 built-in **Remote-only paths**.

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

#[derive(Debug, Clone, PartialEq, Eq)]
enum PatternSegment {
    GlobStar,
    Glob(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CompiledRule {
    negated: bool,
    anchored: bool,
    dir_only: bool,
    segments: Vec<PatternSegment>,
}

/// Zero-dependency ordered POSIX glob matcher with last-match-wins `!` negation.
///
/// Shared by `RemoteOnlyRules`, `sync.include`, `--pull`, and `WritebackPlan`
/// `extra_prune_rules` across `offrig` and `offrigd`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct GlobRuleSet {
    rules: Vec<CompiledRule>,
}

impl GlobRuleSet {
    /// Compile an ordered slice of glob patterns (last-match-wins with `!` negation).
    pub fn new<S: AsRef<str>>(patterns: &[S]) -> Result<Self, String> {
        let mut rules = Vec::with_capacity(patterns.len());
        for raw in patterns {
            rules.push(compile_rule(raw.as_ref())?);
        }
        Ok(Self { rules })
    }

    /// Validate a single glob pattern without storing the compiled set.
    pub fn validate_pattern(raw: &str) -> Result<(), String> {
        compile_rule(raw).map(|_| ())
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Returns `true` if a file or non-directory path matches this rule set.
    pub fn matches_file(&self, rel_path: &str) -> bool {
        self.evaluate(rel_path, false).0
    }

    /// Returns `true` if a directory path matches this rule set.
    pub fn matches_dir(&self, dir_rel_path: &str) -> bool {
        self.evaluate(dir_rel_path, true).0
    }

    /// Returns `true` if a walker pruning matched directories may safely prune
    /// `dir_rel_path` in O(1) without descending into it.
    pub fn should_prune_dir(&self, dir_rel_path: &str) -> bool {
        let trimmed = dir_rel_path.trim_matches('/');
        if trimmed.is_empty() {
            return false;
        }
        let segs: Vec<&str> = trimmed.split('/').collect();
        let (matched, last_idx) = self.evaluate_segments(&segs, true);
        if !matched {
            return false;
        }
        let start = last_idx.map_or(0, |i| i + 1);
        for rule in &self.rules[start..] {
            if rule.negated && rule.can_match_descendant_of(&segs) {
                return false;
            }
        }
        true
    }

    /// Returns `true` if any positive rule in this set could match `dir_rel_path`
    /// or any descendant inside it (used to prevent premature directory pruning
    /// when `sync.include` or `--pull` globs reach inside a normally-pruned tree).
    pub fn can_match_descendant_of(&self, dir_rel_path: &str) -> bool {
        if self.rules.is_empty() {
            return false;
        }
        let trimmed = dir_rel_path.trim_matches('/');
        if trimmed.is_empty() {
            return self.rules.iter().any(|r| !r.negated);
        }
        let segs: Vec<&str> = trimmed.split('/').collect();
        self.rules
            .iter()
            .any(|rule| !rule.negated && rule.can_match_descendant_of(&segs))
    }

    /// Compute deduplicated, prefix-collapsed literal directory/file prefixes
    /// needed to walk all positive rules in this set.
    ///
    /// An empty string `""` in the result indicates that the whole Worktree root
    /// must be walked (e.g., an unanchored rule or leading wildcard like `*.env`).
    pub fn positive_prefix_roots(&self) -> Vec<String> {
        let mut prefixes = Vec::new();
        for rule in &self.rules {
            if rule.negated {
                continue;
            }
            if !rule.anchored {
                return vec![String::new()];
            }
            let mut literal = Vec::new();
            for seg in &rule.segments {
                match seg {
                    PatternSegment::Glob(s) if !s.contains('*') && !s.contains('?') => {
                        literal.push(s.as_str());
                    }
                    _ => break,
                }
            }
            if literal.is_empty() {
                return vec![String::new()];
            }
            prefixes.push(literal.join("/"));
        }
        prefixes.sort();
        prefixes.dedup();

        let mut collapsed: Vec<String> = Vec::with_capacity(prefixes.len());
        for p in prefixes {
            let covered = collapsed
                .iter()
                .any(|existing| p == *existing || p.starts_with(&format!("{existing}/")));
            if !covered {
                collapsed.push(p);
            }
        }
        collapsed
    }

    fn evaluate(&self, rel_path: &str, is_dir: bool) -> (bool, Option<usize>) {
        let trimmed = rel_path.trim_matches('/');
        if trimmed.is_empty() {
            return (false, None);
        }
        let segs: Vec<&str> = trimmed.split('/').collect();
        self.evaluate_segments(&segs, is_dir)
    }

    fn evaluate_segments(&self, segs: &[&str], is_dir: bool) -> (bool, Option<usize>) {
        let mut matched = false;
        let mut last_idx = None;
        for (idx, rule) in self.rules.iter().enumerate() {
            if rule.matches(segs, is_dir) {
                matched = !rule.negated;
                last_idx = Some(idx);
            }
        }
        (matched, last_idx)
    }
}

/// 4-state classification returned by [`RemoteOnlyRules::classify`].
///
/// Distinguishes built-in **Remote-only paths** (which git-tracked files override)
/// from explicit user `sync.remote_only` exclusions (which win even over git-tracked
/// files) and explicit `!` negations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteOnlyMatch {
    Synced,
    BuiltinRemoteOnly,
    ExplicitRemoteOnly,
    ExplicitNegated,
}

impl RemoteOnlyMatch {
    pub fn is_remote_only(self) -> bool {
        matches!(self, Self::BuiltinRemoteOnly | Self::ExplicitRemoteOnly)
    }
}

/// Zero-dependency matcher for built-in and configured **Remote-only paths**.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RemoteOnlyRules {
    rules: Vec<CompiledRule>,
}

impl RemoteOnlyRules {
    /// Matcher with only the 24 built-in **Remote-only paths**.
    pub fn builtin() -> Self {
        Self { rules: Vec::new() }
    }

    /// Compile configured `sync.remote_only` patterns layered after the 24 built-ins.
    pub fn new<S: AsRef<str>>(patterns: &[S]) -> Result<Self, String> {
        let compiled = GlobRuleSet::new(patterns)?;
        Ok(Self {
            rules: compiled.rules,
        })
    }

    /// Validate a single `sync.remote_only` pattern without storing the compiled set.
    pub fn validate_pattern(raw: &str) -> Result<(), String> {
        GlobRuleSet::validate_pattern(raw)
    }

    /// Returns `true` if `rel_path` matches one of the 24 built-in **Remote-only paths**.
    pub fn is_builtin_remote_only(rel_path: &str) -> bool {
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

    /// Classify `rel_path` into one of the four [`RemoteOnlyMatch`] states.
    pub fn classify(&self, rel_path: &str, is_dir: bool) -> RemoteOnlyMatch {
        let trimmed = rel_path.trim_matches('/');
        if trimmed.is_empty() {
            return RemoteOnlyMatch::Synced;
        }
        let segs: Vec<&str> = trimmed.split('/').collect();
        self.classify_segments(&segs, is_dir).0
    }

    /// Returns `true` if a file or non-directory path is a **Remote-only path**.
    pub fn is_remote_only(&self, rel_path: &str) -> bool {
        self.classify(rel_path, false).is_remote_only()
    }

    /// Returns `true` if a directory path is a **Remote-only path**.
    pub fn is_remote_only_dir(&self, dir_rel_path: &str) -> bool {
        self.classify(dir_rel_path, true).is_remote_only()
    }

    /// Returns `true` if a directory walker may safely prune `dir_rel_path` in O(1)
    /// without descending into it.
    ///
    /// A directory can be pruned iff it is currently marked remote-only and no
    /// later `!` negation rule can possibly match any descendant inside it.
    pub fn should_prune_dir(&self, dir_rel_path: &str) -> bool {
        let trimmed = dir_rel_path.trim_matches('/');
        if trimmed.is_empty() {
            return false;
        }
        let segs: Vec<&str> = trimmed.split('/').collect();
        let (state, last_idx) = self.classify_segments(&segs, true);
        if !state.is_remote_only() {
            return false;
        }
        let start = last_idx.map_or(0, |i| i + 1);
        for rule in &self.rules[start..] {
            if rule.negated && rule.can_match_descendant_of(&segs) {
                return false;
            }
        }
        true
    }

    fn classify_segments(&self, segs: &[&str], is_dir: bool) -> (RemoteOnlyMatch, Option<usize>) {
        let mut state = if is_builtin_segments(segs) {
            RemoteOnlyMatch::BuiltinRemoteOnly
        } else {
            RemoteOnlyMatch::Synced
        };
        let mut last_idx: Option<usize> = None;

        for (idx, rule) in self.rules.iter().enumerate() {
            if rule.matches(segs, is_dir) {
                state = if rule.negated {
                    RemoteOnlyMatch::ExplicitNegated
                } else {
                    RemoteOnlyMatch::ExplicitRemoteOnly
                };
                last_idx = Some(idx);
            }
        }
        (state, last_idx)
    }
}

fn is_builtin_segments(segs: &[&str]) -> bool {
    let Some(&first) = segs.first() else {
        return false;
    };
    if first == "target" || ANY_DEPTH_SEGMENTS.contains(&first) {
        return true;
    }
    if let Some(&second) = segs.get(1) {
        if second == "target" || ANY_DEPTH_SEGMENTS.contains(&second) {
            return true;
        }
        for &seg in &segs[2..] {
            if ANY_DEPTH_SEGMENTS.contains(&seg) {
                return true;
            }
        }
    }
    false
}

fn compile_rule(raw: &str) -> Result<CompiledRule, String> {
    if raw.is_empty() || raw.trim().is_empty() {
        return Err("glob pattern must not be empty".to_string());
    }
    if raw.contains('\0') {
        return Err(format!("glob pattern `{raw}` must not contain NUL bytes"));
    }
    if raw.contains('\\') {
        return Err(format!(
            "glob pattern `{raw}` must use POSIX `/` separators"
        ));
    }

    let (negated, rest) = match raw.strip_prefix('!') {
        Some(tail) => (true, tail),
        None => (false, raw),
    };
    if rest.is_empty() {
        return Err(format!("glob pattern `{raw}` must not be a bare `!`"));
    }

    let (explicit_root, rest) = match rest.strip_prefix('/') {
        Some(tail) => (true, tail),
        None => (false, rest),
    };
    let (dir_only, rest) = match rest.strip_suffix('/') {
        Some(head) => (true, head),
        None => (false, rest),
    };

    if rest.is_empty() {
        return Err(format!("glob pattern `{raw}` has an empty path body"));
    }

    let mut segments = Vec::new();
    for seg in rest.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(format!(
                "glob pattern `{raw}` contains invalid segment `{seg}`"
            ));
        }
        if seg == "**" {
            segments.push(PatternSegment::GlobStar);
        } else {
            segments.push(PatternSegment::Glob(seg.to_string()));
        }
    }

    let anchored = explicit_root || segments.len() > 1;
    Ok(CompiledRule {
        negated,
        anchored,
        dir_only,
        segments,
    })
}

impl CompiledRule {
    fn matches(&self, path_segs: &[&str], is_dir: bool) -> bool {
        if path_segs.is_empty() {
            return false;
        }
        if !self.anchored {
            let pat = &self.segments[0];
            let last_idx = path_segs.len() - 1;
            for (idx, &seg) in path_segs.iter().enumerate() {
                let seg_is_dir = idx < last_idx || is_dir;
                if self.dir_only && !seg_is_dir {
                    continue;
                }
                if match_pattern_segment(pat, seg) {
                    return true;
                }
            }
            return false;
        }

        // Anchored rule: matches if it matches any strict directory ancestor prefix,
        // or the full path itself (respecting `dir_only` on the final element).
        if (!self.dir_only || is_dir) && match_anchored_segments(&self.segments, path_segs, is_dir)
        {
            return true;
        }
        for prefix_len in 1..path_segs.len() {
            if match_anchored_segments(&self.segments, &path_segs[..prefix_len], true) {
                return true;
            }
        }
        false
    }

    fn can_match_descendant_of(&self, dir_segs: &[&str]) -> bool {
        if !self.anchored {
            // An unanchored single-segment negation (e.g. `!keep.txt` or `!*.keep`)
            // can match inside any directory.
            return true;
        }
        let m = self.segments.len();
        let mut dp = vec![false; m + 1];
        dp[0] = true;
        propagate_globstars(&self.segments, &mut dp, true);

        for &seg in dir_segs {
            let mut next = vec![false; m + 1];
            if dp[m] {
                // Already matched an ancestor of `dir_segs`, which covers all descendants.
                next[m] = true;
            }
            for j in 0..m {
                if !dp[j] {
                    continue;
                }
                match &self.segments[j] {
                    PatternSegment::GlobStar => {
                        next[j] = true;
                        next[j + 1] = true;
                    }
                    PatternSegment::Glob(pat) => {
                        if match_glob_segment(pat, seg) {
                            next[j + 1] = true;
                        }
                    }
                }
            }
            propagate_globstars(&self.segments, &mut next, true);
            dp = next;
        }

        dp.into_iter().any(|reachable| reachable)
    }
}

fn propagate_globstars(pattern: &[PatternSegment], dp: &mut [bool], allow_trailing_empty: bool) {
    let limit = if allow_trailing_empty {
        pattern.len()
    } else {
        pattern.len().saturating_sub(1)
    };
    for j in 0..limit {
        if dp[j] && matches!(pattern[j], PatternSegment::GlobStar) {
            dp[j + 1] = true;
        }
    }
}

fn match_anchored_segments(
    pattern: &[PatternSegment],
    path_segs: &[&str],
    allow_trailing_empty: bool,
) -> bool {
    let m = pattern.len();
    let mut dp = vec![false; m + 1];
    dp[0] = true;
    propagate_globstars(pattern, &mut dp, allow_trailing_empty);

    for &seg in path_segs {
        let mut next = vec![false; m + 1];
        for j in 0..m {
            if !dp[j] {
                continue;
            }
            match &pattern[j] {
                PatternSegment::GlobStar => {
                    next[j] = true;
                    next[j + 1] = true;
                }
                PatternSegment::Glob(pat) => {
                    if match_glob_segment(pat, seg) {
                        next[j + 1] = true;
                    }
                }
            }
        }
        propagate_globstars(pattern, &mut next, allow_trailing_empty);
        dp = next;
    }

    dp[m]
}

fn match_pattern_segment(pat: &PatternSegment, seg: &str) -> bool {
    match pat {
        PatternSegment::GlobStar => true,
        PatternSegment::Glob(g) => match_glob_segment(g, seg),
    }
}

/// Iterative O(P * S) wildcard matcher for a single path segment (`*` and `?`).
fn match_glob_segment(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::GlobRuleSet;

    #[test]
    fn trailing_globstar_does_not_match_regular_file_of_same_name() {
        for pattern in ["foo/**", "foo/**/**"] {
            let gs = GlobRuleSet::new(&[pattern]).unwrap();
            assert!(
                !gs.matches_file("foo"),
                "`{pattern}` must not match regular file `foo`"
            );
            assert!(gs.matches_file("foo/a"), "`{pattern}` must match `foo/a`");
            assert!(
                gs.matches_file("foo/a/b"),
                "`{pattern}` must match `foo/a/b`"
            );
            assert!(
                gs.matches_dir("foo"),
                "`{pattern}` matches dir `foo` for O(1) directory pruning"
            );
            assert!(gs.should_prune_dir("foo"));
        }

        // Leading + trailing globstar must not match regular files named `foo`.
        let nested = GlobRuleSet::new(&["**/foo/**"]).unwrap();
        assert!(!nested.matches_file("foo"));
        assert!(!nested.matches_file("x/foo"));
        assert!(nested.matches_file("foo/a"));
        assert!(nested.matches_file("x/foo/a"));

        // Negated `!foo/**` must not negate a regular file named `foo`.
        let negated = GlobRuleSet::new(&["foo", "!foo/**"]).unwrap();
        assert!(negated.matches_file("foo"));
        assert!(!negated.matches_file("foo/a"));
        assert!(!negated.matches_dir("foo"));

        // Non-trailing and standalone globstars keep zero-segment / full-tree semantics.
        let bare = GlobRuleSet::new(&["**"]).unwrap();
        assert!(bare.matches_file("foo"));
        assert!(bare.matches_file("foo/bar"));

        let rooted = GlobRuleSet::new(&["/**"]).unwrap();
        assert!(rooted.matches_file("foo"));
        assert!(rooted.matches_file("foo/bar"));

        let leading = GlobRuleSet::new(&["**/foo"]).unwrap();
        assert!(leading.matches_file("foo"));
        assert!(leading.matches_file("a/foo"));
        assert!(!leading.matches_file("a/bar"));

        let middle = GlobRuleSet::new(&["a/**/b"]).unwrap();
        assert!(middle.matches_file("a/b"));
        assert!(middle.matches_file("a/x/b"));
        assert!(!middle.matches_file("a"));
    }
}
