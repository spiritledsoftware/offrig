//! Sound top-down `.gitignore` + `.offrigignore` path matcher for **Write-back**
//! Pass B newly-created file filtering and conservative Pass B `extra_prune_rules`.
//!
//! Per `docs/research/m3-daemon-and-sync-crates.md`, `ignore::gitignore::Gitignore::matched_path_or_any_parents`
//! walks leaf-to-root (incorrectly allowing `!negation` to revive files inside an ignored
//! parent directory). [`WorktreeIgnoreMatcher`] instead holds per-directory `Gitignore`
//! matchers and evaluates prefixes strictly top-down with `Gitignore::matched`,
//! short-circuiting immediately whenever an ancestor directory is ignored.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use ignore::Match;
use ignore::gitignore::{Gitignore, GitignoreBuilder};
use offrig_protocol::{GlobRuleSet, RemoteOnlyRules};

use crate::sync::git_view::discover_git_dirs;
use crate::sync::index::is_writeback_temp_path;

/// Sound top-down ignore matcher evaluating global gitignore, `.git/info/exclude`,
/// nested `.gitignore`, and nested `.offrigignore` files.
pub struct WorktreeIgnoreMatcher {
    worktree_root: PathBuf,
    global: Option<Gitignore>,
    info_exclude: Option<Gitignore>,
    /// Per-directory compiled `(gitignore, offrigignore)` pair keyed by relative POSIX dir path (`""` for root).
    per_dir: HashMap<String, (Option<Gitignore>, Option<Gitignore>)>,
}

impl WorktreeIgnoreMatcher {
    pub fn new(worktree_root: &Path) -> Self {
        let (global, _err) = Gitignore::global();
        let global = (!global.is_empty()).then_some(global);

        let info_exclude = discover_git_dirs(worktree_root).and_then(|dirs| {
            let p = dirs.common_dir.join("info/exclude");
            if p.is_file() {
                let mut builder = GitignoreBuilder::new(worktree_root);
                let _ = builder.add(&p);
                builder.build().ok().filter(|g| !g.is_empty())
            } else {
                None
            }
        });

        Self {
            worktree_root: worktree_root.to_path_buf(),
            global,
            info_exclude,
            per_dir: HashMap::new(),
        }
    }

    /// Returns `true` if `rel_path` (relative POSIX path inside `worktree_root`) is ignored
    /// by Git / `.offrigignore` semantics, evaluating ancestor directories strictly top-down
    /// and short-circuiting as soon as any ancestor directory is ignored.
    pub fn is_ignored(&mut self, rel_path: &str, is_dir: bool) -> bool {
        let trimmed = rel_path.trim_matches('/');
        if trimmed.is_empty() {
            return false;
        }
        let segments: Vec<&str> = trimmed.split('/').collect();
        let mut prefix = String::new();
        for (idx, seg) in segments.iter().enumerate() {
            if idx > 0 {
                prefix.push('/');
            }
            prefix.push_str(seg);
            let seg_is_dir = idx + 1 < segments.len() || is_dir;
            if self.is_single_path_ignored(&prefix, seg_is_dir) {
                return true;
            }
        }
        false
    }

    fn is_single_path_ignored(&mut self, rel_path: &str, is_dir: bool) -> bool {
        let abs_path = self.worktree_root.join(rel_path);
        let mut state: Option<bool> = None;

        // Lowest precedence: global gitignore, then `.git/info/exclude`.
        if let Some(ref g) = self.global {
            apply_match(&mut state, g.matched(&abs_path, is_dir));
        }
        if let Some(ref g) = self.info_exclude {
            apply_match(&mut state, g.matched(&abs_path, is_dir));
        }

        // Ancestor directories from root `""` down to parent of `rel_path`.
        let ancestor_dirs = ancestor_dir_keys(rel_path);
        for dir_key in ancestor_dirs {
            self.ensure_dir_loaded(&dir_key);
            if let Some((gi, oi)) = self.per_dir.get(&dir_key) {
                if let Some(g) = gi {
                    apply_match(&mut state, g.matched(&abs_path, is_dir));
                }
                if let Some(o) = oi {
                    apply_match(&mut state, o.matched(&abs_path, is_dir));
                }
            }
        }

        state.unwrap_or(false)
    }

    fn ensure_dir_loaded(&mut self, dir_key: &str) {
        if self.per_dir.contains_key(dir_key) {
            return;
        }
        if !dir_key.is_empty() && has_non_dir_or_symlink_component(&self.worktree_root, dir_key) {
            self.per_dir.insert(dir_key.to_string(), (None, None));
            return;
        }
        let dir_abs = if dir_key.is_empty() {
            self.worktree_root.clone()
        } else {
            self.worktree_root.join(dir_key)
        };
        let gi = load_ignore_file(&dir_abs, ".gitignore");
        let oi = load_ignore_file(&dir_abs, ".offrigignore");
        self.per_dir.insert(dir_key.to_string(), (gi, oi));
    }
}

fn has_non_dir_or_symlink_component(worktree_root: &Path, dir_key: &str) -> bool {
    let mut cur = worktree_root.to_path_buf();
    for seg in dir_key.split('/') {
        if seg.is_empty() {
            continue;
        }
        cur.push(seg);
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) if meta.file_type().is_dir() => {}
            _ => return true,
        }
    }
    false
}

fn load_ignore_file(dir_abs: &Path, file_name: &str) -> Option<Gitignore> {
    let path = dir_abs.join(file_name);
    if !path.is_file() {
        return None;
    }
    let mut builder = GitignoreBuilder::new(dir_abs);
    let _ = builder.add(&path);
    builder.build().ok().filter(|g| !g.is_empty())
}

fn ancestor_dir_keys(rel_path: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let parts: Vec<&str> = rel_path.split('/').collect();
    if parts.len() <= 1 {
        return out;
    }
    let mut cur = String::new();
    for seg in &parts[..parts.len() - 1] {
        if !cur.is_empty() {
            cur.push('/');
        }
        cur.push_str(seg);
        out.push(cur.clone());
    }
    out
}

fn apply_match<T>(state: &mut Option<bool>, m: Match<T>) {
    match m {
        Match::None => {}
        Match::Ignore(_) => *state = Some(true),
        Match::Whitelist(_) => *state = Some(false),
    }
}

/// Extract conservative ignore patterns from root and nested `.gitignore` / `.offrigignore`
/// files suitable for `offrigd`'s zero-dependency [`GlobRuleSet`] (`extra_prune_rules`) during
/// Pass B directory walks.
///
/// Delegates to [`collect_extra_prune_rules_with_remote_only`] with no extra `remote_only`
/// patterns beyond built-ins.
pub fn collect_extra_prune_rules(worktree_root: &Path) -> Vec<String> {
    collect_extra_prune_rules_with_remote_only(worktree_root, &[])
}

/// Extract conservative ignore patterns from root `.gitignore` / `.offrigignore` and
/// directory-scoped `!` negations from nested `.gitignore` / `.offrigignore` files so
/// `offrigd` never over-prunes whitelisted paths inside subdirectories.
///
/// Only patterns supported by `GlobRuleSet` (without character-class `[...]`, brace
/// alternation `{...}`, or `\` escape syntax) are emitted; any supported negation rules
/// in the root files are included in order, and nested negations are appended as
/// directory-scoped `GlobRuleSet` negations (`!<dir>/<pat>` or `!<dir>/**/<pat>`).
/// When an unsupported, invalid, or unreadable negation is encountered in a nested ignore
/// file, that subtree is conservatively un-pruned via `!<dir>/**` + `!<dir>` (or all rules
/// are cleared if `<dir>` itself cannot be represented safely in `GlobRuleSet`).
pub fn collect_extra_prune_rules_with_remote_only(
    worktree_root: &Path,
    remote_only_patterns: &[String],
) -> Vec<String> {
    let mut rules = Vec::new();
    for filename in [".gitignore", ".offrigignore"] {
        let path = worktree_root.join(filename);
        let content = match fs::read_to_string(&path) {
            Ok(content) => content,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => {
                // An unreadable or non-UTF-8 ignore file may contain negations that
                // whitelist earlier positive rules; drop earlier rules conservatively.
                rules.clear();
                continue;
            }
        };
        // Strip leading UTF-8 BOMs to match Git and `ignore::gitignore::GitignoreBuilder`.
        for raw_line in content.trim_start_matches('\u{feff}').lines() {
            if raw_line.is_empty() || raw_line.starts_with('#') {
                continue;
            }
            // In gitignore syntax, only an unescaped leading `!` (at column 0) is a
            // negation; `\!foo`, `\#foo`, and ` !foo` are positive patterns.
            let is_negation = raw_line.starts_with('!');
            // Skip character-class, brace-alternation, and escaped patterns that
            // GlobRuleSet doesn't implement; client-side WorktreeIgnoreMatcher still
            // filters them authoritatively. If an unsupported pattern is a negation,
            // clear all earlier rules so they cannot over-prune whitelisted paths.
            if raw_line.contains(['[', ']', '\\', '{', '}']) {
                if is_negation {
                    rules.clear();
                }
                continue;
            }
            // Strip unescaped trailing ASCII spaces per gitignore rules (leading
            // whitespace is significant in gitignore and must not be trimmed).
            let line = raw_line.trim_end_matches(' ');
            if line.is_empty() {
                continue;
            }
            if GlobRuleSet::validate_pattern(line).is_ok() {
                rules.push(line.to_string());
            } else if is_negation {
                rules.clear();
            }
        }
    }

    if rules.is_empty() {
        return rules;
    }

    // Step 2: Walk non-symlink, non-`.git`, non-`remote_only`, non-parent-ignored
    // subdirectories to emit directory-scoped negations from nested `.gitignore` and
    // `.offrigignore` files so `offrigd` never over-prunes whitelisted nested paths.
    let remote_only =
        RemoteOnlyRules::new(remote_only_patterns).unwrap_or_else(|_| RemoteOnlyRules::builtin());
    let mut ign_matcher = WorktreeIgnoreMatcher::new(worktree_root);
    let mut stack = vec![(worktree_root.to_path_buf(), String::new())];

    while let Some((dir_abs, dir_rel)) = stack.pop() {
        if !dir_rel.is_empty() {
            for filename in [".gitignore", ".offrigignore"] {
                collect_nested_negations(&dir_abs.join(filename), &dir_rel, &mut rules);
                if rules.is_empty() {
                    return rules;
                }
            }
        }

        let rd = match fs::read_dir(&dir_abs) {
            Ok(rd) => rd,
            Err(_) => {
                if !dir_rel.is_empty() {
                    unprune_subtree(&mut rules, &dir_rel);
                    if rules.is_empty() {
                        return rules;
                    }
                }
                continue;
            }
        };

        let mut children: Vec<(PathBuf, String)> = Vec::new();
        for item in rd.flatten() {
            let Ok(ft) = item.file_type() else {
                continue;
            };
            if !ft.is_dir() || ft.is_symlink() {
                continue;
            }
            let Some(name) = item.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if name == ".git" {
                continue;
            }
            let child_rel = if dir_rel.is_empty() {
                name
            } else {
                format!("{dir_rel}/{name}")
            };
            if is_writeback_temp_path(&child_rel) || remote_only.should_prune_dir(&child_rel) {
                continue;
            }
            // Git cannot revive files inside an already-ignored directory, so we can
            // stop descending once a directory is ignored top-down.
            if ign_matcher.is_ignored(&child_rel, true) {
                continue;
            }
            children.push((item.path(), child_rel));
        }

        // Push in reverse lexicographical order so DFS pops deterministically.
        children.sort_by(|a, b| b.1.cmp(&a.1));
        stack.extend(children);
    }

    rules
}

fn dir_has_glob_metachars(dir_rel: &str) -> bool {
    dir_rel.contains(['*', '?', '[', ']', '{', '}', '\\', '!'])
}

fn unprune_subtree(rules: &mut Vec<String>, dir_rel: &str) {
    if dir_has_glob_metachars(dir_rel) {
        rules.clear();
        return;
    }
    let subtree = format!("!{dir_rel}/**");
    let self_dir = format!("!{dir_rel}");
    if GlobRuleSet::validate_pattern(&subtree).is_ok()
        && GlobRuleSet::validate_pattern(&self_dir).is_ok()
    {
        rules.push(subtree);
        rules.push(self_dir);
    } else {
        rules.clear();
    }
}

fn collect_nested_negations(path: &Path, dir_rel: &str, rules: &mut Vec<String>) {
    match fs::symlink_metadata(path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return,
        Err(_) => {
            unprune_subtree(rules, dir_rel);
            return;
        }
        Ok(meta) if meta.file_type().is_dir() => return,
        Ok(meta) if meta.file_type().is_symlink() => {
            unprune_subtree(rules, dir_rel);
            return;
        }
        Ok(_) => {}
    }

    let content = match fs::read_to_string(path) {
        Ok(content) => content,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return,
        Err(_) => {
            unprune_subtree(rules, dir_rel);
            return;
        }
    };

    for raw_line in content.trim_start_matches('\u{feff}').lines() {
        if raw_line.is_empty() || raw_line.starts_with('#') || !raw_line.starts_with('!') {
            continue;
        }
        if raw_line.contains(['[', ']', '\\', '{', '}']) || dir_has_glob_metachars(dir_rel) {
            unprune_subtree(rules, dir_rel);
            return;
        }
        let line = raw_line.trim_end_matches(' ');
        let pat = &line[1..];
        if pat.is_empty() {
            unprune_subtree(rules, dir_rel);
            return;
        }
        let has_leading_slash = pat.starts_with('/');
        let body = pat.strip_prefix('/').unwrap_or(pat);
        if body.trim_end_matches('/').is_empty() {
            unprune_subtree(rules, dir_rel);
            return;
        }
        let anchored_in_dir = has_leading_slash || body.trim_end_matches('/').contains('/');
        let rewritten = if anchored_in_dir {
            format!("!{dir_rel}/{body}")
        } else {
            format!("!{dir_rel}/**/{body}")
        };
        if GlobRuleSet::validate_pattern(&rewritten).is_ok() {
            rules.push(rewritten);
        } else {
            unprune_subtree(rules, dir_rel);
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TMP_ID: AtomicU64 = AtomicU64::new(1);

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(label: &str) -> Self {
            let id = TMP_ID.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!(
                "offrig-ign-unit-{label}-{}-{id}",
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

    #[test]
    fn top_down_matcher_never_revives_files_inside_ignored_parent_dir() {
        let tmp = TempDir::new("topdown");
        fs::write(
            tmp.0.join(".gitignore"),
            "build/\n!build/important.txt\n*.log\n!keep.log\n",
        )
        .unwrap();
        fs::write(tmp.0.join(".offrigignore"), "scratch/\n").unwrap();
        fs::create_dir_all(tmp.0.join("sub")).unwrap();
        fs::write(tmp.0.join("sub/.gitignore"), "generated/\n").unwrap();

        let mut matcher = WorktreeIgnoreMatcher::new(&tmp.0);
        // Critical git semantic: because `build/` is ignored as a directory, `!build/important.txt`
        // CANNOT revive a file inside `build/`!
        assert!(matcher.is_ignored("build", true));
        assert!(matcher.is_ignored("build/important.txt", false));
        // Direct file negation works when parent dir is not ignored.
        assert!(matcher.is_ignored("debug.log", false));
        assert!(!matcher.is_ignored("keep.log", false));
        // `.offrigignore` and nested `sub/.gitignore` are honored.
        assert!(matcher.is_ignored("scratch/a.txt", false));
        assert!(matcher.is_ignored("sub/generated/out.rs", false));
        assert!(!matcher.is_ignored("sub/src.rs", false));
    }

    #[test]
    fn extra_prune_rules_never_over_prune_on_unsupported_negations() {
        // Issue #142 reproduction: character-class negation clears earlier positive rules,
        // while subsequent positive rules (which override the negation) are still emitted.
        let tmp = TempDir::new("negated-bracket");
        fs::write(tmp.0.join(".gitignore"), "*.txt\n![a].txt\n*.log\n").unwrap();
        let mut matcher = WorktreeIgnoreMatcher::new(&tmp.0);
        let rules = collect_extra_prune_rules(&tmp.0);
        let glob = GlobRuleSet::new(&rules).unwrap();
        assert!(!matcher.is_ignored("a.txt", false));
        assert!(!glob.matches_file("a.txt"));
        assert!(matcher.is_ignored("debug.log", false));
        assert!(glob.matches_file("debug.log"));

        // Escaped, brace-alternation, and invalid-syntax negations all clear earlier
        // positive rules so whitelisted files are never over-pruned.
        for negation in ["!a\\ b.txt", "!./a.txt", "!\\!bang.txt", "!{a,b}.txt"] {
            let tmp = TempDir::new("negated-escape");
            fs::write(tmp.0.join(".gitignore"), format!("*.txt\n{negation}\n")).unwrap();
            let rules = collect_extra_prune_rules(&tmp.0);
            assert!(
                rules.is_empty(),
                "negation `{negation}` must clear earlier positive rules, got {rules:?}"
            );
        }

        // Positive brace-alternation patterns are skipped so `{a,b}.txt` is not matched
        // as a literal filename by `GlobRuleSet`.
        let tmp = TempDir::new("positive-brace");
        fs::write(tmp.0.join(".gitignore"), "{a,b}.txt\n").unwrap();
        let mut matcher = WorktreeIgnoreMatcher::new(&tmp.0);
        let glob = GlobRuleSet::new(&collect_extra_prune_rules(&tmp.0)).unwrap();
        assert!(!matcher.is_ignored("{a,b}.txt", false));
        assert!(!glob.matches_file("{a,b}.txt"));

        // Leading UTF-8 BOM on `.offrigignore` must not break `!` negation detection,
        // and non-UTF-8 `.offrigignore` must conservatively clear earlier `.gitignore` rules.
        for offrigignore in [
            b"\xef\xbb\xbf!keep.txt\n".as_slice(),
            b"\xef\xbb\xbf![a].txt\n".as_slice(),
            b"\xff\n!keep.txt\n".as_slice(),
        ] {
            let tmp = TempDir::new("bom-and-non-utf8");
            fs::write(tmp.0.join(".gitignore"), "*.txt\n").unwrap();
            fs::write(tmp.0.join(".offrigignore"), offrigignore).unwrap();
            let mut matcher = WorktreeIgnoreMatcher::new(&tmp.0);
            let glob = GlobRuleSet::new(&collect_extra_prune_rules(&tmp.0)).unwrap();
            for probe in ["keep.txt", "a.txt"] {
                if !matcher.is_ignored(probe, false) {
                    assert!(
                        !glob.matches_file(probe),
                        "whitelisted `{probe}` must not be over-pruned"
                    );
                }
            }
        }

        // Cross-file precedence: unsupported negation in `.offrigignore` clears earlier
        // rules from `.gitignore`, while subsequent `.offrigignore` positives still apply.
        let tmp = TempDir::new("cross-file-negation");
        fs::write(tmp.0.join(".gitignore"), "*.txt\n").unwrap();
        fs::write(tmp.0.join(".offrigignore"), "![a].txt\n*.tmp\n").unwrap();
        let mut matcher = WorktreeIgnoreMatcher::new(&tmp.0);
        let glob = GlobRuleSet::new(&collect_extra_prune_rules(&tmp.0)).unwrap();
        assert!(!matcher.is_ignored("a.txt", false));
        assert!(!glob.matches_file("a.txt"));
        assert!(matcher.is_ignored("scratch.tmp", false));
        assert!(glob.matches_file("scratch.tmp"));

        // Escaped leading `!`/`#` are positive patterns (not negations), leading spaces
        // are preserved (not trimmed into broad patterns), and trailing spaces are stripped.
        let tmp = TempDir::new("positive-escapes-and-spaces");
        fs::write(
            tmp.0.join(".gitignore"),
            "*.txt   \n!keep.txt   \n\\!lit.txt\n\\#hash.txt\n *.dat\n",
        )
        .unwrap();
        let mut matcher = WorktreeIgnoreMatcher::new(&tmp.0);
        let glob = GlobRuleSet::new(&collect_extra_prune_rules(&tmp.0)).unwrap();
        assert!(glob.matches_file("drop.txt"));
        assert!(!matcher.is_ignored("keep.txt", false));
        assert!(!glob.matches_file("keep.txt"));
        assert!(!matcher.is_ignored("foo.dat", false));
        assert!(!glob.matches_file("foo.dat"));
        assert!(glob.matches_file(" foo.dat"));
    }

    #[test]
    fn nested_gitignore_negations_are_scoped_and_never_over_prune() {
        let tmp = TempDir::new("nested-negations");
        fs::write(tmp.0.join(".gitignore"), "*.log\nout/\n").unwrap();
        fs::create_dir_all(tmp.0.join("sub/deep")).unwrap();
        fs::create_dir_all(tmp.0.join("sub/out")).unwrap();
        fs::create_dir_all(tmp.0.join("other/out")).unwrap();
        fs::write(tmp.0.join("sub/.gitignore"), "!important.log\n!out/\n").unwrap();

        let rules = collect_extra_prune_rules(&tmp.0);
        let glob = GlobRuleSet::new(&rules).unwrap();
        assert!(!glob.matches_file("sub/important.log"));
        assert!(!glob.matches_file("sub/deep/important.log"));
        assert!(!glob.should_prune_dir("sub/out"));
        assert!(!glob.matches_file("sub/out/artifact.txt"));
        // Outside `sub/`, root rules still prune cleanly.
        assert!(glob.matches_file("other/debug.log"));
        assert!(glob.should_prune_dir("other/out"));

        // Unsupported nested negation falls back to un-pruning that subtree without
        // disabling pruning for sibling subtrees.
        let tmp2 = TempDir::new("nested-unsupported-negation");
        fs::write(tmp2.0.join(".gitignore"), "*.log\n").unwrap();
        fs::create_dir_all(tmp2.0.join("sub")).unwrap();
        fs::create_dir_all(tmp2.0.join("other")).unwrap();
        fs::write(tmp2.0.join("sub/.gitignore"), "![a].log\n").unwrap();

        let rules2 = collect_extra_prune_rules(&tmp2.0);
        let glob2 = GlobRuleSet::new(&rules2).unwrap();
        assert!(!glob2.matches_file("sub/a.log"));
        assert!(glob2.matches_file("other/debug.log"));
    }
}
