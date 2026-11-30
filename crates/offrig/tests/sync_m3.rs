use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use offrig::config::{ENV_OFFRIG_CONFIG, ResolvedConfig, SyncConflictPolicy, SyncGitMode};
use offrig::sync::SyncEngine;
use offrig::sync::git_view::{GitObjectHashCache, GitViewPlan, synthesize_git_view};
use offrig::sync::index::{GitTrackedCache, WorktreeHashCache, scan_worktree_with_cache};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);
impl TempDir {
    fn new(label: &str) -> Self {
        let id = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "offrig-sync-m3-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "Test")
        .env("GIT_COMMITTER_EMAIL", "test@example.com")
        .output()
        .expect("git must be installed");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn config_layers_sync_conflict_and_preserves_sync_include_negation_order() {
    let tmp = TempDir::new("cfg-m3");
    let user_cfg = tmp.path().join("config.toml");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).unwrap();

    fs::write(
        &user_cfg,
        "[defaults.sync]\nconflict = \"keep-local\"\ninclude = [\"dist/**\"]\n",
    )
    .unwrap();
    fs::write(
        repo.join("offrig.toml"),
        "[sync]\nconflict = \"overwrite\"\ninclude = [\"!dist/*.map\", \"generated/schema.json\"]\n",
    )
    .unwrap();
    fs::write(
        repo.join("offrig.local.toml"),
        "[sync]\nconflict = \"fail\"\n",
    )
    .unwrap();

    let env = HashMap::from([(ENV_OFFRIG_CONFIG, user_cfg.to_string_lossy().into_owned())]);
    let cfg = ResolvedConfig::load_with_env(&repo, |k| env.get(k).cloned()).unwrap();

    assert_eq!(cfg.sync.conflict, SyncConflictPolicy::Fail);
    assert_eq!(
        cfg.sync.include,
        vec!["dist/**", "!dist/*.map", "generated/schema.json"]
    );
    // M3 removes the M2 activation guard for `sync.include`.
    cfg.validate_run_activation("local").unwrap();

    // Nested `.git` in `sync.include` is rejected.
    fs::write(
        repo.join("offrig.toml"),
        "[sync]\ninclude = [\"vendor/sub/.git/config\"]\n",
    )
    .unwrap();
    assert!(ResolvedConfig::load_with_env(&repo, |k| env.get(k).cloned()).is_err());
}

#[test]
fn sync_scope_honors_git_tracked_precedence_sync_include_jail_and_offrigignore() {
    let tmp = TempDir::new("scope");
    let outside = tmp.path().join("outside-secret.txt");
    fs::write(&outside, b"TOP_SECRET").unwrap();

    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    git(&repo, &["init", "-b", "main"]);

    fs::write(repo.join(".gitignore"), "dist/\n*.log\n").unwrap();
    fs::write(repo.join(".offrigignore"), "scratch/\n").unwrap();
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(repo.join("src/main.rs"), b"fn main() {}").unwrap();
    fs::create_dir_all(repo.join("scratch")).unwrap();
    fs::write(repo.join("scratch/tmp.txt"), b"ignored").unwrap();

    // Tracked file inside built-in Remote-only `node_modules/` + untracked file inside `node_modules/`.
    fs::create_dir_all(repo.join("node_modules/vendored")).unwrap();
    fs::create_dir_all(repo.join("node_modules/untracked")).unwrap();
    fs::write(repo.join("node_modules/vendored/index.js"), b"tracked").unwrap();
    fs::write(repo.join("node_modules/untracked/index.js"), b"untracked").unwrap();

    // Tracked file inside explicit `sync.remote_only` (`explicit_ro/`) must stay excluded!
    fs::create_dir_all(repo.join("explicit_ro")).unwrap();
    fs::write(repo.join("explicit_ro/data.bin"), b"big").unwrap();

    // Gitignored `dist/` files selectively included via `sync.include` with `!` negation
    // plus an escaping symlink inside `dist/` that must be jailed out.
    fs::create_dir_all(repo.join("dist")).unwrap();
    fs::write(repo.join("dist/app.js"), b"console.log(1)").unwrap();
    fs::write(repo.join("dist/app.js.map"), b"sourcemap").unwrap();
    symlink(&outside, repo.join("dist/escape-link")).unwrap();

    // Nested submodule `.git` file must never appear in workspace manifest while its source files do.
    fs::create_dir_all(repo.join("vendor/sub/src")).unwrap();
    fs::write(
        repo.join("vendor/sub/.git"),
        b"gitdir: ../../.git/modules/sub\n",
    )
    .unwrap();
    fs::write(repo.join("vendor/sub/src/lib.rs"), b"pub fn sub() {}").unwrap();

    git(
        &repo,
        &[
            "add",
            "-f",
            ".gitignore",
            ".offrigignore",
            "src/main.rs",
            "node_modules/vendored/index.js",
            "explicit_ro/data.bin",
            "vendor/sub/src/lib.rs",
        ],
    );

    let mut hash_cache = WorktreeHashCache::default();
    let mut git_tracked = GitTrackedCache::default();
    let manifest = scan_worktree_with_cache(
        &repo,
        &["explicit_ro/".to_string()],
        &["dist/**".to_string(), "!dist/*.map".to_string()],
        &mut hash_cache,
        &mut git_tracked,
    )
    .unwrap();

    let paths: Vec<&str> = manifest.entries.iter().map(|e| e.path.as_str()).collect();
    assert!(paths.contains(&"src/main.rs"), "paths={paths:?}");
    assert!(
        paths.contains(&"node_modules/vendored/index.js"),
        "git-tracked file inside builtin remote-only must sync: {paths:?}"
    );
    assert!(
        !paths.contains(&"node_modules/untracked/index.js"),
        "untracked file inside builtin remote-only must NOT sync: {paths:?}"
    );
    assert!(
        !paths.contains(&"explicit_ro/data.bin"),
        "explicit sync.remote_only must win over git-tracked: {paths:?}"
    );
    assert!(
        !paths.contains(&"scratch/tmp.txt"),
        ".offrigignore must exclude scratch/: {paths:?}"
    );
    assert!(
        paths.contains(&"dist/app.js"),
        "sync.include must include dist/app.js: {paths:?}"
    );
    assert!(
        !paths.contains(&"dist/app.js.map"),
        "sync.include ! negation must exclude dist/*.map: {paths:?}"
    );
    assert!(
        !paths.contains(&"dist/escape-link"),
        "sync.include must jail out escaping symlinks: {paths:?}"
    );
    assert!(
        !paths.iter().any(|p| p.split('/').any(|s| s == ".git")),
        "nested .git must never sync: {paths:?}"
    );
    assert!(
        paths.contains(&"vendor/sub/src/lib.rs"),
        "submodule source files must sync: {paths:?}"
    );

    // Non-git directory also honors `.offrigignore`.
    let plain = tmp.path().join("plain");
    fs::create_dir_all(plain.join("ignored_dir")).unwrap();
    fs::write(plain.join(".offrigignore"), "ignored_dir/\n").unwrap();
    fs::write(plain.join("ignored_dir/x.txt"), b"no").unwrap();
    fs::write(plain.join("keep.txt"), b"yes").unwrap();
    let plain_manifest = SyncEngine::default().scan(&plain).unwrap();
    let plain_paths: Vec<&str> = plain_manifest
        .entries
        .iter()
        .map(|e| e.path.as_str())
        .collect();
    assert_eq!(plain_paths, vec![".offrigignore", "keep.txt"]);
}

#[test]
fn synthesize_git_view_handles_linked_worktrees_credentials_and_git_max_bytes() {
    let tmp = TempDir::new("gitview");
    let main_repo = tmp.path().join("main-repo");
    let linked_wt = tmp.path().join("linked-wt");
    fs::create_dir_all(&main_repo).unwrap();

    git(&main_repo, &["init", "-b", "main"]);
    git(
        &main_repo,
        &[
            "remote",
            "add",
            "origin",
            "https://ghp_supersecret_token@github.com/org/demo.git",
        ],
    );
    fs::write(main_repo.join("README.md"), b"hello world\n").unwrap();
    git(&main_repo, &["add", "README.md"]);
    git(&main_repo, &["commit", "-m", "initial"]);
    git(
        &main_repo,
        &[
            "worktree",
            "add",
            "-b",
            "feature",
            linked_wt.to_str().unwrap(),
        ],
    );

    let mut cache = GitObjectHashCache::default();
    let plan =
        synthesize_git_view(&linked_wt, SyncGitMode::Auto, 100 * 1024 * 1024, &mut cache).unwrap();
    let GitViewPlan::Ready {
        entries,
        in_memory_blobs,
        clean_untracked_git_objects,
        warnings,
        ..
    } = plan
    else {
        panic!("expected Ready git view plan");
    };
    assert!(!clean_untracked_git_objects);
    assert!(warnings.is_empty(), "warnings={warnings:?}");

    let paths: Vec<&str> = entries.iter().map(|e| e.path.as_str()).collect();
    assert!(paths.contains(&".git/HEAD"), "paths={paths:?}");
    assert!(paths.contains(&".git/index"), "paths={paths:?}");
    assert!(paths.contains(&".git/config"), "paths={paths:?}");
    assert!(
        paths.iter().any(|p| p.starts_with(".git/objects/")),
        "expected git objects in auto mode: {paths:?}"
    );
    assert!(
        !paths
            .iter()
            .any(|p| p.contains("gitdir") || p.contains("commondir")),
        "linked worktree host pointers must be omitted: {paths:?}"
    );

    let cfg_text = String::from_utf8(in_memory_blobs.get(".git/config").unwrap().clone()).unwrap();
    assert!(
        cfg_text.contains("https://github.com/org/demo.git"),
        "cfg={cfg_text}"
    );
    assert!(
        !cfg_text.contains("ghp_supersecret_token"),
        "token must be stripped: {cfg_text}"
    );

    // Tiny `sync.git_max_bytes = 1` triggers warning naming `sync.git_max_bytes` and
    // falls back to metadata-only with `clean_untracked_git_objects = true`.
    let meta_only = synthesize_git_view(&linked_wt, SyncGitMode::Auto, 1, &mut cache).unwrap();
    let GitViewPlan::Ready {
        entries: meta_entries,
        clean_untracked_git_objects,
        warnings,
        ..
    } = meta_only
    else {
        panic!("expected metadata-only Ready plan");
    };
    assert!(clean_untracked_git_objects);
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("sync.git_max_bytes") && w.contains("[defaults.sync]")),
        "warning must name sync.git_max_bytes and [defaults.sync]: {warnings:?}"
    );
    assert!(
        !meta_entries
            .iter()
            .any(|e| e.path.starts_with(".git/objects/")),
        "metadata-only fallback must omit .git/objects"
    );

    // `sync.git = "full"` includes objects unconditionally regardless of `git_max_bytes`.
    let full_plan = synthesize_git_view(&linked_wt, SyncGitMode::Full, 1, &mut cache).unwrap();
    let GitViewPlan::Ready {
        entries: full_entries,
        clean_untracked_git_objects,
        ..
    } = full_plan
    else {
        panic!("expected Full Ready plan");
    };
    assert!(!clean_untracked_git_objects);
    assert!(
        full_entries
            .iter()
            .any(|e| e.path.starts_with(".git/objects/"))
    );

    // `sync.git = "off"` returns GitViewPlan::Off.
    assert!(matches!(
        synthesize_git_view(&linked_wt, SyncGitMode::Off, 1, &mut cache).unwrap(),
        GitViewPlan::Off
    ));
}

#[test]
fn writeback_temp_artifacts_and_watched_symlink_escapes_are_excluded() {
    use offrig::sync::index::WatchedWorktreeIndex;
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new("wb-temp-and-jail");
    let wt = tmp.path().join("wt");
    let outside = tmp.path().join("outside");
    fs::create_dir_all(&wt).unwrap();
    fs::create_dir_all(&outside).unwrap();

    fs::write(wt.join("src.rs"), b"fn main() {}\n").unwrap();
    // Simulate active Write-back staging dir + temp symlink inside Worktree.
    let stage_dir = wt.join(".offrig-writeback-stage.1234.0");
    fs::create_dir_all(&stage_dir).unwrap();
    fs::write(stage_dir.join("blob-0.tmp"), b"staging-secret").unwrap();
    fs::write(wt.join(".offrig-link-tmp.1234.1"), b"tmp-link").unwrap();

    // Even aggressive `sync.include` patterns must never pick up Write-back staging artifacts.
    let engine = SyncEngine::from_sync_config(
        Vec::new(),
        vec![".offrig-*".to_string(), "**/*".to_string()],
    )
    .unwrap();
    let manifest = engine.scan(&wt).unwrap();
    let paths: Vec<&str> = manifest.entries.iter().map(|e| e.path.as_str()).collect();
    assert_eq!(paths, vec!["src.rs"], "paths={paths:?}");

    // Watched index must enforce symlink-ancestor jailing on incremental watch events too.
    fs::write(outside.join("secret.env"), b"SECRET=1").unwrap();
    symlink(&outside, wt.join("escape_dir")).unwrap();

    let watched = WatchedWorktreeIndex::new(wt.clone(), "wt-hash".to_string(), None);
    let include = vec!["escape_dir/**".to_string()];
    let (m1, _) = watched.flush_and_manifest(&[], &include).unwrap();
    assert!(
        !m1.entries.iter().any(|e| e.path.starts_with("escape_dir/")),
        "initial scan must not traverse symlinked parent: {:?}",
        m1.entries
    );

    // Mutate file through the escaping symlinked directory and flush again.
    fs::write(outside.join("secret.env"), b"SECRET=2").unwrap();
    std::thread::sleep(std::time::Duration::from_millis(80));
    let (m2, _) = watched.flush_and_manifest(&[], &include).unwrap();
    assert!(
        !m2.entries.iter().any(|e| e.path.starts_with("escape_dir/")),
        "watched incremental update must not traverse symlinked parent: {:?}",
        m2.entries
    );
}
