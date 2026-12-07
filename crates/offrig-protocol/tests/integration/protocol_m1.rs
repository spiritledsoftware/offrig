use offrig_protocol::{
    RemoteOnlyRules, validate_relative_cwd, validate_relative_path,
    validate_relative_symlink_target,
};

#[test]
fn remote_only_rules_support_globs_negation_dir_only_and_pruning() {
    let rules = RemoteOnlyRules::new(&[
        "dist/".to_string(),
        "/build-out/**".to_string(),
        "apps/*/generated".to_string(),
        "*.pyc".to_string(),
        "!node_modules/local-pkg/**".to_string(),
        "!dist/README.md".to_string(),
        "!apps/web/generated/keep.ts".to_string(),
    ])
    .unwrap();

    // Built-ins remain active, with `!node_modules/local-pkg/**` overriding last-match-wins.
    assert!(rules.is_remote_only("node_modules/react/index.js"));
    assert!(!rules.is_remote_only("node_modules/local-pkg/index.js"));
    assert!(!rules.is_remote_only("node_modules/local-pkg/sub/a.js"));

    // Dir-only `dist/` matches directory and descendants, not a bare file named `dist`.
    assert!(!rules.is_remote_only("dist"));
    assert!(rules.is_remote_only_dir("dist"));
    assert!(rules.is_remote_only("dist/bundle.js"));
    assert!(!rules.is_remote_only("dist/README.md"));

    // Anchored `/build-out/**` and `apps/*/generated`.
    assert!(rules.is_remote_only("build-out/a/b.o"));
    assert!(!rules.is_remote_only("sub/build-out/a.o"));
    assert!(rules.is_remote_only("apps/api/generated/schema.ts"));
    assert!(!rules.is_remote_only("apps/web/generated/keep.ts"));

    // Unanchored single-segment wildcard `*.pyc`.
    assert!(rules.is_remote_only("src/app/mod.pyc"));
    assert!(!rules.is_remote_only("src/app/mod.py"));

    // O(1) directory pruning: prune `target` and `node_modules/react`, do NOT prune `node_modules`
    // or `dist` because later anchored negations reach inside them.
    assert!(rules.should_prune_dir("target"));
    assert!(rules.should_prune_dir("node_modules/react"));
    assert!(!rules.should_prune_dir("node_modules"));
    assert!(!rules.should_prune_dir("dist"));
    assert!(rules.should_prune_dir("apps/api/generated"));
    assert!(!rules.should_prune_dir("apps/web/generated"));

    // Unanchored negation `!keep.txt` disables pruning across remote-only dirs.
    let unanchored_neg = RemoteOnlyRules::new(&["!keep.txt".to_string()]).unwrap();
    assert!(!unanchored_neg.should_prune_dir("target"));
    assert!(!unanchored_neg.is_remote_only("target/keep.txt"));
    assert!(unanchored_neg.is_remote_only("target/other.txt"));

    // Validation rejects invalid patterns.
    for bad in [
        "", "   ", "!", "/", "!/", "a//b", "../x", "a/./b", "a\\b", "a\0b",
    ] {
        assert!(
            RemoteOnlyRules::validate_pattern(bad).is_err(),
            "expected `{bad}` to be rejected"
        );
    }
}

#[test]
fn path_and_symlink_validation_jails_workspace_and_blocks_git() {
    assert!(validate_relative_path("src/main.rs").is_ok());
    assert!(validate_relative_path(".github/workflows/ci.yml").is_ok());
    assert!(validate_relative_path(".gitignore").is_ok());

    for bad in [
        "",
        "/etc/passwd",
        "src/",
        "../outside",
        "a/../../outside",
        "a//b",
        "./a",
        "a/./b",
        ".git",
        ".git/config",
        "foo\0bar",
        "a\\b",
    ] {
        assert!(
            validate_relative_path(bad).is_err(),
            "expected `{bad}` to be rejected"
        );
    }

    assert!(validate_relative_symlink_target("a/b/link", "../c/file").is_ok());
    assert!(validate_relative_symlink_target("a/link", "sibling").is_ok());
    assert!(validate_relative_symlink_target("a/link", "/etc/passwd").is_err());
    assert!(validate_relative_symlink_target("a/link", "../../escape").is_err());
    assert!(validate_relative_symlink_target("a/link", "../.git/HEAD").is_err());

    assert!(validate_relative_cwd("").is_ok());
    assert!(validate_relative_cwd(".").is_ok());
    assert!(validate_relative_cwd("crates/offrig").is_ok());
    assert!(validate_relative_cwd("/workspace").is_err());
    assert!(validate_relative_cwd("../escape").is_err());
}
