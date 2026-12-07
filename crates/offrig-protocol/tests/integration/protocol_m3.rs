use offrig_protocol::{
    validate_git_relative_path, validate_relative_path, validate_relative_symlink_target,
    validate_safe_relative_path,
};

#[test]
fn nested_git_segments_are_rejected_and_git_scope_paths_are_strictly_jailed() {
    // Workspace sync rejects `.git` at any depth (including nested submodules).
    for bad in [
        ".git",
        ".git/HEAD",
        "vendor/sub/.git",
        "vendor/sub/.git/config",
        "a/b/.git/index",
    ] {
        assert!(
            validate_relative_path(bad).is_err(),
            "expected workspace path `{bad}` to be rejected"
        );
    }
    assert!(validate_relative_symlink_target("vendor/link", "sub/.git").is_err());
    assert!(validate_relative_path("vendor/sub/src/lib.rs").is_ok());

    // Safe relative path permits `.git/...` for explicit `--pull`.
    assert!(validate_safe_relative_path(".git/HEAD").is_ok());
    assert!(validate_safe_relative_path("../escape").is_err());

    // Git scope validator accepts synthesized metadata/objects and blocks unsafe subtrees.
    for good in [
        ".git/HEAD",
        ".git/index",
        ".git/MERGE_HEAD",
        ".git/config",
        ".git/packed-refs",
        ".git/shallow",
        ".git/info/exclude",
        ".git/refs/heads/main",
        ".git/objects/ab/cdef1234",
        ".git/objects/pack/pack-abc.idx",
        ".git/objects/info/packs",
    ] {
        assert!(
            validate_git_relative_path(good).is_ok(),
            "expected git path `{good}` to be accepted"
        );
    }
    for bad in [
        ".git",
        "src/main.rs",
        ".git/hooks/pre-commit",
        ".git/logs/HEAD",
        ".git/worktrees/wt1/HEAD",
        ".git/modules/sub/HEAD",
        ".git/objects/info/alternates",
        ".git/objects/info/http-alternates",
        ".git/gitdir",
        ".git/commondir",
        ".git/config.worktree",
        ".git/../secret",
    ] {
        assert!(
            validate_git_relative_path(bad).is_err(),
            "expected git path `{bad}` to be rejected"
        );
    }
}
