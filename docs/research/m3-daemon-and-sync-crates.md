# Research: M3 Daemon Locking, File Watching, Ignore Matching, and Synthesized `.git/config`

Primary-source findings gathered on 2026-11-30 to ground M3 (`SPI-1472`) implementation details for daemon lockfiles, host file watching, `.gitignore` + `.offrigignore` path matching, and synthesized `.git/config` compatibility.

## 1. `rustix = "1.1"` `flock` Portability on macOS & Linux

- **Source:** `Cargo.lock` (pinned `rustix = "1.1.6"`), `rustix-1.1.6/Cargo.toml`, `src/fs/fd.rs` (lines 314–324), `src/backend/libc/fs/syscalls.rs` (lines 1507–1516), `src/backend/libc/fs/types.rs` (lines 935–980), `src/backend/linux_raw/fs/syscalls.rs` (lines 489–498), `src/backend/linux_raw/fs/types.rs` (lines 583–598), and `io/errno.rs` in both backends.
- **Verified facts:**
  - `Cargo.toml` declares `rustix = { version = "1.1", default-features = false }`, and `crates/offrig/Cargo.toml` enables `features = ["stdio", "termios"]`. Adding `"fs"` (`features = ["fs", "stdio", "termios"]`) enables `rustix::fs::{flock, FlockOperation}`.
  - `pub fn flock<Fd: AsFd>(fd: Fd, operation: FlockOperation) -> rustix::io::Result<()>` is compiled for all targets except `espidf`, `horizon`, `solaris`, `vita`, and `wasi`, exposing an identical API on `aarch64-apple-darwin` (`libc` backend calling `c::flock`) and `x86_64`/`aarch64-unknown-linux-gnu` (`linux_raw` backend calling `__NR_flock`).
  - `FlockOperation` exposes the exact same six variants on both backends: `LockShared`, `LockExclusive`, `Unlock`, `NonBlockingLockShared`, `NonBlockingLockExclusive`, and `NonBlockingUnlock`.
  - Non-blocking lock contention returns `rustix::io::Errno::WOULDBLOCK` / `Errno::AGAIN` (both constants exist in both `libc` and `linux_raw` backends).
- **Decision impact:** Enable `"fs"` on `rustix` in `crates/offrig/Cargo.toml` and use `rustix::fs::flock(&file, FlockOperation::NonBlockingLockExclusive)` (matching `Errno::WOULDBLOCK | Errno::AGAIN`) for daemon/sync lockfiles with zero `unsafe` code.

## 2. `notify` Crate Version, MSRV, APIs, and Platform Backends

- **Source:** crates.io API (`https://crates.io/api/v1/crates/notify`) and `notify-rs/notify` tag `notify-8.2.2` (`Cargo.toml`, `notify/Cargo.toml`, `notify/src/lib.rs`, `notify/src/config.rs`, `notify/src/error.rs`, `notify/src/inotify.rs`, `notify-types/src/event.rs`).
- **Verified facts:**
  - `notify = "9.0.0"` is the latest major release on crates.io, but its `rust-version` is **`1.91`**—incompatible with `offrig`'s workspace `rust-version = "1.88"`.
  - `notify = "8.2.2"` is the latest `8.x` release and declares `[workspace.package] rust-version = "1.88"`, matching the workspace MSRV.
  - Default features are `default = ["macos_fsevent"]` (using `objc2-core-foundation` + `objc2-core-services`). `RecommendedWatcher` resolves to `FsEventWatcher` on macOS (unless `macos_kqueue` is enabled) and `INotifyWatcher` on Linux/Android.
  - Key symbols and signatures:
    - `pub fn recommended_watcher<F>(event_handler: F) -> Result<RecommendedWatcher> where F: EventHandler`
    - `Watcher::watch(&mut self, path: &Path, recursive_mode: RecursiveMode) -> Result<()>` with `pub enum RecursiveMode { Recursive, NonRecursive }`
    - `Event::need_rescan(&self) -> bool` (returns `true` when `Flag::Rescan` is set, e.g., on Linux `EventMask::Q_OVERFLOW` in `inotify.rs:213`)
    - `ErrorKind::MaxFilesWatch`: on Linux inotify (`inotify.rs:451-453` and `390-396`), `libc::ENOSPC` from `inotify.watches().add(...)` is mapped to `Error::new(ErrorKind::MaxFilesWatch).add_path(path)`, emitted to `event_handler`, and stops adding further watches.
- **Decision impact:** Pin `notify = "8.2"` in `crates/offrig/Cargo.toml` (not `9.x`, which requires Rust `1.91`). Handle `Event::need_rescan()` by scheduling a full tree reconciliation, and surface `ErrorKind::MaxFilesWatch` with an actionable hint pointing to Linux `fs.inotify.max_user_watches`.

## 3. `ignore = "0.4"` API for Matching Individual Paths Against Nested `.gitignore` + `.offrigignore`

- **Source:** `Cargo.lock` (pinned `ignore = "0.4.35"`), `ignore-0.4.35/src/gitignore.rs` (lines 80–300, 366–597), and `ignore-0.4.35/src/dir.rs` (lines 542–680).
- **Verified facts:**
  - `GitignoreBuilder::new(dir)` anchors patterns relative to `dir`; `builder.add(path)` parses `.gitignore`, `.git/info/exclude`, or `.offrigignore` files; `builder.build()` produces a `Gitignore` matcher. `Gitignore::global()` (or `GitignoreBuilder::new(cwd).build_global()`) loads `core.excludesFile` / `$XDG_CONFIG_HOME/git/ignore` / `$HOME/.config/git/ignore`.
  - `Gitignore::matched(&self, path, is_dir)` and `Gitignore::matched_path_or_any_parents(&self, path, is_dir)` operate purely on path strings/components and **do not require `path` to exist on local disk**, making them usable for newly-added remote relative paths.
  - **Gotchas:**
    1. `matched_path_or_any_parents` panics if `path.has_root()` after stripping `self.root` (`gitignore.rs:261`); always pass paths relative to `worktree_root` (when `GitignoreBuilder::new(worktree_root)` or `""` is used) or rooted under `self.root`.
    2. Trailing-slash rules (e.g., `build/`) set `glob.is_only_dir = true` and only match when `is_dir == true` (`gitignore.rs:291, 559-560`). Pass `is_dir = false` for files and `is_dir = true` for directories.
    3. `matched_path_or_any_parents` walks **leaf-to-root** (`gitignore.rs:263-273`), so a `!negation` rule on a leaf inside an ignored directory returns `Match::Whitelist` even though Git never re-includes files under an excluded directory (`gitignore.rs:233-237`). To match Git semantics, check ancestor prefixes **top-to-bottom** with `matched(prefix, true)` and stop on the first `Match::Ignore`.
    4. Nested `sub/.gitignore` files cannot be merged into the root `GitignoreBuilder` because patterns in `sub/.gitignore` are anchored to `sub/`. Build one `Gitignore` per directory containing `.gitignore`/`.offrigignore`, and evaluate child-to-parent (with `.offrigignore`, `.git/info/exclude`, and `Gitignore::global()` layered appropriately).
- **Decision impact:** Build a layered per-directory `Gitignore` stack (`.offrigignore`, nested `.gitignore`s, `.git/info/exclude`, `Gitignore::global()`) and evaluate each candidate relative path top-to-bottom across its ancestor directories so directory-level ignores short-circuit `!negation` rules just like `git`.

## 4. Git `repositoryformatversion` & `[extensions]` Rules for Synthesized `.git/config`

- **Source:** Official Git documentation `Documentation/technical/repository-version.adoc` and `Documentation/config/extensions.adoc` (`git/git` `master`).
- **Verified facts:**
  - Under `core.repositoryformatversion = 1`, Git **must** inspect `[extensions]` and **must abort** if any `extensions.*` key is unknown or has an unrecognized value (`repository-version.adoc`, "Version `1`").
  - `repository-version.adoc` explicitly states: *"Note that if no extensions are specified in the config file, then `core.repositoryformatversion` SHOULD be set to `0` (setting it to `1` provides no benefit, and makes the repository incompatible with older implementations of git)."*
  - `extensions.worktreeConfig` enables per-worktree `$GIT_DIR/config.worktree` overrides; `extensions.relativeWorktrees` indicates linked worktrees use relative paths. Both are host/worktree-layout extensions that do not apply when `offrig` synthesizes a standalone `.git/config` inside the **Sandbox**.
  - `extensions.objectFormat` (`sha1` or `sha256`) and `extensions.refStorage` (`files` or `reftable`, or `<format>://<payload>` URI) are repo-format extensions defined in `extensions.adoc` and require `core.repositoryformatversion = 1` when present (e.g., `extensions.refStorage = reftable` under `[extensions]`).
- **Decision impact:** When synthesizing `.git/config` from a host worktree, strip `extensions.worktreeConfig` and `extensions.relativeWorktrees`, retain format-defining extensions (`extensions.objectFormat`, `extensions.refStorage`), and emit `core.repositoryformatversion = 1` **only** if any `[extensions]` entries remain—otherwise emit `core.repositoryformatversion = 0`.
