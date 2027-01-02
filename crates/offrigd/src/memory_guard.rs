use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use offrig_protocol::{MemoryGuardConfig, OomEvent, OomTrigger};
use rustix::io::Errno;
use rustix::process::{Pid, Signal, kill_process};

/// Grace period after sending `SIGTERM` on a soft threshold before escalating to `SIGKILL`.
pub(crate) const SIGTERM_ESCALATION_GRACE: Duration = Duration::from_secs(3);

/// Memory usage snapshot in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MemorySample {
    pub used_bytes: u64,
    pub limit_bytes: u64,
}

/// Process table entry parsed from `/proc/<pid>/stat` (or injected in tests).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProcInfo {
    pub pid: u32,
    pub ppid: u32,
    pub pgid: u32,
    pub sid: u32,
    pub comm: String,
    pub rss_bytes: u64,
    pub is_zombie: bool,
    pub is_kthread: bool,
}

/// Platform seam for memory sampling, process enumeration, and signaling.
pub(crate) trait MemoryGuardPlatform: Send + Sync {
    fn read_memory_usage(&self) -> Option<MemorySample>;
    fn list_processes(&self) -> Vec<ProcInfo>;
    fn send_signal(&self, pid: u32, signal: Signal) -> Result<(), Errno>;
    fn current_time_rfc3339(&self) -> String;
}

/// Linux cgroup v2 + `/proc` implementation of [`MemoryGuardPlatform`].
///
/// Construct with [`Self::with_roots`] in cross-platform unit tests to point at
/// synthetic temp directories mimicking `/sys/fs/cgroup` and `/proc`, and
/// optionally [`Self::with_sys_root`] for `/sys` `virtio_balloon` feature checks.
pub(crate) struct LinuxMemoryPlatform {
    cgroup_root: PathBuf,
    proc_root: PathBuf,
    sys_root: Option<PathBuf>,
    page_size: u64,
}

const MAX_BALLOON_SAMPLE_RETRIES: usize = 2;

impl LinuxMemoryPlatform {
    pub(crate) fn default_linux() -> Self {
        Self {
            cgroup_root: PathBuf::from("/sys/fs/cgroup"),
            proc_root: PathBuf::from("/proc"),
            sys_root: Some(PathBuf::from("/sys")),
            page_size: u64::try_from(rustix::param::page_size()).unwrap_or(4096),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_roots(cgroup_root: PathBuf, proc_root: PathBuf, page_size: u64) -> Self {
        Self {
            cgroup_root,
            proc_root,
            sys_root: None,
            page_size,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_sys_root(mut self, sys_root: PathBuf) -> Self {
        self.sys_root = Some(sys_root);
        self
    }

    fn read_cgroup_v2_usage(&self) -> Option<MemorySample> {
        let start = resolve_self_cgroup_v2_dir(&self.cgroup_root, &self.proc_root);
        walk_cgroup_ancestors(&start, &self.cgroup_root, read_cgroup_v2_dir_usage)
    }

    fn read_balloon_pages(&self) -> Option<u64> {
        let raw = fs::read_to_string(self.proc_root.join("vmstat")).ok()?;
        Some(parse_proc_vmstat_balloon_pages(&raw))
    }

    fn read_proc_meminfo_usage(&self) -> Option<MemorySample> {
        let (meminfo_raw, balloon_pages) = sample_meminfo_with_balloon(
            || self.read_balloon_pages(),
            || fs::read_to_string(self.proc_root.join("meminfo")).ok(),
        )?;
        let sample = parse_proc_meminfo(&meminfo_raw)?;
        let balloon_bytes = balloon_pages.saturating_mul(self.page_size);
        if balloon_bytes == 0 {
            return Some(sample);
        }
        let deflates_on_oom = virtio_balloon_deflates_on_oom(self.sys_root.as_deref());
        Some(apply_balloon_adjustment(
            sample,
            balloon_bytes,
            deflates_on_oom,
        ))
    }
}

/// Read `meminfo` bracketed by `balloon_pages` reads for any readable `/proc/vmstat`
/// (including `0`) so an in-flight inflate or deflate burst cannot produce a
/// torn-read phantom memory spike.
fn sample_meminfo_with_balloon<T>(
    mut read_balloon_pages: impl FnMut() -> Option<u64>,
    mut read_meminfo: impl FnMut() -> Option<T>,
) -> Option<(T, u64)> {
    let bal1 = read_balloon_pages();
    let mut meminfo = read_meminfo()?;
    let Some(mut before) = bal1 else {
        return Some((meminfo, 0));
    };
    let mut retries = 0usize;
    let balloon_pages = loop {
        let Some(after) = read_balloon_pages() else {
            break before;
        };
        if after == before {
            break before;
        }
        if retries >= MAX_BALLOON_SAMPLE_RETRIES {
            break before.max(after);
        }
        retries += 1;
        before = after;
        meminfo = read_meminfo()?;
    };
    Some((meminfo, balloon_pages))
}

/// Walk from `start_dir` up through ancestors up to and including `cgroup_root`,
/// returning the first `Some` produced by `f`.
pub(crate) fn walk_cgroup_ancestors<T, F>(
    start_dir: &Path,
    cgroup_root: &Path,
    mut f: F,
) -> Option<T>
where
    F: FnMut(&Path) -> Option<T>,
{
    let mut dir = start_dir.to_path_buf();
    loop {
        if let Some(val) = f(&dir) {
            return Some(val);
        }
        if dir == cgroup_root || !dir.starts_with(cgroup_root) {
            return None;
        }
        dir = dir.parent()?.to_path_buf();
    }
}

/// Resolve the current process's unified cgroup v2 directory under `cgroup_root`
/// by parsing the `0::<path>` entry in `<proc_root>/self/cgroup` (`ADR-0019`).
///
/// Falls back to `cgroup_root` on missing files, root cgroup (`0::/`), traversal
/// attempts, or non-existent directories.
pub(crate) fn resolve_self_cgroup_v2_dir(cgroup_root: &Path, proc_root: &Path) -> PathBuf {
    let Ok(contents) = fs::read_to_string(proc_root.join("self").join("cgroup")) else {
        return cgroup_root.to_path_buf();
    };
    let Some(rel_raw) = contents.lines().find_map(|line| line.strip_prefix("0::")) else {
        return cgroup_root.to_path_buf();
    };
    let rel = rel_raw.trim().trim_start_matches('/');
    if rel.is_empty() || rel.contains('\0') {
        return cgroup_root.to_path_buf();
    }
    let mut candidate = cgroup_root.to_path_buf();
    for comp in Path::new(rel).components() {
        match comp {
            Component::Normal(seg) => candidate.push(seg),
            _ => return cgroup_root.to_path_buf(),
        }
    }
    if candidate.is_dir() {
        candidate
    } else {
        cgroup_root.to_path_buf()
    }
}

fn read_cgroup_v2_dir_usage(dir: &Path) -> Option<MemorySample> {
    let max_raw = fs::read_to_string(dir.join("memory.max")).ok()?;
    let max_trimmed = max_raw.trim();
    if max_trimmed == "max" {
        return None;
    }
    let limit_bytes = max_trimmed.parse::<u64>().ok()?;
    if limit_bytes == 0 {
        return None;
    }

    let cur_raw = fs::read_to_string(dir.join("memory.current")).ok()?;
    let current_bytes = cur_raw.trim().parse::<u64>().ok()?;

    // Subtract clean reclaimable file cache (`inactive_file - file_dirty`).
    // `shmem`/`tmpfs` live on anonymous LRU lists in Linux cgroup v2, so this
    // never masks tmpfs or anonymous heap pressure.
    let stat_raw = fs::read_to_string(dir.join("memory.stat")).unwrap_or_default();
    let (inactive_file, file_dirty) = parse_memory_stat(&stat_raw);
    let reclaimable_clean = inactive_file.saturating_sub(file_dirty);
    let used_bytes = current_bytes.saturating_sub(reclaimable_clean);

    Some(MemorySample {
        used_bytes,
        limit_bytes,
    })
}

impl MemoryGuardPlatform for LinuxMemoryPlatform {
    fn read_memory_usage(&self) -> Option<MemorySample> {
        self.read_cgroup_v2_usage()
            .or_else(|| self.read_proc_meminfo_usage())
    }

    fn list_processes(&self) -> Vec<ProcInfo> {
        let Ok(entries) = fs::read_dir(&self.proc_root) else {
            return Vec::new();
        };
        let mut procs = Vec::new();
        for entry in entries.flatten() {
            let file_name = entry.file_name();
            let Some(name_str) = file_name.to_str() else {
                continue;
            };
            let Ok(pid) = name_str.parse::<u32>() else {
                continue;
            };
            let proc_dir = entry.path();
            let Ok(stat) = fs::read_to_string(proc_dir.join("stat")) else {
                continue;
            };
            if let Some(mut info) = parse_proc_stat(&stat, self.page_size) {
                info.pid = pid;
                if info.rss_bytes == 0 && is_empty_cmdline(&proc_dir) {
                    info.is_kthread = true;
                }
                procs.push(info);
            }
        }
        procs
    }

    fn send_signal(&self, pid: u32, signal: Signal) -> Result<(), Errno> {
        let raw = i32::try_from(pid).map_err(|_| Errno::INVAL)?;
        let Some(p) = Pid::from_raw(raw) else {
            return Err(Errno::INVAL);
        };
        kill_process(p, signal)
    }

    fn current_time_rfc3339(&self) -> String {
        format_utc_rfc3339(SystemTime::now())
    }
}

fn is_empty_cmdline(proc_dir: &Path) -> bool {
    fs::read(proc_dir.join("cmdline"))
        .map(|bytes| bytes.is_empty())
        .unwrap_or(false)
}

fn parse_memory_stat(contents: &str) -> (u64, u64) {
    let mut inactive_file = 0u64;
    let mut file_dirty = 0u64;
    for line in contents.lines() {
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else {
            continue;
        };
        let Some(val) = parts.next().and_then(|v| v.parse::<u64>().ok()) else {
            continue;
        };
        match key {
            "inactive_file" => inactive_file = val,
            "file_dirty" => file_dirty = val,
            _ => {}
        }
    }
    (inactive_file, file_dirty)
}

fn parse_proc_meminfo(contents: &str) -> Option<MemorySample> {
    let mut mem_total_kib: Option<u64> = None;
    let mut mem_available_kib: Option<u64> = None;
    let mut mem_free_kib: u64 = 0;
    let mut buffers_kib: u64 = 0;
    let mut cached_kib: u64 = 0;

    for line in contents.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let Some(val) = rest
            .split_whitespace()
            .next()
            .and_then(|v| v.parse::<u64>().ok())
        else {
            continue;
        };
        match key.trim() {
            "MemTotal" => mem_total_kib = Some(val),
            "MemAvailable" => mem_available_kib = Some(val),
            "MemFree" => mem_free_kib = val,
            "Buffers" => buffers_kib = val,
            "Cached" => cached_kib = val,
            _ => {}
        }
    }

    let total_kib = mem_total_kib?;
    if total_kib == 0 {
        return None;
    }
    let avail_kib = mem_available_kib.unwrap_or_else(|| {
        mem_free_kib
            .saturating_add(buffers_kib)
            .saturating_add(cached_kib)
    });
    let limit_bytes = total_kib.saturating_mul(1024);
    let used_bytes = total_kib.saturating_sub(avail_kib).saturating_mul(1024);
    Some(MemorySample {
        used_bytes,
        limit_bytes,
    })
}

fn parse_proc_vmstat_balloon_pages(contents: &str) -> u64 {
    let mut inflate = 0u64;
    let mut deflate = 0u64;
    for line in contents.lines() {
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else {
            continue;
        };
        let Some(val) = parts.next().and_then(|v| v.parse::<u64>().ok()) else {
            continue;
        };
        match key {
            "balloon_inflate" => inflate = val,
            "balloon_deflate" => deflate = val,
            _ => {}
        }
    }
    inflate.saturating_sub(deflate)
}

/// Returns `false` only when at least one valid `virtio_balloon` device exposes
/// `features` and none advertise bit 2 (`VIRTIO_BALLOON_F_DEFLATE_ON_OOM`).
fn virtio_balloon_deflates_on_oom(sys_root: Option<&Path>) -> bool {
    let Some(root) = sys_root else {
        return true;
    };
    let Ok(entries) = fs::read_dir(root.join("bus/virtio/drivers/virtio_balloon")) else {
        return true;
    };
    let mut saw_valid = false;
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if !name.starts_with("virtio") {
            continue;
        }
        let Ok(raw) = fs::read_to_string(entry.path().join("features")) else {
            continue;
        };
        let bytes = raw.trim().as_bytes();
        if bytes.len() <= 2 || !bytes.iter().all(|b| *b == b'0' || *b == b'1') {
            continue;
        }
        saw_valid = true;
        if bytes[2] == b'1' {
            return true;
        }
    }
    !saw_valid
}

fn apply_balloon_adjustment(
    sample: MemorySample,
    balloon_bytes: u64,
    deflates_on_oom: bool,
) -> MemorySample {
    if balloon_bytes == 0 {
        return sample;
    }
    let clamped_balloon = balloon_bytes.min(sample.limit_bytes);
    let used_bytes = sample.used_bytes.saturating_sub(clamped_balloon);
    if deflates_on_oom {
        return MemorySample {
            used_bytes,
            limit_bytes: sample.limit_bytes,
        };
    }
    // Static non-deflating balloon: guest can only use MemTotal - balloon.
    // Fall back to the raw sample if balloon >= MemTotal so limit_bytes never hits 0.
    let effective_limit = sample.limit_bytes.saturating_sub(clamped_balloon);
    if effective_limit > 0 {
        MemorySample {
            used_bytes: used_bytes.min(effective_limit),
            limit_bytes: effective_limit,
        }
    } else {
        sample
    }
}

/// Parse `/proc/<pid>/stat` safely even when `comm` contains spaces or parentheses.
pub(crate) fn parse_proc_stat(contents: &str, page_size: u64) -> Option<ProcInfo> {
    let open = contents.find('(')?;
    let close = contents.rfind(')')?;
    if close <= open {
        return None;
    }
    let pid = contents[..open].trim().parse::<u32>().ok()?;
    let comm = contents[open + 1..close].to_string();
    let rest = contents[close + 1..].trim();
    let fields: Vec<&str> = rest.split_whitespace().collect();
    // Fields after `)`:
    // 0 = state (field 3), 1 = ppid (field 4), 2 = pgrp (field 5), 3 = session (field 6),
    // ..., 21 = rss (field 24)
    if fields.len() <= 21 {
        return None;
    }
    let state = fields[0].chars().next().unwrap_or('?');
    let ppid = fields[1].parse::<u32>().ok()?;
    let pgid = fields[2].parse::<u32>().ok()?;
    let sid = fields[3].parse::<u32>().ok()?;
    let rss_pages = fields[21].parse::<i64>().ok()?;
    let rss_bytes = u64::try_from(rss_pages.max(0))
        .unwrap_or(0)
        .saturating_mul(page_size);
    let is_zombie = state == 'Z' || state == 'X';
    let is_kthread = pid == 2 || ppid == 2;

    Some(ProcInfo {
        pid,
        ppid,
        pgid,
        sid,
        comm,
        rss_bytes,
        is_zombie,
        is_kthread,
    })
}

/// Per-tick runtime context supplied by `offrigd supervisor` to [`MemoryGuard::step`].
#[derive(Debug, Clone)]
pub(crate) struct MemoryGuardContext {
    pub config: MemoryGuardConfig,
    /// PIDs that must never be killed (supervisor, connected workers, plus their ancestor chains).
    pub protected_pids: HashSet<u32>,
    /// Active Run process groups (`pgid -> (worker_conn_id, run_id)`).
    pub active_run_pgids: HashMap<u32, (u64, u64)>,
    /// Active PTY session IDs (`sid -> (worker_conn_id, run_id)`).
    pub active_run_sids: HashMap<u32, (u64, u64)>,
    /// Supervised `dockerd` PID (if DinD is active); its subtree is Tier 2.
    pub dockerd_pid: Option<u32>,
}

/// Attributed OOM intervention returned by [`MemoryGuard::step`], carrying the owning
/// supervisor worker connection id when attributable to a specific Run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AttributedOomEvent {
    pub worker_conn_id: Option<u64>,
    pub event: OomEvent,
}

#[derive(Debug, Clone)]
struct PendingSigterm {
    sent_at: Instant,
    threshold_key: String,
}

/// Stateful, clock-injected cgroup v2 / `/proc/meminfo` memory guard.
#[derive(Debug, Default)]
pub(crate) struct MemoryGuard {
    pending_sigterm: HashMap<u32, PendingSigterm>,
}

impl MemoryGuard {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn step(
        &mut self,
        now: Instant,
        platform: &dyn MemoryGuardPlatform,
        ctx: &MemoryGuardContext,
    ) -> Vec<AttributedOomEvent> {
        if !ctx.config.enabled {
            self.pending_sigterm.clear();
            return Vec::new();
        }
        let Some(sample) = platform.read_memory_usage() else {
            return Vec::new();
        };
        if sample.limit_bytes == 0 {
            return Vec::new();
        }

        let trigger = evaluate_thresholds(&sample, &ctx.config);
        let Some((level, threshold_key)) = trigger else {
            self.pending_sigterm.clear();
            return Vec::new();
        };

        let procs = platform.list_processes();
        let proc_map: HashMap<u32, &ProcInfo> = procs.iter().map(|p| (p.pid, p)).collect();
        let protected = expand_protected_pids(&proc_map, ctx);

        // Prune exited, zombie, kthread, or now-protected processes from pending SIGTERM tracking
        // so SIGKILL escalation never signals a PID that became protected during the grace window.
        self.pending_sigterm.retain(|pid, _| {
            !protected.contains(pid)
                && proc_map
                    .get(pid)
                    .is_some_and(|p| p.pid > 1 && !p.is_zombie && !p.is_kthread)
        });

        let mut events = Vec::new();
        let timestamp = platform.current_time_rfc3339();

        // Escalate any previously SIGTERM'd process that survived past SIGTERM_ESCALATION_GRACE.
        let mut to_escalate: Vec<(u32, String)> = Vec::new();
        for (&pid, pending) in &self.pending_sigterm {
            if level == OomTrigger::Hard
                || now.duration_since(pending.sent_at) >= SIGTERM_ESCALATION_GRACE
            {
                let key = if level == OomTrigger::Hard {
                    threshold_key.to_string()
                } else {
                    pending.threshold_key.clone()
                };
                to_escalate.push((pid, key));
            }
        }
        let mut attempted_escalation = false;
        for (pid, key) in to_escalate {
            self.pending_sigterm.remove(&pid);
            if let Some(proc_info) = proc_map.get(&pid) {
                attempted_escalation = true;
                if platform.send_signal(pid, Signal::KILL).is_ok() {
                    let (worker_conn_id, run_id) = attribute_run(proc_info, ctx);
                    events.push(AttributedOomEvent {
                        worker_conn_id,
                        event: OomEvent {
                            pid,
                            comm: proc_info.comm.clone(),
                            rss_bytes: proc_info.rss_bytes,
                            limit_bytes: sample.limit_bytes,
                            used_bytes: sample.used_bytes,
                            signal: 9,
                            trigger: if level == OomTrigger::Hard {
                                OomTrigger::Hard
                            } else {
                                OomTrigger::Soft
                            },
                            threshold_key: key,
                            run_id,
                            timestamp: timestamp.clone(),
                        },
                    });
                }
            }
        }
        if attempted_escalation {
            return events;
        }

        // Select the highest-priority eligible victim.
        let Some(victim) = select_victim(&procs, &proc_map, &protected, ctx) else {
            return events;
        };

        match level {
            OomTrigger::Hard => {
                self.pending_sigterm.remove(&victim.pid);
                if platform.send_signal(victim.pid, Signal::KILL).is_ok() {
                    let (worker_conn_id, run_id) = attribute_run(victim, ctx);
                    events.push(AttributedOomEvent {
                        worker_conn_id,
                        event: OomEvent {
                            pid: victim.pid,
                            comm: victim.comm.clone(),
                            rss_bytes: victim.rss_bytes,
                            limit_bytes: sample.limit_bytes,
                            used_bytes: sample.used_bytes,
                            signal: 9,
                            trigger: OomTrigger::Hard,
                            threshold_key: threshold_key.to_string(),
                            run_id,
                            timestamp,
                        },
                    });
                }
            }
            OomTrigger::Soft => {
                if self.pending_sigterm.contains_key(&victim.pid) {
                    // Already sent SIGTERM within the 3 s grace window; wait before escalating.
                    return events;
                }
                if platform.send_signal(victim.pid, Signal::TERM).is_ok() {
                    self.pending_sigterm.insert(
                        victim.pid,
                        PendingSigterm {
                            sent_at: now,
                            threshold_key: threshold_key.to_string(),
                        },
                    );
                    let (worker_conn_id, run_id) = attribute_run(victim, ctx);
                    events.push(AttributedOomEvent {
                        worker_conn_id,
                        event: OomEvent {
                            pid: victim.pid,
                            comm: victim.comm.clone(),
                            rss_bytes: victim.rss_bytes,
                            limit_bytes: sample.limit_bytes,
                            used_bytes: sample.used_bytes,
                            signal: 15,
                            trigger: OomTrigger::Soft,
                            threshold_key: threshold_key.to_string(),
                            run_id,
                            timestamp,
                        },
                    });
                }
            }
        }

        events
    }
}

/// Evaluate coupled soft/hard percentage and `min_mib` headroom thresholds.
///
/// Both `min_mib` floors activate together only when `hard_min_free <= soft_min_free`
/// and `limit >= 4 * soft_min_free`, preventing small-Sandbox threshold inversion
/// (`soft >= hard`) and zero-byte `SIGKILL`.
fn evaluate_thresholds(
    sample: &MemorySample,
    cfg: &MemoryGuardConfig,
) -> Option<(OomTrigger, &'static str)> {
    let limit = sample.limit_bytes;
    let used = sample.used_bytes;
    if limit == 0 || used == 0 {
        return None;
    }

    let soft_pct_bytes = limit.saturating_mul(u64::from(cfg.soft_pct)) / 100;
    let hard_pct_bytes = limit.saturating_mul(u64::from(cfg.hard_pct)) / 100;
    let soft_min_free = cfg.soft_min_mib.saturating_mul(1024 * 1024);
    let hard_min_free = cfg.hard_min_mib.saturating_mul(1024 * 1024);
    let floors_active = hard_min_free <= soft_min_free
        && soft_min_free
            .checked_mul(4)
            .is_some_and(|min_limit| limit >= min_limit);
    let soft_floor_bytes = limit.saturating_sub(soft_min_free);
    let hard_floor_bytes = limit.saturating_sub(hard_min_free);

    if hard_pct_bytes > 0 && used >= hard_pct_bytes {
        return Some((OomTrigger::Hard, "resources.memory_guard_hard_pct"));
    }
    if floors_active && hard_floor_bytes > 0 && used >= hard_floor_bytes {
        return Some((OomTrigger::Hard, "resources.memory_guard_hard_min_mib"));
    }
    if soft_pct_bytes > 0 && used >= soft_pct_bytes {
        return Some((OomTrigger::Soft, "resources.memory_guard_soft_pct"));
    }
    if floors_active && soft_floor_bytes > 0 && used >= soft_floor_bytes {
        return Some((OomTrigger::Soft, "resources.memory_guard_soft_min_mib"));
    }
    None
}

fn attribute_run(proc_info: &ProcInfo, ctx: &MemoryGuardContext) -> (Option<u64>, Option<u64>) {
    match ctx
        .active_run_pgids
        .get(&proc_info.pgid)
        .or_else(|| ctx.active_run_sids.get(&proc_info.sid))
        .copied()
    {
        Some((conn_id, run_id)) => (Some(conn_id), Some(run_id)),
        None => (None, None),
    }
}

fn expand_protected_pids(
    proc_map: &HashMap<u32, &ProcInfo>,
    ctx: &MemoryGuardContext,
) -> HashSet<u32> {
    // Expand protected PIDs to include PID 1 and all transitive ancestor chains (with cycle guard).
    let mut protected = ctx.protected_pids.clone();
    protected.insert(1);
    let initial: Vec<u32> = protected.iter().copied().collect();
    for start in initial {
        let mut cur = start;
        let mut visited = HashSet::new();
        while visited.insert(cur) {
            if let Some(info) = proc_map.get(&cur) {
                protected.insert(info.ppid);
                if info.ppid == 0 || info.ppid == cur {
                    break;
                }
                cur = info.ppid;
            } else {
                break;
            }
        }
    }
    protected
}

fn select_victim<'a>(
    procs: &'a [ProcInfo],
    proc_map: &HashMap<u32, &'a ProcInfo>,
    protected: &HashSet<u32>,
    ctx: &MemoryGuardContext,
) -> Option<&'a ProcInfo> {
    let mut tier0: Option<&ProcInfo> = None;
    let mut tier1: Option<&ProcInfo> = None;
    let mut tier2: Option<&ProcInfo> = None;

    for p in procs {
        if p.pid <= 1 || p.is_zombie || p.is_kthread || p.rss_bytes == 0 {
            continue;
        }
        if protected.contains(&p.pid) {
            continue;
        }
        let target_slot = if attribute_run(p, ctx).1.is_some() {
            &mut tier0
        } else if is_in_subtree(p.pid, ctx.dockerd_pid, proc_map) {
            &mut tier2
        } else {
            &mut tier1
        };
        let replace = match target_slot {
            None => true,
            Some(prev) => (p.rss_bytes, p.pid) > (prev.rss_bytes, prev.pid),
        };
        if replace {
            *target_slot = Some(p);
        }
    }

    tier0.or(tier1).or(tier2)
}

fn is_in_subtree(pid: u32, root: Option<u32>, proc_map: &HashMap<u32, &ProcInfo>) -> bool {
    let Some(root_pid) = root else {
        return false;
    };
    let mut cur = pid;
    let mut visited = HashSet::new();
    while visited.insert(cur) {
        if cur == root_pid {
            return true;
        }
        let Some(info) = proc_map.get(&cur) else {
            break;
        };
        if info.ppid == 0 || info.ppid == cur {
            break;
        }
        cur = info.ppid;
    }
    false
}

/// Pure-Rust UTC RFC3339 formatter (`YYYY-MM-DDTHH:MM:SSZ`) with zero external dependencies.
pub(crate) fn format_utc_rfc3339(time: SystemTime) -> String {
    let secs = time
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let sod = secs % 86_400;
    let hour = sod / 3600;
    let min = (sod % 3600) / 60;
    let sec = sod % 60;

    // Howard Hinnant's civil-from-days algorithm.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

    struct TempTree {
        root: PathBuf,
    }

    impl TempTree {
        fn new(tag: &str) -> Self {
            let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let root =
                std::env::temp_dir().join(format!("offrigd-mg-{tag}-{}-{n}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(&root).unwrap();
            Self { root }
        }
    }

    impl Drop for TempTree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    struct FakePlatform {
        sample: Mutex<Option<MemorySample>>,
        procs: Mutex<Vec<ProcInfo>>,
        signals: Mutex<Vec<(u32, Signal)>>,
        kill_error: Mutex<Option<Errno>>,
    }

    impl FakePlatform {
        fn new(sample: MemorySample, procs: Vec<ProcInfo>) -> Self {
            Self {
                sample: Mutex::new(Some(sample)),
                procs: Mutex::new(procs),
                signals: Mutex::new(Vec::new()),
                kill_error: Mutex::new(None),
            }
        }
    }

    impl MemoryGuardPlatform for FakePlatform {
        fn read_memory_usage(&self) -> Option<MemorySample> {
            *self.sample.lock().unwrap()
        }

        fn list_processes(&self) -> Vec<ProcInfo> {
            self.procs.lock().unwrap().clone()
        }

        fn send_signal(&self, pid: u32, signal: Signal) -> Result<(), Errno> {
            self.signals.lock().unwrap().push((pid, signal));
            if signal == Signal::KILL
                && let Some(err) = *self.kill_error.lock().unwrap()
            {
                return Err(err);
            }
            Ok(())
        }

        fn current_time_rfc3339(&self) -> String {
            "2026-12-01T12:00:00Z".to_string()
        }
    }

    fn proc_entry(pid: u32, ppid: u32, pgid: u32, comm: &str, rss_mib: u64) -> ProcInfo {
        ProcInfo {
            pid,
            ppid,
            pgid,
            sid: pgid,
            comm: comm.to_string(),
            rss_bytes: rss_mib * 1024 * 1024,
            is_zombie: false,
            is_kthread: false,
        }
    }

    #[test]
    fn linux_platform_computes_cgroup_working_set_and_proc_meminfo_fallback() {
        let tmp = TempTree::new("cg");
        let cg = tmp.root.join("cgroup");
        let proc_dir = tmp.root.join("proc");
        fs::create_dir_all(&cg).unwrap();
        fs::create_dir_all(proc_dir.join("123")).unwrap();

        let mib = 1024 * 1024;
        fs::write(cg.join("memory.max"), format!("{}\n", 1024 * mib)).unwrap();
        fs::write(cg.join("memory.current"), format!("{}\n", 950 * mib)).unwrap();
        // 200 MiB inactive_file, 50 MiB file_dirty => 150 MiB clean reclaimable => 800 MiB used.
        fs::write(
            cg.join("memory.stat"),
            format!(
                "anon {}\ninactive_file {}\nfile_dirty {}\nshmem {}\n",
                700 * mib,
                200 * mib,
                50 * mib,
                100 * mib
            ),
        )
        .unwrap();

        // /proc/123/stat with spaces and parens inside comm and 64 KiB page size.
        fs::write(
            proc_dir.join("123/stat"),
            "123 (node (worker)) S 10 123 123 0 0 0 0 0 0 0 0 0 0 0 0 0 1 0 0 0 1000 0 0\n",
        )
        .unwrap();
        fs::write(proc_dir.join("123/cmdline"), b"node\0index.js\0").unwrap();

        let plat = LinuxMemoryPlatform::with_roots(cg.clone(), proc_dir.clone(), 65536);
        let sample = plat.read_memory_usage().unwrap();
        assert_eq!(sample.limit_bytes, 1024 * mib);
        assert_eq!(sample.used_bytes, 800 * mib);

        let procs = plat.list_processes();
        assert_eq!(procs.len(), 1);
        assert_eq!(procs[0].pid, 123);
        assert_eq!(procs[0].comm, "node (worker)");
        assert_eq!(procs[0].rss_bytes, 1000 * 65536);

        // Fallback to /proc/meminfo when memory.max is "max".
        fs::write(cg.join("memory.max"), "max\n").unwrap();
        fs::write(
            proc_dir.join("meminfo"),
            "MemTotal:        4194304 kB\nMemFree:          524288 kB\nMemAvailable:    1048576 kB\n",
        )
        .unwrap();
        let fallback = plat.read_memory_usage().unwrap();
        assert_eq!(fallback.limit_bytes, 4096 * mib);
        assert_eq!(fallback.used_bytes, 3072 * mib);
    }

    #[test]
    fn coupled_4x_headroom_floor_prevents_small_container_inversion() {
        let cfg = MemoryGuardConfig::default(); // 90%/95%, 512 MiB / 256 MiB
        let mib = 1024 * 1024;

        // 1 GiB container (< 4 * 512 MiB = 2 GiB): floors disabled -> 800 MiB (78%) must NOT trigger.
        let small = MemorySample {
            used_bytes: 800 * mib,
            limit_bytes: 1024 * mib,
        };
        assert_eq!(evaluate_thresholds(&small, &cfg), None);
        let small_soft = MemorySample {
            used_bytes: 930 * mib,
            limit_bytes: 1024 * mib,
        };
        assert_eq!(
            evaluate_thresholds(&small_soft, &cfg),
            Some((OomTrigger::Soft, "resources.memory_guard_soft_pct"))
        );

        // 4 GiB container (>= 4 * 512 MiB = 2 GiB): floors active!
        // 90% = 3686 MiB (410 MiB free), 95% = 3891 MiB (205 MiB free).
        // At 3600 MiB (496 MiB free, 87.9%): below soft_pct (90%), triggers soft_min_mib (512 MiB)!
        let mid_soft = MemorySample {
            used_bytes: 3600 * mib,
            limit_bytes: 4096 * mib,
        };
        assert_eq!(
            evaluate_thresholds(&mid_soft, &cfg),
            Some((OomTrigger::Soft, "resources.memory_guard_soft_min_mib"))
        );
        // At 3850 MiB (246 MiB free, 94.0%): below hard_pct (95%), triggers hard_min_mib (256 MiB)!
        let mid_hard = MemorySample {
            used_bytes: 3850 * mib,
            limit_bytes: 4096 * mib,
        };
        assert_eq!(
            evaluate_thresholds(&mid_hard, &cfg),
            Some((OomTrigger::Hard, "resources.memory_guard_hard_min_mib"))
        );
    }

    #[test]
    fn hard_min_mib_exceeding_limit_or_soft_min_never_triggers_zero_byte_or_inverted_hard_oom() {
        let mib = 1024 * 1024;
        let cfg = MemoryGuardConfig {
            enabled: true,
            soft_pct: 85,
            hard_pct: 95,
            soft_min_mib: 64,
            hard_min_mib: 512,
        };

        // Repro #135: soft_min_mib * 4 <= limit_mib (256 <= 512), but hard_min_mib >= limit_mib.
        // At 0 bytes used, MemoryGuard::step must NOT fire SIGKILL.
        let platform = FakePlatform::new(
            MemorySample {
                used_bytes: 0,
                limit_bytes: 512 * mib,
            },
            vec![
                proc_entry(1, 0, 1, "offrigd", 20),
                proc_entry(40, 1, 40, "cargo", 128),
            ],
        );
        let ctx = MemoryGuardContext {
            config: cfg.clone(),
            protected_pids: HashSet::new(),
            active_run_pgids: HashMap::new(),
            active_run_sids: HashMap::new(),
            dockerd_pid: None,
        };
        let mut guard = MemoryGuard::new();
        let events = guard.step(Instant::now(), &platform, &ctx);
        assert!(
            events.is_empty(),
            "0 bytes used must never trigger OOM: {events:?}"
        );
        assert!(
            platform.signals.lock().unwrap().is_empty(),
            "0 bytes used must never send a signal"
        );

        // Non-zero usage well below soft_pct must also not trigger Hard OOM.
        assert_eq!(
            evaluate_thresholds(
                &MemorySample {
                    used_bytes: 100 * mib,
                    limit_bytes: 512 * mib,
                },
                &cfg,
            ),
            None
        );

        // Even in a large Sandbox (>= 4 * hard_min_mib), inverted floors (hard_min_mib > soft_min_mib)
        // must not fire Hard before Soft; percentage thresholds remain intact.
        let large_cfg = MemoryGuardConfig {
            enabled: true,
            soft_pct: 90,
            hard_pct: 95,
            soft_min_mib: 64,
            hard_min_mib: 512,
        };
        assert_eq!(
            evaluate_thresholds(
                &MemorySample {
                    used_bytes: 3600 * mib, // 87.9%: below 90% soft_pct, above 4096-512=3584 MiB
                    limit_bytes: 4096 * mib,
                },
                &large_cfg,
            ),
            None
        );
    }

    #[test]
    fn tier_priority_ancestor_exclusion_and_sigterm_to_sigkill_escalation() {
        let mib = 1024 * 1024;
        let platform = FakePlatform::new(
            MemorySample {
                used_bytes: 930 * mib, // 90.8% -> Soft
                limit_bytes: 1024 * mib,
            },
            vec![
                proc_entry(1, 0, 1, "offrigd", 20),
                proc_entry(10, 1, 10, "sshd", 400), // ancestor of worker -> protected!
                proc_entry(11, 10, 11, "offrigd", 500), // worker -> protected!
                proc_entry(20, 1, 20, "dockerd", 600), // Tier 2
                proc_entry(21, 20, 21, "containerd", 700), // Tier 2 (dockerd subtree)
                proc_entry(30, 1, 30, "bg-daemon", 450), // Tier 1
                proc_entry(40, 11, 40, "cargo", 300), // Tier 0 (active run pgid)
            ],
        );

        let mut protected_pids = HashSet::new();
        protected_pids.insert(11);
        let mut active_run_pgids = HashMap::new();
        active_run_pgids.insert(40, (2, 7));

        let ctx = MemoryGuardContext {
            config: MemoryGuardConfig::default(),
            protected_pids,
            active_run_pgids,
            active_run_sids: HashMap::new(),
            dockerd_pid: Some(20),
        };

        let mut guard = MemoryGuard::new();
        let t0 = Instant::now();

        // First soft tick sends SIGTERM to Tier-0 `cargo` (pid 40), attributed to (conn 2, run_id 7).
        let ev1 = guard.step(t0, &platform, &ctx);
        assert_eq!(ev1.len(), 1);
        assert_eq!(ev1[0].worker_conn_id, Some(2));
        assert_eq!(ev1[0].event.pid, 40);
        assert_eq!(ev1[0].event.signal, 15);
        assert_eq!(ev1[0].event.run_id, Some(7));
        assert_eq!(
            ev1[0].event.threshold_key,
            "resources.memory_guard_soft_pct"
        );

        // Tick at +1s during grace window does NOT duplicate SIGTERM.
        let ev2 = guard.step(t0 + Duration::from_secs(1), &platform, &ctx);
        assert!(ev2.is_empty());

        // Tick at +3s escalates pid 40 to SIGKILL.
        let ev3 = guard.step(t0 + Duration::from_secs(3), &platform, &ctx);
        assert_eq!(ev3.len(), 1);
        assert_eq!(ev3[0].worker_conn_id, Some(2));
        assert_eq!(ev3[0].event.pid, 40);
        assert_eq!(ev3[0].event.signal, 9);
        assert_eq!(ev3[0].event.run_id, Some(7));

        // Remove pid 40; next tick picks Tier 1 `bg-daemon` (pid 30), never sshd/worker/dockerd.
        platform.procs.lock().unwrap().retain(|p| p.pid != 40);
        let ev4 = guard.step(t0 + Duration::from_secs(4), &platform, &ctx);
        assert_eq!(ev4.len(), 1);
        assert_eq!(ev4[0].worker_conn_id, None);
        assert_eq!(ev4[0].event.pid, 30);
        assert_eq!(ev4[0].event.run_id, None);
    }

    #[test]
    fn sigkill_escalation_rechecks_protected_pids_and_transitive_ancestors() {
        let mib = 1024 * 1024;
        let platform = FakePlatform::new(
            MemorySample {
                used_bytes: 930 * mib, // 90.8% -> Soft
                limit_bytes: 1024 * mib,
            },
            vec![
                proc_entry(1, 0, 1, "offrigd", 20),
                proc_entry(100, 1, 100, "run-a", 400),
                proc_entry(101, 1, 101, "run-b", 300),
                proc_entry(102, 1, 102, "run-c", 200),
            ],
        );

        let mut ctx = MemoryGuardContext {
            config: MemoryGuardConfig::default(),
            protected_pids: HashSet::new(),
            active_run_pgids: HashMap::new(),
            active_run_sids: HashMap::new(),
            dockerd_pid: None,
        };

        let mut guard = MemoryGuard::new();
        let t0 = Instant::now();

        // 1. Soft OOM sends SIGTERM to PID 100 (highest RSS).
        let ev1 = guard.step(t0, &platform, &ctx);
        assert_eq!(ev1.len(), 1);
        assert_eq!(ev1[0].event.pid, 100);
        assert_eq!(ev1[0].event.signal, 15);

        // 2. PID 100 becomes directly protected before the grace window elapses.
        //    Advancing past grace must drop PID 100 without SIGKILL and fall through
        //    to the next eligible victim (PID 101) with SIGTERM.
        ctx.protected_pids.insert(100);
        let ev2 = guard.step(t0 + SIGTERM_ESCALATION_GRACE, &platform, &ctx);
        assert_eq!(ev2.len(), 1);
        assert_eq!(ev2[0].event.pid, 101);
        assert_eq!(ev2[0].event.signal, 15);
        assert!(
            !platform
                .signals
                .lock()
                .unwrap()
                .contains(&(100, Signal::KILL)),
            "directly protected PID 100 must never receive SIGKILL"
        );

        // 3. PID 101 becomes a transitive ancestor of a newly protected PID (200)
        //    and pressure escalates to Hard. PID 101 must be dropped without SIGKILL,
        //    falling through to PID 102 with SIGKILL.
        platform
            .procs
            .lock()
            .unwrap()
            .push(proc_entry(200, 101, 200, "offrigd", 50));
        ctx.protected_pids.insert(200);
        *platform.sample.lock().unwrap() = Some(MemorySample {
            used_bytes: 990 * mib, // 96.7% -> Hard
            limit_bytes: 1024 * mib,
        });

        let ev3 = guard.step(
            t0 + SIGTERM_ESCALATION_GRACE + Duration::from_secs(1),
            &platform,
            &ctx,
        );
        assert_eq!(ev3.len(), 1);
        assert_eq!(ev3[0].event.pid, 102);
        assert_eq!(ev3[0].event.signal, 9);
        assert!(
            !platform
                .signals
                .lock()
                .unwrap()
                .contains(&(101, Signal::KILL)),
            "transitive ancestor PID 101 of protected PID 200 must never receive SIGKILL"
        );
    }

    #[test]
    fn failed_sigkill_escalation_does_not_fall_through_in_same_tick() {
        let mib = 1024 * 1024;
        let soft = MemorySample {
            used_bytes: 930 * mib, // 90.8% -> Soft
            limit_bytes: 1024 * mib,
        };
        let hard = MemorySample {
            used_bytes: 990 * mib, // 96.7% -> Hard
            limit_bytes: 1024 * mib,
        };
        let ctx = MemoryGuardContext {
            config: MemoryGuardConfig::default(),
            protected_pids: HashSet::new(),
            active_run_pgids: HashMap::new(),
            active_run_sids: HashMap::new(),
            dockerd_pid: None,
        };

        for (label, errno, escalate_hard) in [
            ("soft grace EPERM", Errno::PERM, false),
            ("hard EPERM", Errno::PERM, true),
            ("soft grace ESRCH", Errno::SRCH, false),
            ("hard ESRCH", Errno::SRCH, true),
        ] {
            let platform = FakePlatform::new(
                soft,
                vec![
                    proc_entry(1, 0, 1, "offrigd", 20),
                    proc_entry(100, 1, 100, "run-a", 400),
                    proc_entry(101, 1, 101, "run-b", 300),
                ],
            );
            let mut guard = MemoryGuard::new();
            let t0 = Instant::now();

            // 1. Soft OOM sends SIGTERM to PID 100.
            let ev1 = guard.step(t0, &platform, &ctx);
            assert_eq!(ev1.len(), 1, "{label}: initial SIGTERM");
            assert_eq!(ev1[0].event.pid, 100);
            assert_eq!(ev1[0].event.signal, 15);
            platform.signals.lock().unwrap().clear();

            // 2. Inject SIGKILL failure and trigger escalation (grace elapsed or Hard).
            *platform.kill_error.lock().unwrap() = Some(errno);
            let t1 = if escalate_hard {
                *platform.sample.lock().unwrap() = Some(hard);
                t0 + Duration::from_secs(1)
            } else {
                t0 + SIGTERM_ESCALATION_GRACE
            };

            let ev2 = guard.step(t1, &platform, &ctx);
            assert!(
                ev2.is_empty(),
                "{label}: failed SIGKILL must emit no OomEvent, got {ev2:?}"
            );
            assert_eq!(
                *platform.signals.lock().unwrap(),
                vec![(100, Signal::KILL)],
                "{label}: failed SIGKILL must not fall through to signal again in the same tick"
            );
        }
    }

    #[test]
    fn resolves_self_cgroup_v2_nested_user_dir_and_walks_ancestors() {
        let tmp = TempTree::new("cg-v2-self");
        let cg = tmp.root.join("cgroup");
        let proc_dir = tmp.root.join("proc");
        let user_dir = cg.join("user");
        let child_dir = user_dir.join("leaf");
        fs::create_dir_all(&child_dir).unwrap();
        fs::create_dir_all(proc_dir.join("self")).unwrap();

        let mib = 1024 * 1024;
        // E2B layout: VM root `/sys/fs/cgroup` has no memory.max; `/sys/fs/cgroup/user`
        // holds memory.max + memory.current + memory.stat; leaf inherits "max".
        fs::write(proc_dir.join("self/cgroup"), "0::/user/leaf\n").unwrap();
        fs::write(user_dir.join("memory.max"), format!("{}\n", 896 * mib)).unwrap();
        fs::write(user_dir.join("memory.current"), format!("{}\n", 400 * mib)).unwrap();
        fs::write(
            user_dir.join("memory.stat"),
            format!("inactive_file {}\nfile_dirty {}\n", 100 * mib, 20 * mib),
        )
        .unwrap();
        fs::write(child_dir.join("memory.max"), "max\n").unwrap();
        fs::write(child_dir.join("memory.current"), format!("{}\n", 50 * mib)).unwrap();

        assert_eq!(resolve_self_cgroup_v2_dir(&cg, &proc_dir), child_dir);

        // Ancestor walk pairs memory.max with memory.current/memory.stat from the SAME dir (`user`).
        let plat = LinuxMemoryPlatform::with_roots(cg.clone(), proc_dir.clone(), 4096);
        let sample = plat.read_memory_usage().unwrap();
        assert_eq!(sample.limit_bytes, 896 * mib);
        assert_eq!(sample.used_bytes, 320 * mib);

        // Direct `0::/user` resolves to `/sys/fs/cgroup/user`.
        fs::write(proc_dir.join("self/cgroup"), "0::/user\n").unwrap();
        assert_eq!(resolve_self_cgroup_v2_dir(&cg, &proc_dir), user_dir);
        let sample2 = plat.read_memory_usage().unwrap();
        assert_eq!(sample2.limit_bytes, 896 * mib);
        assert_eq!(sample2.used_bytes, 320 * mib);

        // Traversal attempt `0::/../../etc` falls back safely to cgroup_root.
        fs::write(proc_dir.join("self/cgroup"), "0::/../../etc\n").unwrap();
        assert_eq!(resolve_self_cgroup_v2_dir(&cg, &proc_dir), cg);

        // Root cgroup `0::/` and missing directory both fall back to cgroup_root.
        fs::write(proc_dir.join("self/cgroup"), "0::/\n").unwrap();
        assert_eq!(resolve_self_cgroup_v2_dir(&cg, &proc_dir), cg);
        fs::write(proc_dir.join("self/cgroup"), "0::/does-not-exist\n").unwrap();
        assert_eq!(resolve_self_cgroup_v2_dir(&cg, &proc_dir), cg);

        // When no ancestor has finite memory.max, falls back to /proc/meminfo.
        fs::write(proc_dir.join("self/cgroup"), "0::/user\n").unwrap();
        fs::write(user_dir.join("memory.max"), "max\n").unwrap();
        fs::write(
            proc_dir.join("meminfo"),
            "MemTotal:        1048576 kB\nMemAvailable:     262144 kB\n",
        )
        .unwrap();
        let meminfo_sample = plat.read_memory_usage().unwrap();
        assert_eq!(meminfo_sample.limit_bytes, 1024 * mib);
        assert_eq!(meminfo_sample.used_bytes, 768 * mib);
    }

    fn write_balloon_fixture(
        root: &Path,
        mem_total_kib: u64,
        mem_avail_kib: u64,
        vmstat: Option<&str>,
        balloon_features: Option<&str>,
    ) -> (PathBuf, PathBuf, PathBuf) {
        let cg = root.join("cgroup");
        let proc_dir = root.join("proc");
        let sys_dir = root.join("sys");
        fs::create_dir_all(&cg).unwrap();
        fs::create_dir_all(&proc_dir).unwrap();
        fs::write(cg.join("memory.max"), "max\n").unwrap();
        fs::write(
            proc_dir.join("meminfo"),
            format!("MemTotal: {mem_total_kib} kB\nMemAvailable: {mem_avail_kib} kB\n"),
        )
        .unwrap();
        if let Some(contents) = vmstat {
            fs::write(proc_dir.join("vmstat"), contents).unwrap();
        }
        if let Some(features) = balloon_features {
            let dev_dir = sys_dir.join("bus/virtio/drivers/virtio_balloon/virtio0");
            fs::create_dir_all(&dev_dir).unwrap();
            fs::write(dev_dir.join("features"), features).unwrap();
        }
        (cg, proc_dir, sys_dir)
    }

    fn default_guard_ctx() -> MemoryGuardContext {
        MemoryGuardContext {
            config: MemoryGuardConfig::default(),
            protected_pids: HashSet::new(),
            active_run_pgids: HashMap::new(),
            active_run_sids: HashMap::new(),
            dockerd_pid: None,
        }
    }

    #[test]
    fn virtio_balloon_idle_sprite_fixture_does_not_false_trigger_oom() {
        let tmp = TempTree::new("balloon-sprite-idle");
        let (cg, proc_dir, sys_dir) = write_balloon_fixture(
            &tmp.root,
            16_400_832,
            782_500,
            Some("balloon_inflate 3820032\nballoon_deflate 0\n"),
            Some("01100100000000000000000000000000\n"),
        );

        let plat = LinuxMemoryPlatform::with_roots(cg, proc_dir, 4096).with_sys_root(sys_dir);
        let sample = plat.read_memory_usage().unwrap();
        assert_eq!(sample.limit_bytes, 16_400_832 * 1024);
        assert_eq!(
            sample.used_bytes,
            (16_400_832 - 782_500) * 1024 - 3_820_032 * 4096
        );
        assert_eq!(
            evaluate_thresholds(&sample, &MemoryGuardConfig::default()),
            None
        );

        let fake = FakePlatform::new(
            sample,
            vec![
                proc_entry(1, 0, 1, "offrigd", 20),
                proc_entry(40, 1, 40, "cargo", 128),
            ],
        );
        let mut guard = MemoryGuard::new();
        assert!(
            guard
                .step(Instant::now(), &fake, &default_guard_ctx())
                .is_empty()
        );
        assert!(fake.signals.lock().unwrap().is_empty());
    }

    #[test]
    fn virtio_balloon_preserves_genuine_pct_and_min_mib_pressure_triggers() {
        let cfg = MemoryGuardConfig::default(); // 90%/95%, 512 MiB / 256 MiB
        let mib_kib = 1024u64;
        let mib = 1024 * 1024u64;

        // 16 GiB VM: 90% = 14745.6 MiB, 95% = 15564.8 MiB.
        let total_16g = 16 * 1024 * mib_kib;
        for (tag, balloon_pages, mem_avail_kib, expected) in [
            (
                "no-balloon-soft",
                500_000u64,
                1600 * mib_kib, // 90.23% used
                Some((OomTrigger::Soft, "resources.memory_guard_soft_pct")),
            ),
            (
                "no-balloon-hard",
                500_000,
                800 * mib_kib, // 95.12% used
                Some((OomTrigger::Hard, "resources.memory_guard_hard_pct")),
            ),
            (
                "residual-balloon-soft",
                262_144,       // 1 GiB (262144 * 4096)
                600 * mib_kib, // raw used 15784 MiB - 1024 MiB = 14760 MiB (90.09%)
                Some((OomTrigger::Soft, "resources.memory_guard_soft_pct")),
            ),
            (
                "residual-balloon-hard",
                131_072,       // 512 MiB (131072 * 4096)
                300 * mib_kib, // raw used 16084 MiB - 512 MiB = 15572 MiB (95.04%)
                Some((OomTrigger::Hard, "resources.memory_guard_hard_pct")),
            ),
        ] {
            let tmp = TempTree::new(tag);
            let deflate = if tag.starts_with("no-balloon") {
                balloon_pages
            } else {
                0
            };
            let vmstat = format!("balloon_inflate {balloon_pages}\nballoon_deflate {deflate}\n");
            let (cg, proc_dir, _) =
                write_balloon_fixture(&tmp.root, total_16g, mem_avail_kib, Some(&vmstat), None);
            let plat = LinuxMemoryPlatform::with_roots(cg, proc_dir, 4096);
            let sample = plat.read_memory_usage().unwrap();
            assert_eq!(evaluate_thresholds(&sample, &cfg), expected, "{tag}");
        }

        // 4 GiB VM with 512 MiB balloon: min_mib floors stay anchored to full 4 GiB limit.
        let total_4g = 4 * 1024 * mib_kib;
        let tmp = TempTree::new("balloon-4g-floors");
        let (cg, proc_dir, _) = write_balloon_fixture(
            &tmp.root,
            total_4g,
            0, // raw_used = 4096 MiB
            Some("balloon_inflate 131072\nballoon_deflate 0\n"),
            None,
        );
        let plat = LinuxMemoryPlatform::with_roots(cg, proc_dir.clone(), 4096);
        let soft_sample = plat.read_memory_usage().unwrap();
        assert_eq!(soft_sample.used_bytes, 3584 * mib); // 512 MiB headroom (87.5%)
        assert_eq!(
            evaluate_thresholds(&soft_sample, &cfg),
            Some((OomTrigger::Soft, "resources.memory_guard_soft_min_mib"))
        );

        fs::write(
            proc_dir.join("vmstat"),
            "balloon_inflate 65536\nballoon_deflate 0\n",
        )
        .unwrap();
        let hard_sample = plat.read_memory_usage().unwrap();
        assert_eq!(hard_sample.used_bytes, 3840 * mib); // 256 MiB headroom (93.75%)
        assert_eq!(
            evaluate_thresholds(&hard_sample, &cfg),
            Some((OomTrigger::Hard, "resources.memory_guard_hard_min_mib"))
        );
    }

    #[test]
    fn virtio_balloon_saturates_clamps_page_size_and_falls_back_without_vmstat() {
        let mib = 1024 * 1024u64;

        // balloon_deflate > balloon_inflate saturates to 0 balloon pages (no underflow).
        let tmp = TempTree::new("balloon-bounds");
        let (cg, proc_dir, _) = write_balloon_fixture(
            &tmp.root,
            4096 * 1024,
            1024 * 1024,
            Some("balloon_inflate 100\nballoon_deflate 500\n"),
            None,
        );
        let plat = LinuxMemoryPlatform::with_roots(cg.clone(), proc_dir.clone(), 4096);
        let sample = plat.read_memory_usage().unwrap();
        assert_eq!(sample.used_bytes, 3072 * mib);
        assert_eq!(sample.limit_bytes, 4096 * mib);

        // balloon_bytes > raw_used and > MemTotal clamps cleanly to 0 used.
        fs::write(
            proc_dir.join("vmstat"),
            "balloon_inflate 9999999\nballoon_deflate 0\n",
        )
        .unwrap();
        let clamped = plat.read_memory_usage().unwrap();
        assert_eq!(clamped.used_bytes, 0);
        assert_eq!(clamped.limit_bytes, 4096 * mib);

        // Non-4 KiB page_size (64 KiB): 16_384 pages * 65536 = 1 GiB.
        fs::write(
            proc_dir.join("vmstat"),
            "balloon_inflate 16384\nballoon_deflate 0\n",
        )
        .unwrap();
        let plat_64k = LinuxMemoryPlatform::with_roots(cg.clone(), proc_dir.clone(), 65536);
        let sample_64k = plat_64k.read_memory_usage().unwrap();
        assert_eq!(sample_64k.used_bytes, 2048 * mib);
        assert_eq!(sample_64k.limit_bytes, 4096 * mib);

        // Missing /proc/vmstat falls back to raw MemTotal - MemAvailable and triggers normally.
        fs::remove_file(proc_dir.join("vmstat")).unwrap();
        fs::write(
            proc_dir.join("meminfo"),
            "MemTotal: 4194304 kB\nMemAvailable: 102400 kB\n",
        )
        .unwrap();
        let raw = plat.read_memory_usage().unwrap();
        assert_eq!(raw.limit_bytes, 4096 * mib);
        assert_eq!(raw.used_bytes, (4_194_304 - 102_400) * 1024);
        assert_eq!(
            evaluate_thresholds(&raw, &MemoryGuardConfig::default()),
            Some((OomTrigger::Hard, "resources.memory_guard_hard_pct"))
        );
    }

    #[test]
    fn virtio_balloon_static_vs_dynamic_deflate_on_oom_accounting() {
        let cfg = MemoryGuardConfig::default();
        let mib = 1024 * 1024u64;
        let total_kib = 16 * 1024 * 1024u64; // 16 GiB
        let balloon_pages_8g = 8u64 * 1024 * 1024 * 1024 / 4096; // 8 GiB
        let vmstat_8g = format!("balloon_inflate {balloon_pages_8g}\nballoon_deflate 0\n");

        // DEFLATE_ON_OOM = 0: idle (1 GiB guest used, 8 GiB static balloon) does not false-trigger.
        let tmp = TempTree::new("balloon-static");
        let (cg, proc_dir, sys_dir) = write_balloon_fixture(
            &tmp.root,
            total_kib,
            7 * 1024 * 1024, // 7 GiB free -> 1 GiB guest used out of 8 GiB effective limit
            Some(&vmstat_8g),
            Some("00000000\n"),
        );
        let static_plat = LinuxMemoryPlatform::with_roots(cg.clone(), proc_dir.clone(), 4096)
            .with_sys_root(sys_dir.clone());
        let idle = static_plat.read_memory_usage().unwrap();
        assert_eq!(idle.limit_bytes, 8192 * mib);
        assert_eq!(idle.used_bytes, 1024 * mib);
        assert_eq!(evaluate_thresholds(&idle, &cfg), None);

        // Genuine 90% and 95% inside effective MemTotal - balloon triggers Soft/Hard.
        fs::write(
            proc_dir.join("meminfo"),
            format!("MemTotal: {total_kib} kB\nMemAvailable: 819200 kB\n"),
        )
        .unwrap();
        let soft = static_plat.read_memory_usage().unwrap();
        assert_eq!(soft.limit_bytes, 8192 * mib);
        assert_eq!(soft.used_bytes, 7392 * mib); // 90.23% of 8 GiB
        assert_eq!(
            evaluate_thresholds(&soft, &cfg),
            Some((OomTrigger::Soft, "resources.memory_guard_soft_pct"))
        );

        fs::write(
            proc_dir.join("meminfo"),
            format!("MemTotal: {total_kib} kB\nMemAvailable: 409600 kB\n"),
        )
        .unwrap();
        let hard = static_plat.read_memory_usage().unwrap();
        assert_eq!(hard.limit_bytes, 8192 * mib);
        assert_eq!(hard.used_bytes, 7792 * mib); // 95.12% of 8 GiB
        assert_eq!(
            evaluate_thresholds(&hard, &cfg),
            Some((OomTrigger::Hard, "resources.memory_guard_hard_pct"))
        );

        // Contrast: DEFLATE_ON_OOM = 1 keeps full 16 GiB limit, so 7.6 GiB used is not OOM.
        let features_path = sys_dir.join("bus/virtio/drivers/virtio_balloon/virtio0/features");
        fs::write(&features_path, "00100000\n").unwrap();
        let dynamic = static_plat.read_memory_usage().unwrap();
        assert_eq!(dynamic.limit_bytes, 16384 * mib);
        assert_eq!(dynamic.used_bytes, 7792 * mib);
        assert_eq!(evaluate_thresholds(&dynamic, &cfg), None);

        // Degenerate balloon >= MemTotal with static balloon falls back safely (limit_bytes > 0).
        fs::write(&features_path, "00000000\n").unwrap();
        fs::write(
            proc_dir.join("vmstat"),
            format!(
                "balloon_inflate {}\nballoon_deflate 0\n",
                balloon_pages_8g * 2
            ),
        )
        .unwrap();
        let fallback = static_plat.read_memory_usage().unwrap();
        assert_eq!(fallback.limit_bytes, total_kib * 1024);
        assert_eq!(fallback.used_bytes, (total_kib - 409_600) * 1024);
    }

    #[test]
    fn balloon_sandwich_sampling_prevents_torn_read_spikes() {
        let run = |balloon_seq: &[Option<u64>]| {
            let mut b_idx = 0usize;
            let mut m_idx = 0usize;
            let res = sample_meminfo_with_balloon(
                || {
                    let val = balloon_seq[b_idx];
                    b_idx += 1;
                    val
                },
                || {
                    let val = m_idx;
                    m_idx += 1;
                    Some(val)
                },
            );
            assert_eq!(b_idx, balloon_seq.len());
            res
        };

        // 0 -> inflated mid-read triggers retry and pairs the post-inflate meminfo with the new count.
        assert_eq!(
            run(&[Some(0), Some(3_000_000), Some(3_000_000)]),
            Some((1, 3_000_000))
        );
        // Deflation burst converges on retry 2.
        assert_eq!(
            run(&[
                Some(3_000_000),
                Some(2_000_000),
                Some(1_000_000),
                Some(1_000_000)
            ]),
            Some((2, 1_000_000))
        );
        // Retry exhaustion returns before.max(after) (both descending and ascending final checks).
        assert_eq!(
            run(&[
                Some(3_000_000),
                Some(2_000_000),
                Some(1_000_000),
                Some(500_000)
            ]),
            Some((2, 1_000_000))
        );
        assert_eq!(
            run(&[
                Some(3_000_000),
                Some(2_000_000),
                Some(1_000_000),
                Some(1_500_000)
            ]),
            Some((2, 1_500_000))
        );
    }
}
