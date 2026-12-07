use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use crate::memory_guard::{resolve_self_cgroup_v2_dir, walk_cgroup_ancestors};

const SAMPLE_INTERVAL: Duration = Duration::from_millis(100);
const DEFAULT_CGROUP_ROOT: &str = "/sys/fs/cgroup";
const DEFAULT_PROC_ROOT: &str = "/proc";

/// Best-effort per-**Run** cgroup v2 memory and CPU telemetry sampler.
///
/// Samples `memory.current` during the **Run** rather than reading monotonic
/// container-lifetime `memory.peak`, resolves nested unified cgroup v2 paths via
/// `/proc/self/cgroup` (`ADR-0019`), and returns `None` cleanly on non-cgroup
/// hosts (such as macOS local unit tests).
pub(crate) struct RunTelemetrySampler {
    cgroup_root: PathBuf,
    cgroup_dir: PathBuf,
    start_cpu_usec: Option<u64>,
    peak_mem: Arc<AtomicU64>,
    has_mem: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl RunTelemetrySampler {
    pub(crate) fn start() -> Self {
        Self::start_with_roots(
            PathBuf::from(DEFAULT_CGROUP_ROOT),
            PathBuf::from(DEFAULT_PROC_ROOT),
        )
    }

    pub(crate) fn start_with_roots(cgroup_root: PathBuf, proc_root: PathBuf) -> Self {
        let cgroup_dir = resolve_self_cgroup_v2_dir(&cgroup_root, &proc_root);
        let start_cpu_usec = read_cgroup_cpu_usec(&cgroup_dir, &cgroup_root);
        let initial_mem = read_cgroup_memory_current(&cgroup_dir, &cgroup_root);
        let peak_mem = Arc::new(AtomicU64::new(initial_mem.unwrap_or(0)));
        let has_mem = Arc::new(AtomicBool::new(initial_mem.is_some()));
        let stop = Arc::new(AtomicBool::new(false));

        let task = if initial_mem.is_some() {
            let peak = Arc::clone(&peak_mem);
            let has = Arc::clone(&has_mem);
            let stop_flag = Arc::clone(&stop);
            let dir_bg = cgroup_dir.clone();
            let root_bg = cgroup_root.clone();
            Some(tokio::spawn(async move {
                let mut ticker = tokio::time::interval(SAMPLE_INTERVAL);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    ticker.tick().await;
                    if stop_flag.load(Ordering::Relaxed) {
                        break;
                    }
                    if let Some(cur) = read_cgroup_memory_current(&dir_bg, &root_bg) {
                        has.store(true, Ordering::Relaxed);
                        peak.fetch_max(cur, Ordering::Relaxed);
                    }
                }
            }))
        } else {
            None
        };

        Self {
            cgroup_root,
            cgroup_dir,
            start_cpu_usec,
            peak_mem,
            has_mem,
            stop,
            task,
        }
    }

    pub(crate) async fn finish(mut self) -> (Option<u64>, Option<u64>) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(task) = self.task.take() {
            task.abort();
            let _ = task.await;
        }

        if let Some(cur) = read_cgroup_memory_current(&self.cgroup_dir, &self.cgroup_root) {
            self.has_mem.store(true, Ordering::Relaxed);
            self.peak_mem.fetch_max(cur, Ordering::Relaxed);
        }

        let peak_memory_bytes = self
            .has_mem
            .load(Ordering::Relaxed)
            .then(|| self.peak_mem.load(Ordering::Relaxed));

        let cpu_ms = match (
            self.start_cpu_usec,
            read_cgroup_cpu_usec(&self.cgroup_dir, &self.cgroup_root),
        ) {
            (Some(start), Some(end)) => Some(end.saturating_sub(start) / 1_000),
            _ => None,
        };

        (peak_memory_bytes, cpu_ms)
    }
}

fn read_cgroup_memory_current(start_dir: &Path, cgroup_root: &Path) -> Option<u64> {
    walk_cgroup_ancestors(start_dir, cgroup_root, |dir| {
        let raw = std::fs::read_to_string(dir.join("memory.current")).ok()?;
        raw.trim().parse::<u64>().ok()
    })
}

fn read_cgroup_cpu_usec(start_dir: &Path, cgroup_root: &Path) -> Option<u64> {
    walk_cgroup_ancestors(start_dir, cgroup_root, |dir| {
        let raw = std::fs::read_to_string(dir.join("cpu.stat")).ok()?;
        parse_cpu_stat_usage_usec(&raw)
    })
}

fn parse_cpu_stat_usage_usec(contents: &str) -> Option<u64> {
    for line in contents.lines() {
        let mut parts = line.split_whitespace();
        if parts.next() == Some("usage_usec")
            && let Some(val) = parts.next()
            && let Ok(parsed) = val.parse::<u64>()
        {
            return Some(parsed);
        }
    }
    None
}
