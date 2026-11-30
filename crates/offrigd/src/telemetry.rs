use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

const SAMPLE_INTERVAL: Duration = Duration::from_millis(100);
const CGROUP_MEMORY_CURRENT: &str = "/sys/fs/cgroup/memory.current";
const CGROUP_CPU_STAT: &str = "/sys/fs/cgroup/cpu.stat";

/// Best-effort per-**Run** cgroup v2 memory and CPU telemetry sampler.
///
/// Samples `memory.current` during the **Run** rather than reading monotonic
/// container-lifetime `memory.peak`, and returns `None` cleanly on non-cgroup
/// hosts (such as macOS local unit tests).
pub(crate) struct RunTelemetrySampler {
    start_cpu_usec: Option<u64>,
    peak_mem: Arc<AtomicU64>,
    has_mem: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl RunTelemetrySampler {
    pub(crate) fn start() -> Self {
        let start_cpu_usec = read_cgroup_cpu_usec();
        let initial_mem = read_cgroup_memory_current();
        let peak_mem = Arc::new(AtomicU64::new(initial_mem.unwrap_or(0)));
        let has_mem = Arc::new(AtomicBool::new(initial_mem.is_some()));
        let stop = Arc::new(AtomicBool::new(false));

        let task = if initial_mem.is_some() {
            let peak = Arc::clone(&peak_mem);
            let has = Arc::clone(&has_mem);
            let stop_flag = Arc::clone(&stop);
            Some(tokio::spawn(async move {
                let mut ticker = tokio::time::interval(SAMPLE_INTERVAL);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    ticker.tick().await;
                    if stop_flag.load(Ordering::Relaxed) {
                        break;
                    }
                    if let Some(cur) = read_cgroup_memory_current() {
                        has.store(true, Ordering::Relaxed);
                        peak.fetch_max(cur, Ordering::Relaxed);
                    }
                }
            }))
        } else {
            None
        };

        Self {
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

        if let Some(cur) = read_cgroup_memory_current() {
            self.has_mem.store(true, Ordering::Relaxed);
            self.peak_mem.fetch_max(cur, Ordering::Relaxed);
        }

        let peak_memory_bytes = self
            .has_mem
            .load(Ordering::Relaxed)
            .then(|| self.peak_mem.load(Ordering::Relaxed));

        let cpu_ms = match (self.start_cpu_usec, read_cgroup_cpu_usec()) {
            (Some(start), Some(end)) => Some(end.saturating_sub(start) / 1_000),
            _ => None,
        };

        (peak_memory_bytes, cpu_ms)
    }
}

fn read_cgroup_memory_current() -> Option<u64> {
    let raw = std::fs::read_to_string(CGROUP_MEMORY_CURRENT).ok()?;
    raw.trim().parse::<u64>().ok()
}

fn read_cgroup_cpu_usec() -> Option<u64> {
    let raw = std::fs::read_to_string(CGROUP_CPU_STAT).ok()?;
    parse_cpu_stat_usage_usec(&raw)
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

#[cfg(test)]
mod tests {
    use super::parse_cpu_stat_usage_usec;

    #[test]
    fn parses_cgroup_v2_cpu_stat_usage_usec() {
        let sample = "usage_usec 123456\nuser_usec 100000\nsystem_usec 23456\n";
        assert_eq!(parse_cpu_stat_usage_usec(sample), Some(123_456));
        assert_eq!(parse_cpu_stat_usage_usec("user_usec 1\n"), None);
    }
}
