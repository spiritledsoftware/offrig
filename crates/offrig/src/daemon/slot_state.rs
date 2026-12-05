//! Explicit lifecycle state machines for **Local daemon** pooled **Sandbox** slots
//! (`ADR-0011`, `ADR-0016`, `ADR-0018`, `ADR-0020`).

use std::sync::Arc;
use std::time::{Duration, Instant};

use offrig_protocol::WorkerSession;

/// Ownership state for a pooled **Sandbox** slot's warm `yamux` `WorkerSession`.
///
/// Cached manifest and git digests live strictly inside [`SessionState::Connected`] so they
/// cannot exist without a live `WorkerSession` or survive disconnect, reconnect, or shutdown.
pub(crate) enum SessionState {
    Disconnected,
    Connected {
        session: Arc<WorkerSession>,
        cached_manifest_digest: Option<[u8; 32]>,
        cached_git_digest: Option<[u8; 32]>,
    },
    ShuttingDown,
}

impl SessionState {
    pub(crate) fn is_shutting_down(&self) -> bool {
        matches!(self, Self::ShuttingDown)
    }

    pub(crate) fn live_session(&self) -> Option<Arc<WorkerSession>> {
        match self {
            Self::Connected { session, .. } if !session.is_closed() => Some(Arc::clone(session)),
            Self::Disconnected | Self::Connected { .. } | Self::ShuttingDown => None,
        }
    }

    pub(crate) fn is_connected(&self) -> bool {
        matches!(self, Self::Connected { session, .. } if !session.is_closed())
    }

    pub(crate) fn known_digests(&self) -> (Option<[u8; 32]>, Option<[u8; 32]>) {
        match self {
            Self::Connected {
                session,
                cached_manifest_digest,
                cached_git_digest,
            } if !session.is_closed() => (*cached_manifest_digest, *cached_git_digest),
            Self::Disconnected | Self::Connected { .. } | Self::ShuttingDown => (None, None),
        }
    }

    /// Update the cached workspace manifest digest only when a live `WorkerSession` is active.
    pub(crate) fn set_manifest_digest(&mut self, digest: Option<[u8; 32]>) -> bool {
        match self {
            Self::Connected {
                session,
                cached_manifest_digest,
                ..
            } if !session.is_closed() => {
                *cached_manifest_digest = digest;
                true
            }
            Self::Disconnected | Self::Connected { .. } | Self::ShuttingDown => false,
        }
    }

    /// Update the cached git-view manifest digest only when a live `WorkerSession` is active.
    pub(crate) fn set_git_digest(&mut self, digest: Option<[u8; 32]>) -> bool {
        match self {
            Self::Connected {
                session,
                cached_git_digest,
                ..
            } if !session.is_closed() => {
                *cached_git_digest = digest;
                true
            }
            Self::Disconnected | Self::Connected { .. } | Self::ShuttingDown => false,
        }
    }

    /// Disconnect any existing session without marking the slot permanently shut down.
    ///
    /// Returns `Ok(old_session)` when the slot was `Disconnected` or `Connected`, or `Err(())`
    /// if the slot is already `ShuttingDown`.
    pub(crate) fn disconnect(&mut self) -> Result<Option<Arc<WorkerSession>>, ()> {
        match std::mem::replace(self, Self::Disconnected) {
            Self::Disconnected => Ok(None),
            Self::Connected { session, .. } => Ok(Some(session)),
            Self::ShuttingDown => {
                *self = Self::ShuttingDown;
                Err(())
            }
        }
    }

    /// Install a freshly connected `WorkerSession` seeded with its `ServerHello` digests.
    ///
    /// Returns `Err(session)` if the slot transitioned to `ShuttingDown` while connecting so
    /// the caller can shut down the orphan session immediately.
    pub(crate) fn install_connected(
        &mut self,
        session: Arc<WorkerSession>,
    ) -> Result<(), Arc<WorkerSession>> {
        if self.is_shutting_down() {
            return Err(session);
        }
        let cached_manifest_digest = session.server_hello().manifest_digest;
        let cached_git_digest = session.server_hello().git_manifest_digest;
        *self = Self::Connected {
            session,
            cached_manifest_digest,
            cached_git_digest,
        };
        Ok(())
    }

    /// Transition permanently into `ShuttingDown`, returning any previously owned session
    /// (and automatically dropping cached digests).
    pub(crate) fn begin_shutdown(&mut self) -> Option<Arc<WorkerSession>> {
        match std::mem::replace(self, Self::ShuttingDown) {
            Self::Connected { session, .. } => Some(session),
            Self::Disconnected | Self::ShuttingDown => None,
        }
    }
}

/// Action required by the caller after an in-flight `Provider::refresh_lease` completes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LeaseRefreshOutcome {
    /// Transitioned cleanly to `Acquired`, `Backoff`, or `Unacquired`; no release required.
    Settled,
    /// Transitioned to `Releasing`; caller now owns calling `Provider::release_lease`
    /// followed by [`LeaseState::finish_release`].
    ReleaseNow,
}

/// Lifecycle state for a pooled **Sandbox** slot's active-hold Provider lease
/// (`ADR-0016`, `ADR-0020`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LeaseState {
    Unacquired {
        since: Instant,
    },
    Refreshing {
        was_acquired: bool,
        release_on_complete: bool,
    },
    Acquired {
        refreshed_at: Instant,
    },
    Backoff {
        retry_at: Instant,
        was_acquired: bool,
    },
    Releasing,
}

impl LeaseState {
    pub(crate) fn new(now: Instant) -> Self {
        Self::Unacquired { since: now }
    }

    /// Attempt to start a lease refresh for an active, non-shutting-down slot.
    ///
    /// Returns `true` when the state transitioned into [`LeaseState::Refreshing`] and the caller
    /// now owns invoking `Provider::refresh_lease` followed by `finish_refresh_ok` or
    /// `finish_refresh_err`.
    pub(crate) fn begin_refresh_if_due<F>(
        &mut self,
        now: Instant,
        interval: Duration,
        initial_delay: Option<Duration>,
        active_since: F,
    ) -> bool
    where
        F: FnOnce() -> Instant,
    {
        match *self {
            Self::Unacquired { since } => {
                let due = match initial_delay {
                    Some(delay) => now.saturating_duration_since(active_since()) >= delay,
                    None => now.saturating_duration_since(since) >= interval,
                };
                if due {
                    *self = Self::Refreshing {
                        was_acquired: false,
                        release_on_complete: false,
                    };
                    true
                } else {
                    false
                }
            }
            Self::Acquired { refreshed_at } => {
                if now.saturating_duration_since(refreshed_at) >= interval {
                    *self = Self::Refreshing {
                        was_acquired: true,
                        release_on_complete: false,
                    };
                    true
                } else {
                    false
                }
            }
            Self::Backoff {
                retry_at,
                was_acquired,
            } => {
                if now >= retry_at {
                    *self = Self::Refreshing {
                        was_acquired,
                        release_on_complete: false,
                    };
                    true
                } else {
                    false
                }
            }
            Self::Refreshing { .. } | Self::Releasing => false,
        }
    }

    /// Drive lease release when a slot becomes idle (`active_runs == 0 && active_tunnels == 0`).
    ///
    /// Returns `true` when transitioned to [`LeaseState::Releasing`] and the caller now owns
    /// invoking `Provider::release_lease` followed by [`Self::finish_release`].
    pub(crate) fn on_idle(&mut self, now: Instant) -> bool {
        match *self {
            Self::Acquired { .. }
            | Self::Backoff {
                was_acquired: true, ..
            } => {
                *self = Self::Releasing;
                true
            }
            Self::Backoff {
                was_acquired: false,
                ..
            } => {
                *self = Self::Unacquired { since: now };
                false
            }
            // If a refresh is already in flight, its completion handler checks `!is_active`
            // and hands off cleanly to `Releasing` without issuing a duplicate release.
            Self::Unacquired { .. } | Self::Refreshing { .. } | Self::Releasing => false,
        }
    }

    /// Coordinate lease cleanup with permanent slot shutdown.
    ///
    /// Returns `true` when transitioned to [`LeaseState::Releasing`] and the caller now owns
    /// invoking `Provider::release_lease` followed by [`Self::finish_release`]. When a refresh
    /// is currently in flight, marks `release_on_complete = true` so the refresh task performs
    /// the single release handoff on completion.
    pub(crate) fn on_shutdown(&mut self, now: Instant, has_provider: bool) -> bool {
        match self {
            Self::Acquired { .. }
            | Self::Backoff {
                was_acquired: true, ..
            } => {
                if has_provider {
                    *self = Self::Releasing;
                    true
                } else {
                    *self = Self::Unacquired { since: now };
                    false
                }
            }
            Self::Refreshing {
                release_on_complete,
                ..
            } => {
                *release_on_complete = true;
                false
            }
            Self::Releasing => false,
            Self::Unacquired { .. }
            | Self::Backoff {
                was_acquired: false,
                ..
            } => {
                *self = Self::Unacquired { since: now };
                false
            }
        }
    }

    /// Complete an in-flight `Provider::refresh_lease` that succeeded.
    pub(crate) fn finish_refresh_ok(
        &mut self,
        now: Instant,
        is_shutting_down: bool,
        is_active: bool,
    ) -> LeaseRefreshOutcome {
        match *self {
            Self::Refreshing {
                release_on_complete,
                ..
            } => {
                if is_shutting_down || release_on_complete || !is_active {
                    *self = Self::Releasing;
                    LeaseRefreshOutcome::ReleaseNow
                } else {
                    *self = Self::Acquired { refreshed_at: now };
                    LeaseRefreshOutcome::Settled
                }
            }
            _ => LeaseRefreshOutcome::Settled,
        }
    }

    /// Complete an in-flight `Provider::refresh_lease` that failed transiently.
    pub(crate) fn finish_refresh_err(
        &mut self,
        now: Instant,
        retry_backoff: Duration,
        is_shutting_down: bool,
        is_active: bool,
    ) -> LeaseRefreshOutcome {
        match *self {
            Self::Refreshing {
                was_acquired,
                release_on_complete,
            } => {
                if is_shutting_down || release_on_complete || !is_active {
                    if was_acquired {
                        *self = Self::Releasing;
                        LeaseRefreshOutcome::ReleaseNow
                    } else {
                        *self = Self::Unacquired { since: now };
                        LeaseRefreshOutcome::Settled
                    }
                } else {
                    *self = Self::Backoff {
                        retry_at: now + retry_backoff,
                        was_acquired,
                    };
                    LeaseRefreshOutcome::Settled
                }
            }
            _ => LeaseRefreshOutcome::Settled,
        }
    }

    /// Complete an in-flight `Provider::release_lease` call.
    pub(crate) fn finish_release(&mut self, now: Instant) {
        if matches!(self, Self::Releasing) {
            *self = Self::Unacquired { since: now };
        }
    }
}

/// Outcome of a failed `Provider::stop_sandbox_on_idle` attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IdleStopFailureOutcome {
    /// Slot was reconfigured or permanently shut down while stopping.
    Superseded,
    /// Transitioned into [`IdleStopState::Backoff`] until the next retry.
    BackedOff { failures: u32, max_failures: u32 },
    /// Hit `max_failures` consecutive failures and transitioned into [`IdleStopState::Disarmed`].
    Disarmed { failures: u32 },
}

/// Lifecycle state for client-orchestrated idle stop on a pooled **Sandbox** slot (`ADR-0018`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum IdleStopState {
    Disarmed,
    Armed {
        timeout: Duration,
    },
    Stopping {
        timeout: Duration,
        prior_failures: u32,
        reconfigured: Option<Option<Duration>>,
    },
    Backoff {
        timeout: Duration,
        failures: u32,
        retry_at: Instant,
    },
}

impl IdleStopState {
    pub(crate) fn is_armed_or_active(&self) -> bool {
        !matches!(self, Self::Disarmed)
    }

    pub(crate) fn is_stopping(&self) -> bool {
        matches!(self, Self::Stopping { .. })
    }

    /// Arm, update, or disarm the client-idle-stop timer.
    ///
    /// When a stop RPC is already in flight (`Stopping`), records the requested configuration so
    /// completion never clobbers a newer Run's timer state.
    pub(crate) fn configure(&mut self, timeout: Option<Duration>) {
        match self {
            Self::Stopping { reconfigured, .. } => {
                *reconfigured = Some(timeout);
            }
            Self::Disarmed | Self::Armed { .. } | Self::Backoff { .. } => {
                *self = match timeout {
                    Some(timeout) => Self::Armed { timeout },
                    None => Self::Disarmed,
                };
            }
        }
    }

    /// Reset transient failure backoff back to `Armed` when the slot serves new activity.
    pub(crate) fn reset_backoff_on_activity(&mut self) {
        if let Self::Backoff { timeout, .. } = *self {
            *self = Self::Armed { timeout };
        }
    }

    /// Disarm defensively when no stop attempt is in flight (for example, missing provider).
    pub(crate) fn disarm_if_not_stopping(&mut self) {
        if !self.is_stopping() {
            *self = Self::Disarmed;
        }
    }

    /// Coordinate idle-stop state with permanent slot shutdown.
    ///
    /// Leaves an in-flight `Stopping` state marked for disarm on completion so callers awaiting
    /// `wait_idle_stop_if_in_flight` still observe the in-flight RPC draining.
    pub(crate) fn on_shutdown(&mut self) {
        match self {
            Self::Stopping { reconfigured, .. } => {
                *reconfigured = Some(None);
            }
            Self::Disarmed | Self::Armed { .. } | Self::Backoff { .. } => {
                *self = Self::Disarmed;
            }
        }
    }

    /// Attempt to transition from `Armed` or `Backoff` into `Stopping` if the idle timer (and
    /// backoff deadline, if any) has elapsed.
    pub(crate) fn begin_stop_if_due(&mut self, idle_elapsed: Duration, now: Instant) -> bool {
        match *self {
            Self::Armed { timeout } if idle_elapsed >= timeout => {
                *self = Self::Stopping {
                    timeout,
                    prior_failures: 0,
                    reconfigured: None,
                };
                true
            }
            Self::Backoff {
                timeout,
                failures,
                retry_at,
            } if idle_elapsed >= timeout && now >= retry_at => {
                *self = Self::Stopping {
                    timeout,
                    prior_failures: failures,
                    reconfigured: None,
                };
                true
            }
            Self::Disarmed | Self::Armed { .. } | Self::Stopping { .. } | Self::Backoff { .. } => {
                false
            }
        }
    }

    /// Re-verify under `connect_lock` that the slot is still due to stop before disconnecting its
    /// warm session and invoking `Provider::stop_sandbox_on_idle`.
    ///
    /// If activity, reconfiguration, or permanent shutdown intervened, exits `Stopping` cleanly
    /// and returns `false`.
    pub(crate) fn confirm_still_due_while_stopping(
        &mut self,
        idle_elapsed: Duration,
        is_active: bool,
        is_shutting_down: bool,
    ) -> bool {
        match *self {
            Self::Stopping {
                timeout,
                reconfigured,
                ..
            } => {
                if is_shutting_down {
                    *self = Self::Disarmed;
                    return false;
                }
                if let Some(new_cfg) = reconfigured {
                    *self = match new_cfg {
                        Some(timeout) => Self::Armed { timeout },
                        None => Self::Disarmed,
                    };
                    return false;
                }
                if is_active || idle_elapsed < timeout {
                    *self = Self::Armed { timeout };
                    return false;
                }
                true
            }
            Self::Disarmed | Self::Armed { .. } | Self::Backoff { .. } => false,
        }
    }

    /// Finalize a `Provider::stop_sandbox_on_idle` call that succeeded (or found the Sandbox gone).
    pub(crate) fn finish_succeeded(&mut self, removed_from_pool: bool) {
        if removed_from_pool {
            *self = Self::Disarmed;
            return;
        }
        *self = match *self {
            Self::Stopping {
                reconfigured: Some(Some(timeout)),
                ..
            } => Self::Armed { timeout },
            _ => Self::Disarmed,
        };
    }

    /// Finalize a `Provider::stop_sandbox_on_idle` call that failed transiently.
    pub(crate) fn finish_failed(
        &mut self,
        now: Instant,
        backoff_base: Duration,
        backoff_cap: Duration,
        max_failures: u32,
        is_shutting_down: bool,
    ) -> IdleStopFailureOutcome {
        match *self {
            Self::Stopping {
                timeout,
                prior_failures,
                reconfigured,
            } => {
                if is_shutting_down {
                    *self = Self::Disarmed;
                    return IdleStopFailureOutcome::Superseded;
                }
                if let Some(new_cfg) = reconfigured {
                    *self = match new_cfg {
                        Some(timeout) => Self::Armed { timeout },
                        None => Self::Disarmed,
                    };
                    return IdleStopFailureOutcome::Superseded;
                }
                let failures = prior_failures.saturating_add(1);
                if failures >= max_failures {
                    *self = Self::Disarmed;
                    IdleStopFailureOutcome::Disarmed { failures }
                } else {
                    let shift = failures.saturating_sub(1).min(3);
                    let delay = backoff_base.saturating_mul(1u32 << shift).min(backoff_cap);
                    *self = Self::Backoff {
                        timeout,
                        failures,
                        retry_at: now + delay,
                    };
                    IdleStopFailureOutcome::BackedOff {
                        failures,
                        max_failures,
                    }
                }
            }
            Self::Disarmed | Self::Armed { .. } | Self::Backoff { .. } => {
                IdleStopFailureOutcome::Superseded
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lease_state_shutdown_while_refreshing_hands_off_without_duplicate_release() {
        let t0 = Instant::now();
        let mut lease = LeaseState::new(t0);
        let interval = Duration::from_secs(60);

        assert!(!lease.begin_refresh_if_due(t0, interval, Some(Duration::from_secs(15)), || t0));
        assert!(lease.begin_refresh_if_due(
            t0 + Duration::from_secs(15),
            interval,
            Some(Duration::from_secs(15)),
            || t0,
        ));
        assert_eq!(
            lease,
            LeaseState::Refreshing {
                was_acquired: false,
                release_on_complete: false,
            }
        );

        // Concurrent shutdown does NOT claim release while refresh is in flight.
        assert!(!lease.on_shutdown(t0 + Duration::from_secs(16), true));
        assert_eq!(
            lease,
            LeaseState::Refreshing {
                was_acquired: false,
                release_on_complete: true,
            }
        );

        // Completing refresh hands off cleanly to `Releasing` exactly once.
        assert_eq!(
            lease.finish_refresh_ok(t0 + Duration::from_secs(17), true, true),
            LeaseRefreshOutcome::ReleaseNow
        );
        assert_eq!(lease, LeaseState::Releasing);

        // A second shutdown while releasing must not trigger a duplicate release.
        assert!(!lease.on_shutdown(t0 + Duration::from_secs(18), true));
        lease.finish_release(t0 + Duration::from_secs(19));
        assert_eq!(
            lease,
            LeaseState::Unacquired {
                since: t0 + Duration::from_secs(19)
            }
        );
    }

    #[test]
    fn idle_stop_state_backoff_progression_rearm_and_reconfigure_while_stopping() {
        let t0 = Instant::now();
        let ttl = Duration::from_secs(60);
        let base = Duration::from_secs(15);
        let cap = base * 8;

        let mut state = IdleStopState::Disarmed;
        assert!(!state.is_armed_or_active());

        state.configure(Some(ttl));
        assert_eq!(state, IdleStopState::Armed { timeout: ttl });
        assert!(!state.begin_stop_if_due(Duration::from_secs(59), t0));
        assert!(state.begin_stop_if_due(ttl, t0));
        assert!(state.is_stopping());

        // Failure #1 enters Backoff with 1 * base delay.
        assert_eq!(
            state.finish_failed(t0, base, cap, 5, false),
            IdleStopFailureOutcome::BackedOff {
                failures: 1,
                max_failures: 5,
            }
        );
        assert_eq!(
            state,
            IdleStopState::Backoff {
                timeout: ttl,
                failures: 1,
                retry_at: t0 + base,
            }
        );

        // Cannot retry before backoff expires; retries at `t0 + base`.
        assert!(!state.begin_stop_if_due(ttl, t0 + Duration::from_secs(14)));
        assert!(state.begin_stop_if_due(ttl, t0 + base));

        // Reconfiguring while stopping is preserved when the in-flight stop fails.
        let new_ttl = Duration::from_secs(120);
        state.configure(Some(new_ttl));
        assert_eq!(
            state.finish_failed(t0 + base, base, cap, 5, false),
            IdleStopFailureOutcome::Superseded
        );
        assert_eq!(state, IdleStopState::Armed { timeout: new_ttl });
    }
}
