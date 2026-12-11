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

    /// Update the cached Worktree manifest digest only when a live `WorkerSession` is active.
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

/// Action required by the caller after an in-flight `Provider::release_lease` completes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LeaseReleaseOutcome {
    /// Transitioned cleanly to `Unacquired`; no follow-up refresh required.
    Settled,
    /// A Run or tunnel became active while `release_lease` was in flight; transitioned to
    /// `Refreshing` (`was_acquired: false`) and caller now owns invoking
    /// `Provider::refresh_lease` followed by `finish_refresh_ok` or `finish_refresh_err`.
    RefreshNow,
}

/// Action required by the caller during permanent slot shutdown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LeaseShutdownAction {
    /// No lease release or in-flight lease RPC needs draining.
    Idle,
    /// Transitioned to `Releasing`; caller now owns calling `Provider::release_lease`
    /// followed by [`LeaseState::finish_release`].
    ReleaseNow,
    /// A lease refresh or release is already in flight; caller should await lease quiescence
    /// with a bounded timeout so the in-flight release drains before shutdown returns.
    WaitInFlight,
}

/// Lifecycle state for a pooled **Sandbox** slot's active-hold Provider lease
/// (`ADR-0016`, `ADR-0020`).
///
/// `last_refresh_at` is initialized to slot creation and updated only when `Provider::refresh_lease`
/// succeeds, so `initial_lease_delay() == None` Providers (`ADR-0016`) never lose track of the
/// Sandbox's server-side TTL across idle releases or transient refresh errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LeaseState {
    Unacquired {
        last_refresh_at: Instant,
    },
    Refreshing {
        last_refresh_at: Instant,
        was_acquired: bool,
        release_on_complete: bool,
    },
    Acquired {
        last_refresh_at: Instant,
    },
    Backoff {
        last_refresh_at: Instant,
        retry_at: Instant,
        was_acquired: bool,
    },
    Releasing {
        last_refresh_at: Instant,
        retry_at: Option<Instant>,
    },
}

impl LeaseState {
    pub(crate) fn new(now: Instant) -> Self {
        Self::Unacquired {
            last_refresh_at: now,
        }
    }

    pub(crate) fn is_in_flight(&self) -> bool {
        matches!(self, Self::Refreshing { .. } | Self::Releasing { .. })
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
            Self::Unacquired { last_refresh_at } => {
                let due = match initial_delay {
                    Some(delay) => now.saturating_duration_since(active_since()) >= delay,
                    None => now.saturating_duration_since(last_refresh_at) >= interval,
                };
                if due {
                    *self = Self::Refreshing {
                        last_refresh_at,
                        was_acquired: false,
                        release_on_complete: false,
                    };
                    true
                } else {
                    false
                }
            }
            Self::Acquired { last_refresh_at } => {
                if now.saturating_duration_since(last_refresh_at) >= interval {
                    *self = Self::Refreshing {
                        last_refresh_at,
                        was_acquired: true,
                        release_on_complete: false,
                    };
                    true
                } else {
                    false
                }
            }
            Self::Backoff {
                last_refresh_at,
                retry_at,
                was_acquired,
            } => {
                if now >= retry_at {
                    *self = Self::Refreshing {
                        last_refresh_at,
                        was_acquired,
                        release_on_complete: false,
                    };
                    true
                } else {
                    false
                }
            }
            Self::Refreshing { .. } | Self::Releasing { .. } => false,
        }
    }

    /// Drive lease release when a slot becomes idle (`active_runs == 0 && active_tunnels == 0`).
    ///
    /// Returns `true` when transitioned to [`LeaseState::Releasing`] and the caller now owns
    /// invoking `Provider::release_lease` followed by [`Self::finish_release`].
    pub(crate) fn on_idle(&mut self) -> bool {
        match *self {
            Self::Acquired { last_refresh_at } => {
                *self = Self::Releasing {
                    last_refresh_at,
                    retry_at: None,
                };
                true
            }
            Self::Backoff {
                last_refresh_at,
                retry_at,
                was_acquired: true,
            } => {
                *self = Self::Releasing {
                    last_refresh_at,
                    retry_at: Some(retry_at),
                };
                true
            }
            Self::Backoff {
                last_refresh_at,
                was_acquired: false,
                ..
            } => {
                *self = Self::Unacquired { last_refresh_at };
                false
            }
            // If a refresh is already in flight, its completion handler checks `!is_active`
            // and hands off cleanly to `Releasing` without issuing a duplicate release.
            Self::Unacquired { .. } | Self::Refreshing { .. } | Self::Releasing { .. } => false,
        }
    }

    /// Coordinate lease cleanup with permanent slot shutdown.
    ///
    /// Returns [`LeaseShutdownAction::ReleaseNow`] when transitioned to [`LeaseState::Releasing`]
    /// so the caller owns invoking `Provider::release_lease` followed by [`Self::finish_release`].
    /// When a refresh is currently in flight, marks `release_on_complete = true` and returns
    /// [`LeaseShutdownAction::WaitInFlight`] so shutdown drains the single release handoff on
    /// completion.
    pub(crate) fn on_shutdown(&mut self, has_provider: bool) -> LeaseShutdownAction {
        match self {
            Self::Acquired { last_refresh_at }
            | Self::Backoff {
                last_refresh_at,
                was_acquired: true,
                ..
            } => {
                let last_refresh_at = *last_refresh_at;
                if has_provider {
                    *self = Self::Releasing {
                        last_refresh_at,
                        retry_at: None,
                    };
                    LeaseShutdownAction::ReleaseNow
                } else {
                    *self = Self::Unacquired { last_refresh_at };
                    LeaseShutdownAction::Idle
                }
            }
            Self::Refreshing {
                release_on_complete,
                ..
            } => {
                *release_on_complete = true;
                LeaseShutdownAction::WaitInFlight
            }
            Self::Releasing { .. } => LeaseShutdownAction::WaitInFlight,
            Self::Unacquired { .. } => LeaseShutdownAction::Idle,
            Self::Backoff {
                last_refresh_at,
                was_acquired: false,
                ..
            } => {
                let last_refresh_at = *last_refresh_at;
                *self = Self::Unacquired { last_refresh_at };
                LeaseShutdownAction::Idle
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
                    *self = Self::Releasing {
                        last_refresh_at: now,
                        retry_at: None,
                    };
                    LeaseRefreshOutcome::ReleaseNow
                } else {
                    *self = Self::Acquired {
                        last_refresh_at: now,
                    };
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
                last_refresh_at,
                was_acquired,
                release_on_complete,
            } => {
                if is_shutting_down || release_on_complete || !is_active {
                    if was_acquired {
                        *self = Self::Releasing {
                            last_refresh_at,
                            retry_at: Some(now + retry_backoff),
                        };
                        LeaseRefreshOutcome::ReleaseNow
                    } else {
                        *self = Self::Unacquired { last_refresh_at };
                        LeaseRefreshOutcome::Settled
                    }
                } else {
                    *self = Self::Backoff {
                        last_refresh_at,
                        retry_at: now + retry_backoff,
                        was_acquired,
                    };
                    LeaseRefreshOutcome::Settled
                }
            }
            _ => LeaseRefreshOutcome::Settled,
        }
    }

    /// Abort a pending `Refreshing` transition before `Provider::refresh_lease` is invoked
    /// when shutdown started or the slot became idle before the RPC launched.
    pub(crate) fn abort_refresh_if_unneeded(
        &mut self,
        is_shutting_down: bool,
        is_active: bool,
    ) -> Option<LeaseRefreshOutcome> {
        if let Self::Refreshing {
            last_refresh_at,
            was_acquired,
            release_on_complete,
        } = *self
            && (is_shutting_down || release_on_complete || !is_active)
        {
            if was_acquired {
                *self = Self::Releasing {
                    last_refresh_at,
                    retry_at: None,
                };
                return Some(LeaseRefreshOutcome::ReleaseNow);
            }
            *self = Self::Unacquired { last_refresh_at };
            return Some(LeaseRefreshOutcome::Settled);
        }
        None
    }

    /// Abort a pending `Releasing` transition before `Provider::release_lease` is invoked when
    /// a Run or tunnel became active and the slot is not shutting down.
    ///
    /// Restores [`LeaseState::Backoff`] (when a retry cooldown was pending) or
    /// [`LeaseState::Acquired`] with the preserved `last_refresh_at` and returns `true`
    /// when the release was aborted; returns `false` when the caller should proceed with
    /// `Provider::release_lease`.
    pub(crate) fn abort_release_if_active(
        &mut self,
        is_shutting_down: bool,
        is_active: bool,
    ) -> bool {
        if is_shutting_down || !is_active {
            return false;
        }
        if let Self::Releasing {
            last_refresh_at,
            retry_at,
        } = *self
        {
            *self = match retry_at {
                Some(retry_at) => Self::Backoff {
                    last_refresh_at,
                    retry_at,
                    was_acquired: true,
                },
                None => Self::Acquired { last_refresh_at },
            };
            return true;
        }
        false
    }

    /// Complete an in-flight `Provider::release_lease` call.
    ///
    /// When a Run or tunnel became active while `release_lease` was in flight and the slot is
    /// not shutting down, transitions directly to [`LeaseState::Refreshing`] (`was_acquired: false`)
    /// and returns [`LeaseReleaseOutcome::RefreshNow`] so the active Run regains a valid lease
    /// immediately without waiting for the next refresh interval.
    pub(crate) fn finish_release(
        &mut self,
        is_shutting_down: bool,
        is_active: bool,
    ) -> LeaseReleaseOutcome {
        if let Self::Releasing {
            last_refresh_at, ..
        } = *self
        {
            if !is_shutting_down && is_active {
                *self = Self::Refreshing {
                    last_refresh_at,
                    was_acquired: false,
                    release_on_complete: false,
                };
                return LeaseReleaseOutcome::RefreshNow;
            }
            *self = Self::Unacquired { last_refresh_at };
        }
        LeaseReleaseOutcome::Settled
    }
}

/// Pending reconfiguration recorded while an [`IdleStopState::Stopping`] RPC is in flight.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IdleStopReconfig {
    Unchanged,
    Disarm,
    Arm(Duration),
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
        reconfigured: IdleStopReconfig,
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
                *reconfigured = match timeout {
                    Some(timeout) => IdleStopReconfig::Arm(timeout),
                    None => IdleStopReconfig::Disarm,
                };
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
                *reconfigured = IdleStopReconfig::Disarm;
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
                    reconfigured: IdleStopReconfig::Unchanged,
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
                    reconfigured: IdleStopReconfig::Unchanged,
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
                match reconfigured {
                    IdleStopReconfig::Arm(timeout) => {
                        *self = Self::Armed { timeout };
                        return false;
                    }
                    IdleStopReconfig::Disarm => {
                        *self = Self::Disarmed;
                        return false;
                    }
                    IdleStopReconfig::Unchanged => {}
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
                reconfigured: IdleStopReconfig::Arm(timeout),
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
                match reconfigured {
                    IdleStopReconfig::Arm(timeout) => {
                        *self = Self::Armed { timeout };
                        return IdleStopFailureOutcome::Superseded;
                    }
                    IdleStopReconfig::Disarm => {
                        *self = Self::Disarmed;
                        return IdleStopFailureOutcome::Superseded;
                    }
                    IdleStopReconfig::Unchanged => {}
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

        assert!(!lease.is_in_flight());
        assert!(!lease.begin_refresh_if_due(t0, interval, Some(Duration::from_secs(15)), || t0));
        assert!(lease.begin_refresh_if_due(
            t0 + Duration::from_secs(15),
            interval,
            Some(Duration::from_secs(15)),
            || t0,
        ));
        assert!(lease.is_in_flight());
        assert_eq!(
            lease,
            LeaseState::Refreshing {
                last_refresh_at: t0,
                was_acquired: false,
                release_on_complete: false,
            }
        );

        // Concurrent shutdown does NOT claim release while refresh is in flight, and instructs
        // the caller to wait for the in-flight refresh + release handoff to drain.
        assert_eq!(lease.on_shutdown(true), LeaseShutdownAction::WaitInFlight);
        assert_eq!(
            lease,
            LeaseState::Refreshing {
                last_refresh_at: t0,
                was_acquired: false,
                release_on_complete: true,
            }
        );

        // Completing refresh hands off cleanly to `Releasing` exactly once.
        let t_ok = t0 + Duration::from_secs(17);
        assert_eq!(
            lease.finish_refresh_ok(t_ok, true, true),
            LeaseRefreshOutcome::ReleaseNow
        );
        assert!(lease.is_in_flight());
        assert_eq!(
            lease,
            LeaseState::Releasing {
                last_refresh_at: t_ok,
                retry_at: None,
            }
        );

        // A second shutdown while releasing must wait rather than trigger a duplicate release.
        assert_eq!(lease.on_shutdown(true), LeaseShutdownAction::WaitInFlight);
        assert_eq!(
            lease.finish_release(true, true),
            LeaseReleaseOutcome::Settled
        );
        assert!(!lease.is_in_flight());
        assert_eq!(
            lease,
            LeaseState::Unacquired {
                last_refresh_at: t_ok
            }
        );
    }

    #[test]
    fn lease_state_preserves_refresh_clock_across_idle_release_for_immediate_refresh_providers() {
        let t0 = Instant::now();
        let interval = Duration::from_secs(30);
        let mut lease = LeaseState::new(t0);

        // Boat/E2B (ADR-0016): `initial_lease_delay == None`.
        // Refresh at t=30s (60s TTL, 30s interval).
        assert!(!lease.begin_refresh_if_due(t0 + Duration::from_secs(29), interval, None, || t0));
        assert!(lease.begin_refresh_if_due(t0 + Duration::from_secs(30), interval, None, || t0));
        let t_refresh = t0 + Duration::from_secs(30);
        assert_eq!(
            lease.finish_refresh_ok(t_refresh, false, true),
            LeaseRefreshOutcome::Settled
        );
        assert_eq!(
            lease,
            LeaseState::Acquired {
                last_refresh_at: t_refresh
            }
        );

        // Slot goes idle at t=60s (`release_lease` is a no-op on Boat/E2B and does NOT extend TTL).
        assert!(lease.on_idle());
        assert_eq!(
            lease,
            LeaseState::Releasing {
                last_refresh_at: t_refresh,
                retry_at: None,
            }
        );
        assert_eq!(
            lease.finish_release(false, false),
            LeaseReleaseOutcome::Settled
        );
        assert_eq!(
            lease,
            LeaseState::Unacquired {
                last_refresh_at: t_refresh
            }
        );

        // Immediate Run 2 at t=60s must refresh immediately (30s elapsed since t=30s),
        // rather than waiting another 30s until t=90s (past TTL archival).
        let t_run2 = t0 + Duration::from_secs(60);
        assert!(
            lease.begin_refresh_if_due(t_run2, interval, None, || t_run2),
            "initial_lease_delay=None Provider must refresh immediately when interval elapsed since last successful refresh"
        );

        // If that refresh fails and the slot goes idle before succeeding, `last_refresh_at`
        // must still remain `t_refresh` so the next Run retries immediately.
        assert_eq!(
            lease.finish_refresh_err(
                t_run2 + Duration::from_secs(1),
                Duration::from_secs(15),
                false,
                false
            ),
            LeaseRefreshOutcome::Settled
        );
        assert_eq!(
            lease,
            LeaseState::Unacquired {
                last_refresh_at: t_refresh
            }
        );
        assert!(lease.begin_refresh_if_due(
            t_run2 + Duration::from_secs(2),
            interval,
            None,
            || t_run2 + Duration::from_secs(2),
        ));
    }

    #[test]
    fn lease_state_initial_delay_provider_still_waits_after_idle_release() {
        let t0 = Instant::now();
        let interval = Duration::from_secs(60);
        let initial_delay = Some(Duration::from_secs(15));
        let mut lease = LeaseState::new(t0);

        // Sprites (ADR-0020): `initial_lease_delay == Some(15s)`.
        assert!(lease.begin_refresh_if_due(
            t0 + Duration::from_secs(15),
            interval,
            initial_delay,
            || t0,
        ));
        assert_eq!(
            lease.finish_refresh_ok(t0 + Duration::from_secs(15), false, true),
            LeaseRefreshOutcome::Settled
        );
        assert!(lease.on_idle());
        assert_eq!(
            lease.finish_release(false, false),
            LeaseReleaseOutcome::Settled
        );

        // New Run at t=100s (well past `interval` since last refresh at t=15s) must still wait
        // `initial_delay` (15s) after its new `active_since`.
        let t_run2 = t0 + Duration::from_secs(100);
        assert!(!lease.begin_refresh_if_due(t_run2, interval, initial_delay, || t_run2));
        assert!(!lease.begin_refresh_if_due(
            t_run2 + Duration::from_secs(14),
            interval,
            initial_delay,
            || t_run2,
        ));
        assert!(lease.begin_refresh_if_due(
            t_run2 + Duration::from_secs(15),
            interval,
            initial_delay,
            || t_run2,
        ));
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
