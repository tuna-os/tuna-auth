//! Pure session lifecycle: broker connectivity, per-user decisions and token
//! refresh scheduling. No I/O; the caller injects the current time.
//!
//! [`register::ClientRegistration::to_stored`] / `from_stored` define the
//! stored client-registration record. The broker writes it atomically with
//! mode 0600 under its state directory. `tuna-idbroker`'s `session` module
//! makes the refresh and revocation calls and drives `Connectivity` and
//! `decide()`; its `logind` module sends `LockSession` to logind.

pub mod device;
mod json;
mod oauth;
pub mod refresh;
pub mod register;
pub mod revoke;

use std::time::{Duration, SystemTime};

const DAY: Duration = Duration::from_secs(24 * 60 * 60);
/// First backoff after going offline.
pub const BACKOFF_BASE: Duration = Duration::from_secs(15);
/// Backoff ceiling.
pub const BACKOFF_MAX: Duration = Duration::from_secs(15 * 60);

/// Broker connectivity to the IdP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Online,
    /// Do not try the IdP again before `until`.
    Offline {
        until: SystemTime,
    },
    /// An online attempt is in flight.
    CheckingOnline,
}

/// Connectivity state machine (after Kanidm's `attempt_online`/`mark_offline`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Connectivity {
    state: State,
    failures: u32,
}

impl Default for Connectivity {
    fn default() -> Self {
        Self::new()
    }
}

impl Connectivity {
    /// Starts online, with no failures.
    pub fn new() -> Self {
        Self {
            state: State::Online,
            failures: 0,
        }
    }

    pub fn state(&self) -> State {
        self.state
    }

    /// Backoff after `failures` consecutive failures: 15 s doubling to 15 min.
    pub fn backoff(failures: u32) -> Duration {
        let shift = failures.saturating_sub(1).min(16);
        BACKOFF_BASE.saturating_mul(1u32 << shift).min(BACKOFF_MAX)
    }

    /// Whether a backoff that ends at `until` still runs. One that ends
    /// further ahead than the longest backoff was set before the clock stepped
    /// back, and is over.
    pub fn backoff_pending(until: SystemTime, now: SystemTime) -> bool {
        until
            .duration_since(now)
            .is_ok_and(|wait| !wait.is_zero() && wait <= BACKOFF_MAX)
    }

    /// Whether the caller should try the IdP now. An offline state whose
    /// backoff has elapsed moves to `CheckingOnline`; while a check is in
    /// flight or the backoff runs, this returns false.
    pub fn attempt_online(&mut self, now: SystemTime) -> bool {
        match self.state {
            State::Online => true,
            State::CheckingOnline => false,
            State::Offline { until } if !Self::backoff_pending(until, now) => {
                self.state = State::CheckingOnline;
                true
            }
            State::Offline { .. } => false,
        }
    }

    /// The IdP could not be reached: go offline with a growing backoff.
    pub fn mark_offline(&mut self, now: SystemTime) {
        self.failures = self.failures.saturating_add(1);
        let until = now.checked_add(Self::backoff(self.failures)).unwrap_or(now);
        self.state = State::Offline { until };
    }

    /// The IdP answered: go online and reset the backoff.
    pub fn mark_online(&mut self) {
        self.failures = 0;
        self.state = State::Online;
    }
}

/// The IdP status of a user, as last cached by the broker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdpStatus {
    Active,
    Disabled,
    Removed,
}

/// What happened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    Login,
    Unlock,
    /// Periodic check of a running session.
    RefreshTick,
}

/// Why access was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenyReason {
    UserDisabled,
    /// `force_access_check_with_provider` is set and the IdP is unreachable.
    ProviderCheckRequired,
    /// No successful online check on record.
    NeverVerified,
    /// Last online check is older than `offline_max_days`.
    OfflineExpired,
    /// Last online check is in the future of `now`; refuse rather than guess.
    ClockSkew,
}

/// The decision for one user and event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allow,
    AllowOffline,
    Deny(DenyReason),
    /// Lock the running session; do not end it (unsaved work survives).
    LockSession,
    /// The user was removed: drop cached state; the broker revokes tokens
    /// (RFC 7009) later.
    RevokeAndForget,
}

/// Inputs to [`decide`].
#[derive(Debug, Clone, Copy)]
pub struct Input {
    pub state: State,
    pub last_verified_online: Option<SystemTime>,
    pub status: IdpStatus,
    pub offline_max_days: u32,
    pub force_access_check_with_provider: bool,
    pub event: Event,
    pub now: SystemTime,
}

/// Decides what to do for a user. Disabled users are never allowed, online or
/// offline; a refresh tick turns any refusal into `LockSession`.
///
/// `offline_max_days` also limits an online state: a provider that can be
/// reached but only answers with errors has not verified the user.
pub fn decide(i: &Input) -> Decision {
    let denial = match i.status {
        IdpStatus::Removed => return Decision::RevokeAndForget,
        IdpStatus::Disabled => DenyReason::UserDisabled,
        IdpStatus::Active => match i.state {
            State::Online => match i.last_verified_online.map(|_| age_check(i)) {
                None | Some(Ok(())) => return Decision::Allow,
                Some(Err(r)) => r,
            },
            State::Offline { .. } | State::CheckingOnline => match offline_check(i) {
                Ok(()) => return Decision::AllowOffline,
                Err(r) => r,
            },
        },
    };
    match i.event {
        Event::RefreshTick => Decision::LockSession,
        Event::Login | Event::Unlock => Decision::Deny(denial),
    }
}

fn offline_check(i: &Input) -> Result<(), DenyReason> {
    if i.force_access_check_with_provider {
        return Err(DenyReason::ProviderCheckRequired);
    }
    age_check(i)
}

/// Whether the last successful online check is recent enough.
fn age_check(i: &Input) -> Result<(), DenyReason> {
    let last = i.last_verified_online.ok_or(DenyReason::NeverVerified)?;
    let age = i
        .now
        .duration_since(last)
        .map_err(|_| DenyReason::ClockSkew)?;
    if age <= DAY.saturating_mul(i.offline_max_days) {
        Ok(())
    } else {
        Err(DenyReason::OfflineExpired)
    }
}

/// When a token should be refreshed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenRefresh {
    /// Refresh at this time.
    At(SystemTime),
    /// Inside the skew margin: refresh now.
    Now,
    /// Already past expiry: refresh before any online decision.
    Expired,
}

/// Schedules a refresh `skew` before `expires_at`.
pub fn token_schedule(expires_at: SystemTime, now: SystemTime, skew: Duration) -> TokenRefresh {
    if now >= expires_at {
        return TokenRefresh::Expired;
    }
    let at = expires_at
        .checked_sub(skew)
        .unwrap_or(SystemTime::UNIX_EPOCH);
    if now >= at {
        TokenRefresh::Now
    } else {
        TokenRefresh::At(at)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(s: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(s)
    }

    #[test]
    fn online_attempts() {
        let mut c = Connectivity::new();
        assert!(c.attempt_online(t(0)));
        assert_eq!(c.state(), State::Online);
    }

    #[test]
    fn offline_backoff_then_checking() {
        let mut c = Connectivity::new();
        c.mark_offline(t(100));
        assert_eq!(c.state(), State::Offline { until: t(115) });
        assert!(!c.attempt_online(t(114)));
        assert!(c.attempt_online(t(115)));
        assert_eq!(c.state(), State::CheckingOnline);
        assert!(!c.attempt_online(t(200)));
    }

    #[test]
    fn backoff_grows_caps_and_resets() {
        let mut c = Connectivity::new();
        c.mark_offline(t(0));
        c.mark_offline(t(0));
        assert_eq!(c.state(), State::Offline { until: t(30) });
        for _ in 0..40 {
            c.mark_offline(t(0));
        }
        assert_eq!(c.state(), State::Offline { until: t(900) });
        c.mark_online();
        assert_eq!(c.state(), State::Online);
        c.mark_offline(t(0));
        assert_eq!(c.state(), State::Offline { until: t(15) });
    }

    fn input(state: State, status: IdpStatus, event: Event) -> Input {
        Input {
            state,
            last_verified_online: Some(t(1_000_000)),
            status,
            offline_max_days: 7,
            force_access_check_with_provider: false,
            event,
            now: t(1_000_000),
        }
    }

    const OFF: State = State::Offline {
        until: SystemTime::UNIX_EPOCH,
    };

    #[test]
    fn active_online_allows() {
        for e in [Event::Login, Event::Unlock, Event::RefreshTick] {
            assert_eq!(
                decide(&input(State::Online, IdpStatus::Active, e)),
                Decision::Allow
            );
        }
    }

    #[test]
    fn removed_revokes_everywhere() {
        for s in [State::Online, OFF, State::CheckingOnline] {
            for e in [Event::Login, Event::Unlock, Event::RefreshTick] {
                assert_eq!(
                    decide(&input(s, IdpStatus::Removed, e)),
                    Decision::RevokeAndForget
                );
            }
        }
    }

    #[test]
    fn disabled_locks_and_denies() {
        for s in [State::Online, OFF, State::CheckingOnline] {
            assert_eq!(
                decide(&input(s, IdpStatus::Disabled, Event::RefreshTick)),
                Decision::LockSession
            );
            for e in [Event::Login, Event::Unlock] {
                assert_eq!(
                    decide(&input(s, IdpStatus::Disabled, e)),
                    Decision::Deny(DenyReason::UserDisabled)
                );
            }
        }
    }

    #[test]
    fn reenable_allows_unlock() {
        let mut i = input(State::Online, IdpStatus::Disabled, Event::Unlock);
        assert_eq!(decide(&i), Decision::Deny(DenyReason::UserDisabled));
        i.status = IdpStatus::Active;
        assert_eq!(decide(&i), Decision::Allow);
    }

    #[test]
    fn offline_max_days_boundary() {
        let mut i = input(OFF, IdpStatus::Active, Event::Login);
        let max = 7 * 86_400;
        i.now = t(1_000_000 + max);
        assert_eq!(decide(&i), Decision::AllowOffline);
        i.now = t(1_000_000 + max + 1);
        assert_eq!(decide(&i), Decision::Deny(DenyReason::OfflineExpired));
        i.event = Event::RefreshTick;
        assert_eq!(decide(&i), Decision::LockSession);
    }

    /// A provider that answers only with errors leaves the broker online.
    #[test]
    fn offline_max_days_boundary_applies_online_too() {
        let mut i = input(State::Online, IdpStatus::Active, Event::Login);
        let max = 7 * 86_400;
        i.now = t(1_000_000 + max);
        assert_eq!(decide(&i), Decision::Allow);
        i.now = t(1_000_000 + max + 1);
        assert_eq!(decide(&i), Decision::Deny(DenyReason::OfflineExpired));
        i.event = Event::RefreshTick;
        assert_eq!(decide(&i), Decision::LockSession);
        // A later successful check starts the limit again.
        i.last_verified_online = Some(i.now);
        assert_eq!(decide(&i), Decision::Allow);
    }

    #[test]
    fn a_check_from_the_future_is_refused_online() {
        let mut i = input(State::Online, IdpStatus::Active, Event::Login);
        i.now = t(999_999);
        for event in [Event::Login, Event::Unlock] {
            i.event = event;
            assert_eq!(decide(&i), Decision::Deny(DenyReason::ClockSkew));
        }
        i.event = Event::RefreshTick;
        assert_eq!(decide(&i), Decision::LockSession);
        // With no check on record there is no age to judge online.
        i.last_verified_online = None;
        assert_eq!(decide(&i), Decision::Allow);
    }

    #[test]
    fn a_backoff_further_ahead_than_the_longest_one_is_ignored() {
        let mut c = Connectivity::new();
        c.mark_offline(t(10_000));
        // Waits of 901 s and of 900 s, the longest backoff.
        assert!(!c.attempt_online(t(10_015 - 900)));
        assert!(c.attempt_online(t(10_015 - 901)));
    }

    #[test]
    fn checking_online_uses_cache() {
        let i = input(State::CheckingOnline, IdpStatus::Active, Event::Unlock);
        assert_eq!(decide(&i), Decision::AllowOffline);
    }

    #[test]
    fn force_access_check_refuses_offline() {
        let mut i = input(OFF, IdpStatus::Active, Event::Login);
        i.force_access_check_with_provider = true;
        assert_eq!(
            decide(&i),
            Decision::Deny(DenyReason::ProviderCheckRequired)
        );
        i.state = State::Online;
        assert_eq!(decide(&i), Decision::Allow);
    }

    #[test]
    fn never_verified_and_clock_skew() {
        let mut i = input(OFF, IdpStatus::Active, Event::Login);
        i.last_verified_online = None;
        assert_eq!(decide(&i), Decision::Deny(DenyReason::NeverVerified));
        i.last_verified_online = Some(t(2_000_000));
        assert_eq!(decide(&i), Decision::Deny(DenyReason::ClockSkew));
    }

    #[test]
    fn zero_days_allows_only_same_instant() {
        let mut i = input(OFF, IdpStatus::Active, Event::Login);
        i.offline_max_days = 0;
        assert_eq!(decide(&i), Decision::AllowOffline);
        i.now = t(1_000_001);
        assert_eq!(decide(&i), Decision::Deny(DenyReason::OfflineExpired));
    }

    #[test]
    fn token_schedule_cases() {
        let skew = Duration::from_secs(60);
        assert_eq!(
            token_schedule(t(1000), t(0), skew),
            TokenRefresh::At(t(940))
        );
        assert_eq!(
            token_schedule(t(1000), t(939), skew),
            TokenRefresh::At(t(940))
        );
        assert_eq!(token_schedule(t(1000), t(940), skew), TokenRefresh::Now);
        assert_eq!(token_schedule(t(1000), t(999), skew), TokenRefresh::Now);
        assert_eq!(
            token_schedule(t(1000), t(1000), skew),
            TokenRefresh::Expired
        );
        assert_eq!(
            token_schedule(t(1000), t(2000), skew),
            TokenRefresh::Expired
        );
        assert_eq!(token_schedule(t(30), t(0), skew), TokenRefresh::Now);
    }
}
