//! Rate limit and lockout for offline password and PIN attempts.
//!
//! Pure: no I/O, no clock reads (the caller passes `now`), no hashing. The
//! broker keeps one [`Limiter`] per user and factor, persists its fields next
//! to the offline verifier, and asks [`Limiter::gate`] before it spends an
//! Argon2id or TPM verification on a guess.
//!
//! Policy: the first `free_attempts` failures cost nothing. After that each
//! failure doubles the wait before the next guess, up to `max_delay`. At
//! `lockout_after` consecutive failures the factor is locked for
//! `lockout`; every further lockout round doubles that, up to `max_lockout`.
//! Only a success clears the counters. A clock that moves backwards never
//! shortens a wait.

use std::time::{Duration, SystemTime};

/// Tunable limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    /// Failures that carry no delay.
    pub free_attempts: u32,
    /// Delay after the first failure past `free_attempts`.
    pub base_delay: Duration,
    /// Cap for the doubling delay.
    pub max_delay: Duration,
    /// Consecutive failures that trigger a lockout.
    pub lockout_after: u32,
    /// First lockout duration.
    pub lockout: Duration,
    /// Cap for the doubling lockout duration.
    pub max_lockout: Duration,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            free_attempts: 3,
            base_delay: Duration::from_secs(2),
            max_delay: Duration::from_secs(60),
            lockout_after: 10,
            lockout: Duration::from_secs(15 * 60),
            max_lockout: Duration::from_secs(24 * 60 * 60),
        }
    }
}

/// What the caller may do right now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gate {
    /// A guess may be verified.
    Allow,
    /// Too soon after the last failure; try again after this long.
    Wait(Duration),
    /// Locked out; try again after this long.
    Locked(Duration),
}

/// Persistent per-user, per-factor counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Limiter {
    /// Consecutive failures since the last success or lockout start.
    pub failures: u32,
    /// Lockouts since the last success.
    pub lockouts: u32,
    /// Earliest time the next guess is allowed, if any.
    pub not_before: Option<SystemTime>,
    /// True while `not_before` is a lockout rather than a short delay.
    pub locked: bool,
}

impl Limiter {
    /// A fresh limiter with no failures.
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether a guess may be verified at `now`.
    pub fn gate(&self, now: SystemTime) -> Gate {
        let Some(until) = self.not_before else {
            return Gate::Allow;
        };
        match until.duration_since(now) {
            Ok(left) if !left.is_zero() => {
                if self.locked {
                    Gate::Locked(left)
                } else {
                    Gate::Wait(left)
                }
            }
            _ => Gate::Allow,
        }
    }

    /// Record a wrong guess at `now`. Call only after `gate` returned
    /// `Allow`; a call made while gated still counts and never shortens the
    /// wait.
    pub fn record_failure(&mut self, now: SystemTime, p: &Policy) {
        self.failures = self.failures.saturating_add(1);
        let (delay, is_lockout) = if self.failures >= p.lockout_after.max(1) {
            let shift = self.lockouts.min(32);
            self.lockouts = self.lockouts.saturating_add(1);
            self.failures = 0;
            (double(p.lockout, shift).min(p.max_lockout), true)
        } else if self.failures > p.free_attempts {
            (
                double(p.base_delay, self.failures - p.free_attempts - 1).min(p.max_delay),
                false,
            )
        } else {
            return;
        };
        let candidate = saturating_add(now, delay);
        match self.not_before {
            Some(old) if old > candidate => self.locked |= is_lockout,
            _ => {
                self.not_before = Some(candidate);
                self.locked = is_lockout;
            }
        }
    }

    /// Record a correct guess: clears everything.
    pub fn record_success(&mut self) {
        *self = Self::default();
    }
}

/// `now + d`, saturating at the latest representable time instead of
/// falling back to `now` (which would fail open).
fn saturating_add(now: SystemTime, d: Duration) -> SystemTime {
    if let Some(t) = now.checked_add(d) {
        return t;
    }
    let (mut lo, mut hi) = (Duration::ZERO, d);
    for _ in 0..128 {
        let mid = lo + (hi - lo) / 2;
        if mid == lo {
            break;
        }
        if now.checked_add(mid).is_some() {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    now.checked_add(lo).unwrap_or(now)
}

fn double(d: Duration, times: u32) -> Duration {
    d.checked_mul(1u32.checked_shl(times).unwrap_or(u32::MAX))
        .unwrap_or(Duration::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(s: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(s)
    }
    const P: fn() -> Policy = Policy::default;

    #[test]
    fn fresh_allows() {
        assert_eq!(Limiter::new().gate(t(0)), Gate::Allow);
    }

    #[test]
    fn free_attempts_cost_nothing() {
        let mut l = Limiter::new();
        for _ in 0..3 {
            l.record_failure(t(100), &P());
            assert_eq!(l.gate(t(100)), Gate::Allow);
        }
    }

    #[test]
    fn delay_doubles_and_caps() {
        let mut l = Limiter::new();
        for _ in 0..3 {
            l.record_failure(t(0), &P());
        }
        let mut expect = 2;
        let mut now = 0;
        for _ in 0..6 {
            l.record_failure(t(now), &P());
            assert_eq!(
                l.gate(t(now)),
                Gate::Wait(Duration::from_secs(expect.min(60)))
            );
            now += expect.min(60);
            assert_eq!(l.gate(t(now)), Gate::Allow);
            expect *= 2;
        }
    }

    #[test]
    fn tenth_failure_locks_then_doubles() {
        let mut l = Limiter::new();
        let mut now = 0;
        for _ in 0..10 {
            now += 1000;
            l.record_failure(t(now), &P());
        }
        assert_eq!(l.gate(t(now)), Gate::Locked(Duration::from_secs(900)));
        assert_eq!(l.gate(t(now + 900)), Gate::Allow);
        now += 2000;
        for _ in 0..10 {
            now += 1000;
            l.record_failure(t(now), &P());
        }
        assert_eq!(l.gate(t(now)), Gate::Locked(Duration::from_secs(1800)));
    }

    #[test]
    fn lockout_is_capped() {
        let mut l = Limiter::new();
        let mut now = 0;
        for _ in 0..200 {
            now += 100_000;
            l.record_failure(t(now), &P());
        }
        assert_eq!(l.gate(t(now)), Gate::Locked(Duration::from_secs(86_400)));
    }

    #[test]
    fn success_resets() {
        let mut l = Limiter::new();
        for _ in 0..10 {
            l.record_failure(t(0), &P());
        }
        l.record_success();
        assert_eq!(l, Limiter::new());
        assert_eq!(l.gate(t(0)), Gate::Allow);
    }

    #[test]
    fn backwards_clock_never_shortens() {
        let mut l = Limiter::new();
        for _ in 0..10 {
            l.record_failure(t(10_000), &P());
        }
        // Clock steps back a day: the wait is longer, never shorter.
        assert!(matches!(l.gate(t(0)), Gate::Locked(d) if d > Duration::from_secs(900)));
        l.record_failure(t(0), &P());
        assert!(matches!(l.gate(t(10_000)), Gate::Locked(_)));
    }

    #[test]
    fn zero_lockout_after_does_not_panic() {
        let p = Policy {
            lockout_after: 0,
            ..P()
        };
        let mut l = Limiter::new();
        l.record_failure(t(0), &p);
        assert!(matches!(l.gate(t(0)), Gate::Locked(_)));
    }

    #[test]
    fn extreme_values_do_not_panic() {
        let p = Policy {
            base_delay: Duration::MAX,
            max_delay: Duration::MAX,
            ..P()
        };
        let mut l = Limiter {
            failures: u32::MAX - 1,
            lockouts: u32::MAX,
            ..Limiter::new()
        };
        l.record_failure(SystemTime::UNIX_EPOCH, &p);
        l.record_failure(SystemTime::UNIX_EPOCH, &p);
        let _ = l.gate(SystemTime::UNIX_EPOCH);
    }

    #[test]
    fn repeated_failures_while_locked_stay_locked() {
        let mut l = Limiter::new();
        for _ in 0..10 {
            l.record_failure(t(1000), &P());
        }
        for _ in 0..5 {
            l.record_failure(t(1000), &P());
            assert!(matches!(l.gate(t(1000)), Gate::Locked(_)));
        }
    }

    #[test]
    fn overflowing_delay_saturates_not_allows() {
        let p = Policy {
            base_delay: Duration::MAX,
            max_delay: Duration::MAX,
            free_attempts: 0,
            ..P()
        };
        let mut l = Limiter::new();
        l.record_failure(t(0), &p);
        assert!(matches!(l.gate(t(0)), Gate::Wait(_)));
        let p = Policy {
            lockout: Duration::MAX,
            max_lockout: Duration::MAX,
            lockout_after: 1,
            ..P()
        };
        let mut l = Limiter::new();
        l.record_failure(t(0), &p);
        assert!(matches!(l.gate(t(0)), Gate::Locked(_)));
    }
}
