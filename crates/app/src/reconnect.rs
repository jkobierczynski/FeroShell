// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! When to log in again after a connection dropped.
//!
//! After 1, 2, 4, 8 and 15 seconds, then every 30 seconds, for up to 15
//! minutes from the drop. A failure that waiting will not fix (a changed
//! host key, a refused login) stops the retries; so does the user.

use std::time::{Duration, Instant};

/// Waits before attempts 1, 2, 3, …; the last repeats.
const DELAYS: [u64; 6] = [1, 2, 4, 8, 15, 30];

/// Retrying stops this long after the drop.
pub const GIVE_UP_AFTER: Duration = Duration::from_secs(15 * 60);

/// What the tab's session is doing, as far as retrying cares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Seen {
    /// Connected again.
    Connected,
    /// An attempt is connecting or logging in (or waiting at a prompt).
    Busy,
    /// Dropped, or an attempt failed in a way that may pass.
    Down,
    /// An attempt failed in a way waiting will not fix, or the session
    /// ended normally.
    Stop,
}

/// What to do now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Nothing yet.
    Wait,
    /// Start an attempt.
    Fire,
    /// Connected again: forget the retry.
    Done,
    /// Stop retrying (failed for good, or out of time).
    GiveUp,
}

/// Retry state of one tab.
#[derive(Debug, Clone)]
pub struct Retry {
    /// Attempts started so far.
    attempts: u32,
    since: Instant,
    next: Instant,
    in_flight: bool,
    /// The tab's session generation when the last attempt was asked
    /// for; until it changes, the attempt has not started.
    fired_gen: u64,
}

fn delay(attempt: u32) -> Duration {
    let i = usize::try_from(attempt)
        .unwrap_or(usize::MAX)
        .min(DELAYS.len() - 1);
    Duration::from_secs(DELAYS[i])
}

impl Retry {
    /// The connection dropped at `now`.
    #[must_use]
    pub fn new(now: Instant) -> Self {
        Self {
            attempts: 0,
            since: now,
            next: now + delay(0),
            in_flight: false,
            fired_gen: 0,
        }
    }

    /// Advance with what the tab's session (generation `generation`) is
    /// doing.
    pub fn step(&mut self, seen: Seen, generation: u64, now: Instant) -> Step {
        if self.in_flight && generation == self.fired_gen {
            // Asked for, not started yet: the status is the old session's.
            return Step::Wait;
        }
        match seen {
            Seen::Connected => Step::Done,
            Seen::Stop => Step::GiveUp,
            Seen::Busy => Step::Wait,
            Seen::Down => {
                if self.in_flight {
                    // The attempt just failed: wait for the next one.
                    self.in_flight = false;
                    self.next = now + delay(self.attempts);
                }
                if now.duration_since(self.since) >= GIVE_UP_AFTER {
                    Step::GiveUp
                } else if now >= self.next {
                    self.in_flight = true;
                    self.fired_gen = generation;
                    self.attempts += 1;
                    Step::Fire
                } else {
                    Step::Wait
                }
            }
        }
    }

    /// Try at the next step instead of waiting.
    pub fn now(&mut self, now: Instant) {
        self.next = now;
    }

    /// Attempts started so far.
    #[must_use]
    pub fn attempts(&self) -> u32 {
        self.attempts
    }

    /// Time until the next attempt (zero while one runs).
    #[must_use]
    pub fn wait_left(&self, now: Instant) -> Duration {
        if self.in_flight {
            Duration::ZERO
        } else {
            self.next.saturating_duration_since(now)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backs_off_then_every_30_seconds() {
        let t0 = Instant::now();
        let mut r = Retry::new(t0);
        // Every attempt replaces the session: generation = attempts.
        let s = |r: &mut Retry, secs: f64, seen| {
            let generation = u64::from(r.attempts());
            r.step(seen, generation, t0 + Duration::from_secs_f64(secs))
        };
        assert_eq!(s(&mut r, 0.5, Seen::Down), Step::Wait);
        assert_eq!(s(&mut r, 1.0, Seen::Down), Step::Fire);
        assert_eq!(r.attempts(), 1);
        // The attempt connects for a while, then fails.
        assert_eq!(s(&mut r, 1.1, Seen::Busy), Step::Wait);
        assert_eq!(s(&mut r, 3.0, Seen::Down), Step::Wait);
        assert_eq!(
            r.wait_left(t0 + Duration::from_secs(3)),
            Duration::from_secs(2)
        );
        assert_eq!(s(&mut r, 5.0, Seen::Down), Step::Fire);
        // Failures in turn: 4, 8, 15, 30, 30 seconds apart.
        let mut at = 5.0;
        for gap in [4.0, 8.0, 15.0, 30.0, 30.0] {
            at += 0.1;
            assert_eq!(s(&mut r, at, Seen::Down), Step::Wait);
            assert_eq!(s(&mut r, at + gap - 0.05, Seen::Down), Step::Wait);
            at += gap;
            assert_eq!(s(&mut r, at, Seen::Down), Step::Fire, "gap {gap}");
        }
        assert_eq!(s(&mut r, at + 1.0, Seen::Connected), Step::Done);
    }

    #[test]
    fn stops_for_good_failures_and_after_15_minutes() {
        let t0 = Instant::now();
        let mut r = Retry::new(t0);
        assert_eq!(r.step(Seen::Stop, 0, t0), Step::GiveUp);
        let mut r = Retry::new(t0);
        assert_eq!(r.step(Seen::Down, 0, t0 + GIVE_UP_AFTER), Step::GiveUp);
    }

    #[test]
    fn now_skips_the_wait() {
        let t0 = Instant::now();
        let mut r = Retry::new(t0);
        r.now(t0);
        assert_eq!(r.step(Seen::Down, 0, t0), Step::Fire);
    }

    #[test]
    fn an_attempt_not_yet_started_is_not_a_failure() {
        let t0 = Instant::now();
        let mut r = Retry::new(t0);
        let at = t0 + Duration::from_secs(1);
        assert_eq!(r.step(Seen::Down, 7, at), Step::Fire);
        // Same frame, old session still shows as down.
        assert_eq!(r.step(Seen::Down, 7, at), Step::Wait);
        assert_eq!(r.wait_left(at), Duration::ZERO);
        // The new session failed at once.
        assert_eq!(r.step(Seen::Down, 8, at), Step::Wait);
        assert_eq!(r.wait_left(at), Duration::from_secs(2));
    }
}
