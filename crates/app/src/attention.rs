// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 FeroShell contributors

//! The quiet after a stretch of output (a coding agent that finished, or
//! stopped to ask something, without saying so), as in FeroSSH: the
//! agent panes and the panes the user asked to watch (Session › Notify
//! when this pane goes quiet) are watched.
//!
//! Platform-neutral: the app feeds it times and decides what to show.

use std::time::{Duration, Instant};

/// Output that stops for this long has gone quiet.
pub const QUIET_AFTER: Duration = Duration::from_secs(5);
/// A stretch of output shorter than this (an echo, a prompt, a redraw
/// after a resize) is not work worth telling about when it ends.
pub const MIN_WORK: Duration = Duration::from_secs(8);

/// What a watched pane is doing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// Nothing seen yet since the watch started or the user typed.
    Idle,
    /// Output is coming, since this time.
    Working(Instant),
    /// Output stopped at this time after a stretch of work.
    Quiet(Instant),
}

/// Watches one pane's output for the quiet after work.
#[derive(Clone, Debug, Default)]
pub struct Watch {
    /// When the current stretch of output began, and its last output.
    burst: Option<(Instant, Instant)>,
    /// When the last stretch long enough to count ended.
    quiet: Option<Instant>,
    /// A stretch that went quiet but was not told yet, because output
    /// came again before the next tick: how long it lasted.
    untold: Option<Duration>,
}

impl Watch {
    /// The host sent output at `now`.
    pub fn output(&mut self, now: Instant) {
        self.burst = Some(match self.burst {
            Some((start, last)) if now.saturating_duration_since(last) < QUIET_AFTER => {
                (start, now)
            }
            // The stretch before went quiet between two ticks: it still
            // counts, once.
            Some(_) => {
                if let Some(worked) = self.ended() {
                    self.untold = Some(worked);
                }
                (now, now)
            }
            None => (now, now),
        });
        self.quiet = None;
    }

    /// The user typed in the pane: what comes next is an answer to that,
    /// so the stretch so far is not work that went quiet.
    pub fn typed(&mut self) {
        self.burst = None;
        self.quiet = None;
        self.untold = None;
    }

    /// Called every frame (at least once a second while working): once,
    /// when a stretch of work has just gone quiet, how long it lasted.
    pub fn tick(&mut self, now: Instant) -> Option<Duration> {
        if let Some(worked) = self.untold.take() {
            return Some(worked);
        }
        let (_, last) = self.burst?;
        if now.saturating_duration_since(last) < QUIET_AFTER {
            return None;
        }
        self.ended()
    }

    /// Ends the current stretch, quiet since its last output; how long it
    /// lasted if that was long enough to count.
    fn ended(&mut self) -> Option<Duration> {
        let (start, last) = self.burst.take()?;
        let worked = last.saturating_duration_since(start);
        if worked < MIN_WORK {
            return None;
        }
        self.quiet = Some(last);
        Some(worked)
    }

    pub fn state(&self, now: Instant) -> State {
        match (self.burst, self.quiet) {
            (Some((start, last)), _) if now.saturating_duration_since(last) < QUIET_AFTER => {
                State::Working(start)
            }
            (_, Some(at)) => State::Quiet(at),
            _ => State::Idle,
        }
    }
}

/// `d` the way a notification says it: "40 s", "3 min", "2 h 5 min".
pub fn spoken(d: Duration) -> String {
    let s = d.as_secs();
    match s {
        0..60 => format!("{s} s"),
        60..3600 => format!("{} min", s / 60),
        _ if s % 3600 / 60 == 0 => format!("{} h", s / 3600),
        _ => format!("{} h {} min", s / 3600, s % 3600 / 60),
    }
}

/// What the session manager says an agent is doing, and since when:
/// "needs you" once it asked for attention (a notification or the bell),
/// else its watch's state.
pub fn status(
    wants_you: Option<Instant>,
    state: State,
    now: Instant,
) -> (&'static str, Option<Duration>) {
    if let Some(since) = wants_you {
        return ("needs you", Some(now.saturating_duration_since(since)));
    }
    match state {
        State::Working(since) => ("working", Some(now.saturating_duration_since(since))),
        State::Quiet(since) => ("quiet", Some(now.saturating_duration_since(since))),
        State::Idle => ("idle", None),
    }
}

/// A pane's watch and attention, kept with its tab.
#[derive(Clone, Debug, Default)]
pub struct Attention {
    pub watch: Watch,
    /// The pane's last output already fed to the watch.
    pub seen: Option<Instant>,
    /// Since when it waits for the user (a notification or the bell while
    /// not in view); cleared once shown.
    pub wants_you: Option<Instant>,
    /// Session › Notify when this pane goes quiet (agents are watched
    /// anyway).
    pub asked: bool,
    /// Session › Coding agents › Log agent panes has started its log
    /// (once: a log the user stops stays stopped).
    pub logged: bool,
    /// The web servers it printed (Settings › Offer to forward web
    /// servers, or an agent's Forward web servers they start), each port
    /// once.
    pub web: Vec<WebServer>,
    /// The output its screen was last read at for web servers, and when.
    pub web_seen: Option<Instant>,
    pub web_scanned: Option<Instant>,
    /// The yes-or-no question last asked about (Answer from the
    /// notification), so each is asked once.
    pub question: Option<crate::coding_agents::Question>,
    /// The output its screen was last read at for a question.
    pub question_seen: Option<std::time::Instant>,
}

/// A web server a pane printed the address of.
#[derive(Debug, Clone)]
pub struct WebServer {
    pub url: crate::coding_agents::LocalUrl,
    pub state: WebState,
}

/// Where offering a web server is at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WebState {
    /// To be offered in a popup (Forward and open).
    Ask,
    /// Its forward was added from port `bind_port` here (0: any) at
    /// `since`; once it listens the browser opens (`open_now`) or is
    /// offered.
    Forwarding {
        bind_port: u16,
        since: Instant,
        open_now: bool,
    },
    /// Opened, turned down, failed, or already forwarded.
    Done,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(t0: Instant, s: u64) -> Instant {
        t0 + Duration::from_secs(s)
    }

    #[test]
    fn quiet_after_work_fires_once() {
        let t0 = Instant::now();
        let mut w = Watch::default();
        assert_eq!(w.tick(at(t0, 1)), None);
        // Ten seconds of output, every two seconds.
        for s in (0..=10).step_by(2) {
            w.output(at(t0, s));
        }
        assert_eq!(w.state(at(t0, 11)), State::Working(t0));
        assert_eq!(w.tick(at(t0, 12)), None);
        assert_eq!(w.tick(at(t0, 15)), Some(Duration::from_secs(10)));
        assert_eq!(w.tick(at(t0, 16)), None);
        assert_eq!(w.state(at(t0, 16)), State::Quiet(at(t0, 10)));
    }

    #[test]
    fn quiet_between_two_ticks_still_counts() {
        let t0 = Instant::now();
        let mut w = Watch::default();
        for s in 0..=10 {
            w.output(at(t0, s));
        }
        assert_eq!(w.tick(at(t0, 14)), None);
        // Output again just after five quiet seconds, before the tick.
        w.output(at(t0, 15) + Duration::from_millis(100));
        assert_eq!(w.tick(at(t0, 16)), Some(Duration::from_secs(10)));
        assert_eq!(w.tick(at(t0, 17)), None);
        assert_eq!(
            w.state(at(t0, 17)),
            State::Working(at(t0, 15) + Duration::from_millis(100))
        );
    }

    #[test]
    fn short_bursts_and_typing_do_not_count() {
        let t0 = Instant::now();
        let mut w = Watch::default();
        w.output(t0);
        w.output(at(t0, 3));
        assert_eq!(w.tick(at(t0, 9)), None);
        assert_eq!(w.state(at(t0, 9)), State::Idle);
        // Long output, then the user types: the stretch is over.
        for s in 0..10 {
            w.output(at(t0, 20 + s));
        }
        w.typed();
        assert_eq!(w.state(at(t0, 29)), State::Idle);
        w.output(at(t0, 30));
        assert_eq!(w.tick(at(t0, 36)), None);
    }

    #[test]
    fn statuses_and_durations() {
        let t0 = Instant::now();
        assert_eq!(spoken(Duration::from_secs(40)), "40 s");
        assert_eq!(spoken(Duration::from_secs(185)), "3 min");
        assert_eq!(spoken(Duration::from_secs(7200)), "2 h");
        assert_eq!(spoken(Duration::from_secs(7500)), "2 h 5 min");
        assert_eq!(
            status(Some(t0), State::Working(t0), at(t0, 3)),
            ("needs you", Some(Duration::from_secs(3)))
        );
        assert_eq!(
            status(None, State::Quiet(t0), at(t0, 4)),
            ("quiet", Some(Duration::from_secs(4)))
        );
        assert_eq!(status(None, State::Idle, t0), ("idle", None));
    }
}
