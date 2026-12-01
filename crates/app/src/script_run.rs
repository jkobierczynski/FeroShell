// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! A script from the library, run in a terminal (Tools › Scripts), as
//! FeroSSH runs its snippets: its lines become steps with the arguments
//! and variables filled in; steps that do not wait are typed at once,
//! else a [`Runner`] types them as the host's output comes in. The steps
//! from the first `@pane` or `@tab` on run in the terminal it moves to,
//! once the steps before it are done.
//!
//! The app holds the runs and feeds them (`App::tick_scripts`); this
//! module holds what does not need the app.

use feroshell_script::runner::{Outcome, Runner};
use feroshell_script::steps::{self, Place};
use feroshell_script::{Snippet, Step};

/// The values of a script's `${…}` variables in one terminal.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Vars {
    pub session: String,
    pub host: String,
    pub user: String,
    /// `0`: none (a local shell).
    pub port: u16,
    pub clipboard: String,
    /// Seconds since 1970, for `${date}`, `${time}` and `${stamp}`.
    pub now: u64,
}

impl Vars {
    /// The value of variable `name` (one of [`steps::VARIABLES`]).
    #[must_use]
    pub fn get(&self, name: &str) -> String {
        let (date, time, stamp) = crate::scripts_ui::time_vars(self.now);
        match name {
            "session" => self.session.clone(),
            "host" => self.host.clone(),
            "user" => self.user.clone(),
            "port" if self.port != 0 => self.port.to_string(),
            "date" => date,
            "time" => time,
            "stamp" => stamp,
            "clipboard" => self.clipboard.clone(),
            _ => String::new(),
        }
    }

    /// Where these values place a terminal, for the scripts that apply.
    #[must_use]
    pub fn place(&self, folder: &str) -> Option<Place> {
        (!self.host.is_empty()).then(|| Place {
            session: self.session.clone(),
            host: self.host.clone(),
            folder: (!folder.is_empty()).then(|| folder.to_owned()),
        })
    }
}

/// `snippet`'s steps with argument `values` and `vars` filled in; every
/// line is typed with Enter, as in FeroSSH.
#[must_use]
pub fn steps_of(snippet: &Snippet, values: &[(u8, String)], vars: &Vars) -> Vec<Step> {
    steps::expand(
        &snippet.lines,
        true,
        |n| crate::scripts_ui::arg_value(snippet, values, n),
        |name| vars.get(name),
    )
}

/// `steps` split at the first `@pane` or `@tab`: the steps before it,
/// and that step with the ones after it (empty when it does not move).
#[must_use]
pub fn split_at_move(mut steps: Vec<Step>) -> (Vec<Step>, Vec<Step>) {
    let after = steps
        .iter()
        .position(Step::moves)
        .map(|at| steps.split_off(at))
        .unwrap_or_default();
    (steps, after)
}

/// The steps after a move, for the terminal it moves to: what `runner`
/// captured before it is filled in, up to the next `@capture`, whose
/// value the next runner fills in (FeroSSH's rule).
#[must_use]
pub fn carry(runner: &Runner, rest: Vec<Step>) -> Vec<Step> {
    let mut captured = false;
    rest.into_iter()
        .map(|s| {
            captured |= matches!(s, Step::Capture(_));
            if captured { s } else { runner.fill(s) }
        })
        .collect()
}

/// A run of a script in one terminal.
pub struct Run {
    /// The terminal (`Tab::id`).
    pub tab: u64,
    pub name: String,
    pub runner: Runner,
    /// The user's keys typed there when it started: one more stops it.
    pub keys: u64,
    /// The steps from a move on, run where it moves to once this part
    /// finished.
    pub after: Vec<Step>,
    /// What `@capture` steps kept.
    pub captured: Vec<String>,
}

impl Run {
    /// How it ended, in words for the Scripts page.
    #[must_use]
    pub fn ended(&self) -> String {
        let mut s = match self.runner.outcome() {
            Some(Outcome::Failed(why)) => format!("{} failed: {why}", self.name),
            Some(Outcome::Stopped) => format!("{} stopped", self.name),
            _ => format!("Ran {}", self.name),
        };
        if !self.captured.is_empty() {
            s.push_str(&format!(" (captured: {})", self.captured.join(", ")));
        }
        s
    }

    /// Whether it ended well, so its part after a move may follow.
    #[must_use]
    pub fn finished(&self) -> bool {
        !matches!(
            self.runner.outcome(),
            Some(Outcome::Failed(_) | Outcome::Stopped)
        )
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn snippet(lines: &[&str]) -> Snippet {
        Snippet {
            name: "Test".into(),
            lines: lines.iter().map(|l| (*l).to_owned()).collect(),
            ..Snippet::default()
        }
    }

    #[test]
    fn arguments_and_variables_are_filled_in() {
        let s = snippet(&["ping -c ${1:3} ${host}", "echo ${user}@${port}${nothing}"]);
        let vars = Vars {
            host: "db1.lan".into(),
            user: "ops".into(),
            port: 22,
            ..Vars::default()
        };
        let steps = steps_of(&s, &[], &vars);
        assert_eq!(
            steps,
            [
                Step::Send("ping -c 3 db1.lan".into()),
                Step::Send("echo ops@22${nothing}".into()),
            ]
        );
        assert_eq!(
            steps::steps_bytes(&steps).unwrap(),
            b"ping -c 3 db1.lan\recho ops@22${nothing}\r"
        );
    }

    #[test]
    fn a_local_shell_has_no_port_or_place() {
        let v = Vars::default();
        assert_eq!(v.get("port"), "");
        assert!(v.place("Lab").is_none());
        let v = Vars {
            session: "web".into(),
            host: "web.lan".into(),
            ..Vars::default()
        };
        assert_eq!(v.place("Lab").unwrap().folder.as_deref(), Some("Lab"));
        assert_eq!(v.place("").unwrap().folder, None);
    }

    #[test]
    fn steps_split_at_the_first_move() {
        let s = snippet(&["uptime", "@pane right", "df -h", "@tab next", "w"]);
        let (now, after) = split_at_move(steps_of(&s, &[], &Vars::default()));
        assert_eq!(now, [Step::Send("uptime".into())]);
        assert_eq!(after.len(), 4);
        assert_eq!(after[0], Step::Pane("right".into()));
        let (now, after) = split_at_move(after.into_iter().skip(1).collect());
        assert_eq!(now, [Step::Send("df -h".into())]);
        assert_eq!(after[0], Step::Tab("next".into()));
        let (all, none) = split_at_move(vec![Step::Send("x".into())]);
        assert_eq!(all.len(), 1);
        assert!(none.is_empty());
    }

    #[test]
    fn a_run_says_how_it_ended() {
        let mut runner = Runner::named("the script Test", vec![Step::Send("x".into())]);
        let _ = runner.start(std::time::Instant::now());
        let run = Run {
            tab: 1,
            name: "Test".into(),
            runner,
            keys: 0,
            after: Vec::new(),
            captured: vec!["42".into()],
        };
        assert!(run.finished());
        assert_eq!(run.ended(), "Ran Test (captured: 42)");
    }
}
