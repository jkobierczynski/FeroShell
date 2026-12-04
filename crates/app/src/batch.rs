// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! A script run on several hosts (Tools › Scripts › Run on hosts…), and
//! its live report, ported from FeroSSH's `batch.rs`.
//!
//! The [`Picker`] picks saved sessions. The [`Report`] has a row per host
//! and is also the run's queue: at most [`Run::parallel`] hosts connect
//! at once, each in a hidden terminal that no tab shows (Show on its row
//! brings it into a tab). A host that asks for anything at its login (an
//! unknown host key, a passphrase, a one-time code, a password when none
//! was given for the run) fails with what it asked and stays open, so it
//! can be shown and answered by hand. Each host gets [`HOST_TIMEOUT`]
//! from the moment it starts connecting.

use std::time::{Duration, Instant};

use zeroize::Zeroizing;

/// Hosts connecting at once, unless the user picks another number.
pub const DEFAULT_PARALLEL: usize = 4;
pub const MAX_PARALLEL: usize = 16;
/// The longest one host may take, login included.
pub const HOST_TIMEOUT: Duration = Duration::from_secs(120);

/// Where one host's run is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RowState {
    /// Waiting for a free slot.
    Queued,
    /// Logging in.
    Connecting,
    /// Running the script.
    Running,
    Done,
    Failed(String),
    /// The user typed into its terminal, or stopped the run.
    Stopped,
}

impl RowState {
    /// Whether nothing more happens to the row.
    #[must_use]
    pub fn over(&self) -> bool {
        matches!(
            self,
            RowState::Done | RowState::Failed(_) | RowState::Stopped
        )
    }

    #[must_use]
    pub fn label(&self) -> String {
        match self {
            RowState::Queued => "queued".to_owned(),
            RowState::Connecting => "connecting".to_owned(),
            RowState::Running => "running".to_owned(),
            RowState::Done => "done".to_owned(),
            RowState::Failed(why) => format!("failed: {why}"),
            RowState::Stopped => "stopped".to_owned(),
        }
    }
}

/// One host's row in the report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportRow {
    /// The saved session (`Profile::id`).
    pub profile: String,
    /// The session's name, as shown.
    pub label: String,
    /// Its terminal (`Tab::id`), once it has one.
    pub tab: Option<u64>,
    pub state: RowState,
    /// What its `@capture` steps kept, in order.
    pub values: Vec<String>,
    /// The password typed for the run was given to it already: a second
    /// password question means it was wrong.
    pub password_given: bool,
    /// When it started connecting, for the timeout.
    started: Option<Instant>,
}

impl ReportRow {
    #[must_use]
    pub fn new(profile: &str, label: &str) -> Self {
        Self {
            profile: profile.to_owned(),
            label: label.to_owned(),
            tab: None,
            state: RowState::Queued,
            values: Vec::new(),
            password_given: false,
            started: None,
        }
    }
}

/// A password typed for a run: kept in memory only, wiped when dropped,
/// and never printed.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Password(pub Zeroizing<String>);

impl std::fmt::Debug for Password {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Password(..)")
    }
}

/// What a run types, and how.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    /// The script, its arguments and variables not yet filled in: the
    /// variables differ per host.
    pub snippet: feroshell_script::Snippet,
    /// The arguments' values, by number.
    pub args: Vec<(u8, String)>,
    pub parallel: usize,
    /// Typed for the hosts that ask for a password; kept in memory for
    /// this run only.
    pub password: Option<Password>,
}

/// A live report of a script run on several hosts: a row per host,
/// updated as each runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub name: String,
    pub rows: Vec<ReportRow>,
    /// The selected row, which Show brings into a tab.
    pub selected: Option<usize>,
    pub run: Run,
}

/// A cell a spreadsheet will show as text: one that starts like a
/// formula (`=`, `+`, `-`, `@`, even after spaces) gets a leading `'`.
/// Quoting alone does not stop Excel from running `"=cmd|…"`, and the
/// values come from the servers' output.
fn neutral(text: &str) -> String {
    let t = text.trim();
    // A plain signed number (`-42`, `+3.5`) stays a number.
    let number = t.parse::<f64>().is_ok_and(f64::is_finite);
    // Full-width forms too: some locales' spreadsheets read them alike.
    let formula = [
        '=', '+', '-', '@', '\u{ff1d}', '\u{ff0b}', '\u{ff0d}', '\u{ff20}',
    ];
    if !number && t.starts_with(formula) {
        format!("'{text}")
    } else {
        text.to_owned()
    }
}

/// Quotes a CSV field when it needs it, after making it [`neutral`].
fn csv_field(text: &str) -> String {
    let text = neutral(&text.replace(['\r', '\n'], " "));
    if text.contains([',', '"', ';']) || text.starts_with(' ') {
        format!("\"{}\"", text.replace('"', "\"\""))
    } else {
        text
    }
}

impl Report {
    #[must_use]
    pub fn new(name: &str, rows: Vec<ReportRow>, run: Run) -> Self {
        Self {
            name: name.to_owned(),
            rows,
            selected: None,
            run,
        }
    }

    pub fn row_mut(&mut self, tab: u64) -> Option<&mut ReportRow> {
        self.rows.iter_mut().find(|r| r.tab == Some(tab))
    }

    /// Rows logging in or running.
    #[must_use]
    pub fn active(&self) -> usize {
        self.rows
            .iter()
            .filter(|r| matches!(r.state, RowState::Connecting | RowState::Running))
            .count()
    }

    /// Whether every row is over.
    #[must_use]
    pub fn over(&self) -> bool {
        self.rows.iter().all(|r| r.state.over())
    }

    /// Rows done, and rows failed or stopped.
    #[must_use]
    pub fn counts(&self) -> (usize, usize) {
        let done = self
            .rows
            .iter()
            .filter(|r| r.state == RowState::Done)
            .count();
        let bad = self
            .rows
            .iter()
            .filter(|r| matches!(r.state, RowState::Failed(_) | RowState::Stopped))
            .count();
        (done, bad)
    }

    /// The queued rows that may start now, marked as connecting.
    pub fn starting(&mut self, now: Instant) -> Vec<usize> {
        let parallel = self.run.parallel.clamp(1, MAX_PARALLEL);
        let mut free = parallel.saturating_sub(self.active());
        let mut out = Vec::new();
        for (i, r) in self.rows.iter_mut().enumerate() {
            if free == 0 {
                break;
            }
            if r.state == RowState::Queued {
                r.state = RowState::Connecting;
                r.started = Some(now);
                free -= 1;
                out.push(i);
            }
        }
        out
    }

    /// Rows past [`HOST_TIMEOUT`], now failed; their terminals.
    pub fn timed_out(&mut self, now: Instant) -> Vec<u64> {
        let mut out = Vec::new();
        for r in &mut self.rows {
            if matches!(r.state, RowState::Connecting | RowState::Running)
                && r.started
                    .is_some_and(|s| now.duration_since(s) >= HOST_TIMEOUT)
            {
                r.state = RowState::Failed(format!(
                    "took longer than {} minutes",
                    HOST_TIMEOUT.as_secs() / 60
                ));
                out.extend(r.tab);
            }
        }
        out
    }

    /// The next deadline of a running row.
    #[must_use]
    pub fn deadline(&self) -> Option<Instant> {
        self.rows
            .iter()
            .filter(|r| matches!(r.state, RowState::Connecting | RowState::Running))
            .filter_map(|r| r.started.map(|s| s + HOST_TIMEOUT))
            .min()
    }

    /// Stops the run: queued rows never start, running ones stop. The
    /// terminals of the rows that were running.
    pub fn cancel(&mut self) -> Vec<u64> {
        let mut out = Vec::new();
        for r in &mut self.rows {
            if !r.state.over() {
                if r.state != RowState::Queued {
                    out.extend(r.tab);
                }
                r.state = RowState::Stopped;
            }
        }
        out
    }

    /// Queues the failed and stopped rows again; the terminals they had.
    pub fn retry(&mut self) -> Vec<u64> {
        let mut out = Vec::new();
        for r in &mut self.rows {
            if matches!(r.state, RowState::Failed(_) | RowState::Stopped) {
                out.extend(r.tab.take());
                r.state = RowState::Queued;
                r.values.clear();
                r.started = None;
                r.password_given = false;
            }
        }
        out
    }

    fn width(&self) -> usize {
        self.rows.iter().map(|r| r.values.len()).max().unwrap_or(0)
    }

    /// The report as tab-separated text, for a spreadsheet.
    #[must_use]
    pub fn table(&self) -> String {
        let mut out = String::from("Host\tStatus");
        for i in 1..=self.width() {
            out.push_str(&format!("\tValue {i}"));
        }
        out.push_str("\r\n");
        let cell = |t: &str| neutral(&t.replace(['\t', '\r', '\n'], " "));
        for r in &self.rows {
            out.push_str(&format!("{}\t{}", cell(&r.label), cell(&r.state.label())));
            for v in &r.values {
                out.push('\t');
                out.push_str(&cell(v));
            }
            out.push_str("\r\n");
        }
        out
    }

    /// The report as CSV. Fields a spreadsheet would read as a formula
    /// start with `'`.
    #[must_use]
    pub fn csv(&self) -> String {
        let mut out = String::from("Host,Status");
        for i in 1..=self.width() {
            out.push_str(&format!(",Value {i}"));
        }
        out.push_str("\r\n");
        for r in &self.rows {
            out.push_str(&csv_field(&r.label));
            out.push(',');
            out.push_str(&csv_field(&r.state.label()));
            for v in &r.values {
                out.push(',');
                out.push_str(&csv_field(v));
            }
            out.push_str("\r\n");
        }
        out
    }

    /// A file name for the report's CSV: the script's name made safe,
    /// and `stamp`.
    #[must_use]
    pub fn csv_name(&self, stamp: &str) -> String {
        let name: String = self
            .name
            .chars()
            .map(|c| {
                if c.is_alphanumeric() || matches!(c, '-' | '_' | '.') {
                    c
                } else {
                    '-'
                }
            })
            .collect();
        let name = name.trim_matches(['-', '.']);
        let name = if name.is_empty() { "script" } else { name };
        format!("{name}-{stamp}.csv")
    }
}

/// A saved session the picker offers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PickHost {
    /// `Profile::id`.
    pub profile: String,
    pub name: String,
    /// Its folder (the session's group); empty: none.
    pub folder: String,
    /// `user@host`, shown beside the name.
    pub detail: String,
    pub picked: bool,
}

/// The page that picks the hosts to run a script on.
#[derive(Debug, Clone)]
pub struct Picker {
    pub snippet: feroshell_script::Snippet,
    pub args: Vec<(u8, String)>,
    pub hosts: Vec<PickHost>,
    pub filter: String,
    pub parallel: String,
    pub password: Password,
    pub error: Option<String>,
}

impl Picker {
    /// Hosts picked at first are the ones the script is kept to, when it
    /// is kept to some.
    #[must_use]
    pub fn new(
        snippet: feroshell_script::Snippet,
        args: Vec<(u8, String)>,
        mut hosts: Vec<PickHost>,
        parallel: usize,
    ) -> Self {
        // By folder (no folder last), then by name.
        hosts.sort_by(|a, b| {
            (
                a.folder.is_empty(),
                a.folder.to_lowercase(),
                a.name.to_lowercase(),
            )
                .cmp(&(
                    b.folder.is_empty(),
                    b.folder.to_lowercase(),
                    b.name.to_lowercase(),
                ))
        });
        Self {
            snippet,
            args,
            hosts,
            filter: String::new(),
            parallel: parallel.to_string(),
            password: Password::default(),
            error: None,
        }
    }

    /// Whether host `h` shows with the filter typed.
    #[must_use]
    pub fn shows(&self, h: &PickHost) -> bool {
        let hay = format!("{} {} {}", h.name, h.detail, h.folder).to_lowercase();
        self.filter
            .split_whitespace()
            .all(|w| hay.contains(&w.to_lowercase()))
    }

    /// The folders of the shown hosts, in order (`""`: no folder), each
    /// with its hosts' indices.
    #[must_use]
    pub fn folders(&self) -> Vec<(String, Vec<usize>)> {
        let mut out: Vec<(String, Vec<usize>)> = Vec::new();
        for (i, h) in self.hosts.iter().enumerate() {
            if !self.shows(h) {
                continue;
            }
            match out.iter_mut().find(|(f, _)| *f == h.folder) {
                Some((_, list)) => list.push(i),
                None => out.push((h.folder.clone(), vec![i])),
            }
        }
        out
    }

    #[must_use]
    pub fn picked(&self) -> usize {
        self.hosts.iter().filter(|h| h.picked).count()
    }

    /// Picks all of `members`, or drops them all when all are picked.
    pub fn toggle_all(&mut self, members: &[usize]) {
        let all = members
            .iter()
            .all(|&i| self.hosts.get(i).is_some_and(|h| h.picked));
        for &i in members {
            if let Some(h) = self.hosts.get_mut(i) {
                h.picked = !all;
            }
        }
        self.error = None;
    }

    /// The sessions to run on (`Profile::id`s) and the number at once,
    /// or why not.
    pub fn start(&mut self) -> Option<(Vec<String>, usize)> {
        let parallel = match self.parallel.trim().parse::<usize>() {
            Ok(n) if (1..=MAX_PARALLEL).contains(&n) => n,
            _ => {
                self.error = Some(format!("At once takes 1 to {MAX_PARALLEL} hosts."));
                return None;
            }
        };
        let hosts: Vec<String> = self
            .hosts
            .iter()
            .filter(|h| h.picked)
            .map(|h| h.profile.clone())
            .collect();
        if hosts.is_empty() {
            self.error = Some("Pick at least one host.".into());
            return None;
        }
        Some((hosts, parallel))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn run(parallel: usize) -> Run {
        Run {
            snippet: feroshell_script::Snippet::default(),
            args: Vec::new(),
            parallel,
            password: None,
        }
    }

    fn queued(n: usize) -> Vec<ReportRow> {
        (0..n)
            .map(|i| ReportRow::new(&format!("p{i}"), &format!("sw{i}")))
            .collect()
    }

    #[test]
    fn hosts_start_a_few_at_a_time() {
        let now = Instant::now();
        let mut r = Report::new("Version", queued(5), run(2));
        assert_eq!(r.starting(now), [0, 1]);
        assert!(r.starting(now).is_empty(), "both slots are taken");
        r.rows[0].tab = Some(10);
        r.rows[0].state = RowState::Done;
        assert_eq!(r.starting(now), [2]);
        r.rows[1].state = RowState::Failed("no".into());
        r.rows[2].state = RowState::Running;
        assert_eq!(r.starting(now), [3]);
        assert!(!r.over());
        assert_eq!(r.counts(), (1, 1));
    }

    #[test]
    fn slow_hosts_time_out_and_runs_cancel_and_retry() {
        let now = Instant::now();
        let mut r = Report::new("Version", queued(3), run(2));
        r.starting(now);
        r.rows[0].tab = Some(1);
        r.rows[1].tab = Some(2);
        assert_eq!(r.deadline(), Some(now + HOST_TIMEOUT));
        assert!(r.timed_out(now + HOST_TIMEOUT / 2).is_empty());
        r.rows[1].state = RowState::Done;
        assert_eq!(r.timed_out(now + HOST_TIMEOUT), [1]);
        assert!(matches!(&r.rows[0].state, RowState::Failed(w) if w.contains("2 minutes")));
        r.starting(now + HOST_TIMEOUT);
        r.rows[2].tab = Some(3);
        assert_eq!(r.cancel(), [3]);
        assert!(r.over());
        assert_eq!(r.retry(), [1, 3], "done rows stay as they are");
        assert_eq!(r.rows[1].state, RowState::Done);
        assert_eq!(r.rows[0].state, RowState::Queued);
        assert_eq!(r.rows[0].tab, None);
    }

    #[test]
    fn signed_numbers_stay_numbers() {
        assert_eq!(neutral("-42"), "-42");
        assert_eq!(neutral(" +3.5"), " +3.5");
        assert_eq!(neutral("-2+3"), "'-2+3");
        assert_eq!(neutral("@SUM(A1)"), "'@SUM(A1)");
        assert_eq!(neutral("\u{ff1d}1+1"), "'\u{ff1d}1+1");
    }

    #[test]
    fn reports_export_as_table_and_csv() {
        let mut rows = queued(2);
        rows[0].state = RowState::Done;
        rows[0].values = vec!["15.2(4)E10".into(), "a,b".into()];
        rows[1].state = RowState::Failed("asked for a password".into());
        rows[1].label = "=cmd|' /C calc'!A0".into();
        let r = Report::new("Version", rows, run(4));
        assert_eq!(
            r.table(),
            "Host\tStatus\tValue 1\tValue 2\r\nsw0\tdone\t15.2(4)E10\ta,b\r\n\
             '=cmd|' /C calc'!A0\tfailed: asked for a password\r\n"
        );
        assert_eq!(
            r.csv(),
            "Host,Status,Value 1,Value 2\r\nsw0,done,15.2(4)E10,\"a,b\"\r\n\
             '=cmd|' /C calc'!A0,failed: asked for a password\r\n"
        );
        assert_eq!(r.csv_name("20261203-2200"), "Version-20261203-2200.csv");
        let odd = Report::new("Disk use / all", Vec::new(), run(1));
        assert_eq!(odd.csv_name("x"), "Disk-use---all-x.csv");
    }

    fn host(name: &str, folder: &str, picked: bool) -> PickHost {
        PickHost {
            profile: format!("id-{name}"),
            name: name.into(),
            folder: folder.into(),
            detail: format!("admin@{name}.lab"),
            picked,
        }
    }

    #[test]
    fn the_picker_groups_by_folder_and_picks_whole_folders() {
        let mut p = Picker::new(
            feroshell_script::Snippet::default(),
            Vec::new(),
            vec![
                host("web", "", false),
                host("sw2", "Network", false),
                host("sw1", "Network", true),
            ],
            4,
        );
        let folders = p.folders();
        assert_eq!(folders.len(), 2);
        assert_eq!(folders[0].0, "Network");
        assert_eq!(p.hosts[folders[0].1[0]].name, "sw1");
        assert_eq!(folders[1].0, "");
        let net = folders[0].1.clone();
        p.toggle_all(&net);
        assert_eq!(p.picked(), 2, "the folder: all of it");
        p.toggle_all(&net);
        assert_eq!(p.picked(), 0);
        p.hosts[2].picked = true;
        p.filter = "SW2".into();
        assert_eq!(p.folders().len(), 1);
        p.parallel = "0".into();
        assert_eq!(p.start(), None);
        p.parallel = "8".into();
        let (hosts, n) = p.start().unwrap();
        assert_eq!((hosts, n), (vec!["id-web".to_owned()], 8));
        for h in &mut p.hosts {
            h.picked = false;
        }
        assert_eq!(p.start(), None);
        assert!(p.error.as_deref().unwrap().contains("Pick at least one"));
    }
}
