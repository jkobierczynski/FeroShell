// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! The connection log, as in FeroSSH: one entry for each thing that
//! happened to a connection, as it happened. Connected, disconnected,
//! lost (and reconnecting), or failed, with when, to what, through which
//! jump hosts, with which host key, and why it ended.
//!
//! Kept per computer in `connections.log` (see
//! [`feroshell_platform::Paths::connection_log`]), one line per entry,
//! oldest first, fields apart by tabs, in FeroSSH's format:
//!
//! ```text
//! # FeroShell connection log
//! 1763650000\tconnected\tssh\tweb01\troot@web01.example:22\tbastion\tED25519 SHA256:abc...\t
//! 1763650900\tdisconnected\tssh\tweb01\troot@web01.example:22\tbastion\tED25519 SHA256:abc...\tUp 15 min. The shell exited.
//! ```
//!
//! The details may come from the server (a disconnect reason), which is
//! not trusted: every field is cleaned ([`clean`]) before it is kept.

use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};

/// Most entries kept; the oldest go first.
pub const MAX_ENTRIES: usize = 20_000;

/// Longest field kept, in characters.
const MAX_FIELD: usize = 500;

/// The first line of the file.
const HEADER: &str = "# FeroShell connection log";

/// What happened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// The login went through.
    Connected,
    /// A connection that was up ended: closed in FeroShell, the shell
    /// exited, or the server closed it.
    Disconnected,
    /// A connection that was up dropped; FeroShell may try again.
    Lost,
    /// No login: the host could not be reached, refused, the login was
    /// turned down or given up.
    Failed,
}

impl Kind {
    /// Every kind.
    pub const ALL: [Kind; 4] = [
        Kind::Connected,
        Kind::Disconnected,
        Kind::Lost,
        Kind::Failed,
    ];

    /// The word in the file.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Kind::Connected => "connected",
            Kind::Disconnected => "disconnected",
            Kind::Lost => "lost",
            Kind::Failed => "failed",
        }
    }

    /// The word on screen.
    #[must_use]
    pub fn title(self) -> &'static str {
        match self {
            Kind::Connected => "Connected",
            Kind::Disconnected => "Disconnected",
            Kind::Lost => "Lost",
            Kind::Failed => "Failed",
        }
    }

    fn parse(word: &str) -> Option<Kind> {
        // FeroSSH's "opened" (a desktop program started) has no place
        // here; such lines are skipped.
        Kind::ALL.into_iter().find(|k| k.word() == word)
    }
}

/// One thing that happened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Seconds since 1970.
    pub time: u64,
    /// What happened.
    pub kind: Kind,
    /// `ssh`.
    pub protocol: String,
    /// The connection's name.
    pub name: String,
    /// `user@host:port` as connected to.
    pub address: String,
    /// The jump hosts (or proxy) gone through, first first, `a > b`;
    /// empty when none.
    pub via: String,
    /// The host key's type and SHA-256 fingerprint, or the host
    /// certificate's CA and key ID; empty before the key exchange.
    pub host_key: String,
    /// Why it ended, how long it was up.
    pub details: String,
    /// What to open to connect again: the saved session's id; empty when
    /// `name` is that (a host from `~/.ssh/config`). A ninth field,
    /// written only when set, as FeroSSH does.
    pub target: String,
}

impl Entry {
    /// The entry with every field cleaned, as it is kept.
    #[must_use]
    pub fn cleaned(&self) -> Entry {
        Entry {
            time: self.time,
            kind: self.kind,
            protocol: clean(&self.protocol),
            name: clean(&self.name),
            address: clean(&self.address),
            via: clean(&self.via),
            host_key: clean(&self.host_key),
            details: clean(&self.details),
            target: clean(&self.target),
        }
    }

    /// The entry's line in the file (no line end).
    #[must_use]
    pub fn line(&self) -> String {
        let e = self.cleaned();
        let mut out = format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            e.time,
            e.kind.word(),
            e.protocol,
            e.name,
            e.address,
            e.via,
            e.host_key,
            e.details
        );
        if !e.target.is_empty() {
            out.push('\t');
            out.push_str(&e.target);
        }
        out
    }

    fn parse(line: &str) -> Option<Entry> {
        let mut f = line.split('\t');
        let time = f.next()?.trim().parse().ok().filter(|t| *t > 0)?;
        let kind = Kind::parse(f.next()?.trim())?;
        let mut next = || clean(f.next().unwrap_or_default());
        Some(Entry {
            time,
            kind,
            protocol: next(),
            name: next(),
            address: next(),
            via: next(),
            host_key: next(),
            details: next(),
            target: next(),
        })
    }
}

/// One line of text: control and bidirectional characters become spaces,
/// runs of spaces one, no space at either end, at most [`MAX_FIELD`]
/// characters. Cleaning what was cleaned changes nothing.
#[must_use]
pub fn clean(text: &str) -> String {
    let mut out = String::new();
    let mut len = 0;
    let mut space = false;
    for c in text.chars() {
        let c = if c.is_control() || is_bidi_control(c) {
            ' '
        } else {
            c
        };
        if c == ' ' {
            space = len > 0;
            continue;
        }
        // A space only with room for what follows it.
        if space {
            if len + 1 >= MAX_FIELD {
                break;
            }
            out.push(' ');
            len += 1;
            space = false;
        } else if len >= MAX_FIELD {
            break;
        }
        out.push(c);
        len += 1;
    }
    out
}

/// Characters that reorder text on screen (Trojan Source).
fn is_bidi_control(c: char) -> bool {
    matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// Every entry, oldest first.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Log {
    entries: Vec<Entry>,
}

impl Log {
    /// Reads `connections.log`; lines it does not understand are skipped.
    #[must_use]
    pub fn parse(text: &str) -> Self {
        let mut entries: Vec<Entry> = text
            .lines()
            .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
            .filter_map(Entry::parse)
            .collect();
        // Stable: entries of the same second keep their order.
        entries.sort_by_key(|e| e.time);
        let mut log = Log { entries };
        log.trim();
        log
    }

    /// The file's text.
    #[must_use]
    pub fn to_text(&self) -> String {
        let mut out = format!("{HEADER}\n");
        for e in &self.entries {
            let _ = writeln!(out, "{}", e.line());
        }
        out
    }

    /// The entries, oldest first.
    #[must_use]
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// How many entries there are.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Adds `entry` (cleaned) at its time.
    pub fn push(&mut self, entry: &Entry) {
        let e = entry.cleaned();
        let at = self.entries.partition_point(|x| x.time <= e.time);
        self.entries.insert(at, e);
        self.trim();
    }

    /// Removes the entries equal to those in `gone` (one each), and says
    /// how many went.
    pub fn remove(&mut self, gone: &[Entry]) -> usize {
        let mut n = 0;
        for g in gone {
            let g = g.cleaned();
            if let Some(i) = self.entries.iter().position(|e| *e == g) {
                self.entries.remove(i);
                n += 1;
            }
        }
        n
    }

    /// Keeps the log to [`MAX_ENTRIES`], the newest.
    fn trim(&mut self) {
        if self.entries.len() > MAX_ENTRIES {
            let extra = self.entries.len() - MAX_ENTRIES;
            self.entries.drain(..extra);
        }
    }
}

/// `secs` as a length of time: `45 s`, `12 min`, `3 h 05 min`, `2 d 4 h`.
#[must_use]
pub fn duration(secs: u64) -> String {
    match secs {
        0..60 => format!("{secs} s"),
        60..3600 => format!("{} min", secs / 60),
        3600..86_400 => format!("{} h {:02} min", secs / 3600, secs / 60 % 60),
        _ => format!("{} d {} h", secs / 86_400, secs / 3600 % 24),
    }
}

/// Seconds since 1970, now.
#[must_use]
pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// What a session showed as it ended, as one plain sentence for the log:
/// colour codes, brackets and the reconnect hint go, and it ends with a
/// full stop.
#[must_use]
pub fn reason(shown: &str) -> String {
    let mut plain = String::new();
    let mut chars = shown.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            // CSI: ESC [ ... final byte.
            if chars.peek() == Some(&'[') {
                chars.next();
                for c in chars.by_ref() {
                    if ('@'..='~').contains(&c) {
                        break;
                    }
                }
            }
            continue;
        }
        plain.push(if c.is_control() { ' ' } else { c });
    }
    let text = plain
        .replace("Press Enter to reconnect.", "")
        .replace(['[', ']'], "");
    let mut out = clean(text.trim());
    if let Some(first) = out.chars().next()
        && first.is_lowercase()
    {
        out = first.to_uppercase().chain(out.chars().skip(1)).collect();
    }
    if !out.is_empty() && !out.ends_with(['.', '!', '?']) {
        out.push('.');
    }
    out
}

/// The connection log file: the entries as read, and adding to it.
#[derive(Debug)]
pub struct Store {
    path: PathBuf,
    /// The master password vault, which seals the log while it is set.
    persist: Option<std::sync::Arc<crate::vault::Persist>>,
    log: Log,
    /// Why the file could not be read or written last, if it could not.
    pub error: Option<String>,
}

impl Store {
    /// The log at `path` (empty if there is none yet).
    #[cfg(test)]
    #[must_use]
    pub fn open(path: PathBuf) -> Self {
        let mut s = Store {
            path,
            persist: None,
            log: Log::default(),
            error: None,
        };
        s.reload();
        s
    }

    /// The log through `persist`: sealed while a master password is set.
    #[must_use]
    pub fn persisted(persist: std::sync::Arc<crate::vault::Persist>) -> Self {
        let mut s = Store {
            path: persist.paths().connection_log.clone(),
            persist: Some(persist),
            log: Log::default(),
            error: None,
        };
        s.reload();
        s
    }

    /// The vault, while one is set.
    fn sealed(&self) -> Option<&crate::vault::Persist> {
        self.persist.as_deref().filter(|p| p.is_vault())
    }

    /// Where the file is.
    #[must_use]
    pub fn path(&self) -> PathBuf {
        match self.sealed() {
            Some(p) => p.log_path(),
            None => self.path.clone(),
        }
    }

    /// The entries, oldest first.
    #[must_use]
    pub fn log(&self) -> &Log {
        &self.log
    }

    /// Read the file again.
    pub fn reload(&mut self) {
        if let Some(p) = self.sealed() {
            match p.read_log() {
                Ok(t) => {
                    self.log = t.as_deref().map(Log::parse).unwrap_or_default();
                    self.error = None;
                }
                Err(e) => self.error = Some(format!("{}: {e}", p.log_path().display())),
            }
            return;
        }
        match std::fs::read_to_string(&self.path) {
            Ok(text) => {
                self.log = Log::parse(&text);
                self.error = None;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                self.log = Log::default();
                self.error = None;
            }
            Err(e) => self.error = Some(format!("{}: {e}", self.path.display())),
        }
    }

    /// Add `entry`: to the file at its end, and to the log in memory.
    pub fn add(&mut self, entry: &Entry) {
        if self.sealed().is_some() {
            // Sealed, the file is written whole: what other windows added
            // since is read first.
            self.reload();
            self.log.push(entry);
            let r = self.rewrite();
            self.error = r.err().map(|e| format!("{}: {e}", self.path().display()));
            return;
        }
        self.log.push(entry);
        // An append is one write of one line; the file is written whole
        // only when it has grown well past its limit.
        let r = if self.log.len() >= MAX_ENTRIES {
            self.rewrite()
        } else {
            append(&self.path, &entry.line())
        };
        self.error = r.err().map(|e| format!("{}: {e}", self.path.display()));
    }

    /// Remove `gone` from the log and the file; how many went.
    ///
    /// # Errors
    /// The file could not be written (the log in memory is then read
    /// again from it).
    pub fn remove(&mut self, gone: &[Entry]) -> std::io::Result<usize> {
        let n = self.log.remove(gone);
        if let Err(e) = self.rewrite() {
            self.reload();
            return Err(e);
        }
        Ok(n)
    }

    fn rewrite(&self) -> std::io::Result<()> {
        if let Some(p) = self.sealed()
            && p.write_sealed_log(&self.log.to_text())?
        {
            return Ok(());
        }
        feroshell_platform::write_file_atomic(&self.path, self.log.to_text().as_bytes())?;
        private(&self.path)
    }
}

/// Append `line` to the log at `path`, starting the file with its header.
fn append(path: &Path, line: &str) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut o = std::fs::OpenOptions::new();
    o.create(true).append(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let mut f = o.open(path)?;
    let mut text = String::new();
    if f.metadata()?.len() == 0 {
        text.push_str(HEADER);
        text.push('\n');
    }
    text.push_str(line);
    text.push('\n');
    f.write_all(text.as_bytes())
}

/// Only the user may read the log (where the OS has such permissions).
fn private(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// What a column shows (FeroSSH's columns, in its order).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Column {
    /// When.
    Time,
    /// Connected, Disconnected, Lost, Failed.
    Event,
    /// The connection's name.
    Connection,
    /// `user@host:port`.
    Address,
    /// `ssh`.
    Type,
    /// Jump hosts or proxy.
    Via,
    /// Host key fingerprint.
    HostKey,
    /// Why it ended, how long it was up.
    Details,
}

impl Column {
    /// In the list's order.
    pub const ALL: [Self; 8] = [
        Self::Time,
        Self::Event,
        Self::Connection,
        Self::Address,
        Self::Type,
        Self::Via,
        Self::HostKey,
        Self::Details,
    ];

    /// The column's width in the list, in points (FeroSSH's).
    #[must_use]
    pub fn width(self) -> f32 {
        match self {
            Self::Time => 150.0,
            Self::Event => 105.0,
            Self::Connection => 150.0,
            Self::Address => 200.0,
            Self::Type => 50.0,
            Self::Via => 140.0,
            Self::HostKey => 250.0,
            Self::Details => 380.0,
        }
    }

    /// The column's heading.
    #[must_use]
    pub fn title(self) -> &'static str {
        match self {
            Self::Time => "Time",
            Self::Event => "Event",
            Self::Connection => "Connection",
            Self::Address => "Address",
            Self::Type => "Type",
            Self::Via => "Via",
            Self::HostKey => "Host key",
            Self::Details => "Details",
        }
    }
}

/// What `column` shows for `e`, with times as `when` writes them.
pub fn text(e: &Entry, column: Column, when: impl Fn(u64) -> String) -> String {
    match column {
        Column::Time => when(e.time),
        Column::Event => e.kind.title().to_owned(),
        Column::Connection => e.name.clone(),
        Column::Address => e.address.clone(),
        Column::Type => e.protocol.clone(),
        Column::Via => e.via.clone(),
        Column::HostKey => e.host_key.clone(),
        Column::Details => e.details.clone(),
    }
}

/// `time` as local date and time, `2026-11-30 14:05:09`.
#[must_use]
pub fn local_time(time: u64) -> String {
    let Ok(t) = jiff::Timestamp::from_second(i64::try_from(time).unwrap_or(i64::MAX)) else {
        return time.to_string();
    };
    t.to_zoned_datetime(jiff::tz::TimeZone::system())
        .strftime("%Y-%m-%d %H:%M:%S")
        .to_string()
}

/// `time` in UTC, ISO 8601: `2026-11-30T13:05:09Z`.
#[must_use]
pub fn iso_utc(time: u64) -> String {
    jiff::Timestamp::from_second(i64::try_from(time).unwrap_or(i64::MAX))
        .map_or_else(|_| time.to_string(), |t| t.to_string())
}

/// The search's words: plain words must each be in some field, `-word`
/// in none; `"two words"` is one word. Case does not matter.
fn words(query: &str) -> Vec<(bool, String)> {
    let mut out = Vec::new();
    let mut rest = query.trim();
    while !rest.is_empty() {
        let (not, after) = match rest.strip_prefix('-') {
            Some(a) if !a.is_empty() && !a.starts_with(' ') => (true, a),
            _ => (false, rest),
        };
        let (word, after) = if let Some(q) = after.strip_prefix('"') {
            match q.find('"') {
                Some(end) => (q.get(..end).unwrap_or(q), q.get(end + 1..).unwrap_or("")),
                None => (q, ""),
            }
        } else {
            match after.find(' ') {
                Some(end) => (
                    after.get(..end).unwrap_or(after),
                    after.get(end..).unwrap_or(""),
                ),
                None => (after, ""),
            }
        };
        if !word.is_empty() {
            out.push((not, word.to_lowercase()));
        }
        rest = after.trim_start();
    }
    out
}

/// The entries matching `query` (see [`words`]), in their order; times
/// are searched as `when` writes them.
pub fn filter<'a>(
    entries: &'a [Entry],
    query: &str,
    when: impl Fn(u64) -> String,
) -> Vec<&'a Entry> {
    let words = words(query);
    entries
        .iter()
        .filter(|e| {
            let all = Column::ALL
                .iter()
                .map(|&c| text(e, c, &when).to_lowercase())
                .collect::<Vec<_>>()
                .join("\t");
            words
                .iter()
                .all(|(not, w)| all.contains(w.as_str()) != *not)
        })
        .collect()
}

/// Sorts `rows` (oldest first, as kept) by `column`; ties newest first,
/// also within one second, except when sorting oldest first by time.
pub fn sort(rows: &mut [&Entry], column: Column, descending: bool) {
    // The sort is stable: rows in newest-first order keep that order on
    // a tie.
    if !(column == Column::Time && !descending) {
        rows.reverse();
    }
    rows.sort_by(|a, b| {
        let o = match column {
            Column::Time => a.time.cmp(&b.time),
            _ => text(a, column, |_| String::new())
                .to_lowercase()
                .cmp(&text(b, column, |_| String::new()).to_lowercase()),
        };
        let o = if descending { o.reverse() } else { o };
        match column {
            Column::Time => o,
            _ => o.then_with(|| b.time.cmp(&a.time)),
        }
    });
}

/// How the page says what it shows: "12 of 40 entries; 3 failed."
#[must_use]
pub fn summary(shown: &[&Entry], all: usize) -> String {
    let plural = |n: usize| if n == 1 { "entry" } else { "entries" };
    let mut out = if shown.len() == all {
        format!("{all} {}", plural(all))
    } else {
        format!("{} of {all} {}", shown.len(), plural(all))
    };
    let failed = shown.iter().filter(|e| e.kind == Kind::Failed).count();
    if failed > 0 {
        let _ = write!(out, "; {failed} failed");
    }
    out.push('.');
    out
}

/// A CSV field: quoted when needed, and with a `'` before what a
/// spreadsheet would read as a formula (details come from servers).
fn csv_field(s: &str) -> String {
    let s = if s.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{s}")
    } else {
        s.to_owned()
    };
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

/// The rows as CSV, in their order, times in UTC.
#[must_use]
pub fn csv(rows: &[&Entry]) -> String {
    let mut out = Column::ALL
        .iter()
        .map(|c| c.title())
        .collect::<Vec<_>>()
        .join(",");
    out.push_str("\r\n");
    for e in rows {
        let line: Vec<String> = Column::ALL
            .iter()
            .map(|&c| csv_field(&text(e, c, iso_utc)))
            .collect();
        out.push_str(&line.join(","));
        out.push_str("\r\n");
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn entry(time: u64, kind: Kind, name: &str, details: &str) -> Entry {
        Entry {
            time,
            kind,
            protocol: "ssh".into(),
            name: name.into(),
            address: format!("root@{name}.example:22"),
            via: String::new(),
            host_key: "ED25519 SHA256:abc".into(),
            details: details.into(),
            target: String::new(),
        }
    }

    #[test]
    fn lines_read_back_and_feross_lines_are_understood() {
        let mut e = entry(
            1_763_650_900,
            Kind::Disconnected,
            "web",
            "Up 15 min. The shell exited.",
        );
        e.via = "bastion".into();
        e.target = "p-123".into();
        assert_eq!(Entry::parse(&e.line()).unwrap(), e);
        // A FeroSSH line, eight fields, and one of a kind not kept here.
        let text = "# FeroSSH connection log\n\
            1763650000\tconnected\tssh\tweb01\troot@web01.example:22\tbastion\tSHA256:abc\t\n\
            1763650100\topened\trdp\tdesk\tdesk:3389\t\t\tRemote Desktop Connection started.\n\
            garbage\n";
        let log = Log::parse(text);
        assert_eq!(log.len(), 1);
        assert_eq!(log.entries()[0].name, "web01");
        assert_eq!(log.entries()[0].target, "");
    }

    #[test]
    fn fields_are_cleaned_of_tabs_lines_and_controls() {
        let mut e = entry(
            5,
            Kind::Failed,
            "a\tb",
            "line one\nline two\x1b[31m \u{202e}x",
        );
        e.details.push_str(&"y".repeat(2000));
        let line = e.line();
        assert_eq!(line.matches('\t').count(), 7, "{line}");
        assert!(!line.contains('\n') && !line.contains('\x1b') && !line.contains('\u{202e}'));
        let back = Entry::parse(&line).unwrap();
        assert_eq!(back.name, "a b");
        assert!(back.details.chars().count() <= MAX_FIELD);
        assert_eq!(clean(&back.details), back.details);
    }

    #[test]
    fn entries_stay_in_time_order_and_are_capped() {
        let mut log = Log::default();
        log.push(&entry(20, Kind::Connected, "b", ""));
        log.push(&entry(10, Kind::Connected, "a", ""));
        log.push(&entry(20, Kind::Lost, "c", ""));
        let names: Vec<&str> = log.entries().iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["a", "b", "c"]);
        let mut text = String::new();
        for t in 1..=(MAX_ENTRIES as u64 + 5) {
            text.push_str(&entry(t, Kind::Connected, "x", "").line());
            text.push('\n');
        }
        let log = Log::parse(&text);
        assert_eq!(log.len(), MAX_ENTRIES);
        assert_eq!(log.entries()[0].time, 6, "the oldest went");
    }

    #[test]
    fn reasons_are_plain_sentences() {
        assert_eq!(
            reason(
                "\x1b[31m[connection lost: keepalive unanswered]\x1b[0m Press Enter to reconnect."
            ),
            "Connection lost: keepalive unanswered."
        );
        assert_eq!(reason("The shell exited."), "The shell exited.");
        assert_eq!(reason("  "), "");
    }

    #[test]
    fn durations() {
        assert_eq!(duration(45), "45 s");
        assert_eq!(duration(12 * 60 + 5), "12 min");
        assert_eq!(duration(3 * 3600 + 5 * 60), "3 h 05 min");
        assert_eq!(duration(2 * 86_400 + 4 * 3600), "2 d 4 h");
    }

    #[test]
    fn searches_words_quotes_and_exclusions() {
        let all = vec![
            entry(1_763_650_000, Kind::Connected, "web", ""),
            entry(1_763_650_100, Kind::Failed, "db", "Connection refused"),
            entry(
                1_763_650_200,
                Kind::Disconnected,
                "web",
                "Up 3 min. The shell exited.",
            ),
        ];
        let n = |q: &str| filter(&all, q, iso_utc).len();
        assert_eq!(n(""), 3);
        assert_eq!(n("web"), 2);
        assert_eq!(n("WEB -disconnected"), 1);
        assert_eq!(n("\"connection refused\""), 1);
        assert_eq!(n("failed"), 1);
        assert_eq!(n("2025-11-20"), 3, "times are searched as shown");
        assert_eq!(
            summary(&filter(&all, "", iso_utc), 3),
            "3 entries; 1 failed."
        );
        assert_eq!(summary(&filter(&all, "web", iso_utc), 3), "2 of 3 entries.");
    }

    #[test]
    fn sorts_by_any_column_newest_first_on_ties() {
        let all = [
            entry(10, Kind::Connected, "b", ""),
            entry(20, Kind::Failed, "a", ""),
            entry(30, Kind::Connected, "a", ""),
        ];
        let mut rows: Vec<&Entry> = all.iter().collect();
        sort(&mut rows, Column::Time, true);
        assert_eq!(
            rows.iter().map(|e| e.time).collect::<Vec<_>>(),
            [30, 20, 10]
        );
        sort(&mut rows, Column::Time, false);
        assert_eq!(
            rows.iter().map(|e| e.time).collect::<Vec<_>>(),
            [10, 20, 30]
        );
        sort(&mut rows, Column::Connection, false);
        assert_eq!(
            rows.iter().map(|e| e.time).collect::<Vec<_>>(),
            [30, 20, 10]
        );
        sort(&mut rows, Column::Event, true);
        assert_eq!(
            rows.iter().map(|e| e.time).collect::<Vec<_>>(),
            [20, 30, 10]
        );
    }

    #[test]
    fn csv_quotes_and_defuses_formulas() {
        let e = entry(
            1_763_650_000,
            Kind::Failed,
            "web",
            "=cmd|' /c calc'!A1, \"x\"",
        );
        let text = csv(&[&e]);
        let mut lines = text.lines();
        assert_eq!(
            lines.next().unwrap(),
            "Time,Event,Connection,Address,Type,Via,Host key,Details"
        );
        assert_eq!(
            lines.next().unwrap(),
            "2025-11-20T14:46:40Z,Failed,web,root@web.example:22,ssh,,ED25519 SHA256:abc,\"'=cmd|' /c calc'!A1, \"\"x\"\"\""
        );
    }

    #[test]
    fn the_store_appends_reloads_and_removes() {
        let dir = std::env::temp_dir().join(format!("feroshell-connlog-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("connections.log");
        let mut s = Store::open(path.clone());
        assert!(s.log().len() == 0 && s.error.is_none());
        let a = entry(10, Kind::Connected, "a", "");
        let b = entry(20, Kind::Lost, "a", "Up 10 s. Connection lost.");
        s.add(&a);
        s.add(&b);
        assert!(s.error.is_none(), "{:?}", s.error);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.starts_with(HEADER), "{text}");
        assert_eq!(Store::open(path.clone()).log().len(), 2);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert_eq!(s.remove(&[a]).unwrap(), 1);
        let again = Store::open(path);
        assert_eq!(again.log().entries(), [b]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
