// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 FeroShell contributors

//! Session › Coding agents › Show what changed here (FeroSSH's): a tab
//! with the changes in the git repository a pane is in, old and new side
//! by side ([`crate::diff`]). git runs on an exec channel of the pane's
//! connection; the tab is a terminal FeroShell writes the laid-out diff
//! into, at its width, and its keys stay here: r looks again, n and p go
//! from file to file, the arrows, PgUp/PgDn (Space, b) and Home/End
//! scroll.

use std::sync::mpsc;

use super::{App, Tab};
use crate::session::{SessionHandle, Status, TextKeys};
use eframe::egui;

/// Rows a diff tab keeps beyond [`crate::diff::MAX_ROWS`] (its notes).
const SPARE_ROWS: usize = 1000;
/// Of git's standard error, the end is enough to say what went wrong.
const ERR: usize = 4096;

/// What a git run gave.
#[derive(Debug, Default)]
struct Ran {
    out: Vec<u8>,
    err: Vec<u8>,
    status: Option<u32>,
    /// There was more than [`crate::diff::KEEP`]: only part shows.
    partial: bool,
    /// It ended before git did: why.
    interrupted: Option<String>,
}

/// A finished git run, as shown.
#[derive(Debug)]
struct Shown {
    outcome: crate::diff::Outcome,
    ran: Ran,
}

/// The diff tab's own state ([`Tab::diff`]).
#[derive(Debug)]
pub(super) struct DiffTab {
    keys: TextKeys,
    /// The tab it was opened from: r runs git on its connection, as it is
    /// then (after a reconnect too).
    from: u64,
    /// Its host, for the messages.
    label: String,
    /// The folder asked about, as the pane gave it.
    dir: Vec<u8>,
    /// The tmux pane it was asked from, whose folder tmux knows.
    pane: Option<String>,
    /// git running.
    job: Option<mpsc::Receiver<Ran>>,
    shown: Option<Shown>,
    /// The line each file's heading is on, as last laid out.
    files: Vec<usize>,
    /// The width last laid out at.
    cols: usize,
}

/// Runs the diff script on `exec` with `input`.
async fn run(exec: crate::session::ExecOpener, input: Vec<u8>) -> Ran {
    use fero_core::ssh::ChannelEvent;
    let command = String::from_utf8_lossy(&crate::diff::command()).into_owned();
    let ch = match exec.open(command).await {
        Ok(Ok(ch)) => ch,
        Ok(Err(e)) => {
            return Ran {
                interrupted: Some(e),
                ..Ran::default()
            };
        }
        Err(_) => {
            return Ran {
                interrupted: Some("the session ended".into()),
                ..Ran::default()
            };
        }
    };
    let (mut reader, writer) = ch.split();
    let mut ran = Ran::default();
    if let Err(e) = writer.write(&input).await {
        ran.interrupted = Some(e.to_string());
        return ran;
    }
    writer.eof();
    while let Some(ev) = reader.next_event().await {
        match ev {
            ChannelEvent::Data(d) => {
                let room = crate::diff::KEEP.saturating_sub(ran.out.len());
                if d.len() > room {
                    ran.out.extend_from_slice(&d[..room]);
                    ran.partial = true;
                    break;
                }
                ran.out.extend_from_slice(&d);
            }
            ChannelEvent::ExtendedData { data, .. } => {
                ran.err.extend_from_slice(&data);
                if ran.err.len() > ERR {
                    let cut = ran.err.len() - ERR;
                    ran.err.drain(..cut);
                }
            }
            ChannelEvent::ExitStatus(c) => ran.status = Some(c),
            ChannelEvent::ExitSignal { signal, .. } => {
                ran.interrupted = Some(format!("git was stopped by signal {signal}"));
            }
            _ => {}
        }
    }
    // git's exit status comes before the channel closes when it ran to
    // its end.
    if ran.status.is_none() && !ran.partial && ran.interrupted.is_none() {
        ran.interrupted = Some("the connection ended".into());
    }
    let _ = writer.close().await;
    ran
}

impl DiffTab {
    /// The status line: the folder and host, and the keys or that git
    /// runs.
    fn status(&self) -> String {
        let dir = crate::diff::clean(&String::from_utf8_lossy(&self.dir));
        let label = crate::diff::clean(&self.label);
        if self.job.is_some() {
            format!("{dir} on {label} · asking git…")
        } else {
            format!(
                "{dir} on {label} · r looks again, n/p next/previous file, arrows/PgUp/PgDn scroll"
            )
        }
    }
}

impl App {
    /// Session › Coding agents › Show what changed here, from tab `id`:
    /// a tmux pane's folder comes from tmux, another pane's from its shell
    /// (OSC 7 or the prompt).
    pub(super) fn show_changes(&mut self, ctx: &egui::Context, id: u64) {
        let Some(i) = self.tab_index(id) else {
            return;
        };
        let t = &self.tabs[i];
        if t.local() || !t.profile.kind.is_ssh() {
            self.toast("Show what changed here works in a pane logged in to a host over SSH");
            return;
        }
        if !matches!(t.session.status(), Status::Connected(_)) {
            self.toast("That pane is not connected");
            return;
        }
        let pane = t
            .session
            .tmux_pane_link()
            .or(t.tmux_focus().map(|(_, p)| p))
            .map(|p| p.to_string());
        let dir = t
            .session
            .cwd(None)
            .map(|c| c.path)
            .filter(|p| p.starts_with('/') || p.starts_with('~'));
        let dir = match (dir, &pane) {
            (Some(d), _) => d,
            // tmux says, else the home folder.
            (None, Some(_)) => "~".to_owned(),
            (None, None) => {
                self.toast(
                    "FeroShell does not know which folder this pane is in: its shell has not \
                     said (by OSC 7, or in a prompt FeroShell can read). Run the agent in tmux, \
                     or use this from a shell in the project's folder.",
                );
                return;
            }
        };
        if crate::diff::input(dir.as_bytes()).is_none() {
            self.toast(
                "That folder's name has a line break in it; FeroShell cannot ask git about it.",
            );
            return;
        }
        let base = {
            let d = dir.trim_end_matches('/');
            let b = d.rsplit('/').next().unwrap_or("");
            if b.is_empty() { d } else { b }.to_owned()
        };
        let title = crate::diff::clean(&format!("Changes in {base}"));
        let label = t.profile.destination();
        let settings = fero_core::term::TerminalSettings::default()
            .with_scrollback_lines(crate::diff::MAX_ROWS + SPARE_ROWS);
        let wake = ctx.clone();
        let (session, keys) = SessionHandle::text(
            &title,
            &crate::diff::clean(&format!(
                "{dir} on {label} · r looks again, n/p next/previous file"
            )),
            settings,
            80,
            24,
            move || wake.request_repaint(),
        );
        // The host's profile (so its theme rules apply: a Production host
        // stays red), never reconnected, never part of a broadcast.
        let mut profile = t.profile.clone();
        profile.auto_reconnect = false;
        let new_id = self.next_tab_id;
        self.next_tab_id += 1;
        let tab = Tab {
            id: new_id,
            profile,
            session,
            view: crate::view::TerminalView::default(),
            prompt: crate::dialogs::PromptState::default(),
            activity: false,
            notice: None,
            notified_at: None,
            attn: crate::attention::Attention::default(),
            tmux: super::TmuxTab::default(),
            generation: 0,
            retry: None,
            group: new_id,
            no_broadcast: true,
            font_size: t.font_size,
            theme: t.theme.clone(),
            font: t.font.clone(),
            playback: None,
            diff: Some(Box::new(DiffTab {
                keys,
                from: id,
                label,
                dir: dir.into_bytes(),
                pane,
                job: None,
                shown: None,
                files: Vec::new(),
                cols: 0,
            })),
            desktop: None,
            find: None,
            name: Some(title),
            connlog: super::TabLog::default(),
            hidden_from: None,
            no_wrap: false,
        };
        self.layouts
            .insert(tab.group, super::Layout::single(tab.id));
        self.tabs.push(tab);
        self.active = self.tabs.len() - 1;
        self.run_diff(new_id);
    }

    /// Runs git for diff tab `id` (again): what it shows stays until the
    /// answer is in.
    fn run_diff(&mut self, id: u64) {
        let Some(i) = self.tab_index(id) else {
            return;
        };
        let from = self.tabs[i].diff.as_ref().map(|d| d.from);
        let exec = from
            .and_then(|f| self.tab_index(f))
            .map(|f| &self.tabs[f])
            .filter(|f| matches!(f.session.status(), Status::Connected(_)))
            .map(|f| f.session.exec_opener());
        let t = &mut self.tabs[i];
        let Some(d) = t.diff.as_mut() else {
            return;
        };
        let Some(exec) = exec else {
            let label = crate::diff::clean(&d.label);
            write(
                &t.session,
                &format!(
                    "\x1b[?7h\r\n\x1b[0;31mThe connection to {label} is closed. Reconnect the \
                     tab this was opened from, then press r here; or open it again from a pane \
                     logged in there.\x1b[0m"
                ),
                false,
            );
            t.session.terminal().scroll_to_bottom();
            return;
        };
        let input = crate::worktree::with_pane(
            crate::diff::input(&d.dir).unwrap_or_default(),
            d.pane.as_deref(),
        );
        let (tx, rx) = mpsc::channel();
        self.runtime.spawn(async move {
            let _ = tx.send(run(exec, input).await);
        });
        d.job = Some(rx);
        t.session.set_text_status(&d.status());
        if d.shown.is_none() {
            let dir = crate::diff::clean(&String::from_utf8_lossy(&d.dir));
            let label = crate::diff::clean(&d.label);
            write(
                &t.session,
                &format!("\x1b[?25l\x1b[0;90mAsking git on {label} what changed in {dir}…\x1b[0m"),
                true,
            );
        }
    }

    /// Each frame: the diff tabs' keys, finished git runs, and a new
    /// width to lay out at.
    pub(super) fn diff_tabs_tick(&mut self, ctx: &egui::Context) {
        let ids: Vec<u64> = self
            .tabs
            .iter()
            .filter(|t| t.diff.is_some())
            .map(|t| t.id)
            .collect();
        for id in ids {
            let Some(i) = self.tab_index(id) else {
                continue;
            };
            let keys = match self.tabs[i].diff.as_mut() {
                Some(d) => d.keys.take(),
                None => continue,
            };
            for k in keys {
                self.diff_key(id, &k);
            }
            let Some(i) = self.tab_index(id) else {
                continue;
            };
            let t = &mut self.tabs[i];
            let cols = t.session.terminal().cols();
            let Some(d) = t.diff.as_mut() else {
                continue;
            };
            let mut again = d.cols != cols && d.shown.is_some();
            if let Some(rx) = &d.job {
                match rx.try_recv() {
                    Ok(ran) => {
                        d.job = None;
                        d.shown = Some(Shown {
                            outcome: crate::diff::parse(&ran.out),
                            ran,
                        });
                        again = true;
                    }
                    Err(mpsc::TryRecvError::Empty) => {
                        ctx.request_repaint_after(std::time::Duration::from_millis(200));
                    }
                    Err(mpsc::TryRecvError::Disconnected) => d.job = None,
                }
            }
            if again {
                let status = d.status();
                t.session.set_text_status(&status);
                let theme = self.theme_of(i);
                render(&mut self.tabs[i], &theme);
            }
        }
    }

    /// A key in diff tab `id`. Nothing goes to a host.
    fn diff_key(&mut self, id: u64, bytes: &[u8]) {
        let Some(i) = self.tab_index(id) else {
            return;
        };
        if matches!(bytes, b"r" | b"R") {
            self.run_diff(id);
            return;
        }
        let t = &self.tabs[i];
        let Some(d) = t.diff.as_ref() else {
            return;
        };
        let mut term = t.session.terminal();
        let page = i32::try_from(term.rows().saturating_sub(1).max(1)).unwrap_or(1);
        match bytes {
            b"n" | b"p" | b"N" | b"P" => {
                let history = term.history_size();
                let offset = term.term().grid().display_offset();
                let top = history - offset.min(history);
                let target = if bytes.eq_ignore_ascii_case(b"n") {
                    d.files.iter().copied().find(|&r| r > top)
                } else {
                    d.files.iter().rev().copied().find(|&r| r < top)
                };
                if let Some(row) = target {
                    term.scroll_to_bottom();
                    term.scroll(i32::try_from(history.saturating_sub(row)).unwrap_or(i32::MAX));
                }
            }
            b"\x1b[A" | b"\x1bOA" | b"k" => term.scroll(1),
            b"\x1b[B" | b"\x1bOB" | b"j" | b"\r" => term.scroll(-1),
            b"\x1b[5~" | b"b" => term.scroll(page),
            b"\x1b[6~" | b" " => term.scroll(-page),
            b"\x1b[H" | b"\x1bOH" | b"\x1b[1~" | b"g" => term.scroll(i32::MAX / 2),
            b"\x1b[F" | b"\x1bOF" | b"\x1b[4~" | b"G" => term.scroll_to_bottom(),
            _ => {}
        }
    }
}

/// `text` written into a text tab's terminal from a clean screen and
/// scrollback; `wrap`: long lines wrap (plain messages).
fn write(session: &SessionHandle, text: &str, wrap: bool) {
    let mut term = session.terminal();
    term.advance(if wrap {
        b"\x1b[?25l\x1b[?7h\x1b[0m\x1b[2J\x1b[3J\x1b[H"
    } else {
        b"\x1b[?25l\x1b[?7l\x1b[0m\x1b[2J\x1b[3J\x1b[H"
    });
    term.clear_scrollback();
    term.advance(text.as_bytes());
    let _ = (term.take_responses(), term.take_events());
    term.scroll(i32::MAX / 2);
}

/// `a` moved toward `b` by `t`.
fn mix(a: crate::render::Rgb, b: [u8; 3], t: f32) -> [u8; 3] {
    let m = |x: u8, y: u8| {
        let v = f32::from(x) + (f32::from(y) - f32::from(x)) * t;
        // In 0..=255 by construction.
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let v = v.round().clamp(0.0, 255.0) as u8;
        v
    };
    [m(a.0, b[0]), m(a.1, b[1]), m(a.2, b[2])]
}

/// Lays diff tab `t` out again at its width: the whole text is written
/// anew, from its top.
fn render(t: &mut Tab, theme: &crate::theme::Theme) {
    let cols = t.session.terminal().cols();
    let look = crate::diff::Look {
        removed: mix(theme.background, [220, 50, 50], 0.22),
        added: mix(theme.background, [50, 180, 70], 0.2),
    };
    let Some(d) = t.diff.as_mut() else {
        return;
    };
    d.cols = cols;
    let Some(shown) = &d.shown else {
        return;
    };
    let say = |text: &str| format!("{}\x1b[0m", crate::diff::clean(text));
    let dir = crate::diff::clean(&String::from_utf8_lossy(&d.dir));
    let label = &d.label;
    let ran = &shown.ran;
    let mut wrap = true;
    let text = match &shown.outcome {
        crate::diff::Outcome::NoGit => say(&format!("{label} has no git command.")),
        crate::diff::Outcome::NoDir => say(&format!(
            "The folder {dir} is not on {label} any more, or cannot be entered."
        )),
        crate::diff::Outcome::NoRepo => say(&format!(
            "{dir} is not in a git repository, so there is nothing to compare with."
        )),
        crate::diff::Outcome::Changes(diff) if diff.top.is_empty() && ran.interrupted.is_some() => {
            say(&format!(
                "The connection dropped before git answered ({}). Press r to try again.",
                ran.interrupted.as_deref().unwrap_or("")
            ))
        }
        crate::diff::Outcome::Changes(diff) if diff.top.is_empty() => {
            let err = String::from_utf8_lossy(&ran.err);
            let why = err
                .lines()
                .rev()
                .find(|l| !l.trim().is_empty())
                .unwrap_or("");
            let status = ran
                .status
                .map(|c| format!(" (exit status {c})"))
                .unwrap_or_default();
            say(&format!(
                "The server could not run git for this{status}: {why}. It needs sh and git, as \
                 Linux and macOS servers have."
            ))
        }
        crate::diff::Outcome::Changes(diff) => {
            let mut notes = Vec::new();
            if ran.partial {
                notes.push("Only part of the changes: there was too much to show.".to_owned());
            }
            if let Some(why) = &ran.interrupted {
                notes.push(format!(
                    "git stopped before it finished ({}), so files may be missing here.",
                    crate::diff::clean(why)
                ));
            }
            let r = crate::diff::render(diff, cols, &look, &notes);
            d.files = r.files;
            // Laid out at least 20 columns wide: a narrower pane cuts the
            // rows instead of wrapping them, so each stays one line and
            // n/p find the headings.
            wrap = false;
            r.text
        }
    };
    if wrap {
        d.files.clear();
    }
    write(&t.session, &text, wrap);
}
