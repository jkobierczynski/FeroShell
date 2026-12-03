// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 FeroShell contributors

//! Session › Coding agents › Start … in a new git worktree, Start … in an
//! existing worktree… and Remove this agent's worktree… (FeroSSH's): the
//! scripts of [`crate::worktree`] run on an exec channel of the pane's
//! connection, and the agent then starts in the worktree's folder as Start
//! … in tmux does, its window marked with the worktree.

use std::sync::mpsc;

use super::{App, Modal};
use crate::session::TmuxCmd;
use crate::worktree::{self, Added, Listed, Removal, Worktree};
use eframe::egui;
use fero_core::tmux::WindowId;

/// What a worktree script was run for.
#[derive(Debug)]
pub(super) enum Job {
    /// Make one and start this agent command there.
    Add(String),
    /// List them to start this agent command in one.
    List(String),
    /// Remove this agent's, then close its window.
    Remove(Worktree, WindowId),
}

/// A worktree script under way.
#[derive(Debug)]
pub(super) struct WorktreeJob {
    tab: u64,
    job: Job,
    rx: mpsc::Receiver<(Vec<u8>, Vec<u8>)>,
}

impl App {
    /// Run `command` with `input` on tab `tab`'s connection, for `job`.
    fn worktree_job(&mut self, tab: u64, job: Job, command: Vec<u8>, input: Vec<u8>) {
        let Some(i) = self.tab_index(tab) else {
            return;
        };
        let exec = self.tabs[i].session.exec_opener();
        let (tx, rx) = mpsc::channel();
        self.runtime.spawn(async move {
            let _ = tx.send(worktree::run(&exec, command, input).await);
        });
        self.worktree_jobs.push(WorktreeJob { tab, job, rx });
    }

    /// The folder tab `tab`'s shell is in, as the prompt shows it (`~` if
    /// it does not), and its tmux pane, which the scripts ask tmux about.
    fn worktree_from(&self, tab: u64) -> Option<(Vec<u8>, Option<String>)> {
        let t = &self.tabs[self.tab_index(tab)?];
        let dir = t
            .session
            .cwd(None)
            .map(|c| c.path)
            .filter(|p| p.starts_with('/') || p.starts_with('~'))
            .unwrap_or_else(|| "~".to_owned());
        let pane = t
            .session
            .tmux_pane_link()
            .or(t.tmux_focus().map(|(_, p)| p))
            .map(|p| p.to_string());
        Some((dir.into_bytes(), pane))
    }

    /// Session › Coding agents › Start `command` in a new git worktree.
    pub(super) fn worktree_add(&mut self, tab: u64, command: &str) {
        let Some((dir, pane)) = self.worktree_from(tab) else {
            return;
        };
        let base = worktree::branch_base(&fero_core::tmux::agent_name(command));
        let Some(input) = worktree::add_input(&dir, &base) else {
            self.toast("The shell's folder cannot be used for a worktree");
            return;
        };
        let input = worktree::with_pane(input, pane.as_deref());
        self.worktree_job(
            tab,
            Job::Add(command.to_owned()),
            worktree::add_command(),
            input,
        );
        self.toast(format!("Making a git worktree for {base}…"));
    }

    /// Session › Coding agents › Start `command` in an existing worktree….
    pub(super) fn worktree_list(&mut self, tab: u64, command: &str) {
        let Some((dir, pane)) = self.worktree_from(tab) else {
            return;
        };
        let Some(input) = worktree::list_input(&dir) else {
            self.toast("The shell's folder cannot be used for a worktree");
            return;
        };
        let input = worktree::with_pane(input, pane.as_deref());
        self.worktree_job(
            tab,
            Job::List(command.to_owned()),
            worktree::list_command(),
            input,
        );
    }

    /// Remove this agent's worktree, confirmed.
    pub(super) fn worktree_remove(&mut self, tab: u64, w: Worktree, window: WindowId) {
        let Some(input) = worktree::remove_input(&w) else {
            return;
        };
        self.toast(format!("Removing the worktree {}…", w.path));
        self.worktree_job(
            tab,
            Job::Remove(w, window),
            worktree::remove_command(),
            input,
        );
    }

    /// What finished worktree scripts did.
    pub(super) fn worktree_jobs_done(&mut self, ctx: &egui::Context) {
        if self.worktree_jobs.is_empty() {
            return;
        }
        ctx.request_repaint_after(std::time::Duration::from_millis(200));
        let mut finished = Vec::new();
        let mut i = 0;
        while i < self.worktree_jobs.len() {
            match self.worktree_jobs[i].rx.try_recv() {
                Err(mpsc::TryRecvError::Empty) => i += 1,
                answer => {
                    let j = self.worktree_jobs.remove(i);
                    let (out, err) =
                        answer.unwrap_or_else(|_| (Vec::new(), b"the check stopped".to_vec()));
                    finished.push((j.tab, j.job, out, err));
                }
            }
        }
        for (tab, job, out, err) in finished {
            self.worktree_answer(tab, job, &out, &err);
        }
    }

    fn worktree_answer(&mut self, tab: u64, job: Job, out: &[u8], err: &[u8]) {
        let refused = |why: &str| format!("No worktree: {why}");
        match job {
            Job::Add(command) => match worktree::parse_add(out, err) {
                Added::Made(w) => {
                    self.toast(format!(
                        "Made the worktree {} on branch {}",
                        w.path, w.branch
                    ));
                    self.start_agent_in(tab, &command, Some(w));
                }
                Added::NoGit => self.toast(refused("the server has no git")),
                Added::NoDir => self.toast(refused("the shell's folder is not there")),
                Added::NoRepo => self.toast(refused("the shell's folder is in no git repository")),
                Added::Full => self.toast(refused("every branch name for this agent is taken")),
                Added::BadPath => self.toast(refused("the folder's name cannot be used")),
                Added::Failed(why) => self.toast(refused(&why)),
            },
            Job::List(command) => match worktree::parse_list(out, err) {
                Listed::Found(list) if list.is_empty() => {
                    self.toast("This repository has no other worktree with a branch checked out")
                }
                Listed::Found(list) => {
                    self.modal = Some(Modal::PickWorktree(tab, command, list));
                }
                Listed::NoGit => self.toast("The server has no git"),
                Listed::NoDir => self.toast("The shell's folder is not there"),
                Listed::NoRepo => self.toast("The shell's folder is in no git repository"),
                Listed::Failed(why) => self.toast(format!("Could not list the worktrees: {why}")),
            },
            Job::Remove(w, window) => match worktree::parse_remove(out, err) {
                Removal::Removed { branch_deleted } => {
                    if let Some(i) = self.tab_index(tab) {
                        self.tabs[i]
                            .session
                            .tmux_command(TmuxCmd::KillWindow(window));
                    }
                    self.toast(if branch_deleted {
                        format!("Removed the worktree; branch {} was merged and is deleted", w.branch)
                    } else {
                        format!(
                            "Removed the worktree; branch {} is not merged and stays (git branch -D to delete it)",
                            w.branch
                        )
                    });
                }
                Removal::Kept(why) => self.toast(format!(
                    "git kept the worktree (changes not committed?): {why}"
                )),
                Removal::NoGit => self.toast("The server has no git"),
                Removal::NoDir => self.toast("The worktree's folder is not there any more"),
                Removal::NoRepo => self.toast("The worktree's folder is in no git repository"),
                Removal::Main => self.toast("That is the repository's main folder: not removed"),
                Removal::Other => self.toast("The folder no longer holds this agent's worktree"),
                Removal::Failed(why) => self.toast(format!("Could not remove the worktree: {why}")),
            },
        }
    }

    /// The worktree pick list; `true` when it closed.
    pub(super) fn pick_worktree(
        &mut self,
        ctx: &egui::Context,
        tab: u64,
        command: &str,
        list: &[Worktree],
    ) -> bool {
        let mut picked = None;
        let mut close = false;
        let agent = fero_core::tmux::agent_name(command);
        let modal = egui::Modal::new(egui::Id::unique("pick-worktree")).show(ctx, |ui| {
            ui.set_width(460.0);
            ui.heading(format!("Start {agent} in which worktree?"));
            egui::ScrollArea::vertical()
                .max_height(320.0)
                .show(ui, |ui| {
                    for w in list {
                        if ui
                            .button(format!("{}   {}", w.branch, w.path))
                            .on_hover_text(
                                "The agent starts in this folder, its window marked with it",
                            )
                            .clicked()
                        {
                            picked = Some(w.clone());
                        }
                    }
                });
            ui.add_space(6.0);
            close = ui.button("Cancel").clicked();
        });
        if modal.should_close() {
            close = true;
        }
        if let Some(w) = picked {
            self.start_agent_in(tab, command, Some(w));
            return true;
        }
        close
    }
}
