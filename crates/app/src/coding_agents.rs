// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 FeroShell contributors

//! Coding agents (Claude Code, Codex, aider and the like) that run in
//! tmux on a server, so they keep working when the connection drops and
//! come back with it (Session › Coding agents), as in FeroSSH.
//!
//! An agent gets a tmux window of its own, named after it and marked with
//! [`fero_core::tmux::AGENT_OPTION`] (FeroSSH's option, so either knows
//! the other's agents), in the pane's folder; its command is typed at
//! that window's shell, so the shell stays when the agent exits. When the
//! pane shows tmux, or another tab shows tmux on the same host, the
//! window goes into that session ([`fero_core::tmux::Controller::start_agent`]);
//! otherwise into session [`SESSION`], made if needed by the line
//! [`start_line`] types at the shell, which then attaches it in control
//! mode.

use fero_core::tmux::{AGENT_OPTION, agent_name};

/// The tmux session agents go into when none shows on the host.
pub const SESSION: &str = "agents";

/// What Session › Coding agents offers unless the settings list others.
pub const DEFAULT_COMMANDS: [&str; 3] = ["claude", "codex", "aider"];

/// The most commands the menu lists.
pub const MAX_COMMANDS: usize = 16;

/// `text` single-quoted for a POSIX shell (and fish and tcsh).
fn sh_quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\\''"))
}

/// The commands the menu offers: the user's, or the defaults. Lines with
/// control characters are left out.
pub fn commands(configured: &[String]) -> Vec<String> {
    let mine: Vec<String> = configured
        .iter()
        .map(|c| c.trim())
        .filter(|c| !c.is_empty() && !c.chars().any(char::is_control))
        .map(str::to_owned)
        .take(MAX_COMMANDS)
        .collect();
    if mine.is_empty() {
        DEFAULT_COMMANDS.iter().map(|c| (*c).to_owned()).collect()
    } else {
        mine
    }
}

/// What to type at a shell on the server outside tmux: under `sh`,
/// whatever the login shell, it opens a window for `command` in the
/// shell's folder (in a new session [`SESSION`] when there is none),
/// marks it as an agent's and types the command there; then it attaches
/// [`SESSION`] in control mode, so its windows show as tabs. Starts with
/// a space, so shells that keep such lines out of their history do.
/// With `worktree`, the window opens in its folder instead and is marked
/// with it too ([`crate::worktree::OPTION`]).
pub fn start_line(command: &str, worktree: Option<&crate::worktree::Worktree>) -> String {
    format!(
        " sh -c {}; tmux -CC attach -t {}",
        sh_quote(&start_script(command, worktree)),
        sh_quote(&format!("={SESSION}"))
    )
}

/// The `sh` script of [`start_line`] (FeroSSH's).
fn start_script(command: &str, worktree: Option<&crate::worktree::Worktree>) -> String {
    let name = sh_quote(&agent_name(command));
    let session = sh_quote(SESSION);
    let target = sh_quote(&format!("={SESSION}:"));
    let exact = sh_quote(&format!("={SESSION}"));
    // The command and its Enter as hex keys: tmux reads nothing in them.
    let mut keys = String::new();
    for b in command.trim().bytes().chain(std::iter::once(b'\r')) {
        keys.push_str(&format!(" {b:02x}"));
    }
    // tmux expands formats in `-c`: a `#` in the folder is doubled. The
    // `_` keeps newlines at the end of the name from `$(…)`. When another
    // client made the session meanwhile, new-session fails and the window
    // goes into that one. The new pane is named by its id, so the keys
    // reach it whichever pane another client selects.
    let (folder, mark) = match worktree {
        Some(w) => (
            sh_quote(&w.path),
            format!(
                " && tmux set-option -w -t \"$p\" {} {}",
                crate::worktree::OPTION,
                sh_quote(&crate::worktree::option_value(w))
            ),
        ),
        None => ("\"$PWD\"".to_owned(), String::new()),
    };
    format!(
        "d=$(printf %s_ {folder} | sed \"s/#/##/g\"); d=${{d%_}}; p=; \
         tmux has-session -t {exact} 2>/dev/null || \
         p=$(tmux new-session -d -s {session} -c \"$d\" -n {name} -P -F '#{{pane_id}}' 2>/dev/null); \
         [ -n \"$p\" ] || p=$(tmux new-window -d -t {target} -c \"$d\" -n {name} -P -F '#{{pane_id}}'); \
         [ -n \"$p\" ] && tmux set-option -w -t \"$p\" {AGENT_OPTION} {name}{mark} \
         && tmux send-keys -t \"$p\" -H{keys}"
    )
}

/// The longest a last line is shown.
const LAST_LINE: usize = 160;

/// What an agent last said, for the dashboard (FeroSSH's guess): from the
/// bottom of its screen up, the first line with some words in it, without
/// the frames and rules agents draw around their input box (box-drawing
/// characters, `│ >` prompts) and their key hints. Agents draw their own
/// screens, so this is a good guess, not a reading of what they mean.
pub fn last_line(screen: &[String]) -> Option<String> {
    screen.iter().rev().find_map(|line| {
        let text = clean(line);
        let words = text.chars().filter(|c| c.is_alphanumeric()).count();
        let hint = text.starts_with("? for shortcuts")
            || text.starts_with("esc to interrupt")
            || text.contains("for shortcuts");
        (words >= 3 && !hint).then(|| text.chars().take(LAST_LINE).collect())
    })
}

/// A screen line without the frames agents draw (box-drawing characters),
/// with its spaces closed up and the marks before a prompt or an answer
/// (`>`, `❯`, `●`, `⏺`, `$`) taken off.
fn clean(line: &str) -> String {
    let text: String = line
        .chars()
        .map(|c| {
            if ('\u{2500}'..='\u{259f}').contains(&c) || c.is_control() {
                ' '
            } else {
                c
            }
        })
        .collect();
    text.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .trim_start_matches([
            '>', '\u{276f}', '$', '#', '%', '*', '\u{2022}', '\u{25cf}', '\u{23fa}', ' ',
        ])
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn screen(lines: &[&str]) -> Vec<String> {
        lines.iter().map(|l| (*l).to_owned()).collect()
    }

    #[test]
    fn finds_what_an_agent_last_said() {
        // Claude Code style: the answer, then the input box and its hints.
        let shown = screen(&[
            "\u{23fa} I updated src/main.rs and the tests pass.",
            "",
            "\u{256d}\u{2500}\u{2500}\u{2500}\u{2500}\u{256e}",
            "\u{2502} >                \u{2502}",
            "\u{2570}\u{2500}\u{2500}\u{2500}\u{2500}\u{256f}",
            "  ? for shortcuts",
            "",
        ]);
        assert_eq!(
            last_line(&shown).as_deref(),
            Some("I updated src/main.rs and the tests pass.")
        );
        let asked = screen(&[
            "\u{2502} Do you want to run npm test?  \u{2502}",
            "\u{2502} 1. Yes \u{2502}",
        ]);
        assert_eq!(last_line(&asked).as_deref(), Some("1. Yes"));
        assert_eq!(last_line(&screen(&["", "> ", "\u{2500}\u{2500}"])), None);
        let long = "word ".repeat(100);
        assert_eq!(
            last_line(&[long]).map(|l| l.chars().count()),
            Some(LAST_LINE)
        );
    }

    #[test]
    fn the_menu_lists_the_users_commands_or_the_defaults() {
        assert_eq!(commands(&[]), ["claude", "codex", "aider"]);
        let mine = vec![
            " claude --resume ".to_owned(),
            String::new(),
            "bad\u{1b}[2J".to_owned(),
            "my-agent".to_owned(),
        ];
        assert_eq!(commands(&mine), ["claude --resume", "my-agent"]);
        let many: Vec<String> = (0..40).map(|i| format!("a{i}")).collect();
        assert_eq!(commands(&many).len(), MAX_COMMANDS);
    }

    #[test]
    fn the_start_line_makes_marks_types_and_attaches() {
        let line = start_line("claude --model 'x'", None);
        assert!(line.starts_with(" sh -c '"), "{line}");
        assert!(line.ends_with("; tmux -CC attach -t '=agents'"), "{line}");
        // The quote in the command never reaches the shell as one: the
        // command goes as hex keys.
        assert!(!line.contains("--model"), "{line}");
        assert!(line.contains(" 63 6c 61 75 64 65 20 2d 2d"), "{line}");
        assert!(line.contains(" 27 78 27 0d"), "{line}");
        assert!(line.contains("@ferossh-agent '\\''claude'\\''"), "{line}");
        assert!(
            line.contains("new-session -d -s '\\''agents'\\''"),
            "{line}"
        );
    }

    /// The script as `sh` would run it, against a real tmux when there is
    /// one: the agent's window is made, named, marked and typed in.
    #[test]
    fn the_start_script_works_in_sh_with_tmux() {
        if std::process::Command::new("tmux")
            .arg("-V")
            .output()
            .is_err()
        {
            return;
        }
        let dir = std::env::temp_dir().join(format!("fs-agents-{}", std::process::id()));
        let home = dir.join("my #1 dir");
        std::fs::create_dir_all(&home).unwrap();
        let tmux_tmp = dir.join("t");
        std::fs::create_dir_all(&tmux_tmp).unwrap();
        let run = |script: &str| {
            std::process::Command::new("sh")
                .arg("-c")
                .arg(script)
                .current_dir(&home)
                .env("TMUX_TMPDIR", &tmux_tmp)
                .env_remove("TMUX")
                .output()
                .unwrap()
        };
        // The second in a worktree's folder (as Start … in a new git
        // worktree does), marked with it.
        let wt_dir = dir.join("it's wt");
        std::fs::create_dir_all(&wt_dir).unwrap();
        let wt = crate::worktree::Worktree {
            branch: "cat-2".into(),
            path: wt_dir.to_string_lossy().into_owned(),
        };
        for worktree in [None, Some(&wt)] {
            let out = run(&start_script("cat", worktree));
            assert!(out.status.success(), "{out:?}");
        }
        // The typed command runs once the window's shell has started and
        // read it: wait for both (a loaded CI runner takes a while).
        let list = || {
            let out = run(
                "tmux list-windows -t '=agents' -F '#{window_name}|#{@ferossh-agent}|#{pane_current_path}|#{pane_current_command}|#{@ferossh-worktree}'",
            );
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        let started = std::time::Instant::now();
        let mut text = list();
        while started.elapsed() < std::time::Duration::from_secs(20)
            && !(text.lines().count() == 2
                && text.lines().all(|l| l.split('|').nth(3) == Some("cat")))
        {
            std::thread::sleep(std::time::Duration::from_millis(100));
            text = list();
        }
        let _ = run("tmux kill-server");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2, "{text}");
        for (i, l) in lines.into_iter().enumerate() {
            let f: Vec<&str> = l.split('|').collect();
            assert_eq!(&f[..2], ["cat", "cat"], "{l}");
            assert_eq!(f[3], "cat", "{l}");
            if i == 0 {
                assert!(f[2].ends_with("my #1 dir"), "{l}");
                assert_eq!(f[4], "", "{l}");
            } else {
                assert!(f[2].ends_with("it's wt"), "{l}");
                assert_eq!(
                    crate::worktree::parse_option(f[4]).as_ref(),
                    Some(&wt),
                    "{l}"
                );
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
