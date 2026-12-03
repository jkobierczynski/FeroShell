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

/// A yes-or-no question an agent shows at the bottom of its screen, with
/// the keys that answer it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    /// The question as shown, at most [`LAST_LINE`] characters.
    pub text: String,
    /// What to type for yes, and for no.
    pub yes: Vec<u8>,
    pub no: Vec<u8>,
    /// The bottom of the screen it was read from, uncleaned: what it asks
    /// about (the command, the file) is part of which question it is, so
    /// a later question with the same words is not taken for it.
    pub context: Vec<String>,
}

/// How far up from the bottom of the screen a question is looked for.
const QUESTION_LINES: usize = 16;

/// Lines that may follow the last choice of a numbered choice: hints such
/// as "Esc to cancel", the bottom of a box.
const AFTER_CHOICES: usize = 3;

/// The yes-or-no question agent `screen` shows, if it shows one, in one of
/// the two forms agents ask in:
///
/// - a numbered choice (Claude Code, Codex): a line `1. Yes…` and a line
///   `2. No…` or `3. No…`; the number of each answers, as typing it there
///   does. The question is the line with words above choice 1. Only the
///   last choice list counts, and only when little follows it.
/// - a prompt line ending in `[y/n]`, `[Y/n]`, `[y/N]`, `(y/n)` or
///   `(Y)es/(N)o` (aider and most command-line tools), with at most a
///   default such as `[Yes]` after it: `y` or `n` and Enter. A line with
///   an answer typed after it was answered already.
///
/// Only the bottom of the screen counts, where an agent waits for the
/// answer; a question it scrolled past is not one.
pub fn question(screen: &[String]) -> Option<Question> {
    let bottom: Vec<String> = screen
        .iter()
        .map(|l| clean(l))
        .filter(|l| !l.is_empty())
        .collect();
    let bottom = bottom.get(bottom.len().saturating_sub(QUESTION_LINES)..)?;
    // As the screen shows it, spaces and all: `rm 'a  b'` is not `rm 'a b'`.
    let raw: Vec<String> = screen
        .iter()
        .map(|l| l.trim_end().to_owned())
        .filter(|l| !clean(l).is_empty())
        .collect();
    let context = raw
        .get(raw.len().saturating_sub(QUESTION_LINES)..)?
        .to_vec();
    // A y/n prompt on the last line is the newest question there is.
    yes_no(bottom, context.clone()).or_else(|| numbered(bottom, &context))
}

/// A numbered choice line: its number and its words, lower case.
fn choice(line: &str) -> Option<(u8, String)> {
    let (n, rest) = line.split_once(". ")?;
    let n: u8 = n.trim().parse().ok().filter(|n| (1..=9).contains(n))?;
    Some((n, rest.trim().to_lowercase()))
}

/// [`question`]'s numbered choice: the last list of choices, counted up
/// from its last one to choice 1 (a long choice may wrap onto a line of
/// its own between them).
fn numbered(bottom: &[String], context: &[String]) -> Option<Question> {
    let last = bottom.iter().rposition(|l| choice(l).is_some())?;
    if bottom.len() - 1 - last > AFTER_CHOICES {
        return None;
    }
    let mut options: Vec<(u8, String)> = Vec::new();
    let mut first = None;
    let mut gap = 0;
    for i in (0..=last).rev() {
        let Some(line) = bottom.get(i) else {
            break;
        };
        match choice(line) {
            Some((n, words)) => {
                let wanted = options.last().map_or(n, |(m, _)| m.saturating_sub(1));
                if n != wanted {
                    break;
                }
                gap = 0;
                options.push((n, words));
                if n == 1 {
                    first = Some(i);
                    break;
                }
            }
            None if gap == 0 && !options.is_empty() => gap = 1,
            None => break,
        }
    }
    let first = first?;
    // In order, so the first "Yes…" wins.
    options.reverse();
    let find = |word: &str| {
        options
            .iter()
            .find(|(_, t)| {
                t == word
                    || t.starts_with(&format!("{word},"))
                    || t.starts_with(&format!("{word} "))
            })
            .map(|(n, _)| *n)
    };
    let (yes, no) = (find("yes")?, find("no")?);
    let text = bottom
        .get(..first)?
        .iter()
        .rev()
        .find(|l| l.chars().filter(|c| c.is_alphanumeric()).count() >= 3)?;
    Some(Question {
        text: text.chars().take(LAST_LINE).collect(),
        yes: vec![b'0' + yes],
        no: vec![b'0' + no],
        context: context.to_vec(),
    })
}

/// [`question`]'s y/n prompt, on the last line.
fn yes_no(bottom: &[String], context: Vec<String>) -> Option<Question> {
    let last = bottom.last()?;
    let lower = last.to_lowercase();
    let (at, marker) = ["[y/n]", "(y/n)", "(y)es/(n)o", "[yes/no]", "(yes/no)"]
        .iter()
        .filter_map(|m| lower.rfind(m).map(|at| (at, *m)))
        .max_by_key(|(at, _)| *at)?;
    // After it, only punctuation and a default, never an answer.
    let rest = lower
        .get(at + marker.len()..)?
        .trim_matches([' ', ':', '?']);
    let rest = ["[yes]", "[no]", "[y]", "[n]"]
        .iter()
        .find_map(|d| rest.strip_prefix(d))
        .unwrap_or(rest)
        .trim_matches([' ', ':', '?']);
    rest.is_empty().then(|| Question {
        text: last.chars().take(LAST_LINE).collect(),
        yes: b"y\r".to_vec(),
        no: b"n\r".to_vec(),
        context,
    })
}

/// A web server an agent started on its server's own machine, as it
/// printed it (`http://localhost:5173/`): Session › Coding agents ›
/// Forward web servers they start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalUrl {
    /// `https` or not.
    pub https: bool,
    /// The host as the server reaches it: `localhost`, `127.0.0.1` or
    /// `::1` (`0.0.0.0` and `[::]` listen on every address, so
    /// `127.0.0.1` reaches them).
    pub host: String,
    pub port: u16,
    /// The address as printed, without the scheme (`0.0.0.0:8080`).
    pub shown: String,
}

/// The most web servers forwarded for one agent.
pub const MAX_WEB_SERVERS: usize = 8;

/// The addresses on the server's own machine in `text`: `http://` or
/// `https://`, then `localhost`, `127.0.0.1`, `0.0.0.0`, `[::1]` or
/// `[::]`, then `:` and a port. Each port once, in order; port 22 and
/// ports below 1024 are left out (an agent's dev server does not use
/// them).
pub fn local_urls(text: &str) -> Vec<LocalUrl> {
    let mut out: Vec<LocalUrl> = Vec::new();
    let lower = text.to_ascii_lowercase();
    let mut from = 0;
    while let Some(at) = lower.get(from..).and_then(|t| t.find("://")) {
        let at = from + at;
        from = at + 3;
        let https = lower[..at].ends_with("https");
        if !https && !lower[..at].ends_with("http") {
            continue;
        }
        let rest = &lower[at + 3..];
        let Some((host, after)) = [
            ("localhost", "localhost"),
            ("127.0.0.1", "127.0.0.1"),
            ("0.0.0.0", "127.0.0.1"),
            ("[::1]", "::1"),
            ("[::]", "::1"),
        ]
        .iter()
        .find_map(|(seen, host)| rest.strip_prefix(seen).map(|r| (*host, r))) else {
            continue;
        };
        let Some(digits) = after.strip_prefix(':') else {
            continue;
        };
        let end = digits
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(digits.len());
        // A port is followed by the end of the address, not more of it.
        let next = &digits[end..];
        let dotted = next
            .strip_prefix('.')
            .is_some_and(|r| r.starts_with(|c: char| c.is_alphanumeric()));
        if dotted || next.starts_with(|c: char| c.is_alphanumeric() || c == ':') {
            continue;
        }
        let Some(port) = digits[..end].parse::<u16>().ok().filter(|p| *p >= 1024) else {
            continue;
        };
        if !out.iter().any(|u| u.port == port) {
            let seen = text
                .get(at + 3..at + 3 + (rest.len() - after.len()))
                .unwrap_or(host);
            out.push(LocalUrl {
                https,
                host: host.to_owned(),
                port,
                shown: format!("{seen}:{port}"),
            });
        }
    }
    out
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

    #[test]
    fn finds_a_question_and_how_to_answer_it() {
        // Claude Code: a numbered choice in a box.
        let claude = screen(&[
            "\u{23fa} Bash(npm test)",
            "\u{256d}\u{2500}\u{2500}\u{256e}",
            "\u{2502} Bash command                                   \u{2502}",
            "\u{2502}   npm test                                     \u{2502}",
            "\u{2502} Do you want to proceed?                        \u{2502}",
            "\u{2502} \u{276f} 1. Yes                                   \u{2502}",
            "\u{2502}   2. Yes, and don't ask again for npm commands \u{2502}",
            "\u{2502}   3. No, and tell Claude what to do differently (esc) \u{2502}",
            "\u{2570}\u{2500}\u{2500}\u{256f}",
        ]);
        let q = question(&claude).unwrap();
        assert_eq!(q.text, "Do you want to proceed?");
        assert_eq!((q.yes.as_slice(), q.no.as_slice()), (&b"1"[..], &b"3"[..]));
        // aider: a y/n prompt.
        let aider = screen(&["Add file to the chat? (Y)es/(N)o [Yes]: "]);
        let q = question(&aider).unwrap();
        assert_eq!(q.text, "Add file to the chat? (Y)es/(N)o [Yes]:");
        assert_eq!(
            (q.yes.as_slice(), q.no.as_slice()),
            (&b"y\r"[..], &b"n\r"[..])
        );
        let apt = screen(&["Do you want to continue? [Y/n] "]);
        assert_eq!(question(&apt).unwrap().no, b"n\r");
        // A numbered list that is not yes or no, an answer with no
        // question, and a question long scrolled up are not questions.
        assert_eq!(question(&screen(&["Pick one:", "1. Red", "2. Blue"])), None);
        assert_eq!(question(&screen(&["1. Yes", "2. No"])), None);
        let mut old = screen(&["Overwrite? [y/n] y"]);
        old.extend((0..20).map(|i| format!("line {i} of output")));
        assert_eq!(question(&old), None);
        assert_eq!(question(&screen(&["All done.", "> "])), None);
        // An answer typed after the prompt, or words after it, answered it.
        assert_eq!(question(&screen(&["Overwrite? [y/n] y"])), None);
        assert_eq!(
            question(&screen(&["Answer with [y/n] when asked. Done."])),
            None
        );
        assert!(question(&screen(&["Overwrite? [y/N]: "])).is_some());
        // Only the last menu counts: an older one above a new list is not
        // answered by the new list's numbers.
        let two = screen(&[
            "Do you want to proceed?",
            "1. Yes",
            "2. No",
            "Pick a colour:",
            "1. Red",
            "2. Blue",
        ]);
        assert_eq!(question(&two), None);
        // A y/n prompt below an older menu is the question.
        let mixed = screen(&["Run command?", "1. Yes", "2. No", "Overwrite? [y/n]"]);
        let q = question(&mixed).unwrap();
        assert_eq!(q.text, "Overwrite? [y/n]");
        assert_eq!(q.yes, b"y\r");
        // The same words about another command are another question.
        let push = screen(&[
            "Bash(git push)",
            "Do you want to proceed?",
            "1. Yes",
            "2. No",
        ]);
        let test = screen(&[
            "Bash(npm test)",
            "Do you want to proceed?",
            "1. Yes",
            "2. No",
        ]);
        let (push, test) = (question(&push).unwrap(), question(&test).unwrap());
        assert_eq!(push.text, test.text);
        assert_ne!(push, test);
        // Spaces count too.
        let ask = |cmd: &str| {
            question(&screen(&[
                cmd,
                "Do you want to proceed?",
                "1. Yes",
                "2. No",
            ]))
        };
        assert_ne!(ask("Bash(rm 'a  b')"), ask("Bash(rm 'a b')"));
        assert_eq!(ask("Bash(rm 'a b')"), ask("Bash(rm 'a b')"));
    }

    #[test]
    fn finds_local_web_servers() {
        let text = "  VITE ready\n  Local:   http://localhost:5173/\n  Network: http://192.168.1.4:5173/\n\
                    API on https://127.0.0.1:8443/v1 and http://0.0.0.0:3000.\n\
                    again http://localhost:5173 ssh http://localhost:22 x http://localhost:80\n\
                    not http://localhost:5173x nor http://localhost.example.com:9000 \
                    but HTTP://[::1]:9229";
        let urls = local_urls(text);
        let got: Vec<(bool, &str, u16)> = urls
            .iter()
            .map(|u| (u.https, u.host.as_str(), u.port))
            .collect();
        assert_eq!(
            got,
            [
                (false, "localhost", 5173),
                (true, "127.0.0.1", 8443),
                (false, "127.0.0.1", 3000),
                (false, "::1", 9229),
            ]
        );
        let shown: Vec<&str> = urls.iter().map(|u| u.shown.as_str()).collect();
        assert_eq!(
            shown,
            [
                "localhost:5173",
                "127.0.0.1:8443",
                "0.0.0.0:3000",
                "[::1]:9229"
            ]
        );
    }
}
