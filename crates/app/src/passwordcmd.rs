// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Password sources, as in FeroSSH: a session's login password can come
//! from a password manager's command line instead of the prompt
//! (1Password's `op`, Bitwarden's `bw`, KeePassXC's `keepassxc-cli`,
//! `pass`). The first line the command prints is the password.
//!
//! - The line is split into a program and arguments here (spaces separate,
//!   double quotes group); it never goes through a shell, so `;`, `|` or
//!   `$(…)` are just characters of an argument.
//! - These tokens are filled into the arguments only, never the program:
//!   `%n` the session's name, `%h` the host, `%u` the user, `%p` the port,
//!   `%%` a `%`. An argument (or the program) starting with `~/` is in the
//!   home folder.
//! - It runs only after the user allowed its line (as written, tokens not
//!   filled in); allowed lines are kept in `approved-password-commands.txt`
//!   in the config folder. The program is found as a `ProxyCommand` is
//!   ([`crate::proxycmd::locate`]): a full path, or on `PATH`, never in the
//!   current folder.
//! - It gets no input (so a tool that would ask for its master password
//!   fails instead of hanging), no window, and a minute to answer (long
//!   enough to approve it in 1Password's app). The password is kept only
//!   for the login, in memory that is zeroed afterwards.

use std::path::{Path, PathBuf};
use std::time::Duration;

use zeroize::Zeroizing;

/// How long the command may take.
pub const TIMEOUT: Duration = Duration::from_secs(60);

/// A ready-made command for a password manager.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Template {
    pub name: &'static str,
    pub command: &'static str,
}

/// The password managers the session form offers. Each looks the session
/// up by its name; edit the command when the item is called differently.
pub const TEMPLATES: [Template; 4] = [
    Template {
        name: "1Password",
        command: "op read \"op://Private/%n/password\"",
    },
    Template {
        name: "Bitwarden",
        command: "bw get password %n",
    },
    Template {
        name: "KeePassXC",
        command: "keepassxc-cli show -s -a Password --no-password -k ~/Passwords.keyx \
                  ~/Passwords.kdbx %n",
    },
    Template {
        name: "pass",
        command: "pass show %n",
    },
];

/// The file of allowed password command lines in `config_dir`.
#[must_use]
pub fn approvals_path(config_dir: &Path) -> PathBuf {
    config_dir.join("approved-password-commands.txt")
}

/// Splits a command line into the program and its arguments: spaces
/// separate, double quotes group (and are dropped), everything else is
/// kept as written, backslashes included; control characters are dropped.
#[must_use]
pub fn split(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut any = false;
    for c in line.chars() {
        match c {
            '"' => {
                quoted = !quoted;
                any = true;
            }
            c if c.is_whitespace() && !quoted => {
                if any {
                    out.push(std::mem::take(&mut cur));
                    any = false;
                }
            }
            c if c.is_control() => {}
            c => {
                cur.push(c);
                any = true;
            }
        }
    }
    if any {
        out.push(cur);
    }
    out
}

/// What the `%` tokens stand for.
#[derive(Debug, Clone, Copy)]
pub struct Tokens<'a> {
    pub name: &'a str,
    pub host: &'a str,
    pub user: &'a str,
    pub port: u16,
}

/// Fills the tokens into one argument.
fn expand(arg: &str, t: &Tokens<'_>) -> String {
    let mut out = String::with_capacity(arg.len());
    let mut chars = arg.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => out.push_str(t.name),
            Some('h') => out.push_str(t.host),
            Some('u') => out.push_str(t.user),
            Some('p') => out.push_str(&t.port.to_string()),
            Some('%') => out.push('%'),
            Some(other) => {
                out.push('%');
                out.push(other);
            }
            None => out.push('%'),
        }
    }
    out
}

/// `~/x` in the home folder; anything else as it is.
fn home(word: String) -> String {
    if word.starts_with("~/") {
        feroshell_platform::expand_home(&word)
            .to_string_lossy()
            .into_owned()
    } else {
        word
    }
}

/// The program and arguments to run, or `None` for an empty line. The
/// program itself is never expanded, so no session name can pick it.
#[must_use]
pub fn command(line: &str, t: &Tokens<'_>) -> Option<(String, Vec<String>)> {
    let mut parts = split(line).into_iter();
    let program = parts.next().filter(|p| !p.is_empty())?;
    Some((home(program), parts.map(|a| home(expand(&a, t))).collect()))
}

/// The password in what the command printed: its first line, without the
/// line break (spaces kept). `None` when that line is empty or not text.
#[must_use]
pub fn first_line(output: &[u8]) -> Option<Zeroizing<String>> {
    let text = std::str::from_utf8(output).ok()?;
    let line = text.split(['\n', '\r']).next().unwrap_or_default();
    (!line.is_empty()).then(|| Zeroizing::new(line.to_owned()))
}

/// Runs `program` with `args` and returns the password it printed.
///
/// # Errors
/// A short reason when it cannot be started, takes longer than
/// [`TIMEOUT`], fails, or prints no password; with the end of what it
/// printed on its standard error.
pub async fn run(program: &str, args: &[String]) -> Result<Zeroizing<String>, String> {
    let exe = crate::proxycmd::locate(program, std::env::var_os("PATH").as_deref())
        .map_err(|e| e.to_string())?;
    let mut command = tokio::process::Command::new(exe);
    command
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    #[cfg(windows)]
    {
        // CREATE_NO_WINDOW: no console flashes up for a console tool.
        command.creation_flags(0x0800_0000);
    }
    let child = command
        .spawn()
        .map_err(|e| format!("{program} could not be started: {e}"))?;
    // Dropping the child on a timeout kills it.
    let out = tokio::time::timeout(TIMEOUT, child.wait_with_output())
        .await
        .map_err(|_| {
            format!(
                "{program} did not answer within {} seconds",
                TIMEOUT.as_secs()
            )
        })?
        .map_err(|e| format!("{program}: {e}"))?;
    let stdout = Zeroizing::new(out.stdout);
    let said = said(&out.stderr);
    if !out.status.success() {
        let status = out.status.code().map_or_else(
            || "was stopped".to_owned(),
            |c| format!("ended with status {c}"),
        );
        return Err(if said.is_empty() {
            format!("{program} {status}")
        } else {
            format!("{program} {status}: {said}")
        });
    }
    first_line(&stdout).ok_or_else(|| {
        if said.is_empty() {
            format!("{program} printed no password")
        } else {
            format!("{program} printed no password: {said}")
        }
    })
}

/// The last lines a command printed on its standard error, safe to show.
fn said(stderr: &[u8]) -> String {
    let text = String::from_utf8_lossy(
        stderr
            .get(stderr.len().saturating_sub(4096)..)
            .unwrap_or_default(),
    );
    let lines: Vec<String> = text
        .lines()
        .map(fero_core::sanitize::single_line)
        .filter(|l| !l.trim().is_empty())
        .collect();
    lines[lines.len().saturating_sub(3)..].join(" / ")
}

/// A keyboard-interactive request the command's password answers: one
/// hidden prompt that asks for a password (what servers with
/// `KbdInteractiveAuthentication` and PAM send instead of a password
/// request). A one-time code or several prompts are left to the user.
#[must_use]
pub fn answers_kbd(prompts: &[(String, bool)]) -> bool {
    matches!(prompts, [(text, false)] if text.to_lowercase().contains("password"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: Tokens<'static> = Tokens {
        name: "web",
        host: "web.example.org",
        user: "admin",
        port: 22,
    };

    #[test]
    fn splits_like_a_command_line_without_a_shell() {
        assert_eq!(
            split(r#"op read "op://Private/my web/password""#),
            ["op", "read", "op://Private/my web/password"]
        );
        assert_eq!(split(r#"a "" b"#), ["a", "", "b"]);
        assert_eq!(split(r"C:\Tools\bw.exe  get"), [r"C:\Tools\bw.exe", "get"]);
        assert_eq!(
            split("a & calc | b; $(c)"),
            ["a", "&", "calc", "|", "b;", "$(c)"]
        );
        assert!(split("  ").is_empty());
    }

    #[test]
    fn fills_tokens_into_arguments_only() {
        let (program, args) = command("%n get %u@%h:%p 100%% %x", &T).unwrap();
        assert_eq!(program, "%n");
        assert_eq!(args, ["get", "admin@web.example.org:22", "100%", "%x"]);
        let (program, args) = command(TEMPLATES[0].command, &T).unwrap();
        assert_eq!(
            (program.as_str(), args[1].as_str()),
            ("op", "op://Private/web/password")
        );
        let (_, args) = command(TEMPLATES[2].command, &T).unwrap();
        assert!(
            !args[6].starts_with('~') && args[6].ends_with("Passwords.keyx"),
            "{args:?}"
        );
        assert_eq!(args.last().unwrap(), "web");
        assert_eq!(command("", &T), None);
    }

    #[test]
    fn takes_the_first_line() {
        assert_eq!(
            first_line(b"s3cret\r\nmore").as_deref().map(String::as_str),
            Some("s3cret")
        );
        assert_eq!(
            first_line(b"pa ss\n").as_deref().map(String::as_str),
            Some("pa ss")
        );
        assert!(first_line(b"\nx").is_none());
        assert!(first_line(b"").is_none());
        assert!(first_line(&[0xff, 0xfe]).is_none());
    }

    #[test]
    fn answers_one_hidden_password_prompt_only() {
        assert!(answers_kbd(&[("Password: ".into(), false)]));
        assert!(answers_kbd(&[("jurgen@web's password:".into(), false)]));
        assert!(!answers_kbd(&[("Verification code: ".into(), false)]));
        assert!(!answers_kbd(&[("Password: ".into(), true)]));
        assert!(!answers_kbd(&[
            ("Password: ".into(), false),
            ("Code: ".into(), false)
        ]));
        assert!(!answers_kbd(&[]));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn runs_without_a_shell_and_reports_failures() {
        let pw = run("printf", &["s3 cret;$(x)\\nsecond".into()])
            .await
            .unwrap();
        assert_eq!(pw.as_str(), "s3 cret;$(x)");
        let e = run("sh", &["-c".into(), "echo locked >&2; exit 3".into()])
            .await
            .unwrap_err();
        assert_eq!(e, "sh ended with status 3: locked");
        let e = run("true", &[]).await.unwrap_err();
        assert_eq!(e, "true printed no password");
        assert!(run("./x", &[]).await.unwrap_err().contains("relative"));
        // No input: a tool that waits for it reads end of file at once.
        assert_eq!(
            run("head", &["-c".into(), "1".into()]).await.unwrap_err(),
            "head printed no password"
        );
    }
}
