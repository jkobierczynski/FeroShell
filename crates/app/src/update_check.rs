// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 FeroShell contributors

//! Help › Check for updates (as FeroSSH's): fetches the latest release's
//! signed update file and its signature over HTTPS and checks them with
//! [`feroshell_update`]. Only when the user asks, or once a week when they
//! turned that on; nothing is ever downloaded or run beyond the two small
//! files, and a newer release is only opened in the browser.
//!
//! The two files are fetched with the system's `curl` (part of Windows 10
//! and later, macOS and nearly every Linux desktop): HTTPS only, also
//! after redirects, at most [`feroshell_update::MAX_SIZE`] bytes each,
//! with no identifier but `User-Agent: FeroShell/<version>`. Nothing in
//! them is read before the Ed25519 signature checks out against the key
//! built into FeroShell.

use std::process::Command;

use feroshell_update::{MAX_SIZE, SIGNATURE_URL, UPDATE_URL, Update};

/// What a check found.
#[derive(Debug)]
pub enum Outcome {
    /// A release newer than this one.
    Newer(Update),
    /// This is the latest release (or newer).
    Current(Update),
    /// The check could not be made or its answer was refused.
    Failed(String),
}

/// This build can check: it has the release key.
#[must_use]
pub fn available() -> bool {
    feroshell_update::public_key().is_some()
}

/// Runs a check; blocks for the network, so call it off the UI thread.
#[must_use]
pub fn check() -> Outcome {
    let Some(key) = feroshell_update::public_key() else {
        return Outcome::Failed("this build of FeroShell has no update key".into());
    };
    let file = match fetch(UPDATE_URL) {
        Ok(f) => f,
        Err(e) => return Outcome::Failed(e),
    };
    let signature = match fetch(SIGNATURE_URL) {
        Ok(s) => s,
        Err(e) => return Outcome::Failed(e),
    };
    match feroshell_update::verify(&file, &signature, &key) {
        Ok(update) if feroshell_update::is_newer(&update, env!("CARGO_PKG_VERSION")) => {
            Outcome::Newer(update)
        }
        Ok(update) => Outcome::Current(update),
        Err(e) => Outcome::Failed(e.to_string()),
    }
}

/// The `curl` arguments for `url`: HTTPS only (redirects too), TLS 1.2 or
/// later, at most [`MAX_SIZE`] bytes, 20 seconds at most.
fn curl_args(url: &str) -> Vec<String> {
    [
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--tlsv1.2",
        "--fail",
        "--silent",
        "--show-error",
        "--location",
        "--max-redirs",
        "5",
        "--max-time",
        "20",
        "--max-filesize",
        &MAX_SIZE.to_string(),
        "--user-agent",
        &format!("FeroShell/{}", env!("CARGO_PKG_VERSION")),
        "--",
        url,
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect()
}

/// GETs `url` with `curl`, its body at most [`MAX_SIZE`] bytes.
fn fetch(url: &str) -> Result<Vec<u8>, String> {
    let program = if cfg!(windows) { "curl.exe" } else { "curl" };
    let mut cmd = Command::new(program);
    cmd.args(curl_args(url));
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // No console window flashing up.
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let out = cmd.output().map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            "curl is not installed (FeroShell uses it to reach GitHub)".to_owned()
        } else {
            format!("could not run curl: {e}")
        }
    })?;
    if !out.status.success() {
        let why = String::from_utf8_lossy(&out.stderr);
        return Err(explain(out.status.code(), why.trim()));
    }
    if out.stdout.len() > MAX_SIZE {
        return Err("the update file is too large".into());
    }
    Ok(out.stdout)
}

/// What curl's failure means, in a few words.
fn explain(code: Option<i32>, stderr: &str) -> String {
    match code {
        Some(22) if stderr.contains("404") => "the latest release has no update file yet".into(),
        Some(22) => format!("GitHub refused the request ({})", last_words(stderr)),
        Some(6) => "could not find github.com (no network?)".into(),
        Some(7 | 28) => "could not reach GitHub".into(),
        Some(63) => "the update file is too large".into(),
        _ => format!("could not reach GitHub ({})", last_words(stderr)),
    }
}

/// curl's message without its `curl: (22)` prefix, sanitised and short.
fn last_words(stderr: &str) -> String {
    let text = stderr
        .lines()
        .last()
        .unwrap_or_default()
        .split_once(") ")
        .map_or(stderr, |(_, rest)| rest);
    text.chars().filter(|c| !c.is_control()).take(120).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn curl_is_held_to_https_and_a_small_answer() {
        let a = curl_args(UPDATE_URL);
        let at = |flag: &str| a.iter().position(|x| x == flag).map(|i| a[i + 1].as_str());
        assert_eq!(at("--proto"), Some("=https"));
        assert_eq!(at("--proto-redir"), Some("=https"));
        assert_eq!(at("--max-filesize"), Some("4096"));
        assert!(a.contains(&"--fail".to_owned()));
        assert_eq!(a.last().map(String::as_str), Some(UPDATE_URL));
        assert_eq!(a[a.len() - 2], "--");
    }

    #[test]
    fn failures_are_said_plainly() {
        assert_eq!(
            explain(Some(22), "curl: (22) The requested URL returned error: 404"),
            "the latest release has no update file yet"
        );
        assert_eq!(
            explain(Some(22), "curl: (22) The requested URL returned error: 503"),
            "GitHub refused the request (The requested URL returned error: 503)"
        );
        assert_eq!(
            explain(Some(6), "curl: (6) Could not resolve host"),
            "could not find github.com (no network?)"
        );
        assert_eq!(
            explain(Some(35), "curl: (35) x\u{1b}[2Jy"),
            "could not reach GitHub (x[2Jy)"
        );
    }
}
