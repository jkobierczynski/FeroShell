// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Command-line options shared by both prototypes.

use std::path::PathBuf;

/// How to authenticate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Auth {
    /// A private key file (unencrypted; passphrases are phase 3).
    Key(PathBuf),
    /// The system SSH agent.
    Agent,
}

/// Options for one SSH terminal.
#[derive(Debug, Clone)]
pub struct Config {
    /// Server.
    pub host: String,
    /// Port.
    pub port: u16,
    /// User name.
    pub user: String,
    /// Authentication.
    pub auth: Auth,
    /// `known_hosts` file.
    pub known_hosts: PathBuf,
    /// Accept `ssh-rsa` with SHA-2 (off by default).
    pub allow_rsa: bool,
    /// Accept an unknown host key without asking (tests only).
    pub accept_new: bool,
    /// Monospace font family (a system font).
    pub font_family: String,
    /// Font size in points.
    pub font_size: f32,
    /// Initial window size in logical pixels.
    pub window: (f32, f32),
}

/// The platform's usual monospace font.
#[must_use]
pub fn default_font_family() -> &'static str {
    if cfg!(target_os = "macos") {
        "Menlo"
    } else if cfg!(windows) {
        "Consolas"
    } else {
        "DejaVu Sans Mono"
    }
}

/// Usage text.
pub const USAGE: &str = "usage: PROG --host HOST [--port N] --user USER (--key FILE | --agent)
       [--known-hosts FILE] [--allow-rsa] [--accept-new] [--font FAMILY] [--font-size PT]
       [--window WxH]";

impl Config {
    /// Parse `std::env::args()`. Prints usage and exits on errors.
    #[must_use]
    pub fn from_args() -> Self {
        match Self::parse(std::env::args().skip(1)) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("{e}\n{USAGE}");
                std::process::exit(2)
            }
        }
    }

    /// Parse arguments (without the program name).
    ///
    /// # Errors
    /// A message describing the problem.
    pub fn parse(args: impl IntoIterator<Item = String>) -> Result<Self, String> {
        let mut host = None;
        let mut port = 22;
        let mut user = None;
        let mut auth = None;
        let mut known_hosts = None;
        let mut allow_rsa = false;
        let mut accept_new = false;
        let mut font_family = default_font_family().to_owned();
        let mut font_size = 14.0;
        let mut window = (900.0, 560.0);
        let mut it = args.into_iter();
        while let Some(arg) = it.next() {
            let mut val = || it.next().ok_or_else(|| format!("{arg} needs a value"));
            match arg.as_str() {
                "--host" => host = Some(val()?),
                "--port" => port = val()?.parse().map_err(|_| "bad --port")?,
                "--user" => user = Some(val()?),
                "--key" => auth = Some(Auth::Key(PathBuf::from(val()?))),
                "--agent" => auth = Some(Auth::Agent),
                "--known-hosts" => known_hosts = Some(PathBuf::from(val()?)),
                "--allow-rsa" => allow_rsa = true,
                "--accept-new" => accept_new = true,
                "--font" => font_family = val()?,
                "--font-size" => font_size = val()?.parse().map_err(|_| "bad --font-size")?,
                "--window" => {
                    let v = val()?;
                    let (w, h) = v.split_once('x').ok_or("bad --window, use WxH")?;
                    window = (
                        w.parse().map_err(|_| "bad --window")?,
                        h.parse().map_err(|_| "bad --window")?,
                    );
                }
                "-h" | "--help" => return Err(String::new()),
                other => return Err(format!("unknown argument {other}")),
            }
        }
        let known_hosts = known_hosts
            .or_else(feroshell_platform::default_known_hosts)
            .ok_or("no home directory; pass --known-hosts")?;
        Ok(Self {
            host: host.ok_or("--host is required")?,
            port,
            user: user.ok_or("--user is required")?,
            auth: auth.ok_or("--key or --agent is required")?,
            known_hosts,
            allow_rsa,
            accept_new,
            font_family,
            font_size,
            window,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    #[test]
    fn parses_minimal_args() {
        let c = Config::parse(args("--host h --user u --agent --known-hosts kh")).unwrap();
        assert_eq!(c.host, "h");
        assert_eq!(c.port, 22);
        assert_eq!(c.auth, Auth::Agent);
        assert!(!c.accept_new);
    }

    #[test]
    fn requires_auth() {
        assert!(Config::parse(args("--host h --user u --known-hosts kh")).is_err());
    }
}
