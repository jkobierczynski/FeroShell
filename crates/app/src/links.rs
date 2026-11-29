// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Links in the terminal: OSC 8 hyperlinks and plain URLs in the text.
//!
//! Only a few kinds are ever opened: web pages (`http`, `https`) in the
//! browser, and `ssh://` and `sftp://`, which open a tab here. Everything
//! else (`file:`, `javascript:`, custom schemes) is refused, whatever the
//! server sends.

/// The longest link opened, in bytes.
pub const MAX_LEN: usize = 2048;

/// What a link leads to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// A web page, opened in the browser.
    Web(String),
    /// `ssh://[user@]host[:port]`: a terminal tab.
    Ssh(Destination),
    /// `sftp://[user@]host[:port][/path]`: a tab with Files open.
    Sftp(Destination),
}

/// Where an `ssh://` or `sftp://` link connects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Destination {
    pub user: Option<String>,
    pub host: String,
    pub port: Option<u16>,
}

impl Destination {
    /// `[user@]host[:port]`, as the quick connect box takes it.
    #[must_use]
    pub fn text(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let mut s = match &self.user {
            Some(u) => format!("{u}@{host}"),
            None => host,
        };
        if let Some(p) = self.port {
            s.push_str(&format!(":{p}"));
        }
        s
    }
}

/// What `url` leads to, or why it is not opened.
///
/// # Errors
/// A scheme that is never opened, or a malformed link.
pub fn classify(url: &str) -> Result<Target, String> {
    if url.len() > MAX_LEN {
        return Err("the link is too long".into());
    }
    if url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("the link has spaces or control characters".into());
    }
    let Some((scheme, rest)) = url.split_once("://") else {
        return Err("only web, ssh:// and sftp:// links are opened".into());
    };
    match scheme.to_ascii_lowercase().as_str() {
        "http" | "https" => {
            let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
            if host.is_empty() {
                return Err("the link has no host".into());
            }
            Ok(Target::Web(url.to_owned()))
        }
        s @ ("ssh" | "sftp") => {
            let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
            let d = destination(authority)?;
            Ok(if s == "ssh" {
                Target::Ssh(d)
            } else {
                Target::Sftp(d)
            })
        }
        other => Err(format!("{other}: links are not opened")),
    }
}

/// The folder in an `sftp://host/path` link, for the file browser: an
/// absolute path, or one relative to the home folder for `/~/path`
/// (`.` for the home folder itself). `None` without a path.
#[must_use]
pub fn sftp_path(url: &str) -> Option<String> {
    let rest = url.split_once("://")?.1;
    let rest = rest.split(['?', '#']).next().unwrap_or_default();
    let path = &rest[rest.find('/')?..];
    let path = percent_decode(path)?;
    if path.chars().any(char::is_control) {
        return None;
    }
    Some(match path.strip_prefix("/~") {
        Some("" | "/") => ".".to_owned(),
        Some(home) if home.starts_with('/') => home[1..].to_owned(),
        _ if path == "/" => return None,
        _ => path,
    })
}

/// `[user[;params]@]host[:port]` of an ssh/sftp URL (RFC draft
/// `draft-ietf-secsh-scp-sftp-ssh-uri`), percent-decoding the user.
fn destination(authority: &str) -> Result<Destination, String> {
    let (user, hostport) = match authority.rsplit_once('@') {
        Some((u, h)) => {
            // Connection parameters (`;fingerprint=…`) are left out.
            let u = u.split(';').next().unwrap_or_default();
            let u = percent_decode(u).ok_or("the user name is not valid")?;
            if u.is_empty()
                || u.starts_with('-')
                || u.chars().any(|c| c.is_control() || c.is_whitespace())
            {
                return Err("the user name is not valid".into());
            }
            (Some(u), h)
        }
        None => (None, authority),
    };
    let (host, port) = if let Some(v6) = hostport.strip_prefix('[') {
        let (h, tail) = v6.split_once(']').ok_or("the host is not valid")?;
        let port = match tail.strip_prefix(':') {
            Some(p) => Some(p),
            None if tail.is_empty() => None,
            None => return Err("the host is not valid".into()),
        };
        if h.is_empty()
            || !h
                .chars()
                .all(|c| c.is_ascii_hexdigit() || c == ':' || c == '.')
        {
            return Err("the host is not valid".into());
        }
        (h, port)
    } else {
        match hostport.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (hostport, None),
        }
    };
    let port = match port {
        Some(p) => Some(
            p.parse::<u16>()
                .ok()
                .filter(|p| *p > 0)
                .ok_or("the port is not valid")?,
        ),
        None => None,
    };
    let name_ok = !host.is_empty()
        && !host.starts_with(['-', '.'])
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':'));
    if !name_ok {
        return Err("the host is not valid".into());
    }
    Ok(Destination {
        user,
        host: host.to_owned(),
        port,
    })
}

pub fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = s.get(i + 1..i + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// The schemes plain text is searched for.
const SCHEMES: [&str; 4] = ["https://", "http://", "sftp://", "ssh://"];

/// The URLs in one row of text, as `(first column, column after it, url)`.
/// `cells` is the row's characters with their columns. A URL ends at a
/// space or a character URLs leave out (`<>"'` and the like); trailing
/// punctuation is not part of it, nor a closing bracket without its
/// opening one.
#[must_use]
pub fn find_urls(cells: &[(usize, char)]) -> Vec<(usize, usize, String)> {
    let text: Vec<char> = cells.iter().map(|(_, c)| *c).collect();
    let mut found = Vec::new();
    let mut i = 0;
    while i < text.len() {
        let Some(scheme) = SCHEMES.iter().find(|s| starts_with_ci(&text[i..], s)) else {
            i += 1;
            continue;
        };
        // Not in the middle of a word (`xhttp://`).
        if i > 0 && text[i - 1].is_ascii_alphanumeric() {
            i += 1;
            continue;
        }
        let mut end = i + scheme.len();
        while end < text.len() && url_char(text[end]) {
            end += 1;
        }
        // Leave out trailing punctuation and unmatched closing brackets.
        while end > i + scheme.len() {
            let c = text[end - 1];
            let unmatched = |open: char, close: char| {
                c == close
                    && text[i..end].iter().filter(|&&x| x == open).count()
                        < text[i..end].iter().filter(|&&x| x == close).count()
            };
            if matches!(c, '.' | ',' | ';' | ':' | '!' | '?')
                || unmatched('(', ')')
                || unmatched('[', ']')
            {
                end -= 1;
            } else {
                break;
            }
        }
        if end > i + scheme.len() {
            let url: String = text[i..end].iter().collect();
            if url.len() <= MAX_LEN {
                found.push((cells[i].0, cells[end - 1].0 + 1, url));
            }
        }
        i = end.max(i + 1);
    }
    found
}

fn starts_with_ci(text: &[char], prefix: &str) -> bool {
    let p: Vec<char> = prefix.chars().collect();
    text.len() >= p.len() && text.iter().zip(&p).all(|(a, b)| a.eq_ignore_ascii_case(b))
}

/// Characters a URL in plain text can hold.
fn url_char(c: char) -> bool {
    !c.is_whitespace()
        && !c.is_control()
        && !matches!(
            c,
            '<' | '>' | '"' | '\'' | '`' | '{' | '}' | '|' | '\\' | '^'
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn urls(s: &str) -> Vec<(usize, usize, String)> {
        let cells: Vec<(usize, char)> = s.chars().enumerate().collect();
        find_urls(&cells)
    }

    #[test]
    fn finds_urls_in_text() {
        assert_eq!(
            urls("see https://example.com/a?b=1."),
            [(4, 29, "https://example.com/a?b=1".to_owned())]
        );
        assert_eq!(
            urls("(at http://x.org/wiki/A_(b)) and ssh://me@h:22"),
            [
                (4, 27, "http://x.org/wiki/A_(b)".to_owned()),
                (33, 46, "ssh://me@h:22".to_owned())
            ]
        );
        assert_eq!(
            urls("<https://a.b/c>"),
            [(1, 14, "https://a.b/c".to_owned())]
        );
        assert!(urls("xhttps://a.b http:// ftp://a.b").is_empty());
        assert_eq!(urls("HTTPS://A.B")[0].2, "HTTPS://A.B");
    }

    #[test]
    fn columns_follow_wide_characters() {
        // A wide character takes two columns: the URL after it starts at 3.
        let cells = [(0, '界'), (2, ' '), (3, 'h'), (4, 't'), (5, 't'), (6, 'p')];
        let mut cells = cells.to_vec();
        for (n, c) in "://a.b".chars().enumerate() {
            cells.push((7 + n, c));
        }
        assert_eq!(find_urls(&cells), [(3, 13, "http://a.b".to_owned())]);
    }

    #[test]
    fn classifies_what_may_be_opened() {
        assert_eq!(
            classify("https://example.com/x"),
            Ok(Target::Web("https://example.com/x".into()))
        );
        assert_eq!(
            classify("ssh://alice@db.lan:2222"),
            Ok(Target::Ssh(Destination {
                user: Some("alice".into()),
                host: "db.lan".into(),
                port: Some(2222)
            }))
        );
        let d = match classify("sftp://bob%40corp;fingerprint=x@[::1]/srv/data") {
            Ok(Target::Sftp(d)) => d,
            other => panic!("{other:?}"),
        };
        assert_eq!(
            (d.user.as_deref(), d.host.as_str(), d.port),
            (Some("bob@corp"), "::1", None)
        );
        assert_eq!(d.text(), "bob@corp@[::1]");
        for bad in [
            "file:///etc/passwd",
            "javascript://alert(1)",
            "mailto:a@b",
            "ssh://-oProxyCommand=x",
            "ssh://h:99999",
            "ssh://h:0",
            "ssh://a b@h",
            "ssh://@h",
            "ssh://h;x",
            "https://",
            "https://a.b/\u{1b}[31m",
        ] {
            assert!(classify(bad).is_err(), "{bad}");
        }
        assert!(classify(&format!("https://a.b/{}", "x".repeat(MAX_LEN))).is_err());
    }

    #[test]
    fn sftp_link_folder() {
        assert_eq!(sftp_path("sftp://h/var/log").as_deref(), Some("/var/log"));
        assert_eq!(
            sftp_path("sftp://u@h:22/my%20dir?x").as_deref(),
            Some("/my dir")
        );
        assert_eq!(sftp_path("sftp://h/~/src").as_deref(), Some("src"));
        assert_eq!(sftp_path("sftp://h/~").as_deref(), Some("."));
        assert_eq!(sftp_path("sftp://h/"), None);
        assert_eq!(sftp_path("sftp://h"), None);
        assert_eq!(sftp_path("sftp://h/a%0ab"), None);
    }
}
