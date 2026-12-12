// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Session › Replace host key…, as FeroSSH's: after a host key change the
//! user knows the reason for, the host's stored keys go and the key the
//! server presented is trusted on the next login without a third
//! question (the session checks the fingerprint the user saw).
//!
//! Only that host's entries change. A hashed line, or a line naming only
//! this host, goes; on a line shared with other hosts it is taken out of
//! the list; a wildcard line that covered it gets a `!host` exclusion, so
//! the other hosts keep their keys. `@cert-authority` and `@revoked`
//! lines stay as they are.

use std::path::Path;

use fero_core::hostkeys::{self, LineKind};

/// What forgetting a host changes in a `known_hosts` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// The file's new text.
    pub text: String,
    /// Lines removed whole.
    pub removed: usize,
    /// Lines the host was taken out of, or excluded from.
    pub edited: usize,
}

/// `text` without the host keys of `host` on `port`.
///
/// # Errors
/// A line would still trust a key for the host afterwards (which the
/// rules above should never leave, so nothing is written).
pub fn forget(text: &str, host: &str, port: u16) -> Result<Plan, String> {
    let token = hostkeys::host_name(host, port);
    let listing = hostkeys::list(text.as_bytes());
    let mut out = String::with_capacity(text.len());
    let (mut removed, mut edited) = (0, 0);
    for (i, raw) in text.split_inclusive('\n').enumerate() {
        let entry = listing
            .iter()
            .find(|l| l.line == i + 1)
            .filter(|l| l.kind == LineKind::HostKey && l.matches_host(host, port));
        let Some(entry) = entry else {
            out.push_str(raw);
            continue;
        };
        let Some(patterns) = entry.hosts.as_deref() else {
            // A hashed name is one host: the line goes.
            removed += 1;
            continue;
        };
        let rest: Vec<&str> = patterns
            .split(',')
            .filter(|p| !p.eq_ignore_ascii_case(&token))
            .collect();
        if !rest.iter().any(|p| !p.starts_with('!')) {
            removed += 1;
            continue;
        }
        let mut list = rest.join(",");
        // Still matched (a wildcard): exclude the host.
        if probe(&list, host, port) {
            list.push_str(",!");
            list.push_str(&token);
        }
        let indent = raw.len() - raw.trim_start().len();
        let Some(tail) = raw.trim_start().strip_prefix(patterns) else {
            return Err(format!("line {} could not be changed", i + 1));
        };
        out.push_str(&raw[..indent]);
        out.push_str(&list);
        out.push_str(tail);
        edited += 1;
    }
    let left = hostkeys::list(out.as_bytes())
        .into_iter()
        .filter(|l| l.kind == LineKind::HostKey && l.matches_host(host, port))
        .count();
    if left > 0 {
        return Err(format!(
            "{left} line{} would still hold a key for {token}",
            if left == 1 { "" } else { "s" }
        ));
    }
    Ok(Plan {
        text: out,
        removed,
        edited,
    })
}

/// Whether the pattern list `list` matches the host.
fn probe(list: &str, host: &str, port: u16) -> bool {
    // A made-up key: only the host field matters here.
    let line = format!(
        "{list} ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n"
    );
    hostkeys::list(line.as_bytes())
        .first()
        .is_some_and(|l| l.matches_host(host, port))
}

/// Forgets the host in the file at `path` (a link is followed, so the
/// file it points to changes and the link stays). A missing file has
/// nothing to forget.
///
/// # Errors
/// The file could not be read or written, or [`forget`] refused.
pub fn forget_in_file(path: &Path, host: &str, port: u16) -> Result<Plan, String> {
    let real = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_owned());
    let data = match std::fs::read(&real) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    let text =
        String::from_utf8(data).map_err(|_| format!("{} is not UTF-8 text", path.display()))?;
    let plan = forget(&text, host, port)?;
    if plan.removed + plan.edited > 0 {
        feroshell_platform::write_file_atomic(&real, plan.text.as_bytes())
            .map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(plan)
}

/// The host and port of a `known_hosts` name (`host` or `[host]:port`).
#[must_use]
pub fn parse_token(token: &str) -> (String, u16) {
    if let Some(rest) = token.strip_prefix('[')
        && let Some((host, port)) = rest.split_once("]:")
        && let Ok(port) = port.parse()
    {
        return (host.to_owned(), port);
    }
    (token.to_owned(), 22)
}

/// The first question.
#[must_use]
pub fn first_question(host: &str, presented: &str, expected: &[String]) -> String {
    let mut on_record: Vec<&str> = Vec::new();
    for e in expected {
        if !on_record.contains(&e.as_str()) {
            on_record.push(e);
        }
    }
    format!(
        "Replace the stored host key of {host}?\n\nThe server now offers:\n{presented}\n\nOn \
         record:\n{}\n\nOnly do this if you have checked this fingerprint with the server's \
         administrator or on the server's console. If the key changed unexpectedly, someone \
         may be intercepting the connection.",
        on_record.join("\n")
    )
}

/// The second question.
#[must_use]
pub fn second_question(host: &str, presented: &str) -> String {
    format!(
        "FeroShell will forget every stored key of {host} and trust\n{presented}\n\n\
         from now on. A server that offers any other key on the next login is asked about \
         as a new host."
    )
}

/// What the tab says once the old keys are gone.
#[must_use]
pub fn done_note(host: &str, plan: &Plan) -> String {
    let mut parts = Vec::new();
    if plan.removed > 0 {
        parts.push(format!(
            "{} line{} removed",
            plan.removed,
            if plan.removed == 1 { "" } else { "s" }
        ));
    }
    if plan.edited > 0 {
        parts.push(format!(
            "{} shared line{} changed",
            plan.edited,
            if plan.edited == 1 { "" } else { "s" }
        ));
    }
    if parts.is_empty() {
        format!("No stored key of {host} was left to remove; reconnecting")
    } else {
        format!(
            "The old host key of {host} was forgotten ({}); reconnecting",
            parts.join(", ")
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const K: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

    fn key() -> russh::keys::ssh_key::PublicKey {
        russh::keys::ssh_key::PublicKey::from_openssh(K).unwrap()
    }

    #[test]
    fn a_hashed_or_own_line_goes() {
        let hashed = hostkeys::format_entry("web.example", 22, &key(), true).unwrap();
        let text = format!("{hashed}\nweb.example {K} me\nother.example {K}\n");
        let p = forget(&text, "web.example", 22).unwrap();
        assert_eq!(p.removed, 2);
        assert_eq!(p.edited, 0);
        assert_eq!(p.text, format!("other.example {K}\n"));
    }

    #[test]
    fn shared_and_wildcard_lines_keep_the_others() {
        let text = format!(
            "web.example,db.example {K}\r\n*.example {K} all\n[web.example]:2222 {K}\n\
             @cert-authority *.example {K}\n@revoked web.example {K}\n"
        );
        let p = forget(&text, "web.example", 22).unwrap();
        assert_eq!((p.removed, p.edited), (0, 2));
        assert!(
            p.text.starts_with(&format!("db.example {K}\r\n")),
            "{}",
            p.text
        );
        assert!(
            p.text
                .contains(&format!("*.example,!web.example {K} all\n"))
        );
        // Another port is another host; markers stay.
        assert!(p.text.contains(&format!("[web.example]:2222 {K}\n")));
        assert!(p.text.contains("@cert-authority *.example"));
        assert!(p.text.contains("@revoked web.example"));
        // A port of its own.
        let p = forget(&text, "web.example", 2222).unwrap();
        assert!(!p.text.contains("[web.example]:2222"));
    }

    #[test]
    fn a_line_left_with_only_exclusions_goes() {
        let text = format!("web.example,!db.example {K}\n");
        let p = forget(&text, "web.example", 22).unwrap();
        assert_eq!(p.removed, 1);
        assert!(p.text.is_empty());
    }

    #[test]
    fn tokens() {
        assert_eq!(parse_token("web.example"), ("web.example".into(), 22));
        assert_eq!(
            parse_token("[web.example]:2222"),
            ("web.example".into(), 2222)
        );
        assert_eq!(parse_token("[::1]:22"), ("::1".into(), 22));
    }

    #[test]
    fn the_agreed_key_only() {
        let k = key();
        let u = fero_core::hostkeys::UnknownHostKey::new("Web.Example", 2222, &k);
        let t = crate::session::TrustedKey {
            host: "web.example".into(),
            port: 2222,
            fingerprint: u.fingerprint.clone(),
        };
        assert!(t.covers(&u));
        assert!(!t.covers(&fero_core::hostkeys::UnknownHostKey::new(
            "web.example",
            22,
            &k
        )));
        let other = crate::session::TrustedKey {
            fingerprint: "SHA256:something-else".into(),
            ..t
        };
        assert!(!other.covers(&u));
    }

    #[test]
    fn nothing_to_forget_changes_nothing() {
        let text = format!("other.example {K}\n# comment\n");
        let p = forget(&text, "web.example", 22).unwrap();
        assert_eq!(p.text, text);
        assert_eq!((p.removed, p.edited), (0, 0));
    }

    #[test]
    fn the_file_through_a_link() {
        let dir = std::env::temp_dir().join(format!("fs-replace-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let real = dir.join("real");
        std::fs::write(&real, format!("web.example {K}\nkeep.example {K}\n")).unwrap();
        #[cfg(unix)]
        {
            let link = dir.join("known_hosts");
            std::os::unix::fs::symlink(&real, &link).unwrap();
            let p = forget_in_file(&link, "web.example", 22).unwrap();
            assert_eq!(p.removed, 1);
            assert!(
                std::fs::symlink_metadata(&link)
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );
            assert_eq!(
                std::fs::read_to_string(&real).unwrap(),
                format!("keep.example {K}\n")
            );
        }
        assert!(forget_in_file(&dir.join("missing"), "web.example", 22).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
