// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! The text of a script file: `Snippet` blocks of FeroSSH's settings
//! syntax, so script files move between FeroSSH and FeroShell as they are.
//!
//! ```text
//! Snippet "Show interfaces"
//!     Hosts *.lan !printer*
//!     Folder Network
//!     Hotkey F2
//!     When --More--
//!     Line show interfaces $1=brief
//!     Line @expect #
//! ```
//!
//! A keyword is followed by spaces or a `=`; `#` starts a comment line.
//! `Line` and `When` keep their text as written (only the ends trimmed),
//! the others are split into arguments, with `"` around ones that hold
//! spaces.

use std::fmt::Write as _;

use crate::steps::{Snippet, parse_hotkey};

/// A line split into its keyword (lower case) and arguments; `None` for a
/// blank or comment line.
fn split_line(line: &str) -> Option<(String, Vec<String>)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let end = line
        .find(|c: char| c.is_ascii_whitespace() || c == '=')
        .unwrap_or(line.len());
    let (keyword, rest) = line.split_at(end);
    let rest = rest.trim_start();
    let rest = rest.strip_prefix('=').unwrap_or(rest).trim_start();
    let mut args = Vec::new();
    let mut chars = rest.chars().peekable();
    while chars.peek().is_some() {
        while chars.next_if(char::is_ascii_whitespace).is_some() {}
        let mut arg = String::new();
        let mut quoted = false;
        let mut any = false;
        while let Some(&c) = chars.peek() {
            if c == '"' {
                quoted = !quoted;
                any = true;
                chars.next();
            } else if c.is_ascii_whitespace() && !quoted {
                break;
            } else {
                arg.push(c);
                any = true;
                chars.next();
            }
        }
        if any {
            args.push(arg);
        }
    }
    Some((keyword.to_ascii_lowercase(), args))
}

/// What follows a line's keyword, as written.
fn raw_rest(line: &str) -> String {
    let line = line.trim();
    let end = line
        .find(|c: char| c.is_ascii_whitespace() || c == '=')
        .unwrap_or(line.len());
    let rest = line.get(end..).unwrap_or_default().trim_start();
    let rest = rest.strip_prefix('=').unwrap_or(rest);
    rest.trim().to_owned()
}

/// A line's text with control characters dropped and the ends trimmed,
/// so it stays one line of the file.
fn clean(text: &str) -> String {
    let kept: String = text.chars().filter(|c| !c.is_control()).collect();
    kept.trim().to_owned()
}

/// Quotes an argument that holds spaces; drops characters that would
/// break the line.
fn arg(text: &str) -> String {
    let clean: String = text
        .chars()
        .filter(|c| !c.is_control() && *c != '"')
        .collect();
    if clean.is_empty() || clean.contains([' ', '\t', '=', '#']) {
        format!("\"{clean}\"")
    } else {
        clean
    }
}

/// Every `Snippet` block in `text`, in order. Lines before the first
/// block, and unknown keywords, are skipped.
pub fn parse_blocks(text: &str) -> Vec<Snippet> {
    let mut out: Vec<Snippet> = Vec::new();
    let mut open = false;
    for line in text.lines() {
        let Some((keyword, args)) = split_line(line) else {
            continue;
        };
        let joined = args.join(" ");
        if keyword == "snippet" {
            let name = clean(&joined);
            open = !name.is_empty();
            if open {
                out.push(Snippet {
                    name,
                    ..Snippet::default()
                });
            }
            continue;
        }
        let Some(x) = out.last_mut().filter(|_| open) else {
            continue;
        };
        match keyword.as_str() {
            "line" => x.lines.push(clean(&raw_rest(line))),
            "hosts" => x.hosts.extend(args),
            "folder" if !joined.is_empty() => x.folders.push(clean(&joined)),
            "hotkey" => x.hotkey = parse_hotkey(&joined).ok().flatten(),
            "when" => x.when = clean(&raw_rest(line)),
            _ => {}
        }
    }
    out
}

/// A script as a `Snippet` block. Empty for a script without a name.
pub fn snippet_block(snippet: &Snippet) -> String {
    let mut out = String::new();
    let name = clean(&snippet.name);
    if name.is_empty() {
        return out;
    }
    let _ = writeln!(out, "Snippet {}", arg(&name));
    let hosts: Vec<String> = snippet
        .hosts
        .iter()
        .map(|h| arg(h))
        .filter(|h| !h.starts_with('"'))
        .collect();
    if !hosts.is_empty() {
        let _ = writeln!(out, "    Hosts {}", hosts.join(" "));
    }
    for f in &snippet.folders {
        let f = clean(f);
        if !f.is_empty() {
            let _ = writeln!(out, "    Folder {f}");
        }
    }
    if let Some(n) = snippet.hotkey {
        let _ = writeln!(out, "    Hotkey F{n}");
    }
    // A text that starts with `=` gets one of its own after the keyword,
    // since the reader takes one `=` there as the separator.
    let sep = |t: &str| if t.starts_with('=') { " = " } else { " " };
    let when = clean(&snippet.when);
    if !when.is_empty() {
        let _ = writeln!(out, "    When{}{when}", sep(&when));
    }
    for l in &snippet.lines {
        let l = clean(l);
        let _ = writeln!(out, "    Line{}{l}", sep(&l));
    }
    out
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let s = Snippet {
            name: "Show it all".into(),
            hosts: vec!["*.lan".into(), "!printer*".into()],
            folders: vec!["Lab / Switches".into()],
            hotkey: Some(3),
            when: "--More--".into(),
            lines: vec![
                "show run $1=brief".into(),
                "=weird".into(),
                String::new(),
                "@expect #".into(),
            ],
            ..Snippet::default()
        };
        let text = snippet_block(&s);
        let back = parse_blocks(&text);
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].name, s.name);
        assert_eq!(back[0].hosts, s.hosts);
        assert_eq!(back[0].folders, s.folders);
        assert_eq!(back[0].hotkey, s.hotkey);
        assert_eq!(back[0].when, s.when);
        assert_eq!(back[0].lines, s.lines);
    }

    #[test]
    fn hand_written() {
        let text = "# comment\nLine stray\nSnippet=a\n  line = one\n  HOSTS \"x y\" z\nSnippet \"\"\n  Line lost\nSnippet b\nLine two\n";
        let s = parse_blocks(text);
        assert_eq!(s.len(), 2);
        assert_eq!(s[0].name, "a");
        assert_eq!(s[0].lines, vec!["one"]);
        assert_eq!(s[0].hosts, vec!["x y", "z"]);
        assert_eq!(s[1].lines, vec!["two"]);
    }

    #[test]
    fn a_line_cannot_start_another_block() {
        let s = Snippet {
            name: "x\nSnippet evil".into(),
            lines: vec!["a\nSnippet evil\n    Line rm -rf".into()],
            ..Snippet::default()
        };
        let back = parse_blocks(&snippet_block(&s));
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].lines.len(), 1);
    }
}
