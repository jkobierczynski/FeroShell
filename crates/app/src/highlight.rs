// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Keyword highlighting: words and patterns in the output drawn in a
//! colour of their own (errors red, warnings amber, IP addresses blue, and
//! the user's own rules), and rules that stop the view following new output
//! when they match, so the line stays in sight.
//!
//! Patterns use `regex-automata`'s meta regex (already in the tree through
//! `alacritty_terminal`), with size limits so no pattern can make the window
//! slow. Highlighting looks at the rows on screen only; the colours are the
//! view's, the terminal's own text and colours are not changed.

use std::sync::{Arc, LazyLock, PoisonError, RwLock};

use regex_automata::meta::Regex;
use regex_automata::util::syntax;
use serde::{Deserialize, Serialize};

use crate::render::Rgb;

/// The pattern that stands for IP addresses (v4 and v6, with an optional
/// `/prefix`), checked as real addresses.
pub const IP: &str = "@ip";

/// One rule, as saved in the settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HighlightRule {
    /// Shown in the settings and in the "stopped" notice.
    pub name: String,
    /// Text to find, a regular expression, or [`IP`].
    pub pattern: String,
    /// `pattern` is a regular expression (else plain text, whole words).
    pub regex: bool,
    pub case_sensitive: bool,
    /// `#rrggbb`.
    pub colour: String,
    /// Colour the background (the text then dark) instead of the text.
    pub background: bool,
    /// Stop following new output when this matches.
    pub stop: bool,
    pub enabled: bool,
}

impl Default for HighlightRule {
    fn default() -> Self {
        Self {
            name: String::new(),
            pattern: String::new(),
            regex: false,
            case_sensitive: false,
            colour: "#e0b040".into(),
            background: false,
            stop: false,
            enabled: true,
        }
    }
}

impl HighlightRule {
    /// The rules a new installation starts with.
    #[must_use]
    pub fn defaults() -> Vec<Self> {
        vec![
            Self {
                name: "Errors".into(),
                pattern: r"\b(error|errors|err|failed|failure|fatal|panic|panicked|denied|refused|exception|critical)\b".into(),
                regex: true,
                colour: "#f05a5a".into(),
                ..Self::default()
            },
            Self {
                name: "Warnings".into(),
                pattern: r"\b(warn|warning|warnings|deprecated)\b".into(),
                regex: true,
                colour: "#e0b040".into(),
                ..Self::default()
            },
            Self {
                name: "IP addresses".into(),
                pattern: IP.into(),
                colour: "#5ab4e6".into(),
                ..Self::default()
            },
        ]
    }

    /// The regular expression this rule searches with.
    fn regex_source(&self) -> String {
        if self.pattern == IP {
            return IP_CANDIDATE.into();
        }
        if self.regex {
            return self.pattern.clone();
        }
        // Whole words: a boundary where the text starts or ends with a
        // word character.
        let word = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
        format!(
            "{}{}{}",
            if word(self.pattern.chars().next()) {
                r"\b"
            } else {
                ""
            },
            escape(&self.pattern),
            if word(self.pattern.chars().last()) {
                r"\b"
            } else {
                ""
            }
        )
    }
}

/// Text that may be an IP address; [`real_ip`] decides.
const IP_CANDIDATE: &str = r"(?:\b(?:\d{1,3}\.){3}\d{1,3}\b|(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?:(?:\d{1,3}\.){3}\d{1,3})?)(?:/\d{1,3}\b)?";

/// Whether `text` (from [`IP_CANDIDATE`]) is an IP address, and how much
/// of it (a v6 match can take a trailing `:`).
fn real_ip(text: &str) -> Option<usize> {
    let (addr, prefix) = match text.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (text, None),
    };
    let trimmed = if addr.contains("::") {
        addr
    } else {
        addr.trim_end_matches(':')
    };
    let ip: std::net::IpAddr = trimmed.parse().ok()?;
    // `::` alone, `1::` and the like read too much into text such as
    // `std::` or times; ask for some digits in a v6 address.
    if ip.is_ipv6() && trimmed.chars().filter(char::is_ascii_hexdigit).count() < 4 {
        return None;
    }
    let max = if ip.is_ipv4() { 32 } else { 128 };
    match prefix {
        Some(p) if p.parse::<u32>().is_ok_and(|n| n <= max) && trimmed.len() == addr.len() => {
            Some(text.len())
        }
        _ => Some(trimmed.len()),
    }
}

/// `text` as a pattern matching it literally.
fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len() * 2);
    for c in text.chars() {
        if "\\.+*?()|[]{}^$#&-~".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// A rule ready to search with.
#[derive(Debug)]
struct Compiled {
    name: String,
    regex: Regex,
    ip: bool,
    fg: Rgb,
    background: bool,
    stop: bool,
}

/// Why a rule's pattern cannot be used.
///
/// # Errors
/// An invalid regular expression or colour, or one too large.
pub fn check(rule: &HighlightRule) -> Result<(), String> {
    compile(rule).map(|_| ())
}

fn compile(rule: &HighlightRule) -> Result<Compiled, String> {
    if rule.pattern.trim().is_empty() {
        return Err("the pattern is empty".into());
    }
    let fg = parse_colour(&rule.colour).ok_or("the colour is not #rrggbb")?;
    let regex = Regex::builder()
        .syntax(syntax::Config::new().case_insensitive(!rule.case_sensitive))
        .configure(
            Regex::config()
                .nfa_size_limit(Some(1 << 20))
                .hybrid_cache_capacity(1 << 20),
        )
        .build(&rule.regex_source())
        .map_err(|e| format!("the pattern is not valid: {e}"))?;
    Ok(Compiled {
        name: rule.name.clone(),
        regex,
        ip: rule.pattern == IP,
        fg,
        background: rule.background,
        stop: rule.stop,
    })
}

/// `#rrggbb` as a colour.
#[must_use]
pub fn parse_colour(s: &str) -> Option<Rgb> {
    let h = s.trim().strip_prefix('#')?;
    if h.len() != 6 || !h.is_ascii() {
        return None;
    }
    let v = u32::from_str_radix(h, 16).ok()?;
    let [_, r, g, b] = v.to_be_bytes();
    Some(Rgb(r, g, b))
}

/// A highlighted span of one row, in byte offsets of its text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    pub start: usize,
    pub end: usize,
    pub colour: Rgb,
    pub background: bool,
}

/// The rules in use.
#[derive(Debug, Default)]
pub struct Highlighter {
    rules: Vec<Compiled>,
    /// Highlighting is on (the stop rules work either way).
    pub enabled: bool,
}

impl Highlighter {
    /// Compile the enabled rules; ones that do not compile are left out
    /// (the settings show why).
    #[must_use]
    pub fn new(rules: &[HighlightRule], enabled: bool) -> Self {
        Self {
            rules: rules
                .iter()
                .filter(|r| r.enabled)
                .filter_map(|r| compile(r).ok())
                .collect(),
            enabled,
        }
    }

    fn matches<'a>(
        &'a self,
        c: &'a Compiled,
        text: &'a str,
    ) -> impl Iterator<Item = (usize, usize)> + 'a {
        let _ = self;
        c.regex.find_iter(text).filter_map(move |m| {
            if m.is_empty() {
                return None;
            }
            if c.ip {
                // Not part of a longer dotted or worded run (`v1.2.3.4.5`).
                let before = text[..m.start()].chars().next_back();
                if before.is_some_and(|b| b == '.' || b == ':' || b.is_alphanumeric()) {
                    return None;
                }
                let len = real_ip(&text[m.start()..m.end()])?;
                let mut after = text[m.start() + len..].chars();
                match (after.next(), after.next()) {
                    (Some(a), _) if a.is_alphanumeric() || a == '_' => return None,
                    (Some('.'), Some(d)) if d.is_ascii_digit() => return None,
                    _ => {}
                }
                return Some((m.start(), m.start() + len));
            }
            Some((m.start(), m.end()))
        })
    }

    /// The spans to colour in one row of text. Earlier rules win where
    /// matches overlap.
    #[must_use]
    pub fn spans(&self, text: &str) -> Vec<Span> {
        let mut out: Vec<Span> = Vec::new();
        if !self.enabled {
            return out;
        }
        for c in &self.rules {
            for (start, end) in self.matches(c, text) {
                if out.iter().any(|s| start < s.end && s.start < end) {
                    continue;
                }
                out.push(Span {
                    start,
                    end,
                    colour: c.fg,
                    background: c.background,
                });
            }
        }
        out
    }

    /// The name of the first stop rule matching `line`.
    #[must_use]
    pub fn stop_match(&self, line: &str) -> Option<&str> {
        self.rules
            .iter()
            .filter(|c| c.stop)
            .find(|c| self.matches(c, line).next().is_some())
            .map(|c| c.name.as_str())
    }

    /// Whether any rule stops following.
    #[must_use]
    pub fn has_stop(&self) -> bool {
        self.rules.iter().any(|c| c.stop)
    }

    /// Where the first stop rule matching `line` matches (byte offsets).
    #[must_use]
    pub fn stop_span(&self, line: &str) -> Option<(usize, usize)> {
        self.rules
            .iter()
            .filter(|c| c.stop)
            .find_map(|c| self.matches(c, line).next())
    }

    /// Edit › Stop following at a match: one stop rule for `pattern`, a
    /// regular expression (case-insensitive unless it has a capital).
    ///
    /// # Errors
    /// The pattern is empty or not a valid regular expression.
    pub fn stop_at(pattern: &str) -> Result<Self, String> {
        let rule = HighlightRule {
            name: pattern.to_owned(),
            pattern: pattern.to_owned(),
            regex: true,
            case_sensitive: pattern.chars().any(char::is_uppercase),
            stop: true,
            ..HighlightRule::default()
        };
        Ok(Self {
            rules: vec![compile(&rule)?],
            enabled: false,
        })
    }

    /// The pattern of a [`Highlighter::stop_at`].
    #[must_use]
    pub fn pattern(&self) -> Option<&str> {
        self.rules.first().map(|c| c.name.as_str())
    }
}

/// The rules in use everywhere (set from the settings).
static CURRENT: LazyLock<RwLock<Arc<Highlighter>>> =
    LazyLock::new(|| RwLock::new(Arc::new(Highlighter::default())));

/// The rules in use.
#[must_use]
pub fn current() -> Arc<Highlighter> {
    CURRENT
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

/// Use these rules from now on.
pub fn set(h: Highlighter) {
    *CURRENT.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(h);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(h: &Highlighter, line: &str) -> Vec<String> {
        h.spans(line)
            .iter()
            .map(|s| line[s.start..s.end].to_owned())
            .collect()
    }

    #[test]
    fn default_rules() {
        let h = Highlighter::new(&HighlightRule::defaults(), true);
        assert_eq!(
            texts(
                &h,
                "ERROR: connect to 10.0.0.1:22 refused; warning: deprecated"
            ),
            ["ERROR", "refused", "warning", "deprecated", "10.0.0.1"]
        );
        // Whole words only.
        assert!(texts(&h, "terror errand warnings_x").is_empty());
        assert_eq!(
            texts(&h, "route 192.168.1.0/24 dev eth0"),
            ["192.168.1.0/24"]
        );
        assert_eq!(
            texts(&h, "inet6 fe80::1c2b:3cff:fe4d:5e6f/64"),
            ["fe80::1c2b:3cff:fe4d:5e6f/64"]
        );
        assert_eq!(texts(&h, "addr 2001:db8::1 up"), ["2001:db8::1"]);
        // Not addresses: versions, times, C++ paths, 999s.
        for line in [
            "v1.2.3.4.5",
            "at 12:30:45",
            "std::vector<int>",
            "999.1.1.1",
            "a::b",
        ] {
            assert!(texts(&h, line).is_empty(), "{line}");
        }
    }

    #[test]
    fn plain_text_rules_and_options() {
        let rules = [HighlightRule {
            name: "Deploy".into(),
            pattern: "deploy.done (1)".into(),
            case_sensitive: true,
            colour: "#00ff00".into(),
            background: true,
            stop: true,
            ..HighlightRule::default()
        }];
        let h = Highlighter::new(&rules, true);
        assert_eq!(texts(&h, "x deploy.done (1) y"), ["deploy.done (1)"]);
        assert!(texts(&h, "Deploy.done (1)").is_empty());
        assert!(
            texts(&h, "deployXdone (1)").is_empty(),
            "the dot is literal"
        );
        let s = h.spans("deploy.done (1)")[0];
        assert_eq!((s.colour, s.background), (Rgb(0, 255, 0), true));
        assert_eq!(h.stop_match("deploy.done (1)"), Some("Deploy"));
        assert!(h.has_stop());
        // Off: no colours, but stop rules still work.
        let off = Highlighter::new(&rules, false);
        assert!(off.spans("deploy.done (1)").is_empty());
        assert_eq!(off.stop_match("deploy.done (1)"), Some("Deploy"));
    }

    #[test]
    fn bad_rules_are_reported_and_skipped() {
        let bad = HighlightRule {
            pattern: "(".into(),
            regex: true,
            ..HighlightRule::default()
        };
        assert!(check(&bad).is_err());
        let colour = HighlightRule {
            pattern: "x".into(),
            colour: "red".into(),
            ..HighlightRule::default()
        };
        assert!(check(&colour).is_err());
        assert!(Highlighter::new(&[bad, colour], true).rules.is_empty());
        // A huge pattern is refused, not compiled.
        let huge = HighlightRule {
            pattern: "(a|b|c|d){1000}{1000}".into(),
            regex: true,
            ..HighlightRule::default()
        };
        assert!(check(&huge).is_err());
    }

    #[test]
    fn stop_at_a_pattern() {
        let h = Highlighter::stop_at("BOOM[0-9]+").unwrap();
        assert_eq!(h.pattern(), Some("BOOM[0-9]+"));
        assert!(h.has_stop());
        assert_eq!(h.stop_span("line 50 BOOM42 here"), Some((8, 14)));
        // A capital makes it case-sensitive; without, it is not.
        assert_eq!(h.stop_match("boom42"), None);
        assert!(
            Highlighter::stop_at("boom")
                .unwrap()
                .stop_match("BOOM")
                .is_some()
        );
        assert!(Highlighter::stop_at("(").is_err());
        assert!(Highlighter::stop_at(" ").is_err());
    }
}
