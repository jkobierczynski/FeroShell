// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Security rules by tag, folder or host pattern, as FeroSSH's
//! `SecurityRule`: what a connection may not do, whatever its own settings
//! say. A rule can only tighten: every rule that matches adds its limits,
//! and none takes one away.
//!
//! In `settings.toml`:
//!
//! ```toml
//! [[security_rules]]
//! tags = ["production"]
//! folders = ["Customers"]
//! hosts = ["*.bank.example"]
//! keys_only = true
//! save_password = false
//! forward_agent = false
//! clipboard = false
//! confirm_connect = true
//! log_session = true
//! ```
//!
//! A value that would loosen (`forward_agent = true`) sets nothing. A key
//! this FeroShell does not know, or a known key with a value it cannot
//! read (`keys_only = "yes"`), is kept and written back unchanged, but
//! not applied: the list marks the rule with ⚠ and a connection it covers
//! says so.

use std::fmt::Write as _;

use fero_core::config::Profile;
use fero_core::ssh_config::match_pattern;
use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// What a connection may not do. `Default` is no limit at all.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct Policy {
    /// Log in with a key, the agent or a security key: no password.
    pub keys_only: bool,
    /// No key passphrase read from, or kept in, the keychain.
    pub no_saved_password: bool,
    /// No agent forwarding.
    pub no_agent_forwarding: bool,
    /// The server may not set this computer's clipboard.
    pub no_clipboard: bool,
    /// Ask before connecting.
    pub confirm_connect: bool,
    /// Keep a session log, which cannot be turned off.
    pub log_session: bool,
}

/// Each limit: its name in the Security rules dialog and its key in the
/// file, with the value that sets it, in the order the dialog shows them.
pub const LIMITS: [(&str, &str, bool); 6] = [
    ("Keys only: no password logins", "keys_only", true),
    ("No saved passphrases", "save_password", false),
    ("No agent forwarding", "forward_agent", false),
    ("No clipboard writes from the server", "clipboard", false),
    ("Ask before connecting", "confirm_connect", true),
    ("Always log the session", "log_session", true),
];

impl Policy {
    /// Whether no limit is set.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// Adds `other`'s limits to these.
    pub fn tighten(&mut self, other: &Policy) {
        let mut flags = self.flags();
        for (f, o) in flags.iter_mut().zip(other.flags()) {
            *f |= o;
        }
        *self = Self::from_flags(&flags);
    }

    /// These limits with `other`'s added.
    #[must_use]
    pub fn tightened(mut self, other: &Policy) -> Self {
        self.tighten(other);
        self
    }

    /// The limits as on/off, in the order of [`LIMITS`].
    #[must_use]
    pub fn flags(&self) -> [bool; 6] {
        [
            self.keys_only,
            self.no_saved_password,
            self.no_agent_forwarding,
            self.no_clipboard,
            self.confirm_connect,
            self.log_session,
        ]
    }

    /// Limits from on/off in the order of [`LIMITS`]; missing ones are off.
    #[must_use]
    pub fn from_flags(flags: &[bool]) -> Self {
        let on = |i: usize| flags.get(i).copied().unwrap_or(false);
        Policy {
            keys_only: on(0),
            no_saved_password: on(1),
            no_agent_forwarding: on(2),
            no_clipboard: on(3),
            confirm_connect: on(4),
            log_session: on(5),
        }
    }

    /// The limits in words, for the line a connection shows.
    #[must_use]
    pub fn describe(&self) -> Vec<&'static str> {
        const WORDS: [&str; 6] = [
            "keys only",
            "no saved passphrase",
            "no agent forwarding",
            "no clipboard",
            "confirm before connecting",
            "session logged",
        ];
        self.flags()
            .into_iter()
            .zip(WORDS)
            .filter_map(|(on, w)| on.then_some(w))
            .collect()
    }

    /// The limits `self` has that `now` does not.
    #[must_use]
    pub fn lost_in(&self, now: &Policy) -> Policy {
        let flags: Vec<bool> = self
            .flags()
            .into_iter()
            .zip(now.flags())
            .map(|(was, is)| was && !is)
            .collect();
        Policy::from_flags(&flags)
    }
}

/// One rule: which connections, and the limits they get.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SecurityRule {
    /// `Host`-style patterns (`!` rules one out), matched against the
    /// connection's name and the machine it reaches.
    pub hosts: Vec<String>,
    /// Tag patterns (`prod*`), any case: a connection's group (for a
    /// host in `~/.ssh/config`, its `# folder:`).
    pub tags: Vec<String>,
    /// Folder patterns (`Customers`, `Customers/*`): a connection's group,
    /// `/` between levels; a folder matches every folder inside it.
    pub folders: Vec<String>,
    /// The limits.
    pub limits: Policy,
    /// Keys this FeroShell does not understand, with their values, as
    /// written: kept and written back, never applied.
    pub unknown: Vec<(String, toml::Value)>,
}

/// What the rules are matched against.
#[derive(Clone, Copy, Debug, Default)]
pub struct Subject<'a> {
    /// The connection's name.
    pub name: &'a str,
    /// The machine it reaches, when known.
    pub hostname: Option<&'a str>,
    /// Its tags.
    pub tags: &'a [String],
    /// Its folder, `/` between levels.
    pub folder: Option<&'a str>,
}

impl SecurityRule {
    /// Whether the rule names nothing to match, or limits nothing. A rule
    /// with a key not understood is never inert: that key may be the one
    /// that names its connections or sets its limit.
    #[must_use]
    pub fn is_inert(&self) -> bool {
        ((self.hosts.is_empty() && self.tags.is_empty() && self.folders.is_empty())
            || self.limits.is_empty())
            && self.unknown.is_empty()
    }

    /// The keys not understood, in words: `not understood: keys_only =
    /// "yes"; x11 = false`. Empty when none.
    #[must_use]
    pub fn describe_unknown(&self) -> String {
        if self.unknown.is_empty() {
            return String::new();
        }
        format!(
            "not understood: {}",
            self.unknown
                .iter()
                .map(|(k, v)| format!("{k} = {v}"))
                .collect::<Vec<_>>()
                .join("; ")
        )
    }

    /// Whether the rule covers `s`.
    #[must_use]
    pub fn matches(&self, s: &Subject<'_>) -> bool {
        let by_tag = self.tags.iter().any(|p| {
            let p = p.trim().to_lowercase();
            !p.is_empty()
                && s.tags
                    .iter()
                    .any(|t| !t.trim().is_empty() && match_pattern(&t.trim().to_lowercase(), &p))
        });
        let by_folder = s.folder.is_some_and(|f| {
            let f = f.trim().trim_matches('/');
            // The folder itself and each one it sits in.
            let mut paths = vec![f];
            let mut at = f;
            while let Some((up, _)) = at.rsplit_once('/') {
                paths.push(up);
                at = up;
            }
            self.folders.iter().any(|p| {
                let p = p.trim().trim_matches('/').to_lowercase();
                !p.is_empty()
                    && paths
                        .iter()
                        .any(|path| !path.is_empty() && match_pattern(&path.to_lowercase(), &p))
            })
        });
        let names: Vec<&str> = [Some(s.name), s.hostname]
            .into_iter()
            .flatten()
            .map(str::trim)
            .filter(|n| !n.is_empty())
            .collect();
        let mut by_host = false;
        for p in self
            .hosts
            .iter()
            .map(|p| p.trim())
            .filter(|p| !p.is_empty())
        {
            match p.strip_prefix('!') {
                Some(neg) => {
                    if names
                        .iter()
                        .any(|n| match_pattern(&n.to_lowercase(), &neg.to_lowercase()))
                    {
                        return false;
                    }
                }
                None => {
                    by_host |= names
                        .iter()
                        .any(|n| match_pattern(&n.to_lowercase(), &p.to_lowercase()));
                }
            }
        }
        by_tag || by_folder || by_host
    }

    /// What the rule matches, in words: `tags prod*; folders Customers`.
    #[must_use]
    pub fn describe_match(&self) -> String {
        [
            ("hosts", &self.hosts),
            ("tags", &self.tags),
            ("folders", &self.folders),
        ]
        .into_iter()
        .filter(|(_, list)| !list.is_empty())
        .map(|(what, list)| format!("{what} {}", words_text(list)))
        .collect::<Vec<_>>()
        .join("; ")
    }
}

// The rule's own TOML form: never refused for a value it cannot read
// (that would lose the whole settings file), only marked.
impl<'de> Deserialize<'de> for SecurityRule {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let table = toml::Table::deserialize(d)
            .map_err(|e| D::Error::custom(format!("a security rule must be a table: {e}")))?;
        let mut rule = SecurityRule::default();
        let mut flags = [false; 6];
        for (key, value) in table {
            let list = |v: &toml::Value| -> Option<Vec<String>> {
                match v {
                    toml::Value::String(s) => Some(words(s)),
                    toml::Value::Array(a) => a
                        .iter()
                        .map(|x| x.as_str().map(|s| s.trim().to_owned()))
                        .collect::<Option<Vec<_>>>()
                        .map(|l| l.into_iter().filter(|s| !s.is_empty()).collect()),
                    _ => None,
                }
            };
            let slot = match key.as_str() {
                "hosts" | "host" => Some(&mut rule.hosts),
                "tags" | "tag" => Some(&mut rule.tags),
                "folders" | "folder" => Some(&mut rule.folders),
                _ => None,
            };
            if let Some(slot) = slot {
                match list(&value) {
                    Some(l) => slot.extend(l),
                    None => rule.unknown.push((key, value)),
                }
                continue;
            }
            match (
                LIMITS.iter().position(|(_, k, _)| *k == key),
                value.as_bool(),
            ) {
                (Some(i), Some(b)) => {
                    if let Some(f) = flags.get_mut(i) {
                        *f |= b == LIMITS[i].2;
                    }
                }
                _ => rule.unknown.push((key, value)),
            }
        }
        rule.limits = Policy::from_flags(&flags);
        Ok(rule)
    }
}

impl Serialize for SecurityRule {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut t = toml::Table::new();
        for (key, list) in [
            ("hosts", &self.hosts),
            ("tags", &self.tags),
            ("folders", &self.folders),
        ] {
            if !list.is_empty() {
                t.insert(
                    key.into(),
                    toml::Value::Array(list.iter().cloned().map(toml::Value::String).collect()),
                );
            }
        }
        for ((_, key, value), on) in LIMITS.iter().zip(self.limits.flags()) {
            if on {
                t.insert((*key).into(), toml::Value::Boolean(*value));
            }
        }
        for (k, v) in &self.unknown {
            t.entry(k.clone()).or_insert_with(|| v.clone());
        }
        t.serialize(s)
    }
}

/// Patterns as typed in one field: split at spaces, with double (or
/// single) quotes around one that has spaces (`"Customers/Big one" Lab`).
/// Control characters are left out.
#[must_use]
pub fn words(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut word = String::new();
    let mut quote = None;
    let mut started = false;
    for c in text.chars().filter(|c| !c.is_control()) {
        match (quote, c) {
            (None, '"' | '\'') => {
                quote = Some(c);
                started = true;
            }
            (Some(q), c) if c == q => quote = None,
            (None, c) if c.is_whitespace() => {
                if started {
                    out.push(std::mem::take(&mut word));
                    started = false;
                }
            }
            (_, c) => {
                word.push(c);
                started = true;
            }
        }
    }
    if started {
        out.push(word);
    }
    out.into_iter()
        .map(|w| w.trim().to_owned())
        .filter(|w| !w.is_empty())
        .collect()
}

/// Patterns as one field shows them: the other way from [`words`].
#[must_use]
pub fn words_text(list: &[String]) -> String {
    list.iter()
        .map(|w| {
            let w: String = w.chars().filter(|c| !c.is_control() && *c != '"').collect();
            if w.contains(char::is_whitespace) || w.contains('\'') {
                format!("\"{w}\"")
            } else {
                w
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Whether host names `a` and `b` name the same machine, as written: any
/// case, without a trailing dot or the brackets around an IPv6 address.
/// No DNS. This computer's own names (`localhost`, `127.x`, `::1`) are
/// never one machine: tunnels and forwards reach many through them.
#[must_use]
pub fn same_machine(a: &str, b: &str) -> bool {
    let norm = |h: &str| {
        let h = h.trim();
        let h = h
            .strip_prefix('[')
            .and_then(|x| x.strip_suffix(']'))
            .unwrap_or(h);
        h.trim_end_matches('.').to_ascii_lowercase()
    };
    let (a, b) = (norm(a), norm(b));
    let loopback = a == "localhost"
        || a.ends_with(".localhost")
        || a.parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    !a.is_empty() && !loopback && a == b
}

/// The machine `subject` reaches: its host name, else its name.
#[must_use]
pub fn machine<'a>(subject: &Subject<'a>) -> &'a str {
    subject.hostname.unwrap_or(subject.name)
}

/// The limits every matching rule adds up to.
#[must_use]
pub fn policy_for(rules: &[SecurityRule], subject: &Subject<'_>) -> Policy {
    let mut policy = Policy::default();
    for r in rules.iter().filter(|r| r.matches(subject)) {
        policy.tighten(&r.limits);
    }
    policy
}

/// The limits for `subject`. One that is not itself among `others` (the
/// saved connections: an address typed by hand, an `ssh://` link) also
/// gets those of every connection in `others` that reaches the same
/// machine ([`same_machine`]), so typing a production host's address
/// does not leave its tag or folder rules behind. A saved connection
/// keeps to its own rules. Also the names of the connections whose rules
/// added something.
#[must_use]
pub fn policy_with_peers<'a>(
    rules: &[SecurityRule],
    subject: &Subject<'_>,
    others: &[Subject<'a>],
) -> (Policy, Vec<&'a str>) {
    let mut policy = policy_for(rules, subject);
    let mut from = Vec::new();
    if others
        .iter()
        .any(|o| o.name.eq_ignore_ascii_case(subject.name))
    {
        return (policy, from);
    }
    let here = machine(subject);
    for o in others {
        if !same_machine(machine(o), here) {
            continue;
        }
        let theirs = policy_for(rules, o);
        if policy.tightened(&theirs) != policy {
            from.push(o.name);
        }
        policy.tighten(&theirs);
    }
    (policy, from)
}

/// The keys not understood in the rules that match `subject`, each once:
/// limits it may be missing.
#[must_use]
pub fn not_understood(rules: &[SecurityRule], subject: &Subject<'_>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for (k, v) in rules
        .iter()
        .filter(|r| r.matches(subject))
        .flat_map(|r| r.unknown.iter())
    {
        let line = format!("{k} = {v}");
        if !out.contains(&line) {
            out.push(line);
        }
    }
    out
}

/// The limits of each login of a connection: its jump hosts and the
/// target, by profile id.
#[derive(Clone, Debug, Default)]
pub struct RouteLimits {
    /// Profile id → the limits of logging in to it.
    pub logins: Vec<(String, Policy)>,
}

impl RouteLimits {
    /// The limits of the login to the profile with id `id`.
    #[must_use]
    pub fn login(&self, id: &str) -> Policy {
        self.logins
            .iter()
            .filter(|(i, _)| i == id)
            .fold(Policy::default(), |p, (_, q)| p.tightened(q))
    }

    /// Whether any login on the way is keys only.
    #[must_use]
    pub fn any_keys_only(&self) -> bool {
        self.logins.iter().any(|(_, p)| p.keys_only)
    }
}

/// Whether a hidden keyboard-interactive field's label asks for a
/// password, and not for a one-time code that some servers also call one
/// ("One-time password", "OTP password", "token password"). Only the
/// words right before "password" count, so a user or host name in the
/// label ("(admin@token-host) Password:") makes it no less a password.
#[must_use]
pub fn is_password_label(label: &str) -> bool {
    let l = label.to_ascii_lowercase();
    let Some(at) = l.rfind("password") else {
        return false;
    };
    let before = l[..at].trim_end();
    ![
        "one-time",
        "one time",
        "onetime",
        "otp",
        "token",
        "verification",
        "authenticator",
    ]
    .iter()
    .any(|code| {
        before.strip_suffix(code).is_some_and(|rest| {
            !rest
                .chars()
                .next_back()
                .is_some_and(|c| c.is_alphanumeric() || matches!(c, '@' | '-' | '.' | '_'))
        })
    })
}

/// The line a pane shows when a connection starts under rules: `Security
/// rules: keys only, no clipboard (as db1).` with the keys not understood
/// after it. `None` when no rule covers it.
#[must_use]
pub fn start_line(policy: &Policy, from: &[String], odd: &[String]) -> Option<String> {
    if policy.is_empty() && odd.is_empty() {
        return None;
    }
    let mut text = String::new();
    if !policy.is_empty() {
        let _ = write!(text, "Security rules: {}", policy.describe().join(", "));
        if !from.is_empty() {
            let _ = write!(text, " (as {}, the same host)", from.join(", "));
        }
        text.push('.');
    }
    if !odd.is_empty() {
        if !text.is_empty() {
            text.push(' ');
        }
        let _ = write!(
            text,
            "⚠ A security rule for this connection has settings this FeroShell does not \
             understand, so they are not applied: {}.",
            odd.join("; ")
        );
    }
    Some(text)
}

/// A connection as the rules see it, owning what a [`Subject`] borrows.
/// A connection's tags are its own (a `~/.ssh/config` host's `Tag`) and,
/// as before tags existed, its group; the group is also its folder.
#[derive(Clone, Debug, Default)]
pub struct Known {
    pub name: String,
    pub host: String,
    pub tags: Vec<String>,
    pub folder: Option<String>,
}

impl Known {
    /// `profile`, as the rules see it.
    #[must_use]
    pub fn of(profile: &Profile) -> Self {
        let group = profile.group.trim();
        Known {
            name: profile.name.clone(),
            host: profile.host.clone(),
            tags: tags_of(profile),
            folder: (!group.is_empty()).then(|| group.to_owned()),
        }
    }

    #[must_use]
    pub fn subject(&self) -> Subject<'_> {
        Subject {
            name: &self.name,
            hostname: Some(&self.host)
                .filter(|h| !h.trim().is_empty())
                .map(String::as_str),
            tags: &self.tags,
            folder: self.folder.as_deref(),
        }
    }
}

/// The tags the rules see on `profile`: its own, then its group, each
/// once whatever its case.
#[must_use]
pub fn tags_of(profile: &Profile) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for t in profile
        .tags
        .iter()
        .map(|t| t.trim())
        .chain(std::iter::once(profile.group.trim()))
    {
        if !t.is_empty() && !out.iter().any(|o| o.to_lowercase() == t.to_lowercase()) {
            out.push(t.to_owned());
        }
    }
    out
}

/// What the rules mean for one connection and the jump hosts on its way.
#[derive(Clone, Debug, Default)]
pub struct SessionLimits {
    /// The limits of each login on the way, by profile id.
    pub route: RouteLimits,
    /// The connection's own limits (agent, clipboard, log).
    pub target: Policy,
    /// Every limit anywhere on the way (asking first, sharing).
    pub any: Policy,
    /// The lines the pane shows when the connection starts.
    pub lines: Vec<String>,
    /// Ask before connecting (a new connection under `ConfirmConnect`;
    /// not a reconnect).
    pub ask_first: bool,
}

/// The limits for connecting to `target` through `jumps`. `saved` are
/// the connections in the connection manager, whose rules a typed
/// address to the same machine gets too.
#[must_use]
pub fn for_route(
    rules: &[SecurityRule],
    target: &Profile,
    jumps: &[Profile],
    saved: &[Profile],
) -> SessionLimits {
    let mut out = SessionLimits::default();
    if rules.is_empty() {
        return out;
    }
    let saved: Vec<Known> = saved.iter().map(Known::of).collect();
    let others: Vec<Subject<'_>> = saved.iter().map(Known::subject).collect();
    let mut odd: Vec<String> = Vec::new();
    let mut one = |p: &Profile| {
        let k = Known::of(p);
        let (policy, from) = policy_with_peers(rules, &k.subject(), &others);
        for line in not_understood(rules, &k.subject()) {
            if !odd.contains(&line) {
                odd.push(line);
            }
        }
        (
            policy,
            from.into_iter().map(str::to_owned).collect::<Vec<_>>(),
        )
    };
    let mut hop_lines = Vec::new();
    for hop in jumps {
        let (policy, _) = one(hop);
        if !policy.is_empty() {
            hop_lines.push(format!(
                "Security rules on jump host {}: {}.",
                fero_core::sanitize::single_line(&hop.name),
                policy.describe().join(", ")
            ));
        }
        out.any.tighten(&policy);
        out.route.logins.push((hop.id.clone(), policy));
    }
    let (policy, from) = one(target);
    out.any.tighten(&policy);
    out.target = policy;
    out.route.logins.push((target.id.clone(), policy));
    let from: Vec<String> = from
        .iter()
        .map(|n| fero_core::sanitize::single_line(n))
        .collect();
    out.lines.extend(start_line(&policy, &from, &odd));
    out.lines.extend(hop_lines);
    out
}

/// The question asked before connecting under `ConfirmConnect`: who,
/// where, and the way there.
#[must_use]
pub fn confirm_question(target: &Profile, jumps: &[Profile]) -> String {
    let clean = |s: &str| fero_core::sanitize::single_line(s);
    let mut text = format!("Connect to {}?", clean(&target.destination()));
    if !target.name.trim().is_empty() && target.name != target.host {
        let _ = write!(text, "\n\nConnection: {}", clean(&target.name));
    }
    if !jumps.is_empty() {
        let way: Vec<String> = jumps.iter().map(|j| clean(&j.destination())).collect();
        let _ = write!(text, "\nThrough: {}", way.join(" → "));
    }
    text.push_str("\n\nA security rule asks before this connection is made.");
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule() -> SecurityRule {
        SecurityRule::default()
    }

    #[test]
    fn rules_match_by_tag_folder_or_host_and_only_add_limits() {
        let mut keys = rule();
        keys.tags.push("prod*".into());
        keys.limits.keys_only = true;
        let mut folder = rule();
        folder.folders.push("Customers".into());
        folder.limits.no_clipboard = true;
        let mut host = rule();
        host.hosts.push("*.bank.example".into());
        host.limits.confirm_connect = true;
        let rules = [keys, folder, host];
        let tags = vec!["PRODUCTION".to_owned()];
        let p = policy_for(
            &rules,
            &Subject {
                name: "db1",
                hostname: Some("db1.bank.example"),
                tags: &tags,
                folder: Some("Customers/Acme"),
            },
        );
        assert!(p.keys_only && p.no_clipboard && p.confirm_connect);
        assert!(!p.log_session && !p.no_agent_forwarding);
        let none = policy_for(
            &rules,
            &Subject {
                name: "lab",
                folder: Some("Lab/Customers"),
                ..Subject::default()
            },
        );
        assert!(none.is_empty());
    }

    #[test]
    fn a_negated_host_pattern_rules_a_host_out() {
        let mut r = rule();
        r.hosts = vec!["*.prod.example".into(), "!sandbox.prod.example".into()];
        r.limits.log_session = true;
        let s = |n| Subject {
            name: n,
            ..Subject::default()
        };
        assert!(r.matches(&s("web.PROD.example")));
        assert!(!r.matches(&s("sandbox.prod.example")));
    }

    #[test]
    fn a_rule_without_hosts_or_limits_is_inert() {
        let mut r = rule();
        assert!(r.is_inert());
        r.tags.push("x".into());
        assert!(r.is_inert());
        r.limits.log_session = true;
        assert!(!r.is_inert());
        assert_eq!(r.limits.describe(), ["session logged"]);
    }

    #[test]
    fn fields_round_trip_patterns_with_spaces() {
        let list = words(r#"prod*  "Customers/Big one" Lab"#);
        assert_eq!(list, ["prod*", "Customers/Big one", "Lab"]);
        assert_eq!(words_text(&list), r#"prod* "Customers/Big one" Lab"#);
        assert!(words("   ").is_empty());
        let mut r = rule();
        r.tags = vec!["prod*".into()];
        r.folders = vec!["Big one".into()];
        assert_eq!(r.describe_match(), r#"tags prod*; folders "Big one""#);
        let p = Policy {
            no_clipboard: true,
            log_session: true,
            ..Policy::default()
        };
        assert_eq!(Policy::from_flags(&p.flags()), p);
    }

    #[derive(Debug, Deserialize, Serialize, PartialEq)]
    struct File {
        security_rules: Vec<SecurityRule>,
    }

    #[test]
    fn the_toml_form_keeps_what_it_does_not_understand() {
        let text = r#"
[[security_rules]]
tags = ["production"]
folders = "Customers \"Big one\""
keys_only = true
save_password = false
forward_agent = true
clipboard = "no"
x11 = false
"#;
        let f: File = toml::from_str(text).unwrap();
        let r = &f.security_rules[0];
        assert_eq!(r.tags, ["production"]);
        assert_eq!(r.folders, ["Customers", "Big one"]);
        assert!(r.limits.keys_only && r.limits.no_saved_password);
        // A loosening value sets nothing; one it cannot read is kept.
        assert!(!r.limits.no_agent_forwarding && !r.limits.no_clipboard);
        assert_eq!(
            r.describe_unknown(),
            r#"not understood: clipboard = "no"; x11 = false"#
        );
        let back: File = toml::from_str(&toml::to_string(&f).unwrap()).unwrap();
        assert_eq!(back, f);
        let written = toml::to_string(&f).unwrap();
        assert!(written.contains("x11 = false"), "{written}");
        assert!(written.contains("save_password = false"), "{written}");
        assert!(!written.contains("forward_agent"), "{written}");
    }

    #[test]
    fn rules_follow_the_machine_not_the_name() {
        let mut keys = rule();
        keys.tags.push("prod".into());
        keys.limits.keys_only = true;
        let mut folder = rule();
        folder.folders.push("Bank".into());
        folder.limits.log_session = true;
        let rules = [keys, folder];
        let prod = vec!["prod".to_owned()];
        let saved = [
            Subject {
                name: "db1",
                hostname: Some("DB1.example.com."),
                tags: &prod,
                folder: None,
            },
            Subject {
                name: "vault",
                hostname: Some("[2001:db8::5]"),
                folder: Some("Bank/eu"),
                ..Subject::default()
            },
            Subject {
                name: "lab",
                hostname: Some("lab.example.com"),
                ..Subject::default()
            },
        ];
        let typed = Subject {
            name: "db1.example.com",
            hostname: Some("db1.example.com"),
            ..Subject::default()
        };
        let (p, from) = policy_with_peers(&rules, &typed, &saved);
        assert!(p.keys_only && !p.log_session);
        assert_eq!(from, ["db1"]);
        let v6 = Subject {
            name: "2001:db8::5",
            ..Subject::default()
        };
        let (p, from) = policy_with_peers(&rules, &v6, &saved);
        assert!(p.log_session);
        assert_eq!(from, ["vault"]);
        let (p, from) = policy_with_peers(&rules, &saved[0], &saved);
        assert!(p.keys_only && from.is_empty());
        let (p, _) = policy_with_peers(&rules, &saved[2], &saved);
        assert!(p.is_empty());
        assert!(!same_machine("", ""));
        assert!(!same_machine("localhost", "LOCALHOST"));
        assert!(!same_machine("127.0.0.1", "127.0.0.1"));
        assert!(!same_machine("[::1]", "::1"));
    }

    #[test]
    fn keys_not_understood_are_named_once() {
        let mut r = rule();
        r.unknown
            .push(("keys_only".into(), toml::Value::Integer(1)));
        assert!(!r.is_inert());
        r.tags.push("prod".into());
        let tags = vec!["prod".to_owned()];
        let subject = Subject {
            name: "db",
            tags: &tags,
            ..Subject::default()
        };
        let rules = [r.clone(), r];
        assert_eq!(not_understood(&rules, &subject), ["keys_only = 1"]);
        assert!(not_understood(&rules, &Subject::default()).is_empty());
        let line = start_line(&Policy::default(), &[], &not_understood(&rules, &subject));
        assert!(line.unwrap().contains("keys_only = 1"));
    }

    #[test]
    fn a_route_gets_each_login_its_limits() {
        let mut keys = rule();
        keys.tags.push("bastion".into());
        keys.limits.keys_only = true;
        keys.limits.confirm_connect = true;
        let mut clip = rule();
        clip.hosts.push("db*".into());
        clip.limits.no_clipboard = true;
        let rules = [keys, clip];
        let mut jump = Profile::new("jump", "jump.example", "me");
        jump.group = "Bastion".into();
        let target = Profile::new("db1", "db1.example", "me");
        let l = for_route(&rules, &target, std::slice::from_ref(&jump), &[]);
        assert!(l.route.login(&jump.id).keys_only);
        assert!(!l.route.login(&target.id).keys_only);
        assert!(l.target.no_clipboard && !l.target.confirm_connect);
        assert!(l.any.confirm_connect && l.route.any_keys_only());
        assert_eq!(l.lines.len(), 2, "{:?}", l.lines);
        assert!(l.lines[1].starts_with("Security rules on jump host jump: keys only"));
        assert!(for_route(&[], &target, &[], &[]).lines.is_empty());
        let q = confirm_question(&target, std::slice::from_ref(&jump));
        assert!(q.starts_with("Connect to me@db1.example?"), "{q}");
        assert!(q.contains("Through: me@jump.example"), "{q}");
    }

    #[test]
    fn password_labels_but_not_one_time_codes() {
        assert!(is_password_label("Password:"));
        assert!(is_password_label("(admin@token-host) Password:"));
        assert!(!is_password_label("One-time password:"));
        assert!(!is_password_label("OTP password"));
        assert!(!is_password_label("Verification code:"));
        assert!(!is_password_label("token password:"));
    }

    #[test]
    fn route_limits_by_login() {
        let r = RouteLimits {
            logins: vec![
                (
                    "jump".into(),
                    Policy {
                        keys_only: true,
                        ..Policy::default()
                    },
                ),
                ("target".into(), Policy::default()),
            ],
        };
        assert!(r.login("jump").keys_only);
        assert!(!r.login("target").keys_only);
        assert!(r.any_keys_only());
        let lost = Policy {
            keys_only: true,
            log_session: true,
            ..Policy::default()
        }
        .lost_in(&Policy {
            log_session: true,
            ..Policy::default()
        });
        assert_eq!(lost.describe(), ["keys only"]);
    }
}
