// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! OpenSSH host patterns, as `Host` lines use them, for a script's
//! `Hosts`.

pub use fero_core::ssh_config::match_pattern;

/// Matches a host against a pattern list as a `Host` line does: patterns
/// are separated by whitespace or commas, a `!pattern` that matches rejects
/// the host outright, and otherwise any plain pattern that matches accepts it.
pub fn match_host<'a>(host: &str, patterns: impl IntoIterator<Item = &'a str>) -> bool {
    let mut matched = false;
    for pattern in patterns
        .into_iter()
        .flat_map(|p| p.split([',', ' ', '\t']))
        .filter(|p| !p.is_empty())
    {
        match pattern.strip_prefix('!') {
            Some(negated) if match_pattern(host, negated) => return false,
            Some(_) => {}
            None => matched |= match_pattern(host, pattern),
        }
    }
    matched
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_and_negation() {
        assert!(match_host("db1.prod", ["*.prod"]));
        assert!(match_host("web-03", ["db*, web-0?"]));
        assert!(!match_host("db9.prod", ["*.prod !db9*"]));
        assert!(!match_host("x", ["!y"]));
        assert!(!match_host("x", Vec::<&str>::new()));
    }
}
