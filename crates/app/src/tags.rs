// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! A connection's tags, as FeroSSH's: words (`production`, `web`, `eu`)
//! for finding connections and for the theme and security rules. A host
//! in `~/.ssh/config` gets its `Tag`. Typed as words separated by spaces
//! or commas; compared without regard to case.

use fero_core::config::{MAX_TAG_LEN, MAX_TAGS, valid_tag};

/// The tags in `text` (spaces or commas between them; a leading `#` is
/// dropped), each once whatever its case, in the order typed.
///
/// # Errors
/// A tag that is too long or has a control character, or too many.
pub fn parse(text: &str) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for word in text
        .split(|c: char| c == ',' || c.is_whitespace())
        .map(|w| w.trim_start_matches('#'))
        .filter(|w| !w.is_empty())
    {
        if !valid_tag(word) {
            return Err(format!(
                "the tag \"{}\" is not usable: at most {MAX_TAG_LEN} characters, no control \
                 characters",
                word.chars().take(MAX_TAG_LEN).collect::<String>()
            ));
        }
        if !out.iter().any(|o| o.to_lowercase() == word.to_lowercase()) {
            out.push(word.to_owned());
        }
    }
    if out.len() > MAX_TAGS {
        return Err(format!("at most {MAX_TAGS} tags"));
    }
    Ok(out)
}

/// `tags` as typed: separated by spaces.
#[must_use]
pub fn text(tags: &[String]) -> String {
    tags.join(" ")
}

/// `tags` as shown next to a connection: `#web #eu`.
#[must_use]
pub fn shown(tags: &[String]) -> String {
    tags.iter()
        .map(|t| format!("#{t}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Whether a connection with `tags` passes the search word `word`
/// (lower case): `#word` needs that tag (a `*` in it as in the rules);
/// a plain word matches part of a tag.
#[must_use]
pub fn search_hit(tags: &[String], word: &str) -> bool {
    match word.strip_prefix('#') {
        Some(tag) if !tag.is_empty() => tags
            .iter()
            .any(|t| fero_core::ssh_config::match_pattern(&t.to_lowercase(), tag)),
        _ => tags.iter().any(|t| t.to_lowercase().contains(word)),
    }
}

/// The tags among `all` that start like `typed`'s last word, for the
/// editor's suggestions: those not typed yet, sorted, at most `max`.
#[must_use]
pub fn suggest<'a>(typed: &str, all: &'a [String], max: usize) -> Vec<&'a str> {
    let ends_open = typed.ends_with(|c: char| c == ',' || c.is_whitespace()) || typed.is_empty();
    let last = if ends_open {
        ""
    } else {
        typed
            .rsplit(|c: char| c == ',' || c.is_whitespace())
            .next()
            .unwrap_or_default()
            .trim_start_matches('#')
    };
    let have = parse(typed).unwrap_or_default();
    let mut out: Vec<&str> = all
        .iter()
        .map(String::as_str)
        .filter(|t| t.to_lowercase().starts_with(&last.to_lowercase()))
        .filter(|t| {
            !have
                .iter()
                .any(|h| h.to_lowercase() == t.to_lowercase() && !h.eq_ignore_ascii_case(last))
        })
        .filter(|t| !t.eq_ignore_ascii_case(last))
        .collect();
    out.sort_by_key(|t| t.to_lowercase());
    out.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
    out.truncate(max);
    out
}

/// `typed` with its last word replaced by `tag`, then a space.
#[must_use]
pub fn complete(typed: &str, tag: &str) -> String {
    let ends_open = typed.ends_with(|c: char| c == ',' || c.is_whitespace()) || typed.is_empty();
    let keep = if ends_open {
        typed
    } else {
        let cut = typed
            .rfind(|c: char| c == ',' || c.is_whitespace())
            .map_or(0, |i| i + 1);
        &typed[..cut]
    };
    format!("{keep}{tag} ")
}

/// Every tag the saved connections use, each once, sorted.
#[must_use]
pub fn all_used<'a>(
    profiles: impl IntoIterator<Item = &'a fero_core::config::Profile>,
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for p in profiles {
        for t in &p.tags {
            if !out.iter().any(|o| o.eq_ignore_ascii_case(t)) {
                out.push(t.clone());
            }
        }
    }
    out.sort_by_key(|t| t.to_lowercase());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_tags_are_words_each_once() {
        assert_eq!(
            parse(" web, #eu  Web prod-1 ").unwrap(),
            ["web", "eu", "prod-1"]
        );
        assert!(parse("").unwrap().is_empty());
        assert!(parse(&"x".repeat(MAX_TAG_LEN + 1)).is_err());
        let many: String = (0..=MAX_TAGS).map(|i| format!("t{i} ")).collect();
        assert!(parse(&many).is_err());
        assert_eq!(text(&parse("a b").unwrap()), "a b");
        assert_eq!(shown(&parse("a b").unwrap()), "#a #b");
    }

    #[test]
    fn search_by_tag() {
        let tags = vec!["Production".to_owned(), "web".to_owned()];
        assert!(search_hit(&tags, "#production"));
        assert!(search_hit(&tags, "#prod*"));
        assert!(!search_hit(&tags, "#prod"));
        assert!(search_hit(&tags, "prod"));
        assert!(!search_hit(&tags, "db"));
    }

    #[test]
    fn suggestions_complete_the_last_word() {
        let all: Vec<String> = ["eu", "production", "prometheus", "web"]
            .map(String::from)
            .to_vec();
        assert_eq!(suggest("web pr", &all, 5), ["production", "prometheus"]);
        assert_eq!(suggest("web ", &all, 5), ["eu", "production", "prometheus"]);
        assert_eq!(suggest("", &all, 2), ["eu", "production"]);
        assert_eq!(complete("web pr", "production"), "web production ");
        assert_eq!(complete("web ", "eu"), "web eu ");
        assert_eq!(complete("", "eu"), "eu ");
    }
}
