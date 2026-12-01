// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Text from a host or a script file made safe to show in a terminal.

/// Text made safe to show: printable characters, tabs and line breaks
/// only, so it cannot send escape sequences to the terminal (OpenSSH
/// filters banners the same way).
#[must_use]
pub fn sanitize(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\n' => out.push_str("\r\n"),
            '\t' => out.push(c),
            c if shown(c) => out.push(c),
            _ => {}
        }
    }
    out
}

/// One line of text made safe to show, as [`sanitize`] does but with no
/// line breaks or tabs: for names put into a dialog.
#[must_use]
pub fn sanitize_line(text: &str) -> String {
    text.chars().filter(|&c| shown(c)).collect()
}

/// Whether [`sanitize`] keeps a character within a line: no control
/// characters, and no bidirectional overrides, which could disguise the
/// text.
fn shown(c: char) -> bool {
    !c.is_control() && !matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_are_dropped() {
        assert_eq!(sanitize("a\x1b[31mb\n\u{202E}c"), "a[31mb\r\nc");
        assert_eq!(sanitize_line("x\ty\n"), "xy");
    }
}
