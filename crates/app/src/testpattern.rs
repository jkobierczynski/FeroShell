// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! The test pattern page (Help › Test pattern): what the terminal can
//! draw, to check a font, a theme or a bug report against: the 16 theme
//! colours, the 256-colour palette, a true-colour ramp, text attributes,
//! box drawing and block elements, wide and combining characters.
//!
//! It is played like a recording, so it needs no connection.

use crate::cast::Recording;

/// Columns the pattern is laid out for.
pub const COLS: u16 = 80;

const RESET: &str = "\x1b[0m";

fn heading(out: &mut String, title: &str) {
    out.push_str(&format!("\r\n\x1b[1m{title}{RESET}\r\n"));
}

/// The pattern as terminal output.
#[must_use]
pub fn text() -> String {
    let mut o = String::new();
    o.push_str("\x1b[2J\x1b[H\x1b[1;4mFeroShell test pattern\x1b[0m   (80 columns)\r\n");

    heading(
        &mut o,
        "16 colours: normal, bright; as text and as background",
    );
    for base in [30, 90] {
        for c in 0..8 {
            o.push_str(&format!("\x1b[{}m {:<3}", base + c, base + c));
        }
        o.push_str(RESET);
        o.push_str("  ");
        for c in 0..8 {
            o.push_str(&format!("\x1b[{}m  ", base + 10 + c));
        }
        o.push_str(RESET);
        o.push_str("\r\n");
    }

    heading(&mut o, "256 colours: 16, the 6x6x6 cube, 24 greys");
    for c in 0..16 {
        o.push_str(&format!("\x1b[48;5;{c}m   "));
    }
    o.push_str(RESET);
    o.push_str("\r\n");
    for row in 0..6 {
        for g in 0..6 {
            for b in 0..6 {
                let c = 16 + row * 36 + g * 6 + b;
                o.push_str(&format!("\x1b[48;5;{c}m  "));
            }
        }
        o.push_str(RESET);
        o.push_str("\r\n");
    }
    for c in 232..256 {
        o.push_str(&format!("\x1b[48;5;{c}m   "));
    }
    o.push_str(RESET);
    o.push_str("\r\n");

    heading(
        &mut o,
        "True colour: red, green, blue, grey ramps (smooth if 24-bit)",
    );
    for ch in 0..4 {
        for i in 0..76u32 {
            let v = i * 255 / 75;
            let (r, g, b) = match ch {
                0 => (v, 0, 0),
                1 => (0, v, 0),
                2 => (0, 0, v),
                _ => (v, v, v),
            };
            o.push_str(&format!("\x1b[48;2;{r};{g};{b}m "));
        }
        o.push_str(RESET);
        o.push_str("\r\n");
    }

    heading(&mut o, "Attributes");
    o.push_str(
        "\x1b[1mbold\x1b[0m \x1b[2mdim\x1b[0m \x1b[3mitalic\x1b[0m \
         \x1b[1;3mbold italic\x1b[0m \x1b[4munderline\x1b[0m \x1b[4:3mcurly\x1b[0m \
         \x1b[4:2mdouble\x1b[0m \x1b[9mstrike\x1b[0m \x1b[7minverse\x1b[0m \
         \x1b[8mhidden\x1b[0m(hidden) \x1b[5mblink\x1b[0m\r\n",
    );
    o.push_str("\x1b]8;;https://example.com/\x1b\\an OSC 8 link\x1b]8;;\x1b\\  plain: https://example.com/path\r\n");

    heading(&mut o, "Box drawing and blocks");
    o.push_str("┌─┬─┐ ╔═╦═╗ ╭─╮ ┏━┳━┓  ░▒▓█ ▀▄▌▐ ▁▂▃▄▅▆▇█  ⠿⣿ ◢◣◤◥\r\n");
    o.push_str("├─┼─┤ ╠═╬═╣ │ │ ┣━╋━┫  ←↑→↓ ↔ ✓ ✗ • … ‰ € £ ¥ © ® ™\r\n");
    o.push_str("└─┴─┘ ╚═╩═╝ ╰─╯ ┗━┻━┛  Powerline: \u{e0b0}\u{e0b1}\u{e0b2}\u{e0b3}\r\n");

    heading(
        &mut o,
        "Wide and combining characters (columns must line up)",
    );
    o.push_str("|日本語|한국어|中文|  |e\u{301}|a\u{308}|n\u{303}|  |😀|🚀|\r\n");
    o.push_str("|123456|123456|1234|  |1|1|1|  |12|12|\r\n");

    heading(&mut o, "Alignment ruler");
    o.push_str(&"1234567890".repeat(8));
    o.push_str("\r\n");
    o
}

/// The pattern as a recording to play.
#[must_use]
pub fn recording() -> Recording {
    let text = text();
    let rows = u16::try_from(text.matches('\n').count() + 2).unwrap_or(48);
    Recording {
        cols: COLS,
        rows,
        title: "Test pattern".into(),
        events: vec![(0.0, text)],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fero_core::term::{Terminal, TerminalSettings};

    #[test]
    fn fits_80_columns_and_draws() {
        let rec = recording();
        let mut t = Terminal::new(rec.cols, rec.rows, TerminalSettings::default());
        t.advance(rec.events[0].1.as_bytes());
        let lines = t.screen_lines();
        assert!(lines[0].starts_with("FeroShell test pattern"));
        // Nothing wrapped: every line is within 80 columns and the ruler
        // is whole.
        assert!(lines.iter().any(|l| l == &"1234567890".repeat(8)));
        assert!(lines.iter().any(|l| l.starts_with("|日本語|")));
        assert!(lines.iter().all(|l| l.chars().count() <= 80));
    }
}
