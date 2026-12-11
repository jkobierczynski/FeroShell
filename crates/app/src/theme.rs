// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Colour themes: the terminal palette a pane draws with.
//!
//! The built-in themes are FeroSSH's: each the theme's published terminal
//! palette (as collected in iTerm2-Color-Schemes, MIT). The themes are MIT
//! licensed except Tokyo Night's terminal port (Apache-2.0) and Tango
//! (public domain); PuTTY's are its default colours (MIT). Colour values
//! are all FeroShell takes from them; see NOTICE.

use std::borrow::Cow;
use std::path::Path;

use fero_core::ssh_config::match_pattern;
use serde::{Deserialize, Serialize};

use crate::render::Rgb;

/// The colours a pane draws with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Theme {
    pub name: Cow<'static, str>,
    pub foreground: Rgb,
    pub background: Rgb,
    pub cursor: Rgb,
    /// Text drawn under a block cursor.
    pub cursor_text: Rgb,
    /// The 16 ANSI colours: 0-7 normal, 8-15 bright.
    pub ansi: [Rgb; 16],
}

/// The groups the theme menu shows, in this order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Group {
    Dark,
    Light,
    /// Production and Staging, for marking hosts.
    Warning,
    /// The Windows Terminal schemes, Tango and PuTTY's colours.
    Classic,
}

impl Group {
    /// The menu heading.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Group::Dark => "Dark",
            Group::Light => "Light",
            Group::Warning => "Warning",
            Group::Classic => "Classic",
        }
    }
}

impl Rgb {
    /// From `0xRRGGBB`.
    #[must_use]
    pub const fn hex(v: u32) -> Self {
        Rgb((v >> 16) as u8, (v >> 8) as u8, v as u8)
    }
}

impl Theme {
    // `i < 16` indexes two `[_; 16]` arrays; `get` is not const.
    #[allow(clippy::indexing_slicing)]
    const fn new(
        name: &'static str,
        fg: u32,
        bg: u32,
        cursor: u32,
        cursor_text: u32,
        ansi: [u32; 16],
    ) -> Self {
        let mut rgb = [Rgb(0, 0, 0); 16];
        let mut i = 0;
        while i < 16 {
            rgb[i] = Rgb::hex(ansi[i]);
            i += 1;
        }
        Self {
            name: Cow::Borrowed(name),
            foreground: Rgb::hex(fg),
            background: Rgb::hex(bg),
            cursor: Rgb::hex(cursor),
            cursor_text: Rgb::hex(cursor_text),
            ansi: rgb,
        }
    }

    /// The built-in themes, in menu order: dark (GitHub Dark, the
    /// default, first), light, the warning themes, the classics.
    #[must_use]
    pub fn builtin() -> &'static [Theme] {
        &BUILTIN
    }

    /// A built-in theme by name, ignoring case.
    #[must_use]
    pub fn builtin_named(name: &str) -> Option<&'static Theme> {
        BUILTIN.iter().find(|t| same_name(&t.name, name))
    }

    /// Nord: the base of theme files that name none.
    #[must_use]
    pub fn nord() -> Self {
        NORD
    }

    /// Which menu group this theme belongs to.
    #[must_use]
    pub fn group(&self) -> Group {
        match self.name.as_ref() {
            "Production" | "Staging" => Group::Warning,
            "Campbell" | "One Half Dark" | "One Half Light" | "PuTTY" | "Tango Dark"
            | "Tango Light" => Group::Classic,
            _ if self.is_light() => Group::Light,
            _ => Group::Dark,
        }
    }

    /// Whether the background is light (dark text on a pale page).
    #[must_use]
    pub fn is_light(&self) -> bool {
        let Rgb(r, g, b) = self.background;
        // Rec. 601 luma, on 0..=255.
        u32::from(r) * 299 + u32::from(g) * 587 + u32::from(b) * 114 > 128 * 1000
    }

    /// This theme with its background and ANSI black pulled toward `tint`
    /// by `amount` (0 keeps the theme, 255 replaces the colour): marks a
    /// pane as dangerous without giving up the chosen palette.
    #[must_use]
    pub fn tinted(&self, tint: Rgb, amount: u8) -> Self {
        let mix = |c: Rgb| {
            let ch = |a: u8, b: u8| {
                let (a, b, t) = (u16::from(a), u16::from(b), u16::from(amount));
                u8::try_from((a * (255 - t) + b * t + 127) / 255).unwrap_or(u8::MAX)
            };
            Rgb(ch(c.0, tint.0), ch(c.1, tint.1), ch(c.2, tint.2))
        };
        let mut t = self.clone();
        t.background = mix(t.background);
        t.ansi[0] = mix(t.ansi[0]);
        t
    }

    /// One of the 256 xterm colours.
    #[must_use]
    pub fn indexed(&self, i: u8) -> Rgb {
        match i {
            0..=15 => self.ansi[usize::from(i)],
            16..=231 => {
                let i = i - 16;
                let level = |v: u8| if v == 0 { 0 } else { 55 + v * 40 };
                Rgb(level(i / 36), level((i / 6) % 6), level(i % 6))
            }
            _ => {
                let v = 8 + (i - 232) * 10;
                Rgb(v, v, v)
            }
        }
    }
}

impl Default for Theme {
    fn default() -> Self {
        GITHUB_DARK
    }
}

/// Theme names compare without case (Rosé Pine is ROSÉ PINE).
fn same_name(a: &str, b: &str) -> bool {
    a.chars()
        .flat_map(char::to_lowercase)
        .eq(b.chars().flat_map(char::to_lowercase))
}

/// The name of the default theme.
pub const DEFAULT: &str = "GitHub Dark";

/// The WCAG contrast ratio of two colours, from 1 to 21.
#[must_use]
pub fn contrast(a: Rgb, b: Rgb) -> f64 {
    let lum = |c: Rgb| {
        let ch = |v: u8| {
            let v = f64::from(v) / 255.0;
            if v <= 0.039_28 {
                v / 12.92
            } else {
                ((v + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * ch(c.0) + 0.7152 * ch(c.1) + 0.0722 * ch(c.2)
    };
    let (x, y) = (lum(a), lum(b));
    (x.max(y) + 0.05) / (x.min(y) + 0.05)
}

/// A tint over a pane's theme, set by a [`ThemeRule`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Tint {
    #[default]
    None,
    Red,
    Amber,
}

impl Tint {
    /// The colour and strength it mixes into the background.
    #[must_use]
    pub fn mix(self) -> Option<(Rgb, u8)> {
        match self {
            Tint::None => None,
            Tint::Red => Some((Rgb(0xC0, 0x20, 0x30), 48)),
            Tint::Amber => Some((Rgb(0xC0, 0x80, 0x10), 44)),
        }
    }
}

/// A rule that picks the theme of a session's panes by host or tag. The
/// first rule that matches is used.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ThemeRule {
    /// `Host`-style patterns (`*.prod.example.com`, `!prod-sandbox`)
    /// matched against the session's name and host name.
    pub hosts: Vec<String>,
    /// Tags (patterns too): a saved session's group, or the folder of a
    /// host in `~/.ssh/config`.
    pub tags: Vec<String>,
    /// The theme; empty keeps the theme the pane has otherwise.
    pub theme: String,
    /// A tint over it.
    pub tint: Tint,
    /// The font family; none keeps the pane's font (FeroSSH's rules set
    /// one too).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub font: Option<String>,
}

impl ThemeRule {
    /// The rules a new settings file starts with: tag a session
    /// `production` or `staging` and it turns red or amber.
    #[must_use]
    pub fn defaults() -> Vec<ThemeRule> {
        ["Production", "Staging"]
            .into_iter()
            .map(|t| ThemeRule {
                tags: vec![t.to_lowercase()],
                theme: t.into(),
                ..ThemeRule::default()
            })
            .collect()
    }

    /// Whether this rule is for a session called `name` on `host` with
    /// `tags` (any case; see [`crate::security::tags_of`]). A matching
    /// `!pattern` rules a host out.
    #[must_use]
    pub fn matches(&self, name: &str, host: &str, tags: &[String]) -> bool {
        let names = [name, host];
        let mut by_host = false;
        for p in self
            .hosts
            .iter()
            .map(|p| p.trim())
            .filter(|p| !p.is_empty())
        {
            match p.strip_prefix('!') {
                Some(neg) => {
                    if names.iter().any(|n| !n.is_empty() && match_pattern(n, neg)) {
                        return false;
                    }
                }
                None => by_host |= names.iter().any(|n| !n.is_empty() && match_pattern(n, p)),
            }
        }
        let by_tag = self
            .tags
            .iter()
            .map(|t| t.trim().to_lowercase())
            .filter(|t| !t.is_empty())
            .any(|p| {
                tags.iter()
                    .any(|t| !t.trim().is_empty() && match_pattern(&t.trim().to_lowercase(), &p))
            });
        by_host || by_tag
    }

    /// What it matches, as FeroSSH's lists say it: `tags production
    /// prod; hosts *.example.com`.
    #[must_use]
    pub fn describe_match(&self) -> String {
        let words = |list: &[String]| {
            list.iter()
                .map(|w| w.trim())
                .filter(|w| !w.is_empty())
                .collect::<Vec<_>>()
                .join(" ")
        };
        let mut parts = Vec::new();
        let tags = words(&self.tags);
        if !tags.is_empty() {
            parts.push(format!("tags {tags}"));
        }
        let hosts = words(&self.hosts);
        if !hosts.is_empty() {
            parts.push(format!("hosts {hosts}"));
        }
        parts.join("; ")
    }
}

/// The first rule for this session, if any.
#[cfg(test)]
#[must_use]
pub fn rule_for<'a>(
    rules: &'a [ThemeRule],
    name: &str,
    host: &str,
    tag: &str,
) -> Option<&'a ThemeRule> {
    let tags: Vec<String> = Some(tag.to_owned())
        .filter(|t| !t.is_empty())
        .into_iter()
        .collect();
    rules.iter().find(|r| r.matches(name, host, &tags))
}

/// The example written to a new themes folder (`.txt`, so it is not
/// read as a theme until renamed).
pub const EXAMPLE: &str = "\
# A FeroShell theme (FeroSSH's format). Copy this file to a name ending
# in .theme, edit it, and pick it under Settings > Custom themes.
Name       My theme
Base       Nord            # start from a built-in theme (optional)
Foreground #D8DEE9
Background #2E3440
Cursor     #88C0D0
CursorText #2E3440
# Color0 to Color15 are the ANSI colours (0-7 normal, 8-15 bright):
Color1     #BF616A
";

/// The extension of a theme file.
pub const EXTENSION: &str = "theme";
/// The most theme files read.
pub const MAX_FILES: usize = 50;
/// The largest theme file read, in bytes.
const MAX_FILE: u64 = 16 * 1024;
/// The longest theme name, in characters.
const MAX_NAME: usize = 40;

/// The window colours a custom theme brings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowSpec {
    /// One of Settings › Window colours' fixed looks.
    Look(crate::ui_colours::WindowColours),
    /// Its own background, text and accent.
    Colours(Rgb, Rgb, Rgb),
}

/// One theme file, read (Settings › Custom themes): a palette and, if it
/// says so, a font, a text size and window colours.
#[derive(Clone, Debug, PartialEq)]
pub struct Custom {
    pub theme: Theme,
    pub font: Option<String>,
    pub size: Option<f32>,
    pub window: Option<WindowSpec>,
    /// What was wrong but left out, for the menu to show ("(see file)").
    pub warnings: Vec<String>,
}

/// The built-in themes and the user's theme files.
#[derive(Debug, Default)]
pub struct Library {
    /// Themes read from the themes folder, sorted by name.
    pub custom: Vec<Custom>,
    /// Files that could not be used: file name and why.
    pub problems: Vec<(String, String)>,
}

impl Library {
    /// Read the theme files in `dir` (a missing folder has none).
    #[must_use]
    pub fn load(dir: &Path) -> Self {
        let mut lib = Library::default();
        let Ok(entries) = std::fs::read_dir(dir) else {
            return lib;
        };
        let mut files: Vec<_> = entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.extension()
                    .is_some_and(|x| x.eq_ignore_ascii_case(EXTENSION))
            })
            .collect();
        files.sort();
        for path in files {
            let file = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            if lib.custom.len() >= MAX_FILES {
                lib.problems
                    .push((file, format!("more than {MAX_FILES} theme files")));
                continue;
            }
            let stem = path
                .file_stem()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let text = match std::fs::metadata(&path) {
                Ok(m) if m.len() > MAX_FILE => Err("the file is too large".to_owned()),
                Ok(_) => std::fs::read_to_string(&path).map_err(|e| e.to_string()),
                Err(e) => Err(e.to_string()),
            };
            match text.and_then(|t| parse_custom(&t, &stem)) {
                Ok(t)
                    if lib
                        .custom
                        .iter()
                        .any(|c| same_name(&c.theme.name, &t.theme.name)) =>
                {
                    lib.problems.push((
                        file,
                        format!("another file is also called {}", t.theme.name),
                    ));
                }
                Ok(t) => lib.custom.push(t),
                Err(e) => lib.problems.push((file, e)),
            }
        }
        lib.custom.sort_by_key(|t| t.theme.name.to_lowercase());
        lib
    }

    /// A built-in or custom theme by name, ignoring case; a built-in one
    /// wins.
    #[must_use]
    pub fn find(&self, name: &str) -> Option<Theme> {
        Theme::builtin_named(name)
            .cloned()
            .or_else(|| self.custom_named(name).map(|c| c.theme.clone()))
    }

    /// A custom theme by name, ignoring case.
    #[must_use]
    pub fn custom_named(&self, name: &str) -> Option<&Custom> {
        if Theme::builtin_named(name).is_some() {
            return None;
        }
        self.custom.iter().find(|c| same_name(&c.theme.name, name))
    }
}

/// Read a theme file's palette; see [`parse_custom`].
///
/// # Errors
/// What makes it unusable.
pub fn parse(text: &str, fallback: &str) -> Result<Theme, String> {
    parse_custom(text, fallback).map(|c| c.theme)
}

/// Read a theme file (FeroSSH's format). `fallback` names it when it has
/// no `Name` line (its file name). Mistakes that leave a usable theme
/// (an unknown line, a font size out of range, unreadable window colours)
/// are `warnings`; a bad colour or name makes it unusable, as in FeroSSH.
///
/// ```text
/// Name       Sandstorm
/// Base       Nord            # start from a built-in theme (optional)
/// Font       Cascadia Mono   # optional
/// FontSize   11              # optional
/// Foreground #D8DEE9
/// Background #2E3440
/// Cursor     #88C0D0
/// CursorText #2E3440
/// Color0     #3B4252         # Color0 to Color15: the ANSI colours
/// Window     sand            # a Window colours look (optional), or
/// WindowBackground #ECE5D8   # the window's own three colours
/// WindowText       #2A241C
/// WindowAccent     #8C5A1E
/// ```
///
/// # Errors
/// What makes it unusable.
pub fn parse_custom(text: &str, fallback: &str) -> Result<Custom, String> {
    use crate::ui_colours::WindowColours;
    let mut theme = Theme::nord();
    let mut name = None;
    let mut font = None;
    let mut size = None;
    let mut look = None;
    let mut window = [None; 3];
    let mut warnings = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = strip_comment(line).trim();
        if line.is_empty() {
            continue;
        }
        let (key, value) = line
            .split_once(char::is_whitespace)
            .map_or((line, ""), |(k, v)| (k, v.trim()));
        let colour = || {
            parse_colour(value)
                .ok_or_else(|| format!("line {}: {value} is not a #RRGGBB colour", n + 1))
        };
        let key = key.to_ascii_lowercase();
        match key.as_str() {
            "name" => name = Some(value.to_owned()),
            "base" => match Theme::builtin_named(value) {
                Some(b) => {
                    if theme_lines_over(text, n) {
                        warnings.push(format!(
                            "line {}: Base after colour lines undoes them; put it first",
                            n + 1
                        ));
                    }
                    theme = b.clone();
                }
                None => warnings.push(format!("no built-in theme named {value}; Nord used")),
            },
            "foreground" => theme.foreground = colour()?,
            "background" => theme.background = colour()?,
            "cursor" => theme.cursor = colour()?,
            "cursortext" => theme.cursor_text = colour()?,
            "font" if !value.is_empty() => font = Some(value.to_owned()),
            "fontsize" => match value.parse::<f32>() {
                Ok(s) if (6.0..=72.0).contains(&s) => size = Some(s),
                _ => warnings.push(format!("line {}: font size 6 to 72", n + 1)),
            },
            "window" => match WindowColours::parse(value).filter(|c| c.is_fixed()) {
                Some(c) => look = Some(c),
                None => warnings.push(format!("line {}: no window colours named {value}", n + 1)),
            },
            "windowbackground" => window[0] = Some(colour()?),
            "windowtext" => window[1] = Some(colour()?),
            "windowaccent" => window[2] = Some(colour()?),
            k if k.starts_with("color") => {
                let i = k
                    .strip_prefix("color")
                    .and_then(|i| i.parse::<usize>().ok())
                    .filter(|i| *i < 16)
                    .ok_or_else(|| format!("line {}: Color0 to Color15", n + 1))?;
                theme.ansi[i] = colour()?;
            }
            _ => warnings.push(format!("line {}: unknown {key}", n + 1)),
        }
    }
    let name = clean_name(name.as_deref().unwrap_or(fallback))?;
    theme.name = Cow::Owned(name);
    if contrast(theme.foreground, theme.background) < 4.5 {
        warnings.push("its text is hard to read on its background".into());
    }
    let window = match (look, window) {
        (_, [Some(bg), Some(text), accent]) => {
            // The selected tab's line is a graphic: 3:1 on the window.
            let accent = match accent {
                Some(a) if crate::ui_colours::contrast(a, bg) < 3.0 => {
                    warnings
                        .push("window accent below 3:1 on its background; text colour used".into());
                    text
                }
                a => a.unwrap_or(text),
            };
            if crate::ui_colours::all_readable(&crate::ui_colours::custom(bg, text, accent)) {
                Some(WindowSpec::Colours(bg, text, accent))
            } else {
                warnings.push(
                    "window text below 4.5:1 on the window, bar or tabs; window colours left out"
                        .into(),
                );
                None
            }
        }
        (look, [None, None, None]) => look.map(WindowSpec::Look),
        (look, _) => {
            warnings.push("WindowBackground needs WindowText too".into());
            look.map(WindowSpec::Look)
        }
    };
    Ok(Custom {
        theme,
        font,
        size,
        window,
        warnings,
    })
}

/// Whether a colour line comes before line `n` of `text` (a `Base` there
/// replaces it).
fn theme_lines_over(text: &str, n: usize) -> bool {
    text.lines().take(n).any(|l| {
        let k = strip_comment(l)
            .split_whitespace()
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        matches!(
            k.as_str(),
            "foreground" | "background" | "cursor" | "cursortext"
        ) || k.starts_with("color")
    })
}

fn hex(c: Rgb) -> String {
    format!("#{:02X}{:02X}{:02X}", c.0, c.1, c.2)
}

/// A theme file's text (FeroSSH's format): theme `name` with `theme`'s
/// colours, and a font, size and window colours if given.
#[must_use]
pub fn write(
    name: &str,
    theme: &Theme,
    font: Option<&str>,
    size: Option<f32>,
    window: Option<WindowSpec>,
) -> String {
    use std::fmt::Write as _;
    let mut out = String::from(
        "# FeroShell theme (FeroSSH's format). Change any line; Settings › Custom\n\
         # themes reads it again when it opens. Colours are #RRGGBB. Font,\n\
         # FontSize and the Window lines are optional.\n",
    );
    let _ = writeln!(out, "Name       {name}");
    if let Some(family) = font {
        let _ = writeln!(out, "Font       {family}");
    }
    if let Some(size) = size {
        let _ = writeln!(out, "FontSize   {size}");
    }
    let _ = writeln!(out, "Foreground {}", hex(theme.foreground));
    let _ = writeln!(out, "Background {}", hex(theme.background));
    let _ = writeln!(out, "Cursor     {}", hex(theme.cursor));
    let _ = writeln!(out, "CursorText {}", hex(theme.cursor_text));
    for (i, c) in theme.ansi.iter().enumerate() {
        let _ = writeln!(out, "Color{i:<5} {}", hex(*c));
    }
    match window {
        Some(WindowSpec::Look(c)) => {
            let _ = writeln!(out, "Window     {}", c.name());
        }
        Some(WindowSpec::Colours(bg, text, accent)) => {
            let _ = writeln!(out, "WindowBackground {}", hex(bg));
            let _ = writeln!(out, "WindowText       {}", hex(text));
            let _ = writeln!(out, "WindowAccent     {}", hex(accent));
        }
        None => {}
    }
    out
}

/// A file name for theme `name` (FeroSSH's rule): characters Windows
/// refuses become `_`, and its device names get a `_` in front.
#[must_use]
pub fn file_name(name: &str) -> String {
    let stem: String = name
        .trim()
        .chars()
        .map(|c| {
            if c.is_control() || r#"<>:"/\|?*"#.contains(c) {
                '_'
            } else {
                c
            }
        })
        .collect();
    let stem = stem.trim_end_matches(['.', ' ']);
    let device = stem.split('.').next().is_some_and(|base| {
        let base = base.trim_end().to_ascii_uppercase();
        matches!(base.as_str(), "CON" | "PRN" | "AUX" | "NUL")
            || ((base.starts_with("COM") || base.starts_with("LPT"))
                && base.len() == 4
                && base.ends_with(|c: char| ('1'..='9').contains(&c)))
    });
    let stem = if device {
        format!("_{stem}")
    } else {
        stem.to_owned()
    };
    format!(
        "{}.{EXTENSION}",
        if stem.is_empty() { "theme" } else { &stem }
    )
}

/// A name a theme may be saved under.
///
/// # Errors
/// Why not.
pub fn check_name(name: &str) -> Result<String, String> {
    clean_name(name)
}

fn clean_name(name: &str) -> Result<String, String> {
    let name = name.trim();
    if name.is_empty() {
        return Err("it has no name".into());
    }
    if name.chars().count() > MAX_NAME {
        return Err(format!("its name is longer than {MAX_NAME} characters"));
    }
    if name.chars().any(char::is_control) || name.contains(['#', '"']) {
        return Err("its name has a control character, # or \"".into());
    }
    if Theme::builtin_named(name).is_some() {
        return Err(format!("{name} is a built-in theme's name"));
    }
    Ok(name.to_owned())
}

fn parse_colour(word: &str) -> Option<Rgb> {
    let hex = word.strip_prefix('#').unwrap_or(word);
    if hex.len() != 6 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    u32::from_str_radix(hex, 16).ok().map(Rgb::hex)
}

/// `line` without its comment: from a `#` that does not start a colour.
fn strip_comment(line: &str) -> &str {
    let mut from = 0;
    while let Some(at) = line.get(from..).and_then(|l| l.find('#')).map(|i| from + i) {
        let rest = line.get(at + 1..).unwrap_or_default();
        let colour = rest
            .get(..6)
            .is_some_and(|h| h.chars().all(|c| c.is_ascii_hexdigit()))
            && rest
                .get(6..)
                .and_then(|r| r.chars().next())
                .is_none_or(char::is_whitespace);
        if !colour {
            return line.get(..at).unwrap_or_default();
        }
        from = at + 1;
    }
    line
}

const NORD: Theme = Theme::new(
    "Nord",
    0xD8DEE9,
    0x2E3440,
    0xECEFF4,
    0x2E3440,
    [
        0x3B4252, 0xBF616A, 0xA3BE8C, 0xEBCB8B, 0x81A1C1, 0xB48EAD, 0x88C0D0, 0xE5E9F0, //
        0x596377, 0xBF616A, 0xA3BE8C, 0xEBCB8B, 0x81A1C1, 0xB48EAD, 0x8FBCBB, 0xECEFF4,
    ],
);

/// Nord on a muted red background with a red cursor: a pane on a
/// production host should never be mistaken for anything else.
const PRODUCTION: Theme = Theme::new(
    "Production",
    0xD8DEE9,
    0x3B2226,
    0xBF616A,
    0x3B2226,
    [
        0x4A2C31, 0xBF616A, 0xA3BE8C, 0xEBCB8B, 0x81A1C1, 0xB48EAD, 0x88C0D0, 0xE5E9F0, //
        0x6E5257, 0xD08770, 0xA3BE8C, 0xEBCB8B, 0x81A1C1, 0xB48EAD, 0x8FBCBB, 0xECEFF4,
    ],
);

/// Nord on a dark amber background with an amber cursor, for staging.
const STAGING: Theme = Theme::new(
    "Staging",
    0xD8DEE9,
    0x36301F,
    0xEBCB8B,
    0x36301F,
    [
        0x463E29, 0xBF616A, 0xA3BE8C, 0xEBCB8B, 0x81A1C1, 0xB48EAD, 0x88C0D0, 0xE5E9F0, //
        0x6B634C, 0xBF616A, 0xA3BE8C, 0xEBCB8B, 0x81A1C1, 0xB48EAD, 0x8FBCBB, 0xECEFF4,
    ],
);

/// GitHub's dark terminal palette: the default theme.
const GITHUB_DARK: Theme = Theme::new(
    "GitHub Dark",
    0xE6EDF3,
    0x0D1117,
    0x2F81F7,
    0x0D1117,
    [
        0x484F58, 0xFF7B72, 0x3FB950, 0xD29922, 0x58A6FF, 0xBC8CFF, 0x39C5CF, 0xB1BAC4, //
        0x6E7681, 0xFFA198, 0x56D364, 0xE3B341, 0x79C0FF, 0xD2A8FF, 0x56D4DD, 0xFFFFFF,
    ],
);

static BUILTIN: [Theme; 44] = [
    // Dark themes, the default (GitHub Dark) first.
    GITHUB_DARK,
    Theme::new(
        "Ayu Mirage",
        0xCCCAC2,
        0x1F2430,
        0xFFCC66,
        0x1F2430,
        [
            0x171B24, 0xED8274, 0x87D96C, 0xFACC6E, 0x6DCBFA, 0xDABAFA, 0x90E1C6, 0xC7C7C7, //
            0x686868, 0xF28779, 0xD5FF80, 0xFFD173, 0x73D0FF, 0xDFBFFF, 0x95E6CB, 0xFFFFFF,
        ],
    ),
    Theme::new(
        "Carbonfox",
        0xF2F4F8,
        0x161616,
        0xF2F4F8,
        0x161616,
        [
            0x282828, 0xEE5396, 0x25BE6A, 0x08BDBA, 0x78A9FF, 0xBE95FF, 0x33B1FF, 0xDFDFE0, //
            0x484848, 0xF16DA6, 0x46C880, 0x2DC7C4, 0x8CB6FF, 0xC8A5FF, 0x52BDFF, 0xE4E4E5,
        ],
    ),
    Theme::new(
        "Catppuccin Frapp\u{e9}",
        0xC6D0F5,
        0x303446,
        0xF2D5CF,
        0x303446,
        [
            0x51576D, 0xE78284, 0xA6D189, 0xE5C890, 0x8CAAEE, 0xF4B8E4, 0x81C8BE, 0xB5BFE2, //
            0x626880, 0xEDA0A2, 0xB9DBA2, 0xECD7AE, 0xADC2F3, 0xF38ED8, 0x98D2CA, 0xA5ADCE,
        ],
    ),
    Theme::new(
        "Catppuccin Macchiato",
        0xCAD3F5,
        0x24273A,
        0xF4DBD6,
        0x24273A,
        [
            0x494D64, 0xED8796, 0xA6DA95, 0xEED49F, 0x8AADF4, 0xF5BDE6, 0x8BD5CA, 0xB8C0E0, //
            0x5B6078, 0xF2A7B2, 0xBDE3B0, 0xF4E3C1, 0xADC5F7, 0xF493DA, 0xA5DED6, 0xA5ADCB,
        ],
    ),
    Theme::new(
        "Catppuccin Mocha",
        0xCDD6F4,
        0x1E1E2E,
        0xF5E0DC,
        0x1E1E2E,
        [
            0x45475A, 0xF38BA8, 0xA6E3A1, 0xF9E2AF, 0x89B4FA, 0xF5C2E7, 0x94E2D5, 0xBAC2DE, //
            0x585B70, 0xF7AEC2, 0xC2ECBF, 0xFCD682, 0xAECCFC, 0xF398DA, 0xB1EAE1, 0xA6ADC8,
        ],
    ),
    Theme::new(
        "Dracula",
        0xF8F8F2,
        0x282A36,
        0xF8F8F2,
        0x282A36,
        [
            0x21222C, 0xFF5555, 0x50FA7B, 0xF1FA8C, 0xBD93F9, 0xFF79C6, 0x8BE9FD, 0xF8F8F2, //
            0x6272A4, 0xFF6E6E, 0x69FF94, 0xFFFFA5, 0xD6ACFF, 0xFF92DF, 0xA4FFFF, 0xFFFFFF,
        ],
    ),
    Theme::new(
        "Everforest",
        0xD3C6AA,
        0x2D353B,
        0xD3C6AA,
        0x2D353B,
        [
            0x475258, 0xE67E80, 0xA7C080, 0xDBBC7F, 0x7FBBB3, 0xD699B6, 0x83C092, 0x9DA9A0, //
            0x7A8478, 0xE67E80, 0xA7C080, 0xDBBC7F, 0x7FBBB3, 0xD699B6, 0x83C092, 0xD3C6AA,
        ],
    ),
    Theme::new(
        "Gruvbox Dark",
        0xEBDBB2,
        0x282828,
        0xEBDBB2,
        0x282828,
        [
            0x282828, 0xCC241D, 0x98971A, 0xD79921, 0x458588, 0xB16286, 0x689D6A, 0xA89984, //
            0x928374, 0xFB4934, 0xB8BB26, 0xFABD2F, 0x83A598, 0xD3869B, 0x8EC07C, 0xEBDBB2,
        ],
    ),
    Theme::new(
        "Gruvbox Material",
        0xD4BE98,
        0x282828,
        0xD4BE98,
        0x282828,
        [
            0x282828, 0xEA6962, 0xA9B665, 0xD8A657, 0x7DAEA3, 0xD3869B, 0x89B482, 0xD4BE98, //
            0x7C6F64, 0xEA6962, 0xA9B665, 0xD8A657, 0x7DAEA3, 0xD3869B, 0x89B482, 0xDDC7A1,
        ],
    ),
    Theme::new(
        "Kanagawa Dragon",
        0xC5C9C5,
        0x181616,
        0xC8C093,
        0x181616,
        [
            0x0D0C0C, 0xC4746E, 0x8A9A7B, 0xC4B28A, 0x8BA4B0, 0xA292A3, 0x8EA4A2, 0xC8C093, //
            0xA6A69C, 0xE46876, 0x87A987, 0xE6C384, 0x7FB4CA, 0x938AA9, 0x7AA89F, 0xC5C9C5,
        ],
    ),
    Theme::new(
        "Kanagawa Wave",
        0xDCD7BA,
        0x1F1F28,
        0xDCD7BA,
        0x1F1F28,
        [
            0x090618, 0xC34043, 0x76946A, 0xC0A36E, 0x7E9CD8, 0x957FB8, 0x6A9589, 0xC8C093, //
            0x727169, 0xE82424, 0x98BB6C, 0xE6C384, 0x7FB4CA, 0x938AA9, 0x7AA89F, 0xDCD7BA,
        ],
    ),
    Theme::new(
        "Monokai",
        0xF8F8F2,
        0x272822,
        0xF8F8F0,
        0x272822,
        [
            0x272822, 0xF92672, 0xA6E22E, 0xE6DB74, 0xFD971F, 0xAE81FF, 0x66D9EF, 0xF8F8F2, //
            0x75715E, 0xF92672, 0xA6E22E, 0xE6DB74, 0xFD971F, 0xAE81FF, 0x66D9EF, 0xF9F8F5,
        ],
    ),
    Theme::new(
        "Night Owl",
        0xD6DEEB,
        0x011627,
        0x7E57C2,
        0x011627,
        [
            0x011627, 0xEF5350, 0x22DA6E, 0xADDB67, 0x82AAFF, 0xC792EA, 0x21C7A8, 0xFFFFFF, //
            0x575656, 0xEF5350, 0x22DA6E, 0xFFEB95, 0x82AAFF, 0xC792EA, 0x7FDBCA, 0xFFFFFF,
        ],
    ),
    Theme::new(
        "Nightfox",
        0xCDCECF,
        0x192330,
        0xCDCECF,
        0x192330,
        [
            0x393B44, 0xC94F6D, 0x81B29A, 0xDBC074, 0x719CD6, 0x9D79D6, 0x63CDCF, 0xDFDFE0, //
            0x575860, 0xD16983, 0x8EBAA4, 0xE0C989, 0x86ABDC, 0xBAA1E2, 0x7AD5D6, 0xE4E4E5,
        ],
    ),
    NORD,
    Theme::new(
        "One Dark",
        0xABB2BF,
        0x282C34,
        0x528BFF,
        0x282C34,
        [
            0x21252B, 0xE06C75, 0x98C379, 0xE5C07B, 0x61AFEF, 0xC678DD, 0x56B6C2, 0xABB2BF, //
            0x5C6370, 0xE06C75, 0x98C379, 0xE5C07B, 0x61AFEF, 0xC678DD, 0x56B6C2, 0xFFFFFF,
        ],
    ),
    Theme::new(
        "Ros\u{e9} Pine",
        0xE0DEF4,
        0x191724,
        0xE0DEF4,
        0x191724,
        [
            0x26233A, 0xEB6F92, 0x31748F, 0xF6C177, 0x9CCFD8, 0xC4A7E7, 0xEBBCBA, 0xE0DEF4, //
            0x6E6A86, 0xEB6F92, 0x31748F, 0xF6C177, 0x9CCFD8, 0xC4A7E7, 0xEBBCBA, 0xE0DEF4,
        ],
    ),
    Theme::new(
        "Ros\u{e9} Pine Moon",
        0xE0DEF4,
        0x232136,
        0xE0DEF4,
        0x232136,
        [
            0x393552, 0xEB6F92, 0x3E8FB0, 0xF6C177, 0x9CCFD8, 0xC4A7E7, 0xEA9A97, 0xE0DEF4, //
            0x6E6A86, 0xEB6F92, 0x3E8FB0, 0xF6C177, 0x9CCFD8, 0xC4A7E7, 0xEA9A97, 0xE0DEF4,
        ],
    ),
    Theme::new(
        "Snazzy",
        0xEBECE6,
        0x1E1F29,
        0xE4E4E4,
        0x1E1F29,
        [
            0x000000, 0xFC4346, 0x50FB7C, 0xF0FB8C, 0x49BAFF, 0xFC4CB4, 0x8BE9FE, 0xEDEDEC, //
            0x555555, 0xFC4346, 0x50FB7C, 0xF0FB8C, 0x49BAFF, 0xFC4CB4, 0x8BE9FE, 0xEDEDEC,
        ],
    ),
    Theme::new(
        "Solarized Dark",
        0x839496,
        0x002B36,
        0x93A1A1,
        0x002B36,
        [
            0x073642, 0xDC322F, 0x859900, 0xB58900, 0x268BD2, 0xD33682, 0x2AA198, 0xEEE8D5, //
            0x335E69, 0xCB4B16, 0x586E75, 0x657B83, 0x839496, 0x6C71C4, 0x93A1A1, 0xFDF6E3,
        ],
    ),
    Theme::new(
        "Tokyo Night",
        0xC0CAF5,
        0x1A1B26,
        0xC0CAF5,
        0x1A1B26,
        [
            0x15161E, 0xF7768E, 0x9ECE6A, 0xE0AF68, 0x7AA2F7, 0xBB9AF7, 0x7DCFFF, 0xA9B1D6, //
            0x414868, 0xF7768E, 0x9ECE6A, 0xE0AF68, 0x7AA2F7, 0xBB9AF7, 0x7DCFFF, 0xC0CAF5,
        ],
    ),
    Theme::new(
        "Tokyo Night Storm",
        0xC0CAF5,
        0x24283B,
        0xC0CAF5,
        0x24283B,
        [
            0x1D202F, 0xF7768E, 0x9ECE6A, 0xE0AF68, 0x7AA2F7, 0xBB9AF7, 0x7DCFFF, 0xA9B1D6, //
            0x4E5575, 0xF7768E, 0x9ECE6A, 0xE0AF68, 0x7AA2F7, 0xBB9AF7, 0x7DCFFF, 0xC0CAF5,
        ],
    ),
    Theme::new(
        "Tomorrow Night",
        0xC5C8C6,
        0x1D1F21,
        0xC5C8C6,
        0x1D1F21,
        [
            0x000000, 0xCC6666, 0xB5BD68, 0xF0C674, 0x81A2BE, 0xB294BB, 0x8ABEB7, 0xFFFFFF, //
            0x4C4C4C, 0xCC6666, 0xB5BD68, 0xF0C674, 0x81A2BE, 0xB294BB, 0x8ABEB7, 0xFFFFFF,
        ],
    ),
    Theme::new(
        "Tomorrow Night Eighties",
        0xCCCCCC,
        0x2D2D2D,
        0xCCCCCC,
        0x2D2D2D,
        [
            0x000000, 0xF2777A, 0x99CC99, 0xFFCC66, 0x6699CC, 0xCC99CC, 0x66CCCC, 0xFFFFFF, //
            0x595959, 0xF2777A, 0x99CC99, 0xFFCC66, 0x6699CC, 0xCC99CC, 0x66CCCC, 0xFFFFFF,
        ],
    ),
    // Light themes.
    Theme::new(
        "Ayu Light",
        0x5C6166,
        0xF8F9FA,
        0xFFAA33,
        0xF8F9FA,
        [
            0x000000, 0xEA6C6D, 0x6CBF43, 0xECA944, 0x3199E1, 0x9E75C7, 0x46BA94, 0xBABABA, //
            0x686868, 0xF07171, 0x86B300, 0xF2AE49, 0x399EE6, 0xA37ACC, 0x4CBF99, 0xD1D1D1,
        ],
    ),
    Theme::new(
        "Catppuccin Latte",
        0x4C4F69,
        0xEFF1F5,
        0xDC8A78,
        0xEFF1F5,
        [
            0xBCC0CC, 0xD20F39, 0x40A02B, 0xDF8E1D, 0x1E66F5, 0xEA76CB, 0x179299, 0x5C5F77, //
            0xACB0BE, 0xE7103F, 0x46B02F, 0xE49931, 0x3878F6, 0xEF95D7, 0x19A1A8, 0x6C6F85,
        ],
    ),
    Theme::new(
        "Dawnfox",
        0x575279,
        0xFAF4ED,
        0x575279,
        0xFAF4ED,
        [
            0x575279, 0xB4637A, 0x618774, 0xEA9D34, 0x286983, 0x907AA9, 0x56949F, 0xB2B6BD, //
            0x5F5695, 0xC26D85, 0x629F81, 0xEEA846, 0x2D81A3, 0x9A80B9, 0x5CA7B4, 0xE6EBF3,
        ],
    ),
    Theme::new(
        "Everforest Light",
        0x5C6A72,
        0xEFEBD4,
        0xF57D26,
        0xEFEBD4,
        [
            0x7A8478, 0xE67E80, 0x9AB373, 0xC1A266, 0x7FBBB3, 0xD699B6, 0x83C092, 0xB2AF9F, //
            0xA6B0A0, 0xF85552, 0x8DA101, 0xDFA000, 0x3A94C5, 0xDF69BA, 0x35A77C, 0xFFFBEF,
        ],
    ),
    Theme::new(
        "GitHub Light",
        0x1F2328,
        0xFFFFFF,
        0x0969DA,
        0xFFFFFF,
        [
            0x24292F, 0xCF222E, 0x116329, 0x4D2D00, 0x0969DA, 0x8250DF, 0x1B7C83, 0x6E7781, //
            0x57606A, 0xA40E26, 0x1A7F37, 0x633C01, 0x218BFF, 0xA475F9, 0x3192AA, 0x8C959F,
        ],
    ),
    Theme::new(
        "Gruvbox Light",
        0x3C3836,
        0xFBF1C7,
        0x3C3836,
        0xFBF1C7,
        [
            0xFBF1C7, 0xCC241D, 0x98971A, 0xD79921, 0x458588, 0xB16286, 0x689D6A, 0x7C6F64, //
            0x928374, 0x9D0006, 0x79740E, 0xB57614, 0x076678, 0x8F3F71, 0x427B58, 0x3C3836,
        ],
    ),
    Theme::new(
        "Kanagawa Lotus",
        0x545464,
        0xF2ECBC,
        0x43436C,
        0xF2ECBC,
        [
            0x1F1F28, 0xC84053, 0x6F894E, 0x77713F, 0x4D699B, 0xB35B79, 0x597B75, 0x545464, //
            0x8A8980, 0xD7474B, 0x6E915F, 0x836F4A, 0x6693BF, 0x624C83, 0x5E857A, 0x43436C,
        ],
    ),
    Theme::new(
        "Ros\u{e9} Pine Dawn",
        0x575279,
        0xFAF4ED,
        0x575279,
        0xFAF4ED,
        [
            0xF2E9E1, 0xB4637A, 0x286983, 0xEA9D34, 0x56949F, 0x907AA9, 0xD7827E, 0x575279, //
            0x9893A5, 0xB4637A, 0x286983, 0xEA9D34, 0x56949F, 0x907AA9, 0xD7827E, 0x575279,
        ],
    ),
    // Text in base01 rather than base00: base00 on base3 is only 4.1:1.
    Theme::new(
        "Solarized Light",
        0x586E75,
        0xFDF6E3,
        0x657B83,
        0xFDF6E3,
        [
            0x073642, 0xDC322F, 0x859900, 0xB58900, 0x268BD2, 0xD33682, 0x2AA198, 0xBBB5A2, //
            0x002B36, 0xCB4B16, 0x586E75, 0x657B83, 0x839496, 0x6C71C4, 0x93A1A1, 0xFDF6E3,
        ],
    ),
    Theme::new(
        "Tokyo Night Day",
        0x3760BF,
        0xE1E2E7,
        0x3760BF,
        0xE1E2E7,
        [
            0xE9E9ED, 0xF52A65, 0x587539, 0x8C6C3E, 0x2E7DE9, 0x9854F1, 0x007197, 0x6172B0, //
            0xA1A6C5, 0xF52A65, 0x587539, 0x8C6C3E, 0x2E7DE9, 0x9854F1, 0x007197, 0x3760BF,
        ],
    ),
    Theme::new(
        "Tomorrow",
        0x4D4D4C,
        0xFFFFFF,
        0x4D4D4C,
        0xFFFFFF,
        [
            0x000000, 0xC82829, 0x718C00, 0xEAB700, 0x4271AE, 0x8959A8, 0x3E999F, 0xBFBFBF, //
            0x000000, 0xC82829, 0x718C00, 0xEAB700, 0x4271AE, 0x8959A8, 0x3E999F, 0xFFFFFF,
        ],
    ),
    // Warning themes.
    PRODUCTION,
    STAGING,
    // Classics: the Windows Terminal schemes and PuTTY's own colours.
    Theme::new(
        "Campbell",
        0xCCCCCC,
        0x0C0C0C,
        0xCCCCCC,
        0x0C0C0C,
        [
            0x0C0C0C, 0xC50F1F, 0x13A10E, 0xC19C00, 0x0037DA, 0x881798, 0x3A96DD, 0xCCCCCC, //
            0x767676, 0xE74856, 0x16C60C, 0xF9F1A5, 0x3B78FF, 0xB4009E, 0x61D6D6, 0xF2F2F2,
        ],
    ),
    Theme::new(
        "One Half Dark",
        0xDCDFE4,
        0x282C34,
        0xA3B3CC,
        0x282C34,
        [
            0x282C34, 0xE06C75, 0x98C379, 0xE5C07B, 0x61AFEF, 0xC678DD, 0x56B6C2, 0xDCDFE4, //
            0x5D677A, 0xE06C75, 0x98C379, 0xE5C07B, 0x61AFEF, 0xC678DD, 0x56B6C2, 0xDCDFE4,
        ],
    ),
    Theme::new(
        "One Half Light",
        0x383A42,
        0xFAFAFA,
        0x4F525D,
        0xFAFAFA,
        [
            0x383A42, 0xE45649, 0x50A14F, 0xC18401, 0x0184BC, 0xA626A4, 0x0997B3, 0xFAFAFA, //
            0x4F525D, 0xDF6C75, 0x98C379, 0xE4C07A, 0x61AFEF, 0xC577DD, 0x56B5C1, 0xFFFFFF,
        ],
    ),
    Theme::new(
        "PuTTY",
        0xBBBBBB,
        0x000000,
        0x00FF00,
        0x000000,
        [
            0x000000, 0xBB0000, 0x00BB00, 0xBBBB00, 0x0000BB, 0xBB00BB, 0x00BBBB, 0xBBBBBB, //
            0x555555, 0xFF5555, 0x55FF55, 0xFFFF55, 0x5555FF, 0xFF55FF, 0x55FFFF, 0xFFFFFF,
        ],
    ),
    Theme::new(
        "Tango Dark",
        0xFFFFFF,
        0x000000,
        0xFFFFFF,
        0x000000,
        [
            0x000000, 0xCC0000, 0x4E9A06, 0xC4A000, 0x3465A4, 0x75507B, 0x06989A, 0xD3D7CF, //
            0x555753, 0xEF2929, 0x8AE234, 0xFCE94F, 0x729FCF, 0xAD7FA8, 0x34E2E2, 0xEEEEEC,
        ],
    ),
    Theme::new(
        "Tango Light",
        0x000000,
        0xFFFFFF,
        0x000000,
        0xFFFFFF,
        [
            0x000000, 0xCC0000, 0x4E9A06, 0xC4A000, 0x3465A4, 0x75507B, 0x06989A, 0xB9BDB5, //
            0x555753, 0xEF2929, 0x7DD527, 0xD6C329, 0x729FCF, 0xAD7FA8, 0x27D5D5, 0xEEEEEC,
        ],
    ),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_names_are_unique_and_found() {
        assert_eq!(Theme::builtin().len(), 44);
        let names: std::collections::HashSet<_> = Theme::builtin()
            .iter()
            .map(|t| t.name.to_lowercase())
            .collect();
        assert_eq!(names.len(), Theme::builtin().len());
        for t in Theme::builtin() {
            assert_eq!(Theme::builtin_named(&t.name.to_uppercase()), Some(t));
        }
        assert_eq!(Theme::default().name, DEFAULT);
        assert_eq!(Theme::builtin()[0].name, DEFAULT);
        assert!(Theme::builtin_named("Ros\u{e9} Pine").is_some());
    }

    #[test]
    fn builtins_are_grouped_in_menu_order() {
        let mut groups: Vec<Group> = Theme::builtin().iter().map(Theme::group).collect();
        groups.dedup();
        assert_eq!(
            groups,
            [Group::Dark, Group::Light, Group::Warning, Group::Classic]
        );
        for t in Theme::builtin() {
            match t.group() {
                Group::Dark | Group::Warning => assert!(!t.is_light(), "{}", t.name),
                Group::Light => assert!(t.is_light(), "{}", t.name),
                Group::Classic => {}
            }
        }
    }

    #[test]
    fn foreground_reads_on_every_theme() {
        for t in Theme::builtin() {
            let c = contrast(t.foreground, t.background);
            assert!(c >= 4.5, "{}: {c:.2}", t.name);
            assert_ne!(t.cursor, t.background, "{}", t.name);
        }
    }

    #[test]
    fn warning_themes_stand_apart_from_nord() {
        let nord = Theme::nord();
        for name in ["Production", "Staging"] {
            let t = Theme::builtin_named(name).unwrap();
            assert_ne!(t.background, nord.background, "{name}");
            assert_ne!(t.cursor, nord.cursor, "{name}");
        }
    }

    #[test]
    fn xterm_cube_and_greys() {
        let t = Theme::nord();
        assert_eq!(t.indexed(16), Rgb(0, 0, 0));
        assert_eq!(t.indexed(196), Rgb(255, 0, 0));
        assert_eq!(t.indexed(231), Rgb(255, 255, 255));
        assert_eq!(t.indexed(232), Rgb(8, 8, 8));
        assert_eq!(t.indexed(255), Rgb(238, 238, 238));
        assert_eq!(t.indexed(1), t.ansi[1]);
    }

    #[test]
    fn theme_files_read_like_feroshs() {
        let t = parse(
            "# FeroSSH theme\nName Sandstorm\nBase Dracula\nBackground #101010 # dark\n\
             Color1 #FF0000\nFont Cascadia Mono\n",
            "file",
        )
        .unwrap();
        let dracula = Theme::builtin_named("Dracula").unwrap();
        assert_eq!(t.name, "Sandstorm");
        assert_eq!(t.background, Rgb(0x10, 0x10, 0x10));
        assert_eq!(t.ansi[1], Rgb(255, 0, 0));
        assert_eq!(t.foreground, dracula.foreground);
        assert_eq!(parse("Background #2E3440", "mine").unwrap().name, "mine");
        assert!(parse("Name Nord", "x").is_err(), "a built-in name");
        assert!(parse("Color16 #000000", "x").is_err());
        assert!(parse("Background red", "x").is_err());
    }

    #[test]
    fn a_custom_theme_brings_its_font_size_and_window() {
        use crate::ui_colours::WindowColours;
        let c = parse_custom(
            "Name Sandstorm\nFont Noto Sans Mono\nFontSize 11\nWindow sand\n",
            "x",
        )
        .unwrap();
        assert_eq!(c.font.as_deref(), Some("Noto Sans Mono"));
        assert_eq!(c.size, Some(11.0));
        assert_eq!(c.window, Some(WindowSpec::Look(WindowColours::Sand)));
        assert!(c.warnings.is_empty(), "{:?}", c.warnings);
        // FeroShell's own word for a look reads too.
        let c = parse_custom("Window soft-grey\n", "x").unwrap();
        assert_eq!(c.window, Some(WindowSpec::Look(WindowColours::SoftGrey)));
    }

    #[test]
    fn smaller_mistakes_are_warnings() {
        let c = parse_custom(
            "FontSize 200\nWindow light\nWhatever 1\nBase Nope\nForeground #2E3440\n\
             WindowBackground #FFFFFF\n",
            "x",
        )
        .unwrap();
        assert_eq!(c.warnings.len(), 6, "{:?}", c.warnings);
        assert_eq!((c.size, c.window), (None, None));
    }

    #[test]
    fn own_window_colours_need_to_read() {
        let ok = parse_custom(
            "WindowBackground #ECE5D8\nWindowText #2A241C\nWindowAccent #8C5A1E\n",
            "x",
        )
        .unwrap();
        assert!(
            matches!(ok.window, Some(WindowSpec::Colours(..))),
            "{:?}",
            ok.warnings
        );
        let bad = parse_custom("WindowBackground #808080\nWindowText #888888\n", "x").unwrap();
        assert_eq!(bad.window, None);
        assert_eq!(bad.warnings.len(), 1, "{:?}", bad.warnings);
    }

    #[test]
    fn a_written_theme_reads_back_the_same() {
        use crate::ui_colours::WindowColours;
        let t = Theme::builtin_named("Dracula").unwrap();
        let text = write(
            "Mine",
            t,
            Some("Noto Sans Mono"),
            Some(12.5),
            Some(WindowSpec::Look(WindowColours::Heather)),
        );
        let back = parse_custom(&text, "x").unwrap();
        assert!(back.warnings.is_empty(), "{:?}", back.warnings);
        assert_eq!(back.theme.name, "Mine");
        assert_eq!(
            (
                back.theme.foreground,
                back.theme.background,
                back.theme.ansi
            ),
            (t.foreground, t.background, t.ansi)
        );
        assert_eq!(back.font.as_deref(), Some("Noto Sans Mono"));
        assert_eq!(back.size, Some(12.5));
        assert_eq!(back.window, Some(WindowSpec::Look(WindowColours::Heather)));
    }

    #[test]
    fn file_names_are_safe() {
        assert_eq!(file_name("My: theme?"), "My_ theme_.theme");
        assert_eq!(file_name("con"), "_con.theme");
        assert_eq!(file_name(" .. "), "theme.theme");
    }

    #[test]
    fn rules_match_hosts_and_tags() {
        let r = ThemeRule {
            hosts: vec![
                "*.prod.example.com".into(),
                "!sandbox.prod.example.com".into(),
            ],
            tags: vec!["prod*".into()],
            theme: "Production".into(),
            tint: Tint::None,
            font: None,
        };
        assert!(r.matches("db", "db.prod.example.com", &[]));
        assert!(r.matches("DB.PROD.EXAMPLE.COM", "10.0.0.1", &[]));
        assert!(!r.matches(
            "sandbox",
            "sandbox.prod.example.com",
            &["production".into()]
        ));
        assert!(r.matches("x", "x.lan", &["production".into()]));
        assert!(!r.matches("x", "x.lan", &[]));
        // Any of its tags, in any case.
        assert!(r.matches("x", "x.lan", &["lab".into(), "PRODUCTION".into()]));
        assert!(!r.matches("x", "x.lan", &["lab".into()]));
        let rules = ThemeRule::defaults();
        assert_eq!(
            rule_for(&rules, "a", "a", "staging").unwrap().theme,
            "Staging"
        );
        assert!(rule_for(&rules, "a", "a", "web").is_none());
    }

    #[test]
    fn a_tint_moves_only_the_background_and_black() {
        let t = Theme::default();
        let red = t.tinted(Rgb(255, 0, 0), 64);
        assert!(red.background.0 > t.background.0);
        assert_eq!(red.foreground, t.foreground);
        assert_eq!(red.ansi[1], t.ansi[1]);
        assert_eq!(t.tinted(Rgb(255, 0, 0), 0), t);
    }
}
