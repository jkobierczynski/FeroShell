// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! The window's own colours: menu bar and menus, tab strip, tools rail,
//! tools pane and dialogs (Settings › Window colours), as FeroSSH has them.
//!
//! They can follow the focused pane's colour theme, so a dark terminal
//! sits in a dark window; or the system's light or dark mode; or one of
//! FeroSSH's fixed looks (greys from light to dark, then soft tinted
//! ones). The colour logic is FeroSSH's (`ui_colours.rs`, `tabstrip.rs`);
//! [`visuals`] turns the result into egui's visuals.

use eframe::egui;
use egui::Color32;
use serde::{Deserialize, Deserializer, Serialize};

use crate::render::Rgb;
use crate::theme::Theme;

/// Settings › Window colours.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum WindowColours {
    /// The focused pane's colour theme, dark or light as the theme is.
    Theme,
    /// The system's light or dark mode.
    System,
    /// A light window, as FeroSSH's default (Windows' usual look).
    #[default]
    Light,
    SoftGrey,
    Silver,
    MidGrey,
    Steel,
    Graphite,
    Dark,
    Black,
    Sand,
    Sage,
    Mist,
    Taupe,
    Slate,
    Moss,
    Espresso,
    Heather,
}

impl WindowColours {
    /// In menu order: the two that follow something, then the fixed looks:
    /// the greys and then the tinted ones, each from light to dark.
    pub const ALL: [Self; 18] = [
        Self::Theme,
        Self::System,
        Self::Light,
        Self::SoftGrey,
        Self::Silver,
        Self::MidGrey,
        Self::Steel,
        Self::Graphite,
        Self::Dark,
        Self::Black,
        Self::Sand,
        Self::Sage,
        Self::Mist,
        Self::Taupe,
        Self::Slate,
        Self::Moss,
        Self::Espresso,
        Self::Heather,
    ];

    /// The menu's words (FeroSSH's).
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Theme => "Follow the terminal theme",
            Self::System => "Follow the system (light or dark)",
            Self::Light => "Light",
            Self::SoftGrey => "Soft grey",
            Self::Silver => "Silver",
            Self::MidGrey => "Mid grey",
            Self::Steel => "Steel grey",
            Self::Graphite => "Graphite",
            Self::Dark => "Dark",
            Self::Black => "Black",
            Self::Sand => "Sand (warm)",
            Self::Sage => "Sage (green)",
            Self::Mist => "Mist (cool)",
            Self::Taupe => "Taupe",
            Self::Slate => "Slate (cool blue)",
            Self::Moss => "Moss (green)",
            Self::Espresso => "Espresso (brown)",
            Self::Heather => "Heather (violet)",
        }
    }

    /// Whether the menu puts a separator before it (as FeroSSH's).
    #[must_use]
    pub fn starts_group(self) -> bool {
        matches!(self, Self::Light | Self::Sand)
    }

    /// FeroSSH's word for it (`WindowColours` in its settings, `Window`
    /// in a theme file): `softgrey`, `sand`, ...
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Theme => "theme",
            Self::System => "windows",
            Self::Light => "light",
            Self::SoftGrey => "softgrey",
            Self::Silver => "silver",
            Self::MidGrey => "midgrey",
            Self::Steel => "steel",
            Self::Graphite => "graphite",
            Self::Dark => "dark",
            Self::Black => "black",
            Self::Sand => "sand",
            Self::Sage => "sage",
            Self::Mist => "mist",
            Self::Taupe => "taupe",
            Self::Slate => "slate",
            Self::Moss => "moss",
            Self::Espresso => "espresso",
            Self::Heather => "heather",
        }
    }

    /// From FeroSSH's word or FeroShell's (`soft-grey`), any case.
    #[must_use]
    pub fn parse(word: &str) -> Option<Self> {
        let word = word.trim().replace('-', "").to_ascii_lowercase();
        let word = if word == "system" {
            "windows"
        } else {
            word.as_str()
        };
        Self::ALL.into_iter().find(|c| c.name() == word)
    }

    /// One of the fixed looks (a grey or a tinted one), which a theme
    /// file may name: not one that follows something, nor Light.
    #[must_use]
    pub fn is_fixed(self) -> bool {
        !matches!(self, Self::Theme | Self::System | Self::Light)
    }
}

/// An unknown word (a newer FeroShell's look) reads as the default rather
/// than making the whole settings file unreadable.
impl<'de> Deserialize<'de> for WindowColours {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "kebab-case")]
        enum Known {
            Theme,
            System,
            Light,
            SoftGrey,
            Silver,
            MidGrey,
            Steel,
            Graphite,
            Dark,
            Black,
            Sand,
            Sage,
            Mist,
            Taupe,
            Slate,
            Moss,
            Espresso,
            Heather,
        }
        let word = String::deserialize(d)?;
        let known: Option<Known> =
            serde::Deserialize::deserialize(serde::de::value::StrDeserializer::<
                serde::de::value::Error,
            >::new(&word))
            .ok();
        Ok(known.map_or_else(Self::default, |k| match k {
            Known::Theme => Self::Theme,
            Known::System => Self::System,
            Known::Light => Self::Light,
            Known::SoftGrey => Self::SoftGrey,
            Known::Silver => Self::Silver,
            Known::MidGrey => Self::MidGrey,
            Known::Steel => Self::Steel,
            Known::Graphite => Self::Graphite,
            Known::Dark => Self::Dark,
            Known::Black => Self::Black,
            Known::Sand => Self::Sand,
            Known::Sage => Self::Sage,
            Known::Mist => Self::Mist,
            Known::Taupe => Self::Taupe,
            Known::Slate => Self::Slate,
            Known::Moss => Self::Moss,
            Known::Espresso => Self::Espresso,
            Known::Heather => Self::Heather,
        }))
    }
}

/// The tab strip's (and tools rail's) colours.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Palette {
    pub strip: Rgb,
    /// The selected tab.
    pub active: Rgb,
    pub text: Rgb,
    pub dim: Rgb,
    /// The line over the selected tab.
    pub accent: Rgb,
}

impl Palette {
    /// From a background, a text colour and an accent (a theme's cursor).
    #[must_use]
    pub fn from_colours(background: Rgb, foreground: Rgb, accent: Rgb) -> Self {
        let strip = mix(background, foreground, 0.08);
        let active = background;
        // Grey, but no fainter than reads well on either background: from
        // a 40% fade toward the background, step back to the foreground.
        let mut fade = 0.40;
        let mut dim = mix(foreground, background, fade);
        while fade > 0.0
            && (contrast(dim, strip) < DIM_CONTRAST || contrast(dim, active) < DIM_CONTRAST)
        {
            fade = (fade - 0.02_f32).max(0.0);
            dim = mix(foreground, background, fade);
        }
        Self {
            strip,
            active,
            text: foreground,
            dim,
            accent,
        }
    }

    /// From light menu bar colours: tabs on `menu`, the selected one in
    /// `window`; `gray` for the rest.
    fn menu_bar(menu: Rgb, window: Rgb, text: Rgb, gray: Rgb, accent: Rgb) -> Self {
        Self {
            strip: menu,
            active: window,
            text,
            dim: gray,
            accent,
        }
    }
}

/// What the window's own parts are painted with.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct UiColours {
    /// Dark: dark variants for widgets and scroll bars.
    pub dark: bool,
    /// The tools pane's background, dialogs and menus.
    pub window: Rgb,
    /// Edit boxes.
    pub control: Rgb,
    pub text: Rgb,
    /// Secondary text, readable on `window` and `bar`.
    pub dim: Rgb,
    /// A problem, readable on `window`.
    pub error: Rgb,
    /// The menu bar.
    pub bar: Rgb,
    /// A menu bar item or button under the mouse or open.
    pub hot: Rgb,
    /// The selected tab's line, links, the selection.
    pub accent: Rgb,
    /// Lines between parts, a progress bar's empty part.
    pub track: Rgb,
    /// The tab strip's and tools rail's colours.
    pub strip: Palette,
}

/// Secondary text contrast kept where the theme's own text allows: WCAG
/// AA for normal text.
pub const DIM_CONTRAST: f32 = 4.5;

const DARK_BACKGROUND: Rgb = Rgb(0x20, 0x20, 0x20);
const DARK_TEXT: Rgb = Rgb(0xE8, 0xE8, 0xE8);
const DARK_ACCENT: Rgb = Rgb(0x4C, 0xC2, 0xFF);
const LIGHT_ACCENT: Rgb = Rgb(0x00, 0x5F, 0xB8);
const RED_ON_DARK: Rgb = Rgb(0xFF, 0x70, 0x70);
const RED_ON_LIGHT: Rgb = Rgb(0xC0, 0x20, 0x20);

/// FeroSSH's Light: Windows' light system colours.
const LIGHT_MENU_BAR: Rgb = Rgb(0xF0, 0xF0, 0xF0);
const LIGHT_WINDOW: Rgb = Rgb(0xFF, 0xFF, 0xFF);
const LIGHT_TEXT: Rgb = Rgb(0, 0, 0);
const LIGHT_GRAY: Rgb = Rgb(0x6D, 0x6D, 0x6D);
const LIGHT_HIGHLIGHT: Rgb = Rgb(0x00, 0x78, 0xD7);

/// The fixed looks as background, text and accent; `None` for the looks
/// that follow something, and Light.
fn neutral(mode: WindowColours) -> Option<(Rgb, Rgb, Rgb)> {
    let grey = |v: u8| Rgb(v, v, v);
    Some(match mode {
        WindowColours::Theme | WindowColours::System | WindowColours::Light => return None,
        WindowColours::SoftGrey => (grey(0xF3), grey(0x1A), LIGHT_ACCENT),
        WindowColours::Silver => (grey(0xDC), grey(0x14), LIGHT_ACCENT),
        WindowColours::MidGrey => (grey(0xB4), grey(0x00), LIGHT_ACCENT),
        WindowColours::Steel => (grey(0x5A), grey(0xFF), DARK_ACCENT),
        WindowColours::Graphite => (grey(0x38), grey(0xEA), DARK_ACCENT),
        WindowColours::Dark => (DARK_BACKGROUND, DARK_TEXT, DARK_ACCENT),
        WindowColours::Black => (grey(0x0C), grey(0xE0), DARK_ACCENT),
        _ => return tinted(mode),
    })
}

/// The tinted looks: soft warm or cool colours that are not grey.
fn tinted(mode: WindowColours) -> Option<(Rgb, Rgb, Rgb)> {
    let c = Rgb;
    Some(match mode {
        WindowColours::Sand => (
            c(0xEC, 0xE5, 0xD8),
            c(0x2A, 0x24, 0x1C),
            c(0x8C, 0x5A, 0x1E),
        ),
        WindowColours::Sage => (
            c(0xE1, 0xE8, 0xDD),
            c(0x1E, 0x26, 0x1F),
            c(0x3D, 0x6B, 0x47),
        ),
        WindowColours::Mist => (
            c(0xE0, 0xE7, 0xEF),
            c(0x1B, 0x24, 0x30),
            c(0x2D, 0x5F, 0x92),
        ),
        WindowColours::Taupe => (
            c(0xCB, 0xC1, 0xB5),
            c(0x1C, 0x18, 0x14),
            c(0x5E, 0x3F, 0x24),
        ),
        WindowColours::Slate => (
            c(0x2A, 0x32, 0x3E),
            c(0xE2, 0xE8, 0xF0),
            c(0x8D, 0xB6, 0xE0),
        ),
        WindowColours::Moss => (
            c(0x2A, 0x31, 0x28),
            c(0xE0, 0xE7, 0xDA),
            c(0xA8, 0xC9, 0x8E),
        ),
        WindowColours::Espresso => (
            c(0x2F, 0x29, 0x25),
            c(0xEE, 0xE5, 0xDB),
            c(0xE0, 0xAA, 0x6E),
        ),
        WindowColours::Heather => (
            c(0x2E, 0x2A, 0x35),
            c(0xE8, 0xE2, 0xF0),
            c(0xB9, 0xA3, 0xDC),
        ),
        _ => return None,
    })
}

/// The window's colours in `mode`; `theme` is the focused pane's,
/// `system_dark` the system's mode (Follow the system).
#[must_use]
pub fn resolve(mode: WindowColours, theme: &Theme, system_dark: bool) -> UiColours {
    if let Some((background, text, accent)) = neutral(mode) {
        return from_colours(background, text, accent);
    }
    match mode {
        WindowColours::Theme => from_colours(theme.background, theme.foreground, theme.cursor),
        WindowColours::System if system_dark => resolve(WindowColours::Dark, theme, false),
        _ => light(),
    }
}

/// A custom theme's own window colours (FeroSSH's `WindowBackground`,
/// `WindowText`, `WindowAccent`).
#[must_use]
pub fn custom(background: Rgb, text: Rgb, accent: Rgb) -> UiColours {
    from_colours(background, text, accent)
}

/// Whether text reads at 4.5:1 or better on every part painted with `c`:
/// the window, edit boxes, the menu bar, a highlighted item, the tabs;
/// secondary text and errors too (FeroSSH's check).
#[must_use]
pub fn all_readable(c: &UiColours) -> bool {
    [
        (c.text, c.window),
        (c.text, c.control),
        (c.text, c.bar),
        (c.text, c.hot),
        (c.dim, c.window),
        (c.dim, c.bar),
        (c.error, c.window),
        (c.strip.text, c.strip.strip),
        (c.strip.dim, c.strip.strip),
        (c.strip.text, c.strip.active),
    ]
    .iter()
    .all(|&(fg, bg)| contrast(fg, bg) >= DIM_CONTRAST)
        && c.hot != c.bar
}

/// Our own colours from a background, a text colour and an accent.
fn from_colours(background: Rgb, foreground: Rgb, accent: Rgb) -> UiColours {
    let strip = Palette::from_colours(background, foreground, accent);
    let dark = luminance(background) < luminance(foreground);
    let bar = strip.strip;
    let red = if dark { RED_ON_DARK } else { RED_ON_LIGHT };
    UiColours {
        dark,
        window: background,
        control: lift(background, foreground, 0.06),
        text: foreground,
        dim: strip.dim,
        error: readable(red, background, foreground),
        bar,
        hot: hot(bar, foreground, dark),
        accent,
        track: mix(background, foreground, 0.18),
        strip,
    }
}

/// FeroSSH's Light, Windows' usual look.
fn light() -> UiColours {
    UiColours {
        dark: false,
        window: LIGHT_WINDOW,
        control: LIGHT_WINDOW,
        text: LIGHT_TEXT,
        dim: LIGHT_GRAY,
        error: RED_ON_LIGHT,
        bar: LIGHT_MENU_BAR,
        hot: Rgb(0xCC, 0xE4, 0xF7),
        accent: LIGHT_HIGHLIGHT,
        track: Rgb(0xD9, 0xD9, 0xD9),
        strip: Palette::menu_bar(
            LIGHT_MENU_BAR,
            LIGHT_WINDOW,
            LIGHT_TEXT,
            LIGHT_GRAY,
            LIGHT_HIGHLIGHT,
        ),
    }
}

/// `base` moved `amount` toward `text`; less where the text would no
/// longer read on it.
fn lift(base: Rgb, text: Rgb, amount: f32) -> Rgb {
    let mut amount = amount;
    let mut c = mix(base, text, amount);
    while amount > 0.0 && contrast(text, c) < DIM_CONTRAST {
        amount = (amount - 0.01_f32).max(0.0);
        c = mix(base, text, amount);
    }
    c
}

/// An item under the mouse: lifted off the bar, or where the text leaves
/// no room for that (a low contrast theme), sunk below it.
fn hot(bar: Rgb, text: Rgb, dark: bool) -> Rgb {
    let up = lift(bar, text, 0.16);
    if up != bar {
        return up;
    }
    let away = if dark {
        Rgb(0, 0, 0)
    } else {
        Rgb(0xFF, 0xFF, 0xFF)
    };
    mix(bar, away, 0.3)
}

/// `colour`, moved toward `text` until it reads on `background`.
fn readable(colour: Rgb, background: Rgb, text: Rgb) -> Rgb {
    let mut amount = 0.0_f32;
    let mut c = colour;
    while amount < 1.0 && contrast(c, background) < DIM_CONTRAST {
        amount = (amount + 0.1).min(1.0);
        c = mix(colour, text, amount);
    }
    c
}

/// `a` moved `amount` (0..=1) toward `b`.
#[must_use]
pub fn mix(a: Rgb, b: Rgb, amount: f32) -> Rgb {
    let m = |x: u8, y: u8| {
        let v = (f32::from(x) * (1.0 - amount) + f32::from(y) * amount).round();
        // In 0..=255 by construction.
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let v = v.clamp(0.0, 255.0) as u8;
        v
    };
    Rgb(m(a.0, b.0), m(a.1, b.1), m(a.2, b.2))
}

/// Relative luminance, as WCAG defines it.
#[must_use]
pub fn luminance(c: Rgb) -> f32 {
    let lin = |v: u8| {
        let v = f32::from(v) / 255.0;
        if v <= 0.039_28 {
            v / 12.92
        } else {
            ((v + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * lin(c.0) + 0.7152 * lin(c.1) + 0.0722 * lin(c.2)
}

/// The WCAG contrast ratio of two colours, from 1 to 21.
#[must_use]
pub fn contrast(a: Rgb, b: Rgb) -> f32 {
    let (x, y) = (luminance(a), luminance(b));
    (x.max(y) + 0.05) / (x.min(y) + 0.05)
}

const AMBER: Rgb = Rgb(0xe5, 0xb5, 0x3b);
/// The least contrast of a mark with its tab (WCAG for graphics).
const MARK_CONTRAST: f32 = 3.0;

/// The attention mark's amber on `bg`, moved toward `text` where it would
/// not stand out (light and grey strips): at least 3:1, as a graphic;
/// black or white when even `text` falls short.
#[must_use]
pub fn mark(bg: Rgb, text: Rgb) -> Rgb {
    let mut amount = 0.0_f32;
    let mut c = AMBER;
    while amount < 1.0 && contrast(c, bg) < MARK_CONTRAST {
        amount = (amount + 0.1).min(1.0);
        c = mix(AMBER, text, amount);
    }
    if contrast(c, bg) >= MARK_CONTRAST {
        return c;
    }
    let (black, white) = (Rgb(0, 0, 0), Rgb(0xff, 0xff, 0xff));
    if contrast(black, bg) >= contrast(white, bg) {
        black
    } else {
        white
    }
}

/// The egui colour of `c`.
#[must_use]
pub fn c32(c: Rgb) -> Color32 {
    Color32::from_rgb(c.0, c.1, c.2)
}

/// `colour` (a state's green, a warning's red) made readable as text on
/// `ui`'s background: moved toward the text colour until it reads at
/// 4.5:1, so the same green works on a dark and on a light window.
#[must_use]
pub fn on(ui: &egui::Ui, colour: Color32) -> Color32 {
    let v = ui.visuals();
    let rgb = |c: Color32| Rgb(c.r(), c.g(), c.b());
    c32(readable(
        rgb(colour),
        rgb(v.panel_fill),
        rgb(v.text_color()),
    ))
}

/// egui's visuals painted with `c`: panels and menus in the window
/// colour, edit boxes in the control colour, items under the mouse in the
/// hot colour, the selection and links in the accent.
#[must_use]
pub fn visuals(c: &UiColours) -> egui::Visuals {
    let mut v = if c.dark {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    };
    let text = c32(c.text);
    let line = c32(c.track);
    v.override_text_color = None;
    v.weak_text_color = Some(c32(c.dim));
    v.hyperlink_color = c32(c.accent);
    v.error_fg_color = c32(c.error);
    v.warn_fg_color = c32(readable(Rgb(0xC0, 0x80, 0x10), c.window, c.text));
    v.window_fill = c32(c.window);
    v.panel_fill = c32(c.window);
    v.faint_bg_color = c32(mix(c.window, c.text, 0.04));
    v.extreme_bg_color = c32(c.control);
    v.text_edit_bg_color = Some(c32(c.control));
    v.code_bg_color = c32(mix(c.window, c.text, 0.08));
    v.window_stroke = egui::Stroke::new(1.0, line);
    v.selection.bg_fill = c32(mix(c.window, c.accent, 0.35));
    v.selection.stroke = egui::Stroke::new(1.0, c32(c.accent));
    let w = &mut v.widgets;
    w.noninteractive.bg_fill = c32(c.window);
    w.noninteractive.weak_bg_fill = c32(c.window);
    w.noninteractive.bg_stroke = egui::Stroke::new(1.0, line);
    w.noninteractive.fg_stroke = egui::Stroke::new(1.0, text);
    let button = mix(c.window, c.text, 0.10);
    w.inactive.bg_fill = c32(button);
    w.inactive.weak_bg_fill = c32(button);
    w.inactive.bg_stroke = egui::Stroke::NONE;
    w.inactive.fg_stroke = egui::Stroke::new(1.0, text);
    w.hovered.bg_fill = c32(c.hot);
    w.hovered.weak_bg_fill = c32(c.hot);
    w.hovered.bg_stroke = egui::Stroke::new(1.0, c32(mix(c.hot, c.text, 0.25)));
    w.hovered.fg_stroke = egui::Stroke::new(1.5, text);
    let pressed = mix(c.hot, c.text, 0.12);
    w.active.bg_fill = c32(pressed);
    w.active.weak_bg_fill = c32(pressed);
    w.active.bg_stroke = egui::Stroke::new(1.0, c32(c.accent));
    w.active.fg_stroke = egui::Stroke::new(2.0, text);
    w.open.bg_fill = c32(c.hot);
    w.open.weak_bg_fill = c32(c.hot);
    w.open.bg_stroke = egui::Stroke::new(1.0, line);
    w.open.fg_stroke = egui::Stroke::new(1.0, text);
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn readable_everywhere(c: &UiColours) -> bool {
        [
            (c.text, c.window),
            (c.text, c.control),
            (c.text, c.bar),
            (c.text, c.hot),
            (c.dim, c.window),
            (c.dim, c.bar),
            (c.error, c.window),
            (c.strip.text, c.strip.strip),
            (c.strip.dim, c.strip.strip),
            (c.strip.text, c.strip.active),
        ]
        .iter()
        .all(|&(fg, bg)| contrast(fg, bg) >= DIM_CONTRAST)
            && c.hot != c.bar
    }

    #[test]
    fn every_theme_gives_readable_window_colours() {
        for theme in Theme::builtin() {
            let c = resolve(WindowColours::Theme, theme, false);
            let name = &theme.name;
            assert_eq!(c.window, theme.background, "{name}");
            assert!(
                contrast(c.text, c.control) >= DIM_CONTRAST.min(contrast(c.text, c.window)) - 0.05,
                "{name} edit"
            );
            let room = |bg: Rgb| contrast(c.text, bg).min(DIM_CONTRAST) - 0.05;
            assert!(contrast(c.dim, c.window) >= room(c.window), "{name} dim");
            assert!(contrast(c.dim, c.bar) >= room(c.bar), "{name} dim on bar");
            assert!(contrast(c.text, c.hot) >= room(c.bar), "{name} hot");
            assert!(c.hot != c.bar, "{name}: a hot item shows");
            assert!(
                contrast(c.error, c.window) >= DIM_CONTRAST.min(contrast(c.text, c.window)) - 0.05,
                "{name} error"
            );
        }
    }

    #[test]
    fn fixed_looks_are_readable_ordered_and_ignore_the_theme() {
        let default = Theme::default();
        let other = Theme::builtin().last().cloned().unwrap_or_default();
        let mut last = f32::INFINITY;
        let mut seen_dark = false;
        for mode in WindowColours::ALL {
            let Some((background, ..)) = neutral(mode) else {
                continue;
            };
            let c = resolve(mode, &default, false);
            assert!(readable_everywhere(&c), "{mode:?}");
            assert_eq!(c.window, background);
            assert_eq!(c.dark, luminance(background) < 0.18, "{mode:?} dark");
            assert_eq!(resolve(mode, &other, true), c, "{mode:?}");
            if tinted(mode).is_some() {
                assert!(c.dark || !seen_dark, "{mode:?} out of order");
                seen_dark |= c.dark;
            } else {
                let l = luminance(background);
                assert!(l < last, "{mode:?} out of order");
                last = l;
            }
        }
    }

    #[test]
    fn marks_stand_out_on_every_strip() {
        for theme in Theme::builtin() {
            let p = Palette::from_colours(theme.background, theme.foreground, theme.cursor);
            for bg in [p.strip, p.active] {
                assert!(
                    contrast(mark(bg, p.text), bg) >= MARK_CONTRAST,
                    "{}",
                    theme.name
                );
            }
        }
        let l = light().strip;
        assert!(contrast(mark(l.strip, l.text), l.strip) >= MARK_CONTRAST);
    }

    #[test]
    fn light_and_system() {
        let t = Theme::default();
        let l = resolve(WindowColours::Light, &t, true);
        assert!(!l.dark && readable_everywhere(&l));
        assert_eq!(resolve(WindowColours::System, &t, false), l);
        assert_eq!(
            resolve(WindowColours::System, &t, true),
            resolve(WindowColours::Dark, &t, false)
        );
        assert_eq!(WindowColours::default(), WindowColours::Light);
    }

    #[test]
    fn settings_words_round_trip_and_unknown_is_the_default() {
        #[derive(Serialize, Deserialize)]
        struct S {
            c: WindowColours,
        }
        for mode in WindowColours::ALL {
            let text = toml::to_string(&S { c: mode }).unwrap();
            assert_eq!(toml::from_str::<S>(&text).unwrap().c, mode, "{text}");
        }
        assert_eq!(
            toml::to_string(&S {
                c: WindowColours::SoftGrey
            })
            .unwrap()
            .trim(),
            "c = \"soft-grey\""
        );
        assert_eq!(
            toml::from_str::<S>("c = \"purple\"").unwrap().c,
            WindowColours::Light
        );
    }
}
