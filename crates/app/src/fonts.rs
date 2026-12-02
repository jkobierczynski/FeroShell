// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Loading the terminal font and the UI font from the system.
//!
//! The UI is drawn in the system's UI font, as FeroSSH's (which uses the
//! Windows message font, Segoe UI): fontique's `system-ui` family is Segoe
//! UI on Windows, the system font on macOS and fontconfig's `system-ui` on
//! Linux. It is read from the system, never bundled; egui's own font stays
//! behind it for anything it lacks, and is used alone where the system
//! has none.

use std::sync::{Arc, OnceLock};

use eframe::egui;

/// FeroSSH's sizes: the message font is 9 pt (12 device-independent
/// pixels, which egui's points are), headings 4/3 of that.
pub const UI_SIZE: f32 = 12.0;
pub const HEADING_SIZE: f32 = 16.0;

/// The system UI font, looked up once.
fn ui_font() -> Option<Arc<egui::FontData>> {
    static FONT: OnceLock<Option<Arc<egui::FontData>>> = OnceLock::new();
    FONT.get_or_init(|| {
        let mut collection = fontique::Collection::new(fontique::CollectionOptions {
            shared: false,
            system_fonts: true,
        });
        let ids: Vec<_> = collection
            .generic_families(fontique::GenericFamily::SystemUi)
            .collect();
        ids.into_iter().find_map(|id| {
            let font = collection.family(id)?.default_font()?.clone();
            let blob = font.load(None)?;
            let mut data = egui::FontData::from_owned(blob.data().to_vec());
            data.index = font.index();
            Some(Arc::new(data))
        })
    })
    .clone()
}

/// The text sizes as FeroSSH's: body, buttons and menus at [`UI_SIZE`],
/// headings at [`HEADING_SIZE`].
pub fn set_sizes(ctx: &egui::Context) {
    ctx.all_styles_mut(|style| {
        use egui::{FontFamily, FontId, TextStyle};
        style.text_styles = [
            (
                TextStyle::Small,
                FontId::new(10.0, FontFamily::Proportional),
            ),
            (
                TextStyle::Body,
                FontId::new(UI_SIZE, FontFamily::Proportional),
            ),
            (
                TextStyle::Button,
                FontId::new(UI_SIZE, FontFamily::Proportional),
            ),
            (
                TextStyle::Heading,
                FontId::new(HEADING_SIZE, FontFamily::Proportional),
            ),
            (
                TextStyle::Monospace,
                FontId::new(UI_SIZE, FontFamily::Monospace),
            ),
        ]
        .into();
    });
}

/// Use the system font `family` as the first monospace font. egui has no
/// font discovery of its own; `fontique` (already used by eframe's
/// `system_fonts` feature) finds the file. Missing glyphs still fall back to
/// other system fonts.
///
/// # Errors
/// A message if the font was not found; egui's built-in monospace font is
/// used then.
pub fn install(ctx: &egui::Context, family: &str, panes: &[String]) -> Result<(), String> {
    let mut defs = egui::FontDefinitions::default();
    if let Some(ui) = ui_font() {
        defs.font_data.insert("ui".into(), ui);
        defs.families
            .entry(egui::FontFamily::Proportional)
            .or_default()
            .insert(0, "ui".into());
    }
    let result = load(family).map(|data| {
        defs.font_data
            .insert("terminal".into(), std::sync::Arc::new(data));
        defs.families
            .entry(egui::FontFamily::Monospace)
            .or_default()
            .insert(0, "terminal".into());
    });
    // Each pane font: a family of its own, the terminal font's fallbacks
    // behind it. One that cannot be read is left out (its panes keep the
    // terminal font).
    let fallbacks = defs
        .families
        .get(&egui::FontFamily::Monospace)
        .cloned()
        .unwrap_or_default();
    for name in panes {
        if let Ok(data) = load(name) {
            let key = format!("{PANE_PREFIX}{name}");
            defs.font_data
                .insert(key.clone(), std::sync::Arc::new(data));
            let mut chain = vec![key.clone()];
            chain.extend(fallbacks.iter().cloned());
            defs.families
                .insert(egui::FontFamily::Name(key.into()), chain);
        }
    }
    ctx.set_fonts(defs);
    result
}

/// The prefix of a pane font's egui family name.
const PANE_PREFIX: &str = "pane:";

/// The egui family of pane font `name` (only valid once [`install`]ed:
/// see [`active_pane_fonts`]).
#[must_use]
pub fn pane_family(name: &str) -> egui::FontFamily {
    egui::FontFamily::Name(format!("{PANE_PREFIX}{name}").into())
}

/// The pane fonts egui has now: text may use [`pane_family`] of these
/// only (an unknown family panics in egui). Fonts set with [`install`]
/// come in at the next pass.
#[must_use]
pub fn active_pane_fonts(ctx: &egui::Context) -> std::collections::BTreeSet<String> {
    ctx.fonts(|f| {
        f.families()
            .into_iter()
            .filter_map(|fam| match fam {
                egui::FontFamily::Name(n) => n.strip_prefix(PANE_PREFIX).map(str::to_owned),
                _ => None,
            })
            .collect()
    })
}

/// FeroSSH's View › Font (this pane) list. The first [`WINDOWS_FONTS`]
/// come with Windows (the Cascadias with Windows 11 and Windows
/// Terminal); the rest are free downloads under permissive licences. None
/// are bundled. A pane can use any of them that is installed.
pub const CHOICES: [&str; 18] = [
    "Cascadia Mono",
    "Cascadia Code",
    "Consolas",
    "Lucida Console",
    "Courier New",
    "DejaVu Sans Mono",
    "Fira Code",
    "Geist Mono",
    "Hack",
    "IBM Plex Mono",
    "Inconsolata",
    "Iosevka",
    "JetBrains Mono",
    "Monaspace Neon",
    "Noto Sans Mono",
    "Roboto Mono",
    "Source Code Pro",
    "Victor Mono",
];
/// How many of [`CHOICES`] come with Windows; a separator follows them.
pub const WINDOWS_FONTS: usize = 5;

/// The official download page of each free font in [`CHOICES`].
const PAGES: [(&str, &str); 13] = [
    ("DejaVu Sans Mono", "https://dejavu-fonts.github.io/"),
    (
        "Fira Code",
        "https://github.com/tonsky/FiraCode/releases/latest",
    ),
    (
        "Geist Mono",
        "https://github.com/vercel/geist-font/releases/latest",
    ),
    (
        "Hack",
        "https://github.com/source-foundry/Hack/releases/latest",
    ),
    (
        "IBM Plex Mono",
        "https://fonts.google.com/specimen/IBM+Plex+Mono",
    ),
    (
        "Inconsolata",
        "https://fonts.google.com/specimen/Inconsolata",
    ),
    (
        "Iosevka",
        "https://github.com/be5invis/Iosevka/releases/latest",
    ),
    ("JetBrains Mono", "https://www.jetbrains.com/lp/mono/"),
    (
        "Monaspace Neon",
        "https://github.com/githubnext/monaspace/releases/latest",
    ),
    (
        "Noto Sans Mono",
        "https://fonts.google.com/noto/specimen/Noto+Sans+Mono",
    ),
    (
        "Roboto Mono",
        "https://fonts.google.com/specimen/Roboto+Mono",
    ),
    (
        "Source Code Pro",
        "https://github.com/adobe-fonts/source-code-pro/releases/latest",
    ),
    ("Victor Mono", "https://rubjo.github.io/victor-mono/"),
];

/// Where to download `family`, when it is one of the free fonts.
#[must_use]
pub fn page(family: &str) -> Option<&'static str> {
    PAGES
        .iter()
        .find(|(f, _)| *f == family)
        .map(|(_, url)| *url)
}

/// Whether the system has font `family` (the list is read once: a font
/// installed later shows after a restart, as in FeroSSH).
#[must_use]
pub fn installed(family: &str) -> bool {
    static NAMES: OnceLock<std::collections::HashSet<String>> = OnceLock::new();
    NAMES
        .get_or_init(|| {
            let mut collection = fontique::Collection::new(fontique::CollectionOptions {
                shared: false,
                system_fonts: true,
            });
            collection.family_names().map(str::to_lowercase).collect()
        })
        .contains(&family.trim().to_lowercase())
}

fn load(family: &str) -> Result<egui::FontData, String> {
    let mut collection = fontique::Collection::new(fontique::CollectionOptions {
        shared: false,
        system_fonts: true,
    });
    let missing = || format!("font \"{family}\" not found; using the built-in monospace font");
    let info = collection.family_by_name(family).ok_or_else(missing)?;
    let font = info.default_font().ok_or_else(missing)?;
    let blob = font.load(None).ok_or_else(missing)?;
    let mut data = egui::FontData::from_owned(blob.data().to_vec());
    data.index = font.index();
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_free_font_has_an_https_page_and_windows_ones_none() {
        for family in &CHOICES[WINDOWS_FONTS..] {
            assert!(
                page(family).is_some_and(|u| u.starts_with("https://")),
                "{family}"
            );
        }
        for family in &CHOICES[..WINDOWS_FONTS] {
            assert!(page(family).is_none(), "{family}");
        }
    }

    #[test]
    fn pane_families_are_their_own() {
        assert_eq!(
            pane_family("Fira Code"),
            egui::FontFamily::Name("pane:Fira Code".into())
        );
    }
}
