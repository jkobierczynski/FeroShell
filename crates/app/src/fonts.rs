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
pub fn install(ctx: &egui::Context, family: &str) -> Result<(), String> {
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
    ctx.set_fonts(defs);
    result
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
