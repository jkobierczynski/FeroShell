// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Loading the terminal font from the system.

use eframe::egui;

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
