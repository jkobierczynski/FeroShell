// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Jurgen Kobierczynski

//! Theme manager › Edit colours, as FeroSSH's: a theme's colours
//! (foreground, background, cursor, cursor text and the 16 ANSI colours),
//! each with a swatch and its `#RRGGBB`, over a preview. A click on a
//! swatch picks a colour; one can be typed too. Save writes one of your
//! own themes back to its file; Save as… makes a new theme of the colours.
//! A built-in theme is never changed: it only has Save as, which suggests
//! "My <theme>".

use eframe::egui::{self, Color32, FontId, Sense, pos2, vec2};

use crate::render::Rgb;
use crate::theme::Theme;

/// How many colours the editor lists: four, then the 16 ANSI colours.
pub const SLOTS: usize = 20;

/// Each colour's label, in the editor's order.
pub const NAMES: [&str; SLOTS] = [
    "Foreground",
    "Background",
    "Cursor",
    "Cursor text",
    "Black",
    "Red",
    "Green",
    "Yellow",
    "Blue",
    "Magenta",
    "Cyan",
    "White",
    "Bright black",
    "Bright red",
    "Bright green",
    "Bright yellow",
    "Bright blue",
    "Bright magenta",
    "Bright cyan",
    "Bright white",
];

/// Colour `slot` of `theme` (see [`NAMES`]).
#[must_use]
pub fn get(theme: &Theme, slot: usize) -> Option<Rgb> {
    match slot {
        0 => Some(theme.foreground),
        1 => Some(theme.background),
        2 => Some(theme.cursor),
        3 => Some(theme.cursor_text),
        n => theme.ansi.get(n.checked_sub(4)?).copied(),
    }
}

/// Sets colour `slot` of `theme`; false for no such slot.
pub fn set(theme: &mut Theme, slot: usize, c: Rgb) -> bool {
    let at = match slot {
        0 => &mut theme.foreground,
        1 => &mut theme.background,
        2 => &mut theme.cursor,
        3 => &mut theme.cursor_text,
        n => match n.checked_sub(4).and_then(|i| theme.ansi.get_mut(i)) {
            Some(c) => c,
            None => return false,
        },
    };
    *at = c;
    true
}

/// `c` as `#RRGGBB`.
#[must_use]
pub fn hex(c: Rgb) -> String {
    format!("#{:02X}{:02X}{:02X}", c.0, c.1, c.2)
}

/// A colour typed as `#RRGGBB` or `RRGGBB`. Half typed (`#123`) is no
/// colour yet, so the field never takes one the user did not mean.
#[must_use]
pub fn parse(text: &str) -> Option<Rgb> {
    let t = text.trim();
    let t = t.strip_prefix('#').unwrap_or(t);
    if t.len() != 6 || !t.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    u32::from_str_radix(t, 16).ok().map(Rgb::hex)
}

/// The name Save as suggests: "My <name>" for a built-in theme (whose
/// name a theme file may not take), else its own.
#[must_use]
pub fn suggested_name(name: &str) -> String {
    if Theme::builtin_named(name).is_some() {
        format!("My {name}")
    } else {
        name.to_owned()
    }
}

/// The colours that differ between `was` and `now`, by label.
#[must_use]
pub fn changed(was: &Theme, now: &Theme) -> Vec<&'static str> {
    NAMES
        .iter()
        .enumerate()
        .filter(|(i, _)| get(was, *i) != get(now, *i))
        .map(|(_, n)| *n)
        .collect()
}

/// How the editor closed.
#[derive(Debug, Clone, PartialEq)]
pub enum Outcome {
    /// Write the theme back to its own file.
    Save(Theme),
    /// Save the colours as a new theme by this name.
    SaveAs(String, Theme),
    Cancel,
}

/// The editor's state.
#[derive(Debug)]
pub struct Editor {
    pub original: Theme,
    now: Theme,
    /// What each field holds (a colour being typed may not be one yet).
    fields: Vec<String>,
    /// One of your own themes with a file: Save writes it.
    can_save: bool,
    /// Save as…: the name being typed.
    save_as: Option<String>,
    /// Why the last save failed.
    pub problem: Option<String>,
    /// The name field takes the keyboard at the next draw.
    focus_name: bool,
}

impl Editor {
    #[must_use]
    pub fn new(theme: Theme, can_save: bool) -> Self {
        let fields = (0..SLOTS)
            .map(|i| get(&theme, i).map(hex).unwrap_or_default())
            .collect();
        Self {
            now: theme.clone(),
            original: theme,
            fields,
            can_save,
            save_as: None,
            problem: None,
            focus_name: false,
        }
    }

    /// Draw it; how it closed, when it did. `exists` says whether a custom
    /// theme of a name is there (Save as then replaces it).
    pub fn show(&mut self, ctx: &egui::Context, exists: &dyn Fn(&str) -> bool) -> Option<Outcome> {
        let mut out = None;
        let modal = egui::Modal::new(egui::Id::unique("edit-colours")).show(ctx, |ui| {
            ui.set_width(600.0);
            ui.heading(format!("Edit colours: {}", self.original.name));
            ui.label(
                "Click a colour to pick another, or type it as #RRGGBB. A built-in theme \
                 stays as it is: Save as makes a new theme with your colours.",
            );
            ui.add_space(4.0);
            preview(ui, &self.now);
            ui.add_space(6.0);
            egui::Grid::new("colour-grid")
                .num_columns(6)
                .spacing(vec2(12.0, 6.0))
                .min_col_width(40.0)
                .show(ui, |ui| {
                    // Two of the four plain colours a row, then each normal
                    // ANSI colour beside its bright one.
                    let rows: Vec<(usize, usize)> = [(0, 1), (2, 3)]
                        .into_iter()
                        .chain((4..12).map(|i| (i, i + 8)))
                        .collect();
                    for (a, b) in rows {
                        self.slot(ui, a);
                        self.slot(ui, b);
                        ui.end_row();
                    }
                });
            ui.add_space(4.0);
            let changes = changed(&self.original, &self.now);
            let line = if changes.is_empty() {
                "No colour changed yet.".to_owned()
            } else {
                format!("Changed: {}.", changes.join(", "))
            };
            ui.label(line);
            if let Some(p) = &self.problem {
                ui.colored_label(
                    crate::ui_colours::on(ui, Color32::from_rgb(0xe0, 0x60, 0x50)),
                    p,
                );
            }
            ui.add_space(6.0);
            if let Some(name) = &mut self.save_as {
                ui.separator();
                ui.label("Save these colours as a theme named:");
                let r = ui.add(egui::TextEdit::singleline(name).desired_width(f32::INFINITY));
                if std::mem::take(&mut self.focus_name) {
                    r.request_focus();
                }
                let problem = crate::theme::check_name(name).err();
                let replaces = problem.is_none() && exists(name.trim());
                if let Some(p) = &problem {
                    ui.weak(format!("Not usable: {p}."));
                } else if replaces {
                    ui.weak("A theme with this name is there: saving replaces its colours.");
                }
                let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                ui.horizontal(|ui| {
                    let ok = problem.is_none();
                    let label = if replaces { "Replace" } else { "Save" };
                    if ui.add_enabled(ok, egui::Button::new(label)).clicked() || (ok && enter) {
                        out = Some(Outcome::SaveAs(name.trim().to_owned(), self.now.clone()));
                    }
                    if ui.button("Back").clicked() {
                        out = Some(Outcome::Cancel);
                    }
                });
                if matches!(out, Some(Outcome::Cancel)) {
                    out = None;
                    self.save_as = None;
                }
                return;
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Cancel").clicked() {
                    out = Some(Outcome::Cancel);
                }
                if ui.button("Save as…").clicked() {
                    self.save_as = Some(suggested_name(&self.original.name));
                    self.problem = None;
                    self.focus_name = true;
                }
                let save = self.can_save && !changes.is_empty();
                if ui
                    .add_enabled(save, egui::Button::new("Save"))
                    .on_disabled_hover_text(if self.can_save {
                        "No colour changed yet"
                    } else {
                        "A built-in theme is not changed: Save as makes a new one"
                    })
                    .clicked()
                {
                    out = Some(Outcome::Save(self.now.clone()));
                }
            });
        });
        if out.is_none() && modal.should_close() {
            out = Some(Outcome::Cancel);
        }
        out
    }

    /// One colour: its label, a swatch that opens a picker, its `#RRGGBB`.
    fn slot(&mut self, ui: &mut egui::Ui, i: usize) {
        let Some(c) = get(&self.now, i) else {
            return;
        };
        ui.label(NAMES[i]);
        let mut rgb = [c.0, c.1, c.2];
        if egui::color_picker::color_edit_button_srgb(ui, &mut rgb).changed() {
            let c = Rgb(rgb[0], rgb[1], rgb[2]);
            set(&mut self.now, i, c);
            self.fields[i] = hex(c);
        }
        let field = &mut self.fields[i];
        let r = ui.add_sized(
            [84.0, 22.0],
            egui::TextEdit::singleline(field).char_limit(7),
        );
        if r.changed()
            && let Some(c) = parse(field)
        {
            set(&mut self.now, i, c);
        }
        if r.lost_focus() {
            *field = hex(get(&self.now, i).unwrap_or(c));
        }
    }
}

/// A prompt and the eight colours by name, normal and bright, on the
/// theme's background, with a block cursor.
fn preview(ui: &mut egui::Ui, t: &Theme) {
    let c = |c: Rgb| Color32::from_rgb(c.0, c.1, c.2);
    let font = FontId::monospace(14.0);
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 70.0), Sense::hover());
    let p = ui.painter_at(rect);
    p.rect_filled(rect, 0.0, c(t.background));
    let mut job = egui::text::LayoutJob::default();
    let mut add = |text: &str, colour: Rgb| {
        job.append(text, 0.0, egui::TextFormat::simple(font.clone(), c(colour)));
    };
    add("user@host", t.ansi[2]);
    add(":", t.foreground);
    add("~/src", t.ansi[4]);
    add("$ ls --color ", t.foreground);
    let names = [
        "black", "red", "green", "yellow", "blue", "magenta", "cyan", "white",
    ];
    let g = {
        add("\n", t.foreground);
        for base in [0, 8] {
            for (i, n) in names.iter().enumerate() {
                add(n, t.ansi[base + i]);
                add(" ", t.foreground);
            }
            add("\n", t.foreground);
        }
        ui.fonts_mut(|f| f.layout_job(job))
    };
    let at = pos2(rect.min.x + 8.0, rect.min.y + 6.0);
    // The cursor after the prompt line.
    if let Some(row) = g.rows.first() {
        let cw = ui.fonts_mut(|f| f.glyph_width(&font, 'x'));
        let x = at.x + row.rect().max.x;
        let r = egui::Rect::from_min_size(
            pos2(x, at.y + row.rect().min.y),
            vec2(cw, row.rect().height()),
        );
        p.rect_filled(r, 0.0, c(t.cursor));
        p.text(
            r.left_top(),
            egui::Align2::LEFT_TOP,
            "x",
            font.clone(),
            c(t.cursor_text),
        );
    }
    p.galley(at, g, c(t.foreground));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_slot_reads_and_writes_its_own_colour() {
        let mut t = Theme::builtin_named("Dracula").unwrap().clone();
        for (slot, name) in NAMES.iter().enumerate() {
            #[allow(clippy::cast_possible_truncation)]
            let c = Rgb(slot as u8, 1, 2);
            assert!(set(&mut t, slot, c));
            assert_eq!(get(&t, slot), Some(c), "{name}");
        }
        assert_eq!(t.foreground, Rgb(0, 1, 2));
        assert_eq!(t.cursor_text, Rgb(3, 1, 2));
        assert_eq!(t.ansi[0], Rgb(4, 1, 2));
        assert_eq!(t.ansi[15], Rgb(19, 1, 2));
        assert!(!set(&mut t, SLOTS, Rgb(9, 9, 9)));
        assert_eq!(get(&t, SLOTS), None);
    }

    #[test]
    fn colours_parse_as_typed() {
        assert_eq!(parse("#88C0D0"), Some(Rgb::hex(0x0088_C0D0)));
        assert_eq!(parse(" 88c0d0 "), Some(Rgb::hex(0x0088_C0D0)));
        assert_eq!(parse("#fa0"), None, "half typed is no colour yet");
        assert_eq!(parse("#GG0000"), None);
        assert_eq!(parse(""), None);
        assert_eq!(hex(Rgb(1, 0xAB, 0xFF)), "#01ABFF");
    }

    #[test]
    fn a_built_in_theme_is_saved_under_a_new_name() {
        assert_eq!(suggested_name("Nord"), "My Nord");
        assert!(crate::theme::check_name(&suggested_name("Nord")).is_ok());
        assert_eq!(suggested_name("Sandstorm"), "Sandstorm");
    }

    #[test]
    fn the_changes_are_named() {
        let was = Theme::builtin_named("Nord").unwrap().clone();
        let mut now = was.clone();
        assert!(changed(&was, &now).is_empty());
        set(&mut now, 1, Rgb(0, 0, 0));
        set(&mut now, 13, Rgb(1, 2, 3));
        assert_eq!(changed(&was, &now), ["Background", "Bright red"]);
    }
}
