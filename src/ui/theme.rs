//! The look of the window: nightfall on the mountains of León. The ink and the paper of the
//! logo, the green of its trail, and the two flowers of the high pastures for what a hunt
//! found: heather for what is significant, broom for a candidate.

use egui::{Color32, FontFamily, FontId, Stroke, TextStyle, Visuals};

/// The ink of the logo, as the night.
pub const INK: Color32 = Color32::from_rgb(11, 23, 48);
pub const INK_DEEP: Color32 = Color32::from_rgb(7, 15, 34);
pub const PANEL: Color32 = Color32::from_rgb(16, 31, 61);
pub const CARD: Color32 = Color32::from_rgb(23, 42, 77);
pub const LINE: Color32 = Color32::from_rgb(43, 66, 112);
pub const LINE_SOFT: Color32 = Color32::from_rgb(30, 49, 88);
/// The lines of the logo, where nothing is lit.
pub const TRACE: Color32 = Color32::from_rgb(74, 100, 160);
/// Wool: the paper of the logo, what is read.
pub const WOOL: Color32 = Color32::from_rgb(244, 237, 224);
pub const DIM: Color32 = Color32::from_rgb(169, 180, 201);
pub const FAINT: Color32 = Color32::from_rgb(120, 135, 165);
/// The green line of the logo: the trail, what the window answers with.
pub const TRAIL: Color32 = Color32::from_rgb(34, 195, 154);
pub const TRAIL_DEEP: Color32 = Color32::from_rgb(18, 58, 74);
/// Heather: significant.
pub const HEATHER: Color32 = Color32::from_rgb(240, 107, 168);
/// Broom: candidate.
pub const BROOM: Color32 = Color32::from_rgb(242, 194, 48);
/// Snow: what came back from the raw bytes of a disk.
pub const SNOW: Color32 = Color32::from_rgb(127, 216, 245);
/// What is not on the live system for another reason (a shadow copy, a freed cell, a log).
pub const DUSK: Color32 = Color32::from_rgb(159, 182, 255);
/// The last light on the horizon.
pub const EMBER: Color32 = Color32::from_rgb(242, 166, 90);

/// The colour of a hunt state; `None` for a row nothing flagged.
pub fn hunt_color(hunt: &str) -> Option<Color32> {
    match hunt {
        "significant" => Some(HEATHER),
        "candidate" => Some(BROOM),
        _ => None,
    }
}

/// The colour of how a row was found; `None` for a live one.
pub fn origin_color(state: &str) -> Option<Color32> {
    match state {
        "" | "live" => None,
        s if s.starts_with("carved") => Some(SNOW),
        _ => Some(DUSK),
    }
}

pub fn verdict_color(v: &str) -> Color32 {
    match v {
        "confirmed" => HEATHER,
        "suspicious" => BROOM,
        "benign" => TRAIL,
        _ => DIM,
    }
}

/// `c` at `a` of its strength (0 to 1).
pub fn tint(c: Color32, a: f32) -> Color32 {
    Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), (a.clamp(0.0, 1.0) * 255.0) as u8)
}

/// Between two colours.
pub fn mix(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let f = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t).round() as u8;
    Color32::from_rgb(f(a.r(), b.r()), f(a.g(), b.g()), f(a.b(), b.b()))
}

pub fn mono(size: f32) -> FontId {
    FontId::new(size, FontFamily::Monospace)
}

pub fn sans(size: f32) -> FontId {
    FontId::new(size, FontFamily::Proportional)
}

pub fn apply(ctx: &egui::Context) {
    ctx.set_theme(egui::Theme::Dark);
    let mut v = Visuals::dark();
    v.override_text_color = None;
    v.panel_fill = INK;
    v.window_fill = PANEL;
    v.extreme_bg_color = INK_DEEP;
    v.faint_bg_color = PANEL;
    v.window_stroke = Stroke::new(1.0, LINE);
    v.selection.bg_fill = tint(TRAIL, 0.35);
    v.selection.stroke = Stroke::new(1.0, TRAIL);
    v.hyperlink_color = TRAIL;
    v.widgets.noninteractive.bg_fill = PANEL;
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, LINE_SOFT);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, WOOL);
    v.widgets.inactive.bg_fill = CARD;
    v.widgets.inactive.weak_bg_fill = CARD;
    v.widgets.inactive.bg_stroke = Stroke::new(1.0, LINE);
    v.widgets.inactive.fg_stroke = Stroke::new(1.0, WOOL);
    v.widgets.hovered.bg_fill = mix(CARD, TRAIL, 0.18);
    v.widgets.hovered.weak_bg_fill = mix(CARD, TRAIL, 0.18);
    v.widgets.hovered.bg_stroke = Stroke::new(1.0, TRAIL);
    v.widgets.hovered.fg_stroke = Stroke::new(1.0, WOOL);
    v.widgets.active.bg_fill = TRAIL_DEEP;
    v.widgets.active.weak_bg_fill = TRAIL_DEEP;
    v.widgets.active.bg_stroke = Stroke::new(1.0, TRAIL);
    v.widgets.active.fg_stroke = Stroke::new(1.0, WOOL);
    v.widgets.open.bg_fill = TRAIL_DEEP;
    ctx.set_visuals(v);
    ctx.all_styles_mut(|style| {
        style.text_styles = [
            (TextStyle::Small, FontId::new(11.5, FontFamily::Proportional)),
            (TextStyle::Body, FontId::new(13.5, FontFamily::Proportional)),
            (TextStyle::Button, FontId::new(13.5, FontFamily::Proportional)),
            (TextStyle::Heading, FontId::new(19.0, FontFamily::Monospace)),
            (TextStyle::Monospace, FontId::new(12.5, FontFamily::Monospace)),
        ]
        .into();
        style.spacing.item_spacing = egui::vec2(8.0, 6.0);
        style.spacing.button_padding = egui::vec2(12.0, 6.0);
    });
}
