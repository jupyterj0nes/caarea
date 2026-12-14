//! The timeline view: the tracks (one lane per source of execution, what was flagged as a
//! mark on its lane, a drag to narrow the rows to a span of time) and the rows themselves.

use egui::{pos2, vec2, Align2, Rect, Sense, Stroke};

use super::data::{self, Clause, Timeline};
use super::theme::{self, tint};
use super::{fx, short, Action, App};

pub const LANES: [&str; 7] = ["Process creation", "Shells and scripts", "Prefetch", "Registry", "Services and tasks", "NTFS", "Other"];
const BINS: usize = 240;
const ROW_H: f32 = 24.0;
/// The room the bar of the table takes at its right.
const BAR: f32 = 12.0;

/// The lane an artifact is drawn on.
pub fn lane_of(artifact: &str) -> usize {
    let a = crate::provenance::artifact_base(artifact);
    if crate::hunt::tree::is_process_start(a) || crate::hunt::tree::is_process_exit(a) {
        0
    } else if a.contains("powershell") || a.contains("psreadline") || a.contains(":shell:") || a.contains(":repl:") || a.contains(":pager:") || matches!(a, "evtx:4103" | "evtx:4104" | "evtx:400" | "evtx:600" | "evtx:800") {
        1
    } else if a.starts_with("prefetch") || a.contains(":prefetch") {
        2
    } else if a.starts_with("registry:") {
        3
    } else if a.contains("task") || a.contains("service") || a.contains("cron") || a.contains("systemd") || matches!(a, "evtx:7045" | "evtx:4697" | "evtx:4698") {
        4
    } else if a.starts_with("ntfs:") {
        5
    } else {
        6
    }
}

/// What the tracks draw, worked out once for the rows shown.
#[derive(Debug, Default, Clone)]
pub struct Tracks {
    pub from: f64,
    pub to: f64,
    /// lane -> rows per slice of time
    pub counts: Vec<[u32; BINS]>,
    pub peak: u32,
    /// (lane, time, significant) of the rows the hunt flagged
    pub marks: Vec<(usize, f64, bool)>,
}

impl Tracks {
    pub fn of(t: &Timeline, shown: &[usize]) -> Tracks {
        let mut from = f64::INFINITY;
        let mut to = f64::NEG_INFINITY;
        for &i in shown {
            let s = t.rows[i].secs;
            if s.is_finite() {
                from = from.min(s);
                to = to.max(s);
            }
        }
        let mut tr = Tracks { from, to, counts: vec![[0; BINS]; LANES.len()], peak: 0, marks: Vec::new() };
        if !from.is_finite() {
            return tr;
        }
        if to - from < 1.0 {
            tr.to = from + 1.0;
        }
        let width = tr.to - tr.from;
        for &i in shown {
            let r = &t.rows[i];
            if !r.secs.is_finite() {
                continue;
            }
            let lane = lane_of(&r.artifact);
            let bin = (((r.secs - tr.from) / width) * (BINS as f64 - 1.0)) as usize;
            let c = &mut tr.counts[lane][bin.min(BINS - 1)];
            *c += 1;
            tr.peak = tr.peak.max(*c);
            if r.flagged() && tr.marks.len() < 4000 {
                tr.marks.push((lane, r.secs, &*r.hunt == "significant"));
            }
        }
        tr
    }
}

/// Where the table stands among the rows shown: the first row drawn, as a whole number, and
/// how many pixels of it are above the top edge. A place in millions of rows, counted in
/// pixels as one small number, falls between rows (24 px a row is past what it can hold at
/// some 700 000 rows): the row is counted apart, and only what is left of it is pixels.
#[derive(Debug, Default, Clone, Copy, PartialEq)]
pub struct Scroll {
    pub first: usize,
    pub off: f32,
}

impl Scroll {
    const ROW: f64 = ROW_H as f64;

    /// How far down the table can go: the last row at the bottom of a view `height` tall.
    fn most(total: usize, height: f32) -> f64 {
        (total as f64 * Self::ROW - height as f64).max(0.0)
    }

    fn at(&self) -> f64 {
        self.first as f64 * Self::ROW + self.off as f64
    }

    fn set(&mut self, at: f64, total: usize, height: f32) {
        let at = at.clamp(0.0, Self::most(total, height));
        self.first = (at / Self::ROW).floor() as usize;
        self.off = (at - self.first as f64 * Self::ROW) as f32;
    }

    /// Moves by so many pixels (down when positive), as far as the rows go.
    pub fn by(&mut self, pixels: f32, total: usize, height: f32) {
        self.set(self.at() + pixels as f64, total, height);
    }

    /// Goes to the row at `place` among the rows shown: it stands four rows down from the top.
    pub fn show(&mut self, place: usize, total: usize, height: f32) {
        self.set(place.saturating_sub(4) as f64 * Self::ROW, total, height);
    }

    /// The places, among the rows shown, of the rows to draw.
    pub fn rows(&self, total: usize, height: f32) -> std::ops::Range<usize> {
        let first = self.first.min(total);
        first..total.min(first + ((height + self.off) / ROW_H).ceil() as usize)
    }

    /// The handle of the bar at the side: its top and its length, in a track `height` tall.
    /// `None` when every row is in sight.
    pub fn handle(&self, total: usize, height: f32) -> Option<(f32, f32)> {
        let most = Self::most(total, height);
        if most <= 0.0 {
            return None;
        }
        let len = ((height as f64 * height as f64 / (total as f64 * Self::ROW)) as f32).clamp(28.0_f32.min(height), height);
        Some((((height - len) as f64 * (self.at() / most)) as f32, len))
    }

    /// Puts the handle of the bar with its top at `top`: the table follows.
    pub fn drag(&mut self, top: f32, total: usize, height: f32) {
        if let Some((_, len)) = self.handle(total, height) {
            let room = (height - len).max(1.0) as f64;
            self.set((top as f64 / room).clamp(0.0, 1.0) * Self::most(total, height), total, height);
        }
    }
}

pub fn show(app: &mut App, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
    egui::CentralPanel::default().frame(egui::Frame::new().fill(theme::INK).inner_margin(egui::Margin { left: 16, right: 12, top: 4, bottom: 6 })).show(ui, |ui| {
        tracks(app, ui, actions);
        dates(app, ui, actions);
        ui.add_space(6.0);
        table(app, ui, actions);
    });
}

/// The span of time kept, as two dates to type, and the way back to the whole timeline.
fn dates(app: &mut App, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
    ui.horizontal(|ui| {
        ui.colored_label(theme::FAINT, "FROM");
        let from = ui.add(egui::TextEdit::singleline(&mut app.span_from).desired_width(156.0).font(theme::mono(12.0)).hint_text("2026-10-28 14:00"));
        ui.colored_label(theme::FAINT, "TO");
        let to = ui.add(egui::TextEdit::singleline(&mut app.span_to).desired_width(156.0).font(theme::mono(12.0)).hint_text("2026-10-28 20:00"));
        let enter = (from.lost_focus() || to.lost_focus()) && ui.input(|i| i.key_pressed(egui::Key::Enter));
        if ui.button("Keep this span").on_hover_text("Only the rows between the two moments, UTC: a date, or a date and time. An empty box is the start or the end of the timeline (Enter)").clicked() || enter {
            actions.push(Action::Span);
        }
        let narrowed = app.window.is_some();
        let reset = egui::Button::new(egui::RichText::new("Reset the view").color(if narrowed { theme::INK } else { theme::DIM })).fill(if narrowed { theme::TRAIL } else { theme::PANEL });
        if ui.add_enabled(narrowed, reset).on_hover_text("Back to the whole timeline: the span of time kept is let go").clicked() {
            actions.push(Action::Window(None));
        }
        if let Some(r) = app.selected.and_then(|i| app.t.rows.get(i)).filter(|r| r.secs.is_finite()) {
            let at = r.secs;
            for (label, half) in [("±10 min", 600.0), ("±1 h", 3600.0), ("±1 day", 86_400.0)] {
                if ui.small_button(label).on_hover_text("That much time around the selected row").clicked() {
                    actions.push(Action::Window(Some((at - half, at + half))));
                }
            }
        }
    });
}

fn tracks(app: &mut App, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
    const LABEL: f32 = 136.0;
    const LANE_H: f32 = 19.0;
    let height = LANE_H * LANES.len() as f32 + 22.0;
    let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), height), Sense::click_and_drag());
    let p = ui.painter().with_clip_rect(rect);
    let tr = &app.tracks;
    let lanes = Rect::from_min_max(pos2(rect.left() + LABEL, rect.top()), pos2(rect.right(), rect.top() + LANE_H * LANES.len() as f32));
    if tr.counts.len() < LANES.len() {
        // a table just opened: its rows are still being worked out
        return;
    }
    if !tr.from.is_finite() {
        p.text(rect.left_center(), Align2::LEFT_CENTER, "No row with a time among those shown.", theme::sans(13.0), theme::DIM);
        return;
    }
    let width = tr.to - tr.from;
    let x_of = |s: f64| lanes.left() + ((s - tr.from) / width) as f32 * lanes.width();
    let t_of = |x: f32| tr.from + ((x - lanes.left()) / lanes.width()).clamp(0.0, 1.0) as f64 * width;
    let peak = (tr.peak.max(1) as f32).ln_1p();
    for (lane, name) in LANES.iter().enumerate() {
        let y = rect.top() + LANE_H * (lane as f32 + 1.0);
        p.text(pos2(rect.left(), y - LANE_H * 0.5), Align2::LEFT_CENTER, *name, theme::sans(12.0), theme::DIM);
        p.line_segment([pos2(lanes.left(), y - 1.0), pos2(lanes.right(), y - 1.0)], Stroke::new(1.0, theme::LINE));
        let bin_w = lanes.width() / BINS as f32;
        for (b, &n) in tr.counts[lane].iter().enumerate() {
            if n == 0 {
                continue;
            }
            let h = 2.0 + (LANE_H - 7.0) * (n as f32).ln_1p() / peak;
            let x = lanes.left() + b as f32 * bin_w;
            p.rect_filled(Rect::from_min_max(pos2(x, y - 1.0 - h), pos2(x + bin_w.max(1.0), y - 1.0)), 0.0, theme::TRACE);
        }
    }
    for &(lane, s, significant) in &tr.marks {
        let y = rect.top() + LANE_H * (lane as f32 + 1.0) - 6.0;
        let c = if significant { theme::HEATHER } else { theme::BROOM };
        if significant && app.motion {
            fx::glow_disc(&p, pos2(x_of(s), y), 9.0, tint(c, 0.35 * fx::pulse(app.time + s, 1.8)));
        }
        fx::diamond(&p, pos2(x_of(s), y), if significant { 4.5 } else { 3.5 }, c);
    }
    if app.motion {
        fx::sweep(&p, lanes, app.time, 9.0, theme::TRAIL);
    }
    // the ends of what is shown, and the time under the pointer
    let axis_y = lanes.bottom() + 11.0;
    p.text(pos2(lanes.left(), axis_y), Align2::LEFT_CENTER, data::clock(tr.from, true), theme::mono(11.0), theme::DIM);
    p.text(pos2(lanes.right(), axis_y), Align2::RIGHT_CENTER, data::clock(tr.to, true), theme::mono(11.0), theme::DIM);
    p.text(pos2(lanes.center().x, axis_y), Align2::CENTER_CENTER, "drag over the lanes to keep a span of time · click to go to that moment", theme::sans(11.0), theme::FAINT);
    if let Some(pos) = resp.hover_pos().filter(|pos| lanes.contains(*pos)) {
        p.line_segment([pos2(pos.x, lanes.top()), pos2(pos.x, lanes.bottom())], Stroke::new(1.0, tint(theme::WOOL, 0.5)));
        p.text(pos2(pos.x + 6.0, lanes.top() + 7.0), Align2::LEFT_CENTER, data::clock(t_of(pos.x), false), theme::mono(11.0), theme::WOOL);
    }
    // a drag keeps a span; a click goes to the first row from that moment on
    let drag_id = ui.scope_id().with("tracks_drag");
    if resp.drag_started() {
        if let Some(pos) = resp.interact_pointer_pos() {
            ui.data_mut(|d| d.insert_temp(drag_id, pos.x));
        }
    }
    let from_x: Option<f32> = ui.data(|d| d.get_temp(drag_id));
    if let (Some(x0), Some(pos)) = (from_x, resp.interact_pointer_pos()) {
        if resp.dragged() {
            let band = Rect::from_x_y_ranges(x0.min(pos.x)..=x0.max(pos.x), lanes.y_range());
            p.rect_filled(band, 0.0, tint(theme::TRAIL, 0.18));
            p.rect_stroke(band, 0.0, Stroke::new(1.0, theme::TRAIL), egui::StrokeKind::Inside);
        }
    }
    if resp.drag_stopped() {
        if let (Some(x0), Some(pos)) = (from_x, resp.interact_pointer_pos().or(resp.hover_pos())) {
            if (pos.x - x0).abs() > 4.0 {
                let (a, b) = (t_of(x0.min(pos.x)), t_of(x0.max(pos.x)));
                actions.push(Action::Window(Some((a, b))));
            }
        }
        ui.data_mut(|d| d.remove::<f32>(drag_id));
    } else if resp.clicked() {
        if let Some(pos) = resp.interact_pointer_pos().filter(|pos| lanes.contains(*pos)) {
            let at = t_of(pos.x);
            // the earliest row from there on (two timelines open are not one order of time)
            if let Some(&row) = app.shown.iter().filter(|&&r| app.t.rows[r].secs >= at).min_by(|&&a, &&b| app.t.rows[a].secs.total_cmp(&app.t.rows[b].secs)) {
                actions.push(Action::Select(row));
                actions.push(Action::ScrollTo(row));
            }
        }
    }
}

/// The columns of the table: what the header says, the name a filter asks them by, and
/// their share of the width.
const TABLE: [(&str, &str, f32); 9] = [
    ("TIME (UTC)", "time", 0.16),
    ("HOST", "host", 0.085),
    ("ARTIFACT", "artifact", 0.115),
    ("FOUND", "found", 0.05),
    ("USER", "user", 0.09),
    ("PROCESS", "process", 0.14),
    ("STARTED BY", "parent", 0.1),
    ("COMMAND LINE", "command", 0.2),
    ("HUNT", "hunt", 0.065),
];

/// The box a filter is typed in: a text the column must hold, or must not. Enter is Contains.
fn text_in_column(ui: &mut egui::Ui, column: &str, id: egui::Id, actions: &mut Vec<Action>) {
    let mut text: String = ui.data(|d| d.get_temp(id)).unwrap_or_default();
    ui.colored_label(theme::FAINT, format!("ROWS WHOSE {}", column.to_uppercase()));
    let edit = ui.add(egui::TextEdit::singleline(&mut text).desired_width(300.0).hint_text("a text, spaces at its ends count; empty asks for an empty column"));
    let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
    ui.horizontal(|ui| {
        if ui.button("Contains").on_hover_text("Keep the rows whose column holds this text, in any case (Enter)").clicked() || enter {
            actions.push(Action::Clause(Clause::new(Some(column), &text, false)));
            ui.close();
        }
        if ui.button("Does not contain").on_hover_text("Leave out the rows whose column holds this text").clicked() {
            actions.push(Action::Clause(Clause::new(Some(column), &text, true)));
            ui.close();
        }
    });
    ui.data_mut(|d| d.insert_temp(id, text));
}

/// What the rows are narrowed by, each a chip that lets it go.
fn chips(app: &App, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
    if app.clauses.is_empty() && app.named.is_empty() && app.window.is_none() {
        return;
    }
    ui.horizontal_wrapped(|ui| {
        let chip = |ui: &mut egui::Ui, text: String, color: egui::Color32| ui.add(egui::Button::new(egui::RichText::new(format!("{}  x", text)).color(color).font(theme::sans(12.0))).fill(theme::PANEL).stroke(Stroke::new(1.0, color))).on_hover_text("Click to let it go").clicked();
        if !app.named.is_empty() && chip(ui, format!("{} named", app.named.len()), theme::BROOM) {
            actions.push(Action::ForgetNamed);
        }
        if let Some((a, b)) = app.window {
            if chip(ui, data::span_said(a, b), theme::DUSK) {
                actions.push(Action::Window(None));
            }
        }
        for c in &app.clauses {
            if chip(ui, c.said(), if c.without { theme::HEATHER } else { theme::TRAIL }) {
                actions.push(Action::Clause(c.clone()));
            }
        }
        if app.clauses.len() + app.named.len().min(1) + app.window.is_some() as usize > 1 && ui.small_button("clear all").clicked() {
            actions.push(Action::ClearFilters);
        }
    });
    ui.add_space(4.0);
}

fn table(app: &mut App, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
    chips(app, ui, actions);
    let one_host = app.host.is_some();
    // with one host chosen its column gives its room to the command line
    let cols: Vec<(&str, &str, f32)> = TABLE.iter().filter(|c| !(one_host && c.1 == "host")).map(|&(h, n, w)| (h, n, if one_host && n == "command" { w + 0.085 } else { w })).collect();
    // the bar the rows are moved by stands at their right
    let full = ui.available_width() - BAR;
    let (head, _) = ui.allocate_exact_size(vec2(full + BAR, 22.0), Sense::hover());
    let mut x = head.left();
    let mut edges = Vec::with_capacity(cols.len());
    let draft = egui::Id::unique("filter_draft");
    for (name, column, share) in &cols {
        let w = share * full;
        let cell = Rect::from_min_size(pos2(x, head.top()), vec2(w - 8.0, head.height()));
        // the name of a column is a way to narrow by it
        let resp = ui.interact(cell, egui::Id::unique(("head", *column)), Sense::click());
        let narrowed = app.clauses.iter().any(|c| c.column.as_deref() == Some(*column));
        let color = if narrowed { theme::TRAIL } else if resp.hovered() { theme::WOOL } else { theme::FAINT };
        let p = ui.painter().with_clip_rect(cell);
        let g = p.text(pos2(x + 6.0, head.center().y), Align2::LEFT_CENTER, *name, theme::sans(11.0), color);
        if narrowed {
            fx::diamond(&p, pos2(g.right() + 8.0, head.center().y), 3.0, theme::TRAIL);
        }
        if resp.clicked() {
            ui.data_mut(|d| d.insert_temp(draft.with(*column), String::new()));
        }
        let resp = resp.on_hover_text("Click to narrow the rows by this column");
        egui::Popup::menu(&resp).close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside).show(|ui| text_in_column(ui, column, draft.with(*column), actions));
        edges.push((x, w));
        x += w;
    }
    ui.painter().line_segment([head.left_bottom(), head.right_bottom()], Stroke::new(1.0, theme::LINE));

    // the rows: only the ones in sight are drawn, each at a whole row from the first
    let (view, ground) = ui.allocate_exact_size(vec2(full + BAR, ui.available_height().max(ROW_H)), Sense::hover());
    let height = view.height();
    let total = app.shown.len();
    let mut scroll = app.table;
    // a row asked for is gone to once the rows shown are the ones asked for
    if app.settled() {
        if let Some(row) = app.scroll_to.take() {
            if let Ok(place) = app.shown.binary_search(&row) {
                scroll.show(place, total, height);
            }
        }
    }
    if ground.contains_pointer() {
        scroll.by(-ui.input(|i| i.smooth_scroll_delta.y), total, height);
    }
    if !ui.ctx().egui_wants_keyboard_input() {
        let page = (height - ROW_H).max(ROW_H);
        for (key, pixels) in [(egui::Key::PageDown, page), (egui::Key::PageUp, -page), (egui::Key::End, f32::INFINITY), (egui::Key::Home, f32::NEG_INFINITY)] {
            if ui.input(|i| i.key_pressed(key)) {
                scroll.by(pixels, total, height);
            }
        }
    }
    // fewer rows than before: the table stays within them
    scroll.by(0.0, total, height);
    let track = Rect::from_min_max(pos2(view.right() - BAR + 3.0, view.top()), view.right_bottom());
    if let Some((top, len)) = scroll.handle(total, height) {
        let bar = ui.interact(track, egui::Id::unique("timeline_bar"), Sense::click_and_drag());
        let grab = egui::Id::unique("timeline_bar_grab");
        let held = bar.is_pointer_button_down_on();
        match ui.input(|i| i.pointer.interact_pos()).filter(|_| held) {
            Some(pos) => {
                let y = pos.y - view.top();
                // the handle is held where it was caught; a press beside it brings its middle there
                let caught: f32 = ui.data(|d| d.get_temp(grab)).unwrap_or(if y >= top && y <= top + len { y - top } else { len * 0.5 });
                ui.data_mut(|d| d.insert_temp(grab, caught));
                scroll.drag(y - caught, total, height);
            }
            None => ui.data_mut(|d| d.remove::<f32>(grab)),
        }
        let (top, len) = scroll.handle(total, height).unwrap_or((top, len));
        let p = ui.painter();
        p.rect_filled(track, 3.0, theme::PANEL);
        let color = if held { theme::TRAIL } else if bar.hovered() { theme::DIM } else { theme::FAINT };
        p.rect_filled(Rect::from_min_size(pos2(track.left(), view.top() + top), vec2(track.width(), len)), 3.0, color);
    }
    app.table = scroll;

    let t = app.t.clone();
    let rows = &t.rows;
    let marks = t.marks();
    let shown = &app.shown;
    let selected = app.selected;
    let asked = egui::Id::unique("asked_cell");
    let painter = ui.painter().with_clip_rect(view);
    if total == 0 {
        let what = if app.settled() { "No row passes what the rows are narrowed by." } else { "Narrowing the rows..." };
        painter.text(view.left_top() + vec2(6.0, 16.0), Align2::LEFT_CENTER, what, theme::sans(13.0), theme::DIM);
    }
    for i in scroll.rows(total, height) {
        let row_ix = shown[i];
        let r = &rows[row_ix];
        let verdict = marks.get(&row_ix).map_or("", |m| m.verdict.as_str());
        let rect = Rect::from_min_size(pos2(view.left(), view.top() + (i - scroll.first) as f32 * ROW_H - scroll.off), vec2(full, ROW_H));
        // a row half under the top edge is clicked only where it is seen
        let resp = ui.interact(rect.intersect(view), egui::Id::unique(("timeline_row", row_ix)), Sense::click());
        let p = &painter;
        let on = selected == Some(row_ix);
        if on {
            p.rect_filled(rect, 0.0, theme::TRAIL_DEEP);
            p.rect_filled(Rect::from_min_size(rect.left_top(), vec2(3.0, ROW_H)), 0.0, theme::TRAIL);
        } else if resp.hovered() {
            p.rect_filled(rect, 0.0, theme::PANEL);
        }
        p.line_segment([rect.left_bottom(), rect.right_bottom()], Stroke::new(1.0, theme::LINE_SOFT));
        let hunt = theme::hunt_color(&r.hunt);
        let found = theme::origin_color(&r.state);
        for (k, ((_, column, _), (x, w))) in cols.iter().zip(edges.iter()).enumerate() {
            let (text, color): (String, egui::Color32) = match *column {
                "time" => (r.ts.replace('T', " ").trim_end_matches('Z').chars().take(23).collect(), theme::WOOL),
                "host" => (short(&r.host, 40), theme::DIM),
                "artifact" => (short(&r.artifact, 60), found.unwrap_or(theme::WOOL)),
                "found" => (short(&r.state, 20), found.unwrap_or(theme::DIM)),
                "user" => (short(&r.column("user"), 60), theme::DIM),
                "process" => (short(r.name(), 80), hunt.unwrap_or(theme::WOOL)),
                "parent" => (short(data_name(&r.parent), 60), theme::DIM),
                "command" => (short(&r.cmd, 220).replace(['\n', '\r'], " "), theme::WOOL),
                _ => (r.score.map(|s| s.to_string()).unwrap_or_default(), hunt.unwrap_or(theme::DIM)),
            };
            let cell = Rect::from_min_size(pos2(*x, rect.top()), vec2(w - 8.0, ROW_H));
            let mut left = x + 6.0;
            if k == cols.len() - 1 {
                if let Some(c) = hunt {
                    fx::diamond(p, pos2(left + 4.0, rect.center().y), 4.0, c);
                    left += 13.0;
                }
            }
            p.with_clip_rect(cell).text(pos2(left, rect.center().y), Align2::LEFT_CENTER, text, theme::mono(12.0), color);
        }
        // what was carved has a line of its own down the right edge
        if r.state.starts_with("carved") {
            p.rect_filled(Rect::from_min_max(pos2(rect.right() - 3.0, rect.top()), rect.right_bottom()), 0.0, theme::SNOW);
        }
        if !verdict.is_empty() {
            p.circle_filled(pos2(rect.right() - 10.0, rect.center().y), 3.5, theme::verdict_color(verdict));
        }
        if resp.clicked() {
            actions.push(Action::Select(row_ix));
        }
        // a right click asks about the cell it fell on
        if resp.secondary_clicked() {
            let at = resp.interact_pointer_pos().map(|q| q.x).unwrap_or(rect.left());
            let k = edges.iter().position(|(x, w)| at >= *x && at < x + w).unwrap_or(0);
            let column = cols[k].1;
            // the hunt's word is asked of why it was said
            let (column, value) = if column == "hunt" { ("why", String::new()) } else { (column, r.column(column).trim().to_string()) };
            ui.data_mut(|d| {
                d.insert_temp(asked, (row_ix, column.to_string()));
                d.insert_temp(draft.with("cell"), value);
            });
        }
        egui::Popup::context_menu(&resp).close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside).show(|ui| {
            ui.set_min_width(320.0);
            let (asked_row, column): (usize, String) = ui.data(|d| d.get_temp(asked)).unwrap_or((row_ix, "command".to_string()));
            if asked_row != row_ix {
                return;
            }
            ui.colored_label(theme::DIM, format!("{} · {}", r.host, short(r.name(), 40)));
            ui.separator();
            text_in_column(ui, &column, draft.with("cell"), actions);
            ui.separator();
            let cell_value = r.column(&column).to_string();
            if !cell_value.is_empty() && ui.button(format!("Copy the cell ({})", column)).clicked() {
                actions.push(Action::Copy(cell_value));
                ui.close();
            }
            if !r.cmd.is_empty() && ui.button("Copy the command").clicked() {
                actions.push(Action::Copy(r.cmd.to_string()));
                ui.close();
            }
            if ui.button("Copy the row (as in the CSV)").clicked() {
                actions.push(Action::CopyRow(row_ix));
                ui.close();
            }
            ui.separator();
            if !one_host && ui.button(format!("Only this host: {}", short(&r.host, 30))).clicked() {
                actions.push(Action::Host(Some(r.host_ix as usize)));
                ui.close();
            }
            if ui.button(format!("Only this process: {}", short(r.name(), 30))).clicked() {
                actions.push(Action::Clause(Clause::new(Some("process"), r.name(), false)));
                ui.close();
            }
            if ui.button(format!("Leave this process out: {}", short(r.name(), 30))).clicked() {
                actions.push(Action::Clause(Clause::new(Some("process"), r.name(), true)));
                ui.close();
            }
            if r.secs.is_finite() && ui.button("An hour around this moment").clicked() {
                actions.push(Action::Window(Some((r.secs - 1800.0, r.secs + 1800.0))));
                actions.push(Action::Select(row_ix));
                ui.close();
            }
            if t.proc_of(row_ix).is_some() && ui.button("Follow it in the processes").clicked() {
                actions.push(Action::Host(Some(r.host_ix as usize)));
                actions.push(Action::Select(row_ix));
                actions.push(Action::View(super::View::Processes));
                ui.close();
            }
            ui.separator();
            if ui.button("This row in agentc00pr").clicked() {
                actions.push(Action::Agent(vec![row_ix]));
                ui.close();
            }
            if shown.len() > 1 && shown.len() <= super::agentlink::MOST_ROWS && ui.button(format!("The {} rows shown in agentc00pr", shown.len())).clicked() {
                actions.push(Action::Agent(shown.clone()));
                ui.close();
            }
            ui.separator();
            for v in ["suspicious", "confirmed", "benign"] {
                let label = if verdict == v { format!("Take the mark off ({})", v) } else { format!("Mark {}", v) };
                if ui.button(label).clicked() {
                    actions.push(Action::Verdict(row_ix, v));
                    ui.close();
                }
            }
        });
    }
}

/// File name of a parent as the row gives it (`C:\Windows\explorer.exe (PID: 4120)`).
fn data_name(parent: &str) -> &str {
    let p = parent.trim();
    let p = p.split(" (").next().unwrap_or(p);
    p.rsplit(['\\', '/']).next().unwrap_or(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn artifacts_fall_on_their_lanes() {
        assert_eq!(LANES[lane_of("evtx:4688")], "Process creation");
        assert_eq!(LANES[lane_of("evtx:sysmon:1:carved [@0x10]")], "Process creation");
        assert_eq!(LANES[lane_of("evtx:4104")], "Shells and scripts");
        assert_eq!(LANES[lane_of("linux:shell:bash_history")], "Shells and scripts");
        assert_eq!(LANES[lane_of("registry:bam:vss [2026-09-04T08:12:53Z]")], "Registry");
        assert_eq!(LANES[lane_of("evtx:7045")], "Services and tasks");
        assert_eq!(LANES[lane_of("ntfs:usn")], "NTFS");
        assert_eq!(LANES[lane_of("linux:web:access")], "Other");
        assert_eq!(data_name(r"C:\Windows\explorer.exe (PID: 4120)"), "explorer.exe");
    }

    #[test]
    fn the_table_stands_on_a_whole_row_among_five_million() {
        let (total, height) = (5_000_000usize, 613.0f32);
        // why the row is counted apart: one small number of pixels cannot tell two rows apart here
        assert_eq!(4_999_000.0 * ROW_H + 1.0, 4_999_000.0 * ROW_H);
        let mut s = Scroll::default();
        // going to a row puts it four rows down from the top, to the row and to the pixel
        for place in [0usize, 3, 700_001, 2_796_203, 4_999_000] {
            s.show(place, total, height);
            assert_eq!((s.first, s.off), (place.saturating_sub(4), 0.0), "row {}", place);
            let drawn = s.rows(total, height);
            assert_eq!(drawn.start, place.saturating_sub(4));
            assert!(drawn.contains(&place) && drawn.len() == 26, "{:?}", drawn);
            // each row is drawn a whole number of rows under the first: no pixel is lost
            assert_eq!((place - s.first) as f32 * ROW_H - s.off, (place.min(4) * 24) as f32);
        }
        // one notch of the wheel is one row, there and back
        s.show(4_000_004, total, height);
        let before = s;
        s.by(ROW_H, total, height);
        assert_eq!((s.first, s.off), (4_000_001, 0.0));
        s.by(-ROW_H, total, height);
        assert_eq!(s, before);
        // small moves add up to a row with nothing left over
        for _ in 0..24 {
            s.by(1.0, total, height);
        }
        assert_eq!((s.first, s.off), (4_000_001, 0.0));
        s.by(7.5, total, height);
        assert_eq!((s.first, s.off), (4_000_001, 7.5));
        // the end: the last row ends where the view ends
        s.by(f32::INFINITY, total, height);
        assert_eq!((s.first, s.off), (4_999_974, 11.0));
        assert_eq!(s.first as f64 * 24.0 + s.off as f64 + height as f64, total as f64 * 24.0);
        assert_eq!(s.rows(total, height), 4_999_974..total);
        let end = s;
        s.show(total - 1, total, height);
        assert_eq!(s, end, "the last row is gone to as far as the rows go");
        s.by(f32::NEG_INFINITY, total, height);
        assert_eq!((s.first, s.off), (0, 0.0));
        // the bar: its handle at the top, at the bottom, and back from where it is put
        let (top, len) = s.handle(total, height).unwrap();
        assert_eq!((top, len), (0.0, 28.0));
        s.drag(height - len, total, height);
        assert_eq!(s, end);
        assert_eq!(s.handle(total, height).unwrap().0, height - len);
        s.drag((height - len) / 2.0, total, height);
        assert!((s.first as i64 - 2_499_987).abs() <= 1, "the middle of the bar is the middle of the rows: {}", s.first);
        s.drag(-50.0, total, height);
        assert_eq!(s.first, 0);
        // rows that all fit: no bar, and nowhere to go
        let mut few = Scroll::default();
        few.by(500.0, 10, height);
        assert_eq!((few.first, few.off, few.handle(10, height)), (0, 0.0, None));
        assert_eq!(few.rows(10, height), 0..10);
        // fewer rows than before: the table comes back within them
        let mut s = end;
        s.by(0.0, 100, height);
        assert_eq!(s.rows(100, height).end, 100);
        assert!(s.first < 100);
    }
}
