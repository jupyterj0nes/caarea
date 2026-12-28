//! The timeline view: the tracks (one lane per source of execution, what was flagged as a
//! mark on its lane, a drag to narrow the rows to a span of time) and the rows themselves.

use egui::{pos2, vec2, Align2, Rect, Sense, Stroke};

use super::data::{self, Clause, Timeline};
use super::theme::{self, tint};
use super::{fx, short, Action, App};

/// The groups the sources of execution are gathered in: what the tracks draw when they are
/// not opened into every source.
pub const LANES: [&str; 8] = ["Process starts", "Commands and scripts", "Traces of a run", "Services, tasks, autoruns", "Security products", "Installs", "Files on disk", "Sessions, system, other"];
const BINS: usize = 240;
/// The flagged rows the tracks draw a mark for, at most.
const MARKS: usize = 20_000;
pub const ROW_H: f32 = 26.0;
/// The room the bar of the table takes at its right.
const BAR: f32 = 12.0;

/// The group an artifact is drawn in.
pub fn lane_of(artifact: &str) -> usize {
    let a = crate::provenance::artifact_base(artifact);
    let has = |word: &str| a.contains(word);
    if crate::hunt::tree::is_process_start(a) || crate::hunt::tree::is_process_exit(a) || a.starts_with("linux:process:") || matches!(a, "linux:journal:process" | "defender:mplog:process") {
        0
    } else if has("defender") || has("applocker") || has("xdr") || has("cortex") {
        4
    } else if has("prefetch") {
        2
    } else if a.starts_with("ntfs:") {
        6
    } else if has(":msi:") || has("installed_program") || has(":package:") {
        5
    } else if a.starts_with("timeline:") || matches!(a, "evtx:sysmon:6" | "evtx:sysmon:7") {
        2
    } else if a == "evtx:sysmon:11" {
        6
    } else if has("powershell") || has("psreadline") || a.starts_with("linux:shell:") || has(":repl:") || has(":pager:") || has(":editor:") || has("sudo") || a.ends_with(":su") || has("pkexec") || has("user_cmd") || has("cloud_init") || has(":web:") || matches!(a, "evtx:4103" | "evtx:4104" | "evtx:400" | "evtx:600" | "evtx:800") {
        1
    } else if has("task") || has("service") || has("cron") || has("systemd") || has("wmi") || has("bits") || has("runkeys") || a.starts_with("evtx:shell:") || matches!(a, "registry:run" | "evtx:7045" | "evtx:7034" | "evtx:7036" | "evtx:4697" | "evtx:4698" | "evtx:4699" | "evtx:4700" | "evtx:4701" | "evtx:4702") {
        3
    } else if has("profile_log") || has(":utmp:") || has("session_") || has("container") || matches!(a, "evtx:4608" | "evtx:12" | "evtx:1102" | "evtx:104" | "evtx:orphan_record") {
        7
    } else if a.starts_with("registry:") || a.starts_with("srum:") || a.starts_with("pca") || a.starts_with("jumplist") || a.starts_with("wer") || has("crash") || has("abend") || has("recently_used") || matches!(a, "lnk" | "recentfilecache" | "evtx:1000" | "evtx:1001") {
        2
    } else {
        7
    }
}

/// The slice of time of the tracks a moment falls in.
fn slice_of(secs: f64, from: f64, width: f64) -> usize {
    ((((secs - from) / width) * BINS as f64) as usize).min(BINS - 1)
}

/// One source of execution among the rows shown: an artifact, as the CSV names it.
#[derive(Debug, Clone)]
pub struct Kind {
    pub name: String,
    /// The group it is gathered in (index into [`LANES`]).
    pub lane: usize,
    pub rows: u32,
    pub flagged: u32,
    /// rows per slice of time
    pub counts: [u32; BINS],
}

/// A row the hunt flagged, where the tracks draw it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Flag {
    pub lane: usize,
    /// Index into [`Tracks::kinds`].
    pub kind: usize,
    pub secs: f64,
    pub row: usize,
    pub significant: bool,
}

/// What the tracks draw, worked out once for the rows shown.
#[derive(Debug, Default, Clone)]
pub struct Tracks {
    pub from: f64,
    pub to: f64,
    /// group -> rows per slice of time
    pub counts: Vec<[u32; BINS]>,
    /// group -> its rows, and those of them flagged
    pub rows: Vec<(u32, u32)>,
    pub peak: u32,
    /// Every source among the rows shown, group by group, the busiest first in each.
    pub kinds: Vec<Kind>,
    /// The rows the hunt flagged
    pub marks: Vec<Flag>,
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
        let mut tr = Tracks { from, to, counts: vec![[0; BINS]; LANES.len()], rows: vec![(0, 0); LANES.len()], peak: 0, kinds: Vec::new(), marks: Vec::new() };
        if !from.is_finite() {
            return tr;
        }
        if to - from < 1.0 {
            tr.to = from + 1.0;
        }
        let width = tr.to - tr.from;
        // the sources are few and the rows many: a source is looked up by its name
        let mut place: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
        for &i in shown {
            let r = &t.rows[i];
            if !r.secs.is_finite() {
                continue;
            }
            let base = crate::provenance::artifact_base(&r.artifact);
            let k = *place.entry(base).or_insert_with(|| {
                tr.kinds.push(Kind { name: base.to_string(), lane: lane_of(base), rows: 0, flagged: 0, counts: [0; BINS] });
                tr.kinds.len() - 1
            });
            let lane = tr.kinds[k].lane;
            let bin = slice_of(r.secs, tr.from, width);
            let c = &mut tr.counts[lane][bin];
            *c += 1;
            tr.peak = tr.peak.max(*c);
            tr.kinds[k].counts[bin] += 1;
            tr.kinds[k].rows += 1;
            tr.rows[lane].0 += 1;
            if r.flagged() {
                tr.kinds[k].flagged += 1;
                tr.rows[lane].1 += 1;
                if tr.marks.len() < MARKS {
                    tr.marks.push(Flag { lane, kind: k, secs: r.secs, row: i, significant: &*r.hunt == "significant" });
                }
            }
        }
        // group by group, the busiest source first; the marks follow their sources
        let mut order: Vec<usize> = (0..tr.kinds.len()).collect();
        order.sort_by(|&a, &b| (tr.kinds[a].lane, std::cmp::Reverse(tr.kinds[a].rows), &tr.kinds[a].name).cmp(&(tr.kinds[b].lane, std::cmp::Reverse(tr.kinds[b].rows), &tr.kinds[b].name)));
        let mut now_at = vec![0; order.len()];
        for (new, &old) in order.iter().enumerate() {
            now_at[old] = new;
        }
        tr.kinds = order.iter().map(|&old| tr.kinds[old].clone()).collect();
        for m in &mut tr.marks {
            m.kind = now_at[m.kind];
        }
        tr
    }
}

/// Where the table stands among the rows shown: the first row drawn, as a whole number, and
/// how many pixels of it are above the top edge. A place in millions of rows, counted in
/// pixels as one small number, falls between rows (26 px a row is past what it can hold at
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
        // the story and the tracks take what they need, and leave the table its header and
        // five rows at the least: in a short window with every source unfolded, they are
        // moved by a bar of their own instead of pushing the table out of the window. (The
        // wheel stays the tracks': it zooms them.)
        if app.sources_only {
            tracks(app, ui, actions);
            return;
        }
        if !app.table_only {
            let most = (ui.available_height() - TABLE_KEEPS).max(120.0);
            egui::ScrollArea::vertical()
                .id_salt("timeline_top")
                .max_height(most)
                .auto_shrink([false, true])
                .scroll_source(egui::scroll_area::ScrollSource { scroll_bar: true, drag: egui::scroll_area::DragScroll::Never, mouse_wheel: false })
                .show(ui, |ui| {
                    super::story::strip(app, ui, actions);
                    tracks(app, ui, actions);
                });
        }
        dates(app, ui, actions);
        ui.add_space(6.0);
        table(app, ui, actions);
    });
}

/// The span of time kept, as two dates to type, and the way back to the whole timeline.
fn dates(app: &mut App, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
    ui.horizontal_wrapped(|ui| {
        let label = if app.table_only { "Show sources" } else { "Table only" };
        let toggle = egui::Button::new(egui::RichText::new(label).color(theme::TRAIL).font(theme::strong(12.5)))
            .fill(theme::TRAIL_DEEP).corner_radius(5).min_size(vec2(112., 25.));
        let button = ui.add(toggle).on_hover_text("Toggle the source chart and the story. All event rows and filters stay in place.");
        #[cfg(test)]
        { app.table_toggle_at = Some(button.rect.center()); }
        if button.clicked() {
            app.table_only = !app.table_only;
        }
        ui.label(super::caption("FROM"));
        let from = ui.add(egui::TextEdit::singleline(&mut app.span_from).desired_width(156.0).font(theme::mono(12.0)).hint_text("the start"));
        ui.label(super::caption("TO"));
        let to = ui.add(egui::TextEdit::singleline(&mut app.span_to).desired_width(156.0).font(theme::mono(12.0)).hint_text("the end"));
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

/// A moment of the tracks in words: to the thousandth of a second when the span drawn is
/// so short that the seconds alone would say the same of two places.
fn moment(secs: f64, with_date: bool, span: f64) -> String {
    if span >= 240.0 {
        return data::clock(secs, with_date);
    }
    let whole = secs.floor();
    format!("{}.{:03}", data::clock(whole, with_date), (((secs - whole) * 1000.0) as u32).min(999))
}

/// One line of the tracks: a group, or one source of a group.
struct Line<'a> {
    label: &'a str,
    rows: u32,
    flagged: u32,
    counts: &'a [u32; BINS],
    lane: usize,
    /// The source, when the line is one (index into `Tracks::kinds`).
    kind: Option<usize>,
    /// How many sources a group gathers.
    sources: usize,
    /// The last source of its group: where the line that ties them to it ends.
    last: bool,
    top: f32,
    height: f32,
}

/// The lengths of time the moments named under the tracks are a whole number of, in seconds.
const STEPS: [f64; 25] = [0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1.0, 5.0, 15.0, 60.0, 300.0, 900.0, 3600.0, 10_800.0, 21_600.0, 43_200.0, 86_400.0, 172_800.0, 604_800.0, 1_209_600.0, 2_592_000.0, 7_776_000.0, 31_536_000.0, 157_680_000.0, 630_720_000.0];

/// The moments to name between `from` and `to`, `most` of them at most: whole minutes, hours
/// or days rather than even shares of the width. With them, the step they are apart.
fn ticks(from: f64, to: f64, most: usize) -> (f64, Vec<f64>) {
    let width = (to - from).max(0.001);
    let step = STEPS.iter().copied().find(|s| width / s <= most.max(1) as f64).unwrap_or(width);
    let mut out = Vec::new();
    let mut k = (from / step).ceil();
    while k * step <= to && out.len() < 64 {
        out.push(k * step);
        k += 1.0;
    }
    (step, out)
}

/// A moment named under the tracks, as short as its step lets it be: the day at midnight
/// and when the steps are days, the thousandths when they are less than a second.
fn tick_said(secs: f64, step: f64) -> String {
    let secs = (secs * 1000.0).round() / 1000.0;
    let all = data::clock(secs, true);
    if all.len() < 19 {
        return all;
    }
    if step < 1.0 {
        format!("{}.{:03}", &all[11..], (((secs - secs.floor()) * 1000.0).round() as u32).min(999))
    } else if step < 60.0 {
        all[11..].to_string()
    } else if step < 86_400.0 {
        if secs.rem_euclid(86_400.0) < 0.5 {
            all[5..10].to_string()
        } else {
            all[11..16].to_string()
        }
    } else {
        all[..10].to_string()
    }
}

/// The button that opens the tracks into every source, and folds them back: the one thing
/// of the tracks that asks to be pressed. True when clicked.
fn unfold_button(ui: &mut egui::Ui, text: &str, open: bool, time: f64, motion: bool) -> egui::Response {
    let galley = ui.painter().layout_no_wrap(text.to_string(), theme::strong(12.5), theme::INK);
    let (rect, resp) = ui.allocate_exact_size(vec2(galley.size().x + 46.0, 28.0), Sense::click());
    let p = ui.painter();
    let hot = resp.hovered();
    if open {
        p.rect_filled(rect, 14.0, if hot { tint(theme::TRAIL, 0.16) } else { tint(theme::TRAIL, 0.06) });
        p.rect_stroke(rect, 14.0, Stroke::new(1.0, theme::TRAIL), egui::StrokeKind::Inside);
    } else {
        fx::halo(p, rect.shrink(2.0), theme::TRAIL, if hot { 1.0 } else if motion { 0.35 + 0.4 * fx::pulse(time, 2.2) } else { 0.5 });
        p.rect_filled(rect, 14.0, if hot { theme::mix(theme::TRAIL, theme::WOOL, 0.25) } else { theme::TRAIL });
    }
    let ink = if open { theme::TRAIL } else { theme::INK_DEEP };
    p.text(pos2(rect.left() + 16.0, rect.center().y), Align2::LEFT_CENTER, text, theme::strong(12.5), ink);
    fx::chevron(p, pos2(rect.right() - 17.0, rect.center().y), 4.5, if open { fx::Way::Up } else { fx::Way::Down }, Stroke::new(1.8, ink));
    if hot {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp
}

/// The sources of execution over time, in a frame of their own. Closed, one line a group;
/// a group opened has under it one line for every source it gathers. A dot is the rows of a
/// moment, a diamond a row the hunt flagged: pointed at it says what it is, clicked it is
/// the row selected.
fn tracks(app: &mut App, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
    egui::Frame::new().fill(theme::INK_DEEP).stroke(Stroke::new(1.0, theme::LINE_SOFT)).corner_radius(10).inner_margin(egui::Margin { left: 12, right: 12, top: 9, bottom: 6 }).show(ui, |ui| {
        ui.set_width(ui.available_width());
        chronicle(app, ui, actions);
    });
    ui.add_space(8.0);
}

fn chronicle(app: &mut App, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
    const LABEL: f32 = 300.0;
    let group_h = if app.sources_only { 42.0 } else { 30.0 };
    let kind_h = if app.sources_only { 26.0 } else { 18.0 };
    /// The room one column of dots takes, at least.
    const PITCH: f32 = 7.0;
    if app.tracks.counts.len() < LANES.len() {
        // a table just opened: its rows are still being worked out
        ui.allocate_space(vec2(ui.available_width(), group_h * 5.0 + 60.0));
        return;
    }
    let tr = &app.tracks;
    let groups: Vec<usize> = (0..LANES.len()).filter(|&l| tr.rows[l].0 > 0).collect();
    let all_open = !groups.is_empty() && groups.iter().all(|&l| app.lanes_open[l]);
    let width = tr.to - tr.from;
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 10.0;
        ui.label(egui::RichText::new("WHAT RAN, BY SOURCE").font(theme::strong(11.5)).color(theme::WOOL).extra_letter_spacing(1.2));
        let sources = tr.kinds.len();
        ui.label(egui::RichText::new(format!("{} source{} in {} group{}", sources, if sources == 1 { "" } else { "s" }, groups.len(), if groups.len() == 1 { "" } else { "s" })).color(theme::DIM));
        if tr.from.is_finite() {
            ui.label(egui::RichText::new(format!("over {}", data::span(width))).color(theme::FAINT));
        }
        let flagged: u32 = tr.rows.iter().map(|r| r.1).sum();
        if flagged > 0 {
            let (dot, _) = ui.allocate_exact_size(vec2(8.0, 12.0), Sense::hover());
            fx::diamond(ui.painter(), dot.center(), 3.5, theme::BROOM);
            ui.label(egui::RichText::new(format!("{} flagged by the hunt", flagged)).color(theme::BROOM));
            if flagged as usize > tr.marks.len() {
                ui.colored_label(theme::FAINT, format!("(a mark for the first {})", super::rites::thousands(tr.marks.len() as u64)));
            }
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let label = if app.sources_only { "Back to timeline" } else { "Sources only" };
            let switch = ui.button(egui::RichText::new(label).color(theme::TRAIL).font(theme::strong(13.)));
            #[cfg(test)]
            { app.sources_toggle_at = Some(switch.rect.center()); }
            if switch.clicked() {
                app.sources_only = !app.sources_only;
            }
            if groups.is_empty() {
                return;
            }
            let (text, tip) = if all_open { (format!("Fold into {} group{}", groups.len(), if groups.len() == 1 { "" } else { "s" }), "Close the tracks: one line a group") } else { (format!("Unfold all {} sources", sources), "Open the tracks: under each group, one line for every source of execution it gathers. A click on the name of a group opens that one alone") };
            if unfold_button(ui, &text, all_open, app.time, app.motion).on_hover_text(tip).clicked() {
                for &l in &groups {
                    app.lanes_open[l] = !all_open;
                }
            }
        });
    });
    ui.add_space(4.0);
    if !tr.from.is_finite() {
        ui.colored_label(theme::DIM, "No row with a time among those shown.");
        return;
    }
    // the lines, from the top: the groups that have rows, each with its sources when open
    let mut lines: Vec<Line> = Vec::new();
    let mut top = 0.0;
    for &lane in &groups {
        let sources = tr.kinds.iter().filter(|k| k.lane == lane).count();
        lines.push(Line { label: LANES[lane], rows: tr.rows[lane].0, flagged: tr.rows[lane].1, counts: &tr.counts[lane], lane, kind: None, sources, last: false, top, height: group_h });
        top += group_h;
        if app.lanes_open[lane] {
            for (k, kind) in tr.kinds.iter().enumerate().filter(|(_, kind)| kind.lane == lane) {
                lines.push(Line { label: &kind.name, rows: kind.rows, flagged: kind.flagged, counts: &kind.counts, lane, kind: Some(k), sources: 0, last: false, top, height: kind_h });
                top += kind_h;
            }
            if let Some(l) = lines.last_mut() {
                l.last = true;
            }
            top += 6.0;
        }
    }
    // the groups nothing came from are said in one line, not drawn as empty ones
    let silent: Vec<&str> = (0..LANES.len()).filter(|&l| tr.rows[l].0 == 0).map(|l| LANES[l]).collect();
    let lines_end = top;
    if !silent.is_empty() {
        top += 20.0;
    }
    let total = top;
    let any_open = groups.iter().any(|&l| app.lanes_open[l]);
    let room = if app.sources_only { (ui.available_height() - 70.).max(80.).min(total) } else if any_open { total.min((ui.available_height() * 0.6).max(group_h * 6.0)) } else { total };
    let mut span = (0.0, 0.0);
    let mut hint = "drag: keep a span of time  \u{b7}  click: go to the row";
    let mut toggle: Option<usize> = None;
    egui::ScrollArea::vertical().id_salt("tracks").max_height(room).auto_shrink([false, true]).show(ui, |ui| {
        let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width() - if total > room { BAR } else { 0.0 }, total), Sense::click_and_drag());
        let p = ui.painter().with_clip_rect(rect.intersect(ui.clip_rect()));
        let lanes = Rect::from_min_max(pos2(rect.left() + LABEL, rect.top()), pos2(rect.right(), rect.top() + lines_end));
        span = (lanes.left(), lanes.right());
        let x_of = |s: f64| lanes.left() + ((s - tr.from) / width) as f32 * lanes.width();
        let t_of = |x: f32| match ((x - lanes.left()) / lanes.width()).clamp(0.0, 1.0) {
            f if f >= 1.0 => tr.to,
            f => tr.from + f as f64 * width,
        };
        let bin_of = |x: f32| ((((x - lanes.left()) / lanes.width()).clamp(0.0, 1.0) * BINS as f32) as usize).min(BINS - 1);
        let bin_w = lanes.width() / BINS as f32;
        // slices of time too thin to tell their dots apart are drawn together
        let together = ((PITCH / bin_w.max(0.01)).ceil() as usize).clamp(1, BINS);
        let column = |counts: &[u32; BINS], c: usize| -> u32 { counts[c * together..((c + 1) * together).min(BINS)].iter().sum() };
        let columns = BINS.div_ceil(together);
        let peak = lines.iter().filter(|l| l.kind.is_none()).flat_map(|l| (0..columns).map(|c| column(l.counts, c))).max().unwrap_or(1).max(1);
        let peak = (peak as f32).ln_1p();
        let pointer = resp.hover_pos().filter(|q| rect.contains(*q));
        let under = pointer.and_then(|q| lines.iter().position(|l| q.y >= rect.top() + l.top && q.y < rect.top() + l.top + l.height));
        // the moments named under the tracks, as faint lines through them
        let (_, moments) = ticks(tr.from, tr.to, ((lanes.width() / 118.0) as usize).max(2));
        for &m in &moments {
            let x = x_of(m).round() + 0.5;
            p.line_segment([pos2(x, lanes.top()), pos2(x, lanes.bottom())], Stroke::new(1.0, tint(theme::LINE_SOFT, 0.55)));
        }
        // the chapters of the story, as bands through the tracks, each under its number
        let mut numbered = f32::NEG_INFINITY;
        for (n, c) in app.story.chapters.iter().enumerate() {
            if c.to < tr.from || c.from > tr.to {
                continue;
            }
            let band = Rect::from_x_y_ranges(x_of(c.from.max(tr.from)) - 4.0..=x_of(c.to.min(tr.to)) + 4.0, lanes.y_range());
            if band.width() > lanes.width() * 0.5 {
                continue;
            }
            let hue = super::story::hue(c);
            p.rect_filled(band, 3.0, tint(hue, 0.07));
            p.line_segment([band.left_top(), band.right_top()], Stroke::new(1.5, tint(hue, 0.7)));
            if band.center().x >= numbered + 18.0 {
                numbered = band.center().x;
                p.text(pos2(band.center().x, lanes.top() + 3.0), Align2::CENTER_TOP, format!("{:02}", n + 1), theme::mono(9.5), tint(hue, 0.9));
            }
        }
        for (ix, l) in lines.iter().enumerate() {
            let (y0, y1) = (rect.top() + l.top, rect.top() + l.top + l.height);
            if y1 < ui.clip_rect().top() || y0 > ui.clip_rect().bottom() {
                continue;
            }
            let group = l.kind.is_none();
            let hue = theme::lane_color(l.lane);
            let lit = under == Some(ix);
            let mid = (y0 + y1) * 0.5;
            if lit {
                p.rect_filled(Rect::from_min_max(pos2(rect.left(), y0), pos2(rect.right(), y1)), 4.0, tint(hue, 0.09));
            }
            let mut right = lanes.left() - 14.0;
            let count = p.text(pos2(right, mid), Align2::RIGHT_CENTER, super::rites::thousands(l.rows as u64), theme::mono(if group { 11.5 } else { 10.5 }), if group { theme::WOOL } else { theme::DIM });
            right = count.left() - 10.0;
            if l.flagged > 0 {
                let n = p.text(pos2(right, mid), Align2::RIGHT_CENTER, l.flagged.to_string(), theme::mono(10.5), theme::BROOM);
                fx::diamond(&p, pos2(n.left() - 7.0, mid), 3.0, theme::BROOM);
                right = n.left() - 18.0;
            }
            if group {
                let open = app.lanes_open[l.lane];
                fx::chevron(&p, pos2(rect.left() + 8.0, mid), 3.5, if open { fx::Way::Down } else { fx::Way::Right }, Stroke::new(1.6, if lit { theme::WOOL } else { theme::FAINT }));
                p.rect_filled(Rect::from_center_size(pos2(rect.left() + 21.5, mid), vec2(3.0, 15.0)), 1.5, hue);
                let name = p.text(pos2(rect.left() + 31.0, mid), Align2::LEFT_CENTER, l.label, theme::strong(12.5), theme::WOOL);
                let said = format!("{} source{}", l.sources, if l.sources == 1 { "" } else { "s" });
                let g = p.layout_no_wrap(said, theme::sans(10.5), if lit { theme::DIM } else { theme::FAINT });
                if name.right() + 9.0 + g.size().x < right {
                    p.galley(pos2(name.right() + 9.0, mid - g.size().y * 0.5 + 0.5), g, theme::FAINT);
                }
                p.line_segment([pos2(lanes.left(), y1 - 0.5), pos2(lanes.right(), y1 - 0.5)], Stroke::new(1.0, theme::LINE_SOFT));
            } else {
                // tied to its group by a line down its side
                let x = rect.left() + 21.5;
                p.line_segment([pos2(x, y0), pos2(x, if l.last { mid } else { y1 })], Stroke::new(1.0, tint(hue, 0.45)));
                p.line_segment([pos2(x, mid), pos2(x + 8.0, mid)], Stroke::new(1.0, tint(hue, 0.45)));
                let room = ((right - (rect.left() + 35.0)) / 6.4).max(6.0) as usize;
                p.text(pos2(rect.left() + 35.0, mid), Align2::LEFT_CENTER, short(l.label, room), theme::mono(10.5), if lit { theme::WOOL } else { theme::DIM });
                p.line_segment([pos2(lanes.left(), mid), pos2(lanes.right(), mid)], Stroke::new(1.0, tint(theme::LINE_SOFT, 0.35)));
            }
            for c in 0..columns {
                let n = column(l.counts, c);
                if n == 0 {
                    continue;
                }
                let much = ((n as f32).ln_1p() / peak).clamp(0.0, 1.0);
                let x = lanes.left() + ((c * together) as f32 + together as f32 * 0.5).min(BINS as f32 - 0.5) * bin_w;
                if group {
                    // a column of dots: the more rows at that moment, the taller and the brighter
                    let dots = (1 + (much * 3.99) as usize).min(4);
                    for d in 0..dots {
                        let at = pos2(x, y1 - 6.0 - d as f32 * 6.0);
                        if d == 3 {
                            fx::glow_disc(&p, at, 7.0, tint(hue, 0.28));
                            p.circle_filled(at, 2.4, theme::mix(hue, theme::WOOL, 0.4));
                        } else {
                            p.circle_filled(at, 2.3, tint(hue, 0.5 + 0.5 * much));
                        }
                    }
                } else {
                    p.circle_filled(pos2(x, mid), 1.5 + 2.0 * much, tint(theme::mix(hue, theme::WOOL, 0.12), 0.55 + 0.45 * much));
                }
            }
        }
        if !silent.is_empty() {
            p.text(pos2(rect.left() + 31.0, rect.top() + lines_end + 11.0), Align2::LEFT_CENTER, format!("Nothing from: {}", silent.join("  \u{b7}  ")), theme::sans(11.0), theme::FAINT);
        }
        // what the hunt flagged, on the line of its source (of its group, when that is closed)
        let line_y = |m: &Flag| lines.iter().find(|l| l.kind == Some(m.kind)).or_else(|| lines.iter().find(|l| l.kind.is_none() && l.lane == m.lane)).map(|l| rect.top() + l.top + l.height * if l.kind.is_some() { 0.5 } else { 0.4 });
        let mut pointed: Option<(f32, Flag, egui::Pos2)> = None;
        #[cfg(test)]
        {
            app.track_names = lines.iter().map(|l| (pos2(rect.left() + 60.0, rect.top() + l.top + l.height * 0.5), l.lane, l.kind.map(|k| tr.kinds[k].name.clone()))).collect();
        }
        #[cfg(test)]
        let mut drawn: Vec<(egui::Pos2, usize)> = Vec::new();
        for m in &tr.marks {
            let Some(y) = line_y(m) else { continue };
            let at = pos2(x_of(m.secs), y);
            let c = if m.significant { theme::HEATHER } else { theme::BROOM };
            let r = if m.significant { 5.0 } else { 4.0 };
            if m.significant && app.motion {
                fx::glow_disc(&p, at, 11.0, tint(c, 0.4 * fx::pulse(app.time + m.secs, 1.8)));
            }
            // cut out of the dots under it, so it is read among them
            fx::diamond(&p, at, r + 2.0, theme::INK_DEEP);
            fx::diamond(&p, at, r, c);
            if app.selected == Some(m.row) || app.picked.contains(&m.row) {
                p.circle_stroke(at, r + 4.0, Stroke::new(1.5, theme::TRAIL));
            }
            #[cfg(test)]
            drawn.push((at, m.row));
            if let Some(q) = pointer {
                let far = (q.x - at.x).abs() + (q.y - at.y).abs() * 0.8 - if m.significant { 1.0 } else { 0.0 };
                if (q.x - at.x).abs() <= 6.0 && (q.y - at.y).abs() <= 8.0 && pointed.is_none_or(|(best, _, _)| far < best) {
                    pointed = Some((far, *m, at));
                }
            }
        }
        #[cfg(test)]
        {
            app.track_marks = drawn;
        }
        // where the selected row is in time
        if let Some(r) = app.selected.and_then(|i| app.t.rows.get(i)).filter(|r| r.secs >= tr.from && r.secs <= tr.to) {
            let x = x_of(r.secs);
            p.line_segment([pos2(x, lanes.top()), pos2(x, lanes.bottom())], Stroke::new(1.0, tint(theme::TRAIL, 0.6)));
        }
        if app.motion {
            fx::sweep(&p, lanes, app.time, 9.0, theme::TRAIL);
        }
        let dragging = resp.dragged();
        let on_names = pointer.is_some_and(|q| q.x < lanes.left());
        if let (Some((_, m, at)), false) = (pointed, dragging) {
            // a flagged row under the pointer: what it is
            p.circle_stroke(at, 9.0, Stroke::new(1.5, theme::WOOL));
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
            hint = "click: open the row the hunt flagged";
            let r = &app.t.rows[m.row];
            resp.clone().on_hover_ui_at_pointer(|ui| {
                ui.set_max_width(520.0);
                ui.label(egui::RichText::new(r.name()).font(theme::mono(13.0)).color(if m.significant { theme::HEATHER } else { theme::BROOM }));
                let score = r.score.map(|s| format!(" \u{b7} score {}", s)).unwrap_or_default();
                ui.colored_label(theme::DIM, format!("{}{} \u{b7} {} \u{b7} {}", &*r.hunt, score, data::clock(r.secs, true), &*r.host));
                ui.colored_label(theme::lane_color(m.lane), &*r.artifact);
                if !r.cmd.trim().is_empty() {
                    ui.label(egui::RichText::new(short(r.cmd.trim(), 220)).font(theme::mono(11.5)).color(theme::WOOL));
                }
                if !r.why.trim().is_empty() {
                    ui.colored_label(theme::DIM, short(r.why.trim(), 260));
                }
                ui.colored_label(theme::FAINT, "click to open its row");
            });
        } else if let (true, Some(ix)) = (on_names, under) {
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
            hint = if lines[ix].kind.is_none() { if app.lanes_open[lines[ix].lane] { "click: fold its sources" } else { "click: unfold its sources" } } else { "click: only the rows of this source" };
            // what the group or the source is, and what a row of it proves
            let l = &lines[ix];
            let said = if l.kind.is_none() { Some(super::lore::group(l.lane)) } else { super::lore::source(l.label) };
            let does = hint;
            resp.clone().on_hover_ui_at_pointer(|ui| {
                ui.set_max_width(400.0);
                ui.label(egui::RichText::new(l.label).font(if l.kind.is_none() { theme::strong(13.5) } else { theme::mono(12.5) }).color(theme::lane_color(l.lane)));
                let flagged = if l.flagged > 0 { format!(" \u{b7} {} flagged", super::rites::thousands(l.flagged as u64)) } else { String::new() };
                ui.colored_label(theme::FAINT, format!("{} row{}{}", super::rites::thousands(l.rows as u64), if l.rows == 1 { "" } else { "s" }, flagged));
                if let Some(said) = said {
                    ui.add(egui::Label::new(egui::RichText::new(said).color(theme::WOOL)).wrap());
                }
                ui.colored_label(theme::FAINT, does);
            });
        } else if let (Some(q), Some(ix)) = (pointer.filter(|q| lanes.contains(*q)), under) {
            // the moment under the pointer, and how much of that line is there
            let l = &lines[ix];
            p.line_segment([pos2(q.x, lanes.top()), pos2(q.x, lanes.bottom())], Stroke::new(1.0, tint(theme::WOOL, 0.5)));
            let n = l.counts[bin_of(q.x)];
            let text = if n == 0 { moment(t_of(q.x), false, width) } else { format!("{}  \u{b7}  {} of {}", moment(t_of(q.x), false, width), if n == 1 { "1 row".to_string() } else { format!("{} rows", super::rites::thousands(n as u64)) }, l.label) };
            let right = q.x < lanes.center().x;
            let at = pos2(if right { q.x + 10.0 } else { q.x - 10.0 }, (rect.top() + l.top - 9.0).max(rect.top().max(ui.clip_rect().top()) + 10.0));
            let galley = p.layout_no_wrap(text, theme::mono(11.0), theme::WOOL);
            let place = Rect::from_min_size(pos2(if right { at.x } else { at.x - galley.size().x }, at.y - galley.size().y * 0.5), galley.size());
            p.rect_filled(place.expand2(vec2(7.0, 4.0)), 5.0, theme::CARD);
            p.rect_stroke(place.expand2(vec2(7.0, 4.0)), 5.0, Stroke::new(1.0, tint(theme::lane_color(l.lane), 0.7)), egui::StrokeKind::Outside);
            p.galley(place.min, galley, theme::WOOL);
        }
        // a drag keeps a span; a click goes to the flagged row, or to the first row of that
        // line from that moment on; on the names, it opens a group or keeps one source
        let drag_id = resp.id.with("drag");
        if resp.drag_started() {
            // (a drag over the names of the lines is not a span of time)
            if let Some(pos) = resp.interact_pointer_pos().filter(|pos| lanes.contains(*pos)) {
                ui.data_mut(|d| d.insert_temp(drag_id, pos.x));
            }
        }
        let from_x: Option<f32> = ui.data(|d| d.get_temp(drag_id));
        if let (Some(x0), Some(pos)) = (from_x, resp.interact_pointer_pos()) {
            if dragging {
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
            let at = resp.interact_pointer_pos();
            let line = at.and_then(|q| lines.iter().find(|l| q.y >= rect.top() + l.top && q.y < rect.top() + l.top + l.height));
            if let Some((_, m, _)) = pointed {
                actions.push(Action::Pick(m.row, ui.input(|i| i.modifiers)));
                actions.push(Action::ScrollTo(m.row));
            } else if let (Some(l), true) = (line, at.is_some_and(|q| q.x < lanes.left())) {
                match l.kind {
                    None => toggle = Some(l.lane),
                    Some(k) => actions.push(Action::Clause(Clause::new(Some("artifact"), &tr.kinds[k].name, false))),
                }
            } else if let (Some(pos), Some(l)) = (at.filter(|pos| lanes.contains(*pos)), line) {
                // the moment the dot under the pointer stands for, so a click on a dot is a row of it
                let slice = bin_of(pos.x);
                let of_line = |r: &data::Row| match l.kind {
                    Some(k) => crate::provenance::artifact_base(&r.artifact) == tr.kinds[k].name,
                    None => lane_of(&r.artifact) == l.lane,
                };
                // the earliest row from there on (two timelines open are not one order of time)
                let first = |only: bool| app.shown.iter().filter(|&&r| app.t.rows[r].secs.is_finite() && (if only { slice_of(app.t.rows[r].secs, tr.from, width) == slice && of_line(&app.t.rows[r]) } else { slice_of(app.t.rows[r].secs, tr.from, width) >= slice })).min_by(|&&a, &&b| app.t.rows[a].secs.total_cmp(&app.t.rows[b].secs)).copied();
                if let Some(row) = first(true).or_else(|| first(false)) {
                    actions.push(Action::Pick(row, ui.input(|i| i.modifiers)));
                    actions.push(Action::ScrollTo(row));
                }
            }
        }
    });
    // the moments named, under the lanes
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 22.0), Sense::hover());
    let p = ui.painter().with_clip_rect(rect);
    let (left, right) = span;
    p.line_segment([pos2(left, rect.top() + 0.5), pos2(right, rect.top() + 0.5)], Stroke::new(1.0, theme::LINE));
    let (step, moments) = ticks(tr.from, tr.to, (((right - left) / 118.0) as usize).max(2));
    let mut taken = left - 8.0;
    for (i, &m) in moments.iter().enumerate() {
        let x = left + ((m - tr.from) / width) as f32 * (right - left);
        p.line_segment([pos2(x.round() + 0.5, rect.top()), pos2(x.round() + 0.5, rect.top() + 5.0)], Stroke::new(1.0, theme::LINE));
        // the day is said with the first moment and at every midnight
        let day = (1.0..86_400.0).contains(&step) && (i == 0 || m.rem_euclid(86_400.0) < 0.5);
        let text = if day && i == 0 && m.rem_euclid(86_400.0) >= 0.5 { format!("{}  {}", data::clock(m, true).get(5..10).unwrap_or(""), tick_said(m, step)) } else { tick_said(m, step) };
        let g = p.layout_no_wrap(text, theme::mono(10.5), if day { theme::WOOL } else { theme::DIM });
        let at = (x - g.size().x * 0.5).clamp(left, (right - g.size().x).max(left));
        if at >= taken + 8.0 {
            taken = at + g.size().x;
            p.galley(pos2(at, rect.top() + 7.0), g, theme::DIM);
        }
    }
    p.text(pos2(rect.left(), rect.top() + 13.0), Align2::LEFT_CENTER, hint, theme::sans(11.0), theme::FAINT);
    if let Some(lane) = toggle {
        app.lanes_open[lane] = !app.lanes_open[lane];
    }
}

/// The columns of the table: what the header says, the name a filter asks them by, and
/// their share of the width.
const TABLE: [(&str, &str, f32); 9] = [
    ("TIME (UTC)", "time", 0.178),
    ("HOST", "host", 0.085),
    ("ARTIFACT", "artifact", 0.115),
    ("FOUND", "found", 0.05),
    ("USER", "user", 0.09),
    ("PROCESS", "process", 0.14),
    ("STARTED BY", "parent", 0.1),
    ("COMMAND LINE", "command", 0.182),
    ("HUNT", "hunt", 0.065),
];

/// What the table and the dates above it keep of the height of the view: the two dates,
/// the header and five rows.
const TABLE_KEEPS: f32 = 34.0 + BAR + 6.0 + 28.0 + 5.0 * ROW_H + 8.0;

/// The least the time column takes: the day and the clock to the millisecond are read
/// whole (`2026-11-03 08:51:25.038`), whatever the width of the window.
const TIME_W: f32 = 190.0;
/// Under this width of table the FOUND column (live, carved) gives its room to the others:
/// the detail panel says it, and a carved row keeps its line down the right edge.
const NARROW: f32 = 1000.0;

/// The columns of the table over `full` points, each with its width in points. The time is
/// never narrower than what it says; the mark of the hunt keeps room for its plate; the
/// rest share what is left by their shares. With one host chosen its column gives its room
/// to the command line.
pub fn columns(full: f32, one_host: bool) -> Vec<(&'static str, &'static str, f32)> {
    let narrow = full < NARROW;
    let kept: Vec<(&str, &str, f32)> = TABLE.iter().copied().filter(|c| !(one_host && c.1 == "host") && !(narrow && c.1 == "found")).collect();
    let fixed = |name: &str, share: f32| match name {
        "time" => Some((share * full).max(TIME_W)),
        "hunt" => Some((share * full).clamp(64.0, 120.0)),
        _ => None,
    };
    let taken: f32 = kept.iter().filter_map(|c| fixed(c.1, c.2)).sum();
    // what the columns left out would have taken goes to the command line
    let share = |c: &(&str, &str, f32)| if c.1 == "command" { c.2 + if one_host { 0.085 } else { 0.0 } + if narrow { 0.05 } else { 0.0 } } else { c.2 };
    let shares: f32 = kept.iter().filter(|c| fixed(c.1, c.2).is_none()).map(share).sum();
    let left = (full - taken).max(0.0);
    kept.iter().map(|c| (c.0, c.1, fixed(c.1, c.2).unwrap_or(share(c) / shares * left))).collect()
}

/// In the expanded layout the UTC column is the only frozen column.
/// The same intervals drive clipped header buttons, cell drawing and context menus.
#[derive(Default, Debug, Clone, Copy)]
pub struct Columns {
    pub offset: f32,
    pub fit: bool,
}

type Field = (&'static str, &'static str, f32);

fn wide_columns(full: f32, one_host: bool) -> Vec<Field> {
    let widths = [196., 112., 165., 82., 128., 152., 143., (full-575.).clamp(398.,560.), 84.];
    let span: f32 = widths.iter().sum::<f32>() - if one_host { widths[1] } else { 0. };
    TABLE.iter().zip(widths).filter(|((_, id, _), _)| !(one_host && *id == "host"))
        .map(|(&(name,id,_),w)| (name,id,w + if id=="command" { (full - span).max(0.) } else { 0. }))
        .collect()
}

fn visible_column(rect: Rect, fixed: bool, freeze: f32, end: f32) -> Rect {
    if fixed { return rect; }
    Rect::from_min_max(pos2(rect.min.x.max(freeze), rect.min.y), pos2(rect.max.x.min(end),rect.max.y))
}

fn horizontal_bar(ui: &mut egui::Ui, track: Rect, offset: &mut f32, overflow: f32) {
    if overflow <= 0. || track.width() < 12. { return; }
    let id = egui::Id::unique("timeline_horizontal");
    let bar = ui.interact(track, id, Sense::click_and_drag());
    let grab = id.with("grab");
    let len = (track.width().powi(2)/(track.width()+overflow)).max(32.).min(track.width()-1.);
    let travel = track.width()-len;
    if let Some(pos) = bar.interact_pointer_pos().filter(|_|bar.is_pointer_button_down_on()) {
        let start = travel * *offset / overflow;
        let x = pos.x - track.left();
        let held = ui.data_mut(|d| *d.get_temp_mut_or_insert_with(grab, || if (start..=start+len).contains(&x) {x-start} else {len/2.}));
        *offset = ((x-held)/travel).clamp(0.,1.)*overflow;
    } else {
        ui.data_mut(|d| d.remove::<f32>(grab));
    }
    let p=ui.painter();
    p.rect_filled(track.shrink2(vec2(0.,2.)),4.,theme::PANEL);
    let at = track.left() + travel * *offset / overflow;
    let thumb=Rect::from_center_size(pos2(at+len/2., track.center().y),vec2(len,7.));
    p.rect_filled(thumb,4.,if bar.hovered() || bar.dragged(){theme::TRAIL}else{theme::TRACE});
    bar.on_hover_text("Drag to inspect the other columns. Time stays pinned. You can also use Shift + wheel or a trackpad.");
}

fn header_action(ui: &mut egui::Ui, box_: Rect, id: &str, text: &str, help: &str, active:bool) -> bool {
    let r = ui.interact(box_, egui::Id::unique(id), Sense::click());
    let color = if r.hovered() { theme::WOOL } else if active { theme::TRAIL } else { theme::SNOW };
    ui.painter().rect_filled(box_,4.,tint(color,0.12));
    ui.painter().text(box_.center(), Align2::CENTER_CENTER, text, theme::strong(10.5),color);
    r.on_hover_text(help).clicked()
}

/// The box a filter is typed in: a text the column must hold, or must not. Enter is Contains.
fn text_in_column(ui: &mut egui::Ui, column: &str, id: egui::Id, actions: &mut Vec<Action>) {
    let mut text: String = ui.data(|d| d.get_temp(id)).unwrap_or_default();
    ui.label(super::caption(&format!("ROWS WHOSE {}", column.to_uppercase())));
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
    if app.picked.len() > 1 {
        ui.horizontal_wrapped(|ui| {
            if ui.button(format!("{} selected → agentc00pr", app.picked.len())).clicked() {
                actions.push(Action::Agent(app.picked.iter().copied().collect()));
            }
            if ui.small_button("Clear selection").clicked() { actions.push(Action::ClearSelection); }
            ui.weak("Ctrl / Cmd + click to toggle · Shift + click for a range");
        });
    }
    if app.clauses.is_empty() && app.named.is_empty() && app.window.is_none() && app.only.is_none() {
        return;
    }
    ui.horizontal_wrapped(|ui| {
        let chip = |ui: &mut egui::Ui, text: String, color: egui::Color32| ui.add(egui::Button::new(egui::RichText::new(format!("{}   \u{d7}", text)).color(color).font(theme::sans(12.0))).fill(tint(color, 0.1)).stroke(Stroke::new(1.0, tint(color, 0.75))).corner_radius(13)).on_hover_text("Click to let it go").clicked();
        ui.label(super::caption("ONLY"));
        if !app.named.is_empty() && chip(ui, format!("{} named", app.named.len()), theme::BROOM) {
            actions.push(Action::ForgetNamed);
        }
        if let Some(only) = &app.only {
            let label = if only.said.starts_with("agentc00pr · ") {
                only.said.clone()
            } else {
                format!("{} · {} {}", only.said, super::rites::thousands(only.rows.len() as u64), if only.rows.len()==1 {"row"} else {"rows"})
            };
            if chip(ui, label, theme::EMBER) {
                actions.push(Action::Only(None));
            }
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
        if app.clauses.len() + app.named.len().min(1) + app.window.is_some() as usize + app.only.is_some() as usize > 1 && ui.small_button("clear all").clicked() {
            actions.push(Action::ClearFilters);
        }
    });
    ui.add_space(4.0);
}

fn table(app: &mut App, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
    chips(app, ui, actions);
    let one_host = app.host.is_some();
    // the bar the rows are moved by stands at their right
    let full = (ui.available_width() - BAR).max(1.);
    let (head, _) = ui.allocate_exact_size(vec2(full + BAR, 28.0), Sense::hover());
    ui.painter().rect_filled(head, egui::CornerRadius { nw: 8, ne: 8, sw: 0, se: 0 }, theme::PANEL);
    let cfg=&mut app.table_columns;
    let expanded=wide_columns(full,one_host);
    let overflow=(expanded.iter().map(|c|c.2).sum::<f32>()-full).max(0.);
    let button=|x,w| Rect::from_min_size(head.min+vec2(x,4.),vec2(w,20.));
    if overflow>0.5 && full>TIME_W {
        if header_action(ui, button(88.,39.),"time_fit", if cfg.fit {"Wide"}else{"Fit"},
            "Switch between fitted columns and horizontal scrolling with UTC pinned.",cfg.fit){
            cfg.fit=!cfg.fit; cfg.offset=0.;
        }
        let right=cfg.offset>=overflow-0.5;
        if header_action(ui,button(131.,55.),"time_cmd", if right {"← Back"}else{"Cmd →"},
                         "Jump to command lines or return to the first columns. UTC stays pinned.",right){
            cfg.fit=false; cfg.offset=if right {0.}else{overflow};
        }
    }
    let cols=if cfg.fit && full>=540. {columns(full,one_host)} else {expanded};
    let freeze=head.left()+cols[0].2;
    let edge=head.left()+full;
    let extra=if cfg.fit && full>=540. {0.}else{overflow};
    let bar_h=if extra>0.5 {BAR+2.}else{0.};
    let (area,ground)=ui.allocate_exact_size(vec2(full+BAR,ui.available_height().max(ROW_H+bar_h)),Sense::hover());
    let view=Rect::from_min_max(area.min,area.max-vec2(0.,bar_h));
    if ground.contains_pointer() {
        cfg.offset-=ui.input(|i| i.smooth_scroll_delta.x);
    }
    cfg.offset=cfg.offset.clamp(0.,extra);
    if bar_h>0. {
        horizontal_bar(ui,Rect::from_min_max(pos2(freeze,view.bottom()),pos2(edge,area.bottom())),&mut cfg.offset,extra);
    }
    let offset=cfg.offset;
    let mut x = head.left();
    let mut edges = Vec::with_capacity(cols.len());
    let draft = egui::Id::unique("filter_draft");
    for (name, column, w) in &cols {
        let w = *w;
        let fixed=*column=="time";
        let width=if fixed && overflow>0.5 {86.}else{w-8.};
        let cell=visible_column(Rect::from_min_size(pos2(x,head.top()),vec2(width,head.height())),fixed,freeze,edge);
        edges.push((x,w));
        let start=x;
        x+=w;
        if fixed {x-=offset;}
        if !cell.is_positive() {continue;}
        // the name of a column is a way to narrow by it
        let resp = ui.interact(cell, egui::Id::unique(("head", *column)), Sense::click());
        let narrowed = app.clauses.iter().any(|c| c.column.as_deref() == Some(*column));
        let color = if narrowed { theme::TRAIL } else if resp.hovered() { theme::WOOL } else if *column=="command" || fixed {theme::SNOW} else { theme::DIM };
        let p = ui.painter().with_clip_rect(cell);
        let g = p.text(pos2(start + 10.0, head.center().y), Align2::LEFT_CENTER, *name, theme::strong(10.5), color);
        if narrowed {
            fx::diamond(&p, pos2(g.right() + 8.0, head.center().y), 3.0, theme::TRAIL);
        }
        if resp.clicked() {
            ui.data_mut(|d| d.insert_temp(draft.with(*column), String::new()));
        }
        let resp = resp.on_hover_text("Click to narrow the rows by this column");
        egui::Popup::menu(&resp).close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside).show(|ui| text_in_column(ui, column, draft.with(*column), actions));
    }
    ui.painter().line_segment([head.left_bottom(), head.right_bottom()], Stroke::new(1.0, theme::LINE));

    // the rows: only the ones in sight are drawn, each at a whole row from the first
    if freeze<edge {
        ui.painter().line_segment([pos2(freeze,head.top()),pos2(freeze,view.bottom())],Stroke::new(1.,tint(theme::SNOW,0.44)));
        if offset>0. {fx::horizontal_gradient(ui.painter(), Rect::from_min_max(pos2(freeze,head.top()),pos2((freeze+9.).min(edge),view.bottom())),tint(theme::INK_DEEP,0.72),egui::Color32::TRANSPARENT);}
    }
    #[cfg(test)]
    {
        app.table_top = view.top();
    }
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
    if app.keys_free(ui.ctx()) {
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
        let on = selected == Some(row_ix) || app.picked.contains(&row_ix);
        let hunt = theme::hunt_color(&r.hunt);
        let found = theme::origin_color(&r.state);
        let severity=app.lab.strongest(row_ix).map(|rule|rule.level);
        let signal=severity.map(super::lab::level_color);
        if on {
            let focused = selected == Some(row_ix);
            p.rect_filled(rect, 0.0, if focused { theme::TRAIL_DEEP } else { tint(theme::TRAIL, 0.09) });
            p.rect_filled(Rect::from_min_size(rect.left_top(), vec2(if focused { 4.0 } else { 2.0 }, ROW_H)), 0.0, theme::TRAIL);
        } else {
            if let Some(c) = hunt {
                // what the hunt flagged is seen down the table before it is read
                p.rect_filled(rect, 0.0, tint(c, if resp.hovered() { 0.13 } else { 0.07 }));
                p.rect_filled(Rect::from_min_size(rect.left_top(), vec2(3.0, ROW_H)), 0.0, c);
            } else if resp.hovered() {
                p.rect_filled(rect, 0.0, theme::PANEL);
            }
        }
        p.line_segment([rect.left_bottom(), rect.right_bottom()], Stroke::new(1.0, tint(theme::LINE_SOFT, 0.7)));
        let mid = rect.center().y;
        // the day is said once: a row of the same day as the one above it says it faintly
        let day = r.ts.get(..10).unwrap_or("");
        let same_day = i > scroll.first && rows[shown[i - 1]].ts.get(..10) == Some(day);
        for (k, ((_, column, _), (x, w))) in cols.iter().zip(edges.iter()).enumerate() {
            let cell = Rect::from_min_size(pos2(*x, rect.top()), vec2(w - 8.0, ROW_H));
            let clip=visible_column(cell,k==0,freeze,edge);
            if !clip.is_positive() {continue;}
            let p=&p.with_clip_rect(clip);
            let left = x + 10.0;
            let room = cell.right() - left;
            let said = |text: &str, color: egui::Color32, from: f32| cell_text(p, pos2(from, mid), cell.right() - from, text, color);
            match *column {
                "time" => {
                    let clock: String = r.ts.get(11..).unwrap_or("").trim_end_matches('Z').chars().take(12).collect();
                    let g = said(day, if same_day { theme::LINE } else { theme::DIM }, left);
                    said(&clock, theme::WOOL, g + 7.0);
                }
                "host" => {
                    said(&r.host, theme::DIM, left);
                }
                "artifact" => {
                    // the colour of its group in the tracks
                    let hue = theme::lane_color(lane_of(&r.artifact));
                    p.rect_filled(Rect::from_center_size(pos2(left + 1.5, mid), vec2(3.0, 12.0)), 1.5, hue);
                    said(&r.artifact, theme::mix(hue, theme::WOOL, 0.5), left + 9.0);
                }
                "found" => {
                    said(&r.state, found.unwrap_or(theme::FAINT), left);
                }
                "user" => {
                    said(&r.column("user"), theme::DIM, left);
                }
                "process" => {
                    said(r.name(), signal.or(hunt).unwrap_or(theme::WOOL), left);
                }
                "parent" => {
                    said(data_name(&r.parent), theme::DIM, left);
                }
                "command" => {
                    if !r.cmd.is_empty() && !r.cmd.eq_ignore_ascii_case("N/A") && r.cmd.as_ref()!="-" {
                        let process=crate::hunt::tree::is_process_start(&r.artifact) || r.artifact.as_ref()=="linux:journal:process";
                        let ink=signal.or(hunt).unwrap_or(if process {theme::SNOW} else {theme::DIM});
                        let line=short(&r.cmd,400).replace(['\n','\r','\t']," ");
                        if process || signal.is_some() {
                            p.rect_filled(cell.shrink2(vec2(0.,2.)),3.,tint(ink,if on {0.20}else{0.09}));
                            p.rect_filled(Rect::from_min_size(cell.min+vec2(0.,4.),vec2(2.,ROW_H-8.)),1.,ink);
                        }
                        said(&line,if on {theme::WOOL}else{ink},left);
                        if resp.hovered() && ui.input(|i|i.pointer.hover_pos().is_some_and(|q|clip.contains(q))) && r.cmd.chars().take(401).count() as f32 * 7.4 > room {
                            resp.clone().on_hover_ui(|ui|{
                                ui.set_max_width(520.);
                                ui.label(egui::RichText::new(short(&r.cmd,4096)).font(theme::mono(12.)));
                            });
                        }
                    }
                }
                _ => {
                    if let Some(level)=severity {
                        let c=super::lab::level_color(level);
                        let plate=Rect::from_min_size(pos2(left,mid-9.),vec2(room.min(67.),18.));
                        p.rect_filled(plate,4.,tint(c,0.17));
                        p.text(plate.center(),Align2::CENTER_CENTER,level.word().to_uppercase(),theme::strong(10.5),c);
                    } else if let (Some(c), true) = (hunt, k == cols.len() - 1) {
                        // the score, in a plate of the colour of what the hunt said
                        let text = r.score.map(|s| s.to_string()).unwrap_or_else(|| "!".to_string());
                        let g = p.layout_no_wrap(text, theme::mono(11.0), c);
                        let plate = Rect::from_min_size(pos2(left, mid - 9.0), vec2((g.size().x + 26.0).min(room), 18.0));
                        p.rect_filled(plate, 9.0, tint(c, 0.16));
                        p.rect_stroke(plate, 9.0, Stroke::new(1.0, tint(c, 0.8)), egui::StrokeKind::Inside);
                        fx::diamond(p, pos2(plate.left() + 10.0, mid), 3.5, c);
                        p.galley(pos2(plate.left() + 19.0, mid - g.size().y * 0.5), g, c);
                    }
                }
            }
        }
        // what was carved has a line of its own down the right edge
        if r.state.starts_with("carved") {
            p.rect_filled(Rect::from_min_max(pos2(rect.right() - 3.0, rect.top()), rect.right_bottom()), 0.0, theme::SNOW);
        }
        if !verdict.is_empty() {
            p.circle_filled(pos2(rect.right() - 10.0, rect.center().y), 3.5, theme::verdict_color(verdict));
        }
        if resp.clicked() {
            actions.push(Action::Pick(row_ix, ui.input(|i| i.modifiers)));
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
            if app.picked.len() > 1 && app.picked.contains(&row_ix) && ui.button(format!("{} selected events in agentc00pr", app.picked.len())).clicked() {
                actions.push(Action::Agent(app.picked.iter().copied().collect()));
                ui.close();
            }
            if shown.len() > 1 && app.settled() && ui.button(format!("All {} visible events in agentc00pr", shown.len())).clicked() {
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

/// The text of a cell on one line, cut with dots where its room ends. The right edge of
/// what was drawn.
pub fn cell_text(p: &egui::Painter, at: egui::Pos2, room: f32, text: &str, color: egui::Color32) -> f32 {
    if text.is_empty() || room <= 4.0 {
        return at.x;
    }
    let mut job = egui::text::LayoutJob::simple_singleline(text.to_string(), theme::mono(12.0), color);
    job.wrap = egui::text::TextWrapping::truncate_at_width(room);
    let g = p.layout_job(job);
    let right = at.x + g.size().x;
    p.galley(pos2(at.x, at.y - g.size().y * 0.5), g, color);
    right
}

/// File name of a parent as the row gives it (`C:\Windows\explorer.exe (PID: 4120)`).
pub fn data_name(parent: &str) -> &str {
    crate::hunt::tree::file_name(parent)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn artifacts_fall_on_their_lanes() {
        for (artifact, lane) in [
            ("evtx:4688", "Process starts"),
            ("evtx:sysmon:1:carved [@0x10]", "Process starts"),
            ("linux:journal:process", "Process starts"),
            ("defender:mplog:process", "Process starts"),
            ("evtx:4104", "Commands and scripts"),
            ("linux:shell:bash_history", "Commands and scripts"),
            ("linux:journal:sudo", "Commands and scripts"),
            ("prefetch", "Traces of a run"),
            ("ntfs:usn:prefetch_created", "Traces of a run"),
            ("registry:bam:vss [2026-09-04T08:12:53Z]", "Traces of a run"),
            ("registry:shimcache", "Traces of a run"),
            ("srum:app_resource", "Traces of a run"),
            ("wer", "Traces of a run"),
            ("evtx:7045", "Services, tasks, autoruns"),
            ("registry:tasks:last_start", "Services, tasks, autoruns"),
            ("linux:systemd:timer_triggered", "Services, tasks, autoruns"),
            ("linux:journal:cron", "Services, tasks, autoruns"),
            ("evtx:wmi:5861", "Services, tasks, autoruns"),
            ("defender:mplog:bm", "Security products"),
            ("evtx:applocker:8002", "Security products"),
            ("evtx:msi:1033", "Installs"),
            ("linux:package:dpkg", "Installs"),
            ("registry:installed_program", "Installs"),
            ("ntfs:usn:file_create", "Files on disk"),
            ("timeline:activity", "Traces of a run"),
            ("evtx:sysmon:11", "Files on disk"),
            ("evtx:sysmon:7", "Traces of a run"),
            ("registry:profile_logon", "Sessions, system, other"),
            ("linux:audit:session_start", "Sessions, system, other"),
            ("evtx:1102", "Sessions, system, other"),
        ] {
            assert_eq!(LANES[lane_of(artifact)], lane, "{}", artifact);
        }
    }

    #[test]
    fn the_moments_named_under_the_tracks_are_whole_ones() {
        let at = |text: &str| chrono::DateTime::parse_from_rfc3339(text).unwrap().timestamp() as f64;
        // four and a half hours: every hour, said as hours and minutes
        let (step, m) = ticks(at("2026-10-28T15:49:36Z"), at("2026-10-28T20:22:39Z"), 7);
        assert_eq!(step, 3600.0);
        assert_eq!(m.iter().map(|&s| tick_said(s, step)).collect::<Vec<_>>(), ["16:00", "17:00", "18:00", "19:00", "20:00"]);
        // across a midnight the day is said where it turns
        let (step, m) = ticks(at("2026-10-28T20:10:00Z"), at("2026-10-29T03:00:00Z"), 8);
        assert_eq!(step, 3600.0);
        assert_eq!(tick_said(m[3], step), "10-29");
        // weeks: days, whole
        let (step, m) = ticks(at("2026-10-01T05:00:00Z"), at("2026-10-20T00:00:00Z"), 8);
        assert_eq!((step, m.iter().map(|&s| tick_said(s, step)).collect::<Vec<_>>()), (604_800.0, vec!["2026-10-08".to_string(), "2026-10-15".to_string()]));
        // under a second: thousandths
        let (step, m) = ticks(1000.0, 1001.0, 6);
        assert_eq!((step, tick_said(m[1], step)), (0.5, format!("{}.500", data::clock(1000.0, false))));
        // never more than asked for, whatever the span
        for (span, most) in [(0.004, 3), (59.0, 5), (86_400.0 * 400.0, 9), (86_400.0 * 365.0 * 80.0, 4)] {
            let (_, m) = ticks(5.0, 5.0 + span, most);
            assert!(m.len() <= most + 1 && !m.is_empty(), "{} s: {}", span, m.len());
        }
    }

    #[test]
    fn every_source_has_its_line_under_its_group_and_a_flagged_row_its_mark() {
        let row = |secs: f64, artifact: &str, hunt: &str| data::Row { artifact: artifact.into(), hunt: hunt.into(), secs, ..data::Row::default() };
        let mut t = Timeline::default();
        t.rows = vec![row(0.0, "evtx:4688", ""), row(10.0, "registry:bam", ""), row(20.0, "prefetch", "candidate"), row(30.0, "prefetch:carved [@0x200]", ""), row(40.0, "evtx:sysmon:1", "significant"), row(f64::NAN, "evtx:4688", "")];
        let tr = Tracks::of(&t, &[0, 1, 2, 3, 4, 5]);
        // group by group, the busiest source first; a carved row is of its source
        assert_eq!(tr.kinds.iter().map(|k| (k.name.as_str(), k.lane, k.rows, k.flagged)).collect::<Vec<_>>(), [("evtx:4688", 0, 1, 0), ("evtx:sysmon:1", 0, 1, 1), ("prefetch", 2, 2, 1), ("registry:bam", 2, 1, 0)]);
        assert_eq!(tr.rows[0], (2, 1));
        assert_eq!(tr.rows[2], (3, 1));
        assert_eq!(tr.marks, [Flag { lane: 2, kind: 2, secs: 20.0, row: 2, significant: false }, Flag { lane: 0, kind: 1, secs: 40.0, row: 4, significant: true }]);
        for (k, kind) in tr.kinds.iter().enumerate() {
            assert_eq!(kind.counts.iter().sum::<u32>(), kind.rows, "{}", k);
        }
        assert_eq!(tr.counts.iter().flatten().sum::<u32>(), 5);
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
            assert!(drawn.contains(&place) && drawn.len() == (height / ROW_H).ceil() as usize, "{:?}", drawn);
            // each row is drawn a whole number of rows under the first: no pixel is lost
            assert_eq!((place - s.first) as f32 * ROW_H - s.off, place.min(4) as f32 * ROW_H);
        }
        // one notch of the wheel is one row, there and back
        s.show(4_000_004, total, height);
        let before = s;
        s.by(ROW_H, total, height);
        assert_eq!((s.first, s.off), (4_000_001, 0.0));
        s.by(-ROW_H, total, height);
        assert_eq!(s, before);
        // small moves add up to a row with nothing left over
        for _ in 0..ROW_H as usize {
            s.by(1.0, total, height);
        }
        assert_eq!((s.first, s.off), (4_000_001, 0.0));
        s.by(7.5, total, height);
        assert_eq!((s.first, s.off), (4_000_001, 7.5));
        // the end: the last row ends where the view ends
        s.by(f32::INFINITY, total, height);
        assert_eq!((s.first, s.off), (4_999_976, 11.0));
        assert_eq!(s.first as f64 * ROW_H as f64 + s.off as f64 + height as f64, total as f64 * ROW_H as f64);
        assert_eq!(s.rows(total, height), 4_999_976..total);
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

    #[test]
    fn horizontal_layout_clips_headers_cells_and_keeps_all_fields() {
        for full in [360.,560.,920.,1018.,1380.,2100.] {
            for single in [false,true] {
                let cols=wide_columns(full,single);
                let width=cols.iter().map(|c|c.2).sum::<f32>();
                let frozen=cols[0].2;
                assert_eq!(cols.len(),if single {8}else{9});
                assert!(frozen>=TIME_W && width>=full);
                for dx in [0.,(width-full)/2.,width-full] {
                    let mut x=0.;
                    let mut visible=0.;
                    for (n,(_,_,w)) in cols.iter().enumerate(){
                        let clipped=visible_column(Rect::from_min_size(pos2(x,0.),vec2(*w,26.)),n==0,frozen,full);
                        if clipped.is_positive(){
                            if n==0 {assert_eq!(clipped.left(),0.);assert_eq!(clipped.width(),frozen);}
                            else {assert!(clipped.left()>=frozen && clipped.right()<=full);}
                            visible+=clipped.width();
                        }
                        x+=*w;
                        if n==0{x-=dx;}
                    }
                    assert!((visible-full).abs()<0.1);
                }
            }
        }
    }

    #[test]
    fn the_time_is_read_whole_at_any_width_and_the_columns_fill_the_table() {
        for full in [560.0f32, 700.0, 880.0, 999.0, 1000.0, 1100.0, 1500.0, 2400.0, 3600.0] {
            for one_host in [false, true] {
                let cols = columns(full, one_host);
                let total: f32 = cols.iter().map(|c| c.2).sum();
                assert!((total - full).abs() < 0.5, "{full}: the columns take {total}");
                let w = |name: &str| cols.iter().find(|c| c.1 == name).map(|c| c.2);
                assert!(w("time").unwrap() >= TIME_W, "{full}: time {:?}", w("time"));
                assert!(w("hunt").unwrap() >= 64.0);
                assert_eq!(w("host").is_some(), !one_host);
                assert_eq!(w("found").is_some(), full >= NARROW, "{full}: FOUND is left out of a narrow table");
                // the header of each column fits in it (10.5 pt capitals, about 7.5 points a letter)
                for c in &cols {
                    assert!(c.2 >= c.0.len() as f32 * 6.3 + 12.0 || full < 860.0, "{full}: {} in {}", c.0, c.2);
                }
                // process and command line are the widest after the time
                assert!(w("command").unwrap() >= w("process").unwrap() && w("process").unwrap() >= w("user").unwrap());
            }
        }
        // the shares of a wide table are the ones it always had
        let wide = columns(2000.0, false);
        assert_eq!(wide.len(), 9);
        assert!((wide[0].2 - 356.0).abs() < 1.0);
    }
}
