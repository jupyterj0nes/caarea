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
const ROW_H: f32 = 24.0;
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
    } else if a.starts_with("registry:persistence:") {
        3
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
        let from = ui.add(egui::TextEdit::singleline(&mut app.span_from).desired_width(156.0).font(theme::mono(12.0)).hint_text("the start"));
        ui.colored_label(theme::FAINT, "TO");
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
    top: f32,
    height: f32,
}

/// The sources of execution over time. Closed, one line a group; opened, under each group
/// one line for every source it gathers. A dot is the rows of a moment, a diamond a row the
/// hunt flagged: pointed at it says what it is, clicked it is the row selected.
fn tracks(app: &mut App, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
    const LABEL: f32 = 252.0;
    const GROUP_H: f32 = 21.0;
    const KIND_H: f32 = 15.0;
    if app.tracks.counts.len() < LANES.len() {
        // a table just opened: its rows are still being worked out
        ui.allocate_space(vec2(ui.available_width(), GROUP_H * LANES.len() as f32 + 44.0));
        return;
    }
    let wide = app.lanes_wide;
    ui.horizontal(|ui| {
        let tr = &app.tracks;
        ui.colored_label(theme::FAINT, "WHAT RAN, BY SOURCE");
        let flagged: u32 = tr.rows.iter().map(|r| r.1).sum();
        ui.colored_label(theme::DIM, {
            let (sources, groups) = (tr.kinds.len(), tr.rows.iter().filter(|r| r.0 > 0).count());
            format!("{} source{} in {} group{}", sources, if sources == 1 { "" } else { "s" }, groups, if groups == 1 { "" } else { "s" })
        });
        if flagged > 0 {
            let (dot, _) = ui.allocate_exact_size(vec2(8.0, 12.0), Sense::hover());
            fx::diamond(ui.painter(), dot.center(), 3.5, theme::BROOM);
            ui.colored_label(theme::BROOM, format!("{} flagged by the hunt", flagged));
            if flagged as usize > tr.marks.len() {
                ui.colored_label(theme::FAINT, format!("(a mark for the first {})", super::rites::thousands(tr.marks.len() as u64)));
            }
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let (text, tip) = if wide { ("Groups only", "Close the tracks: one line a group") } else { ("Every source", "Open the tracks: under each group, one line for every source of execution it gathers") };
            if ui.small_button(text).on_hover_text(tip).clicked() {
                app.lanes_wide = !wide;
            }
        });
    });
    let tr = &app.tracks;
    if !tr.from.is_finite() {
        ui.colored_label(theme::DIM, "No row with a time among those shown.");
        return;
    }
    // the lines, from the top
    let mut lines: Vec<Line> = Vec::new();
    let mut top = 0.0;
    for (lane, name) in LANES.iter().enumerate() {
        if wide && tr.rows[lane].0 == 0 {
            continue;
        }
        if wide && !lines.is_empty() {
            top += 5.0;
        }
        lines.push(Line { label: name, rows: tr.rows[lane].0, flagged: tr.rows[lane].1, counts: &tr.counts[lane], lane, kind: None, top, height: GROUP_H });
        top += GROUP_H;
        if wide {
            for (k, kind) in tr.kinds.iter().enumerate().filter(|(_, kind)| kind.lane == lane) {
                lines.push(Line { label: &kind.name, rows: kind.rows, flagged: kind.flagged, counts: &kind.counts, lane, kind: Some(k), top, height: KIND_H });
                top += KIND_H;
            }
        }
    }
    let total = top;
    let room = if wide { (ui.available_height() * 0.6).max(GROUP_H * LANES.len() as f32) } else { total };
    let width = tr.to - tr.from;
    let mut span = (0.0, 0.0);
    egui::ScrollArea::vertical().id_salt("tracks").max_height(room).auto_shrink([false, true]).show(ui, |ui| {
        let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width() - if total > room { BAR } else { 0.0 }, total), Sense::click_and_drag());
        let p = ui.painter().with_clip_rect(rect.intersect(ui.clip_rect()));
        let lanes = Rect::from_min_max(pos2(rect.left() + LABEL, rect.top()), rect.right_bottom());
        span = (lanes.left(), lanes.right());
        let x_of = |s: f64| lanes.left() + ((s - tr.from) / width) as f32 * lanes.width();
        let t_of = |x: f32| match ((x - lanes.left()) / lanes.width()).clamp(0.0, 1.0) {
            f if f >= 1.0 => tr.to,
            f => tr.from + f as f64 * width,
        };
        let bin_of = |x: f32| ((((x - lanes.left()) / lanes.width()).clamp(0.0, 1.0) * BINS as f32) as usize).min(BINS - 1);
        let peak = (tr.peak.max(1) as f32).ln_1p();
        let bin_w = lanes.width() / BINS as f32;
        let pointer = resp.hover_pos().filter(|q| rect.contains(*q));
        let under = pointer.and_then(|q| lines.iter().position(|l| q.y >= rect.top() + l.top && q.y < rect.top() + l.top + l.height));
        for (ix, l) in lines.iter().enumerate() {
            let (y0, y1) = (rect.top() + l.top, rect.top() + l.top + l.height);
            if y1 < ui.clip_rect().top() || y0 > ui.clip_rect().bottom() {
                continue;
            }
            let group = l.kind.is_none();
            let lit = under == Some(ix);
            if lit {
                p.rect_filled(Rect::from_min_max(pos2(rect.left(), y0), pos2(rect.right(), y1)), 2.0, tint(theme::TRACE, 0.13));
            }
            let mid = (y0 + y1) * 0.5;
            let ink = if l.rows == 0 { theme::LINE } else if lit || group { theme::WOOL } else { theme::DIM };
            if group {
                p.text(pos2(rect.left(), mid), Align2::LEFT_CENTER, l.label, theme::sans(12.5), ink);
            } else {
                p.text(pos2(rect.left() + 12.0, mid), Align2::LEFT_CENTER, short(l.label, 28), theme::mono(10.5), ink);
            }
            if l.rows > 0 {
                let count = p.text(pos2(lanes.left() - 10.0, mid), Align2::RIGHT_CENTER, super::rites::thousands(l.rows as u64), theme::mono(10.5), if group { theme::DIM } else { theme::FAINT });
                if l.flagged > 0 {
                    fx::diamond(&p, pos2(count.left() - 8.0, mid), 3.0, theme::BROOM);
                }
            }
            let base = y1 - 3.0;
            p.line_segment([pos2(lanes.left(), base + 1.5), pos2(lanes.right(), base + 1.5)], Stroke::new(1.0, if group { theme::LINE_SOFT } else { tint(theme::LINE_SOFT, 0.5) }));
            for (b, &n) in l.counts.iter().enumerate() {
                if n == 0 {
                    continue;
                }
                let much = ((n as f32).ln_1p() / peak).clamp(0.0, 1.0);
                let x = lanes.left() + (b as f32 + 0.5) * bin_w;
                if group {
                    // a small column of dots: the more rows at that moment, the taller
                    let dots = 1 + (much * 3.6) as usize;
                    for d in 0..dots.min(4) {
                        let c = if d + 1 == dots.min(4) && dots > 1 { theme::DUSK } else { theme::TRACE };
                        p.circle_filled(pos2(x, base - 1.5 - d as f32 * 4.2), 1.7, tint(c, 0.7 + 0.3 * much));
                    }
                } else {
                    p.circle_filled(pos2(x, mid), 1.5 + 1.8 * much, tint(theme::DUSK, 0.6 + 0.4 * much));
                }
            }
        }
        // what the hunt flagged, on the line of its source (of its group, when closed)
        let line_y = |m: &Flag| lines.iter().find(|l| if wide { l.kind == Some(m.kind) } else { l.lane == m.lane }).map(|l| rect.top() + l.top + l.height * if l.kind.is_some() { 0.5 } else { 0.42 });
        let mut pointed: Option<(f32, Flag, egui::Pos2)> = None;
        #[cfg(test)]
        let mut drawn: Vec<(egui::Pos2, usize)> = Vec::new();
        for m in &tr.marks {
            let Some(y) = line_y(m) else { continue };
            let at = pos2(x_of(m.secs), y);
            let c = if m.significant { theme::HEATHER } else { theme::BROOM };
            if m.significant && app.motion {
                fx::glow_disc(&p, at, 9.0, tint(c, 0.35 * fx::pulse(app.time + m.secs, 1.8)));
            }
            fx::diamond(&p, at, if m.significant { 4.5 } else { 3.5 }, c);
            if app.selected == Some(m.row) {
                p.circle_stroke(at, 7.5, Stroke::new(1.5, theme::TRAIL));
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
            p.line_segment([pos2(x, lanes.top()), pos2(x, lanes.bottom())], Stroke::new(1.0, tint(theme::TRAIL, 0.55)));
        }
        if app.motion {
            fx::sweep(&p, lanes, app.time, 9.0, theme::TRAIL);
        }
        let dragging = resp.dragged();
        if let (Some((_, m, at)), false) = (pointed, dragging) {
            // a flagged row under the pointer: what it is
            p.circle_stroke(at, 8.0, Stroke::new(1.5, theme::WOOL));
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
            let r = &app.t.rows[m.row];
            resp.clone().on_hover_ui_at_pointer(|ui| {
                ui.set_max_width(520.0);
                ui.label(egui::RichText::new(r.name()).font(theme::mono(13.0)).color(if m.significant { theme::HEATHER } else { theme::BROOM }));
                let score = r.score.map(|s| format!(" \u{b7} score {}", s)).unwrap_or_default();
                ui.colored_label(theme::DIM, format!("{}{} \u{b7} {} \u{b7} {}", &*r.hunt, score, data::clock(r.secs, true), &*r.host));
                ui.colored_label(theme::FAINT, &*r.artifact);
                if !r.cmd.trim().is_empty() {
                    ui.label(egui::RichText::new(short(r.cmd.trim(), 220)).font(theme::mono(11.5)).color(theme::WOOL));
                }
                if !r.why.trim().is_empty() {
                    ui.colored_label(theme::DIM, short(r.why.trim(), 260));
                }
                ui.colored_label(theme::FAINT, "click to open its row");
            });
        } else if let (Some(q), Some(ix)) = (pointer.filter(|q| lanes.contains(*q)), under) {
            // the moment under the pointer, and how much of that line is there
            let l = &lines[ix];
            p.line_segment([pos2(q.x, lanes.top()), pos2(q.x, lanes.bottom())], Stroke::new(1.0, tint(theme::WOOL, 0.5)));
            let n = l.counts[bin_of(q.x)];
            let text = if n == 0 { moment(t_of(q.x), false, width) } else { format!("{}  \u{b7}  {} of {}", moment(t_of(q.x), false, width), if n == 1 { "1 row".to_string() } else { format!("{} rows", super::rites::thousands(n as u64)) }, l.label) };
            let right = q.x < lanes.center().x;
            let at = pos2(if right { q.x + 8.0 } else { q.x - 8.0 }, (rect.top() + l.top - 8.0).max(rect.top().max(ui.clip_rect().top()) + 8.0));
            let galley = p.layout_no_wrap(text, theme::mono(11.0), theme::WOOL);
            let place = Rect::from_min_size(pos2(if right { at.x } else { at.x - galley.size().x }, at.y - galley.size().y * 0.5), galley.size());
            p.rect_filled(place.expand2(vec2(5.0, 2.0)), 3.0, tint(theme::INK_DEEP, 0.92));
            p.galley(place.min, galley, theme::WOOL);
        }
        // a drag keeps a span; a click goes to the flagged row, or to the first row of that
        // line from that moment on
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
            if let Some((_, m, _)) = pointed {
                actions.push(Action::Select(m.row));
                actions.push(Action::ScrollTo(m.row));
            } else if let (Some(pos), Some(ix)) = (resp.interact_pointer_pos().filter(|pos| lanes.contains(*pos)), under) {
                // the moment the dot under the pointer stands for, so a click on a dot is a row of it
                let l = &lines[ix];
                let slice = bin_of(pos.x);
                let of_line = |r: &data::Row| match l.kind {
                    Some(k) => crate::provenance::artifact_base(&r.artifact) == tr.kinds[k].name,
                    None => lane_of(&r.artifact) == l.lane,
                };
                // the earliest row from there on (two timelines open are not one order of time)
                let first = |only: bool| app.shown.iter().filter(|&&r| app.t.rows[r].secs.is_finite() && (if only { slice_of(app.t.rows[r].secs, tr.from, width) == slice && of_line(&app.t.rows[r]) } else { slice_of(app.t.rows[r].secs, tr.from, width) >= slice })).min_by(|&&a, &&b| app.t.rows[a].secs.total_cmp(&app.t.rows[b].secs)).copied();
                if let Some(row) = first(true).or_else(|| first(false)) {
                    actions.push(Action::Select(row));
                    actions.push(Action::ScrollTo(row));
                }
            }
        }
    });
    // the ends of what is shown and the moments between
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 20.0), Sense::hover());
    let p = ui.painter().with_clip_rect(rect);
    let (left, right) = span;
    let long = width >= 86_400.0;
    for i in 0..=4 {
        let f = i as f32 / 4.0;
        let x = left + (right - left) * f;
        p.line_segment([pos2(x, rect.top()), pos2(x, rect.top() + 4.0)], Stroke::new(1.0, theme::LINE));
        let align = match i {
            0 => Align2::LEFT_CENTER,
            4 => Align2::RIGHT_CENTER,
            _ => Align2::CENTER_CENTER,
        };
        p.text(pos2(x, rect.top() + 12.0), align, moment(tr.from + width * f as f64, long || i == 0 || i == 4, width), theme::mono(10.5), if i == 0 || i == 4 { theme::DIM } else { theme::FAINT });
    }
    p.text(pos2(rect.left(), rect.top() + 12.0), Align2::LEFT_CENTER, "drag to keep a span \u{b7} click a dot or a mark", theme::sans(11.0), theme::FAINT);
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
            ("registry:services", "Services, tasks, autoruns"),
            ("registry:runkeys", "Services, tasks, autoruns"),
            ("task:xml", "Services, tasks, autoruns"),
            ("linux:journal:cron", "Services, tasks, autoruns"),
            ("evtx:wmi:5861", "Services, tasks, autoruns"),
            ("defender:mplog:bm", "Security products"),
            ("evtx:applocker:8002", "Security products"),
            ("evtx:msi:1033", "Installs"),
            ("linux:package:dpkg", "Installs"),
            ("registry:installed_program", "Installs"),
            ("ntfs:usn:file_create", "Files on disk"),
            ("registry:persistence:winlogon_shell", "Services, tasks, autoruns"),
            ("registry:persistence:ifeo_debugger", "Services, tasks, autoruns"),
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
