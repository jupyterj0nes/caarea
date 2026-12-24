//! The hunt view: the rules of the analyst's own, each to read as a sentence, to change and
//! to fire over the rows that are open, with what fired listed at once; and beside them the
//! rules of the engine that flagged rows when the evidence was read.

use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver};
use std::sync::Arc;

use egui::{pos2, vec2, Align2, Color32, Rect, Sense, Stroke};

use super::data::{self, Timeline};
use super::rules::{self, Cond, Field, Hit, Level, Op, Rule};
use super::theme::{self, tint};
use super::{caption, fx, short, Action, App};

/// Rows above which a rule being written is not tried at every key: Fire tries it.
const LIVE_ROWS: usize = 400_000;
/// How long after the last change the rules are written to their file.
const SAVE_AFTER: f64 = 1.2;

pub fn level_color(level: Level) -> Color32 {
    match level {
        Level::High => theme::HEATHER,
        Level::Medium => theme::BROOM,
        Level::Low => theme::DUSK,
    }
}

/// What the view stands on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Chosen {
    /// Everything that fired, and how the view works.
    #[default]
    All,
    /// A rule of the analyst's (index into `Lab::rules`).
    Mine(usize),
    /// A rule of the engine (index into `Lab::engine`).
    Engine(usize),
}

/// A rule of the engine, as the timeline tells of it: the rows that carry its clause.
#[derive(Debug, Clone, PartialEq)]
pub struct EngineRule {
    pub id: String,
    pub level: Level,
    pub title: String,
    pub mitre: String,
    pub rows: Vec<usize>,
}

/// The rules of the engine among the rows the hunt flagged: read from `hunt_why`, where each
/// one left `rule ID (level): what it saw [technique]`.
pub fn engine_rules(t: &Timeline) -> Vec<EngineRule> {
    let mut out: Vec<EngineRule> = Vec::new();
    for &row in &t.flagged {
        for part in t.rows[row].why.split("; ") {
            let Some(rest) = part.trim().strip_prefix("rule ") else { continue };
            let Some((id, rest)) = rest.split_once(" (") else { continue };
            let Some((level, rest)) = rest.split_once("): ") else { continue };
            let (title, mitre) = match rest.rsplit_once(" [") {
                Some((title, m)) => (title, m.split(']').next().unwrap_or("")),
                None => (rest, ""),
            };
            match out.iter_mut().find(|r| r.id == id) {
                Some(r) => r.rows.push(row),
                None => out.push(EngineRule { id: id.to_string(), level: Level::of(level), title: title.to_string(), mitre: mitre.to_string(), rows: vec![row] }),
            }
        }
    }
    out.sort_by(|a, b| b.level.cmp(&a.level).then(b.rows.len().cmp(&a.rows.len())).then(a.id.cmp(&b.id)));
    out
}

/// What the last fire found.
#[derive(Debug, Clone, Default)]
pub struct Fired {
    /// The rules as they were fired: a rule changed since is not the one that found these.
    pub rules: Vec<Rule>,
    /// In row order.
    pub hits: Vec<Hit>,
    /// Hits of each rule of `rules`.
    pub counts: Vec<usize>,
    /// Rows with at least one hit, in row order.
    pub rows: Vec<usize>,
    /// The host it was fired over, by name; none: every host.
    pub host: Option<String>,
    pub scanned: usize,
    pub seconds: f32,
}

#[derive(Default)]
pub struct Lab {
    pub rules: Vec<Rule>,
    /// Where they are kept; none: nowhere (they last as long as the window).
    pub file: Option<PathBuf>,
    pub chosen: Chosen,
    pub fired: Option<Fired>,
    pub firing: Option<Receiver<Fired>>,
    /// The rules changed at this time and are not in their file yet.
    unsaved: Option<f64>,
    /// The rules are not the ones last fired.
    pub changed: bool,
    /// How many times the rules were fired over this table.
    pub fires: u32,
    /// When what the last fire caught came in: the window answers it for a moment.
    pub shot: Option<f64>,
    /// The last fire caught what the one before it had.
    pub same: bool,
    engine: Vec<EngineRule>,
    engine_for: (usize, usize),
    /// A rule tried as it is written: the rule, the host, and the rows it would fire on.
    trial: Option<(Rule, Option<usize>, usize)>,
    /// What went wrong reading or writing the file.
    pub trouble: Option<String>,
    /// Where things were drawn in the last frame.
    #[cfg(test)]
    pub fire_at: Option<egui::Pos2>,
    #[cfg(test)]
    pub rule_at: Vec<(egui::Pos2, Chosen)>,
    #[cfg(test)]
    pub hit_at: Vec<(egui::Pos2, usize)>,
}

impl Lab {
    /// The rules of the file, or the ones the window comes with when there is none yet.
    pub fn open(file: Option<PathBuf>) -> Lab {
        let mut lab = Lab { file, ..Default::default() };
        match lab.file.as_deref().filter(|f| f.exists()).map(rules::load) {
            Some(Ok((rules, added))) => {
                lab.rules = rules;
                // rules that came with this caarea were put after the file's: kept at once
                if added {
                    lab.unsaved = Some(f64::NEG_INFINITY);
                }
            }
            Some(Err(e)) => {
                // the file is left as it is: nothing is written over what could not be read
                lab.trouble = Some(format!("{} (the rules the window comes with are shown; nothing is saved until it is put right or removed)", e));
                lab.file = None;
                lab.rules = rules::starters();
            }
            None => lab.rules = rules::starters(),
        }
        lab
    }

    fn touched(&mut self, time: f64) {
        self.unsaved = Some(time);
        self.changed = true;
    }

    /// Writes the rules when they have been still for a moment (or at once, on the way out).
    pub fn keep(&mut self, time: f64, now: bool) {
        let Some(at) = self.unsaved else { return };
        if !now && time - at < SAVE_AFTER {
            return;
        }
        self.unsaved = None;
        if let Some(file) = &self.file {
            if let Err(e) = rules::save(file, &self.rules) {
                self.trouble = Some(e);
            }
        }
    }

    pub fn waiting(&self) -> bool {
        self.unsaved.is_some() || self.firing.is_some()
    }

    /// How much of the answer to the last fire is left to play: 1 as it comes in, 0 a
    /// little more than a second later.
    pub fn glow(&self, time: f64) -> f32 {
        self.shot.map_or(0.0, |at| (1.0 - (time - at) as f32 / ANSWER).clamp(0.0, 1.0))
    }

    /// The rules of the analyst's that fired on a row in the last fire.
    pub fn on_row(&self, row: usize) -> Vec<&Rule> {
        let Some(f) = &self.fired else { return Vec::new() };
        let from = f.hits.partition_point(|h| h.row < row);
        f.hits[from..].iter().take_while(|h| h.row == row).filter_map(|h| f.rules.get(h.rule)).collect()
    }

    /// Fires the rules that are on, away from the window.
    pub fn fire(&mut self, t: Arc<Timeline>, host: Option<usize>, wake: impl Fn() + Send + 'static) {
        let rules = self.rules.clone();
        let (tx, rx) = channel();
        let _ = std::thread::Builder::new().name("caarea-fire".into()).spawn(move || {
            let began = std::time::Instant::now();
            let hits = rules::fire(&rules, &t, host);
            let mut counts = vec![0; rules.len()];
            let mut rows: Vec<usize> = Vec::with_capacity(hits.len());
            for h in &hits {
                counts[h.rule] += 1;
                if rows.last() != Some(&h.row) {
                    rows.push(h.row);
                }
            }
            let scanned = match host {
                Some(h) => t.hosts.get(h).map_or(0, |h| h.rows),
                None => t.rows.len(),
            };
            let host = host.and_then(|h| t.hosts.get(h)).map(|h| h.name.clone());
            let _ = tx.send(Fired { rules, hits, counts, rows, host, scanned, seconds: began.elapsed().as_secs_f32() });
            wake();
        });
        self.firing = Some(rx);
        self.changed = false;
    }

    /// Takes what a fire found, once it is done.
    pub fn poll(&mut self, time: f64) {
        if let Some(rx) = &self.firing {
            match rx.try_recv() {
                Ok(f) => {
                    self.same = self.fired.as_ref().is_some_and(|old| old.hits == f.hits && old.rules == f.rules && old.host == f.host);
                    self.fires += 1;
                    self.shot = Some(time);
                    self.fired = Some(f);
                    self.firing = None;
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
                Err(_) => self.firing = None,
            }
        }
    }

    /// The table was let go: what was fired over it is of no table now.
    pub fn forget(&mut self) {
        self.fires = 0;
        self.shot = None;
        self.same = false;
        self.fired = None;
        self.firing = None;
        self.trial = None;
        self.engine.clear();
        self.engine_for = (0, 0);
        if matches!(self.chosen, Chosen::Engine(_)) {
            self.chosen = Chosen::All;
        }
    }
}

/// Seconds the window takes to answer a fire: the wave from the button, the count that
/// runs up, the line that goes down what was caught.
const ANSWER: f32 = 1.3;

/// A small switch: on or off. True when clicked.
fn toggle(ui: &mut egui::Ui, rect: Rect, id: egui::Id, on: bool, color: Color32) -> bool {
    let resp = ui.interact(rect.expand(4.0), id, Sense::click());
    let p = ui.painter();
    p.rect_filled(rect, rect.height() * 0.5, if on { tint(color, 0.85) } else { theme::LINE });
    let knob = pos2(if on { rect.right() - rect.height() * 0.5 } else { rect.left() + rect.height() * 0.5 }, rect.center().y);
    p.circle_filled(knob, rect.height() * 0.5 - 2.0, if on { theme::INK_DEEP } else { theme::FAINT });
    resp.on_hover_text(if on { "On: it is fired. Click to leave it out" } else { "Off: it is not fired. Click to turn it on" }).clicked()
}

/// The big button: fire the rules.
fn fire_button(ui: &mut egui::Ui, text: &str, busy: bool, ready: bool, time: f64, motion: bool, glow: f32) -> egui::Response {
    let galley = ui.painter().layout_no_wrap(text.to_string(), theme::strong(15.0), theme::INK_DEEP);
    let (rect, resp) = ui.allocate_exact_size(vec2(galley.size().x + 86.0, 48.0), Sense::click());
    let p = ui.painter();
    let hot = resp.hovered() && ready;
    let color = if ready { theme::EMBER } else { theme::TRACE };
    if ready {
        fx::halo(p, rect.shrink(3.0), color, if hot { 1.0 } else if motion { 0.45 + 0.45 * fx::pulse(time, 1.6) } else { 0.6 });
    }
    let pressed = resp.is_pointer_button_down_on() && ready;
    let rect_drawn = if pressed { rect.shrink(2.0) } else { rect };
    p.rect_filled(rect_drawn, 12.0, theme::mix(if hot { theme::mix(color, theme::WOOL, 0.25) } else { color }, theme::WOOL, 0.75 * glow * glow));
    // a target: what the button does
    let c = pos2(rect.left() + 28.0, rect.center().y);
    let ink = Stroke::new(1.8, theme::INK_DEEP);
    p.circle_stroke(c, 9.0, ink);
    p.circle_filled(c, 3.0, theme::INK_DEEP);
    if busy && motion {
        let a = (time * 6.0) as f32;
        p.line_segment([c, c + vec2(a.cos(), a.sin()) * 12.0], ink);
    } else {
        for (dx, dy) in [(0.0, -1.0), (0.0, 1.0), (-1.0, 0.0), (1.0, 0.0)] {
            p.line_segment([c + vec2(dx, dy) * 7.0, c + vec2(dx, dy) * 13.0], ink);
        }
    }
    p.text(pos2(rect.left() + 50.0, rect.center().y), Align2::LEFT_CENTER, text, theme::strong(15.0), theme::INK_DEEP);
    let cap = Rect::from_center_size(pos2(rect.right() - 18.0, rect.center().y), vec2(18.0, 18.0));
    p.rect_stroke(cap, 4.0, Stroke::new(1.2, tint(theme::INK_DEEP, 0.7)), egui::StrokeKind::Inside);
    p.text(cap.center(), Align2::CENTER_CENTER, "F", theme::mono(10.5), theme::INK_DEEP);
    if hot {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp
}

pub fn show(app: &mut App, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
    // the rules of the engine are read from the table once
    let key = (Arc::as_ptr(&app.t) as usize, app.t.rows.len());
    if app.lab.engine_for != key {
        app.lab.engine = engine_rules(&app.t);
        app.lab.engine_for = key;
    }
    if let Chosen::Mine(i) = app.lab.chosen {
        if i >= app.lab.rules.len() {
            app.lab.chosen = Chosen::All;
        }
    }
    list(app, ui);
    egui::CentralPanel::default().frame(egui::Frame::new().fill(theme::INK).inner_margin(egui::Margin { left: 16, right: 14, top: 6, bottom: 8 })).show(ui, |ui| {
        band(app, ui, actions);
        ui.add_space(8.0);
        let room = ui.available_height();
        egui::ScrollArea::vertical().id_salt("lab_editor").max_height((room * if matches!(app.lab.chosen, Chosen::Mine(i) if app.lab.rules.get(i).is_some_and(|r| r.table())) { 0.74 } else { 0.6 }).max(180.0)).auto_shrink([false, true]).show(ui, |ui| match app.lab.chosen {
            Chosen::Mine(i) => editor(app, ui, i),
            Chosen::Engine(i) => engine_card(app, ui, i),
            Chosen::All if app.lab.fired.as_ref().is_some_and(|f| !f.hits.is_empty()) => board(app, ui),
            Chosen::All => how(app, ui),
        });
        ui.add_space(8.0);
        let top = ui.cursor().top();
        results(app, ui, actions);
        // the answer to a fire: a line that goes down what was caught
        let glow = app.lab.glow(app.time);
        if glow > 0.0 {
            let area = Rect::from_min_max(pos2(ui.max_rect().left(), top), ui.max_rect().right_bottom());
            let p = ui.painter().with_clip_rect(area);
            let y = area.top() + fx::ease(((1.0 - glow) * 1.25).min(1.0)) * area.height();
            let tail = Rect::from_min_max(pos2(area.left(), (y - 90.0).max(area.top())), pos2(area.right(), y));
            fx::vertical_bands(&p, tail, &[(0.0, Color32::TRANSPARENT), (1.0, tint(theme::EMBER, 0.22 * glow))]);
            p.line_segment([pos2(area.left(), y), pos2(area.right(), y)], Stroke::new(2.0, tint(theme::EMBER, glow)));
        }
    });
}

/// The rules at the side: the analyst's, each with its switch and what it found, then the
/// engine's.
fn list(app: &mut App, ui: &mut egui::Ui) {
    egui::Panel::left("lab_rules").exact_size(306.0).resizable(false).show_separator_line(false).frame(egui::Frame::new().fill(theme::PANEL).inner_margin(egui::Margin { left: 12, right: 8, top: 12, bottom: 8 })).show(ui, |ui| {
        let time = app.time;
        #[cfg(test)]
        let mut drawn: Vec<(egui::Pos2, Chosen)> = Vec::new();
        ui.horizontal(|ui| {
            let on = app.lab.rules.iter().filter(|r| r.on).count();
            ui.label(caption(&format!("YOUR RULES \u{b7} {} OF {} ON", on, app.lab.rules.len())));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.add(egui::Button::new(egui::RichText::new("+ New rule").font(theme::strong(11.5)).color(theme::TRAIL)).frame(false)).on_hover_text("A rule of your own, to write from nothing").clicked() {
                    let n = app.lab.rules.len() + 1;
                    app.lab.rules.push(Rule::blank(n));
                    app.lab.chosen = Chosen::Mine(app.lab.rules.len() - 1);
                    app.lab.touched(time);
                }
            });
        });
        ui.add_space(4.0);
        ui.spacing_mut().item_spacing.y = 1.0;
        egui::ScrollArea::vertical().id_salt("lab_rules_rows").auto_shrink([false, false]).show(ui, |ui| {
            let full = ui.available_width();
            // everything, first
            let (rect, resp) = ui.allocate_exact_size(vec2(full, 34.0), Sense::click());
            let on = app.lab.chosen == Chosen::All;
            let p = ui.painter();
            if on {
                p.rect_filled(rect, 6.0, theme::TRAIL_DEEP);
            } else if resp.hovered() {
                p.rect_filled(rect, 6.0, theme::CARD);
            }
            p.text(pos2(rect.left() + 12.0, rect.center().y), Align2::LEFT_CENTER, "Everything that fired", theme::strong(12.5), if on { theme::TRAIL } else { theme::WOOL });
            if let Some(f) = &app.lab.fired {
                p.text(pos2(rect.right() - 10.0, rect.center().y), Align2::RIGHT_CENTER, super::rites::thousands(f.rows.len() as u64), theme::mono(11.5), if f.rows.is_empty() { theme::FAINT } else { theme::EMBER });
            }
            #[cfg(test)]
            drawn.push((rect.center(), Chosen::All));
            if resp.clicked() {
                app.lab.chosen = Chosen::All;
            }
            ui.add_space(4.0);
            let mut flip: Option<usize> = None;
            // parent and child first, then the rest: two families, each under its name
            let mut kin: Vec<usize> = (0..app.lab.rules.len()).filter(|&i| app.lab.rules[i].kin()).collect();
            // (the ones that hold a whole table before the ones that ask for one pair)
            kin.sort_by_key(|&i| !app.lab.rules[i].table());
            let rest: Vec<usize> = (0..app.lab.rules.len()).filter(|&i| !app.lab.rules[i].kin()).collect();
            // (the name of a family, what it is, how many rules: before its first rule)
            type Head = Option<(&'static str, &'static str, usize)>;
            let order: Vec<(Head, usize)> = kin
                .iter()
                .enumerate()
                .map(|(n, &i)| ((n == 0).then_some(("PARENT \u{2192} CHILD", "Who started what: a rule that asks for the creator of a process, or for a process above it in the tree", kin.len())), i))
                .chain(rest.iter().enumerate().map(|(n, &i)| ((n == 0).then_some(("COMMANDS, PATHS AND THE REST", "What was run, from where, by whom: rules that look at the row alone", rest.len())), i)))
                .collect();
            for (head, i) in order {
                if let Some((name, what, n)) = head {
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        ui.add_space(4.0);
                        ui.label(caption(&format!("{} \u{b7} {}", name, n))).on_hover_text(what);
                    });
                    ui.add_space(2.0);
                }
                let (rect, resp) = ui.allocate_exact_size(vec2(full, 42.0), Sense::click());
                let rule = &app.lab.rules[i];
                let chosen = app.lab.chosen == Chosen::Mine(i);
                let color = level_color(rule.level);
                {
                    let p = ui.painter();
                    if chosen {
                        p.rect_filled(rect, 6.0, theme::TRAIL_DEEP);
                    } else if resp.hovered() {
                        p.rect_filled(rect, 6.0, theme::CARD);
                    }
                    p.rect_filled(Rect::from_min_max(pos2(rect.left() + 1.0, rect.top() + 8.0), pos2(rect.left() + 4.0, rect.bottom() - 8.0)), 1.5, if rule.on { color } else { theme::LINE });
                }
                if toggle(ui, Rect::from_min_size(pos2(rect.left() + 12.0, rect.top() + 8.0), vec2(24.0, 13.0)), egui::Id::unique(("lab_on", i)), rule.on, color) {
                    flip = Some(i);
                }
                let p = ui.painter().with_clip_rect(rect);
                // what it found in the last fire, when it is still the rule that was fired
                let found = app.lab.fired.as_ref().and_then(|f| f.rules.iter().position(|r| r.id == rule.id).map(|at| (f.counts[at], f.rules[at] == *rule)));
                let mut right = rect.right() - 10.0;
                if let Some((n, same)) = found {
                    let g = p.text(pos2(right, rect.top() + 14.0), Align2::RIGHT_CENTER, super::rites::thousands(n as u64), theme::mono(11.5), if n == 0 { theme::FAINT } else if same { color } else { theme::DIM });
                    right = g.left() - 8.0;
                }
                let room = ((right - (rect.left() + 44.0)) / 7.3).max(6.0) as usize;
                p.text(pos2(rect.left() + 44.0, rect.top() + 14.0), Align2::LEFT_CENTER, short(&rule.id, room), theme::mono(12.0), if rule.on { theme::WOOL } else { theme::FAINT });
                p.text(pos2(rect.left() + 12.0, rect.top() + 31.0), Align2::LEFT_CENTER, short(&rule.title, 46), theme::sans(11.0), if rule.on { theme::DIM } else { theme::FAINT });
                #[cfg(test)]
                drawn.push((pos2(rect.left() + 120.0, rect.center().y), Chosen::Mine(i)));
                if resp.clicked() {
                    app.lab.chosen = Chosen::Mine(i);
                }
            }
            if let Some(i) = flip {
                app.lab.rules[i].on = !app.lab.rules[i].on;
                app.lab.touched(time);
            }
            ui.add_space(12.0);
            ui.label(caption(&format!("FROM THE ENGINE'S HUNT \u{b7} {}", app.lab.engine.len())));
            if app.lab.engine.is_empty() {
                ui.add(egui::Label::new(egui::RichText::new("No row of this timeline carries a rule of the engine: it was read without the hunt, or the hunt flagged nothing.").font(theme::sans(11.5)).color(theme::FAINT)).wrap());
            }
            ui.add_space(2.0);
            for i in 0..app.lab.engine.len() {
                let (rect, resp) = ui.allocate_exact_size(vec2(full, 42.0), Sense::click());
                let rule = &app.lab.engine[i];
                let chosen = app.lab.chosen == Chosen::Engine(i);
                let color = level_color(rule.level);
                let p = ui.painter().with_clip_rect(rect);
                if chosen {
                    p.rect_filled(rect, 6.0, theme::TRAIL_DEEP);
                } else if resp.hovered() {
                    p.rect_filled(rect, 6.0, theme::CARD);
                }
                p.rect_filled(Rect::from_min_max(pos2(rect.left() + 1.0, rect.top() + 8.0), pos2(rect.left() + 4.0, rect.bottom() - 8.0)), 1.5, color);
                let g = p.text(pos2(rect.right() - 10.0, rect.top() + 14.0), Align2::RIGHT_CENTER, super::rites::thousands(rule.rows.len() as u64), theme::mono(11.5), color);
                let room = ((g.left() - 8.0 - (rect.left() + 12.0)) / 7.3).max(6.0) as usize;
                p.text(pos2(rect.left() + 12.0, rect.top() + 14.0), Align2::LEFT_CENTER, short(&rule.id, room), theme::mono(12.0), theme::WOOL);
                p.text(pos2(rect.left() + 12.0, rect.top() + 31.0), Align2::LEFT_CENTER, format!("{} \u{b7} {}", rule.level.word(), if rule.mitre.is_empty() { "no technique" } else { &rule.mitre }), theme::sans(11.0), theme::DIM);
                #[cfg(test)]
                drawn.push((rect.center(), Chosen::Engine(i)));
                if resp.clicked() {
                    app.lab.chosen = Chosen::Engine(i);
                }
            }
        });
        #[cfg(test)]
        {
            app.lab.rule_at = drawn;
        }
    });
}

/// The room the Fire button takes at the right of the band, with the air around it.
const FIRE_ROOM: f32 = 206.0;
/// The least the time of a row that fired takes: read to the second at any width.
const HIT_TIME_W: f32 = 166.0;

/// The widths of the columns of what fired (time, host, process, creator, command, rule)
/// over `full` points: the time whole, the rest by their shares of what is left.
pub fn hit_columns(full: f32) -> [f32; 6] {
    let shares = [0.2f32, 0.1, 0.14, 0.11, 0.27, 0.18];
    let time = (shares[0] * full).max(HIT_TIME_W).min(full);
    let rest: f32 = shares[1..].iter().sum();
    let mut out = [time; 6];
    for k in 1..6 {
        out[k] = shares[k] / rest * (full - time);
    }
    out
}

/// What the view is, the button, and what the last fire found over time.
fn band(app: &mut App, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
    let glow = app.lab.glow(app.time);
    let mut button = Rect::NOTHING;
    let framed = egui::Frame::new().fill(theme::mix(theme::INK_DEEP, theme::EMBER, 0.10 * glow)).stroke(Stroke::new(1.0 + glow, theme::mix(theme::LINE_SOFT, theme::EMBER, glow))).corner_radius(10).inner_margin(egui::Margin::symmetric(14, 12)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        let on = app.lab.rules.iter().filter(|r| r.on).count();
        let busy = app.lab.firing.is_some();
        let scope = match app.host.and_then(|h| app.t.hosts.get(h)) {
            Some(h) => format!("{} rows of {}", super::rites::thousands(h.rows as u64), short(&h.name, 30)),
            None => format!("{} rows of every host", super::rites::thousands(app.t.rows.len() as u64)),
        };
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                // the button stands at the right: the words wrap before it, not under it
                ui.set_max_width((ui.available_width() - FIRE_ROOM).max(180.0));
                ui.label(caption("THREAT HUNT"));
                ui.label(egui::RichText::new("Write a rule, fire it, see what it catches").font(theme::strong(19.0)).color(theme::WOOL));
                let said = match (&app.lab.fired, busy) {
                    (_, true) => format!("Firing {} rule{} over {}...", on, if on == 1 { "" } else { "s" }, scope),
                    (Some(f), _) => {
                        let fired = f.counts.iter().filter(|&&n| n > 0).count();
                        let over = f.host.as_deref().map_or("every host".to_string(), |h| short(h, 30));
                        format!("{} row{} caught by {} of {} rules, over {} rows of {} in {}.{}", super::rites::thousands(f.rows.len() as u64), if f.rows.len() == 1 { "" } else { "s" }, fired, f.rules.iter().filter(|r| r.on).count(), super::rites::thousands(f.scanned as u64), over, if f.seconds < 0.001 { "under a millisecond".to_string() } else if f.seconds < 1.0 { format!("{:.0} ms", f.seconds * 1000.0) } else { format!("{:.1} s", f.seconds) }, if app.lab.changed { " The rules have changed since: fire again." } else { "" })
                    }
                    (None, _) => format!("{} rule{} on, ready to fire over {}. Nothing here changes the timeline or the evidence.", on, if on == 1 { "" } else { "s" }, scope),
                };
                ui.add(egui::Label::new(egui::RichText::new(said).color(if app.lab.changed && app.lab.fired.is_some() { theme::BROOM } else { theme::mix(theme::DIM, theme::WOOL, glow) })).wrap());
                // which fire this was, and whether it caught anything the one before had not
                if let (Some(f), false) = (&app.lab.fired, busy) {
                    let n = (f.rows.len() as f32 * fx::ease(((1.0 - glow) * 1.6).min(1.0))).round() as u64;
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 7.0;
                        ui.label(egui::RichText::new(super::rites::thousands(n)).font(theme::strong(30.0)).color(theme::mix(theme::EMBER, theme::WOOL, glow)));
                        ui.vertical(|ui| {
                            ui.add_space(5.0);
                            ui.label(caption(&format!("CAUGHT \u{b7} FIRE No. {}", app.lab.fires)));
                            let (word, color) = if app.lab.changed {
                                ("The rules have changed since: fire again.", theme::BROOM)
                            } else if app.lab.fires > 1 && app.lab.same {
                                ("The same as the fire before: no rule has changed. Change one and fire again.", theme::DIM)
                            } else if app.lab.fires > 1 {
                                ("Not what the fire before caught: the list below is the new one.", theme::TRAIL)
                            } else {
                                ("Listed below, rule by rule and row by row.", theme::DIM)
                            };
                            ui.label(egui::RichText::new(word).font(theme::sans(12.0)).color(color));
                        });
                    });
                }
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let text = if busy { "Firing...".to_string() } else { format!("Fire {} rule{}", on, if on == 1 { "" } else { "s" }) };
                let resp = fire_button(ui, &text, busy, on > 0 && !busy, app.time, app.motion, glow);
                button = resp.rect;
                let resp = resp.on_hover_text("Holds every rule that is on against every row, and lists what each one catches (F)");
                #[cfg(test)]
                {
                    app.lab.fire_at = Some(resp.rect.center());
                }
                if resp.clicked() && on > 0 && !busy {
                    actions.push(Action::Fire);
                }
            });
        });
        // where in time the last fire caught something
        // (over the time of what it caught, not of the whole timeline: one old row would
        // put everything at one end)
        let times = app.lab.fired.as_ref().map(|f| f.hits.iter().map(|h| app.t.rows[h.row].secs).filter(|s| s.is_finite()).fold((f64::INFINITY, f64::NEG_INFINITY), |(a, b), s| (a.min(s), b.max(s))));
        if let (Some(f), Some((first, last))) = (&app.lab.fired, times.filter(|(a, b)| b > a)) {
            let pad = (last - first) * 0.02;
            let (from, to) = (first - pad, last + pad);
            {
                ui.add_space(8.0);
                let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), 26.0), Sense::click());
                let p = ui.painter().with_clip_rect(rect);
                p.line_segment([pos2(rect.left(), rect.bottom() - 9.5), pos2(rect.right(), rect.bottom() - 9.5)], Stroke::new(1.0, theme::LINE));
                let x_of = |s: f64| rect.left() + ((s - from) / (to - from)) as f32 * rect.width();
                // the weakest first, so the strongest is drawn over them
                for level in Level::ALL {
                    for h in f.hits.iter().filter(|h| f.rules[h.rule].level == level) {
                        let s = app.t.rows[h.row].secs;
                        if s.is_finite() {
                            let at = pos2(x_of(s), rect.bottom() - 9.5);
                            fx::diamond(&p, at, if level == Level::High { 4.5 } else { 3.5 }, tint(level_color(level), 0.9));
                        }
                    }
                }
                p.text(rect.left_top(), Align2::LEFT_TOP, data::clock(first, true), theme::mono(9.5), theme::FAINT);
                p.text(rect.right_top(), Align2::RIGHT_TOP, data::clock(last, true), theme::mono(9.5), theme::FAINT);
                // a click goes to the hit nearest to it
                if let (true, Some(q)) = (resp.clicked(), resp.interact_pointer_pos()) {
                    if let Some(h) = f.hits.iter().filter(|h| app.t.rows[h.row].secs.is_finite()).min_by(|a, b| (x_of(app.t.rows[a.row].secs) - q.x).abs().total_cmp(&(x_of(app.t.rows[b.row].secs) - q.x).abs())) {
                        actions.push(Action::Select(h.row));
                    }
                }
                resp.on_hover_text("What the last fire caught, from the first hit to the last. A click selects the nearest");
            }
        }
        if let Some(trouble) = &app.lab.trouble {
            ui.add(egui::Label::new(egui::RichText::new(trouble).color(theme::HEATHER)).wrap());
        }
    });
    // the answer to a fire: a wave from the button across the band
    if glow > 0.0 {
        let rect = framed.response.rect;
        let p = ui.painter().with_clip_rect(rect);
        let gone = fx::ease(1.0 - glow);
        for (lag, width) in [(0.0, 3.0), (0.12, 1.5)] {
            let r = ((gone - lag).max(0.0)) * rect.width() * 1.05;
            if r > 0.0 {
                p.circle_stroke(button.center(), r, Stroke::new(width, tint(theme::EMBER, glow * 0.9)));
            }
        }
        fx::glow_disc(&p, button.center(), 40.0 + 120.0 * gone, tint(theme::EMBER, 0.35 * glow));
    }
}

/// How the view works, for who opens it the first time.
/// What the last fire caught, rule by rule, the one that caught the most first: a bar each,
/// and a click on one is that rule opened.
fn board(app: &mut App, ui: &mut egui::Ui) {
    let Some(f) = &app.lab.fired else { return };
    let mut ranked: Vec<(usize, usize)> = f.counts.iter().copied().enumerate().filter(|(_, n)| *n > 0).collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let most = ranked.first().map(|r| r.1).unwrap_or(1) as f32;
    let quiet = f.counts.iter().filter(|n| **n == 0).count();
    ui.label(caption("WHAT CAUGHT THE MOST"));
    ui.add_space(4.0);
    let mut chosen = None;
    let full = ui.available_width() - 10.0;
    for (ix, n) in &ranked {
        let rule = &f.rules[*ix];
        let hue = level_color(rule.level);
        let (rect, resp) = ui.allocate_exact_size(vec2(full, 30.0), Sense::click());
        let p = ui.painter().with_clip_rect(rect);
        let lit = resp.hovered();
        if lit {
            p.rect_filled(rect, 6.0, theme::CARD);
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }
        let name_w = 236.0;
        super::timeline::cell_text(&p, pos2(rect.left() + 8.0, rect.center().y), name_w - 12.0, &rule.id, if lit { theme::WOOL } else { hue });
        // the bar, as long as its share of the one that caught the most
        let room = (rect.width() - name_w - 300.0).max(60.0);
        let bar = Rect::from_min_size(pos2(rect.left() + name_w, rect.center().y - 5.0), vec2((room * (*n as f32 / most)).max(4.0), 10.0));
        p.rect_filled(Rect::from_min_size(bar.min, vec2(room, 10.0)), 5.0, theme::mix(theme::INK, theme::LINE_SOFT, 0.6));
        p.rect_filled(bar, 5.0, hue);
        p.text(pos2(rect.left() + name_w + room + 10.0, rect.center().y), Align2::LEFT_CENTER, super::rites::thousands(*n as u64), theme::mono(12.5), theme::WOOL);
        super::timeline::cell_text(&p, pos2(rect.left() + name_w + room + 54.0, rect.center().y), rect.right() - (rect.left() + name_w + room + 54.0) - 6.0, &rule.title, theme::DIM);
        // the rule as it is now, when it is still there
        if resp.on_hover_text(format!("{}\n\n{}", rule.sentence(), rule.why)).clicked() {
            chosen = app.lab.rules.iter().position(|r| r.id == rule.id);
        }
    }
    if quiet > 0 {
        ui.add_space(4.0);
        ui.colored_label(theme::FAINT, format!("{} rule{} caught nothing here: that is an answer too. A rule that never fires on a clean host and fires on this one is the kind worth keeping.", quiet, if quiet == 1 { "" } else { "s" }));
    }
    if let Some(i) = chosen {
        app.lab.chosen = Chosen::Mine(i);
    }
}

fn how(app: &mut App, ui: &mut egui::Ui) {
    ui.label(caption("HOW IT WORKS"));
    ui.add_space(2.0);
    let steps = [
        ("1", "Read a rule", "Each rule at the left is a sentence: \"it fires on a row when its creator is winword.exe and the process is cmd.exe\". Click one to read what it looks for and why that matters."),
        ("2", "Change it", "Add a program to a list, tighten it with another condition, raise or lower its level, or write a new one. What it would catch on this timeline is counted as you type."),
        ("3", "Fire", "Every rule that is on is held against every row. What each one catches is listed below: click a row to read it at the right, and go from there to the timeline or to its process tree."),
    ];
    ui.horizontal_top(|ui| {
        let w = ((ui.available_width() - 24.0) / 3.0).max(180.0);
        for (n, title, what) in steps {
            egui::Frame::new().fill(theme::PANEL).stroke(Stroke::new(1.0, theme::LINE_SOFT)).corner_radius(10).inner_margin(egui::Margin::symmetric(14, 12)).show(ui, |ui| {
                ui.set_width(w - 28.0);
                ui.vertical(|ui| {
                    ui.horizontal(|ui| {
                        ui.label(egui::RichText::new(n).font(theme::mono(26.0)).color(theme::EMBER));
                        ui.label(egui::RichText::new(title).font(theme::strong(16.0)).color(theme::WOOL));
                    });
                    ui.add(egui::Label::new(egui::RichText::new(what).color(theme::DIM)).wrap());
                });
            });
        }
    });
    ui.add_space(8.0);
    let kept = match &app.lab.file {
        Some(_) => "Your rules are kept with the settings of your account and come back with every case (the pointer here says where).",
        None => "Your rules are not being kept: they last as long as this window.",
    };
    let said = ui.add(egui::Label::new(egui::RichText::new(format!("{} The rules of the engine (below yours, at the left) are another thing: they judged the evidence while it was read and wrote their word into the timeline; to run them again, Hunt in the header.", kept)).font(theme::sans(12.0)).color(theme::FAINT)).wrap());
    if let Some(f) = &app.lab.file {
        said.on_hover_text(f.display().to_string());
    }
    ui.add_space(6.0);
    ui.horizontal(|ui| {
        if ui.button("Bring back the rules the window comes with").on_hover_text("Adds the ones that are missing and puts the ones you changed back as they came. Rules of your own stay").clicked() {
            for starter in rules::starters() {
                match app.lab.rules.iter_mut().find(|r| r.id == starter.id) {
                    Some(mine) => *mine = starter,
                    None => app.lab.rules.push(starter),
                }
            }
            app.lab.touched(app.time);
        }
    });
}

/// How a table of who starts what is read: its three signs, each with what it says.
fn signs(ui: &mut egui::Ui, color: Color32) {
    ui.add_space(6.0);
    let facts = [
        ("<", "svchost.exe < services.exe", "Only these start it.", "A svchost.exe started by anything else fires."),
        (">", "lsass.exe > werfault.exe", "It starts only these.", "Anything else lsass.exe starts fires."),
        ("!", "winword.exe ! cmd.exe", "It never starts these.", "Word starting a shell fires."),
    ];
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 10.0;
        let w = ((ui.available_width() - 30.0) / 3.0).max(170.0);
        for (sign, example, what, so) in facts {
            egui::Frame::new().fill(theme::PANEL).stroke(Stroke::new(1.0, theme::LINE_SOFT)).corner_radius(8).inner_margin(egui::Margin::symmetric(12, 9)).show(ui, |ui| {
                ui.set_width(w - 24.0);
                ui.vertical(|ui| {
                    ui.horizontal(|ui| {
                        ui.label(egui::RichText::new(sign).font(theme::mono(22.0)).color(color));
                        ui.label(egui::RichText::new(what).font(theme::strong(13.0)).color(theme::WOOL));
                    });
                    ui.label(egui::RichText::new(example).font(theme::mono(11.5)).color(theme::mix(color, theme::WOOL, 0.5)));
                    ui.add(egui::Label::new(egui::RichText::new(so).font(theme::sans(11.5)).color(theme::DIM)).wrap());
                });
            });
        }
    });
    ui.add_space(2.0);
    ui.add(egui::Label::new(egui::RichText::new("A line that begins with # is a note. Only rows that are the start of a process are asked (Security 4688, Sysmon 1, auditd); one that names no creator breaks nothing, and neither does a process started by one of its own name.").font(theme::sans(11.5)).color(theme::FAINT)).wrap());
}

/// A rule of parent and child, drawn: who starts, an arrow, what is started.
fn family(ui: &mut egui::Ui, rule: &Rule, color: Color32) {
    // what a side asks, in a few lines: its conditions on those fields
    let side = |fields: &[Field]| -> Vec<(String, bool)> {
        let mut lines = Vec::new();
        for c in rule.conds.iter().filter(|c| fields.contains(&c.field)) {
            let values = c.values();
            if values.is_empty() {
                continue;
            }
            let lead = match c.op {
                Op::Is => "",
                Op::IsNot => "anything but ",
                Op::Contains => "holds ",
                Op::ContainsNot => "without ",
                Op::StartsWith => "starts with ",
                Op::EndsWith => "ends with ",
                Op::Matches => "like ",
            };
            for (n, v) in values.iter().take(3).enumerate() {
                lines.push((if n == 0 { format!("{}{}", lead, v) } else { v.clone() }, c.op.none()));
            }
            if values.len() > 3 {
                lines.push((format!("+ {} more", values.len() - 3), c.op.none()));
            }
        }
        lines
    };
    let above = rule.conds.iter().any(|c| c.field == Field::Ancestor) && !rule.conds.iter().any(|c| c.field == Field::Creator);
    let parent = side(&[Field::Creator, Field::Ancestor]);
    let mut child = side(&[Field::Process, Field::Path]);
    if child.is_empty() {
        child.push(("any process".to_string(), false));
    }
    let lines = parent.len().max(child.len()).max(1) as f32;
    let height = 34.0 + lines * 16.0;
    ui.add_space(6.0);
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), height), Sense::hover());
    let p = ui.painter().with_clip_rect(rect);
    let box_w = ((rect.width() - 150.0) * 0.5).clamp(120.0, 300.0);
    let left = Rect::from_min_size(rect.left_top(), vec2(box_w, height));
    let right = Rect::from_min_size(pos2(left.right() + 150.0, rect.top()), vec2(box_w, height));
    let draw = |at: Rect, name: &str, lines: &[(String, bool)], edge: Color32| {
        p.rect_filled(at, 8.0, theme::PANEL);
        p.rect_stroke(at, 8.0, Stroke::new(1.2, edge), egui::StrokeKind::Inside);
        p.text(pos2(at.left() + 12.0, at.top() + 14.0), Align2::LEFT_CENTER, name, theme::strong(10.0), theme::FAINT);
        for (n, (text, not)) in lines.iter().enumerate() {
            super::timeline::cell_text(&p, pos2(at.left() + 12.0, at.top() + 34.0 + n as f32 * 16.0), at.width() - 24.0, text, if *not { theme::HEATHER } else { theme::WOOL });
        }
    };
    draw(left, if above { "A PROCESS ABOVE IT" } else { "THE CREATOR" }, &parent, theme::LINE);
    draw(right, "THE PROCESS IT STARTS", &child, tint(color, 0.8));
    // the arrow between them, and what it means
    let y = rect.center().y;
    let (a, b) = (pos2(left.right() + 10.0, y), pos2(right.left() - 10.0, y));
    if above {
        // not its creator for sure: somewhere up the line
        let mut x = a.x;
        while x < b.x - 8.0 {
            p.line_segment([pos2(x, y), pos2((x + 6.0).min(b.x - 8.0), y)], Stroke::new(2.0, color));
            x += 11.0;
        }
    } else {
        p.line_segment([a, pos2(b.x - 6.0, y)], Stroke::new(2.0, color));
    }
    p.add(egui::Shape::convex_polygon(vec![b, pos2(b.x - 10.0, y - 6.0), pos2(b.x - 10.0, y + 6.0)], color, Stroke::NONE));
    p.text(pos2((a.x + b.x) * 0.5, y - 12.0), Align2::CENTER_CENTER, if above { "somewhere above" } else { "starts" }, theme::sans(11.0), theme::DIM);
}

/// A rule of the engine: what it is, and that it is not to be changed here.
fn engine_card(app: &mut App, ui: &mut egui::Ui, i: usize) {
    let Some(rule) = app.lab.engine.get(i) else { return };
    let color = level_color(rule.level);
    ui.label(caption("A RULE OF THE ENGINE"));
    ui.horizontal(|ui| {
        ui.label(egui::RichText::new(&rule.id).font(theme::mono(20.0)).color(theme::WOOL));
        ui.label(egui::RichText::new(rule.level.word().to_uppercase()).font(theme::strong(11.0)).color(color).extra_letter_spacing(0.9));
        if !rule.mitre.is_empty() {
            ui.label(egui::RichText::new(&rule.mitre).font(theme::mono(12.0)).color(theme::DIM));
        }
    });
    egui::Frame::new().fill(tint(color, 0.08)).stroke(Stroke::new(1.0, tint(color, 0.6))).corner_radius(8).inner_margin(egui::Margin::symmetric(12, 10)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.add(egui::Label::new(egui::RichText::new(format!("What it said of the first row it flagged: {}.", rule.title)).font(theme::sans(13.5)).color(theme::WOOL)).wrap());
    });
    ui.add_space(4.0);
    ui.add(egui::Label::new(egui::RichText::new(format!("It flagged {} row{} of this timeline, listed below. The rules of the engine look at more than the rows keep (the PID of the creator, the integrity level, what the clean reference hosts run), judge the evidence while it is read and write their word into the timeline: they are not edited here. To write one like it that you can change, start a rule of your own with the same programs.", rule.rows.len(), if rule.rows.len() == 1 { "" } else { "s" })).color(theme::DIM)).wrap());
}

/// A rule of the analyst's, to read and to change.
fn editor(app: &mut App, ui: &mut egui::Ui, i: usize) {
    let time = app.time;
    let before = app.lab.rules[i].clone();
    let mut remove = false;
    let mut copy = false;
    {
        let rule = &mut app.lab.rules[i];
        let color = level_color(rule.level);
        ui.horizontal(|ui| {
            ui.add(egui::TextEdit::singleline(&mut rule.id).font(theme::mono(15.0)).desired_width(250.0).hint_text("ITS-NAME")).on_hover_text("The short name of the rule");
            // the level, as three words: the one it has is lit in its colour
            for level in Level::ALL {
                let on = rule.level == level;
                let c = level_color(level);
                let text = egui::RichText::new(level.word()).font(theme::strong(12.0)).color(if on { theme::INK_DEEP } else { c });
                if ui.add(egui::Button::new(text).fill(if on { c } else { theme::INK }).stroke(Stroke::new(1.0, tint(c, 0.7))).corner_radius(13)).on_hover_text("How much a hit of this rule should weigh on who reads it").clicked() {
                    rule.level = level;
                }
            }
            ui.add(egui::TextEdit::singleline(&mut rule.mitre).font(theme::mono(12.0)).desired_width(96.0).hint_text("T1059.001")).on_hover_text("The ATT&CK technique it speaks of, if any");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.add(egui::Button::new(egui::RichText::new("Delete").color(theme::HEATHER)).frame(false)).on_hover_text("Removes this rule").clicked() {
                    remove = true;
                }
                if ui.add(egui::Button::new(egui::RichText::new("Duplicate").color(theme::DIM)).frame(false)).on_hover_text("A copy to change, with this one left as it is").clicked() {
                    copy = true;
                }
            });
        });
        ui.add(egui::TextEdit::singleline(&mut rule.title).font(theme::strong(16.0)).desired_width(f32::INFINITY).hint_text("What it looks for, in a few words"));
        // the rule, said
        egui::Frame::new().fill(tint(color, 0.07)).stroke(Stroke::new(1.0, tint(color, 0.55))).corner_radius(8).inner_margin(egui::Margin::symmetric(12, 10)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.add(egui::Label::new(egui::RichText::new(rule.sentence()).font(theme::sans(14.0)).color(theme::WOOL)).wrap());
        });
        if rule.table() {
            signs(ui, color);
        } else if rule.kin() {
            family(ui, rule, color);
        }
        ui.add_space(4.0);
        ui.label(caption("IT FIRES WHEN ALL OF THESE HOLD"));
        let mut gone: Option<usize> = None;
        for (k, cond) in rule.conds.iter_mut().enumerate() {
            if cond.field == Field::Family {
                // a table: a line a fact, in a box of its own
                ui.horizontal(|ui| {
                    egui::ComboBox::from_id_salt(("lab_field", i, k)).selected_text(egui::RichText::new(cond.field.word()).font(theme::mono(12.0))).width(104.0).show_ui(ui, |ui| {
                        for f in Field::ALL {
                            ui.selectable_value(&mut cond.field, f, f.word()).on_hover_text(f.meaning());
                        }
                    });
                    let t = rules::Table::of(&cond.text);
                    ui.colored_label(theme::DIM, format!("{} who may start it  \u{b7}  {} what it may start  \u{b7}  {} never", t.expected.len(), t.allowed.len(), t.never.len()));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.add(egui::Button::new(egui::RichText::new("\u{d7}").font(theme::sans(15.0)).color(theme::FAINT)).frame(false)).on_hover_text("Removes this table").clicked() {
                            gone = Some(k);
                        }
                    });
                });
                egui::ScrollArea::vertical().id_salt(("lab_table", i, k)).max_height(230.0).show(ui, |ui| {
                    ui.add(egui::TextEdit::multiline(&mut cond.text).font(theme::mono(12.0)).desired_width(f32::INFINITY).desired_rows(8).hint_text("svchost.exe < services.exe\nlsass.exe > werfault.exe\nwinword.exe, excel.exe ! cmd.exe, powershell.exe"));
                });
                continue;
            }
            ui.horizontal(|ui| {
                egui::ComboBox::from_id_salt(("lab_field", i, k)).selected_text(egui::RichText::new(cond.field.word()).font(theme::mono(12.0))).width(104.0).show_ui(ui, |ui| {
                    for f in Field::ALL {
                        ui.selectable_value(&mut cond.field, f, f.word()).on_hover_text(f.meaning());
                    }
                });
                egui::ComboBox::from_id_salt(("lab_op", i, k)).selected_text(cond.op.word()).width(126.0).show_ui(ui, |ui| {
                    for o in Op::ALL {
                        ui.selectable_value(&mut cond.op, o, o.word());
                    }
                });
                if ui.add(egui::Button::new(egui::RichText::new("\u{d7}").font(theme::sans(15.0)).color(theme::FAINT)).frame(false)).on_hover_text("Removes this condition").clicked() {
                    gone = Some(k);
                }
                let hint = if cond.op == Op::Matches { "a regular expression, whatever the case" } else { "one or more, with commas between them: any will do" };
                ui.add(egui::TextEdit::singleline(&mut cond.text).font(theme::mono(12.0)).desired_width(f32::INFINITY).hint_text(hint));
            });
        }
        if let Some(k) = gone {
            rule.conds.remove(k);
        }
        if ui.add(egui::Button::new(egui::RichText::new("+ Add a condition").font(theme::strong(12.0)).color(theme::TRAIL)).frame(false)).clicked() {
            rule.conds.push(Cond::new(Field::Command, Op::Contains, ""));
        }
        ui.add_space(4.0);
        ui.label(caption("WHY IT MATTERS, AND WHAT ELSE IT MAY BE"));
        ui.add(egui::TextEdit::multiline(&mut rule.why).desired_rows(2).desired_width(f32::INFINITY).hint_text("What a hit means, and the innocent things that look the same"));
    }
    if app.lab.rules[i] != before {
        app.lab.touched(time);
    }
    // what it would catch now, as it is written
    let rule = app.lab.rules[i].clone();
    let said = match rules::problem(&rule) {
        Some(problem) => (format!("It cannot be fired as it is: {}.", problem), theme::HEATHER),
        None if app.t.rows.len() > LIVE_ROWS => ("On a timeline this long it is not tried as you type: press Fire.".to_string(), theme::FAINT),
        None => {
            let host = app.host;
            if !app.lab.trial.as_ref().is_some_and(|(r, h, _)| *r == rule && *h == host) {
                let mut alone = rule.clone();
                alone.on = true;
                let n = rules::fire(std::slice::from_ref(&alone), &app.t, host).len();
                app.lab.trial = Some((rule.clone(), host, n));
            }
            let n = app.lab.trial.as_ref().map_or(0, |t| t.2);
            (format!("As it is written it catches {} row{} here{}.", super::rites::thousands(n as u64), if n == 1 { "" } else { "s" }, if rule.on { "" } else { " (it is off: it will not be fired)" }), if n > 0 { level_color(rule.level) } else { theme::DIM })
        }
    };
    ui.add_space(2.0);
    ui.label(egui::RichText::new(said.0).font(theme::strong(12.5)).color(said.1));
    if remove {
        app.lab.rules.remove(i);
        app.lab.chosen = Chosen::All;
        app.lab.touched(time);
    } else if copy {
        let mut twin = app.lab.rules[i].clone();
        twin.id = format!("{}-COPY", twin.id);
        app.lab.rules.insert(i + 1, twin);
        app.lab.chosen = Chosen::Mine(i + 1);
        app.lab.touched(time);
    }
}

fn agent_menu(response: &egui::Response, rows: &[usize], actions: &mut Vec<Action>) {
    if rows.is_empty() { return; }
    response.context_menu(|ui| {
        if ui.button(format!("{} event(s) → agentc00pr", rows.len())).clicked() {
            actions.push(Action::Agent(rows.to_vec()));
            ui.close();
        }
    });
}

/// What fired, as rows: all of it, or what the rule chosen caught.
fn results(app: &mut App, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
    const LINE: f32 = 26.0;
    // (row, the rule of it to name, its level)
    let mut lines: Vec<(usize, String, Level)> = Vec::new();
    let title;
    match app.lab.chosen {
        Chosen::Engine(i) => {
            let Some(rule) = app.lab.engine.get(i) else { return };
            title = format!("FLAGGED BY {} WHEN THE EVIDENCE WAS READ", rule.id);
            lines = rule.rows.iter().map(|&row| (row, rule.id.clone(), rule.level)).collect();
        }
        chosen => {
            let Some(f) = &app.lab.fired else {
                ui.label(caption("WHAT FIRED"));
                let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), ui.available_height().max(60.0)), Sense::hover());
                let p = ui.painter();
                p.rect_stroke(rect, 10.0, Stroke::new(1.0, theme::LINE_SOFT), egui::StrokeKind::Inside);
                p.text(rect.center() - vec2(0.0, 10.0), Align2::CENTER_CENTER, if app.lab.firing.is_some() { "Firing..." } else { "Nothing has been fired yet" }, theme::strong(15.0), theme::WOOL);
                p.text(rect.center() + vec2(0.0, 12.0), Align2::CENTER_CENTER, "Press Fire: what each rule catches is listed here.", theme::sans(12.5), theme::DIM);
                return;
            };
            let only = match chosen {
                Chosen::Mine(i) => app.lab.rules.get(i).and_then(|r| f.rules.iter().position(|x| x.id == r.id)).map(Some).unwrap_or(Some(usize::MAX)),
                _ => None,
            };
            title = match (chosen, only) {
                (Chosen::Mine(i), _) => format!("WHAT {} CAUGHT", app.lab.rules.get(i).map_or("", |r| r.id.as_str())),
                _ => "WHAT FIRED".to_string(),
            };
            for h in f.hits.iter().filter(|h| only.is_none_or(|o| o == h.rule)) {
                let rule = &f.rules[h.rule];
                lines.push((h.row, rule.id.clone(), rule.level));
            }
        }
    }
    ui.horizontal(|ui| {
        ui.label(caption(&title));
        ui.colored_label(theme::DIM, format!("{} row{}", super::rites::thousands(lines.len() as u64), if lines.len() == 1 { "" } else { "s" }));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if !lines.is_empty() && ui.button("agentc00pr").on_hover_text("Open the distinct events matched by these rules").clicked() {
                actions.push(Action::Agent(lines.iter().map(|line| line.0).collect()));
            }
            if !lines.is_empty() && ui.button("These rows in the timeline").on_hover_text("The timeline, narrowed to these rows").clicked() {
                let mut rows: Vec<usize> = lines.iter().map(|l| l.0).collect();
                rows.sort_unstable();
                rows.dedup();
                let said = match app.lab.chosen {
                    Chosen::All => "caught by your rules".to_string(),
                    _ => format!("caught by {}", lines[0].1),
                };
                actions.push(Action::Only(Some(data::Only { said, rows: Arc::new(rows) })));
                actions.push(Action::View(super::View::Timeline));
            }
            if ui.available_width() > 330.0 {
                ui.colored_label(theme::FAINT, "click: read it at the right  \u{b7}  double click: in the timeline");
            }
        });
    });
    if lines.is_empty() {
        ui.add_space(6.0);
        ui.colored_label(theme::DIM, match app.lab.chosen {
            Chosen::Mine(_) => "This rule caught nothing in the last fire (or was not in it: fire again).",
            _ => "No rule caught anything.",
        });
        return;
    }
    let t = app.t.clone();
    let selected = app.selected;
    let full = ui.available_width() - 10.0;
    // time, host, process, creator, command, rule
    let widths = hit_columns(full - 12.0);
    #[cfg(test)]
    let mut drawn: Vec<(egui::Pos2, usize)> = Vec::new();
    ui.spacing_mut().item_spacing.y = 0.0;
    egui::ScrollArea::vertical().id_salt("lab_hits").auto_shrink([false, false]).show_rows(ui, LINE, lines.len(), |ui, range| {
        for i in range {
            let (row_ix, rule, level) = &lines[i];
            let r = &t.rows[*row_ix];
            // of a rule that holds a table, the line of it the row breaks (worked out for
            // the lines in sight alone)
            let why = app.lab.fired.as_ref().and_then(|f| f.rules.iter().find(|x| x.id == *rule)).filter(|x| x.table()).and_then(|x| rules::reason(x, r));
            let rule = &why.clone().unwrap_or_else(|| rule.clone());
            let (rect, resp) = ui.allocate_exact_size(vec2(full, LINE), Sense::click());
            let resp = match &why {
                Some(w) => resp.on_hover_text(w),
                None => resp,
            };
            let p = ui.painter().with_clip_rect(rect);
            let color = level_color(*level);
            if selected == Some(*row_ix) {
                p.rect_filled(rect, 0.0, theme::TRAIL_DEEP);
            } else if resp.hovered() {
                p.rect_filled(rect, 0.0, theme::PANEL);
            }
            p.rect_filled(Rect::from_min_size(rect.left_top(), vec2(3.0, LINE)), 0.0, color);
            p.line_segment([rect.left_bottom(), rect.right_bottom()], Stroke::new(1.0, tint(theme::LINE_SOFT, 0.7)));
            let mid = rect.center().y;
            let mut x = rect.left() + 12.0;
            let time: String = r.ts.replace('T', " ").trim_end_matches('Z').chars().take(19).collect();
            let texts: [(String, Color32); 6] = [(time, theme::WOOL), (r.host.to_string(), theme::DIM), (r.name().to_string(), color), (super::timeline::data_name(&r.parent).to_string(), theme::DIM), (short(&r.cmd, 300).replace(['\n', '\r'], " "), theme::mix(theme::WOOL, theme::DIM, 0.25)), (rule.clone(), color)];
            for ((text, c), w) in texts.iter().zip(widths) {
                super::timeline::cell_text(&p, pos2(x, mid), w - 12.0, text, *c);
                x += w;
            }
            #[cfg(test)]
            drawn.push((rect.center(), *row_ix));
            agent_menu(&resp, &[*row_ix], actions);
            if resp.double_clicked() {
                actions.push(Action::ShowInTimeline(*row_ix));
            } else if resp.clicked() {
                actions.push(Action::Select(*row_ix));
            }
        }
    });
    #[cfg(test)]
    {
        app.lab.hit_at = drawn;
    }
}
