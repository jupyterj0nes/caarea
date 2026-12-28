//! The hunt view: the rules of the analyst's own, each to read as a sentence, to change and
//! to fire over the rows that are open, with what fired listed at once; and beside them the
//! rules of the engine that flagged rows when the evidence was read.

mod builder;
mod guide;
mod lineage;
mod signal;
pub(super) mod plan;
pub mod statistics;
use super::rites::thousands;
pub use signal::trails;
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
pub enum Chosen {
    /// Everything that fired, and how the view works.
    #[default]
    All,
    /// Startup maps and family table lookups for each platform.
    Guide,
    Lineage,
    Library(usize),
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
            let Some(rest) = part.trim().strip_prefix("rule ") else {
                continue;
            };
            let Some((id, rest)) = rest.split_once(" (") else {
                continue;
            };
            let Some((level, rest)) = rest.split_once("): ") else {
                continue;
            };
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

/// A navigation aid only. Keep exact row indices for every group, including
/// command variants and every forensic offset in recovered records.
#[derive(Clone, Debug)]
pub struct MatchGroup {
    pub rule: usize,
    pub rows: Vec<usize>,
    pub commands: usize,
}

fn source_name(artifact: &str) -> &str {
    artifact.split_once(" [@0x").map_or(artifact, |(base, _)| base)
}

pub fn group_matches(hits: &[Hit], rules: &[Rule], t: &Timeline) -> Vec<MatchGroup> {
    use crate::hunt::tree::file_name;
    use std::collections::{HashMap, HashSet};
    let mut keys = HashMap::new();
    let mut groups = Vec::new();
    for h in hits {
        let r = &t.rows[h.row];
        let key = (h.rule, r.file, r.host_ix, r.host.as_ref(), source_name(&r.artifact), file_name(&r.parent), r.name());
        let index = *keys.entry(key).or_insert_with(|| {
            groups.push(MatchGroup { rule: h.rule, rows: Vec::new(), commands: 0 });
            groups.len() - 1
        });
        groups[index].rows.push(h.row);
    }
    drop(keys);
    for group in &mut groups {
        let commands = group.rows.iter().map(|&i| t.rows[i].cmd.as_ref()).filter(|s| !s.is_empty());
        group.commands = commands.collect::<HashSet<_>>().len();
    }
    groups.sort_by_key(|g| (std::cmp::Reverse(rules[g.rule].level), g.rows.len(), g.rows[0]));
    groups
}

#[derive(Debug, Clone, Default)]
pub struct Fired {
    pub scope:statistics::Scope,
    pub stats:statistics::Report,
    pub groups: Vec<MatchGroup>,
    groups_per_rule: Vec<usize>,
    matched_sources: Vec<String>,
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
    trail: Option<Trail>,
    pairs: Vec<(String, String)>,
}

#[derive(Debug, Clone)]
struct Trail {
    first: f64,
    last: f64,
    marks: Vec<(f64, Level)>,
}

impl Trail {
    /// At most one mark per bin, retaining the strongest level. The click
    /// target is still resolved against every actual hit, down to its timestamp.
    fn new(hits: &[Hit], rules: &[Rule], t: &Timeline) -> Option<Self> {
        let (first, last) = hits.iter().map(|h| t.rows[h.row].secs).filter(|s| s.is_finite()).fold((f64::INFINITY, f64::NEG_INFINITY), |(a, b), s| (a.min(s), b.max(s)));
        if first >= last {
            return None;
        }
        let mut bins = vec![None; 1024];
        for h in hits {
            let at = t.rows[h.row].secs;
            if !at.is_finite() {
                continue;
            }
            let bin = ((at - first) / (last - first) * 1023.0).round() as usize;
            let level = rules[h.rule].level;
            if bins[bin].is_none_or(|(_, old)| level > old) {
                bins[bin] = Some((at, level));
            }
        }
        let mut marks: Vec<_> = bins.into_iter().flatten().collect();
        marks.sort_by_key(|(_, level)| *level);
        Some(Self { first, last, marks })
    }
}

#[derive(Default)]
pub struct Lab {
    pub prepare:Option<plan::Draft>,
    pub scope:statistics::Scope,
    pub show_stats:bool,
    comparison: usize,
    significant_only: bool,
    #[cfg(test)]
    pub bar_at: Option<egui::Pos2>,
    #[cfg(test)]
    pub confirm_at:Option<egui::Pos2>,
    pub rules: Vec<Rule>,
    /// Where they are kept; none: nowhere (they last as long as the window).
    pub file: Option<PathBuf>,
    pub chosen: Chosen,
    pub fired: Option<Fired>,
    show_events: bool,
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
    trial: Option<builder::Preview>,
    pub(super) entered: Option<f64>,
    pub(super) launched: Option<f64>,
    pub(super) templates: bool,
    query: String,
    guide: guide::Guide,
    linux_guide: guide::Guide,
    platform: guide::Platform,
    draft: lineage::Workspace,
    edit_id: Option<(usize, String)>,
    confirm_delete: Option<usize>,
    confirm_restore: bool,
    jump_to: Option<usize>,
    /// The new condition takes focus on the next frame, when its input exists.
    focus_condition: Option<(usize, usize)>,
    sample: Option<builder::Sample>,
    /// What went wrong reading or writing the file.
    pub trouble: Option<String>,
    /// Where things were drawn in the last frame.
    #[cfg(test)]
    pub fire_at: Option<egui::Pos2>,
    #[cfg(test)]
    pub pair_at: Option<egui::Pos2>,
    #[cfg(test)]
    pub add_user_at: Option<egui::Pos2>,
    #[cfg(test)]
    pub close_at: Option<egui::Pos2>,
    #[cfg(test)]
    pub rule_at: Vec<(egui::Pos2, Chosen)>,
    #[cfg(test)]
    pub hit_at: Vec<(egui::Pos2, usize)>,
}

impl Lab {
    #[cfg(test)]
    pub(super) fn guide_create_button(&self) -> Option<egui::Pos2> {
        self.guide.create_at
    }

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

    pub(super) fn can_fire(&self) -> bool {
        self.can_prepare() && (self.rules.iter().any(|r|r.on) || self.scope.statistical())
    }

    pub(super) fn can_prepare(&self) -> bool {
        self.chosen != Chosen::Lineage && self.firing.is_none()
    }

    /// The command line can open a rule outside the visible portion of the library.
    pub(super) fn open_rule(&mut self, index: usize) {
        self.chosen = Chosen::Mine(index);
        self.query.clear();
        self.jump_to = Some(index);
        self.focus_condition = None;
        self.edit_id = None;
        self.confirm_delete = None;
    }

    fn touched(&mut self, time: f64) {
        self.confirm_delete = None;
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

    /// Fraction of the reveal still to play, from 1 to 0 over ANSWER seconds.
    pub fn glow(&self, time: f64) -> f32 {
        self.shot.map_or(0.0, |at| (1.0 - (time - at) as f32 / ANSWER).clamp(0.0, 1.0))
    }

    /// The rules of the analyst's that fired on a row in the last fire.
    pub fn on_row(&self, row: usize) -> Vec<&Rule> {
        let Some(f) = &self.fired else {
            return Vec::new();
        };
        let from = f.hits.partition_point(|h| h.row < row);
        f.hits[from..].iter().take_while(|h| h.row == row).filter_map(|h| f.rules.get(h.rule)).collect()
    }

    /// Highest matching rule for this event in the last completed hunt.
    pub fn strongest(&self, row:usize)->Option<&Rule>{
        let f=self.fired.as_ref()?;
        let i=f.hits.partition_point(|h|h.row<row);
        f.hits[i..].iter().take_while(|h|h.row==row).filter_map(|h|f.rules.get(h.rule)).max_by_key(|r|r.level)
    }

    /// Fires the rules that are on, away from the window.
    pub fn fire(&mut self, t: Arc<Timeline>, host: Option<usize>, wake: impl Fn() + Send + 'static) {
        let rules = self.rules.clone();
        let scope=self.scope;
        let (tx, rx) = channel();
        let _ = std::thread::Builder::new().name("caarea-fire".into()).spawn(move || {
            let began = std::time::Instant::now();
            let hits=rules::fire_where(&rules,&t,host,|at|scope.timed(at));
            let mut stats=statistics::analyze(&t,host,scope);
            stats.link_matches(&hits, &rules);
            let mut counts = vec![0; rules.len()];
            let mut rows: Vec<usize> = Vec::with_capacity(hits.len());
            for h in &hits {
                counts[h.rule] += 1;
                if rows.last() != Some(&h.row) {
                    rows.push(h.row);
                }
            }
            let scanned=t.rows.iter().filter(|r| host.is_none_or(|h|r.host_ix as usize==h) && scope.timed(r.secs)).count();
            let host = host.and_then(|h| t.hosts.get(h)).map(|h| h.name.clone());
            let trail = Trail::new(&hits, &rules, &t);
            let pairs = signal::pairs(&hits, &rules, &t);
            let groups = group_matches(&hits, &rules, &t);
            let mut groups_per_rule = vec![0; rules.len()];
            let mut matched_sources = Vec::new();
            for group in &groups {
                groups_per_rule[group.rule] += 1;
                if matched_sources.len() < 5 {
                    let source = source_name(&t.rows[group.rows[0]].artifact);
                    if !matched_sources.iter().any(|s| s == source) {
                        matched_sources.push(source.to_owned());
                    }
                }
            }
            let _ = tx.send(Fired { scope,stats,groups, groups_per_rule, matched_sources, rules, hits, counts, rows, host, scanned, trail, pairs, seconds: began.elapsed().as_secs_f32() });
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
                    self.same = self.fired.as_ref().is_some_and(|old| old.scope==f.scope && old.hits == f.hits && old.rules == f.rules && old.host == f.host);
                    self.fires += 1;
                    self.shot = Some(time);
                    self.show_events = false;
                    self.show_stats=f.scope.statistical() && f.hits.is_empty();
                    self.comparison = f.stats.suggested;
                    self.significant_only = f.stats.significant > 0;
                    self.fired = Some(f);
                    self.firing = None;
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
                Err(_) => self.firing = None,
            }
        }
    }

    fn stale(&self, host: Option<&str>) -> bool {
        self.fired.as_ref().is_some_and(|f| self.changed || f.host.as_deref() != host)
    }

    /// The table was let go: what was fired over it is of no table now.
    pub fn forget(&mut self) {
        self.prepare=None;
        self.scope=statistics::Scope::default();
        self.show_stats=false;
        self.fires = 0;
        self.shot = None;
        self.same = false;
        self.fired = None;
        self.firing = None;
        self.trial = None;
        self.sample = None;
        self.draft = lineage::Workspace::default();
        self.focus_condition = None;
        self.entered = None;
        self.launched = None;
        self.templates = false;
        self.engine.clear();
        self.engine_for = (0, 0);
        if matches!(self.chosen, Chosen::Engine(_)) {
            self.chosen = Chosen::All;
        }
    }
}

/// Duration of the result animation in seconds. The rows are ready immediately.
const ANSWER: f32 = 4.8;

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
        fx::halo(
            p,
            rect.shrink(3.0),
            color,
            if hot {
                1.0
            } else if motion {
                0.45 + 0.45 * fx::pulse(time, 1.6)
            } else {
                0.6
            },
        );
    }
    let pressed = resp.is_pointer_button_down_on() && ready;
    let rect_drawn = if pressed { rect.shrink(2.0) } else { rect };
    p.rect_filled(rect_drawn, 12.0, theme::mix(if hot { theme::mix(color, theme::WOOL, 0.25) } else { color }, theme::WOOL, 0.75 * glow * glow));
    // A fork in a process line, like the branches in the mark.
    let c = pos2(rect.left() + 25., rect.center().y);
    for y in [-7., 7.] {
        let path = [c - vec2(11., 0.), c, c + vec2(7., y), c + vec2(13., y)];
        p.add(egui::Shape::line(path.to_vec(), Stroke::new(1.8, theme::INK_DEEP)));
        fx::diamond(p, path[3], 3.5, theme::INK_DEEP);
        if busy && motion {
            fx::diamond(p, fx::along(&path, (time * 1.8).fract() as f32), 3., theme::WOOL);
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
    if app.motion && ui.input(|i| i.pointer.any_pressed() || i.events.iter().any(|e| matches!(e, egui::Event::MouseWheel { .. } | egui::Event::Key { pressed: true, .. }))) {
        app.lab.shot = None;
    }
    // Keep room for the conditions while inspecting a row at laptop widths.
    // Closing the inspector brings the library back with its selection intact.
    if app.selected.is_none() || ui.available_width() >= 880.0 {
        list(app, ui);
    }
    let templates = app.lab.chosen == Chosen::All && (app.lab.fired.is_none() || app.lab.templates);
    let elapsed = |at: Option<f64>, duration: f64| {
        if app.motion {
            at.map_or(0.0, |t| (1.0 - (app.time - t) / duration).clamp(0.0, 1.0) as f32)
        } else {
            0.0
        }
    };
    let launch = elapsed(app.lab.launched, 1.25).max(elapsed(app.lab.entered, 0.85));
    egui::CentralPanel::default().frame(egui::Frame::new().fill(theme::INK).inner_margin(egui::Margin { left: 16, right: 14, top: 6, bottom: 8 })).show(ui, |ui| {
        let ground = ui.available_rect_before_wrap();
        let button = band(app, ui, actions, launch);
        ui.add_space(8.0);
        let room = ui.available_height();
        let height = match app.lab.chosen {
            Chosen::All if !templates && app.lab.show_stats => 46.,
            Chosen::Mine(_) => (room - 166.0).max(130.0),
            Chosen::Guide | Chosen::Lineage | Chosen::Library(_) => room,
            Chosen::All if templates => room,
            _ => (room * 0.48).max(100.0),
        };
        egui::ScrollArea::vertical().id_salt(("lab_editor", app.lab.chosen)).max_height(height).auto_shrink([false, true]).show(ui, |ui| match app.lab.chosen {
            Chosen::Library(page) => builder::library(app, ui, page),
            Chosen::Guide => guide::show(app, ui),
            Chosen::Lineage => lineage::show(app, ui),
            Chosen::Mine(i) => builder::editor(app, ui, i),
            Chosen::Engine(i) => engine_card(app, ui, i),
            Chosen::All if !templates => board(app, ui, actions),
            Chosen::All => builder::start(app, ui),
        });
        ui.add_space(8.0);
        if !templates {
            results(app, ui, actions);
        }
        signal::launch(ui.painter(), ground, launch);
        if app.motion {
            if let Some(fired) = app.lab.fired.as_ref() {
                let body = Rect::from_min_max(pos2(ground.left(), button.y + 70.), ground.max);
                signal::reveal(ui.painter(), body, app, fired, app.lab.glow(app.time));
            }
        }
    });
}

/// The rules at the side: the analyst's, each with its switch and what it found, then the
/// engine's.
fn list(app: &mut App, ui: &mut egui::Ui) {
    let width = (ui.available_width() * 0.235).clamp(226.0, 304.0);
    egui::Panel::left("lab_rules")
        .exact_size(width)
        .resizable(false)
        .show_separator_line(false)
        .frame(egui::Frame::new().fill(theme::PANEL).inner_margin(egui::Margin { left: 12, right: 8, top: 12, bottom: 8 }))
        .show(ui, |ui| {
            let time = app.time;
            #[cfg(test)]
            let mut drawn: Vec<(egui::Pos2, Chosen)> = Vec::new();
            ui.horizontal(|ui| {
                ui.label(caption("RULE LIBRARY"));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let add = egui::Button::new(egui::RichText::new("+ New rule").font(theme::strong(12.5)).color(theme::INK_DEEP)).fill(theme::TRAIL).corner_radius(6).min_size(vec2(90.0, 28.0));
                    if ui.add(add).clicked() {
                        builder::create(&mut app.lab, builder::Template::Blank, time);
                    }
                });
            });
            ui.add_space(3.0);
            ui.add(egui::TextEdit::singleline(&mut app.lab.query).hint_text("Find a rule or technique").desired_width(f32::INFINITY).margin(egui::Margin::symmetric(10, 7)));
            let query = app.lab.query.trim().to_lowercase();
            let includes = |id: &str, title: &str, technique: &str| query.is_empty() || [id, title, technique].iter().any(|v| v.to_lowercase().contains(&query));
            ui.add_space(5.0);
            ui.spacing_mut().item_spacing.y = 1.0;
            let full = ui.available_width();
            // Keep the overview visible while scrolling the library.
            let (rect, resp) = ui.allocate_exact_size(vec2(full, 34.0), Sense::click());
            let on = app.lab.chosen == Chosen::All;
            let p = ui.painter();
            if on {
                p.rect_filled(rect, 6.0, theme::TRAIL_DEEP);
            } else if resp.hovered() {
                p.rect_filled(rect, 6.0, theme::CARD);
            }
            p.text(pos2(rect.left() + 12.0, rect.center().y), Align2::LEFT_CENTER, "Overview", theme::strong(12.5), if on { theme::TRAIL } else { theme::WOOL });
            if let Some(f) = &app.lab.fired {
                p.text(
                    pos2(rect.right() - 10.0, rect.center().y),
                    Align2::RIGHT_CENTER,
                    format!("{} groups", super::rites::thousands(f.groups.len() as u64)),
                    theme::mono(11.5),
                    if f.rows.is_empty() { theme::FAINT } else { theme::EMBER },
                );
            }
            #[cfg(test)]
            drawn.push((rect.center(), Chosen::All));
            if resp.clicked() {
                app.lab.chosen = Chosen::All;
                app.lab.templates = false;
            }
            ui.add_space(4.0);
            let process = egui::Button::new(egui::RichText::new("Process rules  →").font(theme::strong(13.)).color(theme::TRAIL))
                .fill(if app.lab.chosen == Chosen::Lineage { theme::TRAIL_DEEP } else { theme::INK })
                .stroke(Stroke::new(1.0, theme::LINE))
                .corner_radius(6)
                .min_size(vec2(full, 34.));
            let hit = ui.add(process);
            #[cfg(test)]
            drawn.push((hit.rect.center(), Chosen::Lineage));
            if hit.clicked() {
                app.lab.chosen = Chosen::Lineage;
            }
            ui.add_space(3.);
            let guide = egui::Button::new(egui::RichText::new("Startup guide  ·  Win / Linux  →").font(theme::strong(12.5)).color(theme::SNOW))
                .fill(if app.lab.chosen == Chosen::Guide { theme::TRAIL_DEEP } else { theme::INK })
                .stroke(Stroke::new(1.0, theme::LINE))
                .corner_radius(6)
                .min_size(vec2(full, 34.));
            let hit = ui.add(guide);
            #[cfg(test)]
            drawn.push((hit.rect.center(), Chosen::Guide));
            if hit.clicked() {
                app.lab.chosen = Chosen::Guide;
            }
            ui.add_space(5.);
            egui::ScrollArea::vertical().id_salt("lab_rules_rows").auto_shrink([false, false]).show(ui, |ui| {
                let full = ui.available_width();
                let mut flip: Option<usize> = None;
                // parent and child first, then the rest: two families, each under its name
                let mut kin: Vec<usize> = (0..app.lab.rules.len()).filter(|&i| app.lab.rules[i].kin()).collect();
                // (the ones that hold a whole table before the ones that ask for one pair)
                kin.retain(|&i| {
                    let r = &app.lab.rules[i];
                    includes(&r.id, &r.title, &r.mitre)
                });
                kin.sort_by_key(|&i| !app.lab.rules[i].table());
                let rest: Vec<usize> = (0..app.lab.rules.len())
                    .filter(|&i| {
                        let r = &app.lab.rules[i];
                        !r.kin() && includes(&r.id, &r.title, &r.mitre)
                    })
                    .collect();
                if kin.is_empty() && rest.is_empty() {
                    ui.colored_label(theme::DIM, if query.is_empty() { "Use + New rule to begin." } else { "No matching rules in your library." });
                }
                // (the name of a family, what it is, how many rules: before its first rule)
                type Head = Option<(&'static str, &'static str, usize)>;
                let order: Vec<(Head, usize)> = kin
                    .iter()
                    .enumerate()
                    .map(|(n, &i)| {
                        ((n == 0).then_some(("PARENT \u{2192} CHILD", "Who started what: a rule that asks for the creator of a process, or for a process above it in the tree", kin.len())), i)
                    })
                    .chain(rest.iter().enumerate().map(|(n, &i)| ((n == 0).then_some(("SINGLE EVENTS", "What was run, from where, by whom: rules that look at the row alone", rest.len())), i)))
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
                    if app.lab.jump_to == Some(i) {
                        resp.scroll_to_me(Some(egui::Align::Center));
                        app.lab.jump_to = None;
                    }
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
                        let g = p.text(
                            pos2(right, rect.top() + 14.0),
                            Align2::RIGHT_CENTER,
                            super::rites::thousands(n as u64),
                            theme::mono(11.5),
                            if n == 0 {
                                theme::FAINT
                            } else if same {
                                color
                            } else {
                                theme::DIM
                            },
                        );
                        right = g.left() - 8.0;
                    }
                    let room = ((right - (rect.left() + 44.0)) / 7.3).max(6.0) as usize;
                    p.text(pos2(rect.left() + 44.0, rect.top() + 14.0), Align2::LEFT_CENTER, short(&rule.id, room), theme::mono(12.0), if rule.on { theme::WOOL } else { theme::FAINT });
                    p.text(
                        pos2(rect.left() + 12.0, rect.top() + 31.0),
                        Align2::LEFT_CENTER,
                        short(&rule.title, ((full - 22.0) / 5.9) as usize),
                        theme::sans(11.0),
                        if rule.on { theme::DIM } else { theme::FAINT },
                    );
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
                let filtered = app.lab.engine.iter().filter(|r| includes(&r.id, &r.title, &r.mitre)).count();
                ui.label(caption(&format!("BUILT-IN DETECTIONS \u{b7} {}", filtered)));
                if app.lab.engine.is_empty() {
                    ui.add(egui::Label::new(egui::RichText::new("This timeline contains no built-in detections.").font(theme::sans(11.5)).color(theme::FAINT)).wrap());
                }
                ui.add_space(2.0);
                for i in 0..app.lab.engine.len() {
                    let r = &app.lab.engine[i];
                    if !includes(&r.id, &r.title, &r.mitre) {
                        continue;
                    }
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
                    p.text(
                        pos2(rect.left() + 12.0, rect.top() + 31.0),
                        Align2::LEFT_CENTER,
                        format!("{} \u{b7} {}", rule.level.word(), if rule.mitre.is_empty() { "no technique" } else { &rule.mitre }),
                        theme::sans(11.0),
                        theme::DIM,
                    );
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
fn band(app: &mut App, ui: &mut egui::Ui, actions: &mut Vec<Action>, launch: f32) -> egui::Pos2 {
    let lab = &app.lab;
    let glow = if app.motion { lab.glow(app.time) } else { 0.0 };
    let active = lab.rules.iter().filter(|r| r.on).count();
    let busy = lab.firing.is_some();
    let scoped = app.host.and_then(|h| app.t.hosts.get(h));
    let count = scoped.map_or(app.t.rows.len(), |h| h.rows);
    let scope = scoped.map_or_else(|| format!("{} {}", app.t.hosts.len(), if app.t.hosts.len() == 1 { "host" } else { "hosts" }), |h| short(&h.name, 20));
    let compact = ui.available_height() < 610.;
    let mut origin = egui::Pos2::ZERO;
    egui::Frame::new()
        .fill(theme::INK_DEEP)
        .stroke(Stroke::new(1.0, theme::mix(theme::LINE, theme::EMBER, glow)))
        .corner_radius(12)
        .inner_margin(egui::Margin::symmetric(16, if compact { 5 } else { 10 }))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            let (r, _) = ui.allocate_exact_size(vec2(ui.available_width(), if compact { 52.0 } else { 88.0 }), Sense::hover());
            let button = egui::Rect::from_center_size(pos2(r.right() - 83.0, r.center().y), vec2(166.0, 48.0));
            let resp = ui
                .scope_builder(egui::UiBuilder::new().max_rect(button), |ui| fire_button(ui, if busy { "Hunting" } else { "Set up hunt" }, busy, lab.can_prepare(), app.time, app.motion, glow))
                .inner
                .on_hover_text(if lab.chosen == Chosen::Lineage {
                    "Create the process rule or leave the draft to run a hunt."
                } else {
                    "Configure rules, statistical tests and cutoff (F)."
                });
            origin = resp.rect.center();
            if resp.clicked() && lab.can_prepare() {
                actions.push(Action::PrepareHunt);
            }
            let p = ui.painter();
            let time = if app.motion { app.time } else { 0.0 };
            let dirty = lab.stale(scoped.map(|h| h.name.as_str()));
            let (label, heading, accent) = match &lab.fired {
                _ if busy => ("HUNTING".to_owned(), "Checking events".to_owned(), theme::EMBER),
                _ if dirty => ("RUN AGAIN TO UPDATE".to_owned(), "Scope or rules changed".to_owned(), theme::BROOM),
                Some(f) => {
                    let matched = f.counts.iter().filter(|n| **n > 0).count();
                    let label = format!("HUNT {:02}   /   {} {} MATCHED   /   {:.1} ms", lab.fires, matched, if matched == 1 { "RULE" } else { "RULES" }, f.seconds * 1000.0);
                    (label, format!("{} review {}  /  {} events", thousands(f.groups.len() as u64), if f.groups.len() == 1 { "group" } else { "groups" }, thousands(f.rows.len() as u64)), theme::TRAIL)
                }
                None => ("THREAT HUNTING".to_owned(), "Hunt the timeline".to_owned(), theme::TRAIL),
            };
            let details = if let Some(f)=lab.fired.as_ref().filter(|_|!dirty && !busy) {
                format!("{} checked   /   {}   /   {} rules on",thousands(f.scanned as u64),scope,active)
            } else {format!("{} events    /    {}    /    {} rules on", thousands(count as u64), scope, active)};
            let text_width = (button.left() - r.left() - 12.0).min(360.0);
            let p = p.with_clip_rect(Rect::from_min_size(r.min, vec2(text_width.max(0.0), r.height())));
            if compact {
                let top = if let Some(f) = lab.fired.as_ref().filter(|_| !dirty && !busy) {
                    let matched = f.counts.iter().filter(|n| **n > 0).count();
                    format!("{heading}    /    {matched} {}", if matched == 1 { "rule" } else { "rules" })
                } else {
                    heading
                };
                p.text(r.min + vec2(0., 13.), Align2::LEFT_CENTER, top, theme::strong(15.), accent);
                p.text(r.min + vec2(0., 38.), Align2::LEFT_CENTER, details, theme::sans(13.), theme::DIM);
            } else {
                fx::diamond(&p, r.min + vec2(6.0, 13.0), 4.5, accent);
                p.text(r.min + vec2(18.0, 13.0), Align2::LEFT_CENTER, label, theme::strong(11.0), accent);
                p.text(r.min + vec2(0.0, 43.0), Align2::LEFT_CENTER, heading, theme::strong(if text_width > 285.0 { 20.0 } else { 15.0 }), theme::WOOL);
                p.text(r.min + vec2(0.0, 73.0), Align2::LEFT_CENTER, details, theme::sans(13.0), theme::DIM);
            }
            let start = r.left() + text_width;
            if button.left() > start + 75.0 {
                signal::trails(ui.painter(), Rect::from_min_max(pos2(start, r.top()), pos2(button.left() - 8.0, r.bottom())), (app.mark.id(), app.mark_aspect), time, launch.max(glow));
            }
            // where in time the last fire caught something
            // (over the time of what it caught, not of the whole timeline: one old row would
            // put everything at one end)
            if let Some((f, trail)) = lab.fired.as_ref().and_then(|f| f.trail.as_ref().map(|trail| (f, trail))) {
                let (first, last) = (trail.first, trail.last);
                let pad = (last - first) * 0.02;
                let (from, to) = (first - pad, last + pad);
                {
                    ui.add_space(8.0);
                    let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), 26.0), Sense::click());
                    let p = ui.painter().with_clip_rect(rect);
                    p.line_segment([pos2(rect.left(), rect.bottom() - 9.5), pos2(rect.right(), rect.bottom() - 9.5)], Stroke::new(1.0, theme::LINE));
                    let x_of = |s: f64| rect.left() + ((s - from) / (to - from)) as f32 * rect.width();
                    // the weakest first, so the strongest is drawn over them
                    for &(s, level) in &trail.marks {
                        let at = pos2(x_of(s), rect.bottom() - 9.5);
                        let hue = level_color(level);
                        if glow > 0.0 {
                            fx::glow_disc(&p, at, 11.0, tint(hue, 0.68 * glow));
                        }
                        fx::diamond(&p, at, if level == Level::High { 4.5 } else { 3.5 }, tint(hue, 0.9));
                    }
                    p.text(rect.left_top(), Align2::LEFT_TOP, data::clock(first, true), theme::mono(9.5), theme::FAINT);
                    p.text(rect.right_top(), Align2::RIGHT_TOP, data::clock(last, true), theme::mono(9.5), theme::FAINT);
                    // a click goes to the hit nearest to it
                    if let (true, Some(q)) = (resp.clicked(), resp.interact_pointer_pos()) {
                        if let Some(h) = f
                            .hits
                            .iter()
                            .filter(|h| app.t.rows[h.row].secs.is_finite())
                            .min_by(|a, b| (x_of(app.t.rows[a.row].secs) - q.x).abs().total_cmp(&(x_of(app.t.rows[b.row].secs) - q.x).abs()))
                        {
                            actions.push(Action::Select(h.row));
                        }
                    }
                    resp.on_hover_text("Events from the last hunt. Click to inspect the closest event.");
                }
            }
            if let Some(trouble) = &app.lab.trouble {
                ui.add(egui::Label::new(egui::RichText::new(trouble).color(theme::HEATHER)).wrap());
            }
        });
    #[cfg(test)]
    {
        app.lab.fire_at = Some(origin);
    }
    origin
}

/// Use the actual hits from the completed hunt even if the library has changed.
fn open_matches(actions: &mut Vec<Action>, said: String, rows: Vec<usize>) {
    let single = match rows.as_slice() {
        [] => return,
        [row] => Some(*row),
        _ => None,
    };
    actions.push(Action::Only(Some(data::Only { said, rows: Arc::new(rows) })));
    if let Some(row) = single {
        actions.push(Action::Select(row));
        actions.push(Action::ShowInTimeline(row));
    } else {
        actions.push(Action::View(super::View::Timeline));
    }
}

fn board(app: &mut App, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
    #[cfg(test)]
    { app.lab.bar_at = None; }
    let stale = app.lab.stale(app.host.and_then(|i| app.t.hosts.get(i)).map(|h| h.name.as_str()));
    let Some(f) = &app.lab.fired else { return };
    if f.scope.statistical() || f.scope.from.is_some() || f.scope.to.is_some() {
        ui.horizontal_wrapped(|ui|{
            if f.scope.statistical() {
                ui.selectable_value(&mut app.lab.show_stats,false,format!("Rule matches   {}",f.rows.len()));
                ui.selectable_value(&mut app.lab.show_stats,true,format!("Statistics   {} findings",f.stats.significant));
            }
            ui.colored_label(theme::SNOW, f.scope.label());
            if stale {ui.colored_label(theme::EMBER,"Previous hunt");}
        });
        if app.lab.show_stats {return;}
    }
    let mut ranked: Vec<(usize, usize)> = f.groups_per_rule.iter().copied().enumerate().filter(|(_, n)| *n > 0).collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let most = ranked.first().map(|r| r.1).unwrap_or(1) as f32;
    let quiet = f.counts.iter().zip(&f.rules).filter(|(n, r)| **n == 0 && r.on).count();
    ui.horizontal(|ui| {
        if stale {
            let previous = f.host.as_deref().unwrap_or("All hosts");
            ui.colored_label(theme::BROOM, format!("Previous hunt  /  {}", short(previous, 24)));
        } else {
            ui.label(caption("REVIEW GROUPS BY RULE"));
        }
        if ui.button("+ Start from a template").clicked() {
            app.lab.templates = true;
        }
    });
    ui.add_space(4.0);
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
        let name_w = (full * 0.30).min(236.);
        super::timeline::cell_text(&p, pos2(rect.left() + 8.0, rect.center().y), name_w - 12.0, &rule.id, if lit { theme::WOOL } else { hue });
        // the bar, as long as its share of the one that caught the most
        let room = (rect.width() - name_w - 410.0).max(32.0);
        let bar = Rect::from_min_size(pos2(rect.left() + name_w, rect.center().y - 5.0), vec2((room * (*n as f32 / most)).max(4.0), 10.0));
        p.rect_filled(Rect::from_min_size(bar.min, vec2(room, 10.0)), 5.0, theme::mix(theme::INK, theme::LINE_SOFT, 0.6));
        p.rect_filled(bar, 5.0, hue);
        p.text(pos2(rect.left() + name_w + room + 10.0, rect.center().y), Align2::LEFT_CENTER, super::rites::thousands(*n as u64), theme::mono(12.5), theme::WOOL);
        let x = rect.left() + name_w + room + 54.;
        let link = rect.right() - 103.;
        let title_end = super::timeline::cell_text(&p, pos2(x, rect.center().y), link - x - 6., &rule.title, theme::DIM);
        let resp = if title_end >= link - 20. { resp.on_hover_text(&rule.title) } else { resp };
        p.text(pos2(rect.right() - 9., rect.center().y), Align2::RIGHT_CENTER, "Timeline →", theme::strong(13.), theme::TRAIL);
        #[cfg(test)]
        { app.lab.bar_at.get_or_insert(rect.center()); }
        if resp.clicked() {
            let rows = f.hits.iter().filter(|h| h.rule == *ix).map(|h| h.row).collect();
            open_matches(actions, format!("caught by {}", rule.id), rows);
        }
    }
    if quiet > 0 {
        ui.add_space(4.0);
        ui.colored_label(theme::FAINT, format!("{} enabled rules without matches", quiet));
    }
}

fn signs(ui: &mut egui::Ui, color: Color32) {
    ui.add_space(6.0);
    let facts = [
        ("<", "svchost.exe < services.exe", "Only these start it.", "A svchost.exe started by anything else fires."),
        (">", "lsass.exe > werfault.exe", "It starts only these.", "Anything else lsass.exe starts fires."),
        ("!", "spoolsv.exe ! cmd.exe", "It never starts these.", "Flag a shell started by the spooler."),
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
fn family(ui: &mut egui::Ui, rule: &Rule, color: Color32, time: f64) {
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
    let box_w = ((rect.width() - 150.0) * 0.5).max(100.0);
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
    for k in 0..3 {
        let v = ((time * 0.5 + k as f64 / 3.0) % 1.0) as f32;
        let q = a.lerp(b, v);
        fx::glow_disc(&p, q, 12.0, tint(color, 0.54));
        p.circle_filled(q, 2.3, theme::WOOL);
    }
    p.add(egui::Shape::convex_polygon(vec![b, pos2(b.x - 10.0, y - 6.0), pos2(b.x - 10.0, y + 6.0)], color, Stroke::NONE));
    p.text(pos2((a.x + b.x) * 0.5, y - 12.0), Align2::CENTER_CENTER, if above { "somewhere above" } else { "starts" }, theme::sans(11.0), theme::DIM);
}

/// A rule of the engine: what it is, and that it is not to be changed here.
fn engine_card(app: &mut App, ui: &mut egui::Ui, i: usize) {
    let Some(rule) = app.lab.engine.get(i) else {
        return;
    };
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

/// Keep the virtual table virtual: a hunt can return millions of matches.
/// Only visible rows need a formatted rule name or family explanation.
enum Lines<'a> {
    All(&'a Fired),
    Mine(&'a Rule, &'a [usize]),
    Engine(&'a EngineRule),
}

impl<'a> Lines<'a> {
    fn len(&self) -> usize {
        match self {
            Self::All(f) => f.hits.len(),
            Self::Mine(_, rows) => rows.len(),
            Self::Engine(r) => r.rows.len(),
        }
    }

    fn rows(&self) -> &[usize] {
        match self {
            Self::All(f) => &f.rows,
            Self::Mine(_, rows) => rows,
            Self::Engine(rule) => &rule.rows,
        }
    }

    fn at(&self, index: usize) -> (usize, &'a str, Level, Option<&'a Rule>) {
        match self {
            Self::All(f) => {
                let hit = &f.hits[index];
                let r = &f.rules[hit.rule];
                (hit.row, &r.id, r.level, Some(r))
            }
            Self::Mine(r, rows) => (rows[index], &r.id, r.level, Some(r)),
            Self::Engine(r) => (r.rows[index], &r.id, r.level, None),
        }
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

fn grouped_results(ui: &mut egui::Ui, f: &Fired, t: &Timeline, actions: &mut Vec<Action>) {
    let line = 29.;
    let widths = [0.225, 0.145, 0.19, 0.27, 0.09, 0.08];
    let row = |ui: &mut egui::Ui, label: [&str; 6], accent: Color32, is_header: bool| {
        let (r, response) = ui.allocate_exact_size(vec2(ui.available_width() - 10., line), if is_header { Sense::hover() } else { Sense::click() });
        let p = ui.painter().with_clip_rect(r.intersect(ui.clip_rect()));
        if !is_header && response.hovered() {
            p.rect_filled(r, 4., theme::CARD);
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }
        let mut x = r.left() + 6.;
        for (i, (text, w)) in label.into_iter().zip(widths).enumerate() {
            let width = w * r.width();
            let color = if is_header {
                theme::DIM
            } else if i == 0 {
                accent
            } else {
                theme::WOOL
            };
            super::timeline::cell_text(&p, pos2(x, r.center().y), width - 9., text, color);
            x += width;
        }
        response
    };
    row(ui, ["RULE", "HOST", "SOURCE", "PARENT → PROCESS", "CMDS", "EVENTS"], theme::DIM, true);
    ui.spacing_mut().item_spacing.y = 0.;
    egui::ScrollArea::vertical().id_salt("review_groups").show_rows(ui, line, f.groups.len(), |ui, range| {
        for idx in range {
            let g = &f.groups[idx];
            let rule = &f.rules[g.rule];
            let r = &t.rows[g.rows[0]];
            let parent = crate::hunt::tree::file_name(&r.parent);
            let name = match (parent, r.name()) {
                ("", "") => "—".to_owned(),
                ("", name) => name.to_owned(),
                (a, b) => format!("{a} → {b}"),
            };
            let resp = row(ui, [&rule.id, &r.host, source_name(&r.artifact), &name, &thousands(g.commands as u64), &thousands(g.rows.len() as u64)], level_color(rule.level), false);
            let help = if g.rows.len() == 1 { "Open the event in the timeline" } else { "Open every event in this group in the timeline" };
            agent_menu(&resp, &g.rows, actions);
            if resp.on_hover_text(help).clicked() {
                open_matches(actions, format!("{} · {}", rule.id, source_name(&r.artifact)), g.rows.clone());
            }
        }
    });
}

fn results(app: &mut App, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
    const LINE: f32 = 27.0;
    #[cfg(test)]
    app.lab.hit_at.clear();
    let (lines, title) = match app.lab.chosen {
        Chosen::Guide | Chosen::Lineage | Chosen::Library(_) => return,
        Chosen::Engine(i) => {
            let Some(rule) = app.lab.engine.get(i) else {
                return;
            };
            (Lines::Engine(rule), format!("BUILT-IN  /  {}", rule.id))
        }
        Chosen::Mine(i) => {
            let (Some(rule), Some(trial)) = (app.lab.rules.get(i), &app.lab.trial) else {
                return;
            };
            match trial.answer() {
                Ok((rows, from_hunt)) => {
                    let label = if from_hunt {
                        "HUNT RESULTS"
                    } else if rule.on {
                        "LIVE PREVIEW"
                    } else {
                        "PREVIEW  /  RULE DISABLED"
                    };
                    (Lines::Mine(rule, rows), label.to_owned())
                }
                Err(message) => {
                    ui.label(caption("LIVE PREVIEW"));
                    ui.colored_label(theme::DIM, message);
                    return;
                }
            }
        }
        Chosen::All => {
            let Some(f) = &app.lab.fired else {
                return;
            };
            if app.lab.show_stats && f.scope.statistical() {
                statistics::results(ui, &app.t, f, &mut app.lab.comparison, &mut app.lab.significant_only, actions);
                return;
            }
            if f.groups.len() < f.hits.len() {
                ui.horizontal_wrapped(|ui| {
                    ui.selectable_value(&mut app.lab.show_events, false, format!("{} review groups", thousands(f.groups.len() as u64)));
                    ui.selectable_value(&mut app.lab.show_events, true, format!("All {} matches", thousands(f.hits.len() as u64)));
                    if !app.lab.show_events && !f.rows.is_empty() && ui.button(format!("{} events → agentc00pr", f.rows.len())).clicked() {
                        actions.push(Action::Agent(f.rows.clone()));
                    }
                    ui.colored_label(theme::DIM, "Click a group to review it. Right-click to open its events in agentc00pr.");
                });
                if !app.lab.show_events {
                    grouped_results(ui, f, &app.t, actions);
                    return;
                }
            }
            (Lines::All(f), "RULE MATCHES".into())
        }
    };
    ui.horizontal(|ui| {
        ui.label(egui::RichText::new(title).color(theme::TRAIL).font(theme::strong(12.0)).extra_letter_spacing(1.0));
        ui.label(egui::RichText::new(thousands(lines.len() as u64)).color(theme::WOOL).font(theme::strong(18.0)));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if !lines.rows().is_empty() && ui.button("agentc00pr").on_hover_text("Open the distinct events matched by these rules").clicked() {
                actions.push(Action::Agent(lines.rows().to_vec()));
            }
            if lines.len() > 0 && ui.button("Open in timeline →").clicked() {
                let rows = lines.rows().to_vec();
                let said = match app.lab.chosen {
                    Chosen::All => "caught by your rules".to_owned(),
                    _ => format!("caught by {}", lines.at(0).1),
                };
                actions.push(Action::Only(Some(data::Only { said, rows: Arc::new(rows) })));
                actions.push(Action::View(super::View::Timeline));
            }
            if let Lines::All(f) = &lines {
                if ui.available_width() > 200.0 {
                    ui.colored_label(theme::DIM, format!("{} distinct events", thousands(f.rows.len() as u64)));
                }
            } else if ui.available_width() > 286.0 {
                ui.colored_label(theme::DIM, "Select a row to inspect the event");
            }
        });
    });
    if lines.len() == 0 {
        ui.colored_label(theme::DIM, "No matches in this scope. Check the host and conditions.");
        return;
    }
    let t = app.t.clone();
    let selected = app.selected;
    let full = ui.available_width() - 10.0;
    // time, host, process, creator, command, rule
    let widths = hit_columns(full - 12.0);
    let (header, _) = ui.allocate_exact_size(vec2(full, 21.0), Sense::hover());
    let mut x = header.left() + 12.0;
    for (column, width) in ["TIME  UTC", "HOST", "PROCESS", "PARENT", "COMMAND", "RULE"].into_iter().zip(widths) {
        if width > 50.0 {
            ui.painter().text(pos2(x, header.center().y), Align2::LEFT_CENTER, column, theme::strong(10.0), theme::FAINT);
        }
        x += width;
    }
    #[cfg(test)]
    let mut drawn: Vec<(egui::Pos2, usize)> = Vec::new();
    ui.spacing_mut().item_spacing.y = 0.0;
    egui::ScrollArea::vertical().id_salt("lab_hits").auto_shrink([false, false]).show_rows(ui, LINE, lines.len(), |ui, range| {
        for i in range {
            let (row_ix, id, level, rule) = lines.at(i);
            let r = &t.rows[row_ix];
            let why = rule.filter(|rule| rule.table()).and_then(|rule| rules::reason(rule, r));
            let rule = why.as_deref().unwrap_or(id);
            let (rect, resp) = ui.allocate_exact_size(vec2(full, LINE), Sense::click());
            let resp = match &why {
                Some(w) => resp.on_hover_text(w),
                None => resp,
            };
            let p = ui.painter().with_clip_rect(rect);
            let color = level_color(level);
            if selected == Some(row_ix) {
                p.rect_filled(rect, 0.0, theme::TRAIL_DEEP);
            } else if resp.hovered() {
                p.rect_filled(rect, 0.0, theme::PANEL);
            }
            p.rect_filled(Rect::from_min_size(rect.left_top(), vec2(3.0, LINE)), 0.0, color);
            p.line_segment([rect.left_bottom(), rect.right_bottom()], Stroke::new(1.0, tint(theme::LINE_SOFT, 0.7)));
            let mid = rect.center().y;
            let mut x = rect.left() + 12.0;
            let time: String = r.ts.replace('T', " ").trim_end_matches('Z').chars().take(19).collect();
            let texts: [(String, Color32); 6] = [
                (time, theme::WOOL),
                (r.host.to_string(), theme::DIM),
                (r.name().to_string(), color),
                (super::timeline::data_name(&r.parent).to_string(), theme::DIM),
                (short(&r.cmd, 300).replace(['\n', '\r'], " "), theme::mix(theme::WOOL, theme::DIM, 0.25)),
                (rule.to_string(), color),
            ];
            for ((text, c), w) in texts.iter().zip(widths) {
                super::timeline::cell_text(&p, pos2(x, mid), w - 12.0, text, *c);
                x += w;
            }
            #[cfg(test)]
            drawn.push((rect.center(), row_ix));
            agent_menu(&resp, &[row_ix], actions);
            if resp.double_clicked() {
                actions.push(Action::ShowInTimeline(row_ix));
            } else if resp.clicked() {
                actions.push(Action::Select(row_ix));
            }
        }
    });
    #[cfg(test)]
    {
        app.lab.hit_at = drawn;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn review_groups_preserve_offsets_variants_and_all_evidence_boundaries() {
        let mut t = Timeline::default();
        for i in 0..8 {
            t.rows.push(data::Row {
                file: u16::from(i == 3),
                host_ix: u32::from(i == 4),
                artifact: if i == 5 { "evtx:4688".into() } else { format!("evtx:orphan_record:carved [@0x{i:x}]").into() },
                process: if i == 6 { "b.exe".into() } else { "a.exe".into() },
                parent: if i == 7 { "p.exe".into() } else { "".into() },
                cmd: if i == 2 { "two".into() } else { "one".into() },
                ..Default::default()
            });
        }
        let mut hits = (0..8).map(|row| Hit { row, rule: 0 }).collect::<Vec<_>>();
        hits.push(Hit { row: 7, rule: 1 });
        let groups = group_matches(&hits, &[Rule::blank(1), Rule::blank(2)], &t);
        assert_eq!(groups.len(), 7);
        let multiple = groups.iter().find(|g| g.rows.len() > 1).unwrap();
        assert_eq!(multiple.rows, [0, 1, 2]);
        assert_eq!(multiple.commands, 2);
        assert_eq!(groups.iter().map(|g| g.rows.len()).sum::<usize>(), hits.len());
    }

    #[test]
    fn the_hunt_strip_keeps_the_highest_severity_and_ignores_unknown_times() {
        let mut t = Timeline::default();
        t.rows = [0.0, 0.01, 1024.0, f64::NAN].map(|secs| data::Row { secs, ..Default::default() }).to_vec();
        let mut rules = [Rule::blank(1), Rule::blank(2)];
        rules[0].level = Level::Low;
        rules[1].level = Level::High;
        let hits = [0, 1, 0, 1].into_iter().enumerate().map(|(row, rule)| Hit { row, rule }).collect::<Vec<_>>();
        let trail = Trail::new(&hits, &rules, &t).unwrap();
        assert_eq!((trail.first, trail.last), (0.0, 1024.0));
        assert_eq!(trail.marks, [(1024.0, Level::Low), (0.01, Level::High)]);
        assert!(Trail::new(&hits[2..], &rules, &t).is_none());
        assert!(Trail::new(&[], &rules, &t).is_none());
    }
}
