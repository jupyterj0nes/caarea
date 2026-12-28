//! What the window shows while a run goes on: the evidence being read, a disk being carved,
//! the rows being hunted and, as the run ends, what the hunt found. Everything drawn here
//! comes from the lines the run prints (`--progress-json`): a bar is filled as far as there
//! is a total to fill and a light goes along it when the run has said none; no figure is
//! made up. The pictures are functions of the clock, nothing is kept between frames.

use std::collections::VecDeque;

use egui::{pos2, vec2, Align2, Color32, Painter, Pos2, Rect, Stroke};
use serde_json::Value;

use super::data;
use super::fx;
use super::theme::{self, tint};

/// The families of sources a target is read by, in the order the run reads them.
pub const FAMILIES: [(&str, &str, &str); 8] = [
    ("evtx", "Event logs", "4688, Sysmon, PowerShell, services, tasks"),
    ("registry", "Registry", "BAM, UserAssist, ShimCache, Amcache, Run keys"),
    ("windows", "Windows artifacts", "Prefetch, SRUM, LNK, Jump Lists, PCA"),
    ("ntfs", "NTFS", "$MFT, the USN journal, index records"),
    ("logs", "System logs", "Journal and syslog"),
    ("activity", "User activity", "Audit, pacct, utmp and shell history"),
    ("jobs", "Jobs & services", "Cron, systemd, containers, cloud-init"),
    ("packages", "Packages", "Package manager logs"),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    Reading,
    Carving,
    Hunting,
    Writing,
    Found,
    Failed,
}

#[derive(Debug, Clone, PartialEq)]
pub enum PieceState {
    Waiting,
    Now,
    Done(String),
    Failed(String),
}

#[derive(Debug, Clone)]
pub struct Piece {
    pub kind: &'static str,
    pub name: String,
    pub state: PieceState,
}

#[derive(Debug, Clone, Default)]
pub struct Family {
    pub rows: u64,
    /// When it last gave rows, on the window's clock.
    pub lit_at: Option<f64>,
    /// Only contributions from this target drive motion. The tile count spans the run.
    contributed: bool,
}

#[derive(Debug, Clone)]
pub struct Carve {
    pub source: String,
    pub done: u64,
    pub of: u64,
    pub since: f64,
    pub recovered: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Recovery {
    Hive,
    Prefetch,
    Event,
    File,
}
impl Recovery {
    fn parse(name: &str) -> Option<Self> {
        match name {
            "hive" => Some(Self::Hive),
            "prefetch" => Some(Self::Prefetch),
            "orphan_evtx" => Some(Self::Event),
            "freed_mft" => Some(Self::File),
            _ => None,
        }
    }

    fn detail(self) -> (&'static str, Color32) {
        match self {
            Self::Hive => ("Registry hive", theme::TRAIL),
            Self::Prefetch => ("Prefetch", theme::DUSK),
            Self::Event => ("Orphan EVTX", theme::BROOM),
            Self::File => ("Freed MFT", theme::HEATHER),
        }
    }
}

fn recovery_cell(offset: u64, size: u64, cells: u32) -> Option<u32> {
    (offset < size && cells > 0).then(|| (u128::from(offset) * u128::from(cells) / u128::from(size)) as u32)
}

/// The run as its lines have told it so far.
#[derive(Debug, Clone)]
pub struct RunState {
    pub stage: Stage,
    pub stage_since: f64,
    /// When the hunt began, and how long its picture is held before what it found.
    pub hunting_since: Option<f64>,
    pub hunt_shown: f64,
    pub started: f64,
    pub pieces: Vec<Piece>,
    pub families: [Family; FAMILIES.len()],
    legacy_linux: bool,
    marks: Vec<(u64, Recovery, f64)>,
    pub target: String,
    pub targets_done: u64,
    pub targets_of: u64,
    pub rows: u64,
    pub carve: Option<Carve>,
    pub hunt_rows: u64,
    pub significant: u64,
    pub candidate: u64,
    pub findings: u64,
    pub rules: Vec<(String, u64)>,
    pub said: VecDeque<(f64, String)>,
    pub error: Option<String>,
    pub ended: Option<f64>,
    pub seconds: f64,
}

fn file_name(path: &str) -> String {
    path.rsplit(['\\', '/']).next().unwrap_or(path).to_string()
}

impl RunState {
    pub fn new(now: f64) -> RunState {
        RunState {
            stage: Stage::Reading,
            stage_since: now,
            hunting_since: None,
            hunt_shown: 5.5,
            started: now,
            pieces: Vec::new(),
            families: Default::default(),
            legacy_linux: false,
            marks: Vec::new(),
            target: String::new(),
            targets_done: 0,
            targets_of: 0,
            rows: 0,
            carve: None,
            hunt_rows: 0,
            significant: 0,
            candidate: 0,
            findings: 0,
            rules: Vec::new(),
            said: VecDeque::new(),
            error: None,
            ended: None,
            seconds: 0.0,
        }
    }

    fn stage(&mut self, s: Stage, now: f64) {
        if self.stage != s {
            self.stage = s;
            self.stage_since = now;
        }
    }

    pub fn say(&mut self, now: f64, text: impl Into<String>) {
        let text = text.into();
        if self.said.back().is_some_and(|(_, last)| *last == text) {
            return;
        }
        self.said.push_back((now - self.started, text));
        while self.said.len() > 60 {
            self.said.pop_front();
        }
    }

    fn piece(&mut self, name: &str, state: PieceState) {
        if let Some(p) = self.pieces.iter_mut().find(|p| p.name == name) {
            p.state = state;
        }
    }

    /// Takes a line of the run in.
    pub fn absorb(&mut self, ev: &Value, now: f64) {
        let s = |k: &str| ev.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
        let n = |k: &str| ev.get(k).and_then(|v| v.as_u64()).unwrap_or(0);
        match ev.get("event").and_then(|v| v.as_str()).unwrap_or("") {
            "start" => self.say(now, format!("caarea {} on {} threads", s("version"), n("threads"))),
            "inventory" => {
                for (key, kind) in [("images", "disk image"), ("archives", "package"), ("blobs", "raw bytes")] {
                    for p in ev.get(key).and_then(|v| v.as_array()).into_iter().flatten().filter_map(|v| v.as_str()) {
                        self.pieces.push(Piece { kind, name: p.to_string(), state: PieceState::Waiting });
                    }
                }
                let (i, a) = (self.pieces.iter().filter(|p| p.kind == "disk image").count(), self.pieces.iter().filter(|p| p.kind == "package").count());
                if i + a > 0 {
                    self.say(now, format!("found {} disk image(s) and {} package(s) to open", i, a));
                }
            }
            "image_start" => {
                self.stage(Stage::Reading, now);
                let name = s("image");
                self.piece(&name, PieceState::Now);
                self.say(now, format!("opening {}: its volumes and shadow copies", file_name(&name)));
            }
            "image_done" => {
                let name = s("image");
                let copies = n("shadow_copies");
                let detail = if copies > 0 { format!("{} · {} shadow copies", s("host"), copies) } else { s("host") };
                self.piece(&name, PieceState::Done(detail));
            }
            "image_failed" => {
                let name = s("image");
                self.say(now, format!("{} could not be read: {}", file_name(&name), s("why")));
                self.piece(&name, PieceState::Failed(s("why")));
            }
            "archive_start" => {
                let name = s("archive");
                self.piece(&name, PieceState::Now);
                self.say(now, format!("unpacking {}", file_name(&name)));
            }
            "archive_done" => {
                let name = s("archive");
                self.piece(&name, PieceState::Done(s("host")));
            }
            "carve_start" => {
                self.stage(Stage::Carving, now);
                self.marks.clear();
                self.carve = Some(Carve { source: s("source"), done: 0, of: n("of"), since: now, recovered: self.carve.as_ref().map(|c| c.recovered).unwrap_or(0) });
                self.say(now, format!("carving the raw bytes of {}", file_name(&s("source"))));
            }
            "carve_hit" if self.stage == Stage::Carving => {
                if let (Some(c), Some(offset), Some(kind)) = (&self.carve, ev["offset"].as_u64(), Recovery::parse(&s("kind"))) {
                    if c.source == s("source") && offset < c.of && self.marks.len() < 4096 {
                        self.marks.push((offset, kind, now));
                    }
                }
            }
            "carve_progress" => {
                if let Some(c) = self.carve.as_mut() {
                    c.done = n("done");
                    c.of = n("of").max(c.of);
                }
            }
            "carve_done" => {
                if let Some(c) = self.carve.as_mut() {
                    c.done = c.of;
                    c.recovered += n("recovered") + n("rows");
                }
                self.say(now, s("summary"));
                self.stage(Stage::Reading, now);
            }
            "targets" => self.targets_of = n("of"),
            "target_start" => {
                self.stage(Stage::Reading, now);
                self.target = s("target");
                self.targets_of = n("of").max(self.targets_of);
                for f in self.families.iter_mut() {
                    f.contributed = false;
                    f.lit_at = None;
                }
                let found = s("found");
                let how = if found.is_empty() || found == "live" { String::new() } else { format!(" ({})", found) };
                self.say(now, format!("reading {}{}", self.target, how));
            }
            "family" => {
                let key = s("family");
                let mut add = |index: usize, count: u64| {
                    if count > 0 {
                        let f = &mut self.families[index];
                        f.contributed = true;
                        f.rows += count;
                        f.lit_at = Some(now);
                        self.rows += count;
                    }
                };
                if key == "linux" {
                    if let Some(groups) = ev.get("groups").and_then(Value::as_object) {
                        for (i, (id, _, _)) in FAMILIES.iter().enumerate().skip(4) {
                            add(i, groups.get(*id).and_then(Value::as_u64).unwrap_or_default());
                        }
                    } else if n("rows") > 0 {
                        self.legacy_linux = true;
                        add(4, n("rows"));
                    }
                } else if let Some(i) = FAMILIES.iter().position(|(id, _, _)| *id == key) {
                    add(i, n("rows"));
                }
            }
            "target_done" => {
                self.targets_done = n("n");
                self.rows = n("total").max(self.rows);
            }
            "reading_done" => self.rows = n("rows"),
            "hunting" => {
                self.hunt_rows = n("rows");
                self.hunting_since = Some(now);
                self.stage(Stage::Hunting, now);
                self.say(now, format!("hunting {} rows", self.hunt_rows));
            }
            "writing" => {
                self.rows = n("rows");
                if self.stage != Stage::Hunting {
                    self.stage(Stage::Writing, now);
                }
                self.say(now, format!("writing {} rows", self.rows));
            }
            "hunt" => {
                self.significant = n("significant");
                self.candidate = n("candidate");
                self.findings = n("findings");
                self.rules = ev.get("rules").and_then(|v| v.as_array()).into_iter().flatten().filter_map(|r| Some((r.get("rule")?.as_str()?.to_string(), r.get("n")?.as_u64()?))).collect();
                self.rules.sort_by_key(|r| std::cmp::Reverse(r.1));
            }
            "end" => {
                self.rows = n("rows");
                self.seconds = ev.get("seconds").and_then(|v| v.as_f64()).unwrap_or(0.0);
                self.say(now, format!("done: {} rows in {}", self.rows, data::span(self.seconds)));
                if self.hunt_rows > 0 {
                    // the hunt is over in a moment: its picture is held, then what it found
                    let at = self.hunting_since.map(|h| (h + self.hunt_shown).max(now)).unwrap_or(now);
                    self.stage(Stage::Found, at);
                }
            }
            "error" => {
                self.error = Some(s("message"));
                self.stage(Stage::Failed, now);
            }
            _ => {}
        }
    }

    /// A run with nothing behind it, to show a picture (`--ui-demo`).
    pub fn demo(what: &str, now: f64) -> RunState {
        let mut r = RunState::new(now - 42.0);
        if what == "found" {
            r.hunt_shown = 0.0;
        }
        let feed = |r: &mut RunState, text: &str, at: f64| {
            if let Ok(v) = serde_json::from_str::<Value>(text) {
                r.absorb(&v, at);
            }
        };
        feed(&mut r, &format!(r#"{{"event":"start","version":"{}","threads":12}}"#, env!("CARGO_PKG_VERSION")), now - 42.0);
        feed(&mut r, r#"{"event":"inventory","images":["D:\\evidence\\SRV-WEB01.E01","D:\\evidence\\WS-FIN-07.vmdk"],"archives":["D:\\evidence\\WS-HR-12-kape.zip"],"blobs":[]}"#, now - 41.0);
        feed(&mut r, r#"{"event":"image_start","image":"D:\\evidence\\SRV-WEB01.E01"}"#, now - 40.0);
        feed(&mut r, r#"{"event":"image_done","image":"D:\\evidence\\SRV-WEB01.E01","host":"SRV-WEB01","shadow_copies":2}"#, now - 30.0);
        feed(&mut r, r#"{"event":"image_start","image":"D:\\evidence\\WS-FIN-07.vmdk"}"#, now - 29.0);
        if what == "carve" {
            feed(&mut r, r#"{"event":"carve_start","source":"WS-FIN-07.vmdk","of":127000000000}"#, now - 24.0);
            feed(&mut r, r#"{"event":"carve_progress","source":"WS-FIN-07.vmdk","done":52300000000,"of":127000000000}"#, now);
            return r;
        }
        feed(&mut r, r#"{"event":"image_done","image":"D:\\evidence\\WS-FIN-07.vmdk","host":"WS-FIN-07","shadow_copies":0}"#, now - 20.0);
        feed(&mut r, r#"{"event":"archive_start","archive":"D:\\evidence\\WS-HR-12-kape.zip"}"#, now - 19.0);
        feed(&mut r, r#"{"event":"archive_done","archive":"D:\\evidence\\WS-HR-12-kape.zip","host":"WS-HR-12"}"#, now - 15.0);
        feed(&mut r, r#"{"event":"targets","of":5}"#, now - 15.0);
        feed(&mut r, r#"{"event":"target_start","n":1,"of":5,"target":"SRV-WEB01/partition_1","found":"live"}"#, now - 14.0);
        feed(&mut r, r#"{"event":"family","family":"evtx","rows":48211}"#, now - 9.0);
        feed(&mut r, r#"{"event":"family","family":"registry","rows":6120}"#, now - 6.0);
        feed(&mut r, r#"{"event":"family","family":"windows","rows":2944}"#, now - 2.5);
        feed(&mut r, r#"{"event":"target_done","n":1,"of":5,"total":57275}"#, now - 2.0);
        feed(&mut r, r#"{"event":"target_start","n":2,"of":5,"target":"SRV-WEB01/partition_1_vss_0","found":"vss"}"#, now - 2.0);
        feed(&mut r, r#"{"event":"family","family":"evtx","rows":1310}"#, now - 0.4);
        if what == "read" {
            return r;
        }
        feed(&mut r, r#"{"event":"hunting","rows":184302}"#, now - 3.0);
        if what == "hunt" {
            return r;
        }
        feed(
            &mut r,
            r#"{"event":"hunt","findings":61,"judged":44,"significant":4,"candidate":40,"rules":[{"rule":"GEN-OFFICE-SHELL","n":1},{"rule":"PATH-SCRATCH","n":31},{"rule":"GEN-WEBSERVER-SHELL","n":2},{"rule":"NAM-RANDOM","n":9}]}"#,
            now - 1.6,
        );
        feed(&mut r, r#"{"event":"end","rows":184302,"seconds":96.4}"#, now - 1.6);
        r
    }
}

/// `41 % · 52.3 GB of 127.0 GB · about 6 min left`; no time left before eight seconds of carving.
pub fn carve_line(c: &Carve, now: f64) -> String {
    let gb = |b: u64| b as f64 / 1e9;
    if c.of == 0 {
        return format!("{:.1} GB read", gb(c.done));
    }
    let share = (c.done as f64 / c.of as f64).clamp(0.0, 1.0);
    let mut line = format!("{:.0} % · {:.1} GB of {:.1} GB", share * 100.0, gb(c.done), gb(c.of));
    let spent = now - c.since;
    if spent > 8.0 && share > 0.005 && share < 1.0 {
        line.push_str(&format!(" · about {} left", data::span(spent / share * (1.0 - share))));
    }
    line
}

/// A bar: filled to `share`, or, when the run has said no total, a light going along it.
pub fn bar(p: &Painter, rect: Rect, share: Option<f32>, time: f64, motion: bool, color: Color32) {
    p.rect_filled(rect, rect.height() * 0.5, theme::INK_DEEP);
    p.rect_stroke(rect, rect.height() * 0.5, Stroke::new(1.0, theme::LINE), egui::StrokeKind::Inside);
    let clip = p.with_clip_rect(rect);
    match share {
        Some(s) => {
            let fill = Rect::from_min_max(rect.min, pos2(rect.left() + rect.width() * s.clamp(0.0, 1.0), rect.bottom()));
            if fill.width() > 1.0 {
                fx::horizontal_gradient(&clip, fill, theme::mix(color, theme::INK, 0.45), color);
                if motion {
                    let x = fill.left() + ((time * 0.7).fract() as f32) * fill.width();
                    fx::glow_ellipse(&clip.with_clip_rect(fill), pos2(x, rect.center().y), 34.0, rect.height(), tint(theme::WOOL, 0.45));
                }
            }
        }
        None => {
            let t = if motion { (time * 0.45).fract() as f32 } else { 0.5 };
            let x = rect.left() - 60.0 + t * (rect.width() + 120.0);
            fx::glow_ellipse(&clip, pos2(x, rect.center().y), 70.0, rect.height(), tint(color, 0.8));
        }
    }
}

fn heading(p: &Painter, rect: Rect, title: &str, sub: &str, color: Color32) -> f32 {
    p.text(pos2(rect.center().x, rect.top() + 34.0), Align2::CENTER_CENTER, title, theme::sans(26.0), theme::WOOL);
    p.text(pos2(rect.center().x, rect.top() + 62.0), Align2::CENTER_CENTER, sub, theme::mono(13.0), color);
    rect.top() + 90.0
}

fn said_lines(p: &Painter, rect: Rect, state: &RunState, most: usize) {
    let lines: Vec<&(f64, String)> = state.said.iter().rev().take(most).collect();
    for (i, (at, text)) in lines.iter().enumerate() {
        let y = rect.bottom() - 10.0 - i as f32 * 18.0;
        if y < rect.top() {
            break;
        }
        let a = 1.0 - i as f32 / (most as f32 + 1.0);
        let clip = p.with_clip_rect(rect);
        clip.text(pos2(rect.left(), y), Align2::LEFT_CENTER, format!("{:>5.0} s", at), theme::mono(11.5), tint(theme::FAINT, a));
        clip.text(pos2(rect.left() + 58.0, y), Align2::LEFT_CENTER, super::short(text, 150), theme::sans(12.5), tint(if i == 0 { theme::WOOL } else { theme::DIM }, a));
    }
}

/// The evidence being read: the families of sources as tiles, lit as each gives its rows.
fn reading(p: &Painter, rect: Rect, s: &RunState, time: f64, motion: bool) {
    let sub = format!("{} rows so far · {}", thousands(s.rows), data::span(time - s.started));
    let mut y = heading(p, rect, "Reading the evidence", &sub, theme::TRAIL);
    let width = rect.width().min(980.0);
    let left = rect.center().x - width * 0.5;

    // the bar: the targets read of the targets to read
    let share = (s.targets_of > 0).then(|| (s.targets_done as f32 + 0.5 * (s.targets_done < s.targets_of) as u8 as f32) / s.targets_of as f32);
    bar(p, Rect::from_min_size(pos2(left, y), vec2(width, 10.0)), share, time, motion, theme::TRAIL);
    let what = if s.targets_of > 0 { format!("{} of {} · {}", s.targets_done.min(s.targets_of), s.targets_of, super::short(&s.target, 90)) } else { "opening what was given".to_string() };
    p.text(pos2(left, y + 24.0), Align2::LEFT_CENTER, what, theme::sans(12.5), theme::DIM);
    y += 46.0;

    // Two equal rows of four. Totals are cumulative, motion is per target.
    let tag = if width > 750. { 96. } else { 65. };
    let tile_w = (width - tag) * 0.25;
    for (i, (_, name, what)) in FAMILIES.iter().enumerate() {
        let f = &s.families[i];
        let row_y = y + (i / 4) as f32 * 62.;
        let (os, accent) = if i < 4 { ("WINDOWS", theme::TRAIL) } else { ("LINUX", theme::SNOW) };
        if i % 4 == 0 {
            p.text(pos2(left, row_y + 27.), Align2::LEFT_CENTER, os, theme::strong(if tag > 70. { 14. } else { 11. }), accent);
        }
        let r = Rect::from_min_size(pos2(left + tag + tile_w * (i % 4) as f32, row_y), vec2((tile_w - 6.).max(1.), 55.));
        let active = f.contributed;
        let c = if active { accent } else { theme::LINE };
        p.rect_filled(r, 7., theme::mix(theme::PANEL, accent, if active { 0.12 } else { 0. }));
        p.rect_stroke(r, 7., Stroke::new(1.2, c), egui::StrokeKind::Inside);
        let clip = p.with_clip_rect(r.shrink(5.));
        let label = if i == 4 && s.legacy_linux { "Linux total" } else { name };
        let number = if f.rows > 0 { thousands(f.rows) } else { "–".to_owned() };
        let compact = tile_w < 190.;
        let title = if compact { super::short(label, ((tile_w - 22.) / 7.) as usize) } else { label.to_string() };
        clip.text(r.left_top() + vec2(10., 16.), Align2::LEFT_CENTER, title, theme::strong(13.), if active { theme::WOOL } else { theme::DIM });
        clip.text(r.right_top() + vec2(-10., if compact { 38. } else { 16. }), Align2::RIGHT_CENTER, number, theme::mono(15.), if active { accent } else { theme::DIM });
        if !compact && !(i == 4 && s.legacy_linux) {
            clip.text(r.left_top() + vec2(10., 38.), Align2::LEFT_CENTER, super::short(what, ((tile_w - 30.) / 6.) as usize), theme::sans(11.), theme::DIM);
        }
        if active && motion {
            fx::sweep(p, r.shrink(1.), time + i as f64 * 0.64, 2.4, accent);
        }
    }
    y += 132.;

    // the pieces a run opens: images and packages
    let row_h = 24.0;
    let most = (((rect.bottom() - 150.0 - y) / row_h).floor().max(0.0) as usize).min(s.pieces.len());
    for (i, piece) in s.pieces.iter().take(most).enumerate() {
        let r = Rect::from_min_size(pos2(left, y + i as f32 * row_h), vec2(width, row_h));
        let (color, word) = match &piece.state {
            PieceState::Waiting => (theme::FAINT, "waiting".to_string()),
            PieceState::Now => (theme::TRAIL, "being opened".to_string()),
            PieceState::Done(d) if d.is_empty() => (theme::DIM, "opened".to_string()),
            PieceState::Done(d) => (theme::DIM, format!("opened · {}", d)),
            PieceState::Failed(why) => (theme::HEATHER, format!("not read: {}", why)),
        };
        if piece.state == PieceState::Now {
            p.rect_filled(r, 4.0, tint(theme::TRAIL_DEEP, 0.7));
            if motion {
                fx::glow_disc(p, pos2(r.left() + 10.0, r.center().y), 9.0, tint(theme::TRAIL, 0.5 * fx::pulse(time, 1.2)));
            }
        }
        fx::diamond(p, pos2(r.left() + 10.0, r.center().y), 3.5, color);
        let clip = p.with_clip_rect(r);
        clip.text(pos2(r.left() + 24.0, r.center().y), Align2::LEFT_CENTER, piece.kind, theme::sans(11.5), theme::FAINT);
        clip.text(pos2(r.left() + 110.0, r.center().y), Align2::LEFT_CENTER, super::short(&file_name(&piece.name), 60), theme::mono(12.5), theme::WOOL);
        clip.text(pos2(r.right() - 4.0, r.center().y), Align2::RIGHT_CENTER, super::short(&word, 70), theme::sans(12.0), color);
    }
    if s.pieces.len() > most && most > 0 {
        p.text(pos2(left + 24.0, y + most as f32 * row_h + 10.0), Align2::LEFT_CENTER, format!("and {} more", s.pieces.len() - most), theme::sans(11.5), theme::FAINT);
    }
    let area = Rect::from_min_max(pos2(left, y + most as f32 * row_h + 10.), pos2(left + width, rect.bottom() - 103.));
    source_lanes(p, area, s, time, motion);
    said_lines(p, Rect::from_min_max(pos2(left, rect.bottom() - 98.), pos2(left + width, rect.bottom() - 8.0)), s, 4);
}

/// Each lane represents a source family. Light shows activity and the reader's
/// progress messages supply the event count.
fn source_lanes(p: &Painter, area: Rect, s: &RunState, time: f64, motion: bool) {
    if area.height() < 124. || area.width() < 500. {
        return;
    }
    let p = &p.with_clip_rect(area);
    let extent = area.height().min(210.);
    let stage = Rect::from_center_size(area.center(), vec2(area.width(), extent));
    p.rect_filled(stage, 12., tint(theme::INK_DEEP, 0.84));
    let end = pos2(stage.right() - 183., stage.center().y);
    for (i, (family, (_, label, _))) in s.families.iter().zip(FAMILIES.iter()).enumerate() {
        let y = stage.top() + stage.height() * (i as f32 + 0.5) / FAMILIES.len() as f32;
        let label = if i == 4 && s.legacy_linux { "Linux total" } else { *label };
        let c = if !family.contributed {
            theme::TRACE
        } else if i < 4 {
            theme::TRAIL
        } else {
            theme::SNOW
        };
        let at = pos2(stage.left() + 164., y);
        let b = at.lerp(end, 0.34 + 0.085 * (i as f32 - 3.5).abs());
        // Keep the diagonal pointing right even in a narrow window.
        let join = (b.x + (y - end.y).abs()).min(end.x);
        let points = [at, pos2(b.x, y), pos2(join, end.y), end];
        p.add(egui::Shape::line(points.to_vec(), Stroke::new(1.3, tint(c, 0.52))));
        if family.contributed {
            fx::diamond(p, at, 4., c);
        }
        p.text(at - vec2(12., 0.), Align2::RIGHT_CENTER, label, theme::strong(12.), if family.contributed { theme::WOOL } else { theme::DIM });
        if motion && family.contributed {
            for j in 0..3 {
                let t = (time as f32 * (0.37 + i as f32 * 0.04) + j as f32 / 3. + i as f32 * 0.143).fract();
                let head = fx::along(&points, t);
                fx::streak(p, fx::along(&points, (t - 0.09).max(0.)), head, 3., c);
                fx::glow_disc(p, head, 15., tint(c, 0.56));
                fx::diamond(p, head, 3.8, theme::WOOL);
            }
        }
    }
    let c = end + vec2(84., 0.);
    fx::glow_ellipse(p, c, 113., extent / 2., tint(theme::TRAIL, 0.25));
    fx::diamond(p, end, 6., theme::TRAIL);
    p.text(c - vec2(0., 14.), Align2::CENTER_CENTER, "TIMELINE", theme::strong(12.), theme::TRAIL);
    p.text(c + vec2(0., 11.), Align2::CENTER_CENTER, thousands(s.rows), theme::mono(22.), theme::WOOL);
}

/// A disk being carved: its blocks, the light that reads them, and what turns up.
fn carving(p: &Painter, rect: Rect, s: &RunState, time: f64, motion: bool) {
    let Some(c) = &s.carve else { return };
    let y = heading(p, rect, "Carving what no file system points to", &carve_line(c, time), theme::SNOW);
    let width = rect.width().min(980.0);
    let left = rect.center().x - width * 0.5;
    let share = (c.of > 0).then(|| (c.done as f64 / c.of as f64) as f32);
    bar(p, Rect::from_min_size(pos2(left, y), vec2(width, 10.0)), share, time, motion, theme::SNOW);
    p.text(pos2(left, y + 24.0), Align2::LEFT_CENTER, super::short(&file_name(&c.source), 100), theme::mono(12.5), theme::DIM);
    p.text(pos2(left + width, y + 24.0), Align2::RIGHT_CENTER, "hives · event log chunks · MFT and journal records · Prefetch", theme::sans(11.5), theme::FAINT);

    // the disk, block by block: read ones are lit, the head runs where the bytes are
    let grid = Rect::from_min_max(pos2(left, y + 46.0), pos2(left + width, rect.bottom() - 150.0));
    if grid.height() > 40.0 && grid.width() >= 16.0 {
        let cell = 16.0;
        let cols = (grid.width() / cell).floor() as u32;
        let rows = (grid.height() / cell).floor() as u32;
        let total = (cols * rows).max(1);
        let head = (share.unwrap_or(0.0) * total as f32) as u32;
        let mut cells = std::collections::BTreeMap::new();
        for &(offset, kind, at) in &s.marks {
            if let Some(ix) = recovery_cell(offset, c.of, total) {
                // Keep freed records visible when a later hive shares this cell.
                let cell = cells.entry(ix).or_insert((kind, at));
                if kind as u8 >= cell.0 as u8 {
                    *cell = (kind, at);
                }
            }
        }
        for i in 0..total {
            let (cx, cy) = (i % cols, i / cols);
            let r = Rect::from_min_size(pos2(grid.left() + cx as f32 * cell, grid.top() + cy as f32 * cell), vec2(cell - 3.0, cell - 3.0));
            let h = fx::hash(i * 7 + 3);
            let read = i < head;
            if let Some(&(kind, found)) = cells.get(&i) {
                let flash = if motion { (1. - (time - found) as f32 / 1.1).clamp(0., 1.) } else { 0. };
                let color = kind.detail().1;
                fx::glow_disc(p, r.center(), 13. + 16. * flash, tint(color, 0.38 + flash * 0.42));
                p.rect_filled(r, 2., theme::mix(color, theme::WOOL, flash * 0.38));
                continue;
            }
            let near = if read { (1.0 - (head - i) as f32 / (cols as f32 * 1.5)).clamp(0.0, 1.0) } else { 0.0 };
            let color = if read { theme::mix(theme::LINE, theme::SNOW, 0.12 + 0.5 * near) } else { tint(theme::LINE_SOFT, 0.7 + 0.3 * h) };
            p.rect_filled(r, 2.0, color);
        }
        if width >= 600. {
            for (i, kind) in [Recovery::Hive, Recovery::Prefetch, Recovery::Event, Recovery::File].into_iter().enumerate() {
                let (label, col) = kind.detail();
                let a = pos2(left + 8. + i as f32 * 130., grid.bottom() + 11.);
                let seen = s.marks.iter().any(|m| m.1 == kind);
                fx::diamond(p, a, 5., if seen { col } else { theme::LINE });
                p.text(a + vec2(12., 0.), Align2::LEFT_CENTER, label, theme::strong(12.), if seen { col } else { theme::FAINT });
            }
            if width > 850. {
                if let Some((offset, kind, _)) = s.marks.last() {
                    let (name, col) = kind.detail();
                    p.text(pos2(left + width, grid.bottom() + 11.), Align2::RIGHT_CENTER, format!("{name}  ·  0x{offset:X}"), theme::mono(13.), col);
                }
            }
        }
        if share.is_some() {
            let (cx, cy) = (head.min(total - 1) % cols, head.min(total - 1) / cols);
            let at = pos2(grid.left() + cx as f32 * cell + cell * 0.5, grid.top() + cy as f32 * cell + cell * 0.5);
            fx::glow_disc(p, at, 26.0, tint(theme::WOOL, if motion { 0.5 + 0.3 * fx::pulse(time, 0.7) } else { 0.6 }));
        }
    }
    said_lines(p, Rect::from_min_max(pos2(left, rect.bottom() - 124.0), pos2(left + width, rect.bottom() - 8.0)), s, 6);
}

/// One of the trails the hunt runs along: level, a step, level, as the lanes of the logo.
fn hunt_lane(field: Rect, lane: u32, lanes: u32) -> Vec<Pos2> {
    let mut pts = Vec::new();
    let steps = 6u32;
    let gap = field.height() / lanes as f32;
    let mut y = field.top() + gap * (lane as f32 + 0.5);
    let mut x = field.left();
    pts.push(pos2(x, y));
    let run = field.width() / steps as f32;
    for i in 0..steps {
        // up, then down: a trail wanders and comes back
        let sign = if (i + lane).is_multiple_of(2) { 1.0 } else { -1.0 };
        let rise = sign * gap * (0.5 + 0.9 * fx::hash(lane * 31 + i * 5));
        let flat = run * (0.4 + 0.3 * fx::hash(lane * 7 + i));
        pts.push(pos2(x + flat, y));
        pts.push(pos2(x + flat + rise.abs().min(run * 0.3), y + rise));
        x += run;
        y += rise;
        pts.push(pos2(x, y));
    }
    pts
}

/// What the hunt weighs, said one after another while it runs.
const HUNT_WEIGHS: [&str; 7] = ["the wrong parent", "shells from Office", "shells from web servers", "services starting shells", "dead creators", "look-alike names", "scratch folders"];

/// The rows being hunted: the hound over its trails, scents running every one of them, a
/// front of light that crosses the field, and what stands out bursting as the front passes.
fn hunting(p: &Painter, rect: Rect, s: &RunState, time: f64, motion: bool, logo: Option<egui::TextureId>) {
    let since = (time - s.hunting_since.unwrap_or(s.stage_since)).max(0.0);
    heading(p, rect, "On the scent", &format!("Checking {} rows against process rules", thousands(s.hunt_rows)), theme::BROOM);
    let field = Rect::from_min_max(pos2(rect.left(), rect.top() + 132.0), pos2(rect.right(), rect.bottom() - 138.0));
    if field.height() < 120.0 {
        return;
    }
    let clip = p.with_clip_rect(field);
    const LANES: u32 = 11;
    const CYCLE: f64 = 3.4;
    let front_t = if motion { (since / CYCLE).fract() as f32 } else { 0.62 };
    let front_x = field.left() + front_t * field.width();
    // the front: the nose, as a beam that crosses the field
    fx::glow_ellipse(&clip, pos2(front_x, field.center().y), 120.0, field.height() * 0.62, tint(theme::TRAIL, 0.15));
    fx::glow_ellipse(&clip, pos2(front_x, field.center().y), 26.0, field.height() * 0.55, tint(theme::WOOL, 0.10));

    for lane in 0..LANES {
        let pts = hunt_lane(field, lane, LANES);
        let green = matches!(lane, 3 | 5 | 6);
        if green {
            clip.add(egui::Shape::line(pts.clone(), Stroke::new(8.0, tint(theme::TRAIL, 0.10))));
        }
        clip.add(egui::Shape::line(pts.clone(), Stroke::new(if green { 2.2 } else { 1.2 }, tint(if green { theme::TRAIL } else { theme::TRACE }, if green { 0.75 } else { 0.5 }))));
        if motion {
            // two scents on every trail, each at its own pace
            for k in 0..2u32 {
                let speed = 0.06 + 0.06 * fx::hash(lane * 3 + k) as f64;
                let t = (time * speed + fx::hash(lane * 11 + k) as f64).fract() as f32;
                let (head, tail) = (fx::along(&pts, t), fx::along(&pts, (t - 0.07).max(0.0)));
                let c = if green {
                    theme::TRAIL
                } else if k == 0 {
                    theme::DUSK
                } else {
                    theme::SNOW
                };
                fx::streak(&clip, tail, head, if green { 4.5 } else { 3.0 }, c);
                fx::glow_disc(&clip, head, if green { 18.0 } else { 12.0 }, tint(c, 0.5));
            }
        }
        // the processes on the trail: lit as the front passes, and what stands out bursts
        for k in 0..4u32 {
            let at = (0.07 + 0.23 * k as f32 + 0.08 * fx::hash(lane * 17 + k)).min(0.98);
            let pos = fx::along(&pts, at);
            let rel = (pos.x - field.left()) / field.width();
            let passed = if motion { (front_t - rel).rem_euclid(1.0) * CYCLE as f32 } else { 0.5 };
            let lit = (1.0 - passed / 2.6).clamp(0.0, 1.0);
            // Do not suggest hits until the engine actually reports matching rows.
            let flagged = (lane + k * LANES) < s.candidate.saturating_add(s.significant).min((LANES * 4) as u64) as u32;
            if !flagged {
                if lit > 0.0 {
                    fx::glow_disc(&clip, pos, 10.0 * lit, tint(theme::TRAIL, 0.45 * lit));
                }
                clip.circle_filled(pos, 2.6, tint(theme::WOOL, 0.3 + 0.7 * lit));
                continue;
            }
            let c = if ((lane + k * LANES) as u64) < s.significant { theme::HEATHER } else { theme::BROOM };
            if passed < 1.3 {
                let g = fx::ease(passed / 1.3);
                let fade = 1.0 - passed / 1.3;
                for branch in -2..=2 {
                    let bend = vec2(16.0, branch as f32 * 13.0);
                    let head = pos + bend * g + vec2(95.0 * g, 0.0);
                    fx::streak(&clip, head - vec2(35.0, 0.0), head, 2.0, tint(c, 0.85 * fade));
                    fx::diamond(&clip, head, 3.0, tint(theme::WOOL, 0.82 * fade));
                }
            }
            fx::glow_disc(&clip, pos, 12.0 + 20.0 * lit, tint(c, 0.22 + 0.45 * lit));
            fx::diamond(&clip, pos, 4.5 + 3.5 * lit, tint(c, 0.5 + 0.5 * lit));
        }
    }

    // the hound, over its trails
    if let Some(tex) = logo {
        let aspect = fx::LOGO_ASPECT / fx::LOGO_HOUND;
        let w = (field.width() * 0.46).min(field.height() * 0.9 * aspect);
        let hound = Rect::from_center_size(field.center(), vec2(w, w / aspect));
        let breath = if motion { fx::pulse(time, 2.2) } else { 0.5 };
        clip.rect_filled(hound.expand(6.0), 18.0, tint(theme::INK_DEEP, 0.5));
        fx::glow_ellipse(&clip, hound.center(), w * 0.62, hound.height() * 0.75, tint(theme::TRAIL, 0.12 + 0.10 * breath));
        clip.image(tex, hound, Rect::from_min_max(pos2(0.0, 0.0), pos2(1.0, fx::LOGO_HOUND)), Color32::WHITE);
        if motion {
            // a light that runs the hound from tail to nose, and the sparks off its nose
            let over = clip.with_clip_rect(hound.intersect(field));
            let x = hound.left() + (time * 0.5).fract() as f32 * hound.width();
            fx::glow_ellipse(&over, pos2(x, hound.center().y), 70.0, hound.height() * 0.5, tint(theme::WOOL, 0.16));
            let nose = pos2(hound.left() + hound.width() * 0.735, hound.top() + hound.height() * 0.185);
            fx::glow_disc(&clip, nose, 16.0 + 8.0 * breath, tint(theme::BROOM, 0.55));
            for i in 0..22u32 {
                let life = ((time * (0.5 + 0.5 * fx::hash(i) as f64) + fx::hash(i + 50) as f64).fract()) as f32;
                let ang = (fx::hash(i + 7) - 0.5) * 0.9;
                let reach = 40.0 + 260.0 * fx::hash(i + 21);
                let at = nose + vec2(ang.cos(), ang.sin()) * reach * life;
                clip.circle_filled(at, 2.2 * (1.0 - life) + 0.6, tint(if i % 3 == 0 { theme::BROOM } else { theme::TRAIL }, 0.9 * (1.0 - life)));
            }
        }
    }
    clip.line_segment([pos2(front_x, field.top()), pos2(front_x, field.bottom())], Stroke::new(1.0, tint(theme::WOOL, 0.28)));

    // what is being weighed, one after another
    let now_ix = if motion { (since / 0.7) as usize % HUNT_WEIGHS.len() } else { 0 };
    let y = field.bottom() + 20.0;
    let total: f32 = HUNT_WEIGHS.iter().map(|w| w.len() as f32 * 7.4 + 26.0).sum();
    let mut x = rect.center().x - total * 0.5;
    for (i, w) in HUNT_WEIGHS.iter().enumerate() {
        let width = w.len() as f32 * 7.4 + 26.0;
        let on = i == now_ix;
        if on {
            fx::glow_ellipse(p, pos2(x + width * 0.5, y), width * 0.6, 14.0, tint(theme::BROOM, 0.25));
        }
        p.text(pos2(x + width * 0.5, y), Align2::CENTER_CENTER, *w, theme::sans(13.0), if on { theme::BROOM } else { theme::FAINT });
        x += width;
    }
    said_lines(p, Rect::from_min_max(pos2(rect.center().x - 380.0, rect.bottom() - 96.0), pos2(rect.center().x + 380.0, rect.bottom() - 8.0)), s, 3);
}

/// What the hunt found, as the run ends: the two figures bursting out, the rules as bars.
fn found(p: &Painter, rect: Rect, s: &RunState, time: f64, motion: bool, logo: Option<egui::TextureId>) {
    let since = (time - s.stage_since).max(0.0);
    let grow = if motion { fx::ease((since / 1.3) as f32) } else { 1.0 };
    let c = pos2(rect.center().x, rect.top() + rect.height() * 0.42);
    // the hound behind it all, faint
    if let Some(tex) = logo {
        let aspect = fx::LOGO_ASPECT / fx::LOGO_HOUND;
        let w = (rect.width() * 0.8).min((rect.height() - 120.0) * aspect);
        let hound = Rect::from_center_size(pos2(c.x, rect.center().y), vec2(w, w / aspect));
        p.image(tex, hound, Rect::from_min_max(pos2(0.0, 0.0), pos2(1.0, fx::LOGO_HOUND)), Color32::from_white_alpha(22));
    }
    p.text(pos2(c.x, rect.top() + 60.0), Align2::CENTER_CENTER, "What the hunt found", theme::sans(28.0), theme::WOOL);
    let figure = |x: f32, n: u64, word: &str, color: Color32, turn: f32| {
        let at = pos2(x, c.y - 30.0);
        let shown = (n as f32 * grow).round() as u64;
        if n > 0 {
            fx::glow_ellipse(p, at, 190.0, 120.0, tint(color, 0.18 + if motion { 0.10 * fx::pulse(time, 2.4) } else { 0.0 }));
            // rays that turn behind the figure
            let spin = if motion { time as f32 * 0.25 * turn } else { 0.0 };
            for a in 0..18u32 {
                let ang = a as f32 * std::f32::consts::TAU / 18.0 + spin;
                let d = vec2(ang.cos(), ang.sin() * 0.72);
                let long = if a % 2 == 0 { 176.0 } else { 150.0 };
                p.line_segment([at + d * 112.0 * grow.max(0.2), at + d * long * grow.max(0.2)], Stroke::new(if a % 2 == 0 { 2.0 } else { 1.2 }, tint(color, 0.34)));
            }
            // the burst as it lands
            if motion {
                for k in 0..3u32 {
                    let t = (since as f32 - 0.25 * k as f32) / 1.5;
                    if (0.0..1.0).contains(&t) {
                        p.circle_stroke(at, 40.0 + 260.0 * fx::ease(t), Stroke::new(2.4, tint(color, 0.7 * (1.0 - t))));
                    }
                }
            }
        }
        p.text(at, Align2::CENTER_CENTER, thousands(shown), theme::mono(96.0), if n > 0 { color } else { theme::FAINT });
        p.text(pos2(x, c.y + 42.0), Align2::CENTER_CENTER, word, theme::sans(17.0), theme::DIM);
    };
    figure(c.x - 220.0, s.significant, "significant", theme::HEATHER, 1.0);
    figure(c.x + 220.0, s.candidate, "candidate", theme::BROOM, -1.0);
    p.text(pos2(c.x, c.y + 86.0), Align2::CENTER_CENTER, format!("{} rows · {} findings · {}", thousands(s.rows), thousands(s.findings), data::span(s.seconds)), theme::mono(13.0), theme::DIM);
    // the rules that fired, each a bar
    let most = s.rules.iter().map(|r| r.1).max().unwrap_or(1).max(1) as f32;
    let mut y = c.y + 126.0;
    for (i, (rule, n)) in s.rules.iter().take(8).enumerate() {
        if y > rect.bottom() - 18.0 {
            break;
        }
        let g = if motion { fx::ease(((since as f32 - 0.5 - 0.12 * i as f32) / 0.8).clamp(0.0, 1.0)) } else { 1.0 };
        let bar = Rect::from_min_size(pos2(c.x - 40.0, y - 6.0), vec2(300.0 * (*n as f32 / most) * g, 12.0));
        p.text(pos2(c.x - 52.0, y), Align2::RIGHT_CENTER, rule, theme::mono(12.5), theme::WOOL);
        p.rect_filled(bar, 3.0, tint(theme::BROOM, 0.75));
        fx::glow_disc(p, bar.right_center(), 9.0, tint(theme::BROOM, 0.5 * g));
        p.text(pos2(bar.right() + 10.0, y), Align2::LEFT_CENTER, n.to_string(), theme::mono(12.5), theme::BROOM);
        y += 22.0;
    }
    // what was found falls over the picture as it opens
    if motion && since < 3.2 {
        for i in 0..(s.findings.min(70) as u32) {
            let fall = since as f32 * (160.0 + 260.0 * fx::hash(i + 99));
            let at = pos2(rect.left() + fx::hash(i) * rect.width() + 30.0 * ((since as f32 * 2.0 + i as f32).sin()), rect.top() - 20.0 + fall);
            let sig = (i as u64) < s.significant.min(70);
            fx::diamond(p, at, 4.0 + 3.0 * fx::hash(i + 3), tint(if sig { theme::HEATHER } else { theme::BROOM }, 0.85 * (1.0 - since as f32 / 3.2)));
        }
    }
}

fn failed(p: &Painter, rect: Rect, s: &RunState) {
    let c = rect.center();
    p.text(c + vec2(0.0, -30.0), Align2::CENTER_CENTER, "The run stopped", theme::sans(26.0), theme::HEATHER);
    let why = s.error.clone().or_else(|| s.said.back().map(|(_, t)| t.clone())).unwrap_or_default();
    p.text(c + vec2(0.0, 10.0), Align2::CENTER_CENTER, super::short(&why, 160), theme::sans(14.0), theme::WOOL);
}

/// `184,302`
pub fn thousands(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, ch) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

/// The picture of the run, over the whole of `rect`.
pub fn draw(p: &Painter, rect: Rect, s: &RunState, time: f64, motion: bool, logo: Option<egui::TextureId>) {
    let p = &p.with_clip_rect(rect);
    fx::backdrop(p, rect, time, motion);
    fx::dust(p, rect, time, motion, 30);
    // a veil, so the words read over the mountains
    p.rect_filled(rect, 0.0, tint(theme::INK_DEEP, 0.45));
    match s.stage {
        Stage::Reading | Stage::Writing => reading(p, rect, s, time, motion),
        Stage::Carving => carving(p, rect, s, time, motion),
        Stage::Hunting => hunting(p, rect, s, time, motion, logo),
        // found, but the picture of the hunt has not had its time yet
        Stage::Found if time < s.stage_since => hunting(p, rect, s, time, motion, logo),
        Stage::Found => found(p, rect, s, time, motion, logo),
        Stage::Failed => failed(p, rect, s),
    }
}

/// The run in one line and a bar, for a band under rows that can still be read.
pub fn band(p: &Painter, rect: Rect, s: &RunState, time: f64, motion: bool) {
    let p = &p.with_clip_rect(rect);
    p.rect_filled(rect, 0.0, theme::PANEL);
    let (title, share, color, line) = match s.stage {
        Stage::Reading | Stage::Writing => (
            "Reading the evidence",
            (s.targets_of > 0).then(|| s.targets_done as f32 / s.targets_of as f32),
            theme::TRAIL,
            format!("{} rows · {} of {} · {}", thousands(s.rows), s.targets_done, s.targets_of, super::short(&s.target, 70)),
        ),
        Stage::Carving => {
            ("Carving", s.carve.as_ref().filter(|c| c.of > 0).map(|c| (c.done as f64 / c.of as f64) as f32), theme::SNOW, s.carve.as_ref().map(|c| carve_line(c, time)).unwrap_or_default())
        }
        Stage::Hunting => ("On the scent", None, theme::BROOM, format!("{} rows", thousands(s.hunt_rows))),
        Stage::Found => ("What the hunt found", Some(1.0), theme::HEATHER, format!("{} significant · {} candidate", s.significant, s.candidate)),
        Stage::Failed => ("The run stopped", Some(0.0), theme::HEATHER, s.error.clone().unwrap_or_default()),
    };
    p.text(rect.left_top() + vec2(16.0, 20.0), Align2::LEFT_CENTER, title, theme::sans(15.0), theme::WOOL);
    p.text(rect.left_top() + vec2(16.0, 42.0), Align2::LEFT_CENTER, line, theme::mono(12.0), color);
    bar(p, Rect::from_min_max(pos2(rect.left() + 16.0, rect.top() + 58.0), pos2(rect.right() - 130.0, rect.top() + 66.0)), share, time, motion, color);
    said_lines(p, Rect::from_min_max(pos2(rect.left() + 16.0, rect.top() + 72.0), pos2(rect.right() - 130.0, rect.bottom() - 2.0)), s, 2);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_sources_never_emit_and_motion_does_not_follow_counts_between_targets() {
        let mut r = RunState::new(0.);
        for (n, windows, linux) in [(1, 21, 0), (2, 0, 7), (3, 5, 0), (4, 0, 0)] {
            r.absorb(&serde_json::json!({"event":"target_start","n":n,"of":4}), n as f64);
            for (i, (kind, _, _)) in FAMILIES.iter().enumerate() {
                let rows = match *kind {
                    "logs" => linux,
                    "evtx" => windows,
                    _ => 0,
                };
                r.absorb(&serde_json::json!({"event":"family","family":kind,"rows":rows}), n as f64);
                assert_eq!(r.families[i].contributed, rows > 0);
                assert_eq!(r.families[i].lit_at.is_some(), rows > 0);
            }
        }
        assert_eq!((r.rows, r.families[0].rows, r.families[4].rows), (33, 26, 7));
    }

    #[test]
    fn grid_uses_real_offsets_and_resets_at_each_volume() {
        assert_eq!(recovery_cell(77, 100, 8), Some(6));
        assert_eq!(recovery_cell(u64::MAX - 1, u64::MAX, 10), Some(9));
        assert_eq!(recovery_cell(0, 0, 10), None);
        assert_eq!(recovery_cell(100, 100, 10), None);
        let mut r = RunState::new(0.);
        r.absorb(&serde_json::json!({"event":"carve_start","source":"a","of":100}), 1.);
        for (src, offset) in [("b", 20), ("a", 100), ("a", 25)] {
            r.absorb(&serde_json::json!({"event":"carve_hit","source":src,"offset":offset,"kind":"freed_mft"}), 2.);
        }
        assert_eq!(r.marks, [(25, Recovery::File, 2.)]);
        r.absorb(&serde_json::json!({"event":"carve_start","source":"b","of":90}), 3.);
        assert!(r.marks.is_empty());
    }

    #[test]
    fn linux_details_sum_once_and_only_real_sources_light_up() {
        let mut r = RunState::new(0.);
        r.absorb(&serde_json::json!({"event":"family","family":"linux","rows":8,"groups":{"jobs":3,"logs":5}}), 1.);
        assert_eq!(r.rows, 8);
        assert_eq!(r.families.map(|f| f.rows), [0, 0, 0, 0, 5, 0, 3, 0]);
        let mut legacy = RunState::new(0.);
        legacy.absorb(&serde_json::json!({"event":"family","family":"linux","rows":9}), 1.);
        assert!(legacy.legacy_linux);
        assert_eq!(legacy.rows, 9);
    }

    #[test]
    fn the_lines_of_a_run_become_what_the_window_draws() {
        let mut r = RunState::new(0.0);
        let feed = |r: &mut RunState, t: &str, at: f64| r.absorb(&serde_json::from_str(t).unwrap(), at);
        feed(&mut r, r#"{"event":"inventory","images":["D:\\a.E01"],"archives":["D:\\k.zip"],"blobs":[]}"#, 0.1);
        assert_eq!(r.pieces.len(), 2);
        feed(&mut r, r#"{"event":"image_start","image":"D:\\a.E01"}"#, 0.2);
        assert_eq!(r.pieces[0].state, PieceState::Now);
        feed(&mut r, r#"{"event":"carve_start","source":"a.E01","of":1000}"#, 1.0);
        feed(&mut r, r#"{"event":"carve_progress","source":"a.E01","done":250,"of":1000}"#, 2.0);
        assert_eq!(r.stage, Stage::Carving);
        assert_eq!(r.carve.as_ref().map(|c| (c.done, c.of)), Some((250, 1000)));
        feed(&mut r, r#"{"event":"carve_done","source":"a.E01","summary":"2 hives","rows":3,"recovered":2}"#, 3.0);
        feed(&mut r, r#"{"event":"image_done","image":"D:\\a.E01","host":"SRV01","shadow_copies":2}"#, 3.0);
        assert_eq!(r.pieces[0].state, PieceState::Done("SRV01 · 2 shadow copies".into()));
        feed(&mut r, r#"{"event":"target_start","n":1,"of":2,"target":"a/partition_0","found":"live"}"#, 4.0);
        feed(&mut r, r#"{"event":"family","family":"evtx","rows":120}"#, 5.0);
        feed(&mut r, r#"{"event":"family","family":"registry","rows":0}"#, 5.0);
        assert_eq!((r.families[0].rows, r.families[0].lit_at, r.families[1].lit_at), (120, Some(5.0), None));
        feed(&mut r, r#"{"event":"target_done","n":1,"of":2,"total":120}"#, 5.0);
        assert_eq!((r.targets_done, r.targets_of, r.rows), (1, 2, 120));
        feed(&mut r, r#"{"event":"hunting","rows":120}"#, 6.0);
        assert_eq!(r.stage, Stage::Hunting);
        feed(&mut r, r#"{"event":"writing","rows":120}"#, 6.5);
        assert_eq!(r.stage, Stage::Hunting, "the picture of the hunt stays while the timeline is written");
        feed(&mut r, r#"{"event":"hunt","findings":3,"significant":1,"candidate":2,"rules":[{"rule":"A","n":1},{"rule":"B","n":2}]}"#, 7.0);
        feed(&mut r, r#"{"event":"end","rows":120,"seconds":7.0}"#, 7.0);
        assert_eq!((r.stage, r.significant, r.candidate), (Stage::Found, 1, 2));
        assert_eq!(r.rules[0], ("B".to_string(), 2));
    }

    #[test]
    fn carving_says_how_far_it_is_and_no_time_left_too_early() {
        let c = Carve { source: "x".into(), done: 52_300_000_000, of: 127_000_000_000, since: 0.0, recovered: 0 };
        assert_eq!(carve_line(&c, 4.0), "41 % · 52.3 GB of 127.0 GB");
        assert!(carve_line(&c, 300.0).starts_with("41 % · 52.3 GB of 127.0 GB · about 7 min"), "{}", carve_line(&c, 300.0));
        assert_eq!(thousands(184302), "184,302");
        assert_eq!(thousands(999), "999");
        for what in ["read", "carve", "hunt", "found"] {
            let d = RunState::demo(what, 100.0);
            assert_eq!(
                d.stage,
                match what {
                    "read" => Stage::Reading,
                    "carve" => Stage::Carving,
                    "hunt" => Stage::Hunting,
                    _ => Stage::Found,
                }
            );
        }
    }
}
