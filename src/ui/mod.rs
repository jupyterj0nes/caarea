//! The window (`caarea --ui`, or a double click): evidence dropped on it becomes a case, what
//! is under it is said before anything is read, a run reads it in a process of its own while
//! the window shows what it is doing, and the timeline it writes is read here: row by row,
//! with filters a right click makes, and as the processes of each host, a tree to walk with
//! the time each one lived. The selected branch can be previewed and exported for a client.

pub mod agentlink;
pub mod selection;
pub mod case;
pub mod data;
pub mod fx;
pub mod lab;
pub mod lore;
pub mod presentation;
pub mod procs;
pub mod rites;
pub mod rules;
pub mod runner;
pub mod story;
pub mod theme;
pub mod timeline;
pub mod work;

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, TryRecvError};
use std::sync::Arc;

use egui::{pos2, vec2, Align2, Color32, Rect, Sense, Stroke};

use crate::ingest::inventory::{self, Found};
use agentlink::Named;
use case::Case;
use data::{Ask, Clause, Mark, Timeline};
use theme::tint;

/// How the window opens.
#[derive(Debug, Clone, Default)]
pub struct StartOptions {
    pub timelines: Vec<PathBuf>,
    /// A case to open, or the file a new case is kept in.
    pub case: Option<PathBuf>,
    /// Evidence that waits to be read (`-d`, `-f` with `--ui`).
    pub evidence: Vec<PathBuf>,
    /// Read what waits without asking (`--ui-go`).
    pub go: bool,
    /// `timeline` or `processes`.
    pub view: Option<String>,
    pub host: Option<String>,
    /// The row selected when the timeline has opened: the first whose time starts so (`--ui-row`).
    pub row: Option<String>,
    /// The logon session the processes open on, by its id (`--ui-session`).
    pub session: Option<String>,
    /// The file the rules of the analyst's own are kept in; none: they are not kept.
    pub rules: Option<PathBuf>,
    /// Fire the rules once the timeline has opened (`--ui-fire`).
    pub fire: bool,
    /// Open the hunt on this rule of the analyst's (`--ui-rule`).
    pub rule: Option<String>,
    /// Only the rows named (`--ui-event`, `--ui-events-file`).
    pub named: Vec<Named>,
    /// Filters (`--ui-filter`).
    pub filters: Vec<Clause>,
    /// A picture of a run with no run going on: `read`, `carve`, `hunt`, `found`.
    pub demo: Option<String>,
    /// Open on the dialog that takes the timeline to agentc00pr.
    pub agent: bool,
    /// Open on the dialog that asks the hunt its dates.
    pub hunt: bool,
    /// Motion off.
    pub still: bool,
    /// Motion kept on where the window turns it off by itself: drawn by the CPU, or after
    /// frames that were slow for a while (`--ui-motion`).
    pub motion: bool,
    /// The CPU draws the window (set by `run` from the renderer it picked).
    pub on_cpu: bool,
    /// The size of the picture `--ui-renderer picture` draws, in points (`--ui-shot-size`).
    pub shot_size: Option<(f32, f32)>,
    /// The tracks opened into every source of execution (`--ui-sources`).
    pub sources: bool,
    /// `glow`, `software` or `picture`; decided from the machine when empty.
    pub renderer: Option<String>,
    /// Save a picture of the window here and close.
    pub shot: Option<PathBuf>,
    pub shot_after: Option<f64>,
    /// Pixels for each point of the picture `--ui-renderer picture` draws (`--ui-shot-scale`).
    pub shot_scale: f32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum View {
    Timeline,
    Processes,
    /// The rules of the analyst's own, to write and to fire.
    Hunt,
}

impl View {
    /// The word a case and `--ui-view` know it by.
    pub fn word(self) -> &'static str {
        match self {
            View::Timeline => "timeline",
            View::Processes => "processes",
            View::Hunt => "hunt",
        }
    }

    pub fn of(word: Option<&str>) -> View {
        match word {
            Some("processes") => View::Processes,
            Some("hunt") => View::Hunt,
            _ => View::Timeline,
        }
    }
}

/// What a click asks for; done after the frame is drawn.
pub enum Action {
    /// Paths dropped or picked: a case, timelines or evidence.
    Take(Vec<PathBuf>),
    View(View),
    Host(Option<usize>),
    Select(usize),
    Pick(usize, egui::Modifiers),
    ClearSelection,
    Focus(usize, usize),
    Verdict(usize, &'static str),
    Note(usize, String),
    Window(Option<(f64, f64)>),
    ScrollTo(usize),
    Refilter,
    /// Adds a filter, or lets it go when the rows are already narrowed by it.
    Clause(Clause),
    ClearFilters,
    ForgetNamed,
    PrepareHunt,
    /// Fire the rules of the analyst's that are on.
    Fire,
    /// Only these rows (a session, what a rule fired on), or all of them again.
    Only(Option<data::Only>),
    /// These logon sessions of a host, in the processes.
    Session(usize, Vec<usize>),
    Copy(String),
    /// Copies a row as its file has it.
    CopyRow(usize),
    /// Goes to a row in the timeline, letting go of what hides it.
    ShowInTimeline(usize),
    AgentCase,
    Agent(Vec<usize>),
    Analyse,
    /// Run the hunt over the case (reads its evidence again, with the hunt on).
    Hunt,
    /// Ask the hunt its dates first.
    HuntAsk,
    /// Keep the span of time typed in the date boxes.
    Span,
    StopRun,
    CloseRun,
    Setup(bool),
    Unqueue(usize),
    RemoveEvidence(usize),
}

/// A piece of evidence that waits to be read.
#[derive(Debug, Clone)]
pub struct Queued {
    pub path: String,
    pub is_dir: bool,
}

struct AgentTransfer {
    source_case: Option<PathBuf>,
    folder: String,
    events_file: Option<PathBuf>,
}

/// The dialog that takes the timeline to a case of agentc00pr.
pub struct AgentDialog {
    exe: PathBuf,
    cases: Vec<(String, String)>,
    listing: Option<Receiver<Vec<(String, String)>>>,
    /// The case picked: an index into `cases`, or `None` for a new one.
    pick: Option<usize>,
    new_name: String,
    new_folder: String,
    rows: Vec<usize>,
    error: Option<String>,
}

/// How long the picture of what the hunt found stays, at the least.
const FOUND_SHOWN: f64 = 6.5;

/// How long after the last key the text typed in Find is asked for.
const FIND_WAIT: f64 = 0.15;

/// OpenGL could not open the window: the same command was started again, drawn by the CPU.
pub const W_DRAW_FALLBACK: &str = "W-DRAW-01";
/// The window could not be opened at all, or ended with an error.
pub const E_DRAW_WINDOW: &str = "E-DRAW-02";
/// Frames were slow for a while: motion was turned off.
pub const W_DRAW_SLOW: &str = "W-DRAW-03";
/// The timeline is larger than the memory that is free: it is not read.
pub const E_LOAD_MEMORY: &str = "E-LOAD-01";

/// A frame that comes this long after the one before, with motion asking for thirty a
/// second, is a slow one; and this many of them in a row turn motion off.
const SLOW_FRAME: f64 = 0.080;
const SLOW_FRAMES: u32 = 24;

/// Watches how long frames take while things move. Motion asks for a frame every 33 ms; a
/// renderer that cannot keep up gives them further apart. After `SLOW_FRAMES` frames in a
/// row that came more than `SLOW_FRAME` after the one before, it says once that motion is
/// to be turned off. A long gap (the machine slept, the window was dragged) is not a slow
/// frame and starts the count again.
#[derive(Debug, Default, Clone, Copy)]
pub struct FrameGuard {
    slow: u32,
    /// The last gaps counted, in seconds: what the message says.
    worst: f64,
    pub fired: bool,
}

impl FrameGuard {
    /// One frame, `gap` seconds after the one before. True the one time motion is to go off.
    pub fn frame(&mut self, gap: f64) -> bool {
        if self.fired {
            return false;
        }
        if !(SLOW_FRAME..2.0).contains(&gap) {
            self.slow = 0;
            self.worst = 0.0;
            return false;
        }
        self.slow += 1;
        self.worst = self.worst.max(gap);
        if self.slow >= SLOW_FRAMES {
            self.fired = true;
            return true;
        }
        false
    }

    /// The count starts again: nothing was moving, so nothing was measured.
    pub fn rest(&mut self) {
        self.slow = 0;
        self.worst = 0.0;
    }
}

/// How many pieces of evidence are looked under at once: the rest wait their turn.
const WALKS_AT_ONCE: usize = 3;

/// Evidence being looked under: its own way to be stopped, and the latest of what was found.
/// Letting go of it stops the look.
struct Scan {
    stop: Arc<AtomicBool>,
    found: Arc<work::Latest<Found>>,
}

impl Drop for Scan {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// Timelines read away from the window.
struct Loaded {
    t: Timeline,
    visit: Option<data::Only>,
    errors: Vec<String>,
    /// The marks a run left to put back, when it left any: what became of them.
    carried: Option<data::Carried>,
}

struct Loading {
    rx: Receiver<Loaded>,
    since: f64,
    what: String,
    paths: Vec<PathBuf>,
    /// The rows come after the ones open, not in their place.
    add: bool,
    /// What was read, while the table that is open cannot take it yet.
    got: Option<Loaded>,
}

pub struct App {
    /// The logo, drawn for a dark window.
    logo: egui::TextureHandle,
    /// The dialog that asks the hunt its dates is open; and the dates as typed.
    hunt_open: bool,
    hunt_from_text: String,
    hunt_to_text: String,
    /// The span of time kept, as typed in the timeline's date boxes.
    pub span_from: String,
    pub span_to: String,
    /// The hound alone, thick, for the header; and its width over its height.
    mark: egui::TextureHandle,
    mark_aspect: f32,
    pub renderer: String,
    pub time: f64,
    pub motion: bool,
    /// The time of the frame before, and what watches the frames while things move.
    last_frame: f64,
    pub guard: FrameGuard,
    /// How many frames were drawn, and the last one that asked for another by itself.
    #[cfg(test)]
    pub frames: u64,
    /// The window, for a thread to ask it for a frame.
    ctx: egui::Context,
    /// The table. Shared with the thread that filters it, never copied: the rows do not
    /// change once read, and the marks are changed through it (`Timeline::set_mark`).
    pub t: Arc<Timeline>,
    pub view: View,
    /// The host the window is on; `None` is every host (the timeline only).
    pub host: Option<usize>,
    pub search: String,
    pub flagged_only: bool,
    /// The span of time the rows are narrowed to.
    pub window: Option<(f64, f64)>,
    /// What the rows are narrowed by: each a column that holds a text, or does not.
    pub clauses: Vec<Clause>,
    /// The rows named from outside; empty: no such narrowing.
    pub named: Vec<Named>,
    /// Rows chosen by something their columns do not say (a logon session, what a rule fired on).
    pub only: Option<data::Only>,
    /// The rows shown, as indexes into `t.rows`, in order. Worked out by `filter`; until an
    /// answer comes they are the rows of the question before.
    pub shown: Vec<usize>,
    filter: work::Filter,
    /// When the text typed in Find is asked for: a moment after the last key.
    find_due: Option<f64>,
    /// Once the rows shown are the ones asked for: say how many the span holds; open the
    /// row named from outside when it is one alone.
    say_span: bool,
    open_lone_named: bool,
    /// Where the table of the timeline stands.
    pub table: timeline::Scroll,
    pub table_columns: timeline::Columns,
    pub selected: Option<usize>,
    pub picked: BTreeSet<usize>,
    anchor: Option<usize>,
    pub scroll_to: Option<usize>,
    pub note: String,
    pub tracks: timeline::Tracks,
    /// The rows of each host over the time of the whole table, in slices: the small line of
    /// its card. With it, the table and the number of rows it was worked out from.
    host_pulse: (usize, usize, Vec<[u32; PULSE]>),
    /// The groups of the tracks that are opened into their sources (by their place in
    /// `timeline::LANES`).
    pub lanes_open: [bool; 8],
    /// Hide the chart to leave the full window for event rows until a row is inspected.
    pub table_only: bool,
    pub sources_only: bool,
    #[cfg(test)]
    table_toggle_at: Option<egui::Pos2>,
    #[cfg(test)]
    sources_toggle_at: Option<egui::Pos2>,
    /// The rows the hunt flagged, gathered into chapters: the strip over the tracks.
    pub story: story::Story,
    pub story_open: bool,
    /// The view drawn in the last frame, and when it was come to.
    view_drawn: (View, f64),
    /// The chapter the row selected was in, in the last frame.
    pub story_at: Option<usize>,
    /// Where the chapters of the strip were drawn in the last frame.
    #[cfg(test)]
    pub story_cards: Vec<egui::Pos2>,
    /// Where the marks of the tracks were drawn in the last frame, and their rows.
    #[cfg(test)]
    pub track_marks: Vec<(egui::Pos2, usize)>,
    /// Where the names of the lines of the tracks were drawn in the last frame: the group of
    /// each, and its source when the line is one.
    #[cfg(test)]
    pub track_names: Vec<(egui::Pos2, usize, Option<String>)>,
    /// Where the rows of the table began in the last frame.
    #[cfg(test)]
    pub table_top: f32,
    pub procs: procs::State,
    pub presentation: Option<presentation::Preview>,
    /// The rules of the analyst's own and what they last caught.
    pub lab: lab::Lab,
    pub case: Option<Case>,
    /// A case that will be made when its first evidence is read.
    case_to_be: Option<Case>,
    pub queue: Vec<Queued>,
    inventory: HashMap<String, Found>,
    scans: HashMap<String, Scan>,
    walks: work::Walks,
    setup_open: bool,
    settings: case::Settings,
    threads_text: String,
    run: Option<runner::Run>,
    pub run_state: Option<rites::RunState>,
    run_log: Vec<String>,
    run_marks: HashMap<u64, Mark>,
    found_until: f64,
    loading: Option<Loading>,
    /// Timelines given while another was being read: read after it.
    load_wait: Vec<PathBuf>,
    /// A mark was made while a run had the timeline: it is written when the run is over.
    marks_wait: bool,
    /// The thread that writes marks into the timeline files.
    saver: work::Saver,
    /// The rows whose mark is not the one their file had when it was read.
    changed: BTreeSet<usize>,
    /// The files with a write asked for and not answered yet (by the number of the write),
    /// and the files whose last write failed: tried again at the next mark and at the end.
    save_n: u64,
    saving: HashMap<PathBuf, u64>,
    unsaved: HashSet<PathBuf>,
    /// A row being read from its file, to copy it as the file has it.
    copying: Option<Receiver<Result<String, String>>>,
    agent: Option<AgentDialog>,
    #[allow(clippy::type_complexity)]
    agent_job: Option<Receiver<Result<AgentTransfer, String>>>,
    /// The files of rows written for agentc00pr, and when: removed once it has read them.
    events_files: Vec<(PathBuf, std::time::Instant)>,
    /// The window was closed: what waited was written.
    closed: bool,
    start: StartOptions,
    window_saved_at: f64,
    /// The timeline opened alone, with no case of the window, whose window state was read:
    /// it is read once, when that timeline is first opened, and kept in its own place.
    window_of: Option<PathBuf>,
    /// What was last written of how the window is left for that timeline.
    window_left: Option<serde_json::Value>,
    /// The parts of the case this caarea does not read (`W-STATE-11`), to be said once the
    /// timeline is in.
    unread_said: Option<String>,
    message: Option<(String, f64, bool)>,
    shot: Option<PathBuf>,
    shot_after: f64,
    shot_asked: bool,
    shot_ready_at: Option<f64>,
    shot_done: Arc<AtomicBool>,
}

impl App {
    pub fn new(ctx: &egui::Context, renderer: String, start: StartOptions) -> Self {
        theme::apply(ctx);
        let (mark, mark_aspect) = fx::logo_mark();
        let wake: work::Wake = {
            let ctx = ctx.clone();
            Arc::new(move || ctx.request_repaint())
        };
        // rows written for agentc00pr by a window that could not remove them: they hold command lines
        std::thread::spawn(|| agentlink::remove_events(&std::env::temp_dir(), agentlink::EVENTS_KEPT));
        let mut app = App {
            logo: ctx.load_texture("caarea_logo", fx::logo_image(), egui::TextureOptions::LINEAR),
            hunt_open: false,
            hunt_from_text: String::new(),
            hunt_to_text: String::new(),
            span_from: String::new(),
            span_to: String::new(),
            mark: ctx.load_texture("caarea_mark", mark, egui::TextureOptions::LINEAR),
            mark_aspect,
            renderer,
            time: 0.0,
            // drawn by the CPU nothing moves by itself: every frame of motion is a frame the
            // CPU rasterises whole. `--ui-motion` and the Motion box keep it on.
            motion: !start.still && (!start.on_cpu || start.motion),
            last_frame: f64::NAN,
            guard: FrameGuard::default(),
            #[cfg(test)]
            frames: 0,
            ctx: ctx.clone(),
            t: Arc::new(Timeline::default()),
            view: View::of(start.view.as_deref()),
            lab: lab::Lab::open(start.rules.clone()),
            host: None,
            search: String::new(),
            flagged_only: false,
            window: None,
            clauses: start.filters.clone(),
            named: start.named.clone(),
            only: None,
            shown: Vec::new(),
            filter: work::Filter::new(wake.clone()),
            find_due: None,
            say_span: false,
            open_lone_named: false,
            table: timeline::Scroll::default(),
            table_columns: timeline::Columns::default(),
            selected: None,
            picked: BTreeSet::new(),
            anchor: None,
            scroll_to: None,
            note: String::new(),
            tracks: timeline::Tracks::default(),
            host_pulse: (0, 0, Vec::new()),
            lanes_open: [start.sources; 8],
            table_only: false,
            sources_only: false,
            #[cfg(test)]
            table_toggle_at: None,
            #[cfg(test)]
            sources_toggle_at: None,
            story: story::Story::default(),
            story_open: true,
            view_drawn: (View::of(start.view.as_deref()), f64::NEG_INFINITY),
            story_at: None,
            #[cfg(test)]
            story_cards: Vec::new(),
            #[cfg(test)]
            track_marks: Vec::new(),
            #[cfg(test)]
            track_names: Vec::new(),
            #[cfg(test)]
            table_top: 0.0,
            procs: procs::State::default(),
            presentation: None,
            case: None,
            case_to_be: None,
            queue: Vec::new(),
            inventory: HashMap::new(),
            scans: HashMap::new(),
            walks: work::Walks::new(WALKS_AT_ONCE),
            setup_open: false,
            settings: case::Settings::default(),
            threads_text: String::new(),
            run: None,
            run_state: start.demo.as_deref().map(|d| rites::RunState::demo(d, 0.0)),
            run_log: Vec::new(),
            run_marks: HashMap::new(),
            found_until: 0.0,
            loading: None,
            load_wait: Vec::new(),
            marks_wait: false,
            saver: work::Saver::new(wake),
            changed: BTreeSet::new(),
            save_n: 0,
            saving: HashMap::new(),
            unsaved: HashSet::new(),
            copying: None,
            agent: None,
            agent_job: None,
            events_files: Vec::new(),
            closed: false,
            start: start.clone(),
            window_saved_at: 0.0,
            window_of: None,
            window_left: None,
            unread_said: None,
            message: None,
            shot: start.shot.clone(),
            shot_after: start.shot_after.unwrap_or(2.0),
            shot_asked: false,
            shot_ready_at: None,
            shot_done: Arc::new(AtomicBool::new(false)),
        };
        if let Some(file) = &start.case {
            // (the case may be in the file of the agentc00pr case its timeline is inside of by now)
            let file = case::locate(file);
            if file.is_file() {
                app.open_case(&file);
            } else {
                app.case_to_be = Some(Case::new(&file));
            }
        }
        if !start.timelines.is_empty() {
            app.take(start.timelines.clone());
        }
        if !start.evidence.is_empty() {
            app.queue_evidence(start.evidence.clone());
        }
        app
    }

    fn say(&mut self, text: impl Into<String>, bad: bool) {
        self.message = Some((text.into(), self.time, bad));
    }

    fn busy(&self) -> bool {
        self.run.is_some()
    }

    /// A dialog is open over the views: the keys are its own.
    fn dialog_open(&self) -> bool {
        self.agent.is_some() || self.hunt_open || self.lab.prepare.is_some() || self.presentation.is_some()
    }

    /// The keys of the views may be taken: no text is being typed, no dialog or menu is
    /// open, and no Ctrl, Alt or Command is held (Ctrl+F, Ctrl+C and Alt+1 are the
    /// system's or another program's, not `F`, `C` and `1`).
    pub fn keys_free(&self, ctx: &egui::Context) -> bool {
        !ctx.egui_wants_keyboard_input() && !self.dialog_open() && !egui::Popup::is_any_open(ctx) && ctx.input(|i| !(i.modifiers.ctrl || i.modifiers.alt || i.modifiers.command || i.modifiers.mac_cmd))
    }

    /// The file of the table that is the timeline of the case: the one a run writes again.
    /// None when there is no case or its timeline is not open.
    fn case_file(&self) -> Option<usize> {
        let written = self.case.as_ref()?.timeline_path();
        let same = |a: &Path, b: &Path| a == b || std::fs::canonicalize(a).ok().zip(std::fs::canonicalize(b).ok()).is_some_and(|(a, b)| a == b);
        self.t.files.iter().position(|f| same(&f.path, &written))
    }

    /// The file of the table a run going on writes again.
    fn run_writes(&self) -> Option<usize> {
        self.busy().then(|| self.case_file()).flatten()
    }

    /// The marks a run carries over: the ones on the rows of the timeline it writes again,
    /// by the number each row is known by. A mark on a row of another timeline that is open
    /// is not the run's business: it is in its own file.
    fn marks_of_run(&self) -> HashMap<u64, Mark> {
        match self.case_file().map(|f| &self.t.files[f]) {
            Some(f) => self.t.marks().iter().filter(|(&row, _)| row >= f.first && row < f.first + f.count).map(|(&row, m)| (self.t.rows[row].key, m.clone())).collect(),
            None => HashMap::new(),
        }
    }

    /// What a thread calls to ask the window for a frame.
    fn wake(&self) -> work::Wake {
        let ctx = self.ctx.clone();
        Arc::new(move || ctx.request_repaint())
    }

    // ---------------------------------------------------------------- what comes in

    /// Paths dropped on the window or picked: a case opens, timelines open, anything else is
    /// evidence that waits to be read.
    fn take(&mut self, paths: Vec<PathBuf>) {
        if paths.is_empty() {
            return;
        }
        if let Some(c) = paths.iter().find(|p| p.extension().is_some_and(|e| e.eq_ignore_ascii_case(case::EXTENSION))) {
            self.open_case(&c.clone());
            return;
        }
        if paths.iter().all(|p| p.is_file() && inventory::is_timeline(p)) {
            // the timeline of a case opens that case
            if paths.len() == 1 && self.case.is_none() && self.named.iter().all(|n| n.exact.is_none()) {
                if let Some(file) = case::case_of_timeline(&paths[0]) {
                    self.open_case(&file);
                    return;
                }
            }
            // only what is not open, on its way in, or waiting its turn
            let mut new: Vec<PathBuf> = Vec::new();
            {
                let known: Vec<&PathBuf> = self.t.files.iter().map(|f| &f.path).chain(self.loading.iter().flat_map(|l| l.paths.iter())).chain(self.load_wait.iter()).collect();
                for p in paths {
                    if !known.contains(&&p) && !new.contains(&p) {
                        new.push(p);
                    }
                }
            }
            if new.is_empty() {
                return;
            }
            if self.loading.is_some() {
                // one table is read at a time: these come after it
                self.load_wait.extend(new);
            } else {
                // the rows open stay: the new ones are read alone and come after them
                let add = !self.t.files.is_empty();
                self.load(new, "Reading the timeline", add);
            }
            return;
        }
        self.queue_evidence(paths);
    }

    fn queue_evidence(&mut self, paths: Vec<PathBuf>) {
        if self.busy() {
            self.say("a run is going on: add the evidence when it ends, or stop it", true);
            return;
        }
        if self.case.is_none() && self.case_to_be.is_none() {
            // a new case: where it is kept is asked once
            let first = &paths[0];
            let stem = first.file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| "case".to_string());
            let mut dialog = rfd::FileDialog::new().set_title("Where the case is kept").add_filter("caarea case", &[case::EXTENSION]).set_file_name(format!("{}.{}", stem, case::EXTENSION));
            if let Some(dir) = first.parent().filter(|d| d.is_dir()) {
                dialog = dialog.set_directory(dir);
            }
            let Some(mut file) = dialog.save_file() else { return };
            if !file.extension().is_some_and(|e| e.eq_ignore_ascii_case(case::EXTENSION)) {
                file.set_extension(case::EXTENSION);
            }
            self.case_to_be = Some(Case::new(&file));
        }
        for p in paths {
            let abs = std::path::absolute(&p).unwrap_or(p.clone());
            let text = abs.to_string_lossy().to_string();
            let known = self.queue.iter().any(|q| q.path.eq_ignore_ascii_case(&text)) || self.case.as_ref().is_some_and(|c| c.has(&text));
            if known || !abs.exists() {
                continue;
            }
            self.queue.push(Queued { path: text.clone(), is_dir: abs.is_dir() });
            self.look_under(text);
        }
        if let Some(c) = &self.case {
            self.settings = c.settings.clone();
        }
        self.threads_text = if self.settings.threads > 0 { self.settings.threads.to_string() } else { String::new() };
        self.setup_open = !self.queue.is_empty();
    }

    /// Looks under a piece of evidence, away from the window, and says what it finds as it
    /// goes. A few looks run at once and the rest wait their turn; each has its own way to
    /// be stopped, and only the latest of what it found is kept for the window.
    fn look_under(&mut self, path: String) {
        let stop = Arc::new(AtomicBool::new(false));
        let found: Arc<work::Latest<Found>> = Arc::new(work::Latest::default());
        let (stopped, latest, ctx, p) = (stop.clone(), found.clone(), self.ctx.clone(), PathBuf::from(&path));
        let started = self.walks.run(move || {
            // left out while it waited its turn
            if stopped.load(Ordering::Relaxed) {
                return;
            }
            let all = inventory::look(&p, &stopped, &mut |f| {
                latest.offer(|| f.clone());
                ctx.request_repaint();
            });
            latest.finish(all);
            ctx.request_repaint();
        });
        match started {
            Ok(()) => {
                self.scans.insert(path, Scan { stop, found });
            }
            Err(e) => self.say(format!("{} could not be looked under ({}): the run still reads it", short(&path, 60), e), true),
        }
    }

    fn poll_scans(&mut self) {
        let mut over = Vec::new();
        let mut broke = Vec::new();
        for (path, scan) in &self.scans {
            // asked before the value is taken: the last value is in when the look says it is over
            let done = scan.found.is_done();
            if let Some(found) = scan.found.take() {
                self.inventory.insert(path.clone(), found);
            }
            if done {
                over.push(path.clone());
            } else if Arc::strong_count(&scan.found) == 1 {
                // the look let go of its end without a last word: it broke
                broke.push(path.clone());
            }
        }
        for p in &over {
            self.scans.remove(p);
        }
        for p in broke {
            self.scans.remove(&p);
            self.say(format!("the look under {} broke before its end: what it found may not be all, the run looks at everything again", short(&p, 60)), true);
        }
    }

    fn open_case(&mut self, file: &Path) {
        if self.busy() {
            self.say("a run is going on: open the case when it ends, or stop it", true);
            return;
        }
        match Case::load(&case::locate(file)) {
            Ok(c) => {
                self.settings = c.settings.clone();
                // how the window was left; a visit to rows named from outside starts clean
                if let Some(w) = c.other.get("window").filter(|_| self.start.named.is_empty()) {
                    if self.start.view.is_none() {
                        self.view = View::of(w.get("view").and_then(|v| v.as_str()));
                    }
                    if self.start.filters.is_empty() {
                        self.clauses = w.get("filters").and_then(|v| v.as_array()).into_iter().flatten().filter_map(|f| f.as_str()).filter_map(|f| Clause::parse(f).ok()).collect();
                    }
                    if self.start.host.is_none() {
                        self.start.host = w.get("host").and_then(|v| v.as_str()).map(|s| s.to_string());
                    }
                }
                let timeline = c.timeline_path();
                self.queue.clear();
                self.scans.clear();
                self.case_to_be = None;
                // the host kept is the one the case was left on, not the one of what was open
                self.host = None;
                self.drop_table();
                self.loading = None;
                self.load_wait.clear();
                let name = c.name.clone();
                // the parts of it this caarea does not read: said once, here and on the console
                let unread = c.unread();
                self.case = Some(c);
                if !unread.is_empty() {
                    for line in &unread {
                        eprintln!("{line}");
                    }
                    self.unread_said = Some(if unread.len() == 1 { unread[0].clone() } else { format!("{} ({} more part(s) the same way: `caarea --state` lists them)", unread[0], unread.len() - 1) });
                }
                if timeline.is_file() {
                    self.load(vec![timeline], "Reading the case", false);
                } else {
                    match self.unread_said.take() {
                        Some(unread) => self.say(format!("case {} opened: its evidence has not been read yet; {}", name, unread), true),
                        None => self.say(format!("case {} opened: its evidence has not been read yet", name), false),
                    }
                    self.setup_open = true;
                }
            }
            Err(e) => self.say(e, true),
        }
    }

    /// Lets go of the table that is open, before another is read: two are never held.
    fn drop_table(&mut self) {
        // the note being typed belongs to the row that is about to go
        if let Some(row) = self.selected.filter(|&r| r < self.t.rows.len()) {
            let mut mark = self.t.mark(row);
            if mark.notes != self.note {
                mark.notes = self.note.clone();
                if self.t.set_mark(row, mark) {
                    self.changed.insert(row);
                    if (self.marks_wait || !self.run_marks.is_empty()) && self.case_file() == Some(self.t.rows[row].file as usize) {
                        // a run wrote the timeline again: the marks go onto its rows by what they say
                        self.run_marks = self.marks_of_run();
                    } else {
                        self.unsaved.insert(self.t.files[self.t.rows[row].file as usize].path.clone());
                    }
                }
            }
        }
        // marks whose write failed get a last try while their rows are still known
        self.retry_unsaved();
        if let Some(name) = self.host.and_then(|h| self.t.hosts.get(h)).map(|h| h.name.clone()) {
            self.start.host = Some(name);
        }
        self.host = None;
        self.filter.cancel();
        self.find_due = None;
        self.agent = None; // a dialog holds row indices into the old table
        self.shown = Vec::new();
        self.tracks = timeline::Tracks::default();
        self.story = story::Story::default();
        self.table = timeline::Scroll::default();
        self.table_columns.offset = 0.;
        self.clear_selection();
        self.scroll_to = None;
        self.procs = procs::State::default();
        self.lab.forget();
        self.only = None;
        self.changed.clear();
        let old = std::mem::replace(&mut self.t, Arc::new(Timeline::default()));
        // millions of rows take a while to let go: away from the window (when the thread
        // that filters still has the table, it goes when that thread is done with it)
        if old.rows.len() > 100_000 {
            std::thread::spawn(move || drop(old));
        }
    }

    /// Reads timelines away from the window. They take the place of what is open, which is
    /// let go first; with `add` they are read alone and their rows come after the ones open.
    fn load(&mut self, paths: Vec<PathBuf>, what: &str, add: bool) {
        // looked at before anything is read: a table that does not fit in the memory that
        // is free is not started, so the system does not end the window half way through
        let bytes: u64 = paths.iter().filter_map(|p| std::fs::metadata(p).ok()).map(|m| m.len()).sum();
        let held: u64 = if add { self.t.files.iter().filter_map(|f| std::fs::metadata(&f.path).ok()).map(|m| m.len()).sum() } else { 0 };
        let checked = std::env::var("CAAREA_UI_MEMORY_CHECK").map_or(true, |v| !v.eq_ignore_ascii_case("off"));
        if let Err(e) = fits_in_memory(bytes, if checked { crate::threads::available_memory() } else { None }, held) {
            self.load_wait.clear();
            self.say(e, true);
            return;
        }
        if !add {
            self.drop_table();
        }
        let (tx, rx) = channel();
        let ctx = self.ctx.clone();
        // a run wrote the timeline again: what the analyst had written goes back on its rows
        let marks = if add { HashMap::new() } else { self.run_marks.clone() };
        let read = paths.clone();
        let refs: Vec<_> = self.named.iter().filter_map(|n| n.exact).collect();
        // a thread that cannot start drops its end: seen as a reading that broke
        let _ = std::thread::Builder::new().name("caarea-load".into()).spawn(move || {
            let (t, errors) = Timeline::load(&read);
            let carried = (!marks.is_empty()).then(|| t.carry_marks(&marks));
            let visit = (!add && !refs.is_empty()).then(|| {
                let rows = selection::resolve(&t, &refs);
                data::Only { said: format!("agentc00pr · {} / {} events", rows.len(), refs.len()), rows: Arc::new(rows) }
            });
            let _ = tx.send(Loaded { t, errors, carried, visit });
            ctx.request_repaint();
        });
        self.loading = Some(Loading { rx, since: self.time, what: what.to_string(), paths, add, got: None });
    }

    fn poll_loading(&mut self) {
        let Some(mut l) = self.loading.take() else { return };
        if l.got.is_none() {
            match l.rx.try_recv() {
                Ok(got) => l.got = Some(got),
                Err(TryRecvError::Empty) => {
                    self.loading = Some(l);
                    return;
                }
                Err(TryRecvError::Disconnected) => {
                    // the reading ended without an answer (it could not start, or it broke)
                    self.load_wait.clear();
                    self.say("the timeline could not be read: the reading ended without an answer (out of memory?)", true);
                    return;
                }
            }
        }
        if l.add && Arc::get_mut(&mut self.t).is_none() {
            // rows are added to a table nobody else holds: the thread that filters lets go
            // of it first, and this is tried again at the next frame
            self.filter.cancel();
            self.loading = Some(l);
            self.ctx.request_repaint();
            return;
        }
        let Some(Loaded { mut t, mut errors, carried, visit }) = l.got.take() else { return };
        let rows = t.rows.len();
        // what the reading says that is no error: a process table not used
        let mut notes = std::mem::take(&mut t.notes);
        notes.extend(self.unread_said.take());
        let mut said = false;
        if l.add {
            // the rows shown stay what they are until the new ones are asked about
            if let Some(open) = Arc::get_mut(&mut self.t) {
                if let Err(e) = open.append(t) {
                    errors.push(e);
                }
                // the hosts have more processes and sessions than the lists at the side know
                self.procs.forget_lists();
            }
        } else {
            // (kept when the reading failed: they are the only copy of what the analyst
            // wrote, and go onto the rows the next time the timeline is read)
            if errors.is_empty() {
                self.run_marks.clear();
            }
            self.t = Arc::new(t);
            // no process table, and none can be made from the CSV: said on the console
            // with the commands; the Processes view says it where the tree is drawn
            if let Some(how) = &self.t.how_to_table {
                eprintln!("{how}");
            }
            if let Some(c) = carried {
                // the marks are on their rows; their files do not have them yet
                self.changed.extend(c.changed.iter().copied());
                for file in 0..self.t.files.len() {
                    self.write_file(file);
                }
                if c.lost > 0 {
                    self.say(format!("{} of your marks are back on their rows; {} are on rows the timeline no longer has", c.kept, c.lost), true);
                    said = true;
                }
            }
            // a timeline opened alone (with no case of the window: from agentc00pr, or given
            // with --ui-timeline) opens as it was left, the first time it is opened
            if let Some(timeline) = self.alone_timeline().filter(|t| self.window_of.as_ref() != Some(t)) {
                if let Some(w) = crate::state::get(&timeline, "window").filter(|_| self.start.named.is_empty()) {
                    if self.start.view.is_none() {
                        self.view = View::of(w.get("view").and_then(|v| v.as_str()));
                    }
                    if self.start.filters.is_empty() {
                        self.clauses = w.get("filters").and_then(|v| v.as_array()).into_iter().flatten().filter_map(|f| f.as_str()).filter_map(|f| Clause::parse(f).ok()).collect();
                    }
                    if self.start.host.is_none() {
                        self.start.host = w.get("host").and_then(|v| v.as_str()).map(|s| s.to_string());
                    }
                }
                self.window_of = Some(timeline);
                self.window_left = None;
            }
            let keep_host = self.start.host.take();
            self.host = keep_host.as_deref().and_then(|name| self.t.hosts.iter().position(|h| h.name.eq_ignore_ascii_case(name)));
            if let (Some(name), None) = (&keep_host, self.host) {
                if !self.t.hosts.is_empty() {
                    self.say(format!("no host named {} in what was opened", name), true);
                    said = true;
                }
            }
            // rows named from outside: one alone opens as the row it is, once it is found
            self.open_lone_named = !self.named.is_empty();
            if let Some(visit) = visit {
                if visit.rows.len() != self.named.len() {
                    self.say(format!("{} matched. Check the source files and reload.", visit.said), true);
                    said = true;
                }
                // A missing event must never focus an unrelated process.
                if self.view == View::Processes && (visit.rows.len() != 1 || self.t.proc_of(visit.rows[0]).is_none()) {
                    self.view = View::Timeline;
                    if !visit.rows.is_empty() {
                        self.say("No unique process start for this selection. Showing its timeline events.", true);
                        said = true;
                    }
                }
                self.named.clear();
                self.only = Some(visit);
            }
        }
        self.refilter();
        if let Some(time) = self.start.row.take() {
            let time = time.trim().replace(' ', "T");
            match self.t.rows.iter().position(|r| r.ts.starts_with(&time)) {
                Some(row) => {
                    self.do_action(Action::Select(row), None);
                    self.do_action(Action::ScrollTo(row), None);
                }
                None => {
                    self.say(format!("no row at {} in what was opened", time), true);
                    said = true;
                }
            }
        }
        if std::mem::take(&mut self.start.fire) && rows > 0 {
            self.do_action(Action::Fire, None);
        }
        if let Some(id) = self.start.rule.take() {
            match self.lab.rules.iter().position(|r| r.id.eq_ignore_ascii_case(id.trim())) {
                Some(i) => {
                    self.lab.open_rule(i);
                    self.view = View::Hunt;
                }
                None => self.say(format!("no rule {} among yours", id), true),
            }
        }
        if let Some(id) = self.start.session.take() {
            let id = id.trim().to_ascii_lowercase();
            // on the host chosen, or on the first that has a session of that id
            let hosts: Vec<usize> = match self.host {
                Some(h) => vec![h],
                None => (0..self.t.hosts.len()).collect(),
            };
            let found = hosts.into_iter().find_map(|h| {
                let sessions: Vec<usize> = self.t.hosts[h].sessions.iter().enumerate().filter(|(_, s)| s.id == id).map(|(i, _)| i).collect();
                (!sessions.is_empty()).then_some((h, sessions))
            });
            match found {
                Some((h, sessions)) => self.do_action(Action::Session(h, sessions), None),
                None => {
                    self.say(format!("no logon session {} in what was opened", id), true);
                    said = true;
                }
            }
        }
        if !errors.is_empty() {
            self.say(errors.join("; "), true);
        } else if !notes.is_empty() {
            // a warning carries its code
            let bad = notes.iter().any(|n| n.starts_with('['));
            self.say(notes.join("; "), bad);
        } else if rows == 0 && self.case.is_some() && !l.add {
            self.say("the evidence was read and no execution was found in it: nothing caarea reads, or a span of time with nothing in it", true);
        } else if rows == 0 && !l.add && !said {
            self.say("this timeline has no rows: only its header line is in the file", true);
        } else if !said {
            self.say(format!("{} rows {}", rites::thousands(rows as u64), if l.add { "added" } else { "opened" }), false);
        }
        // timelines given meanwhile are read now, after these
        let more: Vec<PathBuf> = std::mem::take(&mut self.load_wait).into_iter().filter(|p| !self.t.files.iter().any(|f| &f.path == p)).collect();
        if !more.is_empty() {
            let add = !self.t.files.is_empty();
            self.load(more, "Reading the timeline", add);
        }
        if self.start.hunt {
            self.start.hunt = false;
            self.do_action(Action::HuntAsk, None);
        }
        if self.start.agent {
            self.start.agent = false;
            self.send_to_agent(Vec::new());
        }
    }

    // ---------------------------------------------------------------- the run

    /// Reads the whole case into its timeline, in a process of its own.
    fn analyse(&mut self) {
        if self.busy() {
            return;
        }
        if self.loading.is_some() {
            // the marks a run carries over are the ones of the timeline that is open: not before it is
            self.say("the timeline is still being read: run when it is in", true);
            return;
        }
        // an open case, or one that is made by this run: it goes back where it was when it cannot run
        let made = self.case.is_some();
        let mut case = match self.case.take().or(self.case_to_be.take()) {
            Some(c) => c,
            None => return,
        };
        self.settings.threads = self.threads_text.trim().parse().unwrap_or(0);
        case.settings = self.settings.clone();
        for q in self.queue.drain(..) {
            if !case.has(&q.path) {
                case.evidence.push(case::Evidence::new(q.path, q.is_dir));
            }
        }
        if case.evidence.is_empty() {
            self.say("the case has no evidence to read", true);
            if made {
                self.case = Some(case);
            } else {
                self.case_to_be = Some(case);
            }
            return;
        }
        if let Err(e) = case.save() {
            self.say(format!("the case could not be written: {}", e), true);
            // a case that was open stays open: Close does not throw it away
            if made {
                self.case = Some(case);
            } else {
                self.case_to_be = Some(case);
            }
            return;
        }
        let mut args = case.run_args();
        args.push("--progress-json".to_string());
        self.case = Some(case);
        let wake = self.ctx.clone();
        match runner::Run::start(&args, move || wake.request_repaint()) {
            Ok(run) => {
                self.run_marks = self.marks_of_run();
                self.run_log = vec![run.command.clone()];
                self.run = Some(run);
                let mut state = rites::RunState::new(self.time);
                if !self.motion {
                    state.hunt_shown = 0.0;
                }
                self.run_state = Some(state);
                self.setup_open = false;
                // the run looks at everything itself: the looks still going on stop
                self.scans.clear();
            }
            Err(e) => self.say(e, true),
        }
    }

    fn poll_run(&mut self) {
        let Some(run) = self.run.as_mut() else { return };
        let mut ended: Option<Option<i32>> = None;
        for msg in run.poll() {
            match msg {
                runner::Msg::Event(v) => {
                    if let Some(s) = self.run_state.as_mut() {
                        s.absorb(&v, self.time);
                    }
                }
                runner::Msg::Said(line) => {
                    if let Some(s) = self.run_state.as_mut() {
                        if line.starts_with("Error") || line.contains('❌') {
                            s.error = Some(line.trim_start_matches("Error:").trim().to_string());
                        }
                        s.say(self.time, line.clone());
                    }
                    if self.run_log.len() < 20_000 {
                        self.run_log.push(line);
                    }
                }
                runner::Msg::Ended(code) => ended = Some(code),
            }
        }
        let Some(code) = ended else { return };
        let stopped = self.run.as_ref().is_some_and(|r| r.stopped);
        self.run = None;
        if stopped {
            self.run_state = None;
            self.run_marks.clear();
            self.say("the run was stopped: the timeline is as it was", false);
            self.write_waiting_marks();
            return;
        }
        if code != Some(0) {
            if let Some(s) = self.run_state.as_mut() {
                if s.error.is_none() {
                    s.error = Some(format!("caarea ended with code {}", code.map(|c| c.to_string()).unwrap_or_else(|| "none".to_string())));
                }
                s.stage = rites::Stage::Failed;
            }
            self.run_marks.clear();
            self.write_waiting_marks();
            return;
        }
        // the run is over: the case says so, and its timeline is read
        let summary = self.run_state.as_ref().map(|s| serde_json::json!({"when": chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(), "caarea": env!("CARGO_PKG_VERSION"), "rows": s.rows, "seconds": s.seconds, "significant": s.significant, "candidate": s.candidate, "findings": s.findings}));
        let mut timeline = None;
        if let Some(c) = self.case.as_mut() {
            for e in c.evidence.iter_mut() {
                e.status = "read".to_string();
            }
            if let Some(s) = summary {
                c.last_run = s;
            }
            if let Err(e) = c.save_soon() {
                self.message = Some((format!("the case could not be written: {}", e), self.time, true));
            }
            timeline = Some(c.timeline_path());
        }
        let hunted = self.run_state.as_ref().is_some_and(|s| s.stage == rites::Stage::Found);
        // the picture of the hunt is held first, then what it found has its time
        let found_from = self.run_state.as_ref().map(|s| s.stage_since.max(self.time)).unwrap_or(self.time);
        self.found_until = if hunted && self.motion { found_from + FOUND_SHOWN } else { self.time };
        if !hunted {
            self.run_state = None;
        }
        if let Some(t) = timeline {
            // the table the run wrote over is let go before the new one is read
            self.load_wait.clear();
            self.load(vec![t], "Reading the timeline the run wrote", false);
        }
    }

    // ---------------------------------------------------------------- the rows shown

    /// The host the processes are shown of: the one chosen, else the first that has any.
    pub fn process_host(&self) -> Option<usize> {
        match self.host {
            Some(h) => Some(h),
            None => self.selected.and_then(|row| self.t.proc_of(row)).map(|(h, _)| h)
                .or_else(|| self.t.hosts.iter().position(|h| !h.procs.is_empty()))
                .or_else(|| (!self.t.hosts.is_empty()).then_some(0)),
        }
    }

    /// What the rows shown are narrowed by, as it stands now: the host, the search, the span
    /// of time, the filters and the rows named.
    fn ask(&self) -> Ask {
        Ask { host: self.host, flagged: self.flagged_only, window: self.window, clauses: self.clauses.clone(), named: self.named.clone(), only: self.only.clone(), search: self.search.trim().to_ascii_lowercase() }
    }

    /// Asks for the rows shown. They are worked out away from the window, every core taking
    /// its share; the rows of before stay until the answer comes, and a question asked
    /// meanwhile takes the place of this one.
    pub fn refilter(&mut self) {
        self.find_due = None;
        let ask = self.ask();
        if !self.filter.ask(self.t.clone(), ask.clone()) {
            // the thread is gone: another takes its place
            self.filter = work::Filter::new(self.wake());
            if !self.filter.ask(self.t.clone(), ask) {
                self.say("the rows cannot be narrowed: no thread could be started for it", true);
            }
        }
    }

    /// The rows shown are the ones asked for: none is being worked out and no key waits.
    pub fn settled(&self) -> bool {
        !self.filter.pending() && self.find_due.is_none()
    }

    fn poll_filter(&mut self) {
        match self.filter.poll() {
            work::Answer::None => {}
            work::Answer::Shown(shown) => {
                self.shown = shown.rows;
                if !self.picked.is_empty() {
                    self.picked.retain(|row| self.shown.binary_search(row).is_ok());
                    if self.selected.is_some_and(|row| !self.picked.contains(&row)) {
                        self.selected = self.picked.first().copied();
                        self.anchor = self.selected;
                        if let Some(row) = self.selected { self.inspect(row); }
                    }
                }
                self.tracks = shown.tracks;
                self.story = shown.story;
                if std::mem::take(&mut self.say_span) {
                    self.say(format!("{} rows in that span", rites::thousands(self.shown.len() as u64)), false);
                }
                if std::mem::take(&mut self.open_lone_named) {
                    if self.shown.len() == 1 {
                        self.do_action(Action::Select(self.shown[0]), None);
                    } else if self.shown.len() > 1 {
                        self.picked.extend(self.shown.iter().copied());
                        self.anchor = self.shown.first().copied();
                        self.inspect(self.shown[0]);
                    }
                }
            }
            work::Answer::Broken => self.say("the rows could not be narrowed: the thread that does it broke. Change what narrows them to try again", true),
        }
    }

    fn clear_selection(&mut self) {
        self.selected = None;
        self.picked.clear();
        self.anchor = None;
    }

    fn inspect(&mut self, row: usize) {
        self.selected = Some(row);
        self.note = self.t.mark(row).notes;
        if let Some((h, p)) = self.t.proc_of(row) {
            self.procs.set_focus(h, p, self.time);
        }
    }

    fn pick(&mut self, row: usize, modifiers: egui::Modifiers) {
        let toggle = modifiers.command || modifiers.ctrl;
        if modifiers.shift {
            let anchor = self.anchor.or(self.selected).unwrap_or(row);
            if let (Ok(a), Ok(b)) = (self.shown.binary_search(&anchor), self.shown.binary_search(&row)) {
                if !toggle { self.picked.clear(); }
                self.picked.extend(&self.shown[a.min(b)..=a.max(b)]);
                self.anchor = Some(anchor);
                self.inspect(row);
                return;
            }
        }
        if toggle {
            if self.picked.is_empty() {
                self.picked.extend(self.selected.filter(|s| self.shown.binary_search(s).is_ok()));
            }
            if self.picked.remove(&row) {
                self.anchor = self.picked.last().copied();
                if let Some(other) = self.anchor { self.inspect(other); } else { self.clear_selection(); }
                return;
            }
            self.picked.insert(row);
        } else {
            self.picked.clear();
        }
        self.anchor = Some(row);
        self.inspect(row);
    }

    fn do_action(&mut self, a: Action, ctx: Option<&egui::Context>) {
        match a {
            Action::Take(paths) => self.take(paths),
            Action::View(v) => {
                if v == View::Hunt {
                    self.lab.entered = Some(self.time);
                }
                self.view = v;
            }
            Action::Host(h) => {
                self.host = h;
                self.refilter();
            }
            // a click may be older than the table (another was opened in the same frame)
            Action::Select(row) | Action::Pick(row, _) | Action::Verdict(row, _) | Action::Note(row, _) | Action::CopyRow(row) | Action::ShowInTimeline(row) if row >= self.t.rows.len() => {}
            Action::Focus(h, p) if self.t.hosts.get(h).is_none_or(|host| p >= host.procs.len()) => {}
            Action::Select(row) => self.pick(row, egui::Modifiers::default()),
            Action::Pick(row, modifiers) => self.pick(row, modifiers),
            Action::ClearSelection => self.clear_selection(),
            Action::Focus(h, p) => {
                self.clear_selection();
                self.procs.set_focus(h, p, self.time);
                let row = self.t.hosts[h].procs[p].row;
                self.selected = Some(row);
                self.note = self.t.mark(row).notes;
            }
            Action::Verdict(row, v) => {
                let mut mark = self.t.mark(row);
                mark.verdict = if mark.verdict == v { String::new() } else { v.to_string() };
                if self.t.set_mark(row, mark) {
                    self.save(row);
                }
            }
            Action::Note(row, text) => {
                let mut mark = self.t.mark(row);
                mark.notes = text;
                if self.t.set_mark(row, mark) {
                    self.save(row);
                }
            }
            Action::Window(w) => {
                self.window = w;
                // the date boxes say the span kept
                match w {
                    Some((a, b)) => {
                        self.span_from = data::clock(a, true);
                        self.span_to = data::clock(b, true);
                    }
                    None => {
                        self.span_from.clear();
                        self.span_to.clear();
                    }
                }
                self.refilter();
            }
            Action::Span => {
                let read = |text: &str, end: bool| -> Result<Option<f64>, String> {
                    if text.trim().is_empty() {
                        return Ok(None);
                    }
                    crate::utils::parse_toi_bound(text, end).map(|iso| Some(data::secs_of(&iso))).ok_or_else(|| format!("'{}' is not a date or a date and time (2026-10-28 or 2026-10-28 14:00:00)", text.trim()))
                };
                match (read(&self.span_from, false), read(&self.span_to, true)) {
                    (Ok(None), Ok(None)) => self.do_action(Action::Window(None), ctx),
                    (Ok(a), Ok(b)) => {
                        let (a, b) = (a.unwrap_or(f64::MIN), b.unwrap_or(f64::MAX));
                        if a > b {
                            self.say("the span ends before it starts", true);
                        } else {
                            self.window = Some((a, b));
                            // how many rows it holds is said when they are worked out
                            self.say_span = true;
                            self.refilter();
                        }
                    }
                    (Err(e), _) | (_, Err(e)) => self.say(e, true),
                }
            }
            Action::HuntAsk => {
                self.hunt_from_text = self.settings.hunt_from.clone();
                self.hunt_to_text = self.settings.hunt_to.clone();
                self.hunt_open = true;
            }
            Action::ScrollTo(row) => self.scroll_to = Some(row),
            Action::Refilter => self.refilter(),
            Action::Clause(c) => {
                match self.clauses.iter().position(|x| *x == c) {
                    Some(i) => {
                        self.clauses.remove(i);
                    }
                    None => self.clauses.push(c),
                }
                self.refilter();
            }
            Action::ClearFilters => {
                self.clauses.clear();
                self.named.clear();
                self.only = None;
                self.window = None;
                self.flagged_only = false;
                self.search.clear();
                self.refilter();
            }
            Action::ForgetNamed => {
                self.named.clear();
                self.refilter();
            }
            Action::Only(only) => {
                if only.is_some() {
                    self.sources_only = false;
                }
                self.only = only;
                self.refilter();
            }
            Action::PrepareHunt => {
                if self.lab.can_prepare() && !self.t.rows.is_empty() {
                    self.lab.prepare=Some(lab::plan::Draft::new(self));
                }
            }
            Action::Fire => {
                if self.lab.can_fire() && !self.t.rows.is_empty() {
                    self.lab.launched = Some(self.time);
                    self.lab.templates = false;
                    if matches!(self.lab.chosen, lab::Chosen::Guide | lab::Chosen::Library(_)) { self.lab.chosen = lab::Chosen::All; }
                    let wake = self.wake();
                    self.lab.fire(self.t.clone(), self.host, move || wake());
                }
            }
            Action::Session(host, sessions) => {
                if host < self.t.hosts.len() {
                    self.view = View::Processes;
                    self.do_action(Action::Host(Some(host)), ctx);
                    let t = self.t.clone();
                    // (the list of the host is made before its sessions are opened: making it closes them)
                    self.procs.sessions_of(host, &t.hosts[host], &t.rows);
                    self.procs.open_sessions(&t.hosts[host], sessions);
                    // stand on its first process, unless the one stood on is already of it
                    if let Some(&first) = self.procs.open_list.first() {
                        if !self.procs.focus.is_some_and(|f| self.procs.in_open.contains(&f)) {
                            self.do_action(Action::Focus(host, first), ctx);
                        }
                    }
                }
            }
            Action::Copy(text) => {
                if let Some(ctx) = ctx {
                    ctx.copy_text(text);
                    self.say("copied", false);
                }
            }
            Action::CopyRow(row) => {
                // the row as its file has it is read from the file, away from the window
                let (path, record, key) = (self.t.files[self.t.rows[row].file as usize].path.clone(), self.t.record_of(row), self.t.rows[row].key);
                let (tx, rx) = channel();
                let wake = self.wake();
                let _ = std::thread::Builder::new().name("caarea-copy".into()).spawn(move || {
                    let _ = tx.send(data::record_text(&path, record, key));
                    wake();
                });
                self.copying = Some(rx);
            }
            Action::ShowInTimeline(row) => {
                self.view = View::Timeline;
                // what hides the row is let go, and said: the row is gone to once it is shown
                let hides = self.ask().hides(row, &self.t.rows[row], &self.t.mark(row));
                if !hides.is_empty() {
                    let mut said: Vec<String> = Vec::new();
                    let mut clauses: Vec<usize> = Vec::new();
                    for h in hides {
                        match h {
                            data::Hides::Host => {
                                self.host = None;
                                said.push("the host".to_string());
                            }
                            data::Hides::Flagged => {
                                self.flagged_only = false;
                                said.push("Only flagged".to_string());
                            }
                            data::Hides::Window => {
                                self.window = None;
                                self.span_from.clear();
                                self.span_to.clear();
                                said.push("the span of time".to_string());
                            }
                            data::Hides::Clause(i) => clauses.push(i),
                            data::Hides::Named => {
                                self.named.clear();
                                said.push("the rows named".to_string());
                            }
                            data::Hides::Only => {
                                if let Some(o) = self.only.take() {
                                    said.push(o.said);
                                }
                            }
                            data::Hides::Search => {
                                self.search.clear();
                                said.push("the text in Find".to_string());
                            }
                        }
                    }
                    for &i in clauses.iter().rev() {
                        said.push(format!("the filter {}", self.clauses.remove(i).said()));
                    }
                    self.refilter();
                    self.say(format!("the row was hidden by what narrowed the rows; let go to show it: {}", said.join(", ")), false);
                }
                self.scroll_to = Some(row);
            }
            Action::AgentCase => self.send_to_agent(Vec::new()),
            Action::Agent(rows) if rows.is_empty() => self.say("Select at least one event", true),
            Action::Agent(rows) => self.send_to_agent(rows),
            Action::Analyse => self.analyse(),
            Action::Hunt => {
                if self.busy() {
                    self.say("a run is going on", true);
                } else if self.case.is_some() {
                    self.settings.hunt = true;
                    self.analyse();
                } else {
                    self.say("the hunt reads the evidence, and this timeline has no case: drop its evidence on the window to make one, or write it with --hunt", true);
                }
            }
            Action::StopRun => {
                if let Some(r) = self.run.as_mut() {
                    r.stop();
                }
            }
            Action::CloseRun => self.run_state = None,
            Action::Setup(open) => {
                self.setup_open = open;
                if open {
                    if let Some(c) = &self.case {
                        self.settings = c.settings.clone();
                        self.threads_text = if c.settings.threads > 0 { c.settings.threads.to_string() } else { String::new() };
                    }
                } else if self.case.is_none() {
                    // a case that was never made leaves nothing behind: what was looked
                    // under is forgotten, and the looks still going on stop
                    self.queue.clear();
                    self.scans.clear();
                    self.inventory.clear();
                    self.case_to_be = None;
                }
            }
            Action::Unqueue(i) => {
                if i < self.queue.len() {
                    let q = self.queue.remove(i);
                    // letting go of the look stops it
                    self.scans.remove(&q.path);
                    self.inventory.remove(&q.path);
                }
            }
            Action::RemoveEvidence(i) => {
                if let Some(c) = self.case.as_mut() {
                    if i < c.evidence.len() {
                        let e = c.evidence.remove(i);
                        let _ = c.save_soon();
                        self.message = Some((format!("{} is no longer in the case: read the evidence again and its rows leave the timeline", short(&e.path, 60)), self.time, false));
                    }
                }
            }
        }
    }

    /// A run that did not end well left the timeline as it was: the marks made meanwhile, which
    /// waited for it, are written now.
    fn write_waiting_marks(&mut self) {
        if !std::mem::take(&mut self.marks_wait) {
            return;
        }
        for file in 0..self.t.files.len() {
            self.write_file(file);
        }
    }

    /// The mark of a row changed: its file is written, away from the window.
    fn save(&mut self, row: usize) {
        self.changed.insert(row);
        // only the timeline the run writes again waits for it: a mark on a row of another
        // timeline that is open goes into its file now (the run does not touch that file, and
        // the table is read again without it when the run ends)
        if self.run_writes() == Some(self.t.rows[row].file as usize) {
            self.say("a run is writing the timeline: your mark is kept and goes onto its row when the run ends", false);
            self.run_marks = self.marks_of_run();
            self.marks_wait = true;
            return;
        }
        self.write_file(self.t.rows[row].file as usize);
        // a file whose write failed before is tried again with this one
        self.retry_unsaved();
    }

    /// Hands the marks of a file to the thread that writes them: every row of the file whose
    /// mark changed since it was read, so that a write that failed is made good by the next.
    fn write_file(&mut self, file: usize) {
        let Some(f) = self.t.files.get(file) else { return };
        let patches: Vec<data::Patch> = self.changed.range(f.first..f.first + f.count).map(|&row| self.t.patch(row)).collect();
        if patches.is_empty() {
            return;
        }
        let path = f.path.clone();
        self.save_n += 1;
        let save = work::Save { file: path.clone(), patches, n: self.save_n };
        if !self.saver.save(save.clone()) {
            // the thread is gone: another takes its place
            self.saver = work::Saver::new(self.wake());
            if !self.saver.save(save) {
                self.unsaved.insert(path);
                self.say("your mark is not written: no thread could be started to write it. It is tried again at your next mark and when the window closes", true);
                return;
            }
        }
        self.saving.insert(path, self.save_n);
    }

    /// Writes again the files whose last write failed.
    fn retry_unsaved(&mut self) {
        let again: Vec<usize> = self.t.files.iter().enumerate().filter(|(_, f)| self.unsaved.contains(&f.path) && !self.saving.contains_key(&f.path)).map(|(i, _)| i).collect();
        for file in again {
            self.write_file(file);
        }
    }

    /// What the thread that writes marks has done since the last frame.
    fn poll_saver(&mut self) {
        let (saved, gone) = self.saver.poll();
        for s in saved {
            // a newer write of the same file is on its way: its answer is the one that counts
            if self.saving.get(&s.file) != Some(&s.n) {
                continue;
            }
            self.saving.remove(&s.file);
            match s.result {
                Ok(()) => {
                    self.unsaved.remove(&s.file);
                    self.say("written into the timeline", false);
                }
                Err(e) => {
                    self.unsaved.insert(s.file);
                    self.say(format!("not written: {}. It is tried again at your next mark and when the window closes", e), true);
                }
            }
        }
        if gone && !self.saving.is_empty() {
            // the thread broke with writes not done: they are not waited for
            self.unsaved.extend(self.saving.drain().map(|(file, _)| file));
            self.say("your marks are not written: the thread that writes them broke. They are tried again at your next mark and when the window closes", true);
        }
    }

    /// A row read from its file to be copied.
    fn poll_copy(&mut self) {
        let Some(rx) = &self.copying else { return };
        let got = match rx.try_recv() {
            Ok(got) => got,
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => Err("the row could not be read from its file".to_string()),
        };
        self.copying = None;
        match got {
            Ok(text) => {
                self.ctx.copy_text(text);
                self.say("copied", false);
            }
            Err(e) => self.say(format!("not copied: {}", e), true),
        }
    }

    /// The window closes: the note being typed is kept, a run going on ends, and every mark
    /// that is not in its file yet is written before the window goes.
    fn closing(&mut self) {
        if std::mem::replace(&mut self.closed, true) {
            return;
        }
        self.lab.keep(self.time, true);
        // what the case still has to write goes into its file before the window is gone
        crate::state::flush();
        if let Some(row) = self.selected.filter(|&r| r < self.t.rows.len()) {
            let mut mark = self.t.mark(row);
            if mark.notes != self.note {
                mark.notes = self.note.clone();
                if self.t.set_mark(row, mark) {
                    self.changed.insert(row);
                    self.unsaved.insert(self.t.files[self.t.rows[row].file as usize].path.clone());
                }
            }
        }
        // a run that goes on ends here, and leaves the timeline as it was
        if self.run.take().is_some() && self.marks_wait {
            self.unsaved.extend(self.t.files.iter().map(|f| f.path.clone()));
        }
        self.scans.clear();
        self.saving.clear();
        self.retry_unsaved();
        // waits for the writer: nothing that was handed to it is left behind
        for s in self.saver.finish() {
            if let Err(e) = s.result {
                eprintln!("caarea: your marks were not written: {}", e);
            }
        }
        // the rows written for agentc00pr: it had a moment to read them (one just written
        // is left for it, and removed by the next window that opens)
        for (file, at) in self.events_files.drain(..) {
            if at.elapsed() >= std::time::Duration::from_secs(10) {
                let _ = std::fs::remove_file(file);
            }
        }
    }

    /// How the window is left goes into the case, when it changed.
    fn keep_window(&mut self) {
        // a visit to rows named from outside does not change how the window was left
        if self.busy() || !self.start.named.is_empty() || self.time - self.window_saved_at < 2.0 {
            return;
        }
        self.window_saved_at = self.time;
        let host = self.host.and_then(|h| self.t.hosts.get(h)).map(|h| h.name.clone());
        let filters: Vec<String> = self.clauses.iter().map(|c| c.spec()).collect();
        if let Some(c) = self.case.as_mut() {
            // over what the file has there: a key or a part this caarea does not read stays as found
            let now = case::window_kept(c.other.get("window"), self.view.word(), host.as_deref(), &filters);
            if c.other.get("window") != Some(&now) && c.is_kept() {
                c.other.insert("window".to_string(), now);
                let _ = c.save_soon();
            }
            return;
        }
        // a timeline opened alone inside a case of agentc00pr keeps it with the rest of what
        // caarea keeps of it, in the file of the case. Outside a case nothing is made next to
        // a timeline the window only opened. Written away from the window, and only once that
        // timeline's own state was read and the window changed
        let Some(timeline) = self.alone_timeline().filter(|t| self.window_of.as_ref() == Some(t) && crate::state::case_home(t).is_some()) else { return };
        let view = self.view.word().to_string();
        let now = case::window_kept(None, &view, host.as_deref(), &filters);
        // the first look is how it opened: nothing is written until the analyst changes it, so
        // opening a timeline makes no file next to it
        let first = self.window_left.is_none();
        if self.window_left.as_ref() == Some(&now) {
            return;
        }
        self.window_left = Some(now);
        if first {
            return;
        }
        // (written by the one thread that keeps that file; the window's closing writes what waits)
        let Some(home) = crate::state::case_home(&timeline) else { return };
        let name = timeline.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
        crate::state::later(&home, move |m| {
            let kept = case::window_kept(m.get("window"), &view, host.as_deref(), &filters);
            m.insert("window".to_string(), kept);
            // (caarea's object of a timeline names it, as every writing of it does)
            m.entry("timeline".to_string()).or_insert_with(|| serde_json::Value::from(name.clone()));
        });
    }

    /// The one timeline open when it is open with no case of the window.
    fn alone_timeline(&self) -> Option<PathBuf> {
        if self.case.is_some() || self.case_to_be.is_some() || self.t.files.len() != 1 {
            return None;
        }
        Some(self.t.files[0].path.clone())
    }

    // ---------------------------------------------------------------- agentc00pr

    /// Only files supplied by the originating window can return to it implicitly.
    /// A user may have opened another case or dropped unrelated CSVs since then.
    fn returning_sources(&self, rows: &[usize]) -> bool {
        self.t.files.iter().all(|f| {
            let at = rows.partition_point(|&r| r < f.first);
            let included = rows.is_empty() || rows.get(at).is_some_and(|&row| row < f.first + f.count);
            !included || self.start.timelines.contains(&f.path)
        })
    }

    /// These rows in agentc00pr (none: the timeline as a whole), in the case this one is tied
    /// to; when it is tied to none, the dialog asks which.
    fn send_to_agent(&mut self, mut rows: Vec<usize>) {
        if self.agent_job.is_some() {
            self.say("A selection is already being sent to agentc00pr", true);
            return;
        }
        rows.sort_unstable();
        rows.dedup();
        if rows.last().is_some_and(|&row| row >= self.t.rows.len()) {
            self.say("The timeline changed. Select the events again.", true);
            return;
        }
        if self.t.files.is_empty() {
            self.say("there is no timeline to take to agentc00pr yet", true);
            return;
        }
        let Some(exe) = agentlink::find_exe() else {
            self.say("agentc00pr was not found: it is looked for where it said it is, next to caarea and on the PATH", true);
            return;
        };
        let tied = match &self.case {
            Some(case) => case.agent_case().filter(|folder| Path::new(folder).join("case.json").is_file()),
            None if self.returning_sources(&rows) => agentlink::opened_from(),
            None => None,
        };
        match tied {
            Some(folder) => self.agent_go(exe, folder, None, rows),
            None => {
                let (tx, rx) = channel();
                let exe2 = exe.clone();
                let wake = self.wake();
                std::thread::spawn(move || {
                    let _ = tx.send(agentlink::cases(&exe2));
                    // the dialog is drawn again with the cases, even when nothing else moves
                    wake();
                });
                let name = self.case.as_ref().map(|c| c.name.clone()).or_else(|| self.t.files.first().and_then(|f| f.path.file_stem().map(|s| s.to_string_lossy().to_string()))).unwrap_or_else(|| "case".to_string());
                self.agent = Some(AgentDialog { exe, cases: Vec::new(), listing: Some(rx), pick: None, new_name: name, new_folder: String::new(), rows, error: None });
            }
        }
    }

    /// Takes the timelines into the case when they are not in it, then opens its window.
    fn agent_go(&mut self, exe: PathBuf, folder: String, new_name: Option<String>, rows: Vec<usize>) {
        let timeline = self.t.clone();
        let source_case = self.case.as_ref().map(|c| c.file.clone());
        let (tx, rx) = channel();
        let wake = self.wake();
        std::thread::spawn(move || {
            let result = selection::selection(&timeline, &rows).and_then(|(timelines, mut events)| {
                let missing = agentlink::route(&folder, timelines, &mut events)?;
                if !missing.is_empty() || new_name.is_some() {
                    agentlink::add(&exe, &folder, new_name.as_deref(), &missing)?;
                }
                agentlink::open(&exe, &folder, &events).map(|events_file| AgentTransfer { source_case, folder, events_file })
            });
            let _ = tx.send(result);
            wake();
        });
        self.agent_job = Some(rx);
        self.say("taking it to agentc00pr", false);
    }

    fn poll_agent(&mut self) {
        if let Some(d) = self.agent.as_mut() {
            match d.listing.as_ref().map(|rx| rx.try_recv()) {
                Some(Ok(cases)) => {
                    d.cases = cases;
                    d.listing = None;
                }
                Some(Err(TryRecvError::Disconnected)) => {
                    // nobody will answer: the dialog stops waiting
                    d.listing = None;
                    d.error = Some("agentc00pr did not say which cases it has; a new case can still be made".to_string());
                }
                _ => {}
            }
        }
        // rows written for agentc00pr that it has had the time to read
        self.events_files.retain(|(file, at)| {
            let read = at.elapsed() >= agentlink::EVENTS_KEPT;
            if read {
                let _ = std::fs::remove_file(file);
            }
            !read
        });
        let result = match self.agent_job.as_ref().map(|rx| rx.try_recv()) {
            Some(Ok(result)) => result,
            Some(Err(TryRecvError::Disconnected)) => Err("the timeline was not taken to agentc00pr: the thread that takes it broke".to_string()),
            _ => return,
        };
        self.agent_job = None;
        match result {
            Ok(AgentTransfer { source_case, folder, events_file }) => {
                if let Some(file) = events_file {
                    self.events_files.push((file, std::time::Instant::now()));
                }
                self.agent = None;
                // the case remembers where it was taken, so the next row goes straight there
                if let Some(c) = self.case.as_mut().filter(|c| Some(&c.file) == source_case.as_ref()) {
                    let link = serde_json::json!({"case": folder});
                    if c.other.get("agentc00pr") != Some(&link) {
                        c.other.insert("agentc00pr".to_string(), link);
                        let _ = c.save_soon();
                    }
                }
                self.say("Request sent to agentc00pr", false);
            }
            Err(e) => match self.agent.as_mut() {
                Some(d) => d.error = Some(e),
                None => self.say(e, true),
            },
        }
    }

    /// The hunt asks its dates: from when the attacker could have been in, and up to when.
    fn hunt_dialog(&mut self, ctx: &egui::Context, actions: &mut Vec<Action>) {
        if !self.hunt_open {
            return;
        }
        let (first, last) = self.t.span.unwrap_or((f64::MAX, f64::MIN));
        let mut close = false;
        egui::Window::new("The hunt").collapsible(false).resizable(false).anchor(Align2::CENTER_CENTER, [0.0, 0.0]).default_width(580.0).show(ctx, |ui| {
            ui.set_width(580.0);
            ui.label(egui::RichText::new("From when could the attacker have been in?").font(theme::sans(18.0)).color(theme::WOOL));
            ui.add(egui::Label::new(egui::RichText::new("The hunt reports what happened from that moment on. Every row stays in the timeline, and what ran before still builds the process tree, so a parent started earlier is known. Empty: the whole timeline is hunted.").color(theme::DIM)).wrap());
            if first <= last {
                ui.colored_label(theme::FAINT, format!("The timeline runs from {} to {} (UTC).", data::clock(first, true), data::clock(last, true)));
            }
            ui.add_space(8.0);
            egui::Grid::new("hunt_dates").num_columns(2).spacing([10.0, 8.0]).show(ui, |ui| {
                ui.colored_label(theme::BROOM, "From");
                ui.add(egui::TextEdit::singleline(&mut self.hunt_from_text).desired_width(250.0).hint_text("2026-10-28 or 2026-10-28 14:00:00"));
                ui.end_row();
                ui.colored_label(theme::DIM, "To");
                ui.add(egui::TextEdit::singleline(&mut self.hunt_to_text).desired_width(250.0).hint_text("empty: to the end"));
                ui.end_row();
            });
            ui.horizontal_wrapped(|ui| {
                if ui.small_button("The whole timeline").clicked() {
                    self.hunt_from_text.clear();
                    self.hunt_to_text.clear();
                }
                if let Some((a, b)) = self.window.filter(|(a, b)| a.is_finite() && b.is_finite() && *a > f64::MIN && *b < f64::MAX) {
                    if ui.small_button("The span kept in the timeline").clicked() {
                        self.hunt_from_text = data::clock(a, true);
                        self.hunt_to_text = data::clock(b, true);
                    }
                }
                if let Some(r) = self.selected.and_then(|i| self.t.rows.get(i)).filter(|r| r.secs.is_finite()) {
                    if ui.small_button("From the selected row").clicked() {
                        self.hunt_from_text = data::clock(r.secs, true);
                    }
                }
                if first <= last {
                    for (label, back) in [("The last day", 86_400.0), ("The last week", 604_800.0)] {
                        if last - first > back && ui.small_button(label).clicked() {
                            self.hunt_from_text = data::clock(last - back, true);
                            self.hunt_to_text.clear();
                        }
                    }
                }
            });
            let bad = |text: &str, end: bool| !text.trim().is_empty() && crate::utils::parse_toi_bound(text, end).is_none();
            let wrong = if bad(&self.hunt_from_text, false) {
                Some("the start is not a date or a date and time")
            } else if bad(&self.hunt_to_text, true) {
                Some("the end is not a date or a date and time")
            } else if self.case.is_none() {
                Some("the hunt reads the evidence, and this timeline has no case: drop its evidence on the window to make one")
            } else {
                None
            };
            ui.add_space(6.0);
            if let Some(w) = wrong {
                ui.colored_label(theme::BROOM, w);
            }
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                let go = egui::Button::new(egui::RichText::new("Run the hunt").color(theme::INK).font(theme::sans(15.0))).fill(theme::BROOM).min_size(vec2(180.0, 34.0));
                if ui.add_enabled(wrong.is_none(), go).on_hover_text("Reads the evidence of the case again with the hunt on; your verdicts and notes go back onto their rows").clicked() {
                    self.settings.hunt_from = self.hunt_from_text.trim().to_string();
                    self.settings.hunt_to = self.hunt_to_text.trim().to_string();
                    actions.push(Action::Hunt);
                    close = true;
                }
                if ui.add(egui::Button::new("Cancel").min_size(vec2(90.0, 34.0))).clicked() {
                    close = true;
                }
            });
        });
        if close {
            self.hunt_open = false;
        }
    }

    fn agent_dialog(&mut self, ctx: &egui::Context) {
        let working = self.agent_job.is_some();
        let Some(d) = self.agent.as_mut() else { return };
        let mut go: Option<(String, Option<String>)> = None;
        let mut close = false;
        egui::Window::new("To agentc00pr").collapsible(false).resizable(false).anchor(Align2::CENTER_CENTER, [0.0, 0.0]).default_width(560.0).show(ctx, |ui| {
            ui.set_width(560.0);
            ui.label("agentc00pr is the case workbench of the family: the same evidence through every tool, one timeline of them all. The timeline goes into a case of it and its window opens there.");
            let what = if d.rows.is_empty() { "The whole timeline is shown there.".to_string() } else { format!("Its window opens on {} row(s) of this timeline alone.", d.rows.len()) };
            ui.colored_label(theme::DIM, what);
            ui.add_space(8.0);
            ui.colored_label(theme::FAINT, "INTO WHICH CASE");
            if ui.radio(d.pick.is_none(), "A new case").clicked() {
                d.pick = None;
            }
            if d.pick.is_none() {
                ui.horizontal(|ui| {
                    ui.add_space(24.0);
                    ui.label("name");
                    ui.add(egui::TextEdit::singleline(&mut d.new_name).desired_width(150.0));
                    ui.label("kept in");
                    ui.add(egui::TextEdit::singleline(&mut d.new_folder).desired_width(190.0).hint_text("the folder of your cases"));
                    if ui.button("Folder...").clicked() {
                        if let Some(f) = rfd::FileDialog::new().set_title("The folder your cases are kept in").pick_folder() {
                            d.new_folder = f.to_string_lossy().to_string();
                        }
                    }
                });
            }
            if d.listing.is_some() {
                ui.colored_label(theme::DIM, "asking agentc00pr for its cases...");
            }
            egui::ScrollArea::vertical().max_height(180.0).show(ui, |ui| {
                for (i, (name, folder)) in d.cases.iter().enumerate() {
                    if ui.radio(d.pick == Some(i), format!("{}   {}", name, folder)).clicked() {
                        d.pick = Some(i);
                    }
                }
            });
            if let Some(e) = &d.error {
                ui.add_space(4.0);
                ui.colored_label(theme::HEATHER, e);
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                let ready = match d.pick {
                    Some(_) => true,
                    None => !d.new_name.trim().is_empty() && !d.new_folder.trim().is_empty(),
                };
                if ui.add_enabled(ready && !working, egui::Button::new(if working { "Taking it there..." } else { "Take it there and open it" })).clicked() {
                    go = Some(match d.pick {
                        Some(i) => (d.cases[i].1.clone(), None),
                        None => (Path::new(d.new_folder.trim()).join(d.new_name.trim()).to_string_lossy().to_string(), Some(d.new_name.trim().to_string())),
                    });
                }
                if ui.button("Cancel").clicked() {
                    close = true;
                }
            });
        });
        if let Some((folder, new_name)) = go {
            let (exe, rows) = (d.exe.clone(), d.rows.clone());
            d.error = None;
            self.agent_go(exe, folder, new_name, rows);
        } else if close {
            self.agent = None;
        }
    }

    // ---------------------------------------------------------------- the frame

    pub fn frame(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        self.time = ctx.input(|i| i.time);
        #[cfg(test)]
        {
            self.frames += 1;
        }
        let mut actions: Vec<Action> = Vec::new();
        // frames that are slow for a while, with things moving: motion goes off, said once.
        // Not when motion was asked for by name (`--ui-motion`), and not a second time.
        let gap = self.time - self.last_frame;
        self.last_frame = self.time;
        let watched = ctx.input(|i| i.viewport().focused != Some(false) && i.viewport().minimized != Some(true));
        if self.motion && watched && !self.start.motion {
            if self.guard.frame(gap) {
                self.motion = false;
                self.say(format!("[{}] the last {} frames came {} ms apart or more (motion asks for one every 33 ms): motion is turned off so the window answers at once. The Motion box turns it back on; --ui-motion keeps it on whatever the frames take", W_DRAW_SLOW, SLOW_FRAMES, (self.guard.worst * 1000.0).round() as u64), true);
            }
        } else {
            self.guard.rest();
        }

        self.poll_scans();
        self.poll_run();
        self.poll_loading();
        self.poll_filter();
        self.poll_saver();
        self.poll_copy();
        self.poll_agent();
        self.lab.poll(self.time);
        self.lab.keep(self.time, false);
        self.keep_window();
        // what the thread that writes the case found in its file, and what went wrong there
        // (neither waits on the disk)
        if let Some(c) = self.case.as_mut() {
            c.refresh();
        }
        for problem in crate::state::problems() {
            self.say(problem, true);
        }
        // the text typed in Find is asked for a moment after the last key
        if let Some(due) = self.find_due {
            if self.time >= due {
                self.refilter();
            } else {
                ctx.request_repaint_after(std::time::Duration::from_secs_f64(due - self.time));
            }
        }
        // the picture of what the hunt found has had its time
        if self.run.is_none() && self.run_state.as_ref().is_some_and(|s| s.stage == rites::Stage::Found) && self.time >= self.found_until && self.loading.is_none() && self.start.demo.is_none() {
            self.run_state = None;
        }
        // `--ui-go`: what waits is read once it has been looked at
        if self.start.go && self.setup_open && self.scans.is_empty() && !self.queue.is_empty() {
            self.start.go = false;
            actions.push(Action::Analyse);
        }

        let dropped: Vec<PathBuf> = ctx.input(|i| i.raw.dropped_files.iter().map(|f| f.path().to_path_buf()).collect());
        if !dropped.is_empty() {
            actions.push(Action::Take(dropped));
        }
        // a dialog that is open takes Escape for itself, and no other key reaches the views
        if self.dialog_open() && !ctx.egui_wants_keyboard_input() && ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            if self.agent_job.is_none() {
                self.agent = None;
            }
            self.hunt_open = false;
        } else if self.keys_free(&ctx) {
            // Shift is part of one key only (Shift+N); with any other it is another key
            let shift = ctx.input(|i| i.modifiers.shift);
            let key = |k: egui::Key| !shift && ctx.input(|i| i.key_pressed(k));
            if key(egui::Key::Num1) {
                actions.push(Action::View(View::Timeline));
            }
            if key(egui::Key::Num2) {
                actions.push(Action::View(View::Processes));
            }
            if key(egui::Key::Num3) && !self.t.rows.is_empty() {
                actions.push(Action::View(View::Hunt));
            }
            if key(egui::Key::F) && self.view == View::Hunt {
                actions.push(Action::PrepareHunt);
            }
            if key(egui::Key::Escape) {
                if self.setup_open {
                    actions.push(Action::Setup(false));
                } else if self.selected.is_some() {
                    self.clear_selection();
                } else {
                    actions.push(Action::ClearFilters);
                }
            }
            if key(egui::Key::C) && self.view == View::Timeline && !self.story.chapters.is_empty() {
                // the next chapter of the story, after the one the row selected is in
                let next = self.story.at(self.selected.and_then(|s| self.t.rows.get(s))).map(|c| (c + 1) % self.story.chapters.len()).unwrap_or(0);
                actions.extend(self.story.chapters[next].open());
            }
            if ctx.input(|i| i.key_pressed(egui::Key::N)) {
                // the next row the hunt flagged, after the one selected; with Shift, the one before
                // (the rows shown are in row order: the one selected is found without going over them)
                // the flagged rows are kept in row order, and so are the rows shown: the next
                // one is looked for among the flagged, not over every row shown
                let flagged = &self.t.flagged;
                let shown = |r: &&usize| self.shown.binary_search(r).is_ok();
                let found = match (self.selected, shift) {
                    (Some(s), true) => flagged[..flagged.partition_point(|&r| r < s)].iter().rev().find(shown),
                    (None, true) => flagged.iter().rev().find(shown),
                    (Some(s), false) => flagged[flagged.partition_point(|&r| r <= s)..].iter().find(shown),
                    (None, false) => flagged.iter().find(shown),
                };
                if let Some(&row) = found {
                    actions.push(Action::Select(row));
                    actions.push(Action::ScrollTo(row));
                }
            }
            if self.view == View::Timeline && !self.shown.is_empty() {
                // the row below and the row above the one selected: the arrows, or J and K
                let down = key(egui::Key::ArrowDown) || key(egui::Key::J);
                let up = key(egui::Key::ArrowUp) || key(egui::Key::K);
                if down || up {
                    let at = self.selected.and_then(|s| self.shown.binary_search(&s).ok());
                    let to = match (at, down) {
                        (Some(p), true) => (p + 1).min(self.shown.len() - 1),
                        (Some(p), false) => p.saturating_sub(1),
                        (None, true) => 0,
                        (None, false) => self.shown.len() - 1,
                    };
                    let row = self.shown[to];
                    actions.push(Action::Select(row));
                    actions.push(Action::ScrollTo(row));
                }
            }
        }

        self.header(ui, &mut actions);
        self.status(ui);
        let running = self.run_state.is_some();
        let full_picture = running && (self.t.rows.is_empty() || self.time < self.found_until || self.start.demo.is_some() || self.run_state.as_ref().is_some_and(|s| s.stage == rites::Stage::Failed));
        if self.setup_open && !self.busy() {
            self.setup(ui, &mut actions);
        } else if full_picture {
            self.run_picture(ui, &mut actions);
        } else if self.t.rows.is_empty() {
            self.welcome(ui, &mut actions);
        } else {
            if running {
                self.run_band(ui, &mut actions);
            }
            self.hosts_strip(ui, &mut actions);
            if self.selected.is_some() || !(self.view == View::Hunt || (self.view == View::Timeline && (self.table_only || self.sources_only))) {
                self.inspector(ui, &mut actions);
            }
            let ground = ui.available_rect_before_wrap();
            if self.view != self.view_drawn.0 {
                self.view_drawn = (self.view, self.time);
            }
            match self.view {
                View::Timeline => timeline::show(self, ui, &mut actions),
                View::Processes => procs::show(self, ui, &mut actions),
                View::Hunt => lab::show(self, ui, &mut actions),
            }
            // a view just come to rises out of the dark, under a line that crosses it
            let fresh = ((self.time - self.view_drawn.1) / 0.22) as f32;
            if self.motion && (0.0..1.0).contains(&fresh) {
                let veil = ctx.layer_painter(egui::LayerId::new(egui::Order::Foreground, egui::Id::unique("view_veil")));
                let e = fx::ease(fresh);
                veil.rect_filled(ground, 0.0, tint(theme::INK, 0.85 * (1.0 - e)));
                let x = ground.left() + ground.width() * e;
                veil.line_segment([egui::pos2(x, ground.top()), egui::pos2(x, ground.bottom())], egui::Stroke::new(2.0, tint(theme::TRAIL, 0.8 * (1.0 - e))));
                ctx.request_repaint();
            }
        }
        self.agent_dialog(&ctx);
        self.hunt_dialog(&ctx, &mut actions);
        lab::plan::show(self,&ctx,&mut actions);
        self.overlays(&ctx);
        if self.presentation.as_mut().is_some_and(|p| !p.show(&ctx, self.time, self.motion)) {
            self.presentation = None;
        }

        for a in actions {
            self.do_action(a, Some(&ctx));
        }

        // a picture of the window, once what opens has opened
        if let Some(path) = self.shot.clone() {
            // with no moment given, the picture waits for what is going on to end
            // (the picture of a run that `--ui-demo` shows stays for good: it is what is asked for)
            let settled = self.start.shot_after.is_some() || self.start.demo.is_some() || (!self.busy() && self.scans.is_empty() && self.run_state.is_none());
            if settled && self.shot_ready_at.is_none() {
                self.shot_ready_at = Some(self.time);
            }
            let due = if self.start.shot_after.is_some() { self.time > self.shot_after } else { self.shot_ready_at.is_some_and(|at| self.time > at + self.shot_after) };
            // and for the rows shown to be the ones asked for
            if !self.shot_asked && due && self.loading.is_none() && self.settled() && self.lab.firing.is_none() && self.lab.glow(self.time) <= 0.0 {
                self.shot_asked = true;
                let done = self.shot_done.clone();
                let ctx2 = ctx.clone();
                ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(egui::ScreenshotCallback::new(move |image: Arc<egui::ColorImage>| {
                    let [w, h] = image.size;
                    if let Err(e) = image::save_buffer(&path, image.as_raw(), w as u32, h as u32, image::ExtendedColorType::Rgba8) {
                        eprintln!("{}: {e}", path.display());
                    }
                    done.store(true, Ordering::SeqCst);
                    ctx2.request_repaint();
                })));
            }
            if self.shot_done.load(Ordering::SeqCst) {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            ctx.request_repaint();
        }

        // things move thirty times a second; with motion off the window sleeps, and wakes
        // five times a second while something is being read
        let working = self.busy() || self.loading.is_some() || !self.scans.is_empty() || self.agent_job.is_some() || self.agent.as_ref().is_some_and(|d| d.listing.is_some()) || !self.settled() || !self.saving.is_empty() || self.copying.is_some() || self.lab.waiting();
        // nothing moves in a window nobody is looking at: behind another one or minimised it
        // sleeps like a still one, and coming back to it brings a frame by itself
        let watched = ctx.input(|i| i.viewport().focused != Some(false) && i.viewport().minimized != Some(true));
        if self.motion && watched {
            ctx.request_repaint_after(std::time::Duration::from_millis(33));
        } else if working {
            ctx.request_repaint_after(std::time::Duration::from_millis(200));
        } else if !self.events_files.is_empty() {
            // a frame when the rows written for agentc00pr are due to be removed
            ctx.request_repaint_after(agentlink::EVENTS_KEPT);
        }
    }

    fn header(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        egui::Panel::top("header").exact_size(64.0).resizable(false).show_separator_line(false).frame(egui::Frame::new().fill(theme::PANEL).inner_margin(egui::Margin::symmetric(16, 8))).show(ui, |ui| {
            ui.horizontal_centered(|ui| {
                // the hound on its trails and the name, with a light that crosses them
                let hound_h = 48.0;
                let hound_w = hound_h * self.mark_aspect;
                let (rect, _) = ui.allocate_exact_size(vec2(hound_w + 96.0, hound_h), Sense::hover());
                let p = ui.painter();
                let hound = Rect::from_min_size(rect.left_top(), vec2(hound_w, hound_h));
                if self.motion {
                    let t = ((self.time % 6.0) / 6.0) as f32;
                    let x = rect.left() - 30.0 + t * (rect.width() + 60.0);
                    let clip = p.with_clip_rect(rect);
                    fx::glow_ellipse(&clip, pos2(x, rect.center().y), 30.0, 24.0, tint(theme::TRAIL, 0.45));
                }
                p.image(self.mark.id(), hound, Rect::from_min_max(pos2(0.0, 0.0), pos2(1.0, 1.0)), egui::Color32::WHITE);
                p.text(pos2(hound.right() + 10.0, rect.center().y), Align2::LEFT_CENTER, "caarea", theme::mono(22.0), theme::WOOL);
                ui.add_space(10.0);
                let has_rows = !self.t.rows.is_empty();
                if has_rows {
                    // the two views, as one switch: the one in sight is lit, each says its key
                    let views = [(View::Timeline, "Timeline", "1", "Every row of the timelines, in order (1)"), (View::Processes, "Processes", "2", "The processes of a host as a tree, with the time each one lived, and what each logon session ran (2)"), (View::Hunt, "Hunting", "3", "Build and test rules on the open timeline (3)")];
                    let widths: Vec<f32> = views.iter().map(|v| ui.painter().layout_no_wrap(v.1.to_string(), theme::strong(13.0), theme::WOOL).size().x + 50.0).collect();
                    let (switch, _) = ui.allocate_exact_size(vec2(widths.iter().sum::<f32>() + 6.0, 34.0), Sense::hover());
                    ui.painter().rect_filled(switch, 9.0, theme::INK_DEEP);
                    ui.painter().rect_stroke(switch, 9.0, Stroke::new(1.0, theme::LINE_SOFT), egui::StrokeKind::Inside);
                    let mut x = switch.left() + 3.0;
                    for ((v, label, key, tip), w) in views.into_iter().zip(widths) {
                        let part = Rect::from_min_size(pos2(x, switch.top() + 3.0), vec2(w, switch.height() - 6.0));
                        x += w;
                        let resp = ui.interact(part, egui::Id::unique(("view", label)), Sense::click()).on_hover_text(tip);
                        let on = self.view == v;
                        let p = ui.painter();
                        if on {
                            p.rect_filled(part, 7.0, theme::TRAIL_DEEP);
                            p.rect_stroke(part, 7.0, Stroke::new(1.0, tint(theme::TRAIL, 0.7)), egui::StrokeKind::Inside);
                        } else if resp.hovered() {
                            p.rect_filled(part, 7.0, theme::CARD);
                        }
                        let g = p.text(pos2(part.left() + 13.0, part.center().y), Align2::LEFT_CENTER, label, theme::strong(13.0), if on { theme::TRAIL } else if resp.hovered() { theme::WOOL } else { theme::DIM });
                        let cap = Rect::from_center_size(pos2(g.right() + 16.0, part.center().y), vec2(15.0, 15.0));
                        p.rect_stroke(cap, 4.0, Stroke::new(1.0, if on { tint(theme::TRAIL, 0.5) } else { theme::LINE }), egui::StrokeKind::Inside);
                        p.text(cap.center(), Align2::CENTER_CENTER, key, theme::mono(9.5), if on { theme::TRAIL } else { theme::FAINT });
                        if resp.clicked() {
                            actions.push(Action::View(v));
                        }
                    }
                    ui.add_space(10.0);
                    if self.view != View::Hunt {
                        let find = ui.add(egui::TextEdit::singleline(&mut self.search).hint_text("Find in the rows").desired_width(236.0).margin(egui::Margin { left: 30, right: 8, top: 7, bottom: 7 }));
                        {
                            // a glass at the left of the box
                            let c = pos2(find.rect.left() + 15.0, find.rect.center().y - 1.0);
                            let ink = Stroke::new(1.6, if find.has_focus() { theme::TRAIL } else { theme::FAINT });
                            ui.painter().circle_stroke(c, 4.6, ink);
                            ui.painter().line_segment([c + vec2(3.4, 3.4), c + vec2(7.2, 7.2)], ink);
                        }
                        if find.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                            // Enter asks at once
                            actions.push(Action::Refilter);
                        } else if find.changed() {
                            // not at every key: a moment after the last one
                            self.find_due = Some(self.time + FIND_WAIT);
                            ui.ctx().request_repaint_after(std::time::Duration::from_secs_f64(FIND_WAIT));
                        }
                        // a button like the others, lit while it narrows the rows
                        let on = self.flagged_only;
                        let only = egui::Button::new(egui::RichText::new("Only flagged").color(if on { theme::INK } else { theme::WOOL })).fill(if on { theme::BROOM } else { theme::PANEL }).stroke(egui::Stroke::new(1.0, if on { theme::BROOM } else { theme::LINE }));
                        if ui.add(only).on_hover_text("Only the rows the hunt marked significant or candidate. Again: every row").clicked() {
                            self.flagged_only = !on;
                            actions.push(Action::Refilter);
                        }
                    }
                    self.hunt_button(ui, actions);
                }
                // Keep the right-hand controls from clipping a case label on laptops.
                if let Some(c) = self.case.as_ref().or(self.case_to_be.as_ref()).filter(|_| ui.available_width() > if has_rows { 466. } else { 295. }) {
                    ui.add_space(8.0);
                    ui.spacing_mut().item_spacing.x = 5.0;
                    ui.label(caption("CASE"));
                    ui.label(egui::RichText::new(short(&c.name, 28)).font(theme::strong(13.0)).color(theme::WOOL)).on_hover_text(c.kept());
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.checkbox(&mut self.motion, "Motion").on_hover_text("The stars, the dust, the scent on the trail, the pictures of a run. Off, the window is still and sleeps");
                    if ui.button("Open...").on_hover_text("Open a case (.caarea) or a timeline CSV that caarea wrote").clicked() {
                        if let Some(paths) = rfd::FileDialog::new().add_filter("case or timeline", &[case::EXTENSION, "csv"]).pick_files() {
                            actions.push(Action::Take(paths));
                        }
                    }
                    if has_rows {
                        ui.menu_button("agentc00pr", |ui| {
                            if let Some(row) = self.selected {
                                if self.picked.len() > 1 && ui.button(format!("{} selected events", self.picked.len())).clicked() {
                                    actions.push(Action::Agent(self.picked.iter().copied().collect()));
                                    ui.close();
                                }
                                if ui.button("Focused event").clicked() {
                                    actions.push(Action::Agent(vec![row]));
                                    ui.close();
                                }
                            }
                            if self.view == View::Timeline && !self.shown.is_empty() && ui.add_enabled(self.settled(), egui::Button::new(format!("All {} visible events", self.shown.len()))).clicked() {
                                actions.push(Action::Agent(self.shown.clone()));
                                ui.close();
                            }
                            ui.separator();
                            if ui.button("Open case · all timelines").clicked() {
                                actions.push(Action::AgentCase);
                                ui.close();
                            }
                            ui.weak("Ctrl / Cmd + click to toggle · Shift + click for a range");
                        });
                    }
                    if self.case.is_some() && !self.setup_open && ui.button("Evidence...").on_hover_text("The evidence of the case and how it is read: add more, carve, hunt, read it again").clicked() {
                        actions.push(Action::Setup(true));
                    }
                });
            });
        });
    }

    /// The hunt, from the header: what it found, the ways into it, and running it.
    fn hunt_button(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        let significant: usize = self.t.hosts.iter().map(|h| h.significant).sum();
        let candidate: usize = self.t.hosts.iter().map(|h| h.candidate).sum();
        let hunted = significant + candidate > 0 || self.case.as_ref().is_some_and(|c| c.settings.hunt && !c.last_run.is_null());
        let (label, color) = if !hunted {
            ("Engine".to_string(), theme::BROOM)
        } else if significant > 0 {
            (format!("Engine · {}", significant + candidate), theme::HEATHER)
        } else {
            (format!("Engine · {}", candidate), theme::BROOM)
        };
        let button = ui.add(egui::Button::new(egui::RichText::new(label).color(color)).stroke(Stroke::new(1.0, color))).on_hover_text("The hunt rebuilds the process tree of every host and marks what contradicts it");
        egui::Popup::menu(&button).close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside).show(|ui| {
            ui.set_min_width(340.0);
            ui.label(egui::RichText::new("Built-in detections").font(theme::sans(17.0)).color(theme::WOOL));
            if !hunted {
                ui.add(egui::Label::new(egui::RichText::new("This timeline has not been hunted. The hunt rebuilds the process tree of every host and marks what contradicts it: core processes with the wrong parent, Office, web servers and services starting shells, dead creators, look-alike names, programs run from scratch folders.").color(theme::DIM)).wrap());
            } else {
                ui.horizontal(|ui| {
                    ui.colored_label(theme::HEATHER, format!("{} significant", significant));
                    ui.colored_label(theme::BROOM, format!("{} candidate", candidate));
                });
                if significant + candidate == 0 {
                    ui.colored_label(theme::DIM, "It ran and marked nothing.");
                }
            }
            if significant + candidate > 0 {
                ui.separator();
                if ui.button(if self.flagged_only { "Show every row again" } else { "Show only what it flagged" }).clicked() {
                    self.flagged_only = !self.flagged_only;
                    actions.push(Action::View(View::Timeline));
                    actions.push(Action::Refilter);
                    ui.close();
                }
                // the worst first: the highest score
                let worst = self.t.flagged.iter().map(|&i| (i, &self.t.rows[i])).max_by_key(|(_, r)| (&*r.hunt == "significant", r.score.unwrap_or(0)));
                if let Some((ix, r)) = worst {
                    if ui.button(format!("Go to the worst: {} (score {})", short(r.name(), 26), r.score.unwrap_or(0))).clicked() {
                        // goes to the row whatever hides it, a chosen host included
                        actions.push(Action::ClearFilters);
                        actions.push(Action::ShowInTimeline(ix));
                        ui.close();
                    }
                    if self.t.proc_of(ix).is_some() && ui.button("Walk it in the process tree").clicked() {
                        actions.push(Action::ClearFilters);
                        actions.push(Action::Host(Some(r.host_ix as usize)));
                        actions.push(Action::Select(ix));
                        actions.push(Action::View(View::Processes));
                        ui.close();
                    }
                }
                // the rules that fired, each a way to its rows
                let mut rules: Vec<(String, usize)> = Vec::new();
                for r in self.t.flagged.iter().map(|&i| &self.t.rows[i]) {
                    for part in r.why.split("rule ").skip(1) {
                        let name = part.split([' ', ':', ';', ',']).next().unwrap_or("").to_string();
                        if name.is_empty() {
                            continue;
                        }
                        match rules.iter_mut().find(|(n, _)| *n == name) {
                            Some(e) => e.1 += 1,
                            None => rules.push((name, 1)),
                        }
                    }
                }
                rules.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
                if !rules.is_empty() {
                    ui.separator();
                    ui.colored_label(theme::FAINT, "THE RULES THAT FIRED · click one for its rows");
                    for (name, n) in rules.iter().take(14) {
                        if ui.button(format!("{}   {}", name, n)).clicked() {
                            actions.push(Action::View(View::Timeline));
                            actions.push(Action::Clause(Clause::new(Some("why"), &format!("rule {}", name), false)));
                            ui.close();
                        }
                    }
                }
            }
            ui.separator();
            if self.case.is_some() {
                let go = egui::Button::new(egui::RichText::new(if hunted { "Run the hunt again..." } else { "Run the hunt..." }).color(theme::INK)).fill(theme::BROOM);
                if ui.add(go).on_hover_text("Asks from when the attacker could have been in, then reads the evidence of the case again with the hunt on; your verdicts and notes go back onto their rows").clicked() {
                    actions.push(Action::HuntAsk);
                    ui.close();
                }
            } else {
                ui.add(egui::Label::new(egui::RichText::new("The hunt reads the evidence. This timeline has no case: drop its evidence on the window to make one, or write the timeline with --hunt.").color(theme::DIM)).wrap());
            }
        });
    }

    fn status(&mut self, ui: &mut egui::Ui) {
        egui::Panel::bottom("status").exact_size(26.0).resizable(false).show_separator_line(false).frame(egui::Frame::new().fill(theme::PANEL).inner_margin(egui::Margin::symmetric(16, 4))).show(ui, |ui| {
            ui.horizontal_centered(|ui| {
                let (files, hosts) = (self.t.files.len(), self.t.hosts.len());
                if files == 0 {
                    ui.colored_label(theme::DIM, "No timeline open: drop evidence, a case or a timeline on the window");
                } else {
                    ui.colored_label(theme::DIM, format!("{} timeline{} · {} host{} · {} of {} rows · all times UTC", files, if files == 1 { "" } else { "s" }, hosts, if hosts == 1 { "" } else { "s" }, rites::thousands(self.shown.len() as u64), rites::thousands(self.t.rows.len() as u64)));
                }
                if self.filter.pending() {
                    // the rows of before stay in sight while the new ones are worked out
                    ui.colored_label(theme::BROOM, "narrowing...");
                }
                if let Some((text, at, bad)) = &self.message {
                    if self.time - at < 8.0 || *bad {
                        ui.colored_label(if *bad { theme::HEATHER } else { theme::TRAIL }, short(text, 110)).on_hover_text(text);
                    }
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if self.message.as_ref().is_none_or(|(_, at, bad)| !*bad && self.time - at >= 8.0) {
                        ui.spacing_mut().item_spacing.x = 5.0;
                        ui.colored_label(theme::LINE, format!("drawn by {}", self.renderer));
                        ui.add_space(10.0);
                        // (laid from the right: the last said is the first read)
                        for (key, what) in [("Esc", "clear"), ("N", "next flagged"), ("F", "run hunt"), ("3", "hunting"), ("2", "processes"), ("1", "timeline")] {
                            ui.colored_label(theme::FAINT, what);
                            keycap(ui, key);
                            ui.add_space(6.0);
                        }
                    }
                });
            });
        });
    }

    fn welcome(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        egui::CentralPanel::default().frame(egui::Frame::new().fill(theme::INK)).show(ui, |ui| {
            let rect = ui.max_rect();
            let p = ui.painter().clone();
            fx::backdrop(&p, rect, self.time, self.motion);
            fx::dust(&p, rect, self.time, self.motion, 40);
            // the hound on its trails, the first thing seen; under it, where evidence is dropped
            let zone_h = 190.0;
            let room = (rect.height() - zone_h - 90.0).max(120.0);
            let logo_w = (rect.width() * 0.5).clamp(360.0, 780.0).min(room * fx::LOGO_ASPECT);
            let logo_h = logo_w / fx::LOGO_ASPECT;
            let top = rect.top() + ((rect.height() - logo_h - zone_h - 40.0) * 0.4).max(20.0);
            let logo = Rect::from_min_size(pos2(rect.center().x - logo_w * 0.5, top), vec2(logo_w, logo_h));
            let c = pos2(rect.center().x, logo.bottom() + 40.0 + zone_h * 0.5 + 40.0);
            fx::glow_ellipse(&p, logo.center(), logo.width() * 0.55, logo.height() * 0.6, tint(theme::TRAIL, 0.10 + 0.04 * fx::pulse(self.time, 5.0) * self.motion as u8 as f32));
            if self.motion {
                // the scent crosses the trails
                let t = ((self.time % 5.0) / 5.0) as f32;
                let x = logo.left() + t * logo.width();
                fx::glow_ellipse(&p.with_clip_rect(logo), pos2(x, logo.top() + logo.height() * 0.36), 70.0, 46.0, tint(theme::TRAIL, 0.35));
            }
            p.image(self.logo.id(), logo, Rect::from_min_max(pos2(0.0, 0.0), pos2(1.0, 1.0)), egui::Color32::WHITE);
            // where evidence is dropped: a border that walks when things move
            let zone = Rect::from_center_size(c + vec2(0.0, -40.0), vec2(620.0, 190.0));
            p.rect_filled(zone, 10.0, tint(theme::INK_DEEP, 0.8));
            fx::marching_border(&p, zone, self.time, self.motion, theme::TRAIL);
            let c = c + vec2(0.0, -30.0);
            p.text(c + vec2(0.0, -64.0), Align2::CENTER_CENTER, "Drop evidence here", theme::sans(19.0), theme::WOOL);
            p.text(c + vec2(0.0, -38.0), Align2::CENTER_CENTER, "disk images, triage packages or a folder that holds them: a case is made of it", theme::sans(13.0), theme::DIM);
            p.text(c + vec2(0.0, -18.0), Align2::CENTER_CENTER, "a .caarea case or a timeline CSV opens as it is", theme::sans(13.0), theme::DIM);
            let y = c.y + 24.0;
            if ui.put(Rect::from_center_size(pos2(c.x - 180.0, y), vec2(160.0, 36.0)), egui::Button::new("Add a folder...")).clicked() {
                if let Some(f) = rfd::FileDialog::new().set_title("A folder of evidence").pick_folder() {
                    actions.push(Action::Take(vec![f]));
                }
            }
            if ui.put(Rect::from_center_size(pos2(c.x, y), vec2(160.0, 36.0)), egui::Button::new("Add files...")).clicked() {
                if let Some(f) = rfd::FileDialog::new().set_title("Disk images, packages, artifacts").pick_files() {
                    actions.push(Action::Take(f));
                }
            }
            if ui.put(Rect::from_center_size(pos2(c.x + 180.0, y), vec2(160.0, 36.0)), egui::Button::new("Open a case...")).clicked() {
                if let Some(paths) = rfd::FileDialog::new().add_filter("case or timeline", &[case::EXTENSION, "csv"]).pick_files() {
                    actions.push(Action::Take(paths));
                }
            }
            if let Some(case) = &self.case {
                p.text(pos2(c.x, zone.bottom() + 26.0), Align2::CENTER_CENTER, format!("case {}: {} piece(s) of evidence, no rows yet", case.name, case.evidence.len()), theme::sans(13.0), theme::DIM);
                if ui.put(Rect::from_center_size(pos2(c.x, zone.bottom() + 58.0), vec2(220.0, 34.0)), egui::Button::new("Evidence and options...")).clicked() {
                    actions.push(Action::Setup(true));
                }
            }
        });
    }

    /// What is under what was given, and how it is read: the screen between the evidence and the run.
    fn setup(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        // what to read and the button that reads it stay in sight, under the options
        let pieces = self.queue.iter().filter(|q| !self.case.as_ref().is_some_and(|c| c.has(&q.path))).count() + self.case.as_ref().map(|c| c.evidence.len()).unwrap_or(0);
        let is_new = self.case.is_none();
        let still_looking = !self.scans.is_empty();
        let nothing_found = !still_looking && !self.queue.is_empty() && self.queue.iter().all(|q| self.inventory.get(&q.path).is_some_and(|f| !f.has_evidence() && f.count("file") == 0));
        egui::Panel::bottom("setup_go").exact_size(if nothing_found { 84.0 } else { 62.0 }).resizable(false).show_separator_line(false).frame(egui::Frame::new().fill(theme::PANEL).inner_margin(egui::Margin::symmetric(16, 10))).show(ui, |ui| {
            let width = (ui.available_width() - 80.0).min(940.0);
            let side = ((ui.available_width() - width) * 0.5).max(0.0);
            if nothing_found {
                ui.horizontal(|ui| {
                    ui.add_space(side);
                    // a case folder made of links to folders elsewhere reads as empty: say why
                    let links = !self.settings.follow_links && self.queue.iter().any(|q| self.inventory.get(&q.path).is_some_and(|f| f.links_outside > 0));
                    ui.colored_label(theme::BROOM, if links {
                        "Nothing caarea reads was recognised under what you gave, and links lead out of it: tick \"follow links out of the folder\" in option 6 if the evidence is where they lead."
                    } else {
                        "Nothing caarea reads was recognised under what you gave. It can still be tried: a file of an unknown kind is read as a Linux log."
                    });
                });
            }
            ui.horizontal(|ui| {
                ui.add_space(side);
                let label = if is_new {
                    format!("Create the case and read {} piece{}", pieces, if pieces == 1 { "" } else { "s" })
                } else if self.queue.is_empty() {
                    "Read the evidence again".to_string()
                } else {
                    format!("Add {} and read the case again", self.queue.len())
                };
                let go = egui::Button::new(egui::RichText::new(label).color(theme::INK).font(theme::sans(15.0))).fill(theme::TRAIL).min_size(vec2(300.0, 38.0));
                if ui.add_enabled(pieces > 0, go).on_hover_text("caarea reads every piece of the case in a process of its own and writes its timeline; your verdicts and notes go back onto their rows").clicked() {
                    actions.push(Action::Analyse);
                }
                if ui.add(egui::Button::new(if is_new { "Cancel" } else { "Close" }).min_size(vec2(90.0, 38.0))).clicked() {
                    actions.push(Action::Setup(false));
                }
                if still_looking {
                    ui.colored_label(theme::DIM, "still looking under what you gave; you can go on meanwhile, the run looks at everything again");
                }
            });
        });
        egui::CentralPanel::default().frame(egui::Frame::new().fill(theme::INK)).show(ui, |ui| {
            let rect = ui.max_rect();
            let p = ui.painter().clone();
            fx::backdrop(&p, rect, self.time, self.motion);
            p.rect_filled(rect, 0.0, tint(theme::INK_DEEP, 0.62));
            let width = (rect.width() - 80.0).min(940.0);
            let side = (rect.width() - width) * 0.5;
            let new_case = self.case.is_none();
            let looking = !self.scans.is_empty();
            egui::ScrollArea::vertical().id_salt("setup_scroll").auto_shrink([false, false]).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.add_space(side);
                    ui.vertical(|ui| {
                        ui.set_width(width);
                        ui.add_space(18.0);
                        let name = self.case.as_ref().or(self.case_to_be.as_ref()).map(|c| c.name.clone()).unwrap_or_default();
                        ui.label(egui::RichText::new(if new_case { format!("A new case: {}", name) } else { format!("Case {}", name) }).font(theme::sans(24.0)).color(theme::WOOL));
                        if let Some(c) = self.case.as_ref().or(self.case_to_be.as_ref()) {
                            ui.colored_label(theme::FAINT, format!("kept in {} · its timeline is {}", c.kept(), c.timeline));
                        }
                        ui.add_space(14.0);

                        // ---- what was found
                        ui.colored_label(theme::FAINT, if looking { "FOUND IN WHAT YOU GAVE · still looking..." } else { "FOUND IN WHAT YOU GAVE" });
                        ui.add_space(4.0);
                        if self.queue.is_empty() && new_case {
                            ui.colored_label(theme::DIM, "Nothing waits. Drop evidence on the window, or add it below.");
                        }
                        for (i, q) in self.queue.iter().enumerate() {
                            let found = self.inventory.get(&q.path);
                            let still = self.scans.contains_key(&q.path);
                            if evidence_card(ui, &q.path, "new", found, still, self.time, self.motion, "Leave it out", self.settings.follow_links) {
                                actions.push(Action::Unqueue(i));
                            }
                        }
                        if let Some(c) = &self.case {
                            for (i, e) in c.evidence.iter().enumerate() {
                                if evidence_card(ui, &e.path, &e.status, None, false, self.time, self.motion, "Take it out of the case", false) {
                                    actions.push(Action::RemoveEvidence(i));
                                }
                            }
                        }
                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            if ui.button("Add a folder...").clicked() {
                                if let Some(f) = rfd::FileDialog::new().set_title("A folder of evidence").pick_folder() {
                                    actions.push(Action::Take(vec![f]));
                                }
                            }
                            if ui.button("Add files...").clicked() {
                                if let Some(f) = rfd::FileDialog::new().set_title("Disk images, packages, artifacts").pick_files() {
                                    actions.push(Action::Take(f));
                                }
                            }
                            ui.colored_label(theme::FAINT, "or drop more on the window");
                        });
                        ui.add_space(16.0);

                        // ---- how it is read
                        ui.colored_label(theme::FAINT, "HOW IT IS READ");
                        ui.add_space(4.0);
                        let s = &mut self.settings;
                        option(ui, "1", "Hunt the timeline", "Rebuilds the process tree of every host and marks what contradicts it: core processes with the wrong parent, Office, web servers and services starting shells, dead creators, look-alike names. Each mark carries its score, its ATT&CK technique and why. (--hunt)", |ui| {
                            ui.checkbox(&mut s.hunt, "Hunt");
                            ui.add(egui::TextEdit::singleline(&mut s.hunt_from).desired_width(170.0).hint_text("from when: 2026-10-28")).on_hover_text("From when the attacker could have been in: the hunt reports what happened from that moment on. Empty: everything (--hunt-from)");
                            ui.add(egui::TextEdit::singleline(&mut s.hunt_to).desired_width(130.0).hint_text("to: the end")).on_hover_text("Up to when the hunt reports. Empty: to the end (--hunt-to)");
                        });
                        option(ui, "2", "Carve what was deleted", "Also scans the raw bytes of every disk image, and of any file that is not a known artifact (a pagefile, a memory dump), for hives, event log chunks, MFT and journal records and Prefetch files no file system points to any more. It reads the whole image: slow, minutes for each ten gigabytes. Deleted registry keys, unused MFT records and shadow copies are read without it. (--carve)", |ui| {
                            ui.checkbox(&mut s.carve, "Carve");
                        });
                        option(ui, "3", "Which sources", "Every parser by default. One family alone is faster when only it matters. (-m)", |ui| {
                            egui::ComboBox::from_id_salt("modules").selected_text(s.modules.clone()).show_ui(ui, |ui| {
                                for (m, what) in [("all", "everything"), ("evtx", "event logs"), ("registry", "registry hives"), ("windows", "Prefetch and file artifacts"), ("linux", "Linux")] {
                                    ui.selectable_value(&mut s.modules, m.to_string(), format!("{} · {}", m, what));
                                }
                            });
                        });
                        option(ui, "4", "A span of time", "Only the rows between two moments are written; the rows outside still feed the process tree, so a parent started before is still named. Empty: everything. UTC, a date or a date and time. (--start-time, --end-time)", |ui| {
                            ui.add(egui::TextEdit::singleline(&mut s.start).desired_width(150.0).hint_text("from 2026-11-01"));
                            ui.add(egui::TextEdit::singleline(&mut s.end).desired_width(150.0).hint_text("to 2026-11-04"));
                        });
                        option(ui, "5", "Linux time zone", "For Linux logs that carry no zone (classic syslog, dpkg). Empty: found in the evidence itself. An IANA name, UTC or +02:00. (--tz)", |ui| {
                            ui.add(egui::TextEdit::singleline(&mut s.tz).desired_width(150.0).hint_text("Europe/Madrid"));
                        });
                        let threads_text = &mut self.threads_text;
                        option(ui, "6", "The machine", "The cores but two, left to this window and the desktop, and fewer while the machine is busy; as much memory in flight as a quarter of what is free; below normal priority, so whatever else you do comes first. A figure of threads fixes it. The timeline is the same byte for byte. (--threads, --priority low)", |ui| {
                            ui.add(egui::TextEdit::singleline(threads_text).desired_width(60.0).hint_text("threads"));
                            ui.checkbox(&mut s.low_priority, "low priority");
                            ui.checkbox(&mut s.follow_links, "follow links out of the folder").on_hover_text("A link or junction under a folder given is followed only inside that folder: in a mounted image it leads to the disk of this machine. On for a case folder made of links to folders elsewhere. (--follow-links)");
                        });
                        ui.add_space(10.0);

                        // ---- the command, and go
                        let mut preview = self.case.clone().or(self.case_to_be.clone());
                        if let Some(c) = preview.as_mut() {
                            c.settings = self.settings.clone();
                            c.settings.threads = self.threads_text.trim().parse().unwrap_or(0);
                            for q in &self.queue {
                                if !c.has(&q.path) {
                                    c.evidence.push(case::Evidence::new(q.path.clone(), q.is_dir));
                                }
                            }
                            ui.colored_label(theme::FAINT, "THE SAME, AS A COMMAND");
                            let command = runner::shown(&c.run_args());
                            egui::Frame::new().fill(theme::INK_DEEP).stroke(Stroke::new(1.0, theme::LINE)).corner_radius(5).inner_margin(egui::Margin::symmetric(10, 8)).show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.add(egui::Label::new(egui::RichText::new(&command).font(theme::mono(12.0)).color(theme::DIM)).wrap());
                            });
                        }
                        ui.add_space(24.0);
                    });
                });
            });
        });
    }

    /// The run, over the whole window.
    fn run_picture(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        egui::CentralPanel::default().frame(egui::Frame::new().fill(theme::INK)).show(ui, |ui| {
            let rect = ui.max_rect();
            let Some(state) = &self.run_state else { return };
            rites::draw(ui.painter(), rect, state, self.time, self.motion, Some(self.logo.id()));
            let corner = Rect::from_min_size(pos2(rect.right() - 126.0, rect.top() + 16.0), vec2(110.0, 32.0));
            if self.run.is_some() {
                if ui.put(corner, egui::Button::new("Stop")).on_hover_text("Ends the run: the timeline stays as it was, and what the run unpacked is removed").clicked() {
                    actions.push(Action::StopRun);
                }
            } else if state.stage == rites::Stage::Failed && ui.put(corner, egui::Button::new("Close")).clicked() {
                actions.push(Action::CloseRun);
            }
        });
    }

    /// The run as a band under rows that can still be read.
    fn run_band(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        egui::Panel::bottom("run_band").exact_size(112.0).resizable(false).show_separator_line(false).frame(egui::Frame::new().fill(theme::PANEL)).show(ui, |ui| {
            let rect = ui.max_rect();
            let Some(state) = &self.run_state else { return };
            rites::band(ui.painter(), rect, state, self.time, self.motion);
            let corner = Rect::from_min_size(pos2(rect.right() - 112.0, rect.top() + 14.0), vec2(96.0, 30.0));
            if self.run.is_some() {
                if ui.put(corner, egui::Button::new("Stop")).clicked() {
                    actions.push(Action::StopRun);
                }
            } else if ui.put(corner, egui::Button::new("Close")).clicked() {
                actions.push(Action::CloseRun);
            }
        });
    }

    /// What lies over everything: files held over the window, a timeline being read.
    fn overlays(&mut self, ctx: &egui::Context) {
        let hovering = ctx.input(|i| i.raw.hovered_files.len());
        let reading = self.loading.as_ref().filter(|l| self.time - l.since > 0.25).map(|l| (l.what.clone(), self.time - l.since));
        if hovering == 0 && reading.is_none() {
            return;
        }
        egui::Area::new(egui::Id::unique("overlay")).order(egui::Order::Foreground).fixed_pos(pos2(0.0, 0.0)).interactable(false).show(ctx, |ui| {
            let rect = ctx.content_rect();
            let p = ui.painter();
            p.rect_filled(rect, 0.0, tint(theme::INK_DEEP, 0.78));
            let c = rect.center();
            if hovering > 0 {
                let zone = Rect::from_center_size(c, vec2(rect.width() - 120.0, rect.height() - 120.0));
                fx::marching_border(p, zone, self.time, self.motion, theme::TRAIL);
                let what = if self.busy() {
                    "A run is going on: drop it when it ends".to_string()
                } else if self.case.is_some() {
                    format!("Add {} piece{} of evidence to the case", hovering, if hovering == 1 { "" } else { "s" })
                } else {
                    format!("Start a case with {} piece{} of evidence", hovering, if hovering == 1 { "" } else { "s" })
                };
                p.text(c, Align2::CENTER_CENTER, what, theme::sans(26.0), theme::WOOL);
                p.text(c + vec2(0.0, 34.0), Align2::CENTER_CENTER, "a .caarea case or a timeline CSV opens as it is", theme::sans(14.0), theme::DIM);
            } else if let Some((what, secs)) = reading {
                p.text(c, Align2::CENTER_CENTER, format!("{}... {:.0} s", what, secs), theme::sans(20.0), theme::WOOL);
                rites::bar(p, Rect::from_center_size(c + vec2(0.0, 30.0), vec2(360.0, 8.0)), None, self.time, self.motion, theme::TRAIL);
            }
        });
    }

    /// The hosts, one card each: a click narrows the window to one.
    fn hosts_strip(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        egui::Panel::top("hosts").exact_size(72.0).resizable(false).show_separator_line(false).frame(egui::Frame::new().fill(theme::INK).inner_margin(egui::Margin::symmetric(16, 8))).show(ui, |ui| {
            egui::ScrollArea::horizontal().id_salt("hosts_scroll").show(ui, |ui| {
                ui.horizontal(|ui| {
                    let on_processes = self.view == View::Processes;
                    let chosen = if on_processes { self.process_host() } else { self.host };
                    // the small line of each card is worked out once for a table
                    let key = (Arc::as_ptr(&self.t) as usize, self.t.rows.len());
                    if (self.host_pulse.0, self.host_pulse.1) != key {
                        self.host_pulse = (key.0, key.1, pulse_of(&self.t));
                    }
                    let none = [0u32; PULSE];
                    if !on_processes && self.t.hosts.len() > 1 {
                        let total: usize = self.t.hosts.iter().map(|h| h.rows).sum();
                        let mut all = [0u32; PULSE];
                        for h in &self.host_pulse.2 {
                            for (a, n) in all.iter_mut().zip(h) {
                                *a += n;
                            }
                        }
                        if host_card(ui, "Every host", &format!("{} rows", rites::thousands(total as u64)), 0, 0, chosen.is_none(), self.time, self.motion, &all) {
                            actions.push(Action::Host(None));
                        }
                    }
                    for (i, h) in self.t.hosts.iter().enumerate() {
                        let sub = if on_processes { format!("{} processes", rites::thousands(h.procs.len() as u64)) } else { format!("{} rows", rites::thousands(h.rows as u64)) };
                        if host_card(ui, &h.name, &sub, h.significant, h.candidate, chosen == Some(i), self.time, self.motion, self.host_pulse.2.get(i).unwrap_or(&none)) {
                            actions.push(Action::Host(Some(i)));
                        }
                    }
                });
            });
        });
    }

    /// The row selected, told whole: what ran, who ran it, why it was flagged, and the
    /// analyst's verdict and note.
    fn inspector(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        egui::Panel::right("inspector").exact_size(340.0).resizable(false).show_separator_line(false).frame(egui::Frame::new().fill(theme::PANEL).inner_margin(egui::Margin::symmetric(16, 14))).show(ui, |ui| {
            let Some(row_ix) = self.selected.filter(|&r| r < self.t.rows.len()) else {
                // nothing chosen: what the panel is for, and the ways to move
                ui.add_space(ui.available_height() * 0.18);
                ui.vertical_centered(|ui| {
                    let (mark, _) = ui.allocate_exact_size(vec2(44.0, 44.0), Sense::hover());
                    let p = ui.painter();
                    p.circle_stroke(mark.center(), 21.0, Stroke::new(1.0, theme::LINE));
                    p.circle_stroke(mark.center(), 13.0, Stroke::new(1.0, theme::LINE_SOFT));
                    fx::diamond(p, mark.center(), 5.0, theme::TRAIL);
                    ui.add_space(10.0);
                    ui.label(egui::RichText::new("Nothing selected").font(theme::strong(15.0)).color(theme::WOOL));
                    ui.add_space(2.0);
                    ui.add(egui::Label::new(egui::RichText::new("Click a row, a dot of the tracks or a process to read it whole here.").color(theme::DIM)).wrap());
                });
                ui.add_space(18.0);
                for (key, what) in [("N", "next flagged row; Shift: previous"), ("J K", "the row below, the row above"), ("C", "the next chapter of the story"), ("Right click", "ask about a cell, mark the row"), ("Drag", "on the tracks: keep a span of time"), ("Esc", "let go of the row, then the filters")] {
                    ui.horizontal(|ui| {
                        ui.add_space(10.0);
                        keycap(ui, key);
                        ui.colored_label(theme::FAINT, what);
                    });
                }
                return;
            };
            // the table is held, not copied: the row is read where it is
            let t = self.t.clone();
            let r = &t.rows[row_ix];
            let verdict = t.mark(row_ix).verdict;
            if self.view == View::Hunt {
                ui.horizontal(|ui| {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let close = ui.button("Close inspector  ×").on_hover_text("Return to the rule library (Esc)");
                        #[cfg(test)]
                        { self.lab.close_at = Some(close.rect.center()); }
                        if close.clicked() {
                            self.clear_selection();
                        }
                    });
                });
            }
            egui::ScrollArea::vertical().id_salt("inspector_scroll").auto_shrink([false, false]).show(ui, |ui| {
                // where it came from, in the colour of its group in the tracks
                let lane = timeline::lane_of(&r.artifact);
                let hue = theme::lane_color(lane);
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    let (bar, _) = ui.allocate_exact_size(vec2(3.0, 13.0), Sense::hover());
                    ui.painter().rect_filled(bar, 1.5, hue);
                    ui.label(egui::RichText::new(timeline::LANES[lane].to_uppercase()).font(theme::strong(10.0)).color(hue).extra_letter_spacing(0.9));
                });
                ui.add(egui::Label::new(egui::RichText::new(r.name()).font(theme::mono(18.0)).color(theme::WOOL)).wrap());
                let pid = if r.pid > 0 { format!("  \u{b7}  PID {}", r.pid) } else { String::new() };
                let stamp = if r.ts.is_empty() { "No recorded time".into() } else { format!("{} UTC", r.ts.replace('T', " ").trim_end_matches('Z')) };
                ui.label(egui::RichText::new(stamp).font(theme::mono(12.0)).color(theme::WOOL));
                ui.colored_label(theme::DIM, format!("{}{}", r.host, pid));
                if t.files.len() > 1 {
                    let path = &t.files[r.file as usize].path;
                    if let Some(name) = path.file_name() {
                        ui.weak(format!("{} · record {}", name.to_string_lossy(), t.record_of(row_ix))).on_hover_text(path.display().to_string());
                    }
                }
                // what the hunt said of it comes first: it is why the row is being read
                if let Some(c) = theme::hunt_color(&r.hunt) {
                    ui.add_space(6.0);
                    egui::Frame::new().fill(tint(c, 0.09)).stroke(Stroke::new(1.0, tint(c, 0.7))).corner_radius(8).inner_margin(egui::Margin::symmetric(11, 9)).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 6.0;
                            let (dot, _) = ui.allocate_exact_size(vec2(10.0, 14.0), Sense::hover());
                            fx::diamond(ui.painter(), dot.center(), 4.5, c);
                            ui.label(egui::RichText::new(r.hunt.to_uppercase()).font(theme::strong(11.0)).color(c).extra_letter_spacing(0.9));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                ui.label(egui::RichText::new(format!("score {}", r.score.unwrap_or(0))).font(theme::mono(11.5)).color(c));
                            });
                        });
                        if !r.why.trim().is_empty() {
                            ui.add(egui::Label::new(egui::RichText::new(r.why.trim()).color(theme::WOOL)).wrap());
                        }
                    });
                } else if !r.hunt.is_empty() {
                    ui.colored_label(theme::DIM, &*r.hunt);
                }
                ui.add_space(8.0);
                if !r.cmd.trim().is_empty() {
                    ui.horizontal(|ui| {
                        ui.label(caption("COMMAND LINE"));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.add(egui::Button::new(egui::RichText::new("copy").font(theme::sans(11.0)).color(theme::DIM)).frame(false)).on_hover_text("Copy the command line").clicked() {
                                actions.push(Action::Copy(r.cmd.to_string()));
                            }
                        });
                    });
                    egui::Frame::new().fill(theme::INK_DEEP).stroke(Stroke::new(1.0, theme::LINE_SOFT)).corner_radius(8).inner_margin(egui::Margin::symmetric(11, 9)).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        let shown: String = r.cmd.chars().take(1600).collect();
                        ui.add(egui::Label::new(egui::RichText::new(shown).font(theme::mono(12.0)).color(theme::WOOL)).wrap());
                    });
                    ui.add_space(8.0);
                    // what an encoded PowerShell command runs, decoded
                    if let Some(script) = crate::hunt::command::decoded(&r.cmd) {
                        ui.horizontal(|ui| {
                            ui.label(caption("DECODED (-EncodedCommand)"));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui.add(egui::Button::new(egui::RichText::new("copy").font(theme::sans(11.0)).color(theme::DIM)).frame(false)).on_hover_text("Copy the decoded script").clicked() {
                                    actions.push(Action::Copy(script.clone()));
                                }
                            });
                        });
                        egui::Frame::new().fill(theme::INK_DEEP).stroke(Stroke::new(1.0, theme::BROOM)).corner_radius(8).inner_margin(egui::Margin::symmetric(11, 9)).show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            let shown: String = script.chars().take(2400).collect();
                            ui.add(egui::Label::new(egui::RichText::new(shown).font(theme::mono(12.0)).color(theme::WOOL)).wrap());
                        });
                        ui.add_space(8.0);
                    }
                }
                let field = |ui: &mut egui::Ui, name: &str, value: &str, color: Color32| {
                    if value.is_empty() {
                        return;
                    }
                    ui.label(caption(name));
                    ui.add(egui::Label::new(egui::RichText::new(value).color(color)).wrap());
                    ui.add_space(3.0);
                };
                field(ui, "PROCESS", &r.process, theme::WOOL);
                field(ui, "STARTED BY", &r.parent, theme::WOOL);
                field(ui, "USER", &r.user, theme::WOOL);
                field(ui, "RAN AS", &r.target_user, theme::WOOL);
                // the rules of the analyst's that caught it in the last fire
                let caught: Vec<(String, Color32)> = self.lab.on_row(row_ix).iter().map(|rule| (format!("{} ({}): {}", rule.id, rule.level.word(), rules::reason(rule, r).unwrap_or_else(|| rule.title.clone())), lab::level_color(rule.level))).collect();
                if !caught.is_empty() {
                    ui.label(caption("YOUR RULES THAT CAUGHT IT"));
                    for (said, color) in &caught {
                        ui.add(egui::Label::new(egui::RichText::new(said).color(*color)).wrap());
                    }
                    ui.add_space(3.0);
                }
                field(ui, "ARTIFACT", &r.artifact, theme::mix(hue, theme::WOOL, 0.5));
                // what a row of that source is worth, in plain words
                if let Some(said) = lore::source(&r.artifact) {
                    egui::Frame::new().fill(theme::mix(theme::PANEL, hue, 0.07)).stroke(Stroke::new(1.0, theme::mix(theme::LINE_SOFT, hue, 0.3))).corner_radius(6).inner_margin(egui::Margin::symmetric(9, 7)).show(ui, |ui| {
                        ui.label(caption("WHAT THIS SOURCE PROVES"));
                        ui.add(egui::Label::new(egui::RichText::new(said).font(theme::sans(12.0)).color(theme::DIM)).wrap());
                    });
                    ui.add_space(4.0);
                }
                if let Some(c) = theme::origin_color(&r.state) {
                    field(ui, "FOUND", &r.state, c);
                }
                field(ui, "READ FROM", &r.source, theme::DIM);
                let starts = t.proc_of(row_ix);
                if let Some((h, p)) = starts {
                    let proc_ = &t.hosts[h].procs[p];
                    let lived = match proc_.end {
                        Some(end) => format!("{} (exit at {})", data::span(end - proc_.start), data::clock(end, false)),
                        None => "no exit recorded".to_string(),
                    };
                    field(ui, "LIVED", &lived, theme::WOOL);
                    let mut chain: Vec<&str> = t.ancestors(h, p, 6).iter().rev().map(|&a| t.rows[t.hosts[h].procs[a].row].name()).collect();
                    chain.push(r.name());
                    let above = t.ghost_above(h, p, 6).map(|g| format!("({})", g.name()));
                    if let Some(above) = &above {
                        chain.insert(0, above);
                    }
                    field(ui, "LINEAGE", &chain.join(" > "), theme::TRAIL);
                    // the logon session it ran in, and the way to everything that session ran
                    if let Some(s) = proc_.session {
                        let session = &t.hosts[h].sessions[s];
                        ui.label(caption("LOGON SESSION"));
                        let whose = match (session.well_known(), session.user.is_empty()) {
                            (Some(known), _) => known.to_string(),
                            (None, false) => session.user.clone(),
                            (None, true) => "no account named".to_string(),
                        };
                        ui.add(egui::Label::new(egui::RichText::new(format!("{}  \u{b7}  {}", session.id, whose)).font(theme::mono(12.0)).color(theme::EMBER)).wrap());
                        let n = session.procs.len();
                        if ui.button(format!("Everything this session ran ({})", rites::thousands(n as u64))).on_hover_text("The processes of this logon session, in order, and where they stand in the tree").clicked() {
                            actions.push(Action::Session(h, vec![s]));
                            actions.push(Action::Focus(h, p));
                        }
                        ui.add_space(3.0);
                    }
                    // the way to its creator: a row to go to, or the word that there is none
                    match (proc_.parent, proc_.ghost) {
                        (Some(creator), _) => {
                            let creator_row = t.hosts[h].procs[creator].row;
                            let label = format!("Go to its creator: {}", short(t.rows[creator_row].name(), 24));
                            if ui.button(label).on_hover_text("The row that starts the process this one was started by").clicked() {
                                if self.view == View::Timeline {
                                    actions.push(Action::ShowInTimeline(creator_row));
                                } else {
                                    actions.push(Action::Focus(h, creator));
                                }
                            }
                        }
                        (None, Some(g)) => {
                            let ghost = &t.hosts[h].ghosts[g];
                            let pid = if ghost.pid > 0 { format!(" (PID {})", ghost.pid) } else { String::new() };
                            let others = ghost.children.len() - 1;
                            let also = if others > 0 { format!(" It started {} more here: they stand beside this one in the processes.", others) } else { String::new() };
                            ui.add(egui::Label::new(egui::RichText::new(format!("No row starts its creator {}{}: it was running before the logs begin, or its start was not logged.{}", ghost.name(), pid, also)).color(theme::DIM)).wrap());
                        }
                        _ => {}
                    }
                    if proc_.parent_exited {
                        ui.colored_label(theme::BROOM, "Its creator had already exited when it started.");
                    }
                }
                if theme::hunt_color(&r.hunt).is_none() {
                    field(ui, "WHAT THE HUNT SAID", &r.why, theme::WOOL);
                }
                ui.add_space(8.0);
                if starts.is_some() && self.view == View::Timeline {
                    if ui.button("Follow it in the processes").clicked() {
                        actions.push(Action::Host(Some(r.host_ix as usize)));
                        actions.push(Action::Select(row_ix));
                        actions.push(Action::View(View::Processes));
                    }
                } else if self.view == View::Processes && ui.button("Show it in the timeline").on_hover_text("Goes to this row among all the rows; what narrows the rows and hides it is let go").clicked() {
                    actions.push(Action::ShowInTimeline(row_ix));
                }
                if self.picked.len() > 1 && ui.button(format!("{} selected → agentc00pr", self.picked.len())).clicked() {
                    actions.push(Action::Agent(self.picked.iter().copied().collect()));
                }
                if ui.button("In agentc00pr").on_hover_text("This row in agentc00pr, next to what the other tools say of the same host").clicked() {
                    actions.push(Action::Agent(vec![row_ix]));
                }
                ui.add_space(8.0);
                ui.label(caption("YOUR VERDICT"));
                ui.horizontal(|ui| {
                    for v in ["confirmed", "suspicious", "benign"] {
                        let on = verdict == v;
                        let c = theme::verdict_color(v);
                        let text = egui::RichText::new(v).color(if on { theme::INK } else { c });
                        if ui.add(egui::Button::new(text).fill(if on { c } else { theme::PANEL }).stroke(Stroke::new(1.0, c))).clicked() {
                            actions.push(Action::Verdict(row_ix, v));
                        }
                    }
                });
                ui.add_space(4.0);
                ui.label(caption("YOUR NOTE, WRITTEN INTO THE CSV"));
                let note = ui.add(egui::TextEdit::singleline(&mut self.note).desired_width(f32::INFINITY));
                if note.lost_focus() {
                    actions.push(Action::Note(row_ix, self.note.clone()));
                }
            });
        });
    }
}


/// Bytes of memory the table takes for each byte of timeline read: a row holds its texts
/// (the ones that repeat, once) and the numbers it is found by. Measured on a synthetic
/// timeline of two million rows (510 MB of file, 838 MB at the peak): 1.65; taken with
/// room to spare.
const MEMORY_PER_BYTE: f64 = 2.0;

/// `1280x720` as the two numbers it says; an error names what it should be.
pub fn shot_size(text: &str) -> Result<(f32, f32), String> {
    let parts: Vec<f32> = text.split(['x', 'X', '*']).filter_map(|p| p.trim().parse::<f32>().ok()).collect();
    match parts.as_slice() {
        [w, h] if (640.0..=7680.0).contains(w) && (480.0..=4320.0).contains(h) && text.split(['x', 'X', '*']).count() == 2 => Ok((*w, *h)),
        _ => Err(format!("--ui-shot-size '{}' is not a size: WIDTHxHEIGHT in points, from 640x480 to 7680x4320 (1280x720)", text)),
    }
}

/// Whether timelines of `bytes` bytes fit in the memory that is free (`available`, when the
/// system tells), given that the ones open (`held` bytes of file) stay. An error
/// (`E-LOAD-01`) says what was asked, what it would take and what there is.
pub fn fits_in_memory(bytes: u64, available: Option<u64>, held: u64) -> Result<(), String> {
    let Some(available) = available else { return Ok(()) };
    let need = (bytes as f64 * MEMORY_PER_BYTE) as u64;
    // a table being replaced is let go before the new one is read: only one added to it counts
    let _ = held;
    if need <= available {
        return Ok(());
    }
    let gb = |b: u64| format!("{:.1} GB", b as f64 / (1u64 << 30) as f64);
    Err(format!("[{}] the timeline is {} and would take about {} of memory; {} are free: it is not read. Close other programs, or write a shorter timeline (--start-time / --end-time, or one host at a time) and open that. CAAREA_UI_MEMORY_CHECK=off reads it whatever the memory", E_LOAD_MEMORY, gb(bytes), gb(need), gb(available)))
}

/// The slices of time the small line of a host card is drawn in.
const PULSE: usize = 36;

/// The rows of each host of a table over its whole time, in slices.
fn pulse_of(t: &Timeline) -> Vec<[u32; PULSE]> {
    let mut out = vec![[0u32; PULSE]; t.hosts.len()];
    let Some((from, to)) = t.span else { return out };
    let width = (to - from).max(1.0);
    for r in &t.rows {
        if r.secs.is_finite() {
            if let Some(h) = out.get_mut(r.host_ix as usize) {
                h[((((r.secs - from) / width) * PULSE as f64) as usize).min(PULSE - 1)] += 1;
            }
        }
    }
    out
}

/// A key, as a small cap: what to press.
fn keycap(ui: &mut egui::Ui, key: &str) {
    let g = ui.painter().layout_no_wrap(key.to_string(), theme::mono(10.0), theme::DIM);
    let (rect, _) = ui.allocate_exact_size(vec2(g.size().x + 10.0, 16.0), Sense::hover());
    let p = ui.painter();
    p.rect_filled(rect, 4.0, theme::INK);
    p.rect_stroke(rect, 4.0, Stroke::new(1.0, theme::LINE), egui::StrokeKind::Inside);
    p.galley(pos2(rect.center().x - g.size().x * 0.5, rect.center().y - g.size().y * 0.5), g, theme::DIM);
}

/// The name of a field, in small capitals above what it holds.
fn caption(text: &str) -> egui::RichText {
    egui::RichText::new(text).font(theme::strong(10.0)).color(theme::FAINT).extra_letter_spacing(0.9)
}

/// A numbered option of the setup: its name, what it does in words, and its controls.
fn option(ui: &mut egui::Ui, n: &str, name: &str, what: &str, controls: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::new().fill(tint(theme::PANEL, 0.92)).stroke(Stroke::new(1.0, theme::LINE)).corner_radius(6).inner_margin(egui::Margin::symmetric(12, 9)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.label(egui::RichText::new(n).font(theme::mono(18.0)).color(theme::TRAIL));
            ui.add_space(6.0);
            ui.vertical(|ui| {
                ui.horizontal(|ui| {
                    ui.label(egui::RichText::new(name).font(theme::sans(15.0)).color(theme::WOOL));
                    ui.add_space(10.0);
                    controls(ui);
                });
                ui.add(egui::Label::new(egui::RichText::new(what).font(theme::sans(12.0)).color(theme::DIM)).wrap());
            });
        });
    });
    ui.add_space(5.0);
}

/// A piece of evidence: where it is, what was found under it, and a way to leave it out.
/// True when asked to leave it out.
#[allow(clippy::too_many_arguments)]
fn evidence_card(ui: &mut egui::Ui, path: &str, status: &str, found: Option<&Found>, looking: bool, time: f64, motion: bool, remove_label: &str, follows: bool) -> bool {
    let mut remove = false;
    egui::Frame::new().fill(tint(theme::PANEL, 0.92)).stroke(Stroke::new(1.0, if status == "new" { theme::TRAIL } else { theme::LINE })).corner_radius(6).inner_margin(egui::Margin::symmetric(12, 9)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            let (dot, _) = ui.allocate_exact_size(vec2(14.0, 18.0), Sense::hover());
            let c = if status == "new" { theme::TRAIL } else { theme::DIM };
            if looking && motion {
                fx::glow_disc(ui.painter(), dot.center(), 9.0, tint(theme::TRAIL, 0.6 * fx::pulse(time, 1.0)));
            }
            fx::diamond(ui.painter(), dot.center(), 4.0, c);
            ui.label(egui::RichText::new(short(path, 96)).font(theme::mono(13.0)).color(theme::WOOL)).on_hover_text(path);
            ui.colored_label(c, status);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.small_button(remove_label).clicked() {
                    remove = true;
                }
            });
        });
        let Some(f) = found else {
            if looking {
                ui.colored_label(theme::DIM, "looking under it...");
            }
            return;
        };
        let mut line = f.line();
        if looking {
            line.push_str(&format!(" · still looking: {} files in {} folders so far", rites::thousands(f.files_seen as u64), rites::thousands(f.folders_seen as u64)));
        }
        ui.colored_label(if f.has_evidence() { theme::TRAIL } else { theme::DIM }, line);
        if let Some(links) = f.links_line(follows) {
            ui.colored_label(if follows { theme::DIM } else { theme::BROOM }, links);
        }
        if f.truncated && !looking {
            ui.colored_label(theme::BROOM, "The look stopped before the end: there may be more than shown here. The run looks at everything again.");
        }
        // the pieces a run opens, two on a line, ten at most
        let pieces: Vec<&inventory::Piece> = f.pieces.iter().filter(|p| p.kind != "file").collect();
        egui::Grid::new(("pieces", path)).num_columns(2).spacing([24.0, 2.0]).show(ui, |ui| {
            for (i, piece) in pieces.iter().take(10).enumerate() {
                let name = piece.path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
                ui.horizontal(|ui| {
                    ui.colored_label(theme::FAINT, piece.kind);
                    ui.label(egui::RichText::new(short(&name, 34)).font(theme::mono(12.0)).color(theme::WOOL)).on_hover_text(piece.path.display().to_string());
                    if !piece.detail.is_empty() {
                        ui.colored_label(theme::DIM, &piece.detail);
                    }
                });
                if i % 2 == 1 {
                    ui.end_row();
                }
            }
        });
        if pieces.len() > 10 {
            ui.colored_label(theme::FAINT, format!("and {} more", pieces.len() - 10));
        }
        if !f.timelines.is_empty() {
            ui.colored_label(theme::FAINT, format!("{} timeline(s) caarea wrote are under it: they are not read as evidence; open them from Open...", f.timelines.len()));
        }
    });
    ui.add_space(5.0);
    remove
}

/// The first `max` characters of a text, with dots when it was longer.
pub fn short(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_string()
    } else {
        let mut s: String = text.chars().take(max.saturating_sub(2)).collect();
        s.push_str("..");
        s
    }
}

/// A host as a card: its name, what it has, and how much of it the hunt flagged. True when clicked.
#[allow(clippy::too_many_arguments)]
fn host_card(ui: &mut egui::Ui, name: &str, sub: &str, significant: usize, candidate: usize, on: bool, time: f64, motion: bool, pulse: &[u32; PULSE]) -> bool {
    let (rect, resp) = ui.allocate_exact_size(vec2(228.0, 54.0), Sense::click());
    let p = ui.painter();
    if on {
        fx::halo(p, rect, theme::TRAIL, if motion { 0.7 + 0.3 * fx::pulse(time, 2.6) } else { 0.8 });
    }
    let fill = if on { theme::TRAIL_DEEP } else if resp.hovered() { theme::CARD } else { theme::PANEL };
    p.rect_filled(rect, 8.0, fill);
    p.rect_stroke(rect, 8.0, Stroke::new(1.0, if on { theme::TRAIL } else if resp.hovered() { theme::TRACE } else { theme::LINE_SOFT }), egui::StrokeKind::Inside);
    // the worst the hunt said of it, down its left edge
    if let Some(c) = [(significant, theme::HEATHER), (candidate, theme::BROOM)].into_iter().find(|(n, _)| *n > 0).map(|(_, c)| c) {
        p.rect_filled(Rect::from_min_max(pos2(rect.left() + 1.0, rect.top() + 9.0), pos2(rect.left() + 4.0, rect.bottom() - 9.0)), 1.5, c);
    }
    p.text(rect.left_top() + vec2(13.0, 8.0), Align2::LEFT_TOP, short(name, 23), theme::mono(13.5), if on || resp.hovered() { theme::WOOL } else { theme::mix(theme::WOOL, theme::DIM, 0.4) });
    let mut x = rect.left() + 13.0;
    let y = rect.bottom() - 15.0;
    let g = p.text(pos2(x, y), Align2::LEFT_CENTER, sub, theme::sans(11.0), theme::DIM);
    x = g.right() + 9.0;
    for (n, c) in [(significant, theme::HEATHER), (candidate, theme::BROOM)] {
        if n > 0 {
            fx::diamond(p, pos2(x + 4.0, y), 3.5, c);
            let g = p.text(pos2(x + 11.0, y), Align2::LEFT_CENTER, n.to_string(), theme::strong(11.0), c);
            x = g.right() + 7.0;
        }
    }
    // when it was busy, over the time of the whole table
    let peak = (pulse.iter().copied().max().unwrap_or(0).max(1) as f32).ln_1p();
    let room = (rect.right() - 12.0 - x - 6.0).min(86.0);
    if room >= 40.0 {
        let w = room / PULSE as f32;
        let left = rect.right() - 12.0 - room;
        for (i, &n) in pulse.iter().enumerate() {
            let much = (n as f32).ln_1p() / peak;
            let h = if n == 0 { 1.0 } else { 2.0 + 12.0 * much };
            let bar = Rect::from_min_max(pos2(left + i as f32 * w, rect.bottom() - 9.0 - h), pos2(left + (i + 1) as f32 * w - 0.8, rect.bottom() - 9.0));
            p.rect_filled(bar, 0.5, if n == 0 { theme::LINE_SOFT } else if on { tint(theme::TRAIL, 0.55 + 0.45 * much) } else { tint(theme::TRACE, 0.6 + 0.4 * much) });
        }
    }
    resp.on_hover_text(format!("{}: {}", name, sub)).clicked()
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.frame(ui);
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.closing();
    }
}

impl softwin::SoftApp for App {
    fn frame(&mut self, ui: &mut egui::Ui) {
        App::frame(self, ui);
    }

    fn on_exit(&mut self) {
        self.closing();
    }
}

impl Drop for App {
    fn drop(&mut self) {
        // however the window went: what the analyst wrote is in its file
        self.closing();
    }
}

fn window_options(shot: bool) -> eframe::NativeOptions {
    eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(format!("caarea {}", env!("CARGO_PKG_VERSION")))
            .with_inner_size(if shot { [1500.0, 940.0] } else { [1480.0, 920.0] })
            .with_min_inner_size([1040.0, 660.0])
            .with_drag_and_drop(true)
            .with_icon(std::sync::Arc::new(fx::window_icon()))
            .with_app_id("caarea"),
        centered: true,
        renderer: eframe::Renderer::Glow,
        ..Default::default()
    }
}

/// The renderer asked for through the environment, when `--ui-renderer` is not given: what
/// the process started again after OpenGL failed reads (see [`on_cpu_again`]).
pub const RENDERER_ENV: &str = "CAAREA_UI_RENDERER";
/// Set for the process [`on_cpu_again`] starts: it says why the CPU draws, and that process
/// does not start another.
const FELL_BACK: &str = "CAAREA_UI_FELL_BACK";

/// OpenGL did not open the window: what happens next. `asked_for_opengl`: `--ui-renderer
/// glow` was given, so nothing else is tried. `opened`: the window had been made and ended
/// with an error later (a context lost), so what it held went with it. Ok: the line to say
/// before the command is started again drawn by the CPU. Err: what the command ends with
/// (`E-DRAW-02`).
pub fn after_opengl_failed(error: &str, asked_for_opengl: bool, opened: bool) -> Result<String, String> {
    if asked_for_opengl {
        return Err(format!("[{}] OpenGL could not open the window ({}), and --ui-renderer glow asks for OpenGL alone. Leave the option out, or give --ui-renderer software, and the CPU draws the window", E_DRAW_WINDOW, error));
    }
    if opened {
        return Err(format!("[{}] the window drawn by OpenGL ended with an error: {}. --ui-renderer software draws it with the CPU", E_DRAW_WINDOW, error));
    }
    Ok(format!("[{}] OpenGL could not open the window ({}): drawn by the CPU instead (--ui-renderer software asks for it from the start)", W_DRAW_FALLBACK, error))
}

/// The same command once more, drawn by the CPU. A process has one window-system loop for
/// its whole life (winit refuses to make a second one), and the attempt with OpenGL made
/// it: the CPU's window cannot open in this process after that. It opens in a new process
/// of the same command, told the renderer through the environment; that one does not fall
/// back again.
pub fn on_cpu_again(exe: &Path, args: &[std::ffi::OsString]) -> std::process::Command {
    let mut c = std::process::Command::new(exe);
    c.args(args).env(RENDERER_ENV, "software").env(FELL_BACK, "1");
    c
}

/// What draws the window: what `--ui-renderer` says, else what the environment says
/// (`CAAREA_UI_RENDERER`), else nothing asked (decided from the machine).
pub fn renderer_asked(option: Option<&str>, env: Option<&str>) -> String {
    option.or(env).unwrap_or("").trim().to_ascii_lowercase()
}

/// Opens the window and stays in it until it is closed.
///
/// With nothing asked, the machine decides: the CPU draws on a remote desktop and where
/// there is no GPU driver (`softwin::should_draw_on_cpu`), OpenGL elsewhere. When OpenGL
/// cannot open the window, one line says so (`W-DRAW-01`) and the same command is started
/// again drawn by the CPU; this process waits for it and ends with its exit code.
pub fn run(start: StartOptions) -> Result<(), String> {
    let shot = start.shot.is_some();
    // a picture only looks: nothing kept is written
    if shot {
        crate::state::only_look();
    }
    let asked = renderer_asked(start.renderer.as_deref(), std::env::var(RENDERER_ENV).ok().as_deref());
    let software = |why: &str, start: StartOptions| {
        let ctx = egui::Context::default();
        let name = format!("the CPU ({}, {why})", softwin::simd_name());
        let app = App::new(&ctx, name, StartOptions { on_cpu: true, ..start });
        softwin::run(window_options(shot).viewport, ctx, app).map_err(|e| format!("[{}] the window drawn by the CPU could not open or ended with an error: {}", E_DRAW_WINDOW, e))
    };
    // whether OpenGL got as far as making the window: after that a failure is not a missing driver
    let opened = std::rc::Rc::new(std::cell::Cell::new(false));
    let gpu = |start: StartOptions| {
        let opened = opened.clone();
        eframe::run_native(
            "caarea",
            window_options(shot),
            Box::new(move |cc| {
                opened.set(true);
                Ok(Box::new(App::new(&cc.egui_ctx, "OpenGL".to_string(), start)))
            }),
        )
        .map_err(|e| e.to_string())
    };
    match asked.as_str() {
        "glow" | "opengl" => gpu(start).map_err(|e| after_opengl_failed(&e, true, opened.get()).unwrap_or_else(|e| e)),
        "software" | "soft" | "cpu" => {
            let why = if std::env::var_os(FELL_BACK).is_some() { "OpenGL could not open the window" } else { "asked for" };
            software(why, start)
        }
        "picture" => picture(StartOptions { on_cpu: true, ..start }),
        "" => {
            let (on_cpu, why) = softwin::should_draw_on_cpu();
            if on_cpu {
                return software(&why, start);
            }
            let Err(e) = gpu(start) else { return Ok(()) };
            // OpenGL could not open the window (a server, a VM without a GPU): the CPU can,
            // in a process of its own
            let line = after_opengl_failed(&e, false, opened.get())?;
            eprintln!("{line}");
            let exe = std::env::current_exe().map_err(|e| format!("[{}] OpenGL could not open the window, and caarea could not find itself to start again drawn by the CPU: {}", E_DRAW_WINDOW, e))?;
            let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
            let ended = on_cpu_again(&exe, &args).status().map_err(|e| format!("[{}] OpenGL could not open the window, and caarea could not be started again drawn by the CPU: {}", E_DRAW_WINDOW, e))?;
            match ended.code() {
                Some(0) => Ok(()),
                // the exit code of this command is the one of the window that was drawn
                Some(code) => std::process::exit(code),
                None => Err(format!("[{}] OpenGL could not open the window, and the window drawn by the CPU was ended by a signal ({})", E_DRAW_WINDOW, ended)),
            }
        }
        other => Err(format!("[{}] {}={} is not a renderer: glow (OpenGL), software (the CPU) or picture (no window, with --ui-shot)", E_DRAW_WINDOW, RENDERER_ENV, other)),
    }
}

/// The window with no screen at all (`--ui-renderer picture`): the same frames, drawn by the
/// CPU into memory, until the picture `--ui-shot` asks for is written. For a server with no
/// display, a build machine, a sandbox: wherever a window cannot open and a picture of it
/// is still wanted.
fn picture(start: StartOptions) -> Result<(), String> {
    use softwin::soft::{BufferMutRef, ColorFieldOrder, EguiSoftwareRender};
    if start.shot.is_none() {
        return Err("--ui-renderer picture opens no window: it needs --ui-shot <PNG> to have something to do".to_string());
    }
    let scale = start.shot_scale.clamp(1.0, 3.0);
    let (wide, high) = start.shot_size.unwrap_or((1500.0, 940.0));
    let size = vec2(wide.clamp(640.0, 7680.0), high.clamp(480.0, 4320.0));
    let (w, h) = ((size.x * scale).round() as usize, (size.y * scale).round() as usize);
    let ctx = egui::Context::default();
    let mut app = App::new(&ctx, format!("the CPU, no screen ({})", softwin::simd_name()), start);
    let mut render = EguiSoftwareRender::new(ColorFieldOrder::Rgba);
    let fill = ctx.global_style().visuals.panel_fill;
    let mut pixels = vec![[fill.r(), fill.g(), fill.b(), 255]; w * h];
    let began = std::time::Instant::now();
    loop {
        let area = Rect::from_min_size(pos2(0.0, 0.0), size);
        let mut raw = egui::RawInput { screen_rect: Some(area), time: Some(began.elapsed().as_secs_f64()), focused: true, ..Default::default() };
        let info = raw.viewports.entry(egui::ViewportId::ROOT).or_default();
        info.native_pixels_per_point = Some(scale);
        info.inner_rect = Some(area);
        info.focused = Some(true);
        let mut out = ctx.run_ui(raw, |ui| app.frame(ui));
        let mut textures = std::mem::take(&mut out.textures_delta);
        let prims = ctx.tessellate(std::mem::take(&mut out.shapes), out.pixels_per_point);
        {
            let mut target = BufferMutRef::new(&mut pixels, w, h);
            render.render(&mut target, &prims, &textures, out.pixels_per_point);
        }
        // the rasteriser read the texture changes without taking them: they are done with
        textures.clear();
        let mut close = false;
        if let Some(vo) = out.viewport_output.remove(&egui::ViewportId::ROOT) {
            for command in vo.commands {
                match command {
                    egui::ViewportCommand::Screenshot(callback) => {
                        let rgba: Vec<u8> = pixels.iter().flat_map(|p| [p[0], p[1], p[2], 255]).collect();
                        callback.complete(Arc::new(egui::ColorImage::from_rgba_unmultiplied([w, h], &rgba)));
                    }
                    egui::ViewportCommand::Close => close = true,
                    _ => {}
                }
            }
        }
        if close {
            app.closing();
            return Ok(());
        }
        if began.elapsed() > std::time::Duration::from_secs(900) {
            app.closing();
            return Err("the picture was not taken in fifteen minutes: what was opening did not end".to_string());
        }
        std::thread::sleep(std::time::Duration::from_millis(16));
    }
}

/// The window without a screen: the same frames, drawn into nothing, with the clock and the
/// pointer in the hands of the test.
#[cfg(test)]
mod tests {
    use super::*;

    const HEADER: &str = crate::timeline::HEADER;

    struct Win {
        ctx: egui::Context,
        app: App,
        time: f64,
        events: Vec<egui::Event>,
        /// What the frames asked to be put on the clipboard.
        copied: Vec<String>,
        /// When the last frame asked for the next one: `Duration::MAX` is never.
        repaint: std::time::Duration,
        /// How far apart the frames are, in seconds.
        step: f64,
    }

    impl Win {
        fn open(start: StartOptions) -> Win {
            let ctx = egui::Context::default();
            let app = App::new(&ctx, "nothing".to_string(), StartOptions { still: true, ..start });
            Win { ctx, app, time: 1.0, events: Vec::new(), copied: Vec::new(), repaint: std::time::Duration::ZERO, step: 0.05 }
        }

        /// The window as the options open it, motion and all.
        fn open_as(start: StartOptions) -> Win {
            let ctx = egui::Context::default();
            let app = App::new(&ctx, "nothing".to_string(), start);
            Win { ctx, app, time: 1.0, events: Vec::new(), copied: Vec::new(), repaint: std::time::Duration::ZERO, step: 0.05 }
        }

        /// A key pressed and let go while these modifiers are held.
        fn key_with(&mut self, key: egui::Key, modifiers: egui::Modifiers) {
            self.events.push(egui::Event::ModifiersChanged(modifiers));
            for pressed in [true, false] {
                self.events.push(egui::Event::Key { key, physical_key: None, pressed, repeat: false, modifiers });
                self.frame();
            }
            self.events.push(egui::Event::ModifiersChanged(egui::Modifiers::default()));
            self.frame();
        }

        /// One frame, a twentieth of a second after the last.
        fn frame(&mut self) {
            let input = egui::RawInput { screen_rect: Some(Rect::from_min_size(pos2(0.0, 0.0), vec2(1500.0, 940.0))), time: Some(self.time), events: std::mem::take(&mut self.events), ..Default::default() };
            self.time += self.step;
            let app = &mut self.app;
            // what a screen would be given is let go
            let mut out = self.ctx.run_ui(input, |ui| app.frame(ui));
            out.textures_delta.clear();
            self.repaint = out.viewport_output.get(&egui::ViewportId::ROOT).map_or(std::time::Duration::MAX, |v| v.repaint_delay);
            for c in out.platform_output.commands {
                if let egui::OutputCommand::CopyText(text) = c {
                    self.copied.push(text);
                }
            }
        }

        fn button(&mut self, at: egui::Pos2, button: egui::PointerButton, pressed: bool) {
            self.events.push(egui::Event::PointerButton { pos: at, button, pressed, modifiers: egui::Modifiers::default() });
            self.frame();
        }

        fn right_click(&mut self, at: egui::Pos2) {
            self.events.push(egui::Event::PointerMoved(at));
            self.frame();
            self.button(at, egui::PointerButton::Secondary, true);
            self.button(at, egui::PointerButton::Secondary, false);
        }

        fn confirm_hunt(&mut self) {
            self.frame();
            assert!(self.app.lab.prepare.is_some() && self.app.lab.firing.is_none());
            self.frame();
            for _ in 0..5 {self.frame();}
            self.click(self.app.lab.confirm_at.expect("Run hunt"));
            self.frame();
            assert!(self.app.lab.prepare.is_none());
        }

        fn key(&mut self, key: egui::Key) {
            for pressed in [true, false] {
                self.events.push(egui::Event::Key { key, physical_key: None, pressed, repeat: false, modifiers: egui::Modifiers::default() });
                self.frame();
            }
        }

        /// The first row under `x` between two heights that a click selects, and where.
        fn row_at(&mut self, x: f32) -> (f32, usize) {
            self.app.selected = None;
            for y in (self.app.table_top as usize + 4..900).step_by(8) {
                self.click(pos2(x, y as f32));
                if let Some(row) = self.app.selected {
                    return (y as f32, row);
                }
            }
            panic!("no click on the table selected a row");
        }

        /// Frames until something that other threads work on is so.
        fn until(&mut self, what: &str, so: impl Fn(&App) -> bool) {
            let end = std::time::Instant::now() + std::time::Duration::from_secs(30);
            loop {
                self.frame();
                if so(&self.app) {
                    return;
                }
                assert!(std::time::Instant::now() < end, "never came: {}", what);
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
        }

        fn settle(&mut self) {
            self.until("the rows shown", |a| a.loading.is_none() && a.settled());
        }

        fn written(&mut self) {
            self.until("the marks written", |a| a.saving.is_empty());
        }

        fn click(&mut self, at: egui::Pos2) {
            self.events.push(egui::Event::PointerMoved(at));
            self.frame();
            for pressed in [true, false] {
                self.events.push(egui::Event::PointerButton { pos: at, button: egui::PointerButton::Primary, pressed, modifiers: egui::Modifiers::default() });
                self.frame();
            }
        }
    }

    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("caarea_win_{}_{}", tag, std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn the_window_is_drawn_into_a_picture_with_no_screen() {
        let d = dir("picture");
        let csv = timeline(&d, "t.csv", 40, "\n");
        let png = d.join("shot.png");
        picture(StartOptions { timelines: vec![csv.clone()], shot: Some(png.clone()), shot_after: Some(0.3), still: true, ..Default::default() }).unwrap();
        assert_eq!(image::image_dimensions(&png).unwrap(), (1500, 940));
        // not one flat colour: the header, the tracks and the rows are in it
        let img = image::open(&png).unwrap().to_rgba8();
        let first = *img.get_pixel(0, 0);
        assert!(img.pixels().filter(|p| **p != first).count() > 20_000, "the picture is empty");
        // twice the pixels for each point
        let big = d.join("big.png");
        picture(StartOptions { timelines: vec![csv], shot: Some(big.clone()), shot_after: Some(0.3), shot_scale: 2.0, still: true, ..Default::default() }).unwrap();
        assert_eq!(image::image_dimensions(&big).unwrap(), (3000, 1880));
        // with no picture asked for there is nothing to do, and it says so
        assert!(picture(StartOptions::default()).unwrap_err().contains("--ui-shot"));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A timeline of `n` rows on two hosts, a minute apart; every tenth row is whoami.
    fn timeline(dir: &Path, name: &str, n: usize, breaks: &str) -> PathBuf {
        let mut body = String::from(HEADER);
        body.push_str(breaks);
        for i in 0..n {
            let (host, exe) = (if i % 2 == 0 { "WS" } else { "DC" }, if i % 10 == 3 { "whoami.exe" } else { "svc.exe" });
            body.push_str(&format!("\"2026-11-03T{:02}:{:02}:00.000000Z\",\"{}\",\"evtx:4688\",4688,\"live\",\"\",\"\",\"C:\\Windows\\{}\",\"\",\"u\",\"\",{},\"{} /all {}\",\"Security.evtx\",,,,,{}", i / 60 % 24, i % 60, host, exe, 100 + i, exe, i, breaks));
        }
        let p = dir.join(name);
        std::fs::write(&p, body).unwrap();
        p
    }

    #[test]
    fn selection_uses_visible_rows_and_reopens_only_the_selected_sources() {
        let d = dir("agent_selection");
        let files = vec![timeline(&d, "a.csv", 10, "\n"), timeline(&d, "b.csv", 10, "\n")];
        let mut w = Win::open(StartOptions { timelines: files.clone(), ..Default::default() });
        w.settle();
        assert!(w.app.returning_sources(&[]));
        w.app.start.timelines.pop();
        assert!(w.app.returning_sources(&[0, 5, 9]));
        assert!(!w.app.returning_sources(&[5, 10]));
        assert!(!w.app.returning_sources(&[]));
        w.app.do_action(Action::Host(Some(0)), None);
        w.settle();
        w.app.do_action(Action::Select(2), None);
        w.app.do_action(Action::Pick(8, egui::Modifiers::SHIFT), None);
        assert_eq!(w.app.picked, BTreeSet::from([2,4,6,8]));
        w.app.do_action(Action::Pick(4, egui::Modifiers::CTRL), None);
        w.app.do_action(Action::Pick(4, egui::Modifiers::COMMAND), None);
        assert_eq!(w.app.picked, BTreeSet::from([2,4,6,8]));
        let (paths, lines) = selection::selection(&w.app.t, &[2,4,6,8]).unwrap();
        assert_eq!(paths, [files[0].clone()]);
        w.app.do_action(Action::Host(Some(1)), None);
        w.settle();
        assert!(w.app.picked.is_empty());
        w.app.do_action(Action::Agent(Vec::new()), None);
        assert!(w.app.agent_job.is_none() && w.app.agent.is_none());
        let named = lines.iter().map(|line| Named::parse(line).unwrap()).collect();
        let mut other = Win::open(StartOptions { timelines: files.clone(), named, ..Default::default() });
        other.settle();
        assert_eq!(other.app.shown, [2,4,6,8]);
        assert_eq!(other.app.picked, BTreeSet::from([2,4,6,8]));
        let mut missing = Win::open(StartOptions { timelines: vec![files[1].clone()], named: vec![Named::parse(&lines[0]).unwrap()], view: Some("processes".into()), ..Default::default() });
        missing.settle();
        assert_eq!(missing.app.view, View::Timeline);
        assert!(missing.app.shown.is_empty() && missing.app.selected.is_none());
        drop((missing, other, w));
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn a_mark_is_written_away_from_the_window_and_a_note_being_typed_when_it_closes() {
        let d = dir("marks");
        let file = timeline(&d, "t.csv", 40, "\r\n");
        let before = std::fs::read_to_string(&file).unwrap();
        let mut w = Win::open(StartOptions { timelines: vec![file.clone()], ..Default::default() });
        w.settle();
        assert_eq!((w.app.t.rows.len(), w.app.shown.len()), (40, 40));
        // a verdict: on the row at once, in the file a moment later, and nowhere else in it
        w.app.do_action(Action::Select(7), None);
        w.app.do_action(Action::Verdict(7, "confirmed"), None);
        assert_eq!(w.app.t.mark(7).verdict, "confirmed");
        assert!(!w.app.saving.is_empty(), "the write was handed over, not done in the frame");
        w.written();
        assert!(w.app.unsaved.is_empty());
        let line = |text: &str, row: usize| text.split("\r\n").nth(row + 1).unwrap().to_string();
        let after = std::fs::read_to_string(&file).unwrap();
        assert_eq!(line(&after, 7), line(&before, 7).replace(",,,,,", ",,,,\"confirmed\","));
        assert_eq!(after.replace(&line(&after, 7), &line(&before, 7)), before, "every other byte is as it was");
        // the same verdict again takes it off: the file is the first one, byte for byte
        w.app.do_action(Action::Verdict(7, "confirmed"), None);
        w.written();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), before);
        // a note typed and not left when the window closes is written too
        w.app.do_action(Action::Select(9), None);
        w.app.note = "typed, the box never left".to_string();
        drop(w);
        let closed = std::fs::read_to_string(&file).unwrap();
        assert_eq!(line(&closed, 9), line(&before, 9).replace(",,,,,", ",,,,,\"typed, the box never left\""));
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 1, "nothing is left beside the timeline");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_write_that_fails_is_said_and_made_good_by_the_next() {
        let d = dir("failed");
        let file = timeline(&d, "t.csv", 20, "\n");
        let good = std::fs::read(&file).unwrap();
        let mut w = Win::open(StartOptions { timelines: vec![file.clone()], ..Default::default() });
        w.settle();
        // the file is not there when the mark is written (a share that went away)
        std::fs::remove_file(&file).unwrap();
        w.app.do_action(Action::Verdict(3, "benign"), None);
        w.written();
        assert!(w.app.unsaved.contains(&file));
        assert!(w.app.message.as_ref().is_some_and(|(text, _, bad)| *bad && text.starts_with("not written")), "{:?}", w.app.message);
        // it is back: the next mark writes both
        std::fs::write(&file, &good).unwrap();
        w.app.do_action(Action::Verdict(5, "suspicious"), None);
        w.written();
        assert!(w.app.unsaved.is_empty());
        let back = Timeline::read(&file).unwrap();
        assert_eq!((back.mark(3).verdict.as_str(), back.mark(5).verdict.as_str()), ("benign", "suspicious"));
        // gone again, and the window closes: the write is tried, and nothing is waited on for ever
        std::fs::remove_file(&file).unwrap();
        w.app.do_action(Action::Verdict(6, "benign"), None);
        drop(w);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_rows_shown_come_from_another_thread_and_find_waits_for_the_last_key() {
        let d = dir("rows");
        let file = timeline(&d, "t.csv", 3000, "\n");
        let mut w = Win::open(StartOptions { timelines: vec![file], filters: vec![Clause::parse("contains=process:whoami").unwrap()], ..Default::default() });
        w.settle();
        assert_eq!(w.app.shown.len(), 300, "the filter given at the start is in before the rows are called shown");
        assert!(w.app.shown.iter().all(|r| r % 10 == 3));
        assert_eq!(w.app.tracks.counts[0].iter().sum::<u32>(), 300);
        // keys typed in Find: nothing is asked until a moment after the last one
        w.app.do_action(Action::ClearFilters, None);
        w.settle();
        assert_eq!(w.app.shown.len(), 3000);
        for text in ["/", "/a", "/all 29"] {
            w.app.search = text.to_string();
            w.app.find_due = Some(w.app.time + FIND_WAIT);
            w.frame();
            assert!(!w.app.filter.pending() && w.app.find_due.is_some(), "asked too early, at {:?}", text);
            assert_eq!(w.app.shown.len(), 3000, "the rows of before stay");
        }
        assert!(!w.app.settled());
        w.settle();
        assert_eq!(w.app.shown, [29].into_iter().chain(290..300).chain(2900..3000).collect::<Vec<usize>>());
        // a span with one end says how many rows it holds, when they are known
        w.app.do_action(Action::ClearFilters, None);
        w.app.span_from = "2026-11-03 01:00".to_string();
        w.app.span_to.clear();
        w.app.do_action(Action::Span, None);
        w.settle();
        assert!(w.app.message.as_ref().is_some_and(|(text, _, _)| text.ends_with("rows in that span")), "{:?}", w.app.message);
        assert_eq!(w.app.shown.first(), Some(&60));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_arrows_and_j_k_walk_the_rows_shown() {
        let d = dir("keys");
        let file = timeline(&d, "t.csv", 300, "\n");
        let mut w = Win::open(StartOptions { timelines: vec![file], ..Default::default() });
        w.settle();
        let shown = w.app.shown.clone();
        assert!(shown.len() > 3);
        w.key(egui::Key::ArrowDown);
        assert_eq!(w.app.selected, Some(shown[0]), "with no row selected, down is the first");
        w.key(egui::Key::J);
        w.key(egui::Key::ArrowDown);
        assert_eq!(w.app.selected, Some(shown[2]));
        w.key(egui::Key::K);
        assert_eq!(w.app.selected, Some(shown[1]));
        w.key(egui::Key::ArrowUp);
        w.key(egui::Key::ArrowUp);
        assert_eq!(w.app.selected, Some(shown[0]), "it stops at the first");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_row_hidden_by_filters_is_shown_in_the_timeline_and_gone_to() {
        let d = dir("show");
        let file = timeline(&d, "t.csv", 3000, "\n");
        let mut w = Win::open(StartOptions { timelines: vec![file], view: Some("processes".to_string()), ..Default::default() });
        w.settle();
        // row 2000 is svc.exe on WS at 09:20: every one of these hides it
        w.app.do_action(Action::Host(Some(1)), None);
        w.app.do_action(Action::Clause(Clause::new(Some("process"), "whoami", false)), None);
        w.app.do_action(Action::Clause(Clause::new(Some("host"), "ws", false)), None);
        w.app.do_action(Action::Window(Some((0.0, 10.0))), None);
        w.app.search = "nothing has this".to_string();
        w.app.do_action(Action::Refilter, None);
        w.settle();
        assert!(w.app.shown.is_empty());
        w.app.do_action(Action::ShowInTimeline(2000), None);
        assert_eq!(w.app.view, View::Timeline);
        assert_eq!((w.app.host, w.app.window, w.app.search.as_str()), (None, None, ""));
        assert_eq!(w.app.clauses, vec![Clause::new(Some("host"), "ws", false)], "what did not hide it stays");
        assert!(w.app.message.as_ref().is_some_and(|(text, _, _)| text.contains("the host") && text.contains("process contains \"whoami\"")), "{:?}", w.app.message);
        w.settle();
        w.frame();
        // the rows of WS are the even ones: row 2000 is the 1000th of them, four rows down
        assert_eq!(w.app.shown.len(), 1500);
        assert_eq!((w.app.table.first, w.app.table.off, w.app.scroll_to), (996, 0.0, None));
        // a click on a row drawn selects that very row: the first in sight is the one the
        // table stands on, and the row gone to is four rows under it
        w.app.selected = None;
        let mut hit = None;
        for y in (w.app.table_top as usize + 4..900).step_by(8) {
            w.click(pos2(300.0, y as f32));
            if let Some(row) = w.app.selected {
                hit = Some((y, row));
                break;
            }
        }
        let (y, row) = hit.expect("a click on the table selects a row");
        assert_eq!(row, 1992);
        w.click(pos2(300.0, y as f32 + 4.0 * timeline::ROW_H));
        assert_eq!(w.app.selected, Some(2000));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_click_on_a_flagged_mark_of_the_tracks_opens_its_row_closed_and_opened() {
        let d = dir("trackmark");
        let row = |sec: u32, artifact: &str, hunt: &str| format!("\"2026-11-03T09:{:02}:00.000000Z\",\"WS\",\"{}\",1,\"live\",\"\",\"\",\"C:\\Windows\\p{}.exe\",\"\",\"u\",\"\",{},\"p{}.exe\",\"x\",{},{},,,\n", sec, artifact, sec, sec, sec, hunt, if hunt.is_empty() { "" } else { "40" });
        let mut body = format!("{}\n", HEADER);
        for (i, (artifact, hunt)) in [("evtx:4688", ""), ("prefetch", ""), ("registry:bam", "candidate"), ("evtx:7045", ""), ("evtx:4688", "significant"), ("prefetch", "")].iter().enumerate() {
            body.push_str(&row(i as u32 * 10, artifact, hunt));
        }
        let file = d.join("t.csv");
        std::fs::write(&file, body).unwrap();
        for sources in [false, true] {
            let mut w = Win::open(StartOptions { timelines: vec![file.clone()], sources, ..Default::default() });
            w.settle();
            w.frame();
            assert_eq!(w.app.tracks.kinds.len(), 4);
            assert_eq!(w.app.track_marks.iter().map(|m| m.1).collect::<Vec<_>>(), [2, 4], "opened: {}", sources);
            for (at, row) in w.app.track_marks.clone() {
                w.click(at);
                assert_eq!(w.app.selected, Some(row), "a click on the mark of row {} (opened: {})", row, sources);
            }
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_flagged_rows_are_chapters_and_a_click_on_one_keeps_its_span_and_opens_its_first_row() {
        let d = dir("story");
        let row = |sec: u32, artifact: &str, hunt: &str| format!("\"2026-11-03T09:{:02}:00.000000Z\",\"WS\",\"{}\",1,\"live\",\"\",\"\",\"C:\\Windows\\p{}.exe\",\"\",\"u\",\"\",{},\"p{}.exe\",\"x\",{},{},,,\n", sec, artifact, sec, sec, sec, hunt, if hunt.is_empty() { "" } else { "40" });
        let mut body = format!("{}\n", HEADER);
        // (the rows are ten minutes and more apart: the two the hunt flagged are two chapters)
        for (i, (artifact, hunt)) in [("evtx:4688", ""), ("prefetch", ""), ("registry:bam", "candidate"), ("evtx:7045", ""), ("evtx:4688", "significant"), ("prefetch", "")].iter().enumerate() {
            body.push_str(&row(i as u32 * 11, artifact, hunt));
        }
        let file = d.join("t.csv");
        std::fs::write(&file, body).unwrap();
        let mut w = Win::open(StartOptions { timelines: vec![file.clone()], ..Default::default() });
        w.settle();
        w.frame();
        assert_eq!(w.app.story.chapters.iter().map(|c| (c.first, c.rows, c.significant)).collect::<Vec<_>>(), [(2, 1, 0), (4, 1, 1)]);
        assert_eq!(w.app.story.chapters[0].names, ["p22.exe"]);
        let cards = w.app.story_cards.clone();
        assert_eq!(cards.len(), 2, "a card a chapter");
        w.click(cards[1]);
        w.settle();
        w.frame();
        assert_eq!((w.app.selected, w.app.shown.clone()), (Some(4), vec![4]), "its first row, and the rows of its span");
        assert_eq!(w.app.story.chapters.len(), 2, "the story is of the host, not of the span kept");
        // C is the next chapter, and after the last the first
        w.key(egui::Key::C);
        w.settle();
        w.frame();
        assert_eq!((w.app.selected, w.app.shown.clone()), (Some(2), vec![2]));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_click_on_the_name_of_a_group_opens_it_alone_and_on_a_source_keeps_its_rows() {
        let d = dir("tracknames");
        let row = |sec: u32, artifact: &str| format!("\"2026-11-03T09:{:02}:00.000000Z\",\"WS\",\"{}\",1,\"live\",\"\",\"\",\"C:\\Windows\\p{}.exe\",\"\",\"u\",\"\",{},\"p{}.exe\",\"x\",,,,,\n", sec, artifact, sec, sec, sec);
        let mut body = format!("{}\n", HEADER);
        for (i, artifact) in ["evtx:4688", "prefetch", "registry:bam", "evtx:7045", "evtx:4688", "prefetch"].iter().enumerate() {
            body.push_str(&row(i as u32 * 10, artifact));
        }
        let file = d.join("t.csv");
        std::fs::write(&file, body).unwrap();
        let mut w = Win::open(StartOptions { timelines: vec![file.clone()], ..Default::default() });
        w.settle();
        w.frame();
        // closed: one line a group that has rows, none for the groups nothing came from
        let names = w.app.track_names.clone();
        assert_eq!(names.iter().map(|n| (n.1, n.2.clone())).collect::<Vec<_>>(), [(0, None), (2, None), (3, None)]);
        // a click on "Traces of a run" opens that group and no other
        w.click(names[1].0);
        w.frame();
        assert_eq!(w.app.lanes_open, [false, false, true, false, false, false, false, false]);
        let names = w.app.track_names.clone();
        assert_eq!(names.iter().map(|n| (n.1, n.2.as_deref())).collect::<Vec<_>>(), [(0, None), (2, None), (2, Some("prefetch")), (2, Some("registry:bam")), (3, None)]);
        // a click on the name of a source keeps its rows
        w.click(names[3].0);
        w.settle();
        assert_eq!(w.app.clauses.iter().map(|c| c.said()).collect::<Vec<_>>(), ["artifact contains \"registry:bam\""]);
        assert_eq!(w.app.shown, [2]);
        // and again on the group closes it
        w.app.do_action(Action::ClearFilters, None);
        w.settle();
        w.frame();
        let names = w.app.track_names.clone();
        w.click(names[1].0);
        w.frame();
        assert_eq!(w.app.lanes_open, [false; 8]);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Keeps `table` (header and lines) as the process table of a timeline, where a run
    /// with --process-tree keeps it.
    fn keep_procs(timeline: &Path, table: &str) {
        let print = crate::state::Print::of_file(timeline).unwrap();
        let mut lines = table.lines();
        let header = lines.next().unwrap().to_string();
        let lines: Vec<String> = lines.map(|l| l.to_string()).collect();
        crate::state::set(timeline, "procs", crate::state::table_record(&print, timeline, &header, &lines).unwrap()).unwrap();
    }

    #[test]
    fn the_sessions_of_a_host_are_walked_from_the_account_to_what_it_ran() {
        let d = dir("sessions");
        let row = |sec: u32, name: &str, user: &str| format!("\"2026-11-03T09:00:{:02}.000000Z\",\"WS\",\"evtx:4688\",4688,\"live\",\"\",\"\",\"C:\\Windows\\{}\",\"\",\"{}\",\"\",{},\"{}\",\"Security.evtx\",,,,,\n", sec, name, user, 100 + sec, name);
        let body = format!("{}\n{}{}{}{}{}", HEADER, row(0, "cmd.exe", "LAB\\bob"), row(1, "whoami.exe", "LAB\\bob"), row(2, "svc.exe", "SYSTEM"), row(3, "net.exe", "LAB\\bob"), row(4, "late.exe", "LAB\\bob"));
        let file = d.join("t.csv");
        std::fs::write(&file, body).unwrap();
        keep_procs(&file, "row,parent_row,parent_state,ppid,exit,session\n0,,unknown,0,,0x1a\n1,0,found,100,,0x1a\n2,,unknown,0,,0x3e7\n3,0,found,100,,0x1a\n4,,unknown,0,,0x2b\n");
        let mut w = Win::open(StartOptions { timelines: vec![file], view: Some("processes".to_string()), ..Default::default() });
        w.settle();
        w.frame();
        // the list at the side, turned to the sessions: the account with the most, then the system
        w.app.procs.by_session = true;
        w.frame();
        w.frame();
        let lines = w.app.procs.session_lines.clone();
        assert_eq!(lines.iter().map(|l| l.1).collect::<Vec<_>>(), [procs::Item::User(0), procs::Item::Session(0), procs::Item::Session(2), procs::Item::User(1), procs::Item::Session(1)]);
        assert_eq!(w.app.procs.users.iter().map(|u| (u.0.as_str(), u.1.clone())).collect::<Vec<_>>(), [("LAB\\bob", vec![0, 2]), ("SYSTEM", vec![1])]);
        // one session: what it ran, in order, told apart in the tree
        w.click(lines[1].0);
        w.frame();
        assert_eq!((w.app.procs.open.clone(), w.app.procs.open_list.clone()), (vec![0], vec![0, 1, 3]));
        assert!(w.app.procs.in_open.contains(&3) && !w.app.procs.in_open.contains(&2));
        assert!(w.app.procs.focus.is_some_and(|f| w.app.procs.in_open.contains(&f)));
        // back, and the account: everything it ran in all its sessions
        w.app.procs.close_sessions();
        w.frame();
        w.frame();
        w.click(w.app.procs.session_lines[0].0);
        w.frame();
        assert_eq!((w.app.procs.open.clone(), w.app.procs.open_list.clone()), (vec![0, 2], vec![0, 1, 3, 4]));
        // its rows in the timeline, and nothing else
        let only = data::Only { said: "sessions".into(), rows: Arc::new(w.app.t.session_rows(0, &[0, 2])) };
        w.app.do_action(Action::Only(Some(only)), None);
        w.app.do_action(Action::View(View::Timeline), None);
        w.settle();
        assert_eq!(w.app.shown, [0, 1, 3, 4]);
        w.app.do_action(Action::ClearFilters, None);
        w.settle();
        assert_eq!(w.app.shown.len(), 5);
        // from a row, the session it ran in
        w.app.do_action(Action::Session(0, vec![1]), None);
        assert_eq!((w.app.view, w.app.procs.open_list.clone(), w.app.procs.focus), (View::Processes, vec![2], Some(2)));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn processes_follows_the_selected_event_across_hosts_without_changing_the_global_scope() {
        let d = dir("process_scope");
        let file = d.join("t.csv");
        let mut csv = format!("{HEADER}\n");
        for (i, host) in ["A", "B"].iter().enumerate() {
            csv.push_str(&format!("\"2026-11-03T09:00:0{i}.000000Z\",\"{host}\",\"evtx:4688\",4688,\"live\",\"\",\"\",\"services.exe\",\"wininit.exe\",\"u\",\"\",101,\"services.exe\",\"Security.evtx\",,,,,\n"));
        }
        std::fs::write(&file, csv).unwrap();
        let mut w = Win::open_as(StartOptions { timelines: vec![file], ..Default::default() });
        w.settle();
        let second = w.app.t.hosts[1].procs[0].row;
        w.app.do_action(Action::Select(second), None);
        w.app.do_action(Action::View(View::Processes), None);
        w.frame();
        assert_eq!((w.app.host, w.app.process_host(), w.app.selected), (None, Some(1), Some(second)));
        w.app.do_action(Action::Host(Some(0)), None);
        assert_eq!(w.app.process_host(), Some(0));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn table_only_keeps_the_same_event_rows_and_source_expansion() {
        let d = dir("table_only");
        let file = d.join("t.csv");
        let row = "\"2026-11-03T09:00:01.000000Z\",\"WS\",\"evtx:4688\",4688,\"live\",\"\",\"\",\"cmd.exe\",\"w3wp.exe\",\"u\",\"\",101,\"cmd.exe\",\"Security.evtx\",,,,,\n";
        std::fs::write(&file, format!("{HEADER}\n{row}")).unwrap();
        let mut w = Win::open_as(StartOptions { timelines: vec![file], sources: true, ..Default::default() });
        w.settle();
        let before = w.app.shown.clone();
        let lanes = w.app.lanes_open;
        assert_eq!(before, [0]);
        for expected in [true, false] {
            w.click(w.app.sources_toggle_at.expect("chart mode"));
            w.frame();
            assert_eq!(w.app.sources_only, expected);
            assert_eq!(w.app.shown, before);
            assert_eq!(w.app.lanes_open, lanes);
        }
        for expected in [true, false] {
            w.click(w.app.table_toggle_at.expect("table mode"));
            w.frame();
            assert_eq!(w.app.table_only, expected);
            assert_eq!(w.app.shown, before);
            assert_eq!(w.app.lanes_open, lanes);
        }
        drop(w);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn windows_guide_opens_a_working_rule_without_changing_the_family_table() {
        let d = dir("hunt_guide");
        let file = d.join("t.csv");
        let row = "\"2026-11-03T09:00:01.000000Z\",\"WS\",\"evtx:4688\",4688,\"live\",\"\",\"\",\"smss.exe\",\"other.exe\",\"u\",\"\",101,\"smss.exe\",\"Security.evtx\",,,,,\n";
        std::fs::write(&file, format!("{HEADER}\n{row}")).unwrap();
        let mut w = Win::open_as(StartOptions { timelines: vec![file], rules: Some(d.join("rules.json")), ..Default::default() });
        w.settle();
        w.key(egui::Key::Num3);
        w.frame();
        let before = w.app.lab.rules.clone();
        w.click(w.app.lab.rule_at.iter().find(|r| r.1 == lab::Chosen::Guide).unwrap().0);
        w.frame();
        assert_eq!(w.app.lab.chosen, lab::Chosen::Guide);
        w.click(w.app.lab.guide_create_button().expect("Flag other parents"));
        let index = before.len();
        assert_eq!(w.app.lab.chosen, lab::Chosen::Mine(index));
        assert_eq!(w.app.lab.rules[..index], before);
        assert_eq!(w.app.lab.rules[index].id, "SMSS-PARENT");
        w.until("live row from guide", |a| !a.lab.hit_at.is_empty());
        w.click(w.app.lab.fire_at.unwrap());
        w.confirm_hunt();
        w.until("guide hunt", |a| a.lab.fires == 1);
        assert_eq!(w.app.lab.fired.as_ref().unwrap().counts[index], 1);
        drop(w);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_template_previews_real_rows_and_the_hunt_reveal_does_not_block_a_click() {
        let d = dir("hunt_template");
        let file = d.join("t.csv");
        let row = "\"2026-11-03T09:00:01.000000Z\",\"WS\",\"evtx:4688\",4688,\"live\",\"\",\"\",\"cmd.exe\",\"spoolsv.exe\",\"u\",\"\",101,\"cmd.exe\",\"Security.evtx\",,,,,\n";
        let body = format!("{HEADER}\n{row}");
        std::fs::write(&file, &body).unwrap();
        let mut w = Win::open_as(StartOptions { timelines: vec![file.clone()], motion: true, ..Default::default() });
        w.settle();
        w.key(egui::Key::Num3);
        w.frame();
        assert_eq!(w.app.view, View::Hunt);
        assert!(w.app.lab.entered.is_some());
        w.click(w.app.lab.pair_at.expect("parent-child tile"));
        let index = w.app.lab.rules.len() - 1;
        assert_eq!(w.app.lab.chosen, lab::Chosen::Mine(index));
        assert_eq!(w.app.lab.rules[index].id, "PARENT-CHILD");
        w.until("live row", |a| !a.lab.hit_at.is_empty());
        assert_eq!(w.app.lab.hit_at[0].1, 0);
        assert!(w.app.lab.fired.is_none());
        // Adding a field puts the caret in it, without a second click.
        w.click(w.app.lab.add_user_at.unwrap());
        w.frame();
        w.events.push(egui::Event::Text("u".into()));
        w.frame();
        assert_eq!(w.app.lab.rules[index].conds[2].text, "u");
        w.until("preview after the edit", |a| !a.lab.hit_at.is_empty());
        w.click(w.app.lab.fire_at.unwrap());
        w.confirm_hunt();
        w.until("hunt results", |a| a.lab.fires == 1);
        w.frame();
        assert_eq!(w.app.lab.fired.as_ref().unwrap().counts[index], 1);
        assert!(w.app.lab.glow(w.app.time) > 0.0);
        w.click(w.app.lab.hit_at[0].0);
        assert_eq!(w.app.selected, Some(0));
        assert!(w.app.lab.shot.is_none());
        w.frame();
        let close = w.app.lab.close_at.expect("inspector close button");
        assert!(close.y < 225.0, "the inspector must leave space for the event");
        w.click(close);
        assert_eq!(w.app.selected, None);
        assert_eq!(w.app.lab.chosen, lab::Chosen::Mine(index));
        assert_eq!(std::fs::read_to_string(&file).unwrap(), body);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_rule_is_fired_from_the_hunt_and_what_it_catches_is_a_row_to_read() {
        let d = dir("lab");
        let row = |sec: u32, name: &str, parent: &str| format!("\"2026-11-03T09:00:{:02}.000000Z\",\"WS\",\"evtx:4688\",4688,\"live\",\"\",\"\",\"C:\\Windows\\{}\",\"C:\\Windows\\{}\",\"u\",\"\",{},\"{}\",\"Security.evtx\",,,,,\n", sec, name, parent, 100 + sec, name);
        let body = format!("{}\n{}{}{}{}", HEADER, row(0, "notepad.exe", "explorer.exe"), row(1, "cmd.exe", "WINWORD.EXE"), row(2, "whoami.exe", "cmd.exe"), row(3, "calc.exe", "explorer.exe"));
        let file = d.join("t.csv");
        std::fs::write(&file, body).unwrap();
        let mut w = Win::open(StartOptions { timelines: vec![file], view: Some("hunt".to_string()), ..Default::default() });
        w.settle();
        w.frame();
        w.frame();
        assert_eq!(w.app.view, View::Hunt);
        assert!(w.app.lab.fired.is_none() && w.app.lab.file.is_none());
        assert_eq!(w.app.lab.rules, rules::starters());
        // (the rule that holds the whole table of Windows is tried by itself, further down)
        let family = w.app.lab.rules.iter().position(|r| r.id == "WINDOWS-FAMILY-TREE").unwrap();
        w.app.lab.rules[family].on = false;
        // the button fires every rule that is on
        w.click(w.app.lab.fire_at.expect("the fire button is drawn"));
        w.confirm_hunt();
        w.until("the fire", |a| a.lab.firing.is_none() && a.lab.fired.is_some());
        w.frame();
        let caught = |a: &App| a.lab.fired.as_ref().unwrap().hits.iter().map(|h| (h.row, a.lab.fired.as_ref().unwrap().rules[h.rule].id.clone())).collect::<Vec<_>>();
        assert_eq!(caught(&w.app), [(1, "OFFICE-SHELL".to_string()), (2, "DISCOVERY-FROM-A-SHELL".to_string())]);
        assert_eq!(w.app.lab.on_row(1).iter().map(|r| r.id.as_str()).collect::<Vec<_>>(), ["OFFICE-SHELL"]);
        assert!(w.app.lab.on_row(0).is_empty());
        // what fired is listed: a click on a line is the row selected
        w.frame();
        let hits = w.app.lab.hit_at.clone();
        assert_eq!(hits.iter().map(|h| h.1).collect::<Vec<_>>(), [1, 2]);
        w.click(hits[1].0);
        assert_eq!(w.app.selected, Some(2));
        // A result opens the matching evidence directly, even with an unrelated row selected.
        w.click(w.app.lab.bar_at.expect("first result bar"));
        w.until("filtered event", |a| a.view == View::Timeline && a.shown.len() == 1 && a.selected == Some(1));
        assert_eq!(w.app.shown[0], 1);
        assert_eq!(w.app.lab.chosen, lab::Chosen::All);
        w.app.do_action(Action::Only(None), None);
        w.key(egui::Key::Num3);
        w.frame();
        // a rule chosen at the side: what it alone caught
        let office = w.app.lab.rule_at.iter().find(|r| r.1 == lab::Chosen::Mine(0)).unwrap().0;
        w.click(office);
        w.frame();
        w.frame();
        assert_eq!(w.app.lab.chosen, lab::Chosen::Mine(0));
        assert_eq!(w.app.lab.hit_at.iter().map(|h| h.1).collect::<Vec<_>>(), [1]);
        // changed and fired again with the key: a program added to its list is caught
        w.app.lab.rules[0].conds[1].text.push_str(", notepad.exe");
        w.app.lab.rules[0].conds[0].text.push_str(", explorer.exe");
        w.key(egui::Key::F);
        w.confirm_hunt();
        w.until("the second fire", |a| a.lab.firing.is_none() && a.lab.fired.as_ref().is_some_and(|f| f.hits.len() == 3));
        assert_eq!(caught(&w.app), [(0, "OFFICE-SHELL".to_string()), (1, "OFFICE-SHELL".to_string()), (2, "DISCOVERY-FROM-A-SHELL".to_string())]);
        // the window says which fire it was, and that it did not catch what the first had
        assert_eq!((w.app.lab.fires, w.app.lab.same), (2, false));
        assert!(w.app.lab.shot.is_some() && w.app.lab.glow(w.app.lab.shot.unwrap()) == 1.0 && w.app.lab.glow(w.app.lab.shot.unwrap() + 5.0) == 0.0);
        // fired again with nothing changed: the same, and said so
        w.app.do_action(Action::Fire, None);
        w.until("the same fire", |a| a.lab.firing.is_none() && a.lab.fires == 3);
        assert!(w.app.lab.same);
        // a rule turned off is not fired
        w.app.lab.rules[0].on = false;
        w.app.do_action(Action::Fire, None);
        w.until("the third fire", |a| a.lab.firing.is_none() && a.lab.fired.as_ref().is_some_and(|f| f.hits.len() == 1));
        // the table of Windows alone: Word has no reason to start a shell, and the row says so
        for r in w.app.lab.rules.iter_mut() {
            r.on = r.id == "WINDOWS-FAMILY-TREE";
        }
        w.app.do_action(Action::Fire, None);
        w.until("the table", |a| a.lab.firing.is_none() && a.lab.fires == 5);
        assert_eq!(caught(&w.app), [(1, "WINDOWS-FAMILY-TREE".to_string())]);
        assert_eq!(rules::reason(w.app.lab.on_row(1)[0], &w.app.t.rows[1]).unwrap(), "winword.exe started cmd.exe: it has no reason to");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_click_on_a_process_of_the_tree_stands_on_it() {
        let d = dir("procclick");
        let row = |sec: u32, name: &str, parent: &str, pid: u32| format!("\"2026-11-03T09:00:{:02}.000000Z\",\"WS\",\"evtx:4688\",4688,\"live\",\"\",\"\",\"C:\\Windows\\{}\",\"{}\",\"u\",\"\",{},\"{}\",\"Security.evtx\",,,,,\n", sec, name, parent, pid, name);
        // a shell with no row started three; the first of them started one
        let body = format!("{}\n{}{}{}{}", HEADER, row(0, "a.exe", "C:\\ps.exe", 10), row(1, "kid.exe", "C:\\Windows\\a.exe", 11), row(2, "b.exe", "C:\\ps.exe", 12), row(3, "c.exe", "C:\\ps.exe", 13));
        let file = d.join("t.csv");
        std::fs::write(&file, body).unwrap();
        keep_procs(&file, "row,parent_row,parent_state,ppid,exit\n0,,unknown,99,\n1,0,found,10,\n2,,unknown,99,\n3,,unknown,99,\n");
        let mut w = Win::open(StartOptions { timelines: vec![file], view: Some("processes".to_string()), ..Default::default() });
        w.settle();
        for _ in 0..30 {
            w.frame();
        }
        assert_eq!(w.app.procs.focus, Some(0));
        let at = |w: &Win, p: usize| w.app.procs.boxes.iter().find(|b| b.1 == p).unwrap_or_else(|| panic!("process {} is not drawn: {:?}", p, w.app.procs.boxes)).0.center();
        // a brother, what a process started, and back
        for p in [2, 3, 0, 1, 0] {
            let c = at(&w, p);
            // the pointer rests on the box first, as a hand does: the tip comes up
            w.events.push(egui::Event::PointerMoved(c));
            for _ in 0..40 {
                w.frame();
            }
            w.click(c);
            for _ in 0..30 {
                w.frame();
            }
            assert_eq!(w.app.procs.focus, Some(p), "a click on the box of process {} at {:?}", p, c);
        }
        let _ = std::fs::remove_dir_all(&d);

        // a shell that started thirty: six are drawn, a click on `+ 24 more` draws them all,
        // and a click on one of those stands on it
        let d = dir("procmore");
        let mut body = format!("{}\n", HEADER);
        let mut table = String::from("row,parent_row,parent_state,ppid,exit\n");
        for i in 0..30 {
            body.push_str(&row(i, &format!("p{}.exe", i), "C:\\ps.exe", 100 + i));
            table.push_str(&format!("{},,unknown,99,\n", i));
        }
        let file = d.join("t.csv");
        std::fs::write(&file, body).unwrap();
        keep_procs(&file, &table);
        let mut w = Win::open(StartOptions { timelines: vec![file], view: Some("processes".to_string()), ..Default::default() });
        w.settle();
        for _ in 0..30 {
            w.frame();
        }
        assert_eq!(w.app.procs.boxes.len(), 6);
        // a step down the row, so the box for the rest comes into sight
        let third = w.app.procs.boxes[2].0.center();
        w.click(third);
        for _ in 0..30 {
            w.frame();
        }
        assert_eq!(w.app.procs.focus, Some(2));
        let more = w.app.procs.more_at.expect("a box for the rest");
        w.click(more);
        for _ in 0..30 {
            w.frame();
        }
        assert!(w.app.procs.wide);
        assert_eq!(w.app.procs.vis.iter().filter(|v| v.proc_ix.is_some()).count(), 30);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn horizontal_timeline_scroll_keeps_the_row_and_the_context_menu_on_utc() {
        let d=dir("utc_pin");
        let file=timeline(&d,"t.csv",80,"\n");
        let mut w=Win::open(StartOptions{timelines:vec![file],..Default::default()});
        w.settle();
        w.app.table_only=true;
        w.frame();
        w.frame();
        let scroll=w.app.table;
        let y=w.app.table_top+11.;
        w.events.push(egui::Event::PointerMoved(pos2(406.,y)));
        w.frame();
        w.events.push(egui::Event::MouseWheel { unit:egui::MouseWheelUnit::Point,delta:vec2(-655.,0.),modifiers:Default::default(),phase:egui::TouchPhase::Move,source:egui::MouseWheelSource::Wheel });
        for _ in 0..28 { w.frame(); }
        assert!(w.app.table_columns.offset>30.);
        assert_eq!(w.app.table,scroll);
        w.right_click(pos2(181.,y));
        let asked=w.ctx.data(|d| d.get_temp::<(usize,String)>(egui::Id::unique("asked_cell")));
        assert_eq!(asked,Some((0,"time".into())));
        drop(w);
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn configure_cancel_and_confirm_a_statistics_only_hunt() {
        let d=dir("statistics_setup");
        let file=timeline(&d,"t.csv",15,"\n");
        let mut w=Win::open(StartOptions{timelines:vec![file],..Default::default()});
        w.settle();w.key(egui::Key::Num3);
        for r in &mut w.app.lab.rules{r.on=false;}
        w.key(egui::Key::F);
        w.frame();w.frame();
        w.app.lab.prepare.as_mut().unwrap().from="2026-11-03".into();
        w.key(egui::Key::Escape);
        w.frame();
        assert!(w.app.lab.prepare.is_none() && w.app.lab.scope.from.is_none());
        assert_eq!(w.app.lab.fires,0);
        w.key(egui::Key::F);
        let draft=w.app.lab.prepare.as_mut().unwrap();
        draft.from="2026-11-03 00:04:00".into();
        draft.to="2026-11-03 00:06:00".into();
        draft.processes=true;
        w.confirm_hunt();
        w.until("statistics",|app|app.lab.fires==1);
        let answer=w.app.lab.fired.as_ref().unwrap();
        assert_eq!((answer.stats.baseline,answer.stats.starts,answer.scanned),(4,3,3));
        assert!(answer.rows.is_empty() && w.app.lab.show_stats);
        assert!(answer.stats.records.iter().all(|test| test.rows.iter().all(|row|(4..=6).contains(row))));
        drop(w);
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn the_wheel_the_keys_a_drag_and_a_right_click_do_what_a_hand_would() {
        let d = dir("hand");
        let file = timeline(&d, "t.csv", 3000, "\n");
        let mut w = Win::open(StartOptions { timelines: vec![file], ..Default::default() });
        w.settle();
        w.frame();
        let (y, first) = w.row_at(300.0);
        assert_eq!(w.app.table.first, 0);
        // the wheel, with the pointer on the table: the rows go by
        w.events.push(egui::Event::PointerMoved(pos2(300.0, y)));
        w.frame();
        for _ in 0..5 {
            w.events.push(egui::Event::MouseWheel { unit: egui::MouseWheelUnit::Line, delta: vec2(0.0, -3.0), modifiers: egui::Modifiers::default(), phase: egui::TouchPhase::Move, source: egui::MouseWheelSource::Wheel });
            w.frame();
        }
        for _ in 0..40 {
            w.frame();
        }
        let wheeled = w.app.table.first;
        assert!(wheeled > 0, "the wheel did not move the table");
        let (_, row) = w.row_at(300.0);
        assert!(row > first, "the row under the pointer is a later one: {} after {}", row, first);
        // the wheel away from the table leaves it where it is
        w.events.push(egui::Event::PointerMoved(pos2(300.0, 8.0)));
        w.frame();
        w.events.push(egui::Event::MouseWheel { unit: egui::MouseWheelUnit::Line, delta: vec2(0.0, -3.0), modifiers: egui::Modifiers::default(), phase: egui::TouchPhase::Move, source: egui::MouseWheelSource::Wheel });
        for _ in 0..20 {
            w.frame();
        }
        assert_eq!(w.app.table.first, wheeled);
        // End and Home
        w.key(egui::Key::End);
        w.frame();
        let (_, row) = w.row_at(300.0);
        assert!(row > 2900 && w.app.table.first > 2900, "End goes to the last rows: {} {}", row, w.app.table.first);
        w.key(egui::Key::Home);
        w.frame();
        assert_eq!(w.app.table.first, 0);
        // a right click on a row opens its menu, and a button of it copies
        let (y, row) = w.row_at(300.0);
        let mut copied = None;
        for dy in (10..330).step_by(6) {
            w.app.do_action(Action::ClearFilters, None);
            w.app.do_action(Action::Host(None), None);
            w.settle();
            w.copied.clear();
            w.right_click(pos2(340.0, y));
            w.frame();
            w.click(pos2(380.0, y + dy as f32));
            w.frame();
            w.until("the copy", |a| a.copying.is_none());
            if let Some(text) = w.copied.pop() {
                copied = Some(text);
                break;
            }
            // the menu is closed before the next try
            w.click(pos2(1400.0, 300.0));
        }
        let copied = copied.expect("a button of the menu of a row copies");
        assert!(copied == "evtx:4688" || copied.contains("/all") || copied.contains("svc.exe") || copied.contains("2026-11-03"), "what was copied is of the row {}: {:?}", row, copied);
        w.click(pos2(1400.0, 300.0));
        w.app.do_action(Action::ClearFilters, None);
        w.app.do_action(Action::Host(None), None);
        w.settle();
        // a drag along the lanes of the timeline keeps the span dragged over
        assert_eq!(w.app.window, None);
        let mut dragged = None;
        for y in (60..400).step_by(10) {
            let (a, b) = (pos2(500.0, y as f32), pos2(900.0, y as f32));
            w.events.push(egui::Event::PointerMoved(a));
            w.frame();
            w.button(a, egui::PointerButton::Primary, true);
            for x in [560.0, 700.0, 840.0, 900.0] {
                w.events.push(egui::Event::PointerMoved(pos2(x, y as f32)));
                w.frame();
            }
            w.button(b, egui::PointerButton::Primary, false);
            w.frame();
            if let Some(span) = w.app.window {
                dragged = Some(span);
                break;
            }
        }
        let (from, to) = dragged.expect("a drag on the lanes sets a span");
        assert!(from < to);
        w.settle();
        assert!(!w.app.shown.is_empty() && w.app.shown.len() < 3000, "the span keeps a part of the rows: {}", w.app.shown.len());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_second_timeline_comes_after_the_first_which_stays_as_it_is() {
        let d = dir("two");
        let (a, b) = (timeline(&d, "a.csv", 500, "\n"), timeline(&d, "b.csv", 300, "\n"));
        let mut w = Win::open(StartOptions { timelines: vec![a.clone()], ..Default::default() });
        w.settle();
        w.app.do_action(Action::Verdict(10, "benign"), None);
        w.written();
        w.app.take(vec![b.clone(), a.clone()]);
        assert!(w.app.loading.as_ref().is_some_and(|l| l.add && l.paths == vec![b.clone()]), "only the new file is read");
        assert_eq!(w.app.t.rows.len(), 500, "the rows open stay while it is read");
        w.settle();
        assert_eq!((w.app.t.rows.len(), w.app.t.files.len(), w.app.shown.len()), (800, 2, 800));
        assert_eq!(w.app.t.mark(10).verdict, "benign");
        // a mark on a row of the second file goes into the second file
        w.app.do_action(Action::Verdict(510, "confirmed"), None);
        w.written();
        assert_eq!(Timeline::read(&b).unwrap().mark(10).verdict, "confirmed");
        assert_eq!(Timeline::read(&a).unwrap().mark(10).verdict, "benign");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn evidence_is_looked_under_away_from_the_window_and_a_look_let_go_stops() {
        let d = dir("look");
        let (a, b) = (d.join("a"), d.join("b"));
        for folder in [&a, &b] {
            std::fs::create_dir_all(folder.join("inner")).unwrap();
            std::fs::write(folder.join("inner").join("notes.txt"), "x").unwrap();
        }
        let mut w = Win::open(Default::default());
        w.app.case_to_be = Some(Case::new(&d.join("acme.caarea")));
        w.app.queue_evidence(vec![a.clone(), b.clone()]);
        assert_eq!((w.app.queue.len(), w.app.setup_open), (2, true));
        w.until("the looks to end", |app| app.scans.is_empty());
        assert_eq!(w.app.inventory.len(), 2);
        assert!(w.app.inventory.values().all(|f| f.files_seen == 1));
        // one left out: what was found under it is forgotten
        w.app.do_action(Action::Unqueue(0), None);
        assert_eq!((w.app.queue.len(), w.app.inventory.len()), (1, 1));
        // a look that broke before its last word is said, not waited for
        w.app.scans.insert("gone".to_string(), Scan { stop: Arc::new(AtomicBool::new(false)), found: Arc::new(work::Latest::default()) });
        w.frame();
        assert!(w.app.scans.is_empty());
        assert!(w.app.message.as_ref().is_some_and(|(text, _, bad)| *bad && text.contains("broke")), "{:?}", w.app.message);
        // the setup closed with no case made: every look still going on is told to stop
        let stop = Arc::new(AtomicBool::new(false));
        let found: Arc<work::Latest<Found>> = Arc::new(work::Latest::default());
        w.app.scans.insert("still going".to_string(), Scan { stop: stop.clone(), found: found.clone() });
        w.app.do_action(Action::Setup(false), None);
        assert!(stop.load(Ordering::Relaxed), "each look has its own way to be stopped, and it was used");
        assert!(w.app.scans.is_empty() && w.app.queue.is_empty() && w.app.inventory.is_empty() && w.app.case_to_be.is_none());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_case_that_cannot_be_written_stays_where_it_was() {
        let d = dir("case");
        let mut w = Win::open(Default::default());
        // its folder is not there: it cannot be written
        let mut case = Case::new(&d.join("gone").join("acme.caarea"));
        case.evidence.push(case::Evidence::new("D:\\ev\\a.E01", false));
        w.app.case = Some(case);
        w.app.analyse();
        assert!(w.app.case.is_some() && w.app.case_to_be.is_none() && w.app.run.is_none(), "an open case stays open");
        assert!(w.app.message.as_ref().is_some_and(|(text, _, bad)| *bad && text.starts_with("the case could not be written")), "{:?}", w.app.message);
        // Close, after that, does not throw the case away
        w.app.do_action(Action::Setup(false), None);
        assert!(w.app.case.is_some());
        // a case not made yet stays a case to be
        w.app.case_to_be = w.app.case.take();
        w.app.analyse();
        assert!(w.app.case.is_none() && w.app.case_to_be.is_some());
        let _ = std::fs::remove_dir_all(&d);
    }
    #[test]
    fn when_opengl_cannot_open_the_window_the_same_command_starts_again_on_the_cpu() {
        // nothing asked: one line with its code, and the command once more
        let line = after_opengl_failed("no suitable GL config", false, false).unwrap();
        assert!(line.starts_with("[W-DRAW-01] OpenGL could not open the window (no suitable GL config): drawn by the CPU instead"), "{line}");
        assert!(!line.contains('\n'), "one line");
        // OpenGL asked for by name: the failure ends the command, with its code
        let e = after_opengl_failed("no suitable GL config", true, false).unwrap_err();
        assert!(e.starts_with("[E-DRAW-02]") && e.contains("--ui-renderer software"), "{e}");
        // the window had opened and failed later: what it held went with it, nothing is started
        assert!(after_opengl_failed("context lost", false, true).unwrap_err().starts_with("[E-DRAW-02]"));
        // the command as it was typed, with the renderer said through the environment and
        // the mark that keeps the new process from starting a third
        let args: Vec<std::ffi::OsString> = ["--ui", "--ui-timeline", "WS01.csv", "--ui-filter", "contains=command:-enc"].iter().map(Into::into).collect();
        let c = on_cpu_again(Path::new("/opt/caarea"), &args);
        assert_eq!(c.get_program(), "/opt/caarea");
        assert_eq!(c.get_args().collect::<Vec<_>>(), args.iter().map(|a| a.as_os_str()).collect::<Vec<_>>());
        let env: Vec<(String, String)> = c.get_envs().map(|(k, v)| (k.to_string_lossy().to_string(), v.unwrap().to_string_lossy().to_string())).collect();
        assert!(env.contains(&(RENDERER_ENV.to_string(), "software".to_string())), "{:?}", env);
        assert!(env.contains(&(FELL_BACK.to_string(), "1".to_string())), "{:?}", env);
        // the new process reads the renderer from the environment; the option, when given, comes first
        assert_eq!(renderer_asked(None, Some("software")), "software");
        assert_eq!(renderer_asked(Some("glow"), Some("software")), "glow");
        assert_eq!(renderer_asked(None, None), "");
        assert_eq!(renderer_asked(None, Some(" Software ")), "software");
        // a renderer that is none is refused by name, not ignored (nothing opens before that)
        assert!(run(StartOptions { renderer: Some("vulkan".into()), ..Default::default() }).unwrap_err().starts_with("[E-DRAW-02]"));
    }

    #[test]
    fn drawn_by_the_cpu_nothing_moves_unless_it_is_asked_to() {
        let moving = |start: StartOptions| App::new(&egui::Context::default(), "nothing".to_string(), start).motion;
        assert!(moving(StartOptions::default()), "OpenGL: things move");
        assert!(!moving(StartOptions { on_cpu: true, ..Default::default() }), "the CPU: still by itself");
        assert!(moving(StartOptions { on_cpu: true, motion: true, ..Default::default() }), "--ui-motion keeps it");
        assert!(!moving(StartOptions { still: true, ..Default::default() }));
        assert!(!moving(StartOptions { on_cpu: true, still: true, ..Default::default() }));
        // the picture renderer is the CPU: a picture is still unless motion is asked for
        let d = dir("cpu_still");
        let csv = timeline(&d, "t.csv", 12, "\n");
        let mut w = Win::open_as(StartOptions { timelines: vec![csv], on_cpu: true, ..Default::default() });
        w.settle();
        for _ in 0..5 {
            w.frame();
        }
        assert_eq!(w.repaint, std::time::Duration::MAX, "a still window with nothing going on asks for no frame");
        // the Motion box turns it on from the window: frames are asked for again
        w.app.motion = true;
        w.frame();
        assert!(w.repaint <= std::time::Duration::from_millis(40), "{:?}", w.repaint);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn an_idle_window_asks_for_no_frame_and_one_not_in_front_does_not_move() {
        let d = dir("idle");
        let csv = timeline(&d, "t.csv", 60, "\n");
        for view in ["timeline", "processes", "hunt"] {
            let mut w = Win::open(StartOptions { timelines: vec![csv.clone()], view: Some(view.to_string()), ..Default::default() });
            w.settle();
            for _ in 0..12 {
                w.frame();
            }
            assert_eq!(w.repaint, std::time::Duration::MAX, "{view}: nothing changes, no frame is asked for");
            // a row picked, a filter made: the frames they need, and then none again
            w.app.do_action(Action::Select(3), None);
            w.app.do_action(Action::Clause(Clause::new(Some("process"), "whoami", false)), None);
            w.settle();
            for _ in 0..12 {
                w.frame();
            }
            assert_eq!(w.repaint, std::time::Duration::MAX, "{view}: idle again after the rows were narrowed");
        }
        // with motion on and the window behind another one, it does not ask for thirty frames a second
        let mut w = Win::open_as(StartOptions { timelines: vec![csv], ..Default::default() });
        w.settle();
        w.frame();
        assert!(w.repaint <= std::time::Duration::from_millis(40), "in front, moving: {:?}", w.repaint);
        let behind = |w: &mut Win| {
            let mut input = egui::RawInput { screen_rect: Some(Rect::from_min_size(pos2(0.0, 0.0), vec2(1500.0, 940.0))), time: Some(w.time), focused: false, ..Default::default() };
            input.viewports.entry(egui::ViewportId::ROOT).or_default().focused = Some(false);
            w.time += 0.05;
            let app = &mut w.app;
            let mut out = w.ctx.run_ui(input, |ui| app.frame(ui));
            out.textures_delta.clear();
            out.viewport_output.get(&egui::ViewportId::ROOT).map_or(std::time::Duration::MAX, |v| v.repaint_delay)
        };
        let mut last = std::time::Duration::ZERO;
        for _ in 0..12 {
            last = behind(&mut w);
        }
        assert_eq!(last, std::time::Duration::MAX, "behind another window nothing moves");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn slow_frames_turn_motion_off_once_and_say_it() {
        // the guard alone: slow frames in a row, not one slow frame, not a long gap
        let mut g = FrameGuard::default();
        for _ in 0..SLOW_FRAMES - 1 {
            assert!(!g.frame(0.12));
        }
        assert!(!g.frame(0.033), "a quick frame starts the count again");
        for _ in 0..SLOW_FRAMES - 1 {
            assert!(!g.frame(0.12));
        }
        assert!(!g.frame(30.0), "the machine slept: not a slow frame");
        assert!(!g.frame(f64::NAN), "the first frame has none before it");
        for _ in 0..SLOW_FRAMES - 1 {
            assert!(!g.frame(0.2));
        }
        assert!(g.frame(0.2), "that many in a row: once");
        assert!(!g.frame(0.2) && g.fired, "and never again");

        let d = dir("slow");
        let csv = timeline(&d, "t.csv", 30, "\n");
        // frames a fifth of a second apart with motion on
        let mut w = Win::open_as(StartOptions { timelines: vec![csv.clone()], ..Default::default() });
        w.settle();
        assert!(w.app.motion);
        w.step = 0.2;
        for _ in 0..SLOW_FRAMES + 2 {
            w.frame();
        }
        assert!(!w.app.motion, "motion went off by itself");
        let said = w.app.message.clone().unwrap();
        assert!(said.0.starts_with("[W-DRAW-03]") && said.0.contains("200 ms") && said.2, "{:?}", said);
        // turned on again by hand it stays on: the window said it once
        w.app.motion = true;
        w.app.message = None;
        for _ in 0..SLOW_FRAMES * 2 {
            w.frame();
        }
        assert!(w.app.motion && w.app.message.is_none());
        // quick frames never turn it off
        let mut quick = Win::open_as(StartOptions { timelines: vec![csv.clone()], ..Default::default() });
        quick.settle();
        for _ in 0..SLOW_FRAMES * 3 {
            quick.frame();
        }
        assert!(quick.app.motion && !quick.app.guard.fired);
        // --ui-motion: asked for by name, kept whatever the frames take
        let mut kept = Win::open_as(StartOptions { timelines: vec![csv], motion: true, on_cpu: true, ..Default::default() });
        kept.settle();
        kept.step = 0.3;
        for _ in 0..SLOW_FRAMES * 2 {
            kept.frame();
        }
        assert!(kept.app.motion && !kept.app.guard.fired);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_key_with_ctrl_alt_or_command_held_or_under_a_dialog_is_not_a_shortcut() {
        let d = dir("keys_held");
        let csv = timeline(&d, "t.csv", 60, "\n");
        let mut w = Win::open(StartOptions { timelines: vec![csv], ..Default::default() });
        w.settle();
        assert_eq!(w.app.view, View::Timeline);
        // Ctrl+2, Alt+2, Cmd+2 are somebody else's keys: the view stays
        for held in [egui::Modifiers::CTRL, egui::Modifiers::ALT, egui::Modifiers::COMMAND, egui::Modifiers::MAC_CMD, egui::Modifiers::SHIFT] {
            w.key_with(egui::Key::Num2, held);
            assert_eq!(w.app.view, View::Timeline, "{:?}+2", held);
            w.key_with(egui::Key::ArrowDown, held);
            assert_eq!(w.app.selected, None, "{:?}+Down", held);
        }
        w.key(egui::Key::Num2);
        assert_eq!(w.app.view, View::Processes, "the key alone still is one");
        w.key(egui::Key::Num1);
        // Ctrl+F in the hunt does not fire the rules, and Ctrl+C does not walk the chapters
        w.key(egui::Key::Num3);
        w.key_with(egui::Key::F, egui::Modifiers::CTRL);
        assert!(w.app.lab.firing.is_none() && w.app.lab.fired.is_none());
        w.key(egui::Key::Num1);
        // filters stay through an Escape that closes a dialog
        w.app.do_action(Action::Clause(Clause::new(Some("process"), "whoami", false)), None);
        w.settle();
        w.key(egui::Key::J);
        let picked = w.app.selected;
        assert!(picked.is_some());
        w.app.do_action(Action::HuntAsk, None);
        w.frame();
        assert!(w.app.hunt_open);
        // under the dialog: no view change, no row walked
        w.key(egui::Key::Num2);
        w.key(egui::Key::J);
        w.key(egui::Key::N);
        assert_eq!((w.app.view, w.app.selected), (View::Timeline, picked), "the keys are the dialog's");
        w.key(egui::Key::Escape);
        assert!(!w.app.hunt_open, "Escape closes the dialog");
        assert_eq!((w.app.clauses.len(), w.app.selected), (1, picked), "and nothing under it: the filter and the row stay");
        // with no dialog, Escape lets the row go, then the filters
        w.key(egui::Key::Escape);
        assert_eq!((w.app.clauses.len(), w.app.selected), (1, None));
        w.key(egui::Key::Escape);
        assert!(w.app.clauses.is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn n_walks_the_flagged_rows_that_are_shown_both_ways() {
        let d = dir("flagged");
        let mut body = String::from(HEADER);
        for i in 0..40 {
            let hunt = if i % 7 == 2 { "\"candidate\",40,\"rule X\"" } else { ",," };
            body.push_str(&format!("\n\"2026-11-03T09:{:02}:00.000000Z\",\"{}\",\"evtx:4688\",4688,\"live\",\"\",\"\",\"C:\\p.exe\",\"\",\"u\",\"\",{},\"p {}\",\"Security.evtx\",{},,", i, if i % 2 == 0 { "WS" } else { "DC" }, 100 + i, i, hunt));
        }
        std::fs::write(d.join("t.csv"), body + "\n").unwrap();
        let mut w = Win::open(StartOptions { timelines: vec![d.join("t.csv")], ..Default::default() });
        w.settle();
        assert_eq!(w.app.t.flagged, [2, 9, 16, 23, 30, 37]);
        w.key(egui::Key::N);
        assert_eq!(w.app.selected, Some(2));
        w.key(egui::Key::N);
        assert_eq!(w.app.selected, Some(9));
        w.key_with(egui::Key::N, egui::Modifiers::SHIFT);
        assert_eq!(w.app.selected, Some(2));
        w.key_with(egui::Key::N, egui::Modifiers::SHIFT);
        assert_eq!(w.app.selected, Some(2), "none before the first");
        // from a row that is not flagged: the next after it, the one before it
        w.app.do_action(Action::Select(20), None);
        w.key(egui::Key::N);
        assert_eq!(w.app.selected, Some(23));
        w.app.do_action(Action::Select(20), None);
        w.key_with(egui::Key::N, egui::Modifiers::SHIFT);
        assert_eq!(w.app.selected, Some(16));
        // only the ones shown: on host WS the flagged rows are the even ones
        let ws = w.app.t.hosts.iter().position(|h| h.name == "WS").unwrap();
        w.app.do_action(Action::Host(Some(ws)), None);
        w.settle();
        w.app.selected = None;
        w.key(egui::Key::N);
        assert_eq!(w.app.selected, Some(2));
        w.key(egui::Key::N);
        assert_eq!(w.app.selected, Some(16));
        w.key(egui::Key::N);
        w.key(egui::Key::N);
        assert_eq!(w.app.selected, Some(30), "no flagged row after the last: it stays");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn a_mark_on_a_second_timeline_during_a_run_goes_into_its_file_at_once() {
        let d = dir("second");
        let first = timeline(&d, "acme.csv", 10, "\n");
        let second = timeline(&d, "other.csv", 10, "\n");
        let mut case = Case::new(&d.join("acme.caarea"));
        case.evidence.push(case::Evidence::new("/ev/a.E01", false));
        case.save().unwrap();
        let mut w = Win::open(StartOptions { case: Some(d.join("acme.caarea")), ..Default::default() });
        w.settle();
        w.app.do_action(Action::Take(vec![second.clone()]), None);
        w.until("the second timeline", |a| a.t.files.len() == 2 && a.loading.is_none() && a.settled());
        assert_eq!(w.app.case_file(), Some(0));
        let before = (std::fs::read_to_string(&first).unwrap(), std::fs::read_to_string(&second).unwrap());
        // a run goes on (a process that only waits stands for it)
        w.app.run = Some(runner::Run::start_exe(Path::new("/bin/sleep"), &["20".to_string()], || {}).unwrap());
        assert_eq!(w.app.run_writes(), Some(0));
        // a mark on a row of the timeline the run writes waits for the run
        w.app.do_action(Action::Verdict(3, "malicious"), None);
        assert!(w.app.marks_wait && w.app.saving.is_empty());
        assert_eq!(w.app.run_marks.len(), 1);
        // a mark on a row of the other timeline is written now: the run does not touch that file
        w.app.do_action(Action::Verdict(14, "benign"), None);
        w.written();
        assert_eq!(std::fs::read_to_string(&first).unwrap(), before.0, "the run's timeline is not written under it");
        let after = std::fs::read_to_string(&second).unwrap();
        assert!(after != before.1 && after.lines().nth(5).unwrap().ends_with(",\"benign\","), "{:?}", after.lines().nth(5));
        assert_eq!(w.app.run_marks.len(), 1, "and it is not among the marks the run carries over");
        assert!(w.app.unsaved.is_empty());
        // the run is stopped: the mark that waited is written too
        w.app.do_action(Action::StopRun, None);
        w.until("the run ended", |a| a.run.is_none());
        w.written();
        assert!(std::fs::read_to_string(&first).unwrap().lines().nth(4).unwrap().ends_with(",\"malicious\","));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_timeline_that_does_not_fit_in_memory_is_not_read_and_says_what_it_would_take() {
        assert_eq!(fits_in_memory(1 << 30, None, 0), Ok(()), "a system that does not tell is not asked");
        assert_eq!(fits_in_memory(1 << 30, Some(8 << 30), 0), Ok(()));
        let e = fits_in_memory(4 << 30, Some(2 << 30), 0).unwrap_err();
        assert!(e.starts_with("[E-LOAD-01]") && e.contains("4.0 GB") && e.contains("8.0 GB") && e.contains("2.0 GB are free"), "{e}");
        assert_eq!(shot_size("1280x720"), Ok((1280.0, 720.0)));
        assert_eq!(shot_size("1920X1080"), Ok((1920.0, 1080.0)));
        for bad in ["1280", "axb", "100x100", "9000x9000", "1280x720x2", ""] {
            assert!(shot_size(bad).unwrap_err().contains("WIDTHxHEIGHT"), "{bad}");
        }
    }

    #[test]
    fn the_picture_is_drawn_at_the_size_asked_for() {
        let d = dir("size");
        let csv = timeline(&d, "t.csv", 40, "\n");
        let png = d.join("small.png");
        picture(StartOptions { timelines: vec![csv.clone()], shot: Some(png.clone()), shot_after: Some(0.2), shot_size: Some((1280.0, 720.0)), on_cpu: true, ..Default::default() }).unwrap();
        assert_eq!(image::image_dimensions(&png).unwrap(), (1280, 720));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_frame_over_a_very_large_table_costs_what_one_over_a_small_table_costs() {
        let d = dir("cost");
        let small = timeline(&d, "small.csv", 400, "\n");
        let large = timeline(&d, "large.csv", 250_000, "\n");
        // the quickest of some frames with nothing going on, in milliseconds, view by view
        let cost = |csv: &PathBuf, view: &str| {
            let mut w = Win::open(StartOptions { timelines: vec![csv.clone()], view: Some(view.to_string()), ..Default::default() });
            w.until("the rows", |a| a.loading.is_none() && a.settled() && !a.t.rows.is_empty());
            w.app.do_action(Action::Select(33), None);
            for _ in 0..6 {
                w.frame();
            }
            let mut best = f64::MAX;
            for _ in 0..40 {
                let began = std::time::Instant::now();
                w.frame();
                best = best.min(began.elapsed().as_secs_f64() * 1000.0);
            }
            best
        };
        for view in ["timeline", "processes", "hunt"] {
            let (few, many) = (cost(&small, view), cost(&large, view));
            eprintln!("frame cost, {view}: {few:.2} ms over 400 rows, {many:.2} ms over 250,000");
            // six hundred times the rows: a frame that went over them would cost hundreds of
            // times more. The same, give or take what a busy machine adds.
            assert!(many < few * 3.0 + 4.0, "{view}: {few:.2} ms over 400 rows, {many:.2} ms over 250,000");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_whole_session_leaves_the_timeline_and_at_most_one_file() {
        let names = |d: &Path| {
            let mut v: Vec<String> = std::fs::read_dir(d).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().to_string()).collect();
            v.sort();
            v
        };
        // a timeline alone: opened, narrowed, a row marked, a note typed, closed
        let d = dir("session");
        let csv = timeline(&d, "WS01.csv", 30, "\n");
        let mut w = Win::open(StartOptions { timelines: vec![csv.clone()], ..Default::default() });
        w.settle();
        w.app.do_action(Action::Clause(Clause::new(Some("process"), "whoami", false)), None);
        w.settle();
        w.key(egui::Key::Num2);
        w.key(egui::Key::Num3);
        w.key(egui::Key::Num1);
        w.app.do_action(Action::Select(3), None);
        w.app.do_action(Action::Verdict(3, "malicious"), None);
        w.written();
        w.app.note = "typed and not left".into();
        for _ in 0..60 {
            w.frame();
        }
        drop(w);
        assert_eq!(names(&d), ["WS01.csv"], "a timeline with no case: its marks are cells of the CSV, nothing else is made");
        assert!(std::fs::read_to_string(&csv).unwrap().contains("\"malicious\",\"typed and not left\""));

        // the timeline of a case: the same session leaves the CSV and the one file
        let d2 = dir("session_case");
        let csv = timeline(&d2, "acme.csv", 30, "\n");
        let mut case = Case::new(&d2.join("acme.caarea"));
        case.evidence.push(case::Evidence::new("/ev/a.E01", false));
        case.save().unwrap();
        keep_procs(&csv, &format!("row,parent_row,parent_state,ppid,exit,session\n{}", (0..30).map(|i| format!("{},,unknown,0,,0x1a\n", i)).collect::<String>()));
        let mut w = Win::open(StartOptions { timelines: vec![csv.clone()], ..Default::default() });
        w.settle();
        assert!(w.app.case.is_some(), "the timeline of a case opens the case");
        w.app.do_action(Action::Clause(Clause::new(Some("process"), "whoami", false)), None);
        w.settle();
        w.key(egui::Key::Num2);
        w.app.do_action(Action::Select(3), None);
        w.app.do_action(Action::Verdict(3, "malicious"), None);
        w.written();
        // (how the window is left is kept a moment after it changes)
        w.step = 0.5;
        for _ in 0..12 {
            w.frame();
        }
        drop(w);
        assert_eq!(names(&d2), ["acme.caarea", "acme.csv"], "the CSV and the one file");
        let kept: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(d2.join("acme.caarea")).unwrap()).unwrap();
        assert_eq!(kept["window"]["view"], "processes");
        assert_eq!(kept["window"]["filters"], serde_json::json!(["contains=process:whoami"]));
        assert_eq!(kept["procs"]["count"], 30);
        assert_eq!(kept["evidence"][0]["path"], "/ev/a.E01");

        // inside a case of agentc00pr: next to the timeline exactly the CSV, and caarea's
        // part in the one file of the case, the process table in its cache
        let d3 = dir("session_agent");
        std::fs::write(d3.join("case.json"), r#"{"name": "acme"}"#).unwrap();
        std::fs::write(d3.join("case.agentc00pr"), r#"{"agentc00pr_file": 2, "timelines": {"processed/WS01/masstin/logons.csv": {"masstin": {"views": [1]}}}}"#).unwrap();
        let host = d3.join("processed").join("WS01").join("caarea");
        std::fs::create_dir_all(&host).unwrap();
        let csv = timeline(&host, "acme.csv", 30, "\n");
        let mut case = Case::new(&host.join("acme.caarea"));
        case.evidence.push(case::Evidence::new("/ev/a.E01", false));
        case.save().unwrap();
        keep_procs(&csv, &format!("row,parent_row,parent_state,ppid,exit,session\n{}", (0..30).map(|i| format!("{},,unknown,0,,0x1a\n", i)).collect::<String>()));
        let mut w = Win::open(StartOptions { timelines: vec![csv.clone()], ..Default::default() });
        w.settle();
        assert_eq!(w.app.t.rows.len(), 30);
        assert!(w.app.case.as_ref().is_some_and(|c| c.home.is_some()), "the case of the timeline, from the file of the agentc00pr case");
        w.app.do_action(Action::Clause(Clause::new(Some("process"), "whoami", false)), None);
        w.settle();
        w.key(egui::Key::Num3);
        w.app.do_action(Action::Select(3), None);
        w.app.do_action(Action::Verdict(3, "malicious"), None);
        w.written();
        w.step = 0.5;
        for _ in 0..12 {
            w.frame();
        }
        drop(w);
        assert_eq!(names(&host), ["acme.csv"], "next to the timeline: exactly the CSV");
        assert_eq!(names(&d3), ["cache", "case.agentc00pr", "case.json", "processed"]);
        assert_eq!(std::fs::read_to_string(d3.join("case.json")).unwrap(), r#"{"name": "acme"}"#, "case.json is never written");
        let kept: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(d3.join("case.agentc00pr")).unwrap()).unwrap();
        let ours = &kept["timelines"]["processed/WS01/caarea/acme.csv"]["caarea"];
        assert_eq!(ours["window"]["view"], "hunt");
        assert_eq!(ours["window"]["filters"], serde_json::json!(["contains=process:whoami"]));
        assert!(ours.get("procs").is_none(), "the process table is not in the file of the case");
        let cached: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(d3.join("cache").join("caarea").join("processed").join("WS01").join("caarea").join("acme.csv.json")).unwrap()).unwrap();
        assert_eq!(cached["procs"]["count"], 30);
        assert!(std::fs::metadata(d3.join("case.agentc00pr")).unwrap().len() < 2000, "what is remembered is small");
        assert_eq!(ours["evidence"][0]["path"], "/ev/a.E01");
        assert_eq!(kept["timelines"]["processed/WS01/masstin/logons.csv"], serde_json::json!({"masstin": {"views": [1]}}));
        // a timeline alone inside a case (no case of caarea's): the CSV, and nothing made for it
        let bare = timeline(&host, "bare.csv", 12, "\n");
        let mut w = Win::open(StartOptions { timelines: vec![bare.clone()], ..Default::default() });
        w.settle();
        w.step = 0.5;
        for _ in 0..12 {
            w.frame();
        }
        let before = std::fs::read_to_string(d3.join("case.agentc00pr")).unwrap();
        w.app.do_action(Action::Clause(Clause::new(Some("process"), "whoami", false)), None);
        w.settle();
        w.key(egui::Key::Num2);
        for _ in 0..12 {
            w.frame();
        }
        drop(w);
        assert_eq!(names(&host), ["acme.csv", "bare.csv"], "next to it: the CSV alone");
        // how the window was left is kept with the rest of what caarea keeps of it, in the
        // file of the case, and the rest of the file stays as it was
        let kept: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(d3.join("case.agentc00pr")).unwrap()).unwrap();
        let theirs = &kept["timelines"]["processed/WS01/caarea/bare.csv"]["caarea"]["window"];
        assert_eq!(theirs["view"], "processes", "{kept}");
        assert_eq!(theirs["filters"], serde_json::json!(["contains=process:whoami"]));
        assert_eq!(kept["timelines"]["processed/WS01/masstin/logons.csv"], serde_json::json!({"masstin": {"views": [1]}}));
        assert!(!before.contains("bare.csv"), "opening it and looking wrote nothing: {before}");
        // and it opens as it was left
        let mut w = Win::open(StartOptions { timelines: vec![bare.clone()], ..Default::default() });
        w.settle();
        assert_eq!(w.app.view, View::Processes);
        assert_eq!(w.app.clauses.iter().map(|c| c.spec()).collect::<Vec<_>>(), ["contains=process:whoami"]);
        drop(w);
        // what is asked on the command line wins over what was kept
        let mut w = Win::open(StartOptions { timelines: vec![bare], view: Some("hunt".into()), ..Default::default() });
        w.settle();
        assert_eq!(w.app.view, View::Hunt);
        drop(w);
        for d in [d, d2, d3] {
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    #[test]
    fn a_process_table_of_another_run_is_said_in_the_window_with_its_code() {
        let d = dir("stale_said");
        // the table kept is of a run that wrote two rows; the timeline has twelve now
        let csv = timeline(&d, "t.csv", 2, "\n");
        keep_procs(&csv, "row,parent_row,parent_state,ppid,exit\n0,,unknown,0,\n1,0,found,100,\n");
        let csv = timeline(&d, "t.csv", 12, "\n");
        let mut w = Win::open(StartOptions { timelines: vec![csv.clone()], view: Some("processes".into()), ..Default::default() });
        w.settle();
        let (said, _, bad) = w.app.message.clone().unwrap();
        assert!(said.starts_with("[W-STATE-06]") && bad, "{said}");
        assert!(w.app.t.hosts.iter().all(|h| h.guessed), "the tree is guessed from names");
        assert!(crate::state::get(&csv, "procs").is_some(), "the table of the other run is left where it is");
        let _ = std::fs::remove_dir_all(&d);
    }
    /// A synthetic timeline of `n` rows as a run writes one: eight hosts, a third of the
    /// rows process starts, the rest registry and file traces, two hundred programs, command
    /// lines that mostly differ, a row in three hundred flagged by the hunt.
    #[cfg(unix)]
    fn large_timeline(path: &Path, n: usize) {
        use std::io::Write;
        let mut w = std::io::BufWriter::with_capacity(1 << 20, std::fs::File::create(path).unwrap());
        writeln!(w, "{}", HEADER).unwrap();
        let mut seed = 0x2545_F491_4F6C_DD1Du64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let artifacts = ["evtx:4688", "evtx:4688", "evtx:sysmon:1", "registry:bam", "registry:userassist", "prefetch", "amcache", "srum:app", "ntfs:usn", "evtx:4104"];
        let folders = ["C:\\Windows\\System32", "C:\\Program Files\\Vendor\\App", "C:\\Users\\alice\\AppData\\Local\\Temp", "C:\\ProgramData\\Tools", "C:\\Windows\\SysWOW64"];
        let start = 1_762_000_000u64;
        for i in 0..n {
            let r = next();
            let secs = start + (i as u64 * 86_400 * 30) / n as u64;
            let t = chrono::DateTime::from_timestamp(secs as i64, ((r >> 40) % 1_000_000) as u32 * 1000).unwrap().format("%Y-%m-%dT%H:%M:%S%.6fZ");
            let host = format!("WS{:02}", r % 8 + 1);
            let artifact = artifacts[(r >> 8) as usize % artifacts.len()];
            let exe = format!("{}\\prog{:03}.exe", folders[(r >> 16) as usize % folders.len()], (r >> 24) % 200);
            let parent = format!("{}\\prog{:03}.exe", folders[(r >> 30) as usize % folders.len()], (r >> 36) % 200);
            let hunt = if r % 300 == 7 { "\"candidate\",35,\"rule PATH-SCRATCH: a program run from a scratch folder\"" } else { ",," };
            writeln!(w, "\"{}\",\"{}\",\"{}\",4688,\"live\",\"\",\"\",\"{}\",\"{}\",\"EXAMPLE\\user{}\",\"\",{},\"{} --job {} --out C:\\work\\run{}.log\",\"Security.evtx\",{},,", t, host, artifact, exe, parent, (r >> 44) % 40, 400 + (r >> 50) % 9000, exe, r % 100_000, i % 5000, hunt).unwrap();
        }
        w.flush().unwrap();
    }

    #[cfg(unix)]
    fn peak_memory_mb() -> f64 {
        let mut u: libc::rusage = unsafe { std::mem::zeroed() };
        unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut u) };
        // (bytes on macOS, kilobytes on Linux)
        if cfg!(target_os = "macos") { u.ru_maxrss as f64 / 1048576.0 } else { u.ru_maxrss as f64 / 1024.0 }
    }

    /// The numbers of a large timeline, printed: time to the first frame with its rows, time
    /// to narrow them three ways, what a frame costs, the memory at its peak. Not run with
    /// the others: `CAAREA_MEASURE_ROWS=2000000 cargo test --release --lib measure_a_large -- --ignored --nocapture`.
    #[cfg(unix)]
    #[test]
    #[ignore]
    fn measure_a_large_timeline() {
        let n: usize = std::env::var("CAAREA_MEASURE_ROWS").ok().and_then(|v| v.parse().ok()).unwrap_or(2_000_000);
        let d = dir("measure");
        let csv = d.join("big.csv");
        large_timeline(&csv, n);
        let size = std::fs::metadata(&csv).unwrap().len();
        eprintln!("MEASURE rows {} · file {:.0} MB", n, size as f64 / 1048576.0);
        let ms = |since: std::time::Instant| since.elapsed().as_secs_f64() * 1000.0;
        let began = std::time::Instant::now();
        let mut w = Win::open(StartOptions { timelines: vec![csv.clone()], ..Default::default() });
        w.until("the rows", |a| a.loading.is_none() && a.settled() && !a.t.rows.is_empty());
        w.frame();
        eprintln!("MEASURE first frame with the rows shown: {:.0} ms · peak memory {:.0} MB", ms(began), peak_memory_mb());
        let frame = |w: &mut Win| {
            let mut best = f64::MAX;
            for _ in 0..60 {
                let began = std::time::Instant::now();
                w.frame();
                best = best.min(ms(began));
            }
            best
        };
        eprintln!("MEASURE a frame of the timeline: {:.2} ms", frame(&mut w));
        let narrow = |w: &mut Win, what: &str| {
            let began = std::time::Instant::now();
            w.app.refilter();
            w.until("the rows narrowed", |a| a.settled());
            eprintln!("MEASURE narrowed by {}: {:.0} ms · {} rows shown", what, ms(began), w.app.shown.len());
        };
        w.app.clauses = vec![Clause::new(Some("command"), "run42.log", false)];
        narrow(&mut w, "a filter on the command column");
        w.app.clauses.clear();
        w.app.search = "prog117.exe".into();
        narrow(&mut w, "Find over every column");
        w.app.search.clear();
        w.app.flagged_only = true;
        narrow(&mut w, "Only flagged");
        w.app.flagged_only = false;
        narrow(&mut w, "nothing (every row again)");
        w.app.do_action(Action::View(View::Processes), None);
        w.frame();
        eprintln!("MEASURE a frame of the processes: {:.2} ms", frame(&mut w));
        eprintln!("MEASURE peak memory at the end: {:.0} MB", peak_memory_mb());
        drop(w);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The process table of a large timeline in the one file: how large the file is, how
    /// long it takes to write and to read back. `cargo test --release --lib
    /// measure_the_process_table -- --ignored --nocapture`.
    #[cfg(unix)]
    #[test]
    #[ignore]
    fn measure_the_process_table_of_a_large_timeline() {
        use crate::state;
        let n: usize = std::env::var("CAAREA_MEASURE_ROWS").ok().and_then(|v| v.parse().ok()).unwrap_or(2_000_000);
        let d = dir("measure_table");
        let csv = d.join("big.csv");
        large_timeline(&csv, n);
        let ms = |since: std::time::Instant| since.elapsed().as_secs_f64() * 1000.0;
        let began = std::time::Instant::now();
        let print = state::Print::of_file(&csv).unwrap();
        eprintln!("MEASURE the mark of the timeline content ({} rows): {:.0} ms", print.rows, ms(began));
        // a line for each row that starts a process, as --process-tree writes them
        let (t, _) = Timeline::load(&[csv.clone()]);
        let mut lines = Vec::new();
        let mut last: Option<usize> = None;
        for (i, r) in t.rows.iter().enumerate() {
            if crate::hunt::tree::is_process_start(&r.artifact) {
                let exit = if i % 10 < 7 { format!("{}", &r.ts) } else { String::new() };
                lines.push(match last {
                    Some(p) if i % 4 != 0 => format!("{},{},found,{},{},0x{:x}", i, p, 400 + i % 9000, exit, 0x1a000 + i % 60),
                    _ => format!("{},,unknown,{},{},0x{:x}", i, 400 + i % 9000, exit, 0x1a000 + i % 60),
                });
                last = Some(i);
            }
        }
        drop(t);
        let plain: usize = lines.iter().map(|l| l.len() + 1).sum();
        let began = std::time::Instant::now();
        let record = state::table_record(&print, &csv, crate::hunt::tree::PROCESS_TABLE_HEADER, &lines).unwrap();
        let packed = ms(began);
        let began = std::time::Instant::now();
        state::set(&csv, "procs", record).unwrap();
        let file = std::fs::metadata(d.join("big.caarea")).unwrap().len();
        eprintln!("MEASURE process table: {} processes · {:.1} MB as CSV · {:.1} MB in the one file · packed in {:.0} ms, written in {:.0} ms", lines.len(), plain as f64 / 1048576.0, file as f64 / 1048576.0, packed, ms(began));
        let began = std::time::Instant::now();
        let object = state::read_all(&csv).unwrap().unwrap();
        let text = state::table_for(&object, "procs", &print).unwrap().unwrap();
        eprintln!("MEASURE process table read back and unpacked: {:.0} ms ({} lines)", ms(began), text.lines().count() - 1);
        // the window state written beside it: what a save of the case costs with the table there
        let began = std::time::Instant::now();
        state::set(&csv, "window", serde_json::json!({"view": "processes", "host": "WS01", "filters": []})).unwrap();
        eprintln!("MEASURE another key written into the same file: {:.0} ms", ms(began));
        // and the whole timeline opened with it
        let began = std::time::Instant::now();
        let (t, errors) = Timeline::load(&[csv.clone()]);
        assert!(errors.is_empty() && t.notes.is_empty(), "{:?} {:?}", errors, t.notes);
        assert!(!t.hosts[0].guessed);
        eprintln!("MEASURE timeline read with its process table: {:.0} ms · peak memory {:.0} MB", ms(began), peak_memory_mb());
        // the same timeline inside a case of agentc00pr: what goes into the one file of the
        // case, and what into its cache
        let case = d.join("case");
        let host = case.join("processed").join("WS01").join("caarea");
        std::fs::create_dir_all(&host).unwrap();
        std::fs::write(case.join("case.json"), "{}").unwrap();
        let inside = host.join("big.csv");
        std::fs::hard_link(&csv, &inside).unwrap();
        let record = state::table_record(&print, &inside, crate::hunt::tree::PROCESS_TABLE_HEADER, &lines).unwrap();
        let began = std::time::Instant::now();
        state::set(&inside, "procs", record).unwrap();
        let wrote = ms(began);
        let mut c = Case::new(&host.join("big.caarea"));
        c.evidence.push(case::Evidence::new("/ev/WS01.E01", false));
        c.other.insert("window".into(), serde_json::json!({"view": "processes", "host": "WS01", "filters": ["contains=command:-enc", "not-contains=host:SRV01"]}));
        c.save().unwrap();
        let began = std::time::Instant::now();
        state::set(&inside, "window", serde_json::json!({"view": "timeline", "host": "WS01", "filters": []})).unwrap();
        let key = ms(began);
        let whole = std::fs::metadata(case.join("case.agentc00pr")).unwrap().len();
        let object = serde_json::to_string_pretty(&serde_json::Value::Object(state::read_at(&state::home_of(&inside)).unwrap().unwrap())).unwrap().len();
        let cache = std::fs::metadata(state::cache_path(&inside).unwrap()).unwrap().len();
        eprintln!("MEASURE inside a case: caarea's object in case.agentc00pr {} bytes (the file {} bytes) · the cache file {:.1} MB · table written in {:.0} ms · a key written into the case file in {:.1} ms", object, whole, cache as f64 / 1048576.0, wrote, key);
        let began = std::time::Instant::now();
        let object = state::read_all(&inside).unwrap().unwrap();
        let text = state::table_for(&object, "procs", &print).unwrap().unwrap();
        eprintln!("MEASURE inside a case: process table read from the cache and unpacked: {:.0} ms ({} lines)", ms(began), text.lines().count() - 1);
        // CAAREA_MEASURE_KEEP=1 leaves the files, to time the command itself on them
        if std::env::var_os("CAAREA_MEASURE_KEEP").is_some() {
            eprintln!("MEASURE kept: {}", csv.display());
            return;
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_session_on_a_case_with_parts_this_caarea_does_not_read_says_them_once_and_leaves_them_as_found() {
        let d = dir("unread_session");
        let csv = timeline(&d, "acme.csv", 30, "\n");
        let later = serde_json::json!({
            "caarea_case": 1, "name": "acme", "created": "2026-11-01T00:00:00Z", "timeline": "acme.csv",
            "settings": {"modules": "cloud", "threads": "many", "hunt": true, "pace": 2},
            "evidence": [{"path": "/ev/a.E01", "is_dir": "no", "status": "read"}],
            "last_run": null,
            "window": {"view": "galaxy", "host": "DC", "filters": ["contains=process:whoami", 7, "glob=*.exe"], "pinned": true}
        });
        let file = d.join("acme.caarea");
        std::fs::write(&file, serde_json::to_string_pretty(&later).unwrap()).unwrap();
        let mut w = Win::open(StartOptions { timelines: vec![csv.clone()], ..Default::default() });
        w.settle();
        // the case opens, with what it does read: the host and the filter kept; the view it
        // has no name for opens as the timeline
        assert!(w.app.case.is_some(), "one value of another type does not keep the case from opening");
        assert_eq!(w.app.view, View::Timeline);
        assert_eq!(w.app.clauses.iter().map(|c| c.spec()).collect::<Vec<_>>(), ["contains=process:whoami"]);
        assert_eq!(w.app.host.map(|h| w.app.t.hosts[h].name.clone()).as_deref(), Some("DC"));
        assert_eq!((w.app.settings.modules.as_str(), w.app.settings.threads, w.app.settings.hunt), ("all", 0, true));
        let (said, _, bad) = w.app.message.clone().expect("the parts not read are said");
        assert!(bad && said.starts_with("[W-STATE-11]") && said.contains("5 more part(s)") && said.contains("caarea --state"), "{said}");
        assert!(w.app.unread_said.is_none(), "said once");
        // a session: another view, another filter, a mark; the window is left and closed
        w.app.do_action(Action::Clause(Clause::new(Some("command"), "/all", false)), None);
        w.settle();
        w.key(egui::Key::Num2);
        w.app.do_action(Action::Select(3), None);
        w.app.do_action(Action::Verdict(3, "malicious"), None);
        w.written();
        w.step = 0.5;
        for _ in 0..12 {
            w.frame();
        }
        drop(w);
        crate::state::flush();
        let kept: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
        // what this caarea reads is written; what it does not is as it was found
        let mut want = later.clone();
        want["window"] = serde_json::json!({"view": "galaxy", "host": "DC", "filters": ["contains=process:whoami", "contains=command:/all", 7, "glob=*.exe"], "pinned": true});
        assert_eq!(kept["window"], want["window"], "the view of a later caarea is not replaced by this window's, its filters stay, so does the key this one does not know");
        for k in ["modules", "threads", "hunt", "pace"] {
            assert_eq!(kept["settings"][k], later["settings"][k], "{k}: \"modules\": \"cloud\" and \"threads\": \"many\" are never replaced by the defaults");
        }
        for k in ["caarea_case", "name", "created", "timeline", "evidence", "last_run"] {
            assert_eq!(kept[k], later[k], "{k}");
        }
        let mut left: Vec<String> = std::fs::read_dir(&d).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().to_string()).collect();
        left.sort();
        assert_eq!(left, ["acme.caarea", "acme.csv"]);
        // opened again: the same parts, as they were
        let again = Case::load(&file).unwrap();
        assert_eq!(again.unread().len(), 6);
        let _ = std::fs::remove_dir_all(&d);
    }
}
