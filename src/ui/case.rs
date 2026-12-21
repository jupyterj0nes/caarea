//! The case: what it is made of (its evidence, how it is read) and how the window was left.
//! It is caarea's object in the one file of its timeline (`crate::state`): `<name>.caarea`
//! next to `<name>.csv`, or, for a timeline inside a case of agentc00pr, its object in the
//! `case.agentc00pr` of that case (and nothing next to the timeline). JSON, written through a temporary file. The timeline is in the nineteen
//! columns every tool of the family opens. A key caarea does not know (another tool's, a
//! later version's) is kept as it is, at the top of the object, inside its settings and
//! inside each piece of evidence. Another program (a run, agentc00pr, a second window) may
//! write the file while it is open here: a save reads it again and changes only what this
//! window changed. The tables a run keeps there (`procs`, `hunt`) are large and are the
//! run's: the case does not hold them in memory and writes them back as it finds them.

use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};

use crate::state;

pub const EXTENSION: &str = state::EXT;
/// The keys of the object that are a run's and large: never held by the case.
const TABLES: [&str; 2] = ["procs", "hunt"];
pub const FORMAT: u64 = 1;

/// How the evidence of a case is read.
#[derive(Debug, Clone, PartialEq)]
pub struct Settings {
    /// Scan the raw bytes of images for what no file system points to (`--carve`).
    pub carve: bool,
    /// Run the process hunt (`--hunt`).
    pub hunt: bool,
    /// `all`, `evtx`, `registry`, `windows`, `linux` (`-m`).
    pub modules: String,
    /// Keep the rows from / up to these moments (`--start-time`, `--end-time`); empty: all.
    pub start: String,
    pub end: String,
    /// The time zone of Linux logs that carry none (`--tz`); empty: found in the evidence.
    pub tz: String,
    /// Worker threads (`--threads`); 0: every core.
    pub threads: usize,
    /// Yield the CPU to the rest of the machine (`--priority low`): on unless turned off, the
    /// analyst is at this desktop while the run goes.
    pub low_priority: bool,
    /// The hunt reports from / up to these moments (`--hunt-from`, `--hunt-to`); empty: all.
    pub hunt_from: String,
    pub hunt_to: String,
    /// Follow the links that lead out of a folder given (`--follow-links`): a case folder
    /// made of links to folders elsewhere. Off unless asked.
    pub follow_links: bool,
    /// The settings caarea does not know: written back as they were read.
    pub other: Map<String, Value>,
}

impl Default for Settings {
    fn default() -> Self {
        Settings { carve: false, hunt: true, modules: "all".to_string(), start: String::new(), end: String::new(), tz: String::new(), threads: 0, low_priority: true, hunt_from: String::new(), hunt_to: String::new(), follow_links: false, other: Map::new() }
    }
}

const SETTINGS_KEYS: [&str; 11] = ["carve", "hunt", "modules", "start", "end", "tz", "threads", "low_priority", "hunt_from", "hunt_to", "follow_links"];
const EVIDENCE_KEYS: [&str; 3] = ["path", "is_dir", "status"];

/// The keys of an object that are not among `known`.
fn unknown(v: &Value, known: &[&str]) -> Map<String, Value> {
    v.as_object().into_iter().flatten().filter(|(k, _)| !known.contains(&k.as_str())).map(|(k, v)| (k.clone(), v.clone())).collect()
}

impl Settings {
    fn json(&self) -> Value {
        let mut v = json!({"carve": self.carve, "hunt": self.hunt, "modules": self.modules, "start": self.start, "end": self.end, "tz": self.tz, "threads": self.threads, "low_priority": self.low_priority, "hunt_from": self.hunt_from, "hunt_to": self.hunt_to});
        // written only when it is on: a case of before reads the same
        if self.follow_links {
            v["follow_links"] = json!(true);
        }
        if let Some(m) = v.as_object_mut() {
            m.extend(self.other.iter().filter(|(k, _)| !SETTINGS_KEYS.contains(&k.as_str())).map(|(k, v)| (k.clone(), v.clone())));
        }
        v
    }

    fn of(v: &Value) -> Settings {
        let d = Settings::default();
        let s = |k: &str, d: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or(d).to_string();
        Settings {
            carve: v.get("carve").and_then(|x| x.as_bool()).unwrap_or(d.carve),
            hunt: v.get("hunt").and_then(|x| x.as_bool()).unwrap_or(d.hunt),
            modules: s("modules", &d.modules),
            start: s("start", ""),
            end: s("end", ""),
            tz: s("tz", ""),
            threads: v.get("threads").and_then(|x| x.as_u64()).unwrap_or(0) as usize,
            low_priority: v.get("low_priority").and_then(|x| x.as_bool()).unwrap_or(true),
            hunt_from: s("hunt_from", ""),
            hunt_to: s("hunt_to", ""),
            follow_links: v.get("follow_links").and_then(|x| x.as_bool()).unwrap_or(false),
            other: unknown(v, &SETTINGS_KEYS),
        }
    }

    /// The options of a run, as the command line takes them.
    pub fn flags(&self) -> Vec<String> {
        let mut a: Vec<String> = Vec::new();
        let mut put = |flag: &str, value: &str| {
            if !value.trim().is_empty() {
                a.push(flag.to_string());
                a.push(value.trim().to_string());
            }
        };
        if self.modules != "all" {
            put("-m", &self.modules);
        }
        put("--start-time", &self.start);
        put("--end-time", &self.end);
        put("--tz", &self.tz);
        if self.threads > 0 {
            put("--threads", &self.threads.to_string());
        }
        if self.low_priority {
            put("--priority", "low");
        }
        if self.follow_links {
            a.push("--follow-links".to_string());
        }
        if self.carve {
            a.push("--carve".to_string());
        }
        if self.hunt {
            a.push("--hunt".to_string());
            for (flag, value) in [("--hunt-from", &self.hunt_from), ("--hunt-to", &self.hunt_to)] {
                if !value.trim().is_empty() {
                    a.push(flag.to_string());
                    a.push(value.trim().to_string());
                }
            }
        }
        a
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Evidence {
    pub path: String,
    pub is_dir: bool,
    /// `new` until a run has read it, then `read`.
    pub status: String,
    /// What else its entry holds in the file: written back as it was read.
    pub other: Map<String, Value>,
}

impl Evidence {
    /// A piece of evidence no run has read yet.
    pub fn new(path: impl Into<String>, is_dir: bool) -> Evidence {
        Evidence { path: path.into(), is_dir, status: "new".to_string(), other: Map::new() }
    }

    fn json(&self) -> Value {
        let mut v = json!({"path": self.path, "is_dir": self.is_dir, "status": self.status});
        if let Some(m) = v.as_object_mut() {
            m.extend(self.other.iter().filter(|(k, _)| !EVIDENCE_KEYS.contains(&k.as_str())).map(|(k, v)| (k.clone(), v.clone())));
        }
        v
    }
}

#[derive(Debug, Clone)]
pub struct Case {
    /// Where the case file is.
    pub file: PathBuf,
    pub name: String,
    pub created: String,
    /// The timeline, relative to the folder of the case file.
    pub timeline: String,
    pub settings: Settings,
    pub evidence: Vec<Evidence>,
    /// What the last run said of itself.
    pub last_run: Value,
    /// Every other key of the file: the window's (`window`, `agentc00pr`) and anybody else's.
    pub other: Map<String, Value>,
    /// Entries of the evidence list that are not evidence as caarea knows it (no path), each
    /// with its place in the list: written back where they were.
    strangers: Vec<(usize, Value)>,
    /// The file as it was when it was read or last written; null for a case not written yet.
    on_disk: Value,
    /// Where it is kept when that is the file of a case of agentc00pr (`case.agentc00pr`,
    /// under its timeline): `file` is then only the name it would have next to the
    /// timeline, and no such file is made.
    pub home: Option<state::Home>,
    /// The place the last save wrote to, once one has: the saves of the window after it
    /// go there through the one writer thread, without the window waiting.
    place: Option<state::Home>,
    /// The snapshot of the writer thread last taken in (its address), so that it is taken
    /// in once.
    seen: usize,
    /// The parts of the file this caarea does not read (`state::unread`: a value of
    /// another type, a word a later caarea added), each with where it goes back: the field
    /// they would fill has its default, and every writing puts them back as found.
    aside: Vec<(Aside, Value)>,
    /// The same parts, for a message (`W-STATE-11`), those of `window` and `agentc00pr` too.
    unread: Vec<state::Unread>,
}

/// Where a part that was not read goes back when the case is written.
#[derive(Debug, Clone, PartialEq)]
enum Aside {
    /// a key of the object
    Top(String),
    /// a key of `settings`
    Setting(String),
    /// a key of the piece of evidence with this path
    Evidence(String, String),
}

/// How the window was left, to be written under `window`, over what the file had there
/// (`was`): the view, the host and the filters of this window, with every key of `was`
/// that caarea does not know kept, and every part of `was` that this caarea does not read
/// (a view it has no name for, a filter it cannot parse) kept as found, never replaced by
/// what this window shows.
pub fn window_kept(was: Option<&Value>, view: &str, host: Option<&str>, filters: &[String]) -> Value {
    let mut out = match was {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(m)) => m.clone(),
        // not an object: not read, and left as found
        Some(other) => return other.clone(),
    };
    if out.get("view").is_none_or(|v| v.as_str().is_some_and(|w| state::VIEWS.contains(&w))) {
        out.insert("view".into(), json!(view));
    }
    if out.get("host").is_none_or(|v| v.is_null() || v.is_string()) {
        out.insert("host".into(), json!(host));
    }
    match out.get("filters") {
        Some(Value::Array(had)) => {
            // the ones not read stay, after the ones of this window
            let aside: Vec<Value> = had.iter().filter(|f| !f.as_str().is_some_and(state::filter_reads)).cloned().collect();
            out.insert("filters".into(), Value::Array(filters.iter().map(|f| json!(f)).chain(aside).collect()));
        }
        Some(_) => {}
        None => {
            out.insert("filters".into(), json!(filters));
        }
    }
    Value::Object(out)
}

/// What to write when the file may have changed since it was read: of each key, ours when
/// this window changed it since, else theirs. `base` is the file as this window knew it.
/// At the `top` of the file the settings are merged key by key and the evidence piece by
/// piece; any other key is one value, ours or theirs whole.
fn merged(base: &Value, ours: &Value, theirs: &Value, top: bool) -> Value {
    let one = |b: &Value, o: &Value, t: &Value| if o == b { t.clone() } else { o.clone() };
    let (Some(o), Some(t)) = (ours.as_object(), theirs.as_object()) else {
        return one(base, ours, theirs);
    };
    let none = Map::new();
    let b = base.as_object().unwrap_or(&none);
    let mut out = Map::new();
    for (k, ov) in o {
        let bv = b.get(k);
        match t.get(k) {
            Some(tv) => {
                let bv = bv.unwrap_or(&Value::Null);
                let v = match k.as_str() {
                    "evidence" if top => merged_evidence(bv, ov, tv),
                    "settings" if top => merged(bv, ov, tv, false),
                    _ => one(bv, ov, tv),
                };
                out.insert(k.clone(), v);
            }
            // they took it out and we did not touch it: it stays out
            None if bv == Some(ov) => {}
            None => {
                out.insert(k.clone(), ov.clone());
            }
        }
    }
    for (k, tv) in t {
        // theirs alone: new from them, unless it is a key we took out
        if !o.contains_key(k) && !b.contains_key(k) {
            out.insert(k.clone(), tv.clone());
        }
    }
    Value::Object(out)
}

/// The same for the list of evidence, where an entry is known by its path.
fn merged_evidence(base: &Value, ours: &Value, theirs: &Value) -> Value {
    let (Some(o), Some(t)) = (ours.as_array(), theirs.as_array()) else {
        return if ours == base { theirs.clone() } else { ours.clone() };
    };
    let none = Vec::new();
    let b = base.as_array().unwrap_or(&none);
    // an entry with no path is known by all it holds
    let name = |e: &Value| e.get("path").and_then(|p| p.as_str()).map(|p| p.to_ascii_lowercase()).unwrap_or_else(|| e.to_string());
    let find = |list: &[Value], n: &str| list.iter().find(|e| name(e) == n).cloned();
    let mut out = Vec::new();
    for e in o {
        let n = name(e);
        match (find(t, &n), find(b, &n)) {
            (Some(te), be) => out.push(merged(&be.unwrap_or(Value::Null), e, &te, false)),
            (None, Some(be)) if be == *e => {}
            (None, _) => out.push(e.clone()),
        }
    }
    for e in t {
        let n = name(e);
        if find(o, &n).is_none() && find(b, &n).is_none() {
            out.push(e.clone());
        }
    }
    Value::Array(out)
}

const OWN_KEYS: [&str; 7] = ["caarea_case", "name", "created", "timeline", "settings", "evidence", "last_run"];

impl Case {
    pub fn new(file: &Path) -> Case {
        let name = file.file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| "case".to_string());
        Case {
            file: file.to_path_buf(),
            timeline: format!("{}.csv", name),
            name,
            created: chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
            settings: Settings::default(),
            evidence: Vec::new(),
            last_run: Value::Null,
            other: Map::new(),
            strangers: Vec::new(),
            on_disk: Value::Null,
            home: None,
            place: None,
            seen: 0,
            aside: Vec::new(),
            unread: Vec::new(),
        }
    }

    /// The parts of the file this caarea does not read, each as its warning (`W-STATE-11`).
    pub fn unread(&self) -> Vec<String> {
        self.unread.iter().map(|u| u.said()).collect()
    }

    /// Where the case is kept, for a message: its file, or the file of the agentc00pr case
    /// and the timeline's key in it.
    pub fn kept(&self) -> String {
        self.home.as_ref().map_or_else(|| self.file.display().to_string(), |h| h.to_string())
    }

    /// Whether the case has been written anywhere yet.
    pub fn is_kept(&self) -> bool {
        self.home.as_ref().is_some_and(|h| state::read_at(h).ok().flatten().is_some()) || self.file.is_file()
    }

    /// The case kept in the file of an agentc00pr case under the timeline that would have
    /// `file` as its own file next to it (`acme.caarea` -> `acme.csv`, `acme.caarea.csv`).
    fn in_case_file(file: &Path) -> Option<(state::Home, Map<String, Value>)> {
        let mut doubled = file.as_os_str().to_owned();
        doubled.push(".csv");
        [file.with_extension("csv"), PathBuf::from(doubled)].into_iter().find_map(|timeline| {
            let home = state::case_home(&timeline)?;
            let map = state::read_at(&home).ok().flatten()?;
            map.contains_key("caarea_case").then_some((home, map))
        })
    }

    pub fn folder(&self) -> PathBuf {
        self.file.parent().map(|p| p.to_path_buf()).unwrap_or_default()
    }

    pub fn timeline_path(&self) -> PathBuf {
        let t = Path::new(&self.timeline);
        if t.is_absolute() {
            t.to_path_buf()
        } else {
            self.folder().join(t)
        }
    }

    pub fn has(&self, path: &str) -> bool {
        self.evidence.iter().any(|e| e.path.eq_ignore_ascii_case(path))
    }

    /// Reads the case named by a file: the whole of a `.caarea`, or, when its timeline is
    /// inside a case of agentc00pr, what the file of that case holds for the timeline. There
    /// the name `<timeline>.caarea` stands for that place: a file of that name next to the
    /// timeline is not one caarea keeps anything in, and is not read.
    pub fn load(file: &Path) -> Result<Case, String> {
        let read = if file.is_file() { state::read_object(file).map_err(|e| e.to_string())? } else { None };
        let beside_a_case_timeline = read.as_ref().is_some_and(|m| {
            let timeline = match m.get("timeline").and_then(|t| t.as_str()).map(Path::new) {
                Some(t) if t.is_absolute() => t.to_path_buf(),
                Some(t) => file.parent().unwrap_or(Path::new("")).join(t),
                None => file.with_extension("csv"),
            };
            state::case_home(&timeline).is_some() && state::own_path(&timeline) == file
        });
        let (mut map, home) = match read.filter(|_| !beside_a_case_timeline) {
            Some(map) => (map, None),
            None => match Case::in_case_file(file) {
                Some((home, map)) => (map, Some(home)),
                None if beside_a_case_timeline => return Err(format!("{}: its timeline is inside a case of agentc00pr, where caarea keeps a case in the {} of that case and nowhere else: this file is not read", file.display(), state::CASE_FILE)),
                None => return Err(format!("{}: there is no such file", file.display())),
            },
        };
        match map.get("caarea_case").and_then(|x| x.as_u64()) {
            Some(n) if n <= FORMAT => {}
            Some(n) => return Err(format!("[{}] {}: written by a later caarea (case format {}), this one reads {}", state::E_LATER, file.display(), n, FORMAT)),
            None => return Err(format!("{}: not a case of caarea", file.display())),
        }
        for key in TABLES {
            map.remove(key);
        }
        let mut case = Case::new(file);
        case.home = home;
        case.take(&map);
        case.on_disk = Value::Object(map);
        Ok(case)
    }

    /// Takes what a case file holds: what caarea knows into its fields, the rest kept beside.
    fn take(&mut self, map: &Map<String, Value>) {
        // read part by part: a part that does not read is set aside alone, with where it
        // goes back, and the rest is read without it (its field has its default)
        self.unread = state::unread(map);
        self.aside.clear();
        let mut clean = map.clone();
        for u in &self.unread {
            use state::Step::{Item, Key};
            match u.at.as_slice() {
                [Key(k)] if OWN_KEYS.contains(&k.as_str()) => {
                    clean.remove(k);
                    self.aside.push((Aside::Top(k.clone()), u.value.clone()));
                }
                [Key(s), Key(k)] if s == "settings" => {
                    if let Some(settings) = clean.get_mut("settings").and_then(|x| x.as_object_mut()) {
                        settings.remove(k);
                    }
                    self.aside.push((Aside::Setting(k.clone()), u.value.clone()));
                }
                [Key(e), Item(i), Key(k)] if e == "evidence" => {
                    let path = map.get("evidence").and_then(|x| x.get(*i)).and_then(|x| x.get("path")).and_then(|x| x.as_str()).unwrap_or_default().to_string();
                    if let Some(entry) = clean.get_mut("evidence").and_then(|x| x.get_mut(*i)).and_then(|x| x.as_object_mut()) {
                        entry.remove(k);
                    }
                    self.aside.push((Aside::Evidence(path, k.clone()), u.value.clone()));
                }
                // (`window`, `agentc00pr` and the tables are not fields of the case: they
                // are held as found, and whoever writes them keeps what is not read)
                _ => {}
            }
        }
        // (the keys set aside are not "other" keys either: they go back from `aside`)
        let map = &clean;
        let s = |k: &str| map.get(k).and_then(|x| x.as_str()).map(|x| x.to_string());
        if let Some(n) = s("name") {
            self.name = n;
        }
        if let Some(c) = s("created") {
            self.created = c;
        }
        if let Some(t) = s("timeline") {
            self.timeline = t;
        }
        if let Some(st) = map.get("settings") {
            self.settings = Settings::of(st);
        }
        self.evidence.clear();
        self.strangers.clear();
        for (i, e) in map.get("evidence").and_then(|x| x.as_array()).into_iter().flatten().enumerate() {
            match e.get("path").and_then(|x| x.as_str()) {
                Some(path) => self.evidence.push(Evidence {
                    path: path.to_string(),
                    is_dir: e.get("is_dir").and_then(|x| x.as_bool()).unwrap_or(false),
                    status: e.get("status").and_then(|x| x.as_str()).unwrap_or("new").to_string(),
                    other: unknown(e, &EVIDENCE_KEYS),
                }),
                // not evidence as caarea knows it: somebody else's, kept
                None => self.strangers.push((i, e.clone())),
            }
        }
        self.last_run = map.get("last_run").cloned().unwrap_or(Value::Null);
        self.other = map.iter().filter(|(k, _)| !OWN_KEYS.contains(&k.as_str())).map(|(k, v)| (k.clone(), v.clone())).collect();
    }

    pub fn json(&self) -> Value {
        let mut m = Map::new();
        m.insert("caarea_case".into(), json!(FORMAT));
        m.insert("name".into(), json!(self.name));
        m.insert("created".into(), json!(self.created));
        m.insert("timeline".into(), json!(self.timeline));
        m.insert("settings".into(), self.settings.json());
        let mut evidence: Vec<Value> = self.evidence.iter().map(Evidence::json).collect();
        for (at, stranger) in &self.strangers {
            evidence.insert((*at).min(evidence.len()), stranger.clone());
        }
        m.insert("evidence".into(), Value::Array(evidence));
        m.insert("last_run".into(), self.last_run.clone());
        for (k, v) in &self.other {
            if !OWN_KEYS.contains(&k.as_str()) {
                m.insert(k.clone(), v.clone());
            }
        }
        // what was not read goes back as it was found, never the default in its place
        for (at, v) in &self.aside {
            match at {
                Aside::Top(k) => {
                    m.insert(k.clone(), v.clone());
                }
                Aside::Setting(k) => {
                    if let Some(settings) = m.get_mut("settings").and_then(|x| x.as_object_mut()) {
                        settings.insert(k.clone(), v.clone());
                    }
                }
                Aside::Evidence(path, k) => {
                    let entry = m.get_mut("evidence").and_then(|x| x.as_array_mut()).and_then(|list| list.iter_mut().find(|e| e.get("path").and_then(|p| p.as_str()) == Some(path.as_str())));
                    if let Some(entry) = entry.and_then(|e| e.as_object_mut()) {
                        entry.insert(k.clone(), v.clone());
                    }
                }
            }
        }
        Value::Object(m)
    }

    /// The file is the one its timeline gives (`<name>.caarea`, or the doubled name
    /// `WS01.caarea.csv` keeps while `WS01.csv` has `WS01.caarea`), not one the analyst named
    /// otherwise.
    fn in_its_place(&self) -> bool {
        let timeline = self.timeline_path();
        let same = |p: &Path| p.parent() == self.file.parent() && p.file_name().map(|n| n.to_string_lossy().to_lowercase()) == self.file.file_name().map(|n| n.to_string_lossy().to_lowercase());
        same(&state::own_path(&timeline)) || state::doubled_path(&timeline).is_some_and(|d| same(&d))
    }

    /// Writes the case: to a file beside it, then in its place. The file is read again
    /// first: what another program wrote into it since this window read it stays, and the
    /// case takes it in; what this window changed is written over it. It goes where the one
    /// file of its timeline is: the `case.agentc00pr` of the agentc00pr case the timeline is
    /// inside of, when it is. A file that
    /// does not read is not written over (`E-STATE-01`): the case stays in this window.
    pub fn save(&mut self) -> Result<(), String> {
        let ours = self.json();
        let home = if self.in_its_place() {
            let timeline = self.timeline_path();
            let home = state::home_to_write(&timeline).map_err(|e| e.to_string())?;
            if home.in_case() {
                // inside a case of agentc00pr: its one file, and nothing next to the timeline
                self.file = state::own_path(&timeline);
                self.home = Some(home.clone());
            } else {
                self.file = home.file.clone();
                self.home = None;
            }
            home
        } else {
            state::Home::own(&self.file)
        };
        let base = self.on_disk.clone();
        let written = std::cell::RefCell::new(Value::Null);
        state::update_at(&home, &|m| {
            // the tables of a run are not the case's: they go back as they are found
            let tables: Vec<(String, Value)> = TABLES.iter().filter_map(|k| m.remove(*k).map(|v| (k.to_string(), v))).collect();
            let theirs = Value::Object(std::mem::take(m));
            let out = if theirs.as_object().is_some_and(|t| t.is_empty()) || theirs == base { ours.clone() } else { merged(&base, &ours, &theirs, true) };
            if let Value::Object(o) = &out {
                *m = o.clone();
            }
            m.extend(tables);
            *written.borrow_mut() = out;
        })
        .map_err(|e| e.to_string())?;
        let out = written.into_inner();
        if let Some(map) = out.as_object() {
            self.take(map);
        }
        self.on_disk = out;
        self.place = Some(home);
        Ok(())
    }

    /// The save of the window: the same writing as [`Case::save`], handed to the one thread
    /// that owns the file in this program. It returns at once; the file has it a moment
    /// later (saves that come close together go in one writing), and [`state::flush`] on
    /// closing writes what waits. What goes wrong comes through [`state::problems`]. The
    /// first save of a case, which finds where it is kept, is made here and now.
    pub fn save_soon(&mut self) -> Result<(), String> {
        let Some(home) = self.place.clone() else { return self.save() };
        let ours = self.json();
        if ours == self.on_disk {
            return Ok(());
        }
        let base = std::mem::replace(&mut self.on_disk, ours.clone());
        // (the file of this case can become the file of another timeline while the window is
        // open: `WS01.csv` takes `WS01.caarea` and the object of `WS01.caarea.csv` moves to
        // the doubled name. Nothing of this case is then written into the other's object;
        // `refresh` sees it and saves the case where it now belongs)
        let mine = (home.slot.is_none() && self.in_its_place()).then(|| self.timeline_path());
        state::later(&home, move |m| {
            if mine.as_ref().is_some_and(|t| !state::is_of(m, t)) {
                return;
            }
            // (as in `save`: the tables are not the case's, and what another program wrote
            // since stays unless this window changed the same thing)
            let tables: Vec<(String, Value)> = TABLES.iter().filter_map(|k| m.remove(*k).map(|v| (k.to_string(), v))).collect();
            let theirs = Value::Object(std::mem::take(m));
            let out = if theirs.as_object().is_some_and(|t| t.is_empty()) || theirs == base { ours.clone() } else { merged(&base, &ours, &theirs, true) };
            if let Value::Object(o) = out {
                *m = o;
            }
            m.extend(tables);
        });
        Ok(())
    }

    /// Takes in what the writer thread found in the file at its last writing (what another
    /// program changed there), once everything this window asked for is written. No disk.
    pub fn refresh(&mut self) {
        let Some((snapshot, settled)) = self.place.as_ref().and_then(state::snapshot) else { return };
        if settled && self.place.as_ref().is_some_and(|h| h.slot.is_none()) && self.in_its_place() && !state::is_of(&snapshot, &self.timeline_path()) {
            // the name went to the timeline that has it: this case is saved again, where
            // its timeline is kept now (the doubled name)
            self.place = None;
            self.on_disk = Value::Null;
            if let Err(e) = self.save() {
                eprintln!("{e}");
            }
            return;
        }
        let at = std::sync::Arc::as_ptr(&snapshot) as usize;
        if !settled || at == self.seen {
            return;
        }
        self.seen = at;
        let mut map = (*snapshot).clone();
        for key in TABLES {
            map.remove(key);
        }
        // (only with nothing of this window's unsaved: its fields are what it last asked for)
        if self.json() == self.on_disk && Value::Object(map.clone()) != self.on_disk {
            self.take(&map);
            self.on_disk = Value::Object(map);
        }
    }

    /// The arguments of the run that reads the whole case into its timeline.
    pub fn run_args(&self) -> Vec<String> {
        let mut a: Vec<String> = Vec::new();
        for e in &self.evidence {
            a.push(if e.is_dir { "-d" } else { "-f" }.to_string());
            a.push(e.path.clone());
        }
        a.push("-o".to_string());
        a.push(self.timeline_path().to_string_lossy().to_string());
        a.push("--overwrite".to_string());
        a.push("--process-tree".to_string());
        a.extend(self.settings.flags());
        a
    }

    /// The case of agentc00pr this one was taken to, when it was.
    pub fn agent_case(&self) -> Option<String> {
        self.other.get("agentc00pr").and_then(|v| v.get("case")).and_then(|v| v.as_str()).map(|s| s.to_string())
    }
}

/// The case a timeline belongs to, when the one file of the timeline holds a case and that
/// case names it: the file it is kept in (`<name>.caarea`, or agentc00pr's).
pub fn case_of_timeline(timeline: &Path) -> Option<PathBuf> {
    let file = kept_in(timeline)?;
    let case = Case::load(&file).ok()?;
    let same = |a: &Path, b: &Path| a.file_name().map(|n| n.to_string_lossy().to_lowercase()) == b.file_name().map(|n| n.to_string_lossy().to_lowercase());
    same(&case.timeline_path(), timeline).then_some(file)
}

/// The file a case of this timeline is named by now, when caarea keeps something of it:
/// the file it is in, or, for a timeline inside a case of agentc00pr, the name its own
/// file would have (no such file is there: [`Case::load`] reads the file of the case).
fn kept_in(timeline: &Path) -> Option<PathBuf> {
    let (home, _) = state::held(timeline).ok().flatten()?;
    Some(if home.in_case() { state::own_path(timeline) } else { home.file })
}

/// The name a case named by its file goes by now: the file named, or, when there is no
/// such file, the name under which what is kept of its timeline is read (inside a case of
/// agentc00pr, the name its own file would have).
pub fn locate(file: &Path) -> PathBuf {
    if !file.is_file() {
        let timeline = Case::load(file).map(|c| c.timeline_path()).unwrap_or_else(|_| file.with_extension("csv"));
        if let Some(found) = kept_in(&timeline).filter(|f| Case::load(f).is_ok()) {
            return found;
        }
    }
    file.to_path_buf()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_case_comes_back_as_it_was_written_and_keeps_what_it_does_not_know() {
        let dir = std::env::temp_dir().join(format!("caarea_case_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("acme.caarea");
        let mut c = Case::new(&file);
        assert_eq!((c.name.as_str(), c.timeline.as_str()), ("acme", "acme.csv"));
        c.evidence.push(Evidence::new("D:\\ev\\SRV01.E01", false));
        c.evidence.push(Evidence { status: "read".into(), ..Evidence::new("D:\\ev\\triage", true) });
        c.settings.carve = true;
        c.settings.start = "2026-11-01".into();
        c.other.insert("agentc00pr".into(), json!({"case": "D:/cases/acme"}));
        c.other.insert("somebody_else".into(), json!([1, 2]));
        c.save().unwrap();
        let back = Case::load(&file).unwrap();
        assert_eq!(back.evidence, c.evidence);
        assert_eq!(back.settings, c.settings);
        assert_eq!(back.agent_case().as_deref(), Some("D:/cases/acme"));
        assert_eq!(back.other["somebody_else"], json!([1, 2]));
        assert_eq!(back.timeline_path(), dir.join("acme.csv"));
        let args = back.run_args();
        let text = args.join(" ");
        assert!(text.starts_with("-f D:\\ev\\SRV01.E01 -d D:\\ev\\triage -o "), "{}", text);
        assert!(text.ends_with("--overwrite --process-tree --start-time 2026-11-01 --priority low --carve --hunt"), "{}", text);
        // a run from the window yields to the desktop unless told otherwise
        assert!(text.contains("--priority low"), "{}", text);
        // the timeline of the case names the case; another CSV beside it does not
        std::fs::write(dir.join("acme.csv"), "").unwrap();
        assert_eq!(case_of_timeline(&dir.join("acme.csv")), Some(file.clone()));
        assert_eq!(case_of_timeline(&dir.join("other.csv")), None);
        // what is not a case says so
        std::fs::write(dir.join("x.caarea"), "{\"name\": 1}").unwrap();
        assert!(Case::load(&dir.join("x.caarea")).unwrap_err().contains("not a case"));
        std::fs::write(dir.join("y.caarea"), "{\"caarea_case\": 9}").unwrap();
        assert!(Case::load(&dir.join("y.caarea")).unwrap_err().contains("later caarea"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("caarea_case_{}_{}", tag, std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn on_disk(file: &Path) -> Value {
        serde_json::from_str(&std::fs::read_to_string(file).unwrap()).unwrap()
    }

    #[test]
    fn what_is_not_understood_is_kept_at_every_level() {
        let d = dir("deep");
        let file = d.join("acme.caarea");
        let written = json!({
            "caarea_case": 1, "name": "acme", "created": "2026-11-01T00:00:00Z", "timeline": "acme.csv",
            "settings": {"carve": true, "hunt": false, "modules": "evtx", "yara": {"rules": "D:/rules"}, "later_option": 3},
            "evidence": [
                {"path": "D:\\ev\\a.E01", "is_dir": false, "status": "read", "sha256": "abc", "custody": {"by": "ana"}},
                {"url": "s3://bucket/b", "status": "remote"},
                {"path": "D:\\ev\\triage", "is_dir": true, "status": "new"},
                "a note left in the list"
            ],
            "last_run": {"rows": 5},
            "somebody_else": [1, 2]
        });
        std::fs::write(&file, serde_json::to_string_pretty(&written).unwrap()).unwrap();
        let mut c = Case::load(&file).unwrap();
        assert_eq!(c.evidence.len(), 2, "two pieces are evidence as caarea knows it");
        assert_eq!(c.settings.other["yara"], json!({"rules": "D:/rules"}));
        assert_eq!(c.evidence[0].other["sha256"], "abc");
        // the window changes what it knows, and saves
        c.settings.carve = false;
        c.evidence[1].status = "read".into();
        c.evidence.push(Evidence::new("D:\\ev\\c.vmdk", false));
        c.save().unwrap();
        let back = on_disk(&file);
        assert_eq!(back["settings"]["yara"], json!({"rules": "D:/rules"}));
        assert_eq!(back["settings"]["later_option"], 3);
        assert_eq!((&back["settings"]["carve"], &back["settings"]["modules"]), (&json!(false), &json!("evtx")));
        let ev = back["evidence"].as_array().unwrap();
        assert_eq!(ev.len(), 5, "{:?}", ev);
        assert_eq!(ev[0], json!({"path": "D:\\ev\\a.E01", "is_dir": false, "status": "read", "sha256": "abc", "custody": {"by": "ana"}}));
        assert_eq!(ev[1], json!({"url": "s3://bucket/b", "status": "remote"}), "an entry with no path stays where it was");
        assert_eq!(ev[2]["status"], "read");
        assert_eq!(ev[3], json!("a note left in the list"));
        assert_eq!(ev[4]["path"], "D:\\ev\\c.vmdk");
        assert_eq!(back["somebody_else"], json!([1, 2]));
        // read and written again with nothing changed: the same file
        let mut again = Case::load(&file).unwrap();
        again.save().unwrap();
        assert_eq!(on_disk(&file), back);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_save_keeps_what_another_program_wrote_since_the_case_was_opened() {
        let d = dir("merge");
        let file = d.join("acme.caarea");
        let mut first = Case::new(&file);
        first.evidence.push(Evidence::new("D:\\ev\\a.E01", false));
        first.other.insert("window".into(), json!({"view": "timeline"}));
        first.save().unwrap();
        // this window opens the case
        let mut here = Case::load(&file).unwrap();
        // meanwhile agentc00pr ties the case to one of its own, and a second window adds
        // evidence, turns the hunt off, leaves a key inside the settings and one on a piece
        let mut theirs = on_disk(&file);
        theirs["agentc00pr"] = json!({"case": "D:/cases/acme"});
        theirs["settings"]["hunt"] = json!(false);
        theirs["settings"]["profile"] = json!("deep");
        theirs["evidence"][0]["sha256"] = json!("abc");
        theirs["evidence"].as_array_mut().unwrap().push(json!({"path": "D:\\ev\\b.E01", "is_dir": false, "status": "new"}));
        theirs["window"] = json!({"view": "processes"});
        std::fs::write(&file, serde_json::to_string_pretty(&theirs).unwrap()).unwrap();
        // this window changes two things of its own and saves
        here.settings.carve = true;
        here.evidence[0].status = "read".into();
        here.other.insert("window".into(), json!({"view": "timeline", "host": "WS"}));
        here.save().unwrap();
        let back = on_disk(&file);
        assert_eq!(back["agentc00pr"], json!({"case": "D:/cases/acme"}), "a key written since is not lost");
        assert_eq!(back["settings"]["profile"], "deep");
        assert_eq!(back["settings"]["hunt"], false, "what this window did not change is theirs");
        assert_eq!(back["settings"]["carve"], true, "what it changed is its own");
        assert_eq!(back["evidence"][0], json!({"path": "D:\\ev\\a.E01", "is_dir": false, "status": "read", "sha256": "abc"}));
        assert_eq!(back["evidence"][1]["path"], "D:\\ev\\b.E01");
        assert_eq!(back["window"], json!({"view": "timeline", "host": "WS"}));
        // and the case in this window knows what the file now holds
        assert_eq!(here.agent_case().as_deref(), Some("D:/cases/acme"));
        assert!(!here.settings.hunt && here.settings.carve);
        assert_eq!(here.evidence.len(), 2);
        // evidence taken out here stays out, even though the file still had it
        here.evidence.remove(1);
        here.save().unwrap();
        assert_eq!(on_disk(&file)["evidence"].as_array().unwrap().len(), 1);
        // nothing is left beside the case
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 1);
        let _ = std::fs::remove_dir_all(&d);
    }
    fn names(dir: &Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().to_string()).collect();
        v.sort();
        v
    }

    /// A case of agentc00pr: its `case.json`, and the folder caarea's timeline of a host is in.
    fn agent_case(tag: &str) -> (PathBuf, PathBuf) {
        let d = dir(tag);
        std::fs::write(d.join(state::CASE_MARK), r#"{"name": "acme"}"#).unwrap();
        let tool = d.join("processed").join("WS01").join("caarea");
        std::fs::create_dir_all(&tool).unwrap();
        (d, tool)
    }

    const SLOT: &str = "processed/WS01/caarea/acme.csv";

    #[test]
    fn inside_a_case_of_agentc00pr_the_case_is_in_its_one_file_and_nothing_is_next_to_the_timeline() {
        let (d, tool) = agent_case("agent");
        let file = d.join(state::CASE_FILE);
        std::fs::write(&file, r#"{"agentc00pr_file": 2, "unknown": 7, "timelines": {"processed/WS01/caarea/acme.csv": {"faramir": {"k": [1]}}}}"#).unwrap();
        // a new case asked for as acme.caarea goes into the file of the agentc00pr case
        let asked = tool.join("acme.caarea");
        assert_eq!(locate(&asked), asked, "nothing of caarea's is there yet: the name asked for");
        let mut c = Case::new(&asked);
        assert!(!c.is_kept());
        c.evidence.push(Evidence::new("/ev/a.E01", false));
        c.other.insert("window".into(), json!({"view": "hunt"}));
        c.save().unwrap();
        assert_eq!(c.home, Some(state::Home { file: file.clone(), slot: Some(SLOT.to_string()) }));
        assert!(c.is_kept() && c.kept().contains(state::CASE_FILE) && c.kept().contains(SLOT), "{}", c.kept());
        assert_eq!(names(&tool), Vec::<String>::new(), "no acme.caarea is made");
        assert_eq!(names(&d), [state::CASE_FILE, state::CASE_MARK, "processed"]);
        let v = on_disk(&file);
        let ours = &v["timelines"][SLOT];
        assert_eq!(ours["caarea"]["evidence"][0]["path"], "/ev/a.E01");
        assert_eq!(ours["caarea"]["timeline"], "acme.csv");
        assert_eq!((&ours["faramir"], &v["unknown"]), (&json!({"k": [1]}), &json!(7)));
        // asked for by the name it would have, or by its timeline, it is found there
        assert_eq!(locate(&asked), asked);
        assert_eq!(case_of_timeline(&tool.join("acme.csv")), Some(asked.clone()));
        let mut back = Case::load(&locate(&asked)).unwrap();
        assert_eq!((back.name.as_str(), back.evidence.len(), back.timeline_path()), ("acme", 1, tool.join("acme.csv")));
        assert!(back.home.is_some());
        // another tool writes its object meanwhile; this window saves: both stay
        let mut theirs = on_disk(&file);
        theirs["timelines"][SLOT]["masstin"] = json!({"views": [2]});
        theirs["timelines"][SLOT]["caarea"]["settings"]["later_option"] = json!(3);
        std::fs::write(&file, theirs.to_string()).unwrap();
        back.settings.carve = true;
        back.save().unwrap();
        let v = on_disk(&file);
        assert_eq!(v["timelines"][SLOT]["masstin"], json!({"views": [2]}));
        assert_eq!((&v["timelines"][SLOT]["caarea"]["settings"]["later_option"], &v["timelines"][SLOT]["caarea"]["settings"]["carve"]), (&json!(3), &json!(true)));
        assert_eq!(names(&tool), Vec::<String>::new());
        // a file of the case that does not read is not written over: the case stays in the window
        std::fs::write(&file, "{\"timelines\": ").unwrap();
        back.settings.carve = false;
        assert!(back.save().unwrap_err().contains(state::E_CORRUPT));
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "{\"timelines\": ");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Inside a case of agentc00pr a case of caarea is in the file of that case and nowhere
    /// else: a `.caarea` next to the timeline, a per-timeline `.agentc00pr`, are not read,
    /// not moved and not removed.
    #[test]
    fn a_case_file_in_another_place_is_not_looked_at() {
        let d = dir("elsewhere");
        let tool = d.join("processed").join("WS01").join("caarea");
        std::fs::create_dir_all(&tool).unwrap();
        let own = tool.join("acme.caarea");
        let mut c = Case::new(&own);
        c.evidence.push(Evidence::new("/ev/a.E01", false));
        c.save().unwrap();
        assert_eq!((c.file.clone(), c.home.clone()), (own.clone(), None));
        let before = std::fs::read(&own).unwrap();
        // the folder becomes a case of agentc00pr: the file next to the timeline is no case now
        std::fs::write(d.join(state::CASE_MARK), "{}").unwrap();
        assert_eq!(case_of_timeline(&tool.join("acme.csv")), None);
        let e = Case::load(&own).unwrap_err();
        assert!(e.contains("this file is not read") && e.contains(state::CASE_FILE), "{e}");
        assert_eq!(locate(&own), own);
        assert_eq!(names(&tool), ["acme.caarea"]);
        assert_eq!(std::fs::read(&own).unwrap(), before, "as it was");
        assert!(!d.join(state::CASE_FILE).exists(), "nothing was taken into the file of the case");
        // a case made there now is in the file of the case, and that one opens by the same name
        let mut new = Case::new(&own);
        new.evidence.push(Evidence::new("/ev/b.E01", false));
        new.save().unwrap();
        assert!(new.home.is_some());
        assert_eq!(on_disk(&d.join(state::CASE_FILE))["timelines"][SLOT]["caarea"]["evidence"][0]["path"], "/ev/b.E01");
        assert_eq!(Case::load(&own).unwrap().evidence[0].path, "/ev/b.E01", "what the file of the case holds, not the file next to the timeline");
        assert_eq!(std::fs::read(&own).unwrap(), before);
        // a per-timeline file of agentc00pr's, outside a case: no case of caarea
        let d3 = dir("elsewhere_agent");
        let old = r#"{"agentc00pr_file": 1, "caarea": {"caarea_case": 1, "name": "acme", "timeline": "acme.csv", "evidence": [{"path": "/ev/b.E01"}]}, "masstin": {"a": 1}}"#;
        std::fs::write(d3.join("acme.agentc00pr"), old).unwrap();
        assert_eq!(case_of_timeline(&d3.join("acme.csv")), None);
        let mut made = Case::new(&d3.join("acme.caarea"));
        made.save().unwrap();
        assert!(made.evidence.is_empty());
        assert_eq!(names(&d3), ["acme.agentc00pr", "acme.caarea"]);
        assert_eq!(std::fs::read_to_string(d3.join("acme.agentc00pr")).unwrap(), old);
        for d in [d, d3] {
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    #[test]
    fn a_file_that_does_not_read_is_not_written_over_and_the_case_stays_in_memory() {
        let d = dir("corrupt");
        let file = d.join("acme.caarea");
        let mut c = Case::new(&file);
        c.evidence.push(Evidence::new("/ev/a.E01", false));
        c.save().unwrap();
        for broken in ["{\"caarea_case\": 1, \"evid", "[]", ""] {
            std::fs::write(&file, broken).unwrap();
            c.settings.carve = !c.settings.carve;
            let e = c.save().unwrap_err();
            assert!(e.contains("E-STATE-01") && e.contains("acme.caarea"), "{e}");
            assert_eq!(std::fs::read_to_string(&file).unwrap(), broken, "not a byte of it changed");
            assert_eq!(c.evidence.len(), 1, "what the window knows is still there");
            assert!(Case::load(&file).unwrap_err().contains("E-STATE-01"));
            assert_eq!(names(&d), ["acme.caarea"], "no temporary file, no copy");
        }
        // repaired (moved away): the next save writes the case whole
        std::fs::remove_file(&file).unwrap();
        c.save().unwrap();
        assert_eq!(on_disk(&file)["evidence"][0]["path"], "/ev/a.E01");
        // a file written by a later caarea says so with its code
        std::fs::write(d.join("y.caarea"), "{\"caarea_case\": 9}").unwrap();
        assert!(Case::load(&d.join("y.caarea")).unwrap_err().starts_with("[E-STATE-09]"));
        assert!(Case::load(&d.join("none.caarea")).unwrap_err().contains("no such file"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_tables_of_a_run_stay_in_the_file_and_out_of_the_case() {
        let d = dir("tables");
        let file = d.join("acme.caarea");
        let mut c = Case::new(&file);
        c.save().unwrap();
        // a run keeps its tables in the same file while the case is open
        state::set(&d.join("acme.csv"), "procs", json!({"count": 3, "table": "AAAA"})).unwrap();
        state::set(&d.join("acme.csv"), "hunt", json!({"count": 1, "table": "BBBB"})).unwrap();
        c.settings.carve = true;
        c.save().unwrap();
        let v = on_disk(&file);
        assert_eq!((&v["procs"], &v["hunt"]), (&json!({"count": 3, "table": "AAAA"}), &json!({"count": 1, "table": "BBBB"})));
        assert_eq!(v["settings"]["carve"], true);
        assert!(!c.other.contains_key("procs") && !c.other.contains_key("hunt"), "not held by the window");
        let back = Case::load(&file).unwrap();
        assert!(!back.other.contains_key("procs"));
        // a newer table written by a run after that is not put back to the older one
        state::set(&d.join("acme.csv"), "procs", json!({"count": 4, "table": "CCCC"})).unwrap();
        c.settings.hunt = false;
        c.save().unwrap();
        assert_eq!(on_disk(&file)["procs"]["count"], 4);
        assert_eq!(names(&d), ["acme.caarea"]);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The case of `WS01.caarea.csv` is in `WS01.caarea` until the case of `WS01.csv` is
    /// saved: it then moves to `WS01.caarea.caarea`, whole, and each case keeps its own file,
    /// a window that had the first one open included.
    #[test]
    fn the_case_of_the_dotted_timeline_gives_the_name_to_the_plain_one_and_keeps_its_own_file() {
        let d = dir("gives_way");
        let mut dotted = Case::new(&d.join("WS01.caarea"));
        dotted.timeline = "WS01.caarea.csv".into();
        dotted.name = "dotted".into();
        dotted.save().unwrap();
        assert_eq!((dotted.file.clone(), names(&d)), (d.join("WS01.caarea"), vec!["WS01.caarea".to_string()]));
        let was = on_disk(&d.join("WS01.caarea"));
        // the case of WS01.csv arrives: the other object moves, as it was
        let mut plain = Case::new(&d.join("WS01.caarea"));
        plain.name = "plain".into();
        plain.save().unwrap();
        assert_eq!(names(&d), ["WS01.caarea", "WS01.caarea.caarea"]);
        assert_eq!(on_disk(&d.join("WS01.caarea.caarea")), was);
        assert_eq!((on_disk(&d.join("WS01.caarea"))["name"].clone(), on_disk(&d.join("WS01.caarea"))["timeline"].clone()), (json!("plain"), json!("WS01.csv")));
        assert_eq!(case_of_timeline(&d.join("WS01.csv")), Some(d.join("WS01.caarea")));
        assert_eq!(case_of_timeline(&d.join("WS01.caarea.csv")), Some(d.join("WS01.caarea.caarea")));
        // the window that has the dotted case open still holds the old place: what it saves
        // next does not go into the object of WS01.csv, and ends in its own file
        dotted.name = "dotted, renamed".into();
        dotted.save_soon().unwrap();
        state::flush();
        assert_eq!(on_disk(&d.join("WS01.caarea"))["name"], "plain", "nothing of the other case was written into this one");
        dotted.refresh();
        assert_eq!(dotted.file, d.join("WS01.caarea.caarea"));
        assert_eq!(on_disk(&d.join("WS01.caarea.caarea"))["name"], "dotted, renamed");
        assert_eq!((on_disk(&d.join("WS01.caarea"))["name"].clone(), names(&d).len()), (json!("plain"), 2));
        // from there on each is saved in its own
        dotted.name = "dotted, again".into();
        dotted.save_soon().unwrap();
        plain.name = "plain, again".into();
        plain.save().unwrap();
        state::flush();
        assert_eq!((on_disk(&d.join("WS01.caarea"))["name"].clone(), on_disk(&d.join("WS01.caarea.caarea"))["name"].clone()), (json!("plain, again"), json!("dotted, again")));
        // opened by its doubled name, the case is the dotted timeline's
        let again = Case::load(&d.join("WS01.caarea.caarea")).unwrap();
        assert_eq!((again.name.as_str(), again.timeline_path()), ("dotted, again", d.join("WS01.caarea.csv")));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_doubled_name_is_no_case_and_a_name_taken_is_refused() {
        let d = dir("doubled");
        let doubled = d.join("WS01.caarea.caarea");
        let text = r#"{"caarea_case": 1, "name": "WS01.caarea", "timeline": "WS01.caarea.csv", "evidence": [], "theirs": 1}"#;
        std::fs::write(&doubled, text).unwrap();
        assert_eq!(case_of_timeline(&d.join("WS01.caarea.csv")), None);
        // the case of WS01.caarea.csv is WS01.caarea; the other file stays as it is
        let mut c = Case::new(&d.join("WS01.caarea"));
        c.timeline = "WS01.caarea.csv".into();
        c.save().unwrap();
        assert_eq!(c.file, d.join("WS01.caarea"));
        assert_eq!(names(&d), ["WS01.caarea", "WS01.caarea.caarea"]);
        assert_eq!(std::fs::read_to_string(&doubled).unwrap(), text);
        assert!(on_disk(&d.join("WS01.caarea")).get("theirs").is_none());
        assert_eq!(case_of_timeline(&d.join("WS01.caarea.csv")), Some(d.join("WS01.caarea")));
        // a case named WS01 wants the same file for WS01.csv, and the doubled name is a
        // file already: refused, nothing moved, nothing written over
        let mut plain = Case::new(&d.join("WS01.caarea"));
        assert!(plain.save().unwrap_err().contains("E-STATE-07"));
        assert_eq!(on_disk(&d.join("WS01.caarea"))["timeline"], "WS01.caarea.csv");
        assert_eq!(std::fs::read_to_string(&doubled).unwrap(), text);
        assert_eq!(names(&d), ["WS01.caarea", "WS01.caarea.caarea"]);
        // a file that names a timeline with nowhere else to go is not written over
        let d2 = dir("taken");
        std::fs::write(d2.join("acme.caarea"), r#"{"caarea_case": 1, "timeline": "other.csv"}"#).unwrap();
        let mut c = Case::new(&d2.join("acme.caarea"));
        assert!(c.save().unwrap_err().contains("E-STATE-07"));
        assert_eq!(on_disk(&d2.join("acme.caarea")), json!({"caarea_case": 1, "timeline": "other.csv"}));
        for d in [d, d2] {
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    #[test]
    fn the_saves_of_the_window_go_through_one_writer_and_do_not_wait_on_the_disk() {
        let (d, tool) = agent_case("soon");
        let file = d.join(state::CASE_FILE);
        let mut c = Case::new(&tool.join("acme.caarea"));
        c.evidence.push(Evidence::new("/ev/a.E01", false));
        // the first save finds the place and is made at once
        c.save_soon().unwrap();
        assert_eq!(on_disk(&file)["timelines"][SLOT]["caarea"]["evidence"][0]["path"], "/ev/a.E01");
        let rev = on_disk(&file)["rev"].as_u64().unwrap();
        // somebody holds the file: a hundred saves still return at once
        let held = std::fs::File::open(&file).unwrap();
        held.lock().unwrap();
        let began = std::time::Instant::now();
        for i in 0..100 {
            c.other.insert("window".into(), json!({"view": "hunt", "n": i}));
            c.save_soon().unwrap();
        }
        assert!(began.elapsed() < std::time::Duration::from_millis(300), "a hundred saves asked for in {:?}", began.elapsed());
        assert_eq!(on_disk(&file)["timelines"][SLOT]["caarea"].get("window"), None);
        drop(held);
        // another program writes its object, and an option of caarea's this window does not know
        crate::casefile::update(&file, Some(SLOT), "masstin", &|m| {
            m.insert("views".to_string(), json!([2]));
        })
        .unwrap();
        crate::casefile::update(&file, Some(SLOT), "caarea", &|m| {
            m.insert("later_option".to_string(), json!(3));
        })
        .unwrap();
        state::flush();
        let v = on_disk(&file);
        assert_eq!(v["timelines"][SLOT]["caarea"]["window"], json!({"view": "hunt", "n": 99}));
        assert_eq!(v["timelines"][SLOT]["caarea"]["later_option"], 3);
        assert_eq!(v["timelines"][SLOT]["masstin"], json!({"views": [2]}));
        assert!(v["rev"].as_u64().unwrap() <= rev + 5, "a hundred saves, {} writings of caarea's", v["rev"].as_u64().unwrap() - rev - 2);
        // what the writer found in the file comes into the case, with no reading of the disk
        c.refresh();
        assert_eq!(c.other.get("later_option"), Some(&json!(3)));
        // a save that changes nothing asks for nothing
        c.save_soon().unwrap();
        state::flush();
        assert_eq!(on_disk(&file)["rev"], v["rev"]);
        // a save made now (the run) after ones asked for: in order, nothing lost
        c.other.insert("window".into(), json!({"view": "timeline"}));
        c.save_soon().unwrap();
        c.settings.carve = true;
        c.save().unwrap();
        let v = on_disk(&file);
        assert_eq!(v["timelines"][SLOT]["caarea"]["window"], json!({"view": "timeline"}));
        assert_eq!(v["timelines"][SLOT]["caarea"]["settings"]["carve"], true);
        assert_eq!(v["timelines"][SLOT]["caarea"]["later_option"], 3);
        // the tables stay where they are through a save of the window
        state::set(&tool.join("acme.csv"), "procs", json!({"count": 2})).unwrap();
        c.other.insert("window".into(), json!({"view": "processes"}));
        c.save_soon().unwrap();
        state::flush();
        assert_eq!(state::get(&tool.join("acme.csv"), "procs"), Some(json!({"count": 2})));
        assert!(on_disk(&file)["timelines"][SLOT]["caarea"].get("procs").is_none());
        assert!(state::problems().iter().all(|p| !p.contains(&d.display().to_string())), "nothing went wrong here");
        assert_eq!(names(&tool), Vec::<String>::new());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_part_that_is_not_read_is_set_aside_alone_and_written_back_as_found() {
        let d = dir("unread");
        let file = d.join("acme.caarea");
        // what a later caarea could write: values of another type, words this one does not know
        let later = json!({
            "caarea_case": 1, "name": 7, "created": "2026-11-01T00:00:00Z", "timeline": "acme.csv",
            "settings": {"carve": "deep", "hunt": false, "modules": "cloud", "threads": "many", "tz": "Europe/Madrid", "pace": 2},
            "evidence": [
                {"path": "/ev/a.E01", "is_dir": "no", "status": 4, "sha256": "abc"},
                {"path": "/ev/triage", "is_dir": true, "status": "read"},
                {"id": 9}
            ],
            "last_run": {"rows": 5},
            "window": {"view": "galaxy", "host": "WS01", "filters": ["contains=process:x", 7], "pinned": true},
            "later_key": [1, {"x": 2}]
        });
        std::fs::write(&file, serde_json::to_string_pretty(&later).unwrap()).unwrap();
        let mut c = Case::load(&file).expect("one value of another type does not make the case unread");
        // the rest is read as usual; the parts not read have their defaults
        assert_eq!((c.created.as_str(), c.timeline.as_str(), c.name.as_str()), ("2026-11-01T00:00:00Z", "acme.csv", "acme"));
        assert_eq!((c.settings.hunt, c.settings.tz.as_str()), (false, "Europe/Madrid"), "what reads is read");
        assert_eq!((c.settings.carve, c.settings.modules.as_str(), c.settings.threads), (false, "all", 0), "what does not has its default");
        assert_eq!(c.settings.other["pace"], 2);
        assert_eq!(c.evidence.len(), 2);
        assert_eq!((c.evidence[0].is_dir, c.evidence[0].status.as_str(), c.evidence[1].is_dir, c.evidence[1].status.as_str()), (false, "new", true, "read"));
        assert!(!c.settings.flags().iter().any(|f| f == "cloud"), "a word this caarea does not know is never handed to a run: {:?}", c.settings.flags());
        let said = c.unread();
        assert_eq!(said.len(), 8, "{:?}", said);
        for part in ["`name` holds 7", "`settings.carve` holds \"deep\"", "`settings.modules` holds \"cloud\"", "`settings.threads` holds \"many\"", "`evidence[0].is_dir` holds \"no\"", "`evidence[0].status` holds 4", "`window.view` holds \"galaxy\"", "`window.filters[1]` holds 7"] {
            assert!(said.iter().any(|l| l.starts_with("[W-STATE-11]") && l.contains(part)), "{part}: {:?}", said);
        }
        // written with nothing changed: every value found is as found (the settings the file
        // did not have are written with their defaults, as always)
        let same = |back: &Value, want: &Value| {
            for (k, v) in want.as_object().unwrap() {
                if k == "settings" {
                    for (sk, sv) in v.as_object().unwrap() {
                        assert_eq!(&back["settings"][sk], sv, "settings.{sk}");
                    }
                } else {
                    assert_eq!(&back[k], v, "{k}");
                }
            }
            assert_eq!(back.as_object().unwrap().len(), want.as_object().unwrap().len(), "{back}");
        };
        same(&c.json(), &later);
        c.save().unwrap();
        same(&on_disk(&file), &later);
        // the window changes what it does read, and saves: the parts not read are as found
        c.settings.hunt = true;
        c.settings.tz = "UTC".into();
        c.evidence[1].status = "new".into();
        c.evidence.insert(0, Evidence::new("/ev/first.vmdk", false));
        c.other.insert("window".into(), window_kept(c.other.get("window"), "hunt", Some("SRV01"), &["contains=command:-enc".to_string()]));
        c.save().unwrap();
        let back = on_disk(&file);
        let mut want = later.clone();
        want["settings"]["hunt"] = json!(true);
        want["settings"]["tz"] = json!("UTC");
        want["evidence"] = json!([{"path": "/ev/first.vmdk", "is_dir": false, "status": "new"}, {"path": "/ev/a.E01", "is_dir": "no", "status": 4, "sha256": "abc"}, {"id": 9}, {"path": "/ev/triage", "is_dir": true, "status": "new"}]);
        want["window"] = json!({"view": "galaxy", "host": "SRV01", "filters": ["contains=command:-enc", 7], "pinned": true});
        for k in ["carve", "hunt", "modules", "threads", "tz", "pace"] {
            assert_eq!(back["settings"][k], want["settings"][k], "{k}: \"carve\": \"deep\", \"modules\": \"cloud\" and \"threads\": \"many\" are as found, never the defaults");
        }
        assert_eq!(back["name"], 7);
        assert_eq!(back["window"], want["window"], "the view this caarea has no name for stays, with the filter it cannot read and the key it does not know");
        let ev = back["evidence"].as_array().unwrap();
        assert!(ev.contains(&json!({"path": "/ev/a.E01", "is_dir": "no", "status": 4, "sha256": "abc"})), "a piece of evidence keeps its parts wherever it is in the list now: {back}");
        assert!(ev.contains(&json!({"id": 9})) && ev.contains(&json!({"path": "/ev/first.vmdk", "is_dir": false, "status": "new"})) && ev.contains(&json!({"path": "/ev/triage", "is_dir": true, "status": "new"})), "{back}");
        assert_eq!((back["later_key"].clone(), back["last_run"].clone()), (later["later_key"].clone(), later["last_run"].clone()));
        // a change made here to the very part that was not read is not kept
        c.settings.threads = 8;
        c.name = "renamed".into();
        c.save().unwrap();
        let back = on_disk(&file);
        assert_eq!((back["settings"]["threads"].clone(), back["name"].clone()), (json!("many"), json!(7)));
        // opened again: the same parts, the same warnings
        let again = Case::load(&file).unwrap();
        assert_eq!(again.unread().len(), 8);
        assert_eq!(again.json(), back);
        // a whole key of another type: the settings as a text, the evidence as a number
        let odd = json!({"caarea_case": 1, "name": "acme", "timeline": "acme.csv", "settings": "fast", "evidence": 3, "window": [1], "agentc00pr": "x"});
        std::fs::write(&file, odd.to_string()).unwrap();
        let mut c = Case::load(&file).unwrap();
        assert_eq!((c.settings.clone(), c.evidence.len()), (Settings::default(), 0));
        assert_eq!(c.unread().len(), 4, "{:?}", c.unread());
        c.other.insert("window".into(), window_kept(c.other.get("window"), "hunt", None, &[]));
        c.created = "2026-12-01T00:00:00Z".into();
        c.save().unwrap();
        let back = on_disk(&file);
        assert_eq!((back["settings"].clone(), back["evidence"].clone(), back["window"].clone(), back["agentc00pr"].clone()), (json!("fast"), json!(3), json!([1]), json!("x")));
        assert_eq!(back["created"], "2026-12-01T00:00:00Z");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn how_the_window_was_left_is_written_over_what_was_there() {
        let f = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<String>>();
        assert_eq!(window_kept(None, "timeline", None, &[]), json!({"view": "timeline", "host": null, "filters": []}));
        assert_eq!(window_kept(Some(&Value::Null), "hunt", Some("WS01"), &f(&["contains=x"])), json!({"view": "hunt", "host": "WS01", "filters": ["contains=x"]}));
        // what reads is replaced; a key caarea does not know stays
        let was = json!({"view": "processes", "host": "SRV01", "filters": ["contains=process:a"], "pinned": true, "zoom": {"x": 2}});
        assert_eq!(window_kept(Some(&was), "hunt", None, &f(&["not-contains=host:SRV01"])), json!({"view": "hunt", "host": null, "filters": ["not-contains=host:SRV01"], "pinned": true, "zoom": {"x": 2}}));
        // what does not read stays as found
        let was = json!({"view": 3, "host": ["a"], "filters": "all"});
        assert_eq!(window_kept(Some(&was), "hunt", Some("WS01"), &f(&["contains=x"])), was);
        let was = json!({"view": "Hunt", "filters": [{"glob": "*"}, "contains=process:a", "matches=^a", "contains="]});
        assert_eq!(window_kept(Some(&was), "timeline", None, &f(&["contains=y"])), json!({"view": "Hunt", "host": null, "filters": ["contains=y", {"glob": "*"}, "matches=^a", "contains="]}));
        // every filter this caarea writes is one it reads, and the check of what reads is the one of the window
        for spec in ["contains=process:whoami", "not-contains=host:SRV01", "contains=free text", "contains=command: -enc ", "glob=*.exe", "contains=", "matches", "", "contains =x", "not-contains=   "] {
            assert_eq!(state::filter_reads(spec), super::super::data::Clause::parse(spec).is_ok(), "`{spec}`");
        }
        for view in state::VIEWS {
            assert_eq!(super::super::View::of(Some(view)).word(), view);
        }
    }
}
