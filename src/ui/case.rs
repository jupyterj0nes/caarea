//! The case file, `<name>.caarea`: what the case is made of (its evidence, how it is read)
//! and how the window was left. JSON, written through a temporary file. The timeline of the
//! case is `<name>.csv` next to it, in the nineteen columns every tool of the family opens.
//! A key caarea does not know (another tool's, a later version's) is kept as it is, at the
//! top of the file, inside its settings and inside each piece of evidence. Another program
//! (agentc00pr, a second window) may write the file while it is open here: a save reads it
//! again and changes only what this window changed.

use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};

pub const EXTENSION: &str = "caarea";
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
        }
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

    pub fn load(file: &Path) -> Result<Case, String> {
        let text = std::fs::read_to_string(file).map_err(|e| format!("{}: {}", file.display(), e))?;
        let v: Value = serde_json::from_str(&text).map_err(|e| format!("{}: not a case of caarea ({})", file.display(), e))?;
        let Some(map) = v.as_object() else { return Err(format!("{}: not a case of caarea", file.display())) };
        match map.get("caarea_case").and_then(|x| x.as_u64()) {
            Some(n) if n <= FORMAT => {}
            Some(n) => return Err(format!("{}: written by a later caarea (case format {}), this one reads {}", file.display(), n, FORMAT)),
            None => return Err(format!("{}: not a case of caarea", file.display())),
        }
        let mut case = Case::new(file);
        case.take(map);
        case.on_disk = v;
        Ok(case)
    }

    /// Takes what a case file holds: what caarea knows into its fields, the rest kept beside.
    fn take(&mut self, map: &Map<String, Value>) {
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
        Value::Object(m)
    }

    /// Writes the case: to a file beside it, then in its place. The file is read again
    /// first: what another program wrote into it since this window read it stays, and the
    /// case takes it in; what this window changed is written over it.
    pub fn save(&mut self) -> Result<(), String> {
        let ours = self.json();
        let theirs = std::fs::read_to_string(&self.file).ok().and_then(|text| serde_json::from_str::<Value>(&text).ok()).filter(|v| v.is_object());
        let out = match theirs {
            Some(theirs) if theirs != self.on_disk => merged(&self.on_disk, &ours, &theirs, true),
            _ => ours,
        };
        let text = serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?;
        // a name of its own: two windows that save at once do not write the same file
        let tmp = super::data::temp_beside(&self.file, "tmp");
        std::fs::write(&tmp, text).and_then(|_| std::fs::rename(&tmp, &self.file)).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            format!("{}: {}", self.file.display(), e)
        })?;
        if let Some(map) = out.as_object() {
            self.take(map);
        }
        self.on_disk = out;
        Ok(())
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

/// The case a timeline belongs to: `<stem>.caarea` next to it, when its timeline is that file.
pub fn case_of_timeline(timeline: &Path) -> Option<PathBuf> {
    let file = timeline.with_extension(EXTENSION);
    let case = Case::load(&file).ok()?;
    let same = |a: &Path, b: &Path| a.file_name().map(|n| n.to_string_lossy().to_lowercase()) == b.file_name().map(|n| n.to_string_lossy().to_lowercase());
    same(&case.timeline_path(), timeline).then_some(file)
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
}
