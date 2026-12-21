//! `caarea --state TIMELINE.csv --state-adopt FILE…`: take files that an older caarea wrote
//! for a timeline into what is kept for this one.
//!
//! The files may be in another folder and carry the name of another timeline: a program
//! that copies a timeline somewhere (agentc00pr importing it into a case) gives the files
//! that were next to the original, and caarea, which owns their format, reads them, checks
//! them and puts them where it keeps things for the copy: the `case.agentc00pr` of the case
//! the copy is inside of (its tables in the cache of that case), or `BASE.caarea` next to
//! it. It is a copy: the files given are never changed or removed.
//!
//! What each file is is told by its content, and by the end of its name where the content
//! does not say:
//!
//! | file | kind | what is done |
//! |---|---|---|
//! | a CSV whose header is the one of the process table (`NAME.procs.csv`) | `procs_table` | goes under `procs`, when it has a line for exactly each row of this timeline that starts a process |
//! | a CSV whose header is the one of the findings (`NAME.hunt.csv`) | `hunt_table` | goes under `hunt`, when each finding is of a row of this timeline |
//! | `NAME.caarea` | `state` | caarea's own file of another timeline: each of its keys goes under the same key, but `timeline`, which names the other one; its tables only when they are of this content |
//! | `NAME.agentc00pr` | `agentc00pr_state` | a per-timeline file of agentc00pr's of before: the keys of its `caarea` object, the same way |
//! | a `.json` that says `"tool": "caarea"` and `"cache_format"` | `cache` | the tables a case kept in its cache: `procs` and `hunt`, the same way |
//! | anything else | `other` | nothing: it is not caarea's (`not_mine`) |
//!
//! A table is taken only when it is of the rows of this timeline. The timeline is read once
//! for that, from start to end, without a window: which rows start a process, the time of
//! every row, and the mark of its content ([`state::Print`]) the table is then kept with.
//!
//! A key the timeline already has is never written over. A table already kept that is of
//! this content is never written over either; one that is of another content, or does not
//! unpack, is never used by anything (`W-STATE-06`, `W-STATE-08`) and gives way to a table
//! that fits. Each writing is one, under the lock of its file, and what is there is decided
//! inside it, so another program writing at the same moment loses nothing and no key is
//! taken twice. Nothing is written when nothing is taken: a second run leaves the files as
//! they are, byte for byte.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};

use crate::hunt::tree::is_process_start;
use crate::state::{self, Print};

/// The version of the JSON this prints (`caarea_adopt`).
pub const FORMAT: u32 = 1;

/// The exit code of the command when what is kept could not be written.
pub const EXIT_NOT_WRITTEN: i32 = 3;

/// What happened to one file given.
#[derive(Clone, Debug, PartialEq)]
pub struct File {
    /// the file, as given
    pub path: String,
    /// `procs_table`, `hunt_table`, `state`, `agentc00pr_state`, `cache`, `other`
    pub kind: &'static str,
    /// `taken`, `kept_existing`, `empty`, `unreadable`, `not_mine`, `stale`, `not_written`
    /// (`document` is in the list of the family and no file of caarea's is one)
    pub outcome: &'static str,
    /// the code of why it was not taken; None when it was
    pub code: Option<&'static str>,
    /// the key it goes under, for a file that holds one key
    pub key: Option<&'static str>,
    /// the keys written for the timeline from this file
    pub keys_taken: Vec<String>,
    /// the keys the timeline already had, left as they were
    pub keys_kept: Vec<String>,
    /// the tables of the file that are of another content of the timeline, or do not
    /// unpack: not taken
    pub keys_stale: Vec<String>,
    /// the parts of the file this caarea does not read (`settings.threads`): taken as
    /// found with the rest, each said with `W-STATE-11`
    pub unread: Vec<String>,
    /// a sentence on it
    pub detail: String,
}

/// What `--state-adopt` did.
#[derive(Clone, Debug, PartialEq)]
pub struct Report {
    pub timeline: String,
    /// the file what is kept for the timeline is in
    pub kept_in: String,
    /// inside an agentc00pr case, the timeline's key in that file
    pub slot: Option<String>,
    /// inside an agentc00pr case, the file of its cache the tables are in
    pub tables_in: Option<String>,
    /// whether anything was written
    pub changed: bool,
    /// Some: what is kept could not be written, with why (its code in front)
    pub error: Option<String>,
    pub files: Vec<File>,
}

impl Report {
    /// The result for a program: one object, a `files` list with one object a file given,
    /// in the order given.
    pub fn json(&self) -> Value {
        json!({
            "caarea_adopt": FORMAT,
            "timeline": self.timeline,
            "kept_in": self.kept_in,
            "slot": self.slot,
            "tables_in": self.tables_in,
            "changed": self.changed,
            "rev": crate::casefile::rev(Path::new(&self.kept_in)),
            "error": self.error,
            "files": self.files.iter().map(|f| json!({
                "path": f.path,
                "kind": f.kind,
                "outcome": f.outcome,
                "code": f.code,
                "key": f.key,
                "keys_taken": f.keys_taken,
                "keys_kept": f.keys_kept,
                "keys_stale": f.keys_stale,
                "unread": f.unread,
                "detail": f.detail,
            })).collect::<Vec<_>>(),
        })
    }

    /// The same for a person: where it is kept, a line a file, and a count.
    pub fn lines(&self) -> Vec<String> {
        let mut out = vec![format!("Timeline: {}", self.timeline), format!("Kept in: {}{}", self.kept_in, self.slot.as_ref().map(|s| format!(" under timelines[\"{}\"].{}", s, state::TOOL)).unwrap_or_default())];
        if let Some(cache) = &self.tables_in {
            out.push(format!("Tables: {}", cache));
        }
        for f in &self.files {
            out.push(format!("{}: {}: {}{}", f.path, f.outcome, f.detail, f.code.map(|c| format!(" [{c}]")).unwrap_or_default()));
        }
        let taken = self.files.iter().filter(|f| f.outcome == "taken").count();
        out.push(match &self.error {
            Some(e) => format!("Not written: {}", e),
            None if self.changed => format!("{} of {} file(s) taken; the files given are as they were", taken, self.files.len()),
            None => format!("Nothing taken of {} file(s): what is kept was not written; the files given are as they were", self.files.len()),
        });
        out
    }
}

/// The header of a process table an older caarea wrote before sessions were kept.
const PROCS_HEADER_BEFORE: &str = "row,parent_row,parent_state,ppid,exit";

/// The records of a CSV text: a line break inside quotes is part of its field. Blank
/// records are left out.
fn records(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let (mut start, mut quoted) = (0, false);
    let bytes = text.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'"' => quoted = !quoted,
            b'\n' | b'\r' if !quoted => {
                if i > start {
                    out.push(&text[start..i]);
                }
                start = i + 1;
            }
            _ => {}
        }
    }
    if start < text.len() {
        out.push(&text[start..]);
    }
    out
}

/// The fields of one record, as texts.
fn fields(record: &str) -> Vec<String> {
    let mut out = Vec::new();
    let (mut start, mut quoted) = (0, false);
    for (i, b) in record.bytes().enumerate() {
        if b == b'"' {
            quoted = !quoted;
        } else if b == b',' && !quoted {
            out.push(state::unquoted(record[start..i].as_bytes()));
            start = i + 1;
        }
    }
    out.push(state::unquoted(record[start..].as_bytes()));
    out
}

/// A table read from a file or from a record, before it is known whether it fits.
struct Table {
    key: &'static str,
    /// its first line, and the others, as `state::table_record` takes them
    header: String,
    lines: Vec<String>,
    /// procs: the row of each line, and for each line that names its creator's row, that
    /// row and the creator PID
    rows: Vec<u64>,
    parents: Vec<(u64, u32)>,
    /// hunt: the time of each finding
    times: Vec<String>,
}

/// Whether the first line of a CSV is the header of a process table.
fn is_procs_header(head: &str) -> bool {
    let head = head.trim().trim_start_matches('\u{feff}');
    head == crate::hunt::tree::PROCESS_TABLE_HEADER || head == PROCS_HEADER_BEFORE
}

/// Whether the first line of a CSV is the header of the findings: `rank` first and
/// `time_created` twelfth, which is where the time of the row of each finding is read.
fn is_hunt_header(head: &str) -> bool {
    let f = fields(head.trim().trim_start_matches('\u{feff}'));
    f.len() >= 12 && f[0] == "rank" && f[11] == "time_created"
}

/// A process table out of its CSV text; an error says which line is not one of its lines.
fn procs_table(text: &str) -> Result<Table, String> {
    let mut lines = text.lines().filter(|l| !l.trim().is_empty());
    let header = lines.next().unwrap_or_default().trim_start_matches('\u{feff}').trim_end().to_string();
    let mut t = Table { key: "procs", header, lines: Vec::new(), rows: Vec::new(), parents: Vec::new(), times: Vec::new() };
    for (n, line) in lines.enumerate() {
        let line = line.trim_end();
        let f: Vec<&str> = line.split(',').collect();
        let bad = || format!("its line {} (`{}`) is not a line of a process table (row,parent_row,parent_state,ppid,exit,session)", n + 2, line.chars().take(60).collect::<String>());
        if f.len() < 5 || !matches!(f[2].trim(), "found" | "exited" | "unknown") {
            return Err(bad());
        }
        let ppid = f[3].trim().parse::<u32>().map_err(|_| bad())?;
        t.rows.push(f[0].trim().parse::<u64>().map_err(|_| bad())?);
        if !f[1].trim().is_empty() {
            t.parents.push((f[1].trim().parse::<u64>().map_err(|_| bad())?, ppid));
        }
        t.lines.push(line.to_string());
    }
    Ok(t)
}

/// The findings out of their CSV text; an error says which record is not a finding.
fn hunt_table(text: &str) -> Result<Table, String> {
    let mut lines = text.lines();
    let header = lines.next().unwrap_or_default().trim_start_matches('\u{feff}').trim_end().to_string();
    let mut t = Table { key: "hunt", header, lines: lines.map(|l| l.to_string()).collect(), rows: Vec::new(), parents: Vec::new(), times: Vec::new() };
    // (a blank line at the end is not a line of the table)
    while t.lines.last().is_some_and(|l| l.trim().is_empty()) {
        t.lines.pop();
    }
    for (n, record) in records(text).into_iter().enumerate().skip(1) {
        let f = fields(record);
        if f.len() < 12 {
            return Err(format!("its record {} has {} fields, and a finding has the time of its row in the twelfth", n + 1, f.len()));
        }
        t.times.push(f[11].clone());
    }
    Ok(t)
}

/// What a file given is, before the timeline is looked at.
enum Seen {
    /// nothing to write for it
    Done(File),
    /// keys to take (not tables), and tables to check against the timeline
    Holds(File, Vec<(String, Value)>, Vec<Found>),
}

/// A table found in a file given.
enum Found {
    /// read from a CSV: to be packed when it fits
    Csv(Table),
    /// a record of a file of caarea's: taken as it is when it is of this content
    Record(&'static str, Value),
    /// a record that is not one
    Broken(&'static str, String),
}

fn name_lower(path: &Path) -> String {
    path.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default()
}

fn look(given: &str) -> Seen {
    let path = Path::new(given);
    let name = name_lower(path);
    let ends = |end: &str| name.ends_with(end) && name.len() > end.len();
    let by_name = if ends(".procs.csv") {
        "procs_table"
    } else if ends(".hunt.csv") {
        "hunt_table"
    } else if ends(&format!(".{}", state::EXT)) {
        "state"
    } else if ends(&format!(".{}", state::AGENT_EXT)) {
        "agentc00pr_state"
    } else {
        "other"
    };
    let file = |kind: &'static str, outcome: &'static str, code: Option<&'static str>, detail: String| File { path: given.to_string(), kind, outcome, code, key: None, keys_taken: Vec::new(), keys_kept: Vec::new(), keys_stale: Vec::new(), unread: Vec::new(), detail };
    let done = |kind, outcome, code, detail: String| Seen::Done(file(kind, outcome, Some(code), detail));
    let not_mine = |why: &str| done("other", "not_mine", state::W_ADOPT_NOT_MINE, format!("not taken: {why}. The files caarea keeps things in are NAME.procs.csv, NAME.hunt.csv, NAME.caarea, a per-timeline NAME.agentc00pr and the file of a case's cache. It is left as it is"));
    if !path.is_file() {
        if by_name == "other" && !path.exists() {
            return not_mine("by its name it is not a file of caarea's, and it is not there");
        }
        return done(by_name, "unreadable", state::E_ADOPT, "not taken: it is not there, or is not a file".to_string());
    }
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) => return done(by_name, "unreadable", state::E_ADOPT, format!("not taken: it cannot be read ({e})")),
    };
    let text = String::from_utf8_lossy(&bytes);
    let blank = text.trim_start_matches('\u{feff}').trim().is_empty();
    let csv = ends(".csv") || ends(".tsv") || ends(".txt");
    // a table: told by its header, whatever its name
    if by_name == "procs_table" || by_name == "hunt_table" || csv {
        let head = text.lines().find(|l| !l.trim().is_empty()).unwrap_or_default();
        let kind = if is_procs_header(head) {
            "procs_table"
        } else if is_hunt_header(head) {
            "hunt_table"
        } else if by_name == "other" {
            return not_mine(if head.contains("\"timestamp\"") && head.contains("\"processname\"") { "it is a timeline, not a file kept for one" } else { "its first line is neither the header of a process table nor the one of the findings of the hunt" });
        } else if blank {
            return Seen::Done(File { key: Some(if by_name == "procs_table" { "procs" } else { "hunt" }), ..file(by_name, "empty", Some(state::W_ADOPT_EMPTY), "nothing in it to take (no bytes)".to_string()) });
        } else {
            let (key, want) = if by_name == "procs_table" { ("procs", crate::hunt::tree::PROCESS_TABLE_HEADER) } else { ("hunt", "rank,significant,...,time_created,...") };
            return Seen::Done(File { key: Some(key), ..file(by_name, "unreadable", Some(state::E_ADOPT), format!("not taken: it is not what its name says: its first line is not the header `{want}`. It is left as it is")) });
        };
        let (key, read) = if kind == "procs_table" { ("procs", procs_table(&text)) } else { ("hunt", hunt_table(&text)) };
        return match read {
            Err(why) => Seen::Done(File { key: Some(key), ..file(kind, "unreadable", Some(state::E_ADOPT), format!("not taken: {why}. It is left as it is")) }),
            Ok(table) => Seen::Holds(File { key: Some(key), ..file(kind, "taken", None, String::new()) }, Vec::new(), vec![Found::Csv(table)]),
        };
    }
    // an object: caarea's own file, caarea's key of a file of agentc00pr's, a cache of a case
    let whole = match serde_json::from_str::<Value>(text.trim_start_matches('\u{feff}')) {
        Ok(Value::Object(m)) => Some(m),
        _ => None,
    };
    let cache = whole.as_ref().is_some_and(|m| m.get("tool").and_then(|t| t.as_str()) == Some(state::TOOL) && m.contains_key("cache_format"));
    let kind = if cache { "cache" } else { by_name };
    if kind == "other" {
        return not_mine("by its name and its content it is not a file caarea keeps things in");
    }
    if blank {
        return done(kind, "empty", state::W_ADOPT_EMPTY, "nothing in it to take (no bytes)".to_string());
    }
    let Some(mut whole) = whole else {
        return done(kind, "unreadable", state::E_ADOPT, format!("not taken: [{}] it cannot be read as what caarea keeps (a JSON object). It is left as it is", state::E_CORRUPT));
    };
    if name == state::CASE_FILE || whole.contains_key("timelines") && whole.contains_key("agentc00pr_file") {
        return not_mine(&format!("{} is the file of a whole agentc00pr case, not of one timeline; caarea reads a timeline of that case from it where it is", state::CASE_FILE));
    }
    let object = if kind == "agentc00pr_state" {
        match whole.remove(state::TOOL) {
            None | Some(Value::Null) => return not_mine("it holds no `caarea` object, so nothing in it is caarea's"),
            Some(Value::Object(m)) => m,
            Some(_) => return done(kind, "unreadable", state::E_ADOPT, format!("not taken: [{}] its `caarea` key is not an object. It is left as it is", state::E_CORRUPT)),
        }
    } else {
        whole
    };
    let unread: Vec<String> = if cache { Vec::new() } else { state::unread(&object).iter().map(|u| u.path()).collect() };
    let mut pairs = Vec::new();
    let mut tables = Vec::new();
    for (k, v) in object {
        if v.is_null() {
            continue;
        }
        if let Some(key) = state::TABLE_KEYS.iter().find(|t| **t == k) {
            tables.push(if v.is_object() { Found::Record(key, v) } else { Found::Broken(key, "is not the record of a table".to_string()) });
        } else if !cache && k != "timeline" {
            pairs.push((k, v));
        }
    }
    if pairs.is_empty() && tables.is_empty() {
        return done(kind, "empty", state::W_ADOPT_EMPTY, if cache { "nothing in it to take (no table)".to_string() } else { "nothing in it to take (no key besides the one that names its timeline)".to_string() });
    }
    Seen::Holds(File { unread, ..file(kind, "taken", None, String::new()) }, pairs, tables)
}

/// What a reading of the timeline says of it: the mark of its content, the rows that start
/// a process (each with its PID), and which of the times asked about are the time of a row.
struct Read {
    print: Print,
    starts: Vec<u64>,
    pids: Vec<u32>,
    times: HashSet<String>,
}

/// Reads the timeline once, from start to end. An error when it is not a caarea timeline.
fn read_timeline(timeline: &Path, wanted: &HashSet<String>) -> Result<Read, String> {
    let file = std::fs::File::open(timeline).map_err(|e| format!("[{}] {} cannot be read: {}", state::E_NO_TIMELINE, timeline.display(), e))?;
    let mut starts = Vec::new();
    let mut pids = Vec::new();
    let mut times = HashSet::new();
    let mut header_ok = None;
    let print = Print::scan(file, &mut |row, rec, f| {
        let field = |i: usize| state::unquoted(&rec[f[i].0..f[i].1]);
        match row {
            None => header_ok = Some(f.len() >= 14 && field(0) == "timestamp" && field(7) == "processname" && field(8) == "parentprocessname" && field(12) == "commandline"),
            Some(row) => {
                if is_process_start(&field(2)) {
                    starts.push(row);
                    pids.push(field(11).trim().parse::<u32>().unwrap_or(0));
                }
                if !wanted.is_empty() {
                    let time = field(0);
                    if wanted.contains(&time) {
                        times.insert(time);
                    }
                }
            }
        }
    })
    .map_err(|e| format!("[{}] {} cannot be read: {}", state::E_NO_TIMELINE, timeline.display(), e))?;
    match header_ok {
        Some(true) => Ok(Read { print, starts, pids, times }),
        Some(false) => Err(format!("[{}] {} is not a caarea timeline (its header is not the one of docs/csv-format.md): nothing is taken for it", state::E_NO_TIMELINE, timeline.display())),
        None => Err(format!("[{}] {} is empty: it is not a caarea timeline, and nothing is taken for it", state::E_NO_TIMELINE, timeline.display())),
    }
}

/// Whether a table fits the rows read; the reason when it does not.
fn fits(table: &Table, read: &Read) -> Result<(), String> {
    if table.key == "procs" {
        let mut rows = table.rows.clone();
        rows.sort_unstable();
        let unique = rows.windows(2).all(|w| w[0] != w[1]);
        if !unique || rows != read.starts {
            return Err(format!("it has {} line(s), and this timeline has {} row(s) that start a process{}: a process table has one line for each of those rows and for no other", table.rows.len(), read.starts.len(), if rows.len() == read.starts.len() { ", not the same rows" } else { "" }));
        }
        for (parent, ppid) in &table.parents {
            match read.starts.binary_search(parent) {
                Err(_) => return Err(format!("it names row {} as a creator, and that row of this timeline starts no process", parent)),
                // the creator was found by its PID (or by its GUID, which is of the same
                // process): the row named has that PID in the timeline
                Ok(i) if *ppid > 0 && read.pids[i] > 0 && read.pids[i] != *ppid => return Err(format!("it names row {} as the creator with PID {}, and that row of this timeline is of PID {}", parent, ppid, read.pids[i])),
                Ok(_) => {}
            }
        }
        return Ok(());
    }
    match table.times.iter().find(|t| !read.times.contains(*t)) {
        Some(t) => Err(format!("it has a finding at {}, and no row of this timeline has that time", if t.is_empty() { "no time" } else { t })),
        None => Ok(()),
    }
}

/// Whether a table already kept is one that is used: of this content, and it unpacks.
fn usable(record: &Value, print: Option<&Print>) -> bool {
    print.is_some_and(|p| p.is(record.get("of"))) && state::table_text(record).is_ok()
}

/// What the writing did with one key of one file.
#[derive(Clone, PartialEq)]
enum Did {
    Taken,
    /// taken over a table kept that nothing used (of another content, or broken)
    Replaced,
    /// already there; whether what is there is what the file holds
    Kept(bool),
}

/// Take the files given into what is kept for `timeline` (see the module). Nothing is
/// written when nothing is to be taken, and the files given are only read. An error
/// (`E-STATE-15`) when the timeline is not there or is not a caarea timeline: nothing is
/// looked at then.
pub fn adopt(timeline: &Path, files: &[String]) -> Result<Report, String> {
    if !timeline.is_file() {
        return Err(format!("[{}] --state-adopt: {} is not there: name the timeline CSV the files are taken for with --state", state::E_NO_TIMELINE, timeline.display()));
    }
    let seen: Vec<Seen> = files.iter().map(|f| look(f)).collect();
    // the timeline is read when a table is to be checked against it, once
    let any_table = seen.iter().any(|s| matches!(s, Seen::Holds(_, _, tables) if !tables.is_empty()));
    let read = if any_table {
        let wanted: HashSet<String> = seen
            .iter()
            .flat_map(|s| match s {
                Seen::Holds(_, _, tables) => tables.iter().collect::<Vec<_>>(),
                _ => Vec::new(),
            })
            .flat_map(|t| match t {
                Found::Csv(t) => t.times.clone(),
                _ => Vec::new(),
            })
            .collect();
        Some(read_timeline(timeline, &wanted)?)
    } else {
        None
    };
    let print = read.as_ref().map(|r| r.print);
    // each file: the keys it gives, tables checked and packed
    let mut plans: Vec<(File, Vec<(String, Value)>)> = Vec::new();
    for s in seen {
        let (mut file, mut pairs, tables) = match s {
            Seen::Done(file) => {
                plans.push((file, Vec::new()));
                continue;
            }
            Seen::Holds(file, pairs, tables) => (file, pairs, tables),
        };
        let mut why_not = Vec::new();
        for found in tables {
            let Some(read) = read.as_ref() else { continue };
            match found {
                Found::Csv(table) => match fits(&table, read) {
                    Ok(()) => match state::table_record(&read.print, timeline, &table.header, &table.lines) {
                        Ok(record) => pairs.push((table.key.to_string(), record)),
                        Err(e) => why_not.push((table.key, format!("it could not be packed ({e})"), state::E_ADOPT)),
                    },
                    Err(why) => why_not.push((table.key, why, state::W_STALE)),
                },
                Found::Record(key, record) => {
                    if !read.print.is(record.get("of")) {
                        let rows = record.get("of").and_then(|o| o.get("rows")).and_then(|r| r.as_u64()).map_or("?".to_string(), |r| r.to_string());
                        why_not.push((key, format!("its `{}` table was worked out from another content of the timeline ({} rows then, {} in this one)", key, rows, read.print.rows), state::W_STALE));
                        continue;
                    }
                    match state::table_text(&record) {
                        Ok(text) => {
                            let head = text.lines().next().unwrap_or_default();
                            if (key == "procs" && is_procs_header(head)) || (key == "hunt" && is_hunt_header(head)) {
                                // (the record says which timeline it is of: this one now)
                                let mut record = record;
                                record["of"] = read.print.json(timeline);
                                pairs.push((key.to_string(), record));
                            } else {
                                why_not.push((key, format!("its `{}` table does not open with the header of that table", key), state::W_TABLE));
                            }
                        }
                        Err(e) => why_not.push((key, format!("its `{}` table does not read back: {}", key, e), state::W_TABLE)),
                    }
                }
                Found::Broken(key, why) => why_not.push((key, format!("its `{}` {}", key, why), state::W_TABLE)),
            }
        }
        file.keys_stale = why_not.iter().map(|(k, _, _)| k.to_string()).collect();
        if pairs.is_empty() {
            // nothing of it can be taken: a table that does not fit
            let (_, why, code) = why_not.first().cloned().unwrap_or(("", "nothing in it to take".to_string(), state::W_ADOPT_EMPTY));
            file.outcome = match code {
                c if c == state::W_STALE => "stale",
                c if c == state::W_ADOPT_EMPTY => "empty",
                _ => "unreadable",
            };
            file.code = Some(code);
            file.detail = format!("not taken: {why}. It is left as it is");
        } else if !why_not.is_empty() {
            file.detail = why_not.iter().map(|(_, why, code)| format!("{why} [{code}]: not taken")).collect::<Vec<_>>().join("; ");
        }
        plans.push((file, pairs));
    }
    let wanted = plans.iter().any(|(_, pairs)| !pairs.is_empty());
    // a file given that is one of this timeline's own places of before is copied like the
    // others: `settle` would move it, and remove it (the same file through a link or a
    // mapped folder is the same file)
    let abs = |p: &Path| std::fs::canonicalize(p).or_else(|_| std::path::absolute(p)).unwrap_or_else(|_| p.to_path_buf());
    let own_places: Vec<PathBuf> = [Some(state::own_path(timeline)), state::doubled_path(timeline), Some(state::old_agent_path(timeline))].into_iter().flatten().map(|p| abs(&p)).collect();
    let one_is_own = files.iter().any(|f| own_places.contains(&abs(Path::new(f))));
    let mut error: Option<String> = None;
    let home = if wanted && !one_is_own {
        state::settle(timeline).unwrap_or_else(|e| {
            error = Some(e.to_string());
            state::home_of(timeline)
        })
    } else {
        state::home_of(timeline)
    };
    // (outside a case a file under this timeline's name can be another timeline's)
    if error.is_none() && wanted && !home.in_case() {
        match state::read_at(&home) {
            Ok(Some(there)) if !state::is_of(&there, timeline) => error = Some(format!("[{}] {} is the file of another timeline: nothing of {} is written to it. Rename one of the two timelines", state::E_OTHER, home, timeline.display())),
            Err(e) => error = Some(e.to_string()),
            _ => {}
        }
    }
    let in_case = home.in_case();
    let is_table = |k: &str| state::TABLE_KEYS.contains(&k);
    let name = timeline.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    let did: std::sync::Mutex<Vec<(usize, String, Did)>> = std::sync::Mutex::new(Vec::new());
    // one key into an object, never over what is kept there and used
    let put = |m: &mut Map<String, Value>, i: usize, k: &str, v: &Value, did: &mut Vec<(usize, String, Did)>| match m.get(k) {
        Some(had) if !had.is_null() && (!is_table(k) || usable(had, print.as_ref())) => did.push((i, k.to_string(), Did::Kept(had == v))),
        Some(had) if !had.is_null() => {
            m.insert(k.to_string(), v.clone());
            did.push((i, k.to_string(), Did::Replaced));
        }
        _ => {
            m.insert(k.to_string(), v.clone());
            did.push((i, k.to_string(), Did::Taken));
        }
    };
    if wanted && error.is_none() {
        // what is remembered (and, outside a case, the tables with it): one writing
        let here = |k: &str| !in_case || !is_table(k);
        if plans.iter().any(|(_, pairs)| pairs.iter().any(|(k, _)| here(k))) {
            let wrote = state::update_at(&home, &|m| {
                // (the routine may run this more than once: what counts is the last run)
                let mut did = did.lock().unwrap_or_else(|e| e.into_inner());
                did.retain(|(_, k, _)| !here(k));
                let before = m.len();
                for (i, (_, pairs)) in plans.iter().enumerate() {
                    for (k, v) in pairs.iter().filter(|(k, _)| here(k)) {
                        put(m, i, k, v, &mut did);
                    }
                }
                if m.len() > before && !m.contains_key("timeline") && (!in_case || m.keys().any(|k| !is_table(k))) {
                    m.insert("timeline".to_string(), Value::from(name.clone()));
                }
            });
            if let Err(e) = wrote {
                error = Some(e.to_string());
                did.lock().unwrap_or_else(|e| e.into_inner()).retain(|(_, k, _)| !here(k));
            }
        }
        // inside a case, the tables: into its cache, one writing under the lock of that file
        if error.is_none() && in_case && plans.iter().any(|(_, pairs)| pairs.iter().any(|(k, _)| is_table(k))) {
            let wrote = state::cache_update(timeline, &|tables| {
                let mut did = did.lock().unwrap_or_else(|e| e.into_inner());
                did.retain(|(_, k, _)| !is_table(k));
                for (i, (_, pairs)) in plans.iter().enumerate() {
                    for (k, v) in pairs.iter().filter(|(k, _)| is_table(k)) {
                        put(tables, i, k, v, &mut did);
                    }
                }
            });
            if let Err(e) = wrote {
                error = Some(e.to_string());
                did.lock().unwrap_or_else(|e| e.into_inner()).retain(|(_, k, _)| !is_table(k));
            }
        }
    }
    let did = did.into_inner().unwrap_or_else(|e| e.into_inner());
    let wrote_any = did.iter().any(|(_, _, d)| !matches!(d, Did::Kept(_)));
    // read back: every key taken is there as the file had it
    let back = if wrote_any { state::read_all(timeline).ok().flatten() } else { None };
    let place = home.to_string();
    let cache = state::cache_path(timeline).map(|p| p.display().to_string());
    let mut changed = false;
    let mut out = Vec::new();
    for (i, (mut file, pairs)) in plans.into_iter().enumerate() {
        if pairs.is_empty() {
            out.push(file);
            continue;
        }
        let mine: Vec<&(usize, String, Did)> = did.iter().filter(|(j, _, _)| *j == i).collect();
        let keys = |v: &[String]| v.iter().map(|k| format!("`{k}`")).collect::<Vec<_>>().join(", ");
        // the keys of the file that no writing got to: the writing they were for failed
        let unwritten: Vec<String> = pairs.iter().map(|(k, _)| k.clone()).filter(|k| !mine.iter().any(|(_, mk, _)| mk == k)).collect();
        if let Some(e) = error.as_ref().filter(|_| !unwritten.is_empty() && !mine.iter().any(|(_, _, d)| !matches!(d, Did::Kept(_)))) {
            file.outcome = "not_written";
            file.code = state::code_in(e).or(Some(state::E_WRITE));
            file.detail = format!("not taken: what is kept for the timeline could not be written ({e}). The file is as it was");
            out.push(file);
            continue;
        }
        let (mut same, mut lost, mut replaced) = (true, Vec::new(), Vec::new());
        for (_, k, d) in mine {
            match d {
                Did::Taken | Did::Replaced if back.as_ref().and_then(|b| b.get(k)) == pairs.iter().find(|(pk, _)| pk == k).map(|(_, v)| v) => {
                    file.keys_taken.push(k.clone());
                    if *d == Did::Replaced {
                        replaced.push(k.clone());
                    }
                }
                Did::Taken | Did::Replaced => lost.push(k.clone()),
                Did::Kept(s) => {
                    same &= *s;
                    file.keys_kept.push(k.clone());
                }
            }
        }
        let where_to = |ks: &[String]| match &cache {
            Some(c) if ks.iter().all(|k| is_table(k)) => c.clone(),
            Some(c) if ks.iter().any(|k| is_table(k)) => format!("{} (its tables into {})", place, c),
            _ => place.clone(),
        };
        let left = std::mem::take(&mut file.detail);
        let mut left = if left.is_empty() { String::new() } else { format!(". Of the same file: {left}") };
        if let Some(e) = error.as_ref().filter(|_| !unwritten.is_empty()) {
            left.push_str(&format!(". {} of the same file could not be written ({e})", keys(&unwritten)));
        }
        let unread = if file.unread.is_empty() { String::new() } else { format!(". This caarea does not read {} of it: taken as found with the rest, and said with {} when the timeline is opened", keys(&file.unread), state::W_UNREAD) };
        if !lost.is_empty() {
            file.outcome = "not_written";
            file.code = Some(state::E_ADOPT);
            file.detail = format!("not taken: {} was written into {} and did not read back the same. The file is as it was", keys(&lost), where_to(&lost));
            error = Some(format!("[{}] {} of {} did not read back the same from {}", state::E_ADOPT, keys(&lost), file.path, where_to(&lost)));
        } else if !file.keys_taken.is_empty() {
            changed = true;
            file.outcome = "taken";
            file.code = None;
            let kept = if file.keys_kept.is_empty() { String::new() } else { format!("; {} already kept for the timeline, left as kept", keys(&file.keys_kept)) };
            let over = if replaced.is_empty() { String::new() } else { format!(" (in the place of {} kept before, which was of another content of the timeline or did not unpack, and was not used)", keys(&replaced)) };
            file.detail = format!("read into {} as {}{}{}{}{}. The file is as it was", where_to(&file.keys_taken), keys(&file.keys_taken), over, kept, left, unread);
        } else {
            file.outcome = "kept_existing";
            file.code = Some(state::W_ADOPT_KEPT);
            file.detail = format!("not taken: {} already holds {} for this timeline{}, and what is kept is never written over{}. The file is as it was", where_to(&file.keys_kept), keys(&file.keys_kept), if same { " (the same as the file's)" } else { " (not the same as the file's: what was kept first, or written since)" }, left);
        }
        out.push(file);
    }
    let full = std::path::absolute(timeline).unwrap_or_else(|_| timeline.to_path_buf());
    Ok(Report { timeline: full.display().to_string(), kept_in: home.file.display().to_string(), slot: home.slot.clone(), tables_in: cache, changed, error, files: out })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_csv_is_read_record_by_record_with_what_its_quotes_hold() {
        let text = "a,\"b, with a comma\",c\r\n\r\n1,\"two\nlines, and \"\"quotes\"\"\",3\n\nlast";
        let recs = records(text);
        assert_eq!(recs.len(), 3);
        assert_eq!(fields(recs[0]), ["a", "b, with a comma", "c"]);
        assert_eq!(fields(recs[1]), ["1", "two\nlines, and \"quotes\"", "3"]);
        assert_eq!(fields(recs[2]), ["last"]);
        assert_eq!(records(""), Vec::<&str>::new());
    }

    #[test]
    fn a_table_is_told_by_its_header_and_each_of_its_lines_is_checked() {
        assert!(is_procs_header("row,parent_row,parent_state,ppid,exit,session") && is_procs_header("\u{feff}row,parent_row,parent_state,ppid,exit\r") && !is_procs_header("row,parent_row") && !is_procs_header(crate::hunt::FINDINGS_HEADER));
        assert!(is_hunt_header(crate::hunt::FINDINGS_HEADER) && !is_hunt_header("rank,significant") && !is_hunt_header(crate::hunt::tree::PROCESS_TABLE_HEADER) && !is_hunt_header(crate::timeline::HEADER));
        let t = procs_table("row,parent_row,parent_state,ppid,exit,session\r\n0,,unknown,4,,0x3e7\r\n\r\n5,0,found,10,2026-11-03T09:05:00.000000Z,\r\n9,5,exited,20,,\n").unwrap();
        assert_eq!((t.key, t.rows.clone(), t.parents.clone()), ("procs", vec![0, 5, 9], vec![(0, 10), (5, 20)]));
        assert_eq!((t.header.as_str(), t.lines.len(), t.lines[1].as_str()), ("row,parent_row,parent_state,ppid,exit,session", 3, "5,0,found,10,2026-11-03T09:05:00.000000Z,"));
        for bad in ["0,,weird,4,,", "x,,unknown,4,,", "0,y,found,4,,", "0,,unknown,-4,,", "0,,unknown", "0,,unknown,4"] {
            let e = procs_table(&format!("row,parent_row,parent_state,ppid,exit,session\n0,,unknown,4,,\n{bad}\n")).err().unwrap_or_else(|| panic!("`{bad}` was read as a line of a process table"));
            assert!(e.contains("its line 3") && e.contains("is not a line of a process table"), "{e}");
        }
        let text = format!("{}\n1,yes,,,85,high,39,\"PATH-SCRATCH\",\"tmp\",\"T1036\",\"x ran, from /tmp\",\"2026-11-03T09:00:09.100000Z\",\"WS01\",300,\"/tmp/x\"\n2,no,,,50,low,39,\"NAM\",\"tiny\",\"T1036\",\"a \"\"name\"\"\",\"2026-11-03T09:00:05.100000Z\",\"WS01\"\n", crate::hunt::FINDINGS_HEADER);
        let t = hunt_table(&text).unwrap();
        assert_eq!((t.key, t.lines.len(), t.times.clone()), ("hunt", 2, vec!["2026-11-03T09:00:09.100000Z".to_string(), "2026-11-03T09:00:05.100000Z".to_string()]));
        assert!(hunt_table(&format!("{}\n1,yes,short\n", crate::hunt::FINDINGS_HEADER)).err().unwrap().contains("its record 2 has 3 fields"));
        // only the header: a hunt that found nothing, a timeline in which nothing starts a process
        assert!(hunt_table(&format!("{}\n", crate::hunt::FINDINGS_HEADER)).unwrap().times.is_empty());
        assert!(procs_table("row,parent_row,parent_state,ppid,exit,session\n").unwrap().rows.is_empty());
    }

    #[test]
    fn a_table_fits_the_rows_read_or_says_why_not() {
        let read = Read { print: Print::default(), starts: vec![0, 5, 9], pids: vec![10, 20, 30], times: ["2026-11-03T09:00:09.100000Z".to_string()].into_iter().collect() };
        let procs = |text: &str| procs_table(&format!("row,parent_row,parent_state,ppid,exit,session\n{text}")).unwrap();
        assert_eq!(fits(&procs("9,5,found,20,,\n0,,unknown,4,,\n5,0,exited,10,,\n"), &read), Ok(()), "in any order");
        assert_eq!(fits(&procs("0,,unknown,4,,\n5,0,found,0,,\n9,5,found,20,,\n"), &read), Ok(()), "a source with no creator PID says 0");
        for (text, why) in [
            ("0,,unknown,4,,\n5,0,found,10,,\n", "it has 2 line(s), and this timeline has 3 row(s) that start a process"),
            ("0,,unknown,4,,\n5,0,found,10,,\n9,5,found,20,,\n12,,unknown,0,,\n", "it has 4 line(s)"),
            ("0,,unknown,4,,\n5,0,found,10,,\n8,5,found,20,,\n", "not the same rows"),
            ("0,,unknown,4,,\n5,0,found,10,,\n5,0,found,10,,\n", "one line for each of those rows"),
            ("0,,unknown,4,,\n5,3,found,10,,\n9,5,found,20,,\n", "it names row 3 as a creator, and that row of this timeline starts no process"),
            ("0,,unknown,4,,\n5,0,found,77,,\n9,5,found,20,,\n", "it names row 0 as the creator with PID 77, and that row of this timeline is of PID 10"),
        ] {
            let e = fits(&procs(text), &read).unwrap_err();
            assert!(e.contains(why), "{text}: {e}");
        }
        let hunt = |times: &[&str]| Table { key: "hunt", header: String::new(), lines: Vec::new(), rows: Vec::new(), parents: Vec::new(), times: times.iter().map(|t| t.to_string()).collect() };
        assert_eq!(fits(&hunt(&[]), &read), Ok(()));
        assert_eq!(fits(&hunt(&["2026-11-03T09:00:09.100000Z", "2026-11-03T09:00:09.100000Z"]), &read), Ok(()));
        assert!(fits(&hunt(&["2026-11-03T09:00:09.100000Z", "2027-01-01T00:00:00.000000Z"]), &read).unwrap_err().contains("a finding at 2027-01-01T00:00:00.000000Z"));
        assert!(fits(&hunt(&[""]), &read).unwrap_err().contains("no time"));
    }
}
