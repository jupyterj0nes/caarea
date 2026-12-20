//! What caarea keeps about a timeline, in one file.
//!
//! Where that file is depends on whether the timeline is inside a case of agentc00pr:
//!
//! - Outside a case: `DIR/BASE.caarea` next to the timeline `DIR/NAME.csv`, BASE being NAME
//!   without a `.caarea` at its end (`WS01.caarea.csv` -> `WS01.caarea`, not
//!   `WS01.caarea.caarea`). Made only when there is something to keep.
//! - Inside a case (one of the folders above the timeline holds a `case.json`; the nearest
//!   one is the case): ONE file for the whole case, `<case folder>/case.agentc00pr`, and
//!   nothing next to the timeline. Its layout:
//!   `{"agentc00pr_file": 2, "timelines": {"processed/WS01/caarea/WS01.csv": {"caarea": {...}}}}`,
//!   the key of a timeline being its path from the case folder, with forward slashes. caarea
//!   writes its own object alone: other top-level keys, other timelines and the objects of
//!   other tools under the same timeline stay as found. caarea never writes `case.json`.
//!   That file holds what is remembered, which is small. The two tables that can be worked
//!   out again from the evidence (`procs`, `hunt`: megabytes for a large timeline) are not
//!   in it: they are in `<case folder>/cache/caarea/<path of the timeline>.json`, the part
//!   of a case that may be deleted. To whoever calls this module they are keys of the one
//!   object like the others.
//!
//! Both files are written by `crate::casefile`, under a lock on the file itself, so that no
//! writing of another window or another tool is lost.
//!
//! The object is the same in both places. It names its timeline (`timeline`, the file name
//! of the CSV) and holds, each under its own key:
//!
//! - the case the window makes: `caarea_case`, `name`, `created`, `settings`, `evidence`,
//!   `last_run` (see `ui::case`), `window` (how the window was left) and `agentc00pr` (the
//!   case of agentc00pr the timeline was taken to)
//! - `procs`: the process table of `--process-tree` (see [`table_record`])
//! - `hunt`: the findings of `--hunt`
//!
//! One file, not one per record: no `NAME.procs.csv`, no `NAME.hunt.csv`. Whoever writes a
//! key leaves every other key as it was, the ones it does not know too. The nineteen columns
//! of the CSV are not touched by any of it.
//!
//! Two timelines of one folder can ask for the same name: `WS01.csv` and `WS01.caarea.csv`
//! both give `WS01.caarea`. The object says which timeline it is of, and `WS01.csv` has the
//! name: `WS01.caarea.csv` then keeps its part in `WS01.caarea.caarea`.
//!
//! Files of before are taken in, checked and removed (see [`settle`]): a `BASE.caarea`, a
//! doubled name or a per-timeline `NAME.agentc00pr` (a layout tried before, one file of
//! agentc00pr's for each timeline with caarea's part under `"caarea"`).

use serde_json::{json, Map, Value};
use std::io::{BufRead, Read, Write};
use std::path::{Path, PathBuf};

use crate::casefile;

/// An error of the file routine, with caarea's code for it.
fn said(e: casefile::Error) -> std::io::Error {
    match e {
        casefile::Error::Corrupt(p) => not_an_object(&p),
        casefile::Error::Write(p, e) => coded(E_WRITE, format!("{} cannot be written: {}. What is kept stays in memory until the window closes; check the folder's permissions and its free space", p.display(), e)),
        casefile::Error::Busy(p) => coded(E_BUSY, format!("{} was held by another program for more than {} seconds: caarea's part was not written. It is written at the next change, or try again when the other program is done", p.display(), casefile::WAIT.as_secs())),
        casefile::Error::Read(_, e) => e,
    }
}

/// The extension of caarea's own file.
pub const EXT: &str = "caarea";
/// The extension of agentc00pr's file.
pub const AGENT_EXT: &str = "agentc00pr";
/// caarea's key in agentc00pr's file.
pub const TOOL: &str = "caarea";
pub use crate::casefile::{case_of, CASE_FILE, CASE_FORMAT, CASE_MARK};
/// The keys of the object that are tables worked out from the evidence: inside a case they
/// are kept in the cache of the case, not in its one file.
pub const TABLE_KEYS: [&str; 2] = ["procs", "hunt"];

/// Where what caarea keeps of a timeline is: a file, and in the file of a case the key of
/// the timeline there (its path from the case folder, with forward slashes).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Home {
    pub file: PathBuf,
    pub slot: Option<String>,
}

impl Home {
    /// A file of caarea's own, the whole of it.
    pub fn own(file: &Path) -> Home {
        Home { file: file.to_path_buf(), slot: None }
    }

    /// For a message: the file, and the timeline's key when it is the file of a case.
    pub fn display(&self) -> &Home {
        self
    }

    /// Whether it is the file of a case of agentc00pr.
    pub fn in_case(&self) -> bool {
        self.slot.is_some()
    }
}

impl std::fmt::Display for Home {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.slot {
            Some(slot) => write!(f, "{} (timeline \"{}\")", self.file.display(), slot),
            None => write!(f, "{}", self.file.display()),
        }
    }
}

/// The place in the file of its case, for a timeline inside one.
pub fn case_home(timeline: &Path) -> Option<Home> {
    case_of(timeline).map(|(dir, slot)| Home { file: dir.join(CASE_FILE), slot: Some(slot) })
}

/// The file is there and is not what it should be (not JSON, not an object): it is left as
/// it is and nothing is written over it.
pub const E_CORRUPT: &str = "E-STATE-01";
/// The file could not be written (a folder without write permission, a full disk).
pub const E_WRITE: &str = "E-STATE-02";
/// An older file (the doubled name, a file of caarea's beside agentc00pr's, a `.procs.csv`
/// or a `.hunt.csv` of before) could not be taken into the one file: it is left where it is.
pub const E_ADOPT: &str = "E-STATE-03";
/// Another program kept writing the file while caarea tried to.
pub const E_BUSY: &str = "E-STATE-04";
/// `--state-part` names a part the file does not hold, or it has nowhere to be written.
pub const E_PART: &str = "E-STATE-05";
/// A table kept (the processes, the findings) was worked out from another content of the
/// timeline than the one read now: it is not used.
pub const W_STALE: &str = "W-STATE-06";
/// The file under the name this timeline would use is the one of another timeline.
pub const E_OTHER: &str = "E-STATE-07";
/// The folder gives no file locks (a network share): what caarea keeps is written and
/// checked by reading back, but two programs saving in the same instant could lose a change.
pub const W_NOLOCK: &str = "W-STATE-10";
/// A table kept cannot be read back (cut, or packed in a way this caarea does not know).
pub const W_TABLE: &str = "W-STATE-08";
/// The case was written by a later caarea, in a format this one does not read.
pub const E_LATER: &str = "E-STATE-09";

/// How a table is packed in its record: its CSV text, deflated, in base64.
pub const PACKING: &str = "csv.deflate.base64";

fn coded(code: &str, text: String) -> std::io::Error {
    std::io::Error::other(format!("[{}] {}", code, text))
}

/// The name of the timeline's file without `.csv`, or `timeline`.
fn name_of(timeline: &Path) -> String {
    timeline.file_stem().map(|s| s.to_string_lossy().to_string()).filter(|s| !s.is_empty()).unwrap_or_else(|| "timeline".to_string())
}

/// `NAME` without a `.caarea` at its end, whatever its case.
fn base_of(name: &str) -> &str {
    let cut = name.len().saturating_sub(EXT.len() + 1);
    match name.get(cut..) {
        Some(tail) if cut > 0 && tail.len() == EXT.len() + 1 && tail.starts_with('.') && tail[1..].eq_ignore_ascii_case(EXT) => &name[..cut],
        _ => name,
    }
}

/// caarea's own file of a timeline: `host.csv` -> `host.caarea`, `WS01.caarea.csv` ->
/// `WS01.caarea`, next to it.
pub fn own_path(timeline: &Path) -> PathBuf {
    let name = name_of(timeline);
    timeline.with_file_name(format!("{}.{}", base_of(&name), EXT))
}

/// The name with the extension twice: `WS01.caarea.csv` -> `WS01.caarea.caarea`. It is the
/// name that file had before, still read, and the one such a timeline keeps when
/// `WS01.caarea` is the file of `WS01.csv`. None for a timeline whose name gives no such one.
pub fn doubled_path(timeline: &Path) -> Option<PathBuf> {
    let name = name_of(timeline);
    (base_of(&name).len() != name.len()).then(|| timeline.with_file_name(format!("{}.{}", name, EXT)))
}

/// The file of agentc00pr's a layout tried before kept next to each timeline:
/// `WS01.caarea.csv` -> `WS01.caarea.agentc00pr`. Read only to take caarea's part out of it.
pub fn old_agent_path(timeline: &Path) -> PathBuf {
    timeline.with_file_name(format!("{}.{}", name_of(timeline), AGENT_EXT))
}

/// Whether a path is a file of agentc00pr's (by its extension).
pub fn is_agent_file(path: &Path) -> bool {
    path.extension().is_some_and(|e| e.eq_ignore_ascii_case(AGENT_EXT))
}

fn parse(text: &str) -> Option<Map<String, Value>> {
    match serde_json::from_str::<Value>(text.trim_start_matches('\u{feff}')).ok()? {
        Value::Object(m) => Some(m),
        _ => None,
    }
}

/// The text of a file, None when it is not there.
fn text_of(path: &Path) -> std::io::Result<Option<String>> {
    casefile::read_text(path).map_err(said)
}

fn not_an_object(path: &Path) -> std::io::Error {
    coded(E_CORRUPT, format!("{} is there and cannot be read as what caarea keeps (a JSON object): it is left as it is and nothing is written to it. Repair it or move it away", path.display()))
}

/// The file name the object says it is of, lower case; None when it does not say.
fn timeline_named(object: &Map<String, Value>) -> Option<String> {
    let t = object.get("timeline")?.as_str()?;
    let name = t.rsplit(['/', '\\']).next().unwrap_or(t).trim();
    (!name.is_empty()).then(|| name.to_lowercase())
}

fn file_name_lower(timeline: &Path) -> String {
    timeline.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default()
}

/// Whether an object is the one of this timeline: it names it, or names none.
pub fn is_of(object: &Map<String, Value>, timeline: &Path) -> bool {
    timeline_named(object).is_none_or(|n| n == file_name_lower(timeline))
}

/// caarea's object in a file named by its path: the whole of a `.caarea`, the `"caarea"`
/// key of a per-timeline `.agentc00pr` of before. None when the file (or the key) is not
/// there; an error (`E-STATE-01`) when it is there and does not read.
pub fn read_object(path: &Path) -> std::io::Result<Option<Map<String, Value>>> {
    let Some(text) = text_of(path)? else { return Ok(None) };
    let mut whole = parse(&text).ok_or_else(|| not_an_object(path))?;
    if !is_agent_file(path) {
        return Ok(Some(whole));
    }
    match whole.remove(TOOL) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Object(m)) => Ok(Some(m)),
        Some(_) => Err(not_an_object(path)),
    }
}

/// caarea's object at a place, as the file has it: the whole of its own file, or
/// `timelines[slot].caarea` of the file of a case. None when it is not there; `E-STATE-01`
/// when the file does not read.
pub fn read_at(home: &Home) -> std::io::Result<Option<Map<String, Value>>> {
    match &home.slot {
        None => read_object(&home.file),
        Some(slot) => casefile::read(&home.file, Some(slot), TOOL).map_err(said),
    }
}

/// Change caarea's object in its own file at `path` and write it (see [`update_at`]).
pub fn update_object(path: &Path, change: &dyn Fn(&mut Map<String, Value>)) -> std::io::Result<()> {
    update_at(&Home::own(path), change)
}

/// Change caarea's object at a place and write it (`casefile::update`): under a lock on the
/// file itself, read again, `change` given caarea's object as it is there (empty when new),
/// everything else in the file left as found, written beside the file and put in its place.
/// No writing of another window or another tool is lost. Nothing is written when the change
/// leaves the file as it is, and no file is made to hold nothing. A file that does not read
/// is never written over (`E-STATE-01`); one held by another program for five seconds is
/// `E-STATE-04`.
pub fn update_at(home: &Home, change: &dyn Fn(&mut Map<String, Value>)) -> std::io::Result<()> {
    let path = home.file.as_path();
    if is_agent_file(path) && home.slot.is_none() {
        return Err(coded(E_WRITE, format!("{} is a file of agentc00pr's next to a timeline, a place caarea no longer writes: what it keeps goes to its own file, or to the {} of the case", path.display(), CASE_FILE)));
    }
    // the file has one writer in this program: when a keeper has it, the writing is its own
    // (the list of keepers is let go before the disk is touched: nobody waits on it)
    let keeper = keepers().lock().unwrap_or_else(|e| e.into_inner()).get(home).cloned();
    let done = match keeper {
        Some(keeper) => keeper.now(change),
        None => casefile::update(path, home.slot.as_deref(), TOOL, change),
    };
    if done.as_ref().is_ok_and(|o| *o == casefile::Outcome::WrittenUnlocked) {
        no_lock(path);
    }
    done.map(|_| ()).map_err(said)
}

// ---------------------------------------------------------------- one writer, for the window

type Keepers = std::sync::Mutex<std::collections::HashMap<Home, std::sync::Arc<casefile::Keeper>>>;

fn keepers() -> &'static Keepers {
    static KEEPERS: std::sync::OnceLock<Keepers> = std::sync::OnceLock::new();
    KEEPERS.get_or_init(Default::default)
}

fn notes() -> &'static std::sync::Mutex<Vec<String>> {
    static NOTES: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
    &NOTES
}

/// Says once for each folder (`W-STATE-10`) that it gives no file locks.
fn no_lock(file: &Path) {
    static SAID: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());
    let folder = file.parent().map(|p| p.to_path_buf()).unwrap_or_default();
    let mut said = SAID.lock().unwrap_or_else(|e| e.into_inner());
    if said.contains(&folder) {
        return;
    }
    said.push(folder.clone());
    let line = format!("[{}] {} gives no file locks (a network share does this): what caarea keeps there is written and read back to check it, but two programs saving in the same instant could lose a change. Keep the case on a local disk to rule that out", W_NOLOCK, folder.display());
    eprintln!("{line}");
    notes().lock().unwrap_or_else(|e| e.into_inner()).push(line);
}

/// Ask for a change of caarea's object at a place, to be written by the one thread that
/// owns that file in this program (`casefile::Keeper`): this returns at once, changes that
/// come close together go into one writing, and [`flush`] writes what waits. What goes
/// wrong is said by [`problems`]. For the window, which must not wait on the disk.
pub fn later(home: &Home, change: impl Fn(&mut Map<String, Value>) + Send + 'static) {
    let keeper = keepers().lock().unwrap_or_else(|e| e.into_inner()).get(home).cloned();
    let keeper = match keeper {
        Some(keeper) => keeper,
        None => {
            // (read outside the list, so that opening one does not hold the others)
            let new = std::sync::Arc::new(casefile::Keeper::open(&home.file, home.slot.as_deref(), TOOL));
            keepers().lock().unwrap_or_else(|e| e.into_inner()).entry(home.clone()).or_insert(new).clone()
        }
    };
    keeper.change(change);
}

/// caarea's object at a place as the keeper of [`later`] has it: last written or read, with
/// the changes asked for since. None when nothing was asked of that place. No disk.
pub fn snapshot(home: &Home) -> Option<(std::sync::Arc<Map<String, Value>>, bool)> {
    let keepers = keepers().lock().unwrap_or_else(|e| e.into_inner());
    keepers.get(home).map(|k| (k.snapshot(), k.settled()))
}

/// Write everything asked for with [`later`], now, and return when it is in its files.
pub fn flush() {
    let all: Vec<_> = keepers().lock().unwrap_or_else(|e| e.into_inner()).values().cloned().collect();
    for keeper in all {
        keeper.flush();
    }
}

/// What went wrong with the writings of [`later`], and the warnings of the file routine,
/// since this was last asked: each a line with its code.
pub fn problems() -> Vec<String> {
    let mut out = std::mem::take(&mut *notes().lock().unwrap_or_else(|e| e.into_inner()));
    let all: Vec<_> = keepers().lock().unwrap_or_else(|e| e.into_inner()).iter().map(|(h, k)| (h.clone(), k.clone())).collect();
    for (home, keeper) in all.iter() {
        if keeper.wrote_unlocked() {
            no_lock(&home.file);
            out.append(&mut notes().lock().unwrap_or_else(|e| e.into_inner()));
        }
        out.extend(keeper.problems().into_iter().map(|e| said(e).to_string()));
    }
    out
}

// ---------------------------------------------------------------- the tables of a case, in its cache

/// The file the tables of a timeline inside a case are kept in:
/// `<case>/cache/caarea/<path of the timeline from the case folder>.json`. None outside a
/// case, where they are keys of caarea's own file.
pub fn cache_path(timeline: &Path) -> Option<PathBuf> {
    case_of(timeline).map(|(dir, slot)| casefile::cache_file(&dir, TOOL, &slot))
}

/// The tables kept in the cache of a case for a timeline. A cache that is not there, or
/// does not read, holds none: it is made again by the next run.
fn cached_tables(timeline: &Path) -> Map<String, Value> {
    let Some(path) = cache_path(timeline) else { return Map::new() };
    let Some(mut whole) = std::fs::read_to_string(&path).ok().and_then(|t| parse(&t)) else { return Map::new() };
    TABLE_KEYS.iter().filter_map(|k| whole.remove(*k).filter(|v| !v.is_null()).map(|v| (k.to_string(), v))).collect()
}

/// Writes the tables of a timeline into the cache of its case, whole; with none to keep
/// the file is removed.
fn cache_tables(timeline: &Path, tables: &Map<String, Value>) -> std::io::Result<()> {
    let Some(path) = cache_path(timeline) else { return Ok(()) };
    if tables.is_empty() {
        return match std::fs::remove_file(&path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(coded(E_WRITE, format!("{} cannot be removed: {}", path.display(), e))),
            _ => Ok(()),
        };
    }
    let mut whole = Map::new();
    whole.insert("cache_format".to_string(), Value::from(1));
    whole.insert("tool".to_string(), Value::from(TOOL));
    whole.insert("timeline".to_string(), Value::from(case_of(timeline).map(|(_, slot)| slot).unwrap_or_default()));
    whole.extend(tables.clone());
    let text = serde_json::to_string(&Value::Object(whole)).map_err(std::io::Error::other)?;
    casefile::write_whole(&path, TOOL, &text).map_err(|e| coded(E_WRITE, format!("{} cannot be written: {}. The tables of the run are not kept: the window guesses the tree from names until a run writes them", path.display(), e)))
}

/// Tables found in caarea's object of the file of a case (a `BASE.caarea` of before taken
/// in whole) go to the cache of the case, and out of the file.
fn tables_out_of_the_case_file(timeline: &Path, home: &Home) -> std::io::Result<()> {
    let Some(object) = read_at(home)? else { return Ok(()) };
    if !TABLE_KEYS.iter().any(|k| object.contains_key(*k)) {
        return Ok(());
    }
    let mut tables = cached_tables(timeline);
    for k in TABLE_KEYS {
        if let Some(v) = object.get(k).filter(|v| !v.is_null()) {
            tables.entry(k.to_string()).or_insert_with(|| v.clone());
        }
    }
    cache_tables(timeline, &tables)?;
    update_at(home, &|m| {
        for k in TABLE_KEYS {
            m.remove(k);
        }
    })
}

/// Copies caarea's object from a file of before to its place, reads it back, and only
/// when it reads the same removes it from where it was: the file itself, or caarea's key of
/// a per-timeline file of agentc00pr's (the file too, when nothing else is left in it). A
/// failure leaves both as they were.
fn adopt(from: &Path, to: &Home) -> std::io::Result<()> {
    let Some(old) = read_object(from)? else { return Ok(()) };
    update_at(to, &|m| *m = old.clone())?;
    if read_at(to)?.as_ref() != Some(&old) {
        return Err(coded(E_ADOPT, format!("{} was copied into {} and did not read back the same: both are left as they are", from.display(), to)));
    }
    let gone = if is_agent_file(from) { without_key(from) } else { std::fs::remove_file(from) };
    gone.map_err(|e| coded(E_ADOPT, format!("{} is now in {} and could not be removed: {}", from.display(), to, e)))
}

/// Takes caarea's key out of a per-timeline file of agentc00pr's; the file goes too when
/// only its format number is left (the other tools take their own keys out themselves).
fn without_key(path: &Path) -> std::io::Result<()> {
    let Some(text) = text_of(path)? else { return Ok(()) };
    let mut whole = parse(&text).ok_or_else(|| not_an_object(path))?;
    whole.remove(TOOL);
    if whole.keys().all(|k| k == "agentc00pr_file") {
        return std::fs::remove_file(path);
    }
    write_whole(path, &serde_json::to_string_pretty(&Value::Object(whole)).map_err(std::io::Error::other)?)
}

/// The file of before that holds this timeline's part now, when one does: caarea's own
/// under the right name or the doubled one, or a per-timeline file of agentc00pr's.
fn old_holding(timeline: &Path) -> Option<PathBuf> {
    let old_agent = old_agent_path(timeline);
    [Some(own_path(timeline)), doubled_path(timeline)]
        .into_iter()
        .flatten()
        .find(|p| p.is_file() && read_object(p).ok().flatten().is_some_and(|m| is_of(&m, timeline)))
        .or_else(|| read_object(&old_agent).ok().flatten().map(|_| old_agent))
}

/// Where what caarea keeps of a timeline goes, without writing anything: the file of its
/// case when it is inside one, caarea's own next to it otherwise (whether either exists
/// yet or not).
pub fn home_of(timeline: &Path) -> Home {
    if let Some(home) = case_home(timeline) {
        return home;
    }
    let own = own_path(timeline);
    match doubled_path(timeline) {
        // the right name is the file of another timeline: this one keeps the doubled name
        Some(doubled) if read_object(&own).ok().flatten().is_some_and(|m| !is_of(&m, timeline)) => Home::own(&doubled),
        _ => Home::own(&own),
    }
}

/// Put what older versions left into its place, and say where caarea's part of this
/// timeline is kept (see [`home_of`]):
///
/// - inside a case, when the file of the case has nothing of caarea's for this timeline
///   yet: a `BASE.caarea`, a doubled name or a per-timeline `NAME.agentc00pr` next to the
///   timeline goes into `case.agentc00pr`, is read back to check it is the same, and only
///   then is removed. Nothing is left next to the timeline.
/// - outside a case, the own file still has the doubled name (`X.caarea.caarea`) while
///   `X.caarea` is free: it is written under the right one, checked, and the doubled one
///   removed. The same for caarea's part of a per-timeline `NAME.agentc00pr` when there is
///   no own file.
/// - `X.caarea` holds the part of `X.caarea.csv` and this timeline is `X.csv`: that part
///   moves to `X.caarea.caarea` the same way, and `X.caarea` is this timeline's.
///
/// A failure (`E-STATE-03`, or the code of what stopped it) leaves the files as they were.
/// `E-STATE-07` when the name is taken by a timeline that has no other name to go to.
pub fn settle(timeline: &Path) -> std::io::Result<Home> {
    if let Some(home) = case_home(timeline) {
        if read_at(&home)?.is_none() {
            if let Some(from) = old_holding(timeline) {
                adopt(&from, &home)?;
            }
        }
        // the tables it brought (megabytes) are the cache's, not the case file's
        tables_out_of_the_case_file(timeline, &home)?;
        return Ok(home);
    }
    let own = own_path(timeline);
    let doubled = doubled_path(timeline);
    let old_agent = old_agent_path(timeline);
    let there = read_object(&own)?;
    let from_agent = |to: &Path| -> std::io::Result<()> {
        if !to.exists() && read_object(&old_agent)?.is_some() {
            adopt(&old_agent, &Home::own(to))?;
        }
        Ok(())
    };
    match (doubled, there) {
        (Some(d), Some(m)) if !is_of(&m, timeline) => {
            from_agent(&d)?;
            Ok(Home::own(&d))
        }
        (Some(d), None) => {
            if d.is_file() {
                adopt(&d, &Home::own(&own))?;
            } else {
                from_agent(&own)?;
            }
            Ok(Home::own(&own))
        }
        (None, Some(m)) if !is_of(&m, timeline) => {
            // the timeline that has another name to go to (`X.caarea.csv`) goes to it
            let theirs = timeline.with_file_name(format!("{}.{}.csv", name_of(timeline), EXT));
            let room = doubled_path(&theirs).filter(|p| !p.exists());
            match room {
                Some(to) if timeline_named(&m).as_deref() == Some(file_name_lower(&theirs).as_str()) => {
                    adopt(&own, &Home::own(&to))?;
                    Ok(Home::own(&own))
                }
                _ => Err(coded(E_OTHER, format!("{} is the file of another timeline ({}): what caarea keeps of {} is not written there. Rename one of the two timelines", own.display(), timeline_named(&m).unwrap_or_default(), timeline.display()))),
            }
        }
        (_, None) => {
            from_agent(&own)?;
            Ok(Home::own(&own))
        }
        _ => Ok(Home::own(&own)),
    }
}

/// The whole of what caarea keeps of a timeline, when it reads. Nothing is written: a file
/// an older version left is read where it is. An error when the file is there and does not
/// read (`E-STATE-01`).
pub fn read_all(timeline: &Path) -> std::io::Result<Option<Map<String, Value>>> {
    Ok(held(timeline)?.map(|(_, m)| m))
}

/// The same, with the place it was read from: its home, or a file of before.
pub fn held(timeline: &Path) -> std::io::Result<Option<(Home, Map<String, Value>)>> {
    if let Some(home) = case_home(timeline) {
        // what is remembered, from the file of the case; the tables, from its cache
        let tables = cached_tables(timeline);
        match read_at(&home)? {
            Some(mut m) => {
                for (k, v) in tables {
                    m.entry(k).or_insert(v);
                }
                return Ok(Some((home, m)));
            }
            None if !tables.is_empty() => return Ok(Some((home, tables))),
            None => {}
        }
    }
    for p in [Some(own_path(timeline)), doubled_path(timeline)].into_iter().flatten() {
        if let Some(m) = read_object(&p)? {
            if is_of(&m, timeline) {
                return Ok(Some((Home::own(&p), m)));
            }
        }
    }
    let old_agent = old_agent_path(timeline);
    Ok(read_object(&old_agent)?.map(|m| (Home::own(&old_agent), m)))
}

/// One key of what caarea keeps of a timeline.
pub fn get(timeline: &Path, key: &str) -> Option<Value> {
    read_all(timeline).ok().flatten()?.remove(key).filter(|v| !v.is_null())
}

/// Change what caarea keeps of a timeline, leaving the keys the change does not touch as
/// they are. It goes where [`settle`] says; the own file is made when it is not there. The
/// object names its timeline.
pub fn change(timeline: &Path, with: &dyn Fn(&mut Map<String, Value>)) -> std::io::Result<Home> {
    let home = settle(timeline)?;
    let name = timeline.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    if !home.in_case() {
        update_at(&home, &|m| {
            with(m);
            if !m.is_empty() && !m.contains_key("timeline") {
                m.insert("timeline".to_string(), Value::from(name.clone()));
            }
        })?;
        return Ok(home);
    }
    // inside a case the change sees one object, and its tables go to the cache of the case
    // while the rest goes to the file of the case
    let before = cached_tables(timeline);
    let after = std::cell::RefCell::new(before.clone());
    update_at(&home, &|m| {
        m.extend(before.clone());
        with(m);
        let mut tables = Map::new();
        for k in TABLE_KEYS {
            if let Some(v) = m.remove(k).filter(|v| !v.is_null()) {
                tables.insert(k.to_string(), v);
            }
        }
        if !m.is_empty() && !m.contains_key("timeline") {
            m.insert("timeline".to_string(), Value::from(name.clone()));
        }
        // (a timeline of which only tables are kept has nothing in the file of the case)
        if m.len() == 1 && m.contains_key("timeline") && !tables.is_empty() {
            m.clear();
        }
        *after.borrow_mut() = tables;
    })?;
    let after = after.into_inner();
    if after != before {
        cache_tables(timeline, &after)?;
    }
    Ok(home)
}

/// Write one key of what caarea keeps of a timeline.
pub fn set(timeline: &Path, key: &str, value: Value) -> std::io::Result<Home> {
    change(timeline, &|m| {
        m.insert(key.to_string(), value.clone());
    })
}

/// Take keys out of what caarea keeps of a timeline, when anything is kept. No file is made
/// to take a key out of it.
pub fn forget(timeline: &Path, keys: &[&str]) -> std::io::Result<()> {
    match read_all(timeline)? {
        Some(m) if keys.iter().any(|k| m.contains_key(*k)) => change(timeline, &|m| {
            for k in keys {
                m.remove(*k);
            }
        })
        .map(|_| ()),
        _ => Ok(()),
    }
}

// ---------------------------------------------------------------- which content of the timeline

/// Which content of a timeline a table was worked out from: how many rows it has, and a
/// number made of the time, the artifact and the PID of each, in order, as the file has
/// them. The verdict and the note of a row are not in it: a mark written into the CSV
/// leaves it as it was. A run that writes the timeline again changes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Print {
    pub rows: u64,
    hash: u64,
}

impl Print {
    fn mix(&mut self, bytes: &[u8]) {
        const K: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut chunks = bytes.chunks_exact(8);
        for c in &mut chunks {
            let w = u64::from_le_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]);
            self.hash = (self.hash ^ w).wrapping_mul(K);
            self.hash ^= self.hash >> 32;
        }
        let rest = chunks.remainder();
        let mut last = [0u8; 8];
        last[..rest.len()].copy_from_slice(rest);
        // (the length with the last bytes: `ab` + `c` is not `a` + `bc`)
        last[7] = bytes.len() as u8;
        self.hash = (self.hash ^ u64::from_le_bytes(last)).wrapping_mul(K);
        self.hash ^= self.hash >> 29;
    }

    /// One row: its time, its artifact and its PID, each as the bytes of its field in the file.
    pub fn row(&mut self, time: &[u8], artifact: &[u8], pid: &[u8]) {
        self.rows += 1;
        self.mix(time);
        self.mix(artifact);
        self.mix(pid);
    }

    /// As a record carries it: `{"timeline": "WS01.csv", "rows": 1200, "mark": "9f3a..."}`.
    pub fn json(&self, timeline: &Path) -> Value {
        json!({"timeline": timeline.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default(), "rows": self.rows, "mark": format!("{:016x}", self.hash)})
    }

    /// Whether a record's `of` says this content.
    pub fn is(&self, of: Option<&Value>) -> bool {
        of.is_some_and(|of| of.get("rows").and_then(|r| r.as_u64()) == Some(self.rows) && of.get("mark").and_then(|m| m.as_str()) == Some(format!("{:016x}", self.hash).as_str()))
    }

    /// Of a timeline file: read once, from start to end, without keeping it.
    pub fn of_file(path: &Path) -> std::io::Result<Print> {
        Print::of_reader(std::fs::File::open(path)?)
    }

    /// Of the bytes of a timeline. The header is not a row; neither is a blank line, nor a
    /// record with fewer than fourteen fields (the window does not show those as rows either).
    pub fn of_reader(src: impl Read) -> std::io::Result<Print> {
        let mut r = std::io::BufReader::with_capacity(1 << 20, src);
        let mut print = Print::default();
        let mut rec: Vec<u8> = Vec::new();
        let mut fields: Vec<(usize, usize)> = Vec::new();
        let (mut quoted, mut header) = (false, true);
        let mut end = |rec: &mut Vec<u8>, print: &mut Print| {
            if rec.is_empty() {
                return;
            }
            if std::mem::take(&mut header) {
                rec.clear();
                return;
            }
            fields.clear();
            let (mut start, mut q) = (0, false);
            for (i, &b) in rec.iter().enumerate() {
                if b == b'"' {
                    q = !q;
                } else if b == b',' && !q {
                    fields.push((start, i));
                    start = i + 1;
                }
            }
            fields.push((start, rec.len()));
            if fields.len() >= 14 {
                let f = |i: usize| &rec[fields[i].0..fields[i].1];
                print.row(f(0), f(2), f(11));
            }
            rec.clear();
        };
        loop {
            let buf = r.fill_buf()?;
            if buf.is_empty() {
                break;
            }
            let mut used = 0;
            while used < buf.len() {
                match memchr::memchr3(b'"', b'\n', b'\r', &buf[used..]) {
                    None => {
                        rec.extend_from_slice(&buf[used..]);
                        used = buf.len();
                    }
                    Some(i) => {
                        let at = used + i;
                        if buf[at] == b'"' {
                            quoted = !quoted;
                            rec.extend_from_slice(&buf[used..=at]);
                        } else if quoted {
                            rec.extend_from_slice(&buf[used..=at]);
                        } else {
                            rec.extend_from_slice(&buf[used..at]);
                            end(&mut rec, &mut print);
                        }
                        used = at + 1;
                    }
                }
            }
            r.consume(used);
        }
        end(&mut rec, &mut print);
        Ok(print)
    }
}

// ---------------------------------------------------------------- tables kept in the file

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64(bytes: &[u8]) -> String {
    let mut out = Vec::with_capacity(bytes.len().div_ceil(3) * 4);
    for c in bytes.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        out.push(B64[(n >> 18) as usize & 63]);
        out.push(B64[(n >> 12) as usize & 63]);
        out.push(if c.len() > 1 { B64[(n >> 6) as usize & 63] } else { b'=' });
        out.push(if c.len() > 2 { B64[n as usize & 63] } else { b'=' });
    }
    // (only letters of the alphabet above)
    String::from_utf8(out).unwrap_or_default()
}

fn unbase64(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let (mut acc, mut bits) = (0u32, 0u32);
    for b in text.bytes() {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' | b'\n' | b'\r' | b' ' => continue,
            _ => return None,
        };
        acc = acc << 6 | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

/// A table as a record of the one file: which content of the timeline it was worked out
/// from (`of`), how many lines it has (`count`), and the table itself, its CSV text (header
/// and lines) deflated and written in base64 (`table`, packed as `packing` says). A process
/// table of a million processes is some sixty megabytes as CSV and a tenth of that packed.
pub fn table_record(of: &Print, timeline: &Path, header: &str, lines: &[String]) -> std::io::Result<Value> {
    let mut z = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::new(6));
    writeln!(z, "{}", header)?;
    for l in lines {
        writeln!(z, "{}", l)?;
    }
    let packed = z.finish()?;
    Ok(json!({"format": 1, "of": of.json(timeline), "count": lines.len(), "packing": PACKING, "table": base64(&packed)}))
}

/// The CSV text of a table kept in a record. An error (`W-STATE-08`) says why it does not
/// read back.
pub fn table_text(record: &Value) -> Result<String, String> {
    let bad = |why: &str| format!("[{}] the table kept {}: it is not used. Write the timeline again to have it back", W_TABLE, why);
    match record.get("packing").and_then(|p| p.as_str()) {
        Some(PACKING) => {}
        Some(other) => return Err(bad(&format!("is packed as `{}`, which this caarea does not read (it reads `{}`)", other, PACKING))),
        None => return Err(bad("does not say how it is packed")),
    }
    let packed = record.get("table").and_then(|t| t.as_str()).and_then(unbase64).ok_or_else(|| bad("is not base64"))?;
    let mut text = String::new();
    flate2::read::DeflateDecoder::new(packed.as_slice()).read_to_string(&mut text).map_err(|e| bad(&format!("does not unpack ({})", e)))?;
    let lines = text.lines().count().saturating_sub(1) as u64;
    match record.get("count").and_then(|c| c.as_u64()) {
        Some(n) if n != lines => Err(bad(&format!("says {} lines and holds {}", n, lines))),
        _ => Ok(text),
    }
}

/// A table of the file, when it is there and was worked out from this content of the
/// timeline. `Ok(None)`: no such table. An error says why the one there is not used: it is
/// of another content (`W-STATE-06`) or does not read back (`W-STATE-08`).
pub fn table_for(object: &Map<String, Value>, key: &str, print: &Print) -> Result<Option<String>, String> {
    let Some(record) = object.get(key).filter(|v| !v.is_null()) else { return Ok(None) };
    if !print.is(record.get("of")) {
        let of = record.get("of");
        let rows = of.and_then(|o| o.get("rows")).and_then(|r| r.as_u64()).map(|r| r.to_string()).unwrap_or_else(|| "?".to_string());
        return Err(format!("[{}] the `{}` table kept was worked out from another content of the timeline ({} rows then, {} now: it was written again since): it is not used. Run caarea again with the option that writes it", W_STALE, key, rows, print.rows));
    }
    table_text(record).map(Some)
}

// ---------------------------------------------------------------- the command line

/// What `--state` says of a timeline: where caarea's part is kept and what it holds, one
/// line a key.
pub fn describe(timeline: &Path) -> Vec<String> {
    let home = home_of(timeline);
    let mut out = Vec::new();
    // which of the two places, and why
    match (case_of(timeline), &home.slot) {
        (Some((dir, _)), Some(slot)) => out.push(format!("Kept in: {} under timelines[\"{}\"].{} (the timeline is inside the agentc00pr case {}: that folder holds a {}; one file for the whole case, nothing next to the timeline)", home.file.display(), slot, TOOL, dir.display(), CASE_MARK)),
        _ => out.push(format!("Kept in: {} (the timeline is in no agentc00pr case: no folder above it holds a {}; caarea's own file, next to the timeline)", home.file.display(), CASE_MARK)),
    }
    if let Some(cache) = cache_path(timeline) {
        out.push(format!("Tables: {} (`procs` and `hunt` can be worked out again from the evidence, so inside a case they are kept in its cache, not in {}; {})", cache.display(), CASE_FILE, if cache.is_file() { "the file is there" } else { "none kept yet" }));
    }
    let object = match held(timeline) {
        Err(e) => {
            out.push(e.to_string());
            return out;
        }
        Ok(Some((from, m))) => {
            if from != home {
                out.push(format!("Read from: {} (a place of before: it moves to the one above, and is removed, the next time caarea writes)", from.file.display()));
            }
            Some(m)
        }
        Ok(None) => None,
    };
    match object {
        None => match read_at(&home) {
            Ok(Some(m)) if !is_of(&m, timeline) => out.push(format!("[{}] that file is the one of another timeline ({}): nothing of {} is kept in it", E_OTHER, timeline_named(&m).unwrap_or_default(), timeline.display())),
            Err(e) => out.push(e.to_string()),
            _ => out.push("Nothing is kept yet: it is written when there is something to keep (a run with --process-tree or --hunt, a case made in the window)".to_string()),
        },
        Some(m) => {
            let print = if m.contains_key("procs") || m.contains_key("hunt") { Print::of_file(timeline).ok() } else { None };
            for (k, v) in &m {
                out.push(format!("  {:<14} {}", k, summary(k, v, print.as_ref())));
            }
        }
    }
    out
}

/// What a key holds, in a few words.
fn summary(key: &str, v: &Value, print: Option<&Print>) -> String {
    let table = |what: &str| {
        let count = v.get("count").and_then(|c| c.as_u64()).unwrap_or(0);
        let packed = v.get("table").and_then(|t| t.as_str()).map_or(0, |t| t.len());
        let fresh = match print {
            Some(p) if p.is(v.get("of")) => "of the timeline as it is now".to_string(),
            Some(_) => format!("[{}] of another content of the timeline: not used", W_STALE),
            None => "the timeline could not be read to check it".to_string(),
        };
        format!("{} {} ({} bytes packed), {}", count, what, packed, fresh)
    };
    match (key, v) {
        ("caarea_case", v) => format!("a case made in the window, format {}", v),
        ("timeline", Value::String(s)) => format!("the timeline it is of: {}", s),
        ("name", Value::String(s)) => format!("the name of the case: {}", s),
        ("created", Value::String(s)) => format!("when the case was made: {}", s),
        ("settings", _) => "how the evidence of the case is read (carve, hunt, modules, dates, threads)".to_string(),
        ("evidence", Value::Array(a)) => format!("{} piece(s) of evidence", a.len()),
        ("last_run", Value::Null) => "no run yet".to_string(),
        ("last_run", v) => format!("the last run: {} rows on {}", v.get("rows").and_then(|r| r.as_u64()).unwrap_or(0), v.get("when").and_then(|w| w.as_str()).unwrap_or("?")),
        ("window", v) => format!("how the window was left: view {}, {} filter(s)", v.get("view").and_then(|w| w.as_str()).unwrap_or("?"), v.get("filters").and_then(|f| f.as_array()).map_or(0, |f| f.len())),
        ("agentc00pr", v) => format!("the agentc00pr case it was taken to: {}", v.get("case").and_then(|c| c.as_str()).unwrap_or("?")),
        ("procs", _) => table("process(es) of --process-tree"),
        ("hunt", _) => table("finding(s) of --hunt"),
        (_, Value::Array(a)) => format!("{} item(s) (not caarea's: kept as found)", a.len()),
        (_, Value::Object(o)) => format!("{} key(s) (not caarea's: kept as found)", o.len()),
        (_, _) => "(not caarea's: kept as found)".to_string(),
    }
}

/// One part of what caarea keeps of a timeline, as text to write to a file: `procs` and
/// `hunt` as the CSV they are, any other key as JSON, `all` the whole object as JSON (its
/// tables packed, as the file has them).
pub fn part(timeline: &Path, key: &str) -> std::io::Result<String> {
    let all = read_all(timeline)?;
    let Some(mut m) = all else {
        return Err(coded(E_PART, format!("nothing is kept of {} yet: there is no part `{}` to write", timeline.display(), key)));
    };
    if key == "all" {
        return serde_json::to_string_pretty(&Value::Object(m)).map_err(std::io::Error::other);
    }
    let Some(v) = m.remove(key) else {
        return Err(coded(E_PART, format!("`{}` is not a part kept of {}. The parts it has: {}, or `all`", key, timeline.display(), m.keys().cloned().collect::<Vec<_>>().join(", "))));
    };
    if matches!(key, "procs" | "hunt") && v.get("table").is_some() {
        return table_text(&v).map_err(std::io::Error::other);
    }
    serde_json::to_string_pretty(&v).map_err(std::io::Error::other)
}

/// The whole text, or the file as it was: never half of it.
pub fn write_whole(path: &Path, text: &str) -> std::io::Result<()> {
    casefile::write_whole(path, TOOL, text)
}

/// Adds one to a number kept for a timeline under `key`, in the object of `tool` (the whole
/// object, in caarea's own file), as one writing of its own. For the tests of the file
/// routine with several processes: the sum at the end says whether a writing was lost.
pub fn add_one(timeline: &Path, tool: &str, key: &str) -> std::io::Result<()> {
    let home = home_of(timeline);
    casefile::update(&home.file, home.slot.as_deref(), tool, &|m| {
        let n = m.get(key).and_then(|v| v.as_u64()).unwrap_or(0);
        m.insert(key.to_string(), Value::from(n + 1));
    })
    .map(|_| ())
    .map_err(said)
}

/// Where the tables of a timeline are kept, for a message: the cache file of its case, or
/// caarea's own file.
pub fn tables_place(timeline: &Path) -> String {
    match cache_path(timeline) {
        Some(cache) => cache.display().to_string(),
        None => home_of(timeline).to_string(),
    }
}

// ---------------------------------------------------------------- files of before

/// The process table an older caarea wrote next to the timeline: `host.csv` had
/// `host.procs.csv`.
pub fn old_procs_path(timeline: &Path) -> PathBuf {
    PathBuf::from(crate::hunt::tree::default_process_table_path(&timeline.to_string_lossy()))
}

/// The findings an older caarea wrote next to the timeline: `host.csv` had `host.hunt.csv`.
pub fn old_hunt_path(timeline: &Path) -> PathBuf {
    PathBuf::from(crate::hunt::default_findings_path(&timeline.to_string_lossy()))
}

/// Takes a table an older caarea left in a file of its own (`host.procs.csv`,
/// `host.hunt.csv`) into the one file under `key`, as worked out from the content `print`
/// (the caller has checked that it is), reads it back, and only when it reads the same
/// removes the old file. `Ok(false)`: there was no old file, or the one file already has
/// that key. A failure (`E-STATE-03`, or the code of what stopped it) leaves the old file.
pub fn adopt_table(timeline: &Path, key: &str, old: &Path, print: &Print) -> std::io::Result<bool> {
    let Some(text) = text_of(old)? else { return Ok(false) };
    if get(timeline, key).is_some() {
        return Ok(false);
    }
    let mut lines = text.lines();
    let header = lines.next().unwrap_or_default().to_string();
    let lines: Vec<String> = lines.map(|l| l.to_string()).collect();
    let record = table_record(print, timeline, &header, &lines)?;
    set(timeline, key, record)?;
    let back = get(timeline, key).and_then(|r| table_text(&r).ok());
    let same = back.is_some_and(|b| b.lines().eq(text.lines()));
    if !same {
        return Err(coded(E_ADOPT, format!("{} was copied into {} and did not read back the same: both are left as they are", old.display(), home_of(timeline))));
    }
    std::fs::remove_file(old).map_err(|e| coded(E_ADOPT, format!("{} is now in {} and could not be removed: {}", old.display(), home_of(timeline), e)))?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folder(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("caarea_state_{}_{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().to_string()).collect();
        v.sort();
        v
    }

    fn on_disk(path: &Path) -> Value {
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    #[test]
    fn the_names_of_the_two_files() {
        let own = |t: &str| own_path(Path::new(t)).file_name().unwrap().to_string_lossy().to_string();
        let agent = |t: &str| old_agent_path(Path::new(t)).file_name().unwrap().to_string_lossy().to_string();
        let doubled = |t: &str| doubled_path(Path::new(t)).map(|p| p.file_name().unwrap().to_string_lossy().to_string());
        assert_eq!(own("/c/WS01.csv"), "WS01.caarea");
        assert_eq!(own("/c/WS01.caarea.csv"), "WS01.caarea", "never WS01.caarea.caarea");
        assert_eq!(own("/c/WS01.CAAREA.csv"), "WS01.caarea");
        assert_eq!(own("/c/.caarea.csv"), ".caarea.caarea", "a name that is only the extension keeps it");
        assert_eq!(own("/c/web.2026.csv"), "web.2026.caarea");
        assert_eq!(agent("/c/WS01.csv"), "WS01.agentc00pr");
        assert_eq!(agent("/c/WS01.caarea.csv"), "WS01.caarea.agentc00pr");
        assert_eq!(doubled("/c/WS01.csv"), None);
        assert_eq!(doubled("/c/WS01.caarea.csv").as_deref(), Some("WS01.caarea.caarea"));
        assert!(is_agent_file(Path::new("x.AgentC00pr")) && !is_agent_file(Path::new("x.caarea")));
    }

    #[test]
    fn one_file_is_made_by_the_first_thing_kept_and_a_key_leaves_the_others() {
        let d = folder("one");
        let t = d.join("WS01.csv");
        std::fs::write(&t, "").unwrap();
        assert_eq!(read_all(&t).unwrap(), None);
        assert_eq!(names(&d), ["WS01.csv"], "nothing is made by reading");
        forget(&t, &["procs"]).unwrap();
        assert_eq!(names(&d), ["WS01.csv"], "nor by forgetting what is not there");
        let home = set(&t, "window", json!({"view": "processes"})).unwrap().file;
        assert_eq!(home, d.join("WS01.caarea"));
        set(&t, "hunt", json!({"count": 2})).unwrap();
        let v = on_disk(&home);
        assert_eq!(v, json!({"timeline": "WS01.csv", "window": {"view": "processes"}, "hunt": {"count": 2}}));
        // a key of someone else's, and one inside ours, stay through a change of ours
        std::fs::write(&home, r#"{"timeline": "WS01.csv", "window": {"view": "processes", "theirs": [1]}, "later": {"a": 1}}"#).unwrap();
        set(&t, "hunt", json!({"count": 3})).unwrap();
        let v = on_disk(&home);
        assert_eq!(v["later"], json!({"a": 1}));
        assert_eq!(v["window"]["theirs"], json!([1]));
        assert_eq!(get(&t, "hunt"), Some(json!({"count": 3})));
        forget(&t, &["hunt", "nothing"]).unwrap();
        assert_eq!(get(&t, "hunt"), None);
        assert_eq!(names(&d), ["WS01.caarea", "WS01.csv"], "the CSV and one file");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A case of agentc00pr in a folder of its own: `case.json`, and the folder of one tool
    /// of one host under `processed`.
    fn case(name: &str) -> (PathBuf, PathBuf) {
        let d = folder(name);
        std::fs::write(d.join(CASE_MARK), r#"{"name": "acme"}"#).unwrap();
        let tool = d.join("processed").join("WS01").join("caarea");
        std::fs::create_dir_all(&tool).unwrap();
        (d, tool)
    }

    #[test]
    fn inside_a_case_there_is_one_file_for_the_case_and_nothing_next_to_the_timeline() {
        let (d, tool) = case("case");
        let t = tool.join("WS01.csv");
        std::fs::write(&t, "").unwrap();
        let mark = std::fs::read_to_string(d.join(CASE_MARK)).unwrap();
        // walking up from processed/<host>/<tool>/ finds the case
        assert_eq!(case_of(&t), Some((d.clone(), "processed/WS01/caarea/WS01.csv".to_string())));
        let home = home_of(&t);
        assert_eq!((home.file.clone(), home.slot.as_deref()), (d.join(CASE_FILE), Some("processed/WS01/caarea/WS01.csv")));
        assert_eq!(read_all(&t).unwrap(), None);
        forget(&t, &["procs"]).unwrap();
        assert!(!d.join(CASE_FILE).exists(), "reading and forgetting make no file");
        assert_eq!(set(&t, "window", json!({"view": "timeline"})).unwrap(), home);
        set(&t, "procs", json!({"count": 1})).unwrap();
        assert_eq!(names(&tool), ["WS01.csv"], "next to the timeline: the CSV and nothing else");
        assert_eq!(names(&d), ["cache", CASE_FILE, CASE_MARK, "processed"]);
        // what is remembered in the file of the case; the table, which a run can write again, in its cache
        assert_eq!(on_disk(&d.join(CASE_FILE)), json!({"agentc00pr_file": 2, "rev": 1, "timelines": {"processed/WS01/caarea/WS01.csv": {"caarea": {"timeline": "WS01.csv", "window": {"view": "timeline"}}}}}), "one writing: the table did not go through this file");
        let cache = d.join("cache").join("caarea").join("processed").join("WS01").join("caarea").join("WS01.csv.json");
        assert_eq!(cache_path(&t), Some(cache.clone()));
        assert_eq!(on_disk(&cache), json!({"cache_format": 1, "tool": "caarea", "timeline": "processed/WS01/caarea/WS01.csv", "procs": {"count": 1}}));
        assert_eq!(get(&t, "procs"), Some(json!({"count": 1})), "read as a key like the others");
        assert_eq!(tables_place(&t), cache.display().to_string());
        // the cache deleted (agentc00pr may): the table is gone, what is remembered is not
        std::fs::remove_dir_all(d.join("cache")).unwrap();
        assert_eq!((get(&t, "procs"), get(&t, "window")), (None, Some(json!({"view": "timeline"}))));
        set(&t, "procs", json!({"count": 1})).unwrap();
        // one that does not read is no table, not an error
        std::fs::write(&cache, "{\"procs\": ").unwrap();
        assert_eq!(get(&t, "procs"), None);
        set(&t, "procs", json!({"count": 1})).unwrap();
        assert_eq!(get(&t, "procs"), Some(json!({"count": 1})));
        // taken out: the file of the cache goes
        forget(&t, &["procs"]).unwrap();
        assert!(!cache.exists());
        set(&t, "procs", json!({"count": 1})).unwrap();
        assert_eq!(std::fs::read_to_string(d.join(CASE_MARK)).unwrap(), mark, "case.json is agentc00pr's: never written");
        // the nearest case wins: a case inside the case has its own file
        let inner = tool.join("inner");
        std::fs::create_dir_all(inner.join("out")).unwrap();
        std::fs::write(inner.join(CASE_MARK), "{}").unwrap();
        let t2 = inner.join("out").join("SRV01.csv");
        assert_eq!(case_of(&t2), Some((inner.clone(), "out/SRV01.csv".to_string())));
        set(&t2, "window", json!({"view": "hunt"})).unwrap();
        assert!(inner.join(CASE_FILE).is_file());
        assert!(on_disk(&d.join(CASE_FILE))["timelines"].get("processed/WS01/caarea/inner/out/SRV01.csv").is_none());
        // what says where: the place and why
        let said = describe(&t);
        assert!(said[0].contains(CASE_FILE) && said[0].contains("processed/WS01/caarea/WS01.csv") && said[0].contains("inside the agentc00pr case") && said[0].contains(CASE_MARK), "{:?}", said);
        // forgetting everything of a timeline takes its entry out, and leaves the others
        set(&tool.join("other.csv"), "window", json!(1)).unwrap();
        forget(&t, &["window", "procs", "timeline"]).unwrap();
        assert!(!cache.exists());
        let v = on_disk(&d.join(CASE_FILE));
        assert!(v["timelines"].get("processed/WS01/caarea/WS01.csv").is_none(), "{v}");
        assert_eq!(v["timelines"]["processed/WS01/caarea/other.csv"]["caarea"]["window"], 1);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_timeline_outside_every_case_never_makes_the_file_of_a_case() {
        let d = folder("outside");
        let t = d.join("WS01.csv");
        // a case elsewhere, and the environment naming it: neither makes this timeline its own
        let (elsewhere, _) = case("outside_case");
        std::env::set_var("AGENTC00PR_CASE", &elsewhere);
        assert_eq!(case_of(&t), None);
        let home = set(&t, "window", json!({"view": "hunt"})).unwrap();
        std::env::remove_var("AGENTC00PR_CASE");
        assert_eq!(home, Home::own(&d.join("WS01.caarea")));
        assert_eq!(names(&d), ["WS01.caarea"]);
        assert_eq!(names(&elsewhere), [CASE_MARK, "processed"], "nothing written into the case named");
        let said = describe(&t);
        assert!(said[0].contains("WS01.caarea") && said[0].contains("in no agentc00pr case"), "{:?}", said);
        // a folder named like the mark, or a case.json that is a folder, is not a case
        std::fs::create_dir_all(d.join("sub").join(CASE_MARK)).unwrap();
        assert_eq!(case_of(&d.join("sub").join("x.csv")), None);
        for dir in [d, elsewhere] {
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn in_the_file_of_a_case_the_other_tools_and_timelines_stay_as_found() {
        let (d, tool) = case("others");
        let (a, b) = (tool.join("WS01.csv"), d.join("processed").join("SRV01.csv"));
        let file = d.join(CASE_FILE);
        std::fs::write(&file, r#"{"agentc00pr_file": 2, "unknown": {"deep": [1, {"x": 2}]}, "timelines": {"processed/WS01/caarea/WS01.csv": {"masstin": {"views": [1]}, "later": 7}, "processed/WS01/masstin/logons.csv": {"masstin": {"a": 1}}}}"#).unwrap();
        let before = on_disk(&file);
        set(&a, "window", json!({"view": "hunt"})).unwrap();
        set(&b, "procs", json!({"count": 3})).unwrap();
        set(&a, "hunt", json!({"count": 1})).unwrap();
        let v = on_disk(&file);
        assert_eq!(v["unknown"], before["unknown"]);
        assert_eq!(v["agentc00pr_file"], 2);
        assert_eq!(v["timelines"]["processed/WS01/masstin/logons.csv"], before["timelines"]["processed/WS01/masstin/logons.csv"]);
        let ours = &v["timelines"]["processed/WS01/caarea/WS01.csv"];
        assert_eq!((&ours["masstin"], &ours["later"]), (&json!({"views": [1]}), &json!(7)), "another tool's object of the same timeline");
        assert_eq!(ours["caarea"], json!({"timeline": "WS01.csv", "window": {"view": "hunt"}}), "the findings are a table: not in the file of the case");
        assert!(v["timelines"].get("processed/SRV01.csv").is_none(), "a timeline of which only a table is kept has nothing in the file of the case: {v}");
        assert_eq!(get(&a, "hunt"), Some(json!({"count": 1})));
        assert_eq!(get(&b, "procs"), Some(json!({"count": 3})));
        assert_eq!(on_disk(&d.join("cache").join("caarea").join("processed").join("SRV01.csv.json")), json!({"cache_format": 1, "tool": "caarea", "timeline": "processed/SRV01.csv", "procs": {"count": 3}}));
        // two tools and two timelines at the same time, each through the same routine: every
        // writing of every one is there at the end
        let mut threads = Vec::new();
        for i in 0..4u64 {
            let (a, b, file) = (a.clone(), b.clone(), file.clone());
            threads.push(std::thread::spawn(move || {
                for n in 0..40u64 {
                    let t = if i % 2 == 0 { &a } else { &b };
                    set(t, &format!("k{}", i), json!(n)).unwrap();
                    change(t, &|m| {
                        let all = m.get("all").and_then(|v| v.as_u64()).unwrap_or(0);
                        m.insert("all".to_string(), json!(all + 1));
                    })
                    .unwrap();
                    let slot = if i % 2 == 0 { "processed/WS01/caarea/WS01.csv" } else { "processed/WS01/masstin/logons.csv" };
                    crate::casefile::update(&file, Some(slot), "masstin", &|m| {
                        let all = m.get("n").and_then(|v| v.as_u64()).unwrap_or(0);
                        m.insert("n".to_string(), json!(all + 1));
                    })
                    .unwrap();
                }
            }));
        }
        for th in threads {
            th.join().unwrap();
        }
        let v = on_disk(&file);
        for i in 0..4u64 {
            let slot = if i % 2 == 0 { "processed/WS01/caarea/WS01.csv" } else { "processed/SRV01.csv" };
            assert_eq!(v["timelines"][slot]["caarea"][format!("k{}", i)], 39, "{v}");
            assert!(v["timelines"][slot]["caarea"].get("procs").is_none() && v["timelines"][slot]["caarea"].get("hunt").is_none());
            assert_eq!(v["timelines"][slot]["caarea"]["all"], 80, "two writers of this timeline, forty additions each: {v}");
        }
        assert_eq!(v["timelines"]["processed/WS01/caarea/WS01.csv"]["masstin"]["n"], 80, "{v}");
        assert_eq!(v["timelines"]["processed/WS01/masstin/logons.csv"]["masstin"]["n"], 80, "{v}");
        assert_eq!(v["timelines"]["processed/WS01/caarea/WS01.csv"]["caarea"]["window"], json!({"view": "hunt"}));
        assert_eq!(v["unknown"], before["unknown"]);
        assert_eq!(names(&d), ["cache", CASE_FILE, CASE_MARK, "processed"], "no temporary file is left");
        assert_eq!((get(&a, "hunt"), get(&b, "procs")), (Some(json!({"count": 1})), Some(json!({"count": 3}))), "the tables stayed through all of it");
        // an object of caarea's that is not an object is not written over
        std::fs::write(&file, r#"{"timelines": {"processed/WS01/caarea/WS01.csv": {"caarea": [1, 2]}}}"#).unwrap();
        assert!(set(&a, "window", json!(1)).unwrap_err().to_string().contains(E_CORRUPT));
        assert_eq!(std::fs::read_to_string(&file).unwrap(), r#"{"timelines": {"processed/WS01/caarea/WS01.csv": {"caarea": [1, 2]}}}"#);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn files_of_before_next_to_a_timeline_of_a_case_go_into_the_file_of_the_case() {
        // caarea's own file
        let (d, tool) = case("adopt");
        let t = tool.join("WS01.csv");
        std::fs::write(&t, "").unwrap();
        let own = tool.join("WS01.caarea");
        std::fs::write(&own, r#"{"caarea_case": 1, "timeline": "WS01.csv", "evidence": [{"path": "/ev/a.E01"}], "later": {"deep": [1, {"x": 2}]}}"#).unwrap();
        let before = on_disk(&own);
        // read where it is until something is written
        assert_eq!(Value::Object(read_all(&t).unwrap().unwrap()), before);
        assert!(own.is_file());
        assert!(describe(&t).iter().any(|l| l.contains("a place of before")), "{:?}", describe(&t));
        assert!(settle(&t).unwrap().in_case());
        assert_eq!(names(&tool), ["WS01.csv"], "taken, read back, removed");
        assert_eq!(on_disk(&d.join(CASE_FILE))["timelines"]["processed/WS01/caarea/WS01.csv"]["caarea"], before, "every key, the unknown ones at every depth");
        // an own file made later is not taken over what the case file holds
        std::fs::write(&own, r#"{"timeline": "WS01.csv", "window": {"view": "hunt"}}"#).unwrap();
        settle(&t).unwrap();
        assert!(own.exists());
        assert_eq!(Value::Object(read_all(&t).unwrap().unwrap()), before);

        // the doubled name
        let (d2, tool2) = case("adopt_doubled");
        let t2 = tool2.join("WS01.caarea.csv");
        std::fs::write(tool2.join("WS01.caarea.caarea"), r#"{"timeline": "WS01.caarea.csv", "window": {"view": "hunt"}}"#).unwrap();
        set(&t2, "x", json!(1)).unwrap();
        assert_eq!(names(&tool2), Vec::<String>::new());
        assert_eq!(on_disk(&d2.join(CASE_FILE))["timelines"]["processed/WS01/caarea/WS01.caarea.csv"]["caarea"], json!({"timeline": "WS01.caarea.csv", "window": {"view": "hunt"}, "x": 1}));

        // a file of agentc00pr's for one timeline, of the layout tried before: caarea takes
        // its own key out of it and leaves the other tools theirs
        let (d3, tool3) = case("adopt_agent");
        let t3 = tool3.join("WS01.csv");
        let old = tool3.join("WS01.agentc00pr");
        std::fs::write(&old, r#"{"agentc00pr_file": 1, "caarea": {"timeline": "WS01.csv", "window": {"view": "processes"}}, "masstin": {"views": [1]}}"#).unwrap();
        assert_eq!(get(&t3, "window"), Some(json!({"view": "processes"})), "read where it is");
        set(&t3, "procs", json!({"count": 2})).unwrap();
        assert_eq!(on_disk(&old), json!({"agentc00pr_file": 1, "masstin": {"views": [1]}}), "masstin's key waits for masstin");
        assert_eq!(on_disk(&d3.join(CASE_FILE))["timelines"]["processed/WS01/caarea/WS01.csv"]["caarea"], json!({"timeline": "WS01.csv", "window": {"view": "processes"}}));
        assert_eq!(get(&t3, "procs"), Some(json!({"count": 2})));
        // an own file that holds tables: what is remembered goes to the file of the case,
        // the tables to its cache, and the own file is removed
        std::fs::write(tool3.join("DC01.caarea"), r#"{"timeline": "DC01.csv", "window": {"view": "hunt"}, "procs": {"count": 9, "table": "AAAA"}, "hunt": {"count": 1}}"#).unwrap();
        let dc = tool3.join("DC01.csv");
        assert_eq!(get(&dc, "procs"), Some(json!({"count": 9, "table": "AAAA"})), "read where it is");
        settle(&dc).unwrap();
        assert!(!tool3.join("DC01.caarea").exists());
        assert_eq!(on_disk(&d3.join(CASE_FILE))["timelines"]["processed/WS01/caarea/DC01.csv"]["caarea"], json!({"timeline": "DC01.csv", "window": {"view": "hunt"}}));
        assert_eq!((get(&dc, "procs"), get(&dc, "hunt")), (Some(json!({"count": 9, "table": "AAAA"})), Some(json!({"count": 1}))));
        assert!(cache_path(&dc).unwrap().is_file());
        // with caarea's key alone in it, the file goes
        std::fs::write(tool3.join("SRV01.agentc00pr"), r#"{"agentc00pr_file": 1, "caarea": {"window": {"view": "hunt"}}}"#).unwrap();
        set(&tool3.join("SRV01.csv"), "x", json!(1)).unwrap();
        assert_eq!(names(&tool3), ["WS01.agentc00pr"]);

        // outside a case that per-timeline file goes into caarea's own, the same way
        let d4 = folder("adopt_outside");
        let t4 = d4.join("WS01.csv");
        std::fs::write(d4.join("WS01.agentc00pr"), r#"{"agentc00pr_file": 1, "caarea": {"timeline": "WS01.csv", "window": {"view": "processes"}}}"#).unwrap();
        assert_eq!(get(&t4, "window"), Some(json!({"view": "processes"})));
        assert_eq!(set(&t4, "x", json!(1)).unwrap(), Home::own(&d4.join("WS01.caarea")));
        assert_eq!(names(&d4), ["WS01.caarea"]);
        assert_eq!(on_disk(&d4.join("WS01.caarea")), json!({"timeline": "WS01.csv", "window": {"view": "processes"}, "x": 1}));
        // and one whose caarea's key does not read is left alone, with nothing written
        let d5 = folder("adopt_broken");
        std::fs::write(d5.join("WS01.agentc00pr"), "not json at all").unwrap();
        assert!(set(&d5.join("WS01.csv"), "x", json!(1)).unwrap_err().to_string().contains(E_CORRUPT));
        assert_eq!(names(&d5), ["WS01.agentc00pr"]);
        for dir in [d, d2, d3, d4, d5] {
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn the_doubled_name_is_read_and_put_right_on_the_next_writing() {
        let d = folder("doubled");
        let t = d.join("WS01.caarea.csv");
        let doubled = d.join("WS01.caarea.caarea");
        std::fs::write(&doubled, r#"{"caarea_case": 1, "timeline": "WS01.caarea.csv", "theirs": [1]}"#).unwrap();
        assert_eq!(get(&t, "theirs"), Some(json!([1])), "read under the old name");
        assert!(doubled.is_file());
        assert!(describe(&t)[1].contains("a place of before"), "{:?}", describe(&t));
        let home = set(&t, "window", json!({"view": "hunt"})).unwrap().file;
        assert_eq!(home, d.join("WS01.caarea"));
        assert_eq!(names(&d), ["WS01.caarea"], "one file, under the right name");
        assert_eq!(on_disk(&home), json!({"caarea_case": 1, "timeline": "WS01.caarea.csv", "theirs": [1], "window": {"view": "hunt"}}));
        let d2 = folder("doubled_none");
        for dir in [d, d2] {
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn two_timelines_that_ask_for_one_name_each_keep_their_own_file() {
        // WS01.csv first: WS01.caarea.csv goes to the doubled name
        let d = folder("shared_a");
        let (plain, suffixed) = (d.join("WS01.csv"), d.join("WS01.caarea.csv"));
        set(&plain, "window", json!({"view": "timeline"})).unwrap();
        assert_eq!(get(&suffixed, "window"), None, "the file of WS01.csv is not read as the other's");
        assert_eq!(home_of(&suffixed).file, d.join("WS01.caarea.caarea"));
        set(&suffixed, "window", json!({"view": "hunt"})).unwrap();
        assert_eq!(names(&d), ["WS01.caarea", "WS01.caarea.caarea"]);
        assert_eq!(get(&plain, "window"), Some(json!({"view": "timeline"})));
        assert_eq!(get(&suffixed, "window"), Some(json!({"view": "hunt"})));
        // WS01.caarea.csv first: it has WS01.caarea until WS01.csv wants it, then it moves
        let d2 = folder("shared_b");
        let (plain, suffixed) = (d2.join("WS01.csv"), d2.join("WS01.caarea.csv"));
        assert_eq!(set(&suffixed, "window", json!({"view": "hunt"})).unwrap().file, d2.join("WS01.caarea"));
        assert_eq!(get(&plain, "window"), None);
        assert_eq!(set(&plain, "window", json!({"view": "timeline"})).unwrap().file, d2.join("WS01.caarea"));
        assert_eq!(names(&d2), ["WS01.caarea", "WS01.caarea.caarea"]);
        assert_eq!(get(&plain, "window"), Some(json!({"view": "timeline"})));
        assert_eq!(get(&suffixed, "window"), Some(json!({"view": "hunt"})), "moved whole, nothing lost");
        assert_eq!(on_disk(&d2.join("WS01.caarea.caarea"))["timeline"], "WS01.caarea.csv");
        // a file that names a timeline with no other name to go to is not written over
        let d3 = folder("shared_c");
        std::fs::write(d3.join("acme.caarea"), r#"{"caarea_case": 1, "timeline": "other.csv"}"#).unwrap();
        let e = set(&d3.join("acme.csv"), "window", json!(1)).unwrap_err().to_string();
        assert!(e.contains(E_OTHER) && e.contains("other.csv"), "{e}");
        assert_eq!(on_disk(&d3.join("acme.caarea")), json!({"caarea_case": 1, "timeline": "other.csv"}));
        assert!(describe(&d3.join("acme.csv")).iter().any(|l| l.contains(E_OTHER)));
        for dir in [d, d2, d3] {
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn a_file_that_does_not_read_is_left_alone() {
        let d = folder("corrupt");
        let t = d.join("WS01.csv");
        for (name, broken) in [("WS01.caarea", "{\"window\": "), ("WS01.caarea", "[1, 2]"), ("WS01.agentc00pr", "not json at all")] {
            let _ = std::fs::remove_file(d.join("WS01.caarea"));
            let file = d.join(name);
            std::fs::write(&file, broken).unwrap();
            let e = set(&t, "window", json!({"view": "hunt"})).unwrap_err().to_string();
            assert!(e.contains(E_CORRUPT) && e.contains(name), "{e}");
            assert_eq!(std::fs::read_to_string(&file).unwrap(), broken, "not a byte changed");
            assert!(read_all(&t).unwrap_err().to_string().contains(E_CORRUPT));
            assert!(describe(&t).iter().any(|l| l.contains(E_CORRUPT)), "{:?}", describe(&t));
            assert!(part(&t, "window").unwrap_err().to_string().contains(E_CORRUPT));
            assert!(!names(&d).iter().any(|n| n.contains("tmp") || n.contains("unreadable")), "{:?}", names(&d));
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn two_writers_one_after_the_other_keep_each_others_keys() {
        let d = folder("writers");
        let t = d.join("WS01.csv");
        // a run writes its table, the window its state, a run again, another tool a key
        set(&t, "procs", json!({"count": 1})).unwrap();
        set(&t, "window", json!({"view": "hunt"})).unwrap();
        set(&t, "procs", json!({"count": 2})).unwrap();
        let home = home_of(&t).file;
        let mut v = on_disk(&home);
        v["somebody"] = json!("else");
        std::fs::write(&home, v.to_string()).unwrap();
        set(&t, "window", json!({"view": "timeline"})).unwrap();
        assert_eq!(on_disk(&home), json!({"timeline": "WS01.csv", "procs": {"count": 2}, "window": {"view": "timeline"}, "somebody": "else"}));
        // many at once, each its own key: none is lost
        let threads: Vec<_> = (0..8)
            .map(|i| {
                let t = t.clone();
                std::thread::spawn(move || {
                    for n in 0..5 {
                        // (a writer that finds the file changing under it eight times in a row says so: it tries again)
                        while let Err(e) = set(&t, &format!("k{}", i), json!(n)) {
                            assert!(e.to_string().contains(E_BUSY), "{e}");
                        }
                    }
                })
            })
            .collect();
        for th in threads {
            th.join().unwrap();
        }
        let v = on_disk(&home);
        for i in 0..8 {
            assert_eq!(v[format!("k{}", i)], 4, "{v}");
        }
        assert_eq!(v["somebody"], "else");
        assert_eq!(names(&d), ["WS01.caarea"], "no temporary file is left");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn nothing_is_written_when_nothing_changes() {
        let d = folder("same");
        let t = d.join("WS01.csv");
        let home = set(&t, "window", json!({"view": "hunt"})).unwrap().file;
        let before = std::fs::metadata(&home).unwrap().modified().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        set(&t, "window", json!({"view": "hunt"})).unwrap();
        assert_eq!(std::fs::metadata(&home).unwrap().modified().unwrap(), before);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn a_folder_that_cannot_be_written_says_so_and_leaves_nothing() {
        use std::os::unix::fs::PermissionsExt;
        let d = folder("readonly");
        let t = d.join("WS01.csv");
        std::fs::write(&t, "").unwrap();
        set(&t, "window", json!({"view": "hunt"})).unwrap();
        let before = std::fs::read_to_string(d.join("WS01.caarea")).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o555)).unwrap();
        let e = set(&t, "window", json!({"view": "timeline"}));
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
        // (root writes anywhere: the test says nothing then)
        if let Err(e) = e {
            assert!(e.to_string().contains(E_WRITE), "{e}");
            assert_eq!(std::fs::read_to_string(d.join("WS01.caarea")).unwrap(), before);
            assert_eq!(names(&d), ["WS01.caarea", "WS01.csv"]);
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    const HEAD: &str = crate::timeline::HEADER;

    fn csv(rows: &[(&str, &str, &str, &str)]) -> String {
        let mut s = String::from(HEAD);
        s.push('\n');
        for (ts, artifact, pid, verdict) in rows {
            s.push_str(&format!("\"{}\",\"WS01\",\"{}\",4688,\"live\",\"\",\"\",\"C:\\x.exe\",\"\",\"u\",\"\",{},\"x, \"\"y\"\"\",\"Security.evtx\",,,,{},\n", ts, artifact, pid, verdict));
        }
        s
    }

    #[test]
    fn the_print_of_a_timeline_changes_with_its_rows_and_not_with_its_marks() {
        let rows = [("2026-11-03T09:00:00.000000Z", "evtx:4688", "10", ""), ("2026-11-03T09:01:00.000000Z", "evtx:4688", "11", "")];
        let a = Print::of_reader(csv(&rows).as_bytes()).unwrap();
        assert_eq!(a.rows, 2);
        // a verdict written into the file: the same content
        let marked = [rows[0], (rows[1].0, rows[1].1, rows[1].2, "\"malicious\"")];
        assert_eq!(Print::of_reader(csv(&marked).as_bytes()).unwrap(), a);
        // other line breaks, a blank line, a record that is no row: the same rows
        let crlf = csv(&rows).replace('\n', "\r\n") + "\r\n\r\nnot,a,row\r\n";
        assert_eq!(Print::of_reader(crlf.as_bytes()).unwrap(), a);
        // a line break inside a quoted field does not end the record
        let broken = csv(&rows).replace("x, \"\"y\"\"", "x,\n \"\"y\"\"");
        assert_eq!(Print::of_reader(broken.as_bytes()).unwrap(), a);
        // another time, another PID, another order, a row more or less: another content
        for other in [
            vec![("2026-11-03T09:00:00.000001Z", "evtx:4688", "10", ""), rows[1]],
            vec![rows[0], ("2026-11-03T09:01:00.000000Z", "evtx:4688", "12", "")],
            vec![rows[0], ("2026-11-03T09:01:00.000000Z", "evtx:sysmon:1", "11", "")],
            vec![rows[1], rows[0]],
            vec![rows[0]],
            vec![rows[0], rows[1], rows[1]],
        ] {
            assert_ne!(Print::of_reader(csv(&other).as_bytes()).unwrap(), a, "{:?}", other);
        }
        // fields that run into each other are not one field
        let mut x = Print::default();
        x.row(b"ab", b"c", b"");
        let mut y = Print::default();
        y.row(b"a", b"bc", b"");
        assert_ne!(x, y);
        assert_eq!(Print::of_reader("".as_bytes()).unwrap().rows, 0);
        assert!(a.is(Some(&a.json(Path::new("/c/WS01.csv")))) && !a.is(None) && !a.is(Some(&json!({"rows": 2, "mark": "0"}))));
        assert_eq!(a.json(Path::new("/c/WS01.csv"))["timeline"], "WS01.csv");
    }

    #[test]
    fn a_table_goes_into_the_file_packed_and_comes_back_as_it_was() {
        let d = folder("table");
        let t = d.join("WS01.csv");
        std::fs::write(&t, csv(&[("2026-11-03T09:00:00.000000Z", "evtx:4688", "10", "")])).unwrap();
        let print = Print::of_file(&t).unwrap();
        let lines: Vec<String> = (0..5000).map(|i| format!("{},{},found,{},2026-11-03T09:05:00.000000Z,0x1a", i * 3, i, 100 + i)).collect();
        let record = table_record(&print, &t, "row,parent_row,parent_state,ppid,exit,session", &lines).unwrap();
        let plain: usize = lines.iter().map(|l| l.len() + 1).sum();
        assert!(record["table"].as_str().unwrap().len() * 3 < plain, "packed {} of {}", record["table"].as_str().unwrap().len(), plain);
        set(&t, "procs", record).unwrap();
        let m = read_all(&t).unwrap().unwrap();
        let text = table_for(&m, "procs", &print).unwrap().unwrap();
        assert_eq!(text.lines().count(), 5001);
        assert_eq!(text.lines().nth(1), Some(lines[0].as_str()));
        assert_eq!(table_for(&m, "hunt", &print), Ok(None));
        assert_eq!(part(&t, "procs").unwrap(), text, "the part is the CSV");
        assert!(part(&t, "all").unwrap().contains("\"packing\""));
        let e = part(&t, "views").unwrap_err().to_string();
        assert!(e.contains(E_PART) && e.contains("procs"), "{e}");
        // the timeline is written again: the table is of another content, and is not used
        std::fs::write(&t, csv(&[("2026-11-04T09:00:00.000000Z", "evtx:4688", "10", ""), ("2026-11-04T09:00:01.000000Z", "evtx:4688", "11", "")])).unwrap();
        let now = Print::of_file(&t).unwrap();
        let e = table_for(&m, "procs", &now).unwrap_err();
        assert!(e.contains(W_STALE) && e.contains("1 rows then, 2 now"), "{e}");
        assert!(describe(&t).iter().any(|l| l.contains("procs") && l.contains(W_STALE)), "{:?}", describe(&t));
        // a table that was cut, or packed otherwise, says so
        let mut cut = m.clone();
        let whole = cut["procs"]["table"].as_str().unwrap().to_string();
        cut["procs"]["table"] = json!(&whole[..whole.len() / 2]);
        assert!(table_for(&cut, "procs", &print).unwrap_err().contains(W_TABLE));
        cut["procs"]["table"] = json!("***");
        assert!(table_for(&cut, "procs", &print).unwrap_err().contains(W_TABLE));
        cut["procs"]["packing"] = json!("zstd");
        assert!(table_for(&cut, "procs", &print).unwrap_err().contains("zstd"));
        // nothing kept at all: the part says so
        assert!(part(&d.join("none.csv"), "procs").unwrap_err().to_string().contains(E_PART));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn base64_goes_and_comes_back() {
        for n in 0..70usize {
            let bytes: Vec<u8> = (0..n).map(|i| (i * 37 + n) as u8).collect();
            assert_eq!(unbase64(&base64(&bytes)).unwrap(), bytes);
        }
        assert_eq!(base64(b"caarea"), "Y2FhcmVh");
        assert_eq!(base64(b"ca"), "Y2E=");
        assert_eq!(unbase64("Y2Fh\ncmVh").unwrap(), b"caarea");
        assert_eq!(unbase64("Y2*h"), None);
    }

    #[test]
    fn a_table_of_before_is_taken_into_the_file_checked_and_removed() {
        let d = folder("old_table");
        let t = d.join("WS01.csv");
        std::fs::write(&t, csv(&[("2026-11-03T09:00:00.000000Z", "evtx:4688", "10", "")])).unwrap();
        let print = Print::of_file(&t).unwrap();
        let old = old_procs_path(&t);
        assert_eq!(old, d.join("WS01.procs.csv"));
        assert_eq!(old_hunt_path(&t), d.join("WS01.hunt.csv"));
        assert!(!adopt_table(&t, "procs", &old, &print).unwrap(), "no old file: nothing to take");
        std::fs::write(&old, "row,parent_row,parent_state,ppid,exit,session\r\n0,,unknown,0,,0x1a\r\n").unwrap();
        assert!(adopt_table(&t, "procs", &old, &print).unwrap());
        assert_eq!(names(&d), ["WS01.caarea", "WS01.csv"]);
        assert_eq!(part(&t, "procs").unwrap(), "row,parent_row,parent_state,ppid,exit,session\n0,,unknown,0,,0x1a\n");
        // an old file beside a table already kept is left where it is
        std::fs::write(&old, "row,parent_row,parent_state,ppid,exit\n0,,unknown,7,\n").unwrap();
        assert!(!adopt_table(&t, "procs", &old, &print).unwrap());
        assert!(old.is_file());
        assert!(part(&t, "procs").unwrap().contains("0x1a"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn where_it_is_kept_and_what_it_holds() {
        let d = folder("describe");
        let t = d.join("WS01.csv");
        std::fs::write(&t, csv(&[("2026-11-03T09:00:00.000000Z", "evtx:4688", "10", "")])).unwrap();
        let said = describe(&t);
        assert!(said[0].contains("WS01.caarea (the timeline is in no agentc00pr case") && said[1].contains("Nothing is kept yet"), "{:?}", said);
        let print = Print::of_file(&t).unwrap();
        set(&t, "procs", table_record(&print, &t, "row,parent_row,parent_state,ppid,exit,session", &["0,,unknown,0,,".to_string()]).unwrap()).unwrap();
        set(&t, "window", json!({"view": "hunt", "filters": ["contains=x"]})).unwrap();
        set(&t, "theirs", json!([1, 2, 3])).unwrap();
        let said = describe(&t).join("\n");
        assert!(said.contains("1 process(es) of --process-tree") && said.contains("of the timeline as it is now"), "{said}");
        assert!(said.contains("view hunt, 1 filter(s)") && said.contains("3 item(s) (not caarea's: kept as found)"), "{said}");
        assert!(said.contains("the timeline it is of: WS01.csv"), "{said}");
        // inside a case it says the file of the case, the key of the timeline, and why
        let (c, tool) = case("describe_case");
        let t = tool.join("WS01.csv");
        std::fs::write(&t, csv(&[("2026-11-03T09:00:00.000000Z", "evtx:4688", "10", "")])).unwrap();
        set(&t, "window", json!({"view": "hunt", "filters": []})).unwrap();
        let said = describe(&t);
        assert!(said[0].contains(CASE_FILE) && said[0].contains("timelines[\"processed/WS01/caarea/WS01.csv\"].caarea") && said[0].contains("one file for the whole case"), "{:?}", said);
        assert!(said.iter().any(|l| l.contains("view hunt, 0 filter(s)")), "{:?}", said);
        assert_eq!(names(&tool), ["WS01.csv"]);
        let _ = std::fs::remove_dir_all(&c);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_folder_that_gives_no_locks_is_said_once_with_its_code() {
        let d = folder("nolock_said");
        no_lock(&d.join(CASE_FILE));
        no_lock(&d.join(CASE_FILE));
        no_lock(&d.join("WS01.caarea"));
        let said: Vec<String> = problems().into_iter().filter(|l| l.contains(&d.display().to_string())).collect();
        assert_eq!(said.len(), 1, "{:?}", said);
        assert!(said[0].starts_with("[W-STATE-10]") && said[0].contains("gives no file locks") && said[0].contains("could lose a change"), "{}", said[0]);
        assert!(problems().iter().all(|l| !l.contains(&d.display().to_string())), "and not again");
        let _ = std::fs::remove_dir_all(&d);
    }
}
