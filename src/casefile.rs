//! One JSON file that several programs write, each its own part, without losing a writing.
//!
//! This file is the same in every tool of the family: it uses the standard library and
//! `serde_json` and nothing of the tool it is in, which gives its name as an argument. Copy
//! it whole.
//!
//! Two kinds of file are written through it:
//!
//! - a tool's own file next to a timeline (`DIR/BASE.<tool>`): the whole JSON object is the
//!   tool's (`slot` is `None`);
//! - the one file of a case of agentc00pr, `<case folder>/case.agentc00pr`:
//!   `{"agentc00pr_file": 2, "timelines": {"<path of the CSV from the case folder, with
//!   forward slashes>": {"<tool>": {...}}}}`. A tool writes its own object of one timeline
//!   (`slot` is that path) and leaves every other key, timeline and tool as found.
//!
//! A timeline is inside a case when a folder above it holds a `case.json` ([`case_of`]); the
//! nearest one is the case. The tools never write `case.json`.
//!
//! How a writing is made ([`update`]), so that no writing of another program is lost:
//!
//! 1. The file is opened (made whole when it is not there, in a way that lets one of two
//!    makers win: see [`make`]) and an exclusive advisory lock is taken on the file itself
//!    (`std::fs::File::try_lock`, tried every few milliseconds for [`WAIT`] at the most).
//!    There is no lock file.
//! 2. With the lock held, the path is checked to still name the file that was locked (device
//!    and inode on Unix, volume serial number and file index on Windows). A writer that
//!    waited holds the file of before the other writer's rename: it lets go and starts again
//!    on the file that is at the path now.
//! 3. The content is read through the locked handle, the tool's object is changed, and the
//!    whole is written to a file of its own name beside it
//!    (`case.agentc00pr.<tool>-tmp-<pid>-<n>`), synced to the disk, and renamed over the
//!    path. The lock goes with the handle.
//!
//! Readers take no lock: a rename puts a whole file in the place of a whole file.
//!
//! Where the file system has no locks (some network shares), the writing is made without
//! one, as it was before: re-read, compare, rename.
//!
//! Windows (not run by the author of this file; see the notes at [`same_file`] and
//! [`read_text`]): the lock of `LockFileEx` is mandatory for other handles, so a reader that
//! opens the file while a writer holds it gets a lock violation for the milliseconds the
//! writing takes: [`read_text`] tries again. The rename over a file that is open and locked
//! relies on the standard library opening files with `FILE_SHARE_DELETE`.

use serde_json::{Map, Value};
use std::io::{Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// The file that says a folder is a case of agentc00pr (never written by a tool).
pub const CASE_MARK: &str = "case.json";
/// The one file of a case the tools keep their parts in.
pub const CASE_FILE: &str = "case.agentc00pr";
/// The layout of that file.
pub const CASE_FORMAT: u64 = 2;
/// The folder of a case for what can be computed again (agentc00pr may delete it).
pub const CACHE_DIR: &str = "cache";
/// How long a writer waits for the lock before it says the file is busy.
pub const WAIT: Duration = Duration::from_secs(5);

/// Why a file was not read or written.
#[derive(Debug)]
pub enum Error {
    /// The file is there and is not a JSON object, or the tool's part of it is not one: it
    /// is left as it is and never written over.
    Corrupt(PathBuf),
    /// The file (or the temporary one beside it) could not be written.
    Write(PathBuf, std::io::Error),
    /// Another program held the lock for longer than [`WAIT`].
    Busy(PathBuf),
    /// The file could not be read.
    Read(PathBuf, std::io::Error),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Corrupt(p) => write!(f, "{} is not a JSON object (or the part asked for in it is not one)", p.display()),
            Error::Write(p, e) => write!(f, "{} cannot be written: {}", p.display(), e),
            Error::Busy(p) => write!(f, "{} was held by another program for more than {} s", p.display(), WAIT.as_secs()),
            Error::Read(p, e) => write!(f, "{} cannot be read: {}", p.display(), e),
        }
    }
}

impl std::error::Error for Error {}

/// The case of agentc00pr a timeline is inside of, when it is: the nearest folder above it
/// that holds a `case.json`, and the path of the timeline from that folder with forward
/// slashes (`processed/WS01/caarea/WS01.csv`). Nothing else decides it: a timeline outside
/// every case has none, whatever an environment variable names.
pub fn case_of(timeline: &Path) -> Option<(PathBuf, String)> {
    let full = std::path::absolute(timeline).ok()?;
    let mut folder = full.parent();
    while let Some(dir) = folder {
        if dir.join(CASE_MARK).is_file() {
            let rel = full.strip_prefix(dir).ok()?;
            let slot: Vec<String> = rel.components().map(|c| c.as_os_str().to_string_lossy().to_string()).collect();
            return Some((dir.to_path_buf(), slot.join("/")));
        }
        folder = dir.parent();
    }
    None
}

/// Where a tool keeps what it can compute again for one timeline of a case:
/// `<case>/cache/<tool>/<path of the timeline from the case folder>.json`
/// (`cache/caarea/processed/WS01/caarea/WS01.csv.json`). A part of the path that would
/// lead out of the folder (`..`) is written as `__`.
pub fn cache_file(case_dir: &Path, tool: &str, slot: &str) -> PathBuf {
    let mut p = case_dir.join(CACHE_DIR).join(tool);
    let parts: Vec<&str> = slot.split('/').filter(|s| !s.is_empty() && *s != ".").collect();
    for (i, part) in parts.iter().enumerate() {
        let part = if *part == ".." { "__" } else { part };
        p.push(if i + 1 == parts.len() { format!("{}.json", part) } else { part.to_string() });
    }
    p
}

fn parse(text: &str) -> Option<Map<String, Value>> {
    match serde_json::from_str::<Value>(text.trim_start_matches('\u{feff}')).ok()? {
        Value::Object(m) => Some(m),
        _ => None,
    }
}

/// The text of a file, None when it is not there. No lock is taken.
///
/// Windows: while a writer holds its lock, reading the file through another handle fails
/// with `ERROR_LOCK_VIOLATION` (33), and opening it in the instant of the rename can fail
/// with `ERROR_SHARING_VIOLATION` (32) or access denied (5). A writing takes milliseconds:
/// the reading is tried again for a second. (Expected from the documentation of
/// `LockFileEx`; not run.)
pub fn read_text(path: &Path) -> Result<Option<String>, Error> {
    let mut tries = 0;
    loop {
        match std::fs::read_to_string(path) {
            Ok(t) => return Ok(Some(t)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) if e.kind() == std::io::ErrorKind::InvalidData => return Err(Error::Corrupt(path.to_path_buf())),
            Err(e) if cfg!(windows) && tries < 50 && matches!(e.raw_os_error(), Some(5 | 32 | 33)) => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => return Err(Error::Read(path.to_path_buf(), e)),
        }
    }
}

/// The tool's object out of the whole of a file: the whole itself (`slot` None), or
/// `timelines[slot][tool]`.
fn part_of(whole: &Map<String, Value>, slot: Option<&str>, tool: &str, path: &Path) -> Result<Option<Map<String, Value>>, Error> {
    let Some(slot) = slot else { return Ok(Some(whole.clone())) };
    match whole.get("timelines").and_then(|t| t.get(slot)).and_then(|t| t.get(tool)) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Object(m)) => Ok(Some(m.clone())),
        Some(_) => Err(Error::Corrupt(path.to_path_buf())),
    }
}

/// A tool's object in a file: the whole of its own file (`slot` None), or
/// `timelines[slot][tool]` of the file of a case. None when the file or the object is not
/// there; [`Error::Corrupt`] when the file is there and is not what it should be.
pub fn read(path: &Path, slot: Option<&str>, tool: &str) -> Result<Option<Map<String, Value>>, Error> {
    let Some(text) = read_text(path)? else { return Ok(None) };
    let whole = parse(&text).ok_or_else(|| Error::Corrupt(path.to_path_buf()))?;
    part_of(&whole, slot, tool, path)
}

/// Changes the tool's object inside the whole of a file. True when the object is left with
/// nothing in it.
fn change_in(whole: &mut Map<String, Value>, slot: Option<&str>, tool: &str, change: &dyn Fn(&mut Map<String, Value>), path: &Path) -> Result<bool, Error> {
    let corrupt = || Error::Corrupt(path.to_path_buf());
    let Some(slot) = slot else {
        change(whole);
        return Ok(whole.is_empty());
    };
    let timelines = whole.entry("timelines".to_string()).or_insert_with(|| Value::Object(Map::new()));
    let Value::Object(timelines) = timelines else { return Err(corrupt()) };
    let of_timeline = timelines.entry(slot.to_string()).or_insert_with(|| Value::Object(Map::new()));
    let Value::Object(of_timeline) = of_timeline else { return Err(corrupt()) };
    let mut mine = match of_timeline.remove(tool) {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(m)) => m,
        Some(_) => return Err(corrupt()),
    };
    change(&mut mine);
    let nothing = mine.is_empty();
    // an object left empty is not kept, and neither is the entry of a timeline no tool
    // keeps anything of
    if !nothing {
        of_timeline.insert(tool.to_string(), Value::Object(mine));
    }
    if of_timeline.is_empty() {
        timelines.remove(slot);
    }
    Ok(nothing)
}

/// `<file>.<tool>-tmp-<pid>-<n>`: a name no other writing of this process or of another has.
fn tmp_beside(path: &Path, tool: &str) -> PathBuf {
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(format!(".{}-tmp-{}-{}", tool, std::process::id(), N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
    PathBuf::from(tmp)
}

/// The whole text in the place of the file, or the file as it was: written beside it under
/// a name of its own, synced to the disk, and renamed over it. The folders above it are
/// made when they are not there.
pub fn write_whole(path: &Path, tool: &str, text: &str) -> std::io::Result<()> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty() && !d.is_dir()) {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = tmp_beside(path, tool);
    let done = (|| {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path)
    })();
    if done.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    done
}

/// Whether the path still names the file this handle has open.
#[cfg(unix)]
fn same_file(held: &std::fs::File, path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (held.metadata(), std::fs::metadata(path)) {
        (Ok(a), Ok(b)) => a.dev() == b.dev() && a.ino() == b.ino(),
        _ => false,
    }
}

/// Whether the path still names the file this handle has open: the same volume serial
/// number and file index (`GetFileInformationByHandle`, declared here so that nothing
/// outside the standard library is needed; the standard library's own accessors for the two
/// numbers are not stable).
///
/// Not compiled or run by the author of this file: check it on Windows before relying on
/// it. A creation time cannot stand in for the file index: NTFS gives a file renamed over
/// another one the creation time of the one it replaced.
#[cfg(windows)]
fn same_file(held: &std::fs::File, path: &Path) -> bool {
    use std::os::windows::io::AsRawHandle;
    #[repr(C)]
    #[derive(Default)]
    struct Info {
        attributes: u32,
        creation: [u32; 2],
        access: [u32; 2],
        write: [u32; 2],
        volume: u32,
        size_high: u32,
        size_low: u32,
        links: u32,
        index_high: u32,
        index_low: u32,
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetFileInformationByHandle(file: *mut std::ffi::c_void, info: *mut Info) -> i32;
    }
    let id = |f: &std::fs::File| {
        let mut info = Info::default();
        // SAFETY: a documented Win32 call that fills the struct it is given, for a handle
        // that is open for as long as `f` is borrowed.
        let ok = unsafe { GetFileInformationByHandle(f.as_raw_handle() as *mut std::ffi::c_void, &mut info) };
        (ok != 0).then_some((info.volume, info.index_high, info.index_low))
    };
    match (id(held), std::fs::File::open(path).ok().as_ref().and_then(id)) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

#[cfg(not(any(unix, windows)))]
fn same_file(_held: &std::fs::File, path: &Path) -> bool {
    path.is_file()
}

/// What a file holds the moment it is made, before its first writing.
fn first_text(slot: Option<&str>) -> String {
    match slot {
        Some(_) => format!("{{\"agentc00pr_file\":{},\"timelines\":{{}}}}", CASE_FORMAT),
        None => "{}".to_string(),
    }
}

/// Makes the file with its first content, unless it is there by now. Nobody ever sees it
/// half made: the content is written to a file of its own name beside it, and that file is
/// given the name too (a hard link, which fails when the name is taken), so of two makers
/// one wins and the other finds the file made. On a file system with no hard links (FAT,
/// exFAT) the file is made with `create_new` and then written: for that instant another
/// writer could find it empty, and would say it does not read.
fn make(path: &Path, tool: &str, text: &str) -> std::io::Result<()> {
    let tmp = tmp_beside(path, tool);
    let written = (|| {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()
    })();
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    let linked = std::fs::hard_link(&tmp, path);
    let _ = std::fs::remove_file(&tmp);
    match linked {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists || path.is_file() => Ok(()),
        Err(_) => match std::fs::OpenOptions::new().write(true).create_new(true).open(path) {
            Ok(mut f) => f.write_all(text.as_bytes()).and_then(|_| f.sync_all()),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
            Err(e) => Err(e),
        },
    }
}

/// Change a tool's object in a file and write it, losing no writing of another program
/// (see the top of this file for how). `change` is given the tool's object as it is in the
/// file now (empty when new); everything else in the file stays as found, and so does every
/// key of the object that `change` does not touch.
///
/// `Ok(true)`: written. `Ok(false)`: the change left the file as it is, or there was no
/// file and nothing to put in one (none is made to hold nothing).
/// [`Error::Corrupt`]: the file does not read; it is not written over.
/// [`Error::Busy`]: the lock was not had in [`WAIT`]; the caller keeps what it wanted to
/// write and tries at its next change.
pub fn update(path: &Path, slot: Option<&str>, tool: &str, change: &dyn Fn(&mut Map<String, Value>)) -> Result<bool, Error> {
    let until = Instant::now() + WAIT;
    let cannot = |e: std::io::Error| Error::Write(path.to_path_buf(), e);
    loop {
        if Instant::now() > until {
            return Err(Error::Busy(path.to_path_buf()));
        }
        // 1. the file, made when it is not there and there is something to keep in it
        let mut held = match std::fs::File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut whole = parse(&first_text(slot)).unwrap_or_default();
                if change_in(&mut whole, slot, tool, change, path)? {
                    return Ok(false);
                }
                make(path, tool, &first_text(slot)).map_err(cannot)?;
                continue;
            }
            Err(e) => return Err(Error::Read(path.to_path_buf(), e)),
        };
        // 2. the lock, on the file itself
        let mut locked = true;
        loop {
            match held.try_lock() {
                Ok(()) => break,
                Err(std::fs::TryLockError::WouldBlock) => {
                    if Instant::now() > until {
                        return Err(Error::Busy(path.to_path_buf()));
                    }
                    std::thread::sleep(Duration::from_millis(3));
                }
                // a file system with no locks: written as it was before there were any
                Err(std::fs::TryLockError::Error(_)) => {
                    locked = false;
                    break;
                }
            }
        }
        // the file locked is the one of before another writer's rename: again, on the new one
        if !same_file(&held, path) {
            continue;
        }
        // 3. read through the handle that holds the lock, change, write beside, rename over
        let mut before = String::new();
        if held.seek(std::io::SeekFrom::Start(0)).and_then(|_| held.read_to_string(&mut before)).is_err() {
            return Err(Error::Corrupt(path.to_path_buf()));
        }
        let was = parse(&before).ok_or_else(|| Error::Corrupt(path.to_path_buf()))?;
        let mut whole = was.clone();
        change_in(&mut whole, slot, tool, change, path)?;
        if whole == was {
            return Ok(false);
        }
        let text = serde_json::to_string_pretty(&Value::Object(whole)).map_err(|e| cannot(std::io::Error::other(e)))?;
        let tmp = tmp_beside(path, tool);
        let written = (|| {
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(text.as_bytes())?;
            f.sync_all()
        })();
        if let Err(e) = written {
            let _ = std::fs::remove_file(&tmp);
            return Err(cannot(e));
        }
        // (with no lock to hold the others off: not over a file that changed meanwhile)
        if !locked && read_text(path).ok().flatten().as_deref() != Some(before.as_str()) {
            let _ = std::fs::remove_file(&tmp);
            continue;
        }
        if let Err(e) = std::fs::rename(&tmp, path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(cannot(e));
        }
        // the lock goes with `held`, here
        return Ok(true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn folder(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("casefile_{}_{}", name, std::process::id()));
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

    fn set(path: &Path, slot: Option<&str>, tool: &str, key: &str, v: Value) -> Result<bool, Error> {
        update(path, slot, tool, &|m| {
            m.insert(key.to_string(), v.clone());
        })
    }

    #[test]
    fn the_case_is_the_nearest_folder_above_with_a_case_json() {
        let d = folder("walk");
        let tool = d.join("processed").join("WS01").join("caarea");
        std::fs::create_dir_all(&tool).unwrap();
        assert_eq!(case_of(&tool.join("WS01.csv")), None);
        std::fs::write(d.join(CASE_MARK), "{}").unwrap();
        assert_eq!(case_of(&tool.join("WS01.csv")), Some((d.clone(), "processed/WS01/caarea/WS01.csv".to_string())));
        assert_eq!(case_of(&d.join("top.csv")), Some((d.clone(), "top.csv".to_string())));
        // a case inside the case is the nearer one
        std::fs::write(tool.join(CASE_MARK), "{}").unwrap();
        assert_eq!(case_of(&tool.join("WS01.csv")), Some((tool.clone(), "WS01.csv".to_string())));
        // a folder named like the mark is not one
        let other = folder("walk_dir");
        std::fs::create_dir_all(other.join(CASE_MARK)).unwrap();
        assert_eq!(case_of(&other.join("x.csv")), None);
        assert_eq!(cache_file(&d, "caarea", "processed/WS01/caarea/WS01.csv"), d.join("cache").join("caarea").join("processed").join("WS01").join("caarea").join("WS01.csv.json"));
        assert_eq!(cache_file(&d, "caarea", "../x.csv"), d.join("cache").join("caarea").join("__").join("x.csv.json"));
        for dir in [d, other] {
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn a_tool_writes_its_own_object_and_leaves_the_rest_as_found() {
        let d = folder("parts");
        let file = d.join(CASE_FILE);
        // nothing to keep: no file is made
        assert!(!update(&file, Some("a.csv"), "caarea", &|_| {}).unwrap());
        assert!(!file.exists());
        assert_eq!(read(&file, Some("a.csv"), "caarea").unwrap(), None);
        assert!(set(&file, Some("a.csv"), "caarea", "window", json!({"view": "hunt"})).unwrap());
        assert_eq!(on_disk(&file), json!({"agentc00pr_file": 2, "timelines": {"a.csv": {"caarea": {"window": {"view": "hunt"}}}}}));
        assert!(!set(&file, Some("a.csv"), "caarea", "window", json!({"view": "hunt"})).unwrap(), "the same again is not a writing");
        std::fs::write(&file, r#"{"agentc00pr_file": 2, "unknown": [1, {"x": 2}], "timelines": {"a.csv": {"caarea": {"window": {"view": "hunt"}, "later": 1}, "masstin": {"v": 1}}, "b.csv": {"faramir": {}}}}"#).unwrap();
        set(&file, Some("a.csv"), "caarea", "hunt", json!(3)).unwrap();
        set(&file, Some("b.csv"), "caarea", "x", json!(1)).unwrap();
        set(&file, Some("a.csv"), "masstin", "v", json!(2)).unwrap();
        assert_eq!(on_disk(&file), json!({"agentc00pr_file": 2, "unknown": [1, {"x": 2}], "timelines": {"a.csv": {"caarea": {"window": {"view": "hunt"}, "later": 1, "hunt": 3}, "masstin": {"v": 2}}, "b.csv": {"faramir": {}, "caarea": {"x": 1}}}}));
        // an object emptied is taken out, and the timeline with it when nothing else is in it
        update(&file, Some("b.csv"), "caarea", &|m| m.clear()).unwrap();
        assert_eq!(on_disk(&file)["timelines"]["b.csv"], json!({"faramir": {}}));
        // an own file: the whole object
        let own = d.join("WS01.caarea");
        set(&own, None, "caarea", "window", json!(1)).unwrap();
        std::fs::write(&own, r#"{"window": 1, "theirs": {"deep": [1]}}"#).unwrap();
        set(&own, None, "caarea", "hunt", json!(2)).unwrap();
        assert_eq!(on_disk(&own), json!({"window": 1, "theirs": {"deep": [1]}, "hunt": 2}));
        assert_eq!(names(&d), ["WS01.caarea", CASE_FILE], "no lock file, no temporary file");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_file_that_does_not_read_is_never_written_over() {
        let d = folder("corrupt");
        let file = d.join(CASE_FILE);
        for broken in ["{\"timelines\": ", "[1, 2]", "", "{\"timelines\": 7}", "{\"timelines\": {\"a.csv\": {\"caarea\": [1]}}}"] {
            std::fs::write(&file, broken).unwrap();
            assert!(matches!(set(&file, Some("a.csv"), "caarea", "k", json!(1)), Err(Error::Corrupt(_))), "{broken}");
            assert_eq!(std::fs::read_to_string(&file).unwrap(), broken, "not a byte changed");
            assert_eq!(names(&d), [CASE_FILE]);
        }
        std::fs::write(&file, [0xff, 0xfe, 0x00]).unwrap();
        assert!(matches!(set(&file, Some("a.csv"), "caarea", "k", json!(1)), Err(Error::Corrupt(_))));
        assert!(matches!(read(&file, Some("a.csv"), "caarea"), Err(Error::Corrupt(_))));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_writer_waits_for_the_lock_and_says_busy_when_it_is_held_too_long() {
        let d = folder("busy");
        let file = d.join(CASE_FILE);
        set(&file, Some("a.csv"), "caarea", "k", json!(0)).unwrap();
        // held for a moment by somebody: the writer waits and writes
        let held = std::fs::File::open(&file).unwrap();
        held.lock().unwrap();
        let waiter = {
            let file = file.clone();
            std::thread::spawn(move || {
                let began = Instant::now();
                set(&file, Some("a.csv"), "caarea", "k", json!(1)).map(|_| began.elapsed())
            })
        };
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(on_disk(&file)["timelines"]["a.csv"]["caarea"]["k"], 0, "nothing is written while the lock is held");
        drop(held);
        let waited = waiter.join().unwrap().unwrap();
        assert!(waited >= Duration::from_millis(250), "{:?}", waited);
        assert_eq!(on_disk(&file)["timelines"]["a.csv"]["caarea"]["k"], 1);
        // held for good: busy after the wait, the file untouched, nothing left beside it
        let held = std::fs::File::open(&file).unwrap();
        held.lock().unwrap();
        let began = Instant::now();
        assert!(matches!(set(&file, Some("a.csv"), "caarea", "k", json!(2)), Err(Error::Busy(_))));
        assert!(began.elapsed() >= WAIT && began.elapsed() < WAIT + Duration::from_secs(3));
        drop(held);
        assert_eq!(on_disk(&file)["timelines"]["a.csv"]["caarea"]["k"], 1);
        assert_eq!(names(&d), [CASE_FILE]);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn many_writers_at_once_lose_no_writing() {
        // eight threads, two tools, three timelines, each adding one to a number of its own
        // and to one all of them share: every single addition is there at the end
        let d = folder("threads");
        let file = d.join(CASE_FILE);
        const EACH: u64 = 60;
        let add = |m: &mut Map<String, Value>, key: &str| {
            let n = m.get(key).and_then(|v| v.as_u64()).unwrap_or(0);
            m.insert(key.to_string(), json!(n + 1));
        };
        let threads: Vec<_> = (0..8u64)
            .map(|i| {
                let file = file.clone();
                std::thread::spawn(move || {
                    let tool = if i % 2 == 0 { "caarea" } else { "masstin" };
                    let slot = format!("t{}.csv", i % 3);
                    for _ in 0..EACH {
                        update(&file, Some(&slot), tool, &|m| add(m, &format!("own{}", i))).unwrap();
                        update(&file, Some("shared.csv"), tool, &|m| add(m, "all")).unwrap();
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        let v = on_disk(&file);
        for i in 0..8u64 {
            let tool = if i % 2 == 0 { "caarea" } else { "masstin" };
            assert_eq!(v["timelines"][format!("t{}.csv", i % 3)][tool][format!("own{}", i)], EACH, "{v}");
        }
        assert_eq!(v["timelines"]["shared.csv"]["caarea"]["all"], 4 * EACH);
        assert_eq!(v["timelines"]["shared.csv"]["masstin"]["all"], 4 * EACH);
        assert_eq!(names(&d), [CASE_FILE], "no temporary file is left");
        let _ = std::fs::remove_dir_all(&d);
    }
}
