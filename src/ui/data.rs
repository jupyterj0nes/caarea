//! What the window shows: the rows of the timelines it opened, and the processes of each
//! host as a tree. The rows are read from the CSV as it was written (the nineteen columns
//! of `docs/csv-format.md`); the tree from the process table kept in the one file of the
//! timeline (`--process-tree`, `crate::state`), or, without one, guessed from the names the
//! rows carry.
//!
//! A file is read record by record and never kept whole: a row holds its texts (the ones
//! that repeat, a host, an artifact, a process, are held once and shared) and a number made
//! of its fourteen event columns, by which it is known again. A verdict or a note is written
//! by copying the file line by line, as it is, and changing those two fields alone.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::hash::Hasher;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use rayon::prelude::*;

use super::agentlink::Named;
use crate::hunt::tree::{base_name, is_process_start};

/// One row of a timeline. The texts that repeat from row to row are shared, not copied.
#[derive(Debug, Clone, Default)]
pub struct Row {
    pub ts: Box<str>,
    pub cmd: Box<str>,
    pub host: Arc<str>,
    pub artifact: Arc<str>,
    pub state: Arc<str>,
    pub target_user: Arc<str>,
    pub process: Arc<str>,
    pub parent: Arc<str>,
    pub user: Arc<str>,
    pub source: Arc<str>,
    pub hunt: Arc<str>,
    pub why: Arc<str>,
    /// Seconds since 1970, NaN for a row without a time.
    pub secs: f64,
    /// A number made of the fourteen event columns as the file has them: the row is known
    /// by it when a run writes the timeline again, and when a mark is written into the file.
    pub key: u64,
    pub pid: u32,
    /// The index of the row's host in `Timeline::hosts`.
    pub host_ix: u32,
    /// The file the row came from (index into `Timeline::files`).
    pub file: u16,
    pub score: Option<u8>,
}

/// What the analyst says of a row. Few rows have one, so they are kept apart from the rows.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Mark {
    pub verdict: String,
    pub notes: String,
}

impl Mark {
    pub fn is_empty(&self) -> bool {
        self.verdict.is_empty() && self.notes.is_empty()
    }
}

static NO_MARK: Mark = Mark { verdict: String::new(), notes: String::new() };

impl Row {
    pub fn flagged(&self) -> bool {
        &*self.hunt == "significant" || &*self.hunt == "candidate"
    }

    /// File name of the process, as logged.
    pub fn name(&self) -> &str {
        let p = self.process.trim().trim_matches('"');
        let p = p.split(" (").next().unwrap_or(p);
        p.rsplit(['\\', '/']).next().unwrap_or(p)
    }
}

/// The columns a filter can ask about, by the name the table gives them.
pub const COLUMNS: [&str; 14] = ["time", "host", "artifact", "found", "user", "process", "parent", "command", "source", "pid", "hunt", "why", "verdict", "notes"];

/// A column a filter asks about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Col {
    Any,
    Time,
    Host,
    Artifact,
    Found,
    User,
    Process,
    Parent,
    Command,
    Source,
    Pid,
    Hunt,
    Why,
    Verdict,
    Notes,
    /// A name that is no column: it holds nothing.
    Unknown,
}

/// The columns, in the order of `COLUMNS`.
const EVERY: [Col; 14] = [Col::Time, Col::Host, Col::Artifact, Col::Found, Col::User, Col::Process, Col::Parent, Col::Command, Col::Source, Col::Pid, Col::Hunt, Col::Why, Col::Verdict, Col::Notes];

impl Col {
    fn of(name: Option<&str>) -> Col {
        match name {
            None => Col::Any,
            Some(n) => COLUMNS.iter().position(|c| *c == n).map(|i| EVERY[i]).unwrap_or(Col::Unknown),
        }
    }
}

/// A number as its digits, with nothing set aside for it.
fn digits(mut n: u32, buf: &mut [u8; 10]) -> &str {
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    std::str::from_utf8(&buf[i..]).unwrap_or("")
}

impl Row {
    /// The text of a column the row carries, by its name in `COLUMNS`. The verdict and the
    /// note are not on the row (`Timeline::mark`).
    pub fn column(&self, name: &str) -> Cow<'_, str> {
        use Cow::{Borrowed, Owned};
        match Col::of(Some(name)) {
            Col::User => {
                if self.target_user.is_empty() {
                    Borrowed(&*self.user)
                } else if self.user.is_empty() {
                    Borrowed(&*self.target_user)
                } else {
                    Owned(format!("{} {}", self.user, self.target_user))
                }
            }
            Col::Pid if self.pid > 0 => Owned(self.pid.to_string()),
            Col::Pid | Col::Any | Col::Unknown | Col::Verdict | Col::Notes => Borrowed(""),
            c => Borrowed(self.plain(c, &NO_MARK)),
        }
    }

    /// The text of a column that is one text as it stands.
    fn plain<'a>(&'a self, col: Col, mark: &'a Mark) -> &'a str {
        match col {
            Col::Time => &self.ts,
            Col::Host => &self.host,
            Col::Artifact => &self.artifact,
            Col::Found => &self.state,
            Col::Process => &self.process,
            Col::Parent => &self.parent,
            Col::Command => &self.cmd,
            Col::Source => &self.source,
            Col::Hunt => &self.hunt,
            Col::Why => &self.why,
            Col::Verdict => &mark.verdict,
            Col::Notes => &mark.notes,
            _ => "",
        }
    }

    /// A column holds `needle` (lower case). Nothing is copied to find out: this runs once
    /// for every row and every filter.
    fn holds_in(&self, col: Col, needle: &str, mark: &Mark) -> bool {
        match col {
            Col::Any => EVERY.iter().any(|&c| self.holds_in(c, needle, mark)),
            Col::User => {
                // shown as `user target`: either half, or, for a text with a space, both
                holds(&self.user, needle) || holds(&self.target_user, needle) || (needle.contains(' ') && !self.user.is_empty() && !self.target_user.is_empty() && holds(&format!("{} {}", self.user, self.target_user), needle))
            }
            Col::Pid => self.pid > 0 && holds(digits(self.pid, &mut [0u8; 10]), needle),
            Col::Unknown => false,
            c => holds(self.plain(c, mark), needle),
        }
    }

    fn empty_in(&self, col: Col, mark: &Mark) -> bool {
        match col {
            Col::Any => false,
            Col::User => self.user.trim().is_empty() && self.target_user.trim().is_empty(),
            Col::Pid => self.pid == 0,
            Col::Unknown => true,
            c => self.plain(c, mark).trim().is_empty(),
        }
    }

    /// Some column holds `needle` (lower case).
    pub fn holds(&self, needle: &str, mark: &Mark) -> bool {
        self.holds_in(Col::Any, needle, mark)
    }
}

/// `needle` (lower case) is somewhere in `hay`, whatever the case of its letters. The first
/// byte is searched with memchr, so a long command line costs one pass.
pub fn holds(hay: &str, needle: &str) -> bool {
    let (h, n) = (hay.as_bytes(), needle.as_bytes());
    if n.is_empty() {
        return true;
    }
    if n.len() > h.len() {
        return false;
    }
    let (lo, up) = (n[0].to_ascii_lowercase(), n[0].to_ascii_uppercase());
    let last = h.len() - n.len();
    let mut from = 0;
    while from <= last {
        let Some(at) = memchr::memchr2(lo, up, &h[from..=last]) else { return false };
        let i = from + at;
        if h[i..i + n.len()].eq_ignore_ascii_case(n) {
            return true;
        }
        from = i + 1;
    }
    false
}

/// One thing the rows are narrowed by: a column (or any) holds a text, or does not.
#[derive(Debug, Clone, PartialEq)]
pub struct Clause {
    /// A name of `COLUMNS`; `None` is any column.
    pub column: Option<String>,
    /// Lower case, with the spaces it was typed with. Empty, on a column: the column is empty.
    pub text: String,
    pub without: bool,
    col: Col,
}

impl Clause {
    /// The text is taken as it is given, spaces at its ends too: ` -w ` asks for the switch
    /// and not for every `-w` inside a word. Who takes the text from a cell trims it first.
    pub fn new(column: Option<&str>, text: &str, without: bool) -> Clause {
        // folded as `holds` folds: the ASCII letters, so `Ñandú.exe` still finds itself
        let mut text = text.to_ascii_lowercase();
        if column == Some("time") {
            // the time as the table shows it (`2026-11-03 09:14`) is the time as the file has
            // it; a space at an end of a time means nothing
            text = text.trim().replace(' ', "t");
        }
        Clause { column: column.map(|c| c.to_string()), text, without, col: Col::of(column) }
    }

    pub fn passes(&self, r: &Row, mark: &Mark) -> bool {
        let hit = if self.text.is_empty() && self.col != Col::Any { r.empty_in(self.col, mark) } else { r.holds_in(self.col, &self.text, mark) };
        hit != self.without
    }

    /// The clause asks about what the analyst wrote, which is not on the row.
    fn asks_marks(&self) -> bool {
        matches!(self.col, Col::Any | Col::Verdict | Col::Notes)
    }

    /// `command contains "x"`, `host without "y"`, `parent is empty`.
    pub fn said(&self) -> String {
        let col = self.column.as_deref().unwrap_or("any column");
        match (self.text.is_empty(), self.without) {
            (true, false) => format!("{} is empty", col),
            (true, true) => format!("{} is not empty", col),
            (false, false) => format!("{} contains \"{}\"", col, self.text),
            (false, true) => format!("{} without \"{}\"", col, self.text),
        }
    }

    /// `contains=COLUMN:TEXT` or `not-contains=COLUMN:TEXT` (no column: any), as `--ui-filter`
    /// takes it. The text is all that follows the colon, its spaces too.
    pub fn parse(spec: &str) -> Result<Clause, String> {
        let (kind, rest) = spec.split_once('=').ok_or_else(|| format!("{}: a filter is contains=COLUMN:TEXT or not-contains=COLUMN:TEXT", spec))?;
        let without = match kind.trim() {
            "contains" => false,
            "not-contains" => true,
            other => return Err(format!("{}: a filter is contains= or not-contains=", other)),
        };
        match rest.split_once(':') {
            Some((col, text)) if COLUMNS.contains(&col.trim().to_lowercase().as_str()) => Ok(Clause::new(Some(&col.trim().to_lowercase()), text, without)),
            _ if rest.trim().is_empty() => Err(format!("{}: no text", spec)),
            _ => Ok(Clause::new(None, rest, without)),
        }
    }

    pub fn spec(&self) -> String {
        let kind = if self.without { "not-contains" } else { "contains" };
        match &self.column {
            Some(c) => format!("{}={}:{}", kind, c, self.text),
            None => format!("{}={}", kind, self.text),
        }
    }
}

/// A span of time kept, in words: both ends, or the one it has.
pub fn span_said(from: f64, to: f64) -> String {
    let (a, b) = (clock(from, true), clock(to, true));
    match (a.is_empty(), b.is_empty()) {
        (false, false) if a[..10] == b[..10] => format!("{} to {}", a, &b[11..]),
        (false, false) => format!("{} to {}", a, b),
        (false, true) => format!("from {}", a),
        (true, false) => format!("up to {}", b),
        (true, true) => "any time".to_string(),
    }
}

/// Everything the rows shown are narrowed by, as one question that can be asked away from
/// the window.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Ask {
    pub host: Option<usize>,
    pub flagged: bool,
    pub window: Option<(f64, f64)>,
    pub clauses: Vec<Clause>,
    pub named: Vec<Named>,
    /// Rows chosen by something their columns do not say.
    pub only: Option<Only>,
    /// The text of the Find box, lower case, no spaces at its ends.
    pub search: String,
}

/// Rows chosen by something their columns do not say: the processes of a logon session,
/// what a rule fired on. In row order, with what they are in words.
#[derive(Debug, Clone, PartialEq)]
pub struct Only {
    pub said: String,
    pub rows: Arc<Vec<usize>>,
}

/// One of the things that hide a row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hides {
    Host,
    Flagged,
    Window,
    /// The clause at this index.
    Clause(usize),
    Named,
    Only,
    Search,
}

impl Ask {
    /// The question asks about verdicts or notes.
    pub fn asks_marks(&self) -> bool {
        !self.search.is_empty() || self.clauses.iter().any(|c| c.asks_marks())
    }

    /// What hides this row; nothing when it is shown.
    pub fn hides(&self, row: usize, r: &Row, mark: &Mark) -> Vec<Hides> {
        let mut out = Vec::new();
        if self.host.is_some_and(|h| r.host_ix as usize != h) {
            out.push(Hides::Host);
        }
        if self.flagged && !r.flagged() {
            out.push(Hides::Flagged);
        }
        if self.window.is_some_and(|(a, b)| !(r.secs >= a && r.secs <= b)) {
            out.push(Hides::Window);
        }
        out.extend(self.clauses.iter().enumerate().filter(|(_, c)| !c.passes(r, mark)).map(|(i, _)| Hides::Clause(i)));
        if !self.named.is_empty() && !self.named.iter().any(|n| n.matches(r)) {
            out.push(Hides::Named);
        }
        if self.only.as_ref().is_some_and(|o| o.rows.binary_search(&row).is_err()) {
            out.push(Hides::Only);
        }
        if !self.search.is_empty() && !r.holds(&self.search, mark) {
            out.push(Hides::Search);
        }
        out
    }

    /// The rows that pass, in order. Every core takes its share. `stale` is asked as the work
    /// goes: when it says yes (a newer question was asked) the work stops and nothing is told.
    pub fn rows(&self, t: &Timeline, stale: &(dyn Fn() -> bool + Sync)) -> Option<Vec<usize>> {
        let rows = &t.rows;
        let named = &self.named;
        // many rows named (agentc00pr sends what it shows): by their second, so a row is held
        // against the few named at its own time and not against all of them
        let by_second: Option<HashMap<&str, Vec<&Named>>> = (named.len() > 16 && named.iter().all(|n| n.time.len() >= 19 && n.time.is_char_boundary(19))).then(|| {
            let mut m: HashMap<&str, Vec<&Named>> = HashMap::new();
            for n in named.iter() {
                m.entry(&n.time[..19]).or_default().push(n);
            }
            m
        });
        // the marks as they are now, copied once: the window may change one meanwhile
        let marks: HashMap<usize, Mark> = if self.asks_marks() { t.marks.read().unwrap_or_else(|e| e.into_inner()).clone() } else { HashMap::new() };
        let shown: Vec<usize> = (0..rows.len())
            .into_par_iter()
            .filter(|&i| {
                // looked at every few thousand rows: a stale question costs little
                if i & 0xfff == 0 && stale() {
                    return false;
                }
                if self.only.as_ref().is_some_and(|o| o.rows.binary_search(&i).is_err()) {
                    return false;
                }
                let r = &rows[i];
                if self.host.is_some_and(|h| r.host_ix as usize != h) {
                    return false;
                }
                if self.flagged && !r.flagged() {
                    return false;
                }
                if let Some((a, b)) = self.window {
                    if !(r.secs >= a && r.secs <= b) {
                        return false;
                    }
                }
                let mark = if marks.is_empty() { &NO_MARK } else { marks.get(&i).unwrap_or(&NO_MARK) };
                if !self.clauses.iter().all(|c| c.passes(r, mark)) {
                    return false;
                }
                match &by_second {
                    Some(m) => {
                        // `2026-10-28T20:20:30` of the row against `2026-10-28 20:20:30` of the named
                        let Some(second) = r.ts.get(..19) else { return false };
                        let mut key = [0u8; 19];
                        key.copy_from_slice(second.as_bytes());
                        key[10] = b' ';
                        let hit = std::str::from_utf8(&key).ok().and_then(|k| m.get(k)).is_some_and(|ns| ns.iter().any(|n| n.matches(r)));
                        if !hit {
                            return false;
                        }
                    }
                    None => {
                        if !named.is_empty() && !named.iter().any(|n| n.matches(r)) {
                            return false;
                        }
                    }
                }
                self.search.is_empty() || r.holds(&self.search, mark)
            })
            .collect();
        (!stale()).then_some(shown)
    }
}

/// A process of a host: a row that starts one, who created it and what it created.
#[derive(Debug, Clone)]
pub struct Proc {
    pub row: usize,
    pub parent: Option<usize>,
    /// The creator had already exited when this process started.
    pub parent_exited: bool,
    pub children: Vec<usize>,
    pub start: f64,
    /// When it ended, where a record of the exit exists.
    pub end: Option<f64>,
    /// Its creator, when no row starts it: the one of `Host::ghosts` its row names.
    pub ghost: Option<usize>,
    /// The logon session it ran in, where the source names one (index into `Host::sessions`).
    pub session: Option<usize>,
}

/// A logon session of a host: what one logon of one account ran, from the first process
/// that names it to the last. A session is known by the id the source gives it (a Windows
/// logon id, the `ses` of auditd); the ids start again at every boot, so the same id on two
/// sides of a boot is two sessions.
#[derive(Debug, Clone, Default)]
pub struct Session {
    /// As the source names it: `0x3e7`, `905467`.
    pub id: String,
    /// The account most of its processes name.
    pub user: String,
    /// Its processes, in the order they started.
    pub procs: Vec<usize>,
    pub first: f64,
    pub last: f64,
    /// How many of its processes the hunt flagged.
    pub flagged: usize,
}

impl Session {
    /// The sessions Windows always has, by the id it always gives them.
    pub fn well_known(&self) -> Option<&'static str> {
        match self.id.as_str() {
            "0x3e7" => Some("the system itself (SYSTEM)"),
            "0x3e4" => Some("NETWORK SERVICE"),
            "0x3e5" => Some("LOCAL SERVICE"),
            _ => None,
        }
    }
}

/// A creator no row starts: it ran before the logs begin, or its start was not logged. It is
/// known by what the rows of the processes it started say of it, its image and its PID.
#[derive(Debug, Clone, Default)]
pub struct Ghost {
    /// The image, as the rows give it.
    pub image: String,
    /// Its PID, 0 when the rows do not give it.
    pub pid: u32,
    /// The processes it started, in the order they did.
    pub children: Vec<usize>,
}

impl Ghost {
    /// The name of its image, without the folders.
    pub fn name(&self) -> &str {
        let p = self.image.trim().trim_matches('"');
        p.rsplit(['\\', '/']).next().unwrap_or(p)
    }
}

#[derive(Debug, Clone, Default)]
pub struct Host {
    pub name: String,
    pub rows: usize,
    pub significant: usize,
    pub candidate: usize,
    pub procs: Vec<Proc>,
    /// Creators that have no row of their own.
    pub ghosts: Vec<Ghost>,
    /// The logon sessions its processes ran in, in the order they began.
    pub sessions: Vec<Session>,
    /// The process table says which session each process ran in (one written before
    /// sessions were kept does not).
    pub sessions_known: bool,
    /// The tree was guessed from names: no process table came with the timeline.
    pub guessed: bool,
}

#[derive(Debug, Clone)]
pub struct FileInfo {
    pub path: PathBuf,
    /// First row of the file in `Timeline::rows`, and how many it has.
    pub first: usize,
    pub count: usize,
    /// The records of the file that are no rows (fewer than fourteen fields), by their place
    /// in it: the header is record 0. They are written back as they are.
    pub skipped: Vec<u64>,
    /// Which content of the timeline was read: what a table kept with it must be of.
    pub print: crate::state::Print,
}

#[derive(Debug, Default)]
pub struct Timeline {
    pub rows: Vec<Row>,
    pub hosts: Vec<Host>,
    pub files: Vec<FileInfo>,
    /// (row, host, process) of the rows that start a process, in row order.
    proc_of: Vec<(u32, u32, u32)>,
    /// The rows the hunt flagged, in row order: what the header and its menu count and walk,
    /// so no frame goes over every row.
    pub flagged: Vec<usize>,
    /// The first and the last time of the rows, when any has one.
    pub span: Option<(f64, f64)>,
    /// What the analyst wrote, by row. The one part of the table that changes once it is
    /// read: the rows are shared with the thread that filters them, and stay as they are.
    marks: RwLock<HashMap<usize, Mark>>,
    /// What the reading has to say that is not an error: a process table that was not used
    /// and why (each with its code), a file of before taken into the one file.
    pub notes: Vec<String>,
    /// No process table came with the timeline (or the one kept is not used): why it cannot
    /// be worked out from the CSV, and the commands that write it (`W-STATE-16`).
    pub how_to_table: Option<String>,
}

/// Reads a CSV record by record, from a file of any size, with what is read kept only as
/// long as the record it is part of. A record is a line; a line break inside quotes is part
/// of its field.
pub struct Records<R> {
    src: R,
    buf: Vec<u8>,
    /// Where the next record starts in `buf`, and how much of `buf` is filled.
    at: usize,
    filled: usize,
    eof: bool,
}

impl<R: Read> Records<R> {
    pub fn new(src: R) -> Self {
        Self::with_room(src, 1 << 20)
    }

    fn with_room(src: R, room: usize) -> Self {
        Records { src, buf: vec![0; room.max(1)], at: 0, filled: 0, eof: false }
    }

    /// Reads more of the file; false at its end.
    fn more(&mut self) -> std::io::Result<bool> {
        if self.eof {
            return Ok(false);
        }
        if self.at > 0 {
            self.buf.copy_within(self.at..self.filled, 0);
            self.filled -= self.at;
            self.at = 0;
        }
        if self.filled == self.buf.len() {
            let room = self.buf.len() * 2;
            self.buf.resize(room, 0);
        }
        loop {
            match self.src.read(&mut self.buf[self.filled..]) {
                Ok(0) => {
                    self.eof = true;
                    return Ok(false);
                }
                Ok(n) => {
                    self.filled += n;
                    return Ok(true);
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }

    /// The next record: its bytes, and the line breaks that follow it, both as the file has
    /// them. A blank line is a record with no bytes. `None` at the end of the file.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> std::io::Result<Option<(&[u8], &[u8])>> {
        // where the record ends, from `at`
        let mut seen = 0;
        let mut quoted = false;
        let end = loop {
            let hay = &self.buf[self.at + seen..self.filled];
            match memchr::memchr3(b'"', b'\n', b'\r', hay) {
                Some(i) => {
                    seen += i;
                    if hay[i] == b'"' {
                        quoted = !quoted;
                        seen += 1;
                    } else if quoted {
                        seen += 1;
                    } else {
                        break seen;
                    }
                }
                None => {
                    seen = self.filled - self.at;
                    if !self.more()? {
                        if seen == 0 {
                            return Ok(None);
                        }
                        break seen;
                    }
                }
            }
        };
        // the line breaks after it: every \n and \r that follows
        let mut next = end;
        loop {
            while self.at + next < self.filled && matches!(self.buf[self.at + next], b'\n' | b'\r') {
                next += 1;
            }
            if self.at + next < self.filled || !self.more()? {
                break;
            }
        }
        let start = self.at;
        self.at += next;
        Ok(Some((&self.buf[start..start + end], &self.buf[start + end..start + next])))
    }
}

/// Where the fields of a record lie in it, each with its quotes.
fn split(rec: &[u8], out: &mut Vec<(usize, usize)>) {
    out.clear();
    let (mut start, mut quoted, mut i) = (0, false, 0);
    while let Some(k) = memchr::memchr2(b'"', b',', &rec[i..]) {
        let at = i + k;
        if rec[at] == b'"' {
            quoted = !quoted;
        } else if !quoted {
            out.push((start, at));
            start = at + 1;
        }
        i = at + 1;
    }
    out.push((start, rec.len()));
}

/// The text of a field: without its quotes, a doubled quote as one. A field that needs no
/// change is not copied.
fn text(raw: &[u8]) -> Cow<'_, str> {
    if memchr::memchr(b'"', raw).is_none() {
        return String::from_utf8_lossy(raw);
    }
    let n = raw.len();
    if n >= 2 && raw[0] == b'"' && raw[n - 1] == b'"' && memchr::memchr(b'"', &raw[1..n - 1]).is_none() {
        return String::from_utf8_lossy(&raw[1..n - 1]);
    }
    let mut out = Vec::with_capacity(n);
    let (mut quoted, mut i) = (false, 0);
    while i < n {
        let c = raw[i];
        if c == b'"' {
            if quoted && raw.get(i + 1) == Some(&b'"') {
                out.push(b'"');
                i += 1;
            } else {
                quoted = !quoted;
            }
        } else {
            out.push(c);
        }
        i += 1;
    }
    Cow::Owned(String::from_utf8_lossy(&out).into_owned())
}

/// The number a row is known by: its event columns, as the file has them.
fn key_of(event_columns: &[u8]) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    h.write(event_columns);
    h.finish()
}

/// The event columns of a record: up to the comma that ends the fourteenth field.
fn event_columns<'a>(rec: &'a [u8], fields: &[(usize, usize)]) -> &'a [u8] {
    &rec[..fields.get(13).map_or(rec.len(), |f| f.1)]
}

/// The texts that repeat, each held once. The last one of each column is tried first: rows
/// that follow each other mostly say the same host and the same artifact.
struct Shared {
    all: HashSet<Arc<str>>,
    last: [Arc<str>; 10],
}

impl Shared {
    fn new() -> Shared {
        let empty: Arc<str> = Arc::from("");
        Shared { all: HashSet::from([empty.clone()]), last: std::array::from_fn(|_| empty.clone()) }
    }

    fn get(&mut self, column: usize, s: &str) -> Arc<str> {
        if &*self.last[column] == s {
            return self.last[column].clone();
        }
        let a = match self.all.get(s) {
            Some(a) => a.clone(),
            None => {
                let a: Arc<str> = Arc::from(s);
                self.all.insert(a.clone());
                a
            }
        };
        self.last[column] = a.clone();
        a
    }
}

/// A name beside `path` for a file written first and then put in its place. No two windows,
/// and no two writes of one window, make the same name.
pub fn temp_beside(path: &Path, what: &str) -> PathBuf {
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0);
    let name = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    path.with_file_name(format!("{}.{}-{}-{}-{:x}", name, what, std::process::id(), n, nanos))
}

/// A mark to write into a timeline file: on which record, and what.
#[derive(Debug, Clone, PartialEq)]
pub struct Patch {
    /// The place of the record in the file: the header is 0, blank lines are not counted.
    pub record: u64,
    /// The number the row is known by; the record must still have it.
    pub key: u64,
    pub verdict: String,
    pub notes: String,
}

const CHANGED_ON_DISK: &str = "the file is not as it was when it was opened (another program wrote it): open it again, your marks are still in this window";

/// A record with its verdict and its note set: every other byte as it was.
fn patched(rec: &[u8], fields: &[(usize, usize)], p: &Patch, out: &mut Vec<u8>) {
    fn quoted(s: &str, out: &mut Vec<u8>) {
        if s.is_empty() {
            return;
        }
        out.push(b'"');
        for b in s.bytes() {
            if b == b'"' {
                out.push(b'"');
            }
            out.push(b);
        }
        out.push(b'"');
    }
    out.clear();
    if fields.len() > 17 {
        out.extend_from_slice(&rec[..fields[17].0]);
    } else {
        // a short record gets the commas of the columns it lacks
        out.extend_from_slice(rec);
        out.extend(std::iter::repeat_n(b',', 18 - fields.len()));
    }
    quoted(&p.verdict, out);
    out.push(b',');
    quoted(&p.notes, out);
    if fields.len() > 19 {
        // what follows the nineteenth column is not caarea's: it stays
        out.extend_from_slice(&rec[fields[18].1..]);
    }
}

/// Writes marks into a timeline file: the file is copied line by line as it is, byte for
/// byte, and only the verdict and the note of the records named change. To a file beside
/// it, then in its place, so a failed write leaves the timeline as it was.
pub fn write_marks(path: &Path, patches: &[Patch]) -> Result<(), String> {
    let mut todo: Vec<&Patch> = patches.iter().collect();
    todo.sort_by_key(|p| p.record);
    todo.dedup_by_key(|p| p.record);
    let tmp = temp_beside(path, "saving");
    let write = || -> Result<(), String> {
        let io = |e: std::io::Error| e.to_string();
        let mut recs = Records::new(std::fs::File::open(path).map_err(io)?);
        let mut w = std::io::BufWriter::with_capacity(1 << 20, std::fs::File::create(&tmp).map_err(io)?);
        let mut fields = Vec::new();
        let mut out = Vec::new();
        let (mut record, mut next) = (0u64, 0usize);
        while let Some((rec, breaks)) = recs.next().map_err(io)? {
            if !rec.is_empty() {
                if todo.get(next).is_some_and(|p| p.record == record) {
                    split(rec, &mut fields);
                    if fields.len() < 14 || key_of(event_columns(rec, &fields)) != todo[next].key {
                        return Err(CHANGED_ON_DISK.to_string());
                    }
                    patched(rec, &fields, todo[next], &mut out);
                    w.write_all(&out).map_err(io)?;
                    next += 1;
                } else {
                    w.write_all(rec).map_err(io)?;
                }
                record += 1;
            }
            w.write_all(breaks).map_err(io)?;
        }
        if next < todo.len() {
            return Err(CHANGED_ON_DISK.to_string());
        }
        w.into_inner().map_err(|e| e.to_string())?.sync_data().map_err(io)?;
        drop(recs);
        std::fs::rename(&tmp, path).map_err(io)
    };
    write().map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("{}: {}", path.display(), e)
    })
}

/// A record of a timeline file as the file has it, when it is still the row it was.
pub fn record_text(path: &Path, record: u64, key: u64) -> Result<String, String> {
    let said = |e: String| format!("{}: {}", path.display(), e);
    let mut recs = Records::new(std::fs::File::open(path).map_err(|e| said(e.to_string()))?);
    let mut fields = Vec::new();
    let mut n = 0u64;
    while let Some((rec, _)) = recs.next().map_err(|e| said(e.to_string()))? {
        if rec.is_empty() {
            continue;
        }
        if n == record {
            split(rec, &mut fields);
            if key_of(event_columns(rec, &fields)) != key {
                break;
            }
            return Ok(String::from_utf8_lossy(rec).into_owned());
        }
        n += 1;
    }
    Err(said(CHANGED_ON_DISK.to_string()))
}

/// Seconds since 1970 of a canonical timestamp, NaN when it has none.
pub fn secs_of(ts: &str) -> f64 {
    match chrono::NaiveDateTime::parse_from_str(ts, "%Y-%m-%dT%H:%M:%S%.fZ") {
        Ok(t) => {
            let u = t.and_utc();
            u.timestamp() as f64 + u.timestamp_subsec_micros() as f64 / 1e6
        }
        Err(_) => f64::NAN,
    }
}

/// `HH:MM:SS` of seconds since 1970, with the date when `with_date`.
pub fn clock(secs: f64, with_date: bool) -> String {
    match chrono::DateTime::from_timestamp(secs.floor() as i64, 0) {
        Some(t) if with_date => t.format("%Y-%m-%d %H:%M:%S").to_string(),
        Some(t) => t.format("%H:%M:%S").to_string(),
        None => String::new(),
    }
}

/// How long, in words: `42 s`, `3 min 10 s`, `5 h 02 min`, `2 d 4 h`.
pub fn span(secs: f64) -> String {
    let s = secs.max(0.0).round() as u64;
    match s {
        0..=119 => format!("{} s", s),
        120..=7199 => format!("{} min {:02} s", s / 60, s % 60),
        7200..=172_799 => format!("{} h {:02} min", s / 3600, s % 3600 / 60),
        _ => format!("{} d {} h", s / 86_400, s % 86_400 / 3600),
    }
}

/// The process table that goes with a timeline, and what there is to say of where it came
/// from. It is the `procs` part of the one file of the timeline, used only when it was
/// worked out from the content read now (`print`): a table of a run before is not shown for
/// the timeline of a later one. A `host.procs.csv` an older caarea left is still read: when
/// it fits the rows read (`fits` says so) it is taken into the one file, read back, and
/// removed; when it does not it is left where it is and not used.
fn process_table_of(timeline: &Path, print: &crate::state::Print, fits: &dyn Fn(&str) -> bool) -> (Option<String>, Vec<String>, Option<String>) {
    use crate::state;
    let mut notes = Vec::new();
    // what is kept of the timeline, for the message that says how to have the table
    let mut kept: Option<serde_json::Map<String, serde_json::Value>> = None;
    // inside a case of agentc00pr nothing of caarea's stays next to the timeline: a file of
    // before is taken into the file of the case now, checked and removed (a folder that
    // cannot be written leaves it where it is, and it is read there)
    if state::case_home(timeline).is_some() {
        if let Err(e) = state::settle(timeline) {
            if !e.to_string().contains(state::E_WRITE) {
                notes.push(e.to_string());
            }
        }
    }
    match state::read_all(timeline) {
        Ok(Some(mut object)) => {
            match state::table_for(&object, "procs", print) {
                Ok(Some(text)) => return (Some(text), notes, None),
                Ok(None) => {}
                Err(why) => notes.push(why),
            }
            // (the tables are megabytes: not held for a message)
            for key in state::TABLE_KEYS {
                object.remove(key);
            }
            kept = Some(object);
        }
        Ok(None) => {}
        Err(e) => notes.push(e.to_string()),
    }
    let how = || Some(state::no_table(timeline, "procs", kept.as_ref()));
    let old = state::old_procs_path(timeline);
    let Ok(text) = std::fs::read_to_string(&old) else { return (None, notes, how()) };
    if !fits(&text) {
        notes.push(format!("[{}] {} is the process table of another content of the timeline (an older run left it): it is not used, and the tree is guessed from names. Remove it, or write the timeline again with --process-tree", state::W_STALE, old.display()));
        return (None, notes, how());
    }
    match state::adopt_table(timeline, "procs", &old, print) {
        Ok(true) => notes.push(format!("{} is now the `procs` part of {}: the file of before is removed", old.display(), state::tables_place(timeline))),
        Ok(false) => {}
        // a folder that cannot be written (evidence mounted read-only): the old file serves
        Err(e) if e.to_string().contains(state::E_WRITE) => {}
        Err(e) => notes.push(e.to_string()),
    }
    (Some(text), notes, None)
}

/// Takes the findings an older caarea left in `host.hunt.csv` into the one file of the
/// timeline, when each of them is of a row read now; else leaves the file where it is.
fn adopt_old_findings(t: &Timeline, timeline: &Path, print: &crate::state::Print) -> Option<String> {
    use crate::state;
    let old = state::old_hunt_path(timeline);
    let file = std::fs::File::open(&old).ok()?;
    if state::get(timeline, "hunt").is_some() {
        return None;
    }
    // every finding names the time of its row: the rows are in time order
    let mut recs = Records::new(file);
    let mut fields = Vec::new();
    let (mut n, mut fit) = (0usize, true);
    while let Ok(Some((rec, _))) = recs.next() {
        if rec.is_empty() {
            continue;
        }
        n += 1;
        split(rec, &mut fields);
        if n == 1 {
            fit = fields.len() >= 12 && text(&rec[fields[11].0..fields[11].1]) == "time_created";
        } else {
            let when = fields.get(11).map(|&(a, b)| text(&rec[a..b])).unwrap_or_default();
            fit = t.rows.binary_search_by(|r| (*r.ts).cmp(&*when)).is_ok();
        }
        if !fit {
            break;
        }
    }
    if !fit || n == 0 {
        return Some(format!("[{}] {} holds the findings of another content of the timeline (an older run left it): it is left where it is. Remove it, or write the timeline again with --hunt", state::W_STALE, old.display()));
    }
    match state::adopt_table(timeline, "hunt", &old, print) {
        Ok(true) => Some(format!("{} is now the `hunt` part of {}: the file of before is removed", old.display(), state::tables_place(timeline))),
        Ok(false) => None,
        Err(e) if e.to_string().contains(state::E_WRITE) => None,
        Err(e) => Some(e.to_string()),
    }
}

/// What `carry_marks` did.
#[derive(Debug, Default, PartialEq)]
pub struct Carried {
    /// Marks that found their row, and marks whose row is no longer there.
    pub kept: usize,
    pub lost: usize,
    /// The rows whose mark is not the one their file has: to be written.
    pub changed: Vec<usize>,
}

impl Timeline {
    /// Reads one timeline file. An error says why the file is not one.
    pub fn read(path: &Path) -> Result<Timeline, String> {
        let file = std::fs::File::open(path).map_err(|e| format!("{}: {}", path.display(), e))?;
        let size = file.metadata().map(|m| m.len()).unwrap_or(0);
        Self::read_from(path, file, size)
    }

    /// Reads a timeline from anything that gives its bytes; `size` is how many are expected,
    /// to make room for the rows once, or 0.
    pub(crate) fn read_from(path: &Path, src: impl Read, size: u64) -> Result<Timeline, String> {
        let io = |e: std::io::Error| format!("{}: {}", path.display(), e);
        let mut recs = Records::new(src);
        let mut t = Timeline::default();
        let mut shared = Shared::new();
        let mut fields: Vec<(usize, usize)> = Vec::new();
        let mut hosts: HashMap<String, u32> = HashMap::new();
        let mut last_host: Option<(Arc<str>, u32)> = None;
        let mut skipped = Vec::new();
        let mut marks = HashMap::new();
        let mut print = crate::state::Print::default();
        let (mut record, mut read) = (0u64, 0u64);
        while let Some((rec, breaks)) = recs.next().map_err(io)? {
            read += (rec.len() + breaks.len()) as u64;
            if rec.is_empty() {
                continue;
            }
            split(rec, &mut fields);
            let f = |i: usize| fields.get(i).map_or(Cow::Borrowed(""), |&(a, b)| text(&rec[a..b]));
            if record == 0 {
                // the columns are read by their place, so the places are checked: a timeline
                // of an older caarea has `processname` eighth too, and the rest elsewhere
                if fields.len() < 14 || f(0) != "timestamp" || f(7) != "processname" || f(8) != "parentprocessname" || f(12) != "commandline" {
                    return Err(format!("{}: not a caarea timeline (its header is not the one of docs/csv-format.md)", path.display()));
                }
                record = 1;
                continue;
            }
            record += 1;
            if fields.len() < 14 {
                // not a row: it stays in the file as it is
                skipped.push(record - 1);
                continue;
            }
            let raw = |i: usize| &rec[fields[i].0..fields[i].1];
            print.row(raw(0), raw(2), raw(11));
            let host = shared.get(0, &f(1));
            let host_ix = match &last_host {
                Some((name, ix)) if Arc::ptr_eq(name, &host) => *ix,
                _ => {
                    let ix = *hosts.entry(host.to_ascii_lowercase()).or_insert_with(|| {
                        t.hosts.push(Host { name: host.to_string(), ..Default::default() });
                        t.hosts.len() as u32 - 1
                    });
                    last_host = Some((host.clone(), ix));
                    ix
                }
            };
            let ts = f(0);
            let row = Row {
                secs: secs_of(&ts),
                ts: Box::from(ts),
                cmd: Box::from(f(12)),
                host,
                artifact: shared.get(1, &f(2)),
                state: shared.get(2, &f(4)),
                target_user: shared.get(3, &f(5)),
                process: shared.get(4, &f(7)),
                parent: shared.get(5, &f(8)),
                user: shared.get(6, &f(9)),
                source: shared.get(7, &f(13)),
                hunt: shared.get(8, &f(14)),
                why: shared.get(9, &f(16)),
                key: key_of(event_columns(rec, &fields)),
                pid: f(11).parse().unwrap_or(0),
                host_ix,
                file: 0,
                score: f(15).parse().ok(),
            };
            let (verdict, notes) = (f(17), f(18));
            if !verdict.is_empty() || !notes.is_empty() {
                marks.insert(t.rows.len(), Mark { verdict: verdict.into_owned(), notes: notes.into_owned() });
            }
            let h = &mut t.hosts[host_ix as usize];
            h.rows += 1;
            match &*row.hunt {
                "significant" => h.significant += 1,
                "candidate" => h.candidate += 1,
                _ => {}
            }
            if row.flagged() {
                t.flagged.push(t.rows.len());
            }
            if row.secs.is_finite() {
                t.span = Some(t.span.map_or((row.secs, row.secs), |(a, b)| (a.min(row.secs), b.max(row.secs))));
            }
            t.rows.push(row);
            // room for all the rows at once, from what the first ones weigh: a table that
            // grows by doubling holds, at each step, the old rows and the new
            if t.rows.len() == 4096 && size > read {
                let all = (size as f64 / read as f64 * 4096.0 * 1.02) as usize;
                t.rows.reserve_exact(all.saturating_sub(4096));
            }
        }
        if record == 0 {
            return Err(format!("{}: the file is empty", path.display()));
        }
        t.rows.shrink_to_fit();
        t.files.push(FileInfo { path: path.to_path_buf(), first: 0, count: t.rows.len(), skipped, print });
        t.marks = RwLock::new(marks);
        t.grow_trees();
        if let Some(said) = adopt_old_findings(&t, path, &print) {
            t.notes.push(said);
        }
        Ok(t)
    }

    /// Adds the rows of a timeline file. An error says why the file is not one, and then
    /// nothing was added.
    pub fn add_file(&mut self, path: &Path) -> Result<usize, String> {
        let one = Timeline::read(path)?;
        let count = one.rows.len();
        self.append(one)?;
        Ok(count)
    }

    /// Takes the rows of another table after these. The rows move: nothing is held twice.
    pub fn append(&mut self, mut other: Timeline) -> Result<(), String> {
        if self.files.is_empty() && self.rows.is_empty() {
            *self = other;
            return Ok(());
        }
        if self.files.len() + other.files.len() > u16::MAX as usize {
            return Err("too many timelines are open".to_string());
        }
        let (base_row, base_file) = (self.rows.len(), self.files.len());
        // a host both have is one host: its processes follow the ones already here
        let mut known: HashMap<String, usize> = self.hosts.iter().enumerate().map(|(i, h)| (h.name.to_ascii_lowercase(), i)).collect();
        let mut host_map = Vec::with_capacity(other.hosts.len());
        let mut proc_base = Vec::with_capacity(other.hosts.len());
        for h in other.hosts.drain(..) {
            let ix = *known.entry(h.name.to_ascii_lowercase()).or_insert_with(|| {
                self.hosts.push(Host { name: h.name.clone(), ..Default::default() });
                self.hosts.len() - 1
            });
            let mine = &mut self.hosts[ix];
            let base = mine.procs.len();
            mine.rows += h.rows;
            mine.significant += h.significant;
            mine.candidate += h.candidate;
            mine.guessed |= h.guessed;
            mine.sessions_known |= h.sessions_known;
            mine.procs.reserve_exact(h.procs.len());
            let ghost_base = mine.ghosts.len();
            let session_base = mine.sessions.len();
            for mut session in h.sessions {
                session.procs.iter_mut().for_each(|c| *c += base);
                mine.sessions.push(session);
            }
            for mut p in h.procs {
                p.row += base_row;
                p.parent = p.parent.map(|x| x + base);
                p.ghost = p.ghost.map(|g| g + ghost_base);
                p.session = p.session.map(|x| x + session_base);
                p.children.iter_mut().for_each(|c| *c += base);
                mine.procs.push(p);
            }
            for mut g in h.ghosts {
                g.children.iter_mut().for_each(|c| *c += base);
                mine.ghosts.push(g);
            }
            host_map.push(ix);
            proc_base.push(base);
        }
        self.rows.reserve_exact(other.rows.len());
        for mut r in other.rows.drain(..) {
            r.host_ix = host_map[r.host_ix as usize] as u32;
            r.file += base_file as u16;
            self.rows.push(r);
        }
        self.proc_of.extend(other.proc_of.iter().map(|&(row, h, p)| (row + base_row as u32, host_map[h as usize] as u32, p + proc_base[h as usize] as u32)));
        self.flagged.extend(other.flagged.iter().map(|r| r + base_row));
        if let Some((a, b)) = other.span {
            self.span = Some(self.span.map_or((a, b), |(x, y)| (x.min(a), y.max(b))));
        }
        for mut f in other.files.drain(..) {
            f.first += base_row;
            self.files.push(f);
        }
        let theirs = std::mem::take(other.marks.get_mut().unwrap_or_else(|e| e.into_inner()));
        self.marks.get_mut().unwrap_or_else(|e| e.into_inner()).extend(theirs.into_iter().map(|(row, m)| (row + base_row, m)));
        self.notes.append(&mut other.notes);
        if self.how_to_table.is_none() {
            self.how_to_table = other.how_to_table.take();
        }
        Ok(())
    }

    /// The process a row starts, as (host, process), when it starts one.
    pub fn proc_of(&self, row: usize) -> Option<(usize, usize)> {
        let i = self.proc_of.binary_search_by_key(&(row as u64), |e| e.0 as u64).ok()?;
        Some((self.proc_of[i].1 as usize, self.proc_of[i].2 as usize))
    }

    /// The processes of the rows of a table read from one file: from its process table, or guessed.
    fn grow_trees(&mut self) {
        // every start row of the file becomes a process of its host
        let mut starts: Vec<usize> = Vec::new();
        for row in 0..self.rows.len() {
            if is_process_start(&self.rows[row].artifact) {
                let h = self.rows[row].host_ix as usize;
                let start = self.rows[row].secs;
                self.hosts[h].procs.push(Proc { row, parent: None, parent_exited: false, children: Vec::new(), start, end: None, ghost: None, session: None });
                self.proc_of.push((row as u32, h as u32, self.hosts[h].procs.len() as u32 - 1));
                starts.push(row);
            }
        }
        self.proc_of.shrink_to_fit();
        // a table of before fits these rows when it has a line for each row that starts a
        // process, and for no other
        let fits = |table: &str| {
            let mut n = 0;
            for line in table.lines().skip(1).filter(|l| !l.trim().is_empty()) {
                match line.split(',').next().and_then(|r| r.trim().parse::<usize>().ok()) {
                    Some(row) if starts.binary_search(&row).is_ok() => n += 1,
                    _ => return false,
                }
            }
            n == starts.len()
        };
        let table = match self.files.first() {
            Some(f) => {
                let (table, notes, how) = process_table_of(&f.path, &f.print, &fits);
                self.notes.extend(notes);
                // (a timeline in which no row starts a process has no table to miss)
                self.how_to_table = how.filter(|_| !starts.is_empty());
                table
            }
            None => None,
        };
        let mut links: Vec<(usize, usize, bool)> = Vec::new();
        // the PID of the creator of a row, where the process table gives it
        let mut creator_pid: HashMap<usize, u32> = HashMap::new();
        // the session of a row, where the process table gives it
        let mut session_of: HashMap<usize, String> = HashMap::new();
        match table {
            Some(text) => {
                let with_sessions = text.lines().next().is_some_and(|head| head.split(',').any(|c| c.trim() == "session"));
                if with_sessions {
                    for &row in &starts {
                        self.hosts[self.rows[row].host_ix as usize].sessions_known = true;
                    }
                }
                for line in text.lines().skip(1) {
                    let mut it = line.split(',');
                    let (Some(row), Some(parent), Some(state), ppid, exit) = (it.next(), it.next(), it.next(), it.next(), it.next()) else { continue };
                    let Ok(row) = row.parse::<usize>() else { continue };
                    if let Some(id) = it.next().map(str::trim).filter(|id| !id.is_empty() && with_sessions) {
                        session_of.insert(row, id.to_string());
                    }
                    if let Some(pid) = ppid.and_then(|p| p.parse::<u32>().ok()).filter(|&p| p > 0) {
                        creator_pid.insert(row, pid);
                    }
                    if let (Some(exit), Some((h, p))) = (exit.filter(|e| !e.is_empty()), self.proc_of(row)) {
                        let end = secs_of(exit);
                        if end.is_finite() {
                            self.hosts[h].procs[p].end = Some(end);
                        }
                    }
                    if let Ok(parent) = parent.parse::<usize>() {
                        links.push((row, parent, state == "exited"));
                    }
                }
            }
            None => {
                // no table: the creator is the latest earlier start, on the same host, of a
                // process with the name the row gives as its parent
                let mut last: HashMap<(u32, String), usize> = HashMap::new();
                for &row in &starts {
                    let r = &self.rows[row];
                    let parent = base_name(&r.parent);
                    if !parent.is_empty() {
                        if let Some(&p) = last.get(&(r.host_ix, parent)) {
                            links.push((row, p, false));
                        }
                    }
                    last.insert((r.host_ix, base_name(&r.process)), row);
                    self.hosts[r.host_ix as usize].guessed = true;
                }
            }
        }
        for (row, parent_row, exited) in links {
            let (Some((h, c)), Some((hp, p))) = (self.proc_of(row), self.proc_of(parent_row)) else { continue };
            if h != hp || c == p {
                continue;
            }
            self.hosts[h].procs[c].parent = Some(p);
            self.hosts[h].procs[c].parent_exited = exited;
            self.hosts[h].procs[p].children.push(c);
        }
        // a process whose row names a creator no row starts: the creator stands in the tree
        // all the same, with every process that names it by the same image and PID. Without
        // a PID each process has its own: two of one name need not be one. A PID is handed
        // out again after a boot, and after the process that had it ends: a boot of the host
        // between two processes, or a row that starts another process with that PID, and
        // they are not put under one creator.
        const BOOT_GRACE: f64 = 120.0;
        let mut boots: Vec<Vec<f64>> = vec![Vec::new(); self.hosts.len()];
        let mut handed: HashMap<(u32, u32), Vec<f64>> = HashMap::new();
        for r in self.rows.iter().filter(|r| r.secs.is_finite()) {
            let base = crate::provenance::artifact_base(&r.artifact);
            let start = is_process_start(base);
            let name = if start { base_name(&r.process) } else { String::new() };
            if matches!(base, "evtx:4608" | "evtx:12" | "linux:utmp:boot") || name == "wininit.exe" || (name == "smss.exe" && base_name(&r.parent) != "smss.exe") {
                // (the first processes of a boot are started seconds before its marker is
                // written: the boot is taken to begin that much before it)
                boots[r.host_ix as usize].push(r.secs - BOOT_GRACE);
            }
            if start && r.pid > 0 {
                handed.entry((r.host_ix, r.pid)).or_default().push(r.secs);
            }
        }
        boots.iter_mut().chain(handed.values_mut()).for_each(|times| times.sort_by(f64::total_cmp));
        let between = |times: &[f64], after: f64, until: f64| times.partition_point(|&t| t <= after) < times.partition_point(|&t| t <= until);
        for (h, host) in self.hosts.iter_mut().enumerate() {
            // (image, PID) -> the creator of that name still taken as running, and the time
            // of the last process put under it
            let mut known: HashMap<(String, u32), (usize, f64)> = HashMap::new();
            // in the order they started, whatever the order of the rows
            let mut order: Vec<usize> = (0..host.procs.len()).collect();
            order.sort_by(|&a, &b| host.procs[a].start.total_cmp(&host.procs[b].start).then(a.cmp(&b)));
            for c in order {
                let row = host.procs[c].row;
                let image = self.rows[row].parent.trim();
                if host.procs[c].parent.is_some() || image.is_empty() {
                    continue;
                }
                let pid = creator_pid.get(&row).copied().unwrap_or(0);
                let at = host.procs[c].start;
                let key = (image.to_lowercase(), pid);
                let same = known.get(&key).copied().filter(|&(_, last)| {
                    pid > 0 && at.is_finite() && at >= last && !between(&boots[h], last, at) && !handed.get(&(h as u32, pid)).is_some_and(|times| between(times, last, at))
                });
                let g = match same {
                    Some((g, _)) => g,
                    None => {
                        host.ghosts.push(Ghost { image: image.to_string(), pid, children: Vec::new() });
                        host.ghosts.len() - 1
                    }
                };
                // (a process with no time says nothing of when its creator was running)
                if at.is_finite() {
                    known.insert(key, (g, at));
                }
                host.ghosts[g].children.push(c);
                host.procs[c].ghost = Some(g);
            }
            // the sessions: the processes that name one id, until a boot hands the ids out again
            let mut open: HashMap<&str, (usize, f64)> = HashMap::new();
            let mut order: Vec<usize> = (0..host.procs.len()).collect();
            order.sort_by(|&a, &b| host.procs[a].start.total_cmp(&host.procs[b].start).then(a.cmp(&b)));
            for c in order {
                let Some(id) = session_of.get(&host.procs[c].row) else { continue };
                let at = host.procs[c].start;
                let same = open.get(id.as_str()).copied().filter(|&(_, last)| !(at.is_finite() && last.is_finite() && between(&boots[h], last, at)));
                let s = match same {
                    Some((s, _)) => s,
                    None => {
                        host.sessions.push(Session { id: id.clone(), first: at, last: at, ..Default::default() });
                        host.sessions.len() - 1
                    }
                };
                if at.is_finite() || same.is_none() {
                    open.insert(id.as_str(), (s, if at.is_finite() { at } else { same.map_or(f64::NAN, |(_, last)| last) }));
                }
                let session = &mut host.sessions[s];
                session.procs.push(c);
                if at.is_finite() {
                    session.first = if session.first.is_finite() { session.first.min(at) } else { at };
                    session.last = if session.last.is_finite() { session.last.max(at) } else { at };
                }
                session.flagged += self.rows[host.procs[c].row].flagged() as usize;
                host.procs[c].session = Some(s);
            }
            // whose it is: the account most of its processes name
            for session in &mut host.sessions {
                let mut votes: HashMap<&str, usize> = HashMap::new();
                for &c in &session.procs {
                    let user = self.rows[host.procs[c].row].user.trim();
                    if !user.is_empty() {
                        *votes.entry(user).or_default() += 1;
                    }
                }
                session.user = votes.into_iter().max_by(|a, b| a.1.cmp(&b.1).then(b.0.cmp(a.0))).map(|(user, _)| user.to_string()).unwrap_or_default();
            }
        }
    }

    /// The rows of the processes of some sessions of a host, in row order.
    pub fn session_rows(&self, host: usize, sessions: &[usize]) -> Vec<usize> {
        let h = &self.hosts[host];
        let mut rows: Vec<usize> = sessions.iter().filter_map(|&s| h.sessions.get(s)).flat_map(|s| s.procs.iter().map(|&p| h.procs[p].row)).collect();
        rows.sort_unstable();
        rows.dedup();
        rows
    }

    /// The creator of the head of the line a process is on, when no row starts it.
    pub fn ghost_above(&self, host: usize, proc_ix: usize, max: usize) -> Option<&Ghost> {
        let top = self.ancestors(host, proc_ix, max).last().copied().unwrap_or(proc_ix);
        let h = &self.hosts[host];
        // a line cut at `max` has more above it than the ghost
        h.procs[top].ghost.filter(|_| h.procs[top].parent.is_none()).map(|g| &h.ghosts[g])
    }

    /// Reads timelines into one, off the window's thread. A file that is not one is said,
    /// and the rest still open.
    pub fn load(paths: &[PathBuf]) -> (Timeline, Vec<String>) {
        let mut t = Timeline::default();
        let mut errors = Vec::new();
        for p in paths {
            if t.files.iter().any(|f| &f.path == p) {
                continue;
            }
            if let Err(e) = t.add_file(p) {
                errors.push(e);
            }
        }
        (t, errors)
    }

    // ---------------------------------------------------------------- what the analyst wrote

    /// The verdict and the note of a row; both empty when it has none.
    pub fn mark(&self, row: usize) -> Mark {
        self.marks().get(&row).cloned().unwrap_or_default()
    }

    /// Every mark, to read many of them in one go (a frame of the table).
    pub fn marks(&self) -> std::sync::RwLockReadGuard<'_, HashMap<usize, Mark>> {
        self.marks.read().unwrap_or_else(|e| e.into_inner())
    }

    /// Sets the verdict and the note of a row. True when that changed them.
    pub fn set_mark(&self, row: usize, mark: Mark) -> bool {
        let mut marks = self.marks.write().unwrap_or_else(|e| e.into_inner());
        if marks.get(&row).unwrap_or(&NO_MARK) == &mark {
            return false;
        }
        if mark.is_empty() {
            marks.remove(&row);
        } else {
            marks.insert(row, mark);
        }
        true
    }

    /// The place of a row's record in its file: the header is record 0.
    pub fn record_of(&self, row: usize) -> u64 {
        let f = &self.files[self.rows[row].file as usize];
        let mut record = 1 + (row - f.first) as u64;
        for &s in &f.skipped {
            if s > record {
                break;
            }
            record += 1;
        }
        record
    }

    /// The mark of a row as it is written into its file.
    pub fn patch(&self, row: usize) -> Patch {
        let m = self.mark(row);
        Patch { record: self.record_of(row), key: self.rows[row].key, verdict: m.verdict, notes: m.notes }
    }

    /// Writes the marks of these rows into one file (the rows of other files are left out),
    /// now, on the thread that asks. The window does not: it hands the same patches to its
    /// writer (`work::Saver`).
    pub fn save_rows(&self, file: usize, rows: &[usize]) -> Result<(), String> {
        let patches: Vec<Patch> = rows.iter().filter(|&&r| self.rows[r].file as usize == file).map(|&r| self.patch(r)).collect();
        write_marks(&self.files[file].path, &patches)
    }

    /// What the analyst wrote, by the number each row is known by.
    pub fn marks_by_key(&self) -> HashMap<u64, Mark> {
        self.marks().iter().map(|(&row, m)| (self.rows[row].key, m.clone())).collect()
    }

    /// Puts marks back on the rows that are still here (a timeline written again by a run).
    /// Says how many found their row, how many did not, and which rows are to be written.
    pub fn carry_marks(&self, marks: &HashMap<u64, Mark>) -> Carried {
        let mut out = Carried::default();
        if marks.is_empty() {
            return out;
        }
        let mut found = HashSet::new();
        for (i, r) in self.rows.iter().enumerate() {
            if let Some(m) = marks.get(&r.key) {
                found.insert(r.key);
                if self.set_mark(i, m.clone()) {
                    out.changed.push(i);
                }
            }
        }
        out.kept = found.len();
        out.lost = marks.len() - found.len();
        out
    }

    /// The ancestors of a process, nearest first.
    pub fn ancestors(&self, host: usize, proc_ix: usize, max: usize) -> Vec<usize> {
        let procs = &self.hosts[host].procs;
        let mut out = Vec::new();
        let mut cur = proc_ix;
        while out.len() < max {
            match procs[cur].parent {
                Some(p) if p != proc_ix && !out.contains(&p) => {
                    out.push(p);
                    cur = p;
                }
                _ => break,
            }
        }
        out
    }
}

#[cfg(test)]
mod filter_tests {
    use super::*;

    fn row() -> Row {
        Row { host: "WS07".into(), process: "C:\\Windows\\System32\\cmd.exe".into(), cmd: "cmd /c C:\\Users\\Public\\upd.bat -w hidden".into(), user: "SYSTEM".into(), pid: 4120, ..Default::default() }
    }

    #[test]
    fn a_clause_asks_a_column_or_any_and_says_itself() {
        let r = row();
        let none = Mark::default();
        assert!(holds("PowerShell.EXE -nop", "shell.exe") && !holds("abc", "abcd") && holds("x", ""));
        assert!(Clause::new(Some("command"), "PUBLIC", false).passes(&r, &none));
        assert!(!Clause::new(Some("command"), "public", true).passes(&r, &none));
        assert!(Clause::new(Some("process"), "public", true).passes(&r, &none));
        assert!(Clause::new(None, "ws07", false).passes(&r, &none) && !Clause::new(None, "dc01", false).passes(&r, &none));
        assert!(Clause::new(Some("parent"), "", false).passes(&r, &none), "an empty text asks for an empty column");
        assert!(!Clause::new(Some("user"), "", false).passes(&r, &none));
        assert_eq!(Clause::new(Some("command"), "Public", false).said(), "command contains \"public\"");
        assert_eq!(Clause::new(Some("host"), "dc", true).said(), "host without \"dc\"");
        assert_eq!(Clause::new(Some("parent"), "", false).said(), "parent is empty");
    }

    #[test]
    fn a_filter_typed_on_the_command_line_is_the_one_a_right_click_makes() {
        let c = Clause::parse("contains=command:powershell -nop").unwrap();
        assert_eq!(c, Clause::new(Some("command"), "powershell -nop", false));
        assert_eq!(Clause::parse(&c.spec()).unwrap(), c);
        assert_eq!(Clause::parse("not-contains=COMMAND:system32").unwrap(), Clause::new(Some("command"), "system32", true));
        assert_eq!(Clause::parse("contains=c:\\users").unwrap(), Clause::new(None, "c:\\users", false), "a text with a colon and no column is a text");
        assert!(Clause::parse("equals=host:x").is_err() && Clause::parse("host").is_err() && Clause::parse("contains=").is_err());
    }

    #[test]
    fn the_spaces_typed_at_the_ends_of_a_text_are_part_of_it() {
        let r = row();
        let none = Mark::default();
        let mut glued = row();
        glued.cmd = "tool --new-window".into();
        let c = Clause::new(Some("command"), " -W ", false);
        assert_eq!(c.text, " -w ");
        assert!(c.passes(&r, &none), "the switch alone");
        assert!(!c.passes(&glued, &none), "not the same letters inside a word");
        assert!(Clause::new(Some("command"), "-w", false).passes(&glued, &none));
        // kept when it is said, written into a case and read back
        assert_eq!(c.said(), "command contains \" -w \"");
        assert_eq!(Clause::parse(&c.spec()).unwrap(), c);
        // a time is typed with a space where the file has a T; spaces at its ends mean nothing
        assert_eq!(Clause::new(Some("time"), " 2026-11-03 09:14 ", false).text, "2026-11-03t09:14");
    }

    #[test]
    fn a_number_and_a_user_of_two_halves_are_asked_without_a_copy() {
        let mut r = row();
        let none = Mark::default();
        assert_eq!(digits(0, &mut [0; 10]), "0");
        assert_eq!(digits(4_294_967_295, &mut [0; 10]), "4294967295");
        assert!(Clause::new(Some("pid"), "412", false).passes(&r, &none) && !Clause::new(Some("pid"), "5", false).passes(&r, &none));
        assert!(Clause::new(None, "4120", false).passes(&r, &none), "any column asks the pid too");
        r.pid = 0;
        assert!(Clause::new(Some("pid"), "", false).passes(&r, &none) && !Clause::new(Some("pid"), "0", false).passes(&r, &none));
        r.target_user = "root".into();
        for (text, hit) in [("system", true), ("ROOT", true), ("system root", true), ("root system", false), ("", false)] {
            assert_eq!(Clause::new(Some("user"), text, false).passes(&r, &none), hit, "{:?}", text);
            // the same answer as the text the table shows
            assert_eq!(if text.is_empty() { r.column("user").trim().is_empty() } else { holds(&r.column("user"), text) }, hit, "{:?}", text);
        }
        // what the analyst wrote is asked like a column
        let mark = Mark { verdict: "benign".into(), notes: "the admin".into() };
        assert!(Clause::new(Some("verdict"), "benign", false).passes(&r, &mark) && !Clause::new(Some("verdict"), "benign", false).passes(&r, &none));
        assert!(Clause::new(None, "admin", false).passes(&r, &mark));
        assert!(Clause::new(Some("notes"), "", false).passes(&r, &none));
    }

    #[test]
    fn a_span_with_one_end_says_the_end_it_has() {
        let (a, b) = (secs_of("2026-11-03T09:14:31.000000Z"), secs_of("2026-11-04T10:00:00.000000Z"));
        assert_eq!(span_said(a, b), "2026-11-03 09:14:31 to 2026-11-04 10:00:00");
        assert_eq!(span_said(a, a + 60.0), "2026-11-03 09:14:31 to 09:15:31");
        assert_eq!(span_said(a, f64::MAX), "from 2026-11-03 09:14:31");
        assert_eq!(span_said(f64::MIN, b), "up to 2026-11-04 10:00:00");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEADER: &str = crate::timeline::HEADER;

    fn write(dir: &Path, name: &str, body: &str) -> PathBuf {
        let p = dir.join(name);
        std::fs::write(&p, body).unwrap();
        p
    }

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("caarea_ui_{}_{}", tag, std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// A row of a test timeline: a time, a host, an artifact, a process, its parent, a command, the tail.
    fn line(ts: &str, host: &str, artifact: &str, name: &str, parent: &str, cmd: &str, tail: &str) -> String {
        format!("\"{}\",\"{}\",\"{}\",1,\"live\",\"\",\"\",\"{}\",\"{}\",\"u\",\"\",7,\"{}\",\"x.evtx\"{}", ts, host, artifact, name, parent, cmd, tail)
    }

    /// Gives a file a few bytes at a time, as a slow disk would.
    struct Drip<'a>(&'a [u8], usize);
    impl Read for Drip<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = self.1.min(self.0.len()).min(buf.len());
            buf[..n].copy_from_slice(&self.0[..n]);
            self.0 = &self.0[n..];
            Ok(n)
        }
    }

    #[test]
    fn records_are_the_same_however_the_bytes_arrive() {
        let body = b"a,\"b\nb\",c\r\n\r\n\"x\"\"y\",z\n\nlast,\"open\nto the end";
        let all = |drip: usize, room: usize| {
            let mut recs = Records::with_room(Drip(body, drip), room);
            let mut out = Vec::new();
            while let Some((rec, breaks)) = recs.next().unwrap() {
                out.push((String::from_utf8_lossy(rec).to_string(), String::from_utf8_lossy(breaks).to_string()));
            }
            out
        };
        let whole = all(1 << 20, 1 << 20);
        assert_eq!(whole, vec![("a,\"b\nb\",c".to_string(), "\r\n\r\n".to_string()), ("\"x\"\"y\",z".to_string(), "\n\n".to_string()), ("last,\"open\nto the end".to_string(), String::new())]);
        for drip in [1, 2, 3, 5, 7] {
            for room in [1, 2, 4, 9, 64] {
                assert_eq!(all(drip, room), whole, "{} bytes at a time into {}", drip, room);
            }
        }
        // put back together they are the file
        assert_eq!(whole.iter().map(|(a, b)| format!("{}{}", a, b)).collect::<String>().as_bytes(), body);
        let mut fields = Vec::new();
        split(b"\"x\"\"y\",z,,\"a,b\"", &mut fields);
        assert_eq!(fields.len(), 4);
        assert_eq!(text(b"\"x\"\"y\""), "x\"y");
        assert_eq!(text(b"plain"), "plain");
        assert_eq!(text(b"\"a,b\""), "a,b");
    }

    #[test]
    fn a_timeline_is_read_with_its_quotes_and_written_back_byte_for_byte() {
        let dir = tmp("rw");
        let body = format!(
            "{}\n{}\n{}\n",
            HEADER,
            "\"2026-11-03T09:14:31.660000Z\",\"WS\",\"evtx:sysmon:1\",1,\"live\",\"\",\"\",\"C:\\Windows\\powershell.exe\",\"WINWORD.EXE\",\"CONTOSO\\ana\",\"\",7412,\"powershell -c \"\"a,b\"\"\nsecond line\",\"Sysmon.evtx\",\"significant\",62,\"rule X (high): a \"\"b\"\"\",,",
            "\"2026-11-03T09:15:00.000000Z\",\"WS\",\"prefetch\",0,\"live\",\"\",\"\",\"CMD.EXE\",\"\",\"\",\"\",0,\"N/A\",\"CMD.EXE-1.pf\",,,,,"
        );
        let p = write(&dir, "t.csv", &body);
        let mut t = Timeline::default();
        assert_eq!(t.add_file(&p).unwrap(), 2);
        assert_eq!(&*t.rows[0].cmd, "powershell -c \"a,b\"\nsecond line");
        assert_eq!(t.rows[0].score, Some(62));
        assert_eq!(&*t.rows[0].why, "rule X (high): a \"b\"");
        assert_eq!(t.rows[0].name(), "powershell.exe");
        assert_eq!(&*t.rows[1].hunt, "");
        assert_eq!(t.hosts.len(), 1);
        assert_eq!(t.hosts[0].significant, 1);
        // nothing changed: the file comes back as it was
        t.save_rows(0, &[]).unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), body);
        // a verdict and a note go into the tail, and only there
        assert!(t.set_mark(1, Mark { verdict: "benign".into(), notes: "the admin's \"own\" shell".into() }));
        t.save_rows(0, &[1]).unwrap();
        let back = std::fs::read_to_string(&p).unwrap();
        assert!(back.ends_with("\"CMD.EXE-1.pf\",,,,\"benign\",\"the admin's \"\"own\"\" shell\"\n"), "{}", back);
        assert!(back.starts_with(&body[..body.len() - 6]), "all before the tail of the last row is as it was");
        let mut again = Timeline::default();
        again.add_file(&p).unwrap();
        assert_eq!(again.mark(1).notes, "the admin's \"own\" shell");
        assert_eq!(again.rows[0].key, t.rows[0].key);
        assert_eq!(again.rows[1].key, t.rows[1].key, "a mark does not change what a row is known by");
        // the mark taken off: the file is the first one again
        assert!(t.set_mark(1, Mark::default()) && !t.set_mark(1, Mark::default()));
        t.save_rows(0, &[1]).unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), body);
        // nothing is left beside it
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_save_keeps_every_line_it_was_not_asked_to_change() {
        let dir = tmp("exact");
        let p = dir.join("t.csv");
        // CRLF, a record that is no row, a blank line, bytes that are not UTF-8, columns
        // after the nineteenth, a row of fourteen columns, and a last line with no line break
        let odd: Vec<u8> = line("2026-11-03T09:00:00.000000Z", "WS", "evtx:4688", "a.exe", "", "caf@ # run", ",,,,,").bytes().map(|b| match b {
            b'@' => 0xe9,
            b'#' => 0xff,
            b => b,
        }).collect();
        let mut body: Vec<u8> = Vec::new();
        body.extend_from_slice(HEADER.as_bytes());
        body.extend_from_slice(b"\r\n");
        body.extend_from_slice(&odd);
        body.extend_from_slice(b"\r\n# a note somebody left, not a row\r\n\r\n");
        body.extend_from_slice(line("2026-11-03T09:01:00.000000Z", "WS", "evtx:4688", "b.exe", "a.exe", "b", ",\"candidate\",40,\"rule Y\",\"suspicious\",\"old note\",\"extra\",42").as_bytes());
        body.extend_from_slice(b"\r\n");
        body.extend_from_slice(line("2026-11-03T09:02:00.000000Z", "WS", "evtx:4688", "c.exe", "", "c", "").as_bytes());
        body.extend_from_slice(b"\n");
        body.extend_from_slice(line("2026-11-03T09:03:00.000000Z", "WS", "evtx:4688", "d.exe", "", "d", ",,,,,").as_bytes());
        std::fs::write(&p, &body).unwrap();

        let t = Timeline::read(&p).unwrap();
        assert_eq!(t.rows.len(), 4, "the short record is no row");
        assert_eq!(t.files[0].skipped, vec![2]);
        assert_eq!((t.record_of(0), t.record_of(1), t.record_of(3)), (1, 3, 5));
        assert_eq!(t.mark(1), Mark { verdict: "suspicious".into(), notes: "old note".into() });
        // nothing to change: byte for byte
        t.save_rows(0, &[]).unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), body);
        // rows written with the marks they have: byte for byte too
        t.save_rows(0, &[1]).unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), body);
        // three rows change; every other byte stays
        t.set_mark(1, Mark { verdict: "confirmed".into(), notes: String::new() });
        t.set_mark(2, Mark { verdict: String::new(), notes: "a row of fourteen columns".into() });
        t.set_mark(3, Mark { verdict: "benign".into(), notes: "last".into() });
        t.save_rows(0, &[1, 2, 3]).unwrap();
        let find = |hay: &[u8], what: &[u8]| hay.windows(what.len()).position(|w| w == what).unwrap();
        let swap = |hay: Vec<u8>, what: &str, with: &str| {
            let at = find(&hay, what.as_bytes());
            [&hay[..at], with.as_bytes(), &hay[at + what.len()..]].concat()
        };
        let mut want = body.clone();
        want = swap(want, ",\"suspicious\",\"old note\",\"extra\",42", ",\"confirmed\",,\"extra\",42");
        want = swap(want, "\"c\",\"x.evtx\"\n", "\"c\",\"x.evtx\",,,,,\"a row of fourteen columns\"\n");
        want = swap(want, "\"d\",\"x.evtx\",,,,,", "\"d\",\"x.evtx\",,,,\"benign\",\"last\"");
        let got = std::fs::read(&p).unwrap();
        assert_eq!(got, want, "{}", String::from_utf8_lossy(&got));
        // read again: the same rows, the marks written
        let again = Timeline::read(&p).unwrap();
        assert_eq!(again.rows.len(), 4);
        assert_eq!(again.mark(2).notes, "a row of fourteen columns");
        assert_eq!(again.mark(3), Mark { verdict: "benign".into(), notes: "last".into() });
        assert_eq!(again.rows.iter().map(|r| r.key).collect::<Vec<_>>(), t.rows.iter().map(|r| r.key).collect::<Vec<_>>());

        // a file another program wrote meanwhile is not written over
        let other = format!("{}\r\n{}\r\n", HEADER, line("2026-11-03T09:00:00.000000Z", "WS", "evtx:4688", "other.exe", "", "x", ",,,,,"));
        std::fs::write(&p, &other).unwrap();
        let e = t.save_rows(0, &[1]).unwrap_err();
        assert!(e.contains("not as it was"), "{}", e);
        assert_eq!(std::fs::read_to_string(&p).unwrap(), other);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1, "a failed write leaves nothing beside the file");
        assert!(record_text(&p, 1, t.rows[0].key).is_err());
        let now = Timeline::read(&p).unwrap();
        assert_eq!(record_text(&p, 1, now.rows[0].key).unwrap(), other.lines().nth(1).unwrap());
        // two writes never share the file they write first
        assert_ne!(temp_beside(&p, "saving"), temp_beside(&p, "saving"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_second_timeline_is_added_after_the_first_and_marks_follow_their_rows() {
        let dir = tmp("two");
        let row = |ts: &str, host: &str, name: &str, parent: &str, tail: &str| line(ts, host, "evtx:4688", name, parent, name, tail);
        let a = write(&dir, "a.csv", &format!("{}\n{}\n{}\n", HEADER, row("2026-11-03T09:00:00.000000Z", "WS", "explorer.exe", "", ",,,,,"), row("2026-11-03T09:01:00.000000Z", "WS", "cmd.exe", "explorer.exe", ",\"significant\",70,\"rule X\",\"confirmed\",\"n1\"")));
        let b = write(
            &dir,
            "b.csv",
            &format!(
                "{}\n{}\n{}\n{}\n",
                HEADER,
                row("2026-11-04T09:00:00.000000Z", "DC", "lsass.exe", "", ",,,,,"),
                row("2026-11-04T09:01:00.000000Z", "ws", "word.exe", "", ",,,,,"),
                row("2026-11-04T09:02:00.000000Z", "ws", "calc.exe", "word.exe", ",\"candidate\",30,\"rule Y\",,\"n2\"")
            ),
        );
        let (both, errors) = Timeline::load(&[a.clone(), b.clone(), a.clone()]);
        assert!(errors.is_empty());
        assert_eq!((both.rows.len(), both.files.len(), both.hosts.len()), (5, 2, 2));
        assert_eq!((both.files[1].first, both.files[1].count), (2, 3));
        assert_eq!(both.rows.iter().map(|r| (r.file, r.host_ix)).collect::<Vec<_>>(), vec![(0, 0), (0, 0), (1, 1), (1, 0), (1, 0)]);
        assert_eq!((both.hosts[0].rows, both.hosts[0].significant, both.hosts[0].candidate, both.hosts[0].procs.len()), (4, 1, 1, 4));
        assert_eq!(both.flagged, vec![1, 4]);
        assert_eq!(both.span, Some((secs_of("2026-11-03T09:00:00.000000Z"), secs_of("2026-11-04T09:02:00.000000Z"))));
        // the processes of the second file follow the first's, each still under its own parent
        assert_eq!(both.proc_of(4), Some((0, 3)));
        assert_eq!(both.proc_of(2), Some((1, 0)));
        assert_eq!(both.hosts[0].procs[3].parent, Some(2));
        assert_eq!(both.hosts[0].procs[2].children, vec![3]);
        assert_eq!(both.hosts[0].procs[3].row, 4);
        assert_eq!(both.hosts[0].procs[1].parent, Some(0));
        assert_eq!(both.proc_of(5), None);
        // the marks moved with their rows, and are written into the file each is in
        assert_eq!(both.mark(1).verdict, "confirmed");
        assert_eq!(both.mark(4).notes, "n2");
        assert_eq!(both.record_of(4), 3);
        both.set_mark(4, Mark { verdict: "benign".into(), notes: "n2".into() });
        both.save_rows(1, &[1, 4]).unwrap();
        assert!(std::fs::read_to_string(&b).unwrap().ends_with(",\"candidate\",30,\"rule Y\",\"benign\",\"n2\"\n"));
        // a run wrote the timeline again, with one row gone: the marks go back by what the rows are
        let marks = both.marks_by_key();
        assert_eq!(marks.len(), 2);
        let fresh = write(&dir, "c.csv", &format!("{}\n{}\n", HEADER, row("2026-11-04T09:02:00.000000Z", "ws", "calc.exe", "word.exe", ",\"candidate\",30,\"rule Y\",,")));
        let t = Timeline::read(&fresh).unwrap();
        let carried = t.carry_marks(&marks);
        assert_eq!(carried, Carried { kept: 1, lost: 1, changed: vec![0] });
        assert_eq!(t.mark(0), Mark { verdict: "benign".into(), notes: "n2".into() });
        assert_eq!(t.carry_marks(&marks).changed, Vec::<usize>::new(), "already there: nothing to write");
        // what is not a timeline is said and adds nothing
        let mut t = Timeline::read(&a).unwrap();
        assert!(t.add_file(&write(&dir, "x.csv", "a,b,c\n1,2,3\n")).is_err());
        assert_eq!((t.rows.len(), t.files.len()), (2, 1));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_rows_shown_are_asked_as_one_question() {
        let body = format!(
            "{}\n{}\n{}\n{}\n",
            HEADER,
            line("2026-11-03T09:00:00.000000Z", "WS", "evtx:4688", "explorer.exe", "", "explorer", ",,,,,"),
            line("2026-11-03T10:00:00.000000Z", "WS", "evtx:4688", "cmd.exe", "explorer.exe", "cmd /c whoami", ",\"significant\",70,\"rule X\",\"confirmed\",\"seen\""),
            line("2026-11-03T11:00:00.000000Z", "DC", "prefetch", "calc.exe", "", "N/A", ",,,,,")
        );
        let t = Timeline::read_from(Path::new("nowhere.csv"), body.as_bytes(), 0).unwrap();
        let never = || false;
        let all = Ask::default();
        assert_eq!(all.rows(&t, &never), Some(vec![0, 1, 2]));
        let ask = |f: &dyn Fn(&mut Ask)| {
            let mut a = Ask::default();
            f(&mut a);
            a.rows(&t, &never).unwrap()
        };
        assert_eq!(ask(&|a| a.host = Some(1)), vec![2]);
        assert_eq!(ask(&|a| a.flagged = true), vec![1]);
        assert_eq!(ask(&|a| a.window = Some((secs_of("2026-11-03T09:30:00.000000Z"), f64::MAX))), vec![1, 2]);
        assert_eq!(ask(&|a| a.search = "whoami".into()), vec![1]);
        assert_eq!(ask(&|a| a.search = "seen".into()), vec![1], "Find reads the notes too");
        assert_eq!(ask(&|a| a.clauses = vec![Clause::new(Some("verdict"), "", false)]), vec![0, 2]);
        assert_eq!(ask(&|a| a.clauses = vec![Clause::new(Some("process"), "exe", false), Clause::new(Some("host"), "dc", true)]), vec![0, 1]);
        assert_eq!(ask(&|a| a.named = vec![Named::parse("2026-11-03 10:00:00,,,WS").unwrap()]), vec![1]);
        // a question that went stale says nothing
        assert_eq!(all.rows(&t, &|| true), None);
        // what hides a row is named, so it can be let go
        let narrow = Ask { host: Some(1), flagged: true, window: Some((0.0, 1.0)), clauses: vec![Clause::new(Some("process"), "explorer", false), Clause::new(Some("process"), "cmd", false)], named: Vec::new(), only: None, search: "zzz".into() };
        assert_eq!(narrow.hides(0, &t.rows[0], &t.mark(0)), vec![Hides::Host, Hides::Flagged, Hides::Window, Hides::Clause(1), Hides::Search]);
        assert!(all.hides(0, &t.rows[0], &t.mark(0)).is_empty());
    }

    #[test]
    fn a_row_is_small() {
        // fifteen owned texts and two indexes before (392 bytes); now two owned texts, ten shared, the rest numbers
        assert!(std::mem::size_of::<Row>() <= 224, "{}", std::mem::size_of::<Row>());
        // texts that repeat are one text
        let body = format!("{}\n{}\n{}\n", HEADER, line("2026-11-03T09:00:00.000000Z", "WS", "evtx:4688", "a.exe", "p.exe", "a", ",,,,,"), line("2026-11-03T09:00:01.000000Z", "WS", "evtx:4688", "a.exe", "p.exe", "b", ",,,,,"));
        let t = Timeline::read_from(Path::new("nowhere.csv"), body.as_bytes(), 0).unwrap();
        assert!(Arc::ptr_eq(&t.rows[0].host, &t.rows[1].host) && Arc::ptr_eq(&t.rows[0].process, &t.rows[1].process) && Arc::ptr_eq(&t.rows[0].parent, &t.rows[1].parent));
        assert!(Arc::ptr_eq(&t.rows[0].hunt, &t.rows[1].why), "the empty text too");
    }

    #[test]
    fn the_tree_comes_from_the_process_table_and_is_guessed_without_one() {
        let dir = tmp("tree");
        let row = |ts: &str, name: &str, parent: &str, pid: u32| format!("\"{}\",\"WS\",\"evtx:4688\",4688,\"live\",\"\",\"\",\"{}\",\"{}\",\"u\",\"\",{},\"{}\",\"Security.evtx\",,,,,", ts, name, parent, pid, name);
        let body = format!(
            "{}\n{}\n{}\n{}\n",
            HEADER,
            row("2026-11-03T09:00:00.000000Z", "C:\\Windows\\explorer.exe", "", 10),
            row("2026-11-03T09:01:00.000000Z", "C:\\Windows\\cmd.exe", "C:\\Windows\\explorer.exe", 20),
            row("2026-11-03T09:02:00.000000Z", "C:\\Windows\\whoami.exe", "C:\\Windows\\cmd.exe", 30)
        );
        let p = write(&dir, "t.csv", &body);
        let mut guessed = Timeline::default();
        guessed.add_file(&p).unwrap();
        assert!(guessed.hosts[0].guessed);
        assert_eq!(guessed.hosts[0].procs[2].parent, Some(1));
        assert_eq!(guessed.ancestors(0, 2, 8), vec![1, 0]);

        write(&dir, "t.procs.csv", "row,parent_row,parent_state,ppid,exit\n0,,unknown,0,\n1,0,found,10,2026-11-03T09:05:00.000000Z\n2,0,exited,10,\n");
        let mut told = Timeline::default();
        told.add_file(&p).unwrap();
        assert!(!told.hosts[0].guessed);
        assert_eq!(told.hosts[0].procs[2].parent, Some(0), "the table wins over the names");
        assert!(told.hosts[0].procs[2].parent_exited);
        assert_eq!(told.hosts[0].procs[1].end, Some(secs_of("2026-11-03T09:05:00.000000Z")));
        assert_eq!(told.hosts[0].procs[0].children, vec![1, 2]);
        assert!(told.hosts[0].ghosts.is_empty(), "every creator named has a row");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_processes_of_a_logon_session_are_one_session_until_a_boot() {
        let dir = tmp("sessions");
        let row = |ts: &str, artifact: &str, name: &str, user: &str| format!("\"{}\",\"WS\",\"{}\",1,\"live\",\"\",\"\",\"{}\",\"\",\"{}\",\"\",7,\"{}\",\"Security.evtx\",,,,,", ts, artifact, name, user, name);
        let body = format!(
            "{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
            HEADER,
            row("2026-11-03T09:00:00.000000Z", "evtx:4688", "C:\\Windows\\System32\\cmd.exe", "LAB\\bob"),
            row("2026-11-03T09:00:01.000000Z", "evtx:4688", "C:\\Windows\\System32\\whoami.exe", "LAB\\bob"),
            row("2026-11-03T09:00:02.000000Z", "evtx:4688", "C:\\Windows\\System32\\svc.exe", "NT AUTHORITY\\SYSTEM"),
            // one process of the session names another account: the session is of the one most name
            row("2026-11-03T09:00:03.000000Z", "evtx:4688", "C:\\Windows\\System32\\net.exe", "LAB\\alice"),
            // the host boots: the ids are handed out again
            row("2026-11-03T09:10:00.000000Z", "evtx:4608", "", ""),
            row("2026-11-03T09:11:00.000000Z", "evtx:4688", "C:\\Windows\\System32\\cmd.exe", "LAB\\eve"),
            row("2026-11-03T09:12:00.000000Z", "evtx:4688", "C:\\Windows\\System32\\x.exe", "LAB\\eve")
        );
        let p = write(&dir, "t.csv", &body);
        write(&dir, "t.procs.csv", "row,parent_row,parent_state,ppid,exit,session\n0,,unknown,0,,0x1a\n1,0,found,10,,0x1a\n2,,unknown,0,,0x3e7\n3,,unknown,0,,0x1a\n5,,unknown,0,,0x1a\n6,,unknown,0,,\n");
        let mut t = Timeline::default();
        t.add_file(&p).unwrap();
        let h = &t.hosts[0];
        assert!(h.sessions_known);
        assert_eq!(h.sessions.iter().map(|s| (s.id.as_str(), s.user.as_str(), s.procs.clone())).collect::<Vec<_>>(), vec![("0x1a", "LAB\\bob", vec![0, 1, 3]), ("0x3e7", "NT AUTHORITY\\SYSTEM", vec![2]), ("0x1a", "LAB\\eve", vec![4])]);
        assert_eq!(h.procs.iter().map(|p| p.session).collect::<Vec<_>>(), vec![Some(0), Some(0), Some(1), Some(0), Some(2), None]);
        assert_eq!((h.sessions[0].first, h.sessions[0].last), (secs_of("2026-11-03T09:00:00.000000Z"), secs_of("2026-11-03T09:00:03.000000Z")));
        assert!(h.sessions[1].well_known().is_some() && h.sessions[0].well_known().is_none());
        // the rows of a session, and of two, in row order
        assert_eq!(t.session_rows(0, &[0]), [0, 1, 3]);
        assert_eq!(t.session_rows(0, &[2, 0]), [0, 1, 3, 5]);
        // only those rows pass, with everything else as it was
        let only = Ask { only: Some(Only { said: "session 0x1a".into(), rows: Arc::new(t.session_rows(0, &[0])) }), ..Ask::default() };
        assert_eq!(only.rows(&t, &|| false), Some(vec![0, 1, 3]));
        assert_eq!(only.hides(2, &t.rows[2], &t.mark(2)), vec![Hides::Only]);
        assert!(only.hides(3, &t.rows[3], &t.mark(3)).is_empty());
        // a second file of the same host: its sessions come after these, with its processes
        let p2 = write(&dir, "more.csv", &format!("{}\n{}\n", HEADER, row("2026-11-03T10:00:00.000000Z", "evtx:4688", "C:\\Windows\\System32\\late.exe", "LAB\\zoe")));
        write(&dir, "more.procs.csv", "row,parent_row,parent_state,ppid,exit,session\n0,,unknown,0,,0x77\n");
        let (both, errors) = Timeline::load(&[p.clone(), p2]);
        assert!(errors.is_empty(), "{:?}", errors);
        let h = &both.hosts[0];
        assert_eq!(h.sessions.len(), 4);
        assert_eq!((h.sessions[3].id.as_str(), h.sessions[3].procs.clone(), h.procs[6].session), ("0x77", vec![6], Some(3)));
        assert_eq!(both.session_rows(0, &[3]), [7]);
        // a table written before sessions were kept has none, and says so
        std::fs::remove_file(dir.join("t.caarea")).unwrap();
        write(&dir, "t.procs.csv", "row,parent_row,parent_state,ppid,exit\n0,,unknown,0,\n1,0,found,10,\n2,,unknown,0,\n3,,unknown,0,\n5,,unknown,0,\n6,,unknown,0,\n");
        let mut old = Timeline::default();
        old.add_file(&p).unwrap();
        assert!(old.hosts[0].sessions.is_empty() && !old.hosts[0].sessions_known);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_creator_no_row_starts_stands_in_the_tree_with_what_it_started() {
        let dir = tmp("ghost");
        let row = |ts: &str, name: &str, parent: &str, pid: u32| format!("\"{}\",\"WS\",\"evtx:4688\",4688,\"live\",\"\",\"\",\"{}\",\"{}\",\"u\",\"\",{},\"{}\",\"Security.evtx\",,,,,", ts, name, parent, pid, name);
        let ps = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
        let body = format!(
            "{}\n{}\n{}\n{}\n{}\n{}\n",
            HEADER,
            // a shell that ran before the log begins starts two; one of them starts another
            row("2026-11-03T09:00:00.000000Z", "C:\\Windows\\System32\\net.exe", ps, 8304),
            row("2026-11-03T09:00:01.000000Z", "C:\\Windows\\System32\\net1.exe", "C:\\Windows\\System32\\net.exe", 8092),
            row("2026-11-03T09:00:02.000000Z", "C:\\Windows\\System32\\net.exe", &ps.to_uppercase(), 8156),
            // another shell of the same name, another PID; and a process that names no creator
            row("2026-11-03T09:00:03.000000Z", "C:\\Windows\\System32\\whoami.exe", ps, 9000),
            row("2026-11-03T09:00:04.000000Z", "C:\\Windows\\System32\\smss.exe", "", 300)
        );
        let p = write(&dir, "t.csv", &body);
        write(&dir, "t.procs.csv", "row,parent_row,parent_state,ppid,exit\n0,,unknown,8344,\n1,0,found,8304,\n2,,unknown,8344,\n3,,unknown,7000,\n4,,unknown,0,\n");
        let mut t = Timeline::default();
        t.add_file(&p).unwrap();
        let h = &t.hosts[0];
        assert_eq!(h.ghosts.iter().map(|g| (g.name(), g.pid, g.children.clone())).collect::<Vec<_>>(), vec![("powershell.exe", 8344, vec![0, 2]), ("powershell.exe", 7000, vec![3])]);
        assert_eq!(h.procs.iter().map(|p| p.ghost).collect::<Vec<_>>(), vec![Some(0), None, Some(0), Some(1), None]);
        // from a process down the line, the creator of its head
        assert_eq!(t.ghost_above(0, 1, 8).map(|g| g.pid), Some(8344));
        assert!(t.ghost_above(0, 4, 8).is_none());

        // a boot of the host, or a row that starts another process with the PID of the
        // creator: the PID was handed out again, the processes after are not of the same one
        let body = format!(
            "{}\n{}\n{}\n{}\n{}\n{}\n",
            HEADER,
            row("2026-11-03T09:00:00.000000Z", "C:\\a.exe", ps, 10),
            row("2026-11-03T09:10:00.000000Z", "C:\\Windows\\System32\\wininit.exe", "", 500),
            row("2026-11-03T09:20:00.000000Z", "C:\\b.exe", ps, 11),
            row("2026-11-03T09:30:00.000000Z", "C:\\other.exe", "", 8344),
            row("2026-11-03T09:40:00.000000Z", "C:\\c.exe", ps, 12)
        );
        let again = write(&dir, "again.csv", &body);
        write(&dir, "again.procs.csv", "row,parent_row,parent_state,ppid,exit\n0,,unknown,8344,\n1,,unknown,0,\n2,,unknown,8344,\n3,,unknown,0,\n4,,unknown,8344,\n");
        let mut t = Timeline::default();
        t.add_file(&again).unwrap();
        assert_eq!(t.hosts[0].ghosts.iter().map(|g| (g.pid, g.children.clone())).collect::<Vec<_>>(), vec![(8344, vec![0]), (8344, vec![2]), (8344, vec![4])]);

        // a boot marker written seconds after the first processes of the boot; rows out of
        // the order of time; and the table added to another one: the creators follow
        let body = format!(
            "{}\n{}\n{}\n{}\n{}\n",
            HEADER,
            row("2026-11-03T09:00:05.000000Z", "C:\\b.exe", ps, 11),
            row("2026-11-03T08:00:00.000000Z", "C:\\a.exe", ps, 10),
            row("2026-11-03T09:05:00.000000Z", "C:\\c.exe", ps, 12),
            "\"2026-11-03T09:00:10.000000Z\",\"WS\",\"evtx:4608\",4608,\"live\",\"\",\"\",\"\",\"\",\"\",\"\",,\"boot\",\"Security.evtx\",,,,,"
        );
        let late = write(&dir, "late.csv", &body);
        write(&dir, "late.procs.csv", "row,parent_row,parent_state,ppid,exit\n0,,unknown,8344,\n1,,unknown,8344,\n2,,unknown,8344,\n");
        let mut both = Timeline::default();
        both.add_file(&p).unwrap();
        both.add_file(&late).unwrap();
        let h = &both.hosts[0];
        assert_eq!(h.ghosts.iter().map(|g| (g.pid, g.children.clone())).collect::<Vec<_>>(), vec![(8344, vec![0, 2]), (7000, vec![3]), (8344, vec![6]), (8344, vec![5, 7])]);
        for (c, proc) in h.procs.iter().enumerate() {
            assert_eq!(proc.ghost.is_some(), h.ghosts.iter().any(|g| g.children.contains(&c)));
            assert!(proc.ghost.is_none_or(|g| h.ghosts[g].children.contains(&c)), "process {}", c);
        }

        // with no process table the PID is not known: each process has a creator of its own
        assert!(!dir.join("t.procs.csv").exists(), "the table of before went into the one file");
        std::fs::remove_file(dir.join("t.caarea")).unwrap();
        let mut guessed = Timeline::default();
        guessed.add_file(&p).unwrap();
        assert_eq!(guessed.hosts[0].ghosts.iter().map(|g| (g.pid, g.children.clone())).collect::<Vec<_>>(), vec![(0, vec![0]), (0, vec![2]), (0, vec![3])]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Four rows on one host, each the start of a process, a minute apart.
    fn four_starts(dir: &Path, name: &str, day: u32) -> PathBuf {
        let mut body = String::from(HEADER);
        for i in 0..4 {
            body.push_str(&format!("\n\"2026-11-{:02}T09:0{}:00.000000Z\",\"WS\",\"evtx:4688\",4688,\"live\",\"\",\"\",\"C:\\p{}.exe\",\"C:\\p0.exe\",\"u\",\"\",{},\"p{}\",\"Security.evtx\",,,,,", day, i, i, 10 + i, i));
        }
        write(dir, name, &(body + "\n"))
    }

    fn files_of(dir: &Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().to_string()).collect();
        v.sort();
        v
    }

    const TABLE: &str = "row,parent_row,parent_state,ppid,exit,session\n0,,unknown,0,,0x1a\n1,0,found,10,,0x1a\n2,1,found,11,,0x1a\n3,1,found,11,,0x1a\n";

    #[test]
    fn the_process_table_is_read_from_the_one_file_and_only_for_the_content_it_is_of() {
        use crate::state;
        let dir = tmp("onefile");
        let p = four_starts(&dir, "t.csv", 3);
        // as a run leaves it: the table inside t.caarea, nothing else next to the timeline
        let print = state::Print::of_file(&p).unwrap();
        let lines: Vec<String> = TABLE.lines().skip(1).map(|l| l.to_string()).collect();
        state::set(&p, "procs", state::table_record(&print, &p, crate::hunt::tree::PROCESS_TABLE_HEADER, &lines).unwrap()).unwrap();
        let t = Timeline::read(&p).unwrap();
        assert_eq!(t.files[0].print, print, "the window and the run make the same mark of the same file");
        assert!(t.notes.is_empty(), "{:?}", t.notes);
        assert!(!t.hosts[0].guessed && t.hosts[0].sessions_known);
        assert_eq!(t.hosts[0].procs.iter().map(|p| p.parent).collect::<Vec<_>>(), vec![None, Some(0), Some(1), Some(1)]);
        assert_eq!(files_of(&dir), ["t.caarea", "t.csv"]);
        // a mark written into the timeline changes its bytes and not its rows: the table stays good
        t.set_mark(2, Mark { verdict: "malicious".into(), notes: "the dropper, said \"twice\"".into() });
        t.save_rows(0, &[2]).unwrap();
        let marked = Timeline::read(&p).unwrap();
        assert_eq!(marked.mark(2).verdict, "malicious");
        assert!(marked.notes.is_empty() && !marked.hosts[0].guessed, "{:?}", marked.notes);
        // a later run writes the timeline again without the table: the one kept is of another
        // content, is not used, and the window says so with its code
        four_starts(&dir, "t.csv", 4);
        let stale = Timeline::read(&p).unwrap();
        assert!(stale.hosts[0].guessed, "the tree is guessed, not drawn from the table of the run before");
        assert_eq!(stale.notes.len(), 1);
        assert!(stale.notes[0].starts_with("[W-STATE-06]") && stale.notes[0].contains("4 rows then, 4 now"), "{}", stale.notes[0]);
        // a table that does not unpack says so too, and the rows still open
        let mut v = state::read_all(&p).unwrap().unwrap();
        v["procs"]["of"] = state::Print::of_file(&p).unwrap().json(&p);
        v["procs"]["table"] = serde_json::json!("AAAA");
        state::set(&p, "procs", v["procs"].clone()).unwrap();
        let broken = Timeline::read(&p).unwrap();
        assert!(broken.notes[0].starts_with("[W-STATE-08]") && broken.hosts[0].guessed && broken.rows.len() == 4, "{:?}", broken.notes);
        // a file that does not read: said, left as it is, and the rows still open
        std::fs::write(dir.join("t.caarea"), "{ not json").unwrap();
        let unread = Timeline::read(&p).unwrap();
        assert!(unread.notes[0].contains("E-STATE-01") && unread.rows.len() == 4, "{:?}", unread.notes);
        assert_eq!(std::fs::read_to_string(dir.join("t.caarea")).unwrap(), "{ not json");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_process_table_of_before_is_taken_in_when_it_fits_and_left_when_it_is_of_another_run() {
        use crate::state;
        let dir = tmp("oldtable");
        let p = four_starts(&dir, "t.csv", 3);
        write(&dir, "t.procs.csv", TABLE);
        let t = Timeline::read(&p).unwrap();
        assert!(!t.hosts[0].guessed);
        assert_eq!(files_of(&dir), ["t.caarea", "t.csv"], "taken in, read back, removed");
        assert!(t.notes[0].contains("is now the `procs` part") && !t.notes[0].starts_with('['), "{:?}", t.notes);
        assert_eq!(state::part(&p, "procs").unwrap(), TABLE);
        // opened again: from the one file, with nothing to say
        let again = Timeline::read(&p).unwrap();
        assert!(again.notes.is_empty() && !again.hosts[0].guessed);
        // the stale table of the bug: a run before had fewer rows, its table is still there
        let d2 = tmp("oldstale");
        let p2 = four_starts(&d2, "t.csv", 3);
        for stale in ["row,parent_row,parent_state,ppid,exit\n0,,unknown,0,\n1,0,found,10,\n", "row,parent_row,parent_state,ppid,exit\n0,,unknown,0,\n1,0,found,10,\n2,,unknown,0,\n3,,unknown,0,\n9,,unknown,0,\n"] {
            write(&d2, "t.procs.csv", stale);
            let t = Timeline::read(&p2).unwrap();
            assert!(t.hosts[0].guessed, "a table with a line too few or a row that is not there is of another run");
            assert!(t.notes[0].starts_with("[W-STATE-06]") && t.notes[0].contains("t.procs.csv"), "{:?}", t.notes);
            assert_eq!(files_of(&d2), ["t.csv", "t.procs.csv"], "left where it is, nothing made");
        }
        // inside a case of agentc00pr the table goes into the file of the case, and nothing
        // is left next to the timeline
        let d3 = tmp("oldcase");
        write(&d3, "case.json", "{}");
        let host = d3.join("processed").join("WS01").join("caarea");
        std::fs::create_dir_all(&host).unwrap();
        let p3 = four_starts(&host, "t.csv", 3);
        write(&host, "t.procs.csv", TABLE);
        let t = Timeline::read(&p3).unwrap();
        assert!(!t.hosts[0].guessed);
        assert_eq!(files_of(&host), ["t.csv"]);
        // (a table is not what the file of the case is for: it is in the cache of the case)
        assert!(!d3.join("case.agentc00pr").exists());
        let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(d3.join("cache").join("caarea").join("processed").join("WS01").join("caarea").join("t.csv.json")).unwrap()).unwrap();
        assert_eq!(v["procs"]["count"], 4);
        let again = Timeline::read(&p3).unwrap();
        assert!(!again.hosts[0].guessed && again.notes.is_empty(), "read from the cache the next time: {:?}", again.notes);
        for d in [dir, d2, d3] {
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    #[test]
    fn the_findings_of_before_are_taken_in_when_they_are_of_these_rows() {
        use crate::state;
        let dir = tmp("oldhunt");
        let p = four_starts(&dir, "t.csv", 3);
        let finding = |when: &str| format!("{}\n1,yes,,,90,high,,\"GEN-X\",\"\",\"T1059\",\"a title, with a comma\",\"{}\",\"WS\",11,\"C:\\p1.exe\",\"p1\",\"C:\\p0.exe\",\"u\",\"evtx:4688\",\"p0 > p1\",\"why\",\"\"\n", crate::hunt::FINDINGS_HEADER, when);
        write(&dir, "t.hunt.csv", &finding("2026-11-03T09:01:00.000000Z"));
        let t = Timeline::read(&p).unwrap();
        assert!(t.notes.iter().any(|n| n.contains("is now the `hunt` part")), "{:?}", t.notes);
        assert_eq!(files_of(&dir), ["t.caarea", "t.csv"]);
        assert_eq!(state::part(&p, "hunt").unwrap(), finding("2026-11-03T09:01:00.000000Z"));
        // findings of a row the timeline does not have are of another run: left where they are
        let d2 = tmp("oldhunt2");
        let p2 = four_starts(&d2, "t.csv", 3);
        write(&d2, "t.hunt.csv", &finding("2026-10-01T00:00:00.000000Z"));
        let t = Timeline::read(&p2).unwrap();
        assert!(t.notes.iter().any(|n| n.starts_with("[W-STATE-06]") && n.contains("t.hunt.csv")), "{:?}", t.notes);
        assert_eq!(files_of(&d2), ["t.csv", "t.hunt.csv"]);
        // and a CSV that is no findings table at all
        write(&d2, "t.hunt.csv", "a,b\n1,2\n");
        assert!(Timeline::read(&p2).unwrap().notes.iter().any(|n| n.starts_with("[W-STATE-06]")));
        for d in [dir, d2] {
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    #[test]
    fn what_is_not_a_timeline_is_refused() {
        let dir = tmp("no");
        let p = write(&dir, "x.csv", "a,b,c\n1,2,3\n");
        assert!(Timeline::default().add_file(&p).is_err());
        assert!(Timeline::default().add_file(&write(&dir, "empty.csv", "\n\n")).unwrap_err().contains("empty"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn spans_and_clocks_read_as_words() {
        assert_eq!(span(42.0), "42 s");
        assert_eq!(span(190.0), "3 min 10 s");
        assert_eq!(span(18_120.0), "5 h 02 min");
        assert_eq!(clock(secs_of("2026-11-03T09:14:31.660000Z"), false), "09:14:31");
        assert!(secs_of("").is_nan());
    }

    #[test]
    fn a_timeline_with_no_process_table_says_why_none_can_be_made_from_it() {
        let dir = tmp("no_table");
        let row = |ts: &str, artifact: &str, name: &str, pid: u32| format!("\"{}\",\"WS\",\"{}\",4688,\"live\",\"\",\"\",\"{}\",\"\",\"u\",\"\",{},\"{}\",\"Security.evtx\",,,,,", ts, artifact, name, pid, name);
        let body = format!("{}\n{}\n{}\n", HEADER, row("2026-11-03T09:00:00.000000Z", "evtx:4688", "C:\\Windows\\explorer.exe", 10), row("2026-11-03T09:01:00.000000Z", "evtx:4688", "C:\\Windows\\cmd.exe", 20));
        let p = write(&dir, "t.csv", &body);
        let t = Timeline::read(&p).unwrap();
        // guessed, and nothing computed in its place: no table is made from the CSV, none is kept
        assert!(t.hosts[0].guessed);
        let how = t.how_to_table.as_deref().expect("why, and the commands");
        assert!(how.starts_with("[W-STATE-16]") && how.contains("-o again/t.csv --process-tree") && how.contains("--state-adopt again/t.caarea"), "{how}");
        assert!(t.notes.is_empty(), "a timeline written without --process-tree is no warning on the status line: {:?}", t.notes);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1, "nothing was written");
        assert!(crate::state::read_all(&p).unwrap().is_none());
        // the case of the timeline names the evidence: the command has it
        crate::state::set(&p, "evidence", serde_json::json!([{"path": "/ev/triage", "is_dir": true}])).unwrap();
        let t = Timeline::read(&p).unwrap();
        assert!(t.how_to_table.as_deref().unwrap().contains("caarea -d \"/ev/triage\" -o again/t.csv --process-tree"), "{:?}", t.how_to_table);
        // a table of another content: the warning of that, and the same commands
        let print = crate::state::Print::of_file(&p).unwrap();
        let mut record = crate::state::table_record(&print, &p, crate::hunt::tree::PROCESS_TABLE_HEADER, &["0,,unknown,0,,".to_string(), "1,0,found,10,,".to_string()]).unwrap();
        record["of"]["rows"] = serde_json::json!(7);
        crate::state::set(&p, "procs", record.clone()).unwrap();
        let t = Timeline::read(&p).unwrap();
        assert!(t.hosts[0].guessed && t.notes.iter().any(|n| n.starts_with("[W-STATE-06]")) && t.how_to_table.is_some(), "{:?}", t.notes);
        // the table of this content: drawn from, and nothing to say
        record["of"] = print.json(&p);
        crate::state::set(&p, "procs", record).unwrap();
        let t = Timeline::read(&p).unwrap();
        assert!(!t.hosts[0].guessed && t.how_to_table.is_none() && t.notes.is_empty(), "{:?}", t.notes);
        // a timeline in which no row starts a process has no table to miss
        let quiet = write(&dir, "quiet.csv", &format!("{}\n{}\n", HEADER, row("2026-11-03T09:00:00.000000Z", "registry:shimcache", "C:\\Windows\\explorer.exe", 0)));
        assert!(Timeline::read(&quiet).unwrap().how_to_table.is_none());
        // two timelines in one table: the one that has none says so
        let (both, errors) = Timeline::load(&[quiet, write(&dir, "u.csv", &body)]);
        assert!(errors.is_empty() && both.how_to_table.as_deref().is_some_and(|h| h.contains("again/u.csv")), "{:?}", both.how_to_table);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
