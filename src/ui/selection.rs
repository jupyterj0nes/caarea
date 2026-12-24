//! Local CAAREA selection protocol v1. Keep the wire format and golden test in
//! sync in both repositories. The two programs retain CSV order for equal times,
//! even across sorted segments and time-limited loads. Rank starts at zero.
//! The checksum guards against stale data. It is not an evidence integrity hash.
use std::path::{Path, PathBuf};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EventRef {
    pub file: u64,
    pub time: i64,
    pub rank: u64,
    pub check: u64,
    pub host: u64,
}

impl EventRef {
    pub fn encode(self) -> String {
        format!("caarea-v1:{:016x}:{}:{}:{:016x}:{:016x}", self.file, self.time, self.rank, self.check, self.host)
    }

    pub fn parse(line: &str) -> Option<Self> {
        let mut fields = line.strip_prefix("caarea-v1:")?.split(':');
        let hex = |s: &str| (s.len() == 16).then(|| u64::from_str_radix(s, 16).ok()).flatten();
        let event = Self {
            file: hex(fields.next()?)?,
            time: fields.next()?.parse().ok()?,
            rank: fields.next()?.parse().ok()?,
            check: hex(fields.next()?)?,
            host: hex(fields.next()?)?,
        };
        fields.next().is_none().then_some(event)
    }

    fn accepts(self, other: Self) -> bool {
        self.check == other.check && (self.host == other.host || self.host == 0 || other.host == 0)
    }
}

// FNV-1a with a separator outside UTF-8. Never send the raw command, account or path.
fn fingerprint(fields: &[&str]) -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    for field in fields {
        for byte in field.bytes().chain([0xff]) {
            h = (h ^ byte as u64).wrapping_mul(0x100000001b3);
        }
    }
    h
}

pub fn file_id(path: &Path) -> u64 {
    let path = path.canonicalize().unwrap_or_else(|_| path.to_owned());
    fingerprint(&[&path.to_string_lossy()])
}

// Investigate can fill a missing host with the case's host hint.
fn host_id(name: &str) -> u64 {
    if name.is_empty() || name.eq_ignore_ascii_case("unknown") { 0 } else { fingerprint(&[name]) }
}

/// Separate files for concurrent launches, even within a single millisecond.
pub fn write_selection(events: &[String]) -> std::io::Result<PathBuf> {
    use std::io::{BufWriter, Write};
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let mut opts = std::fs::OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let dir = std::env::temp_dir();
    loop {
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = dir.join(format!("{}{}-{id}.txt", PREFIX, std::process::id()));
        let mut file = match opts.open(&path) {
            Ok(f) => BufWriter::new(f),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        };
        let result = events.iter().try_for_each(|event| writeln!(file, "{event}")).and_then(|_| file.flush());
        drop(file);
        if result.is_err() {
            let _ = std::fs::remove_file(&path);
        }
        return result.map(|_| path);
    }
}

use super::data::{Row, Timeline};
const PREFIX: &str = "caarea-events-";

fn micros(r: &Row) -> i64 {
    if !r.secs.is_finite() {
        return i64::MIN;
    }
    // Beyond 2^32 seconds f64 loses precision in a round trip through seconds.
    if r.secs.abs() >= 4_294_967_296.0 {
        if let Ok(t) = chrono::DateTime::parse_from_rfc3339(&r.ts) {
            return t.timestamp_micros();
        }
    }
    (r.secs * 1_000_000.).round() as i64
}

fn reference(r: &Row, file: u64, time: i64, rank: u64) -> EventRef {
    let check = fingerprint(&[&r.artifact, &r.state, &r.target_user, &r.process, &r.parent, &r.user, &r.pid.to_string(), &r.cmd, &r.source]);
    EventRef { file, time, rank, check, host: host_id(&r.host) }
}

// Walk the original order once. Only requested instants occupy memory.
fn visit(t: &Timeline, times: &HashSet<(u64, i64)>, mut at: impl FnMut(usize, u64, i64, u64)) {
    let mut ranks = HashMap::new();
    for f in &t.files {
        let file = file_id(&f.path);
        ranks.clear();
        for index in f.first..f.first + f.count {
            let time = micros(&t.rows[index]);
            if times.contains(&(file, time)) {
                let rank = ranks.entry(time).or_insert(0);
                at(index, file, time, *rank);
                *rank += 1;
            }
        }
    }
}

pub fn selection(t: &Timeline, rows: &[usize]) -> Result<(Vec<PathBuf>, Vec<String>), String> {
    if rows.is_empty() {
        return Ok((t.files.iter().map(|f| f.path.clone()).collect(), Vec::new()));
    }
    let rows: HashSet<_> = rows.iter().copied().collect();
    let mut files = HashMap::new();
    let mut times = HashSet::new();
    for &index in &rows {
        let row = t.rows.get(index).ok_or("The timeline changed. Select the events again.")?;
        let path = &t.files.get(row.file as usize).ok_or("Missing source timeline")?.path;
        let file = files.entry(path).or_insert_with(|| file_id(path));
        times.insert((*file, micros(row)));
    }
    let mut events = Vec::with_capacity(rows.len());
    visit(t, &times, |index, file, time, rank| {
        if rows.contains(&index) {
            events.push(reference(&t.rows[index], file, time, rank).encode());
        }
    });
    if events.len() != rows.len() {
        return Err("Selection changed. Reopen the timeline and select the events again.".into());
    }
    Ok((files.into_keys().cloned().collect(), events))
}

pub fn resolve(t: &Timeline, events: &[EventRef]) -> Vec<usize> {
    let wanted: HashMap<_, _> = events.iter().map(|e| ((e.file, e.time, e.rank), *e)).collect();
    let times = events.iter().map(|e| (e.file, e.time)).collect();
    let mut rows = Vec::new();
    visit(t, &times, |index, file, time, rank| {
        if let Some(e) = wanted.get(&(file, time, rank)) {
            if e.accepts(reference(&t.rows[index], file, time, rank)) {
                rows.push(index);
            }
        }
    });
    rows
}

#[cfg(test)]
mod tests {
    use super::*;
    const ROW: &str = "2026-11-03T09:14:31.000001Z,ws.lab,evtx:4688,4688,live,\"bob,ops\",,\"agent,x.exe\",parent.exe,alice,,123,\"first, line\nsecond\",Security.evtx,,,,,\r\n";
    const HEADER: &str = "timestamp,computer,artifact,event_id,state,target_username,reserved_1,processname,parentprocessname,subject_username,reserved_2,pid,commandline,source_file,hunt,hunt_score,hunt_why,verdict,notes";
    const GOLDEN: &str = "1793697271000001:1:a9f97266dbae8110:87a61c288e36ca07";

    #[test]
    fn wire_rejects_malformed_and_temp_files_do_not_collide() {
        let line = format!("caarea-v1:0123456789abcdef:{GOLDEN}");
        assert_eq!(EventRef::parse(&line).unwrap().encode(), line);
        for bad in [line.replace("v1", "v2"), format!("{line}:1"), line.replace(":1:", ":-1:"), line[..25].to_owned()] {
            assert!(EventRef::parse(&bad).is_none());
        }
        let a = write_selection(std::slice::from_ref(&line)).unwrap();
        let b = write_selection(std::slice::from_ref(&line)).unwrap();
        assert_ne!(a, b);
        assert_eq!(std::fs::read_to_string(&a).unwrap(), format!("{line}\n"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&a).unwrap().permissions().mode() & 0o077, 0);
        }
        for f in [a, b] { std::fs::remove_file(f).unwrap(); }
    }

    #[test]
    fn ties_untimed_late_and_multiline_events_do_not_broaden() {
        let path = Path::new("source-a.csv");
        let text = format!("{HEADER}\r\n{ROW}{}{ROW}{}", ROW.replace("2026-11-03T09:14:31.000001Z,ws.lab", ","), ROW.replace("2026-", "2345-"));
        let t = Timeline::read_from(path, text.as_bytes(), 0).unwrap();
        let (_, lines) = selection(&t, &[2, 1, 2, 3]).unwrap();
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[1], format!("caarea-v1:{:016x}:{GOLDEN}", file_id(path)));
        let events: Vec<_> = lines.iter().map(|s| EventRef::parse(s).unwrap()).collect();
        assert_eq!(events[0].time, i64::MIN);
        assert_eq!(resolve(&t, &events), [1, 2, 3]);
        assert!(selection(&t, &[9]).is_err());
        let marks = text.replace("Security.evtx,,,,,", "Security.evtx,significant,100,reason,confirmed,note");
        let marked = Timeline::read_from(path, marks.as_bytes(), 0).unwrap();
        assert_eq!(resolve(&marked, &events), [1, 2, 3]);
        for changed in [text.replace(",123,", ",321,"), text.replace("parent.exe", "x"), text.replace("ws.lab", "ws.other")] {
            let other = Timeline::read_from(path, changed.as_bytes(), 0).unwrap();
            assert!(resolve(&other, &events[1..2]).is_empty());
        }
    }

    #[test]
    fn no_two_thousand_row_truncation() {
        let text = format!("{HEADER}\n{}", ROW.repeat(2107));
        let t = Timeline::read_from(Path::new("large.csv"), text.as_bytes(), 0).unwrap();
        let picked: Vec<_> = (0..2107).collect();
        let (_, lines) = selection(&t, &picked).unwrap();
        let events: Vec<_> = lines.iter().map(|s| EventRef::parse(s).unwrap()).collect();
        assert_eq!(resolve(&t, &events), picked);
    }
}
