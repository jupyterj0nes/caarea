//! `$UsnJrnl:$J` as execution evidence. Every program run rewrites its Prefetch file about
//! ten seconds later, and the journal keeps that write long after the Prefetch folder has
//! rolled over, so the journal extends the execution history well beyond the eight runs a
//! `.pf` remembers. Binaries dropped, renamed or deleted, logs truncated and histories
//! removed are reported too.

use std::collections::HashMap;
use std::path::Path;

use super::{extension, is_evidence_file, is_system_path, EXEC_EXTENSIONS};
use crate::parsers::evtx::Event;
use crate::utils::filetime_to_iso;

const USN_COMMON_HEADER: usize = 8;
const USN_V2_FIXED: usize = 60;
const USN_V3_FIXED: usize = 76;
const USN_MAX_RECORD: usize = 4096;
const UNKNOWN_PARENT: &str = " | folder unknown: parent MFT #";

/// A real directory named [UNKNOWN] can also appear in a resolved USN path.
pub(crate) fn unresolved_folder(event: &Event) -> bool {
    event.artifact.starts_with("ntfs:usn:") && event.commandline.as_deref().is_some_and(|s| s.contains(UNKNOWN_PARENT))
}

pub const DATA_OVERWRITE: u32 = 0x0000_0001;
pub const DATA_EXTEND: u32 = 0x0000_0002;
pub const DATA_TRUNCATION: u32 = 0x0000_0004;
pub const FILE_CREATE: u32 = 0x0000_0100;
pub const FILE_DELETE: u32 = 0x0000_0200;
pub const RENAME_OLD_NAME: u32 = 0x0000_1000;
pub const RENAME_NEW_NAME: u32 = 0x0000_2000;
pub const CLOSE: u32 = 0x8000_0000;

pub fn decode_reason(reason: u32) -> String {
    const NAMES: [(u32, &str); 25] = [
        (0x0000_0001, "DATA_OVERWRITE"),
        (0x0000_0002, "DATA_EXTEND"),
        (0x0000_0004, "DATA_TRUNCATION"),
        (0x0000_0010, "NAMED_DATA_OVERWRITE"),
        (0x0000_0020, "NAMED_DATA_EXTEND"),
        (0x0000_0040, "NAMED_DATA_TRUNCATION"),
        (0x0000_0100, "FILE_CREATE"),
        (0x0000_0200, "FILE_DELETE"),
        (0x0000_0400, "EA_CHANGE"),
        (0x0000_0800, "SECURITY_CHANGE"),
        (0x0000_1000, "RENAME_OLD_NAME"),
        (0x0000_2000, "RENAME_NEW_NAME"),
        (0x0000_4000, "INDEXABLE_CHANGE"),
        (0x0000_8000, "BASIC_INFO_CHANGE"),
        (0x0001_0000, "HARD_LINK_CHANGE"),
        (0x0002_0000, "COMPRESSION_CHANGE"),
        (0x0004_0000, "ENCRYPTION_CHANGE"),
        (0x0008_0000, "OBJECT_ID_CHANGE"),
        (0x0010_0000, "REPARSE_POINT_CHANGE"),
        (0x0020_0000, "STREAM_CHANGE"),
        (0x0040_0000, "TRANSACTED_CHANGE"),
        (0x0080_0000, "INTEGRITY_CHANGE"),
        (0x0100_0000, "DESIRED_STORAGE_CLASS_CHANGE"),
        (0x4000_0000, "0x40000000"),
        (0x8000_0000, "CLOSE"),
    ];
    let parts: Vec<&str> = NAMES.iter().filter(|(bit, _)| reason & bit != 0).map(|(_, n)| *n).collect();
    if parts.is_empty() {
        format!("0x{:08X}", reason)
    } else {
        parts.join("+")
    }
}

/// A folder of the volume as its `$MFT` record has it: the path, the sequence number of the
/// record (it goes up each time the record is given to another file) and whether the record
/// is in use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dir {
    pub path: String,
    pub sequence: u16,
    pub allocated: bool,
}

/// The folders of a volume by `$MFT` record number.
pub type Dirs = HashMap<u64, Dir>;

/// The `$MFT` record of the root folder: it is never given to another file.
const ROOT_RECORD: u64 = 5;

/// The folder a journal record lay in. A parent reference is a record number and the
/// sequence number that record had then; the record may have been freed and given to another
/// folder since, and the number alone would name that other folder. So the folder is the
/// journal's parent only when the sequence is the same, or one more on a record that is free
/// (freeing a record raises its sequence: the folder was deleted after the journal entry).
/// `Err` with the sequence the record has now when it has been reused.
fn dir_of<'a>(dirs: &'a Dirs, rec: &UsnRecord) -> Result<Option<&'a Dir>, u16> {
    let Some(dir) = dirs.get(&rec.parent) else { return Ok(None) };
    if rec.parent == ROOT_RECORD || dir.sequence == rec.parent_sequence || (!dir.allocated && dir.sequence == rec.parent_sequence.wrapping_add(1)) {
        Ok(Some(dir))
    } else {
        Err(dir.sequence)
    }
}

/// One decoded V2/V3 record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsnRecord {
    pub entry: u64,
    pub sequence: u16,
    pub parent: u64,
    /// The sequence number of the parent's `$MFT` record when the journal entry was written.
    pub parent_sequence: u16,
    pub filetime: u64,
    pub reason: u32,
    pub attributes: u32,
    pub name: String,
    pub length: usize,
}

fn u16_at(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
fn u64_at(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

/// Parses the record at the start of `buf`. `None` when it is not a plausible V2/V3 record.
pub fn parse_record(buf: &[u8]) -> Option<UsnRecord> {
    if buf.len() < USN_COMMON_HEADER {
        return None;
    }
    let length = u32_at(buf, 0) as usize;
    if !(USN_V2_FIXED..=USN_MAX_RECORD).contains(&length) || !length.is_multiple_of(8) || length > buf.len() {
        return None;
    }
    let major = u16_at(buf, 4);
    let (fixed, refs_wide) = match major {
        2 => (USN_V2_FIXED, false),
        3 => (USN_V3_FIXED, true),
        _ => return None,
    };
    if length < fixed {
        return None;
    }
    let (entry_ref, parent_ref, rest) = if refs_wide {
        (u64_at(buf, 8), u64_at(buf, 24), 40)
    } else {
        (u64_at(buf, 8), u64_at(buf, 16), 24)
    };
    // rest: usn(8) time(8) reason(4) source(4) security(4) attrs(4) name_len(2) name_off(2)
    let filetime = u64_at(buf, rest + 8);
    let reason = u32_at(buf, rest + 16);
    let attributes = u32_at(buf, rest + 28);
    let name_len = u16_at(buf, rest + 32) as usize;
    let name_off = u16_at(buf, rest + 34) as usize;
    let mut name = String::new();
    if name_len > 0 && name_off >= fixed && name_off + name_len <= length {
        let units: Vec<u16> = buf[name_off..name_off + name_len].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        name = String::from_utf16_lossy(&units);
    }
    Some(UsnRecord {
        entry: entry_ref & 0x0000_FFFF_FFFF_FFFF,
        sequence: (entry_ref >> 48) as u16,
        parent: parent_ref & 0x0000_FFFF_FFFF_FFFF,
        parent_sequence: (parent_ref >> 48) as u16,
        filetime,
        reason,
        attributes,
        name,
        length,
    })
}

/// Executable name a Prefetch file was made for: `CMD.EXE-D269B812.pf` -> `CMD.EXE`.
pub fn prefetch_executable(pf_name: &str) -> String {
    let stem = pf_name.rsplit_once('.').map(|(s, _)| s).unwrap_or(pf_name);
    match stem.rsplit_once('-') {
        Some((exe, hash)) if hash.len() == 8 && hash.chars().all(|c| c.is_ascii_hexdigit()) => exe.to_string(),
        _ => stem.to_string(),
    }
}

/// Classifies a record; `None` when it is not execution evidence.
/// Returns `(artifact kind, description)`.
pub fn classify(rec: &UsnRecord, path_known: bool, path_lower: &str) -> Option<(&'static str, String)> {
    let name_lower = rec.name.to_ascii_lowercase();
    let ext = extension(&name_lower);
    let r = rec.reason;
    let closed = r & CLOSE != 0;
    let is_dir = rec.attributes & 0x10 != 0;
    if is_dir || rec.name.is_empty() {
        return None;
    }
    // a Prefetch file is named `PROGRAM-XXXXXXXX.pf`: any other `.pf` (a font, a profile, a
    // note) says nothing about a program having run
    let pf_shape = name_lower.strip_suffix(".pf").and_then(|s| s.rsplit_once('-')).is_some_and(|(exe, hash)| !exe.is_empty() && hash.len() == 8 && hash.chars().all(|c| c.is_ascii_hexdigit()));
    if ext == "pf" {
        if !pf_shape || (path_known && !path_lower.contains("prefetch")) {
            return None;
        }
        let exe = prefetch_executable(&rec.name);
        if r & FILE_DELETE != 0 {
            return Some(("deleted", format!("Prefetch file deleted: {} ({})", rec.name, exe)));
        }
        if !closed {
            return None;
        }
        if r & FILE_CREATE != 0 {
            return Some(("prefetch_created", format!("First run recorded by Prefetch: {} ({})", exe, rec.name)));
        }
        if r & (DATA_EXTEND | DATA_OVERWRITE | DATA_TRUNCATION) != 0 {
            return Some(("prefetch_updated", format!("Program run (Prefetch file rewritten): {} ({})", exe, rec.name)));
        }
        return None;
    }
    if is_evidence_file(&name_lower) {
        if ext == "evtx" && r & DATA_TRUNCATION != 0 && closed {
            return Some(("log_cleared", format!("Event log truncated: {}", rec.name)));
        }
        if r & FILE_DELETE != 0 {
            return Some(("deleted", format!("Forensic file deleted: {}", rec.name)));
        }
        if name_lower == "consolehost_history.txt" && r & DATA_TRUNCATION != 0 && closed {
            return Some(("log_cleared", "PowerShell history truncated".to_string()));
        }
        return None;
    }
    if !EXEC_EXTENSIONS.contains(&ext.as_str()) {
        return None;
    }
    // Without a path only the strong signals are kept: libraries and drivers churn with updates.
    if super::is_package_noise(path_lower) {
        return None;
    }
    if path_known {
        if is_system_path(path_lower) {
            return None;
        }
    } else if matches!(ext.as_str(), "dll" | "sys" | "ocx" | "cpl" | "msi" | "msp" | "py" | "pyw") {
        return None;
    }
    if r & FILE_DELETE != 0 {
        return Some(("file_delete", format!("Executable deleted: {}", rec.name)));
    }
    if !closed {
        return None;
    }
    if r & FILE_CREATE != 0 {
        return Some(("file_create", format!("Executable written: {}", rec.name)));
    }
    if r & RENAME_NEW_NAME != 0 {
        return Some(("renamed", format!("Executable renamed to: {}", rec.name)));
    }
    if r & (DATA_EXTEND | DATA_OVERWRITE | DATA_TRUNCATION) != 0 {
        return Some(("file_modified", format!("Executable modified: {}", rec.name)));
    }
    None
}

pub struct UsnResult {
    pub events: Vec<Event>,
    pub records: usize,
    pub prefetch_rows: usize,
}

/// Reads journal records as they come, a piece of the journal at a time.
struct Scanner<'a> {
    computer: &'a str,
    dirs: &'a Dirs,
    out: UsnResult,
}

/// A block of zeros, to step over the holes of a journal a block at a time.
static ZEROS: [u8; 4096] = [0u8; 4096];

impl Scanner<'_> {
    /// Reads the records of `data`, which starts on a record boundary. Gives how many bytes
    /// were read: all of them when `last`, otherwise up to a record the piece cuts short,
    /// which the caller gives again with what follows.
    fn feed(&mut self, data: &[u8], last: bool) -> usize {
        let mut pos = 0usize;
        while pos + USN_COMMON_HEADER <= data.len() {
            // zero padding: records are 8-byte aligned, holes are long: by blocks, then by words
            if u32_at(data, pos) == 0 {
                let mut p = pos + 8;
                while p + ZEROS.len() <= data.len() && data[p..p + ZEROS.len()] == ZEROS {
                    p += ZEROS.len();
                }
                while p + 8 <= data.len() && u64_at(data, p) == 0 {
                    p += 8;
                }
                pos = p;
                continue;
            }
            let Some(rec) = parse_record(&data[pos..]) else {
                // a record that says it goes past the end of this piece: wait for the rest
                let length = u32_at(data, pos) as usize;
                if !last && (USN_V2_FIXED..=USN_MAX_RECORD).contains(&length) && length.is_multiple_of(8) && length > data.len() - pos {
                    return pos;
                }
                pos += 8;
                continue;
            };
            pos += rec.length;
            self.record(&rec);
        }
        if last {
            data.len()
        } else {
            pos.min(data.len())
        }
    }

    fn record(&mut self, rec: &UsnRecord) {
        self.out.records += 1;
        let Some(ts) = filetime_to_iso(rec.filetime) else { return };
        let dir = dir_of(self.dirs, rec);
        let path_known = matches!(dir, Ok(Some(_)));
        let full = match dir {
            Ok(Some(d)) if d.path.is_empty() => format!("C:\\{}", rec.name),
            Ok(Some(d)) => format!("C:\\{}\\{}", d.path, rec.name),
            _ => format!("C:\\[UNKNOWN]\\{}", rec.name),
        };
        let path_lower = full.trim_start_matches("C:\\").to_ascii_lowercase();
        let Some((kind, description)) = classify(rec, path_known, &path_lower) else { return };
        if kind.starts_with("prefetch") {
            self.out.prefetch_rows += 1;
        }
        let exe_for_pf = if kind.starts_with("prefetch") { Some(prefetch_executable(&rec.name)) } else { None };
        let mut said = format!("{} | USN {} | MFT #{} | {}", description, decode_reason(rec.reason), rec.entry, full);
        match dir {
            Err(now) => said.push_str(&format!("{UNKNOWN_PARENT}{} had sequence {} then and has {} now, the record was given to another folder since", rec.parent, rec.parent_sequence, now)),
            Ok(None) => said.push_str(&format!("{UNKNOWN_PARENT}{} could not be resolved", rec.parent)),
            Ok(Some(_)) => {}
        }
        self.out.events.push(Event {
            source_file: String::new(),
            timestamp: ts,
            computer: self.computer.to_string(),
            artifact: format!("ntfs:usn:{}", kind),
            event_id: 0,
            pid: 0,
            subject_username: String::new(),
            target_username: String::new(),
            processname: exe_for_pf.unwrap_or_else(|| full.clone()),
            commandline: Some(said),
            parentprocessname: String::new(),
            meta: None,
        });
    }
}

/// Parses a journal buffer. `dirs` maps directory record numbers to volume-relative paths
/// (from the `$MFT` of the same volume) so historical names get their folder back.
pub fn parse_buffer(data: &[u8], _source: &str, computer: &str, dirs: &Dirs) -> UsnResult {
    let mut scanner = Scanner { computer, dirs, out: UsnResult { events: Vec::new(), records: 0, prefetch_rows: 0 } };
    scanner.feed(data, true);
    scanner.out
}

/// Reads a journal copy of any size, `piece` bytes at a time: a journal is sparse, and a
/// copy that kept its holes is as long as every change the volume ever saw (tens of
/// gigabytes), far past what fits in memory or in 32 bits. Only the rows are kept.
fn parse_stream(mut journal: impl std::io::Read, piece: usize, computer: &str, dirs: &Dirs) -> std::io::Result<UsnResult> {
    let mut scanner = Scanner { computer, dirs, out: UsnResult { events: Vec::new(), records: 0, prefetch_rows: 0 } };
    let piece = piece.max(2 * USN_MAX_RECORD);
    let mut buf = vec![0u8; piece];
    let mut held = 0usize;
    loop {
        let mut filled = held;
        while filled < buf.len() {
            match journal.read(&mut buf[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        let last = filled < buf.len();
        let read = scanner.feed(&buf[..filled], last);
        if last {
            return Ok(scanner.out);
        }
        // what a record cut by the end of the piece left: at the front, with what follows
        buf.copy_within(read..filled, 0);
        held = filled - read;
    }
}

/// Bytes of the journal read at a time.
const PIECE: usize = 8 << 20;

pub fn parse_usn_file(path: &Path, computer: &str, dirs: &Dirs) -> Result<UsnResult, String> {
    let journal = std::fs::File::open(path).map_err(|e| e.to_string())?;
    parse_stream(journal, PIECE, computer, dirs).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(entry: u64, parent: u64, filetime: u64, reason: u32, attrs: u32, name: &str) -> Vec<u8> {
        let name_bytes: Vec<u8> = name.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        let mut len = USN_V2_FIXED + name_bytes.len();
        len = (len + 7) & !7;
        let mut b = vec![0u8; len];
        b[0..4].copy_from_slice(&(len as u32).to_le_bytes());
        b[4..6].copy_from_slice(&2u16.to_le_bytes());
        b[8..16].copy_from_slice(&(entry | (7u64 << 48)).to_le_bytes());
        b[16..24].copy_from_slice(&(parent | (1u64 << 48)).to_le_bytes());
        b[32..40].copy_from_slice(&filetime.to_le_bytes());
        b[40..44].copy_from_slice(&reason.to_le_bytes());
        b[52..56].copy_from_slice(&attrs.to_le_bytes());
        b[56..58].copy_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        b[58..60].copy_from_slice(&(USN_V2_FIXED as u16).to_le_bytes());
        b[60..60 + name_bytes.len()].copy_from_slice(&name_bytes);
        b
    }

    /// A folder in use whose record has this sequence number.
    fn dir(path: &str, sequence: u16) -> Dir {
        Dir { path: path.to_string(), sequence, allocated: true }
    }

    #[test]
    fn unresolved_usn_folders_are_not_evidence_of_a_misplaced_executable() {
        let data = record(101, 60, 133_552_399_310_000_000, FILE_CREATE | CLOSE, 0x20, "svchost.exe");
        for (dirs, known) in [(Dirs::new(), false), (Dirs::from([(60, dir("Temp", 4))]), false), (Dirs::from([(60, dir("[UNKNOWN]", 1))]), true)] {
            let events = parse_buffer(&data, "$J", "H", &dirs).events;
            assert_eq!(events[0].processname, r"C:\[UNKNOWN]\svchost.exe");
            let result = crate::hunt::run(&events, None, None);
            assert_eq!(result.iter().any(|f| f.rule_id == "NAM-SYSTEM-PATH"), known);
        }
    }

    /// A journal entry names its folder by record number and sequence. When the record has
    /// been given to another folder since, the number alone names the wrong folder.
    #[test]
    fn a_parent_record_given_to_another_folder_is_not_the_parent() {
        let ft = 133_552_399_310_000_000u64;
        // `record` writes the parent with sequence 1
        let data = record(101, 60, ft, FILE_CREATE | CLOSE, 0x20, "evil.exe");
        let rows = |d: Dir| {
            let mut dirs = HashMap::new();
            dirs.insert(60u64, d);
            parse_buffer(&data, "$J", "H", &dirs).events
        };
        // the same folder still: its path
        assert_eq!(rows(dir("Users\\bob\\Downloads", 1))[0].processname, "C:\\Users\\bob\\Downloads\\evil.exe");
        // the folder was deleted after the entry: its record is free and one sequence up
        assert_eq!(rows(Dir { path: "Users\\bob\\Downloads".to_string(), sequence: 2, allocated: false })[0].processname, "C:\\Users\\bob\\Downloads\\evil.exe");
        // record 60 is another folder now (sequence 4): the file was never in it
        for reused in [dir("Windows\\System32", 4), dir("Windows\\System32", 2), Dir { path: "Windows\\System32".to_string(), sequence: 5, allocated: false }] {
            let events = rows(reused.clone());
            assert_eq!(events.len(), 1, "{:?}", reused);
            assert_eq!(events[0].processname, "C:\\[UNKNOWN]\\evil.exe", "{:?}", reused);
            let said = events[0].commandline.as_deref().unwrap();
            assert!(!said.contains("System32") && said.contains(&format!("parent MFT #60 had sequence 1 then and has {} now", reused.sequence)), "{}", said);
        }
        // a system file of a reused folder is not hidden as if it were under System32, and a
        // Prefetch name under a folder that is no longer Prefetch is not a run
        let mut dirs = HashMap::new();
        dirs.insert(50u64, dir("Windows\\Prefetch", 9));
        let pf = record(100, 50, ft, DATA_EXTEND | CLOSE, 0x20, "CMD.EXE-D269B812.pf");
        assert_eq!(parse_buffer(&pf, "$J", "H", &dirs).prefetch_rows, parse_buffer(&pf, "$J", "H", &HashMap::new()).prefetch_rows);
        // the root is the root whatever sequence is written
        dirs.insert(5u64, dir("", 0));
        assert_eq!(parse_buffer(&record(7, 5, ft, FILE_CREATE | CLOSE, 0x20, "a.exe"), "$J", "H", &dirs).events[0].processname, "C:\\a.exe");
    }

    /// A journal read a piece at a time gives what it gives read whole, wherever the pieces
    /// cut a record or a hole.
    #[test]
    fn a_journal_read_in_pieces_gives_the_same_rows() {
        let ft = 133_552_399_310_000_000u64;
        let mut data = vec![0u8; 3 * 4096 + 64];
        for i in 0..400u64 {
            data.extend(record(1000 + i, 60, ft + i * 10_000_000, FILE_CREATE | CLOSE, 0x20, &format!("tool{}-{}.exe", i, "x".repeat((i % 37) as usize))));
            if i % 50 == 49 {
                data.extend(vec![0u8; 8 * (i as usize % 700)]);
            }
        }
        let mut dirs = HashMap::new();
        dirs.insert(60u64, dir("Users\\bob", 1));
        let whole = parse_buffer(&data, "$J", "H", &dirs);
        assert_eq!((whole.records, whole.events.len()), (400, 400));
        // pieces of every size near the smallest, so every record is cut somewhere
        for piece in (2 * USN_MAX_RECORD..2 * USN_MAX_RECORD + 256).step_by(8).chain([data.len(), data.len() + 8]) {
            let got = parse_stream(&data[..], piece, "H", &dirs).unwrap();
            assert_eq!((got.records, &got.events), (whole.records, &whole.events), "piece {}", piece);
        }
        // a reader that gives a few bytes at a time
        struct Drip<'a>(&'a [u8]);
        impl std::io::Read for Drip<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let n = buf.len().min(self.0.len()).min(1001);
                buf[..n].copy_from_slice(&self.0[..n]);
                self.0 = &self.0[n..];
                Ok(n)
            }
        }
        assert_eq!(parse_stream(Drip(&data), 2 * USN_MAX_RECORD, "H", &dirs).unwrap().events, whole.events);
    }

    /// A copy of the journal that kept its hole: the first record lies past 4 GiB. It used to
    /// be refused whole (anything over 2 GiB was).
    #[cfg(unix)]
    #[test]
    fn a_journal_copy_longer_than_four_gigabytes_is_read_to_its_end() {
        use std::io::{Seek, SeekFrom, Write};
        let path = std::env::temp_dir().join(format!("caarea_usn_big_{}_$J", std::process::id()));
        let ft = 133_552_399_310_000_000u64;
        let at = (4u64 << 30) + 3 * 65536;
        {
            let mut f = std::fs::File::create(&path).unwrap();
            // a hole: nothing is written before `at`, so the file takes no room on disk
            f.seek(SeekFrom::Start(at)).unwrap();
            f.write_all(&record(100, 50, ft, DATA_EXTEND | CLOSE, 0x20, "CMD.EXE-D269B812.pf")).unwrap();
            f.write_all(&record(101, 60, ft, FILE_CREATE | CLOSE, 0x20, "evil.exe")).unwrap();
        }
        assert!(std::fs::metadata(&path).unwrap().len() > 4 << 30);
        let mut dirs = HashMap::new();
        dirs.insert(50u64, dir("Windows\\Prefetch", 1));
        dirs.insert(60u64, dir("Users\\bob\\Downloads", 1));
        let res = parse_usn_file(&path, "H", &dirs);
        let _ = std::fs::remove_file(&path);
        let res = res.expect("a journal over 2 GiB is read");
        assert_eq!((res.records, res.prefetch_rows), (2, 1));
        assert_eq!(res.events.iter().map(|e| e.processname.as_str()).collect::<Vec<_>>(), ["CMD.EXE", "C:\\Users\\bob\\Downloads\\evil.exe"]);
    }

    #[test]
    fn classifies_prefetch_runs_and_drops() {
        let ft = 133_552_399_310_000_000u64; // 2024-03-18T12:52:11Z
        let mut data = vec![0u8; 64]; // leading hole
        data.extend(record(100, 50, ft, FILE_CREATE | DATA_EXTEND | CLOSE, 0x20, "CMD.EXE-D269B812.pf"));
        data.extend(record(100, 50, ft + 10_000_000, DATA_EXTEND | DATA_OVERWRITE | CLOSE, 0x20, "CMD.EXE-D269B812.pf"));
        data.extend(record(101, 60, ft, FILE_CREATE | CLOSE, 0x20, "evil.exe"));
        data.extend(record(102, 61, ft, FILE_CREATE | CLOSE, 0x20, "kernel32.dll"));
        data.extend(record(103, 62, ft, DATA_TRUNCATION | CLOSE, 0x20, "Security.evtx"));
        data.extend(record(104, 60, ft, FILE_CREATE | CLOSE, 0x20, "readme.txt"));
        // not Prefetch files: a `.pf` outside the folder, and one without the hash
        data.extend(record(105, 60, ft, DATA_EXTEND | CLOSE, 0x20, "TOOL.EXE-0A1B2C3D.pf"));
        data.extend(record(106, 50, ft, DATA_EXTEND | CLOSE, 0x20, "NOTES.pf"));
        let mut dirs = HashMap::new();
        dirs.insert(50u64, dir("Windows\\Prefetch", 1));
        dirs.insert(60u64, dir("Users\\bob\\Downloads", 1));
        dirs.insert(61u64, dir("Windows\\System32", 1));
        let res = parse_buffer(&data, "$J", "H", &dirs);
        assert_eq!(res.records, 8);
        let kinds: Vec<&str> = res.events.iter().map(|e| e.artifact.as_str()).collect();
        assert_eq!(kinds, vec!["ntfs:usn:prefetch_created", "ntfs:usn:prefetch_updated", "ntfs:usn:file_create", "ntfs:usn:log_cleared"]);
        assert_eq!(res.events[0].processname, "CMD.EXE");
        assert_eq!(res.events[0].timestamp, "2024-03-18T12:52:11.000000Z");
        assert_eq!(res.events[2].processname, "C:\\Users\\bob\\Downloads\\evil.exe");
        assert!(res.events[3].commandline.as_deref().unwrap().contains("Event log truncated"));
        assert_eq!(res.prefetch_rows, 2);
        assert_eq!(prefetch_executable("NOTEPAD.EXE-9FB27C0E.pf"), "NOTEPAD.EXE");
        assert_eq!(decode_reason(FILE_CREATE | CLOSE), "FILE_CREATE+CLOSE");
    }

    #[test]
    fn without_mft_only_strong_signals() {
        let ft = 133_552_399_310_000_000u64;
        let mut data = Vec::new();
        data.extend(record(1, 2, ft, FILE_CREATE | CLOSE, 0x20, "x.dll"));
        data.extend(record(1, 2, ft, FILE_CREATE | CLOSE, 0x20, "x.exe"));
        let res = parse_buffer(&data, "$J", "H", &HashMap::new());
        assert_eq!(res.events.len(), 1);
        assert_eq!(res.events[0].processname, "C:\\[UNKNOWN]\\x.exe");
    }
}
