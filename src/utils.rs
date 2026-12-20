use chrono::{DateTime, NaiveDate, NaiveDateTime, SecondsFormat, Utc};
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use crate::parsers::evtx::Event;

/// The files and folders under a root, each list sorted by path.
#[derive(Debug, Default, Clone)]
pub struct Tree {
    pub files: Vec<PathBuf>,
    pub dirs: Vec<PathBuf>,
}

/// Every file under `root`, sorted. See [`walk_tree`] for the rule on links.
pub fn walk_files(root: &Path) -> Vec<PathBuf> {
    walk_tree(root, usize::MAX).files
}

/// Walks `root` down to `max_depth` (the root is depth 0, what it holds depth 1), the one walk
/// every parser family uses. A link to a folder (symlink or junction) is followed once per real
/// folder it leads to: not at all when that folder is inside a tree already walked (the root,
/// or the target of a link followed before), so a link that points back into the tree, at
/// itself or at its own parent neither loops nor lists a file twice. Links are taken in the
/// order of the sorted walk, so the first of two links to one place is the one followed. A
/// link to a file is a file. The result does not depend on the order the OS lists a folder in.
pub fn walk_tree(root: &Path, max_depth: usize) -> Tree {
    walk_tree_as(root, max_depth, crate::ingest::follows_links_outside())
}

/// [`walk_tree`], told whether the links that lead out of the evidence are followed.
fn walk_tree_as(root: &Path, max_depth: usize, outside: bool) -> Tree {
    let mut tree = Tree::default();
    if !root.is_dir() {
        return tree;
    }
    let real = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    // the real paths of the trees walked so far
    let mut walked: Vec<PathBuf> = vec![real(root)];
    // a link is followed only inside the folder given as evidence: in a mounted image an
    // absolute link leads to the analyst's own disk (the rule of `ingest::list_following`)
    let bound = (!outside).then(|| crate::ingest::evidence_root_of(&walked[0]));
    let mut links: VecDeque<(PathBuf, usize)> = VecDeque::new();
    walk_real(root, &walked[0].clone(), 0, max_depth, &walked, bound.as_deref(), &mut links, &mut tree);
    while let Some((link, depth)) = links.pop_front() {
        let target = real(&link);
        if bound.as_ref().is_some_and(|b| !target.starts_with(b)) || walked.iter().any(|w| target.starts_with(w)) {
            continue;
        }
        tree.dirs.push(link.clone());
        walked.push(target.clone());
        walk_real(&link, &target, depth, max_depth, &walked, bound.as_deref(), &mut links, &mut tree);
    }
    tree.files.sort();
    tree.dirs.sort();
    tree
}

/// One real tree of [`walk_tree`]: `dir` as it is named in the walk, `real` as it is on disk,
/// `depth` the depth of `dir`. Folder links are queued, not entered.
#[allow(clippy::too_many_arguments)]
fn walk_real(dir: &Path, real: &Path, depth: usize, max_depth: usize, walked: &[PathBuf], bound: Option<&Path>, links: &mut VecDeque<(PathBuf, usize)>, tree: &mut Tree) {
    if depth >= max_depth {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    let mut entries: Vec<std::fs::DirEntry> = entries.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        let Ok(kind) = entry.file_type() else { continue };
        if kind.is_symlink() {
            // a link that leads nowhere is left out
            match std::fs::metadata(&path) {
                Ok(m) if m.is_dir() => links.push_back((path, depth + 1)),
                Ok(m) if m.is_file() && bound.is_none_or(|b| std::fs::canonicalize(&path).is_ok_and(|t| t.starts_with(b))) => tree.files.push(path),
                _ => {}
            }
        } else if kind.is_dir() {
            let real_child = real.join(entry.file_name());
            // a tree walked before, met again from above it (a link to a parent of the root)
            if walked.contains(&real_child) {
                continue;
            }
            tree.dirs.push(path.clone());
            walk_real(&path, &real_child, depth + 1, max_depth, walked, bound, links, tree);
        } else if kind.is_file() {
            tree.files.push(path);
        }
    }
}

/// What the first bytes of a file say it is, for a file whose name says nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sniffed {
    Evtx,
    Hive,
    Prefetch,
}

/// Names the content by its first 8 bytes: an event log (`ElfFile\0`), a registry hive
/// (`regf`), a Prefetch file (`MAM\x04` compressed, or `SCCA` at offset 4).
pub fn sniff(head: &[u8]) -> Option<Sniffed> {
    if is_evtx(head) {
        Some(Sniffed::Evtx)
    } else if is_registry_hive(head) {
        Some(Sniffed::Hive)
    } else if head.starts_with(b"MAM\x04") || (head.len() >= 8 && &head[4..8] == b"SCCA") {
        Some(Sniffed::Prefetch)
    } else {
        None
    }
}

/// [`sniff`] on a file: one open, 8 bytes read.
pub fn sniff_file(path: &Path) -> Option<Sniffed> {
    use std::io::Read;
    let mut head = [0u8; 8];
    let got = std::fs::File::open(path).and_then(|mut f| f.read(&mut head)).unwrap_or(0);
    sniff(&head[..got])
}

/// What `source_file` says for a file: its path relative to the target it was found under
/// (`export/logs/Security.evtx`, `partition_0_vss_0/Windows/System32/config/SYSTEM`), with
/// forward slashes; the file name alone when the file is the target itself (`-f`).
pub fn source_file_name(target: &Path, path: &Path) -> String {
    let rel = path.strip_prefix(target).ok().filter(|r| !r.as_os_str().is_empty());
    let shown = rel.map(|r| r.to_path_buf()).unwrap_or_else(|| path.file_name().map(std::path::PathBuf::from).unwrap_or_default());
    shown.to_string_lossy().replace(char::from(92), "/")
}

/// The folders and the file name of a path, split on `/` and on `\` whatever system caarea
/// runs on: evidence of a Windows host is read on Linux and macOS too, where the standard
/// library takes `C:\Users\bob\NTUSER.DAT` for one single name. The drive (`C:`) is a part
/// like any other; empty parts are left out.
pub fn path_parts(path: &Path) -> Vec<String> {
    path.to_string_lossy().split(['/', char::from(92)]).filter(|p| !p.is_empty()).map(str::to_string).collect()
}

/// Stamps `source_file` on every event that does not carry one yet. A parser that wants a
/// note after the file name (`:line 3 of 5`) leaves it in the field starting with `:`.
pub fn stamp_source_file(events: &mut [Event], name: &str) {
    for e in events.iter_mut() {
        if e.source_file.is_empty() {
            e.source_file = name.to_string();
        } else if e.source_file.starts_with(':') {
            e.source_file = format!("{}{}", name, e.source_file);
        }
    }
}

/// Canonical timestamp representation used by every parser:
/// `YYYY-MM-DDTHH:MM:SS.ffffffZ` (UTC, microseconds, fixed width).
/// Because the width is fixed, lexicographic order == chronological order,
/// which the sorter, the deduplicator and the TOI filter rely on.
pub fn iso_utc(dt: &DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::Micros, true)
}

/// Converts a Unix epoch (seconds + nanoseconds) into the canonical timestamp.
///
/// `None` outside the years 1601 to 9999: a field of all ones or a counter read in the wrong
/// unit gives a year of five digits, which is written `+30828-…`, is wider than every other
/// timestamp and sorts before all of them.
pub fn epoch_to_iso(secs: i64, nanos: u32) -> Option<String> {
    use chrono::Datelike;
    DateTime::<Utc>::from_timestamp(secs, nanos).filter(|dt| (1601..=9999).contains(&dt.year())).map(|dt| iso_utc(&dt))
}

/// Converts a naive (zone-less) datetime into the canonical timestamp, assuming UTC.
pub fn naive_to_iso(ndt: NaiveDateTime) -> String {
    iso_utc(&DateTime::<Utc>::from_naive_utc_and_offset(ndt, Utc))
}

/// Converts a filesystem `SystemTime` (e.g. a file mtime) into the canonical timestamp.
pub fn systemtime_to_iso(st: SystemTime) -> String {
    let dt: DateTime<Utc> = st.into();
    iso_utc(&dt)
}

/// Parses a flexible textual timestamp: RFC 3339 (`Z` or offset), ISO without zone,
/// `YYYY-MM-DD HH:MM:SS` with a space, or a bare date. Zone-less values are taken as UTC.
pub fn parse_flexible_time(s: &str) -> Option<DateTime<Utc>> {
    let t = s.trim();
    if t.is_empty() {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(t) {
        return Some(dt.with_timezone(&Utc));
    }
    let t2 = t.replacen(' ', "T", 1);
    if let Ok(dt) = DateTime::parse_from_rfc3339(&t2) {
        return Some(dt.with_timezone(&Utc));
    }
    // numeric offsets without a colon (`+0000`), as pacman and dnf write them
    for fmt in ["%Y-%m-%dT%H:%M:%S%.f%z", "%Y-%m-%dT%H:%M:%S%z"] {
        if let Ok(dt) = DateTime::parse_from_str(&t2, fmt) {
            return Some(dt.with_timezone(&Utc));
        }
    }
    let bare = t2.trim_end_matches('Z');
    for fmt in ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M", "%Y-%m-%dT%H"] {
        if let Ok(ndt) = NaiveDateTime::parse_from_str(bare, fmt) {
            return Some(DateTime::<Utc>::from_naive_utc_and_offset(ndt, Utc));
        }
    }
    if let Ok(d) = NaiveDate::parse_from_str(bare, "%Y-%m-%d") {
        let ndt = d.and_hms_opt(0, 0, 0)?;
        return Some(DateTime::<Utc>::from_naive_utc_and_offset(ndt, Utc));
    }
    None
}

/// Normalizes any supported textual timestamp into the canonical representation.
pub fn normalize_iso(s: &str) -> Option<String> {
    parse_flexible_time(s).map(|dt| iso_utc(&dt))
}

/// Parses a user supplied Time-of-Interest bound. A bare date used as an *end* bound
/// is expanded to the last microsecond of that day so `--end-time 2025-01-02` includes the 2nd.
pub fn parse_toi_bound(s: &str, is_end: bool) -> Option<String> {
    let t = s.trim();
    let date_only = NaiveDate::parse_from_str(t, "%Y-%m-%d").is_ok();
    let dt = parse_flexible_time(t)?;
    let dt = if date_only && is_end {
        dt + chrono::Duration::days(1) - chrono::Duration::microseconds(1)
    } else {
        dt
    };
    Some(iso_utc(&dt))
}

/// Converts a 64-bit Windows FILETIME (100-nanosecond intervals since 1601-01-01 UTC)
/// into the canonical timestamp.
pub fn filetime_to_iso(filetime: u64) -> Option<String> {
    if filetime == 0 {
        return None;
    }

    const WINDOWS_TICK_100NS: i64 = 10_000_000;
    const SECS_BETWEEN_1601_AND_1970: i64 = 11_644_473_600;

    let ticks = i64::try_from(filetime).ok()?;
    let secs_since_1601 = ticks / WINDOWS_TICK_100NS;
    let rem_ticks = ticks % WINDOWS_TICK_100NS;

    let unix_secs = secs_since_1601.checked_sub(SECS_BETWEEN_1601_AND_1970)?;
    let nsecs = (rem_ticks.max(0) * 100) as u32;

    epoch_to_iso(unix_secs, nsecs)
}

/// Resolves well-known Windows SIDs to human-readable names.
/// If the SID is not well-known, returns the original SID string.
pub fn resolve_sid(sid: &str) -> String {
    match sid {
        "S-1-5-18" => "NT AUTHORITY\\SYSTEM".to_string(),
        "S-1-5-19" => "NT AUTHORITY\\LOCAL SERVICE".to_string(),
        "S-1-5-20" => "NT AUTHORITY\\NETWORK SERVICE".to_string(),
        "S-1-5-32-544" => "BUILTIN\\Administrators".to_string(),
        "S-1-5-32-545" => "BUILTIN\\Users".to_string(),
        "S-1-5-32-546" => "BUILTIN\\Guests".to_string(),
        "S-1-5-32-547" => "BUILTIN\\Power Users".to_string(),
        "S-1-5-32-548" => "BUILTIN\\Account Operators".to_string(),
        "S-1-5-32-549" => "BUILTIN\\Server Operators".to_string(),
        "S-1-5-32-550" => "BUILTIN\\Print Operators".to_string(),
        "S-1-5-32-551" => "BUILTIN\\Backup Operators".to_string(),
        "S-1-5-32-552" => "BUILTIN\\Replicators".to_string(),
        other => other.to_string(),
    }
}

/// Checks if buffer starts with EVTX file signature ("ElfFile\0")
pub fn is_evtx(buffer: &[u8]) -> bool {
    buffer.len() >= 8 && &buffer[..8] == b"ElfFile\0"
}

/// Checks if buffer starts with Windows Registry Hive signature ("regf")
pub fn is_registry_hive(buffer: &[u8]) -> bool {
    buffer.len() >= 4 && &buffer[..4] == b"regf"
}

/// Escapes double quotes inside CSV cell according to RFC 4180
pub fn escape_csv(val: &str) -> String {
    // a NUL byte (a `%00` decoded from a web request, a string cut short in a log) makes
    // many CSV readers refuse the whole file: it is written as the two characters `\0`
    if val.contains('\0') {
        return val.replace('\0', "\\0").replace('"', "\"\"");
    }
    val.replace('"', "\"\"")
}

/// Filters events by a Time of Interest (TOI) window. Both ends are inclusive and may be
/// given in any format accepted by [`parse_toi_bound`].
pub fn filter_by_toi(events: Vec<Event>, start: Option<&str>, end: Option<&str>) -> Vec<Event> {
    filter_rows_by_toi(events.into_iter().map(|e| (e, ())).collect(), start, end).into_iter().map(|(e, _)| e).collect()
}

/// Same window, on rows that carry something along with the event (its analysis tail).
pub fn filter_rows_by_toi<T>(rows: Vec<(Event, T)>, start: Option<&str>, end: Option<&str>) -> Vec<(Event, T)> {
    if start.is_none() && end.is_none() {
        return rows;
    }
    let start_norm = start.and_then(|s| parse_toi_bound(s, false));
    let end_norm = end.and_then(|e| parse_toi_bound(e, true));

    rows
        .into_iter()
        .filter(|(e, _)| {
            let ts = e.timestamp.as_str();
            if let Some(ref s) = start_norm {
                if ts < s.as_str() {
                    return false;
                }
            }
            if let Some(ref en) = end_norm {
                if ts > en.as_str() {
                    return false;
                }
            }
            true
        })
        .collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_time_outside_the_years_of_four_digits_is_no_time() {
        // a FILETIME of all ones but the sign: the year 30828
        assert_eq!(super::filetime_to_iso(0x7FFF_FFFF_FFFF_FFFF), None);
        // milliseconds read as seconds
        assert_eq!(super::epoch_to_iso(1_700_000_000_000, 0), None);
        assert_eq!(super::epoch_to_iso(-12_000_000_000, 0), None, "before 1601");
        let t = super::epoch_to_iso(1_700_000_000, 0).unwrap();
        assert_eq!((t.as_str(), t.len()), ("2023-11-14T22:13:20.000000Z", 27));
    }

    use super::*;

    #[test]
    fn a_path_is_split_on_both_separators_on_every_system() {
        assert_eq!(path_parts(Path::new(r"C:\Users\bob\NTUSER.DAT")), ["C:", "Users", "bob", "NTUSER.DAT"]);
        assert_eq!(path_parts(Path::new("/evidence/C/Users/bob/NTUSER.DAT")), ["evidence", "C", "Users", "bob", "NTUSER.DAT"]);
        assert_eq!(path_parts(Path::new(r"/stage/img\Users/bob")), ["stage", "img", "Users", "bob"]);
        assert!(path_parts(Path::new("")).is_empty());
    }

    fn ev(ts: &str, proc_name: &str) -> Event {
        Event {
            source_file: String::new(),
            timestamp: ts.to_string(),
            computer: "PC1".to_string(),
            artifact: "evtx:4688".to_string(),
            event_id: 4688,
            pid: 100,
            subject_username: "user".to_string(),
            target_username: "user".to_string(),
            processname: proc_name.to_string(),
            commandline: None,
            parentprocessname: "p.exe".to_string(),
            meta: None,
        }
    }

    /// A link to a folder: a junction on Windows (no privilege needed), a symlink elsewhere.
    fn link_dir(target: &Path, link: &Path) -> bool {
        #[cfg(windows)]
        {
            std::process::Command::new("cmd").args(["/C", "mklink", "/J"]).arg(link).arg(target).output().map(|o| o.status.success()).unwrap_or(false)
        }
        #[cfg(not(windows))]
        {
            std::os::unix::fs::symlink(target, link).is_ok()
        }
    }

    #[test]
    fn the_walk_follows_a_link_once_and_cannot_loop() {
        let base = std::env::temp_dir().join(format!("caarea_walk_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let root = base.join("case");
        let outside = base.join("elsewhere");
        for d in [root.join("b").join("deep"), root.join("a"), outside.join("logs")] {
            std::fs::create_dir_all(d).unwrap();
        }
        for f in [root.join("b").join("deep").join("2.txt"), root.join("a").join("1.txt"), root.join("z.txt"), outside.join("logs").join("x.evtx")] {
            std::fs::write(f, b"x").unwrap();
        }
        let rel = |tree: &Tree| -> Vec<String> { tree.files.iter().map(|f| source_file_name(&root, f)).collect() };

        // no link: every file, sorted, whatever order the OS lists them in
        assert_eq!(rel(&walk_tree(&root, usize::MAX)), vec!["a/1.txt", "b/deep/2.txt", "z.txt"]);
        // depth as WalkDir counts it: the root is 0, what it holds 1
        assert_eq!(rel(&walk_tree(&root, 1)), vec!["z.txt"]);
        assert_eq!(rel(&walk_tree(&root, 2)), vec!["a/1.txt", "z.txt"]);

        // links: one to itself (`AppData\Local\Application Data`), one to its own parent, one
        // above the root, two to the same folder outside
        let made = link_dir(&root.join("a"), &root.join("a").join("self"))
            && link_dir(&root, &root.join("b").join("up"))
            && link_dir(&base, &root.join("b").join("deep").join("above"))
            && link_dir(&outside, &root.join("m_link"))
            && link_dir(&outside, &root.join("n_link"));
        if !made {
            eprintln!("links cannot be made here: the link part of the test is skipped");
            let _ = std::fs::remove_dir_all(&base);
            return;
        }
        // a link that leads out of the folder given is not followed: in a mounted image it
        // leads to the disk of this machine. The loops add nothing
        let tree = walk_tree_as(&root, usize::MAX, false);
        assert_eq!(rel(&tree), vec!["a/1.txt", "b/deep/2.txt", "z.txt"]);
        assert_eq!(walk_files(&root), tree.files);
        // asked to follow them: the folder outside is read once, under the first of its two
        // links; the link above the root gives what is there and not the root again
        let tree = walk_tree_as(&root, usize::MAX, true);
        let files = rel(&tree);
        assert_eq!(files, vec!["a/1.txt", "b/deep/2.txt", "b/deep/above/elsewhere/logs/x.evtx", "z.txt"], "{files:?}");
        // the same answer every time
        assert_eq!(rel(&walk_tree_as(&root, usize::MAX, true)), files);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn the_first_bytes_name_a_file() {
        assert_eq!(sniff(b"ElfFile\0"), Some(Sniffed::Evtx));
        assert_eq!(sniff(b"regf\x01\0\0\0"), Some(Sniffed::Hive));
        assert_eq!(sniff(b"MAM\x04\x10\0\0\0"), Some(Sniffed::Prefetch));
        assert_eq!(sniff(b"\x1e\0\0\0SCCA"), Some(Sniffed::Prefetch));
        assert_eq!(sniff(b"ElfChnk\0"), None);
        assert_eq!(sniff(b"MAM"), None);
        assert_eq!(sniff(b""), None);
    }

    #[test]
    fn test_filetime_to_iso() {
        assert_eq!(filetime_to_iso(0), None);
        // 133500000000000000 FILETIME corresponds to 2024-01-17 21:20:00 UTC
        assert_eq!(filetime_to_iso(133500000000000000).unwrap(), "2024-01-17T21:20:00.000000Z");
    }

    #[test]
    fn test_canonical_format_is_fixed_width_utc() {
        assert_eq!(epoch_to_iso(1710766331, 0).unwrap(), "2024-03-18T12:52:11.000000Z");
        assert_eq!(epoch_to_iso(1710766331, 123_000_000).unwrap(), "2024-03-18T12:52:11.123000Z");
        assert_eq!(normalize_iso("2026-09-24T10:05:00Z").unwrap(), "2026-09-24T10:05:00.000000Z");
        assert_eq!(normalize_iso("2026-09-24T12:05:00+02:00").unwrap(), "2026-09-24T10:05:00.000000Z");
        assert_eq!(normalize_iso("2026-09-24 10:05:00").unwrap(), "2026-09-24T10:05:00.000000Z");
        assert_eq!(normalize_iso("2026-09-24").unwrap(), "2026-09-24T00:00:00.000000Z");
        assert!(normalize_iso("garbage").is_none());
    }

    #[test]
    fn test_toi_bounds() {
        assert_eq!(parse_toi_bound("2025-01-02", false).unwrap(), "2025-01-02T00:00:00.000000Z");
        assert_eq!(parse_toi_bound("2025-01-02", true).unwrap(), "2025-01-02T23:59:59.999999Z");
        assert_eq!(parse_toi_bound("2025-01-02T10:00:00", true).unwrap(), "2025-01-02T10:00:00.000000Z");
    }

    #[test]
    fn test_resolve_sid() {
        assert_eq!(resolve_sid("S-1-5-18"), "NT AUTHORITY\\SYSTEM");
        assert_eq!(resolve_sid("S-1-5-21-12345678-1001"), "S-1-5-21-12345678-1001");
    }

    #[test]
    fn test_signatures() {
        assert!(is_evtx(b"ElfFile\0\x01\x02"));
        assert!(!is_evtx(b"NOTANEVTX"));
        assert!(is_registry_hive(b"regf\x00\x00\x00\x00"));
        assert!(!is_registry_hive(b"test"));
    }

    #[test]
    fn test_escape_csv() {
        assert_eq!(escape_csv("normal text"), "normal text");
        assert_eq!(escape_csv("cmd /c \"echo hello\""), "cmd /c \"\"echo hello\"\"");
    }

    #[test]
    fn test_filter_by_toi() {
        let events = vec![
            ev("2024-01-01T10:00:00.000000Z", "a.exe"),
            ev("2024-01-02T10:00:00.000000Z", "b.exe"),
            ev("2024-01-02T23:30:00.000000Z", "b2.exe"),
            ev("2024-01-03T10:00:00.000000Z", "c.exe"),
        ];

        let filtered = filter_by_toi(events.clone(), Some("2024-01-02 00:00:00"), Some("2024-01-02 23:59:59"));
        assert_eq!(filtered.len(), 2);
        assert_eq!(filtered[0].processname, "b.exe");

        // A bare end date must include the whole day
        let filtered_day = filter_by_toi(events.clone(), Some("2024-01-02"), Some("2024-01-02"));
        assert_eq!(filtered_day.len(), 2);

        let filtered_start = filter_by_toi(events.clone(), Some("2024-01-02"), None);
        assert_eq!(filtered_start.len(), 3);
    }
}
