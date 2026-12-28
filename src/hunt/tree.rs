//! Process tree rebuilt from the timeline: which row created which, per host.
//!
//! Sources: Security 4688 (creator PID in `ProcessId`), Sysmon 1 (`ParentProcessId` and the
//! GUID pair, immune to PID reuse), auditd `execve` and `pacct` (`ppid`). Exits come from
//! 4689 and Sysmon 5. A parent is the latest start of the parent PID on the same host that
//! precedes the child; when that start had already exited, the lookup says so instead of
//! guessing, because a dead parent is either PID reuse the logs did not cover or a spoofed
//! parent (T1134.004).
//!
//! Timestamps are the canonical fixed-width UTC strings, so string order is time order.

use crate::parsers::evtx::Event;
use crate::provenance::artifact_base;
use std::collections::{HashMap, HashSet};

/// Rows that mark the start of a process and carry a PID.
pub fn is_process_start(artifact: &str) -> bool {
    matches!(
        artifact_base(artifact),
        "evtx:4688" | "evtx:sysmon:1" | "linux:audit:execve" | "linux:process:pacct"
    )
}

/// Rows that mark the end of a process.
pub fn is_process_exit(artifact: &str) -> bool {
    matches!(artifact_base(artifact), "evtx:4689" | "evtx:sysmon:5")
}

/// Host key: computer names differ in case between channels.
pub fn host_key(e: &Event) -> String {
    e.computer.to_ascii_lowercase()
}

/// A PID can fill a gap in one channel only when the two records do not name
/// different Sysmon processes. Security events do not carry a process GUID.
fn compatible_guid(start: &Event, guid: &str) -> bool {
    let seen = start.meta.as_ref().map_or("", |m| m.guid.as_str());
    guid.is_empty() || seen.is_empty() || seen.eq_ignore_ascii_case(guid)
}

/// Seconds a process may precede its boot marker and still belong to that boot.
pub const BOOT_GRACE_SECONDS: i64 = 120;

/// Rows that mark a boot: Security 4608, Kernel-General 12, and the first `smss.exe`
/// (the one not created by another `smss.exe`) or `wininit.exe` of a Windows boot.
pub fn is_boot_marker(e: &Event) -> bool {
    match artifact_base(&e.artifact) {
        "evtx:4608" | "evtx:12" => true,
        "evtx:4688" | "evtx:sysmon:1" => {
            let name = base_name(&e.processname);
            // wininit.exe starts once a boot, from System32: one run from anywhere else is
            // not a boot. The first smss.exe is the one System starts; a log that does not
            // name the parent (4688 before Windows 10) cannot tell it from the smss.exe of
            // each new session, and every logon would read as a boot.
            let path = e.processname.trim().trim_matches('"').to_ascii_lowercase();
            let ppid = e.meta.as_ref().map(|m| m.ppid).unwrap_or(0);
            (name == "wininit.exe" && (!path.contains('\\') || path.ends_with("\\windows\\system32\\wininit.exe")))
                || (name == "smss.exe" && ppid == 4 && base_name(&e.parentprocessname) != "smss.exe")
        }
        _ => false,
    }
}

/// The canonical timestamp `secs` seconds earlier; the input itself when it does not parse.
pub fn minus_seconds(ts: &str, secs: i64) -> String {
    match chrono::NaiveDateTime::parse_from_str(ts, "%Y-%m-%dT%H:%M:%S%.fZ") {
        Ok(t) => (t - chrono::Duration::seconds(secs)).format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string(),
        Err(_) => ts.to_string(),
    }
}

/// A path without the label a resolved parent carries at its end (` (PID: 12)`, ` (BITS)`).
/// Only a label at the end goes: `C:\Program Files (x86)\...\WINWORD.EXE` has ` (` in the
/// middle of its path and keeps all of it.
pub fn without_label(p: &str) -> &str {
    match p.rfind(" (") {
        Some(at) if p.ends_with(')') && !p[at..].contains(['\\', '/']) => p[..at].trim(),
        _ => p,
    }
}

/// Keep unresolved audit and accounting PPIDs out of named parent comparisons.
pub fn parent_name(path: &str) -> &str {
    let path = path.trim();
    if path.eq_ignore_ascii_case("N/A") || path.get(..4).is_some_and(|s| s.eq_ignore_ascii_case("PID:")) || path.bytes().all(|c| c.is_ascii_digit()) {
        ""
    } else {
        file_name(path)
    }
}

/// File name of a process path as written, without the label a resolved parent carries at its
/// end: `C:\Program Files (x86)\Microsoft Office\WINWORD.EXE` is `WINWORD.EXE`, and
/// `C:\Windows\explorer.exe (PID: 4120)` is `explorer.exe`. Quotes around it go.
pub fn file_name(path: &str) -> &str {
    let p = without_label(path.trim().trim_matches('"'));
    p.rsplit(['\\', '/']).next().unwrap_or(p)
}

/// File name of a process path, lowercased: `C:\Windows\System32\cmd.exe` and
/// `/usr/bin/bash` become `cmd.exe` and `bash`. A resolved parent (`bash (PID: 12)`) and the
/// synthetic labels (`svchost.exe (BITS)`) lose their suffix. Empty for `N/A` and `PID: n`.
pub fn base_name(path: &str) -> String {
    let p = path.trim();
    let p = without_label(p);
    if p.is_empty() || p == "N/A" || p.starts_with("PID: ") {
        return String::new();
    }
    p.rsplit(['\\', '/']).next().unwrap_or(p).to_ascii_lowercase()
}

#[derive(Debug, Clone)]
struct Start {
    ts: String,
    idx: usize,
    end: Option<String>,
}

/// Result of looking up the creator of a row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParentLookup {
    /// Index of the parent's start row.
    Found(usize),
    /// The latest start of the parent PID had already exited at `exit_ts`.
    Exited { parent: usize, exit_ts: String },
    /// No start of that PID precedes the child (log gap, boot before the log, no PID).
    Unknown,
}

#[derive(Debug, Default)]
pub struct ProcessTree {
    /// host -> boot instants in time order: 4608, Kernel-General 12, the first `smss.exe`
    /// and `wininit.exe` of a boot. A PID started before a boot is dead after it.
    boots: HashMap<String, Vec<String>>,
    /// (host, pid) -> starts in time order
    by_pid: HashMap<(String, u32), Vec<Start>>,
    /// (host, sysmon guid) -> start row
    by_guid: HashMap<(String, String), usize>,
    /// start row -> lookup of its creator
    parents: HashMap<usize, ParentLookup>,
    /// start row -> children start rows
    children: HashMap<usize, Vec<usize>>,
}

impl ProcessTree {
    /// Builds the tree. `events` must be sorted by timestamp (the timeline is).
    pub fn build(events: &[Event]) -> Self {
        let mut tree = ProcessTree::default();
        for (i, e) in events.iter().enumerate() {
            if is_boot_marker(e) {
                tree.boots.entry(host_key(e)).or_default().push(e.timestamp.clone());
            }
            if is_process_start(&e.artifact) {
                let host = host_key(e);
                if e.pid > 0 {
                    tree.by_pid
                        .entry((host.clone(), e.pid))
                        .or_default()
                        .push(Start { ts: e.timestamp.clone(), idx: i, end: None });
                }
                if let Some(guid) = e.meta.as_ref().map(|m| m.guid.as_str()).filter(|g| !g.is_empty()) {
                    tree.by_guid.insert((host, guid.to_ascii_lowercase()), i);
                }
            } else if is_process_exit(&e.artifact) {
                let host = host_key(e);
                let guid = e.meta.as_ref().map(|m| m.guid.as_str()).unwrap_or("");
                let target = if !guid.is_empty() {
                    tree.by_guid.get(&(host.clone(), guid.to_ascii_lowercase())).copied()
                } else {
                    None
                };
                if let Some(idx) = target {
                    let pid = events[idx].pid;
                    if let Some(starts) = tree.by_pid.get_mut(&(host, pid)) {
                        if let Some(s) = starts.iter_mut().find(|s| s.idx == idx) {
                            s.end = Some(e.timestamp.clone());
                        }
                    }
                } else if e.pid > 0 {
                    if let Some(starts) = tree.by_pid.get_mut(&(host, e.pid)) {
                        // Latest start at or before the exit that is still open.
                        if let Some(s) = starts.iter_mut().rev().find(|s| s.ts <= e.timestamp && s.end.is_none())
                            .filter(|s| compatible_guid(&events[s.idx], guid)) {
                            s.end = Some(e.timestamp.clone());
                        }
                    }
                }
            }
        }
        for starts in tree.by_pid.values_mut() {
            starts.sort_by(|a, b| a.ts.cmp(&b.ts).then(a.idx.cmp(&b.idx)));
        }
        for (i, e) in events.iter().enumerate() {
            if !is_process_start(&e.artifact) {
                continue;
            }
            let lookup = tree.lookup_parent(events, i);
            if let ParentLookup::Found(p) = lookup {
                tree.children.entry(p).or_default().push(i);
            }
            tree.parents.insert(i, lookup);
        }
        tree
    }

    fn lookup_parent(&self, events: &[Event], idx: usize) -> ParentLookup {
        let e = &events[idx];
        let Some(meta) = e.meta.as_ref() else {
            return ParentLookup::Unknown;
        };
        let host = host_key(e);
        // A GUID disambiguates PID reuse. Its start must still be in the child's
        // past and in the same boot, and an observed exit still matters.
        let exact = if meta.parent_guid.is_empty() {
            None
        } else {
            self.by_guid.get(&(host.clone(), meta.parent_guid.to_ascii_lowercase())).copied()
        };
        let pid = exact.map_or(meta.ppid, |p| events[p].pid);
        if pid == 0 || pid == e.pid {
            return ParentLookup::Unknown;
        }
        let Some(starts) = self.by_pid.get(&(host, pid)) else {
            return ParentLookup::Unknown;
        };
        // Latest start of the parent PID at or before the child (a parent can create a child
        // in the same microsecond, and Sysmon/4688 twins share the instant).
        let pos = starts.partition_point(|s| s.ts <= e.timestamp);
        let candidate = match exact {
            Some(p) => starts[..pos].iter().rev().find(|s| s.idx == p),
            None => starts[..pos].last().filter(|s| compatible_guid(&events[s.idx], &meta.parent_guid)),
        };
        let Some(cand) = candidate else {
            return ParentLookup::Unknown;
        };
        // A boot between the candidate and the child means the PID was handed out again and
        // the logs did not record the exit (Windows 7 without 4689, a log spanning months).
        // The first processes of a boot are created seconds before the marker is written,
        // so a start within two minutes of the marker belongs to the same boot.
        if let Some(boots) = self.boots.get(&host_key(e)) {
            let b = boots.partition_point(|b| b.as_str() <= e.timestamp.as_str());
            if b > 0 && cand.ts < minus_seconds(&boots[b - 1], BOOT_GRACE_SECONDS) {
                return ParentLookup::Unknown;
            }
        }
        match &cand.end {
            Some(end) if end < &e.timestamp => ParentLookup::Exited { parent: cand.idx, exit_ts: end.clone() },
            _ => ParentLookup::Found(cand.idx),
        }
    }

    /// Creator lookup of a start row.
    pub fn parent(&self, idx: usize) -> ParentLookup {
        self.parents.get(&idx).cloned().unwrap_or(ParentLookup::Unknown)
    }

    /// Start rows created by `idx`, in time order.
    pub fn children(&self, idx: usize) -> &[usize] {
        self.children.get(&idx).map(|v| v.as_slice()).unwrap_or(&[])
    }

    /// Ancestors of a start row, nearest first, at most `max_depth`, cycle-safe.
    pub fn ancestors(&self, idx: usize, max_depth: usize) -> Vec<usize> {
        let mut out = Vec::new();
        let mut seen: HashSet<usize> = HashSet::new();
        seen.insert(idx);
        let mut cur = idx;
        while out.len() < max_depth {
            match self.parent(cur) {
                ParentLookup::Found(p) if seen.insert(p) => {
                    out.push(p);
                    cur = p;
                }
                _ => break,
            }
        }
        out
    }

    /// Lineage as names from the oldest known ancestor down to the row itself:
    /// `services.exe > cmd.exe > powershell.exe`. When the oldest ancestor names a parent the
    /// tree could not resolve, that name opens the chain.
    pub fn lineage(&self, events: &[Event], idx: usize) -> String {
        let mut chain: Vec<String> = Vec::new();
        let ancestors = self.ancestors(idx, 8);
        let top = ancestors.last().copied().unwrap_or(idx);
        let top_parent = base_name(&events[top].parentprocessname);
        if !top_parent.is_empty() {
            chain.push(top_parent);
        }
        for &a in ancestors.iter().rev() {
            chain.push(display_name(&events[a].processname));
        }
        chain.push(display_name(&events[idx].processname));
        chain.join(" > ")
    }
}

/// Header of the process table kept with the timeline for the window (`state`, key `procs`).
pub const PROCESS_TABLE_HEADER: &str = "row,parent_row,parent_state,ppid,exit,session";

/// One line of the process table per process start of `events` (the timeline as it is
/// written, in its order): `row` is the row's place in the timeline counted from 0,
/// `parent_row` the row of the process that created it (empty when the logs do not hold
/// it), `parent_state` how sure that is (`found`, `exited`: the creator had already
/// exited, `unknown`), `ppid` the creator PID as logged (0 when the source has none) and
/// `exit` when the process ended, where a 4689 or a Sysmon 5 says so, and `session` the
/// logon session it ran in as the source names it (a Windows logon id, `0x3e7`; the `ses`
/// of auditd), empty where the source has none. The CSV columns carry neither the creator
/// PID nor the session, so the window cannot rebuild the tree or the sessions without this file.
pub fn process_table(events: &[Event]) -> Vec<String> {
    let tree = ProcessTree::build(events);
    let mut exits: HashMap<usize, &str> = HashMap::new();
    for starts in tree.by_pid.values() {
        for s in starts {
            if let Some(end) = s.end.as_deref() {
                exits.insert(s.idx, end);
            }
        }
    }
    let mut out = Vec::new();
    for (i, e) in events.iter().enumerate() {
        if !is_process_start(&e.artifact) {
            continue;
        }
        let (parent, state) = match tree.parent(i) {
            ParentLookup::Found(p) => (p.to_string(), "found"),
            ParentLookup::Exited { parent, .. } => (parent.to_string(), "exited"),
            ParentLookup::Unknown => (String::new(), "unknown"),
        };
        let ppid = e.meta.as_ref().map(|m| m.ppid).unwrap_or(0);
        // (one field of the line: nothing of it but letters and digits)
        let session: String = e.meta.as_ref().map(|m| m.logon_id.trim().to_ascii_lowercase()).unwrap_or_default().chars().filter(|c| c.is_ascii_alphanumeric()).take(32).collect();
        out.push(format!("{},{},{},{},{},{}", i, parent, state, ppid, exits.get(&i).copied().unwrap_or(""), session));
    }
    out
}

/// Writes a process table as a CSV of its own (`--process-tree-output`); returns how many
/// processes it holds.
pub fn export_process_table(lines: &[String], path: &str) -> std::io::Result<usize> {
    use std::io::Write;
    let mut w = std::io::BufWriter::new(std::fs::File::create(path)?);
    writeln!(w, "{}", PROCESS_TABLE_HEADER)?;
    for l in lines {
        writeln!(w, "{}", l)?;
    }
    w.flush()?;
    Ok(lines.len())
}

/// File name as logged (case kept), for display.
fn display_name(path: &str) -> String {
    let p = path.trim();
    let p = without_label(p);
    p.rsplit(['\\', '/']).next().unwrap_or(p).to_string()
}

/// Fills `parentprocessname` where the parser could only give a number (`PID: 2686` from
/// auditd and pacct) or nothing at all (Security 4688 before Windows 10 has no
/// `ParentProcessName`). The resolved name keeps the PID so it can be told from a logged
/// one: `/usr/bin/bash (PID: 2686)`. Returns how many rows were completed.
pub fn resolve_parents(events: &mut [Event]) -> usize {
    let tree = ProcessTree::build(events);
    let mut updates: Vec<(usize, String)> = Vec::new();
    for (i, e) in events.iter().enumerate() {
        if !is_process_start(&e.artifact) {
            continue;
        }
        let current = e.parentprocessname.trim();
        let missing = current.is_empty() || current == "N/A" || current.starts_with("PID: ");
        if !missing {
            continue;
        }
        let ppid = e.meta.as_ref().map(|m| m.ppid).unwrap_or(0);
        if let ParentLookup::Found(p) = tree.parent(i) {
            let name = events[p].processname.trim();
            if !name.is_empty() {
                updates.push((i, format!("{} (PID: {})", name, ppid)));
            }
        }
    }
    let n = updates.len();
    for (i, name) in updates {
        events[i].parentprocessname = name;
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_boot_closes_every_pid() {
        // Windows 7 without 4689: mscorsvw held PID 480 weeks ago, services.exe has it now
        let boot = |ts: &str| {
            let mut b = start(ts, "PC", 0, 0, "Windows is starting up", "System");
            b.artifact = "evtx:4608".to_string();
            b
        };
        let events = vec![
            start("2026-01-01T00:00:00.000000Z", "PC", 480, 300, r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\mscorsvw.exe", ""),
            boot("2026-01-05T08:00:00.000000Z"),
            start("2026-01-05T08:00:30.000000Z", "PC", 900, 480, r"C:\Windows\System32\svchost.exe", ""),
        ];
        let tree = ProcessTree::build(&events);
        assert_eq!(tree.parent(2), ParentLookup::Unknown);
        let mut resolved = events.clone();
        assert_eq!(resolve_parents(&mut resolved), 0);
        assert_eq!(resolved[2].parentprocessname, "");

        // the first processes of a boot precede the marker by seconds: still this boot
        let events = vec![
            start("2026-01-01T00:00:00.000000Z", "PC", 480, 300, r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\mscorsvw.exe", ""),
            start("2026-01-05T07:59:30.000000Z", "PC", 480, 400, r"C:\Windows\System32\services.exe", ""),
            boot("2026-01-05T08:00:00.000000Z"),
            start("2026-01-05T08:00:30.000000Z", "PC", 900, 480, r"C:\Windows\System32\svchost.exe", ""),
        ];
        let tree = ProcessTree::build(&events);
        assert_eq!(tree.parent(3), ParentLookup::Found(1));
        assert_eq!(minus_seconds("2026-01-05T08:00:00.000000Z", 120), "2026-01-05T07:58:00.000000Z");
        assert!(is_boot_marker(&start("2026-01-05T07:59:00.000000Z", "PC", 280, 4, r"C:\Windows\System32\smss.exe", "")));
        // a log that does not name the creator: the smss.exe of a new session is not a boot
        assert!(!is_boot_marker(&start("2026-01-05T09:30:00.000000Z", "PC", 5200, 0, r"C:\Windows\System32\smss.exe", "")));
        // nor is a wininit.exe run from somewhere else
        assert!(!is_boot_marker(&start("2026-01-05T09:31:00.000000Z", "PC", 5300, 900, r"C:\Users\Public\wininit.exe", r"C:\Windows\System32\cmd.exe")));
        assert!(!is_boot_marker(&start("2026-01-05T07:59:01.000000Z", "PC", 300, 4, r"C:\Windows\System32\smss.exe", r"C:\Windows\System32\smss.exe")));
        assert!(is_boot_marker(&start("2026-01-05T07:59:02.000000Z", "PC", 420, 300, r"C:\Windows\System32\wininit.exe", r"C:\Windows\System32\smss.exe")));
    }
    use crate::parsers::evtx::ProcMeta;

    fn start(ts: &str, host: &str, pid: u32, ppid: u32, name: &str, parent: &str) -> Event {
        Event {
            source_file: String::new(),
            timestamp: ts.to_string(),
            computer: host.to_string(),
            artifact: "evtx:4688".to_string(),
            event_id: 4688,
            pid,
            subject_username: "LAB\\bob".to_string(),
            target_username: String::new(),
            processname: name.to_string(),
            commandline: Some(name.to_string()),
            parentprocessname: parent.to_string(),
            meta: Some(Box::new(ProcMeta { ppid, ..Default::default() })),
        }
    }

    fn exit(ts: &str, host: &str, pid: u32, name: &str) -> Event {
        let mut e = start(ts, host, pid, 0, name, "");
        e.artifact = "evtx:4689".to_string();
        e.event_id = 4689;
        e.meta = None;
        e
    }

    #[test]
    fn the_process_table_says_the_parent_the_exit_and_the_session_of_each_start() {
        let mut shell = start("2026-01-01T00:00:00.000000Z", "PC", 100, 4, r"C:\Windows\System32\cmd.exe", "");
        shell.meta.as_mut().unwrap().logon_id = "0x3E7".to_string();
        let mut child = start("2026-01-01T00:00:05.000000Z", "PC", 200, 100, r"C:\Windows\System32\whoami.exe", "");
        // what a log gives is kept to letters and digits: it is one field of a line
        child.meta.as_mut().unwrap().logon_id = " 0x6847B7,\n".to_string();
        let events = vec![shell, child, exit("2026-01-01T00:00:06.000000Z", "PC", 200, r"C:\Windows\System32\whoami.exe"), start("2026-01-01T00:00:09.000000Z", "PC", 300, 0, r"C:\Windows\System32\x.exe", "")];
        assert_eq!(process_table(&events), ["0,,unknown,4,,0x3e7", "1,0,found,100,2026-01-01T00:00:06.000000Z,0x6847b7", "3,,unknown,0,,"]);
        assert!(PROCESS_TABLE_HEADER.ends_with(",session"));
    }

    #[test]
    fn test_base_name_strips_paths_and_suffixes() {
        assert_eq!(base_name(r"C:\Windows\System32\cmd.exe"), "cmd.exe");
        assert_eq!(base_name("/usr/bin/bash (PID: 12)"), "bash");
        assert_eq!(base_name("svchost.exe (BITS)"), "svchost.exe");
        assert_eq!(base_name(r"C:\Program Files (x86)\Microsoft Office\root\Office16\WINWORD.EXE"), "winword.exe");
        // the name as written, for the window: a label at the end goes, a ( in the path stays
        for (path, name) in [
            (r"C:\Program Files (x86)\Microsoft Office\root\Office16\WINWORD.EXE", "WINWORD.EXE"),
            (r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe (PID: 4012)", "msedge.exe"),
            (r"C:\Windows\explorer.exe (PID: 4120)", "explorer.exe"),
            ("svchost.exe (BITS)", "svchost.exe"),
            (r#""C:\Program Files (x86)\Tools\a b.exe""#, "a b.exe"),
            (r"C:\Users\bob\Downloads\setup (1).exe", "setup (1).exe"),
            ("/usr/bin/bash (PID: 12)", "bash"),
            ("/opt/app (x86)/bin/run", "run"),
        ] {
            assert_eq!(file_name(path), name, "{path}");
        }
        assert_eq!(base_name(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe (PID: 4012)"), "msedge.exe");
        assert_eq!(base_name("PID: 2686"), "");
        assert_eq!(base_name("N/A"), "");
        assert_eq!(base_name(""), "");
    }

    #[test]
    fn test_lineage_follows_creator_pids() {
        let events = vec![
            start("2026-01-01T00:00:00.000000Z", "PC", 600, 500, r"C:\Windows\System32\services.exe", r"C:\Windows\System32\wininit.exe"),
            start("2026-01-01T00:00:01.000000Z", "PC", 700, 600, r"C:\Windows\System32\cmd.exe", r"C:\Windows\System32\services.exe"),
            start("2026-01-01T00:00:02.000000Z", "PC", 800, 700, r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", r"C:\Windows\System32\cmd.exe"),
        ];
        let tree = ProcessTree::build(&events);
        assert_eq!(tree.parent(2), ParentLookup::Found(1));
        assert_eq!(tree.parent(1), ParentLookup::Found(0));
        assert_eq!(tree.parent(0), ParentLookup::Unknown);
        assert_eq!(tree.ancestors(2, 8), vec![1, 0]);
        assert_eq!(tree.lineage(&events, 2), "wininit.exe > services.exe > cmd.exe > powershell.exe");
        assert_eq!(tree.children(1), &[2]);
    }

    #[test]
    fn test_pid_reuse_picks_latest_start_and_notices_exited_parent() {
        let events = vec![
            start("2026-01-01T00:00:00.000000Z", "PC", 100, 1, "old.exe", ""),
            exit("2026-01-01T00:00:05.000000Z", "PC", 100, "old.exe"),
            start("2026-01-01T00:00:10.000000Z", "PC", 100, 1, "new.exe", ""),
            start("2026-01-01T00:00:11.000000Z", "PC", 200, 100, "child.exe", "new.exe"),
            exit("2026-01-01T00:00:12.000000Z", "PC", 100, "new.exe"),
            start("2026-01-01T00:00:13.000000Z", "PC", 300, 100, "orphan.exe", "new.exe"),
        ];
        let tree = ProcessTree::build(&events);
        assert_eq!(tree.parent(3), ParentLookup::Found(2), "child of the second life of PID 100");
        assert_eq!(
            tree.parent(5),
            ParentLookup::Exited { parent: 2, exit_ts: "2026-01-01T00:00:12.000000Z".to_string() }
        );
    }

    fn sysmon(ts: &str, pid: u32, ppid: u32, name: &str, guid: &str, parent_guid: &str) -> Event {
        let mut e = start(ts, "PC", pid, ppid, name, "");
        e.artifact = "evtx:sysmon:1".into();
        e.event_id = 1;
        e.meta = Some(Box::new(ProcMeta { ppid, guid: guid.into(), parent_guid: parent_guid.into(), ..Default::default() }));
        e
    }

    #[test]
    fn a_sysmon_parent_must_have_started_by_the_time_of_the_child() {
        let child = sysmon("2026-01-01T00:00:01.000000Z", 200, 100, "child.exe", "", "{A}");
        let later = sysmon("2026-01-01T00:00:02.000000Z", 100, 1, "later.exe", "{A}", "");
        let tree = ProcessTree::build(&[child, later]);
        assert_eq!(tree.parent(0), ParentLookup::Unknown);
    }

    #[test]
    fn a_sysmon_guid_does_not_override_an_observed_exit() {
        let parent = sysmon("2026-01-01T00:00:00.000000Z", 100, 1, "p.exe", "{ABC}", "");
        let mut ended = exit("2026-01-01T00:00:01.000000Z", "PC", 100, "p.exe");
        ended.artifact = "evtx:sysmon:5".into();
        ended.event_id = 5;
        ended.meta = Some(Box::new(ProcMeta { guid: "{ABC}".into(), ..Default::default() }));
        let child = sysmon("2026-01-01T00:00:02.000000Z", 200, 100, "c.exe", "", "{ABC}");
        let events = [parent, ended, child];
        let tree = ProcessTree::build(&events);
        assert_eq!(tree.parent(2), ParentLookup::Exited { parent: 0, exit_ts: events[1].timestamp.clone() });
        assert!(tree.children(0).is_empty());
    }

    #[test]
    fn a_missing_sysmon_start_cannot_close_or_claim_another_guid_with_that_pid() {
        let parent = sysmon("2026-01-01T00:00:00.000000Z", 100, 1, "p.exe", "{AAA}", "");
        let mut ended = exit("2026-01-01T00:00:01.000000Z", "PC", 100, "other.exe");
        ended.artifact = "evtx:sysmon:5".into();
        ended.event_id = 5;
        ended.meta = Some(Box::new(ProcMeta { guid: "{BBB}".into(), ..Default::default() }));
        let unknown = sysmon("2026-01-01T00:00:02.000000Z", 200, 100, "c.exe", "", "{BBB}");
        let known = sysmon("2026-01-01T00:00:03.000000Z", 201, 0, "d.exe", "", "{aaa}");
        let events = [parent, ended, unknown, known];
        let tree = ProcessTree::build(&events);
        assert_eq!(tree.parent(2), ParentLookup::Unknown);
        assert_eq!(tree.parent(3), ParentLookup::Found(0));
    }

    #[test]
    fn test_sysmon_guid_wins_over_pid() {
        let mut parent = start("2026-01-01T00:00:00.000000Z", "PC", 100, 1, "p.exe", "");
        parent.artifact = "evtx:sysmon:1".to_string();
        parent.meta = Some(Box::new(ProcMeta { ppid: 1, guid: "{A}".to_string(), ..Default::default() }));
        let mut imposter = start("2026-01-01T00:00:01.000000Z", "PC", 100, 1, "imposter.exe", "");
        imposter.artifact = "evtx:sysmon:1".to_string();
        imposter.meta = Some(Box::new(ProcMeta { ppid: 1, guid: "{B}".to_string(), ..Default::default() }));
        let mut child = start("2026-01-01T00:00:02.000000Z", "PC", 200, 100, "c.exe", "p.exe");
        child.artifact = "evtx:sysmon:1".to_string();
        child.meta = Some(Box::new(ProcMeta {
            ppid: 100,
            guid: "{C}".to_string(),
            parent_guid: "{A}".to_string(),
            ..Default::default()
        }));
        let events = vec![parent, imposter, child];
        let tree = ProcessTree::build(&events);
        assert_eq!(tree.parent(2), ParentLookup::Found(0));
    }

    #[test]
    fn test_hosts_do_not_mix() {
        let events = vec![
            start("2026-01-01T00:00:00.000000Z", "A", 100, 1, "a.exe", ""),
            start("2026-01-01T00:00:01.000000Z", "B", 200, 100, "b.exe", ""),
        ];
        let tree = ProcessTree::build(&events);
        assert_eq!(tree.parent(1), ParentLookup::Unknown);
    }

    #[test]
    fn test_resolve_parents_fills_pid_labels_only() {
        let mut events = vec![
            start("2026-01-01T00:00:00.000000Z", "lnx", 10, 1, "/usr/bin/bash", "PID: 1"),
            start("2026-01-01T00:00:01.000000Z", "lnx", 11, 10, "/usr/bin/nc", "PID: 10"),
            start("2026-01-01T00:00:02.000000Z", "PC", 50, 10, r"C:\x.exe", r"C:\Windows\explorer.exe"),
        ];
        events[0].artifact = "linux:audit:execve".to_string();
        events[1].artifact = "linux:audit:execve".to_string();
        let n = resolve_parents(&mut events);
        assert_eq!(n, 1);
        assert_eq!(events[1].parentprocessname, "/usr/bin/bash (PID: 10)");
        assert_eq!(events[0].parentprocessname, "PID: 1", "no start for PID 1: left as logged");
        assert_eq!(events[2].parentprocessname, r"C:\Windows\explorer.exe", "logged names are never replaced");
    }
}
