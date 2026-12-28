//! Windows file-based execution artifacts that are neither event logs nor registry hives:
//! Prefetch, PowerShell console history, Windows Error Reporting, Defender support logs,
//! Program Compatibility Assistant logs. What only says that something is set to run (the
//! task definitions of `System32\Tasks`, the WMI repository) is persistence: faramir reads it.

pub mod clr_usage;
pub mod jumplists;
pub mod mplog;
pub mod pca;
pub mod prefetch;
pub mod psreadline;
pub mod recentfilecache;
pub mod srum;
pub mod timeline;
pub mod transcript;
pub mod text;
pub mod wer;
pub mod xpress;

use rayon::prelude::*;
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};

use chrono::Local;

use crate::parsers::evtx::Event;
use crate::parsers::registry;
use crate::utils::is_registry_hive;

fn log_message(silent: bool, message: &str) {
    if !silent {
        let timestamp = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        println!("[CAAREA {}] {}", timestamp, message);
    }
}

/// Host name for a Windows evidence tree: the ComputerName of a SYSTEM hive found under the
/// tree (the first in path order, eight folders down at most), else the computer its event
/// logs name in their newest records (`scope::first_evtx_host`), else the ingestion hint, else
/// "Unknown". What the evidence says wins over the name of the package it came in, as it does
/// for the registry and the Linux families.
pub fn detect_hostname(target: &Path, hint: Option<&str>) -> String {
    let files = crate::utils::walk_tree(target, 8).files;
    for path in &files {
        // (the carver's own note of the host counts as evidence: `scope::HOST_MARKER`)
        if path.file_name().is_some_and(|n| n == crate::parsers::scope::HOST_MARKER) {
            if let Some(c) = crate::parsers::scope::read_host_marker(path) {
                return c;
            }
        }
        if registry::is_system_hive_name(path) && is_registry_hive(&head(path, 4)) {
            if let Some(c) = registry::detect_computer_name(path) {
                return c;
            }
        }
    }
    // no SYSTEM hive: the event logs of the tree carry the name in every record
    if let Some(c) = crate::parsers::scope::first_evtx_host(&files) {
        return c;
    }
    hint.unwrap_or("Unknown").to_string()
}

fn head(path: &Path, n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    let got = std::fs::File::open(path).and_then(|mut f| f.read(&mut buf)).unwrap_or(0);
    buf.truncate(got);
    buf
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Prefetch,
    History,
    Wer,
    MpLog,
    Pca,
    Srum,
    JumpList,
    Lnk,
    Timeline,
    RecentFileCache,
    Transcript,
    ClrUsage,
}

impl Kind {
    fn label(self) -> &'static str {
        match self {
            Kind::Prefetch => "Prefetch",
            Kind::History => "PowerShell history",
            Kind::Wer => "WER reports",
            Kind::MpLog => "Defender logs",
            Kind::Pca => "PCA logs",
            Kind::Srum => "SRUM",
            Kind::JumpList => "Jump Lists",
            Kind::Lnk => "shortcuts",
            Kind::Timeline => "Timeline",
            Kind::RecentFileCache => "RecentFileCache",
            Kind::Transcript => "PowerShell transcripts",
            Kind::ClrUsage => ".NET usage logs",
        }
    }
}

/// The kind a file name alone gives: every rule but the ones that read the file.
fn classify_name(name: &str) -> Option<Kind> {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".pf") {
        return Some(Kind::Prefetch);
    }
    if psreadline::is_history_file(name) {
        return Some(Kind::History);
    }
    if wer::is_report(name) {
        return Some(Kind::Wer);
    }
    if mplog::is_mplog(name) {
        return Some(Kind::MpLog);
    }
    if pca::is_pca_file(name) {
        return Some(Kind::Pca);
    }
    if srum::is_srum(name) {
        return Some(Kind::Srum);
    }
    if jumplists::is_jumplist(name) {
        return Some(Kind::JumpList);
    }
    if jumplists::is_lnk(name) {
        return Some(Kind::Lnk);
    }
    if timeline::is_timeline(name) {
        return Some(Kind::Timeline);
    }
    if recentfilecache::is_recentfilecache(name) {
        return Some(Kind::RecentFileCache);
    }
    if transcript::is_transcript(name) {
        return Some(Kind::Transcript);
    }
    None
}

/// Does this family take the file by its name alone?
pub fn is_named_artifact(name: &str) -> bool {
    classify_name(name).is_some()
}

/// Classifies a file by name, and by the folder it lies in for the usage logs of .NET.
fn classify(path: &Path) -> Option<Kind> {
    let name = path.file_name()?.to_string_lossy().to_string();
    if let Some(kind) = classify_name(&name) {
        return Some(kind);
    }
    // a usage log of .NET is known by the folder it lies in
    if clr_usage::is_usage_log(path) {
        return Some(Kind::ClrUsage);
    }
    None
}

// Read bytes from the physical path, but only infer a user from the part of
// the path inside the evidence. A staging folder can live in any user profile.
fn parse_kind(kind: Kind, path: &Path, evidence_path: &Path, computer: &str, silent: bool) -> Vec<Event> {
    match kind {
        Kind::Prefetch => match prefetch::parse_file(path, computer) {
            Ok(rows) => rows,
            Err(e) => {
                log_message(silent, &format!("  ⚠️ Prefetch {}: {}", path.display(), e));
                Vec::new()
            }
        },
        Kind::History => psreadline::parse_file_in(path, evidence_path, computer),
        Kind::Wer => wer::parse_file_in(path, evidence_path, computer),
        Kind::MpLog => mplog::parse_file(path, computer),
        Kind::Pca => pca::parse_file(path, computer),
        Kind::Srum => match srum::parse_file(path, computer) {
            Ok(res) => {
                if res.problems > 0 {
                    log_message(silent, &format!("  ⚠️ SRUM {}: {} damaged page(s) or value(s) skipped", path.display(), res.problems));
                }
                res.events
            }
            Err(e) => {
                log_message(silent, &format!("  ⚠️ SRUM {}: {}", path.display(), e));
                Vec::new()
            }
        },
        Kind::JumpList => jumplists::parse_jumplist_in(path, evidence_path, computer),
        Kind::Lnk => jumplists::parse_lnk_in(path, evidence_path, computer),
        Kind::Timeline => match timeline::parse_file_in(path, evidence_path, computer) {
            Ok(rows) => rows,
            Err(e) => {
                log_message(silent, &format!("  ⚠️ Timeline {}: {}", path.display(), e));
                Vec::new()
            }
        },
        Kind::RecentFileCache => recentfilecache::parse_file(path, computer),
        Kind::Transcript => transcript::parse_file_in(path, evidence_path, computer),
        Kind::ClrUsage => clr_usage::parse_file_in(path, evidence_path, computer),
    }
}

/// Walks `target` for Windows file artifacts and returns their timeline rows.
pub fn process_windows_target(target: &Path, silent: bool, hint: Option<&str>) -> Vec<Event> {
    process_windows_listing(&crate::parsers::scope::Listing::of(target, hint), silent)
}

/// The artifacts of a folder already walked, by kind, each list in path order.
fn found_in(listing: &crate::parsers::scope::Listing) -> BTreeMap<Kind, Vec<PathBuf>> {
    let mut found: BTreeMap<Kind, Vec<PathBuf>> = BTreeMap::new();
    for path in &listing.files {
        let kind = classify(path).or_else(|| (listing.sniffed(path) == Some(crate::utils::Sniffed::Prefetch)).then_some(Kind::Prefetch));
        if let Some(kind) = kind {
            found.entry(kind).or_default().push(path.clone());
        }
    }
    found
}

/// [`process_windows_target`] on a folder already walked. A Prefetch file is known by its
/// `.pf` name or, under any other name no rule takes, by its first bytes.
pub fn process_windows_listing(listing: &crate::parsers::scope::Listing, silent: bool) -> Vec<Event> {
    let target = listing.root.as_path();
    let found = found_in(listing);
    if found.is_empty() {
        return Vec::new();
    }
    // each file takes the name of the nearest SYSTEM hive above it (`scope`)
    let hosts = listing.windows_hosts();
    // A directory input can itself be the Users folder.
    let base = match target.file_name().and_then(|n| n.to_str()) {
        Some(n) if n.eq_ignore_ascii_case("Users") || n.eq_ignore_ascii_case("Documents and Settings") => target.parent().unwrap_or(target),
        _ => target,
    };
    let mut events = Vec::new();
    let mut summary = Vec::new();
    for (kind, paths) in &found {
        let before = events.len();
        // one file per thread, on what the machine has idle; collected in the order the files
        // were found, so the rows do not depend on the thread count
        let per_file: Vec<Vec<Event>> = crate::threads::on_idle_cores(|| {
            paths
                .par_iter()
                .map(|path| {
                    let relative = path.strip_prefix(base).unwrap_or(Path::new(""));
                    let mut file_events = parse_kind(*kind, path, relative, hosts.of(path), silent);
                    crate::utils::stamp_source_file(&mut file_events, &crate::utils::source_file_name(target, path));
                    file_events
                })
                .collect()
        });
        events.extend(per_file.into_iter().flatten());
        summary.push(format!("{} {} file(s) -> {} rows", paths.len(), kind.label(), events.len() - before));
        if *kind == Kind::Lnk {
            let left_out = paths.iter().filter(|p| !jumplists::is_recent_lnk(p)).count();
            if left_out > 0 {
                summary.push(format!("{} of them left out, {}", left_out, jumplists::NOT_RECENT));
            }
        }
    }
    let by_logs = if hosts.named_by_logs().is_empty() { "" } else { ", named by the event logs" };
    log_message(silent, &format!("🗂️ Windows artifacts [host: {}{}]: {}", hosts.summary(), by_logs, summary.join("; ")));
    events
}

/// The kind of a single file given with `-f`: Prefetch by its first bytes, the rest by name.
fn kind_of_file(path: &Path, header: &[u8]) -> Option<Kind> {
    if prefetch::is_prefetch(header) {
        Some(Kind::Prefetch)
    } else {
        classify(path)
    }
}

/// Would [`process_windows_file`] take this file?
pub fn is_windows_file(path: &Path, header: &[u8]) -> bool {
    kind_of_file(path, header).is_some()
}

/// Parses a single Windows file artifact given with `-f`. `None` when the file is not one.
pub fn process_windows_file(path: &Path, header: &[u8], silent: bool) -> Option<Vec<Event>> {
    let kind = kind_of_file(path, header)?;
    let computer = path.parent().map(|p| detect_hostname(p, None)).unwrap_or_else(|| "Unknown".to_string());
    if kind == Kind::Lnk && !jumplists::is_recent_lnk(path) {
        log_message(silent, &format!("  ⚠️ {}: no row, the shortcut is {}", path.display(), jumplists::NOT_RECENT));
    }
    let mut events = parse_kind(kind, path, Path::new(""), &computer, silent);
    crate::utils::stamp_source_file(&mut events, &crate::utils::source_file_name(path, path));
    Some(events)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::scope::{Listing, HOST_MARKER};

    fn case(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("caarea_win_{}_{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A console history under a profile of `host_dir`: one row, named after the command.
    fn history(host_dir: &Path, command: &str) {
        let dir = host_dir.join("C").join("Users").join("bob").join("AppData").join("Roaming").join("Microsoft").join("Windows").join("PowerShell").join("PSReadLine");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("ConsoleHost_history.txt"), format!("{command}\n")).unwrap();
    }

    #[test]
    fn profile_inference_stops_at_the_evidence_root() {
        let tmp = case("profiles");
        let root = tmp.join("Users/analyst/case/disk/live/partition_0");
        let report = root.join("WER/ReportArchive/app/Report.wer");
        std::fs::create_dir_all(report.parent().unwrap()).unwrap();
        std::fs::write(&report, "EventType=APPCRASH\nAppPath=example.exe\n").unwrap();
        history(&root, "example");
        let rows = process_windows_target(&root, true, None);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows.iter().find(|e| e.artifact == "wer").unwrap().subject_username, "");
        assert_eq!(rows.iter().find(|e| e.artifact != "wer").unwrap().subject_username, "bob");
        assert_eq!(process_windows_target(&root.join("C/Users"), true, None)[0].subject_username, "bob");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn a_loose_report_does_not_identify_the_analyst_as_the_subject() {
        let tmp = case("loose_wer");
        let report = tmp.join("Users/analyst/Downloads/Report.wer");
        std::fs::create_dir_all(report.parent().unwrap()).unwrap();
        std::fs::write(&report, "EventType=APPCRASH\nAppPath=example.exe\n").unwrap();
        let rows = process_windows_file(&report, &[], true).unwrap();
        assert_eq!(rows[0].subject_username, "");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn two_hosts_in_one_folder_keep_their_own_name() {
        let root = case("two_hosts");
        for host in ["WS01", "WS02"] {
            history(&root.join(host), &format!("whoami /{host}"));
            std::fs::write(root.join(host).join(HOST_MARKER), host).unwrap();
        }
        // a third folder with no evidence of its own, and a hint from the package
        history(&root.join("other"), "whoami /other");
        let rows = process_windows_target(&root, true, Some("PACKAGE"));
        let mut seen: Vec<(String, String)> = rows.iter().map(|e| (e.computer.clone(), e.commandline.clone().unwrap_or_default())).collect();
        seen.sort();
        assert_eq!(seen.iter().filter(|(c, cmd)| cmd.ends_with(c.as_str())).count(), 2, "{seen:?}");
        assert!(seen.contains(&("WS01".to_string(), "whoami /WS01".to_string())), "{seen:?}");
        assert!(seen.contains(&("WS02".to_string(), "whoami /WS02".to_string())), "{seen:?}");
        // above both hosts: the first in path order, as a folder of one host would give
        assert!(seen.contains(&("WS01".to_string(), "whoami /other".to_string())), "{seen:?}");
        // the same rows whatever the thread count (the files are parsed in path order)
        assert_eq!(process_windows_target(&root, true, Some("PACKAGE")), rows);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn one_host_in_the_folder_is_every_file_s_host_and_evidence_beats_the_hint() {
        let root = case("one_host");
        history(&root.join("a").join("b"), "whoami /deep");
        history(&root, "whoami /top");
        // no evidence: the hint, then Unknown
        assert!(process_windows_target(&root, true, Some("PACKAGE")).iter().all(|e| e.computer == "PACKAGE"));
        assert!(process_windows_target(&root, true, None).iter().all(|e| e.computer == "Unknown"));
        assert_eq!(detect_hostname(&root, Some("PACKAGE")), "PACKAGE");
        assert_eq!(detect_hostname(&root, None), "Unknown");
        // evidence anywhere in the folder names every file, and wins over the hint
        std::fs::create_dir_all(root.join("Registry")).unwrap();
        std::fs::write(root.join("Registry").join(HOST_MARKER), "SRV01\n").unwrap();
        let rows = process_windows_target(&root, true, Some("PACKAGE"));
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|e| e.computer == "SRV01"), "{:?}", rows.iter().map(|e| &e.computer).collect::<Vec<_>>());
        assert_eq!(detect_hostname(&root, Some("PACKAGE")), "SRV01");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_prefetch_file_under_another_name_is_found_by_its_first_bytes() {
        let root = case("sniff_pf");
        std::fs::write(root.join("CMD.EXE-D269B812.pf"), b"MAM\x04\0\0\0\0").unwrap();
        std::fs::write(root.join("renamed.bin"), b"MAM\x04\0\0\0\0rest").unwrap();
        std::fs::write(root.join("no_extension"), b"\x1e\0\0\0SCCA....").unwrap();
        std::fs::write(root.join("notes.txt"), b"MAMA mia, not a prefetch").unwrap();
        std::fs::write(root.join("short"), b"MAM").unwrap();
        let found = found_in(&Listing::of(&root, None));
        let names: Vec<String> = found[&Kind::Prefetch].iter().map(|p| p.file_name().unwrap().to_string_lossy().to_string()).collect();
        assert_eq!(names, vec!["CMD.EXE-D269B812.pf", "no_extension", "renamed.bin"]);
        assert_eq!(found.len(), 1);
        // with -f the first bytes decide too
        assert!(is_windows_file(&root.join("renamed.bin"), b"MAM\x04\0\0\0\0"));
        assert!(!is_windows_file(&root.join("notes.txt"), b"MAMA mia"));
        let _ = std::fs::remove_dir_all(&root);
    }
}
