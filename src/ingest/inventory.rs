//! What is under a piece of evidence, said before anything is read: the disk images, the
//! triage packages and archives, the loose artifacts and the timelines. The tests are the
//! ones a run makes, the same functions and not copies of them: `is_supported_image` and
//! `is_supported_archive` for what is opened, the triage detection, `is_relevant_artifact`
//! for what an archive gives, [`super::loose_kind`] (the parsers' own tests) for a loose
//! file, and the same listing of folders, links followed once. So what is listed is what
//! will be read. Nothing is unpacked, copied or parsed: a zip has its list of entries
//! read, a file with no image name its first 4 KiB, a file no name tells its first 600 bytes.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use serde_json::{json, Value};

use super::archive::{inspect_triage_entries, is_relevant_artifact, is_supported_archive, read_zip_top_entries, unsupported_container};
use super::image::{is_image_entry_name, is_image_file, is_supported_image};
use super::triage::TriageType;
use super::LooseKind;

/// The look stops here and says so: a share with millions of files is not walked to its end.
pub const MOST_ENTRIES: usize = 2_000_000;
pub const MOST_SECONDS: f64 = 180.0;

/// One thing a run will open.
#[derive(Debug, Clone, PartialEq)]
pub struct Piece {
    /// `disk image`, `live volume`, `package`, `archive`, `empty archive` (a zip none of
    /// whose entries a run would unpack), `folder`, `file`.
    pub kind: &'static str,
    pub path: PathBuf,
    /// What is known of it: `KAPE · host WS07`, `E01`, `Linux tree`.
    pub detail: String,
}

#[derive(Debug, Clone, Default)]
pub struct Found {
    pub pieces: Vec<Piece>,
    /// Loose artifacts, by kind.
    pub evtx: usize,
    pub hives: usize,
    pub prefetch: usize,
    pub ntfs: usize,
    pub other_artifacts: usize,
    /// Archives and compressed files of a kind a run does not open (7z, rar, tar.xz...).
    pub not_opened: usize,
    /// Timelines caarea wrote: they open as they are.
    pub timelines: Vec<PathBuf>,
    /// Links and junctions that lead out of the folder given: a run does not follow them
    /// unless it is told to (`--follow-links`), and neither does the look.
    pub links_outside: usize,
    pub files_seen: usize,
    pub folders_seen: usize,
    /// The look stopped before the end (time, entries, or it was told to).
    pub truncated: bool,
    pub seconds: f64,
}

impl Found {
    pub fn count(&self, kind: &str) -> usize {
        self.pieces.iter().filter(|p| p.kind == kind).count()
    }

    pub fn loose(&self) -> usize {
        self.evtx + self.hives + self.prefetch + self.ntfs + self.other_artifacts
    }

    /// Something a run can read is here.
    pub fn has_evidence(&self) -> bool {
        self.loose() > 0 || self.pieces.iter().any(|p| p.kind != "empty archive" && (p.kind != "folder" || !p.detail.is_empty()))
    }

    /// `2 disk images · 1 package · 214 event logs · 6 hives`
    pub fn line(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        let mut say = |n: usize, one: &str, many: &str| {
            if n > 0 {
                parts.push(format!("{} {}", n, if n == 1 { one } else { many }));
            }
        };
        say(self.count("disk image"), "disk image", "disk images");
        say(self.count("live volume"), "live volume", "live volumes");
        say(self.count("package"), "triage package", "triage packages");
        say(self.count("archive"), "archive", "archives");
        say(self.pieces.iter().filter(|p| p.kind == "folder" && !p.detail.is_empty()).count(), "Linux tree", "Linux trees");
        say(self.evtx, "event log", "event logs");
        say(self.hives, "hive", "hives");
        say(self.prefetch, "Prefetch file", "Prefetch files");
        say(self.ntfs, "NTFS metadata file", "NTFS metadata files");
        say(self.other_artifacts, "other artifact", "other artifacts");
        say(self.timelines.len(), "timeline", "timelines");
        say(self.count("empty archive"), "archive with nothing caarea reads", "archives with nothing caarea reads");
        say(self.not_opened, "archive caarea does not open", "archives caarea does not open");
        if parts.is_empty() {
            "nothing caarea reads".to_string()
        } else {
            parts.join(" · ")
        }
    }

    /// What to say of the links that lead out of the folder, when there are any: a case
    /// folder made of links reads as empty, and this is why.
    pub fn links_line(&self, followed: bool) -> Option<String> {
        let n = self.links_outside;
        let links = if n == 1 { "1 link leads" } else { &format!("{} links lead", n) };
        match (n, followed) {
            (0, _) => None,
            (_, true) => Some(format!("{} out of this folder: the run follows them, the look here does not", links)),
            (_, false) => Some(format!("{} out of this folder and will not be followed. If what they lead to is the evidence, tick \"follow links out of the folder\" in the options", links)),
        }
    }

    pub fn json(&self) -> Value {
        json!({
            "pieces": self.pieces.iter().map(|p| json!({"kind": p.kind, "path": p.path.display().to_string(), "detail": p.detail})).collect::<Vec<_>>(),
            "evtx": self.evtx, "hives": self.hives, "prefetch": self.prefetch, "ntfs": self.ntfs, "other_artifacts": self.other_artifacts, "not_opened": self.not_opened, "links_outside": self.links_outside,
            "timelines": self.timelines.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
            "files_seen": self.files_seen, "folders_seen": self.folders_seen, "truncated": self.truncated, "seconds": self.seconds,
        })
    }
}

/// A CSV whose header is a timeline's.
pub fn is_timeline(path: &Path) -> bool {
    use std::io::Read;
    if !path.extension().is_some_and(|e| e.eq_ignore_ascii_case("csv")) {
        return false;
    }
    let mut head = [0u8; 96];
    let n = std::fs::File::open(path).and_then(|mut f| f.read(&mut head)).unwrap_or(0);
    let text = String::from_utf8_lossy(&head[..n]).replace('"', "");
    let text = text.trim_start_matches('\u{feff}');
    text.starts_with("timestamp,computer,artifact,event_id,")
}

/// An archive as a run will find it: what triage tool made it, the host its name gives,
/// whether a disk image lies inside. A zip has its list of entries judged by the test the
/// unpacking makes of each, so one with nothing a run would unpack is not called evidence;
/// a tar would have to be read to its end for that and is taken as it is.
fn look_at_archive(p: &Path) -> Piece {
    let entries = read_zip_top_entries(p);
    let info = inspect_triage_entries(p, entries.as_deref().unwrap_or(&[]));
    let mut detail: Vec<String> = Vec::new();
    if info.kind != TriageType::Generic {
        detail.push(info.kind.label().to_string());
    }
    if let Some(host) = &info.hostname {
        detail.push(format!("host {}", host));
    }
    let mut kind = if info.kind == TriageType::Generic { "archive" } else { "package" };
    if let Some(names) = &entries {
        let files = || names.iter().filter(|n| !n.ends_with('/') && !n.ends_with('\\'));
        let images = files().filter(|n| is_image_entry_name(n)).count();
        if images > 0 {
            detail.push(format!("{} inside, read as {}", if images == 1 { "a disk image".to_string() } else { format!("{} disk image files", images) }, if images == 1 { "an image" } else { "images" }));
        }
        // a Cortex XDR online package keeps its files in collectors' zips, judged when unpacked
        if info.kind != TriageType::CortexXdrOnline && !files().any(|n| is_relevant_artifact(n)) {
            kind = "empty archive";
            detail.push("nothing caarea reads in it".to_string());
        }
    }
    Piece { kind, path: p.to_path_buf(), detail: detail.join(" · ") }
}

/// `in_tree`: the file is inside a Linux tree, which is one piece already; what the Linux
/// parsers read of it is not counted again.
fn look_at_file(p: &Path, found: &mut Found, in_tree: bool) {
    let name = p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    let lower = name.to_ascii_lowercase();
    if is_supported_image(p) {
        let ext = lower.rsplit_once('.').map(|(_, e)| e.to_ascii_uppercase()).unwrap_or_else(|| "by its content".to_string());
        found.pieces.push(Piece { kind: "disk image", path: p.to_path_buf(), detail: ext });
    } else if is_image_file(p) {
        // a later segment of an image: it belongs to its first one
    } else if is_supported_archive(p) {
        found.pieces.push(look_at_archive(p));
    } else if is_timeline(p) {
        found.timelines.push(p.to_path_buf());
    } else if unsupported_container(p).is_some() && !crate::parsers::linux::is_bzip2_log(p) {
        found.not_opened += 1;
    } else {
        match super::loose_kind(p) {
            Some(LooseKind::Evtx) => found.evtx += 1,
            Some(LooseKind::Hive) => found.hives += 1,
            Some(LooseKind::Prefetch) => found.prefetch += 1,
            Some(LooseKind::Ntfs) => found.ntfs += 1,
            Some(LooseKind::Windows) => found.other_artifacts += 1,
            Some(LooseKind::Linux) if !in_tree => found.other_artifacts += 1,
            Some(LooseKind::Linux) | None => {}
        }
    }
}

/// Looks under `path`, level by level (what is at the top of a case before the depths of a
/// big folder beside it). `tick` is called about four times a second with what was found so
/// far; `stop` ends the look, which then says it was cut short.
pub fn look(path: &Path, stop: &AtomicBool, tick: &mut dyn FnMut(&Found)) -> Found {
    let started = Instant::now();
    let mut found = Found::default();
    // a volume or a disk of this machine (`\\.\C:`): a run reads it as it reads an image
    if super::live::is_live_volume(&path.to_string_lossy()) {
        found.pieces.push(Piece { kind: "live volume", path: path.to_path_buf(), detail: "read from the device".to_string() });
        found.seconds = started.elapsed().as_secs_f64();
        return found;
    }
    if path.is_file() {
        found.files_seen = 1;
        look_at_file(path, &mut found, false);
        if found.pieces.is_empty() && found.timelines.is_empty() && found.loose() == 0 {
            found.pieces.push(Piece { kind: "file", path: path.to_path_buf(), detail: String::new() });
        }
        found.seconds = started.elapsed().as_secs_f64();
        return found;
    }
    // folder, and whether it is inside a Linux tree
    let mut queue: VecDeque<(PathBuf, bool)> = VecDeque::new();
    // the real folders walked: the one given, and where each link followed led
    let mut walked = super::Walked::new(path);
    queue.push_back((path.to_path_buf(), false));
    let mut last_tick = Instant::now();
    let mut top = true;
    while let Some((dir, mut in_tree)) = queue.pop_front() {
        if stop.load(Ordering::Relaxed) || found.files_seen + found.folders_seen > MOST_ENTRIES || started.elapsed().as_secs_f64() > MOST_SECONDS {
            found.truncated = true;
            break;
        }
        found.folders_seen += 1;
        // a Linux tree (a mounted root, a UAC collection) is one piece, read whole. The look
        // goes on inside it: a run opens the archives and the images it holds as any others.
        if !in_tree && (!top || dir.join("etc").is_dir() || dir.join("live_response").is_dir()) {
            let linux = dir.join("live_response").is_dir() || dir.join("[root]").is_dir() || dir.join("uac.log").is_file() || (dir.join("etc").is_dir() && dir.join("var").join("log").is_dir());
            if linux {
                found.pieces.push(Piece { kind: "folder", path: dir.clone(), detail: "Linux tree".to_string() });
                in_tree = true;
            }
        }
        top = false;
        // the files and the folders as a run's discovery lists them: links followed once
        let (files, dirs) = super::list_following(&dir, &mut walked);
        found.links_outside = walked.outside.len();
        queue.extend(dirs.into_iter().map(|d| (d, in_tree)));
        for p in files {
            found.files_seen += 1;
            look_at_file(&p, &mut found, in_tree);
            if last_tick.elapsed().as_millis() >= 250 {
                last_tick = Instant::now();
                found.seconds = started.elapsed().as_secs_f64();
                tick(&found);
                if stop.load(Ordering::Relaxed) {
                    break;
                }
            }
        }
    }
    found.seconds = started.elapsed().as_secs_f64();
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("caarea_inventory_{}_{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn a_folder_is_told_by_what_a_run_will_open() {
        let d = scratch("mixed");
        std::fs::create_dir_all(d.join("WS07/winevt")).unwrap();
        std::fs::write(d.join("WS07/winevt/Security.evtx"), b"ElfFile\0").unwrap();
        std::fs::write(d.join("WS07/winevt/System.evtx"), b"ElfFile\0").unwrap();
        std::fs::write(d.join("WS07/SYSTEM"), b"regf").unwrap();
        std::fs::write(d.join("WS07/CMD.EXE-4A81B364.pf"), b"MAM\x04").unwrap();
        std::fs::write(d.join("disk.E01"), vec![0u8; 16]).unwrap();
        std::fs::write(d.join("disk.E02"), vec![0u8; 16]).unwrap();
        std::fs::write(d.join("old.csv"), "\"timestamp\",\"computer\",\"artifact\",\"event_id\",\"state\"\n").unwrap();
        std::fs::write(d.join("notes.csv"), "a,b,c\n").unwrap();
        std::fs::create_dir_all(d.join("web01/etc")).unwrap();
        std::fs::create_dir_all(d.join("web01/var/log")).unwrap();
        std::fs::write(d.join("web01/var/log/auth.log"), "x").unwrap();
        let stop = AtomicBool::new(false);
        let f = look(&d, &stop, &mut |_| {});
        assert_eq!(f.count("disk image"), 1, "the later segment belongs to the first: {:?}", f.pieces);
        assert_eq!((f.evtx, f.hives, f.prefetch), (2, 1, 1));
        assert_eq!(f.timelines.len(), 1);
        assert!(f.pieces.iter().any(|p| p.kind == "folder" && p.detail == "Linux tree" && p.path.ends_with("web01")));
        assert!(!f.truncated && f.has_evidence());
        assert_eq!(f.line(), "1 disk image · 1 Linux tree · 2 event logs · 1 hive · 1 Prefetch file · 1 timeline");
        assert_eq!(f.json()["evtx"], 2);
        // no link leads out of it: nothing is said of links
        assert_eq!((f.links_outside, f.links_line(false)), (0, None));
        let links = Found { links_outside: 2, ..Found::default() };
        assert!(links.links_line(false).unwrap().starts_with("2 links lead out of this folder and will not be followed"));
        assert!(Found { links_outside: 1, ..Found::default() }.links_line(true).unwrap().starts_with("1 link leads out of this folder: the run follows"));
        let _ = std::fs::remove_dir_all(&d);
    }

    fn zip_of(path: &Path, entries: &[(&str, &[u8])]) {
        use std::io::Write;
        let mut zip = zip::ZipWriter::new(std::fs::File::create(path).unwrap());
        for (name, data) in entries {
            zip.start_file(*name, zip::write::FileOptions::default()).unwrap();
            zip.write_all(data).unwrap();
        }
        zip.finish().unwrap();
    }

    #[test]
    fn the_look_counts_by_the_tests_a_run_makes() {
        let d = scratch("rules");
        std::fs::create_dir_all(d.join("win")).unwrap();
        // a hive is one by its content: a text file named as a hive is not, a hive under
        // another name is
        std::fs::write(d.join("win/default"), "just a text file").unwrap();
        std::fs::write(d.join("win/backup-of-software.bin"), b"regf\0\0\0\0").unwrap();
        std::fs::write(d.join("win/SYSTEM.LOG1"), b"regf\0\0\0\0").unwrap();
        // names an archive's unpacking keeps for context and no parser reads
        std::fs::write(d.join("win/manifest.json"), "{}").unwrap();
        std::fs::write(d.join("win/status.txt"), "ok").unwrap();
        std::fs::write(d.join("win/layout.xml"), "<x/>").unwrap();
        // one the parsers do read
        std::fs::write(d.join("win/ConsoleHost_history.txt"), "whoami").unwrap();
        // a rotated log is a log, not the second segment of an image
        std::fs::create_dir_all(d.join("logs")).unwrap();
        std::fs::write(d.join("logs/messages.002"), "Oct 28 20:19:53 web01 sshd[812]: Accepted").unwrap();
        // archives: one a run opens to find a disk image, one with nothing in it for a run,
        // one of a kind a run does not open
        let mut vhdx = vec![0u8; 4096];
        vhdx[..8].copy_from_slice(b"vhdxfile");
        zip_of(&d.join("WS07_20260406_183000.zip"), &[("_kape.cli", b"x"), ("C/ws07.vhdx", &vhdx)]);
        zip_of(&d.join("holiday.zip"), &[("photos/a.jpg", b"x"), ("photos/b.jpg", b"y")]);
        std::fs::write(d.join("case.7z"), b"7z").unwrap();
        let f = look(&d, &AtomicBool::new(false), &mut |_| {});
        assert_eq!(f.hives, 1, "{:?}", f);
        assert_eq!(f.other_artifacts, 2, "the PowerShell history and the rotated syslog: {:?}", f);
        assert_eq!(f.count("disk image"), 0, "{:?}", f.pieces);
        let package = f.pieces.iter().find(|p| p.kind == "package").expect("the KAPE package");
        assert_eq!(package.detail, "KAPE · host WS07 · a disk image inside, read as an image");
        assert_eq!(f.count("empty archive"), 1);
        assert_eq!(f.not_opened, 1);
        assert_eq!(f.line(), "1 triage package · 1 hive · 2 other artifacts · 1 archive with nothing caarea reads · 1 archive caarea does not open");
        // an archive with nothing for a run, alone, is not evidence
        let alone = scratch("rules_alone");
        zip_of(&alone.join("holiday.zip"), &[("photos/a.jpg", b"x")]);
        let f = look(&alone, &AtomicBool::new(false), &mut |_| {});
        assert!(!f.has_evidence(), "{:?}", f.pieces);
        let _ = std::fs::remove_dir_all(&d);
        let _ = std::fs::remove_dir_all(&alone);
    }

    #[test]
    fn a_linux_tree_is_looked_into_for_what_a_run_opens_inside_it() {
        let d = scratch("tree");
        std::fs::create_dir_all(d.join("web01/etc")).unwrap();
        std::fs::create_dir_all(d.join("web01/var/log")).unwrap();
        std::fs::create_dir_all(d.join("web01/root/collected")).unwrap();
        std::fs::write(d.join("web01/var/log/auth.log"), "x").unwrap();
        zip_of(&d.join("web01/root/collected/WS07_20260406.zip"), &[("_kape.cli", b"x"), ("C/Windows/System32/config/SYSTEM", b"regf")]);
        std::fs::write(d.join("web01/root/collected/disk.E01"), vec![0u8; 16]).unwrap();
        let f = look(&d, &AtomicBool::new(false), &mut |_| {});
        assert_eq!(f.line(), "1 disk image · 1 triage package · 1 Linux tree");
        assert_eq!(f.other_artifacts, 0, "the tree's own logs are the tree");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_live_volume_is_a_piece() {
        let f = look(Path::new("\\\\.\\C:"), &AtomicBool::new(false), &mut |_| {});
        assert_eq!(f.count("live volume"), 1);
        assert!(f.has_evidence());
        assert_eq!(f.line(), "1 live volume");
        let f = look(Path::new("\\\\.\\PhysicalDrive0"), &AtomicBool::new(false), &mut |_| {});
        assert_eq!(f.line(), "1 live volume");
    }

    #[test]
    fn a_look_that_is_stopped_says_so_and_an_empty_folder_has_nothing() {
        let d = scratch("empty");
        std::fs::create_dir_all(d.join("a/b")).unwrap();
        let f = look(&d, &AtomicBool::new(false), &mut |_| {});
        assert!(!f.has_evidence());
        assert_eq!(f.line(), "nothing caarea reads");
        let f = look(&d, &AtomicBool::new(true), &mut |_| {});
        assert!(f.truncated);
        let _ = std::fs::remove_dir_all(&d);
    }
}
