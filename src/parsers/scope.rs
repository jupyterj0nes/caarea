//! One evidence folder as every parser family sees it: walked once, in sorted order, with
//! the answer to "which host does this file belong to" for a folder that holds more than one
//! (`WS01\...` next to `WS02\...`, two unpacked triage packages).
//!
//! A file takes the host of the nearest evidence above it: the deepest folder on the way up
//! to the root whose tree holds a SYSTEM hive (Windows) names the computer. A tree with no
//! SYSTEM hive is named by its event logs, whose records carry the computer. Evidence inside
//! the tree wins; the name learnt from the package (the hint) is the fallback.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{OnceLock, RwLock};

use rayon::prelude::*;

use crate::utils::{sniff_file, walk_tree, Sniffed};

/// At the root of a tree the carver wrote: the name of the host whose disk the content was
/// carved from, one line. Lines and hives found in raw bytes do not say whose they are; with
/// this the rows read from them carry the same computer as the live ones, and a carved copy
/// of a live row folds into it. It counts as evidence of the host, like a SYSTEM hive or a
/// `hostname` file does.
pub const HOST_MARKER: &str = ".caarea_host";

/// Writes [`HOST_MARKER`] in `dir`. Nothing is written for a host nobody could name.
pub fn write_host_marker(dir: &Path, host: &str) {
    let host = host.trim();
    if !host.is_empty() && host != "Unknown" {
        let _ = std::fs::write(dir.join(HOST_MARKER), host);
    }
}

/// The host a [`HOST_MARKER`] file names.
pub fn read_host_marker(path: &Path) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    let host = text.lines().next()?.trim();
    (!host.is_empty()).then(|| host.to_string())
}

/// Values placed in a tree, looked up from a file by walking up: the first value (in path
/// order) under the deepest folder above the file that holds any. Where a folder holds
/// values of two strengths, the stronger ones are looked at first. The answer is worked out
/// once per folder and kept.
pub struct Nearest<T> {
    root: PathBuf,
    /// where, how weak (0 is the strongest), what
    evidence: Vec<(PathBuf, u8, T)>,
    cache: RwLock<HashMap<PathBuf, Option<usize>>>,
}

impl<T> Nearest<T> {
    /// `evidence`: where each value was found (a file or a folder under `root`) and the value.
    pub fn new(root: &Path, evidence: Vec<(PathBuf, T)>) -> Self {
        Nearest::ranked(root, evidence.into_iter().map(|(p, v)| (p, 0, v)).collect())
    }

    /// [`Nearest::new`] with values of several strengths: the middle of each is how weak it
    /// is, 0 for the strongest.
    pub fn ranked(root: &Path, mut evidence: Vec<(PathBuf, u8, T)>) -> Self {
        evidence.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
        Nearest { root: root.to_path_buf(), evidence, cache: RwLock::new(HashMap::new()) }
    }

    pub fn is_empty(&self) -> bool {
        self.evidence.is_empty()
    }

    pub fn values(&self) -> impl Iterator<Item = &T> {
        self.evidence.iter().map(|(_, _, v)| v)
    }

    /// The value for `file`, `None` when no folder from the file's up to the root holds one.
    pub fn of(&self, file: &Path) -> Option<&T> {
        if self.evidence.is_empty() {
            return None;
        }
        let dir = file.parent()?;
        self.index_for(dir).map(|i| &self.evidence[i].2)
    }

    fn index_for(&self, dir: &Path) -> Option<usize> {
        if let Some(known) = self.cache.read().ok().and_then(|c| c.get(dir).copied()) {
            return known;
        }
        // the strongest under this folder, the first in path order among those
        let here = self.evidence.iter().enumerate().filter(|(_, (p, _, _))| p.starts_with(dir)).min_by_key(|(i, (_, weak, _))| (*weak, *i)).map(|(i, _)| i);
        let found = match here {
            Some(i) => Some(i),
            None if dir == self.root || !dir.starts_with(&self.root) => None,
            None => dir.parent().and_then(|up| self.index_for(up)),
        };
        if let Ok(mut c) = self.cache.write() {
            c.insert(dir.to_path_buf(), found);
        }
        found
    }
}

/// The computer names of a tree: one per SYSTEM hive, one per folder of event logs where no
/// hive is nearer, and what to call a file neither is above.
pub struct Hosts {
    nearest: Nearest<String>,
    fallback: String,
    /// the names that only event logs gave
    by_logs: Vec<String>,
}

impl Hosts {
    pub fn new(root: &Path, evidence: Vec<(PathBuf, String)>, fallback: &str) -> Self {
        Hosts::with_logs(root, evidence, Vec::new(), fallback)
    }

    /// `evidence`: the names the SYSTEM hives give (and the carver's notes), each where it was
    /// found. `logs`: the name the event logs of a folder give ([`evtx_hosts`]), each at its
    /// folder. A hive is the stronger of the two: in a folder that holds both below it, the
    /// hive names the files. A full name from the logs (`WS01.corp.test`) whose first label is
    /// a name a hive gives is that host, and is written as the hive writes it.
    pub fn with_logs(root: &Path, evidence: Vec<(PathBuf, String)>, logs: Vec<(PathBuf, String)>, fallback: &str) -> Self {
        let mut by_logs: Vec<String> = Vec::new();
        let mut ranked: Vec<(PathBuf, u8, String)> = Vec::new();
        for (place, name) in logs {
            let label = name.split('.').next().unwrap_or(&name);
            let name = match evidence.iter().find(|(_, strong)| strong.eq_ignore_ascii_case(label) || strong.eq_ignore_ascii_case(&name)) {
                Some((_, strong)) => strong.clone(),
                None => {
                    if !by_logs.contains(&name) {
                        by_logs.push(name.clone());
                    }
                    name
                }
            };
            ranked.push((place, 1, name));
        }
        ranked.extend(evidence.into_iter().map(|(place, name)| (place, 0, name)));
        Hosts { nearest: Nearest::ranked(root, ranked), fallback: fallback.to_string(), by_logs }
    }

    /// The names no SYSTEM hive gave: read from the newest records of the event logs.
    pub fn named_by_logs(&self) -> &[String] {
        &self.by_logs
    }

    /// The host of `file`: the nearest evidence above it, else the fallback.
    pub fn of(&self, file: &Path) -> &str {
        self.nearest.of(file).map(|s| s.as_str()).unwrap_or(&self.fallback)
    }

    /// The name evidence gives `file`, `None` when there is none above it.
    pub fn named(&self, file: &Path) -> Option<&str> {
        self.nearest.of(file).map(|s| s.as_str())
    }

    /// The names found, each once, in path order; the fallback when there is none.
    pub fn summary(&self) -> String {
        let mut names: Vec<&str> = Vec::new();
        for n in self.nearest.values() {
            if !names.contains(&n.as_str()) {
                names.push(n);
            }
        }
        if names.is_empty() {
            self.fallback.clone()
        } else {
            names.join(", ")
        }
    }
}

/// An evidence folder walked once (`utils::walk_tree`): the files and folders in sorted
/// order, the host name learnt at ingestion, and what is worked out from them on first use.
pub struct Listing {
    pub root: PathBuf,
    pub files: Vec<PathBuf>,
    pub dirs: Vec<PathBuf>,
    /// Host name learnt from the package the folder came in; used when the tree names none.
    pub hint: Option<String>,
    sniffed: OnceLock<HashMap<PathBuf, Sniffed>>,
    windows_hosts: OnceLock<Hosts>,
}

impl Listing {
    pub fn of(root: &Path, hint: Option<&str>) -> Listing {
        let tree = walk_tree(root, usize::MAX);
        Listing::from_files(root, tree.files, tree.dirs, hint)
    }

    pub fn from_files(root: &Path, files: Vec<PathBuf>, dirs: Vec<PathBuf>, hint: Option<&str>) -> Listing {
        Listing { root: root.to_path_buf(), files, dirs, hint: hint.map(|h| h.to_string()), sniffed: OnceLock::new(), windows_hosts: OnceLock::new() }
    }

    /// What the first 8 bytes say of a file no rule claims by its name: an event log saved as
    /// `Security.evtx.bak`, a hive or a Prefetch file under another name. Every such file is
    /// opened once, on the first call, for all the families.
    pub fn sniffed(&self, path: &Path) -> Option<Sniffed> {
        self.sniffed
            .get_or_init(|| {
                let unnamed: Vec<&PathBuf> = self.files.iter().filter(|f| !name_is_claimed(f)).collect();
                let found: Vec<(PathBuf, Sniffed)> = crate::threads::on_idle_cores(|| unnamed.par_iter().filter_map(|f| sniff_file(f).map(|s| ((*f).clone(), s))).collect());
                found.into_iter().collect()
            })
            .get(path)
            .copied()
    }

    /// The computer names of the tree, from its SYSTEM hives and, where there is none, from
    /// its event logs.
    pub fn windows_hosts(&self) -> &Hosts {
        self.windows_hosts.get_or_init(|| {
            let evidence: Vec<(PathBuf, String)> = self
                .files
                .iter()
                .filter_map(|f| {
                    if f.file_name().is_some_and(|n| n == HOST_MARKER) {
                        read_host_marker(f).map(|name| (f.clone(), name))
                    } else if crate::parsers::registry::is_system_hive_name(f) {
                        crate::parsers::registry::detect_computer_name(f).map(|name| (f.clone(), name))
                    } else {
                        None
                    }
                })
                .collect();
            Hosts::with_logs(&self.root, evidence, evtx_hosts(&self.files), self.hint.as_deref().unwrap_or("Unknown"))
        })
    }

    /// Does the folder hold artifacts of Linux and none of Windows, by the names of its files
    /// alone (nothing is opened)? A journal carved from a disk, a folder of loose Linux logs.
    pub fn holds_linux_alone(&self) -> bool {
        let windows = |path: &PathBuf| {
            let name = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
            path.extension().is_some_and(|e| e.eq_ignore_ascii_case("evtx"))
                // (a hive by its name; `auth.log` is no transaction log of one)
                || crate::parsers::registry::is_standard_hive_name(&name)
                || crate::parsers::windows::is_named_artifact(&name)
                || crate::parsers::ntfs::is_mft_name(&name)
                || crate::parsers::ntfs::is_usn_name(&name)
        };
        self.files.iter().any(|f| crate::parsers::linux::is_linux_artifact(f)) && !self.files.iter().any(windows)
    }
}

/// How many logs of one folder are asked for the name of the host, and how many of their
/// newest records decide it.
const LOGS_ASKED: usize = 3;
const NEWEST_RECORDS: usize = 256;

/// The host each folder of event logs names, in path order: `(folder, computer)`. Only files
/// named `.evtx` are asked, a few per folder, and only their newest records are read
/// ([`evtx_host_of`]).
pub fn evtx_hosts(files: &[PathBuf]) -> Vec<(PathBuf, String)> {
    let folders = evtx_folders(files);
    let named: Vec<Option<(PathBuf, String)>> = crate::threads::on_idle_cores(|| folders.par_iter().map(|(dir, logs)| evtx_host_of(logs).map(|name| (dir.clone(), name))).collect());
    named.into_iter().flatten().collect()
}

/// The first folder of event logs, in path order, that names a host, and the name.
pub fn first_evtx_host(files: &[PathBuf]) -> Option<String> {
    evtx_folders(files).iter().find_map(|(_, logs)| evtx_host_of(logs))
}

/// The `.evtx` files by the folder they sit in, both in path order.
fn evtx_folders(files: &[PathBuf]) -> Vec<(PathBuf, Vec<&PathBuf>)> {
    let mut folders: std::collections::BTreeMap<PathBuf, Vec<&PathBuf>> = std::collections::BTreeMap::new();
    for f in files.iter().filter(|f| f.extension().is_some_and(|e| e.eq_ignore_ascii_case("evtx"))) {
        if let Some(dir) = f.parent() {
            folders.entry(dir.to_path_buf()).or_default().push(f);
        }
    }
    folders.into_iter().map(|(dir, mut logs)| (dir, { logs.sort(); logs })).collect()
}

/// The host the event logs of one folder name: the `Computer` most of their newest records
/// carry. A machine that was renamed, or joined a domain, has its old name in its old records,
/// so only the newest count: the newest chunk of a few logs is read (the ones every Windows
/// writes to all day first, a log of forwarded events last), and of those records the
/// [`NEWEST_RECORDS`] newest vote. Two names with as many votes: the one of the newer record.
fn evtx_host_of(logs: &[&PathBuf]) -> Option<String> {
    let order = |path: &&PathBuf| {
        let name = path.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
        let place = match name.as_str() {
            "system.evtx" => 0,
            "security.evtx" => 1,
            "application.evtx" => 2,
            n if n.starts_with("forwardedevents") => 4,
            _ => 3,
        };
        (place, (*path).clone())
    };
    let mut asked: Vec<&PathBuf> = logs.to_vec();
    asked.sort_by_key(order);
    let mut records: Vec<(i64, String)> = Vec::new();
    let mut gave = 0;
    // a log that is empty or damaged gives nothing: the next one is asked, twice as many at most
    for log in asked.iter().take(LOGS_ASKED * 2) {
        let found = crate::parsers::evtx::newest_computers(log, NEWEST_RECORDS);
        if !found.is_empty() {
            records.extend(found);
            gave += 1;
            if gave == LOGS_ASKED {
                break;
            }
        }
    }
    most_named(records)
}

/// The name most of the newest records carry; `records` are `(time, computer)`.
fn most_named(mut records: Vec<(i64, String)>) -> Option<String> {
    records.retain(|(_, name)| !name.trim().is_empty());
    records.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    records.truncate(NEWEST_RECORDS);
    // per name: its votes and the time of its newest record
    let mut votes: Vec<(String, usize, i64)> = Vec::new();
    for (time, name) in records {
        match votes.iter_mut().find(|(n, _, _)| *n == name) {
            Some(v) => v.1 += 1,
            None => votes.push((name, 1, time)),
        }
    }
    votes.into_iter().max_by(|a, b| a.1.cmp(&b.1).then(a.2.cmp(&b.2)).then_with(|| b.0.cmp(&a.0))).map(|(name, _, _)| name)
}

/// Does a rule of some family take this file by its name alone? Such a file is not sniffed.
fn name_is_claimed(path: &Path) -> bool {
    let Some(name) = path.file_name().map(|n| n.to_string_lossy().to_string()) else { return true };
    name == HOST_MARKER
        || path.extension().is_some_and(|e| e.eq_ignore_ascii_case("evtx"))
        || crate::parsers::registry::is_hive_or_log_name(&name)
        || crate::parsers::windows::is_named_artifact(&name)
        || crate::parsers::ntfs::is_mft_name(&name)
        || crate::parsers::ntfs::is_usn_name(&name)
        || crate::parsers::linux::is_linux_artifact(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_takes_the_nearest_evidence_above_it() {
        let root = Path::new("/case");
        let hosts = Hosts::new(
            root,
            vec![
                (PathBuf::from("/case/WS02/C/Windows/System32/config/SYSTEM"), "WS02".to_string()),
                (PathBuf::from("/case/WS01/C/Windows/System32/config/SYSTEM"), "WS01".to_string()),
            ],
            "HINT",
        );
        assert_eq!(hosts.of(Path::new("/case/WS01/C/Windows/Prefetch/A.pf")), "WS01");
        assert_eq!(hosts.of(Path::new("/case/WS02/C/Users/bob/NTUSER.DAT")), "WS02");
        assert_eq!(hosts.of(Path::new("/case/WS02/C/Windows/System32/config/SOFTWARE")), "WS02");
        // above both: the first in path order, whatever order they were given in
        assert_eq!(hosts.of(Path::new("/case/loose.pf")), "WS01");
        assert_eq!(hosts.summary(), "WS01, WS02");
        // asked twice, the same (the folder's answer is kept)
        assert_eq!(hosts.of(Path::new("/case/WS02/C/Users/bob/NTUSER.DAT")), "WS02");

        // no evidence in the tree: the hint
        let none = Hosts::new(root, Vec::new(), "HINT");
        assert_eq!(none.of(Path::new("/case/a/b.pf")), "HINT");
        assert_eq!(none.named(Path::new("/case/a/b.pf")), None);
        assert_eq!(none.summary(), "HINT");
    }

    #[test]
    fn a_tree_with_no_system_hive_is_named_by_its_event_logs() {
        let root = Path::new("/case");
        let hosts = Hosts::with_logs(
            root,
            vec![(PathBuf::from("/case/DC01/Registry/SYSTEM"), "DEV-DC01".to_string())],
            vec![
                (PathBuf::from("/case/DC01/export/logs"), "DEV-DC01.dev.leoncorp.test".to_string()),
                (PathBuf::from("/case/SRV01/export/logs"), "DEV-SRV01.dev.leoncorp.test".to_string()),
            ],
            "HINT",
        );
        // no hive in the tree of SRV01: its logs name its files, though a hive sits higher up
        assert_eq!(hosts.of(Path::new("/case/SRV01/Tasks/Microsoft/Windows/x")), "DEV-SRV01.dev.leoncorp.test");
        assert_eq!(hosts.of(Path::new("/case/SRV01/Support/MPLog-1.log")), "DEV-SRV01.dev.leoncorp.test");
        assert_eq!(hosts.named(Path::new("/case/SRV01/Amcache.hve")), Some("DEV-SRV01.dev.leoncorp.test"));
        // a hive and logs in the same tree: the hive
        assert_eq!(hosts.of(Path::new("/case/DC01/Tasks/x")), "DEV-DC01");
        // the full name of the logs is the host of the hive: one name, written as the hive writes it
        assert_eq!(hosts.of(Path::new("/case/DC01/export/logs/loose.pf")), "DEV-DC01");
        // above both: the hive, the stronger of the two
        assert_eq!(hosts.of(Path::new("/case/loose.pf")), "DEV-DC01");
        assert_eq!(hosts.summary(), "DEV-DC01, DEV-SRV01.dev.leoncorp.test");
        assert_eq!(hosts.named_by_logs(), ["DEV-SRV01.dev.leoncorp.test".to_string()]);

        // logs alone: they beat the hint, and the first folder in path order names what is above them
        let logs_only = Hosts::with_logs(root, Vec::new(), vec![(PathBuf::from("/case/b/logs"), "WS02".to_string()), (PathBuf::from("/case/a/logs"), "WS01".to_string())], "HINT");
        assert_eq!(logs_only.of(Path::new("/case/b/Tasks/x")), "WS02");
        assert_eq!(logs_only.of(Path::new("/case/x.pf")), "WS01");
        // a name that only looks like the hive's is another host
        let alike = Hosts::with_logs(root, vec![(PathBuf::from("/case/SYSTEM"), "WS1".to_string())], vec![(PathBuf::from("/case/old/logs"), "WS10.corp.test".to_string())], "HINT");
        assert_eq!(alike.of(Path::new("/case/old/logs/x.pf")), "WS10.corp.test");
        assert_eq!(alike.of(Path::new("/case/old/x.pf")), "WS10.corp.test");
        assert_eq!(alike.of(Path::new("/case/x.pf")), "WS1");
    }

    #[test]
    fn the_newest_records_name_the_host_of_a_machine_that_was_renamed() {
        let named = |votes: &[(i64, &str)]| most_named(votes.iter().map(|(t, n)| (*t, n.to_string())).collect());
        // the old name has more records, the new one the newest
        let mut records: Vec<(i64, &str)> = (0..1000).map(|t| (t, "WIN-9NNLCJ81NUL")).collect();
        records.extend((1000..1000 + NEWEST_RECORDS as i64).map(|t| (t, "DEV-SRV01.dev.leoncorp.test")));
        assert_eq!(named(&records).as_deref(), Some("DEV-SRV01.dev.leoncorp.test"));
        // among the newest, most records win, not the very last one (an event forwarded from another host)
        assert_eq!(named(&[(1, "WS01"), (2, "WS01"), (3, "WS01"), (4, "OTHER")]).as_deref(), Some("WS01"));
        // as many each: the one of the newer record; no record, or no name in any: no host
        assert_eq!(named(&[(1, "OLD"), (2, "NEW")]).as_deref(), Some("NEW"));
        assert_eq!(named(&[(2, "NEW"), (1, "OLD")]).as_deref(), Some("NEW"));
        assert_eq!(named(&[]), None);
        assert_eq!(named(&[(1, " ")]), None);
    }

    #[test]
    fn a_folder_of_linux_files_alone_is_not_taken_for_windows() {
        let at = |names: &[&str]| Listing::from_files(Path::new("/t"), names.iter().map(|n| Path::new("/t").join(n)).collect(), Vec::new(), None);
        assert!(at(&["system.journal"]).holds_linux_alone());
        assert!(at(&["var/log/auth.log", "notes.txt"]).holds_linux_alone());
        assert!(!at(&["system.journal", "Security.evtx"]).holds_linux_alone());
        assert!(!at(&["var/log/auth.log", "Registry/SYSTEM"]).holds_linux_alone());
        assert!(!at(&["var/log/auth.log", "Prefetch/CMD.EXE-D269B812.pf"]).holds_linux_alone());
        assert!(!at(&["notes.txt"]).holds_linux_alone());
        assert!(!at(&[]).holds_linux_alone());
    }

    #[test]
    fn one_host_in_the_folder_names_every_file() {
        let root = Path::new("/case");
        let hosts = Hosts::new(root, vec![(PathBuf::from("/case/Registry/SYSTEM"), "DEV-SRV01".to_string())], "HINT");
        for f in ["/case/Prefetch/A.pf", "/case/Registry/SOFTWARE", "/case/x.pf", "/case/a/b/c/d/Report.wer"] {
            assert_eq!(hosts.of(Path::new(f)), "DEV-SRV01", "{f}");
        }
    }
}
