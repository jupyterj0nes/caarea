pub mod archive;
pub mod image;
pub mod inventory;
pub mod linux_image;
pub(crate) mod lvm_meta;
pub mod xfs_image;
pub mod live;
pub mod lznt1;
pub mod triage;
pub mod qcow2;
pub mod vhd;
pub mod vmdk;

use chrono::Local;
use indicatif::{ProgressBar, ProgressStyle};
use std::collections::HashMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use crate::ingest::archive::{inspect_triage_archive, is_supported_archive, unpack_archive_with_images, unsupported_container};
use crate::ingest::image::{image_folder_name, image_folder_name_apart, is_image_file, is_supported_image, unpack_disk_image_as};
use crate::ingest::linux_image::GroupShare;
use crate::provenance::Provenance;

/// Logs a message with Caarea branding and a human-readable timestamp
fn log_message(silent: bool, message: &str) {
    if !silent {
        let timestamp = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        println!("[CAAREA {}] {}", timestamp, message);
    }
}

/// Files said one by one when something is not read, before the rest is only counted.
pub(crate) const MOST_NAMED: usize = 20;

/// The first names of a list, and how many more there are: `a, b, c and 4 more`.
pub(crate) fn first_few(names: &[String]) -> String {
    const SHOWN: usize = 3;
    let mut said = names.iter().take(SHOWN).cloned().collect::<Vec<_>>().join(", ");
    if names.len() > SHOWN {
        said.push_str(&format!(" and {} more", names.len() - SHOWN));
    }
    said
}

/// What a run makes of a file that lies loose in a folder, or is given with `-f`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LooseKind {
    Evtx,
    Hive,
    Prefetch,
    /// An `$MFT` or a `$UsnJrnl:$J` copy.
    Ntfs,
    /// A file artifact of Windows: PowerShell history, WER report, Defender log, PCA log,
    /// SRUM, Jump List, shortcut, Timeline, RecentFileCache, WMI repository, task definition.
    Windows,
    /// A file the Linux parsers read.
    Linux,
}

/// The first bytes of a file, `n` at most: all that is read of one to know what it is.
pub(crate) fn head_of(path: &Path, n: usize) -> Vec<u8> {
    use std::io::Read;
    let mut buf = vec![0u8; n];
    let mut got = 0usize;
    if let Ok(mut f) = fs::File::open(path) {
        while got < n {
            match f.read(&mut buf[got..]) {
                Ok(0) | Err(_) => break,
                Ok(k) => got += k,
            }
        }
    }
    buf.truncate(got);
    buf
}

/// What the parsers would make of a loose file: their own tests, by name first and then by
/// at most 600 bytes of content, nothing parsed. `None` for a file no parser reads. The
/// quick look at a piece of evidence counts by this, and `--carve` takes a file given with
/// `-f` for a blob by this, so both say what a run does.
pub fn loose_kind(path: &Path) -> Option<LooseKind> {
    use crate::parsers::windows as win;
    let name = path.file_name()?.to_string_lossy().to_string();
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".evtx") {
        return Some(LooseKind::Evtx);
    }
    if lower.ends_with(".pf") {
        return Some(LooseKind::Prefetch);
    }
    if crate::parsers::ntfs::is_mft_name(&name) || crate::parsers::ntfs::is_usn_name(&name) {
        return Some(LooseKind::Ntfs);
    }
    if win::psreadline::is_history_file(&name)
        || win::wer::is_report(&name)
        || win::mplog::is_mplog(&name)
        || win::pca::is_pca_file(&name)
        || win::srum::is_srum(&name)
        || win::jumplists::is_jumplist(&name)
        || win::jumplists::is_lnk(&name)
        || win::timeline::is_timeline(&name)
        || win::recentfilecache::is_recentfilecache(&name)
    {
        return Some(LooseKind::Windows);
    }
    if crate::parsers::linux::is_linux_artifact(path) {
        return Some(LooseKind::Linux);
    }
    // by content: a hive under any name (its transaction logs and backups are not hives to
    // parse), an event log or a Prefetch file with another extension
    let head = head_of(path, 600);
    let hive_side_file = lower.contains(".log") || lower.ends_with(".sav");
    if crate::utils::is_registry_hive(&head) {
        return if hive_side_file { None } else { Some(LooseKind::Hive) };
    }
    if crate::utils::is_evtx(&head) {
        return Some(LooseKind::Evtx);
    }
    if win::prefetch::is_prefetch(&head) {
        return Some(LooseKind::Prefetch);
    }
    None
}

/// Whether a link that leads out of the evidence is followed. It is not, unless the run is
/// told to: see [`follow_links_outside`].
static FOLLOW_OUTSIDE: AtomicBool = AtomicBool::new(false);

/// The real paths of the folders given as evidence to the run in hand.
static EVIDENCE_ROOTS: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

/// One file put on the staging disk holds more bytes than `--stage-limit` allows.
pub const E_STAGE_FILE: &str = "E-STAGE-01";
/// The hole at the start of a sparse stream is longer than `--sparse-limit` allows.
pub const E_STAGE_HOLE: &str = "E-STAGE-02";
/// The selected LVM disks do not provide a complete source for analysis.
pub const E_STAGE_PV: &str = "E-STAGE-03";
/// `--stage-limit` when it is not given: 64 GiB a file.
pub const STAGE_LIMIT: u64 = 64 << 30;
/// `--sparse-limit` when it is not given: 4 TiB of hole.
pub const SPARSE_LIMIT: u64 = 4 << 40;
static STAGE_LIMIT_NOW: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(STAGE_LIMIT);
static SPARSE_LIMIT_NOW: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(SPARSE_LIMIT);

/// Sets, for this process, the most bytes one file may take on the staging disk
/// (`--stage-limit`) and the longest hole read at the start of a sparse stream
/// (`--sparse-limit`). `None` leaves a limit as it is.
pub fn set_stage_limits(file: Option<u64>, hole: Option<u64>) {
    if let Some(f) = file {
        STAGE_LIMIT_NOW.store(f, Ordering::Relaxed);
    }
    if let Some(h) = hole {
        SPARSE_LIMIT_NOW.store(h, Ordering::Relaxed);
    }
}

/// The most bytes one staged file may take ([`set_stage_limits`]).
pub fn stage_limit() -> u64 {
    STAGE_LIMIT_NOW.load(Ordering::Relaxed)
}

/// The longest hole read at the start of a sparse stream ([`set_stage_limits`]).
pub fn sparse_limit() -> u64 {
    SPARSE_LIMIT_NOW.load(Ordering::Relaxed)
}

/// A size as an option takes it: a whole number of bytes, or one with K, M, G or T after it
/// (powers of 1024; `KB`, `MiB` and lower case are the same). `None` for anything else,
/// zero included.
pub fn parse_size(text: &str) -> Option<u64> {
    let t = text.trim().to_ascii_uppercase();
    let t = t.strip_suffix("IB").or_else(|| t.strip_suffix('B')).unwrap_or(&t);
    let (digits, shift) = match t.chars().last()? {
        'K' => (&t[..t.len() - 1], 10),
        'M' => (&t[..t.len() - 1], 20),
        'G' => (&t[..t.len() - 1], 30),
        'T' => (&t[..t.len() - 1], 40),
        _ => (t, 0),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u64>().ok().and_then(|n| n.checked_mul(1u64 << shift)).filter(|n| *n > 0)
}

/// Why a file of `bytes` bytes is not staged under a limit of `limit`, as it is said.
pub fn over_stage_limit(bytes: Option<u64>, limit: u64) -> String {
    let holds = bytes.map(|b| format!("its {} bytes are", b)).unwrap_or_else(|| "it is".to_string());
    format!("[{}] {} over the {} bytes one staged file may take: it is not staged. --stage-limit SIZE raises the limit (--stage-limit {})", E_STAGE_FILE, holds, limit, bytes.map(|b| b.to_string()).unwrap_or_else(|| "128G".to_string()))
}

/// Copies a stream out in blocks of 64 KiB, under the two limits. With `trim` the blocks of
/// zeros before the first data are not written (the hole at the start of a sparse change
/// journal); they are read, and a hole longer than `hole_limit` ends the copy (`E-STAGE-02`):
/// a run list of a few bytes can claim a hole of any length. What is written after that,
/// zeros of later holes included, ends the copy when it passes `file_limit` (`E-STAGE-01`).
/// Gives the bytes written. The caller removes what was written when it fails.
pub fn copy_stream(from: &mut dyn std::io::Read, to: &mut dyn std::io::Write, trim: bool, file_limit: u64, hole_limit: u64) -> std::io::Result<u64> {
    let mut buf = vec![0u8; 65536];
    let mut seen_data = !trim;
    let (mut hole, mut written) = (0u64, 0u64);
    loop {
        let mut filled = 0usize;
        while filled < buf.len() {
            match from.read(&mut buf[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) => return Err(e),
            }
        }
        if filled == 0 {
            break;
        }
        if !seen_data && buf[..filled].iter().all(|&b| b == 0) {
            hole += filled as u64;
            if hole > hole_limit {
                return Err(std::io::Error::other(format!("[{}] the hole at its start is longer than the {} bytes read looking for its data: it is not staged. --sparse-limit SIZE raises the limit", E_STAGE_HOLE, hole_limit)));
            }
        } else {
            seen_data = true;
            written += filled as u64;
            if written > file_limit {
                return Err(std::io::Error::other(over_stage_limit(None, file_limit)));
            }
            to.write_all(&buf[..filled])?;
        }
        if filled < buf.len() {
            break;
        }
    }
    Ok(written)
}

/// Tells every walk of the evidence to follow the links that lead out of the folder given
/// (`true`), as a case folder made of links to folders elsewhere needs. Left alone, such a
/// link is not followed: in a mounted image or a copied tree an absolute link
/// (`var/log -> /mnt/data/log`, the junction `Users\All Users -> C:\ProgramData`) leads to
/// the files of the machine caarea runs on, which are not evidence.
pub fn follow_links_outside(yes: bool) {
    FOLLOW_OUTSIDE.store(yes, Ordering::Relaxed);
}

/// Are the links that lead out of the evidence followed ([`follow_links_outside`])?
pub fn follows_links_outside() -> bool {
    FOLLOW_OUTSIDE.load(Ordering::Relaxed)
}

/// The folder given as evidence that holds `real` (a real path, as `fs::canonicalize`
/// gives it): a link met under it may lead anywhere inside that folder. A path under no
/// folder given is its own bound. The parsers walk folders inside the evidence, and bound
/// the links they meet by this.
pub fn evidence_root_of(real: &Path) -> PathBuf {
    outermost(&EVIDENCE_ROOTS.lock().unwrap_or_else(|e| e.into_inner()), real)
}

/// Of `roots`, the widest that holds `real`; `real` itself when none does.
fn outermost(roots: &[PathBuf], real: &Path) -> PathBuf {
    roots.iter().filter(|root| real.starts_with(root)).min_by_key(|root| root.as_os_str().len()).cloned().unwrap_or_else(|| real.to_path_buf())
}

/// Keeps the folders given to this run, in place of those of the run before.
fn remember_evidence_roots(dirs: &[String]) {
    let real: Vec<PathBuf> = dirs.iter().filter_map(|d| fs::canonicalize(d).ok()).collect();
    *EVIDENCE_ROOTS.lock().unwrap_or_else(|e| e.into_inner()) = real;
}

/// What a walk of a folder of evidence has gone through, and what it left alone.
pub(crate) struct Walked {
    /// The real paths of the trees walked: the folder given, and where each link followed led.
    trees: Vec<PathBuf>,
    /// The real path a link must stay inside to be followed; `None` when any link is.
    bound: Option<PathBuf>,
    /// Links that lead out of the evidence and were not followed, each with where it leads.
    pub outside: Vec<(PathBuf, PathBuf)>,
}

impl Walked {
    /// A walk that starts at `root`.
    pub(crate) fn new(root: &Path) -> Walked {
        let real = fs::canonicalize(root).ok();
        let bound = if follows_links_outside() { None } else { real.as_deref().map(evidence_root_of) };
        Walked { trees: real.into_iter().collect(), bound, outside: Vec::new() }
    }

    /// May the link `link`, which leads to the real path `target`, be followed? A link out
    /// of the evidence is kept for the record and left alone.
    fn stays_inside(&mut self, link: &Path, target: &Path) -> bool {
        match &self.bound {
            Some(bound) if !target.starts_with(bound) => {
                self.outside.push((link.to_path_buf(), target.to_path_buf()));
                false
            }
            _ => true,
        }
    }
}

/// The files and the folders of one folder, each list in the order of the names, whatever
/// order the file system gives them in. A link or a junction is followed only when what it
/// leads to lies inside the evidence the user gave: an absolute link in a mounted image
/// leads to the analyst's own disk, and that is not evidence (`walked.outside` keeps the
/// ones left alone). A link to a file is then a file; one to a folder is gone into once
/// for each real folder it leads to, and not at all when that folder lies inside a tree
/// already walked, so a link back up the tree, at itself or at a folder seen before
/// neither loops nor lists a file twice. It is the rule the parsers walk a folder by
/// (`utils::walk_tree`). The discovery of a run and the quick look both list by this:
/// what one finds, the other does.
pub(crate) fn list_following(dir: &Path, walked: &mut Walked) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let (mut files, mut dirs) = (Vec::new(), Vec::new());
    let Ok(entries) = fs::read_dir(dir) else { return (files, dirs) };
    let mut paths: Vec<(PathBuf, Option<fs::FileType>)> = entries.flatten().map(|e| (e.path(), e.file_type().ok())).collect();
    paths.sort_by(|a, b| a.0.cmp(&b.0));
    for (p, kind) in paths {
        match kind {
            Some(t) if t.is_dir() => dirs.push(p),
            Some(t) if t.is_file() => files.push(p),
            // a link: where it leads says what it is; one that leads nowhere is left out
            _ => {
                let (Ok(m), Ok(real)) = (fs::metadata(&p), fs::canonicalize(&p)) else { continue };
                if !walked.stays_inside(&p, &real) {
                    continue;
                }
                if m.is_dir() {
                    if !walked.trees.iter().any(|w| real.starts_with(w)) {
                        walked.trees.push(real);
                        dirs.push(p);
                    }
                } else if m.is_file() {
                    files.push(p);
                }
            }
        }
    }
    (files, dirs)
}

/// Every file under `root`, links followed as [`list_following`] says, a folder's own files
/// before the folders inside it. Gives the walk back, for the links it left alone.
pub(crate) fn files_under(root: &Path, visit: &mut dyn FnMut(&Path)) -> Walked {
    let mut walked = Walked::new(root);
    files_under_with(root, &mut walked, visit);
    walked
}

fn files_under_with(root: &Path, walked: &mut Walked, visit: &mut dyn FnMut(&Path)) {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let (files, dirs) = list_following(&dir, walked);
        for f in &files {
            visit(f);
        }
        stack.extend(dirs.into_iter().rev());
    }
}

/// Says once the links of the evidence that lead out of it and were not followed: how
/// many, and the first of them.
fn say_links_outside(silent: bool, outside: &[(PathBuf, PathBuf)]) {
    if outside.is_empty() {
        return;
    }
    let shown: Vec<String> = outside.iter().map(|(link, target)| format!("{} -> {}", link.display(), plain_path(target))).collect();
    log_message(
        silent,
        &format!(
            "⚠️ {} link(s) in the evidence lead out of the folder given and are not followed: {}. What they lead to on this machine is not read; if it is evidence, give that folder with -d, or run with --follow-links",
            outside.len(),
            first_few(&shown)
        ),
    );
    crate::progress::emit("links_outside", serde_json::json!({"count": outside.len(), "links": shown.iter().take(MOST_NAMED).collect::<Vec<_>>()}));
}

/// A real path as it is said: Windows gives it with a `\\?\` in front.
fn plain_path(path: &Path) -> String {
    let said = path.display().to_string();
    match said.strip_prefix("\\\\?\\") {
        Some(rest) if !rest.starts_with("UNC\\") => rest.to_string(),
        _ => said,
    }
}

/// Removes the disk images an archive was unpacked to, with their other segments, once
/// they are read and carved: an image is often tens of gigabytes, and what was taken from
/// it is staged beside it. Only a file that lies in the staging folder is removed, so only
/// a copy caarea made itself: the archive still holds the image. Says what went in one line.
fn remove_unpacked_images(images: &[PathBuf], staging: &Path, silent: bool) {
    let Ok(staging_real) = fs::canonicalize(staging) else { return };
    let mut doomed: Vec<PathBuf> = Vec::new();
    for image in images {
        let mut beside: Vec<PathBuf> = vec![image.clone()];
        // the other segments of a split image lie beside its first one
        if let Some(entries) = image.parent().and_then(|dir| fs::read_dir(dir).ok()) {
            beside.extend(entries.flatten().map(|e| e.path()).filter(|p| is_image_file(p)));
        }
        beside.sort();
        for file in beside {
            if !doomed.contains(&file) {
                doomed.push(file);
            }
        }
    }
    let (mut names, mut bytes, mut kept) = (Vec::new(), 0u64, 0usize);
    for file in doomed {
        // the real file, and inside the staging folder: never something a link leads to
        let Ok(meta) = fs::symlink_metadata(&file) else { continue };
        let inside = fs::canonicalize(&file).is_ok_and(|real| real.starts_with(&staging_real));
        if !meta.is_file() || !inside {
            continue;
        }
        match fs::remove_file(&file) {
            Ok(()) => {
                bytes += meta.len();
                names.push(file.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default());
            }
            Err(_) => kept += 1,
        }
    }
    if !names.is_empty() {
        log_message(
            silent,
            &format!(
                "  ├─ Removed from the staging folder the unpacked copy of {} disk image file(s), {:.2} GB, now that it is read: {}",
                names.len(),
                bytes as f64 / 1_073_741_824.0,
                first_few(&names)
            ),
        );
    }
    if kept > 0 {
        log_message(silent, &format!("  ⚠️ {} unpacked disk image file(s) could not be removed from {}", kept, staging.display()));
    }
}

/// Holds the discovered evidence targets and managed temporary extraction folders
pub struct EvidenceWorkspace {
    pub directories: Vec<String>,
    pub files: Vec<String>,
    /// Hostname hints learnt during ingestion (triage package names), keyed by extracted directory
    pub hostnames: HashMap<String, String>,
    /// Provenance of directories that are not the live evidence (Volume Shadow Copies,
    /// recovered or carved material), keyed by extracted directory
    pub origins: HashMap<String, Provenance>,
    /// Rows produced during ingestion itself (carved structures that are not files)
    pub events: Vec<crate::parsers::evtx::Event>,
    /// Keep a loose capture (-f) separate from images and pagefiles found under -d.
    /// It can produce both direct records and staged files for the regular parsers.
    pub(crate) file_blob_rows: Vec<(PathBuf, std::ops::Range<usize>)>,
    pub(crate) file_blob_dirs: HashMap<String, PathBuf>,
    temp_dir: Option<PathBuf>,
    /// Where archives and images were unpacked (the temporary folder or `--stage-dir`), when any were.
    staging_root: Option<PathBuf>,
}

impl EvidenceWorkspace {
    /// The container a staged directory came from, for `source_file`: the archive's stem
    /// (`uac-host-linux-20260101`, the `__hash` the staging adds removed) or the image's folder
    /// and partition (`disk/partition_0_vss_0`). `None` for a directory given on the command line.
    pub fn container_label(&self, dir: &str) -> Option<String> {
        let root = self.staging_root.as_ref()?;
        let rel = Path::new(dir).strip_prefix(root).ok()?;
        let mut parts: Vec<String> = rel.components().map(|c| c.as_os_str().to_string_lossy().to_string()).collect();
        let first = parts.first_mut()?;
        if let Some(pos) = first.rfind("__") {
            if first.len() - pos == 10 && first[pos + 2..].chars().all(|c| c.is_ascii_hexdigit()) {
                first.truncate(pos);
            }
        }
        Some(parts.join("/"))
    }

    /// Hostname hint for a directory, if ingestion learnt one
    pub fn hostname_hint(&self, dir: &str) -> Option<&str> {
        self.hostnames.get(dir).map(|s| s.as_str())
    }

    /// Provenance of a directory (shadow copy, recovered, carved), if it is not live evidence
    pub fn origin(&self, dir: &str) -> Option<&Provenance> {
        self.origins.get(dir)
    }
}

impl EvidenceWorkspace {
    /// Cleans up any temporary staging directory created during extraction
    pub fn cleanup(&mut self) {
        if let Some(ref dir) = self.temp_dir {
            if dir.exists() {
                let _ = fs::remove_dir_all(dir);
            }
        }
        self.temp_dir = None;
    }
}

impl Drop for EvidenceWorkspace {
    fn drop(&mut self) {
        self.cleanup();
    }
}

/// Reads disk images into the staging folder, and carves them when asked: an image given
/// directly and one found inside an archive go through the same steps.
/// The file in the staging folder of an image that names the image: a staging folder kept
/// from one run to the next (`--stage-dir`) is not given to another image of the same name.
const IMAGE_MARK: &str = ".caarea-image";

struct ImageStager<'a> {
    missing_pvs: &'a mut Vec<String>,
    silent: bool,
    carve: bool,
    directories: &'a mut Vec<String>,
    hostnames: &'a mut HashMap<String, String>,
    origins: &'a mut HashMap<String, Provenance>,
    events: &'a mut Vec<crate::parsers::evtx::Event>,
    /// The folders taken so far, each with the image staged in it.
    folders: &'a mut HashMap<String, PathBuf>,
}

impl ImageStager<'_> {
    /// The folder of an image under `dest`, its own: the stem of its name for the first
    /// image that has it, so one image alone is staged as it always was; for a later image
    /// with the same stem (`a\disk.vhdx` and `b\disk.vhdx`, `disk.vhdx` and `disk.raw`),
    /// the stem and eight digits made of its path.
    fn folder_for(&mut self, img: &Path, dest: &Path) -> String {
        // one folder on a file system that does not tell upper case from lower
        let key = |name: &str| dest.join(name).to_string_lossy().to_lowercase();
        let me = fs::canonicalize(img).unwrap_or_else(|_| img.to_path_buf()).to_string_lossy().to_string();
        // who has the folder `name`: another image of this run, or, in a staging folder
        // kept from an earlier run (`--stage-dir`), the image that run staged in it
        let holder = |folders: &HashMap<String, PathBuf>, name: &str| -> Option<String> {
            match folders.get(&key(name)) {
                Some(other) if other != img => return Some(other.display().to_string()),
                Some(_) => return None,
                None => {}
            }
            let dir = dest.join(name);
            match fs::read_to_string(dir.join(IMAGE_MARK)) {
                Ok(owner) if owner.trim() == me => None,
                Ok(owner) => Some(owner.trim().to_string()),
                Err(_) if fs::read_dir(&dir).is_ok_and(|mut d| d.next().is_some()) => Some("an image of an earlier run".to_string()),
                Err(_) => None,
            }
        };
        let plain = image_folder_name(img);
        let mut first = None;
        let mut name = plain.clone();
        let mut again = 0;
        while let Some(other) = holder(self.folders, &name) {
            first.get_or_insert(other);
            name = image_folder_name_apart(img, again);
            again += 1;
        }
        self.folders.insert(key(&name), img.to_path_buf());
        if fs::create_dir_all(dest.join(&name)).is_ok() {
            let _ = fs::write(dest.join(&name).join(IMAGE_MARK), &me);
        }
        if let Some(first) = first {
            log_message(self.silent, &format!("💿 {} is staged as {}: {} has the name {}", img.display(), name, first, plain));
        }
        name
    }

    /// `dest` is where the image's folder goes; `inside` the archive it came out of, when
    /// it did; `host` what that archive's name says of the host; `share` what the image
    /// shares with the other images of the run.
    #[allow(clippy::too_many_arguments)]
    fn stage(&mut self, img: &Path, dest: &Path, n: usize, of: usize, inside: Option<&Path>, host: Option<&str>, share: &GroupShare) {
        let silent = self.silent;
        let within = inside.map(|a| a.display().to_string());
        crate::progress::emit("image_start", serde_json::json!({"n": n, "of": of, "image": img.display().to_string(), "inside": within}));
        let mut staged: Vec<String> = Vec::new();
        let mut extracted_root: Option<PathBuf> = None;
        let mut computer = "Unknown".to_string();
        let folder = self.folder_for(img, dest);
        match unpack_disk_image_as(img, dest, &folder, share, silent) {
            Ok(extraction) => {
                self.missing_pvs.extend(extraction.missing_pvs);
                extracted_root = extraction.live_dir.parent().map(|p| p.to_path_buf());
                computer = crate::parsers::windows::detect_hostname(&extraction.live_dir, host);
                // an image nothing was taken from is no target to parse: one whose volume
                // group was read with another image, one whose file systems hold nothing
                let mut holds_a_file = false;
                files_under(&extraction.live_dir, &mut |_| holds_a_file = true);
                if holds_a_file {
                    staged.push(extraction.live_dir.to_string_lossy().to_string());
                }
                crate::progress::emit("image_done", serde_json::json!({"n": n, "of": of, "image": img.display().to_string(), "inside": within, "host": computer, "shadow_copies": extraction.shadow_dirs.len()}));
                for (dir, tag) in extraction.shadow_dirs {
                    let d = dir.to_string_lossy().to_string();
                    self.origins.insert(d.clone(), tag);
                    staged.push(d);
                }
            }
            Err(e) => {
                log_message(silent, &format!("⚠️ Warning: Failed to extract artifacts from disk image {}: {}", img.display(), e));
                crate::progress::emit("image_failed", serde_json::json!({"n": n, "of": of, "image": img.display().to_string(), "inside": within, "why": e.to_string()}));
            }
        }
        if self.carve {
            let out_dir = extracted_root
                .clone()
                .unwrap_or_else(|| dest.join(&folder))
                .join("carved");
            log_message(silent, &format!("🔪 Carving raw bytes of {}", img.display()));
            match crate::carve::carve_image(img, &out_dir, extracted_root.as_deref(), &computer, silent) {
                Ok(out) => {
                    log_message(silent, &format!("  └─ {}", out.summary()));
                    crate::progress::emit("carve_done", serde_json::json!({"source": img.display().to_string(), "summary": out.summary(), "rows": out.events.len(), "recovered": out.dirs.len()}));
                    for (dir, prov) in out.dirs {
                        let d = dir.to_string_lossy().to_string();
                        self.origins.insert(d.clone(), prov);
                        staged.push(d);
                    }
                    self.events.extend(out.events);
                }
                Err(e) => log_message(silent, &format!("  ⚠️ Carving failed: {}", e)),
            }
        }
        for d in staged {
            if let Some(h) = host {
                self.hostnames.insert(d.clone(), h.to_string());
            }
            self.directories.push(d);
        }
    }
}

/// Says each container that is not opened, with the reason: the first ones by name, the
/// rest counted.
fn say_unopened(silent: bool, unopened: &[(PathBuf, &'static str)]) {
    for (path, why) in unopened.iter().take(MOST_NAMED) {
        log_message(silent, &format!("⚠️ {} is not opened: {}. Unpack it and give caarea what it holds.", path.display(), why));
    }
    if unopened.len() > MOST_NAMED {
        log_message(silent, &format!("⚠️ and {} more compressed file(s) or archive(s) of kinds caarea does not open", unopened.len() - MOST_NAMED));
    }
    if !unopened.is_empty() {
        crate::progress::emit("unopened", serde_json::json!({"files": unopened.iter().map(|(p, why)| serde_json::json!({"path": p.display().to_string(), "why": why})).collect::<Vec<_>>()}));
    }
}

/// Prepares and expands evidence targets by unpacking forensic archives, triage collections, and disk images
pub fn prepare_evidence(
    raw_dirs: Option<&[String]>,
    raw_files: Option<&[String]>,
    silent: bool,
    stage_dir: Option<&Path>,
    carve: bool,
) -> Result<EvidenceWorkspace, Box<dyn std::error::Error>> {
    let mut directories = Vec::new();
    let mut files = Vec::new();
    let mut hostnames: HashMap<String, String> = HashMap::new();
    let mut origins: HashMap<String, Provenance> = HashMap::new();
    let mut events: Vec<crate::parsers::evtx::Event> = Vec::new();
    let mut archives_to_extract = Vec::new();
    let mut images_to_extract = Vec::new();
    let mut missing_pvs = Vec::new();
    let mut blobs_to_carve: Vec<PathBuf> = Vec::new();
    let mut file_blob_rows = Vec::new();
    let mut file_blob_dirs = HashMap::new();
    let mut unopened: Vec<(PathBuf, &'static str)> = Vec::new();

    // 1. Inspect direct files
    if let Some(file_list) = raw_files {
        for f in file_list {
            let path = Path::new(f);
            if live::is_live_volume(f) || (path.exists() && is_supported_image(path)) {
                // an image given twice is read once
                if !images_to_extract.contains(&path.to_path_buf()) {
                    images_to_extract.push(path.to_path_buf());
                }
            } else if path.exists() {
                if is_supported_archive(path) {
                    archives_to_extract.push(path.to_path_buf());
                // a bzip2 log is named once, by the parser that would have read it
                } else if let Some(why) = unsupported_container(path).filter(|_| !crate::parsers::linux::is_bzip2_log(path)) {
                    unopened.push((path.to_path_buf(), why));
                } else if carve && !is_known_artifact(path) {
                    // pagefile, memory dump, unallocated dump: nothing to parse, carve it
                    blobs_to_carve.push(path.to_path_buf());
                } else {
                    files.push(f.clone());
                }
            }
        }
    }

    // Directory discovery only appends blobs after the explicitly named files.
    let direct_blobs = blobs_to_carve.len();
    // 2. Inspect directories
    let mut links_outside: Vec<(PathBuf, PathBuf)> = Vec::new();
    if let Some(dir_list) = raw_dirs {
        // a link may lead anywhere inside the folder it was given in
        remember_evidence_roots(dir_list);
        for d in dir_list {
            let path = Path::new(d);
            if path.exists() {
                directories.push(d.clone());

                // Scan the directory for archive packages and disk images: in the order of
                // the names, the links and junctions that stay inside it followed once, as
                // the quick look does
                let walked = files_under(path, &mut |p| {
                    if is_supported_image(p) {
                        if !images_to_extract.contains(&p.to_path_buf()) {
                            images_to_extract.push(p.to_path_buf());
                        }
                    } else if is_supported_archive(p) {
                        if !archives_to_extract.contains(&p.to_path_buf()) {
                            archives_to_extract.push(p.to_path_buf());
                        }
                    } else if let Some(why) = unsupported_container(p).filter(|_| !crate::parsers::linux::is_bzip2_log(p)) {
                        if !unopened.iter().any(|(u, _)| u == p) {
                            unopened.push((p.to_path_buf(), why));
                        }
                    } else if carve && is_memory_blob_name(p) && !is_known_artifact(p) && !blobs_to_carve.contains(&p.to_path_buf()) {
                        // a paging file or a memory dump collected next to the rest
                        blobs_to_carve.push(p.to_path_buf());
                    }
                });
                for link in walked.outside {
                    if !links_outside.contains(&link) {
                        links_outside.push(link);
                    }
                }
            }
        }
    }
    say_links_outside(silent, &links_outside);

    crate::progress::emit("inventory", serde_json::json!({
        "images": images_to_extract.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
        "archives": archives_to_extract.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
        "blobs": blobs_to_carve.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
        "directories": directories.len(),
        "files": files.len(),
    }));
    say_unopened(silent, &unopened);

    // 3. Staging directory setup if archives or images need extraction
    let mut temp_staging_dir: Option<PathBuf> = None;
    let mut staging_root: Option<PathBuf> = None;

    if !archives_to_extract.is_empty() || !images_to_extract.is_empty() || !blobs_to_carve.is_empty() {
        let staging = match stage_dir {
            Some(dir) => {
                fs::create_dir_all(dir)?;
                log_message(silent, &format!("📁 Extracted artifacts are kept in {}", dir.display()));
                dir.to_path_buf()
            }
            None => {
                let unique_id = format!("caarea_ingest_{}_{}", std::process::id(), chrono::Utc::now().timestamp_millis());
                let staging = env::temp_dir().join(unique_id);
                fs::create_dir_all(&staging)?;
                temp_staging_dir = Some(staging.clone());
                staging
            }
        };
        staging_root = Some(staging.clone());
        let mut folders: HashMap<String, PathBuf> = HashMap::new();
        // Images that wait for the end of the staging: each holds a disk of a volume group
        // whose other disks may be images inside an archive not unpacked yet. The image,
        // where its folder goes, the archive it came out of, the host that archive names.
        let mut held: Vec<(PathBuf, PathBuf, Option<PathBuf>, Option<String>)> = Vec::new();
        // The images unpacked from the archives they came out of, to remove once they are read.
        let mut unpacked_later: Vec<PathBuf> = Vec::new();

        // Process forensic disk images
        if !images_to_extract.is_empty() {
            log_message(
                silent,
                &format!("💿 Discovered {} forensic disk image(s). Parsing NTFS & VSS...", images_to_extract.len()),
            );

            // a volume group short of a disk, and archives still to unpack: the images with
            // LVM disks are read after them, with the images the archives hold
            let looks = if archives_to_extract.is_empty() { Vec::new() } else { linux_image::lvm_looks(&images_to_extract) };
            let wait = looks.iter().any(|look| look.1);
            let mut now: Vec<PathBuf> = Vec::new();
            for (i, img) in images_to_extract.iter().enumerate() {
                if wait && looks[i].0 {
                    held.push((img.clone(), staging.clone(), None, None));
                } else {
                    now.push(img.clone());
                }
            }
            let images_total = now.len();
            // a volume group that lies on the disks of several images is read across them
            let shares = linux_image::shared_groups(&now);
            let mut stager = ImageStager { missing_pvs: &mut missing_pvs, silent, carve, directories: &mut directories, hostnames: &mut hostnames, origins: &mut origins, events: &mut events, folders: &mut folders };
            for (image_n, img) in now.iter().enumerate() {
                stager.stage(img, &staging, image_n + 1, images_total, None, None, &shares[image_n]);
            }
        }

        // Plain files carved as blobs (pagefile, memory dump, unallocated dump)
        for (index, blob) in blobs_to_carve.iter().enumerate() {
            let name = blob.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| "blob".to_string());
            let mut folder = staging.join(format!("blob_{}", name.replace(['.', ' '], "_")));
            let mut again = 0;
            while folder.exists() {
                folder = staging.join(format!("blob_{}", image_folder_name_apart(blob, again)));
                again += 1;
            }
            let out_dir = folder.join("carved");
            let direct = index < direct_blobs;
            let host = if direct {
                "Unknown".to_string()
            } else {
                blob.parent().map(|d| crate::parsers::windows::detect_hostname(d, None)).unwrap_or_else(|| "Unknown".to_string())
            };
            log_message(silent, &format!("🔪 Carving {} as a raw blob", blob.display()));
            match crate::carve::carve_blob(blob, &out_dir, &host, silent) {
                Ok(out) => {
                    log_message(silent, &format!("  └─ {}", out.summary()));
                    crate::progress::emit("carve_done", serde_json::json!({"source": blob.display().to_string(), "summary": out.summary(), "rows": out.events.len(), "recovered": out.dirs.len()}));
                    for (dir, prov) in out.dirs {
                        let d = dir.to_string_lossy().to_string();
                        // A staging name such as history_carved is never a hostname.
                        hostnames.insert(d.clone(), host.clone());
                        if direct {
                            file_blob_dirs.insert(d.clone(), blob.clone());
                        }
                        origins.insert(d.clone(), prov);
                        directories.push(d);
                    }
                    if direct {
                        file_blob_rows.push((blob.clone(), events.len()..events.len() + out.events.len()));
                    }
                    events.extend(out.events);
                }
                Err(e) => log_message(silent, &format!("  ⚠️ Carving failed: {}", e)),
            }
        }

        // Process forensic archives and triages
        if !archives_to_extract.is_empty() {
            log_message(
                silent,
                &format!("📦 Discovered {} forensic archive(s) / triage packages. Staging artifacts...", archives_to_extract.len()),
            );

            let pb = if !silent && archives_to_extract.len() > 1 {
                let p = ProgressBar::new(archives_to_extract.len() as u64);
                p.set_style(
                    ProgressStyle::default_bar()
                        .template("[{elapsed_precise}] {bar:40.green/blue} {pos}/{len} Staging forensic archives: {msg}")
                        .unwrap(),
                );
                Some(p)
            } else {
                None
            };

            let archives_total = archives_to_extract.len();
            for (archive_n, archive) in archives_to_extract.iter().enumerate() {
                let name = archive.file_name().unwrap_or_default().to_string_lossy();
                crate::progress::emit("archive_start", serde_json::json!({"n": archive_n + 1, "of": archives_total, "archive": archive.display().to_string()}));
                if let Some(ref p) = pb {
                    p.set_message(name.to_string());
                }

                let mut triage_host: Option<String> = None;
                if let Some(info) = inspect_triage_archive(archive) {
                    let host_str = info
                        .hostname
                        .as_deref()
                        .map(|h| format!(" [host: {}]", h))
                        .unwrap_or_default();

                    log_message(
                        silent,
                        &format!(
                            "  ├─ Triage detected: [{}] {}{}",
                            info.kind.label(),
                            name,
                            host_str
                        ),
                    );
                    triage_host = info.hostname;
                }

                match unpack_archive_with_images(archive, &staging, silent) {
                    Ok(unpacked) => {
                        crate::progress::emit(
                            "archive_done",
                            serde_json::json!({"n": archive_n + 1, "of": archives_total, "archive": archive.display().to_string(), "host": triage_host, "targets": unpacked.dirs.len(),
                                "images": unpacked.images.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(), "not_written": unpacked.failed.len(), "not_opened": unpacked.unopened.len()}),
                        );
                        for p in unpacked.dirs {
                            let dir = p.to_string_lossy().to_string();
                            if let Some(ref h) = triage_host {
                                hostnames.insert(dir.clone(), h.clone());
                            }
                            directories.push(dir);
                        }
                        // A disk image inside the archive (KAPE's zipped VHDX) is read as one
                        // given directly: extraction, shadow copies, carving. Its folder is
                        // named after the archive, so its rows say where they came from.
                        if !unpacked.images.is_empty() {
                            log_message(silent, &format!("  ├─ {} disk image(s) inside {}: read as images", unpacked.images.len(), name));
                            let dest = archive::images_dir_for(archive, &staging);
                            // a volume group short of a disk: its other disks may be images
                            // given beside the archive or inside another one, so the images
                            // with LVM disks wait for the last archive
                            let looks = linux_image::lvm_looks(&unpacked.images);
                            let wait = looks.iter().any(|look| look.1);
                            let mut now: Vec<PathBuf> = Vec::new();
                            for (i, img) in unpacked.images.iter().enumerate() {
                                if wait && looks[i].0 {
                                    held.push((img.clone(), dest.clone(), Some(archive.clone()), triage_host.clone()));
                                } else {
                                    now.push(img.clone());
                                }
                            }
                            let of = now.len();
                            let shares = linux_image::shared_groups(&now);
                            let mut stager = ImageStager { missing_pvs: &mut missing_pvs, silent, carve, directories: &mut directories, hostnames: &mut hostnames, origins: &mut origins, events: &mut events, folders: &mut folders };
                            for (i, img) in now.iter().enumerate() {
                                stager.stage(img, &dest, i + 1, of, Some(archive), triage_host.as_deref(), &shares[i]);
                            }
                            // read, and carved when asked: the unpacked copies have done their part.
                            // Those of an archive with an image that waits stay until it is read:
                            // the segments of an image are removed with it, by the folder
                            if wait {
                                unpacked_later.extend(unpacked.images.iter().cloned());
                            } else {
                                remove_unpacked_images(&now, &staging, silent);
                            }
                        }
                    }
                    Err(e) => {
                        log_message(
                            silent,
                            &format!("⚠️ Warning: Failed to extract archive {}: {}", archive.display(), e),
                        );
                        crate::progress::emit("archive_failed", serde_json::json!({"n": archive_n + 1, "of": archives_total, "archive": archive.display().to_string(), "why": e.to_string()}));
                    }
                }

                if let Some(ref p) = pb {
                    p.inc(1);
                }
            }

            if let Some(p) = pb {
                p.finish_with_message("Staging complete");
            }

            // the images that waited: every disk the run holds is here now
            if !held.is_empty() {
                log_message(silent, &format!("💿 {} disk image(s) with LVM disks waited for the archives, a volume group being short of a disk: they are read together now", held.len()));
                let paths: Vec<PathBuf> = held.iter().map(|h| h.0.clone()).collect();
                let shares = linux_image::shared_groups(&paths);
                let of = held.len();
                let mut stager = ImageStager { missing_pvs: &mut missing_pvs, silent, carve, directories: &mut directories, hostnames: &mut hostnames, origins: &mut origins, events: &mut events, folders: &mut folders };
                for (i, (img, dest, inside, host)) in held.iter().enumerate() {
                    stager.stage(img, dest, i + 1, of, inside.as_deref(), host.as_deref(), &shares[i]);
                }
                remove_unpacked_images(&unpacked_later, &staging, silent);
            }
        }
    }

    if !missing_pvs.is_empty() {
        missing_pvs.sort();
        missing_pvs.dedup();
        let reason = format!("[{E_STAGE_PV}] Missing LVM physical volumes: {}. Select all disks from the same acquisition together.", missing_pvs.join(", "));
        if directories.is_empty() && files.is_empty() && events.is_empty() && file_blob_rows.is_empty() {
            return Err(reason.into());
        }
        eprintln!("{reason}");
    }

    Ok(EvidenceWorkspace {
        directories,
        files,
        hostnames,
        origins,
        events,
        file_blob_rows,
        file_blob_dirs,
        temp_dir: temp_staging_dir,
        staging_root,
    })
}

/// A file that holds memory, by its name: the paging, swap and hibernation files of Windows
/// and the usual names of a memory dump. Inside a folder only these are carved (`--carve`);
/// any file given with `-f` that no parser understands is.
pub fn is_memory_blob_name(path: &Path) -> bool {
    let name = path.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
    matches!(name.as_str(), "pagefile.sys" | "swapfile.sys" | "hiberfil.sys")
        || [".dmp", ".mem", ".vmem", ".lime", ".mddramimage"].iter().any(|ext| name.ends_with(ext))
}

/// Is a `-f` file something a parser understands (by name or by header)? Anything else is a
/// blob when `--carve` is on.
fn is_known_artifact(path: &Path) -> bool {
    loose_kind(path).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let d = env::temp_dir().join(format!("caarea_ingest_mod_{}_{}", name, std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn a_loose_file_is_what_the_parsers_make_of_it() {
        let d = scratch("loose");
        let put = |name: &str, data: &[u8]| {
            let p = d.join(name);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, data).unwrap();
            p
        };
        assert_eq!(loose_kind(&put("Security.evtx", b"")), Some(LooseKind::Evtx));
        assert_eq!(loose_kind(&put("CMD.EXE-4A81B364.pf", b"")), Some(LooseKind::Prefetch));
        assert_eq!(loose_kind(&put("$MFT", b"")), Some(LooseKind::Ntfs));
        // a hive is one by its content, whatever its name; a file named like one is not
        assert_eq!(loose_kind(&put("anything.bin", b"regf\0\0\0\0")), Some(LooseKind::Hive));
        assert_eq!(loose_kind(&put("SYSTEM", b"regf\0\0\0\0")), Some(LooseKind::Hive));
        assert_eq!(loose_kind(&put("default", b"a text file")), None);
        assert_eq!(loose_kind(&put("SYSTEM.LOG1", b"regf\0\0\0\0")), None);
        assert_eq!(loose_kind(&put("renamed.log", b"ElfFile\0")), Some(LooseKind::Evtx));
        assert_eq!(loose_kind(&put("ConsoleHost_history.txt", b"whoami")), Some(LooseKind::Windows));
        assert_eq!(loose_kind(&put("x.lnk", b"")), Some(LooseKind::Windows));
        assert_eq!(loose_kind(&put("var/log/auth.log", b"x")), Some(LooseKind::Linux));
        assert_eq!(loose_kind(&put("home/ana/.bash_history", b"id")), Some(LooseKind::Linux));
        // names the unpacking of an archive keeps for context, and no parser reads
        for name in ["manifest.json", "_kape.cli", "status.txt", "notes.xml", "nested.zip", "cmdline"] {
            assert_eq!(loose_kind(&put(name, b"x")), None, "{}", name);
        }
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn names_are_said_a_few_at_a_time() {
        let names: Vec<String> = (1..=5).map(|i| format!("f{}", i)).collect();
        assert_eq!(first_few(&names[..2]), "f1, f2");
        assert_eq!(first_few(&names), "f1, f2, f3 and 2 more");
        assert_eq!(first_few(&[]), "");
    }

    #[test]
    fn discovery_lists_in_name_order_and_follows_a_link_once() {
        let d = scratch("walk");
        for f in ["b/2.zip", "a/1.zip", "a/sub/3.zip", "0.zip"] {
            let p = d.join(f);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, b"x").unwrap();
        }
        let seen = |root: &Path| {
            let mut out: Vec<String> = Vec::new();
            files_under(root, &mut |p| out.push(p.strip_prefix(root).unwrap().to_string_lossy().replace('\\', "/")));
            out
        };
        assert_eq!(seen(&d), vec!["0.zip", "a/1.zip", "a/sub/3.zip", "b/2.zip"]);

        // a link that leads out of the folder given is not followed, whatever it leads to:
        // it is kept for the record. A link that stays inside is gone into once: one at a
        // folder already walked or back up the tree lists nothing twice and does not loop
        let outside = scratch("walk_outside");
        fs::write(outside.join("9.zip"), b"x").unwrap();
        let link = |target: &Path, at: &Path| -> bool {
            #[cfg(windows)]
            {
                std::os::windows::fs::symlink_dir(target, at).is_ok()
                    || std::process::Command::new("cmd").args(["/C", "mklink", "/J"]).arg(at).arg(target).output().map(|o| o.status.success()).unwrap_or(false)
            }
            #[cfg(not(windows))]
            {
                std::os::unix::fs::symlink(target, at).is_ok()
            }
        };
        if link(&outside, &d.join("c_link")) && link(&outside, &d.join("d_link_again")) && link(&d, &d.join("a").join("up")) && link(&d.join("b"), &d.join("e_link_inside")) {
            // a link to a file outside, where the system lets one be made
            #[cfg(windows)]
            let file_link = std::os::windows::fs::symlink_file(outside.join("9.zip"), d.join("f_file_link.zip")).is_ok();
            #[cfg(not(windows))]
            let file_link = std::os::unix::fs::symlink(outside.join("9.zip"), d.join("f_file_link.zip")).is_ok();
            assert_eq!(seen(&d), vec!["0.zip", "a/1.zip", "a/sub/3.zip", "b/2.zip"]);
            let walked = files_under(&d, &mut |_| {});
            let left: Vec<String> = walked.outside.iter().map(|(l, _)| l.file_name().unwrap().to_string_lossy().to_string()).collect();
            let mut expected = vec!["c_link", "d_link_again"];
            if file_link {
                expected.push("f_file_link.zip");
            }
            assert_eq!(left, expected);
            assert!(walked.outside.iter().all(|(_, target)| target.starts_with(fs::canonicalize(&outside).unwrap())));

            // a run told to follow them goes into the first link to a folder, once
            let mut free = Walked { trees: vec![fs::canonicalize(&d).unwrap()], bound: None, outside: Vec::new() };
            let mut out: Vec<String> = Vec::new();
            files_under_with(&d, &mut free, &mut |p| out.push(p.strip_prefix(&d).unwrap().to_string_lossy().replace('\\', "/")));
            let mut expected = vec!["0.zip", "a/1.zip", "a/sub/3.zip", "b/2.zip", "c_link/9.zip"];
            if file_link {
                expected.insert(1, "f_file_link.zip");
            }
            assert_eq!(out, expected);
            assert!(free.outside.is_empty());

            // a folder given as evidence bounds the links of every folder inside it: a walk
            // that starts in `a` may follow `up`, which leads to the folder given
            let (given, inside) = (fs::canonicalize(&d).unwrap(), fs::canonicalize(d.join("a")).unwrap());
            assert_eq!(outermost(&[given.join("b"), given.clone()], &inside), given);
            assert_eq!(outermost(&[given.join("b")], &inside), inside);
            let mut within = Walked { trees: vec![inside], bound: Some(given), outside: Vec::new() };
            let mut out: Vec<String> = Vec::new();
            files_under_with(&d.join("a"), &mut within, &mut |p| out.push(p.strip_prefix(&d).unwrap().to_string_lossy().replace('\\', "/")));
            assert!(!within.outside.iter().any(|(l, _)| l.ends_with("up")), "{:?}", within.outside);
            assert!(out.contains(&"a/up/0.zip".to_string()) && out.contains(&"a/up/b/2.zip".to_string()), "{:?}", out);
        }
        let _ = fs::remove_dir_all(&d);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn the_links_left_alone_are_said_as_they_are() {
        assert_eq!(plain_path(Path::new("\\\\?\\C:\\ProgramData")), "C:\\ProgramData");
        assert_eq!(plain_path(Path::new("\\\\?\\UNC\\srv\\share\\x")), "\\\\?\\UNC\\srv\\share\\x");
        assert_eq!(plain_path(Path::new("/mnt/data/log")), "/mnt/data/log");
    }

    /// A file a run takes for a disk image and cannot read: a bare XFS superblock.
    fn unreadable_disk() -> Vec<u8> {
        let mut disk = vec![0u8; 128 * 1024];
        disk[..4].copy_from_slice(b"XFSB");
        disk
    }

    #[test]
    fn two_images_with_one_name_are_each_staged_in_a_folder_of_their_own() {
        let d = scratch("same_stem");
        let mut given = Vec::new();
        for path in ["a/disk.img", "b/disk.img", "b/disk.raw"] {
            let p = d.join(path);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, unreadable_disk()).unwrap();
            given.push(p.to_string_lossy().to_string());
        }
        // the first one twice: it is read once
        given.push(given[0].clone());
        let stage = d.join("stage");
        let ws = prepare_evidence(None, Some(&given), true, Some(&stage), false).unwrap();
        let mut folders: Vec<String> = fs::read_dir(&stage).unwrap().flatten().map(|e| e.file_name().to_string_lossy().to_string()).collect();
        folders.sort();
        // the first keeps the plain name, as an image alone always had; the others their own
        let second = image::image_folder_name_apart(&d.join("b").join("disk.img"), 0);
        let third = image::image_folder_name_apart(&d.join("b").join("disk.raw"), 0);
        let mut expected = vec!["disk".to_string(), second.clone(), third];
        expected.sort();
        assert_eq!(folders, expected);
        // the label of a row keeps what tells the images apart
        let dir = stage.join(&second).join("live").join("partition_0");
        assert_eq!(ws.container_label(&dir.to_string_lossy()), Some(format!("{}/live/partition_0", second)));
        drop(ws);

        // found under a folder, in the order of the names: the same folders
        let stage = d.join("stage2");
        let dirs = vec![d.to_string_lossy().to_string()];
        let ws = prepare_evidence(Some(&dirs), None, true, Some(&stage), false).unwrap();
        assert!(stage.join("disk").join("live").is_dir() && stage.join(&second).join("live").is_dir());
        drop(ws);

        // a staging folder kept from a run: the image it was made for has its folder again,
        // and another image of the same name, given alone to a later run, does not take it
        let stage = d.join("stage3");
        for (image, folder) in [(d.join("a").join("disk.img"), "disk".to_string()), (d.join("b").join("disk.img"), second.clone()), (d.join("a").join("disk.img"), "disk".to_string())] {
            let files = vec![image.to_string_lossy().to_string()];
            let ws = prepare_evidence(None, Some(&files), true, Some(&stage), false).unwrap();
            assert!(stage.join(&folder).join("live").is_dir(), "{} in {}", image.display(), folder);
            drop(ws);
        }
        let mut folders: Vec<String> = fs::read_dir(&stage).unwrap().flatten().map(|e| e.file_name().to_string_lossy().to_string()).collect();
        folders.sort();
        let mut expected = vec!["disk".to_string(), second.clone()];
        expected.sort();
        assert_eq!(folders, expected);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn an_image_inside_an_archive_is_staged_under_the_archive_name() {
        use std::io::Write;
        let d = scratch("zipped_image");
        // a bare XFS superblock is enough to be taken for a disk; reading it fails, which
        // is said, and the run goes on with what the archive holds beside it
        let mut disk = vec![0u8; 128 * 1024];
        disk[..4].copy_from_slice(b"XFSB");
        let archive = d.join("WS07_20260406_183000.zip");
        let mut zip = zip::ZipWriter::new(fs::File::create(&archive).unwrap());
        for (name, data) in [("_kape.cli", &b"--tsource C:"[..]), ("C/ws07.vhd", &disk[..]), ("C/Windows/System32/config/SYSTEM", &b"regf"[..])] {
            zip.start_file(name, zip::write::FileOptions::default()).unwrap();
            zip.write_all(data).unwrap();
        }
        zip.finish().unwrap();
        let stage = d.join("stage");
        let files = vec![archive.to_string_lossy().to_string()];
        let ws = prepare_evidence(None, Some(&files), true, Some(&stage), false).unwrap();
        // the archive's own folder, with the host the archive's name gives; the image gave
        // nothing, so it is no target of its own
        assert_eq!(ws.directories.len(), 1, "{:?}", ws.directories);
        assert!(ws.directories.iter().all(|d| ws.hostname_hint(d) == Some("WS07")));
        // the image was read as an image, in a folder named after the archive
        let images = archive::images_dir_for(&archive, &stage);
        let live = images.join("ws07").join("live");
        assert!(live.is_dir());
        assert_eq!(ws.container_label(&ws.directories[0]).as_deref(), Some("WS07_20260406_183000"));
        assert_eq!(ws.container_label(&live.to_string_lossy()).as_deref(), Some("WS07_20260406_183000/ws07/live"));
        // once read, the unpacked image is gone from the staging folder; what lay beside
        // it in the archive is still there
        let mut left: Vec<String> = Vec::new();
        files_under(&stage, &mut |p| left.push(p.file_name().unwrap().to_string_lossy().to_string()));
        assert!(!left.iter().any(|n| n == "ws07.vhd"), "{:?}", left);
        assert!(left.iter().any(|n| n == "SYSTEM") && left.iter().any(|n| n == "_kape.cli"), "{:?}", left);
        drop(ws);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn only_an_image_that_lies_in_the_staging_folder_is_removed() {
        let d = scratch("remove_images");
        let stage = d.join("stage");
        let unpacked = stage.join("case__0badf00d").join("C");
        fs::create_dir_all(&unpacked).unwrap();
        // a split image with its segments, and a hive beside them
        for name in ["disk.E01", "disk.E02", "SYSTEM"] {
            fs::write(unpacked.join(name), unreadable_disk()).unwrap();
        }
        // an image the user gave: it lies elsewhere
        let given = d.join("evidence.dd");
        fs::write(&given, unreadable_disk()).unwrap();
        remove_unpacked_images(&[unpacked.join("disk.E01"), given.clone()], &stage, true);
        assert!(!unpacked.join("disk.E01").exists() && !unpacked.join("disk.E02").exists());
        assert!(unpacked.join("SYSTEM").exists());
        assert!(given.exists(), "evidence is never removed");
        let _ = fs::remove_dir_all(&d);
    }

    /// The run list of a sparse file is a few bytes and can claim a hole, or zeros after
    /// the data, of any length. The copy reads the hole up to its limit and writes up to
    /// the limit of a staged file; past either it stops with the code of that limit.
    #[test]
    fn a_stream_is_copied_under_the_two_limits() {
        use std::io::Read;
        let data: Vec<u8> = (0..100_000u32).map(|n| (n % 251) as u8 + 1).collect();
        let stream = |hole: u64, tail: u64| std::io::repeat(0).take(hole).chain(std::io::Cursor::new(data.clone())).chain(std::io::repeat(0).take(tail));
        // the change journal: a hole of three megabytes of 64 KiB blocks, then its data
        let mut out = Vec::new();
        let hole = 48 * 65536;
        assert_eq!(copy_stream(&mut stream(hole, 0), &mut out, true, 1 << 20, 4 << 20).unwrap(), data.len() as u64);
        assert_eq!(out, data, "the hole is not written, the data is, whole");
        // the same stream when the hole may only be one megabyte long: refused, nothing written
        let mut out = Vec::new();
        let e = copy_stream(&mut stream(hole, 0), &mut out, true, 1 << 20, 1 << 20).unwrap_err().to_string();
        assert!(e.starts_with("[E-STAGE-02]") && e.contains("--sparse-limit") && out.is_empty(), "{e}");
        // a hole that never ends (a run list that claims an exabyte) ends at the limit too
        let e = copy_stream(&mut std::io::repeat(0), &mut Vec::new(), true, 1 << 20, 1 << 20).unwrap_err().to_string();
        assert!(e.starts_with("[E-STAGE-02]"), "{e}");
        // zeros after the data count as the file: over the limit of a staged file
        let mut out = Vec::new();
        let e = copy_stream(&mut stream(hole, 8 << 20), &mut out, true, 1 << 20, 4 << 20).unwrap_err().to_string();
        assert!(e.starts_with("[E-STAGE-01]") && e.contains("--stage-limit") && out.len() as u64 <= 1 << 20, "{e}");
        // a stream written whole: its zeros at the start are its bytes
        let mut out = Vec::new();
        assert_eq!(copy_stream(&mut stream(65536, 0), &mut out, false, 1 << 20, 0).unwrap(), 65536 + data.len() as u64);
        assert!(copy_stream(&mut stream(2 << 20, 0), &mut Vec::new(), false, 1 << 20, 0).unwrap_err().to_string().starts_with("[E-STAGE-01]"));
    }

    #[test]
    fn a_size_is_a_number_of_bytes_or_one_with_its_unit() {
        for (text, bytes) in [("1", 1), ("4096", 4096), ("64K", 64 << 10), ("500m", 500 << 20), ("64G", 64 << 30), ("4T", 4 << 40), ("2GiB", 2 << 30), ("10MB", 10 << 20), (" 3g ", 3 << 30)] {
            assert_eq!(parse_size(text), Some(bytes), "{text}");
        }
        for bad in ["", "0", "0G", "-5M", "1.5G", "lots", "G", "12X", "99999999999T", "5 G"] {
            assert_eq!(parse_size(bad), None, "{bad}");
        }
        assert_eq!((STAGE_LIMIT, SPARSE_LIMIT), (parse_size("64G").unwrap(), parse_size("4T").unwrap()));
    }

    /// An entry of an archive under the limit of a staged file: one that says it holds more
    /// is not opened, one that says nothing is cut off at the limit and removed.
    #[test]
    fn an_archive_entry_over_the_limit_leaves_no_file() {
        let d = std::env::temp_dir().join(format!("caarea_entry_limit_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let zeros = vec![0u8; 300_000];
        let out = d.join("a.log");
        assert!(archive::write_entry_within(&mut &zeros[..], &out, Some(300_000), 300_000).is_ok());
        assert_eq!(std::fs::metadata(&out).unwrap().len(), 300_000);
        std::fs::remove_file(&out).unwrap();
        for size in [Some(300_000), None] {
            let e = archive::write_entry_within(&mut &zeros[..], &out, size, 100_000).unwrap_err().to_string();
            assert!(e.starts_with("[E-STAGE-01]") && e.contains("100000"), "{e}");
            assert!(!out.exists(), "nothing of it is left");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

}
