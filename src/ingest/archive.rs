use chrono::Local;
use flate2::read::GzDecoder;
use std::collections::hash_map::DefaultHasher;
use std::fs::{self, File};
use std::hash::{Hash, Hasher};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use tar::Archive as TarArchive;
use zip::read::ZipArchive;

use crate::ingest::triage::{detect_triage_type, extract_triage_hostname, TriageInfo, TriageType};

/// Known forensic passwords used across DFIR investigations, CTFs, and triage tools
const FORENSIC_PASSWORDS: &[&[u8]] = &[
    b"",
    b"infected",
    b"cyberdefenders.org",
    b"malware",
    b"password",
    b"velox",
    b"Velociraptor",
];

/// Maximum nesting depth for archives inside archives (protects against zip quines / bombs)
const MAX_NESTING_DEPTH: usize = 5;

/// Logs a message with Caarea branding and a human-readable timestamp
fn log_message(silent: bool, message: &str) {
    if !silent {
        let timestamp = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        println!("[CAAREA {}] {}", timestamp, message);
    }
}

/// Checks if a file path is a supported compressed archive
pub fn is_supported_archive(path: &Path) -> bool {
    let filename = match path.file_name() {
        Some(n) => n.to_string_lossy().to_lowercase(),
        None => return false,
    };

    filename.ends_with(".zip")
        || filename.ends_with(".tar.gz")
        || filename.ends_with(".tgz")
        || filename.ends_with(".tar")
}

/// A container caarea does not open, by its name, and why: said once for each such file,
/// so evidence packed in one is not taken for evidence read. A `.gz` or `.xz` that is a log
/// the Linux parsers inflate is not one, nor a compressed manual page.
pub fn unsupported_container(path: &Path) -> Option<&'static str> {
    let name = path.file_name()?.to_string_lossy().to_lowercase();
    let ends = |suffixes: &[&str]| suffixes.iter().any(|x| name.ends_with(x));
    if is_supported_archive(path) {
        return None;
    }
    if ends(&[".7z"]) || name.contains(".7z.0") {
        return Some("7-Zip archives are not read");
    }
    if ends(&[".rar"]) {
        return Some("RAR archives are not read");
    }
    if ends(&[".tar.xz", ".txz", ".tar.bz2", ".tbz2", ".tbz", ".tar.zst", ".tzst", ".tar.lz4", ".tar.lzma"]) {
        return Some("a tar archive is read plain or gzip-compressed (.tar, .tar.gz, .tgz), not under this compression");
    }
    if ends(&[".zst", ".lz4", ".bz2"]) {
        return Some("this compression is not read");
    }
    if ends(&[".gz", ".xz"]) {
        // a rotated log is inflated by the parser that reads it; any other log, and a manual
        // page, are what they are named and hold nothing packed
        let plain = &name[..name.len() - 3];
        let manual = plain.rsplit_once('.').is_some_and(|(_, section)| section.len() <= 4 && section.starts_with(|c: char| c.is_ascii_digit()));
        if crate::parsers::linux::is_linux_artifact(path) || manual || plain.contains(".log") {
            return None;
        }
        return Some("a compressed file that is neither a tar archive nor a log");
    }
    None
}

/// Checks if an archive entry is a relevant forensic artifact for execution timelining
pub fn is_relevant_artifact(entry_name: &str) -> bool {
    let lower = entry_name.replace('\\', "/").to_lowercase();
    let file_name = lower.rsplit('/').next().unwrap_or(&lower);

    // Ignore VMware tools driver source modules and installer bundles
    if lower.contains("vmware-tools") || lower.contains("modules/source") {
        return false;
    }

    // EVTX logs and Prefetch files
    if file_name.ends_with(".evtx") || file_name.ends_with(".pf") {
        return true;
    }

    // NTFS metadata copies as triage tools name them
    if file_name == "$mft"
        || file_name.ends_with("$mft")
        || file_name.ends_with("_mft")
        || file_name == "$j"
        || file_name == "$usnjrnl%3a$j"
        || file_name == "$usnjrnl_$j"
        || file_name == "$usnjrnl$j"
    {
        return true;
    }

    // Windows file artifacts: PowerShell history, WER reports, Defender logs, PCA logs,
    // scheduled task definitions (extension-less files under a Tasks folder)
    if file_name == "consolehost_history.txt"
        || file_name == "report.wer"
        || ((file_name.starts_with("mplog-") || file_name.starts_with("mpdetection-")) && file_name.ends_with(".log"))
        || file_name == "pcaapplaunchdic.txt"
        || file_name == "srudb.dat"
        || file_name.ends_with(".lnk")
        || file_name.ends_with(".automaticdestinations-ms")
        || file_name.ends_with(".customdestinations-ms")
        || file_name == "activitiescache.db"
        || file_name == "activitiescache.db-wal"
        || file_name == "recentfilecache.bcf"
        || file_name == "objects.data"
        || (file_name.starts_with("pcageneraldb") && file_name.ends_with(".txt"))
        || lower.contains("/tasks/")
        || lower.starts_with("tasks/")
        || file_name.ends_with(".xml")
    {
        return true;
    }

    // What the parsers themselves go by: the names of an `$MFT` or a journal copy, and every
    // file the Linux family would read (journald, wtmp, containers, cloud-init, timers...), so
    // a parser reached from a folder is reached from a package
    if crate::parsers::ntfs::is_mft_name(file_name)
        || crate::parsers::ntfs::is_usn_name(file_name)
        || crate::parsers::linux::is_linux_artifact(Path::new(&format!("/{}", lower)))
    {
        return true;
    }

    // Windows Registry hives and their transaction logs (.LOG, .LOG1, .LOG2)
    let standard_hives = ["system", "software", "sam", "security", "default", "ntuser.dat", "usrclass.dat", "amcache.hve", "syscache.hve"];
    let hive_stem = file_name
        .trim_end_matches(".log1")
        .trim_end_matches(".log2")
        .trim_end_matches(".log");
    if standard_hives
        .iter()
        .any(|&h| hive_stem == h || hive_stem.ends_with(&format!("_{}", h)) || hive_stem.ends_with(&format!("-{}", h)))
    {
        return true;
    }
    if hive_stem.ends_with(".hve") {
        return true;
    }

    // Targeted Linux execution logs
    if file_name == "audit.log" || file_name.starts_with("audit.log.")
        || file_name == "cron" || file_name.starts_with("cron-") || file_name.starts_with("cron.log")
        || file_name == "secure" || file_name.starts_with("secure-") || file_name.starts_with("secure.")
        || file_name == "auth.log" || file_name.starts_with("auth.log.")
        || file_name == "syslog" || file_name.starts_with("syslog.")
        || file_name == "messages" || file_name.starts_with("messages-") || file_name.starts_with("messages.")
        || file_name == "kern.log" || file_name.starts_with("kern.log.")
        || file_name == "dpkg.log" || file_name.starts_with("dpkg.log.")
        || file_name == "yum.log" || file_name.starts_with("yum.log.")
        || file_name.ends_with("access_log") || file_name.ends_with("access.log") || file_name.contains("access.log.")
        || file_name == "dmesg.txt" || file_name == "dmesg" || file_name.starts_with("dmesg.")
    {
        return true;
    }

    // Linux shell & editor histories (.bash_history, .zsh_history, .viminfo, .nano_history, etc.)
    if file_name.contains("history") || file_name == ".viminfo" || file_name == "main.shada" || file_name.contains("lesshst") {
        return true;
    }

    // Linux process execution triage (ps lstart, /proc/<pid>/*)
    if file_name.starts_with("ps_") || file_name.starts_with("proc_")
        || file_name.contains("cmdline") || file_name.contains("status") || file_name.contains("environ")
        || file_name.contains("running_processes") || file_name == "hostname.txt" || file_name == "hostname"
    {
        return true;
    }

    // Linux package management
    if file_name.contains("installtime") {
        return true;
    }

    // Linux scheduled jobs & persistence (cron.d, spool/cron, systemd units)
    if lower.contains("cron.d/") || lower.contains("spool/cron/") || lower.contains("crontabs/") || lower.contains("systemd/system/")
        || lower.contains("init.d/") || file_name == "crontab" || file_name == "rc.local"
    {
        return true;
    }

    // Linux process accounting, GUI recently used, web access logs, and crash logs
    if file_name.contains("pacct") || file_name.contains("psacct") || lower.contains("/account/acct")
        || file_name == "recently-used.xbel"
        || file_name.contains("segfault") || file_name.contains("coredump")
    {
        return true;
    }

    // Host time zone evidence (etc/timezone, etc/localtime, UAC timedatectl / date output)
    if (lower.ends_with("/etc/timezone") || lower == "etc/timezone")
        || (lower.ends_with("/etc/localtime") || lower == "etc/localtime")
        || file_name == "timedatectl_status.txt" || file_name == "date.txt" || file_name == "hwclock.txt"
    {
        return true;
    }

    // Nested archives (excluding VMware drivers)
    if file_name.ends_with(".zip") || file_name.ends_with(".tar.gz") || file_name.ends_with(".tgz") || file_name.ends_with(".tar") {
        return true;
    }

    // A disk image and its segments (KAPE's zipped VHDX): unpacked whole, then read as an
    // image given directly
    if crate::ingest::image::is_image_entry_name(entry_name) {
        return true;
    }

    // Triage metadata markers (useful to preserve triage context)
    if file_name == "_kape.cli" || file_name == "client_info.json" || file_name == "manifest.json" || file_name == "uac.log" {
        return true;
    }

    false
}

/// Converts an archive entry name into a safe *relative* path that can only land inside the
/// extraction directory: root / drive prefixes are dropped, `..` components are rejected and
/// characters that are illegal on Windows (`: < > " | ? *`) are replaced by `_`.
pub fn safe_relative_path(entry_name: &str) -> Option<PathBuf> {
    let normalized = entry_name.replace('\\', "/");
    let mut out = PathBuf::new();
    for raw in normalized.split('/') {
        if raw.is_empty() || raw == "." {
            continue;
        }
        if raw == ".." {
            return None;
        }
        let cleaned: String = raw
            .chars()
            .map(|c| match c {
                ':' | '<' | '>' | '"' | '|' | '?' | '*' => '_',
                c if (c as u32) < 0x20 => '_',
                c => c,
            })
            .collect();
        let cleaned = cleaned.trim_end_matches([' ', '.']).to_string();
        if cleaned.is_empty() || cleaned == ".." {
            return None;
        }
        out.push(cleaned);
    }
    if out.as_os_str().is_empty() {
        return None;
    }
    // Belt and braces: the result must be purely relative/normal components
    if out.components().any(|c| !matches!(c, Component::Normal(_))) {
        return None;
    }
    Some(out)
}

/// Builds a unique extraction directory for an archive so that two archives with the same
/// file name (e.g. `data.zip` from several Velociraptor collections) never overwrite each other.
fn extraction_dir_for(archive_path: &Path, dest_base: &Path) -> PathBuf {
    let stem = archive_path
        .file_name()
        .and_then(|s| s.to_str())
        .map(|s| s.trim_end_matches(".tar.gz").trim_end_matches(".tgz").trim_end_matches(".zip").trim_end_matches(".tar"))
        .filter(|s| !s.is_empty())
        .unwrap_or("extracted");
    let stem_clean: String = stem
        .chars()
        .map(|c| if c.is_alphanumeric() || c == '-' || c == '_' || c == '.' { c } else { '_' })
        .collect();
    let abs = fs::canonicalize(archive_path).unwrap_or_else(|_| archive_path.to_path_buf());
    let mut hasher = DefaultHasher::new();
    abs.to_string_lossy().hash(&mut hasher);
    dest_base.join(format!("{}__{:08x}", stem_clean, hasher.finish() as u32))
}

/// Where the disk images found inside an archive are staged: beside the archive's own
/// folder, under the same name, so the label of what comes out of them starts with the
/// archive's (`kape-ws07/disk/live`).
pub fn images_dir_for(archive_path: &Path, dest_base: &Path) -> PathBuf {
    let own = extraction_dir_for(archive_path, dest_base);
    let name = own.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    let stem = name.rsplit_once("__").map(|(s, _)| s.to_string()).unwrap_or(name);
    let abs = fs::canonicalize(archive_path).unwrap_or_else(|_| archive_path.to_path_buf());
    let mut hasher = DefaultHasher::new();
    (abs.to_string_lossy().to_string() + "#images").hash(&mut hasher);
    dest_base.join(format!("{}__{:08x}", stem, hasher.finish() as u32))
}

/// What unpacking one archive, and the archives inside it, gave and did not give.
#[derive(Debug, Default)]
pub struct UnpackedArchive {
    /// The folders to read, the archive's own first.
    pub dirs: Vec<PathBuf>,
    /// Disk images found among what was unpacked: each is to be read as an image given
    /// directly (extraction, shadow copies, carving).
    pub images: Vec<PathBuf>,
    /// Entries that could not be read or written whole; nothing of them is staged.
    pub failed: Vec<String>,
    /// Containers inside that are not opened, each with the reason.
    pub unopened: Vec<(String, &'static str)>,
}

/// What is left free on the staging disk whatever an archive holds.
const STAGING_RESERVE: u64 = 512 << 20;

/// The bytes free for this user on the disk a folder is on; `None` where it cannot be asked.
#[cfg(unix)]
pub(crate) fn free_bytes(dir: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `path` is a NUL-terminated string and `st` a zeroed statvfs of the right size.
    if unsafe { libc::statvfs(path.as_ptr(), &mut st) } != 0 {
        return None;
    }
    Some((st.f_bavail as u64).saturating_mul(st.f_frsize as u64))
}

#[cfg(not(unix))]
pub(crate) fn free_bytes(_dir: &Path) -> Option<u64> {
    None
}

/// Writes one archive entry to `out_path`, whole or not at all: what could not be written
/// to its end (a full disk, a damaged entry, a wrong checksum) is removed, so a truncated
/// artifact is never parsed as a whole one. `size` is the length the archive gives for the
/// entry, when it gives one: a stream that ends early reads as a short file with no error.
pub(crate) fn write_entry<R: Read>(from: &mut R, out_path: &Path, size: Option<u64>) -> io::Result<File> {
    write_entry_within(from, out_path, size, crate::ingest::stage_limit())
}

/// [`write_entry`] under a limit of bytes given here: an entry that says it holds more is
/// not opened, and one that says nothing of its length is written up to the limit and
/// removed when it has more (`E-STAGE-01`).
pub(crate) fn write_entry_within<R: Read>(from: &mut R, out_path: &Path, size: Option<u64>, limit: u64) -> io::Result<File> {
    if size.is_some_and(|whole| whole > limit) {
        return Err(io::Error::other(crate::ingest::over_stage_limit(size, limit)));
    }
    if let Some(parent) = out_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    // An entry is not written past what the archive says it holds, nor into a disk it does
    // not fit in: a few bytes of archive can claim, or produce, terabytes (a sparse tar
    // entry, a compressed run of zeros), and the staging disk is the analyst's.
    if let (Some(whole), Some(free)) = (size, out_path.parent().and_then(free_bytes)) {
        if whole > free.saturating_sub(STAGING_RESERVE) {
            return Err(io::Error::new(io::ErrorKind::StorageFull, format!("its {} bytes do not fit in the {} free where it would be staged", whole, free)));
        }
    }
    let mut out_file = File::create(out_path)?;
    let mut bounded = from.take(size.unwrap_or(limit).saturating_add(1));
    let copied = io::copy(&mut bounded, &mut out_file).and_then(|n| match size {
        Some(whole) if n != whole => Err(io::Error::new(io::ErrorKind::UnexpectedEof, format!("{} of its {} bytes are in the archive", n, whole))),
        None if n > limit => Err(io::Error::other(crate::ingest::over_stage_limit(None, limit))),
        _ => Ok(n),
    });
    match copied {
        Ok(_) => Ok(out_file),
        Err(e) => {
            drop(out_file);
            let _ = fs::remove_file(out_path);
            Err(e)
        }
    }
}

/// Reads the top-level entries of a ZIP without deep extraction
pub fn read_zip_top_entries(zip_path: &Path) -> Option<Vec<String>> {
    let file = File::open(zip_path).ok()?;
    let mut archive = ZipArchive::new(file).ok()?;
    let mut names = Vec::with_capacity(archive.len());
    for i in 0..archive.len() {
        if let Ok(entry) = archive.by_index_raw(i) {
            names.push(entry.name().to_string());
        }
    }
    Some(names)
}

/// One record of a CSV stream (RFC 4180: quoted fields, `""` for a quote, a
/// line break inside quotes). `Ok(false)` at the end of the stream.
fn read_csv_record<R: io::BufRead>(reader: &mut R, fields: &mut Vec<String>) -> io::Result<bool> {
    fields.clear();
    let mut raw: Vec<u8> = Vec::new();
    loop {
        if reader.read_until(b'\n', &mut raw)? == 0 {
            if raw.is_empty() {
                return Ok(false);
            }
            break;
        }
        // a record ends at a line break outside quotes: an even number of them so far
        if raw.iter().filter(|b| **b == b'"').count() % 2 == 0 {
            break;
        }
    }
    while matches!(raw.last(), Some(b'\n') | Some(b'\r')) {
        raw.pop();
    }
    let text = String::from_utf8_lossy(&raw);
    let mut field = String::new();
    let mut quoted = false;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match (c, quoted) {
            ('"', true) if chars.peek() == Some(&'"') => {
                chars.next();
                field.push('"');
            }
            ('"', _) => quoted = !quoted,
            (',', false) => fields.push(std::mem::take(&mut field)),
            _ => field.push(c),
        }
    }
    fields.push(field);
    Ok(true)
}

/// The host a Cortex XDR online triage was taken from: the `host_name` column
/// its tables all carry, read from the smallest table that has a row.
pub fn cortex_online_hostname(zip_path: &Path) -> Option<String> {
    let file = File::open(zip_path).ok()?;
    let mut archive = ZipArchive::new(file).ok()?;
    let mut tables: Vec<(u64, usize)> = Vec::new();
    for i in 0..archive.len() {
        if let Ok(e) = archive.by_index_raw(i) {
            if e.name().to_lowercase().ends_with(".csv") && e.size() > 0 {
                tables.push((e.size(), i));
            }
        }
    }
    tables.sort(); // the small ones first: one row is all that is needed
    let mut fields = Vec::new();
    for (_, i) in tables {
        let Ok(entry) = archive.by_index(i) else { continue };
        let mut reader = io::BufReader::new(entry);
        if !read_csv_record(&mut reader, &mut fields).unwrap_or(false) {
            continue;
        }
        let Some(col) = fields.iter().position(|c| c.trim() == "host_name") else { continue };
        if read_csv_record(&mut reader, &mut fields).unwrap_or(false) {
            if let Some(host) = fields.get(col).map(|h| h.trim()).filter(|h| !h.is_empty()) {
                return Some(host.to_string());
            }
        }
    }
    None
}

/// A path as it was on the host, made relative and harmless: no drive colon,
/// no `..`, no empty or `.` component. `None` when nothing is left.
fn host_path_to_relative(path: &str) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for comp in path.replace('\\', "/").split('/') {
        if comp.is_empty() || comp == "." || comp == ".." {
            continue;
        }
        out.push(comp.replace([':', '*', '?', '"', '<', '>', '|'], "_"));
    }
    if out.as_os_str().is_empty() {
        None
    } else {
        Some(out)
    }
}

/// Modification times of the host's files as the triage's own listing gives
/// them (`bodyfile/bodyfile.csv`: `name`, `mtime` in milliseconds). The
/// collectors' zips carry no times, so without this every file would be dated
/// at the moment it was unpacked.
fn cortex_online_mtimes<R: Read + io::Seek>(archive: &mut ZipArchive<R>) -> std::collections::HashMap<String, u64> {
    let mut out = std::collections::HashMap::new();
    let idx = (0..archive.len()).find(|&i| archive.by_index_raw(i).map(|e| e.name().replace('\\', "/").eq_ignore_ascii_case("bodyfile/bodyfile.csv")).unwrap_or(false));
    let Some(idx) = idx else { return out };
    let Ok(entry) = archive.by_index(idx) else { return out };
    let mut reader = io::BufReader::new(entry);
    let mut fields = Vec::new();
    if !read_csv_record(&mut reader, &mut fields).unwrap_or(false) {
        return out;
    }
    let (Some(name), Some(mtime)) = (fields.iter().position(|c| c.trim() == "name"), fields.iter().position(|c| c.trim() == "mtime")) else { return out };
    while read_csv_record(&mut reader, &mut fields).unwrap_or(false) {
        if let (Some(n), Some(Ok(ms))) = (fields.get(name), fields.get(mtime).map(|m| m.trim().parse::<u64>())) {
            if ms > 0 {
                out.insert(n.clone(), ms);
            }
        }
    }
    out
}

/// Unpacks a Cortex XDR online triage into `target_dir` as the tree of the
/// host. Every collector zip (`<collector>/<collector>_<id>_<id>.zip`) has a
/// `manifest.json` whose `entries[].files[]` give, for each file, its `path`
/// on the host and its `archivedPath` inside the zip; each relevant file is
/// written at `target_dir/<path>`, with the modification time the triage's
/// listing has for it. A file the manifest does not name stays under
/// `<collector>/`. Returns (files put back at their path, files kept under
/// their collector).
pub fn unpack_cortex_online(zip_path: &Path, target_dir: &Path, silent: bool) -> Result<(usize, usize), Box<dyn std::error::Error>> {
    let mut failed = Vec::new();
    let done = unpack_cortex_online_into(zip_path, target_dir, silent, &mut failed)?;
    if !failed.is_empty() {
        log_message(silent, &format!("⚠️ {}: {} file(s) could not be written whole and are left out: {}", zip_path.display(), failed.len(), crate::ingest::first_few(&failed)));
    }
    Ok(done)
}

/// [`unpack_cortex_online`], with the files that could not be written whole named in `failed`.
fn unpack_cortex_online_into(zip_path: &Path, target_dir: &Path, silent: bool, failed: &mut Vec<String>) -> Result<(usize, usize), Box<dyn std::error::Error>> {
    let file = File::open(zip_path)?;
    let mut archive = ZipArchive::new(file)?;
    let mtimes = cortex_online_mtimes(&mut archive);
    let (mut placed, mut loose) = (0usize, 0usize);
    // files whose time on the host is not known: the collectors' zips carry
    // none, and the listing does not name them
    let mut undated: Vec<String> = Vec::new();

    for i in 0..archive.len() {
        let (name, bytes) = {
            let Ok(mut entry) = archive.by_index(i) else { continue };
            let name = entry.name().replace('\\', "/");
            if !crate::ingest::triage::is_cortex_online_collector_zip(&name) {
                continue;
            }
            // the size is what the archive says of itself: it sizes nothing, and what is
            // inflated into memory has a ceiling
            const COLLECTOR_LIMIT: u64 = 4 << 30;
            let mut bytes = Vec::with_capacity(entry.size().min(64 << 20) as usize);
            if (&mut entry).take(COLLECTOR_LIMIT + 1).read_to_end(&mut bytes).is_err() || bytes.len() as u64 > COLLECTOR_LIMIT {
                log_message(silent, &format!("⚠️ Warning: cannot read collector archive {name}"));
                continue;
            }
            (name, bytes)
        };
        let collector = name.split('/').next().unwrap_or("collector").to_string();
        let mut inner = match ZipArchive::new(io::Cursor::new(bytes)) {
            Ok(a) => a,
            Err(e) => {
                log_message(silent, &format!("⚠️ Warning: collector archive {name} is not a readable zip: {e}"));
                continue;
            }
        };

        // archivedPath -> path on the host
        let mut where_it_was: std::collections::HashMap<String, String> = std::collections::HashMap::new();
        let manifest: Option<serde_json::Value> = inner.by_name("manifest.json").ok().and_then(|m| serde_json::from_reader(m).ok());
        match &manifest {
            Some(m) => {
                for entry in m.get("entries").and_then(|e| e.as_array()).into_iter().flatten() {
                    for f in entry.get("files").and_then(|f| f.as_array()).into_iter().flatten() {
                        if let (Some(p), Some(a)) = (f.get("path").and_then(|v| v.as_str()), f.get("archivedPath").and_then(|v| v.as_str())) {
                            where_it_was.insert(a.replace('\\', "/"), p.to_string());
                        }
                    }
                }
            }
            None => log_message(silent, &format!("⚠️ Warning: {name} has no readable manifest.json: its files keep their collector's folder, not their path on the host")),
        }

        for j in 0..inner.len() {
            let mut f = match inner.by_index(j) {
                Ok(f) => f,
                Err(e) => {
                    failed.push(format!("{name}: entry {j} ({e})"));
                    continue;
                }
            };
            if f.is_dir() {
                continue;
            }
            let archived = f.name().replace('\\', "/");
            // the collector's own report of the run, not files of the host
            if matches!(archived.as_str(), "manifest.json" | "stdout.txt" | "stderr.txt" | "script_output.txt") {
                continue;
            }
            let host_path = where_it_was.get(&archived).cloned();
            let judged_as = host_path.clone().unwrap_or_else(|| format!("{collector}/{archived}"));
            let Some(relative) = host_path_to_relative(&judged_as) else { continue };
            if !is_relevant_artifact(&judged_as) {
                continue;
            }
            let as_staged = relative.to_string_lossy().replace('\\', "/");
            let out_path = target_dir.join(relative);
            let whole = f.size();
            let out_file = match write_entry(&mut f, &out_path, Some(whole)) {
                Ok(file) => file,
                Err(e) => {
                    failed.push(format!("{as_staged} ({e})"));
                    continue;
                }
            };
            // on a usr-merged system /lib, /bin and /sbin are /usr/lib, /usr/bin and
            // /usr/sbin: the listing names a file one way and the collector the other
            let listed = host_path.as_ref().and_then(|p| {
                mtimes.get(p).or_else(|| match p.strip_prefix("/usr") {
                    Some(short) if ["/lib/", "/lib64/", "/bin/", "/sbin/"].iter().any(|d| short.starts_with(d)) => mtimes.get(short),
                    Some(_) => None,
                    None if ["/lib/", "/lib64/", "/bin/", "/sbin/"].iter().any(|d| p.starts_with(d)) => mtimes.get(&format!("/usr{p}")),
                    None => None,
                })
            });
            match listed {
                Some(ms) => {
                    let _ = out_file.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_millis(*ms));
                }
                // its time on disk is the moment of this unpacking, which says
                // nothing about the host: an event dated by it will carry no time
                None => undated.push(as_staged),
            }
            if host_path.is_some() {
                placed += 1
            } else {
                loose += 1
            }
        }
    }
    if !undated.is_empty() {
        let _ = fs::write(target_dir.join(crate::parsers::linux::UNDATED_MARKER), undated.join("\n"));
    }
    Ok((placed, loose))
}

/// Inspects an archive to detect triage package type and hostname
pub fn inspect_triage_archive(path: &Path) -> Option<TriageInfo> {
    let entries = read_zip_top_entries(path).unwrap_or_default();
    Some(inspect_triage_entries(path, &entries))
}

/// [`inspect_triage_archive`] for an archive whose list of entries is already read.
pub fn inspect_triage_entries(path: &Path, entries: &[String]) -> TriageInfo {
    let path_str = path.to_string_lossy().to_string();
    let kind = detect_triage_type(&path_str, entries).unwrap_or(TriageType::Generic);
    let hostname = if kind == TriageType::CortexXdrOnline {
        // the host as the agent reported it; the name of the download is the fallback
        cortex_online_hostname(path).or_else(|| path.file_stem().map(|s| s.to_string_lossy().to_string()))
    } else {
        extract_triage_hostname(&path_str, kind)
    };

    TriageInfo {
        kind,
        source_path: path_str,
        hostname,
    }
}

/// Recursively unpacks relevant artifacts from an archive (ZIP, TAR, GZ) into a staging directory
pub fn unpack_archive_recursive(
    archive_path: &Path,
    dest_base: &Path,
    silent: bool,
) -> Result<Vec<PathBuf>, Box<dyn std::error::Error>> {
    Ok(unpack_archive_with_images(archive_path, dest_base, silent)?.dirs)
}

/// [`unpack_archive_recursive`], with the disk images found inside, and what was not read:
/// said here once for the archive and everything nested in it.
pub fn unpack_archive_with_images(archive_path: &Path, dest_base: &Path, silent: bool) -> Result<UnpackedArchive, Box<dyn std::error::Error>> {
    let mut out = UnpackedArchive::default();
    unpack_archive_at_depth(archive_path, dest_base, silent, 0, &mut out)?;
    out.images.sort();
    out.images.dedup();
    if !out.failed.is_empty() {
        log_message(
            silent,
            &format!("⚠️ {}: {} file(s) could not be read or written whole and are left out: {}", archive_path.display(), out.failed.len(), crate::ingest::first_few(&out.failed)),
        );
    }
    for (name, why) in out.unopened.iter().take(crate::ingest::MOST_NAMED) {
        log_message(silent, &format!("⚠️ {} inside {} is not opened: {}", name, archive_path.display(), why));
    }
    if out.unopened.len() > crate::ingest::MOST_NAMED {
        log_message(silent, &format!("⚠️ and {} more container(s) inside {} are not opened", out.unopened.len() - crate::ingest::MOST_NAMED, archive_path.display()));
    }
    Ok(out)
}

/// A file unpacked from an archive that is a disk image to read. A container format is
/// taken by its name or its content; a raw copy (`.dd`, `.raw`, `.img`, `.001`, or no image
/// name at all) only when its content is a disk's, since an archive of a Linux root holds
/// files with those names that are nothing of the kind (`initrd.img`).
pub fn is_image_inside_archive(path: &Path) -> bool {
    use crate::ingest::image::{is_image_file, is_supported_image, sniff_image_kind};
    if !is_supported_image(path) {
        return false;
    }
    let name = path.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
    let raw_name = !is_image_file(path) || [".dd", ".raw", ".img", ".001"].iter().any(|x| name.ends_with(x));
    !raw_name || sniff_image_kind(path).is_some()
}

fn unpack_archive_at_depth(
    archive_path: &Path,
    dest_base: &Path,
    silent: bool,
    depth: usize,
    out: &mut UnpackedArchive,
) -> Result<(), Box<dyn std::error::Error>> {
    if depth > MAX_NESTING_DEPTH {
        log_message(
            silent,
            &format!("⚠️ Skipping {}: archive nesting deeper than {} levels", archive_path.display(), MAX_NESTING_DEPTH),
        );
        return Ok(());
    }

    let target_dir = extraction_dir_for(archive_path, dest_base);
    fs::create_dir_all(&target_dir)?;

    let path_str = archive_path.to_string_lossy().to_lowercase();

    if path_str.ends_with(".zip") {
        // A Cortex XDR online triage keeps each collector's files in a zip of
        // its own, under made-up names (`entry_1_0/auth.log`); its manifest
        // says where each one was. The package is rebuilt as the tree of the
        // host, one evidence root. What else the zip holds is then unpacked
        // as any archive's: nothing of it is passed over.
        let entries = read_zip_top_entries(archive_path).unwrap_or_default();
        if crate::ingest::triage::is_cortex_online_layout(&entries) {
            let (placed, loose) = unpack_cortex_online_into(archive_path, &target_dir, silent, &mut out.failed)?;
            log_message(
                silent,
                &format!(
                    "📦 Cortex XDR online triage: {placed} file(s) put back at their path on the host{}",
                    if loose > 0 { format!(", {loose} with no manifest entry kept under their collector") } else { String::new() }
                ),
            );
            let own = |name: &str| crate::ingest::triage::is_cortex_online_collector_zip(name) || crate::ingest::triage::is_cortex_online_table(name);
            let others = entries.iter().filter(|n| !n.ends_with('/') && !own(n)).count();
            let staged = unpack_zip(archive_path, &target_dir, silent, &|name| !own(name), out)?;
            if others > 0 {
                log_message(silent, &format!("  └─ {others} file(s) of the package are outside its collectors and tables: {staged} of them are artifacts and were staged as any archive's"));
            }
        } else {
            unpack_zip(archive_path, &target_dir, silent, &|_| true, out)?;
        }
    } else if path_str.ends_with(".tar.gz") || path_str.ends_with(".tgz") {
        unpack_tar_gz(archive_path, &target_dir, silent, out)?;
    } else if path_str.ends_with(".tar") {
        unpack_tar(archive_path, &target_dir, silent, out)?;
    }

    out.dirs.push(target_dir.clone());

    // Nested archives inside the newly extracted directory are unpacked; disk images are
    // handed back to be read as images
    scan_and_unpack_nested(&target_dir, dest_base, silent, depth + 1, out)
}

/// Resolves the destination for an entry, or `None` when the entry must be skipped.
fn destination_for(entry_name: &str, target_dir: &Path, silent: bool, out: &mut UnpackedArchive) -> Option<PathBuf> {
    if !is_relevant_artifact(entry_name) {
        // not unpacked; a container that may hold evidence is named, not passed over
        if let Some(why) = unsupported_container(Path::new(&format!("/{}", entry_name.replace('\\', "/")))) {
            out.unopened.push((entry_name.to_string(), why));
        }
        return None;
    }
    match safe_relative_path(entry_name) {
        Some(rel) => Some(target_dir.join(rel)),
        None => {
            log_message(silent, &format!("⚠️ Skipping unsafe archive entry name: {:?}", entry_name));
            None
        }
    }
}

/// Unpacks relevant files from a ZIP archive, attempting known forensic passwords if encrypted
/// Only the entries `keep` accepts are looked at. Gives the number of files staged.
fn unpack_zip(zip_path: &Path, target_dir: &Path, silent: bool, keep: &dyn Fn(&str) -> bool, out: &mut UnpackedArchive) -> Result<usize, Box<dyn std::error::Error>> {
    let file = File::open(zip_path)?;
    let mut archive = ZipArchive::new(file)?;

    // Probe passwords on the first file entry
    let mut working_pwd: Option<&[u8]> = None;
    let entry_count = archive.len();

    let test_idx = (0..entry_count)
        .find(|&i| archive.by_index_raw(i).map(|e| !e.is_dir()).unwrap_or(false))
        .unwrap_or(0);

    for &pwd in FORENSIC_PASSWORDS {
        let f = match File::open(zip_path) {
            Ok(file) => file,
            Err(_) => break,
        };
        let mut probe_archive = match ZipArchive::new(f) {
            Ok(a) => a,
            Err(_) => break,
        };

        let success = if pwd.is_empty() {
            if let Ok(mut e) = probe_archive.by_index(test_idx) {
                let mut buf = [0u8; 4];
                e.read(&mut buf).is_ok()
            } else {
                false
            }
        } else if let Ok(Ok(mut e)) = probe_archive.by_index_decrypt(test_idx, pwd) {
            let mut buf = [0u8; 4];
            e.read(&mut buf).is_ok()
        } else {
            false
        };

        if success {
            working_pwd = Some(pwd);
            if !pwd.is_empty() {
                log_message(
                    silent,
                    &format!(
                        "🔓 Archive is password-protected. Unlocked with known forensic password for: {}",
                        zip_path.display()
                    ),
                );
            }
            break;
        }
    }

    if working_pwd.is_none() && matches!(archive.by_index(test_idx), Err(zip::result::ZipError::UnsupportedArchive(why)) if why.to_ascii_lowercase().contains("password")) {
        return Err(format!("{}: it is encrypted and none of the passwords triage tools use opens it; nothing was read from it", zip_path.display()).into());
    }

    let mut staged = 0usize;
    for i in 0..entry_count {
        // judged by its name first: an entry that is not wanted is not opened
        let Some(entry_name) = archive.by_index_raw(i).ok().filter(|e| !e.is_dir()).map(|e| e.name().to_string()) else { continue };
        if !keep(&entry_name) {
            continue;
        }
        let out_path = match destination_for(&entry_name, target_dir, silent, out) {
            Some(p) => p,
            None => continue,
        };
        let opened = match working_pwd {
            Some(pwd) if !pwd.is_empty() => match archive.by_index_decrypt(i, pwd) {
                Ok(Ok(e)) => Ok(e),
                Ok(Err(_)) => Err("the password does not open it".to_string()),
                Err(e) => Err(e.to_string()),
            },
            _ => archive.by_index(i).map_err(|e| e.to_string()),
        };
        let mut entry = match opened {
            Ok(e) => e,
            Err(e) => {
                out.failed.push(format!("{} ({})", entry_name, e));
                continue;
            }
        };

        let whole = entry.size();
        match write_entry(&mut entry, &out_path, Some(whole)) {
            Ok(out_file) => {
                staged += 1;
                // the entry's own modification time, not the moment of extraction: the parsers
                // that fall back on the file time (cron, systemd units) must see the host's
                let m = entry.last_modified();
                if let Some(t) = chrono::NaiveDate::from_ymd_opt(m.year() as i32, m.month() as u32, m.day() as u32)
                    .and_then(|d| d.and_hms_opt(m.hour() as u32, m.minute() as u32, m.second() as u32))
                {
                    set_file_mtime(&out_file, t.and_utc().timestamp());
                }
            }
            Err(e) => out.failed.push(format!("{} ({})", entry_name, e)),
        }
    }

    Ok(staged)
}

/// Sets a file's modification time to a Unix epoch; a failure leaves the extraction time.
fn set_file_mtime(file: &File, epoch: i64) {
    if epoch > 0 {
        if let Some(t) = std::time::UNIX_EPOCH.checked_add(std::time::Duration::from_secs(epoch as u64)) {
            let _ = file.set_modified(t);
        }
    }
}

/// Extracts the regular-file entries of a tar stream into `target_dir`, safely.
fn unpack_tar_entries<R: Read>(mut archive: TarArchive<R>, target_dir: &Path, silent: bool, out: &mut UnpackedArchive) -> Result<(), Box<dyn std::error::Error>> {
    for entry_res in archive.entries()? {
        let mut entry = match entry_res {
            Ok(e) => e,
            // a tar is a stream: past a damaged or cut-off entry nothing can be read
            Err(e) => {
                out.failed.push(format!("what follows a damaged entry: the archive is cut short or corrupt ({})", e));
                break;
            }
        };

        let kind = entry.header().entry_type();
        let path = match entry.path() {
            Ok(p) => p.to_string_lossy().to_string(),
            Err(_) => continue,
        };

        // Symlinks are never materialised, but the *target* of /etc/localtime tells us the host
        // time zone: keep it as a tiny text sidecar (`etc/localtime.symlink`).
        if kind.is_symlink() {
            let lower = path.replace('\\', "/").to_lowercase();
            if lower.ends_with("/etc/localtime") || lower == "etc/localtime" {
                if let (Ok(Some(target)), Some(out_path)) = (entry.link_name(), destination_for(&path, target_dir, silent, out)) {
                    let sidecar = out_path.with_file_name("localtime.symlink");
                    if let Some(parent) = sidecar.parent() {
                        let _ = fs::create_dir_all(parent);
                    }
                    let _ = fs::write(&sidecar, target.to_string_lossy().as_bytes());
                }
            }
            continue;
        }

        // Only regular files are evidence we can parse; devices / hardlinks are skipped too, so
        // no later entry can be redirected outside the staging directory.
        if !(kind.is_file() || kind.is_contiguous() || kind.is_gnu_sparse()) {
            continue;
        }

        let out_path = match destination_for(&path, target_dir, silent, out) {
            Some(p) => p,
            None => continue,
        };

        let mtime = entry.header().mtime().unwrap_or(0);
        let whole = entry.size();
        match write_entry(&mut entry, &out_path, Some(whole)) {
            Ok(out_file) => set_file_mtime(&out_file, mtime as i64),
            Err(e) => out.failed.push(format!("{} ({})", path, e)),
        }
    }

    Ok(())
}

/// Unpacks relevant files from a tar.gz / tgz archive
fn unpack_tar_gz(tar_path: &Path, target_dir: &Path, silent: bool, out: &mut UnpackedArchive) -> Result<(), Box<dyn std::error::Error>> {
    let file = File::open(tar_path)?;
    let gz = GzDecoder::new(file);
    unpack_tar_entries(TarArchive::new(gz), target_dir, silent, out)
}

/// Unpacks relevant files from an uncompressed tar archive
fn unpack_tar(tar_path: &Path, target_dir: &Path, silent: bool, out: &mut UnpackedArchive) -> Result<(), Box<dyn std::error::Error>> {
    let file = File::open(tar_path)?;
    unpack_tar_entries(TarArchive::new(file), target_dir, silent, out)
}

/// Scans an extracted directory: nested archives are unpacked, disk images are handed back
/// to be read as images. In the order of the names, whatever order the file system lists.
fn scan_and_unpack_nested(
    extracted_dir: &Path,
    dest_base: &Path,
    silent: bool,
    depth: usize,
    out: &mut UnpackedArchive,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut nested_archives = Vec::new();

    for entry in walkdir::WalkDir::new(extracted_dir).sort_by_file_name().into_iter().flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        if is_supported_archive(path) {
            nested_archives.push(path.to_path_buf());
        } else if is_image_inside_archive(path) {
            out.images.push(path.to_path_buf());
        }
    }

    for nested in nested_archives {
        log_message(silent, &format!("📦 Unpacking nested archive: {}", nested.display()));
        if let Err(e) = unpack_archive_at_depth(&nested, dest_base, silent, depth, out) {
            log_message(silent, &format!("⚠️ Warning: Failed to extract nested archive {}: {}", nested.display(), e));
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_safe_relative_path_blocks_traversal() {
        assert_eq!(safe_relative_path("C/Windows/System32/config/SYSTEM").unwrap(), PathBuf::from("C/Windows/System32/config/SYSTEM"));
        assert_eq!(safe_relative_path("/etc/cron.d/evil").unwrap(), PathBuf::from("etc/cron.d/evil"));
        assert_eq!(safe_relative_path("\\Windows\\System32\\evil.dll").unwrap(), PathBuf::from("Windows/System32/evil.dll"));
        assert_eq!(safe_relative_path("C:/Users/x/NTUSER.DAT").unwrap(), PathBuf::from("C_/Users/x/NTUSER.DAT"));
        assert_eq!(safe_relative_path("./a/./b").unwrap(), PathBuf::from("a/b"));
        assert!(safe_relative_path("../../evil").is_none());
        assert!(safe_relative_path("a/../../evil").is_none());
        assert!(safe_relative_path("....//....//evil.txt").is_none()); // dot-only components are rejected
        assert!(safe_relative_path("").is_none());
        assert!(safe_relative_path("/").is_none());
    }

    #[test]
    fn test_extraction_dirs_are_unique_per_source() {
        let base = Path::new("/staging");
        let a = extraction_dir_for(Path::new("/cases/hostA/data.zip"), base);
        let b = extraction_dir_for(Path::new("/cases/hostB/data.zip"), base);
        assert_ne!(a, b);
        assert!(a.file_name().unwrap().to_string_lossy().starts_with("data__"));
        let t = extraction_dir_for(Path::new("/cases/uac-host-linux-20260101.tar.gz"), base);
        assert!(t.file_name().unwrap().to_string_lossy().starts_with("uac-host-linux-20260101__"));
    }

    #[test]
    fn test_relevant_artifacts() {
        assert!(is_relevant_artifact("C/Windows/System32/config/SYSTEM"));
        assert!(is_relevant_artifact("C/Windows/System32/config/SYSTEM.LOG1"));
        assert!(is_relevant_artifact("C/Windows/System32/config/SOFTWARE.LOG"));
        assert!(is_relevant_artifact("C/Users/bob/NTUSER.DAT.LOG2"));
        assert!(is_relevant_artifact("[root]/var/log/syslog"));
        assert!(is_relevant_artifact("[root]/var/log/messages-20260101"));
        assert!(is_relevant_artifact("[root]/var/account/pacct"));
        assert!(is_relevant_artifact("[root]/var/spool/cron/crontabs/root"));
        assert!(is_relevant_artifact("[root]/etc/timezone"));
        assert!(is_relevant_artifact("[root]/etc/localtime"));
        assert!(is_relevant_artifact("live_response/system/timedatectl_status.txt"));
        assert!(!is_relevant_artifact("[root]/usr/share/doc/readme.txt"));
        // what the parsers read from a folder is kept from a package
        for kept in [
            "[root]/var/log/journal/abc/system.journal",
            "[root]/var/log/wtmp",
            "[root]/var/log/btmp.1",
            "[root]/var/log/cloud-init.log",
            "[root]/var/mail/root",
            "[root]/var/lib/docker/containers/0a1b/config.v2.json",
            "[root]/var/log/pacman.log",
            "[root]/var/log/dnf.rpm.log",
            "[root]/var/lib/systemd/timers/stamp-apt-daily.timer",
            "[root]/home/ana/.config/systemd/user/x.service",
            "[root]/var/log/httpd/ssl_access_log-20260101",
            "[root]/var/log/secure.1",
            "[root]/var/log/cron.2.gz",
            "[root]/var/log/apt/history.log.1.gz",
            "[root]/var/spool/cron/tabs/root",
            "C/$Extend/$UsnJrnl-$J",
            "C/$MFT.bin",
            "C/Windows/System32/Tasks/.NET Framework NGEN v4.0.30319",
            "Tasks/updater.exe",
            "export/evil-task.xml",
        ] {
            assert!(is_relevant_artifact(kept), "{}", kept);
        }
        assert!(!is_relevant_artifact("[root]/etc/cron.allow"));
        assert!(!is_relevant_artifact("[root]/opt/app/data.bin.gz"));
        // a disk image inside a package comes out with all its parts
        for kept in ["C/kape/2026-04-06T183000_ws07.vhdx", "img/disk.E01", "img/disk.E02", "vm/srv.vmdk", "vm/srv-flat.vmdk", "x/snap.qcow2", "x/part.dd", "x/split.001", "x/split.002"] {
            assert!(is_relevant_artifact(kept), "{}", kept);
        }
    }

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("caarea_archive_{}_{}", name, std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn zip_of(path: &Path, entries: &[(&str, &[u8])]) {
        use std::io::Write;
        let mut zip = zip::ZipWriter::new(File::create(path).unwrap());
        for (name, data) in entries {
            zip.start_file(*name, zip::write::FileOptions::default()).unwrap();
            zip.write_all(data).unwrap();
        }
        zip.finish().unwrap();
    }

    /// A reader that gives some bytes and then fails, as a damaged entry does.
    struct Breaks(usize);
    impl Read for Breaks {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.0 == 0 {
                return Err(io::Error::other("bad checksum"));
            }
            let n = self.0.min(buf.len());
            buf[..n].fill(b'x');
            self.0 -= n;
            Ok(n)
        }
    }

    #[test]
    fn an_entry_that_cannot_be_written_whole_leaves_no_file() {
        let d = scratch("write");
        let whole = d.join("a/b/whole.log");
        write_entry(&mut &b"all of it"[..], &whole, Some(9)).unwrap();
        assert_eq!(fs::read(&whole).unwrap(), b"all of it");
        let cut = d.join("a/cut.evtx");
        assert!(write_entry(&mut Breaks(5000), &cut, None).is_err());
        assert!(!cut.exists(), "a truncated artifact must not stay to be parsed as a whole one");
        // a stream that ends early gives no error, only fewer bytes than the archive says
        assert!(write_entry(&mut &b"half"[..], &cut, Some(4096)).is_err());
        // an entry that holds more than it says is cut at what it says, and is not kept
        struct Endless;
        impl Read for Endless {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                buf.fill(0);
                Ok(buf.len())
            }
        }
        assert!(write_entry(&mut Endless, &cut, Some(1000)).is_err());
        assert!(!cut.exists());
        // and one that says it holds more than the disk has free is not started
        #[cfg(unix)]
        {
            // (with the limit of a staged file out of the way: that one is met first, E-STAGE-01)
            assert!(write_entry(&mut Endless, &cut, Some(u64::MAX / 2)).unwrap_err().to_string().starts_with("[E-STAGE-01]"));
            let e = write_entry_within(&mut Endless, &cut, Some(u64::MAX / 2), u64::MAX).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::StorageFull, "{e}");
            assert!(free_bytes(cut.parent().unwrap()).is_some_and(|f| f > 0));
        }
        assert!(!cut.exists());
        // a place that cannot be created is an error too, not a silence
        assert!(write_entry(&mut &b"x"[..], &whole.join("under-a-file"), None).is_err());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_cut_off_tarball_is_said() {
        use std::io::Write;
        let d = scratch("cut_tar");
        let mut tar = tar::Builder::new(Vec::new());
        for name in ["etc/hostname", "var/log/auth.log", "var/log/syslog"] {
            let data = vec![b'a'; 3000];
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            tar.append_data(&mut header, name, &data[..]).unwrap();
        }
        let bytes = tar.into_inner().unwrap();
        // the stream ends inside the second file
        let path = d.join("cut.tar");
        File::create(&path).unwrap().write_all(&bytes[..5000]).unwrap();
        let out = unpack_archive_with_images(&path, &d.join("staging"), true).unwrap();
        assert!(out.failed.iter().any(|f| f.contains("var/log/auth.log")), "{:?}", out.failed);
        assert!(out.dirs[0].join("etc/hostname").is_file());
        assert!(!out.dirs[0].join("var/log/auth.log").exists(), "the file the stream ended in is not staged");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_disk_image_inside_an_archive_is_handed_back_as_an_image() {
        let d = scratch("nested_image");
        let mut vhdx = vec![0u8; 128 * 1024];
        vhdx[..8].copy_from_slice(b"vhdxfile");
        // a raw name whose content is no disk: a Linux root has such files
        let initrd = vec![0x1fu8; 128 * 1024];
        let inner = d.join("inner.zip");
        zip_of(&inner, &[("deep/second.vhdx", &vhdx)]);
        let inner_bytes = fs::read(&inner).unwrap();
        let outer = d.join("kape-ws07.zip");
        zip_of(
            &outer,
            &[
                ("_kape.cli", b"--tsource C:"),
                ("C/2026-04-06T183000_ws07.vhdx", &vhdx),
                ("boot/initrd.img", &initrd),
                ("more/inner.zip", &inner_bytes),
                ("more/evidence.7z", b"7z"),
                ("more/readme.txt", b"no"),
            ],
        );
        let staging = d.join("staging");
        let out = unpack_archive_with_images(&outer, &staging, true).unwrap();
        let names: Vec<String> = out.images.iter().map(|p| p.file_name().unwrap().to_string_lossy().to_string()).collect();
        assert_eq!(names.len(), 2, "{:?}", out.images);
        assert!(names.contains(&"2026-04-06T183000_ws07.vhdx".to_string()) && names.contains(&"second.vhdx".to_string()));
        assert_eq!(out.dirs.len(), 2, "the archive and the one inside it");
        assert_eq!(out.unopened, vec![("more/evidence.7z".to_string(), "7-Zip archives are not read")]);
        assert!(out.failed.is_empty());
        // the old entry point still gives the folders alone
        assert_eq!(unpack_archive_recursive(&outer, &staging, true).unwrap().len(), 2);
        // where its images are staged: named after the archive, apart from its own folder
        let images = images_dir_for(&outer, &staging);
        assert!(images.file_name().unwrap().to_string_lossy().starts_with("kape-ws07__"));
        assert_ne!(images, out.dirs[0]);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn containers_that_are_not_opened_are_known() {
        for name in ["case.7z", "case.rar", "logs.tar.xz", "logs.tar.bz2", "root.tar.zst", "dump.zst", "/x/disk.dd.gz", "/x/triage.gz", "CASE.7Z", "split.7z.001"] {
            assert!(unsupported_container(Path::new(name)).is_some(), "{}", name);
        }
        // what is opened, a rotated log the parsers inflate, a manual page, anything else
        for name in ["case.zip", "uac.tar.gz", "x.tgz", "x.tar", "/var/log/syslog.2.gz", "/var/log/auth.log.1.gz", "/var/log/messages-20260101.xz", "/usr/share/man/man1/ls.1.gz", "/var/log/apt/eipp.log.xz", "notes.txt", "SYSTEM"] {
            assert!(unsupported_container(Path::new(name)).is_none(), "{}", name);
        }
    }
}
