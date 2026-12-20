pub mod audit;
pub mod cloudinit;
pub mod containers;
pub mod crash;
pub mod histories;
pub mod journald;
pub mod packages;
pub mod pacct;
pub mod persistence;
pub mod proc;
pub mod syslog;
pub mod timezone;
pub mod utmp;
pub mod web;
pub mod xbel;

pub use timezone::HostTimezone;

use chrono::Local;
use std::collections::HashSet;
use std::error::Error;
use std::fs;
use std::path::Path;
use rayon::prelude::*;

use crate::parsers::evtx::Event;

/// Logs a message with Caarea branding and a human-readable timestamp
fn log_message(silent: bool, message: &str) {
    if !silent {
        let timestamp = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        println!("[CAAREA {}] {}", timestamp, message);
    }
}

/// Extracts the host from a UAC output name: `uac-<hostname>-<os>-<YYYYMMDDhhmmss>[.tar.gz]`.
/// Hostnames may themselves contain dashes (`uac-srv-web01-linux-20261028150000` → `srv-web01`).
pub fn hostname_from_uac_name(name: &str) -> Option<String> {
    let stem = name
        .trim_end_matches(".tar.gz")
        .trim_end_matches(".tgz")
        .trim_end_matches(".zip")
        .trim_end_matches(".tar");
    if let Some(rest) = stem.strip_prefix("uac-") {
        let parts: Vec<&str> = rest.split('-').collect();
        let host = if parts.len() >= 3 { parts[..parts.len() - 2].join("-") } else { parts[0].to_string() };
        return Some(host).filter(|h| !h.is_empty() && !h.eq_ignore_ascii_case("unknown"));
    }
    if let Some(rest) = stem.strip_prefix("uac_results_") {
        return rest.split(['-', '_']).next().map(|s| s.to_string()).filter(|h| !h.is_empty());
    }
    None
}

/// Detects the Linux hostname from the evidence itself: a `hostname` file (UAC live_response,
/// /etc/hostname, /proc/sys/kernel/hostname) or a UAC-style folder / archive name.
/// Returns `None` when neither is available.
pub fn detect_linux_hostname_opt(target: &Path) -> Option<String> {
    let tree = crate::utils::walk_tree(target, 5);
    hostname_among(target, tree.files.iter().map(|p| p.as_path()), tree.dirs.iter().map(|p| p.as_path()))
}

/// How many folders down from `base` a path is (a file in `base` is 1).
fn depth_under(base: &Path, path: &Path) -> usize {
    path.strip_prefix(base).map(|r| r.components().count()).unwrap_or(usize::MAX)
}

/// [`detect_linux_hostname_opt`] on files and folders already listed, in sorted order: the
/// first `hostname` file with a name in it, five folders down at most; else the first name of
/// the UAC kind, `base` itself or three folders down at most.
fn hostname_among<'a>(base: &Path, files: impl Iterator<Item = &'a Path> + Clone, dirs: impl Iterator<Item = &'a Path>) -> Option<String> {
    // 1. Search for hostname.txt anywhere up to depth 5
    for p in files.clone().filter(|p| depth_under(base, p) <= 5) {
        let fname = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
        // (the carver's own note of the host counts as one: `scope::HOST_MARKER`)
        if fname == "hostname.txt" || fname == "hostname" || fname == crate::parsers::scope::HOST_MARKER {
            if let Ok(content) = fs::read_to_string(p) {
                let h = content.trim();
                if !h.is_empty() && !h.contains('/') && !h.contains('\\') {
                    return Some(h.to_string());
                }
            }
        }
    }

    // 2. Infer from a folder / archive name like uac-lvmercand01.sir.example.es-linux-20260926001450
    let mut named: Vec<&Path> = files.chain(dirs).filter(|p| depth_under(base, p) <= 3).collect();
    named.sort();
    std::iter::once(base).chain(named).find_map(|p| hostname_from_uac_name(&p.file_name()?.to_string_lossy()))
}

/// Detects the computer hostname, falling back to the directory name
pub fn detect_linux_hostname(target: &Path) -> String {
    detect_linux_hostname_opt(target).unwrap_or_else(|| {
        target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("LinuxHost")
            .to_string()
    })
}

/// Checks if a directory contains Linux or UAC forensic artifacts
pub fn is_linux_target(target: &Path) -> bool {
    if !target.is_dir() {
        return false;
    }

    let tree = crate::utils::walk_tree(target, 3);
    std::iter::once(target).chain(tree.dirs.iter().map(|p| p.as_path())).any(|p| {
        p.join("live_response").is_dir()
            || p.join("[root]").is_dir()
            || p.join("uac.log").is_file()
            || (p.join("etc").is_dir() && p.join("var").join("log").is_dir())
            || p.join("var").join("log").join("audit").is_dir()
    })
}

/// The folders of a listing that are each the root of one Linux host's evidence, by the same
/// marks as [`is_linux_target`]: a UAC collection (`live_response`, `[root]`, `uac.log`) or a
/// root file system (`etc` with `var/log`, or `var/log/audit`). Only the outermost are kept:
/// a `[root]` inside a collection, or a container's file system inside a host's, is part of it.
fn host_roots(listing: &crate::parsers::scope::Listing) -> Vec<std::path::PathBuf> {
    let dirs: HashSet<&Path> = listing.dirs.iter().map(|p| p.as_path()).collect();
    let name_is = |p: &Path, n: &str| p.file_name().is_some_and(|f| f == n);
    let mut roots: Vec<std::path::PathBuf> = Vec::new();
    for d in &listing.dirs {
        let Some(parent) = d.parent() else { continue };
        if name_is(d, "live_response") || name_is(d, "[root]") || (name_is(d, "etc") && dirs.contains(parent.join("var").join("log").as_path())) {
            roots.push(parent.to_path_buf());
        } else if name_is(d, "audit") && name_is(parent, "log") && parent.parent().is_some_and(|v| name_is(v, "var")) {
            if let Some(root) = parent.parent().and_then(|v| v.parent()) {
                roots.push(root.to_path_buf());
            }
        }
    }
    for f in &listing.files {
        if name_is(f, "uac.log") {
            if let Some(parent) = f.parent() {
                roots.push(parent.to_path_buf());
            }
        }
    }
    roots.retain(|r| r.starts_with(&listing.root));
    roots.sort();
    roots.dedup();
    let mut outermost: Vec<std::path::PathBuf> = Vec::new();
    for r in roots {
        if !outermost.iter().any(|o| r.starts_with(o)) {
            outermost.push(r);
        }
    }
    outermost
}

/// One host of a listing: where its evidence starts, its name and its time zone.
struct LinuxHost {
    root: std::path::PathBuf,
    name: String,
    tz: HostTimezone,
}

/// The hosts of a listing and which one a file belongs to. With one host in the folder, or
/// none marked, the whole folder is that host's, as it always was. With two or more
/// (`uac-web01-...` next to `uac-db01-...`), each tree is read with its own name and time
/// zone, found inside it; a file outside every tree takes what the rest of the folder says.
struct LinuxHosts {
    hosts: Vec<LinuxHost>,
    /// index into `hosts` of the host of the files outside every root (always there)
    loose: usize,
}

impl LinuxHosts {
    fn of(&self, file: &Path) -> &LinuxHost {
        self.hosts.iter().take(self.loose).find(|h| file.starts_with(&h.root)).unwrap_or(&self.hosts[self.loose])
    }

    fn build(listing: &crate::parsers::scope::Listing, tz_override: Option<&HostTimezone>) -> LinuxHosts {
        let target = listing.root.as_path();
        let roots = host_roots(listing);
        let hint = listing.hint.clone();
        let dir_name = |p: &Path| p.file_name().and_then(|n| n.to_str()).unwrap_or("LinuxHost").to_string();
        let mut hosts = Vec::new();
        if roots.len() >= 2 {
            for root in &roots {
                let files = || listing.files.iter().map(|p| p.as_path()).filter(|p| p.starts_with(root));
                let dirs = listing.dirs.iter().map(|p| p.as_path()).filter(|p| p.starts_with(root));
                let name = hostname_among(root, files(), dirs).or_else(|| hint.clone()).unwrap_or_else(|| dir_name(root));
                let tz = tz_override.cloned().unwrap_or_else(|| HostTimezone::detect_among(files().filter(|p| depth_under(root, p) <= 7)));
                hosts.push(LinuxHost { root: root.clone(), name, tz });
            }
        }
        // the rest of the folder: all of it when there are not two hosts to tell apart
        let outside = |p: &&Path| roots.len() < 2 || !roots.iter().any(|r| p.starts_with(r));
        let files = || listing.files.iter().map(|p| p.as_path()).filter(outside);
        let dirs = listing.dirs.iter().map(|p| p.as_path()).filter(outside);
        let name = hostname_among(target, files(), dirs).or(hint).unwrap_or_else(|| dir_name(target));
        let tz = tz_override.cloned().unwrap_or_else(|| HostTimezone::detect_among(files().filter(|p| depth_under(target, p) <= 7)));
        let loose = hosts.len();
        hosts.push(LinuxHost { root: target.to_path_buf(), name, tz });
        LinuxHosts { hosts, loose }
    }
}

pub(crate) fn lower_components(path: &Path) -> Vec<String> {
    crate::utils::path_parts(path).iter().map(|c| c.to_lowercase()).collect()
}

/// True for files that hold crontab *definitions*: /etc/crontab, /etc/cron.d/*,
/// /var/spool/cron/<user>, /var/spool/cron/crontabs/<user>.
/// Scripts under cron.daily / cron.hourly / ... are shell scripts, not crontabs.
pub fn is_cron_definition(path: &Path) -> bool {
    let comps = lower_components(path);
    let n = comps.len();
    if n < 2 {
        return false;
    }
    let filename = &comps[n - 1];
    let parent = &comps[n - 2];

    if filename.starts_with('.') {
        return false;
    }
    if parent == "cron.d" {
        return true;
    }
    if n >= 3 && comps[n - 3] == "spool" && (parent == "cron" || parent == "crontabs") {
        return true;
    }
    // SUSE keeps the users' tables in /var/spool/cron/tabs
    if n >= 4 && comps[n - 4] == "spool" && comps[n - 3] == "cron" && parent == "tabs" {
        return true;
    }
    if n >= 4 && comps[n - 4] == "spool" && comps[n - 3] == "cron" && parent == "crontabs" {
        return true;
    }
    filename == "crontab" && parent != "cron.daily" && parent != "cron.hourly" && parent != "cron.weekly" && parent != "cron.monthly"
}

/// True for systemd unit files under a `systemd/system` (or `systemd/user`) directory.
fn is_systemd_unit(path: &Path, filename: &str) -> bool {
    let comps = lower_components(path);
    // a drop-in (`x.service.d/override.conf`) changes what the unit runs
    let drop_in = filename.ends_with(".conf") && comps.len() >= 2 && comps[comps.len() - 2].ends_with(".service.d");
    if !filename.ends_with(".service") && !drop_in {
        return false;
    }
    comps.windows(2).any(|w| w[0] == "systemd" && (w[1] == "system" || w[1] == "user"))
}

/// The syslog family by its name: `cron`, `secure`, `auth.log`, `syslog`, `messages`, `kern.log`
/// and their rotations, dated (`secure-20260101`) or numbered (`secure.1`, `cron.2`).
fn is_syslog_family(filename: &str) -> bool {
    let numbered = |stem: &str| filename.strip_prefix(stem).and_then(|r| r.strip_prefix('.')).is_some_and(|r| r.starts_with(|c: char| c.is_ascii_digit()));
    filename == "cron"
        || filename.starts_with("cron-")
        || filename.starts_with("cron.log")
        || numbered("cron")
        || filename == "secure"
        || filename.starts_with("secure-")
        || numbered("secure")
        || filename == "auth.log"
        || filename.starts_with("auth.log.")
        || filename == "syslog"
        || filename.starts_with("syslog.")
        || filename == "messages"
        || filename.starts_with("messages-")
        || filename.starts_with("messages.")
        || filename == "kern.log"
        || filename.starts_with("kern.log.")
}

fn is_history_name(filename: &str) -> bool {
    matches!(
        filename,
        ".bash_history" | ".sh_history" | ".ash_history" | ".history" | ".python_history" | ".mysql_history" | ".psql_history" | ".sqlite_history" | ".node_repl_history" | ".irb_history" | ".rediscli_history" | ".lesshst" | ".zsh_history" | "fish_history" | ".viminfo"
    )
}

/// Would [`process_linux_file_tz`] read this file? By its name and where it sits, the same
/// rules, nothing opened: what unpacks an archive keeps a file by this, so a parser that
/// exists is reached from a package as it is from a folder. A `.gz`, `.xz` or `.bz2` is judged
/// by the name under the suffix.
pub fn is_linux_artifact(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else { return false };
    if let Some(plain) = name.strip_suffix(".gz").or_else(|| name.strip_suffix(".xz")).or_else(|| name.strip_suffix(".bz2")) {
        return !plain.is_empty() && is_linux_artifact(&path.with_file_name(plain));
    }
    let f = name;
    let under = |dir: &str| lower_components(path).iter().any(|c| c == dir);
    journald::is_journal_file(f)
        || containers::is_container_file(path, f)
        || cloudinit::is_cloud_init_log(f)
        || cloudinit::is_mail_spool(path)
        || f == "ps_-axo_pid_user_lstart_args.txt"
        || is_history_name(f)
        || f == "recently-used.xbel"
        || f == "pacct"
        || f.starts_with("pacct.")
        || f == "acct"
        || f.starts_with("acct.")
        || f == "audit.log"
        || f.starts_with("audit.log.")
        || is_syslog_family(f)
        || f.contains("access_log")
        || f.contains("access.log")
        || f == "dmesg.txt"
        || f == "dmesg"
        || f.starts_with("dmesg.")
        || f.contains("rpm_-q_-a_--queryformat_installtime")
        || f == "dpkg.log"
        || f.starts_with("dpkg.log.")
        || ((f == "history.log" || f.starts_with("history.log.")) && under("apt"))
        || f == "pacman.log"
        || f.starts_with("pacman.log.")
        || f == "dnf.rpm.log"
        || f.starts_with("dnf.rpm.log.")
        || f == "yum.log"
        || f.starts_with("yum.log.")
        || (f == "history" && under("zypp"))
        || utmp::is_utmp_file(f)
        || (f.ends_with(".timer") && (f.starts_with("stamp-") || lower_components(path).windows(2).any(|w| w[0] == "systemd" && (w[1] == "system" || w[1] == "user"))))
        || is_cron_definition(path)
        || is_systemd_unit(path, f)
        || persistence::startup_kind(path).is_some()
        || f == "running_processes_full_paths.txt"
}

/// A log a parser reads, compressed with bzip2 (`auth.log.2.bz2`): it is inflated as a `.gz`
/// or `.xz` one is. Any other `.bz2` (`backup.tar.bz2`) is not a log and is not read here.
pub fn is_bzip2_log(path: &Path) -> bool {
    path.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.ends_with(".bz2")) && is_linux_artifact(path)
}

/// A writer that takes `limit` bytes and then refuses: what inflates a log stops there, with
/// nothing more held in memory or written.
struct Capped<W: std::io::Write> {
    inner: W,
    left: u64,
    full: bool,
}

impl<W: std::io::Write> std::io::Write for Capped<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.left == 0 {
            self.full = true;
            return Err(std::io::Error::other("inflated size limit reached"));
        }
        let take = (buf.len() as u64).min(self.left) as usize;
        self.inner.write_all(&buf[..take])?;
        self.left -= take as u64;
        Ok(take)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Where the bzip2 streams of a file start. `pbzip2` and `bzip2` given several files write one
/// stream after the other, each from a whole byte: `BZh`, the level, and the mark of a first
/// block (or of the end, for a stream of nothing). Ten bytes that data does not hold by
/// chance.
fn bzip2_streams(data: &[u8]) -> Vec<usize> {
    const BLOCK: [u8; 6] = [0x31, 0x41, 0x59, 0x26, 0x53, 0x59];
    const END: [u8; 6] = [0x17, 0x72, 0x45, 0x38, 0x50, 0x90];
    let mut starts = vec![0];
    starts.extend(memchr::memmem::find_iter(data, b"BZh").filter(|&at| at > 0 && data.get(at + 3).is_some_and(|l| (b'1'..=b'9').contains(l)) && data.get(at + 4..at + 10).is_some_and(|m| m == BLOCK || m == END)));
    starts
}

/// Inflates a bzip2 file, every stream of it, into `out`. A file larger than the decoder is
/// given at once is read as one stream.
fn inflate_bzip2<R: std::io::Read, W: std::io::Write>(raw: R, out: &mut W) -> bool {
    use std::io::Read;
    const WHOLE: u64 = 256 << 20;
    let mut data = Vec::new();
    let mut raw = std::io::BufReader::new(raw);
    if (&mut raw).take(WHOLE).read_to_end(&mut data).is_err() {
        return false;
    }
    if data.len() as u64 == WHOLE {
        return std::io::copy(&mut bzip2_rs::DecoderReader::new(std::io::Cursor::new(data).chain(raw)), out).is_ok();
    }
    let starts = bzip2_streams(&data);
    starts.iter().enumerate().all(|(i, &from)| {
        let to = starts.get(i + 1).copied().unwrap_or(data.len());
        std::io::copy(&mut bzip2_rs::DecoderReader::new(&data[from..to]), out).is_ok()
    })
}

/// Inflates `raw` (`gz`, `xz` or `bz2`) into `out`, `limit` bytes at most: each is cut while
/// it inflates. `false` when the data is damaged.
fn inflate_capped<R: std::io::Read, W: std::io::Write>(kind: &str, raw: R, out: W, limit: u64) -> bool {
    use std::io::Write;
    let mut capped = Capped { inner: out, left: limit, full: false };
    let ok = match kind {
        "gz" => std::io::copy(&mut flate2::read::GzDecoder::new(std::io::BufReader::new(raw)), &mut capped).is_ok(),
        // (the decoder gives an error for a stream that is cut, as the other two do)
        "bz2" => inflate_bzip2(raw, &mut capped),
        _ => lzma_rs::xz_decompress(&mut std::io::BufReader::new(raw), &mut capped).is_ok(),
    };
    // stopped by the limit: what was inflated up to it is kept
    (ok || capped.full) && capped.flush().is_ok()
}

/// Inflates a `.gz`, `.xz` or `.bz2` log into a private temporary folder, under the folders it sat in
/// (the rules that go by the place, `apt/history.log.1`, still hold) and without the
/// compression suffix, so the usual routing applies. `None` when the format is not supported
/// or the data is damaged. Files above 1 GB inflated are cut there, as they inflate. Gives
/// the folder to remove and the file.
fn decompress_to_temp(path: &Path) -> Option<(std::path::PathBuf, std::path::PathBuf)> {
    const LIMIT: u64 = 1 << 30;
    static SERIAL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let name = path.file_name()?.to_string_lossy().to_string();
    let (plain, kind) = ["gz", "xz", "bz2"].into_iter().find_map(|kind| name.strip_suffix(kind).and_then(|p| p.strip_suffix('.')).map(|p| (p.to_string(), kind)))?;
    let raw = fs::File::open(path).ok()?;
    // one folder per file, also when two threads inflate in the same instant
    let serial = SERIAL.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("caarea_inflate_{}_{}_{}", std::process::id(), chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0), serial));
    let mut place = dir.clone();
    let parents: Vec<_> = path.parent().map(|p| p.components().filter_map(|c| match c {
        std::path::Component::Normal(n) => Some(n.to_os_string()),
        _ => None,
    }).collect()).unwrap_or_default();
    for p in &parents[parents.len().saturating_sub(4)..] {
        place.push(p);
    }
    fs::create_dir_all(&place).ok()?;
    let tmp = place.join(plain);
    let inflated = fs::File::create(&tmp).map(|f| inflate_capped(kind, raw, std::io::BufWriter::new(f), LIMIT)).unwrap_or(false);
    if !inflated {
        let _ = fs::remove_dir_all(&dir);
        return None;
    }
    // keep the rotated file's own time for the parsers that use it
    if let Ok(meta) = fs::metadata(path) {
        if let Ok(m) = meta.modified() {
            if let Ok(f) = fs::OpenOptions::new().write(true).open(&tmp) {
                let _ = f.set_modified(m);
            }
        }
    }
    Some((dir, tmp))
}

/// Routes a single file to the Linux parser(s) that understand it, by file name and location.
/// Returns an empty vector for files that are not Linux execution artifacts.
pub fn process_linux_file(path: &Path, hostname: &str) -> Vec<Event> {
    process_linux_file_tz(path, hostname, &HostTimezone::utc())
}

/// Same as [`process_linux_file`] with the host time zone used for zone-less timestamps.
pub fn process_linux_file_tz(path: &Path, hostname: &str, tz: &HostTimezone) -> Vec<Event> {
    let filename = match path.file_name().and_then(|n| n.to_str()) {
        Some(n) => n,
        None => return Vec::new(),
    };
    let compressed = filename.ends_with(".gz") || filename.ends_with(".xz") || filename.ends_with(".bz2");

    // 0. Rotated logs compressed by logrotate (`auth.log.2.gz`, `audit.log.1.xz`,
    //    `syslog.3.bz2`): inflated to a temporary copy with the plain name and routed again.
    if compressed {
        // only what a parser would read is inflated: a package that sits in the folder, or a
        // compressed dump of anything, is not put in memory to learn that nothing wants it
        if !is_linux_artifact(path) {
            return Vec::new();
        }
        return match decompress_to_temp(path) {
            Some((dir, tmp)) => {
                let events = process_linux_file_tz(&tmp, hostname, tz);
                let _ = fs::remove_dir_all(dir);
                events
            }
            None => Vec::new(),
        };
    }

    // 0b. systemd journal files
    if journald::is_journal_file(filename) {
        return journald::parse_file(path, hostname);
    }

    // 0c. containers, cloud-init, cron mail spools
    if containers::is_container_file(path, filename) {
        return containers::parse_file(path, hostname);
    }
    if cloudinit::is_cloud_init_log(filename) {
        return cloudinit::parse_cloud_init_log(path, hostname, tz);
    }
    if cloudinit::is_mail_spool(path) {
        return cloudinit::parse_mail_spool(path, hostname);
    }

    // 1. Process startup / running state
    if filename == "ps_-axo_pid_user_lstart_args.txt" {
        return proc::parse_ps_lstart_file(path, hostname, tz);
    }

    // 2. Shell and Editor histories
    if filename == ".zsh_history" {
        return histories::parse_zsh_history(path, hostname);
    }
    if filename == "fish_history" {
        return histories::parse_fish_history(path, hostname);
    }
    if filename == ".viminfo" {
        return histories::parse_viminfo(path, hostname);
    }
    if let Some(kind) = histories::interpreter_history(filename) {
        return histories::parse_interpreter_history(path, hostname, kind);
    }
    if is_history_name(filename) {
        return histories::parse_bash_history(path, hostname);
    }

    // 3. Desktop recently used files (recently-used.xbel)
    if filename == "recently-used.xbel" {
        return xbel::parse_xbel_file(path, hostname);
    }

    // 4. Kernel Process Accounting (pacct / psacct / acct)
    if filename == "pacct" || filename.starts_with("pacct.") || filename == "acct" || filename.starts_with("acct.") {
        return if compressed { Vec::new() } else { pacct::parse_pacct_file(path, hostname) };
    }

    // 5. Kernel audit logs
    if filename == "audit.log" || filename.starts_with("audit.log.") {
        return if compressed { Vec::new() } else { audit::parse_audit_log(path, hostname) };
    }

    // 6. Syslog family: cron, sudo and su executions (plus kernel segfaults in the same files)
    if is_syslog_family(filename) {
        if compressed {
            return Vec::new();
        }
        let mut events = syslog::parse_syslog_file(path, hostname, tz);
        events.extend(crash::parse_segfault_log(path, hostname));
        return events;
    }

    // 7. Web server access logs (dynamic execution / webshells)
    if filename.contains("access_log") || filename.contains("access.log") {
        return if compressed { Vec::new() } else { web::parse_web_access_log(path, hostname, tz) };
    }

    // 8. Crash and segfault logs (dmesg)
    if filename == "dmesg.txt" || filename == "dmesg" || filename.starts_with("dmesg.") {
        return if compressed { Vec::new() } else { crash::parse_segfault_log(path, hostname) };
    }

    // 9. Software package installations
    if filename.contains("rpm_-q_-a_--queryformat_installtime") {
        return packages::parse_rpm_query_file(path, hostname);
    }
    if filename == "dpkg.log" || filename.starts_with("dpkg.log.") {
        return if compressed { Vec::new() } else { packages::parse_dpkg_log(path, hostname, tz) };
    }
    if (filename == "history.log" || filename.starts_with("history.log.")) && lower_components(path).iter().any(|c| c == "apt") {
        return packages::parse_apt_history(path, hostname, tz);
    }
    if filename == "pacman.log" || filename.starts_with("pacman.log.") {
        return packages::parse_pacman_log(path, hostname);
    }
    if filename == "dnf.rpm.log" || filename.starts_with("dnf.rpm.log.") || filename == "yum.log" || filename.starts_with("yum.log.") {
        return packages::parse_rpm_log(path, hostname, tz);
    }
    if filename == "history" && lower_components(path).iter().any(|c| c == "zypp") {
        return packages::parse_zypp_history(path, hostname, tz);
    }

    // 9b. Login records
    if utmp::is_utmp_file(filename) {
        return utmp::parse_file(path, hostname);
    }

    // 9c. systemd timers: last trigger stamp files and timer units
    if filename.starts_with("stamp-") && filename.ends_with(".timer") {
        return persistence::parse_timer_stamp(path, hostname);
    }
    if filename.ends_with(".timer") && lower_components(path).windows(2).any(|w| w[0] == "systemd" && (w[1] == "system" || w[1] == "user")) {
        return persistence::parse_timer_unit(path, hostname);
    }

    // 9d. The other places a host is told to run something: at jobs, rc.local,
    // ld.so.preload, profile.d, desktop autostart, forced commands of SSH keys, udev rules
    if let Some(kind) = persistence::startup_kind(path) {
        return persistence::parse_startup_file(path, hostname, kind);
    }

    // 10. Scheduled Cron Jobs (etc/crontab, etc/cron.d/*, var/spool/cron/*)
    if is_cron_definition(path) {
        return persistence::parse_cron_table_file(path, hostname);
    }

    // 11. Systemd Service units
    if is_systemd_unit(path, filename) {
        return persistence::parse_systemd_service_file(path, hostname);
    }

    // 12. In-memory running process links / deleted binaries
    if filename == "running_processes_full_paths.txt" {
        return persistence::parse_running_processes_paths(path, hostname);
    }

    Vec::new()
}

/// At the root of a staged evidence tree: the files (one per line, relative
/// to the root, forward slashes) whose modification time on the host is not
/// known, because the package they came in carries none for them. The time
/// such a file has on disk is the moment it was unpacked.
pub const UNDATED_MARKER: &str = ".caarea_undated";

/// Empties the time of the events that were dated by the file's own
/// modification time when that time is not the host's (see
/// [`UNDATED_MARKER`]). An event with a time of its own, a log line's, keeps it.
fn blank_unpack_time(events: &mut [Event], path: &Path) {
    let Some(unpacked) = fs::metadata(path).ok().and_then(|m| m.modified().ok()).map(crate::utils::systemtime_to_iso) else { return };
    for e in events.iter_mut() {
        if e.timestamp == unpacked {
            e.timestamp.clear();
        }
    }
}

/// Main entry point for processing Linux execution artifacts (UAC triages or root filesystems)
pub fn process_linux_target(target: &Path, silent: bool) -> Result<Vec<Event>, Box<dyn Error>> {
    process_linux_target_with_hint(target, silent, None, None)
}

/// Same as [`process_linux_target`] with a hostname hint discovered during ingestion (triage
/// package name) and an optional time zone override (`--tz`). Evidence-internal hostname files
/// still win over the hint; without an override the zone is detected from the evidence.
pub fn process_linux_target_with_hint(
    target: &Path,
    silent: bool,
    hint: Option<&str>,
    tz_override: Option<&HostTimezone>,
) -> Result<Vec<Event>, Box<dyn Error>> {
    process_linux_listing(&crate::parsers::scope::Listing::of(target, hint), silent, tz_override)
}

/// [`process_linux_target_with_hint`] on a folder already walked. A folder that holds the
/// evidence of two hosts or more gives each file the name and the time zone of its own host
/// ([`LinuxHosts`]).
pub fn process_linux_listing(
    listing: &crate::parsers::scope::Listing,
    silent: bool,
    tz_override: Option<&HostTimezone>,
) -> Result<Vec<Event>, Box<dyn Error>> {
    let target = listing.root.as_path();
    let hosts = LinuxHosts::build(listing, tz_override);
    for host in &hosts.hosts {
        // a host is said only when a file of its is one this family reads: not on a Windows
        // tree, where the name and the zone would be of a host that is not there, and not for
        // the files outside every tree when there are none
        if !listing.files.iter().any(|f| is_linux_artifact(f) && std::ptr::eq(hosts.of(f), host)) {
            continue;
        }
        log_message(
            silent,
            &format!(
                "🐧 Analyzing Linux execution artifacts for host: [{}], host time zone: {}{}",
                host.name,
                host.tz.describe(),
                if hosts.hosts.len() > 1 { format!(" ({})", host.root.display()) } else { String::new() }
            ),
        );
    }
    let hostname = if hosts.hosts.len() > 1 { hosts.hosts.iter().take(hosts.loose).map(|h| h.name.as_str()).collect::<Vec<_>>().join(", ") } else { hosts.hosts[0].name.clone() };

    let mut all_events = Vec::new();

    // The files come listed and sorted (`utils::walk_tree`) and are parsed one per task;
    // `collect` keeps the list order, so the timeline does not depend on the thread count or
    // on how the file system enumerates a directory.
    let paths: Vec<&std::path::PathBuf> = listing.files.iter().filter(|p| p.file_name().is_some_and(|n| n != UNDATED_MARKER && n != crate::parsers::scope::HOST_MARKER)).collect();
    let undated: HashSet<String> = fs::read_to_string(target.join(UNDATED_MARKER)).map(|l| l.lines().map(str::to_string).collect()).unwrap_or_default();
    let per_file: Vec<Vec<Event>> = crate::threads::on_idle_cores(|| paths
        .par_iter()
        .map(|path| {
            let host = hosts.of(path);
            let mut file_events = process_linux_file_tz(path, &host.name, &host.tz);
            if !undated.is_empty() {
                let relative = path.strip_prefix(target).map(|p| p.to_string_lossy().replace('\\', "/")).unwrap_or_default();
                if undated.contains(&relative) {
                    blank_unpack_time(&mut file_events, path);
                }
            }
            crate::utils::stamp_source_file(&mut file_events, &crate::utils::source_file_name(target, path));
            file_events
        })
        .collect());
    all_events.extend(per_file.into_iter().flatten());

    all_events.sort_by(|a, b| a.timestamp.cmp(&b.timestamp));

    if !all_events.is_empty() {
        let unique_artifacts: HashSet<_> = all_events.iter().map(|e| e.artifact.clone()).collect();
        let unique_users: HashSet<_> = all_events.iter().map(|e| e.subject_username.clone()).collect();

        log_message(
            silent,
            &format!(
                "\nSTATS Linux Execution Analysis: {}\n\
                ├─ Host: {}\n\
                ├─ First Event: {}\n\
                ├─ Last Event: {}\n\
                ├─ Total Events: {}\n\
                ├─ Unique Users: {}\n\
                ├─ Unique Artifacts: {:?}\n\
                └─────────────────────────\n",
                target.display(),
                hostname,
                all_events.first().unwrap().timestamp,
                all_events.last().unwrap().timestamp,
                all_events.len(),
                unique_users.len(),
                unique_artifacts
            ),
        );
    }

    Ok(all_events)
}

#[cfg(test)]
mod tests {
    /// A staged tree whose marker names one file as undated: the unit dated by that file's
    /// own time comes out with no time; the one whose file has a known time keeps it, and so
    /// does an event with a time of its own.
    #[test]
    fn an_event_dated_by_an_unpacked_file_carries_no_time() {
        let root = std::env::temp_dir().join(format!("caarea_undated_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let units = root.join("etc").join("systemd").join("system");
        fs::create_dir_all(&units).unwrap();
        let unit = "[Unit]
Description=x
[Service]
ExecStart=/opt/x/run.sh
[Install]
WantedBy=multi-user.target
";
        fs::write(units.join("undated.service"), unit).unwrap();
        fs::write(units.join("dated.service"), unit.replace("/opt/x/", "/opt/y/")).unwrap();
        let known = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_709_294_400); // 2024-03-01T12:00:00Z
        fs::OpenOptions::new().write(true).open(units.join("dated.service")).unwrap().set_modified(known).unwrap();
        fs::write(root.join(UNDATED_MARKER), "etc/systemd/system/undated.service").unwrap();

        let events = process_linux_target_with_hint(&root, true, Some("websrv01"), None).unwrap();
        let of = |needle: &str| events.iter().filter(|e| e.commandline.as_deref().unwrap_or("").contains(needle) || e.processname.contains(needle)).collect::<Vec<_>>();
        let (undated, dated) = (of("/opt/x/"), of("/opt/y/"));
        assert!(!undated.is_empty() && !dated.is_empty(), "{:?}", events.iter().map(|e| (&e.artifact, &e.processname, &e.commandline)).collect::<Vec<_>>());
        assert!(undated.iter().all(|e| e.timestamp.is_empty()), "{:?}", undated.iter().map(|e| &e.timestamp).collect::<Vec<_>>());
        assert!(dated.iter().all(|e| e.timestamp.starts_with("2024-03-01T12:00:00")), "{:?}", dated.iter().map(|e| &e.timestamp).collect::<Vec<_>>());
        // the marker itself is not evidence
        assert!(events.iter().all(|e| !e.source_file.contains(UNDATED_MARKER)));

        // an event with a time of its own keeps it, whatever the file's time
        let log = root.join("x.log");
        fs::write(&log, "x").unwrap();
        let mut own = vec![events[0].clone()];
        own[0].timestamp = "2026-11-05T13:37:28.027709Z".to_string();
        blank_unpack_time(&mut own, &log);
        assert_eq!(own[0].timestamp, "2026-11-05T13:37:28.027709Z");
        let _ = fs::remove_dir_all(&root);
    }

    use super::*;

    /// A UAC-like collection of one host under `dir`: its name, its zone, a dpkg log whose
    /// lines are in the host's wall clock.
    fn collection(dir: &Path, host: Option<&str>, zone: Option<&str>, package: &str) {
        let root = dir.join("[root]");
        std::fs::create_dir_all(root.join("etc")).unwrap();
        std::fs::create_dir_all(root.join("var").join("log")).unwrap();
        if let Some(h) = host {
            std::fs::write(root.join("etc").join("hostname"), format!("{h}\n")).unwrap();
        }
        if let Some(z) = zone {
            std::fs::write(root.join("etc").join("timezone"), format!("{z}\n")).unwrap();
        }
        std::fs::write(root.join("var").join("log").join("dpkg.log"), format!("2026-07-01 12:00:00 status installed {package}:amd64 1.0\n")).unwrap();
    }

    #[test]
    fn two_linux_hosts_in_one_folder_keep_their_own_name_and_time_zone() {
        let case = std::env::temp_dir().join(format!("caarea_two_linux_{}", std::process::id()));
        let _ = fs::remove_dir_all(&case);
        collection(&case.join("uac-web01-linux-20260701120000"), Some("web01.corp.test"), Some("Europe/Madrid"), "nginx");
        collection(&case.join("uac-db01-linux-20260701120000"), Some("db01.corp.test"), Some("Asia/Tokyo"), "postgresql");
        // a third collection that names no host and no zone: its folder name, and UTC
        collection(&case.join("uac-cache01-linux-20260701120000"), None, None, "redis");
        let events = process_linux_target_with_hint(&case, true, None, None).unwrap();
        let of = |pkg: &str| events.iter().find(|e| e.processname.starts_with(pkg)).map(|e| (e.computer.as_str(), e.timestamp.as_str())).unwrap();
        assert_eq!(of("nginx"), ("web01.corp.test", "2026-07-01T10:00:00.000000Z"));
        assert_eq!(of("postgresql"), ("db01.corp.test", "2026-07-01T03:00:00.000000Z"));
        assert_eq!(of("redis"), ("cache01", "2026-07-01T12:00:00.000000Z"));
        // --tz is for every host
        let tokyo = HostTimezone::from_spec("Asia/Tokyo").unwrap();
        let forced = process_linux_target_with_hint(&case, true, None, Some(&tokyo)).unwrap();
        assert!(forced.iter().all(|e| e.timestamp == "2026-07-01T03:00:00.000000Z"));
        // the same rows on a second run (the hosts are worked out from the sorted listing)
        assert_eq!(process_linux_target_with_hint(&case, true, None, None).unwrap(), events);
        let _ = fs::remove_dir_all(&case);
    }

    #[test]
    fn one_linux_host_in_the_folder_is_read_as_before() {
        // one collection a folder down, with its zone told by a file outside its tree
        let case = std::env::temp_dir().join(format!("caarea_one_linux_{}", std::process::id()));
        let _ = fs::remove_dir_all(&case);
        collection(&case.join("uac-web01-linux-20260701120000"), Some("web01.corp.test"), None, "nginx");
        fs::write(case.join("timedatectl_status.txt"), "               Local time: Wed 2026-07-01 12:00:00 CEST\n                Time zone: Europe/Madrid (CEST, +0200)\n").unwrap();
        // a loose file next to it belongs to the same host
        fs::create_dir_all(case.join("extra").join("var").join("lib").join("dpkg")).unwrap();
        fs::write(case.join("extra").join("dpkg.log"), "2026-07-01 12:00:00 status installed loose:amd64 1.0\n").unwrap();
        let events = process_linux_target_with_hint(&case, true, Some("HINT"), None).unwrap();
        assert_eq!(events.len(), 2);
        assert!(events.iter().all(|e| e.computer == "web01.corp.test" && e.timestamp == "2026-07-01T10:00:00.000000Z"), "{:?}", events.iter().map(|e| (&e.computer, &e.timestamp)).collect::<Vec<_>>());
        assert_eq!(detect_linux_hostname(&case), "web01.corp.test");
        // no hostname file: the name of the collection, then the hint, then the folder
        fs::remove_file(case.join("uac-web01-linux-20260701120000").join("[root]").join("etc").join("hostname")).unwrap();
        assert!(process_linux_target_with_hint(&case, true, Some("HINT"), None).unwrap().iter().all(|e| e.computer == "web01"));
        let bare = case.join("extra");
        assert!(process_linux_target_with_hint(&bare, true, Some("HINT"), None).unwrap().iter().all(|e| e.computer == "HINT"));
        assert!(process_linux_target_with_hint(&bare, true, None, None).unwrap().iter().all(|e| e.computer == "extra"));
        let _ = fs::remove_dir_all(&case);
    }

    /// `b"2026-07-01 12:00:00 status installed nginx:amd64 1.0\n".repeat(4000)` as python's
    /// `bz2.compress` writes it.
    const BZ2_OF_4000_DPKG_LINES: [u8; 194] = [
        0x42, 0x5a, 0x68, 0x39, 0x31, 0x41, 0x59, 0x26, 0x53, 0x59, 0x05, 0x44, 0xdf, 0x37, 0x00, 0xa4, 0x0f, 0xd9, 0x80, 0x00,
        0x10, 0x40, 0x03, 0x75, 0x90, 0x26, 0xa7, 0x0e, 0x40, 0x30, 0x01, 0x98, 0x00, 0x14, 0x00, 0x62, 0x34, 0xd3, 0x46, 0x85,
        0x00, 0x18, 0x8d, 0x34, 0xd1, 0xa0, 0x52, 0xaa, 0x36, 0xa6, 0x86, 0x14, 0x19, 0x91, 0x80, 0x4a, 0xae, 0xe0, 0x95, 0x59,
        0x82, 0x55, 0x7b, 0x04, 0xaa, 0xdc, 0x12, 0xab, 0x00, 0x95, 0x5a, 0x82, 0x55, 0x6a, 0x09, 0x55, 0xd8, 0x12, 0xab, 0x40,
        0x4a, 0xac, 0x02, 0x55, 0x6c, 0x04, 0xaa, 0xd4, 0x12, 0xab, 0x60, 0x4a, 0xae, 0x80, 0x95, 0x59, 0x01, 0x2a, 0xb6, 0x02,
        0x55, 0x6c, 0x09, 0x55, 0xd4, 0x12, 0xab, 0xb8, 0x25, 0x57, 0x80, 0x4a, 0xac, 0xc1, 0x2a, 0xb4, 0x04, 0xaa, 0xc0, 0x12,
        0xab, 0xa8, 0x25, 0x57, 0xc0, 0x4a, 0xae, 0x41, 0x2a, 0xb4, 0x04, 0xaa, 0xe8, 0x09, 0x55, 0xfc, 0x09, 0x55, 0xc0, 0x25,
        0x57, 0x00, 0x95, 0x5c, 0x82, 0x55, 0x6e, 0x09, 0x55, 0xc0, 0x25, 0x56, 0x40, 0x95, 0x5c, 0x01, 0x2a, 0xb2, 0x04, 0xaa,
        0xe4, 0x09, 0x55, 0xf0, 0x12, 0xab, 0x30, 0x4a, 0xac, 0x81, 0x2a, 0xb9, 0x02, 0x55, 0x76, 0x04, 0xaa, 0xd0, 0x12, 0xab,
        0x00, 0x95, 0x5f, 0x45, 0xdc, 0x91, 0x4e, 0x14, 0x24, 0x01, 0x51, 0x37, 0xcd, 0xc0,
    ];

    #[test]
    fn a_compressed_log_is_cut_while_it_inflates() {
        use std::io::Write;
        let text: Vec<u8> = b"2026-07-01 12:00:00 status installed nginx:amd64 1.0\n".repeat(4000);
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(&text).unwrap();
        let gz = gz.finish().unwrap();
        let mut xz = Vec::new();
        lzma_rs::xz_compress(&mut std::io::Cursor::new(&text), &mut xz).unwrap();
        // made by python's bz2 module from the same text (the decoder crate does not compress)
        let bz: Vec<u8> = BZ2_OF_4000_DPKG_LINES.to_vec();
        for (kind, data) in [("gz", &gz), ("xz", &xz), ("bz2", &bz)] {
            // under the limit: all of it
            let mut out = Vec::new();
            assert!(inflate_capped(kind, &data[..], &mut out, 1 << 30), "{kind}");
            assert_eq!(out, text, "{kind}");
            // over it: cut there, and what came before is kept
            let mut out = Vec::new();
            assert!(inflate_capped(kind, &data[..], &mut out, 1000), "{kind}");
            assert_eq!(out, &text[..1000], "{kind}");
            // damaged: said so
            let mut out = Vec::new();
            assert!(!inflate_capped(kind, &data[..data.len() / 2], &mut out, 1 << 30), "{kind}");
        }

        // through the router: a rotated .xz log gives its rows
        let dir = std::env::temp_dir().join(format!("caarea_inflate_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("dpkg.log.2.xz"), &xz).unwrap();
        fs::write(dir.join("dpkg.log.3.gz"), &gz).unwrap();
        assert_eq!(process_linux_file(&dir.join("dpkg.log.2.xz"), "H").len(), 4000);
        assert_eq!(process_linux_file(&dir.join("dpkg.log.3.gz"), "H").len(), 4000);

        // and so does a .bz2 one; a .bz2 no parser would read is not a log and gives nothing
        fs::write(dir.join("dpkg.log.4.bz2"), &bz).unwrap();
        fs::write(dir.join("backup.tar.bz2"), &bz).unwrap();
        assert_eq!(process_linux_file(&dir.join("dpkg.log.4.bz2"), "H").len(), 4000);
        assert!(process_linux_file(&dir.join("backup.tar.bz2"), "H").is_empty());
        assert!(is_bzip2_log(&dir.join("dpkg.log.4.bz2")));
        assert!(!is_bzip2_log(&dir.join("backup.tar.bz2")));
        assert!(!is_bzip2_log(&dir.join("dpkg.log.3.gz")));
        // a .bz2 log that is cut or is no bzip2 at all: no rows, as for a damaged .gz
        fs::write(dir.join("dpkg.log.5.bz2"), &bz[..bz.len() / 2]).unwrap();
        fs::write(dir.join("dpkg.log.6.bz2"), b"BZh91AY&SY").unwrap();
        assert!(process_linux_file(&dir.join("dpkg.log.5.bz2"), "H").is_empty());
        assert!(process_linux_file(&dir.join("dpkg.log.6.bz2"), "H").is_empty());
        // one stream after the other, as pbzip2 writes a file: every one is read
        fs::write(dir.join("dpkg.log.7.bz2"), [bz.as_slice(), bz.as_slice(), bz.as_slice()].concat()).unwrap();
        assert_eq!(process_linux_file(&dir.join("dpkg.log.7.bz2"), "H").len(), 12000);
        assert_eq!(bzip2_streams(&[bz.as_slice(), bz.as_slice()].concat()), vec![0, bz.len()]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_cron_definition_detection() {
        assert!(is_cron_definition(Path::new("/x/[root]/etc/cron.d/sysstat")));
        assert!(is_cron_definition(Path::new("C:\\triage\\etc\\cron.d\\backup")));
        assert!(is_cron_definition(Path::new("/x/etc/crontab")));
        assert!(is_cron_definition(Path::new("/x/var/spool/cron/root")));
        assert!(is_cron_definition(Path::new("/x/var/spool/cron/crontabs/www-data")));
        // Scripts, not crontabs:
        assert!(!is_cron_definition(Path::new("/x/etc/cron.daily/logrotate")));
        assert!(!is_cron_definition(Path::new("/x/etc/cron.hourly/0anacron")));
        assert!(!is_cron_definition(Path::new("/x/etc/cron.d/.placeholder")));
    }

    #[test]
    fn test_uac_hostname_parsing() {
        assert_eq!(hostname_from_uac_name("uac-srv-web01-linux-20261028150000.tar.gz").as_deref(), Some("srv-web01"));
        assert_eq!(hostname_from_uac_name("uac-lvmercand01.sir.example.es-linux-20260926001450").as_deref(), Some("lvmercand01.sir.example.es"));
        assert_eq!(hostname_from_uac_name("uac-host-aix-20260101000000").as_deref(), Some("host"));
        assert_eq!(hostname_from_uac_name("uac_results_box01_full").as_deref(), Some("box01"));
        assert_eq!(hostname_from_uac_name("kape_output.zip"), None);
    }

    #[test]
    fn test_systemd_unit_detection() {
        assert!(is_systemd_unit(Path::new("/x/etc/systemd/system/evil.service"), "evil.service"));
        assert!(is_systemd_unit(Path::new("/x/usr/lib/systemd/system/sshd.service"), "sshd.service"));
        assert!(!is_systemd_unit(Path::new("/x/etc/systemd/system/evil.timer"), "evil.timer"));
        assert!(!is_systemd_unit(Path::new("/x/home/u/evil.service"), "evil.service"));
    }
}
