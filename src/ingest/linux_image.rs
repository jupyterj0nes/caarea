//! Linux file systems inside disk images: ext2/3/4 partitions (MBR, GPT or a bare
//! partition image), ext4 and XFS logical volumes inside LVM2 physical volumes, and XFS
//! partitions through [`super::xfs_image`]. The files the
//! Linux parsers know are copied out with their original paths (`etc/hostname`,
//! `var/log/auth.log`, `home/<user>/.bash_history`, ...), so the extracted tree is handled
//! exactly like a UAC collection, time-zone detection included.
//!
//! A host often keeps `/var`, `/var/log`, `/home`, `/tmp`, `/opt` or `/srv` on a volume of
//! its own (LVM, hardened RHEL). The rules below are absolute paths, so each volume is read
//! under the place it was mounted at: the `/etc/fstab` of the root volume says where (by
//! UUID, label, LVM name or partition number) and, when it does not, what the volume's own
//! root holds. The files of every volume of a host land in one tree, the root volume's.
//!
//! Partition discovery is the one masstin uses; the file list is caarea's.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::marker::PhantomData;
use std::path::{Path, PathBuf};

use evidencefs::ext4_view::{Ext4, Ext4Read, FileType};

const EXT4_SUPER_MAGIC: u16 = 0xEF53;
const GPT_LINUX_FS_GUID: [u8; 16] = [
    0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47, 0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4,
];
const GPT_LINUX_LVM_GUID: [u8; 16] = [
    0x79, 0xD3, 0xD6, 0xE6, 0x07, 0xF5, 0xC2, 0x44, 0xA2, 0x3C, 0x23, 0x8F, 0x2A, 0x3D, 0xF9, 0x28,
];
/// Files larger than this are not copied (journals and logs stay well below).
pub(crate) const MAX_FILE_BYTES: u64 = 1 << 30;
/// Files of the scratch folders (`/tmp`, `/var/tmp`, `/dev/shm`) larger than this are not copied.
const MAX_SCRATCH_BYTES: u64 = 4 << 20;
/// Directory walk depth under the roots listed below.
pub(crate) const MAX_DEPTH: usize = 6;
/// Directory walk depth under the home of an account that is not under `/home`.
const HOME_DEPTH: usize = 4;
/// Directory entries looked at under one walked folder, and under one such home, before
/// the walk stops and says so.
const MAX_WALK_ENTRIES: usize = 400_000;
const MAX_HOME_ENTRIES: usize = 20_000;
/// Homes taken from `/etc/passwd`.
const MAX_HOMES: usize = 256;

/// Is this an ext2/3/4 superblock (the 1024 bytes at offset 1024 of the volume, or their
/// first 128)? The magic alone is two bytes, which one file in 65,536 has there by chance:
/// the sizes, the counts and the small enumerations around it must hold too.
pub fn ext_superblock_ok(sb: &[u8]) -> bool {
    if sb.len() < 0x80 {
        return false;
    }
    let u32_at = |o: usize| u32::from_le_bytes([sb[o], sb[o + 1], sb[o + 2], sb[o + 3]]);
    let u16_at = |o: usize| u16::from_le_bytes([sb[o], sb[o + 1]]);
    if u16_at(0x38) != EXT4_SUPER_MAGIC {
        return false;
    }
    let inodes = u32_at(0x00);
    let blocks = u32_at(0x04);
    // over 2^32 blocks the rest of the count is at 0x150
    let blocks_high = if sb.len() >= 0x154 { u32_at(0x150) } else { 0 };
    let free_inodes = u32_at(0x10);
    let first_data_block = u32_at(0x14);
    let log_block_size = u32_at(0x18);
    let blocks_per_group = u32_at(0x20);
    let inodes_per_group = u32_at(0x28);
    let state = u16_at(0x3A);
    let errors = u16_at(0x3C);
    let creator_os = u32_at(0x48);
    let revision = u32_at(0x4C);
    log_block_size <= 6
        && inodes > 0
        && (blocks > 0 || blocks_high > 0)
        && blocks_per_group > 0
        && inodes_per_group > 0
        && inodes % inodes_per_group == 0
        && free_inodes <= inodes
        && first_data_block <= 1
        // clean, errors, orphans being recovered, fast-commit replay
        && state & !0x27 == 0
        && errors <= 3
        && creator_os <= 4
        && revision <= 1
}

/// Does an ext2/3/4 superblock sit at `offset`?
pub fn verify_ext4_superblock<R: Read + Seek + ?Sized>(reader: &mut R, offset: u64) -> bool {
    let mut sb = [0u8; 1024];
    reader.seek(SeekFrom::Start(offset + 1024)).is_ok() && reader.read_exact(&mut sb).is_ok() && ext_superblock_ok(&sb)
}

/// Byte offsets of ext partitions (`ext4`), XFS partitions (`xfs`) and LVM physical volumes (`lvm`).
pub struct LinuxPartitions {
    pub ext4: Vec<u64>,
    pub xfs: Vec<u64>,
    pub lvm: Vec<u64>,
    /// For every partition a table named: its offset, its number in the table (from 1) and
    /// its `PARTUUID`, which is how an `/etc/fstab` may name it.
    pub table: Vec<(u64, u32, String)>,
}

impl LinuxPartitions {
    pub fn is_empty(&self) -> bool {
        self.ext4.is_empty() && self.xfs.is_empty() && self.lvm.is_empty()
    }
}

/// A GUID as text, from its mixed-endian form on disk.
fn guid_text(g: &[u8]) -> String {
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{}",
        u32::from_le_bytes([g[0], g[1], g[2], g[3]]),
        u16::from_le_bytes([g[4], g[5]]),
        u16::from_le_bytes([g[6], g[7]]),
        g[8],
        g[9],
        g[10..16].iter().map(|b| format!("{:02x}", b)).collect::<String>()
    )
}

/// Does an LVM2 physical volume start at `offset`? Its label is the second 512 bytes,
/// whatever the size of the disk's sectors.
fn is_lvm_label<R: Read + Seek + ?Sized>(reader: &mut R, offset: u64) -> bool {
    let mut label = [0u8; 8];
    reader.seek(SeekFrom::Start(offset + 512)).is_ok() && reader.read_exact(&mut label).is_ok() && &label == b"LABELONE"
}

pub fn find_linux_partitions<R: Read + Seek>(reader: &mut R) -> LinuxPartitions {
    let mut out = LinuxPartitions { ext4: Vec::new(), xfs: Vec::new(), lvm: Vec::new(), table: Vec::new() };
    if reader.seek(SeekFrom::Start(0)).is_err() {
        return out;
    }
    let mut mbr = [0u8; 512];
    if reader.read_exact(&mut mbr).is_ok() && mbr[510] == 0x55 && mbr[511] == 0xAA {
        if mbr[446 + 4] == 0xEE {
            // GPT, its sectors of 512 bytes or of 4096
            if let Some(gpt) = super::image::read_gpt(reader) {
                for (number, entry) in gpt.entries(reader) {
                    let guid: [u8; 16] = entry[0..16].try_into().unwrap();
                    let offset = gpt.first_byte(&entry);
                    out.table.push((offset, number, guid_text(&entry[16..32])));
                    if guid == GPT_LINUX_LVM_GUID {
                        out.lvm.push(offset);
                    } else if verify_ext4_superblock(reader, offset) {
                        out.ext4.push(offset);
                    } else if super::xfs_image::verify_xfs_superblock(reader, offset) {
                        out.xfs.push(offset);
                    } else if guid == GPT_LINUX_FS_GUID {
                        // Linux data partition that is not ext: could still be an LVM PV
                        out.lvm.push(offset);
                    }
                }
            }
        } else {
            let disk_id = u32::from_le_bytes([mbr[440], mbr[441], mbr[442], mbr[443]]);
            for i in 0..4 {
                let e = 446 + i * 16;
                let ptype = mbr[e + 4];
                let lba = u32::from_le_bytes([mbr[e + 8], mbr[e + 9], mbr[e + 10], mbr[e + 11]]) as u64;
                if lba == 0 {
                    continue;
                }
                // sectors of 512 bytes, unless what the partition holds is only there when
                // they are counted as 4096 (a 4Kn disk)
                let holds = |reader: &mut R, at: u64| verify_ext4_superblock(reader, at) || super::xfs_image::verify_xfs_superblock(reader, at) || is_lvm_label(reader, at);
                let offset = if !holds(reader, lba * 512) && holds(reader, lba * 4096) { lba * 4096 } else { lba * 512 };
                out.table.push((offset, i as u32 + 1, format!("{:08x}-{:02x}", disk_id, i + 1)));
                match ptype {
                    0x8E => out.lvm.push(offset),
                    0x83 | 0x93 | 0xFD => {
                        if verify_ext4_superblock(reader, offset) {
                            out.ext4.push(offset);
                        } else if super::xfs_image::verify_xfs_superblock(reader, offset) {
                            out.xfs.push(offset);
                        } else {
                            out.lvm.push(offset);
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    if out.is_empty() {
        if verify_ext4_superblock(reader, 0) {
            out.ext4.push(0);
        } else if super::xfs_image::verify_xfs_superblock(reader, 0) {
            out.xfs.push(0);
        } else if is_lvm_label(reader, 0) {
            // a physical volume copied on its own, with no partition table before it
            out.lvm.push(0);
        }
    }
    out
}

/// Anything that reads and seeks, as one object: the readers of every image format, a
/// logical volume laid over one of them.
pub(crate) trait ReadSeek: Read + Seek {}
impl<T: Read + Seek + ?Sized> ReadSeek for T {}

/// A borrowed reader with its lifetime taken away. The file system drivers own their reader
/// (`Box<dyn Ext4Read>`, `Arc<dyn BlockRead>`) and so want one that lives for ever; ours is
/// borrowed. [`ExtVolume`] and [`super::xfs_image::XfsVolume`] keep the borrow in their own
/// type, so the driver cannot outlive the reader, and nothing else touches it meanwhile.
pub(crate) fn forget_lifetime<'a>(reader: &'a mut dyn ReadSeek) -> *mut (dyn ReadSeek + 'static) {
    let ptr: *mut (dyn ReadSeek + 'a) = reader;
    // only the lifetime in the type changes
    unsafe { std::mem::transmute::<*mut (dyn ReadSeek + 'a), *mut (dyn ReadSeek + 'static)>(ptr) }
}

struct ErasedReader {
    reader: *mut (dyn ReadSeek + 'static),
    offset: u64,
}

unsafe impl Send for ErasedReader {}
unsafe impl Sync for ErasedReader {}

impl Ext4Read for ErasedReader {
    fn read(&mut self, start_byte: u64, dst: &mut [u8]) -> Result<(), Box<dyn core::error::Error + Send + Sync + 'static>> {
        let reader = unsafe { &mut *self.reader };
        reader.seek(SeekFrom::Start(self.offset + start_byte))?;
        reader.read_exact(dst)?;
        Ok(())
    }
}

/// Exact paths copied when present.
pub(crate) const EXACT_FILES: &[&str] = &[
    "/etc/hostname",
    "/etc/timezone",
    "/etc/localtime",
    "/etc/os-release",
    "/etc/passwd",
    "/var/run/utmp",
    "/run/utmp",
    "/var/log/wtmp",
    "/var/log/btmp",
    "/var/log/lastlog",
    "/var/log/dpkg.log",
    "/var/log/yum.log",
    "/var/log/dnf.log",
    "/var/log/dnf.rpm.log",
    "/var/log/pacman.log",
    "/var/log/zypp/history",
    "/var/log/cloud-init.log",
    "/var/log/cloud-init-output.log",
    "/var/log/apt/history.log",
    "/var/log/apt/term.log",
    "/var/log/sudo.log",
];

/// Directories walked (depth-limited) with a name filter.
pub(crate) const WALK_DIRS: &[&str] = &[
    "/var/log",
    "/var/account",
    "/var/log/account",
    // (the cron tables and the systemd units are not copied: they say what is set to run,
    // which faramir reads; the stamp of a timer says it fired)
    "/var/lib/systemd/timers",
    "/var/mail",
    "/var/spool/mail",
    "/var/lib/docker/containers",
    "/var/lib/containerd/io.containerd.runtime.v2.task",
    // podman keeps its list of containers here; the layers beside it are whole systems
    // and are left alone
    "/var/lib/containers/storage/overlay-containers",
    "/var/log/pods",
    "/home",
    "/root",
    "/tmp",
    "/var/tmp",
    "/dev/shm",
    "/var/www",
];

fn is_scratch(path: &str) -> bool {
    ["/tmp", "/var/tmp", "/dev/shm"].iter().any(|d| under(path, d))
}

/// Is `path` the folder `dir` or something below it?
fn under(path: &str, dir: &str) -> bool {
    dir == "/" || path == dir || path.strip_prefix(dir).is_some_and(|r| r.starts_with('/'))
}

/// Should a file under one of the walked folders be copied? Decided on its full path on
/// the host, whatever volume it is on.
pub(crate) fn wanted(path: &str, name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    let p = path.to_ascii_lowercase();
    // histories and editor state in any home
    if n.ends_with("_history") || n == ".history" || n == ".viminfo" || n == ".lesshst" || n == "fish_history" || n == "recently-used.xbel" {
        return true;
    }
    // whatever the Linux parsers would read of a folder, they read of an image
    if crate::parsers::linux::is_linux_artifact(Path::new(path)) {
        return true;
    }
    if p.starts_with("/var/log/") {
        // rotated and compressed variants included; journals; audit
        let stem = n.split('.').next().unwrap_or("");
        return matches!(
            stem,
            "auth" | "secure" | "syslog" | "messages" | "cron" | "kern" | "dpkg" | "yum" | "dnf" | "pacman" | "audit" | "history" | "term"
                | "wtmp" | "btmp" | "lastlog" | "sudo" | "pacct" | "acct" | "dmesg" | "boot" | "cloud-init" | "cloud-init-output"
        ) || n.ends_with(".journal")
            || n.ends_with(".journal~")
            || p.contains("/var/log/pods/");
    }
    if p.starts_with("/var/account") || p.starts_with("/var/log/account") {
        return n.starts_with("pacct") || n.starts_with("acct");
    }
    if p.starts_with("/var/lib/systemd/timers") {
        return n.starts_with("stamp-");
    }
    if p.starts_with("/var/mail") || p.starts_with("/var/spool/mail") {
        return true;
    }
    if p.starts_with("/var/lib/docker/containers") {
        return n == "config.v2.json" || n == "hostconfig.json" || n.ends_with("-json.log");
    }
    if p.starts_with("/var/lib/containerd") {
        return n == "config.json";
    }
    if p.starts_with("/var/lib/containers") {
        return n == "containers.json";
    }
    if p.starts_with("/var/www") {
        return n.contains("access") && n.contains("log");
    }
    // /tmp, /var/tmp, /dev/shm: scripts and binaries dropped there (small files only)
    if is_scratch(&p) {
        return n.ends_with(".sh") || n.ends_with(".py") || n.ends_with(".pl") || n.ends_with(".elf") || !n.contains('.');
    }
    false
}

/// Where a file of the image goes under the staging folder. The path comes from the image
/// (a home folder is whatever `/etc/passwd` says): each of its parts is kept as a name
/// inside the folder, so `..`, a `\`, a drive letter or a UNC prefix (which on Windows
/// would replace the folder it is joined to) cannot take the file elsewhere.
pub(crate) fn dest_for(output_dir: &Path, linux_path: &str) -> PathBuf {
    let mut dest = output_dir.to_path_buf();
    for part in linux_path.split('/') {
        match part {
            "" | "." => {}
            ".." => dest.push("_"),
            _ => dest.push(part.replace(['\\', ':', '\0'], "_")),
        }
    }
    dest
}

/// Writes a file whole, or not at all: what could not be written to its end is removed.
pub(crate) fn write_file(dest: &Path, data: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = dest.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let written = File::create(dest).and_then(|mut f| f.write_all(data));
    if written.is_err() {
        let _ = fs::remove_file(dest);
    }
    written
}

/// Gives a staged file the time it had on the host: what is dated by it (timer stamps,
/// histories, the year of a syslog) takes the host's.
pub(crate) fn set_mtime(dest: &Path, seconds: i64, nanos: u32) {
    if let Some(t) = std::time::UNIX_EPOCH.checked_add(std::time::Duration::new(seconds.max(0) as u64, nanos)) {
        let _ = File::options().write(true).open(dest).and_then(|f| f.set_modified(t));
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum EntryKind {
    File,
    Dir,
    Link,
    Other,
}

/// How copying one file out of a volume ended.
pub(crate) enum Copied {
    Done,
    /// No regular file is there.
    Absent,
    TooBig,
    Failed(String),
}

/// One file system of an image, as the extraction needs it. Paths are the volume's own,
/// from its root. A link in the last component of a file's path is followed.
pub(crate) trait VolumeFs {
    /// The entries of a directory, sorted by name. `None` when it is not one.
    fn list(&mut self, path: &str) -> Option<Vec<(String, EntryKind)>>;
    fn copy(&mut self, path: &str, dest: &Path, max_bytes: u64) -> Copied;
    /// A small file, whole. `None` when it is absent, not a file or over `max_bytes`.
    fn read_small(&mut self, path: &str, max_bytes: u64) -> Option<Vec<u8>>;
    /// Where a link points. `None` when the path is not a link.
    fn link_target(&mut self, path: &str) -> Option<String>;
}

/// An ext2/3/4 file system over a borrowed reader.
pub(crate) struct ExtVolume<'a> {
    fs: Ext4,
    _reader: PhantomData<&'a mut ()>,
}

impl<'a> ExtVolume<'a> {
    pub(crate) fn open(reader: &'a mut dyn ReadSeek, offset: u64) -> Result<Self, String> {
        let bridge = ErasedReader { reader: forget_lifetime(reader), offset };
        let fs = Ext4::load(Box::new(bridge)).map_err(|e| format!("cannot load ext file system at {:#x}: {}", offset, e))?;
        Ok(ExtVolume { fs, _reader: PhantomData })
    }
}

impl VolumeFs for ExtVolume<'_> {
    fn list(&mut self, path: &str) -> Option<Vec<(String, EntryKind)>> {
        let entries = self.fs.read_dir(path).ok()?;
        let mut out = Vec::new();
        for entry in entries.flatten() {
            let Ok(name) = entry.file_name().as_str().map(|s| s.to_string()) else { continue };
            if name == "." || name == ".." {
                continue;
            }
            let kind = match entry.file_type() {
                Ok(FileType::Directory) => EntryKind::Dir,
                Ok(FileType::Regular) => EntryKind::File,
                Ok(FileType::Symlink) => EntryKind::Link,
                _ => EntryKind::Other,
            };
            out.push((name, kind));
        }
        out.sort();
        Some(out)
    }

    fn copy(&mut self, path: &str, dest: &Path, max_bytes: u64) -> Copied {
        let meta = match self.fs.metadata(path) {
            Ok(m) if m.file_type() == FileType::Regular => m,
            _ => return Copied::Absent,
        };
        if meta.len() > max_bytes {
            return Copied::TooBig;
        }
        let data = match self.fs.read(path) {
            Ok(d) => d,
            Err(e) => return Copied::Failed(e.to_string()),
        };
        if let Err(e) = write_file(dest, &data) {
            return Copied::Failed(e.to_string());
        }
        set_mtime(dest, meta.modified().seconds(), meta.modified().nanoseconds());
        Copied::Done
    }

    fn read_small(&mut self, path: &str, max_bytes: u64) -> Option<Vec<u8>> {
        match self.fs.metadata(path) {
            Ok(m) if m.file_type() == FileType::Regular && m.len() <= max_bytes => self.fs.read(path).ok(),
            _ => None,
        }
    }

    fn link_target(&mut self, path: &str) -> Option<String> {
        self.fs.read_link(path).ok().map(|t| t.display().to_string())
    }
}

/// What tells one volume from another: what an `/etc/fstab` may name it by.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct VolumeFacts {
    /// The file system's UUID, as `blkid` prints it.
    pub uuid: String,
    pub label: String,
    /// Its number in the partition table, from 1.
    pub part_number: Option<u32>,
    pub part_uuid: Option<String>,
    /// Volume group and logical volume.
    pub lvm: Option<(String, String)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FsKind {
    Ext,
    Xfs,
}

impl FsKind {
    fn word(self) -> &'static str {
        match self {
            FsKind::Ext => "ext",
            FsKind::Xfs => "XFS",
        }
    }
}

fn uuid_text(b: &[u8]) -> String {
    let hex = |r: std::ops::Range<usize>| b[r].iter().map(|x| format!("{:02x}", x)).collect::<String>();
    format!("{}-{}-{}-{}-{}", hex(0..4), hex(4..6), hex(6..8), hex(8..10), hex(10..16))
}

fn name_text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).trim_end_matches('\0').trim().to_string()
}

/// UUID and label of the file system at `offset`, from its superblock.
fn read_identity(reader: &mut dyn ReadSeek, offset: u64, kind: FsKind) -> (String, String) {
    let mut sb = [0u8; 1024];
    let at = if kind == FsKind::Ext { offset + 1024 } else { offset };
    if reader.seek(SeekFrom::Start(at)).is_err() || reader.read_exact(&mut sb).is_err() {
        return (String::new(), String::new());
    }
    match kind {
        FsKind::Ext => (uuid_text(&sb[0x68..0x78]), name_text(&sb[0x78..0x88])),
        FsKind::Xfs => (uuid_text(&sb[32..48]), name_text(&sb[108..120])),
    }
}

/// One line of `/etc/fstab` that mounts something somewhere.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct FstabEntry {
    pub spec: String,
    pub mount: String,
    pub fstype: String,
}

pub(crate) fn parse_fstab(text: &str) -> Vec<FstabEntry> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split_whitespace();
        let (Some(spec), Some(mount)) = (fields.next(), fields.next()) else { continue };
        let fstype = fields.next().unwrap_or("auto").to_ascii_lowercase();
        // a mount point is where files of that volume are staged: one with `..` in it
        // would stage them outside the staging folder
        if !mount.starts_with('/') || fstype == "swap" || mount.split('/').any(|part| part == "..") || mount.contains('\\') {
            continue;
        }
        // a space in a mount point is written \040
        let mount = mount.replace("\\040", " ");
        let mount = if mount.len() > 1 { mount.trim_end_matches('/').to_string() } else { mount };
        out.push(FstabEntry { spec: spec.trim_matches('"').to_string(), mount, fstype });
    }
    out
}

/// The disk and the partition number in a device name: `/dev/sda3` is (`sda`, 3),
/// `/dev/nvme0n1p2` is (`nvme0n1`, 2). `None` for anything else.
fn device_partition(spec: &str) -> Option<(String, u32)> {
    let name = spec.strip_prefix("/dev/")?;
    if name.contains('/') {
        return None;
    }
    let digits = name.len() - name.trim_end_matches(|c: char| c.is_ascii_digit()).len();
    if digits == 0 || digits == name.len() {
        return None;
    }
    let (disk, number) = name.split_at(name.len() - digits);
    let number: u32 = number.parse().ok()?;
    let lettered = ["sd", "hd", "vd", "xvd"].iter().any(|p| disk.strip_prefix(p).is_some_and(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_lowercase())));
    if lettered {
        return Some((disk.to_string(), number));
    }
    // nvme0n1p2, mmcblk0p1: the number follows a `p`
    let disk = disk.strip_suffix('p')?;
    if (disk.starts_with("nvme") || disk.starts_with("mmcblk")) && disk.ends_with(|c: char| c.is_ascii_digit()) {
        return Some((disk.to_string(), number));
    }
    None
}

/// Does what an fstab line names (`UUID=`, `LABEL=`, `PARTUUID=`, `/dev/mapper/vg-lv`,
/// `/dev/vg/lv`, `/dev/sda3`) designate this volume? `by_number` says whether a partition
/// number may be trusted: it may not when the fstab names partitions of several disks,
/// since an image is one disk and which one is not known.
pub(crate) fn spec_matches(spec: &str, facts: &VolumeFacts, by_number: bool) -> bool {
    let value = |prefixes: &[&str]| prefixes.iter().find_map(|p| spec.strip_prefix(p)).map(|v| v.trim_matches('"').to_string());
    if let Some(v) = value(&["UUID=", "/dev/disk/by-uuid/"]) {
        return !facts.uuid.is_empty() && v.eq_ignore_ascii_case(&facts.uuid);
    }
    if let Some(v) = value(&["LABEL=", "/dev/disk/by-label/"]) {
        return !facts.label.is_empty() && v == facts.label;
    }
    if let Some(v) = value(&["PARTUUID=", "/dev/disk/by-partuuid/"]) {
        return facts.part_uuid.as_deref().is_some_and(|p| v.eq_ignore_ascii_case(p));
    }
    if let Some((vg, lv)) = &facts.lvm {
        // the device mapper doubles a dash that is part of a name
        if let Some(v) = spec.strip_prefix("/dev/mapper/") {
            return v == format!("{}-{}", vg.replace('-', "--"), lv.replace('-', "--"));
        }
        return spec.strip_prefix("/dev/").and_then(|v| v.split_once('/')).is_some_and(|(g, l)| g == vg && l == lv);
    }
    if by_number {
        if let (Some((_, n)), Some(mine)) = (device_partition(spec), facts.part_number) {
            return n == mine;
        }
    }
    false
}

/// What the first look at a volume found.
#[derive(Debug, Clone, Default)]
pub(crate) struct Probe {
    /// It has an `/etc` with a table of file systems or of accounts: the root of a system.
    pub root: bool,
    pub fstab: Option<String>,
    pub passwd: Option<String>,
    /// Where its own root says it was mounted, when it says.
    pub guess: Option<&'static str>,
    /// For a volume of homes: the folders of its root that hold the dot-files of a home.
    pub homes: Vec<String>,
}

const HOME_MARKS: &[&str] = &[".bashrc", ".bash_history", ".bash_profile", ".bash_logout", ".profile", ".zshrc", ".zsh_history", ".ssh", ".config", ".cache", ".local"];

/// Where a volume was mounted, by what its root holds: `log`, `lib` and `spool` make a
/// `/var`; a journal, the audit folder or the login records a `/var/log`; folders that hold
/// the dot-files of a home a `/home`.
pub(crate) fn guess_mount(fs: &mut dyn VolumeFs, top: &[(String, EntryKind)], homes: &mut Vec<String>) -> Option<&'static str> {
    let dir = |n: &str| top.iter().any(|(name, k)| name == n && *k == EntryKind::Dir);
    let file = |test: &dyn Fn(&str) -> bool| top.iter().any(|(name, k)| *k == EntryKind::File && test(name));
    if dir("log") && dir("lib") && (dir("spool") || dir("cache")) {
        return Some("/var");
    }
    if dir("journal") || dir("audit") || file(&|n| matches!(n, "wtmp" | "btmp" | "lastlog" | "syslog" | "messages" | "auth.log" | "secure" | "kern.log")) {
        return Some("/var/log");
    }
    if file(&|n| n == "audit.log" || n.starts_with("audit.log.")) {
        return Some("/var/log/audit");
    }
    for (name, _) in top.iter().filter(|(n, k)| *k == EntryKind::Dir && n != "lost+found").take(64) {
        if let Some(inside) = fs.list(&format!("/{}", name)) {
            if inside.iter().any(|(n, _)| HOME_MARKS.contains(&n.as_str())) {
                homes.push(name.clone());
            }
        }
    }
    homes.sort();
    if homes.is_empty() {
        None
    } else {
        Some("/home")
    }
}

/// The folder the homes of a volume were mounted at, by the accounts of the host: the
/// parent that most of the folders in `homes` have as the home of an account named in
/// `passwd` (`/opt` for a volume whose `app` folder is the home `/opt/app`). `None` when no
/// account lives in a folder of that name. Of two parents with as many, the first by name.
fn homes_parent(homes: &[String], passwd: &str) -> Option<String> {
    let mut votes: Vec<(String, usize)> = Vec::new();
    for line in passwd.lines() {
        let Some(home) = line.split(':').nth(5) else { continue };
        let home = home.trim().trim_end_matches('/');
        let Some((parent, name)) = home.rsplit_once('/') else { continue };
        if parent.is_empty() || !parent.starts_with('/') || parent.contains("..") || !homes.iter().any(|h| h == name) {
            continue;
        }
        match votes.iter_mut().find(|(p, _)| p == parent) {
            Some((_, n)) => *n += 1,
            None => votes.push((parent.to_string(), 1)),
        }
    }
    votes.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    votes.into_iter().next().map(|(parent, _)| parent)
}

pub(crate) fn probe(fs: &mut dyn VolumeFs) -> Probe {
    let top = fs.list("/").unwrap_or_default();
    let mut p = Probe::default();
    if top.iter().any(|(n, k)| n == "etc" && *k == EntryKind::Dir) {
        p.fstab = fs.read_small("/etc/fstab", 1 << 20).map(|b| String::from_utf8_lossy(&b).to_string());
        p.passwd = fs.read_small("/etc/passwd", 4 << 20).map(|b| String::from_utf8_lossy(&b).to_string());
        p.root = p.fstab.is_some() || p.passwd.is_some();
    }
    if !p.root {
        p.guess = guess_mount(fs, &top, &mut p.homes);
    }
    p
}

/// Where a volume goes.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Placement {
    /// Where it was mounted on the host.
    pub mount: String,
    /// The root volume whose tree its files join (an index in the list); `None`: a folder
    /// of its own.
    pub into: Option<usize>,
    /// How that was known, for the console.
    pub why: String,
}

/// Puts every volume of an image at its mount point. A root volume's `/etc/fstab` places
/// the volumes it names; one it does not name is placed by what its own root holds, in the
/// tree of the root volume when the image has exactly one (a volume of homes, under the
/// folder the accounts of that root have such homes in). Two volumes are never put at one
/// mount point: the second is read apart. A volume nothing places is read as a root, in a
/// folder of its own, as every volume used to be.
pub(crate) fn place_volumes(facts: &[VolumeFacts], kinds: &[FsKind], probes: &[Probe]) -> Vec<Placement> {
    let mut placed: Vec<Option<Placement>> = vec![None; facts.len()];
    let roots: Vec<usize> = (0..facts.len()).filter(|&i| probes[i].root).collect();
    for &r in &roots {
        placed[r] = Some(Placement { mount: "/".to_string(), into: None, why: "it holds /etc".to_string() });
    }
    for &r in &roots {
        let Some(fstab) = &probes[r].fstab else { continue };
        let entries = parse_fstab(fstab);
        let disks: HashSet<String> = entries.iter().filter_map(|e| device_partition(&e.spec)).map(|(d, _)| d).collect();
        let by_number = disks.len() == 1;
        for e in entries.iter().filter(|e| e.mount != "/") {
            let agrees = |k: FsKind| match e.fstype.as_str() {
                "ext2" | "ext3" | "ext4" => k == FsKind::Ext,
                "xfs" => k == FsKind::Xfs,
                _ => true,
            };
            if let Some(v) = (0..facts.len()).find(|&v| placed[v].is_none() && agrees(kinds[v]) && spec_matches(&e.spec, &facts[v], by_number)) {
                placed[v] = Some(Placement { mount: e.mount.clone(), into: Some(r), why: format!("fstab: {}", e.spec) });
            }
        }
    }
    let one_root = if roots.len() == 1 { Some(roots[0]) } else { None };
    for i in 0..facts.len() {
        if placed[i].is_some() {
            continue;
        }
        let Some(guess) = probes[i].guess else {
            placed[i] = Some(Placement { mount: "/".to_string(), into: None, why: "nothing says where it was mounted: read as a root".to_string() });
            continue;
        };
        let by_accounts = if guess == "/home" { one_root.and_then(|r| probes[r].passwd.as_deref()).and_then(|passwd| homes_parent(&probes[i].homes, passwd)) } else { None };
        let (mount, why) = match by_accounts {
            Some(parent) => (parent, "no fstab names it: its folders are homes of accounts in /etc/passwd".to_string()),
            None => (guess.to_string(), "no fstab names it: by what its root holds".to_string()),
        };
        // a mount point holds one volume: a second one that looks the same is read apart
        let taken = placed.iter().flatten().any(|p| p.into.is_some() && p.into == one_root && p.mount == mount);
        placed[i] = Some(if taken {
            Placement { mount, into: None, why: "it looks like one, as another volume does: read apart".to_string() }
        } else {
            Placement { mount, into: one_root, why }
        });
    }
    placed.into_iter().flatten().collect()
}

/// What is taken from the volumes of one host.
#[derive(Debug, Clone)]
pub(crate) struct Plan {
    pub exact: Vec<String>,
    /// Folder, depth, most entries looked at.
    pub walks: Vec<(String, usize, usize)>,
}

/// Homes of the accounts in `/etc/passwd` that the fixed list does not reach: a service
/// account lives under `/var/lib`, `/opt` or `/srv` and has shell histories like anyone.
pub(crate) fn passwd_homes(passwd: &str) -> Vec<String> {
    const NOT_A_HOME: &[&str] = &["/", "/bin", "/sbin", "/etc", "/boot", "/lib", "/lib64", "/var", "/var/lib", "/var/log", "/var/spool", "/var/cache", "/var/empty", "/var/run", "/nonexistent", "/opt", "/srv", "/mnt", "/media"];
    let mut homes: Vec<String> = Vec::new();
    for line in passwd.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() < 7 || line.starts_with('#') {
            continue;
        }
        let home = fields[5].trim();
        let home = if home.len() > 1 { home.trim_end_matches('/') } else { home };
        if !home.starts_with('/') || home.contains("..") || NOT_A_HOME.contains(&home) {
            continue;
        }
        if ["/usr", "/proc", "/sys", "/dev", "/run", "/var/run", "/bin", "/sbin"].iter().any(|d| under(home, d)) {
            continue;
        }
        // already inside a folder the fixed list walks
        if WALK_DIRS.iter().any(|d| under(home, d)) || homes.iter().any(|h| h == home) {
            continue;
        }
        homes.push(home.to_string());
    }
    homes.sort();
    homes.truncate(MAX_HOMES);
    homes
}

impl Plan {
    pub(crate) fn new(passwd: Option<&str>) -> Plan {
        let mut walks: Vec<(String, usize, usize)> = WALK_DIRS.iter().map(|d| (d.to_string(), MAX_DEPTH, MAX_WALK_ENTRIES)).collect();
        for home in passwd.map(passwd_homes).unwrap_or_default() {
            walks.push((home, HOME_DEPTH, MAX_HOME_ENTRIES));
        }
        Plan { exact: EXACT_FILES.iter().map(|s| s.to_string()).collect(), walks }
    }
}

/// What came out of the volumes, and what did not.
#[derive(Debug, Default)]
pub(crate) struct Tally {
    pub files: usize,
    // Attribute only successful copies. A mounted volume can hide a file
    // left by an earlier extraction, or fail before it stages any file.
    location: Option<evidencefs::provenance::Location>,
    /// Files that could not be read or written whole; nothing of them is staged.
    pub failed: Vec<String>,
    /// Files over [`MAX_FILE_BYTES`].
    pub too_big: Vec<String>,
    /// Folders whose walk stopped at its limit of entries.
    pub cut: Vec<String>,
}

/// The path inside a volume mounted at `mount` of a full path of the host; `None` when the
/// path is not on that volume.
pub(crate) fn volume_path(full: &str, mount: &str) -> Option<String> {
    if mount == "/" {
        return Some(full.to_string());
    }
    if full == mount {
        return Some("/".to_string());
    }
    full.strip_prefix(mount).filter(|r| r.starts_with('/')).map(|r| r.to_string())
}

struct Walker<'a> {
    fs: &'a mut dyn VolumeFs,
    mount: &'a str,
    out: &'a Path,
    seen: &'a mut HashSet<String>,
    tally: &'a mut Tally,
    left: usize,
}

impl Walker<'_> {
    fn copy(&mut self, full: &str, max_bytes: u64) {
        let Some(inside) = volume_path(full, self.mount) else { return };
        if !self.seen.insert(full.to_string()) {
            return;
        }
        let dest = dest_for(self.out, full);
        match self.fs.copy(&inside, &dest, max_bytes) {
            Copied::Done => {
                self.tally.files += 1;
                if let Some(loc) = &self.tally.location {
                    evidencefs::provenance::bind(&dest, loc.clone());
                }
            }
            Copied::Absent => {}
            // a big file in a scratch folder is left by design; anywhere else it is said
            Copied::TooBig if max_bytes >= MAX_FILE_BYTES => self.tally.too_big.push(full.to_string()),
            Copied::TooBig => {}
            Copied::Failed(why) => self.tally.failed.push(format!("{} ({})", full, why)),
        }
    }

    /// `false` when the limit of entries was reached.
    fn walk(&mut self, full_dir: &str, depth: usize) -> bool {
        let Some(inside) = volume_path(full_dir, self.mount) else { return true };
        let Some(entries) = self.fs.list(&inside) else { return true };
        for (name, kind) in entries {
            if self.left == 0 {
                return false;
            }
            self.left -= 1;
            // legal in ext4 and XFS, a separator on Windows: `..\..\x` would leave staging
            if !crate::ingest::image::name_stays_inside(&name) {
                continue;
            }
            let full = if full_dir == "/" { format!("/{}", name) } else { format!("{}/{}", full_dir, name) };
            match kind {
                // a linked folder is not followed (loops, usr-merge)
                EntryKind::Dir if depth > 0 => {
                    if !self.walk(&full, depth - 1) {
                        return false;
                    }
                }
                EntryKind::File | EntryKind::Link if wanted(&full, &name) => {
                    let limit = if is_scratch(&full) { MAX_SCRATCH_BYTES } else { MAX_FILE_BYTES };
                    self.copy(&full, limit);
                }
                _ => {}
            }
        }
        true
    }
}

/// Is a folder of the volume reached through a link (`/lib` on a merged system, `/var/mail`)?
/// What it points to is in the list under its own name.
fn through_link(fs: &mut dyn VolumeFs, inside: &str) -> bool {
    let mut prefix = String::new();
    for part in inside.split('/').filter(|p| !p.is_empty()) {
        prefix.push('/');
        prefix.push_str(part);
        if fs.link_target(&prefix).is_some() {
            return true;
        }
    }
    false
}

/// Copies what the plan asks from one volume, mounted at `mount`, into the tree at `out`:
/// each file at its full path on the host.
pub(crate) fn extract_volume(fs: &mut dyn VolumeFs, mount: &str, out: &Path, plan: &Plan, tally: &mut Tally) {
    let _ = fs::create_dir_all(out);
    let mut seen: HashSet<String> = HashSet::new();
    for path in &plan.exact {
        let mut w = Walker { fs: &mut *fs, mount, out, seen: &mut seen, tally: &mut *tally, left: 0 };
        w.copy(path, MAX_FILE_BYTES);
    }
    // /etc/localtime is usually a link to the zoneinfo file: keep its target as a sidecar
    if let Some(inside) = volume_path("/etc/localtime", mount) {
        if let Some(target) = fs.link_target(&inside) {
            if write_file(&dest_for(out, "/etc/localtime.symlink"), target.as_bytes()).is_ok() {
                tally.files += 1;
            }
        }
    }
    let mut started: HashSet<String> = HashSet::new();
    for (dir, depth, most) in &plan.walks {
        // the folder is on this volume, or this volume is mounted somewhere below it
        let (full, depth) = if volume_path(dir, mount).is_some() {
            (dir.as_str(), *depth)
        } else if under(mount, dir) {
            let deeper = mount[dir.len()..].split('/').filter(|p| !p.is_empty()).count();
            if deeper > *depth {
                continue;
            }
            (mount, *depth - deeper)
        } else {
            continue;
        };
        let inside = volume_path(full, mount).unwrap_or_else(|| "/".to_string());
        if !started.insert(format!("{}#{}", inside, depth)) || through_link(fs, &inside) {
            continue;
        }
        let mut w = Walker { fs: &mut *fs, mount, out, seen: &mut seen, tally: &mut *tally, left: *most };
        if !w.walk(full, depth) {
            tally.cut.push(full.to_string());
        }
    }
}

/// A stretch of a logical volume and where it lies on the image: (start in the volume,
/// length, offset in the image).
type Run = (u64, u64, u64);

/// A logical volume read in place, segment by segment, off the image: nothing is copied
/// out first. A read in a part of the volume that is not on this disk fails.
struct LvReader<'a> {
    inner: &'a mut dyn ReadSeek,
    runs: &'a [Run],
    size: u64,
    pos: u64,
}

impl Read for LvReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.pos >= self.size || buf.is_empty() {
            return Ok(0);
        }
        let Some(&(start, len, at)) = self.runs.iter().find(|(start, len, _)| self.pos >= *start && self.pos < start + len) else {
            return Err(std::io::Error::other("this part of the logical volume is not on this disk"));
        };
        let room = (start + len - self.pos).min(buf.len() as u64) as usize;
        self.inner.seek(SeekFrom::Start(at + (self.pos - start)))?;
        let n = self.inner.read(&mut buf[..room])?;
        self.pos += n as u64;
        Ok(n)
    }
}

impl Seek for LvReader<'_> {
    fn seek(&mut self, p: SeekFrom) -> std::io::Result<u64> {
        let new = match p {
            SeekFrom::Start(s) => s as i128,
            SeekFrom::Current(d) => self.pos as i128 + d as i128,
            SeekFrom::End(d) => self.size as i128 + d as i128,
        };
        if new < 0 {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "seek before start"));
        }
        self.pos = new as u64;
        Ok(self.pos)
    }
}

#[derive(Debug, Clone, PartialEq)]
struct LogicalVolume {
    name: String,
    runs: Vec<Run>,
    size: u64,
    /// Segments that are not plain stretches of this disk (thin, RAID, mirror, another disk).
    unread_segments: usize,
}

/// Keep individual identities until the newest group metadata is known.
struct PvView {
    pv_id: String,
    meta: super::lvm_meta::Group,
}

fn pv_view(reader: &mut dyn ReadSeek, pv_offset: u64) -> Result<PvView, String> {
    let pv_id = super::lvm_meta::read_pv_uuid(reader, pv_offset).ok_or("no LVM2 label")?;
    let text = super::lvm_meta::read_text(reader, pv_offset).ok_or("no metadata area, or no text in it")?;
    let meta = super::lvm_meta::group_of_text(&text).ok_or("the metadata text is not written as LVM writes it")?;
    if meta.physical_volume(&pv_id).is_none() {
        return Err("the metadata does not name this physical volume".to_string());
    }
    Ok(PvView { pv_id, meta })
}

/// Translate *one* committed generation to physical runs, also for older PVs.
/// CAAREA keeps its specialised mirror and RAID1 recovery on top of these runs.
fn logical_volumes(meta: &super::lvm_meta::Group, own: &super::lvm_meta::Pv, pv_offset: u64, extent: u64) -> Option<Vec<LogicalVolume>> {
    let base = pv_offset.checked_add(own.pe_start.checked_mul(512)?)?;
    let mut lvs = Vec::new();
    for lv in &meta.lvs {
        let mut found = LogicalVolume { name: lv.name.clone(), runs: Vec::new(), size: 0, unread_segments: 0 };
        for seg in &lv.segments {
            let start = seg.start.checked_mul(extent)?;
            let len = seg.count.checked_mul(extent)?;
            if start != found.size || len == 0 {
                return None;
            }
            found.size = start.checked_add(len)?;
            // a linear segment (`striped`, one stripe) is a plain stretch of one physical
            // volume: so many extents after the place its extents start at
            match seg.areas.first() {
                Some((pv_name, first)) if seg.kind == "striped" && seg.stripe_count == 1 && seg.areas.len() == 1 && *pv_name == own.name => {
                    let offset = base.checked_add(first.checked_mul(extent)?)?;
                    offset.checked_add(len)?;
                    found.runs.push((start, len, offset));
                }
                _ => found.unread_segments += 1,
            }
        }
        lvs.push(found);
    }
    // by name, as the volumes always came
    lvs.sort_by(|a, b| a.name.cmp(&b.name));
    Some(lvs)
}

/// Adds what another physical volume of the same group places to the volumes known so far:
/// a segment that one of them could not place and the other can is no longer missing.
fn merge_volumes(known: &mut Vec<LogicalVolume>, more: Vec<LogicalVolume>) {
    for lv in more {
        let Some(have) = known.iter_mut().find(|k| k.name == lv.name) else {
            known.push(lv);
            continue;
        };
        let segments = have.runs.len() + have.unread_segments;
        for run in lv.runs {
            if !have.runs.iter().any(|r| r.0 == run.0) {
                have.runs.push(run);
            }
        }
        have.runs.sort();
        have.size = have.size.max(lv.size);
        have.unread_segments = segments.saturating_sub(have.runs.len());
    }
}

/// A volume group put together from the physical volumes found.
struct VolumeGroup {
    name: String,
    /// Bytes in an extent.
    extent: u64,
    lvs: Vec<LogicalVolume>,
    /// Its metadata as the newest of its physical volumes tells it, when that could be read.
    meta: Option<super::lvm_meta::Group>,
    /// The UUIDs of the physical volumes found, without dashes.
    seen: Vec<String>,
}

/// Group by UUID so a rename never detaches a disk. Apply the newest map to
/// every PV by its label UUID, never by a stale alias or a device path.
fn volume_groups(reader: &mut dyn ReadSeek, pv_offsets: &[u64], shown: &dyn Fn(u64) -> String, lines: &mut Vec<String>) -> Vec<VolumeGroup> {
    struct Found {
        at: u64,
        view: PvView,
    }
    let mut groups: Vec<Vec<Found>> = Vec::new();
    for &pv_offset in pv_offsets {
        let view = match pv_view(reader, pv_offset) {
            Ok(found) => found,
            Err(e) => {
                let is_pv = is_lvm_label(reader, pv_offset);
                lines.push(match (is_pv, foreign_content(reader, pv_offset)) {
                    (true, _) => format!("  ⚠️ LVM at {}: its metadata cannot be read ({}): its logical volumes are not read", shown(pv_offset), e),
                    (false, Some(what)) => format!("  ⚠️ Partition at {} is {}: not read", shown(pv_offset), what),
                    (false, None) => format!("  ⚠️ Partition at {} holds no file system caarea reads (ext2/3/4, XFS, LVM2): not read", shown(pv_offset)),
                });
                continue;
            }
        };
        let found = Found { at: pv_offset, view };
        match groups.iter_mut().find(|g| g[0].view.meta.id == found.view.meta.id) {
            Some(group) => group.push(found),
            None => groups.push(vec![found]),
        }
    }
    let mut out = Vec::new();
    'groups: for mut group in groups {
        group.sort_by_key(|f| std::cmp::Reverse(f.view.meta.seqno));
        let name = group[0].view.meta.name.clone();
        // every copy of the metadata counts the changes made to the group: copies that do
        // not agree mean a disk was away from the group for a while
        let mut ages: Vec<(u64, u64)> = group.iter().map(|f| (f.view.meta.seqno, f.at)).collect();
        ages.sort();
        if ages.first().map(|a| a.0) != ages.last().map(|a| a.0) {
            let said: Vec<String> = ages.iter().map(|(seqno, at)| format!("seqno {} at {}", seqno, shown(*at))).collect();
            lines.push(format!(
                "  ⚠️ Volume group {}: its physical volumes do not hold the same copy of the metadata ({}): the newest is believed where they disagree, and what an older one holds may be out of date",
                name,
                said.join(", ")
            ));
        }
        let meta = &group[0].view.meta;
        let Some(extent) = meta.extent_sectors.checked_mul(512).filter(|n| *n != 0) else {
            lines.push(format!("  ⚠️ Volume group {name}: invalid extent size"));
            continue;
        };
        let mut vg = VolumeGroup { name, extent, lvs: Vec::new(), meta: None, seen: Vec::new() };
        for found in &group {
            if found.view.meta.seqno == meta.seqno && &found.view.meta != meta {
                lines.push(format!("  ⚠️ Volume group {}: conflicting maps at seqno {}", vg.name, meta.seqno));
                continue 'groups;
            }
            let Some(own) = meta.physical_volume(&found.view.pv_id) else {
                lines.push(format!("  ⚠️ Volume group {}: PV {} is absent from seqno {}", vg.name, found.view.pv_id, meta.seqno));
                continue;
            };
            if vg.seen.contains(&found.view.pv_id) {
                lines.push(format!("  ⚠️ Volume group {}: duplicate PV {}", vg.name, found.view.pv_id));
                continue 'groups;
            }
            let Some(lvs) = logical_volumes(meta, own, found.at, extent) else {
                lines.push(format!("  ⚠️ Volume group {}: inconsistent extent map", vg.name));
                continue 'groups;
            };
            vg.seen.push(found.view.pv_id.clone());
            merge_volumes(&mut vg.lvs, lvs);
        }
        vg.meta = Some(meta.clone());
        if let Some(meta) = &vg.meta {
            let away: Vec<String> = meta.pvs.iter().filter(|pv| !vg.seen.contains(&pv.id.replace('-', ""))).map(said_pv).collect();
            if !away.is_empty() {
                lines.push(format!(
                    "  ⚠️ Volume group {}: {} of its {} physical volumes are not in what was given: {}. The images of every disk of a group must be given together, in one run (several -f, or one -d)",
                    vg.name,
                    away.len(),
                    meta.pvs.len(),
                    away.join(", ")
                ));
            }
        }
        out.push(vg);
    }
    out
}

/// A physical volume as a warning names it: by its UUID, which is how `pvs -o +pv_uuid`
/// shows it on the host, and by the device it was.
fn said_pv(pv: &super::lvm_meta::Pv) -> String {
    let mut said = format!("{} (PV UUID {}", pv.name, pv.id);
    if !pv.device.is_empty() {
        said.push_str(&format!(", was {}", pv.device));
    }
    if pv.missing {
        said.push_str(", already missing on the host");
    }
    said.push(')');
    said
}

/// The stretch `from..from + len` of a volume laid out by `runs`, as the runs of a volume
/// in which that stretch starts at `to`. `None` when a part of it is not placed.
fn cut(runs: &[Run], from: u64, len: u64, to: u64) -> Option<Vec<Run>> {
    let mut out = Vec::new();
    let (mut at, end) = (from, from + len);
    while at < end {
        let &(start, run_len, image_at) = runs.iter().find(|(start, run_len, _)| at >= *start && at < start + run_len)?;
        let take = (start + run_len - at).min(end - at);
        out.push((to + (at - from), take, image_at + (at - start)));
        at += take;
    }
    Some(out)
}

/// Where a mirrored volume lies, through its legs. Every leg of a `mirror` or of a `raid1`
/// holds the whole of the data, in a volume of its own made of plain stretches: each
/// segment is read from its first leg that is whole on what was given. `None` for a
/// volume that is not a mirror; `Err` says why a mirror cannot be read. `runs_of` gives
/// the layout of a volume of the group. With the runs come the legs they were taken from.
#[allow(clippy::type_complexity)]
fn through_legs(lv: &super::lvm_meta::Lv, extent: u64, runs_of: &dyn Fn(&str) -> Vec<Run>) -> Option<Result<(Vec<Run>, Vec<String>), String>> {
    if lv.segments.is_empty() || !lv.segments.iter().all(|s| s.kind == "raid1" || s.kind == "mirror") {
        return None;
    }
    let (mut runs, mut used) = (Vec::new(), Vec::new());
    for seg in &lv.segments {
        // a mirror says at which extent of each leg the segment starts; a RAID 1 and its
        // legs go extent by extent
        let legs: Vec<(String, u64)> = if seg.kind == "mirror" { seg.areas.clone() } else { seg.images.iter().map(|name| (name.clone(), seg.start)).collect() };
        let whole = legs.iter().find_map(|(name, from)| cut(&runs_of(name), from * extent, seg.count * extent, seg.start * extent).map(|placed| (name, placed)));
        match whole {
            Some((name, placed)) => {
                runs.extend(placed);
                if !used.contains(name) {
                    used.push(name.clone());
                }
            }
            None if legs.is_empty() => return Some(Err(format!("it is a `{}` volume and its metadata names no leg", seg.kind))),
            None => {
                let names: Vec<String> = legs.into_iter().map(|(name, _)| name).collect();
                return Some(Err(format!("it is a `{}` volume and none of its legs ({}) is whole on what was given", seg.kind, names.join(", "))));
            }
        }
    }
    Some(Ok((runs, used)))
}

/// Why a logical volume none of whose segments could be placed is not read: the type of
/// its segments as the metadata names it, or the physical volumes it lies on that were
/// not given.
fn why_unread(lv: Option<&super::lvm_meta::Lv>, group: Option<&super::lvm_meta::Group>, seen: &[String]) -> String {
    let (Some(lv), Some(group)) = (lv, group) else {
        return "its segments are not plain stretches of this disk (thin pool, RAID, mirror, or another disk of the group)".to_string();
    };
    let mut whys: Vec<String> = Vec::new();
    let mut kinds: Vec<&str> = Vec::new();
    for seg in &lv.segments {
        if !kinds.contains(&seg.kind.as_str()) {
            kinds.push(&seg.kind);
        }
    }
    for kind in kinds {
        let of_kind = || lv.segments.iter().filter(move |s| s.kind == kind);
        match kind {
            "striped" => {
                if let Some(wide) = of_kind().map(|s| s.stripe_count).filter(|&n| n > 1).max() {
                    whys.push(format!("it is striped over {} physical volumes (`striped`, stripe_count = {}), which caarea does not put back together", wide, wide));
                }
                let mut away: Vec<String> = Vec::new();
                for (pv_name, _) in of_kind().filter(|s| s.stripe_count <= 1).flat_map(|s| s.areas.iter()) {
                    let said = match group.pvs.iter().find(|pv| pv.name == *pv_name) {
                        Some(pv) if seen.contains(&pv.id.replace('-', "")) => continue,
                        Some(pv) => said_pv(pv),
                        None => pv_name.clone(),
                    };
                    if !away.contains(&said) {
                        away.push(said);
                    }
                }
                if !away.is_empty() {
                    whys.push(format!("it lies on {}, not in what was given", away.join(", ")));
                }
            }
            "thin" => {
                let pool = of_kind().find_map(|s| s.pool.clone()).map(|p| format!(" of the pool {}", p)).unwrap_or_default();
                whys.push(format!("it is a thin volume (`thin`){}, and thin pools are not read", pool));
            }
            other => whys.push(format!("its segments are of type `{}`, which caarea does not read", other)),
        }
    }
    if whys.is_empty() {
        return "its segments could not be placed on what was given".to_string();
    }
    whys.join("; ")
}

/// The volumes of a group that can be read, each with where it lies. A volume the
/// metadata does not show (the leg of a mirror, the data of a pool) is no volume of its
/// own; a mirror is read through a leg; what is not read is said with the reason.
fn readable_volumes(vg: VolumeGroup, lines: &mut Vec<String>) -> Vec<LogicalVolume> {
    let layout: Vec<(String, Vec<Run>)> = vg.lvs.iter().map(|lv| (lv.name.clone(), lv.runs.clone())).collect();
    let runs_of = |name: &str| layout.iter().find(|(n, _)| n == name).map(|(_, runs)| runs.clone()).unwrap_or_default();
    let mut out = Vec::new();
    for mut lv in vg.lvs {
        let told = vg.meta.as_ref().and_then(|m| m.lv(&lv.name));
        if told.is_some_and(|t| !t.visible || (!t.segments.is_empty() && t.segments.iter().all(|s| s.kind.ends_with("-pool")))) {
            continue;
        }
        if lv.runs.is_empty() {
            match told.and_then(|t| through_legs(t, vg.extent, &runs_of)) {
                Some(Ok((runs, legs))) => {
                    lines.push(format!(
                        "  ├─ Logical volume {}/{} is a mirror (`{}`): read from its leg {}; whether its legs held the same data is not checked",
                        vg.name,
                        lv.name,
                        told.map(|t| t.segments[0].kind.as_str()).unwrap_or("mirror"),
                        legs.join(", ")
                    ));
                    lv.runs = runs;
                    lv.unread_segments = 0;
                }
                Some(Err(why)) => {
                    lines.push(format!("  ⚠️ Logical volume {}/{} is not read: {}", vg.name, lv.name, why));
                    continue;
                }
                None => {
                    lines.push(format!("  ⚠️ Logical volume {}/{} is not read: {}", vg.name, lv.name, why_unread(told, vg.meta.as_ref(), &vg.seen)));
                    continue;
                }
            }
        }
        out.push(lv);
    }
    out
}

/// Several disks read as one, so that a volume group that lies on more than one of them is
/// read as it is on one: the first disk is where it always was, each other one starts at
/// an address of its own after it.
pub(crate) struct Joined<'a> {
    /// Where each disk starts, its size, and the disk.
    parts: Vec<(u64, u64, Box<dyn ReadSeek + 'a>)>,
    pos: u64,
}

impl<'a> Joined<'a> {
    pub(crate) fn new(first: Box<dyn ReadSeek + 'a>, size: u64) -> Self {
        Joined { parts: vec![(0, size, first)], pos: 0 }
    }

    /// Adds a disk; gives the address its first byte has from now on.
    pub(crate) fn add(&mut self, disk: Box<dyn ReadSeek + 'a>, size: u64) -> u64 {
        const STEP: u64 = 1 << 30;
        let end = self.parts.last().map(|(base, size, _)| base + size).unwrap_or(0);
        let base = end.div_ceil(STEP) * STEP + STEP;
        self.parts.push((base, size, disk));
        base
    }
}

impl Read for Joined<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let pos = self.pos;
        let Some((base, size, disk)) = self.parts.iter_mut().find(|(base, size, _)| pos >= *base && pos < base + size) else {
            return Ok(0);
        };
        let room = (*base + *size - pos).min(buf.len() as u64) as usize;
        disk.seek(SeekFrom::Start(pos - *base))?;
        let n = disk.read(&mut buf[..room])?;
        self.pos += n as u64;
        Ok(n)
    }
}

impl Seek for Joined<'_> {
    fn seek(&mut self, p: SeekFrom) -> std::io::Result<u64> {
        let end = self.parts.last().map(|(base, size, _)| base + size).unwrap_or(0);
        let new = match p {
            SeekFrom::Start(s) => s as i128,
            SeekFrom::Current(d) => self.pos as i128 + d as i128,
            SeekFrom::End(d) => end as i128 + d as i128,
        };
        if new < 0 {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "seek before start"));
        }
        self.pos = new as u64;
        Ok(self.pos)
    }
}

/// What an image shares with the other images of a run: a volume group that lies on the
/// disks of several images is read once, with the first by path.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct GroupShare {
    /// Physical volumes of other images that are read with this one: the image, and where
    /// in it they start.
    pub with: Vec<(PathBuf, Vec<u64>)>,
    /// Physical volumes of this image that are read with another one: where it starts, its
    /// group, the image it is read with.
    pub elsewhere: Vec<(u64, String, PathBuf)>,
}

/// A physical volume found in one of the images of a run.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct PvSeen {
    /// The image, by its place in the list.
    pub image: usize,
    pub offset: u64,
    pub vg: String,
    pub vg_id: String,
}

/// Assign each VG to its first image in path order, just as evidencefs does.
/// Reordering the same inputs must not change the source_file prefix or LV numbering.
pub(crate) fn share_out(images: &[PathBuf], seen: &[PvSeen]) -> Vec<GroupShare> {
    let mut out = vec![GroupShare::default(); images.len()];
    let mut ordered: Vec<_> = seen.iter().collect();
    ordered.sort_by_key(|pv| (&images[pv.image], pv.offset, pv.image));
    let mut groups: Vec<(&str, &str)> = Vec::new();
    for &pv in &ordered {
        if !groups.iter().any(|&(_, id)| id == pv.vg_id) {
            groups.push((&pv.vg, &pv.vg_id));
        }
    }
    for (vg, vg_id) in groups {
        let mut members = ordered.iter().copied().filter(|pv| pv.vg_id == vg_id);
        let Some(owner) = members.next().map(|pv| pv.image) else { continue };
        for pv in members.filter(|pv| pv.image != owner) {
            match out[owner].with.iter_mut().find(|(image, _)| *image == images[pv.image]) {
                Some((_, offsets)) => offsets.push(pv.offset),
                None => out[owner].with.push((images[pv.image].clone(), vec![pv.offset])),
            }
            out[pv.image].elsewhere.push((pv.offset, vg.to_string(), images[owner].clone()));
        }
    }
    out
}

/// Looks at the images of a run for volume groups that lie on more than one of them. Each
/// image is opened and the label of its physical volumes read; nothing else is. One image
/// alone shares nothing and is not opened.
pub fn shared_groups(images: &[PathBuf]) -> Vec<GroupShare> {
    if images.len() < 2 {
        return vec![GroupShare::default(); images.len()];
    }
    let mut seen: Vec<PvSeen> = Vec::new();
    for (image, path) in images.iter().enumerate() {
        // an image that does not open is said when its turn to be read comes
        let Ok((mut reader, _, _)) = super::image::open_image_reader(path) else { continue };
        for offset in find_linux_partitions(&mut reader).lvm {
            if let Some(group) = super::lvm_meta::read_group(&mut reader, offset) {
                seen.push(PvSeen { image, offset, vg: group.name, vg_id: group.id });
            }
        }
    }
    share_out(images, &seen)
}

/// For each image: does it hold a physical volume, and does it hold one of a volume group
/// that has more physical volumes than `images` hold between them? Such an image waits for
/// a disk: the image of it may be elsewhere in the run, inside an archive not unpacked yet.
/// Only the labels and the metadata of the physical volumes are read.
pub fn lvm_looks(images: &[PathBuf]) -> Vec<(bool, bool)> {
    // each physical volume seen: the image, its group (name and UUID), the disks the group has
    let mut seen: Vec<(usize, String, String, usize)> = Vec::new();
    for (image, path) in images.iter().enumerate() {
        let Ok((mut reader, _, _)) = super::image::open_image_reader(path) else { continue };
        for offset in find_linux_partitions(&mut reader).lvm {
            if let Some(group) = super::lvm_meta::read_group(&mut reader, offset) {
                seen.push((image, group.name, group.id, group.pvs.len()));
            }
        }
    }
    looks_of(images.len(), &seen)
}

/// [`lvm_looks`] from the physical volumes seen: for each, its image, the name and the UUID
/// of its group, and how many physical volumes the group has.
fn looks_of(images: usize, seen: &[(usize, String, String, usize)]) -> Vec<(bool, bool)> {
    (0..images)
        .map(|image| {
            let mut mine = seen.iter().filter(|pv| pv.0 == image).peekable();
            let holds = mine.peek().is_some();
            let waits = mine.any(|pv| seen.iter().filter(|other| other.2 == pv.2).count() < pv.3);
            (holds, waits)
        })
        .collect()
}

/// What a partition that is neither ext, XFS nor LVM is, when its first bytes say.
fn foreign_content(reader: &mut dyn ReadSeek, offset: u64) -> Option<&'static str> {
    let mut head = [0u8; 4096];
    if reader.seek(SeekFrom::Start(offset)).is_err() || reader.read_exact(&mut head).is_err() {
        return None;
    }
    if head.starts_with(b"LUKS\xba\xbe") {
        return Some("LUKS encrypted");
    }
    if &head[4086..4096] == b"SWAPSPACE2" || &head[4086..4096] == b"SWAP-SPACE" {
        return Some("swap");
    }
    let mut magic = [0u8; 8];
    if reader.seek(SeekFrom::Start(offset + 0x10040)).is_ok() && reader.read_exact(&mut magic).is_ok() && &magic == b"_BHRfS_M" {
        return Some("btrfs");
    }
    None
}

enum Source {
    Partition(u64),
    Mapped(evidencefs::SharedReader),
    Logical { runs: Vec<Run>, size: u64 },
}

struct Volume {
    kind: FsKind,
    /// For the console: `ext partition 2 at 0x100000`, `logical volume vg0/var (XFS)`.
    what: String,
    /// Its own folder under the staged image.
    dir: PathBuf,
    facts: VolumeFacts,
    source: Source,
    location: Option<evidencefs::provenance::Location>,
}

/// Opens a volume with the driver of its file system and hands it to `f`.
fn with_volume<T>(reader: &mut dyn ReadSeek, vol: &Volume, f: &mut dyn FnMut(&mut dyn VolumeFs) -> T) -> Result<T, String> {
    fn open_at<T>(reader: &mut dyn ReadSeek, offset: u64, kind: FsKind, f: &mut dyn FnMut(&mut dyn VolumeFs) -> T) -> Result<T, String> {
        match kind {
            FsKind::Ext => ExtVolume::open(reader, offset).map(|mut v| f(&mut v)),
            FsKind::Xfs => super::xfs_image::XfsVolume::open(reader, offset).map(|mut v| f(&mut v)),
        }
    }
    match &vol.source {
        Source::Partition(offset) => open_at(reader, *offset, vol.kind, f),
        Source::Mapped(view) => open_at(&mut view.clone(), 0, vol.kind, f),
        Source::Logical { runs, size } => {
            let mut lv = LvReader { inner: reader, runs, size: *size, pos: 0 };
            open_at(&mut lv, 0, vol.kind, f)
        }
    }
}

/// What staging the Linux volumes of an image gave.
pub struct LinuxExtraction {
    /// Missing physical volumes, kept separate from human-readable progress.
    pub missing_pvs: Vec<String>,
    /// File systems read.
    pub volumes: usize,
    /// Files staged.
    pub files: usize,
    /// What to say on the console, in order: where each volume was put, what was not read.
    pub lines: Vec<String>,
}

/// Stages the Linux artifacts of every ext and XFS file system of an image, partitions and
/// LVM logical volumes alike, each read under its mount point. A root volume keeps the
/// folder it always had (`linux_partition_<n>`, `lvm_<n>/lv_<name>`); the volumes of the
/// same host join its tree.
pub fn extract_linux_volumes<R: Read + Seek>(reader: &mut R, parts: &LinuxPartitions, live_dir: &Path) -> LinuxExtraction {
    extract_linux_volumes_of(reader, parts, live_dir, &[], None, None)
}

/// [`extract_linux_volumes`] on several disks read as one ([`Joined`]): `others` says
/// where each disk after the first starts and how it is named, for the console.
pub(crate) fn extract_linux_volumes_of(reader: &mut dyn ReadSeek, parts: &LinuxPartitions, live_dir: &Path, others: &[(u64, String)], mapped: Option<&[evidencefs::VolumeGroup]>, image_path: Option<&Path>) -> LinuxExtraction {
    let mut lines: Vec<String> = Vec::new();
    let mut vols: Vec<Volume> = Vec::new();
    let shown = |offset: u64| match others.iter().rev().find(|(base, _)| offset >= *base) {
        Some((base, name)) => format!("{:#x} of {}", offset - base, name),
        None => format!("{:#x}", offset),
    };

    let numbered = parts.ext4.iter().map(|o| (*o, FsKind::Ext)).chain(parts.xfs.iter().map(|o| (*o, FsKind::Xfs)));
    for (i, (offset, kind)) in numbered.enumerate() {
        let (uuid, label) = read_identity(reader, offset, kind);
        let row = parts.table.iter().find(|(o, _, _)| *o == offset);
        vols.push(Volume {
            kind,
            what: format!("{} partition {} at {:#x}", kind.word(), i + 1, offset),
            dir: live_dir.join(format!("linux_partition_{}", i)),
            facts: VolumeFacts { uuid, label, part_number: row.map(|r| r.1), part_uuid: row.map(|r| r.2.clone()), lvm: None },
            source: Source::Partition(offset),
            location: image_path.map(|image| evidencefs::provenance::Location::partition(image, offset, None)),
        });
    }
    let mut missing_pvs = Vec::new();
    let groups = volume_groups(reader, &parts.lvm, &shown, &mut lines);
    for (k, mut group) in groups.into_iter().enumerate() {
        let vg = group.name.clone();
        if let Some(meta) = &group.meta {
            missing_pvs.extend(meta.pvs.iter().filter(|pv| !group.seen.contains(&pv.id.replace('-', "")))
                .map(|pv| format!("{vg}/{}", pv.name)));
        }
        if let (Some(mapped),Some(meta)) = (mapped,&group.meta) {
            let Some(assembled) = mapped.iter().find(|v| v.vg_id()==meta.id) else {
                lines.push(format!("  ⚠️ No verified volume map for {vg}"));
                continue;
            };
            for lv in assembled.logical_volumes() {
                if meta.lv(&lv.name).is_some_and(|l| l.segments.iter().all(|s| s.kind == "mirror")) {
                    continue;
                }
                if let Some(reason) = assembled.unreadable_reason(lv) {
                    lines.push(format!("  ⚠️ Logical volume {vg}/{} skipped: {reason}", lv.name));
                    continue;
                }
                let kind = match lv.kind {
                    evidencefs::VolumeKind::Ext => FsKind::Ext,
                    evidencefs::VolumeKind::Xfs => FsKind::Xfs,
                    _ => {
                        lines.push(format!("  ├─ {vg}/{} skipped ({})",lv.name,lv.kind.label()));
                        continue;
                    }
                };
                let mut view = assembled.reader(lv);
                let (uuid, label) = read_identity(&mut view, 0, kind);
                let name = lv.name.replace(['/', '\\'], "_");
                vols.push(Volume {
                    kind,
                    what: format!("logical volume {vg}/{} ({})", lv.name, kind.word()),
                    dir: live_dir.join(format!("lvm_{k}")).join(format!("lv_{name}")),
                    facts: VolumeFacts { uuid, label, part_number: None, part_uuid: None, lvm: Some((vg.clone(), lv.name.clone())) },
                    source: Source::Mapped(view),
                    location: Some(evidencefs::provenance::Location::logical(lv)),
                });
            }
            // Only legacy mirrors still require CAAREA's own run mapper.
            // Keep their hidden legs. Never bypass a dm-raid integrity failure.
            group.lvs.retain(|lv| meta.lv(&lv.name).is_some_and(|l| !l.visible || l.segments.iter().all(|s| s.kind == "mirror")));
        }
        for lv in readable_volumes(group, &mut lines) {
            if lv.unread_segments > 0 {
                lines.push(format!("  ⚠️ Logical volume {vg}/{} skipped: {} unavailable segment(s)", lv.name, lv.unread_segments));
                continue;
            }
            let name = lv.name.replace(['/', '\\'], "_");
            let mut view = LvReader { inner: &mut *reader, runs: &lv.runs, size: lv.size, pos: 0 };
            let kind = if verify_ext4_superblock(&mut view, 0) {
                FsKind::Ext
            } else if super::xfs_image::verify_xfs_superblock(&mut view, 0) {
                FsKind::Xfs
            } else {
                // swap, or a file system that is not read: say which when it is known
                if let Some(what) = foreign_content(&mut view, 0).filter(|w| *w != "swap") {
                    lines.push(format!("  ⚠️ Logical volume {}/{} is {}: not read", vg, lv.name, what));
                } else if lv.runs.iter().all(|run| run.0 != 0) {
                    // what it holds is told by its first bytes, and they are elsewhere
                    lines.push(format!("  ⚠️ Logical volume {}/{} is not read: its first segment is not in what was given", vg, lv.name));
                }
                continue;
            };
            let (uuid, label) = read_identity(&mut view, 0, kind);
            vols.push(Volume {
                kind,
                what: format!("logical volume {}/{} ({})", vg, lv.name, kind.word()),
                dir: live_dir.join(format!("lvm_{}", k)).join(format!("lv_{}", name)),
                facts: VolumeFacts { uuid, label, part_number: None, part_uuid: None, lvm: Some((vg.clone(), lv.name.clone())) },
                source: Source::Logical { runs: lv.runs, size: lv.size },
                location: None,
            });
        }
    }

    // a first look at each: is it a root, what does its fstab say, what does its root hold
    let mut probes: Vec<Probe> = Vec::new();
    let mut readable: Vec<Volume> = Vec::new();
    for vol in vols {
        match with_volume(reader, &vol, &mut |fs| probe(fs)) {
            Ok(p) => {
                probes.push(p);
                readable.push(vol);
            }
            Err(e) => lines.push(format!("  ⚠️ {}: {}", vol.what, e)),
        }
    }
    let vols = readable;
    let facts: Vec<VolumeFacts> = vols.iter().map(|v| v.facts.clone()).collect();
    let kinds: Vec<FsKind> = vols.iter().map(|v| v.kind).collect();
    let places = place_volumes(&facts, &kinds, &probes);

    // a volume mounted deeper is read after the one above it, as it hid it on the host
    let mut order: Vec<usize> = (0..vols.len()).collect();
    order.sort_by_key(|&i| (places[i].mount.matches('/').count() + usize::from(places[i].mount.len() > 1), i));
    let mut files = 0usize;
    for i in order {
        let (vol, place) = (&vols[i], &places[i]);
        let root = place.into.unwrap_or(i);
        let out = &vols[root].dir;
        let plan = Plan::new(probes[root].passwd.as_deref());
        let mut tally = Tally::default();
        if evidencefs::provenance::acquisition().is_some() {
            tally.location.clone_from(&vol.location);
        }
        if let Err(e) = with_volume(reader, vol, &mut |fs| extract_volume(fs, &place.mount, out, &plan, &mut tally)) {
            lines.push(format!("  ⚠️ {}: {}", vol.what, e));
            continue;
        }
        files += tally.files;
        let joined = match place.into {
            Some(r) => format!(", with {}", vols[r].what),
            None => String::new(),
        };
        lines.push(format!("  ├─ {} read as {} ({}){}: {} Linux artifacts", vol.what, place.mount, place.why, joined, tally.files));
        if !tally.failed.is_empty() {
            lines.push(format!("  ⚠️ {}: {} file(s) could not be copied whole and are left out: {}", vol.what, tally.failed.len(), super::first_few(&tally.failed)));
        }
        if !tally.too_big.is_empty() {
            lines.push(format!("  ⚠️ {}: {} file(s) over 1 GB are not copied: {}", vol.what, tally.too_big.len(), super::first_few(&tally.too_big)));
        }
        if !tally.cut.is_empty() {
            lines.push(format!("  ⚠️ {}: the walk of {} stopped at its limit of entries; files past it are not copied", vol.what, super::first_few(&tally.cut)));
        }
    }
    LinuxExtraction { volumes: vols.len(), files, lines, missing_pvs }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn a_group_on_two_physical_volumes_is_put_together() {
        let lv = |name: &str, runs: &[Run], unread: usize| LogicalVolume { name: name.to_string(), runs: runs.to_vec(), size: 300, unread_segments: unread };
        // the first physical volume places root and the second half of var, the other the rest
        let mut known = vec![lv("root", &[(0, 300, 1000)], 0), lv("home", &[], 1), lv("var", &[(100, 200, 1300)], 1)];
        merge_volumes(&mut known, vec![lv("root", &[], 1), lv("home", &[(0, 300, 9000)], 0), lv("var", &[(0, 100, 9300)], 1), lv("swap", &[], 1)]);
        let seen: Vec<(&str, Vec<Run>, usize)> = known.iter().map(|l| (l.name.as_str(), l.runs.clone(), l.unread_segments)).collect();
        assert_eq!(seen, vec![("root", vec![(0, 300, 1000)], 0), ("home", vec![(0, 300, 9000)], 0), ("var", vec![(0, 100, 9300), (100, 200, 1300)], 0), ("swap", vec![], 1)]);
    }

    /// An LVM2 physical volume as `pvcreate` and `vgcreate` leave one: the label in the
    /// second 512 bytes, the metadata area at 4096 with the text in it, the extents from
    /// 1 MiB on. `uuid` is the volume's, without dashes.
    fn physical_volume(uuid: &str, text: &str, size: usize) -> Vec<u8> {
        let mut d = vec![0u8; size];
        let put = |d: &mut Vec<u8>, at: usize, bytes: &[u8]| d[at..at + bytes.len()].copy_from_slice(bytes);
        put(&mut d, 512, b"LABELONE");
        put(&mut d, 520, &1u64.to_le_bytes());
        put(&mut d, 532, &32u32.to_le_bytes());
        put(&mut d, 536, b"LVM2 001");
        put(&mut d, 544, uuid.as_bytes());
        put(&mut d, 576, &(size as u64).to_le_bytes());
        // one data area, to the end of the volume; then one metadata area
        put(&mut d, 584, &(1u64 << 20).to_le_bytes());
        put(&mut d, 616, &4096u64.to_le_bytes());
        put(&mut d, 624, &((1u64 << 20) - 4096).to_le_bytes());
        put(&mut d, 4096 + 4, b" LVM2 x[5A%r0N*>");
        put(&mut d, 4096 + 20, &1u32.to_le_bytes());
        put(&mut d, 4096 + 24, &4096u64.to_le_bytes());
        put(&mut d, 4096 + 32, &((1u64 << 20) - 4096).to_le_bytes());
        put(&mut d, 4096 + 40, &512u64.to_le_bytes());
        put(&mut d, 4096 + 48, &(text.len() as u64 + 1).to_le_bytes());
        put(&mut d, 4096 + 512, text.as_bytes());
        d
    }

    const PV_A: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const PV_B: &str = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";

    /// The metadata of a group on two physical volumes, extents of 4096 bytes: `data` has
    /// its first four extents on the first volume and the next four on the second.
    fn two_disk_group(vg_id: &str, seqno: u32) -> String {
        let dashed = |u: &str| format!("{}-{}-{}-{}-{}-{}-{}", &u[0..6], &u[6..10], &u[10..14], &u[14..18], &u[18..22], &u[22..26], &u[26..32]);
        let pv = |name: &str, uuid: &str, dev: &str| {
            format!("{name} {{\nid = \"{}\"\ndevice = \"{dev}\"\nstatus = [\"ALLOCATABLE\"]\nflags = []\ndev_size = 4096\npe_start = 2048\npe_count = 16\n}}\n", dashed(uuid))
        };
        let segment = |n: u32, start: u32, pv: &str, at: u32| {
            format!("segment{n} {{\nstart_extent = {start}\nextent_count = 4\ntype = \"striped\"\nstripe_count = 1\t# linear\nstripes = [\n\"{pv}\", {at}\n]\n}}\n")
        };
        format!(
            "vg0 {{\nid = \"{vg_id}\"\nseqno = {seqno}\nformat = \"lvm2\"\nstatus = [\"RESIZEABLE\", \"READ\", \"WRITE\"]\nflags = []\nextent_size = 8\nmax_lv = 0\nmax_pv = 0\nmetadata_copies = 0\n\
             physical_volumes {{\n{}{}}}\n\
             logical_volumes {{\ndata {{\nid = \"LVLVLV-0000-0000-0000-0000-0000-000001\"\nstatus = [\"READ\", \"WRITE\", \"VISIBLE\"]\nflags = []\ncreation_time = 1700000000\ncreation_host = \"srv\"\nsegment_count = 2\n{}{}}}\n}}\n}}\n\
             contents = \"Text Format Volume Group\"\nversion = 1\ndescription = \"\"\ncreation_host = \"srv\"\ncreation_time = 1700000000\n",
            pv("pv0", PV_A, "/dev/sdb"),
            pv("pv1", PV_B, "/dev/sdc"),
            segment(1, 0, "pv0", 2),
            segment(2, 4, "pv1", 0),
        )
    }

    /// The two disks of [`two_disk_group`], the extents of `data` filled with `0xA1` on the
    /// first and `0xB2` on the second.
    fn two_disks(vg_id: &str, seqno_a: u32, seqno_b: u32) -> (Vec<u8>, Vec<u8>) {
        let size = (1 << 20) + 16 * 4096;
        let mut a = physical_volume(PV_A, &two_disk_group(vg_id, seqno_a), size);
        let mut b = physical_volume(PV_B, &two_disk_group(vg_id, seqno_b), size);
        let data = 1 << 20;
        a[data + 2 * 4096..data + 6 * 4096].fill(0xA1);
        b[data..data + 4 * 4096].fill(0xB2);
        (a, b)
    }

    const VG_ID: &str = "VGVGVG-1111-2222-3333-4444-5555-666666";

    /// A group as a server has one: a linear `root`, a volume striped over the two disks,
    /// and a thin pool with one thin volume. The `lvm2` crate refuses this text whole.
    fn mixed_group() -> String {
        let dashed = |u: &str| format!("{}-{}-{}-{}-{}-{}-{}", &u[0..6], &u[6..10], &u[10..14], &u[14..18], &u[18..22], &u[22..26], &u[26..32]);
        let pv = |name: &str, uuid: &str| format!("{name} {{\nid = \"{}\"\ndevice = \"/dev/x\"\nstatus = [\"ALLOCATABLE\"]\nflags = []\ndev_size = 4096\npe_start = 2048\npe_count = 16\n}}\n", dashed(uuid));
        let lv = |name: &str, status: &str, segment: &str| {
            format!("{name} {{\nid = \"LVLVLV-0000-0000-0000-0000-0000-000001\"\nstatus = [{status}]\nflags = []\ncreation_time = 1700000000\ncreation_host = \"srv\"\nsegment_count = 1\nsegment1 {{\n{segment}}}\n}}\n")
        };
        let shown = "\"READ\", \"WRITE\", \"VISIBLE\"";
        let hidden = "\"READ\", \"WRITE\"";
        let linear = |pv: &str, at: u32, count: u32| format!("start_extent = 0\nextent_count = {count}\ntype = \"striped\"\nstripe_count = 1\t# linear\nstripes = [\n\"{pv}\", {at}\n]\n");
        format!(
            "vgtyp {{\nid = \"{VG_ID}\"\nseqno = 6\nformat = \"lvm2\"\nstatus = [\"RESIZEABLE\", \"READ\", \"WRITE\"]\nflags = []\nextent_size = 8\nmax_lv = 0\nmax_pv = 0\nmetadata_copies = 0\n\
             physical_volumes {{\n{}{}}}\nlogical_volumes {{\n{}{}{}{}{}{}}}\n}}\ncontents = \"Text Format Volume Group\"\nversion = 1\n",
            pv("pv0", PV_A),
            pv("pv1", PV_B),
            lv("root", shown, &linear("pv0", 3, 4)),
            lv("fast", shown, "start_extent = 0\nextent_count = 4\ntype = \"striped\"\nstripe_count = 2\nstripe_size = 128\t# 64 Kilobytes\nstripes = [\n\"pv0\", 8,\n\"pv1\", 1\n]\n"),
            lv("pool0", shown, "start_extent = 0\nextent_count = 4\ntype = \"thin-pool\"\nmetadata = \"pool0_tmeta\"\npool = \"pool0_tdata\"\ntransaction_id = 1\nchunk_size = 128\ndiscards = \"passdown\"\nzero_new_blocks = 1\n"),
            lv("pool0_tdata", hidden, &linear("pv1", 4, 4)),
            lv("pool0_tmeta", hidden, &linear("pv1", 0, 1)),
            lv("thin1", shown, "start_extent = 0\nextent_count = 20\ntype = \"thin\"\nthin_pool = \"pool0\"\ntransaction_id = 0\ndevice_id = 1\n"),
        )
    }

    #[test]
    fn a_striped_volume_or_a_thin_pool_does_not_hide_the_linear_root_beside_it() {
        let size = (1 << 20) + 16 * 4096;
        let mut a = physical_volume(PV_A, &mixed_group(), size);
        let b = physical_volume(PV_B, &mixed_group(), size);
        a[(1 << 20) + 3 * 4096..(1 << 20) + 7 * 4096].fill(0xC3);
        let mut disks = Joined::new(Box::new(std::io::Cursor::new(a)), size as u64);
        let base = disks.add(Box::new(std::io::Cursor::new(b)), size as u64);
        let mut lines = Vec::new();
        let groups = volume_groups(&mut disks, &[0, base], &|o| format!("{:#x}", o), &mut lines);
        assert!(lines.is_empty(), "{:?}", lines);
        assert_eq!(groups.len(), 1);
        let lvs = readable_volumes(groups.into_iter().next().unwrap(), &mut lines);
        // the root is read; the pool, its data and its metadata are no volumes to read
        assert_eq!(lvs, vec![LogicalVolume { name: "root".to_string(), runs: vec![(0, 4 * 4096, (1 << 20) + 3 * 4096)], size: 4 * 4096, unread_segments: 0 }]);
        let mut root = Vec::new();
        LvReader { inner: &mut disks, runs: &lvs[0].runs, size: lvs[0].size, pos: 0 }.read_to_end(&mut root).unwrap();
        assert!(root.len() == 4 * 4096 && root.iter().all(|&x| x == 0xC3));
        // and each of the others says why it is not, by the type of its segments
        assert_eq!(lines.len(), 2, "{:?}", lines);
        assert!(lines[0].contains("vgtyp/fast is not read: it is striped over 2 physical volumes (`striped`, stripe_count = 2)"), "{}", lines[0]);
        assert!(lines[1].contains("vgtyp/thin1 is not read: it is a thin volume (`thin`) of the pool pool0"), "{}", lines[1]);

        // one of the two disks alone: the same, and the disk that is away is named
        let a = physical_volume(PV_A, &mixed_group(), size);
        let mut lines = Vec::new();
        let groups = volume_groups(&mut std::io::Cursor::new(a), &[0], &|o| format!("{:#x}", o), &mut lines);
        assert!(lines.len() == 1 && lines[0].contains("1 of its 2 physical volumes are not in what was given: pv1 (PV UUID BBBBBB-"), "{:?}", lines);
        let lvs = readable_volumes(groups.into_iter().next().unwrap(), &mut lines);
        assert_eq!(lvs.iter().map(|l| l.name.as_str()).collect::<Vec<_>>(), vec!["root"]);
    }

    #[test]
    fn a_physical_volume_whose_metadata_is_damaged_says_so() {
        let size = (1 << 20) + 16 * 4096;
        let mut lines = Vec::new();
        let cut_short = physical_volume(PV_A, "vg0 {\nid = \"x\"\nphysical_volumes {\n", size);
        assert!(volume_groups(&mut std::io::Cursor::new(cut_short), &[0], &|o| format!("{:#x}", o), &mut lines).is_empty());
        // a group that does not name the volume it was read from
        let stranger = physical_volume("CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC", &mixed_group(), size);
        assert!(volume_groups(&mut std::io::Cursor::new(stranger), &[0], &|o| format!("{:#x}", o), &mut lines).is_empty());
        assert_eq!(lines.len(), 2, "{:?}", lines);
        assert!(lines[0].contains("LVM at 0x0: its metadata cannot be read (the metadata text is not written as LVM writes it)"), "{}", lines[0]);
        assert!(lines[1].contains("the metadata does not name this physical volume"), "{}", lines[1]);
    }

    #[test]
    fn a_group_on_the_disks_of_two_images_is_read_across_them() {
        let (a, b) = two_disks(VG_ID, 7, 7);
        let size = a.len() as u64;
        let mut disks = Joined::new(Box::new(std::io::Cursor::new(a)), size);
        let base = disks.add(Box::new(std::io::Cursor::new(b)), size);
        assert!(base > size);
        let mut lines = Vec::new();
        let shown = |o: u64| if o >= base { format!("{:#x} of b.img", o - base) } else { format!("{:#x}", o) };
        let groups = volume_groups(&mut disks, &[0, base], &shown, &mut lines);
        assert_eq!(groups.len(), 1);
        assert!(lines.is_empty(), "{:?}", lines);
        assert_eq!(groups[0].seen, vec![PV_A.to_string(), PV_B.to_string()]);
        let lvs = readable_volumes(groups.into_iter().next().unwrap(), &mut lines);
        assert!(lines.is_empty(), "{:?}", lines);
        assert_eq!(lvs.len(), 1);
        let data = (1u64 << 20, 4 * 4096u64);
        assert_eq!(lvs[0], LogicalVolume { name: "data".to_string(), runs: vec![(0, data.1, data.0 + 2 * 4096), (data.1, data.1, base + data.0)], size: 2 * data.1, unread_segments: 0 });
        // the volume reads as one, first what the first disk holds and then the second's
        let mut lv = LvReader { inner: &mut disks, runs: &lvs[0].runs, size: lvs[0].size, pos: 0 };
        let mut all = Vec::new();
        lv.read_to_end(&mut all).unwrap();
        assert_eq!(all.len(), 8 * 4096);
        assert!(all[..4 * 4096].iter().all(|&x| x == 0xA1) && all[4 * 4096..].iter().all(|&x| x == 0xB2));
    }

    #[test]
    fn incomplete_linear_volumes_do_not_stage_partial_evidence() {
        let (a, _) = two_disks(VG_ID, 7, 7);
        let mut disk = std::io::Cursor::new(a);
        let parts = LinuxPartitions { ext4: vec![], xfs: vec![], lvm: vec![0], table: vec![] };
        let dir = scratch("missing-pv");
        let staged = extract_linux_volumes(&mut disk, &parts, &dir);
        assert_eq!(staged.missing_pvs, ["vg0/pv1"]);
        assert_eq!((staged.volumes, staged.files), (0, 0));
        assert!(staged.lines.iter().any(|line| line.contains("unavailable segment")));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_group_with_a_disk_not_given_says_which_one_is_missing() {
        let (a, _) = two_disks(VG_ID, 7, 7);
        let mut disk = std::io::Cursor::new(a);
        let mut lines = Vec::new();
        let groups = volume_groups(&mut disk, &[0], &|o| format!("{:#x}", o), &mut lines);
        assert_eq!(lines.len(), 1, "{:?}", lines);
        assert!(lines[0].contains("Volume group vg0: 1 of its 2 physical volumes are not in what was given"), "{}", lines[0]);
        assert!(lines[0].contains("pv1 (PV UUID BBBBBB-BBBB-BBBB-BBBB-BBBB-BBBB-BBBBBB, was /dev/sdc)") && lines[0].contains("given together"), "{}", lines[0]);
        // what the disk given holds is still read, and the rest is counted as missing
        lines.clear();
        let lvs = readable_volumes(groups.into_iter().next().unwrap(), &mut lines);
        assert_eq!((lvs.len(), lvs[0].runs.len(), lvs[0].unread_segments), (1, 1, 1));
    }

    #[test]
    fn lvm_staging_owner_and_offsets_are_independent_of_argument_order() {
        let paths = ["z.raw", "a.raw", "k.raw"].map(PathBuf::from);
        let pv = |image, offset| PvSeen { image, offset, vg: "data".into(), vg_id: "id".into() };
        let forward = share_out(&paths, &[pv(0, 8192), pv(0, 4096), pv(1, 0), pv(2, 0)]);
        assert_eq!(forward[1].with, vec![(paths[2].clone(), vec![0]), (paths[0].clone(), vec![4096, 8192])]);
        let reversed = [paths[2].clone(), paths[1].clone(), paths[0].clone()];
        let mut backward = share_out(&reversed, &[pv(0, 0), pv(1, 0), pv(2, 4096), pv(2, 8192)]);
        backward.reverse();
        assert_eq!(forward, backward);
    }

    #[test]
    fn two_groups_of_one_name_are_not_one_group() {
        // two hosts both have a `vg0`: the UUID of the group tells them apart
        let (a, _) = two_disks(VG_ID, 7, 7);
        let (_, b) = two_disks("OTHERS-1111-2222-3333-4444-5555-666666", 7, 7);
        let size = a.len() as u64;
        let mut disks = Joined::new(Box::new(std::io::Cursor::new(a)), size);
        let base = disks.add(Box::new(std::io::Cursor::new(b)), size);
        let mut lines = Vec::new();
        let groups = volume_groups(&mut disks, &[0, base], &|o| format!("{:#x}", o), &mut lines);
        assert_eq!(groups.len(), 2);
        assert_eq!(lines.iter().filter(|l| l.contains("are not in what was given")).count(), 2, "{:?}", lines);

        let images = vec![PathBuf::from("a.img"), PathBuf::from("b.img"), PathBuf::from("c.img")];
        let pv = |image: usize, offset: u64, vg_id: &str| PvSeen { image, offset, vg: "vg0".to_string(), vg_id: vg_id.to_string() };
        assert!(share_out(&images, &[pv(0, 0, "one"), pv(1, 0, "two")]).iter().all(|s| *s == GroupShare::default()));
        // one group on the second and the third image: the second reads it, the third does not
        let shares = share_out(&images, &[pv(0, 0, "one"), pv(2, 4096, "two"), pv(1, 0, "two"), pv(2, 8192, "two")]);
        assert_eq!(shares[0], GroupShare::default());
        assert_eq!(shares[1], GroupShare { with: vec![(images[2].clone(), vec![4096, 8192])], elsewhere: vec![] });
        assert_eq!(shares[2], GroupShare { with: vec![], elsewhere: vec![(4096, "vg0".to_string(), images[1].clone()), (8192, "vg0".to_string(), images[1].clone())] });
        // one image alone is not even opened
        assert_eq!(shared_groups(&images[..1]), vec![GroupShare::default()]);

        // an image waits for a disk when a group it holds a disk of has more disks than the
        // images hold: the second disk of vg0 is not here, vg1 is whole on its one image
        let pv = |image: usize, vg: &str, disks: usize| (image, vg.to_string(), format!("id-{}", vg), disks);
        assert_eq!(looks_of(3, &[pv(0, "vg0", 2), pv(2, "vg1", 1)]), vec![(true, true), (false, false), (true, false)]);
        // with the image of that disk, none waits; a group of the same name is another group
        assert_eq!(looks_of(2, &[pv(0, "vg0", 2), pv(1, "vg0", 2)]), vec![(true, false), (true, false)]);
        assert_eq!(looks_of(2, &[pv(0, "vg0", 2), (1, "vg0".to_string(), "other".to_string(), 2)]), vec![(true, true), (true, true)]);
    }

    #[test]
    fn newest_metadata_places_extents_on_other_disks_too() {
        let (a, _) = two_disks(VG_ID, 7, 9);
        let size = a.len() as u64;
        let new = two_disk_group(VG_ID, 9).replace("\"pv0\", 2", "\"pv0\", 3");
        let b = physical_volume(PV_B, &new, size as usize);
        let mut disks = Joined::new(Box::new(std::io::Cursor::new(a)), size);
        let base = disks.add(Box::new(std::io::Cursor::new(b)), size);
        let groups = volume_groups(&mut disks, &[0, base], &|o| format!("{o:#x}"), &mut Vec::new());
        assert_eq!(groups[0].lvs[0].runs[0].2, (1 << 20) + 3 * 4096);
    }

    #[test]
    fn copies_of_the_metadata_of_different_ages_are_said() {
        let (a, b) = two_disks(VG_ID, 7, 9);
        let size = a.len() as u64;
        let mut disks = Joined::new(Box::new(std::io::Cursor::new(a)), size);
        let base = disks.add(Box::new(std::io::Cursor::new(b)), size);
        let mut lines = Vec::new();
        let groups = volume_groups(&mut disks, &[0, base], &|o| format!("{:#x}", o), &mut lines);
        assert_eq!(lines.len(), 1, "{:?}", lines);
        assert!(lines[0].contains("do not hold the same copy of the metadata (seqno 7 at 0x0, seqno 9 at") && lines[0].contains("the newest is believed"), "{}", lines[0]);
        assert_eq!(groups[0].meta.as_ref().map(|m| m.seqno), Some(9));
    }

    #[test]
    fn a_mirror_is_read_through_a_leg_and_what_is_not_read_says_its_type() {
        let meta = crate::ingest::lvm_meta::group_of_text(crate::ingest::lvm_meta::tests::TEXT).unwrap();
        let extent = 8192 * 512u64;
        let lv = |name: &str, runs: &[Run], extents: u64| LogicalVolume { name: name.to_string(), runs: runs.to_vec(), size: extents * extent, unread_segments: usize::from(runs.is_empty()) };
        let leg = (0, 25 * extent, 5000);
        let vg = VolumeGroup {
            name: "vg0".to_string(),
            extent,
            // as the first physical volume alone places them
            lvs: vec![lv("data", &[(0, 100 * extent, 1000)], 150), lv("fast", &[], 20), lv("old", &[], 10), lv("safe", &[], 25), lv("safe_rimage_0", &[leg], 25), lv("thin1", &[], 256)],
            meta: Some(meta.clone()),
            seen: vec!["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string()],
        };
        let mut lines = Vec::new();
        let read = readable_volumes(vg, &mut lines);
        // the leg is no volume of its own: the mirror is read through it
        let names: Vec<&str> = read.iter().map(|l| l.name.as_str()).collect();
        assert_eq!(names, vec!["data", "safe"]);
        assert_eq!((read[1].runs.clone(), read[1].unread_segments), (vec![leg], 0));
        let said = |name: &str| lines.iter().find(|l| l.contains(&format!("vg0/{} ", name))).cloned().unwrap_or_default();
        assert!(said("safe").contains("is a mirror (`raid1`): read from its leg safe_rimage_0"), "{}", said("safe"));
        assert!(said("old").contains("not read: it is a `mirror` volume and none of its legs (old_mimage_0, old_mimage_1) is whole"), "{}", said("old"));
        assert!(said("thin1").contains("not read: it is a thin volume (`thin`) of the pool pool0"), "{}", said("thin1"));
        assert!(said("fast").contains("striped over 2 physical volumes (`striped`, stripe_count = 2)"), "{}", said("fast"));
        assert_eq!(lines.len(), 4, "{:?}", lines);

        // a linear volume on a disk that was not given names the disk
        let data = meta.lv("data").unwrap();
        let mut second_half = data.clone();
        second_half.segments.remove(0);
        let why = why_unread(Some(&second_half), Some(&meta), &["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string()]);
        assert_eq!(why, "it lies on pv1 (PV UUID BBBBBB-BBBB-BBBB-BBBB-BBBB-BBBB-BBBBBB, was /dev/sdc1, already missing on the host), not in what was given");
        // with no metadata to tell, the old sentence
        assert!(why_unread(None, None, &[]).contains("thin pool, RAID, mirror, or another disk of the group"));
        // a mirror whose segment starts past the start of its leg
        assert_eq!(cut(&[(0, 100, 1000), (100, 100, 5000)], 50, 100, 0), Some(vec![(0, 50, 1050), (50, 50, 5000)]));
        assert_eq!(cut(&[(0, 100, 1000)], 50, 100, 0), None);
    }
    use std::collections::BTreeMap;

    /// A volume held in memory: path to content, a link written as `-> target`.
    #[derive(Default)]
    pub(crate) struct MemFs {
        files: BTreeMap<String, Vec<u8>>,
        /// Paths whose copy fails.
        broken: HashSet<String>,
    }

    impl MemFs {
        pub(crate) fn new(files: &[(&str, &str)]) -> MemFs {
            MemFs { files: files.iter().map(|(p, c)| (p.to_string(), c.as_bytes().to_vec())).collect(), broken: HashSet::new() }
        }

        fn link(&self, path: &str) -> Option<String> {
            self.files.get(path).and_then(|c| std::str::from_utf8(c).ok()).and_then(|c| c.strip_prefix("-> ")).map(|t| t.to_string())
        }

        fn is_dir(&self, path: &str) -> bool {
            let prefix = if path == "/" { "/".to_string() } else { format!("{}/", path) };
            self.files.keys().any(|k| k.starts_with(&prefix))
        }
    }

    impl VolumeFs for MemFs {
        fn list(&mut self, path: &str) -> Option<Vec<(String, EntryKind)>> {
            if !self.is_dir(path) {
                return None;
            }
            let prefix = if path == "/" { "/".to_string() } else { format!("{}/", path) };
            let mut out: Vec<(String, EntryKind)> = Vec::new();
            for key in self.files.keys().filter(|k| k.starts_with(&prefix)) {
                let rest = &key[prefix.len()..];
                let (name, deeper) = match rest.split_once('/') {
                    Some((n, _)) => (n, true),
                    None => (rest, false),
                };
                let kind = if deeper {
                    EntryKind::Dir
                } else if self.link(key).is_some() {
                    EntryKind::Link
                } else {
                    EntryKind::File
                };
                if !out.iter().any(|(n, _)| n == name) {
                    out.push((name.to_string(), kind));
                }
            }
            out.sort();
            Some(out)
        }

        fn copy(&mut self, path: &str, dest: &Path, max_bytes: u64) -> Copied {
            let path = self.link(path).unwrap_or_else(|| path.to_string());
            if self.broken.contains(&path) {
                return Copied::Failed("read error".to_string());
            }
            match self.files.get(&path) {
                Some(data) if data.len() as u64 > max_bytes => Copied::TooBig,
                Some(data) => match write_file(dest, data) {
                    Ok(()) => Copied::Done,
                    Err(e) => Copied::Failed(e.to_string()),
                },
                None => Copied::Absent,
            }
        }

        fn read_small(&mut self, path: &str, max_bytes: u64) -> Option<Vec<u8>> {
            self.files.get(path).filter(|d| d.len() as u64 <= max_bytes).cloned()
        }

        fn link_target(&mut self, path: &str) -> Option<String> {
            self.link(path)
        }
    }

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("caarea_linux_image_{}_{}", name, std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    /// A superblock as `mke2fs` writes one for a small ext4 volume.
    pub(crate) fn ext_superblock() -> Vec<u8> {
        let mut sb = vec![0u8; 1024];
        sb[0x00..0x04].copy_from_slice(&65536u32.to_le_bytes()); // inodes
        sb[0x04..0x08].copy_from_slice(&262144u32.to_le_bytes()); // blocks
        sb[0x10..0x14].copy_from_slice(&65000u32.to_le_bytes()); // free inodes
        sb[0x18..0x1C].copy_from_slice(&2u32.to_le_bytes()); // 4 KiB blocks
        sb[0x20..0x24].copy_from_slice(&32768u32.to_le_bytes()); // blocks per group
        sb[0x28..0x2C].copy_from_slice(&8192u32.to_le_bytes()); // inodes per group
        sb[0x38..0x3A].copy_from_slice(&EXT4_SUPER_MAGIC.to_le_bytes());
        sb[0x3A..0x3C].copy_from_slice(&1u16.to_le_bytes()); // clean
        sb[0x3C..0x3E].copy_from_slice(&1u16.to_le_bytes()); // on error: continue
        sb[0x4C..0x50].copy_from_slice(&1u32.to_le_bytes()); // revision 1
        sb
    }

    #[test]
    fn wanted_paths() {
        assert!(wanted("/var/log/auth.log.2.gz", "auth.log.2.gz"));
        assert!(wanted("/var/log/journal/abc/system.journal", "system.journal"));
        assert!(wanted("/home/bob/.bash_history", ".bash_history"));
        assert!(wanted("/var/lib/docker/containers/x/config.v2.json", "config.v2.json"));
        assert!(wanted("/var/lib/systemd/timers/stamp-x.timer", "stamp-x.timer"));
        assert!(!wanted("/var/log/Xorg.0.log", "Xorg.0.log"));
        assert!(wanted("/tmp/x.sh", "x.sh"));
        assert!(!wanted("/tmp/notes.txt", "notes.txt"));
        assert!(wanted("/var/lib/containers/storage/overlay-containers/containers.json", "containers.json"));
        assert!(wanted("/var/lib/postgresql/.psql_history", ".psql_history"));
        for dir in ["/var/lib/systemd/timers", "/var/lib/containers/storage/overlay-containers"] {
            assert!(WALK_DIRS.contains(&dir), "{}", dir);
        }
        // what a host is set to run is not copied: cron tables, units, `at` jobs
        for (path, name) in [
            ("/etc/crontab", "crontab"),
            ("/etc/cron.d/backup", "backup"),
            ("/var/spool/cron/crontabs/root", "root"),
            ("/var/spool/at/a0000a01c2b3d4", "a0000a01c2b3d4"),
            ("/etc/systemd/system/x.timer", "x.timer"),
            ("/usr/lib/systemd/system/sshd.service", "sshd.service"),
            ("/lib/systemd/system/cron.service", "cron.service"),
            ("/run/systemd/system/x.service", "x.service"),
            ("/etc/systemd/user/x.service", "x.service"),
            ("/home/ana/.config/systemd/user/x.service", "x.service"),
        ] {
            assert!(!wanted(path, name), "{}", path);
        }
        assert!(!EXACT_FILES.contains(&"/etc/crontab"));
        for dir in ["/etc/cron.d", "/var/spool/cron", "/var/spool/at", "/etc/systemd/system", "/usr/lib/systemd/system", "/etc/systemd/user"] {
            assert!(!WALK_DIRS.contains(&dir), "{}", dir);
        }
    }

    #[test]
    fn an_ext_superblock_is_more_than_its_magic() {
        assert!(ext_superblock_ok(&ext_superblock()));
        // the two bytes of the magic alone, as one file in 65,536 has them
        let mut bare = vec![0u8; 1024];
        bare[0x38] = 0x53;
        bare[0x39] = 0xEF;
        assert!(!ext_superblock_ok(&bare));
        // each field out of its range spoils it
        for (at, value) in [(0x18usize, 7u32), (0x00, 0), (0x28, 0), (0x28, 8191), (0x10, 70000), (0x48, 9), (0x4C, 2), (0x14, 5)] {
            let mut sb = ext_superblock();
            sb[at..at + 4].copy_from_slice(&value.to_le_bytes());
            assert!(!ext_superblock_ok(&sb), "field at {:#x} = {}", at, value);
        }
        let mut sb = ext_superblock();
        sb[0x3A..0x3C].copy_from_slice(&0x100u16.to_le_bytes());
        assert!(!ext_superblock_ok(&sb), "state");
        // not cleanly unmounted, with errors, orphans: still one
        for state in [0u16, 2, 3, 4] {
            let mut sb = ext_superblock();
            sb[0x3A..0x3C].copy_from_slice(&state.to_le_bytes());
            assert!(ext_superblock_ok(&sb));
        }
    }

    #[test]
    fn bare_partition_detection() {
        let mut img = vec![0u8; 4096];
        img[1024..2048].copy_from_slice(&ext_superblock());
        let mut c = std::io::Cursor::new(img);
        let p = find_linux_partitions(&mut c);
        assert_eq!(p.ext4, vec![0]);
        assert!(p.lvm.is_empty());
        // the magic with nothing around it is not a file system
        let mut img = vec![0u8; 4096];
        img[1024 + 56] = 0x53;
        img[1024 + 57] = 0xEF;
        assert!(find_linux_partitions(&mut std::io::Cursor::new(img)).is_empty());
        let mut img = vec![0u8; 4096];
        img[..4].copy_from_slice(b"XFSB");
        let mut c = std::io::Cursor::new(img);
        let p = find_linux_partitions(&mut c);
        assert_eq!(p.xfs, vec![0]);
        assert!(p.ext4.is_empty() && p.lvm.is_empty());
        // a physical volume with no partition table before it
        let mut img = vec![0u8; 4096];
        img[512..520].copy_from_slice(b"LABELONE");
        assert_eq!(find_linux_partitions(&mut std::io::Cursor::new(img)).lvm, vec![0]);
    }

    #[test]
    fn partitions_keep_their_number_and_partuuid() {
        let mut img = vec![0u8; 8 << 20];
        img[440..444].copy_from_slice(&0x1234abcdu32.to_le_bytes());
        for (slot, lba) in [(1usize, 2048u32), (2, 4096)] {
            let e = 446 + slot * 16;
            img[e + 4] = 0x83;
            img[e + 8..e + 12].copy_from_slice(&lba.to_le_bytes());
            img[e + 12..e + 16].copy_from_slice(&2048u32.to_le_bytes());
            let at = lba as usize * 512 + 1024;
            img[at..at + 1024].copy_from_slice(&ext_superblock());
        }
        img[510] = 0x55;
        img[511] = 0xAA;
        let p = find_linux_partitions(&mut std::io::Cursor::new(img));
        assert_eq!(p.ext4, vec![2048 * 512, 4096 * 512]);
        assert_eq!(p.table, vec![(2048 * 512, 2, "1234abcd-02".to_string()), (4096 * 512, 3, "1234abcd-03".to_string())]);
    }

    #[test]
    fn fstab_lines_and_what_they_name() {
        let fstab = "# /etc/fstab\nUUID=0a1b2c3d-0000-4000-8000-00000000000a / ext4 defaults 0 1\n/dev/mapper/vg0-var /var xfs defaults 0 0\nLABEL=home /home/ ext4 defaults 0 2\n/dev/sda3 /srv ext4 defaults 0 2\n/dev/mapper/vg0-swap none swap sw 0 0\ntmpfs /tmp tmpfs defaults 0 0\nPARTUUID=1234abcd-02 /opt ext4 defaults 0 2\n";
        let e = parse_fstab(fstab);
        assert_eq!(e.iter().map(|x| x.mount.as_str()).collect::<Vec<_>>(), vec!["/", "/var", "/home", "/srv", "/tmp", "/opt"]);
        let f = |uuid: &str, label: &str, n: Option<u32>, lvm: Option<(&str, &str)>| VolumeFacts {
            uuid: uuid.to_string(),
            label: label.to_string(),
            part_number: n,
            part_uuid: n.map(|n| format!("1234ABCD-{:02x}", n)),
            lvm: lvm.map(|(a, b)| (a.to_string(), b.to_string())),
        };
        assert!(spec_matches("UUID=0A1B2C3D-0000-4000-8000-00000000000A", &f("0a1b2c3d-0000-4000-8000-00000000000a", "", None, None), true));
        assert!(!spec_matches("UUID=", &f("", "", None, None), true));
        assert!(spec_matches("LABEL=home", &f("x", "home", None, None), true));
        assert!(spec_matches("/dev/disk/by-uuid/abc", &f("abc", "", None, None), true));
        assert!(spec_matches("/dev/mapper/vg0-var", &f("", "", None, Some(("vg0", "var"))), true));
        assert!(spec_matches("/dev/vg0/var", &f("", "", None, Some(("vg0", "var"))), true));
        // a dash in a name is doubled by the device mapper
        assert!(spec_matches("/dev/mapper/rhel--srv-var--log", &f("", "", None, Some(("rhel-srv", "var-log"))), true));
        assert!(!spec_matches("/dev/mapper/vg0-var", &f("", "", None, Some(("vg0", "home"))), true));
        assert!(spec_matches("/dev/sda3", &f("", "", Some(3), None), true));
        assert!(spec_matches("/dev/nvme0n1p3", &f("", "", Some(3), None), true));
        assert!(!spec_matches("/dev/sda3", &f("", "", Some(3), None), false), "several disks in the fstab: a number says nothing");
        assert!(!spec_matches("/dev/sda3", &f("", "", Some(2), None), true));
        assert!(spec_matches("PARTUUID=1234abcd-02", &f("", "", Some(2), None), true));
        assert_eq!(device_partition("/dev/sdb12"), Some(("sdb".to_string(), 12)));
        assert_eq!(device_partition("/dev/mmcblk0p1"), Some(("mmcblk0".to_string(), 1)));
        assert_eq!(device_partition("/dev/sda"), None);
        assert_eq!(device_partition("/dev/mapper/vg-lv1"), None);
    }

    #[test]
    fn volumes_are_placed_by_the_fstab_then_by_what_they_hold() {
        let mut root = MemFs::new(&[
            ("/etc/fstab", "UUID=aaaa / ext4 defaults 0 1\nUUID=bbbb /var xfs defaults 0 0\n/dev/mapper/vg0-opt /opt ext4 defaults 0 0\n"),
            ("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\n"),
            ("/etc/hostname", "web01\n"),
        ]);
        let mut var = MemFs::new(&[("/log/auth.log", "x"), ("/lib/x", ""), ("/spool/cron/root", "")]);
        let mut opt = MemFs::new(&[("/app/run.sh", "")]);
        let mut home = MemFs::new(&[("/ana/.bashrc", ""), ("/lost+found/x", "")]);
        let mut varlog = MemFs::new(&[("/journal/abc/system.journal", ""), ("/wtmp", "")]);
        let mut unknown = MemFs::new(&[("/data/a.bin", "")]);
        let probes: Vec<Probe> = [&mut root, &mut var, &mut opt, &mut home, &mut varlog, &mut unknown].into_iter().map(|f| probe(f)).collect();
        assert!(probes[0].root && !probes[1].root);
        assert_eq!(probes.iter().map(|p| p.guess).collect::<Vec<_>>(), vec![None, Some("/var"), None, Some("/home"), Some("/var/log"), None]);
        let fact = |uuid: &str, lvm: Option<(&str, &str)>| VolumeFacts { uuid: uuid.to_string(), lvm: lvm.map(|(a, b)| (a.to_string(), b.to_string())), ..Default::default() };
        let facts = vec![fact("aaaa", None), fact("bbbb", None), fact("cccc", Some(("vg0", "opt"))), fact("dddd", None), fact("eeee", None), fact("ffff", None)];
        let kinds = vec![FsKind::Ext, FsKind::Xfs, FsKind::Ext, FsKind::Ext, FsKind::Xfs, FsKind::Ext];
        let places = place_volumes(&facts, &kinds, &probes);
        let got: Vec<(&str, Option<usize>)> = places.iter().map(|p| (p.mount.as_str(), p.into)).collect();
        assert_eq!(got, vec![("/", None), ("/var", Some(0)), ("/opt", Some(0)), ("/home", Some(0)), ("/var/log", Some(0)), ("/", None)]);
        assert!(places[1].why.starts_with("fstab") && places[3].why.contains("what its root holds") && places[5].why.contains("nothing says"));

        // the fstab says xfs for /var: an ext volume with that UUID is not it
        let wrong = place_volumes(&facts, &[FsKind::Ext; 6], &probes);
        assert!(wrong[1].why.contains("what its root holds"));

        // with no root on the image, a volume known by what it holds keeps a folder of its own
        let alone = place_volumes(&facts[1..2], &kinds[1..2], &probes[1..2]);
        assert_eq!((alone[0].mount.as_str(), alone[0].into), ("/var", None));
    }

    #[test]
    fn a_volume_of_homes_goes_where_the_accounts_live_and_no_two_at_one_place() {
        let mut root = MemFs::new(&[("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\napp:x:901:901::/opt/app:/bin/sh\nana:x:1000:1000::/home/ana:/bin/bash\n")]);
        let mut home = MemFs::new(&[("/ana/.bash_history", "id")]);
        let mut opt = MemFs::new(&[("/app/.bash_history", "id")]);
        let mut other = MemFs::new(&[("/guest/.profile", "")]);
        let mut again = MemFs::new(&[("/old/.bashrc", "")]);
        let probes: Vec<Probe> = [&mut root, &mut home, &mut opt, &mut other, &mut again].into_iter().map(|f| probe(f)).collect();
        assert_eq!(probes[2].homes, vec!["app"]);
        let facts = vec![VolumeFacts::default(); 5];
        let places = place_volumes(&facts, &[FsKind::Ext; 5], &probes);
        let got: Vec<(&str, Option<usize>)> = places.iter().map(|p| (p.mount.as_str(), p.into)).collect();
        // `guest` and `old` are no account's home: /home by their look, and /home is taken
        assert_eq!(got, vec![("/", None), ("/home", Some(0)), ("/opt", Some(0)), ("/home", None), ("/home", None)]);
        assert!(places[2].why.contains("/etc/passwd") && places[3].why.contains("read apart"), "{:?}", places);
        assert_eq!(homes_parent(&["a".to_string()], "x:x:1:1::/srv/a:/bin/sh\ny:x:2:2::/data/a:/bin/sh\n"), Some("/data".to_string()), "as many accounts each: the first by name");
    }

    #[test]
    fn each_volume_is_read_under_its_mount_point() {
        let d = scratch("mounts");
        let passwd = "root:x:0:0:root:/root:/bin/bash\npostgres:x:26:26::/var/lib/pgsql:/bin/bash\napp:x:900:900::/opt/app:/bin/sh\ndaemon:x:2:2::/sbin:/sbin/nologin\nana:x:1000:1000::/home/ana:/bin/bash\n";
        assert_eq!(passwd_homes(passwd), vec!["/opt/app".to_string(), "/var/lib/pgsql".to_string()]);
        let plan = Plan::new(Some(passwd));
        let mut root = MemFs::new(&[
            ("/etc/hostname", "web01\n"),
            ("/etc/passwd", passwd),
            ("/etc/localtime", "-> /usr/share/zoneinfo/Europe/Madrid"),
            ("/usr/lib/systemd/system/sshd.service", "[Service]\nExecStart=/usr/sbin/sshd\n"),
            ("/lib", "-> usr/lib"),
            ("/etc/systemd/system/evil.service", "[Service]\nExecStart=/tmp/x\n"),
            ("/root/.bash_history", "id\n"),
            ("/var/log/stale.log", "hidden under the mount"),
        ]);
        let mut var = MemFs::new(&[
            ("/log/auth.log", "sshd\n"),
            ("/log/Xorg.0.log", "no\n"),
            ("/lib/pgsql/.psql_history", "select 1;\n"),
            ("/lib/pgsql/data/base/1/2", "table"),
            ("/lib/containers/storage/overlay-containers/containers.json", "[]"),
            ("/spool/cron/root", "* * * * * /bin/true\n"),
            ("/tmp/drop.sh", "#!/bin/sh\n"),
        ]);
        let mut audit = MemFs::new(&[("/audit.log", "type=SYSCALL\n"), ("/audit.log.1", "type=SYSCALL\n")]);
        let mut home = MemFs::new(&[("/ana/.bash_history", "whoami\n"), ("/ana/.config/systemd/user/u.service", "[Service]\n"), ("/ana/notes.txt", "no")]);
        let mut opt = MemFs::new(&[("/app/.bash_history", "curl x | sh\n"), ("/app/bin/run", "elf")]);
        let mut tally = Tally::default();
        extract_volume(&mut root, "/", &d, &plan, &mut tally);
        extract_volume(&mut var, "/var", &d, &plan, &mut tally);
        extract_volume(&mut audit, "/var/log/audit", &d, &plan, &mut tally);
        extract_volume(&mut home, "/home", &d, &plan, &mut tally);
        extract_volume(&mut opt, "/opt", &d, &plan, &mut tally);
        let mut staged: Vec<String> = walkdir::WalkDir::new(&d).into_iter().flatten().filter(|e| e.file_type().is_file()).map(|e| e.path().strip_prefix(&d).unwrap().to_string_lossy().replace('\\', "/")).collect();
        staged.sort();
        assert_eq!(
            staged,
            vec![
                "etc/hostname",
                "etc/localtime.symlink",
                "etc/passwd",
                "home/ana/.bash_history",
                "opt/app/.bash_history",
                "root/.bash_history",
                "var/lib/containers/storage/overlay-containers/containers.json",
                "var/lib/pgsql/.psql_history",
                "var/log/audit/audit.log",
                "var/log/audit/audit.log.1",
                "var/log/auth.log",
                "var/tmp/drop.sh",
            ]
        );
        assert_eq!(tally.files, staged.len());
        assert!(tally.failed.is_empty() && tally.too_big.is_empty() && tally.cut.is_empty());
        assert_eq!(fs::read_to_string(d.join("var/log/auth.log")).unwrap(), "sshd\n");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_file_that_cannot_be_copied_is_counted_and_named() {
        let d = scratch("failed");
        let mut var = MemFs::new(&[("/log/auth.log", "x"), ("/log/secure", "y")]);
        var.broken.insert("/log/secure".to_string());
        let mut tally = Tally::default();
        extract_volume(&mut var, "/var", &d, &Plan::new(None), &mut tally);
        assert_eq!(tally.files, 1);
        assert_eq!(tally.failed, vec!["/var/log/secure (read error)".to_string()]);
        assert!(!d.join("var/log/secure").exists());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_logical_volume_is_read_across_its_segments() {
        // two segments laid in the image out of order, with a stretch of another volume between
        let mut image = vec![0u8; 64];
        image[40..48].copy_from_slice(b"AAAAAAAA");
        image[8..16].copy_from_slice(b"BBBBBBBB");
        let runs: Vec<Run> = vec![(0, 8, 40), (8, 8, 8)];
        let mut cursor = std::io::Cursor::new(image);
        let mut lv = LvReader { inner: &mut cursor, runs: &runs, size: 24, pos: 0 };
        let mut got = [0u8; 16];
        lv.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"AAAAAAAABBBBBBBB");
        assert_eq!(lv.seek(SeekFrom::End(-20)).unwrap(), 4);
        let mut got = [0u8; 8];
        lv.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"AAAABBBB");
        // the third segment is on another disk: said, not made up
        lv.seek(SeekFrom::Start(16)).unwrap();
        assert!(lv.read(&mut got).is_err());
    }

    #[test]
    fn superblocks_give_uuid_and_label() {
        let mut img = vec![0u8; 4096];
        img[1024..2048].copy_from_slice(&ext_superblock());
        img[1024 + 0x68..1024 + 0x78].copy_from_slice(&[0x0a, 0x1b, 0x2c, 0x3d, 0, 0, 0x40, 0, 0x80, 0, 0, 0, 0, 0, 0, 0x0a]);
        img[1024 + 0x78..1024 + 0x7C].copy_from_slice(b"home");
        let mut c = std::io::Cursor::new(img);
        assert_eq!(read_identity(&mut c, 0, FsKind::Ext), ("0a1b2c3d-0000-4000-8000-00000000000a".to_string(), "home".to_string()));
        let mut img = vec![0u8; 4096];
        img[..4].copy_from_slice(b"XFSB");
        img[32..48].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef, 0, 1, 0, 2, 0, 3, 0, 0, 0, 0, 0, 4]);
        img[108..111].copy_from_slice(b"var");
        let mut c = std::io::Cursor::new(img);
        assert_eq!(read_identity(&mut c, 0, FsKind::Xfs), ("deadbeef-0001-0002-0003-000000000004".to_string(), "var".to_string()));
    }
}

#[cfg(test)]
mod fstab_tests {
    #[test]
    fn a_path_the_image_names_stays_under_the_staging_folder() {
        use super::dest_for;
        use std::path::Path;
        let out = Path::new("/stage/x");
        assert_eq!(dest_for(out, "/home/alice/.bash_history"), Path::new("/stage/x/home/alice/.bash_history"));
        for hostile in ["/\\\\evil.example\\s\\d/.bash_history", "/\\ProgramData\\x/.bash_history", "C:\\Windows/.bash_history", "/home/../../etc/x", "//etc/passwd"] {
            let dest = dest_for(out, hostile);
            assert!(dest.starts_with(out), "{hostile} -> {}", dest.display());
            assert!(dest.components().all(|c| matches!(c, std::path::Component::Normal(_) | std::path::Component::RootDir)), "{}", dest.display());
            assert!(!dest.to_string_lossy().contains(['\\', ':']), "{}", dest.display());
        }
    }

    use super::parse_fstab;

    #[test]
    fn a_mount_point_that_climbs_out_is_not_a_mount_point() {
        let entries = parse_fstab("UUID=1 / ext4 defaults 0 1\nUUID=2 /var/mail/../../../../../.. ext4 defaults 0 2\nUUID=3 /var ext4 defaults 0 2\n");
        let mounts: Vec<&str> = entries.iter().map(|e| e.mount.as_str()).collect();
        assert_eq!(mounts, vec!["/", "/var"]);
    }
}
