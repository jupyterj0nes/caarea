use chrono::Local;
use std::fs::{self, File};
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use vshadow::VssVolume;

use crate::ingest::linux_image::{GroupShare, Joined, ReadSeek};
use crate::utils::filetime_to_iso;
use crate::provenance::Provenance;

const NTFS_SIGNATURE: &[u8] = b"NTFS    ";
const BITLOCKER_SIGNATURE: &[u8] = b"-FVE-FS-";

/// Paths to essential forensic execution and registry artifacts inside Windows NTFS
const EVTX_LOGS_PATH: &[&str] = &["Windows", "System32", "winevt", "Logs"];
const REG_CONFIG_PATH: &[&str] = &["Windows", "System32", "config"];
const AMCACHE_PATH: &[&str] = &["Windows", "AppCompat", "Programs"];
const USRCLASS_PATH: &[&str] = &["AppData", "Local", "Microsoft", "Windows"];

/// GPT partition type GUID for Microsoft Basic Data (includes NTFS)
const GPT_BASIC_DATA_GUID: [u8; 16] = [
    0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44,
    0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7,
];

/// Logs a message with Caarea branding and a human-readable timestamp
fn log_message(silent: bool, message: &str) {
    if !silent {
        let timestamp = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        println!("[CAAREA {}] {}", timestamp, message);
    }
}

/// Checks if a file path is a supported forensic disk image: by its name,
/// or, for a file whose name is not an image name (no extension, as cloud
/// snapshots come, or another one), by its content.
pub fn is_supported_image(path: &Path) -> bool {
    is_supported_image_name(path) || (!is_image_file(path) && sniff_image_kind(path).is_some())
}

/// An EWF segment extension: `e01`..`e99` / `ex01`..
fn is_ewf_segment_ext(ext: &str) -> bool {
    let b = ext.as_bytes();
    (b.len() == 3 && b[0] == b'e' && b[1].is_ascii_digit() && b[2].is_ascii_alphanumeric())
        || (b.len() == 4 && b[0] == b'e' && b[1] == b'x' && b[2].is_ascii_alphanumeric() && b[3].is_ascii_alphanumeric())
}

/// An extension that names a disk image or a segment of one, whatever else is known.
fn is_image_ext(ext: &str) -> bool {
    matches!(ext, "e01" | "ex01" | "vmdk" | "vhd" | "vhdx" | "qcow2" | "qcow" | "dd" | "raw" | "img") || is_ewf_segment_ext(ext)
}

/// `001`, `002`...: the segments of a split raw image, and the rotations of a log.
fn is_numbered_ext(ext: &str) -> bool {
    ext.len() == 3 && ext.bytes().all(|b| b.is_ascii_digit())
}

/// A numbered file the Linux parsers read (`access.log.002`, `messages.001`) is a log.
fn is_numbered_log(path: &Path) -> bool {
    crate::parsers::linux::is_linux_artifact(path)
}

/// Any file named as part of a forensic image set, first segment or not. A
/// later EWF segment starts with the same magic as the first one, so these
/// names are never judged by content. A numbered file (`.002`) is a later
/// segment only when its first one (`.001`) lies beside it, and never when it
/// is a rotated log.
pub fn is_image_file(path: &Path) -> bool {
    let filename = match path.file_name() {
        Some(n) => n.to_string_lossy().to_lowercase(),
        None => return false,
    };
    let Some((_, ext)) = filename.rsplit_once('.') else { return false };
    if is_image_ext(ext) {
        return true;
    }
    is_numbered_ext(ext) && !is_numbered_log(path) && (ext == "001" || path.with_extension("001").is_file())
}

/// [`is_image_file`] for a name inside an archive, where nothing lies beside it
/// to look at: any image name, any numbered segment that is not a log. What an
/// archive is unpacked by, so an image inside it comes out with all its parts.
pub fn is_image_entry_name(name: &str) -> bool {
    let lower = name.replace('\\', "/").to_lowercase();
    let file = lower.rsplit('/').next().unwrap_or(&lower);
    let Some((_, ext)) = file.rsplit_once('.') else { return false };
    is_image_ext(ext) || (is_numbered_ext(ext) && !is_numbered_log(Path::new(&format!("/{}", lower))))
}

/// The first segment of an image set, by its name alone.
/// Whether a name read from a file system inside the evidence can be joined to the staging
/// folder and stay in it. An NTFS index holds whatever UTF-16 was written to it: a name
/// with a separator, a drive or `..` in it (`..\..\x`, `/home/u/.zshenv`) would be written
/// wherever it says, with the content the image chose.
pub(crate) fn name_stays_inside(name: &str) -> bool {
    !(name.is_empty() || name == "." || name == ".." || name.contains(['/', '\\', ':', '\0']))
}

fn is_supported_image_name(path: &Path) -> bool {
    let filename = match path.file_name() {
        Some(n) => n.to_string_lossy().to_lowercase(),
        None => return false,
    };

    // Keep primary .E01 / .Ex01 descriptor and skip split segments (.E02, .E03, etc.)
    if filename.ends_with(".e01") || filename.ends_with(".ex01") {
        return true;
    }

    if filename.ends_with(".dd") || filename.ends_with(".raw") || filename.ends_with(".img") {
        return true;
    }
    // the first segment of a split raw image, unless it is a rotated log (`access.log.001`)
    if filename.ends_with(".001") {
        return !is_numbered_log(path);
    }

    // VMware: only base descriptors. Skip flat extents (name-flat.vmdk), split extents
    // (name-s001.vmdk), change tracking (name-ctk.vmdk) and snapshots (name-000001.vmdk).
    if let Some(stem) = filename.strip_suffix(".vmdk") {
        let is_flat = stem.ends_with("-flat");
        let is_ctk = stem.ends_with("-ctk");
        let is_split = stem.len() > 5 && stem[stem.len() - 5..].starts_with("-s") && stem[stem.len() - 3..].chars().all(|c| c.is_ascii_digit());
        let is_snapshot = stem.len() > 7 && stem.as_bytes()[stem.len() - 7] == b'-' && stem[stem.len() - 6..].chars().all(|c| c.is_ascii_digit());
        return !(is_flat || is_ctk || is_split || is_snapshot);
    }

    // QEMU disks: one file each (an overlay reads its backing file by itself)
    filename.ends_with(".vhd") || filename.ends_with(".vhdx") || filename.ends_with(".qcow2") || filename.ends_with(".qcow")
}

/// What a disk image is, as far as the readers go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageKind {
    /// EnCase / Expert Witness (`.E01`, `.Ex01`)
    Ewf,
    /// VMware virtual disk (descriptor or monolithic sparse extent)
    Vmdk,
    /// A virtual disk opened by [`super::vhd::open_virtual_disk`]: Microsoft VHD
    /// (fixed, dynamic, differencing) or VHDX, or QEMU QCOW2
    Vhd,
    /// A plain byte-for-byte copy of a disk or a volume
    Raw,
}

/// Smallest file the content check considers: no disk or volume is smaller.
pub const SNIFF_MIN_SIZE: u64 = 64 * 1024;

/// The kind of disk image the first 4 KiB and the last 512 bytes of a file
/// show, whatever the file is called. `None` when nothing says disk image.
///
/// Container formats by their magic: EWF (`EVF`), VHDX (`vhdxfile`), VHD
/// (`conectix` at the start for dynamic disks, at the end for fixed ones, as
/// Azure and Hyper-V export them), QCOW2 (`QFI\xfb`), VMDK sparse (`KDMV`). A raw copy by what a
/// disk or a volume starts with: a GPT header, an MBR with a valid partition
/// entry, an NTFS boot sector, an ext2/3/4 superblock (its magic is two bytes,
/// so the fields around it must hold too), an XFS superblock or an LVM label.
pub fn image_kind_from_bytes(head: &[u8], tail: &[u8]) -> Option<ImageKind> {
    if head.len() < 4096 {
        return None;
    }
    if head.starts_with(b"EVF\x09\x0d\x0a\xff\x00") || head.starts_with(b"EVF2\x0d\x0a\x81\x00") {
        return Some(ImageKind::Ewf);
    }
    if head.starts_with(b"vhdxfile") || head.starts_with(b"conectix") || tail.starts_with(b"conectix") {
        return Some(ImageKind::Vhd);
    }
    if head.starts_with(super::qcow2::QCOW_MAGIC) {
        return Some(ImageKind::Vhd);
    }
    if head.starts_with(b"KDMV") {
        return Some(ImageKind::Vmdk);
    }
    let boot_signature = head[510] == 0x55 && head[511] == 0xAA;
    if boot_signature && &head[512..520] == b"EFI PART" {
        return Some(ImageKind::Raw);
    }
    if boot_signature {
        let valid_entry = (0..4).any(|i| {
            let e = &head[446 + 16 * i..446 + 16 * (i + 1)];
            let start = u32::from_le_bytes([e[8], e[9], e[10], e[11]]);
            let sectors = u32::from_le_bytes([e[12], e[13], e[14], e[15]]);
            (e[0] == 0x00 || e[0] == 0x80) && e[4] != 0 && start != 0 && sectors != 0
        });
        if valid_entry {
            return Some(ImageKind::Raw);
        }
    }
    if &head[3..11] == NTFS_SIGNATURE {
        return Some(ImageKind::Raw);
    }
    if super::linux_image::ext_superblock_ok(&head[1024..2048]) {
        return Some(ImageKind::Raw);
    }
    if head.starts_with(b"XFSB") || &head[512..520] == b"LABELONE" {
        return Some(ImageKind::Raw);
    }
    None
}

/// [`image_kind_from_bytes`] on a file. Files under [`SNIFF_MIN_SIZE`] and
/// files that cannot be read are not disk images.
pub fn sniff_image_kind(path: &Path) -> Option<ImageKind> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() < SNIFF_MIN_SIZE {
        return None;
    }
    let mut f = File::open(path).ok()?;
    let mut head = vec![0u8; 4096];
    f.read_exact(&mut head).ok()?;
    let mut tail = vec![0u8; 512];
    f.seek(SeekFrom::End(-512)).ok()?;
    f.read_exact(&mut tail).ok()?;
    image_kind_from_bytes(&head, &tail)
}

/// The reader to open an image with: its content when the content names a
/// container format, else its name, else a raw copy. A `.vhd` that is a plain
/// raw disk opens as raw; a fixed VHD named `.dd`, or with no extension at
/// all, opens as a VHD.
pub fn image_kind(path: &Path) -> ImageKind {
    let sniffed = sniff_image_kind(path);
    if let Some(k @ (ImageKind::Ewf | ImageKind::Vhd | ImageKind::Vmdk)) = sniffed {
        return k;
    }
    if sniffed == Some(ImageKind::Raw) {
        return ImageKind::Raw;
    }
    let lower = path.to_string_lossy().to_lowercase();
    if lower.ends_with(".e01") || lower.ends_with(".ex01") {
        ImageKind::Ewf
    } else if lower.ends_with(".vmdk") {
        ImageKind::Vmdk
    } else if lower.ends_with(".vhd") || lower.ends_with(".vhdx") || lower.ends_with(".qcow2") || lower.ends_with(".qcow") {
        ImageKind::Vhd
    } else {
        ImageKind::Raw
    }
}

/// Wrapper that adds a byte offset to all Read/Seek operations, enabling partition-level I/O
struct OffsetReader<'a, R: Read + Seek> {
    inner: &'a mut R,
    offset: u64,
}

impl<'a, R: Read + Seek> OffsetReader<'a, R> {
    fn new(inner: &'a mut R, offset: u64) -> Self {
        Self { inner, offset }
    }
}

impl<'a, R: Read + Seek> Read for OffsetReader<'a, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }
}

impl<'a, R: Read + Seek> Seek for OffsetReader<'a, R> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        match pos {
            SeekFrom::Start(p) => {
                let actual = self.inner.seek(SeekFrom::Start(self.offset + p))?;
                Ok(actual.saturating_sub(self.offset))
            }
            SeekFrom::Current(p) => {
                let actual = self.inner.seek(SeekFrom::Current(p))?;
                Ok(actual.saturating_sub(self.offset))
            }
            SeekFrom::End(p) => {
                let actual = self.inner.seek(SeekFrom::End(p))?;
                Ok(actual.saturating_sub(self.offset))
            }
        }
    }
}

/// Verifies whether the first bytes at a partition offset match the NTFS boot sector signature
fn verify_ntfs_signature<R: Read + Seek>(reader: &mut R, offset: u64) -> bool {
    if reader.seek(SeekFrom::Start(offset + 3)).is_err() {
        return false;
    }
    let mut sig = [0u8; 8];
    if reader.read_exact(&mut sig).is_err() {
        return false;
    }
    sig == NTFS_SIGNATURE
}

/// Verifies whether a partition is BitLocker encrypted
fn verify_bitlocker_signature<R: Read + Seek>(reader: &mut R, offset: u64) -> bool {
    if reader.seek(SeekFrom::Start(offset + 3)).is_err() {
        return false;
    }
    let mut sig = [0u8; 8];
    if reader.read_exact(&mut sig).is_err() {
        return false;
    }
    sig == BITLOCKER_SIGNATURE
}

/// The sizes a disk counts its sectors in: 512 bytes, or 4096 on a 4Kn disk. An image does
/// not say which, so 512 is tried first and 4096 when nothing is found with it.
pub(crate) const SECTOR_SIZES: [u64; 2] = [512, 4096];

/// The partition table of a GPT disk: where its entries lie, in bytes, and the size of the
/// sectors the disk counts in.
pub(crate) struct Gpt {
    /// Bytes in a sector: what every LBA of the table is multiplied by.
    pub sector: u64,
    entries_at: u64,
    count: u32,
    entry_size: usize,
}

impl Gpt {
    /// The entries in use, each with its number in the table (from 1).
    pub(crate) fn entries<R: Read + Seek>(&self, reader: &mut R) -> Vec<(u32, Vec<u8>)> {
        let mut out = Vec::new();
        for i in 0..self.count {
            let mut entry = vec![0u8; self.entry_size];
            if reader.seek(SeekFrom::Start(self.entries_at + i as u64 * self.entry_size as u64)).is_err() || reader.read_exact(&mut entry).is_err() {
                continue;
            }
            if entry[0..16] != [0u8; 16] {
                out.push((i + 1, entry));
            }
        }
        out
    }

    /// Where the partition of an entry starts, in bytes.
    pub(crate) fn first_byte(&self, entry: &[u8]) -> u64 {
        u64::from_le_bytes(entry[32..40].try_into().unwrap_or([0; 8])).saturating_mul(self.sector)
    }
}

/// Reads the GPT header of a disk. It is the second sector, so it lies at byte 512, or at
/// byte 4096 on a 4Kn disk, and says itself that it is sector 1.
pub(crate) fn read_gpt<R: Read + Seek>(reader: &mut R) -> Option<Gpt> {
    for sector in SECTOR_SIZES {
        let mut hdr = [0u8; 92];
        if reader.seek(SeekFrom::Start(sector)).is_err() || reader.read_exact(&mut hdr).is_err() || &hdr[0..8] != b"EFI PART" {
            continue;
        }
        let entry_lba = u64::from_le_bytes(hdr[72..80].try_into().unwrap_or([0; 8]));
        let count = u32::from_le_bytes(hdr[80..84].try_into().unwrap_or([0; 4])).min(128);
        let entry_size = u32::from_le_bytes(hdr[84..88].try_into().unwrap_or([0; 4])) as usize;
        if !(128..=4096).contains(&entry_size) {
            continue;
        }
        return Some(Gpt { sector, entries_at: entry_lba.saturating_mul(sector), count, entry_size });
    }
    None
}

/// Locates NTFS partitions by parsing MBR, GPT, and checking common volume offsets
pub(crate) fn find_ntfs_partitions<R: Read + Seek>(reader: &mut R, image_size: u64) -> Result<Vec<u64>, String> {
    let mut partitions = Vec::new();

    if reader.seek(SeekFrom::Start(0)).is_err() {
        return Ok(partitions);
    }

    let mut mbr_buf = [0u8; 512];
    if reader.read_exact(&mut mbr_buf).is_ok() && mbr_buf[510] == 0x55 && mbr_buf[511] == 0xAA {
        let part0_type = mbr_buf[446 + 4];

        if part0_type == 0xEE {
            // GPT disk: every basic data partition that starts with an NTFS boot sector
            if let Some(gpt) = read_gpt(reader) {
                for (_, entry) in gpt.entries(reader) {
                    if entry[0..16] == GPT_BASIC_DATA_GUID {
                        let part_offset = gpt.first_byte(&entry);
                        if part_offset < image_size && verify_ntfs_signature(reader, part_offset) {
                            partitions.push(part_offset);
                        }
                    }
                }
            }
        } else {
            // Standard MBR disk
            let mut cursor = std::io::Cursor::new(&mbr_buf[..]);
            if let Ok(mbr) = mbrman::MBR::read_from(&mut cursor, 512) {
                for (_, part) in mbr.iter() {
                    if !part.is_used() {
                        continue;
                    }
                    // sectors of 512 bytes, or of 4096 on a 4Kn disk: the boot sector says which
                    for sector in SECTOR_SIZES {
                        let part_offset = part.starting_lba as u64 * sector;
                        if part_offset < image_size && verify_ntfs_signature(reader, part_offset) {
                            partitions.push(part_offset);
                            break;
                        }
                    }
                }
            }
        }
    }

    // Common fallback offsets (raw volume, 1MB alignment, 2048 sectors)
    if partitions.is_empty() {
        for &offset in &[0u64, 1024 * 1024, 2048 * 512, 63 * 512] {
            if offset < image_size && verify_ntfs_signature(reader, offset)
                && !partitions.contains(&offset) {
                    partitions.push(offset);
                }
        }
    }

    Ok(partitions)
}

/// What staging one NTFS volume gave: the files copied, and what could not be.
#[derive(Debug, Default)]
struct Staged {
    count: usize,
    /// Files that could not be copied whole; nothing of them is staged.
    failed: Vec<String>,
    /// Registry hives among them, each with its reason.
    hives_failed: Vec<String>,
    /// What else to say of the volume.
    notes: Vec<String>,
}

impl Staged {
    /// Lines for the console, each after `lead`.
    fn lines(&self, lead: &str) -> Vec<String> {
        let mut out = Vec::new();
        for hive in &self.hives_failed {
            out.push(format!("{lead}⚠️ registry hive {hive}: it is left out"));
        }
        if !self.failed.is_empty() {
            out.push(format!("{lead}⚠️ {} file(s) could not be copied whole and are left out: {}", self.failed.len(), super::first_few(&self.failed)));
        }
        for note in &self.notes {
            out.push(format!("{lead}{note}"));
        }
        out
    }
}

/// Copies one file out, counted when whole, named when not. `shown` is how it is said.
fn dump_one<R: Read + Seek>(ntfs: &ntfs::Ntfs, f_ref: ntfs::NtfsFileReference, reader: &mut R, out_path: &Path, shown: &str, hive: bool, st: &mut Staged) {
    let done = f_ref.to_file(ntfs, reader).map_err(|e| e.to_string()).and_then(|file| dump_ntfs_file_data(&file, reader, out_path).map_err(|e| e.to_string()));
    match done {
        Ok(()) => st.count += 1,
        Err(e) if hive => st.hives_failed.push(format!("{} ({})", shown, e)),
        Err(e) => st.failed.push(format!("{} ({})", shown, e)),
    }
}

/// Extracts execution artifacts (EVTX, Registry, Amcache, Users) from an NTFS partition of a disk
fn extract_artifacts_from_ntfs<R: Read + Seek>(
    reader: &mut R,
    partition_offset: u64,
    output_dir: &Path,
    part_idx: usize,
) -> Result<Staged, String> {
    let mut part_reader = OffsetReader::new(reader, partition_offset);
    let part_dir = output_dir.join(format!("partition_{}", part_idx));
    extract_artifacts_from_volume(&mut part_reader, &part_dir)
}

fn is_lnk_name(n: &str) -> bool {
    n.to_ascii_lowercase().ends_with(".lnk")
}

fn is_wer_report_name(n: &str) -> bool {
    n.eq_ignore_ascii_case("report.wer")
}

/// Folders of the volume copied with a name filter: where on the volume, where under the
/// staged partition, which names.
type TreeSpec = (&'static [&'static str], &'static str, fn(&str) -> bool);

const VOLUME_TREES: [TreeSpec; 12] = [
    (&["Windows", "AppCompat", "Programs"], "AppCompat/Programs", |n| n.eq_ignore_ascii_case("RecentFileCache.bcf")),
    (&["Windows", "System32", "wbem", "Repository"], "wbem/Repository", |n| n.eq_ignore_ascii_case("OBJECTS.DATA")),
    (&["System Volume Information"], "System Volume Information", |n| {
        let l = n.to_ascii_lowercase();
        l == "syscache.hve" || l.starts_with("syscache.hve.log")
    }),
    (&["Windows", "System32", "Tasks"], "Tasks", |_n| true),
    (&["ProgramData", "Microsoft", "Windows", "WER", "ReportArchive"], "WER/ReportArchive", is_wer_report_name),
    (&["ProgramData", "Microsoft", "Windows", "WER", "ReportQueue"], "WER/ReportQueue", is_wer_report_name),
    (&["ProgramData", "Microsoft", "Windows Defender", "Support"], "Defender/Support", |n| {
        let l = n.to_ascii_lowercase();
        (l.starts_with("mplog-") || l.starts_with("mpdetection-")) && l.ends_with(".log")
    }),
    (&["Windows", "appcompat", "pca"], "appcompat/pca", |n| n.to_ascii_lowercase().ends_with(".txt")),
    (&["Windows", "System32", "sru"], "sru", |n| n.eq_ignore_ascii_case("SRUDB.dat")),
    // shortcuts every user starts at logon
    (&["ProgramData", "Microsoft", "Windows", "Start Menu", "Programs", "StartUp"], "ProgramData/StartUp", is_lnk_name),
    // the .NET usage logs of what ran as SYSTEM
    (&["Windows", "System32", "config", "systemprofile", "AppData", "Local", "Microsoft", "CLR_v4.0", "UsageLogs"], "systemprofile/AppData/Local/Microsoft/CLR_v4.0/UsageLogs", is_log_name),
    (&["Windows", "SysWOW64", "config", "systemprofile", "AppData", "Local", "Microsoft", "CLR_v4.0_32", "UsageLogs"], "systemprofile/AppData/Local/Microsoft/CLR_v4.0_32/UsageLogs", is_log_name),
];

fn is_log_name(n: &str) -> bool {
    n.to_ascii_lowercase().ends_with(".log")
}

fn is_transcript_name(n: &str) -> bool {
    crate::parsers::windows::transcript::is_transcript(n)
}

/// Folders of every profile copied with a name filter: where under the profile, the folder
/// under `Users/<user>/` of the staged partition, which names, how deep.
type UserSpec = (&'static [&'static str], &'static str, fn(&str) -> bool, usize);

const USER_TREES: [UserSpec; 13] = [
    // PowerShell console history
    (&["AppData", "Roaming", "Microsoft", "Windows", "PowerShell", "PSReadLine"], "PSReadLine", |n| n.to_ascii_lowercase().ends_with("_history.txt"), 2),
    // Recent items: shortcuts and Jump Lists
    (
        &["AppData", "Roaming", "Microsoft", "Windows", "Recent"],
        "Recent",
        |n| {
            let l = n.to_ascii_lowercase();
            l.ends_with(".lnk") || l.ends_with(".automaticdestinations-ms") || l.ends_with(".customdestinations-ms")
        },
        2,
    ),
    // Windows Timeline (database plus its write-ahead log)
    (
        &["AppData", "Local", "ConnectedDevicesPlatform"],
        "ConnectedDevicesPlatform",
        |n| {
            let l = n.to_ascii_lowercase();
            l == "activitiescache.db" || l == "activitiescache.db-wal"
        },
        2,
    ),
    // the user's own crash reports, beside the machine's under ProgramData
    (&["AppData", "Local", "Microsoft", "Windows", "WER", "ReportArchive"], "WER/ReportArchive", is_wer_report_name, 2),
    (&["AppData", "Local", "Microsoft", "Windows", "WER", "ReportQueue"], "WER/ReportQueue", is_wer_report_name, 2),
    // shortcuts outside Recent: what starts at logon, the desktop, what Office opened
    (&["AppData", "Roaming", "Microsoft", "Windows", "Start Menu", "Programs", "Startup"], "Startup", is_lnk_name, 2),
    (&["Desktop"], "Desktop", is_lnk_name, 1),
    (&["AppData", "Roaming", "Microsoft", "Office", "Recent"], "Office/Recent", is_lnk_name, 1),
    // a desktop moved to OneDrive is still a desktop
    (&["OneDrive", "Desktop"], "OneDrive/Desktop", is_lnk_name, 1),
    // the .NET usage logs: one file per program that loaded the runtime under this user
    (&["AppData", "Local", "Microsoft", "CLR_v4.0", "UsageLogs"], "AppData/Local/Microsoft/CLR_v4.0/UsageLogs", is_log_name, 1),
    (&["AppData", "Local", "Microsoft", "CLR_v4.0_32", "UsageLogs"], "AppData/Local/Microsoft/CLR_v4.0_32/UsageLogs", is_log_name, 1),
    (&["AppData", "Local", "Microsoft", "CLR_v2.0", "UsageLogs"], "AppData/Local/Microsoft/CLR_v2.0/UsageLogs", is_log_name, 1),
    // PowerShell transcripts, where Start-Transcript writes them by default
    (&["Documents"], "Documents", is_transcript_name, 2),
];

/// Extracts execution artifacts (EVTX, Registry, Amcache, Users) from a volume-relative NTFS
/// reader: a partition of the live disk, or a Volume Shadow Copy view of it.
fn extract_artifacts_from_volume<R: Read + Seek>(volume: &mut R, part_dir: &Path) -> Result<Staged, String> {
    let mut ntfs = ntfs::Ntfs::new(volume).map_err(|e| format!("Cannot parse NTFS: {}", e))?;
    ntfs.read_upcase_table(volume).map_err(|e| format!("Cannot read upcase table: {}", e))?;

    let root_dir = ntfs.root_directory(volume).map_err(|e| format!("Cannot read root directory: {}", e))?;

    fs::create_dir_all(part_dir).map_err(|e| e.to_string())?;

    let mut st = Staged::default();
    let st = &mut st;

    // 1. Extract Windows EVTX logs (Windows\System32\winevt\Logs)
    if let Ok(evtx_dir) = navigate_to_path(&ntfs, &root_dir, volume, EVTX_LOGS_PATH) {
        dump_files_matching(&ntfs, &evtx_dir, volume, &part_dir.join("Logs"), "Logs", ".evtx", false, st);
    }

    // 2. Extract System Registry hives (Windows\System32\config: SYSTEM, SOFTWARE, SAM, SECURITY, and .LOG1/.LOG2)
    if let Ok(config_dir) = navigate_to_path(&ntfs, &root_dir, volume, REG_CONFIG_PATH) {
        dump_registry_config_files(&ntfs, &config_dir, volume, &part_dir.join("config"), st);
    }

    // 3. Extract Amcache.hve and its transaction logs (Windows\AppCompat\Programs\Amcache.hve[.LOG1/.LOG2])
    if let Ok(amcache_dir) = navigate_to_path(&ntfs, &root_dir, volume, AMCACHE_PATH) {
        for suffix in [".hve", ".hve.log1", ".hve.log2"] {
            dump_files_matching(&ntfs, &amcache_dir, volume, &part_dir.join("AppCompat"), "AppCompat", suffix, true, st);
        }
    }

    // 4. Extract User hives (Users\<username>\NTUSER.DAT and UsrClass.dat)
    let users_dir = navigate_to_path(&ntfs, &root_dir, volume, &["Users"]).ok();
    if let Some(users_dir) = &users_dir {
        dump_user_hives(&ntfs, users_dir, volume, &part_dir.join("Users"), st);
    }

    // 5. Extract Prefetch files (Windows\Prefetch\*.pf)
    if let Ok(pf_dir) = navigate_to_path(&ntfs, &root_dir, volume, &["Windows", "Prefetch"]) {
        dump_files_matching(&ntfs, &pf_dir, volume, &part_dir.join("Prefetch"), "Prefetch", ".pf", false, st);
    }

    // 6. Scheduled task definitions (Windows\System32\Tasks\**), Windows Error Reporting
    //    (ProgramData\Microsoft\Windows\WER\Report{Archive,Queue}\**\Report.wer), Defender
    //    support logs (MPLog-*.log, MPDetection-*.log), PCA logs (Windows\appcompat\pca) and
    //    the shortcuts of the common Startup folder
    for (path, dest, pred) in VOLUME_TREES {
        if let Ok(dir) = navigate_to_path(&ntfs, &root_dir, volume, path) {
            dump_tree_matching(&ntfs, &dir, volume, &part_dir.join(dest), dest, pred, 6, st);
        }
    }

    // 7. What every profile keeps: PowerShell history, Recent items and Jump Lists, the
    //    Windows Timeline, the user's crash reports, and the shortcuts of the Startup folder,
    //    the desktop and Office's recent list
    if let Some(users_dir) = &users_dir {
        for (sub_path, label, pred, depth) in USER_TREES {
            dump_user_files(&ntfs, users_dir, volume, &part_dir.join("Users"), sub_path, label, pred, depth, st);
        }
    }

    // 8. $MFT and the change journal $UsnJrnl:$J (its leading sparse hole is dropped)
    let ntfs_dir = part_dir.join("ntfs");
    match navigate_to_path(&ntfs, &root_dir, volume, &["$MFT"]) {
        Ok(mft_file) => {
            let _ = fs::create_dir_all(&ntfs_dir);
            match dump_ntfs_stream(&mft_file, volume, "", &ntfs_dir.join("$MFT"), false) {
                Ok(()) => st.count += 1,
                Err(e) => st.failed.push(format!("$MFT ({})", e)),
            }
        }
        Err(e) => st.failed.push(format!("$MFT ({})", e)),
    }
    match navigate_to_path(&ntfs, &root_dir, volume, &["$Extend", "$UsnJrnl"]) {
        Ok(usn_file) => {
            let _ = fs::create_dir_all(&ntfs_dir);
            match dump_ntfs_stream(&usn_file, volume, "$J", &ntfs_dir.join("$UsnJrnl%3A$J"), true) {
                Ok(()) => st.count += 1,
                Err(e) if e.kind() == io::ErrorKind::NotFound => st.notes.push("no change journal: $UsnJrnl has no $J stream on this volume".to_string()),
                Err(e) => st.failed.push(format!("$UsnJrnl:$J ({})", e)),
            }
        }
        Err(_) => st.notes.push("no change journal ($Extend\\$UsnJrnl) on this volume".to_string()),
    }

    Ok(std::mem::take(st))
}

/// Dumps one `$DATA` stream (`""` for the unnamed one). With `trim_leading_zeros` the
/// all-zero 64 KB blocks before the first data are not written, which turns the sparse
/// change journal into a compact file. A stream that cannot be read to its end leaves
/// no file behind.
fn dump_ntfs_stream<R: Read + Seek>(
    file: &ntfs::NtfsFile,
    reader: &mut R,
    stream: &str,
    out_path: &Path,
    trim_leading_zeros: bool,
) -> Result<(), io::Error> {
    let data_item = match file.data(reader, stream) {
        Some(Ok(d)) => d,
        _ => return Err(io::Error::new(io::ErrorKind::NotFound, "No data attribute")),
    };
    let data_attr = data_item.to_attribute().map_err(|e| io::Error::other(e.to_string()))?;
    let data_val = data_attr.value(reader).map_err(|e| io::Error::other(e.to_string()))?;
    let mtime = file.info().ok().and_then(|i| filetime_to_systemtime(i.modification_time().nt_timestamp()));
    let mut attached = data_val.attach(reader);
    let mut out_file = File::create(out_path)?;
    let written = (|| -> io::Result<()> {
        let mut buf = vec![0u8; 65536];
        let mut seen_data = !trim_leading_zeros;
        loop {
            let mut filled = 0usize;
            while filled < buf.len() {
                match attached.read(&mut buf[filled..]) {
                    Ok(0) => break,
                    Ok(n) => filled += n,
                    Err(e) => return Err(e),
                }
            }
            if filled == 0 {
                break;
            }
            if !seen_data {
                if buf[..filled].iter().all(|&b| b == 0) {
                    continue;
                }
                seen_data = true;
            }
            out_file.write_all(&buf[..filled])?;
            if filled < buf.len() {
                break;
            }
        }
        Ok(())
    })();
    if let Err(e) = written {
        drop(out_file);
        let _ = fs::remove_file(out_path);
        return Err(e);
    }
    if let Some(t) = mtime {
        let _ = out_file.set_modified(t);
    }
    Ok(())
}

/// Dumps every file under `dir` (recursively, `depth` levels) whose name satisfies `pred`,
/// keeping the relative directory layout under `dest`. `shown` is `dest` as it is said.
#[allow(clippy::too_many_arguments)]
fn dump_tree_matching<R: Read + Seek>(
    ntfs: &ntfs::Ntfs,
    dir: &ntfs::NtfsFile,
    reader: &mut R,
    dest: &Path,
    shown: &str,
    pred: fn(&str) -> bool,
    depth: usize,
    st: &mut Staged,
) {
    let Ok(index) = dir.directory_index(reader) else { return };
    let mut files = Vec::new();
    let mut subdirs = Vec::new();
    let mut entries = index.entries();
    while let Some(Ok(entry)) = entries.next(reader) {
        if let Some(Ok(key)) = entry.key() {
            let name = key.name().to_string_lossy().to_string();
            if !name_stays_inside(&name) {
                continue;
            }
            if name == "." || name == ".." || name.starts_with('$') {
                continue;
            }
            if key.is_directory() {
                subdirs.push((name, entry.file_reference()));
            } else if pred(&name) {
                files.push((name, entry.file_reference()));
            }
        }
    }
    if !files.is_empty() {
        let _ = fs::create_dir_all(dest);
        for (name, f_ref) in files {
            dump_one(ntfs, f_ref, reader, &dest.join(&name), &format!("{}/{}", shown, name), false, st);
        }
    }
    if depth > 0 {
        for (name, d_ref) in subdirs {
            if let Ok(sub) = d_ref.to_file(ntfs, reader) {
                dump_tree_matching(ntfs, &sub, reader, &dest.join(&name), &format!("{}/{}", shown, name), pred, depth - 1, st);
            }
        }
    }
}

/// For every profile under `users_dir`, dumps the files of `sub_path` that satisfy `pred`
/// into `dest/<user>/<label>/`.
#[allow(clippy::too_many_arguments)]
fn dump_user_files<R: Read + Seek>(
    ntfs: &ntfs::Ntfs,
    users_dir: &ntfs::NtfsFile,
    reader: &mut R,
    dest: &Path,
    sub_path: &[&str],
    label: &str,
    pred: fn(&str) -> bool,
    depth: usize,
    st: &mut Staged,
) {
    let Ok(index) = users_dir.directory_index(reader) else { return };
    let mut user_dirs = Vec::new();
    let mut entries = index.entries();
    while let Some(Ok(entry)) = entries.next(reader) {
        if let Some(Ok(key)) = entry.key() {
            let name = key.name().to_string_lossy().to_string();
            if !name_stays_inside(&name) {
                continue;
            }
            if name != "." && name != ".." && !name.starts_with('$') && key.is_directory() {
                user_dirs.push((name, entry.file_reference()));
            }
        }
    }
    for (username, u_ref) in user_dirs {
        if let Ok(user_dir) = u_ref.to_file(ntfs, reader) {
            if let Ok(target) = navigate_to_path(ntfs, &user_dir, reader, sub_path) {
                dump_tree_matching(ntfs, &target, reader, &dest.join(&username).join(label), &format!("Users/{}/{}", username, label), pred, depth, st);
            }
        }
    }
}

/// Navigates through NTFS directories matching a path component array (case-insensitive)
fn navigate_to_path<'a, R: Read + Seek>(
    ntfs: &'a ntfs::Ntfs,
    root: &'a ntfs::NtfsFile<'a>,
    reader: &mut R,
    path_components: &[&str],
) -> Result<ntfs::NtfsFile<'a>, String> {
    let mut current_dir = root.clone();

    for &component in path_components {
        let index = current_dir.directory_index(reader).map_err(|e| e.to_string())?;
        let mut found_ref = None;

        let mut entries = index.entries();
        while let Some(entry_res) = entries.next(reader) {
            let entry = entry_res.map_err(|e| e.to_string())?;
            if let Some(Ok(key)) = entry.key() {
                if key.name().to_string_lossy().eq_ignore_ascii_case(component) {
                    found_ref = Some(entry.file_reference());
                    break;
                }
            }
        }

        match found_ref {
            Some(f_ref) => {
                current_dir = f_ref.to_file(ntfs, reader).map_err(|e| e.to_string())?;
            }
            None => return Err(format!("Directory not found: {}", component)),
        }
    }

    Ok(current_dir)
}

/// Dumps files matching an extension from an NTFS directory to disk
#[allow(clippy::too_many_arguments)]
fn dump_files_matching<R: Read + Seek>(
    ntfs: &ntfs::Ntfs,
    dir: &ntfs::NtfsFile,
    reader: &mut R,
    dest: &Path,
    shown: &str,
    ext_suffix: &str,
    hive: bool,
    st: &mut Staged,
) {
    let _ = fs::create_dir_all(dest);
    let Ok(index) = dir.directory_index(reader) else {
        st.failed.push(format!("{} (its folder cannot be listed)", shown));
        return;
    };
    let mut entries = index.entries();
    while let Some(Ok(entry)) = entries.next(reader) {
        if let Some(Ok(key)) = entry.key() {
            let name = key.name().to_string_lossy().to_string();
            if !name_stays_inside(&name) {
                continue;
            }
            if !key.is_directory() && name.to_lowercase().ends_with(ext_suffix) {
                dump_one(ntfs, entry.file_reference(), reader, &dest.join(&name), &format!("{}/{}", shown, name), hive, st);
            }
        }
    }
}

/// Dumps SYSTEM, SOFTWARE, SAM, SECURITY, and associated transaction logs from Windows\System32\config
fn dump_registry_config_files<R: Read + Seek>(ntfs: &ntfs::Ntfs, dir: &ntfs::NtfsFile, reader: &mut R, dest: &Path, st: &mut Staged) {
    let _ = fs::create_dir_all(dest);
    let Ok(index) = dir.directory_index(reader) else {
        st.hives_failed.push("config (Windows\\System32\\config cannot be listed)".to_string());
        return;
    };

    let target_stems = ["SYSTEM", "SOFTWARE", "SAM", "SECURITY", "DEFAULT"];

    let mut entries = index.entries();
    while let Some(Ok(entry)) = entries.next(reader) {
        if let Some(Ok(key)) = entry.key() {
            let name = key.name().to_string_lossy().to_string();
            if !name_stays_inside(&name) {
                continue;
            }
            let upper = name.to_uppercase();

            let matches = target_stems.iter().any(|&stem| {
                upper == stem
                    || upper == format!("{}.LOG", stem)
                    || upper == format!("{}.LOG1", stem)
                    || upper == format!("{}.LOG2", stem)
            });

            if matches && !key.is_directory() {
                dump_one(ntfs, entry.file_reference(), reader, &dest.join(&name), &format!("config/{}", name), true, st);
            }
        }
    }
}

/// Dumps NTUSER.DAT and UsrClass.dat across user profiles in Users directory
fn dump_user_hives<R: Read + Seek>(ntfs: &ntfs::Ntfs, users_dir: &ntfs::NtfsFile, reader: &mut R, dest: &Path, st: &mut Staged) {
    let _ = fs::create_dir_all(dest);
    let Ok(index) = users_dir.directory_index(reader) else {
        st.hives_failed.push("Users (the folder cannot be listed)".to_string());
        return;
    };

    let mut user_dirs = Vec::new();
    let mut entries = index.entries();
    while let Some(Ok(entry)) = entries.next(reader) {
        if let Some(Ok(key)) = entry.key() {
            let name = key.name().to_string_lossy().to_string();
            if !name_stays_inside(&name) {
                continue;
            }
            if name != "." && name != ".." && !name.starts_with('$') && key.is_directory() {
                user_dirs.push((name, entry.file_reference()));
            }
        }
    }

    for (username, u_ref) in user_dirs {
        if let Ok(user_dir) = u_ref.to_file(ntfs, reader) {
            // NTUSER.DAT (+ .LOG1 / .LOG2) in the profile root
            dump_named_hives(ntfs, &user_dir, reader, dest, &username, "NTUSER.DAT", st);

            // UsrClass.dat (+ .LOG1 / .LOG2) in AppData\Local\Microsoft\Windows
            if let Ok(classes_dir) = navigate_to_path(ntfs, &user_dir, reader, USRCLASS_PATH) {
                dump_named_hives(ntfs, &classes_dir, reader, dest, &username, "USRCLASS.DAT", st);
            }
        }
    }
}

/// Dumps every file in `dir` whose upper-cased name starts with `prefix` (hive + transaction logs)
/// as `<username>_<original name>` into `dest`.
fn dump_named_hives<R: Read + Seek>(ntfs: &ntfs::Ntfs, dir: &ntfs::NtfsFile, reader: &mut R, dest: &Path, username: &str, prefix: &str, st: &mut Staged) {
    let index = match dir.directory_index(reader) {
        Ok(i) => i,
        Err(_) => return,
    };
    let mut entries = index.entries();
    while let Some(Ok(entry)) = entries.next(reader) {
        if let Some(Ok(key)) = entry.key() {
            let fname = key.name().to_string_lossy().to_string();
            if !name_stays_inside(&fname) {
                continue;
            }
            if !key.is_directory() && fname.to_uppercase().starts_with(prefix) {
                let out_name = format!("{}_{}", username, fname);
                dump_one(ntfs, entry.file_reference(), reader, &dest.join(&out_name), &format!("Users/{}", out_name), true, st);
            }
        }
    }
}

/// Dumps raw data stream of an NTFS file to an output file path. A file that cannot be
/// read to its end leaves nothing behind: a hive or a log cut short would be parsed as whole.
fn dump_ntfs_file_data<R: Read + Seek>(file: &ntfs::NtfsFile, reader: &mut R, out_path: &Path) -> Result<(), io::Error> {
    let data_item = match file.data(reader, "") {
        Some(Ok(d)) => d,
        _ => return Err(io::Error::new(io::ErrorKind::NotFound, "No data attribute")),
    };

    let data_attr = data_item.to_attribute().map_err(|e| io::Error::other(e.to_string()))?;
    let data_val = data_attr.value(reader).map_err(|e| io::Error::other(e.to_string()))?;
    let mtime = file.info().ok().and_then(|i| filetime_to_systemtime(i.modification_time().nt_timestamp()));
    // A file NTFS keeps compressed is read in its units of sixteen clusters: the clusters a
    // unit lacks come as zeros, and what the others hold is LZNT1 (or the bytes themselves,
    // when the unit did not get smaller).
    let compressed_unit = if data_attr.flags().contains(ntfs::NtfsAttributeFlags::COMPRESSED) && !data_attr.is_resident() {
        let cluster = match &data_val {
            ntfs::attribute_value::NtfsAttributeValue::NonResident(v) => v.ntfs().cluster_size() as usize,
            _ => 4096,
        };
        Some(cluster * 16)
    } else {
        None
    };
    let total = data_val.len();
    let mut attached = data_val.attach(reader);

    let mut out_file = File::create(out_path)?;
    let mut buf = vec![0u8; compressed_unit.unwrap_or(65536)];

    let written = (|| -> io::Result<()> {
        let mut left = total;
        loop {
            let mut filled = 0usize;
            while filled < buf.len() {
                match attached.read(&mut buf[filled..]) {
                    Ok(0) => break,
                    Ok(n) => filled += n,
                    Err(e) => return Err(e),
                }
            }
            if filled == 0 {
                return Ok(());
            }
            match compressed_unit.and_then(|unit| super::lznt1::decompress_unit(&buf[..filled], unit)) {
                Some(plain) => {
                    let take = (plain.len() as u64).min(left) as usize;
                    out_file.write_all(&plain[..take])?;
                    left -= take as u64;
                }
                None => {
                    out_file.write_all(&buf[..filled])?;
                    left = left.saturating_sub(filled as u64);
                }
            }
            if filled < buf.len() {
                return Ok(());
            }
        }
    })();
    if let Err(e) = written {
        drop(out_file);
        let _ = fs::remove_file(out_path);
        return Err(e);
    }
    if let Some(t) = mtime {
        let _ = out_file.set_modified(t);
    }

    Ok(())
}

/// FILETIME to `SystemTime`; `None` for zero or pre-1970 values. Extracted copies keep the
/// original modification time because several parsers (PowerShell history, task XML) have
/// no better clock than the file's.
fn filetime_to_systemtime(ft: u64) -> Option<std::time::SystemTime> {
    const EPOCH_DIFF: u64 = 116_444_736_000_000_000;
    if ft <= EPOCH_DIFF {
        return None;
    }
    Some(std::time::UNIX_EPOCH + std::time::Duration::from_nanos((ft - EPOCH_DIFF).saturating_mul(100)))
}

/// Result of staging a disk image: the live volume artifacts plus one directory per Volume
/// Shadow Copy, each with its provenance (`vss` plus the snapshot creation time).
#[derive(Debug, Clone)]
pub struct ImageExtraction {
    pub live_dir: PathBuf,
    pub shadow_dirs: Vec<(PathBuf, Provenance)>,
}

/// A disk image or a live device, opened with the reader of its format: the disk as it is
/// read, its size, and what the console says of it.
pub(crate) fn open_image_reader(image_path: &Path) -> Result<(Box<dyn ReadSeek>, u64, String), String> {
    let path_str = image_path.to_string_lossy().to_string();
    let gb = |size: u64| size as f64 / 1_073_741_824.0;
    if crate::ingest::live::is_live_volume(&path_str) {
        let (reader, size) = crate::ingest::live::open_live_volume(&path_str)?;
        let what = if crate::ingest::live::is_physical_drive(&path_str) { "disk" } else { "volume" };
        return Ok((Box::new(reader), size, format!("Live {} {}: {:.2} GB, read directly from the device", what, path_str, gb(size))));
    }
    match image_kind(image_path) {
        ImageKind::Ewf => {
            let reader = ewf::EwfReader::open(&path_str).map_err(|e| format!("Failed to open E01 image: {}", e))?;
            let size = reader.total_size();
            Ok((Box::new(BufReader::new(reader)), size, format!("E01 acquired capacity: {:.2} GB", gb(size))))
        }
        ImageKind::Vmdk => {
            let reader = crate::ingest::vmdk::VmdkReader::open(&path_str).map_err(|e| format!("Failed to open VMDK image: {}", e))?;
            let size = reader.total_size();
            Ok((Box::new(BufReader::new(reader)), size, format!("VMDK virtual disk capacity: {:.2} GB", gb(size))))
        }
        ImageKind::Vhd => {
            let (reader, size) = crate::ingest::vhd::open_virtual_disk(&path_str).map_err(|e| format!("Failed to open virtual disk: {}", e))?;
            Ok((Box::new(BufReader::new(reader)), size, format!("Virtual disk capacity: {:.2} GB", gb(size))))
        }
        ImageKind::Raw => {
            let file = File::open(image_path).map_err(|e| e.to_string())?;
            let size = file.metadata().map_err(|e| e.to_string())?.len();
            Ok((Box::new(BufReader::new(file)), size, format!("RAW disk image capacity: {:.2} GB", gb(size))))
        }
    }
}

/// The folder an image is staged in, under the staging folder: the stem of its name
/// (`disk` for `disk.vhdx`), or the label of a live device.
pub fn image_folder_name(image_path: &Path) -> String {
    let path_str = image_path.to_string_lossy();
    if crate::ingest::live::is_live_volume(&path_str) {
        crate::ingest::live::live_label(&path_str)
    } else {
        image_path.file_stem().and_then(|s| s.to_str()).unwrap_or("disk_image").to_string()
    }
}

/// [`image_folder_name`] for an image whose name another image of the run has taken
/// (`a\disk.vhdx` and `b\disk.vhdx`, `disk.vhdx` and `disk.raw`): the stem, then eight
/// hexadecimal digits made of the image's full path, so the folder is the same from one
/// run to the next. `again` makes another one, should that be taken as well.
pub fn image_folder_name_apart(image_path: &Path, again: u32) -> String {
    use std::hash::{Hash, Hasher};
    let abs = fs::canonicalize(image_path).unwrap_or_else(|_| image_path.to_path_buf());
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    abs.to_string_lossy().hash(&mut hasher);
    again.hash(&mut hasher);
    format!("{}-{:08x}", image_folder_name(image_path), hasher.finish() as u32)
}

/// Unpacks forensic execution artifacts from an E01 or RAW disk image into a destination staging directory
pub fn unpack_disk_image(
    image_path: &Path,
    dest_staging: &Path,
    silent: bool,
) -> Result<ImageExtraction, Box<dyn std::error::Error>> {
    unpack_disk_image_as(image_path, dest_staging, &image_folder_name(image_path), &GroupShare::default(), silent)
}

/// [`unpack_disk_image`] into the folder `name` of the staging directory, with what the
/// image shares with the other images of the run.
pub fn unpack_disk_image_as(
    image_path: &Path,
    dest_staging: &Path,
    name: &str,
    share: &GroupShare,
    silent: bool,
) -> Result<ImageExtraction, Box<dyn std::error::Error>> {
    let out_dir = dest_staging.join(name);
    let live_dir = out_dir.join("live");
    let vss_root = out_dir.join("vss");
    fs::create_dir_all(&live_dir)?;

    log_message(silent, &format!("💿 Opening forensic disk image: {}", image_path.display()));

    let (mut reader, total_size, said) = open_image_reader(image_path)?;
    log_message(silent, &format!("  ├─ {}", said));
    let shadow_dirs = process_seekable_image(&mut reader, total_size, &live_dir, &vss_root, share, silent)?;

    Ok(ImageExtraction { live_dir, shadow_dirs })
}

/// Processes a seekable disk image: locates partitions, extracts artifacts from the live volume
/// and from every Volume Shadow Copy store. Returns the shadow copy directories with their tags.
fn process_seekable_image<R: Read + Seek>(
    reader: &mut R,
    image_size: u64,
    live_dir: &Path,
    vss_root: &Path,
    share: &GroupShare,
    silent: bool,
) -> Result<Vec<(PathBuf, Provenance)>, Box<dyn std::error::Error>> {
    let partitions = find_ntfs_partitions(reader, image_size).map_err(|e| format!("Partition scan error: {}", e))?;

    // Linux file systems: ext and XFS partitions, ext4 and XFS logical volumes inside LVM,
    // each read under the place it was mounted at
    let mut linux = crate::ingest::linux_image::find_linux_partitions(reader);
    if partitions.is_empty() && linux.is_empty() {
        return Err("No NTFS, ext4 or XFS partitions found in disk image (check if BitLocker or LUKS encrypted)".into());
    }
    // a volume group that lies on several images is read once, with the first of them
    linux.lvm.retain(|offset| match share.elsewhere.iter().find(|(at, _, _)| at == offset) {
        Some((_, vg, owner)) => {
            log_message(silent, &format!("  ├─ LVM at {:#x}: a physical volume of the group {}, read with {}", offset, vg, owner.display()));
            false
        }
        None => true,
    });
    let staged = if share.with.is_empty() {
        crate::ingest::linux_image::extract_linux_volumes(reader, &linux, live_dir)
    } else {
        let mut disks = Joined::new(Box::new(&mut *reader), image_size);
        let mut others: Vec<(u64, String)> = Vec::new();
        for (path, offsets) in &share.with {
            match open_image_reader(path) {
                Ok((other, size, _)) => {
                    let base = disks.add(other, size);
                    linux.lvm.extend(offsets.iter().map(|o| base + o));
                    others.push((base, path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| path.display().to_string())));
                    log_message(silent, &format!("  ├─ {} holds {} physical volume(s) of a volume group of this image: they are read together", path.display(), offsets.len()));
                }
                Err(e) => log_message(silent, &format!("  ⚠️ {} holds physical volumes of a volume group of this image and cannot be opened: {}", path.display(), e)),
            }
        }
        crate::ingest::linux_image::extract_linux_volumes_of(&mut disks, &linux, live_dir, &others)
    };
    for line in &staged.lines {
        log_message(silent, line);
    }
    if partitions.is_empty() {
        log_message(silent, &format!("  └─ Linux image: {} file system(s), {} artifacts staged", staged.volumes, staged.files));
        return Ok(Vec::new());
    }

    log_message(
        silent,
        &format!("  ├─ Found {} NTFS partition(s). Extracting forensic execution artifacts...", partitions.len()),
    );

    let mut total_extracted = 0;
    let mut shadow_dirs: Vec<(PathBuf, Provenance)> = Vec::new();

    for (idx, &part_offset) in partitions.iter().enumerate() {
        if verify_bitlocker_signature(reader, part_offset) {
            log_message(
                silent,
                &format!("  ⚠️ Partition {} at offset {:#x} is BitLocker encrypted (skipping)", idx + 1, part_offset),
            );
            continue;
        }

        match extract_artifacts_from_ntfs(reader, part_offset, live_dir, idx) {
            Ok(st) => {
                total_extracted += st.count;
                log_message(
                    silent,
                    &format!("  ├─ Partition {}: extracted {} execution artifacts (EVTX, Registry, Amcache)", idx + 1, st.count),
                );
                for line in st.lines(&format!("  │   partition {}: ", idx + 1)) {
                    log_message(silent, &line);
                }
            }
            Err(e) => {
                log_message(
                    silent,
                    &format!("  ⚠️ Warning: Partition {} extraction error: {}", idx + 1, e),
                );
            }
        }

        // Volume Shadow Copies: every store is a full historical view of the volume. Artifacts
        // deleted or rotated since the snapshot (cleared EVTX, old hive values) come back from here.
        let mut part_reader = OffsetReader::new(reader, part_offset);
        let vss = match VssVolume::new(&mut part_reader) {
            Ok(v) if v.store_count() > 0 => v,
            Ok(_) => {
                log_message(silent, &format!("  ├─ Partition {}: no Volume Shadow Copy stores", idx + 1));
                continue;
            }
            Err(e) => {
                log_message(silent, &format!("  ├─ Partition {}: no Volume Shadow Copy catalog ({})", idx + 1, e));
                continue;
            }
        };
        log_message(
            silent,
            &format!("  ├─ Partition {}: {} Volume Shadow Copy store(s) detected, extracting each snapshot...", idx + 1, vss.store_count()),
        );

        for s in 0..vss.store_count() {
            let created_iso = vss
                .store_info(s)
                .ok()
                .and_then(|info| filetime_to_iso(info.creation_time))
                .map(|iso| format!("{}Z", &iso[..19]))
                .unwrap_or_else(|| format!("store{}", s));
            let compact: String = created_iso.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
            let store_dir = vss_root.join(format!("partition_{}", idx)).join(format!("vss{:02}_{}", s, compact));

            match vss.store_reader(&mut part_reader, s) {
                Ok(mut store_reader) => match extract_artifacts_from_volume(&mut store_reader, &store_dir) {
                    Ok(st) => {
                        total_extracted += st.count;
                        log_message(
                            silent,
                            &format!("  │   ├─ VSS store {} (created {}): extracted {} artifacts", s, created_iso, st.count),
                        );
                        // a snapshot with no journal says nothing new: only what failed is said
                        for line in (Staged { notes: Vec::new(), ..st }).lines(&format!("  │   │   VSS store {}: ", s)) {
                            log_message(silent, &line);
                        }
                        shadow_dirs.push((store_dir, Provenance::vss(created_iso.clone())));
                    }
                    Err(e) => {
                        log_message(silent, &format!("  │   ⚠️ VSS store {} (created {}): {}", s, created_iso, e));
                    }
                },
                Err(e) => {
                    log_message(silent, &format!("  │   ⚠️ Cannot open VSS store {}: {}", s, e));
                }
            }
        }
    }

    log_message(
        silent,
        &format!(
            "  └─ Disk image extraction completed. Total staged artifacts: {} ({} shadow copies)",
            total_extracted,
            shadow_dirs.len()
        ),
    );

    Ok(shadow_dirs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_numbered_log_is_not_an_image_segment() {
        let d = std::env::temp_dir().join(format!("caarea_image_names_{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        for name in ["access.log.001", "access.log.002", "disk.001", "disk.002", "lone.002", "set.E01", "set.E02"] {
            fs::write(d.join(name), b"x").unwrap();
        }
        // a rotated log is a log, whatever its number
        assert!(!is_image_file(&d.join("access.log.002")));
        assert!(!is_image_file(&d.join("access.log.001")));
        assert!(!is_supported_image(&d.join("access.log.001")));
        // a split raw image: the first segment opens it, the later ones belong to it
        assert!(is_supported_image(&d.join("disk.001")));
        assert!(is_image_file(&d.join("disk.002")) && !is_supported_image(&d.join("disk.002")));
        // a numbered file with no first segment beside it is judged as any other file
        assert!(!is_image_file(&d.join("lone.002")));
        assert!(is_supported_image(&d.join("set.E01")));
        assert!(is_image_file(&d.join("set.E02")) && !is_supported_image(&d.join("set.E02")));
        // inside an archive nothing lies beside a name
        for kept in ["C/disk.vhdx", "x\\disk.E01", "x/disk.E02", "disk.002", "vm/disk-flat.vmdk", "a.qcow2", "b.dd", "c.raw"] {
            assert!(is_image_entry_name(kept), "{}", kept);
        }
        for left in ["var/log/nginx/access.log.002", "notes.txt", "SYSTEM"] {
            assert!(!is_image_entry_name(left), "{}", left);
        }
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn an_ext_volume_is_known_by_its_superblock_not_by_two_bytes() {
        let tail = [0u8; 512];
        let mut head = vec![0u8; 4096];
        head[1080] = 0x53;
        head[1081] = 0xEF;
        assert_eq!(image_kind_from_bytes(&head, &tail), None, "the magic alone, as a file has it by chance");
        head[1024..2048].copy_from_slice(&crate::ingest::linux_image::tests::ext_superblock());
        assert_eq!(image_kind_from_bytes(&head, &tail), Some(ImageKind::Raw));
    }

    /// A GPT disk with sectors of `sector` bytes: a protective MBR, the header in the
    /// second sector, the entries in the third; an NTFS partition at sector 256 and an
    /// ext4 one at sector 512.
    fn gpt_disk(sector: usize) -> Vec<u8> {
        let mut d = vec![0u8; 520 * sector];
        d[510] = 0x55;
        d[511] = 0xAA;
        d[446 + 4] = 0xEE;
        d[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
        d[446 + 12..446 + 16].copy_from_slice(&519u32.to_le_bytes());
        d[sector..sector + 8].copy_from_slice(b"EFI PART");
        d[sector + 24..sector + 32].copy_from_slice(&1u64.to_le_bytes());
        d[sector + 72..sector + 80].copy_from_slice(&2u64.to_le_bytes());
        d[sector + 80..sector + 84].copy_from_slice(&128u32.to_le_bytes());
        d[sector + 84..sector + 88].copy_from_slice(&128u32.to_le_bytes());
        let linux_data: [u8; 16] = [0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47, 0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4];
        for (i, (kind, first)) in [(GPT_BASIC_DATA_GUID, 256u64), (linux_data, 512u64)].into_iter().enumerate() {
            let e = 2 * sector + i * 128;
            d[e..e + 16].copy_from_slice(&kind);
            d[e + 16] = 0x11 + i as u8;
            d[e + 32..e + 40].copy_from_slice(&first.to_le_bytes());
            d[e + 40..e + 48].copy_from_slice(&(first + 7).to_le_bytes());
        }
        d[256 * sector + 3..256 * sector + 11].copy_from_slice(NTFS_SIGNATURE);
        d[512 * sector + 1024..512 * sector + 2048].copy_from_slice(&crate::ingest::linux_image::tests::ext_superblock());
        d
    }

    #[test]
    fn the_partitions_of_a_4kn_gpt_disk_are_found_where_its_sectors_put_them() {
        for sector in [512usize, 4096] {
            let disk = gpt_disk(sector);
            let size = disk.len() as u64;
            let mut reader = io::Cursor::new(disk);
            assert_eq!(read_gpt(&mut reader).map(|g| g.sector), Some(sector as u64));
            assert_eq!(find_ntfs_partitions(&mut reader, size).unwrap(), vec![256 * sector as u64], "sectors of {}", sector);
            let linux = crate::ingest::linux_image::find_linux_partitions(&mut reader);
            assert_eq!(linux.ext4, vec![512 * sector as u64], "sectors of {}", sector);
            // the table names both, each at its byte and with its number
            let table: Vec<(u64, u32)> = linux.table.iter().map(|(at, n, _)| (*at, *n)).collect();
            assert_eq!(table, vec![(256 * sector as u64, 1), (512 * sector as u64, 2)]);
            assert!(linux.xfs.is_empty() && linux.lvm.is_empty());
        }
        // a disk with a protective MBR and no GPT header at either place has no table
        let mut bare = gpt_disk(4096);
        bare[4096..4104].fill(0);
        assert!(read_gpt(&mut io::Cursor::new(bare)).is_none());
    }

    #[test]
    fn an_mbr_partition_of_a_4kn_disk_is_found_by_what_it_holds() {
        // one partition at sector 256: an NTFS volume when the sectors are of 4096 bytes
        let mut d = vec![0u8; 260 * 4096];
        d[510] = 0x55;
        d[511] = 0xAA;
        d[446 + 4] = 0x07;
        d[446 + 8..446 + 12].copy_from_slice(&256u32.to_le_bytes());
        d[446 + 12..446 + 16].copy_from_slice(&4u32.to_le_bytes());
        d[256 * 4096 + 3..256 * 4096 + 11].copy_from_slice(NTFS_SIGNATURE);
        let size = d.len() as u64;
        assert_eq!(find_ntfs_partitions(&mut io::Cursor::new(d.clone()), size).unwrap(), vec![256 * 4096]);
        // the same for a Linux partition
        d[446 + 4] = 0x83;
        d[256 * 4096 + 3..256 * 4096 + 11].fill(0);
        d[256 * 4096 + 1024..256 * 4096 + 2048].copy_from_slice(&crate::ingest::linux_image::tests::ext_superblock());
        let linux = crate::ingest::linux_image::find_linux_partitions(&mut io::Cursor::new(d));
        assert_eq!((linux.ext4, linux.lvm), (vec![256 * 4096], vec![]));
    }

    #[test]
    fn an_image_whose_name_is_taken_gets_a_folder_of_its_own() {
        let d = std::env::temp_dir().join(format!("caarea_image_folders_{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        for sub in ["a", "b"] {
            fs::create_dir_all(d.join(sub)).unwrap();
        }
        let (first, second, third) = (d.join("a").join("disk.vhdx"), d.join("b").join("disk.vhdx"), d.join("a").join("disk.raw"));
        for f in [&first, &second, &third] {
            fs::write(f, b"x").unwrap();
        }
        assert_eq!(image_folder_name(&first), "disk");
        assert_eq!(image_folder_name(Path::new("\\\\.\\C:")), "live_C");
        let (two, three) = (image_folder_name_apart(&second, 0), image_folder_name_apart(&third, 0));
        // the stem, a dash and eight digits: not the `__` an archive's folder ends with,
        // which the label of a row leaves out
        for name in [&two, &three] {
            assert!(name.len() == 13 && name.starts_with("disk-") && name[5..].chars().all(|c| c.is_ascii_hexdigit()), "{}", name);
        }
        assert_ne!(two, three);
        // made of the path alone: the same in every run, whatever else is given
        assert_eq!(two, image_folder_name_apart(&second, 0));
        assert_ne!(two, image_folder_name_apart(&second, 1));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn what_failed_is_said_with_its_name() {
        let st = Staged {
            count: 3,
            failed: (0..7).map(|i| format!("Logs/{}.evtx (read error)", i)).collect(),
            hives_failed: vec!["config/SOFTWARE (read error)".to_string()],
            notes: vec!["no change journal ($Extend\\$UsnJrnl) on this volume".to_string()],
        };
        let lines = st.lines("  ");
        assert_eq!(lines.len(), 3);
        assert!(lines[0].contains("registry hive config/SOFTWARE (read error)"));
        assert!(lines[1].contains("7 file(s)") && lines[1].contains("Logs/0.evtx") && lines[1].contains("and 4 more"), "{}", lines[1]);
        assert!(lines[2].contains("no change journal"));
        assert!(Staged::default().lines("").is_empty());
    }

    #[test]
    fn the_lists_reach_what_a_folder_reaches() {
        let has = |sub: &[&str], name: &str| USER_TREES.iter().any(|(p, _, pred, _)| *p == sub && pred(name));
        assert!(has(&["AppData", "Local", "Microsoft", "Windows", "WER", "ReportArchive"], "Report.wer"));
        assert!(has(&["AppData", "Local", "Microsoft", "Windows", "WER", "ReportQueue"], "Report.wer"));
        assert!(has(&["AppData", "Roaming", "Microsoft", "Windows", "Start Menu", "Programs", "Startup"], "evil.lnk"));
        assert!(has(&["Desktop"], "Tool.LNK"));
        assert!(has(&["AppData", "Roaming", "Microsoft", "Office", "Recent"], "report.docx.lnk"));
        assert!(!has(&["Desktop"], "notes.txt"));
        assert!(VOLUME_TREES.iter().any(|(p, _, pred)| p.ends_with(&["Programs", "StartUp"]) && pred("x.lnk")));
        // every name kept is one the parsers read
        assert!(crate::parsers::windows::wer::is_report("Report.wer") && crate::parsers::windows::jumplists::is_lnk("x.lnk"));
    }
}

#[cfg(test)]
mod name_tests {
    use super::name_stays_inside;

    #[test]
    fn a_name_from_an_image_cannot_leave_the_staging_folder() {
        for bad in ["..", ".", "", "../../x", r"..\..\Startup\x.bat", "/home/u/.zshenv", "C:evil", "a\0b"] {
            assert!(!name_stays_inside(bad), "{bad:?}");
            if !bad.is_empty() && !bad.contains('\0') {
                let joined = std::path::Path::new("/stage").join(bad);
                let _ = joined; // what the check keeps from being built
            }
        }
        for good in ["Security.evtx", "NTUSER.DAT", "j.logan", "Update Task {GUID}", "CALC.EXE-77FDF17F.pf"] {
            assert!(name_stays_inside(good), "{good:?}");
        }
    }
}
