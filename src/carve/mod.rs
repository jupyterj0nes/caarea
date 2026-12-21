//! Carving engine: read raw bytes (disk images, live volumes, pagefiles, memory dumps, any
//! blob) and find self-describing structures that no file system points to any more.
//!
//! The block scanner, the guarded block sources and the structural validators come from the
//! `blockcarve` crate shared with masstin's EVTX carver, faramir's registry carver and
//! allymacb's NTFS carver: 4 MB blocks, sector-aligned signatures, a carry-over tail so a
//! structure split between two reads is seen whole, and reads that cannot hang the run. Only
//! what proves itself is accepted: hive bin chains and root key, EVTX chunk checksums, NTFS
//! fixup arrays, journal records with coherent lengths and times. What becomes a row, and
//! how it is tagged, is decided here.
//!
//! Carving is opt-in (`--carve`). Whole hives and EVTX chunks are written to the staging
//! folder and go through the normal parsers, and so do the text structures that carry their
//! own time (`text`: error reports, Defender and PCA log lines, access log lines, also inside the
//! clusters of a file NTFS kept compressed (`lznt1`); `linux`: audit lines, stamped history);
//! small structures (MFT records, index entries, journal
//! records, Prefetch files, orphan event records) become rows directly. Every row
//! carries the `carved` origin with the byte offset and, inside a pagefile or a blob, the
//! container's name.

pub mod evtx;
pub use blockcarve::hive;
pub mod linux;
pub mod lznt1;
pub mod ntfs;
pub mod text;
pub use blockcarve::scan;
pub use blockcarve::source;

pub use blockcarve::scan::{scan_signatures, HitAction, ScanConfig, ScanStats};
pub use blockcarve::source::{BlockError, BlockSource, DirectSource, GuardedSource, MemorySource, SourceReader};

use std::collections::HashSet;

use std::path::{Path, PathBuf};
use std::time::Duration;

use indicatif::{ProgressBar, ProgressStyle};

use crate::parsers::evtx::Event;
use crate::parsers::windows::prefetch;
use crate::provenance::Provenance;
use crate::utils::filetime_to_iso;

/// Time budget for one block read on an EWF image before the reader is abandoned.
pub const EWF_READ_TIMEOUT: Duration = Duration::from_secs(10);
/// Bytes after a signature handed to the validators (prefetch files are the largest).
const WINDOW: usize = 256 << 10;

/// Opens a disk image, a live volume or a plain file as a block source.
pub fn open_source(path: &Path) -> Result<Box<dyn BlockSource>, String> {
    let label = path.display().to_string();
    let lower = label.to_lowercase();
    let fail = |e: String| format!("{label}: {e}");
    if crate::ingest::live::is_live_volume(&label) {
        let (reader, size) = crate::ingest::live::open_live_volume(&label)?;
        return Ok(Box::new(DirectSource::new(reader, size, label)));
    }
    // a device has no length to sniff; anything else opens by what it holds
    let kind = if lower.starts_with(r"\\.\") || lower.starts_with("/dev/") {
        crate::ingest::image::ImageKind::Raw
    } else {
        crate::ingest::image::image_kind(path)
    };
    if kind == crate::ingest::image::ImageKind::Ewf {
        let reader = ewf::EwfReader::open(path).map_err(|e| fail(e.to_string()))?;
        let size = reader.total_size();
        let reopen_path = path.to_path_buf();
        let src = GuardedSource::new(reader, size, label.clone(), EWF_READ_TIMEOUT, move || {
            ewf::EwfReader::open(&reopen_path).map_err(|e| e.to_string())
        });
        return Ok(Box::new(src));
    }
    if kind == crate::ingest::image::ImageKind::Vmdk {
        let reader = crate::ingest::vmdk::VmdkReader::open(&label).map_err(fail)?;
        let size = reader.total_size();
        return Ok(Box::new(DirectSource::new(reader, size, label)));
    }
    if kind == crate::ingest::image::ImageKind::Vhd {
        let (reader, size) = crate::ingest::vhd::open_virtual_disk(&label).map_err(fail)?;
        return Ok(Box::new(DirectSource::new(reader, size, label)));
    }
    blockcarve::source::open_file(path)
}

#[derive(Debug, Default, Clone)]
pub struct CarveStats {
    pub bytes_read: u64,
    pub signatures: usize,
    pub hives: usize,
    pub hives_known: usize,
    pub hives_duplicate: usize,
    pub hives_rejected: usize,
    pub evtx_chunks: usize,
    pub evtx_files: usize,
    /// Chunks that parsed on their own but crashed or hung the parser as part of a file.
    pub evtx_chunks_dropped: usize,
    pub orphan_records: usize,
    pub file_records: usize,
    pub indx_entries: usize,
    pub usn_records: usize,
    pub prefetch: usize,
    pub read_errors: usize,
    pub stalls: usize,
    pub journals: usize,
    pub pacct: usize,
    pub utmp: usize,
    pub audit_lines: usize,
    pub history_lines: usize,
    /// Windows Error Reporting reports written (`Report.wer`).
    pub wer_reports: usize,
    /// Reports found past the cap of one source, not written.
    pub wer_left: usize,
    /// Defender support log lines kept (`MPLog`); a behaviour-monitoring block is one.
    pub mplog_lines: usize,
    /// Program Compatibility Assistant lines kept (`PcaAppLaunchDic`, `PcaGeneralDb`).
    pub pca_lines: usize,
    /// Access log lines kept (requests the web parser makes a row of).
    pub web_lines: usize,
    /// Reports, Defender lines and PCA lines, of the counts above, that were read from the
    /// clusters of a file NTFS kept compressed.
    pub text_compressed: usize,
}

impl CarveStats {
    /// Adds the counts of a file carved inside this source (a pagefile of the disk).
    pub fn add(&mut self, s: &CarveStats) {
        self.hives += s.hives;
        self.hives_known += s.hives_known;
        self.hives_duplicate += s.hives_duplicate;
        self.hives_rejected += s.hives_rejected;
        self.evtx_chunks_dropped += s.evtx_chunks_dropped;
        self.signatures += s.signatures;
        self.read_errors += s.read_errors;
        self.stalls += s.stalls;
        self.evtx_chunks += s.evtx_chunks;
        self.evtx_files += s.evtx_files;
        self.orphan_records += s.orphan_records;
        self.file_records += s.file_records;
        self.indx_entries += s.indx_entries;
        self.usn_records += s.usn_records;
        self.prefetch += s.prefetch;
        self.bytes_read += s.bytes_read;
        self.wer_reports += s.wer_reports;
        self.wer_left += s.wer_left;
        self.mplog_lines += s.mplog_lines;
        self.pca_lines += s.pca_lines;
        self.web_lines += s.web_lines;
        self.text_compressed += s.text_compressed;
    }
}

/// What one carving pass produced: directories with synthetic files for the normal parsers,
/// rows produced directly, and a one-line summary.
#[derive(Default)]
pub struct CarveOutput {
    pub dirs: Vec<(PathBuf, Provenance)>,
    pub events: Vec<Event>,
    pub stats: CarveStats,
}

impl CarveOutput {
    pub fn summary(&self) -> String {
        let s = &self.stats;
        let mut parts = Vec::new();
        if s.hives > 0 || s.hives_known > 0 || s.hives_duplicate > 0 {
            parts.push(format!("{} hive(s) carved ({} identical to extracted, {} duplicate)", s.hives, s.hives_known, s.hives_duplicate));
        }
        if s.evtx_chunks > 0 {
            parts.push(format!(
                "{} EVTX chunk(s) in {} synthetic file(s){}",
                s.evtx_chunks,
                s.evtx_files,
                if s.evtx_chunks_dropped > 0 { format!(", {} chunk(s) dropped after failing validation", s.evtx_chunks_dropped) } else { String::new() }
            ));
        }
        if s.orphan_records > 0 {
            parts.push(format!("{} orphan event record(s)", s.orphan_records));
        }
        if s.file_records > 0 || s.indx_entries > 0 || s.usn_records > 0 {
            parts.push(format!("{} MFT record(s), {} index entries, {} journal records", s.file_records, s.indx_entries, s.usn_records));
        }
        if s.prefetch > 0 {
            parts.push(format!("{} prefetch file(s)", s.prefetch));
        }
        if s.journals > 0 || s.pacct > 0 || s.utmp > 0 || s.audit_lines > 0 || s.history_lines > 0 {
            parts.push(format!(
                "{} journal file(s), {} pacct record(s), {} utmp record(s), {} audit line(s), {} history command(s)",
                s.journals, s.pacct, s.utmp, s.audit_lines, s.history_lines
            ));
        }
        if s.wer_reports > 0 || s.mplog_lines > 0 || s.pca_lines > 0 || s.wer_left > 0 {
            parts.push(format!(
                "{} error report(s){}, {} Defender log line(s), {} PCA line(s){}",
                s.wer_reports,
                if s.wer_left > 0 { format!(" ({} more left: over the cap of one source)", s.wer_left) } else { String::new() },
                s.mplog_lines,
                s.pca_lines,
                if s.text_compressed > 0 { format!(" ({} of them from compressed clusters)", s.text_compressed) } else { String::new() }
            ));
        }
        if s.web_lines > 0 {
            parts.push(format!("{} web request(s)", s.web_lines));
        }
        if s.read_errors > 0 || s.stalls > 0 {
            parts.push(format!("{} read error(s), {} stall(s)", s.read_errors, s.stalls));
        }
        if parts.is_empty() {
            parts.push("nothing recovered".to_string());
        }
        format!("{} ({} MB scanned, {} signature(s))", parts.join("; "), s.bytes_read >> 20, s.signatures)
    }
}

const SIGNATURES: [&[u8]; 11] = [
    hive::REGF_MAGIC,
    evtx::CHUNK_MAGIC,
    ntfs::FILE_MAGIC,
    ntfs::INDX_MAGIC,
    prefetch::MAM_MAGIC,
    b"\x1f\0\0\0SCCA",
    b"\x1e\0\0\0SCCA",
    b"\x1a\0\0\0SCCA",
    b"\x17\0\0\0SCCA",
    b"\x11\0\0\0SCCA",
    linux::JOURNAL_MAGIC,
];
const SIG_JOURNAL: usize = 10;

fn progress_bar(size: u64, silent: bool, label: &str) -> ProgressBar {
    if silent {
        return ProgressBar::hidden();
    }
    let pb = ProgressBar::new(size);
    pb.set_style(
        ProgressStyle::with_template("  🔪 [{bar:30.cyan/blue}] {bytes}/{total_bytes} ({eta}) {msg}")
            .unwrap_or_else(|_| ProgressStyle::default_bar())
            .progress_chars("=> "),
    );
    pb.set_message(label.to_string());
    pb
}

/// Scans one source end to end. `known` holds fingerprints of hives already extracted by
/// the file-system pass; `container` names a pagefile or blob (None for the disk itself);
/// `mft_parsed` says the file-system pass read the live `$MFT` of this disk, so its allocated
/// records are not news (when that pass failed they are all there is).
#[allow(clippy::too_many_arguments)]
pub fn carve_source(
    src: &mut dyn BlockSource,
    out_dir: &Path,
    known: &HashSet<String>,
    known_chunks: &HashSet<u64>,
    container: Option<&str>,
    computer: &str,
    linux: bool,
    mft_parsed: bool,
    silent: bool,
) -> CarveOutput {
    let label = src.label().to_string();
    let source_name = container.map(|c| c.to_string()).unwrap_or_else(|| Path::new(&label).file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or(label.clone()));
    let mut out = CarveOutput::default();
    let mut seen_hives: HashSet<String> = HashSet::new();
    let mut groups = evtx::ChunkGroups::with_known(known_chunks);
    // ranges of chunks accepted so far: records inside them are not orphans
    let chunk_ranges: std::cell::RefCell<Vec<(u64, u64)>> = std::cell::RefCell::new(Vec::new());
    let in_container = container.is_some();
    let pb = progress_bar(src.size(), silent, &source_name);
    let cfg = ScanConfig { window: WINDOW, ..Default::default() };

    let stats = &mut out.stats;
    let events = &mut out.events;
    let dirs = &mut out.dirs;
    let tag = |offset: u64| Provenance::carved(offset, container);

    // where the time of the pass goes (`CAAREA_TIMING=1`): the validators of the signatures,
    // the text structures, the 8-byte-aligned records; the rest is reading
    let mut time_hits = Duration::ZERO;
    let mut time_text = Duration::ZERO;
    let mut time_aligned = Duration::ZERO;
    let pass_started = std::time::Instant::now();

    let mut on_hit_inner = |src: &mut dyn BlockSource, offset: u64, window: &[u8], which: usize| -> HitAction {
        match which {
            0 => {
                let header = match hive::validate_base_block(window) {
                    Ok(h) => h,
                    Err(_) => {
                        stats.hives_rejected += 1;
                        return HitAction::Continue;
                    }
                };
                let raw = match hive::read_hive(src, offset, &header) {
                    Ok(r) => r,
                    Err(_) => {
                        stats.hives_rejected += 1;
                        return HitAction::Continue;
                    }
                };
                let resume = offset + raw.recovered_len as u64;
                let fp = hive::fingerprint(&header, raw.content_hash);
                if known.contains(&fp) {
                    stats.hives_known += 1;
                    return HitAction::SkipTo(resume);
                }
                if !seen_hives.insert(fp) {
                    stats.hives_duplicate += 1;
                    return HitAction::SkipTo(resume);
                }
                let dir = out_dir.join(format!("hive_{:012x}", offset));
                if hive::write_carved(&dir, &header, &raw).is_ok() {
                    stats.hives += 1;
                    let mut prov = tag(offset);
                    prov.detail = format!("{} {}{}", prov.detail, header.file_name(), if raw.complete { "" } else { " truncated" });
                    dirs.push((dir, prov));
                    pb.set_message(format!("{}: {} hive(s)", source_name, stats.hives));
                }
                HitAction::SkipTo(resume)
            }
            1 => {
                if window.len() < evtx::CHUNK_SIZE {
                    return HitAction::Continue;
                }
                let chunk = window[..evtx::CHUNK_SIZE].to_vec();
                // a chunk identical to one of an extracted EVTX is the live log itself
                if known_chunks.contains(&blockcarve::content_hash(&chunk)) {
                    chunk_ranges.borrow_mut().push((offset, offset + evtx::CHUNK_SIZE as u64));
                    return HitAction::SkipTo(offset + evtx::CHUNK_SIZE as u64);
                }
                if !evtx::chunk_checksums_ok(&chunk) {
                    return HitAction::Continue;
                }
                chunk_ranges.borrow_mut().push((offset, offset + evtx::CHUNK_SIZE as u64));
                // one synthetic file per source: the parsers classify records by provider,
                // chunks are self-contained, and nothing is parsed in this process
                if groups.add("carved".to_string(), offset, chunk) {
                    stats.evtx_chunks += 1;
                    pb.set_message(format!("{}: {} EVTX chunk(s)", source_name, stats.evtx_chunks));
                }
                HitAction::SkipTo(offset + evtx::CHUNK_SIZE as u64)
            }
            2 => match ntfs::file_record_size(window) {
                Some(size) => {
                    // on the disk itself an allocated record is the live $MFT (already parsed);
                    // only freed records, or any record inside a pagefile or blob, are news
                    let allocated = blockcarve::ntfs::file_record_allocated(window);
                    if allocated && !in_container && mft_parsed {
                        return HitAction::SkipTo(offset + size as u64);
                    }
                    let rows = ntfs::file_record_events(&window[..size], computer, &source_name);
                    if !rows.is_empty() {
                        stats.file_records += 1;
                        let prov = tag(offset);
                        events.extend(rows.into_iter().map(|mut e| {
                            e.artifact = prov.apply(&e.artifact);
                            e
                        }));
                    }
                    HitAction::SkipTo(offset + size as u64)
                }
                None => HitAction::Continue,
            },
            3 => match ntfs::parse_indx_block(window) {
                Some((size, entries)) => {
                    let rows = ntfs::indx_events(&entries, computer, &source_name);
                    stats.indx_entries += rows.len();
                    let prov = tag(offset);
                    events.extend(rows.into_iter().map(|mut e| {
                        e.artifact = prov.apply(&e.artifact);
                        e
                    }));
                    HitAction::SkipTo(offset + size as u64)
                }
                None => HitAction::Continue,
            },
            SIG_JOURNAL => {
                let Some(size) = linux::journal_size(window) else { return HitAction::Continue };
                // The header says how long the file is, and nothing else here vouches for
                // it: journald asks for the file megabytes ahead of what it has written, a
                // file in several runs has another file's clusters after its first one, and
                // eight bytes of signature can be part of any text. What is taken, and
                // stepped over, is the objects that follow the header one after the other.
                let header_size = u64::from_le_bytes(window[0x58..0x60].try_into().unwrap_or_default());
                let (end, objects) = linux::journal_objects(src, offset, header_size, size);
                if objects == 0 {
                    return HitAction::Continue;
                }
                if !linux {
                    return HitAction::SkipTo(offset + end);
                }
                let dir = out_dir.join(format!("journal_{:012x}", offset)).join("var").join("log").join("journal").join("carved");
                let written = std::fs::create_dir_all(&dir).ok().and_then(|_| std::fs::File::create(dir.join(format!("carved_{:x}.journal", offset))).ok()).map(|mut file| {
                    use std::io::Write;
                    let mut done = 0u64;
                    while done < end {
                        match src.read_block(offset + done, (end - done).min(4 << 20) as usize) {
                            Ok(b) if !b.is_empty() && file.write_all(&b).is_ok() => done += b.len() as u64,
                            _ => break,
                        }
                    }
                    done
                });
                if let Some(bytes) = written.filter(|b| *b > header_size) {
                    stats.journals += 1;
                    let mut prov = tag(offset);
                    prov.detail = format!("{} journal {} bytes", prov.detail, bytes);
                    dirs.push((out_dir.join(format!("journal_{:012x}", offset)), prov));
                }
                HitAction::SkipTo(offset + end)
            }
            _ => {
                let parsed = std::panic::catch_unwind(|| prefetch::parse(window)).ok().and_then(|r| r.ok());
                match parsed {
                    Some(pf) if !pf.last_runs.is_empty() && !pf.executable.is_empty() => {
                        stats.prefetch += 1;
                        let prov = tag(offset);
                        let name = format!("{}-carved.pf", pf.executable);
                        events.extend(prefetch::events_for(&pf, &name, computer).into_iter().map(|mut e| {
                            e.artifact = prov.apply(&e.artifact);
                            e.source_file = format!("{} [{}]", name, source_name);
                            e
                        }));
                        HitAction::SkipTo(offset + 512)
                    }
                    _ => HitAction::Continue,
                }
            }
        }
    };

    let mut on_hit = |src: &mut dyn BlockSource, offset: u64, window: &[u8], which: usize| -> HitAction {
        let started = std::time::Instant::now();
        let action = on_hit_inner(src, offset, window, which);
        time_hits += started.elapsed();
        action
    };

    // 8-byte aligned structures without a sector-aligned signature: USN records and orphan
    // EVTX records. Checked per block (a record cut by a block boundary is missed).
    let mut block_events: Vec<Event> = Vec::new();
    let mut orphan_count = 0usize;
    let mut usn_count = 0usize;
    let mut pacct_count = 0usize;
    let mut utmp_count = 0usize;
    let mut text = linux::TextCarve::default();
    // text with a time of its own: Windows structures everywhere, access logs on Linux sources
    let mut texts = text::TextCarve::new(out_dir, linux);
    let mut on_block = |base: u64, block: &[u8]| {
        let started = std::time::Instant::now();
        if linux {
            text.scan_block(base, block);
        }
        texts.scan_block(base, block);
        let text_done = std::time::Instant::now();
        time_text += text_done - started;
        let mut pos = 0usize;
        while pos + 60 <= block.len() {
            // One load tells whether any structure can start here: nearly every position
            // fails all the tests below on these 8 bytes, and is passed in a few compares.
            let w = u64::from_le_bytes(block[pos..pos + 8].try_into().unwrap());
            if !aligned_candidate(w, linux) {
                pos += 8;
                continue;
            }
            let b = &block[pos..];
            if linux {
                // process accounting: version byte 3 is the cheapest first test
                if b[1] & 0x7f == 3 && b.len() >= 64 {
                    if let Some(mut e) = linux::pacct_event(b, computer) {
                        // same columns as the live parser, so a carved copy of a live record
                        // folds into it during deduplication
                        e.artifact = tag(base + pos as u64).apply(&e.artifact);
                        block_events.push(e);
                        pacct_count += 1;
                        pos += 64;
                        continue;
                    }
                }
                let utmp_le = b[1] == 0 && b[2] == 0 && b[3] == 0 && matches!(b[0], 2 | 6 | 7 | 8);
                let utmp_be = b[0] == 0 && b[1] == 0 && b[2] == 0 && matches!(b[3], 2 | 6 | 7 | 8);
                if b.len() >= 384 && (utmp_le || utmp_be) {
                    if let Some(mut e) = linux::utmp_event(b, computer) {
                        e.artifact = tag(base + pos as u64).apply(&e.artifact);
                        e.source_file = source_name.clone();
                        block_events.push(e);
                        utmp_count += 1;
                        pos += 384;
                        continue;
                    }
                }
            }
            if b[0] == 0x2a && b[1] == 0x2a && b[2] == 0 && b[3] == 0 {
                let abs = base + pos as u64;
                if chunk_ranges.borrow().iter().any(|&(s, e)| abs >= s && abs < e) {
                    pos += 8;
                    continue;
                }
                if let Some((id, ft, size)) = evtx::orphan_record(b) {
                    if let Some(ts) = filetime_to_iso(ft) {
                        orphan_count += 1;
                        block_events.push(Event {
                            source_file: source_name.clone(),
                            timestamp: ts,
                            computer: computer.to_string(),
                            artifact: tag(base + pos as u64).apply("evtx:orphan_record"),
                            event_id: 0,
                            pid: 0,
                            subject_username: String::new(),
                            target_username: String::new(),
                            processname: "orphan EVTX record".to_string(),
                            commandline: Some(format!("Event record {} ({} bytes) outside any chunk: content not renderable, the log it belonged to was cleared or deleted", id, size)),
                            parentprocessname: String::new(),
                            meta: None,
                        });
                        pos += (size as usize).max(8) & !7;
                        continue;
                    }
                }
            } else if (b[4] == 2 || b[4] == 3) && b[5] == 0 && b[6] == 0 && b[7] == 0 {
                if let Some(rec) = ntfs::usn_candidate(b) {
                    let len = rec.length;
                    if let Some(mut e) = ntfs::usn_events(&rec, computer, &source_name) {
                        e.artifact = tag(base + pos as u64).apply(&e.artifact);
                        block_events.push(e);
                        usn_count += 1;
                    }
                    pos += len.max(8);
                    continue;
                }
            }
            pos += 8;
        }
        time_aligned += text_done.elapsed();
    };

    let total = src.size();
    crate::progress::emit("carve_start", serde_json::json!({"source": source_name, "of": total}));
    let mut on_progress = |offset: u64, _size: u64| {
        pb.set_position(offset);
        crate::progress::tick("carve_progress", || serde_json::json!({"source": source_name, "done": offset, "of": total}));
    };
    let scan_stats = scan::scan_many(src, &cfg, &SIGNATURES, &mut on_hit, &mut on_progress, Some(&mut on_block));
    pb.finish_and_clear();

    events.extend(block_events);
    for e in events.iter_mut() {
        if e.source_file.is_empty() {
            e.source_file = source_name.to_string();
        }
    }
    stats.orphan_records = orphan_count;
    stats.usn_records = usn_count;
    stats.pacct = pacct_count;
    stats.utmp = utmp_count;
    stats.audit_lines = text.audit_lines.len();
    stats.history_lines = text.history_lines.len() / 2;
    for (dir, first_offset, count) in text.write(out_dir) {
        let mut prov = Provenance::carved(first_offset, container);
        prov.detail = format!("{} {} line(s)", prov.detail, count);
        dirs.push((dir, prov));
    }
    for made in texts.finish() {
        let mut prov = Provenance::carved(made.first_offset, container);
        prov.detail = format!("{} {} {}", prov.detail, made.count, made.unit);
        dirs.push((made.dir, prov));
    }
    stats.wer_reports = texts.wer_reports;
    stats.wer_left = texts.wer_left;
    stats.mplog_lines = texts.mplog_lines();
    stats.pca_lines = texts.pca_lines();
    stats.web_lines = texts.web_lines();
    stats.text_compressed = texts.packed_count();
    if std::env::var_os("CAAREA_TIMING").is_some() {
        let total = pass_started.elapsed();
        eprintln!(
            "[timing]   carve {:<28} {:>8.3} s for {} MB: signatures {:.3} s, text {:.3} s, aligned records {:.3} s, reading and the rest {:.3} s",
            source_name,
            total.as_secs_f64(),
            scan_stats.bytes_read >> 20,
            time_hits.as_secs_f64(),
            time_text.as_secs_f64(),
            time_aligned.as_secs_f64(),
            total.saturating_sub(time_hits + time_text + time_aligned).as_secs_f64()
        );
    }
    stats.bytes_read = scan_stats.bytes_read;
    stats.signatures = scan_stats.signatures;
    stats.read_errors = scan_stats.read_errors;
    stats.stalls = scan_stats.stalls.max(src.stalls());

    for (dir, first_offset, chunks, dropped) in groups.write_all(out_dir) {
        let mut prov = Provenance::carved(first_offset, container);
        prov.detail = format!("{} {} chunk(s)", prov.detail, chunks);
        dirs.push((dir, prov));
        stats.evtx_files += 1;
        stats.evtx_chunks_dropped += dropped;
    }
    // what was carved does not say whose it is: each folder is told the host of the disk, so
    // its rows carry the computer of the live ones and fold into them (`scope::HOST_MARKER`)
    for (dir, _) in dirs.iter() {
        crate::parsers::scope::write_host_marker(dir, computer);
    }
    out
}

/// Can one of the 8-byte-aligned structures start with these 8 bytes (read little-endian)?
/// The first test of each, on one word: an orphan event record (`**\0\0`), a USN record
/// (major version 2 or 3, minor 0, at offset 4) and, on Linux sources, a process-accounting
/// record (version 3 in the second byte) or a utmp record (a session type as a 32-bit number,
/// in either byte order). The block loop runs the full tests only where this says yes, so it
/// finds exactly what it found before.
#[inline]
fn aligned_candidate(w: u64, linux: bool) -> bool {
    let low = w as u32;
    let high = (w >> 32) as u32;
    if low == 0x0000_2a2a || high == 2 || high == 3 {
        return true;
    }
    linux && ((w >> 8) & 0x7f == 3 || matches!(low, 2 | 6 | 7 | 8) || matches!(low, 0x0200_0000 | 0x0600_0000 | 0x0700_0000 | 0x0800_0000))
}

/// Carves a disk image or live volume: the whole device first, then the pagefile, swapfile
/// and hiberfil of every NTFS partition (allocated files the file-system pass never parses).
pub fn carve_image(image_path: &Path, out_dir: &Path, extracted_root: Option<&Path>, computer: &str, silent: bool) -> Result<CarveOutput, String> {
    let mut src = open_source(image_path)?;
    let known = extracted_root.map(|r| hive::fingerprints_under(r, &|_| false)).unwrap_or_default();
    let known_chunks = extracted_root.map(evtx::chunk_hashes_under).unwrap_or_default();
    let size = src.size();
    let (partitions, linux) = {
        let mut reader = SourceReader::new(&mut *src, 0);
        let ntfs_parts = crate::ingest::image::find_ntfs_partitions(&mut reader, size).unwrap_or_default();
        let lp = crate::ingest::linux_image::find_linux_partitions(&mut reader);
        let linux = !lp.ext4.is_empty() || !lp.lvm.is_empty() || ntfs_parts.is_empty();
        (ntfs_parts, linux)
    };
    // the host of the disk: the one ingestion named (a Windows name, from the SYSTEM hive)
    // or, when it named none, the one the files taken out of a Linux image say
    let linux_host = if computer == "Unknown" { extracted_root.and_then(crate::parsers::linux::detect_linux_hostname_opt) } else { None };
    let computer = linux_host.as_deref().unwrap_or(computer);
    let mut out = carve_source(&mut *src, out_dir, &known, &known_chunks, None, computer, linux, extracted_root.is_some(), silent);
    for (idx, part_offset) in partitions.into_iter().enumerate() {
        for name in ["pagefile.sys", "swapfile.sys", "hiberfil.sys"] {
            let container_dir = out_dir.join(format!("partition_{}_{}", idx, name.replace('.', "_")));
            match carve_ntfs_file(&mut *src, part_offset, name, &container_dir, &known, &known_chunks, computer, silent) {
                Ok(Some(o)) => {
                    out.dirs.extend(o.dirs);
                    out.events.extend(o.events);
                    out.stats.add(&o.stats);
                }
                Ok(None) => {}
                Err(e) => {
                    if !silent {
                        println!("  ⚠️ {} on partition {}: {}", name, idx + 1, e);
                    }
                }
            }
        }
    }
    Ok(out)
}

/// Carves one file of an NTFS partition in place (its data runs are read through the NTFS
/// reader, nothing is extracted). `Ok(None)` when the file does not exist.
#[allow(clippy::too_many_arguments)]
fn carve_ntfs_file(
    src: &mut dyn BlockSource,
    part_offset: u64,
    name: &str,
    out_dir: &Path,
    known: &HashSet<String>,
    known_chunks: &HashSet<u64>,
    computer: &str,
    silent: bool,
) -> Result<Option<CarveOutput>, String> {
    let mut reader = SourceReader::new(src, part_offset);
    let out = ntfs::with_root_file(&mut reader, name, |data, size| {
        if size == 0 {
            return None;
        }
        let mut container = DirectSource::new(data, size, name.to_string());
        Some(carve_source(&mut container, out_dir, known, known_chunks, Some(name), computer, false, false, silent))
    })?;
    Ok(out.flatten())
}

/// Carves a plain file (pagefile.sys copied out, memory dump, unallocated-space dump).
pub fn carve_blob(path: &Path, out_dir: &Path, computer: &str, silent: bool) -> Result<CarveOutput, String> {
    let mut src = open_source(path)?;
    let name = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| "blob".to_string());
    Ok(carve_source(&mut *src, out_dir, &HashSet::new(), &HashSet::new(), Some(&name), computer, true, false, silent))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The loop over a block as it was before the one-word test: every full first test at
    /// every position. What the word test lets through must be all of it.
    fn old_first_tests(b: &[u8], linux: bool) -> bool {
        let orphan = b[0] == 0x2a && b[1] == 0x2a && b[2] == 0 && b[3] == 0;
        let usn = (b[4] == 2 || b[4] == 3) && b[5] == 0 && b[6] == 0 && b[7] == 0;
        let pacct = b[1] & 0x7f == 3;
        let utmp_le = b[1] == 0 && b[2] == 0 && b[3] == 0 && matches!(b[0], 2 | 6 | 7 | 8);
        let utmp_be = b[0] == 0 && b[1] == 0 && b[2] == 0 && matches!(b[3], 2 | 6 | 7 | 8);
        orphan || usn || (linux && (pacct || utmp_le || utmp_be))
    }

    #[test]
    fn the_one_word_test_passes_exactly_what_the_first_tests_pass() {
        // every value of each byte that a test reads, against a background that fails them all
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut checked = 0usize;
        for linux in [false, true] {
            for _ in 0..200_000 {
                let mut b = next().to_le_bytes();
                // push the bytes towards the values the tests look for
                for byte in b.iter_mut() {
                    if next() % 3 == 0 {
                        *byte = [0, 2, 3, 6, 7, 8, 0x2a, 0x83][(next() % 8) as usize];
                    }
                }
                assert_eq!(aligned_candidate(u64::from_le_bytes(b), linux), old_first_tests(&b, linux), "{b:02x?} linux {linux}");
                checked += 1;
            }
        }
        assert_eq!(checked, 400_000);
        assert!(!aligned_candidate(0, true), "a run of zeros is passed over");
    }

    #[test]
    fn the_summary_counts_the_text_structures() {
        let mut out = CarveOutput::default();
        out.stats.wer_reports = 2;
        out.stats.mplog_lines = 31;
        out.stats.pca_lines = 4;
        out.stats.web_lines = 7;
        let mut inside = CarveStats::default();
        inside.wer_reports = 1;
        inside.pca_lines = 1;
        out.stats.add(&inside);
        let s = out.summary();
        assert!(s.contains("3 error report(s), 31 Defender log line(s), 5 PCA line(s);"), "{s}");
        inside.text_compressed = 2;
        out.stats.add(&inside);
        let s = out.summary();
        assert!(s.contains("4 error report(s), 31 Defender log line(s), 6 PCA line(s) (2 of them from compressed clusters)"), "{s}");
        assert!(s.contains("7 web request(s)"), "{s}");
        assert!(CarveOutput::default().summary().starts_with("nothing recovered"));
    }

    /// A source with a report, Defender lines and PCA lines left in unallocated bytes, and a
    /// report in the clusters of a compressed file: one pass writes them where the parsers
    /// read them, tagged carved with the first offset, and the folder is told the host.
    #[test]
    fn a_pass_carves_text_structures_into_the_layout_the_parsers_read() {
        let enc = |t: &str| -> Vec<u8> { t.encode_utf16().flat_map(|u| u.to_le_bytes()).collect() };
        let mut disk = vec![0u8; 3 << 20];
        let mut put = |at: usize, bytes: &[u8]| disk[at..at + bytes.len()].copy_from_slice(bytes);
        put(0x10000, &enc("Version=1\r\nEventType=APPCRASH\r\nEventTime=134376925580654585\r\nSig[0].Name=Application Name\r\nSig[0].Value=evil.exe\r\nAppPath=C:\\Temp\\evil.exe\r\n"));
        put(0x20000, &enc("2026-10-27T09:01:02.123Z ProcessImageName: evil.exe, Pid: 4242, TotalTime: 15, Count: 3, EstimatedImpact: 2%\r\n"));
        put(0x30000, b"C:\\Tools\\procexp64.exe|2026-10-27 09:01:02.123\r\n");
        // a report as NTFS keeps it in a compressed folder: one unit, in one cluster
        put(0x50000, include_bytes!("testdata/report_unit.lznt1"));
        // an access log line: a Linux structure, not looked for on this source
        put(0x40000, b"10.0.0.9 - - [23/Sep/2026:15:54:00 +0200] \"POST /up.php HTTP/1.1\" 200 12\n");
        let out_dir = std::env::temp_dir().join(format!("caarea_carve_pass_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&out_dir);
        let mut src = MemorySource::from_bytes(disk.clone(), "disk.img");
        let out = carve_source(&mut src, &out_dir, &HashSet::new(), &HashSet::new(), None, "WS01", false, true, true);
        assert_eq!((out.stats.wer_reports, out.stats.mplog_lines, out.stats.pca_lines, out.stats.web_lines, out.stats.text_compressed), (2, 1, 1, 0, 1), "{}", out.summary());
        let tags: Vec<(String, String)> = out.dirs.iter().map(|(d, p)| (d.file_name().unwrap().to_string_lossy().to_string(), p.detail.clone())).collect();
        assert_eq!(
            tags,
            vec![
                ("wer_carved".to_string(), "@0x10000 1 report(s)".to_string()),
                ("wer_lznt1_carved".to_string(), "@0x50000 1 report(s) from compressed clusters".to_string()),
                ("mplog_carved".to_string(), "@0x20000 1 line(s)".to_string()),
                ("pca_carved".to_string(), "@0x30000 1 line(s)".to_string()),
            ]
        );
        // the normal family reads each folder, with the host of the disk
        let mut rows = Vec::new();
        for (dir, prov) in &out.dirs {
            let mut found = crate::parsers::windows::process_windows_target(dir, true, None);
            crate::tag_events(&mut found, prov);
            rows.extend(found);
        }
        let seen: Vec<(&str, &str, &str)> = rows.iter().map(|e| (e.artifact.as_str(), e.computer.as_str(), e.processname.as_str())).collect();
        assert_eq!(
            seen,
            vec![
                ("wer:carved [@0x10000 1 report(s)]", "WS01", "C:\\Temp\\evil.exe"),
                ("wer:carved [@0x50000 1 report(s) from compressed clusters]", "WS01", "C:\\Temp\\evil.exe"),
                ("defender:mplog:process:carved [@0x20000 1 line(s)]", "WS01", "evil.exe"),
                ("pca:launch:carved [@0x30000 1 line(s)]", "WS01", "C:\\Tools\\procexp64.exe"),
            ]
        );

        // the same bytes as a Linux source: the access log line is carved too
        let out_linux = std::env::temp_dir().join(format!("caarea_carve_pass_linux_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&out_linux);
        let mut src = MemorySource::from_bytes(disk, "disk.img");
        let out = carve_source(&mut src, &out_linux, &HashSet::new(), &HashSet::new(), None, "web01", true, true, true);
        assert_eq!(out.stats.web_lines, 1, "{}", out.summary());
        let web = out.dirs.iter().find(|(d, _)| d.ends_with("web_carved")).expect("web_carved");
        let rows = crate::parsers::linux::process_linux_target(&web.0, true).unwrap();
        assert_eq!(rows.iter().map(|e| (e.artifact.as_str(), e.computer.as_str(), e.processname.as_str())).collect::<Vec<_>>(), vec![("linux:web:script_execution", "web01", "/up.php")]);
        let _ = std::fs::remove_dir_all(&out_dir);
        let _ = std::fs::remove_dir_all(&out_linux);
    }
    /// A journal file as journald writes it: a header of 256 bytes that says how long the
    /// file is (`arena` bytes after the header, most of them not written yet), then one
    /// entry with these fields.
    fn journal(arena: u64, fields: &[&str], realtime: u64) -> Vec<u8> {
        let mut j = vec![0u8; 0x100];
        j[..8].copy_from_slice(linux::JOURNAL_MAGIC);
        j[0x58..0x60].copy_from_slice(&0x100u64.to_le_bytes());
        j[0x60..0x68].copy_from_slice(&arena.to_le_bytes());
        let object = |kind: u8, body: &[u8]| {
            let mut o = vec![kind, 0, 0, 0, 0, 0, 0, 0];
            o.extend_from_slice(&(16 + body.len() as u64).to_le_bytes());
            o.extend_from_slice(body);
            o.resize(o.len().div_ceil(8) * 8, 0);
            o
        };
        let mut items = Vec::new();
        for f in fields {
            items.extend_from_slice(&(j.len() as u64).to_le_bytes());
            items.extend_from_slice(&[0u8; 8]);
            j.extend(object(1, &[&[0u8; 48][..], f.as_bytes()].concat()));
        }
        let mut entry = Vec::new();
        entry.extend_from_slice(&1u64.to_le_bytes());
        entry.extend_from_slice(&realtime.to_le_bytes());
        entry.extend_from_slice(&[0u8; 32]);
        entry.extend(items);
        j.extend(object(3, &entry));
        j
    }

    /// The header of a journal says how long the file is, and journald asks for the file
    /// eight megabytes at a time: most of that length holds no object yet, and on a disk the
    /// clusters after the first run are another file's. Only the objects that follow the
    /// header one after the other are the journal: they are what is written out and what
    /// the scan steps over. What lies after them is scanned like the rest of the disk, and
    /// eight bytes that only look like a header hide nothing.
    #[test]
    fn a_journal_is_carved_as_far_as_its_objects_go_and_hides_nothing_after_them() {
        let sudo = |user: &str, command: &str| vec!["_COMM=sudo".to_string(), "_HOSTNAME=web01".to_string(), format!("MESSAGE={user} : TTY=pts/0 ; PWD=/home/{user} ; USER=root ; COMMAND={command}")];
        let fields = |v: &[String]| -> Vec<u8> { journal(8 << 20, &v.iter().map(|s| s.as_str()).collect::<Vec<_>>(), 1_793_091_662_000_000) };
        let (first, second) = (fields(&sudo("alice", "/usr/bin/id -u")), fields(&sudo("bob", "/usr/bin/cat /etc/shadow")));
        let mut disk = vec![0u8; 4 << 20];
        let mut put = |at: usize, bytes: &[u8]| disk[at..at + bytes.len()].copy_from_slice(bytes);
        put(0x10000, &first);
        // inside the eight megabytes the first header speaks of: a line of an access log, a
        // line of the program compatibility log, and a second journal
        put(0x80000, b"10.0.0.9 - - [23/Sep/2026:15:54:00 +0200] \"POST /up.php HTTP/1.1\" 200 12\n");
        put(0x90000, b"C:\\Tools\\procexp64.exe|2026-10-27 09:01:02.123\r\n");
        put(0x100000, &second);
        // eight bytes that look like a header, a length of a gigabyte, and no object after them
        let mut fake = journal(1 << 30, &[], 0)[..0x100].to_vec();
        fake.extend_from_slice(b"the signature of a journal file is LPKSHHRH, said a manual page");
        put(0x200000, &fake);
        put(0x280000, b"10.0.0.9 - - [23/Sep/2026:15:55:00 +0200] \"POST /sh.php HTTP/1.1\" 200 12\n");

        let out_dir = std::env::temp_dir().join(format!("caarea_carve_journal_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&out_dir);
        let mut src = MemorySource::from_bytes(disk.clone(), "disk.img");
        let out = carve_source(&mut src, &out_dir, &HashSet::new(), &HashSet::new(), None, "web01", true, true, true);
        assert_eq!((out.stats.journals, out.stats.web_lines), (2, 2), "{}", out.summary());
        let journals: Vec<&(PathBuf, Provenance)> = out.dirs.iter().filter(|(d, _)| d.file_name().is_some_and(|n| n.to_string_lossy().starts_with("journal_"))).collect();
        assert_eq!(journals.iter().map(|(_, p)| p.detail.clone()).collect::<Vec<_>>(), [format!("@0x10000 journal {} bytes", first.len()), format!("@0x100000 journal {} bytes", second.len())], "the bytes of its objects, not the eight megabytes of its header");
        let mut commands = Vec::new();
        for (dir, _) in &journals {
            let file = dir.join("var").join("log").join("journal").join("carved");
            let file = std::fs::read_dir(&file).unwrap().next().unwrap().unwrap().path();
            let rows = crate::parsers::linux::journald::parse_file(&file, "web01");
            commands.push(rows.iter().map(|e| (e.artifact.clone(), e.subject_username.clone(), e.commandline.clone().unwrap_or_default())).collect::<Vec<_>>());
        }
        assert_eq!(
            commands,
            vec![
                vec![("linux:journal:sudo".to_string(), "alice".to_string(), "/usr/bin/id -u (CWD: /home/alice)".to_string())],
                vec![("linux:journal:sudo".to_string(), "bob".to_string(), "/usr/bin/cat /etc/shadow (CWD: /home/bob)".to_string())],
            ],
            "each journal gives its own entry, once"
        );
        // a Windows source carves no journal, and a journal header still hides nothing there
        let other = std::env::temp_dir().join(format!("caarea_carve_journal_win_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&other);
        let mut src = MemorySource::from_bytes(disk, "disk.img");
        let out = carve_source(&mut src, &other, &HashSet::new(), &HashSet::new(), None, "WS01", false, true, true);
        assert_eq!((out.stats.journals, out.stats.pca_lines), (0, 1), "{}", out.summary());
        for d in [out_dir, other] {
            let _ = std::fs::remove_dir_all(&d);
        }
    }

}
