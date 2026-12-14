//! Text structures carved from raw bytes: the ones that carry a full time in their own text
//! and prove themselves with no file system around them.
//!
//! * Windows Error Reporting reports (`Report.wer`): UTF-16LE, `Version=1`, `EventType=`,
//!   `EventTime=<FILETIME>` and the keys after them, taken whole.
//! * Defender support log lines (`MPLog-*.log`): `<ISO time>Z <text>`, UTF-16LE or UTF-8; only
//!   the lines the parser makes a row of from the line alone (a process the engine scanned
//!   for, a detection).
//! * Defender behaviour-monitoring blocks of the same log, UTF-16LE: the lines from `BEGIN BM
//!   telemetry` to `END BM telemetry`. A block has no time in front; it names a process by its
//!   image, its PID and its creation time, and only a block that holds the three is kept.
//! * Program Compatibility Assistant lines: `<path>|<time>` of `PcaAppLaunchDic.txt` and
//!   `<time>|<type>|<path>|...` of `PcaGeneralDb*.txt`, in either encoding.
//! * Web access log lines (Linux sources only): common or combined log format with a zone in
//!   the time, `[23/Sep/2026:15:51:56 +0000]`; only the requests the parser makes a row of.
//!
//! Each candidate is found from a short fixed part (`memchr`/`memmem`), bounded in length,
//! checked against its fixed shape and then given to the parser of the live file: what that
//! parser would not turn into a row is not kept. What is kept is written under the carve
//! output folder as the file the normal pipeline reads (`.../WER/ReportArchive/<x>/Report.wer`,
//! `.../Support/MPLog-carved.log`, `Windows/appcompat/pca/Pca*.txt`, `var/log/.../access.log`),
//! so the rows are the parser's own and a carved copy of a live line folds into it.
//!
//! The same text is looked for inside the clusters NTFS wrote for a compressed file (`lznt1`):
//! where a sector starts like the first chunk of compressed UTF-16 text, the unit is inflated
//! and its text is read by the same carvers. What they keep goes to folders of its own
//! (`wer_lznt1_carved`, `mplog_lznt1_carved`, `pca_lznt1_carved`), so the rows say they were
//! read from compressed clusters, with the offset of those clusters.
//!
//! Lines are deduplicated by content hash and go to disk once a few megabytes are waiting, so
//! a disk full of logs does not sit in memory. A line or a report cut by the end of a block is
//! seen whole: the end of each block is kept and read again in front of the next one.

use std::collections::HashSet;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

use blockcarve::{FILETIME_2000, FILETIME_2040};
use memchr::memmem::Finder;

use super::lznt1;
use crate::parsers::evtx::Event;
use crate::parsers::linux::web::AccessLog;
use crate::parsers::linux::HostTimezone;
use crate::parsers::windows::{mplog, pca, wer};

/// Bytes of each block kept for the next one: twice the longest line carved.
const LINE_TAIL: usize = 32 << 10;
/// Longest report taken, in bytes of UTF-16 (a report lists every module loaded).
const WER_MAX: usize = 1 << 20;
/// Reports written per source; the rest are counted and left.
const WER_MAX_REPORTS: usize = 50_000;
/// Longest Defender log line, in characters.
const MPLOG_MAX_CHARS: usize = 4096;
/// Longest behaviour-monitoring block, in bytes of UTF-16 (the longest of a real log is under
/// 4 KB). Not more than [`LINE_TAIL`], so a block cut by the end of a read is whole in the next.
const BM_MAX: usize = 16 << 10;
const BM_BEGIN: &str = "BEGIN BM telemetry";
const BM_END: &str = "END BM telemetry";
/// Longest path in a PCA line (the long-path limit is not used by what PCA records).
const PCA_PATH_MAX: usize = 520;
/// Longest `PcaGeneralDb` line, in characters.
const PCA_LINE_MAX: usize = 2048;
/// Longest access log line, in bytes, and the longest part before the time (host, ident, user).
const WEB_LINE_MAX: usize = 8192;
const WEB_PREFIX_MAX: usize = 512;
/// Bytes of lines a sink holds before it writes them out.
const SINK_MEMORY: usize = 4 << 20;
/// Content hashes a sink remembers. Past it a repeated line is written again: the rows of one
/// synthetic file share their provenance, so the usual deduplication folds them.
const SEEN_MAX: usize = 1 << 20;

/// One synthetic file being filled: validated lines, each once, written out as they pile up.
struct Sink {
    /// The folder handed to the parsers.
    root: PathBuf,
    /// The file, under `root`, in the layout the parser routes.
    path: PathBuf,
    waiting: Vec<u8>,
    memory: usize,
    file: Option<BufWriter<File>>,
    seen: HashSet<u64>,
    count: usize,
    first: Option<u64>,
    failed: bool,
}

impl Sink {
    fn new(root: PathBuf, relative: &[&str]) -> Sink {
        let mut path = root.clone();
        for part in relative {
            path.push(part);
        }
        Sink { root, path, waiting: Vec::new(), memory: SINK_MEMORY, file: None, seen: HashSet::new(), count: 0, first: None, failed: false }
    }

    /// Keeps `line` (found at `offset`) unless the same line was kept before.
    fn push(&mut self, offset: u64, line: &str) {
        let h = blockcarve::content_hash(line.as_bytes());
        if self.seen.contains(&h) {
            return;
        }
        if self.seen.len() < SEEN_MAX {
            self.seen.insert(h);
        }
        self.count += 1;
        self.first = Some(self.first.map_or(offset, |f| f.min(offset)));
        self.waiting.extend_from_slice(line.as_bytes());
        self.waiting.push(b'\n');
        if self.waiting.len() >= self.memory {
            self.flush();
        }
    }

    fn flush(&mut self) {
        if self.waiting.is_empty() || self.failed {
            self.waiting.clear();
            return;
        }
        if self.file.is_none() {
            let made = self.path.parent().map(std::fs::create_dir_all).transpose().and_then(|_| File::create(&self.path));
            match made {
                Ok(f) => self.file = Some(BufWriter::new(f)),
                Err(_) => self.failed = true,
            }
        }
        if let Some(f) = self.file.as_mut() {
            if f.write_all(&self.waiting).and_then(|_| f.flush()).is_err() {
                self.failed = true;
            }
        }
        self.waiting.clear();
    }

    /// Writes what is left; the number of lines in the file, 0 when there is none.
    fn finish(&mut self) -> usize {
        self.flush();
        self.file = None;
        if self.failed {
            0
        } else {
            self.count
        }
    }
}

/// What the carver wrote for one kind of structure: the folder to parse, the offset of the
/// first structure in it, how many it holds.
pub struct CarvedText {
    pub dir: PathBuf,
    pub first_offset: u64,
    pub count: usize,
    /// `report(s)`, `line(s)`: the word for `count`.
    pub unit: &'static str,
}

/// How a buffer sits in the source.
#[derive(Clone, Copy)]
struct Ctx {
    /// The buffer starts where a line can only start: the first byte of the source, or the
    /// first after a gap.
    fresh: bool,
    /// Nothing follows the buffer: a line that runs to its end ends there.
    last: bool,
    /// Only what starts at or before this index is taken (the rest is another buffer's).
    upto: usize,
}

/// Where a line starts or ends.
enum Edge {
    At(usize),
    /// The buffer ended first, at this index.
    Open(usize),
    /// Longer than allowed.
    Long,
}

fn is_line_byte(b: u8) -> bool {
    b >= 0x20 || b == b'\t'
}

fn unit(buf: &[u8], i: usize) -> u16 {
    u16::from_le_bytes([buf[i], buf[i + 1]])
}

/// A UTF-16 unit of a line: not a control, not a byte-order mark.
fn is_line_unit(u: u16) -> bool {
    u == 9 || (u >= 0x20 && u != 0xFEFF && u < 0xFFFE)
}

/// A UTF-16 unit of a text of several lines.
fn is_text_unit(u: u16) -> bool {
    is_line_unit(u) || u == 13 || u == 10
}

/// End of the line that holds `from`: the first byte that is not text.
fn end8(buf: &[u8], from: usize, max: usize) -> Edge {
    let stop = buf.len().min(from + max + 1);
    match buf[from..stop].iter().position(|&b| !is_line_byte(b)) {
        Some(i) => Edge::At(from + i),
        None if buf.len() - from > max => Edge::Long,
        None => Edge::Open(buf.len()),
    }
}

/// Start of the line that ends before `at`: after the last byte that is not text.
fn start8(buf: &[u8], at: usize, max: usize) -> Edge {
    let low = at.saturating_sub(max);
    match buf[low..at].iter().rposition(|&b| !is_line_byte(b)) {
        Some(i) => Edge::At(low + i + 1),
        None if low == 0 => Edge::Open(0),
        None => Edge::Long,
    }
}

/// [`end8`] for UTF-16LE units aligned with `from`; `text` also takes line breaks (a whole
/// file, not a line).
fn end16(buf: &[u8], from: usize, max_units: usize, text: bool) -> Edge {
    let mut i = from;
    let mut n = 0usize;
    loop {
        if i + 2 > buf.len() {
            return Edge::Open(i);
        }
        let u = unit(buf, i);
        if !(if text { is_text_unit(u) } else { is_line_unit(u) }) {
            return Edge::At(i);
        }
        n += 1;
        if n > max_units {
            return Edge::Long;
        }
        i += 2;
    }
}

/// [`start8`] for UTF-16LE units aligned with `at`.
fn start16(buf: &[u8], at: usize, max_units: usize) -> Edge {
    let mut i = at;
    let mut n = 0usize;
    loop {
        if i < 2 {
            return Edge::Open(i);
        }
        if !is_line_unit(unit(buf, i - 2)) {
            return Edge::At(i);
        }
        n += 1;
        if n > max_units {
            return Edge::Long;
        }
        i -= 2;
    }
}

impl Ctx {
    fn start(&self, e: Edge) -> Option<usize> {
        match e {
            Edge::At(i) => Some(i),
            Edge::Open(i) if self.fresh => Some(i),
            _ => None,
        }
        .filter(|&s| s <= self.upto)
    }

    fn end(&self, e: Edge) -> Option<usize> {
        match e {
            Edge::At(i) => Some(i),
            Edge::Open(i) if self.last => Some(i),
            _ => None,
        }
    }

    /// Is `s` the first byte of a line: after a line break or binary bytes, or after a UTF-8
    /// byte-order mark?
    fn line_starts8(&self, buf: &[u8], s: usize) -> bool {
        if s == 0 {
            return self.fresh;
        }
        !is_line_byte(buf[s - 1]) || (s >= 3 && buf[s - 3..s] == [0xEF, 0xBB, 0xBF])
    }

    fn line_starts16(&self, buf: &[u8], s: usize) -> bool {
        if s < 2 {
            return self.fresh;
        }
        !is_line_unit(unit(buf, s - 2))
    }
}

/// Does `bytes` have the shape of `mask`: `d` a digit, `a` a letter, `s` a sign, anything else
/// itself?
fn shaped8(bytes: &[u8], mask: &[u8]) -> bool {
    bytes.len() == mask.len()
        && bytes.iter().zip(mask).all(|(&b, &m)| match m {
            b'd' => b.is_ascii_digit(),
            b'a' => b.is_ascii_alphabetic(),
            b's' => b == b'+' || b == b'-',
            _ => b == m,
        })
}

/// [`shaped8`] for UTF-16LE text of ASCII characters.
fn shaped16(bytes: &[u8], mask: &[u8]) -> bool {
    bytes.len() == mask.len() * 2 && bytes.chunks_exact(2).zip(mask).all(|(c, &m)| c[1] == 0 && shaped8(&c[..1], &[m]))
}

fn utf16_string(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    String::from_utf16_lossy(&units)
}

fn utf16_bytes(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
}

/// The time of a PCA line: `2026-10-27 09:01:02.123`.
const PCA_TIME: &[u8] = b"dddd-dd-dd dd:dd:dd.ddd";
/// The time of an access log line, between the brackets: `23/Sep/2026:15:51:56 +0000`.
const WEB_TIME: &[u8] = b"dd/aaa/dddd:dd:dd:dd sdddd";

/// A character of an ISO time (`2026-10-27T09:01:02.123Z`).
fn is_time_char(b: u8) -> bool {
    b.is_ascii_digit() || matches!(b, b'-' | b':' | b'.' | b'T')
}

/// Is this the path of a program, as PCA writes it: on a drive, on a share, or behind a
/// variable (`%programfiles%\...`)?
fn looks_like_path(path: &str) -> bool {
    let b = path.as_bytes();
    b.len() >= 4 && !path.contains('|') && ((b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\') || path.starts_with("\\\\") || b[0] == b'%')
}

/// Would the report parser make a row of this text, with a time of its own and a program
/// named? A report cut short still gives its row when the start that names both is there.
fn is_report(text: &str) -> bool {
    let m = wer::parse_text(text);
    let has = |k: &str| m.get(k).is_some_and(|v| !v.is_empty());
    let dated = m.get("EventTime").and_then(|v| v.parse::<u64>().ok()).is_some_and(|ft| (FILETIME_2000..FILETIME_2040).contains(&ft));
    has("EventType") && dated && (has("AppPath") || has("TargetAppId") || has("AppName") || has("Sig[0].Value"))
}

/// Can these inflated bytes be the next unit of a report: text from the first byte to the
/// zeros that end the file or to the end of the unit, and every whole line of it `Key=value`
/// with the key of a report (`Sig[0].Name`, `LoadedModule[12]`, `AppPath`)? The unit of
/// another text file that happens to follow is not taken for it.
fn continues_report(out: &[u8]) -> bool {
    let mut end = 0;
    while end + 2 <= out.len() && is_text_unit(unit(out, end)) {
        end += 2;
    }
    if end == 0 || out[end..].iter().any(|&b| b != 0) {
        return false;
    }
    let text = utf16_string(&out[..end]);
    // the first line started in the unit before, and the last one may end in the next
    let mut lines: Vec<&str> = text.split('\n').skip(1).collect();
    if end == out.len() {
        lines.pop();
    }
    let key = |k: &str| !k.is_empty() && k.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'[' | b']'));
    lines.iter().map(|l| l.trim()).filter(|l| !l.is_empty()).all(|l| l.split_once('=').is_some_and(|(k, _)| key(k)))
}

/// The rows the Defender parser makes of one behaviour-monitoring block read on its own, with
/// no log line before it to lend a time. The one place the carver calls the block parser:
/// `mplog::parse_text` gives a block its row through `mplog::bm_block_event`, and with no line
/// before the block the time of that row can only be the block's own `ProcessCreationTime`.
fn carved_block_rows(block: &str) -> Vec<Event> {
    mplog::parse_text(block, "", "")
}

/// Does this block prove itself: its lines name an image, a PID and a creation time between
/// 2000 and 2040, and the parser makes of it, alone, one behaviour-monitoring row with that
/// PID? A block that lost one of the three to a cut gives no row.
fn is_bm_block(block: &str) -> bool {
    let value = |key: &str| block.lines().find_map(|l| l.strip_prefix(key)).map(str::trim).filter(|v| !v.is_empty());
    let pid = value("ProcessID:").and_then(|v| v.parse::<u32>().ok()).filter(|&p| p != 0);
    let created = value("ProcessCreationTime:").and_then(|v| v.parse::<u64>().ok()).filter(|ft| (FILETIME_2000..FILETIME_2040).contains(ft));
    if value("ImagePath:").is_none() || created.is_none() {
        return false;
    }
    let rows = carved_block_rows(block);
    rows.len() == 1 && rows[0].artifact == "defender:mplog:bm" && pid == Some(rows[0].pid) && !rows[0].processname.is_empty()
}

/// The synthetic files of one family of lines.
struct Lines {
    mplog: Sink,
    pca_launch: Sink,
    pca_general: Sink,
}

impl Lines {
    /// `tag` goes in the folder names: `mplog_carved`, `mplog_lznt1_carved`.
    fn new(out_dir: &Path, tag: &str) -> Lines {
        let pca = out_dir.join(format!("pca_{tag}"));
        Lines {
            mplog: Sink::new(out_dir.join(format!("mplog_{tag}")), &["ProgramData", "Microsoft", "Windows Defender", "Support", "MPLog-carved.log"]),
            pca_launch: Sink::new(pca.clone(), &["Windows", "appcompat", "pca", "PcaAppLaunchDic.txt"]),
            pca_general: Sink::new(pca, &["Windows", "appcompat", "pca", "PcaGeneralDb0.txt"]),
        }
    }

    /// Closes the files and adds the folders that hold something; `packed` says the lines
    /// were read from compressed clusters.
    fn finish(&mut self, packed: bool, out: &mut Vec<CarvedText>) {
        let unit = if packed { "line(s) from compressed clusters" } else { "line(s)" };
        let n = self.mplog.finish();
        if n > 0 {
            out.push(CarvedText { dir: self.mplog.root.clone(), first_offset: self.mplog.first.unwrap_or(0), count: n, unit });
        }
        let (launch, general) = (self.pca_launch.finish(), self.pca_general.finish());
        if launch + general > 0 {
            let first = [self.pca_launch.first.filter(|_| launch > 0), self.pca_general.first.filter(|_| general > 0)].into_iter().flatten().min().unwrap_or(0);
            out.push(CarvedText { dir: self.pca_launch.root.clone(), first_offset: first, count: launch + general, unit });
        }
    }
}

/// The text structures of one source. Fed block after block by the scanner; [`TextCarve::finish`]
/// closes the files and names the folders to parse.
pub struct TextCarve {
    out_dir: PathBuf,
    linux: bool,
    wer_start: Finder<'static>,
    bm_begin: Finder<'static>,
    bm_end: Finder<'static>,
    iso_end16: Finder<'static>,
    iso_end8: Finder<'static>,
    web_time_end: Finder<'static>,
    access: Option<AccessLog>,
    utc: HostTimezone,
    wer_seen: HashSet<u64>,
    wer_first: Option<u64>,
    /// Reports written.
    pub wer_reports: usize,
    /// Reports found past [`WER_MAX_REPORTS`], not written.
    pub wer_left: usize,
    /// Reports of [`TextCarve::wer_reports`] read from compressed clusters, and the first.
    wer_packed: usize,
    wer_packed_first: Option<u64>,
    lines: Lines,
    /// The lines read from compressed clusters.
    packed_lines: Lines,
    /// Offset of the compressed clusters whose text is being read: what is kept is theirs.
    packed: Option<u64>,
    /// Compressed clusters before this offset were read.
    packed_until: u64,
    /// Where the units start that wait for the next block, to be read again before that.
    packed_waiting: Vec<u64>,
    web: Sink,
    /// The end of the last block, to read in front of the next one.
    tail: Vec<u8>,
    tail_base: u64,
    tail_fresh: bool,
    /// The tail was made longer to hold the start of a report.
    tail_has_report: bool,
    /// Start of a report the buffer in hand ended inside.
    open_report: Option<usize>,
}

impl TextCarve {
    /// `linux`: also look for the structures of a Linux host (access logs).
    pub fn new(out_dir: &Path, linux: bool) -> TextCarve {
        TextCarve {
            out_dir: out_dir.to_path_buf(),
            linux,
            wer_start: Finder::new(&utf16_bytes("Version=1\r\nEventType=")).into_owned(),
            bm_begin: Finder::new(&utf16_bytes(BM_BEGIN)).into_owned(),
            bm_end: Finder::new(&utf16_bytes(BM_END)).into_owned(),
            iso_end16: Finder::new(&utf16_bytes("Z ")).into_owned(),
            iso_end8: Finder::new(b"Z ").into_owned(),
            web_time_end: Finder::new(b"] \"").into_owned(),
            access: AccessLog::new(),
            utc: HostTimezone::utc(),
            wer_seen: HashSet::new(),
            wer_first: None,
            wer_reports: 0,
            wer_left: 0,
            wer_packed: 0,
            wer_packed_first: None,
            lines: Lines::new(out_dir, "carved"),
            packed_lines: Lines::new(out_dir, "lznt1_carved"),
            packed: None,
            packed_until: 0,
            packed_waiting: Vec::new(),
            web: Sink::new(out_dir.join("web_carved"), &["var", "log", "carved", "access.log"]),
            tail: Vec::new(),
            tail_base: 0,
            tail_fresh: false,
            tail_has_report: false,
            open_report: None,
        }
    }

    /// Defender log lines kept; a behaviour-monitoring block counts as one.
    pub fn mplog_lines(&self) -> usize {
        self.lines.mplog.count + self.packed_lines.mplog.count
    }

    pub fn pca_lines(&self) -> usize {
        self.lines.pca_launch.count + self.lines.pca_general.count + self.packed_lines.pca_launch.count + self.packed_lines.pca_general.count
    }

    /// Reports and lines, of the counts above, read from compressed clusters.
    pub fn packed_count(&self) -> usize {
        self.wer_packed + self.packed_lines.mplog.count + self.packed_lines.pca_launch.count + self.packed_lines.pca_general.count
    }

    pub fn web_lines(&self) -> usize {
        self.web.count
    }

    /// Scans one block. Blocks that follow each other in the source are joined: a structure
    /// that starts in one and ends in the next is read whole.
    pub fn scan_block(&mut self, base: u64, block: &[u8]) {
        if block.is_empty() {
            return;
        }
        let follows = !self.tail.is_empty() && self.tail_base + self.tail.len() as u64 == base;
        if !self.tail.is_empty() && !follows {
            // a gap in the source: what was waiting for more ends where the gap starts
            self.close_tail();
        }
        let mut joint: Vec<u8> = Vec::new();
        let mut joint_base = base;
        self.open_report = None;
        if follows {
            // the end of the last block with the start of this one: what starts in the first
            // part and was cut by the end of the block is whole here
            let head = if self.tail_has_report { WER_MAX } else { LINE_TAIL }.min(block.len());
            joint = std::mem::take(&mut self.tail);
            let tail_len = joint.len();
            joint.extend_from_slice(&block[..head]);
            joint_base = self.tail_base;
            self.scan(joint_base, &joint, Ctx { fresh: self.tail_fresh, last: false, upto: tail_len });
        }
        // a report that started in the last block and is still open at the end of this one
        let open_before = self.open_report.take();
        let fresh = !follows;
        self.scan(base, block, Ctx { fresh, last: false, upto: usize::MAX });

        // what the next block is read behind: the last lines, from the start of a report the
        // block ended inside when there is one
        if block.len() < LINE_TAIL && follows {
            // a short block: keep the end of the two together
            joint.truncate((base - joint_base) as usize);
            joint.extend_from_slice(block);
            let lines = joint.len().saturating_sub(2 * LINE_TAIL);
            let report = open_before.filter(|&p| joint.len() - p <= WER_MAX);
            let from = report.map_or(lines, |p| p.min(lines));
            self.tail_has_report = report.is_some() || self.open_report.is_some();
            self.tail_fresh = self.tail_fresh && from == 0;
            self.tail_base = joint_base + from as u64;
            self.tail = joint.split_off(from);
            return;
        }
        let keep = block.len().saturating_sub(LINE_TAIL);
        let report = self.open_report.filter(|&p| block.len() - p <= WER_MAX);
        let from = report.map_or(keep, |p| p.min(keep));
        self.tail_has_report = report.is_some();
        self.tail = block[from..].to_vec();
        self.tail_base = base + from as u64;
        self.tail_fresh = fresh && from == 0;
    }

    /// Reads the kept end of the last block as the end of the source (or of a run of it).
    fn close_tail(&mut self) {
        let tail = std::mem::take(&mut self.tail);
        if !tail.is_empty() {
            self.scan(self.tail_base, &tail, Ctx { fresh: self.tail_fresh, last: true, upto: usize::MAX });
        }
        self.tail_has_report = false;
    }

    /// Closes the files. The folders to parse, in a fixed order.
    pub fn finish(&mut self) -> Vec<CarvedText> {
        self.close_tail();
        let mut out = Vec::new();
        if self.wer_reports > self.wer_packed {
            out.push(CarvedText { dir: self.out_dir.join("wer_carved"), first_offset: self.wer_first.unwrap_or(0), count: self.wer_reports - self.wer_packed, unit: "report(s)" });
        }
        if self.wer_packed > 0 {
            out.push(CarvedText { dir: self.out_dir.join("wer_lznt1_carved"), first_offset: self.wer_packed_first.unwrap_or(0), count: self.wer_packed, unit: "report(s) from compressed clusters" });
        }
        self.lines.finish(false, &mut out);
        self.packed_lines.finish(true, &mut out);
        let n = self.web.finish();
        if n > 0 {
            out.push(CarvedText { dir: self.web.root.clone(), first_offset: self.web.first.unwrap_or(0), count: n, unit: "line(s)" });
        }
        out
    }

    fn scan(&mut self, base: u64, buf: &[u8], ctx: Ctx) {
        self.scan_reports(base, buf, ctx);
        self.scan_mplog(base, buf, ctx);
        self.scan_bm(base, buf, ctx);
        self.scan_pca(base, buf, ctx);
        if self.linux {
            self.scan_web(base, buf, ctx);
        }
        self.scan_packed(base, buf, ctx);
    }

    /// Looks at the start of each sector for the clusters of a compressed file that holds
    /// UTF-16 text ([`lznt1::starts_text`]), inflates the unit that starts there and reads its
    /// text. A unit is read once: one that ends past the buffer waits for the next block.
    fn scan_packed(&mut self, base: u64, buf: &[u8], ctx: Ctx) {
        let sector = lznt1::SECTOR;
        let mut pos = ((sector as u64 - base % sector as u64) % sector as u64) as usize;
        while pos + 12 <= buf.len() && pos <= ctx.upto {
            let at = pos;
            pos += sector;
            let here = base + at as u64;
            if (here < self.packed_until && !self.packed_waiting.contains(&here)) || !lznt1::starts_text(&buf[at..]) {
                continue;
            }
            let unit = lznt1::read_unit(buf, at);
            let (mut out, mut end, mut open) = (unit.out, unit.end, unit.open);
            // a report longer than one unit: the next unit of the file starts on the next
            // cluster when the file was written in one piece (ntfs-3g, a volume put in order),
            // or sixteen clusters after the start of this one, where Windows writes it: it
            // keeps for each unit the room of its sixteen clusters and gives back what the
            // compression saved. Only a report is followed: its
            // start says what it is, it is written whole at once, and its lines have a shape
            // the next unit must keep. The units of a log that grows can lie between those of
            // another, and a line made of two is not wanted.
            let mut more = out.len() == lznt1::UNIT && out[2..].starts_with(self.wer_start.needle());
            let mut unit_at = at;
            while more && !open && out.len() < WER_MAX && out[out.len() - 2..] != [0, 0] {
                let cluster = lznt1::CHUNK as u64;
                let next = end + ((cluster - (base + end as u64) % cluster) % cluster) as usize;
                more = false;
                for place in [next, unit_at + lznt1::UNIT] {
                    let unit = lznt1::read_unit(buf, place);
                    open = unit.open;
                    if open {
                        break;
                    }
                    if unit.out.len() == lznt1::UNIT && continues_report(&unit.out) {
                        out.extend_from_slice(&unit.out);
                        (end, unit_at, more) = (unit.end, place, true);
                        break;
                    }
                }
            }
            if open && !ctx.last {
                // the buffer ends inside it: read again with the next one, though a unit
                // after it in this buffer is read now
                self.open_report = Some(self.open_report.map_or(at, |p| p.min(at)));
                self.packed_waiting.retain(|&w| w != here && w + 2 * WER_MAX as u64 > here);
                self.packed_waiting.push(here);
                continue;
            }
            let waited = self.packed_waiting.contains(&here);
            self.packed_waiting.retain(|&w| w != here);
            if out.is_empty() {
                continue;
            }
            // one that waited is read behind units already read: they are not read twice
            self.packed_until = if waited { self.packed_until.max(base + end as u64) } else { base + end as u64 };
            self.scan_inflated(here, &out);
        }
    }

    /// Reads the text of inflated units found at `offset`. The text of a file ends where the
    /// zeros that fill its last unit start; text that ends any other way was cut (the next
    /// clusters are another file's, or the next unit is elsewhere) and is read up to its last
    /// line break: half a line is not a line.
    fn scan_inflated(&mut self, offset: u64, out: &[u8]) {
        let starts_file = out.starts_with(&[0xFF, 0xFE]);
        let start = if starts_file { 2 } else { 0 };
        let mut end = start;
        while end + 2 <= out.len() && is_text_unit(unit(out, end)) {
            end += 2;
        }
        let whole = end < out.len() && out[end..].iter().all(|&b| b == 0);
        if !whole {
            while end > start && unit(out, end - 2) != 10 {
                end -= 2;
            }
        }
        if end <= start {
            return;
        }
        // a unit that does not start the file starts inside a line
        let ctx = Ctx { fresh: starts_file, last: true, upto: usize::MAX };
        let text = &out[..end];
        self.packed = Some(offset);
        self.scan_reports(offset, text, ctx);
        self.scan_mplog(offset, text, ctx);
        self.scan_bm(offset, text, ctx);
        self.scan_pca(offset, text, ctx);
        self.packed = None;
    }

    /// `Version=1\r\nEventType=` in UTF-16LE starts a report; it runs while the text does.
    fn scan_reports(&mut self, base: u64, buf: &[u8], ctx: Ctx) {
        let starts: Vec<usize> = self.wer_start.find_iter(buf).collect();
        for pos in starts {
            if pos > ctx.upto {
                continue;
            }
            let end = match end16(buf, pos, WER_MAX / 2, true) {
                Edge::At(i) => i,
                Edge::Open(i) if ctx.last => i,
                Edge::Open(_) => {
                    // the block ends inside it: read again with the next one
                    self.open_report = Some(self.open_report.map_or(pos, |p| p.min(pos)));
                    continue;
                }
                Edge::Long => continue,
            };
            let raw = &buf[pos..end];
            if !is_report(&utf16_string(raw)) || !self.wer_seen.insert(blockcarve::content_hash(raw)) {
                continue;
            }
            if self.wer_reports >= WER_MAX_REPORTS {
                self.wer_left += 1;
                continue;
            }
            // a report read from compressed clusters is at the offset of those clusters
            let (offset, folder, name) = match self.packed {
                Some(at) if pos <= 2 => (at, "wer_lznt1_carved", format!("carved_{:012x}", at)),
                Some(at) => (at, "wer_lznt1_carved", format!("carved_{:012x}_{:x}", at, pos)),
                None => (base + pos as u64, "wer_carved", format!("carved_{:012x}", base + pos as u64)),
            };
            let dir = self.out_dir.join(folder).join("ProgramData").join("Microsoft").join("Windows").join("WER").join("ReportArchive").join(name);
            let mut file = vec![0xFF, 0xFE];
            file.extend_from_slice(raw);
            if std::fs::create_dir_all(&dir).is_ok() && std::fs::write(dir.join("Report.wer"), file).is_ok() {
                self.wer_reports += 1;
                if self.packed.is_some() {
                    self.wer_packed += 1;
                    self.wer_packed_first = Some(self.wer_packed_first.map_or(offset, |f| f.min(offset)));
                } else {
                    self.wer_first = Some(self.wer_first.map_or(offset, |f| f.min(offset)));
                }
            }
        }
    }

    /// `Z ` ends the ISO time a Defender log line starts with.
    fn scan_mplog(&mut self, base: u64, buf: &[u8], ctx: Ctx) {
        // UTF-8
        let hits: Vec<usize> = self.iso_end8.find_iter(buf).collect();
        for p in hits {
            let mut s = p;
            while s > 0 && p - s < 40 && is_time_char(buf[s - 1]) {
                s -= 1;
            }
            // `2026-10-27T09:01:02Z` at least
            if p - s < 19 || buf[s + 4] != b'-' || s > ctx.upto || !ctx.line_starts8(buf, s) {
                continue;
            }
            let Some(end) = ctx.end(end8(buf, p + 2, MPLOG_MAX_CHARS)) else { continue };
            let line = String::from_utf8_lossy(&buf[s..end]).into_owned();
            self.keep_mplog(base + s as u64, &line);
        }
        // UTF-16LE
        let hits: Vec<usize> = self.iso_end16.find_iter(buf).collect();
        for p in hits {
            let mut s = p;
            while s >= 2 && p - s < 80 && buf[s - 1] == 0 && is_time_char(buf[s - 2]) {
                s -= 2;
            }
            if p - s < 38 || buf[s + 8] != b'-' || s > ctx.upto || !ctx.line_starts16(buf, s) {
                continue;
            }
            let Some(end) = ctx.end(end16(buf, p + 4, MPLOG_MAX_CHARS, false)) else { continue };
            let line = utf16_string(&buf[s..end]);
            self.keep_mplog(base + s as u64, &line);
        }
    }

    /// Keeps a Defender log line when the parser makes a row of it on its own.
    fn keep_mplog(&mut self, offset: u64, line: &str) {
        if mplog::parse_text(line, "", "").len() == 1 {
            let offset = self.packed.unwrap_or(offset);
            self.lines_mut().mplog.push(offset, line);
        }
    }

    /// The files what is kept now goes to: those of the compressed clusters being read, or
    /// those of the plain bytes.
    fn lines_mut(&mut self) -> &mut Lines {
        if self.packed.is_some() {
            &mut self.packed_lines
        } else {
            &mut self.lines
        }
    }

    /// `BEGIN BM telemetry` starts a behaviour-monitoring block of a Defender log, UTF-16LE;
    /// it runs to `END BM telemetry`, a few hundred characters on. The block is kept as it is
    /// when both are there. When the text stops first (the next cluster is another file's),
    /// the lines that are whole are kept under the same test: image, PID and creation time
    /// must all be among them. A block longer than [`BM_MAX`] is not one.
    fn scan_bm(&mut self, base: u64, buf: &[u8], ctx: Ctx) {
        let hits: Vec<usize> = self.bm_begin.find_iter(buf).collect();
        let begin_len = 2 * BM_BEGIN.len();
        for p in hits {
            // at the start of a line, or behind the time of one (`...Z BEGIN BM telemetry`)
            let timed = p >= 4 && buf[p - 4..p] == [b'Z', 0, b' ', 0];
            if p > ctx.upto || !(timed || ctx.line_starts16(buf, p)) {
                continue;
            }
            let stop = buf.len().min(p + BM_MAX);
            let mut e = p + begin_len;
            while e + 2 <= stop && is_text_unit(unit(buf, e)) {
                e += 2;
            }
            // a marker counts at the start of a line of the block
            let marker = |f: &Finder, from: usize| f.find_iter(&buf[from..e]).map(|i| from + i).find(|&i| (i - p) % 2 == 0 && unit(buf, i - 2) == 10);
            // the block ends at its end marker, or where the next block starts when the log
            // never closed it
            let limit = marker(&self.bm_begin, p + begin_len).unwrap_or(e);
            let text = match marker(&self.bm_end, p + begin_len).filter(|&q| q < limit) {
                Some(q) => utf16_string(&buf[p..q]),
                None => {
                    if limit == e && e + 2 > buf.len() && !ctx.last {
                        // the buffer ends inside it: the next one has it whole
                        continue;
                    }
                    if limit == e && e + 2 > stop && stop < buf.len() {
                        continue;
                    }
                    // cut: the lines that are whole
                    let mut cut = limit;
                    while cut > p && unit(buf, cut - 2) != 10 {
                        cut -= 2;
                    }
                    utf16_string(&buf[p..cut])
                }
            };
            // written closed, so that the lines after it in the file are not read as its own
            let mut block: String = text.lines().map(str::trim).filter(|l| !l.is_empty()).flat_map(|l| [l, "\n"]).collect();
            block.push_str(BM_END);
            if is_bm_block(&block) {
                let offset = self.packed.unwrap_or(base + p as u64);
                self.lines_mut().mplog.push(offset, &block);
            }
        }
    }

    /// `|` is in every PCA line, next to the time: after it (`PcaAppLaunchDic`) or before it
    /// (`PcaGeneralDb`).
    fn scan_pca(&mut self, base: u64, buf: &[u8], ctx: Ctx) {
        let n = buf.len();
        let t = PCA_TIME.len();
        for p in memchr::memchr_iter(b'|', buf) {
            let Some(&next) = buf.get(p + 1) else { continue };
            if next == b'2' {
                // <path>|<time>, ANSI or UTF-8
                if p + 1 + t <= n && shaped8(&buf[p + 1..p + 1 + t], PCA_TIME) && (if p + 1 + t == n { ctx.last } else { !is_line_byte(buf[p + 1 + t]) }) {
                    if let Some(s) = ctx.start(start8(buf, p, PCA_PATH_MAX)) {
                        let line = String::from_utf8_lossy(&buf[s..p + 1 + t]).into_owned();
                        self.keep_pca(base + s as u64, &line, true);
                    }
                }
            } else if next == 0 && buf.get(p + 2) == Some(&b'2') {
                // <path>|<time>, UTF-16LE
                let e = p + 2 + 2 * t;
                if e <= n && shaped16(&buf[p + 2..e], PCA_TIME) && (if e + 2 > n { ctx.last } else { !is_line_unit(unit(buf, e)) }) {
                    if let Some(s) = ctx.start(start16(buf, p, PCA_PATH_MAX)) {
                        let line = utf16_string(&buf[s..e]);
                        self.keep_pca(base + s as u64, &line, true);
                    }
                }
            }
            if p >= t && buf[p - 1].is_ascii_digit() && buf[p - 4] == b'.' {
                // <time>|<type>|<path>|..., ANSI or UTF-8
                let s = p - t;
                let digits = buf[p + 1..n.min(p + 3)].iter().take_while(|b| b.is_ascii_digit()).count();
                if s <= ctx.upto && digits > 0 && buf.get(p + 1 + digits) == Some(&b'|') && shaped8(&buf[s..p], PCA_TIME) && ctx.line_starts8(buf, s) {
                    if let Some(end) = ctx.end(end8(buf, p + 2 + digits, PCA_LINE_MAX)) {
                        let line = String::from_utf8_lossy(&buf[s..end]).into_owned();
                        self.keep_pca(base + s as u64, &line, false);
                    }
                }
            } else if next == 0 && p >= 2 * t && buf[p - 1] == 0 && buf[p - 2].is_ascii_digit() && buf[p - 8] == b'.' {
                // <time>|<type>|<path>|..., UTF-16LE
                let s = p - 2 * t;
                let digits = buf[p + 2..n.min(p + 6)].chunks_exact(2).take_while(|c| c[1] == 0 && c[0].is_ascii_digit()).count();
                let bar = p + 2 + 2 * digits;
                if s <= ctx.upto && digits > 0 && buf.get(bar..bar + 2) == Some(&[b'|', 0][..]) && shaped16(&buf[s..p], PCA_TIME) && ctx.line_starts16(buf, s) {
                    if let Some(end) = ctx.end(end16(buf, bar + 2, PCA_LINE_MAX, false)) {
                        let line = utf16_string(&buf[s..end]);
                        self.keep_pca(base + s as u64, &line, false);
                    }
                }
            }
        }
    }

    /// Keeps a PCA line when it names a program by its path and the parser makes its row.
    fn keep_pca(&mut self, offset: u64, line: &str, launch: bool) {
        let mut fields = line.split('|');
        let path = if launch { fields.next() } else { fields.nth(2) };
        if !path.is_some_and(looks_like_path) {
            return;
        }
        let name = if launch { "PcaAppLaunchDic.txt" } else { "PcaGeneralDb0.txt" };
        if pca::parse_text(line, name, "").len() == 1 {
            let offset = self.packed.unwrap_or(offset);
            let lines = self.lines_mut();
            if launch { &mut lines.pca_launch } else { &mut lines.pca_general }.push(offset, line);
        }
    }

    /// `] "` ends the time of an access log line and opens the request.
    fn scan_web(&mut self, base: u64, buf: &[u8], ctx: Ctx) {
        let hits: Vec<usize> = self.web_time_end.find_iter(buf).collect();
        let t = WEB_TIME.len();
        for p in hits {
            if p < t + 1 || buf[p - t - 1] != b'[' || !shaped8(&buf[p - t..p], WEB_TIME) {
                continue;
            }
            let bracket = p - t - 1;
            let Some(s) = ctx.start(start8(buf, bracket, WEB_PREFIX_MAX)) else { continue };
            let Some(end) = ctx.end(end8(buf, p + 3, WEB_LINE_MAX)) else { continue };
            // (a line that is not UTF-8 is skipped by the parser of the live file too)
            let Ok(line) = std::str::from_utf8(&buf[s..end]) else { continue };
            if self.access.as_ref().is_some_and(|a| a.event(line, "", &self.utc).is_some()) {
                self.web.push(base + s as u64, line);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::evtx::Event;

    fn out_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("caarea_textcarve_{}_{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    /// The columns the deduplication compares.
    fn key(e: &Event) -> (String, String, String, u32, String, String, String, Option<String>, String) {
        (e.timestamp.clone(), e.computer.clone(), e.artifact.clone(), e.pid, e.subject_username.clone(), e.target_username.clone(), e.processname.clone(), e.commandline.clone(), e.parentprocessname.clone())
    }

    /// Text between binary bytes, as a file's content sits on a disk.
    fn on_disk(parts: &[&[u8]]) -> Vec<u8> {
        let mut v = vec![0u8; 512];
        for p in parts {
            v.extend_from_slice(p);
            v.extend_from_slice(&[0u8; 512 - 7]);
            v.extend_from_slice(b"\x01\x02\x03\xff\xfe\x00\x00");
        }
        v
    }

    const REPORT: &str = "Version=1\r\nEventType=APPCRASH\r\nEventTime=134376925580654585\r\nReportType=2\r\nAppSessionGuid=00001658-0000-000c-1859-c2121a67dd01\r\nTargetAppId=W:0000f519!00006cbc!evil.exe\r\nIsFatal=1\r\nSig[0].Name=Application Name\r\nSig[0].Value=evil.exe\r\nSig[1].Name=Application Version\r\nSig[1].Value=1.0.0.0\r\nUI[2]=C:\\Temp\\evil.exe\r\nFriendlyEventName=Stopped working\r\nAppName=evil\r\nAppPath=C:\\Temp\\evil.exe\r\n";

    fn report_bytes() -> Vec<u8> {
        let mut v = vec![0xFF, 0xFE];
        v.extend(utf16_bytes(REPORT));
        v
    }

    #[test]
    fn a_report_is_carved_whole_and_gives_the_row_of_the_live_file() {
        let out = out_dir("wer");
        let disk = on_disk(&[&report_bytes()]);
        let mut t = TextCarve::new(&out, false);
        t.scan_block(0x4000, &disk);
        // the same bytes met again (a second copy on the disk) add nothing
        t.scan_block(0x90000, &disk);
        let made = t.finish();
        assert_eq!(made.len(), 1);
        assert_eq!((made[0].count, made[0].first_offset, made[0].unit), (1, 0x4000 + 514, "report(s)"));
        assert_eq!(t.wer_reports, 1);

        // the normal pipeline reads it, and the row is the live file's
        let live_dir = out.join("live").join("ProgramData").join("Microsoft").join("Windows").join("WER").join("ReportArchive").join("AppCrash_evil");
        std::fs::create_dir_all(&live_dir).unwrap();
        std::fs::write(live_dir.join("Report.wer"), report_bytes()).unwrap();
        let live = crate::parsers::windows::process_windows_target(&out.join("live"), true, Some("WS01"));
        let carved = crate::parsers::windows::process_windows_target(&made[0].dir, true, Some("WS01"));
        assert_eq!(live.len(), 1);
        assert_eq!(carved.iter().map(key).collect::<Vec<_>>(), live.iter().map(key).collect::<Vec<_>>());
        assert_eq!(carved[0].processname, "C:\\Temp\\evil.exe");
        assert_eq!(carved[0].timestamp, "2026-10-28T20:22:38.065458Z");
        let _ = std::fs::remove_dir_all(&out);
    }

    #[test]
    fn a_report_needs_its_own_time_and_a_program() {
        let out = out_dir("wer_strict");
        let enc = |s: &str| utf16_bytes(s);
        let no_time = enc("Version=1\r\nEventType=APPCRASH\r\nReportType=2\r\nAppPath=C:\\x.exe\r\n");
        let bad_time = enc("Version=1\r\nEventType=APPCRASH\r\nEventTime=12345\r\nAppPath=C:\\x.exe\r\n");
        let no_program = enc("Version=1\r\nEventType=APPCRASH\r\nEventTime=134376925580654585\r\nReportType=2\r\n");
        // the same words in UTF-8 are not a report
        let utf8 = REPORT.as_bytes().to_vec();
        let disk = on_disk(&[&no_time, &bad_time, &no_program, &utf8]);
        let mut t = TextCarve::new(&out, false);
        t.scan_block(0, &disk);
        assert!(t.finish().is_empty());
        assert!(!out.join("wer_carved").exists());
    }

    #[test]
    fn a_report_cut_by_the_end_of_a_block_is_seen_whole() {
        let disk = on_disk(&[&report_bytes()]);
        let whole = {
            let out = out_dir("wer_whole");
            let mut t = TextCarve::new(&out, false);
            t.scan_block(0, &disk);
            let made = t.finish();
            let f = std::fs::read(made[0].dir.join("ProgramData/Microsoft/Windows/WER/ReportArchive").join(format!("carved_{:012x}", 514)).join("Report.wer")).unwrap();
            let _ = std::fs::remove_dir_all(&out);
            f
        };
        assert_eq!(whole, report_bytes());
        // cut at every kind of place: in the fixed start, in the middle, one byte before the end
        for cut in [520, 530, 514 + 40, 700, 900, 514 + report_bytes().len() - 3, 514 + report_bytes().len() - 2] {
            let out = out_dir(&format!("wer_cut_{cut}"));
            let mut t = TextCarve::new(&out, false);
            t.scan_block(0, &disk[..cut]);
            t.scan_block(cut as u64, &disk[cut..]);
            let made = t.finish();
            assert_eq!(made.len(), 1, "cut at {cut}");
            assert_eq!(made[0].count, 1, "cut at {cut}");
            let f = std::fs::read(made[0].dir.join("ProgramData/Microsoft/Windows/WER/ReportArchive").join(format!("carved_{:012x}", 514)).join("Report.wer")).unwrap();
            assert_eq!(f, whole, "cut at {cut}");
            let _ = std::fs::remove_dir_all(&out);
        }
    }

    const MPLOG: &str = "2026-10-26T10:44:16.612Z ProductId: 2\r\n\
2026-10-27T09:01:02.123Z ProcessImageName: evil.exe, Pid: 4242, TotalTime: 15, Count: 3, MaxTime: 10, MaxTimeFile: \\Device\\x.dll, EstimatedImpact: 2%\r\n\
2026-10-27T09:02:00.000Z BEGIN BM telemetry\r\nImagePath:D:\\tools\\installer.exe\r\nEND BM telemetry\r\n\
2026-10-27T09:03:00.000Z DETECTION Virus:DOS/EICAR_Test_File file:C:\\Temp\\eicar.com\r\n";

    #[test]
    fn defender_lines_with_their_own_time_are_carved_in_both_encodings() {
        for utf16 in [true, false] {
            let out = out_dir(if utf16 { "mplog16" } else { "mplog8" });
            let bytes = if utf16 { [vec![0xFF, 0xFE], utf16_bytes(MPLOG)].concat() } else { MPLOG.as_bytes().to_vec() };
            let disk = on_disk(&[&bytes]);
            let mut t = TextCarve::new(&out, false);
            t.scan_block(0, &disk);
            t.scan_block(1 << 20, &disk);
            let made = t.finish();
            assert_eq!(made.len(), 1, "utf16 {utf16}");
            // the process line and the detection; not the line with no row, not the
            // behaviour-monitoring image (its time is another line's)
            assert_eq!(made[0].count, 2);
            assert_eq!(t.mplog_lines(), 2);
            let carved = crate::parsers::windows::process_windows_target(&made[0].dir, true, Some("WS01"));
            let live: Vec<Event> = mplog::parse_text(MPLOG, "MPLog-x.log", "WS01").into_iter().filter(|e| e.artifact != "defender:mplog:bm").collect();
            assert_eq!(carved.iter().map(key).collect::<Vec<_>>(), live.iter().map(key).collect::<Vec<_>>(), "utf16 {utf16}");
            let _ = std::fs::remove_dir_all(&out);
        }
    }

    #[test]
    fn a_line_cut_by_the_end_of_a_block_is_seen_whole_and_once() {
        let bytes = [vec![0xFF, 0xFE], utf16_bytes(MPLOG)].concat();
        let disk = on_disk(&[&bytes]);
        for cut in (514..514 + bytes.len()).step_by(7) {
            let out = out_dir("mplog_cut");
            let mut t = TextCarve::new(&out, false);
            t.scan_block(0, &disk[..cut]);
            t.scan_block(cut as u64, &disk[cut..]);
            let made = t.finish();
            assert_eq!(made.iter().map(|m| m.count).sum::<usize>(), 2, "cut at {cut}");
            let text = std::fs::read_to_string(made[0].dir.join("ProgramData/Microsoft/Windows Defender/Support/MPLog-carved.log")).unwrap();
            assert_eq!(text.lines().count(), 2, "cut at {cut}");
            assert!(text.lines().all(|l| l.ends_with("2%") || l.ends_with("eicar.com")), "cut at {cut}: {text}");
            let _ = std::fs::remove_dir_all(&out);
        }
        // three blocks, the middle one a few bytes long
        let out = out_dir("mplog_cut3");
        let mut t = TextCarve::new(&out, false);
        t.scan_block(0, &disk[..600]);
        t.scan_block(600, &disk[600..640]);
        t.scan_block(640, &disk[640..]);
        assert_eq!(t.finish().iter().map(|m| m.count).sum::<usize>(), 2);
        let _ = std::fs::remove_dir_all(&out);
    }

    #[test]
    fn a_line_that_only_starts_like_one_is_not_kept() {
        let out = out_dir("mplog_strict");
        let parts: [&[u8]; 4] = [
            // not at the start of a line
            b"xx 2026-10-27T09:01:02.123Z ProcessImageName: evil.exe, Pid: 1\n",
            // no time
            b"ProcessImageName: evil.exe, Pid: 1\n",
            // a time that is not one
            b"2026-13-45T99:01:02.123Z ProcessImageName: evil.exe, Pid: 1\n",
            // a line of another log
            b"2026-10-27T09:01:02.123Z INFO server started\n",
        ];
        let mut t = TextCarve::new(&out, false);
        t.scan_block(0, &on_disk(&parts));
        // longer than a line can be
        let mut long = b"\n2026-10-27T09:01:02.123Z ProcessImageName: ".to_vec();
        long.extend(std::iter::repeat_n(b'a', MPLOG_MAX_CHARS + 10));
        long.push(b'\n');
        t.scan_block(1 << 20, &long);
        assert!(t.finish().is_empty());
    }

    #[test]
    fn pca_lines_are_carved_from_both_files_in_both_encodings() {
        let dic = "C:\\Tools\\procexp64.exe|2026-10-27 09:01:02.123\r\n%programfiles%\\x\\y.exe|2026-10-27 09:01:03.000\r\n";
        let general = "2026-10-27 09:05:00.000|2|C:\\Temp\\x.exe|Tool|ACME|1.0|0006a1b2|0xc0000005\r\n2026-10-27 09:06:00.000|0|C:\\Temp\\setup.exe|||||\r\n";
        let live: Vec<Event> = pca::parse_text(dic, "PcaAppLaunchDic.txt", "WS01").into_iter().chain(pca::parse_text(general, "PcaGeneralDb0.txt", "WS01")).collect();
        assert_eq!(live.len(), 4);
        for utf16 in [false, true] {
            let out = out_dir(if utf16 { "pca16" } else { "pca8" });
            let enc = |s: &str| if utf16 { utf16_bytes(s) } else { s.as_bytes().to_vec() };
            let disk = on_disk(&[&enc(dic), &enc(general)]);
            let mut t = TextCarve::new(&out, false);
            t.scan_block(0x1000, &disk);
            let made = t.finish();
            assert_eq!(made.len(), 1);
            assert_eq!((made[0].count, made[0].first_offset), (4, 0x1000 + 512), "utf16 {utf16}");
            assert_eq!(t.pca_lines(), 4);
            let mut carved = crate::parsers::windows::process_windows_target(&made[0].dir, true, Some("WS01"));
            carved.sort_by_key(key);
            let mut want = live.clone();
            want.sort_by_key(key);
            assert_eq!(carved.iter().map(key).collect::<Vec<_>>(), want.iter().map(key).collect::<Vec<_>>(), "utf16 {utf16}");
            let _ = std::fs::remove_dir_all(&out);
        }
        // every cut of the block gives the same four lines
        let disk = on_disk(&[dic.as_bytes(), &utf16_bytes(general)]);
        for cut in (500..disk.len() - 500).step_by(11) {
            let out = out_dir("pca_cut");
            let mut t = TextCarve::new(&out, false);
            t.scan_block(0, &disk[..cut]);
            t.scan_block(cut as u64, &disk[cut..]);
            assert_eq!(t.finish().iter().map(|m| m.count).sum::<usize>(), 4, "cut at {cut}");
            let _ = std::fs::remove_dir_all(&out);
        }
    }

    #[test]
    fn a_bar_and_a_date_are_not_enough_for_a_pca_line() {
        let out = out_dir("pca_strict");
        let parts: [&[u8]; 5] = [
            // no path before the bar
            b"|2026-10-27 09:01:02.123\n",
            b"some words|2026-10-27 09:01:02.123\n",
            // the time does not end the line
            b"C:\\a\\b.exe|2026-10-27 09:01:02.123456 and more\n",
            // a table with dates, not a PCA line
            b"2026-10-27 09:05:00.000|22222|C:\\Temp\\x.exe\n",
            b"2026-10-27 09:05:00.000|2|not a path|x\n",
        ];
        let mut t = TextCarve::new(&out, false);
        t.scan_block(0, &on_disk(&parts));
        assert!(t.finish().is_empty());
    }

    const ACCESS: &str = "10.240.240.86 - - [23/Sep/2026:15:51:56 +0000] \"POST /rlif.jsp HTTP/1.1\" 200 4096 \"-\" \"curl/7.29.0\"\n\
10.240.240.86 - - [23/Sep/2026:15:52:00 +0000] \"GET /index.html HTTP/1.1\" 200 120 \"-\" \"-\"\n\
10.0.0.9 - bob [23/Sep/2026:15:54:00 +0200] \"GET /shell.php?cmd=whoami%3Bid HTTP/1.1\" 200 120\n\
10.0.0.9 - - [23/Sep/2026:15:54:01] \"POST /no-zone.php HTTP/1.1\" 200 120\n";

    #[test]
    fn access_log_lines_are_carved_on_linux_sources_only() {
        let disk = on_disk(&[ACCESS.as_bytes()]);
        let out = out_dir("web_windows");
        let mut t = TextCarve::new(&out, false);
        t.scan_block(0, &disk);
        assert!(t.finish().is_empty());

        let out = out_dir("web");
        let mut t = TextCarve::new(&out, true);
        t.scan_block(0, &disk);
        t.scan_block(1 << 20, &disk);
        let made = t.finish();
        assert_eq!(made.len(), 1);
        // the script and the command; not the plain GET, not the line whose time has no zone
        assert_eq!((made[0].count, t.web_lines()), (2, 2));
        let file = made[0].dir.join("var").join("log").join("carved").join("access.log");
        let carved = crate::parsers::linux::process_linux_file(&file, "WEB01");
        let live_file = out.join("live_access.log");
        std::fs::write(&live_file, ACCESS).unwrap();
        // the live file read in a zone that is not UTC: the lines with a zone give the same rows
        let madrid = HostTimezone::from_spec("Europe/Madrid").unwrap();
        let live: Vec<Event> = crate::parsers::linux::web::parse_web_access_log(&live_file, "WEB01", &madrid).into_iter().filter(|e| e.processname != "/no-zone.php").collect();
        assert_eq!(carved.iter().map(key).collect::<Vec<_>>(), live.iter().map(key).collect::<Vec<_>>());
        assert_eq!(carved[1].artifact, "linux:web:command_injection");
        let _ = std::fs::remove_dir_all(&out);

        for cut in (500..disk.len() - 500).step_by(13) {
            let out = out_dir("web_cut");
            let mut t = TextCarve::new(&out, true);
            t.scan_block(0, &disk[..cut]);
            t.scan_block(cut as u64, &disk[cut..]);
            assert_eq!(t.finish().iter().map(|m| m.count).sum::<usize>(), 2, "cut at {cut}");
            let _ = std::fs::remove_dir_all(&out);
        }
    }

    #[test]
    fn lines_go_to_disk_as_they_pile_up_and_stay_in_order() {
        let out = out_dir("sink");
        let mut sink = Sink::new(out.join("x"), &["a", "b.log"]);
        sink.memory = 64;
        for i in 0..100u64 {
            sink.push(1000 - i, &format!("line number {i}"));
            sink.push(5000, &format!("line number {i}")); // seen: not kept twice
            assert!(sink.waiting.len() < 64 + 32, "{} bytes waiting", sink.waiting.len());
        }
        assert!(sink.file.is_some(), "written before the end");
        assert_eq!(sink.finish(), 100);
        assert_eq!(sink.first, Some(901));
        let text = std::fs::read_to_string(out.join("x").join("a").join("b.log")).unwrap();
        assert_eq!(text.lines().map(|l| l.to_string()).collect::<Vec<_>>(), (0..100).map(|i| format!("line number {i}")).collect::<Vec<_>>());
        let _ = std::fs::remove_dir_all(&out);
    }

    #[test]
    fn a_gap_in_the_source_ends_what_was_waiting() {
        // the line ends with the block and nothing follows it there: the next block is elsewhere
        let out = out_dir("gap");
        let line = b"\nC:\\Tools\\a.exe|2026-10-27 09:01:02.123";
        let mut t = TextCarve::new(&out, false);
        t.scan_block(0, line);
        t.scan_block(1 << 30, b"\0\0\0\0unrelated");
        assert_eq!(t.pca_lines(), 1);
        // ... and at the end of the source
        let mut t = TextCarve::new(&out, false);
        t.scan_block(0, line);
        assert_eq!(t.pca_lines(), 0);
        assert_eq!(t.finish().iter().map(|m| m.count).sum::<usize>(), 1);
        let _ = std::fs::remove_dir_all(&out);
    }

    /// One compression unit of a report as `RtlCompressBuffer` writes it and as an NTFS volume
    /// holds it (the two were compared on the reports of a Windows Server 2022 host): the
    /// text in one chunk, fifteen chunks of zeros. And the report it holds.
    const PACKED_REPORT: &[u8] = include_bytes!("testdata/report_unit.lznt1");
    const PACKED_REPORT_TEXT: &[u8] = include_bytes!("testdata/report_unit.wer");

    /// Bytes that are nothing.
    fn noise(len: usize, seed: u64) -> Vec<u8> {
        let mut s = seed | 1;
        (0..len)
            .map(|_| {
                s ^= s << 13;
                s ^= s >> 7;
                s ^= s << 17;
                (s >> 24) as u8
            })
            .collect()
    }

    /// Files on a volume: three clusters of other bytes, then each part at the start of a
    /// cluster, filled with zeros to the end of its last one, and a cluster of other bytes.
    fn in_clusters(parts: &[&[u8]]) -> Vec<u8> {
        let mut v = noise(3 * 4096, 11);
        for (i, p) in parts.iter().enumerate() {
            v.extend_from_slice(p);
            v.resize(v.len().div_ceil(4096) * 4096, 0);
            v.extend(noise(4096, 23 + i as u64));
        }
        v
    }

    fn carved_report(dir: &Path, name: &str) -> Vec<u8> {
        std::fs::read(dir.join("ProgramData/Microsoft/Windows/WER/ReportArchive").join(name).join("Report.wer")).unwrap()
    }

    /// A report with enough loaded modules to be `bytes` long, byte-order mark included.
    fn long_report(bytes: usize) -> Vec<u8> {
        let (head, tail) = REPORT.split_once("FriendlyEventName=").unwrap();
        let mut text = head.to_string();
        let mut i = 0;
        while 2 + 2 * (text.len() + tail.len() + 18) < bytes {
            text.push_str(&format!("LoadedModule[{i}]=C:\\Program Files\\Vendor {}\\bin\\module_{:05}_{:x}.dll\r\n", i % 7, i, i * 2654435761u64 % 99991));
            i += 1;
        }
        text.push_str("FriendlyEventName=");
        text.push_str(tail);
        [vec![0xFF, 0xFE], utf16_bytes(&text)].concat()
    }

    #[test]
    fn a_report_in_compressed_clusters_is_carved_and_gives_the_row_of_the_live_file() {
        let out = out_dir("wer_packed");
        let disk = in_clusters(&[PACKED_REPORT]);
        let mut t = TextCarve::new(&out, false);
        t.scan_block(0x10000, &disk);
        // the same report met again, not compressed: nothing more
        t.scan_block(0x90000, &on_disk(&[PACKED_REPORT_TEXT]));
        let made = t.finish();
        assert_eq!(made.len(), 1);
        assert!(made[0].dir.ends_with("wer_lznt1_carved"));
        // at the offset of the compressed clusters
        assert_eq!((made[0].count, made[0].first_offset, made[0].unit), (1, 0x13000, "report(s) from compressed clusters"));
        assert_eq!((t.wer_reports, t.packed_count()), (1, 1));
        assert_eq!(carved_report(&made[0].dir, "carved_000000013000"), PACKED_REPORT_TEXT);

        let live_dir = out.join("live").join("ProgramData").join("Microsoft").join("Windows").join("WER").join("ReportArchive").join("AppCrash_evil");
        std::fs::create_dir_all(&live_dir).unwrap();
        std::fs::write(live_dir.join("Report.wer"), PACKED_REPORT_TEXT).unwrap();
        let live = crate::parsers::windows::process_windows_target(&out.join("live"), true, Some("WS01"));
        let carved = crate::parsers::windows::process_windows_target(&made[0].dir, true, Some("WS01"));
        assert_eq!(live.len(), 1);
        assert_eq!(carved.iter().map(key).collect::<Vec<_>>(), live.iter().map(key).collect::<Vec<_>>());
        assert_eq!((carved[0].processname.as_str(), carved[0].timestamp.as_str()), ("C:\\Temp\\evil.exe", "2026-10-28T20:22:38.065458Z"));
        let _ = std::fs::remove_dir_all(&out);
    }

    #[test]
    fn a_compressed_report_cut_by_the_end_of_a_block_is_seen_whole_and_once() {
        let disk = in_clusters(&[PACKED_REPORT]);
        let at = 0x3000;
        // before it, in its first bytes, in its text, in its chunks of zeros, after it
        for cut in [at - 1, at, at + 1, at + 5, at + 12, at + 600, at + 1180, at + PACKED_REPORT.len() - 3, at + PACKED_REPORT.len(), at + 4096] {
            let out = out_dir(&format!("wer_packed_cut_{cut}"));
            let mut t = TextCarve::new(&out, false);
            t.scan_block(0, &disk[..cut]);
            t.scan_block(cut as u64, &disk[cut..]);
            let made = t.finish();
            assert_eq!(made.iter().map(|m| (m.count, m.first_offset)).collect::<Vec<_>>(), vec![(1, at as u64)], "cut at {cut}");
            assert_eq!(carved_report(&made[0].dir, "carved_000000003000"), PACKED_REPORT_TEXT, "cut at {cut}");
            let _ = std::fs::remove_dir_all(&out);
        }
        // in three blocks, the source ending inside its last chunk of zeros
        let out = out_dir("wer_packed_cut3");
        let mut t = TextCarve::new(&out, false);
        t.scan_block(0, &disk[..at + 100]);
        t.scan_block(at as u64 + 100, &disk[at + 100..at + 140]);
        t.scan_block(at as u64 + 140, &disk[at + 140..at + PACKED_REPORT.len() - 3]);
        assert_eq!(t.wer_reports, 0, "the unit is not all there yet: it waits");
        assert_eq!(t.finish().iter().map(|m| m.count).sum::<usize>(), 1);
        let _ = std::fs::remove_dir_all(&out);
    }

    #[test]
    fn a_compressed_report_longer_than_one_unit_is_followed_to_the_next_cluster() {
        let report = long_report(150_000);
        assert!(report.len() > 2 * lznt1::UNIT && report.len() < 3 * lznt1::UNIT);
        let clusters = lznt1::ntfs_clusters(&report);
        let out = out_dir("wer_packed_long");
        let mut t = TextCarve::new(&out, false);
        t.scan_block(0, &in_clusters(&[&clusters]));
        let made = t.finish();
        assert_eq!(made.iter().map(|m| (m.count, m.first_offset)).collect::<Vec<_>>(), vec![(1, 0x3000)]);
        assert_eq!(carved_report(&made[0].dir, "carved_000000003000"), report);
        let rows = crate::parsers::windows::process_windows_target(&made[0].dir, true, Some("WS01"));
        // the path of the program is at the end of a report, in its third unit here
        assert_eq!(rows.iter().map(|e| e.processname.as_str()).collect::<Vec<_>>(), vec!["C:\\Temp\\evil.exe"]);
        let _ = std::fs::remove_dir_all(&out);

        // as Windows lays it (lab host DEV-SRV01, `fsutil file queryextents`): each unit
        // sixteen clusters after the one before, other files' bytes in what compression saved
        let mut disk = noise(4096 + 3 * lznt1::UNIT, 9);
        let mut from = 0;
        for i in 0..3 {
            let len = lznt1::read_unit(&clusters, from).end.div_ceil(4096) * 4096 - from;
            disk[4096 + i * lznt1::UNIT..][..len].copy_from_slice(&clusters[from..from + len]);
            from += len;
        }
        let out = out_dir("wer_packed_strides");
        let mut t = TextCarve::new(&out, false);
        t.scan_block(0, &disk);
        let made = t.finish();
        assert_eq!(made.iter().map(|m| (m.count, m.first_offset)).collect::<Vec<_>>(), vec![(1, 0x1000)]);
        assert_eq!(carved_report(&made[0].dir, "carved_000000001000"), report);
        let _ = std::fs::remove_dir_all(&out);

        // the second unit is elsewhere, and what follows the first is another compressed
        // report: the long one ends at the last whole line of its first unit, the other is
        // found on its own, and no line of one is read into the other
        let first_unit = lznt1::read_unit(&clusters, 0).end.div_ceil(4096) * 4096;
        let disk = [noise(4096, 5), clusters[..first_unit].to_vec(), PACKED_REPORT.to_vec()].concat();
        let out = out_dir("wer_packed_split");
        let mut t = TextCarve::new(&out, false);
        t.scan_block(0, &disk);
        let made = t.finish();
        assert_eq!(made.iter().map(|m| (m.count, m.first_offset)).collect::<Vec<_>>(), vec![(2, 0x1000)]);
        let cut = carved_report(&made[0].dir, "carved_000000001000");
        assert!(cut.len() > lznt1::UNIT - 300 && cut.len() <= lznt1::UNIT && cut.ends_with(&[13, 0, 10, 0]), "{} bytes", cut.len());
        assert_eq!(cut, report[..cut.len()]);
        assert_eq!(carved_report(&made[0].dir, &format!("carved_{:012x}", 0x1000 + first_unit)), PACKED_REPORT_TEXT);
        let _ = std::fs::remove_dir_all(&out);

        // the second unit of a log right after the first of the report: its lines are not
        // those of a report, and it is not read as the rest of it
        let log = [vec![0xFF, 0xFE], utf16_bytes(&"2026-10-27T09:01:02.123Z ProductId: 2\r\n".repeat(1000))].concat();
        let log_clusters = lznt1::ntfs_clusters(&log);
        let log_first = lznt1::read_unit(&log_clusters, 0).end.div_ceil(4096) * 4096;
        let disk = [noise(4096, 5), clusters[..first_unit].to_vec(), log_clusters[log_first..].to_vec()].concat();
        let out = out_dir("wer_packed_other");
        let mut t = TextCarve::new(&out, false);
        t.scan_block(0, &disk);
        let made = t.finish();
        assert_eq!(made.iter().map(|m| (m.dir.file_name().unwrap().to_str().unwrap(), m.count)).collect::<Vec<_>>(), vec![("wer_lznt1_carved", 1)]);
        assert_eq!(carved_report(&made[0].dir, "carved_000000001000"), cut);
        let _ = std::fs::remove_dir_all(&out);
    }

    #[test]
    fn a_compressed_report_ends_at_its_last_whole_line_when_other_bytes_follow() {
        let report = long_report(40_000);
        let clusters = lznt1::ntfs_clusters(&report);
        assert!(clusters.len() > 4096, "the unit takes more than one cluster");
        for other in [noise(4096, 77), vec![0u8; 4096]] {
            // its second cluster was given to another file
            let mut disk = in_clusters(&[&clusters[..4096]]);
            disk[0x4000..0x5000].copy_from_slice(&other);
            let out = out_dir("wer_packed_overwritten");
            let mut t = TextCarve::new(&out, false);
            t.scan_block(0, &disk);
            let made = t.finish();
            assert_eq!(made.iter().map(|m| (m.count, m.first_offset)).collect::<Vec<_>>(), vec![(1, 0x3000)]);
            let cut = carved_report(&made[0].dir, "carved_000000003000");
            // whole chunks of 4096 bytes, then back to the end of a line
            assert!(cut.len() >= 4096 - 200 && cut.len() < report.len() && cut.ends_with(&[13, 0, 10, 0]), "{} bytes", cut.len());
            assert_eq!(cut, report[..cut.len()]);
            // the start names the program by its signature; the path was in what is lost
            let rows = crate::parsers::windows::process_windows_target(&made[0].dir, true, Some("WS01"));
            assert_eq!(rows.iter().map(|e| e.processname.as_str()).collect::<Vec<_>>(), vec!["evil.exe"]);
            let _ = std::fs::remove_dir_all(&out);
        }
        // compressed bytes that are not text, and text that only starts like a report
        let out = out_dir("wer_packed_strict");
        let binary = lznt1::ntfs_clusters(&[utf16_bytes("ab"), noise(9000, 3)].concat());
        let no_time = lznt1::ntfs_clusters(&[vec![0xFF, 0xFE], utf16_bytes("Version=1\r\nEventType=APPCRASH\r\nReportType=2\r\nAppPath=C:\\x.exe\r\n")].concat());
        let mut t = TextCarve::new(&out, false);
        t.scan_block(0, &in_clusters(&[&binary, &no_time]));
        assert!(t.finish().is_empty());
        assert!(!out.join("wer_lznt1_carved").exists());
    }

    #[test]
    fn compressed_log_lines_are_carved_unit_by_unit() {
        let lines: Vec<String> = (0..500).map(|i| format!("2026-10-27T09:{:02}:{:02}.123Z ProcessImageName: tool{}.exe, Pid: {}, TotalTime: 15, Count: 3, EstimatedImpact: 2%", i / 60 % 60, i % 60, i, 4000 + i)).collect();
        let log = [vec![0xFF, 0xFE], utf16_bytes(&(lines.join("\r\n") + "\r\n"))].concat();
        assert!(log.len() > lznt1::UNIT && log.len() < 2 * lznt1::UNIT);
        let dic = "C:\\Tools\\procexp64.exe|2026-10-27 09:01:02.123\r\n%programfiles%\\x\\y.exe|2026-10-27 09:01:03.000\r\n";
        let pca = [vec![0xFF, 0xFE], utf16_bytes(dic)].concat();
        let out = out_dir("lines_packed");
        let mut t = TextCarve::new(&out, false);
        t.scan_block(0, &in_clusters(&[&lznt1::ntfs_clusters(&log), &lznt1::ntfs_clusters(&pca)]));
        let made = t.finish();
        assert_eq!(made.iter().map(|m| (m.dir.file_name().unwrap().to_str().unwrap(), m.unit)).collect::<Vec<_>>(), vec![("mplog_lznt1_carved", "line(s) from compressed clusters"), ("pca_lznt1_carved", "line(s) from compressed clusters")]);
        // every line but the one the end of the first unit cuts: the two halves are not put
        // together, the next unit could be another file's
        assert_eq!((made[0].count, made[0].first_offset), (lines.len() - 1, 0x3000));
        let text = std::fs::read_to_string(made[0].dir.join("ProgramData/Microsoft/Windows Defender/Support/MPLog-carved.log")).unwrap();
        let kept: HashSet<&str> = text.lines().collect();
        let lost: Vec<&String> = lines.iter().filter(|l| !kept.contains(l.as_str())).collect();
        assert_eq!(lost.len(), 1);
        let lost_at = 2 + 2 * (log_offset(&lines, lost[0]));
        assert!(lost_at < lznt1::UNIT && lost_at + 2 * lost[0].len() + 4 > lznt1::UNIT, "the lost line is the one on the seam");
        assert_eq!(made[1].count, 2);
        assert_eq!((t.mplog_lines(), t.pca_lines(), t.packed_count()), (lines.len() - 1, 2, lines.len() + 1));
        let rows = crate::parsers::windows::process_windows_target(&made[1].dir, true, Some("WS01"));
        assert_eq!(rows.len(), 2);
        let _ = std::fs::remove_dir_all(&out);
    }

    /// Characters before `line` in the lines joined with line breaks.
    fn log_offset(lines: &[String], line: &str) -> usize {
        lines.iter().take_while(|l| l.as_str() != line).map(|l| l.len() + 2).sum()
    }

    /// Two blocks as a Windows Server 2022 engine wrote them (lab host DEV-SRV01), with the
    /// log lines around them.
    const BM_BLOCKS: &str = "2026-10-26T03:45:17.366Z Process scan (poststartupscan) completed.\r\n\r\n\
BEGIN BM telemetry\r\n\
GUID:{7D1C3B94-A58C-6D40-E038-D3E8F4B8F372}\r\n\
TelemetryName:Behavior:Win32/InternetSettingPermitEntry.A\r\n\
SignatureID:162398050470635\r\n\
ProcessID:1120\r\n\
ProcessCreationTime:134374599554427662\r\n\
SessionID:1\r\n\
CreationTime:10-25-2026 20:45:56\r\n\
ImagePath:D:\\sbomcomponents\\components\\GoogleCloudSDKInstaller.exe\r\n\
ImagePathHash:E882ED52F619B537A45027BC148BC5F4B720C9544C52E6A6123D12039A64211C\r\n\
END BM telemetry\r\n\r\n\
2026-10-26T04:05:23.931Z Catchup scan skipped, system in OOBE state\r\n\r\n\
BEGIN BM telemetry\r\n\
GUID:{07162296-CF2B-FDA9-5CCA-48C9859503D5}\r\n\
SignatureID:320727648398909\r\n\
SigSha:3b2d7a320dea6de289cf2191f7d09486c5116637\r\n\
ThreatLevel:0\r\n\
ProcessID:1640\r\n\
ProcessCreationTime:134374857220412918\r\n\
SessionID:0\r\n\
CreationTime:10-25-2026 21:05:23\r\n\
ImagePath:C:\\Windows\\System32\\svchost.exe\r\n\
Taint Info:Friendly: Y; Reason: ; Modules: ; Parents: \r\n\
Operations:None\r\n\
END BM telemetry\r\n\r\n\
2026-10-26T04:05:24.072Z Task(Scan -ScheduleJob) is scheduled to run\r\n";

    fn bm_file(dir: &Path) -> String {
        std::fs::read_to_string(dir.join("ProgramData/Microsoft/Windows Defender/Support/MPLog-carved.log")).unwrap()
    }

    #[test]
    fn a_behaviour_monitoring_block_is_carved_with_the_time_it_holds() {
        let out = out_dir("bm");
        let bytes = [vec![0xFF, 0xFE], utf16_bytes(BM_BLOCKS)].concat();
        let disk = on_disk(&[&bytes]);
        let mut t = TextCarve::new(&out, false);
        t.scan_block(0x8000, &disk);
        t.scan_block(1 << 20, &disk);
        let made = t.finish();
        assert_eq!(made.len(), 1);
        let first = 0x8000 + 514 + 2 * BM_BLOCKS.find(BM_BEGIN).unwrap() as u64;
        assert_eq!((made[0].count, made[0].first_offset, made[0].unit), (2, first, "line(s)"));
        // the rows of the live log: the process each block names, at its creation time
        let carved = crate::parsers::windows::process_windows_target(&made[0].dir, true, Some("DEV-SRV01"));
        let live = mplog::parse_text(BM_BLOCKS, "MPLog-x.log", "DEV-SRV01");
        assert_eq!(live.len(), 2);
        assert_eq!(carved.iter().map(key).collect::<Vec<_>>(), live.iter().map(key).collect::<Vec<_>>());
        assert_eq!((carved[0].processname.as_str(), carved[0].pid, carved[0].timestamp.as_str()), ("D:\\sbomcomponents\\components\\GoogleCloudSDKInstaller.exe", 1120, "2026-10-26T03:45:55.442766Z"));
        assert_eq!((carved[1].processname.as_str(), carved[1].pid, carved[1].timestamp.as_str()), ("C:\\Windows\\System32\\svchost.exe", 1640, "2026-10-26T10:55:22.041291Z"));
        let _ = std::fs::remove_dir_all(&out);

        // cut by the end of a block anywhere: the same two blocks, each once
        for cut in (514..514 + bytes.len()).step_by(7) {
            let out = out_dir("bm_cut");
            let mut t = TextCarve::new(&out, false);
            t.scan_block(0, &disk[..cut]);
            t.scan_block(cut as u64, &disk[cut..]);
            let made = t.finish();
            assert_eq!(made.iter().map(|m| m.count).sum::<usize>(), 2, "cut at {cut}");
            assert_eq!(bm_file(&made[0].dir).matches("ImagePathHash:").count() + bm_file(&made[0].dir).matches("Operations:None").count(), 2, "cut at {cut}");
            let _ = std::fs::remove_dir_all(&out);
        }

        // the same log in compressed clusters
        let out = out_dir("bm_packed");
        let mut t = TextCarve::new(&out, false);
        t.scan_block(0, &in_clusters(&[&lznt1::ntfs_clusters(&bytes)]));
        let made = t.finish();
        assert_eq!(made.iter().map(|m| (m.count, m.first_offset, m.unit)).collect::<Vec<_>>(), vec![(2, 0x3000, "line(s) from compressed clusters")]);
        let carved = crate::parsers::windows::process_windows_target(&made[0].dir, true, Some("DEV-SRV01"));
        assert_eq!(carved.iter().map(key).collect::<Vec<_>>(), live.iter().map(key).collect::<Vec<_>>());
        let _ = std::fs::remove_dir_all(&out);
    }

    #[test]
    fn a_cut_block_is_kept_only_when_image_pid_and_creation_time_are_in_what_is_left() {
        let second = BM_BLOCKS.rfind(BM_BEGIN).unwrap();
        let rows_of = |text: &str, name: &str| {
            let out = out_dir(name);
            // the text stops where the cluster does: other bytes follow
            let disk = on_disk(&[&utf16_bytes(text)]);
            let mut t = TextCarve::new(&out, false);
            t.scan_block(0, &disk);
            let made = t.finish();
            let rows = made.first().map(|m| crate::parsers::windows::process_windows_target(&m.dir, true, Some("H"))).unwrap_or_default();
            let file = made.first().map(|m| bm_file(&m.dir)).unwrap_or_default();
            let _ = std::fs::remove_dir_all(&out);
            (rows, file)
        };
        // cut inside the line after the image: the block has what a row needs
        let cut = second + BM_BLOCKS[second..].find("Taint Info:").unwrap() + 20;
        let (rows, file) = rows_of(&BM_BLOCKS[second..cut], "bm_cut_late");
        assert_eq!(rows.iter().map(|e| (e.artifact.as_str(), e.processname.as_str(), e.pid, e.timestamp.as_str())).collect::<Vec<_>>(), vec![("defender:mplog:bm", "C:\\Windows\\System32\\svchost.exe", 1640, "2026-10-26T10:55:22.041291Z")]);
        // the half line is not kept, and the block is written closed
        assert!(!file.contains("Taint") && file.ends_with("ImagePath:C:\\Windows\\System32\\svchost.exe\nEND BM telemetry\n"), "{file}");
        // cut inside the image path, before it, before the creation time: no row
        for key in ["System32\\svchost.exe", "ImagePath:C:", "CreationTime:10-25", "ProcessCreationTime:", "ProcessID:1640"] {
            let cut = second + BM_BLOCKS[second..].find(key).unwrap() + 4;
            assert!(rows_of(&BM_BLOCKS[second..cut], "bm_cut_early").0.is_empty(), "cut at {key}");
        }
        // a block with no creation time has no time of its own; one that lost its first line
        // is not looked for
        let no_time = BM_BLOCKS[second..].replace("ProcessCreationTime:134374857220412918\r\n", "");
        assert!(rows_of(&format!("2026-10-26T04:05:23.931Z x\r\n{no_time}"), "bm_no_time").0.is_empty());
        let no_begin = &BM_BLOCKS[second + 30..];
        assert!(rows_of(no_begin, "bm_no_begin").0.is_empty());
        // a block the log never closed ends where the next one starts
        let unclosed = BM_BLOCKS.replacen("END BM telemetry\r\n", "", 1);
        let (rows, _) = rows_of(&unclosed, "bm_unclosed");
        assert_eq!(rows.iter().map(|e| e.pid).collect::<Vec<_>>(), vec![1120, 1640]);
        // the words in the middle of a line are not the start of a block
        let inline = format!("xx {}", &BM_BLOCKS[second..]);
        assert!(rows_of(&inline, "bm_inline").0.is_empty());
    }
}
