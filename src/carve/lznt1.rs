//! LZNT1 met in raw bytes: the clusters NTFS wrote for a file it keeps compressed, with no
//! file record left to say where they are or how long the file was.
//!
//! NTFS cuts a compressed file in units of sixteen clusters and compresses each unit whole,
//! zeros after the end of the file included: on the disk a unit is a run of chunks that starts
//! on a cluster, each chunk a 16-bit header (the length of its data less one in the low twelve
//! bits, 3 in bits 12 to 14, bit 15 set when the data is compressed) and the data of exactly
//! 4096 bytes of the file, then zeros up to the end of the cluster. A report of 11 KB is three
//! chunks of text and thirteen chunks of zeros (`03 B0 02 00 FC 0F` each) in one cluster.
//!
//! The file-system pass has its own reader for a unit whose place is known
//! (`ingest::lznt1::decompress_unit`). This one is for carving and is stricter: every chunk
//! must give its 4096 bytes, and the reading stops at the first one that does not, keeping
//! what came before it. LZNT1 has no checksum; the 4096 bytes are the proof there is.

/// Bytes of the file one chunk stands for.
pub const CHUNK: usize = 4096;
/// Bytes of the file in one compression unit of a volume with 4 KB clusters.
pub const UNIT: usize = 16 * CHUNK;
/// Where a unit can start: a cluster is a whole number of sectors.
pub const SECTOR: usize = 512;

/// Is this the header of a chunk: the signature, and for a chunk stored as it is, its 4096
/// bytes?
fn is_chunk_header(header: u16) -> bool {
    header & 0x7000 == 0x3000 && (header & 0x8000 != 0 || header & 0x0FFF == 0x0FFF)
}

/// Can the compressed clusters of UTF-16 text start with these bytes? The first test, on a
/// dozen bytes: the header of a compressed chunk, then a flag byte that says the next four
/// bytes are literals (LZNT1 has nothing to copy from yet), and those four are a byte-order
/// mark and a character, or two characters, of plain ASCII text. A report starts
/// `8B B6 00 FF FE 56 00 ...`: header, flags, the mark, `V`.
#[inline]
pub fn starts_text(b: &[u8]) -> bool {
    if b.len() < 12 || b[1] & 0xF0 != 0xB0 || b[2] & 0x0F != 0 {
        return false;
    }
    let ascii = |lo: u8, hi: u8| hi == 0 && (matches!(lo, 9 | 10 | 13) || (0x20..0x7F).contains(&lo));
    ((b[3] == 0xFF && b[4] == 0xFE) || ascii(b[3], b[4])) && ascii(b[5], b[6])
}

/// Adds to `out` the bytes of one compressed chunk and says how many they are. `None` when
/// the data is not LZNT1 or gives more than the 4096 bytes of a chunk (`out` is then left
/// with what was read).
fn inflate_chunk(data: &[u8], out: &mut Vec<u8>) -> Option<usize> {
    let start = out.len();
    let mut i = 0usize;
    while i < data.len() {
        let flags = data[i];
        i += 1;
        for bit in 0..8 {
            if i >= data.len() {
                break;
            }
            if flags & (1 << bit) == 0 {
                out.push(data[i]);
                i += 1;
                continue;
            }
            let high = *data.get(i + 1)?;
            let token = u16::from_le_bytes([data[i], high]) as usize;
            i += 2;
            // how the sixteen bits are shared between distance and length depends on how far
            // into the chunk the output is
            let done = out.len() - start;
            if done == 0 {
                return None;
            }
            let (mut length_mask, mut distance_shift) = (0x0FFFusize, 12u32);
            let mut reach = done - 1;
            while reach >= 0x10 {
                length_mask >>= 1;
                distance_shift -= 1;
                reach >>= 1;
            }
            let length = (token & length_mask) + 3;
            let distance = (token >> distance_shift) + 1;
            if distance > done || done + length > CHUNK {
                return None;
            }
            for _ in 0..length {
                let b = out[out.len() - distance];
                out.push(b);
            }
        }
        if out.len() - start > CHUNK {
            return None;
        }
    }
    Some(out.len() - start)
}

/// What was read of one compression unit.
pub struct Unit {
    /// The bytes of the file: 4096 for each chunk read.
    pub out: Vec<u8>,
    /// Index in the buffer after the last chunk read.
    pub end: usize,
    /// The buffer ended before the unit did: with more bytes there may be more of it.
    pub open: bool,
}

/// Reads the chunks of the unit that starts at `at`: up to sixteen, one after the other, while
/// each is a chunk and gives its 4096 bytes (the last may give fewer when the mark of the
/// end follows it). It ends at a header of zeros (a volume with
/// smaller clusters has shorter units), at bytes that are not a chunk, or at a chunk that
/// does not hold: what follows the clusters of a deleted file is another file's.
pub fn read_unit(buf: &[u8], at: usize) -> Unit {
    let mut out = Vec::new();
    let mut pos = at;
    let mut open = false;
    while out.len() < UNIT {
        let Some(h) = buf.get(pos..pos + 2) else {
            open = true;
            break;
        };
        let header = u16::from_le_bytes([h[0], h[1]]);
        if !is_chunk_header(header) {
            break;
        }
        let size = (header & 0x0FFF) as usize + 1;
        let Some(data) = buf.get(pos + 2..pos + 2 + size) else {
            open = true;
            break;
        };
        if header & 0x8000 == 0 {
            out.extend_from_slice(data);
        } else {
            let before = out.len();
            match inflate_chunk(data, &mut out) {
                Some(CHUNK) => {}
                // Windows fills the unit with zeros and every chunk is whole; a volume written
                // by ntfs-3g ends the file in a short chunk, with the mark of the end after
                // it. A chunk cut by a cluster of zeros would read the same way, so the text
                // has to end as a text file does, at the end of a line
                Some(_) if buf.get(pos + 2 + size..pos + 4 + size) == Some(&[0, 0][..]) && out.ends_with(&[b'\n', 0]) => {
                    pos += 2 + size;
                    break;
                }
                _ => {
                    out.truncate(before);
                    break;
                }
            }
        }
        pos += 2 + size;
    }
    Unit { out, end: pos, open }
}

/// The compressed bytes of `data` as NTFS writes them, for the tests: units of sixteen
/// clusters, each one compressed whole with zeros after the end of the file, in whole
/// clusters, one unit after the other. A greedy LZNT1 writer: it finds the matches a real one
/// finds in text, not always the same ones.
#[cfg(test)]
pub fn ntfs_clusters(data: &[u8]) -> Vec<u8> {
    let mut disk = Vec::new();
    for unit in data.chunks(UNIT) {
        let mut whole = unit.to_vec();
        whole.resize(UNIT, 0);
        for chunk in whole.chunks(CHUNK) {
            let packed = deflate_chunk(chunk);
            disk.extend_from_slice(&(0xB000u16 | (packed.len() as u16 - 1)).to_le_bytes());
            disk.extend_from_slice(&packed);
        }
        disk.resize(disk.len().div_ceil(CHUNK) * CHUNK, 0);
    }
    disk
}

#[cfg(test)]
fn deflate_chunk(chunk: &[u8]) -> Vec<u8> {
    let mut packed = Vec::new();
    let mut i = 0usize;
    while i < chunk.len() {
        let flags_at = packed.len();
        packed.push(0u8);
        for bit in 0..8 {
            if i >= chunk.len() {
                break;
            }
            let (mut length_mask, mut distance_shift) = (0x0FFFusize, 12u32);
            let mut reach = i.saturating_sub(1);
            while reach >= 0x10 {
                length_mask >>= 1;
                distance_shift -= 1;
                reach >>= 1;
            }
            // the longest copy of what follows, among the bytes already written
            let (mut best_len, mut best_dist) = (0usize, 0usize);
            // (not farther than 256 bytes back: enough for text, and quick)
            let far = if i == 0 { 0 } else { (1usize << (16 - distance_shift)).min(i).min(256) };
            for dist in 1..=far {
                let mut len = 0;
                while i + len < chunk.len() && len < length_mask + 3 && chunk[i + len - dist] == chunk[i + len] {
                    len += 1;
                }
                if len > best_len {
                    (best_len, best_dist) = (len, dist);
                }
            }
            if best_len >= 3 {
                packed[flags_at] |= 1 << bit;
                let token = (((best_dist - 1) << distance_shift) | (best_len - 3)) as u16;
                packed.extend_from_slice(&token.to_le_bytes());
                i += best_len;
            } else {
                packed.push(chunk[i]);
                i += 1;
            }
        }
    }
    packed
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The first cluster of a `Report.wer` as a Windows Server 2022 volume held it (lab host
    /// DEV-SRV01, `ProgramData\Microsoft\Windows\WER\ReportArchive`), cut after the header and
    /// the first bytes of its first chunk.
    const REAL_START: [u8; 34] = [
        0x8B, 0xB6, 0x00, 0xFF, 0xFE, 0x56, 0x00, 0x65, 0x00, 0x72, 0x00, 0x00, 0x73, 0x00, 0x69, 0x00, 0x6F, 0x00, 0x6E, 0x00, 0x00, 0x3D, 0x00, 0x31, 0x00, 0x0D, 0x00, 0x0A, 0x00, 0x08, 0x45, 0x00, 0x76,
        0x00,
    ];
    /// A chunk of 4096 zeros, as the same volume wrote the thirteen that follow the text.
    const REAL_ZEROS: [u8; 6] = [0x03, 0xB0, 0x02, 0x00, 0xFC, 0x0F];

    fn utf16(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
    }

    #[test]
    fn the_start_of_compressed_text_is_known_from_a_dozen_bytes() {
        assert!(starts_text(&REAL_START));
        // the unit of a log that does not start the file: no mark, two characters
        assert!(starts_text(&[0x10, 0xB4, 0x80, b'P', 0, b'i', 0, b'd', 0, b':', 0, b' ', 0]));
        // a chunk of zeros, a chunk stored as it is, text that is not compressed, UTF-8 text
        assert!(!starts_text(&[0x03, 0xB0, 0x02, 0x00, 0xFC, 0x0F, 0x03, 0xB0, 0x02, 0x00, 0xFC, 0x0F]));
        assert!(!starts_text(&[0xFF, 0x3F, 0x00, 0xFF, 0xFE, b'V', 0, b'e', 0, b'r', 0, b's', 0]));
        assert!(!starts_text(&utf16("Version=1\r\n")));
        assert!(!starts_text(&[0x10, 0xB4, 0x00, b'V', b'e', b'r', b's', b'i', b'o', b'n', b'=', b'1', b'\r']));
        // a copy among the first four bytes: text does not repeat that early
        assert!(!starts_text(&[0x10, 0xB4, 0x04, b'a', 0, 0x00, 0x00, b'b', 0, b'c', 0, b'd', 0]));
        assert!(!starts_text(&REAL_START[..8]));
    }

    #[test]
    fn a_unit_is_read_while_each_chunk_gives_its_4096_bytes() {
        // the chunks of zeros of a real unit
        let mut unit: Vec<u8> = REAL_ZEROS.repeat(16);
        unit.resize(4096, 0);
        let read = read_unit(&unit, 0);
        assert_eq!((read.out.len(), read.end, read.open), (UNIT, 96, false));
        assert!(read.out.iter().all(|&b| b == 0));

        // text over two units, written by the test's own compressor and read back
        let text = utf16(&"2026-10-27T09:01:02.123Z ProcessImageName: evil.exe, Pid: 4242, TotalTime: 15\r\n".repeat(700));
        assert!(text.len() > UNIT && text.len() < 2 * UNIT);
        let disk = ntfs_clusters(&text);
        assert_eq!(disk.len() % CHUNK, 0);
        let first = read_unit(&disk, 0);
        assert_eq!((first.out.as_slice(), first.open), (&text[..UNIT], false));
        // the second unit starts on the next cluster, and ends the file with zeros
        let second = read_unit(&disk, first.end.div_ceil(CHUNK) * CHUNK);
        assert_eq!(&second.out[..text.len() - UNIT], &text[UNIT..]);
        assert!(second.out[text.len() - UNIT..].iter().all(|&b| b == 0));
        assert_eq!(second.out.len(), UNIT);

        // the buffer ends inside a chunk: what is whole is read, and the unit is open
        let cut = read_unit(&disk[..first.end - 5], 0);
        assert_eq!((cut.out.len(), cut.open), (UNIT - CHUNK, true));
        // other bytes from the second chunk on (the cluster was given to another file)
        let mut broken = disk.clone();
        let second_chunk = 2 + (u16::from_le_bytes([disk[0], disk[1]]) & 0x0FFF) as usize + 1;
        for (i, b) in broken[second_chunk..second_chunk + 2000].iter_mut().enumerate() {
            *b = (i * 31 + 7) as u8;
        }
        let read = read_unit(&broken, 0);
        assert_eq!((read.out.as_slice(), read.end, read.open), (&text[..CHUNK], second_chunk, false));
        // a chunk that gives fewer than 4096 bytes is not one Windows wrote: it is kept only
        // as the last of a file (ntfs-3g), with the mark of the end after it and a whole line
        assert!(read_unit(&[0x05, 0xB0, 0b0000_1000, b'a', b'b', b'c', 0x03, 0x20, 0, 0], 0).out.is_empty());
        assert_eq!(read_unit(&[0x07, 0xB0, 0b0010_0000, b'a', 0, b'b', 0, b'\n', 0x02, 0x10, 0, 0], 0).out, b"a\0b\0\n\0\n\0\n\0");
        assert!(read_unit(&[0x07, 0xB0, 0b0010_0000, b'a', 0, b'b', 0, b'\n', 0x02, 0x10, 7, 7], 0).out.is_empty());
        // a copy from before the start of the chunk
        assert!(read_unit(&[0x02, 0xB0, 0b0000_0001, 0x03, 0x20, 0, 0], 0).out.is_empty());
        // a chunk stored as it is holds its 4096 bytes
        let mut stored = vec![0xFF, 0x3F];
        stored.extend(std::iter::repeat_n(b'z', CHUNK));
        stored.extend_from_slice(&[0, 0]);
        let read = read_unit(&stored, 0);
        assert_eq!((read.out.len(), read.end, read.open), (CHUNK, CHUNK + 2, false));
    }
}
