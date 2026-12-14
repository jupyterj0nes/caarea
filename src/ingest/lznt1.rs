//! LZNT1 (MS-XCA section 2.5), the scheme NTFS uses for a compressed file. Windows turns it
//! on for whole folders (`ProgramData\Microsoft\Windows\WER` on a server is one), so a report
//! or a log read from an image can be stored this way.
//!
//! A compressed attribute is cut in units of sixteen clusters. A unit whose last clusters
//! are sparse holds LZNT1 chunks in the clusters it has; a unit with all its clusters is
//! stored as it is; a unit with none is zeros. A chunk is a 16-bit header (the length of
//! its data less one in the low twelve bits, bit 15 set when it is compressed) and gives
//! 4096 bytes at most.

/// The bytes one compression unit holds, from the LZNT1 chunks stored in it. `None` when the
/// bytes are not LZNT1: a chunk that runs past the unit, a match that points before the
/// start of its chunk, or bytes other than zeros after the last chunk.
pub fn decompress_unit(unit: &[u8], unit_size: usize) -> Option<Vec<u8>> {
    const CHUNK: usize = 4096;
    let mut out: Vec<u8> = Vec::with_capacity(unit_size);
    let mut pos = 0usize;
    while pos + 2 <= unit.len() && out.len() < unit_size {
        let header = u16::from_le_bytes([unit[pos], unit[pos + 1]]);
        if header == 0 {
            break;
        }
        // bits 12 to 14 are the signature of a chunk: always 3
        if header & 0x7000 != 0x3000 {
            return None;
        }
        let size = (header & 0x0FFF) as usize + 1;
        let data = unit.get(pos + 2..pos + 2 + size)?;
        pos += 2 + size;
        let start = out.len();
        if header & 0x8000 == 0 {
            out.extend_from_slice(data);
        } else {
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
                    let token = u16::from_le_bytes([data[i], *data.get(i + 1)?]) as usize;
                    i += 2;
                    // how the sixteen bits are shared between distance and length depends
                    // on how far into the chunk the output is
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
                    if distance > done {
                        return None;
                    }
                    for _ in 0..length {
                        let b = out[out.len() - distance];
                        out.push(b);
                    }
                }
            }
        }
        if out.len() - start > CHUNK {
            return None;
        }
        // every chunk but the last one of the file stands for 4096 bytes
        if pos + 2 <= unit.len() && u16::from_le_bytes([unit[pos], unit[pos + 1]]) != 0 {
            out.resize(start + CHUNK, 0);
        }
    }
    if unit[pos.min(unit.len())..].iter().any(|&b| b != 0) {
        return None;
    }
    out.resize(unit_size, 0);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_unit_is_read_chunk_by_chunk() {
        // a compressed chunk: three literals, then a match three back, six long
        let mut unit = vec![0x05, 0xB0, 0b0000_1000, b'a', b'b', b'c', 0x03, 0x20];
        // a chunk stored as it is: the header says 4096 bytes follow
        unit.extend_from_slice(&[0xFF, 0x3F]);
        unit.extend(std::iter::repeat_n(b'z', 4096));
        unit.resize(65536, 0);
        let out = decompress_unit(&unit, 65536).expect("LZNT1");
        assert_eq!(&out[..9], b"abcabcabc");
        assert!(out[9..4096].iter().all(|&b| b == 0), "a short chunk is filled up to its 4096 bytes");
        assert!(out[4096..8192].iter().all(|&b| b == b'z'));
        assert!(out[8192..].iter().all(|&b| b == 0));
        assert_eq!(out.len(), 65536);
    }

    #[test]
    fn bytes_that_are_not_lznt1_are_known() {
        // text stored as it is
        let mut text = b"Version=1\r\nEventType=APPCRASH\r\n".to_vec();
        text.resize(65536, b' ');
        assert!(decompress_unit(&text, 65536).is_none());
        // a chunk longer than the unit
        assert!(decompress_unit(&[0xFF, 0xBF, 0, 1, 2], 65536).is_none());
        // a match that points before the start of the chunk
        assert!(decompress_unit(&[0x02, 0xB0, 0b0000_0001, 0x03, 0x20], 65536).is_none());
        // something after the last chunk
        let mut tail = vec![0x05, 0xB0, 0b0000_1000, b'a', b'b', b'c', 0x03, 0x20, 0, 0, 0, 7];
        tail.resize(4096, 0);
        assert!(decompress_unit(&tail, 65536).is_none());
        // nothing at all is a unit of zeros
        assert_eq!(decompress_unit(&[0u8; 4096], 8192), Some(vec![0u8; 8192]));
    }
}
