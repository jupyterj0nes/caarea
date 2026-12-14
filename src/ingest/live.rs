//! Live volumes and disks (`\\.\C:`, `\\.\PhysicalDrive0` on Windows): the same extraction as
//! a disk image, run on the system itself. Locked files (hives, `$MFT`, in-use event logs)
//! and every Volume Shadow Copy are read straight from the raw device, which is what a
//! triage of a running host needs. Direct reads must be sector aligned, so the device is
//! wrapped in a reader that serves any offset and length from aligned 64 KB blocks.
//!
//! A volume starts with its file system; a physical drive starts with a partition table
//! and is read as a disk image is, partition by partition. Either way the size of the
//! device is asked of the system: a seek to the end, which measures a file, fails on a raw
//! Windows device.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};

const BLOCK: u64 = 1 << 16;

/// Is this a raw volume path (`\\.\C:`, `\\.\PhysicalDrive0` on Windows; `/dev/sda1`,
/// `/dev/mapper/vg-root` on Linux)?
pub fn is_live_volume(path: &str) -> bool {
    let p = path.trim();
    ((p.starts_with("\\\\.\\") || p.starts_with("//./")) && p.len() > 4) || p.starts_with("/dev/")
}

/// Short, file-system safe label for a device path: `\\.\C:` -> `live_C`, `/dev/sda1` -> `live_sda1`.
pub fn live_label(path: &str) -> String {
    let tail = path.trim().trim_start_matches("\\\\.\\").trim_start_matches("//./").trim_start_matches("/dev/");
    let clean: String = tail.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
    format!("live_{}", if clean.is_empty() { "volume".to_string() } else { clean })
}

/// Sector-aligned read cache over a raw device.
pub struct AlignedReader<R: Read + Seek> {
    inner: R,
    pos: u64,
    size: u64,
    block: Vec<u8>,
    block_start: u64,
    block_len: usize,
}

impl<R: Read + Seek> AlignedReader<R> {
    pub fn new(inner: R, size: u64) -> Self {
        AlignedReader { inner, pos: 0, size, block: vec![0u8; BLOCK as usize], block_start: u64::MAX, block_len: 0 }
    }

    fn load(&mut self, start: u64) -> io::Result<()> {
        let want = BLOCK.min(self.size.saturating_sub(start)) as usize;
        self.inner.seek(SeekFrom::Start(start))?;
        let mut got = 0usize;
        while got < want {
            match self.inner.read(&mut self.block[got..want]) {
                Ok(0) => break,
                Ok(n) => got += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        self.block_start = start;
        self.block_len = got;
        Ok(())
    }
}

impl<R: Read + Seek> Read for AlignedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.size || buf.is_empty() {
            return Ok(0);
        }
        let start = self.pos - self.pos % BLOCK;
        if start != self.block_start {
            self.load(start)?;
        }
        let off = (self.pos - start) as usize;
        if off >= self.block_len {
            return Ok(0);
        }
        let n = buf.len().min(self.block_len - off);
        buf[..n].copy_from_slice(&self.block[off..off + n]);
        self.pos += n as u64;
        Ok(n)
    }
}

impl<R: Read + Seek> Seek for AlignedReader<R> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let new = match pos {
            SeekFrom::Start(p) => p as i128,
            SeekFrom::End(d) => self.size as i128 + d as i128,
            SeekFrom::Current(d) => self.pos as i128 + d as i128,
        };
        if new < 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "seek before start"));
        }
        self.pos = new as u64;
        Ok(self.pos)
    }
}

/// Is this a whole physical drive (`\\.\PhysicalDrive0`), not one volume of it?
pub fn is_physical_drive(path: &str) -> bool {
    let p = path.trim().replace('/', "\\").to_ascii_lowercase();
    p.strip_prefix("\\\\.\\physicaldrive").is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// The length of an open disk or volume as Windows gives it (`IOCTL_DISK_GET_LENGTH_INFO`).
#[cfg(windows)]
fn device_length(file: &File) -> Option<u64> {
    use std::os::windows::io::AsRawHandle;
    const IOCTL_DISK_GET_LENGTH_INFO: u32 = 0x0007_405C;
    #[link(name = "kernel32")]
    extern "system" {
        fn DeviceIoControl(
            device: *mut core::ffi::c_void,
            control_code: u32,
            in_buffer: *mut core::ffi::c_void,
            in_size: u32,
            out_buffer: *mut core::ffi::c_void,
            out_size: u32,
            returned: *mut u32,
            overlapped: *mut core::ffi::c_void,
        ) -> i32;
    }
    let mut length: i64 = 0;
    let mut returned: u32 = 0;
    // the answer is one 64-bit integer; nothing is written to the device
    let ok = unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            IOCTL_DISK_GET_LENGTH_INFO,
            std::ptr::null_mut(),
            0,
            &mut length as *mut i64 as *mut core::ffi::c_void,
            std::mem::size_of::<i64>() as u32,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    (ok != 0 && returned as usize == std::mem::size_of::<i64>() && length > 0).then_some(length as u64)
}

#[cfg(not(windows))]
fn device_length(_file: &File) -> Option<u64> {
    None
}

/// The size of a device, from what is known of it: the length the system gives, else the
/// end a seek reached (Linux block devices), else, for a volume, the geometry in its NTFS
/// boot sector. A device that gives none of the three is refused: read with a made-up
/// size, a disk would be cut short without a word.
fn device_size(path: &str, system: Option<u64>, seek_end: Option<u64>, boot: &[u8]) -> Result<u64, String> {
    if let Some(size) = system.or(seek_end).filter(|&s| s > 0) {
        return Ok(size);
    }
    if boot.len() >= 48 && &boot[3..11] == b"NTFS    " {
        let bytes_per_sector = u16::from_le_bytes([boot[11], boot[12]]) as u64;
        let total_sectors = u64::from_le_bytes(boot[40..48].try_into().unwrap());
        if bytes_per_sector == 0 || total_sectors == 0 {
            return Err(format!("{}: implausible NTFS geometry", path));
        }
        // the boot sector copy is the sector after the last one counted
        return Ok((total_sectors + 1) * bytes_per_sector);
    }
    if is_physical_drive(path) {
        return Err(format!("{}: the size of this physical drive cannot be determined, so it cannot be read as a disk; give its volumes instead (\\\\.\\C:)", path));
    }
    Err(format!("{}: not an NTFS volume and the device size cannot be determined", path))
}

/// Opens a raw volume or disk device, read-only. A volume (`\\.\C:`) and a whole disk
/// (`\\.\PhysicalDrive0`, `/dev/sda`) both open: the partitions of a disk are then found as
/// in an image of it.
pub fn open_live_volume(path: &str) -> Result<(AlignedReader<File>, u64), String> {
    let mut file = File::open(path).map_err(|e| format!("cannot open {} (administrator or root rights are required): {}", path, e))?;
    let system = device_length(&file);
    let seek_end = file.seek(SeekFrom::End(0)).ok().filter(|&s| s > 0);
    let mut probe = AlignedReader::new(file, BLOCK);
    let mut boot = [0u8; 512];
    probe.read_exact(&mut boot).map_err(|e| format!("cannot read the first sector of {}: {}", path, e))?;
    let size = device_size(path, system, seek_end, &boot)?;
    let inner = probe.inner;
    Ok((AlignedReader::new(inner, size), size))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aligned_reader_serves_unaligned_requests() {
        let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let mut r = AlignedReader::new(std::io::Cursor::new(data.clone()), data.len() as u64);
        r.seek(SeekFrom::Start(65_530)).unwrap();
        let mut buf = [0u8; 20];
        r.read_exact(&mut buf).unwrap();
        assert_eq!(&buf[..], &data[65_530..65_550]);
        r.seek(SeekFrom::End(-5)).unwrap();
        let mut tail = Vec::new();
        r.read_to_end(&mut tail).unwrap();
        assert_eq!(tail, data[data.len() - 5..].to_vec());
        assert!(is_live_volume("\\\\.\\C:"));
        assert!(!is_live_volume("C:\\image.dd"));
        assert_eq!(live_label("\\\\.\\C:"), "live_C");
    }

    #[test]
    fn a_physical_drive_is_sized_by_the_system_not_by_a_boot_sector() {
        assert!(is_physical_drive("\\\\.\\PhysicalDrive0") && is_physical_drive("//./physicaldrive12"));
        assert!(!is_physical_drive("\\\\.\\C:") && !is_physical_drive("\\\\.\\PhysicalDrive") && !is_physical_drive("/dev/sda"));
        assert!(is_live_volume("\\\\.\\PhysicalDrive0"));
        assert_eq!(live_label("\\\\.\\PhysicalDrive0"), "live_PhysicalDrive0");
        // a disk starts with a partition table: no NTFS boot sector there, and no seek to the end
        let mut mbr = [0u8; 512];
        mbr[510] = 0x55;
        mbr[511] = 0xAA;
        assert_eq!(device_size("\\\\.\\PhysicalDrive0", Some(500_107_862_016), None, &mbr), Ok(500_107_862_016));
        let refused = device_size("\\\\.\\PhysicalDrive0", None, None, &mbr).unwrap_err();
        assert!(refused.contains("physical drive") && refused.contains("volumes"), "{}", refused);
        // a Linux block device is measured by a seek
        assert_eq!(device_size("/dev/sda", None, Some(1 << 30), &mbr), Ok(1 << 30));
        // a volume whose length the system would not give: the boot sector's geometry
        let mut boot = [0u8; 512];
        boot[3..11].copy_from_slice(b"NTFS    ");
        boot[11..13].copy_from_slice(&512u16.to_le_bytes());
        boot[40..48].copy_from_slice(&2047u64.to_le_bytes());
        assert_eq!(device_size("\\\\.\\C:", None, None, &boot), Ok(2048 * 512));
        // the system's answer covers the whole device and is taken first
        assert_eq!(device_size("\\\\.\\C:", Some(4096 * 512), None, &boot), Ok(4096 * 512));
        assert!(device_size("\\\\.\\D:", None, None, &mbr).is_err());
    }
}
