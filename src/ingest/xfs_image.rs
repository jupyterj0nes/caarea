//! XFS volumes inside disk images: the file system RHEL, Rocky, Alma and Oracle Linux install
//! by default, as a partition or as an LVM logical volume. Read through the `rust-fs-xfs`
//! driver (short-form, block, leaf and node directories, extent and B+tree forks, v4 and v5
//! with checksums) over the same borrowed reader the ext path uses; the files the Linux
//! parsers know come out as the same root tree the ext4 path produces, so the extracted
//! directory is handled exactly like a UAC collection. The driver and the walk are the ones
//! faramir uses.
//!
//! XFS has no equivalent of the ext4 journal recovery: its log holds operations, not block
//! copies, so nothing deleted comes back from here (`--carve` still reads the raw bytes).

use std::io::{Read, Seek, SeekFrom};
use std::marker::PhantomData;
use std::path::Path;
use std::sync::{Arc, Mutex};

use fs_core::BlockRead;
use fs_xfs::inode::Inode;
use fs_xfs::Filesystem;

use super::linux_image::{forget_lifetime, set_mtime, write_file, Copied, EntryKind, ReadSeek, VolumeFs};

/// Magic of an XFS superblock, at byte 0 of the volume.
pub const XFS_MAGIC: &[u8; 4] = b"XFSB";

/// Does an XFS superblock sit at `offset`?
pub fn verify_xfs_superblock<R: Read + Seek + ?Sized>(reader: &mut R, offset: u64) -> bool {
    if reader.seek(SeekFrom::Start(offset)).is_err() {
        return false;
    }
    let mut magic = [0u8; 4];
    reader.read_exact(&mut magic).is_ok() && &magic == XFS_MAGIC
}

/// Reader bridge: the driver owns an `Arc<dyn BlockRead>`, our reader is borrowed. The
/// `Filesystem` never outlives the borrow ([`XfsVolume`] carries it in its type), and
/// nothing else touches the reader meanwhile; the mutex serialises the driver's reads.
struct BorrowedBlock {
    reader: Mutex<*mut (dyn ReadSeek + 'static)>,
    offset: u64,
    size: u64,
}

unsafe impl Send for BorrowedBlock {}
unsafe impl Sync for BorrowedBlock {}

impl BlockRead for BorrowedBlock {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> fs_core::Result<()> {
        let guard = self.reader.lock().map_err(|_| fs_core::Error::Io(std::io::Error::other("reader poisoned")))?;
        let ptr: *mut (dyn ReadSeek + 'static) = *guard;
        let reader = unsafe { &mut *ptr };
        reader.seek(SeekFrom::Start(self.offset + offset)).map_err(fs_core::Error::Io)?;
        reader.read_exact(buf).map_err(fs_core::Error::Io)
    }

    fn size_bytes(&self) -> u64 {
        self.size
    }
}

fn join(dir: &str, name: &str) -> String {
    if dir == "/" {
        format!("/{}", name)
    } else {
        format!("{}/{}", dir.trim_end_matches('/'), name)
    }
}

/// Resolve a symlink target relative to the directory holding the link.
fn resolve_link(dir: &str, target: &str) -> String {
    let joined = if target.starts_with('/') { target.to_string() } else { join(dir, target) };
    let mut parts: Vec<&str> = Vec::new();
    for c in joined.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            x => parts.push(x),
        }
    }
    format!("/{}", parts.join("/"))
}

/// An XFS file system over a borrowed reader.
pub(crate) struct XfsVolume<'a> {
    fs: Filesystem,
    _reader: PhantomData<&'a mut ()>,
}

impl<'a> XfsVolume<'a> {
    pub(crate) fn open(reader: &'a mut dyn ReadSeek, offset: u64) -> Result<Self, String> {
        let size = reader.seek(SeekFrom::End(0)).map(|end| end.saturating_sub(offset)).unwrap_or(u64::MAX);
        let device: Arc<dyn BlockRead> = Arc::new(BorrowedBlock { reader: Mutex::new(forget_lifetime(reader)), offset, size });
        let fs = Filesystem::mount(device).map_err(|e| format!("cannot mount XFS file system at {:#x}: {}", offset, e))?;
        Ok(XfsVolume { fs, _reader: PhantomData })
    }

    /// Inode of a path, with a symlink in the final component followed (bounded chain).
    fn open_path(&self, path: &str, hops: usize) -> Option<(Inode, Vec<u8>)> {
        if hops > 8 {
            return None;
        }
        let inode = self.fs.lookup_path(path).ok()?;
        let (inode, raw) = self.fs.read_inode_raw(inode.ino).ok()?;
        if inode.is_symlink() {
            let target = self.fs.read_link(&inode, &raw).ok()?;
            let target = String::from_utf8_lossy(&target).to_string();
            let dir = path.rsplit_once('/').map(|(d, _)| if d.is_empty() { "/" } else { d }).unwrap_or("/");
            return self.open_path(&resolve_link(dir, &target), hops + 1);
        }
        Some((inode, raw))
    }
}

impl VolumeFs for XfsVolume<'_> {
    fn list(&mut self, path: &str) -> Option<Vec<(String, EntryKind)>> {
        let (inode, raw) = self.open_path(path, 0)?;
        if !inode.is_dir() {
            return None;
        }
        let entries = self.fs.read_dir(&inode, &raw).ok()?;
        let mut out = Vec::new();
        for e in entries {
            let name = String::from_utf8_lossy(&e.name).to_string();
            if name == "." || name == ".." {
                continue;
            }
            let kind = match self.fs.lookup_path(&join(path, &name)) {
                Ok(i) if i.is_symlink() => EntryKind::Link,
                Ok(i) if i.is_dir() => EntryKind::Dir,
                Ok(i) if i.is_regular_file() => EntryKind::File,
                _ => EntryKind::Other,
            };
            out.push((name, kind));
        }
        out.sort();
        Some(out)
    }

    fn copy(&mut self, path: &str, dest: &Path, max_bytes: u64) -> Copied {
        let Some((inode, raw)) = self.open_path(path, 0) else { return Copied::Absent };
        if !inode.is_regular_file() {
            return Copied::Absent;
        }
        if inode.size > max_bytes {
            return Copied::TooBig;
        }
        let data = match self.fs.read_file(&inode, &raw) {
            Ok(d) => d,
            Err(e) => return Copied::Failed(e.to_string()),
        };
        if let Err(e) = write_file(dest, &data) {
            return Copied::Failed(e.to_string());
        }
        set_mtime(dest, inode.mtime.sec, 0);
        Copied::Done
    }

    fn read_small(&mut self, path: &str, max_bytes: u64) -> Option<Vec<u8>> {
        let (inode, raw) = self.open_path(path, 0)?;
        if !inode.is_regular_file() || inode.size > max_bytes {
            return None;
        }
        self.fs.read_file(&inode, &raw).ok()
    }

    fn link_target(&mut self, path: &str) -> Option<String> {
        let inode = self.fs.lookup_path(path).ok()?;
        if !inode.is_symlink() {
            return None;
        }
        let (inode, raw) = self.fs.read_inode_raw(inode.ino).ok()?;
        self.fs.read_link(&inode, &raw).ok().map(|t| String::from_utf8_lossy(&t).to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xfs_magic_at_partition_start() {
        let mut img = vec![0u8; 4096];
        img[..4].copy_from_slice(b"XFSB");
        let mut c = std::io::Cursor::new(img);
        assert!(verify_xfs_superblock(&mut c, 0));
        assert!(!verify_xfs_superblock(&mut c, 512));
        assert_eq!(resolve_link("/etc/systemd/system", "../../../usr/lib/systemd/system/x.service"), "/usr/lib/systemd/system/x.service");
        assert_eq!(resolve_link("/etc", "/usr/share/zoneinfo/Europe/Madrid"), "/usr/share/zoneinfo/Europe/Madrid");
    }

    /// The reader over the XFS partition of the fixture image: a file, a folder, a link and
    /// the file behind it, and a deleted file that does not come back. The files read are the
    /// ones the image holds (a crontab, a unit), whatever the staging copies of an image.
    #[test]
    fn a_file_a_folder_and_a_link_are_read_from_the_fixture_partition() {
        use std::io::Read as _;
        let gz = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/linux_disk/gpt_xfs.img.gz");
        let mut img = Vec::new();
        flate2::read::GzDecoder::new(std::fs::File::open(gz).expect("fixture")).read_to_end(&mut img).unwrap();
        let mut c = std::io::Cursor::new(img);
        let at = (0..c.get_ref().len() as u64).step_by(512).find(|o| verify_xfs_superblock(&mut c, *o)).expect("an XFS superblock in the image");
        let mut vol = XfsVolume::open(&mut c, at).expect("mount");
        let crontab = String::from_utf8(vol.read_small("/etc/crontab", 1 << 20).expect("/etc/crontab")).unwrap();
        assert!(crontab.contains("/opt/lab/xfs/"), "{}", crontab);
        let cron_d: Vec<String> = vol.list("/etc/cron.d").expect("/etc/cron.d").into_iter().map(|(n, _)| n).collect();
        assert!(cron_d.contains(&"lab".to_string()) && !cron_d.contains(&"gone".to_string()), "{:?}", cron_d);
        let wants = "/etc/systemd/system/multi-user.target.wants/lab.service";
        assert!(vol.link_target(wants).is_some_and(|t| t.ends_with("lab.service")), "{:?}", vol.link_target(wants));
        let unit = String::from_utf8(vol.read_small(wants, 1 << 20).expect("the unit behind the link")).unwrap();
        assert!(unit.contains("ExecStart=/opt/lab/xfs/service.sh"), "{}", unit);
        let dest = std::env::temp_dir().join(format!("caarea_xfs_copy_{}", std::process::id()));
        assert!(matches!(vol.copy("/etc/hostname", &dest, 1 << 20), Copied::Done));
        assert_eq!(std::fs::read_to_string(&dest).unwrap().trim(), "lab-xfs");
        let _ = std::fs::remove_file(&dest);
    }
}
