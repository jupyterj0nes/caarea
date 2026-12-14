//! What the text metadata of an LVM2 volume group says beyond where the plain segments lie:
//! the identity and the age of the group (UUID, `seqno`), every physical volume it is made
//! of, and for each logical volume the type of its segments and the volumes below it (the
//! legs of a mirror or of a RAID 1, the pool of a thin volume).
//!
//! The text is read here and not by the `lvm2` crate: the crate refuses a whole group when
//! one of its volumes is striped over two disks (`stripes` with four elements), and it
//! gives neither the list of physical volumes nor these fields.
//! The format: <https://github.com/libyal/libvslvm/blob/main/documentation/Logical%20Volume%20Manager%20(LVM)%20format.asciidoc>

use std::io::SeekFrom;

use super::linux_image::ReadSeek;

/// The metadata text of a group is a few kilobytes; more than this is not metadata.
const MOST_TEXT: u64 = 16 << 20;

/// A value of the metadata text.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Val {
    Str(String),
    Num(i64),
    List(Vec<Val>),
    Group(Vec<(String, Val)>),
}

impl Val {
    fn get(&self, name: &str) -> Option<&Val> {
        match self {
            Val::Group(entries) => entries.iter().find(|(n, _)| n == name).map(|(_, v)| v),
            _ => None,
        }
    }

    fn text(&self, name: &str) -> Option<&str> {
        match self.get(name) {
            Some(Val::Str(s)) => Some(s),
            _ => None,
        }
    }

    fn number(&self, name: &str) -> Option<u64> {
        match self.get(name) {
            Some(Val::Num(n)) => u64::try_from(*n).ok(),
            _ => None,
        }
    }

    fn list(&self, name: &str) -> &[Val] {
        match self.get(name) {
            Some(Val::List(items)) => items,
            _ => &[],
        }
    }

    fn groups(&self, name: &str) -> Vec<(&str, &Val)> {
        match self.get(name) {
            Some(Val::Group(entries)) => entries.iter().filter(|(_, v)| matches!(v, Val::Group(_))).map(|(n, v)| (n.as_str(), v)).collect(),
            _ => Vec::new(),
        }
    }
}

struct Parser<'a> {
    text: &'a [u8],
    at: usize,
}

impl Parser<'_> {
    /// Skips blanks and `# comments`.
    fn blanks(&mut self) {
        while let Some(&c) = self.text.get(self.at) {
            if c == b'#' {
                while self.text.get(self.at).is_some_and(|&c| c != b'\n') {
                    self.at += 1;
                }
            } else if c.is_ascii_whitespace() {
                self.at += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.blanks();
        self.text.get(self.at).copied()
    }

    fn word(&mut self) -> Option<String> {
        self.blanks();
        let start = self.at;
        while self.text.get(self.at).is_some_and(|&c| !c.is_ascii_whitespace() && !b"{}=[],#\"".contains(&c) && c != 0) {
            self.at += 1;
        }
        (self.at > start).then(|| String::from_utf8_lossy(&self.text[start..self.at]).to_string())
    }

    fn value(&mut self, depth: usize) -> Option<Val> {
        match self.peek()? {
            b'"' => {
                self.at += 1;
                let mut out = Vec::new();
                loop {
                    match *self.text.get(self.at)? {
                        b'"' => break,
                        b'\\' => {
                            out.push(*self.text.get(self.at + 1)?);
                            self.at += 2;
                        }
                        c => {
                            out.push(c);
                            self.at += 1;
                        }
                    }
                }
                self.at += 1;
                Some(Val::Str(String::from_utf8_lossy(&out).to_string()))
            }
            b'[' if depth > 0 => {
                self.at += 1;
                let mut items = Vec::new();
                loop {
                    match self.peek()? {
                        b']' => break,
                        b',' => self.at += 1,
                        _ => items.push(self.value(depth - 1)?),
                    }
                }
                self.at += 1;
                Some(Val::List(items))
            }
            _ => {
                let word = self.word()?;
                Some(word.parse::<i64>().map(Val::Num).unwrap_or(Val::Str(word)))
            }
        }
    }

    /// `name = value` and `name { ... }`, to the closing brace or the end of the text.
    fn entries(&mut self, depth: usize) -> Option<Vec<(String, Val)>> {
        let mut out = Vec::new();
        loop {
            match self.peek() {
                None | Some(0) => break,
                Some(b'}') => break,
                _ => {}
            }
            let name = self.word()?;
            match self.peek()? {
                b'=' => {
                    self.at += 1;
                    out.push((name, self.value(depth)?));
                }
                b'{' if depth > 0 => {
                    self.at += 1;
                    let inside = self.entries(depth - 1)?;
                    if self.peek()? != b'}' {
                        return None;
                    }
                    self.at += 1;
                    out.push((name, Val::Group(inside)));
                }
                _ => return None,
            }
        }
        Some(out)
    }
}

/// The metadata text as a tree. `None` for a text that is not written as LVM writes it.
pub(crate) fn parse(text: &str) -> Option<Val> {
    let mut p = Parser { text: text.as_bytes(), at: 0 };
    p.entries(16).map(Val::Group)
}

/// One physical volume of a group, as the group's metadata names it.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Pv {
    /// `pv0`, `pv1`...
    pub name: String,
    /// Its UUID, with the dashes LVM prints.
    pub id: String,
    /// The device it was on when the metadata was written (`/dev/sdb1`).
    pub device: String,
    /// The group had lost it when the metadata was written.
    pub missing: bool,
    /// Where its extents start, in units of 512 bytes from its own start.
    pub pe_start: u64,
}

/// One segment of a logical volume.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Segment {
    pub start: u64,
    pub count: u64,
    /// `striped` (linear when it has one stripe), `mirror`, `raid1`, `thin`, `thin-pool`...
    pub kind: String,
    pub stripe_count: u64,
    /// Where a `striped` segment lies: physical volume and first extent, one per stripe.
    /// For a `mirror`: its legs, each a logical volume and the extent it starts at there.
    pub areas: Vec<(String, u64)>,
    /// The data volumes of a RAID segment (`<lv>_rimage_<n>`), in order.
    pub images: Vec<String>,
    /// The pool of a thin volume.
    pub pool: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Lv {
    pub name: String,
    /// Shown by `lvs`: the legs of a mirror, the data and metadata of a pool are not.
    pub visible: bool,
    pub segments: Vec<Segment>,
}

/// A volume group as one of its physical volumes tells it.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Group {
    pub name: String,
    pub id: String,
    /// Counts the changes made to the group: of two copies, the higher is the newer.
    pub seqno: u64,
    /// The size of an extent, in units of 512 bytes.
    pub extent_sectors: u64,
    pub pvs: Vec<Pv>,
    pub lvs: Vec<Lv>,
}

impl Group {
    pub(crate) fn lv(&self, name: &str) -> Option<&Lv> {
        self.lvs.iter().find(|l| l.name == name)
    }
}

/// Name and number pairs of a list: `["pv0", 0, "pv1", 512]`.
fn pairs(items: &[Val]) -> Vec<(String, u64)> {
    items
        .chunks(2)
        .filter_map(|c| match c {
            [Val::Str(name), Val::Num(n)] => Some((name.clone(), u64::try_from(*n).ok()?)),
            _ => None,
        })
        .collect()
}

/// The group a metadata text describes.
pub(crate) fn group_of_text(text: &str) -> Option<Group> {
    let root = parse(text)?;
    let Val::Group(top) = &root else { return None };
    // beside the group the text holds a few values of its own (`contents`, `version`...)
    let (name, vg) = top.iter().find(|(_, v)| matches!(v, Val::Group(_)) && v.get("physical_volumes").is_some())?;
    let pvs = vg
        .groups("physical_volumes")
        .into_iter()
        .map(|(pv_name, pv)| Pv {
            name: pv_name.to_string(),
            id: pv.text("id").unwrap_or_default().to_string(),
            device: pv.text("device").unwrap_or_default().to_string(),
            missing: pv.list("flags").iter().any(|f| *f == Val::Str("MISSING".to_string())),
            pe_start: pv.number("pe_start").unwrap_or(0),
        })
        .collect();
    let mut lvs = Vec::new();
    for (lv_name, lv) in vg.groups("logical_volumes") {
        let mut segments = Vec::new();
        let Val::Group(fields) = lv else { continue };
        for (_, seg) in fields.iter().filter(|(n, v)| n.starts_with("segment") && matches!(v, Val::Group(_))) {
            let kind = seg.text("type").unwrap_or_default().to_string();
            let names = |key: &str| seg.list(key).iter().filter_map(|v| if let Val::Str(s) = v { Some(s.clone()) } else { None }).collect::<Vec<String>>();
            // a RAID names its volumes in pairs, metadata then data; RAID 0 has no metadata
            let mut images: Vec<String> = names("raids").chunks(2).filter_map(|c| c.get(1).cloned()).collect();
            images.extend(names("raid0_lvs"));
            segments.push(Segment {
                start: seg.number("start_extent")?,
                count: seg.number("extent_count")?,
                stripe_count: seg.number("stripe_count").unwrap_or(0),
                areas: if kind == "mirror" { pairs(seg.list("mirrors")) } else { pairs(seg.list("stripes")) },
                images,
                pool: seg.text("thin_pool").map(|s| s.to_string()),
                kind,
            });
        }
        segments.sort_by_key(|s| s.start);
        lvs.push(Lv { name: lv_name.to_string(), visible: lv.list("status").iter().any(|f| *f == Val::Str("VISIBLE".to_string())), segments });
    }
    Some(Group { name: name.clone(), id: vg.text("id").unwrap_or_default().to_string(), seqno: vg.number("seqno").unwrap_or(0), extent_sectors: vg.number("extent_size").unwrap_or(0), pvs, lvs })
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

/// The metadata text of the physical volume at `pv_offset`: the label in its second 512
/// bytes leads to the metadata area, whose header says where in it the current text is.
/// The area is a ring: a text that reaches its end goes on after its first 512 bytes.
pub(crate) fn read_text(reader: &mut dyn ReadSeek, pv_offset: u64) -> Option<String> {
    let mut read = |at: u64, len: usize| -> Option<Vec<u8>> {
        let mut buf = vec![0u8; len];
        (reader.seek(SeekFrom::Start(pv_offset + at)).is_ok() && reader.read_exact(&mut buf).is_ok()).then_some(buf)
    };
    let label = read(512, 512)?;
    if &label[0..8] != b"LABELONE" || &label[24..32] != b"LVM2 001" {
        return None;
    }
    // the header of the volume: its UUID and size, the data areas, then the metadata areas,
    // each list ended by an empty entry
    let mut at = u32::from_le_bytes(label[20..24].try_into().unwrap()) as usize + 40;
    let mut lists = 0;
    let mut area: Option<u64> = None;
    while at + 16 <= label.len() && lists < 2 {
        let (offset, size) = (u64_at(&label, at), u64_at(&label, at + 8));
        at += 16;
        if offset == 0 && size == 0 {
            lists += 1;
        } else if lists == 1 && area.is_none() {
            area = Some(offset);
        }
    }
    let area = area?;
    let header = read(area, 512)?;
    if &header[4..20] != b" LVM2 x[5A%r0N*>" {
        return None;
    }
    let area_size = u64_at(&header, 32);
    let (text_at, text_len) = (u64_at(&header, 40), u64_at(&header, 48));
    if text_at < 512 || text_len == 0 || text_len > MOST_TEXT || (area_size != 0 && text_len > area_size) {
        return None;
    }
    let first = if area_size != 0 { text_len.min(area_size.saturating_sub(text_at)) } else { text_len };
    let mut text = read(area + text_at, first as usize)?;
    if first < text_len {
        text.extend(read(area + 512, (text_len - first) as usize)?);
    }
    let end = text.iter().position(|&b| b == 0).unwrap_or(text.len());
    Some(String::from_utf8_lossy(&text[..end]).to_string())
}

/// The UUID of the physical volume at `pv_offset`, from its label: 32 characters, with
/// none of the dashes LVM prints.
pub(crate) fn read_pv_uuid(reader: &mut dyn ReadSeek, pv_offset: u64) -> Option<String> {
    let mut label = [0u8; 512];
    if reader.seek(SeekFrom::Start(pv_offset + 512)).is_err() || reader.read_exact(&mut label).is_err() || &label[0..8] != b"LABELONE" {
        return None;
    }
    let at = u32::from_le_bytes(label[20..24].try_into().unwrap()) as usize;
    let uuid = label.get(at..at + 32)?;
    Some(String::from_utf8_lossy(uuid).to_string())
}

/// The group the physical volume at `pv_offset` belongs to, as its own metadata tells it.
pub(crate) fn read_group(reader: &mut dyn ReadSeek, pv_offset: u64) -> Option<Group> {
    group_of_text(&read_text(reader, pv_offset)?)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A metadata text as `vgcfgbackup` shows one: a group on two physical volumes with a
    /// linear volume over both, a RAID 1, an old mirror, a thin pool and a volume striped
    /// over the two.
    pub(crate) const TEXT: &str = r#"vg0 {
	id = "Gq1Xl2-aaaa-bbbb-cccc-dddd-eeee-ffffff"
	seqno = 14
	format = "lvm2"			# informational
	status = ["RESIZEABLE", "READ", "WRITE"]
	flags = []
	extent_size = 8192		# 4 Megabytes
	max_lv = 0
	max_pv = 0
	metadata_copies = 0

	physical_volumes {

		pv0 {
			id = "AAAAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAAAA"
			device = "/dev/sdb1"	# Hint only

			status = ["ALLOCATABLE"]
			flags = []
			dev_size = 4192256	# 1.99902 Gigabytes
			pe_start = 2048
			pe_count = 511	# 1.99609 Gigabytes
		}

		pv1 {
			id = "BBBBBB-BBBB-BBBB-BBBB-BBBB-BBBB-BBBBBB"
			device = "/dev/sdc1"	# Hint only

			status = ["ALLOCATABLE"]
			flags = ["MISSING"]
			dev_size = 4192256	# 1.99902 Gigabytes
			pe_start = 2048
			pe_count = 511	# 1.99609 Gigabytes
		}
	}

	logical_volumes {

		data {
			id = "LVLVLV-0000-0000-0000-0000-0000-000001"
			status = ["READ", "WRITE", "VISIBLE"]
			flags = []
			creation_time = 1700000000	# 2023-11-14 22:13:20 +0000
			creation_host = "srv \"one\""
			segment_count = 2

			segment1 {
				start_extent = 0
				extent_count = 100	# 400 Megabytes

				type = "striped"
				stripe_count = 1	# linear

				stripes = [
					"pv0", 0
				]
			}
			segment2 {
				start_extent = 100
				extent_count = 50	# 200 Megabytes

				type = "striped"
				stripe_count = 1	# linear

				stripes = [
					"pv1", 0
				]
			}
		}

		safe {
			id = "LVLVLV-0000-0000-0000-0000-0000-000002"
			status = ["READ", "WRITE", "VISIBLE"]
			flags = []
			creation_time = 1700000000
			creation_host = "srv"
			segment_count = 1

			segment1 {
				start_extent = 0
				extent_count = 25

				type = "raid1"
				device_count = 2
				region_size = 4096

				raids = ["safe_rmeta_0", "safe_rimage_0", "safe_rmeta_1", "safe_rimage_1"]
			}
		}

		safe_rimage_0 {
			id = "LVLVLV-0000-0000-0000-0000-0000-000003"
			status = ["READ", "WRITE"]
			flags = []
			creation_time = 1700000000
			creation_host = "srv"
			segment_count = 1

			segment1 {
				start_extent = 0
				extent_count = 25
				type = "striped"
				stripe_count = 1	# linear
				stripes = [
					"pv0", 101
				]
			}
		}

		old {
			id = "LVLVLV-0000-0000-0000-0000-0000-000004"
			status = ["READ", "WRITE", "VISIBLE"]
			flags = []
			creation_time = 1700000000
			creation_host = "srv"
			segment_count = 1

			segment1 {
				start_extent = 0
				extent_count = 10
				type = "mirror"
				mirror_count = 2
				mirror_log = "old_mlog"
				region_size = 1024
				mirrors = [
					"old_mimage_0", 0,
					"old_mimage_1", 0
				]
			}
		}

		thin1 {
			id = "LVLVLV-0000-0000-0000-0000-0000-000005"
			status = ["READ", "WRITE", "VISIBLE"]
			flags = []
			creation_time = 1700000000
			creation_host = "srv"
			segment_count = 1

			segment1 {
				start_extent = 0
				extent_count = 256
				type = "thin"
				thin_pool = "pool0"
				transaction_id = 1
				device_id = 1
			}
		}

		fast {
			id = "LVLVLV-0000-0000-0000-0000-0000-000006"
			status = ["READ", "WRITE", "VISIBLE"]
			flags = []
			creation_time = 1700000000
			creation_host = "srv"
			segment_count = 1

			segment1 {
				start_extent = 0
				extent_count = 20
				type = "striped"
				stripe_count = 2
				stripe_size = 128	# 64 Kilobytes

				stripes = [
					"pv0", 200,
					"pv1", 200
				]
			}
		}
	}

}
# Generated by LVM2 version 2.03.11(2) (2021-01-08): Tue Nov 14 22:13:20 2023

contents = "Text Format Volume Group"
version = 1

description = ""

creation_host = "srv"	# Linux srv 5.10.0 #1 SMP x86_64
creation_time = 1700000000	# Tue Nov 14 22:13:20 2023
"#;

    #[test]
    fn the_metadata_text_tells_the_group_its_disks_and_its_volumes() {
        let g = group_of_text(TEXT).expect("parsed");
        assert_eq!((g.name.as_str(), g.id.as_str(), g.seqno), ("vg0", "Gq1Xl2-aaaa-bbbb-cccc-dddd-eeee-ffffff", 14));
        let pvs: Vec<(&str, &str, bool)> = g.pvs.iter().map(|p| (p.name.as_str(), p.device.as_str(), p.missing)).collect();
        assert_eq!(pvs, vec![("pv0", "/dev/sdb1", false), ("pv1", "/dev/sdc1", true)]);
        assert_eq!((g.extent_sectors, g.pvs[0].pe_start), (8192, 2048));
        assert_eq!(g.pvs[1].id, "BBBBBB-BBBB-BBBB-BBBB-BBBB-BBBB-BBBBBB");

        let data = g.lv("data").unwrap();
        assert!(data.visible);
        let placed: Vec<(u64, u64, &str, &[(String, u64)])> = data.segments.iter().map(|s| (s.start, s.count, s.kind.as_str(), &s.areas[..])).collect();
        assert_eq!(placed, vec![(0, 100, "striped", &[("pv0".to_string(), 0)][..]), (100, 50, "striped", &[("pv1".to_string(), 0)][..])]);

        // the legs of a RAID 1 are its data volumes, not the metadata ones; they are not shown
        let safe = &g.lv("safe").unwrap().segments[0];
        assert_eq!((safe.kind.as_str(), &safe.images[..]), ("raid1", &["safe_rimage_0".to_string(), "safe_rimage_1".to_string()][..]));
        assert!(!g.lv("safe_rimage_0").unwrap().visible);
        let old = &g.lv("old").unwrap().segments[0];
        assert_eq!((old.kind.as_str(), &old.areas[..]), ("mirror", &[("old_mimage_0".to_string(), 0), ("old_mimage_1".to_string(), 0)][..]));
        let thin = &g.lv("thin1").unwrap().segments[0];
        assert_eq!((thin.kind.as_str(), thin.pool.as_deref()), ("thin", Some("pool0")));
        let fast = &g.lv("fast").unwrap().segments[0];
        assert_eq!((fast.stripe_count, fast.areas.len()), (2, 2));
    }

    #[test]
    fn a_text_that_is_not_metadata_gives_no_group() {
        assert_eq!(group_of_text(""), None);
        assert_eq!(group_of_text("contents = \"Text Format Volume Group\"\nversion = 1\n"), None);
        assert_eq!(group_of_text("vg0 {\n id = \"x\"\n physical_volumes {\n"), None);
        assert!(parse(&"a { ".repeat(64)).is_none(), "nesting has a limit");
    }
}
