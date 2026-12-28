//! Recovery of deleted registry keys and values from the free cells of a hive.
//!
//! The cell walker is `blockcarve::hive_cells` (faramir's, shared by faramir, caarea and
//! masstin): free `nk` cells with their path rebuilt through the parent chain and the values
//! their list still points to, plus freed values no deleted key references. This module
//! turns the ones that record executions into rows with the `deleted` origin: BAM entries,
//! UserAssist, MUICache, the Compatibility Assistant store, Amcache programs and files, and
//! any other key or value named after a program.
//!
//! A deleted key or value that only says what was set to run (a service, a Run value, a
//! scheduled task, any setting whose data is a command) gives no row: that is persistence,
//! and faramir recovers it from the same cells.

pub use blockcarve::hive_cells::{DeletedKey, DeletedScan, HiveImage, RawKey, RawValue, REG_BINARY, REG_QWORD};

use crate::parsers::evtx::Event;
use crate::provenance::{Origin, Provenance};
use crate::utils::{filetime_to_iso, resolve_sid};

/// FILETIME bounds for "plausible" binary timestamps (2000-01-01 .. 2040-01-01).
const FT_MIN: u64 = blockcarve::FILETIME_2000;
const FT_MAX: u64 = blockcarve::FILETIME_2040;

/// Binary data of a `REG_BINARY` / `REG_QWORD` value (BAM entries start with a FILETIME).
fn binary(v: &RawValue) -> Option<&[u8]> {
    matches!(v.data_type, REG_BINARY | REG_QWORD).then_some(v.data.as_deref()).flatten()
}

// ─── turning recovered cells into execution rows ───────────────────────────

fn looks_executable(s: &str) -> bool {
    let d = s.trim().to_ascii_lowercase();
    if d.is_empty() {
        return false;
    }
    let ext = [".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".scr", ".com", ".msi", ".hta", ".sys"];
    ext.iter().any(|e| d.contains(e)) || d.contains(":\\") || d.starts_with("\\device\\")
}

/// Is a value one of those a program leaves by running: named after the program itself
/// (`C:\\Tools\\x.exe.FriendlyAppName`, `\\Device\\HarddiskVolume3\\x.exe`), or an entry of the Run
/// dialog (`a` = `cmd.exe\\1`)? A setting whose data is a command (`ImagePath`, `Debugger`, a
/// Run value called `Updater`) says what was set to run, not that it ran.
fn names_a_program(name: &str, text: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.contains(":\\") || n.starts_with("\\device\\") || (n.len() == 1 && n.as_bytes()[0].is_ascii_lowercase() && text.trim_end_matches('\0').ends_with("\\1"))
}

fn plausible_filetime(ft: u64) -> bool {
    (FT_MIN..FT_MAX).contains(&ft)
}

/// Segment of a path after `marker` (case-insensitive), e.g. the SID after `UserSettings\`.
fn after<'a>(path: &'a str, marker: &str) -> Option<&'a str> {
    let lower = path.to_ascii_lowercase();
    let m = marker.to_ascii_lowercase();
    let p = lower.find(&m)? + m.len();
    Some(&path[p..])
}

fn contains_ci(path: &str, needle: &str) -> bool {
    path.to_ascii_lowercase().contains(&needle.to_ascii_lowercase())
}

/// What a deleted key means for the timeline: `(artifact, process name, description)`.
fn classify_key(dk: &DeletedKey) -> Option<(&'static str, String, String)> {
    let path = dk.path.strip_prefix("?\\").unwrap_or(&dk.path);
    let name = dk.key.name.clone();
    let text = |n: &str| dk.values.iter().find(|v| v.name.eq_ignore_ascii_case(n)).and_then(|v| v.text()).unwrap_or_default();
    // what was set to run and is gone: faramir's, not a row here
    if (contains_ci(path, "\\Services\\") && !contains_ci(path, "\\bam\\")) || contains_ci(path, "\\CurrentVersion\\Run") || contains_ci(path, "TaskCache\\") {
        return None;
    }
    if contains_ci(path, "InventoryApplicationFile\\") {
        let p = text("LowerCaseLongPath");
        return Some(("registry:amcache:file", if p.is_empty() { name.clone() } else { p }, format!("Amcache file entry deleted: {} {}", name, text("ProductName"))));
    }
    if contains_ci(path, "InventoryApplication\\") {
        return Some(("registry:amcache:program", text("Name"), format!("Amcache program entry deleted: {} {} {}", text("Name"), text("Version"), text("Publisher"))));
    }
    if contains_ci(path, "\\UserAssist\\") && contains_ci(path, "\\Count") {
        return Some(("registry:userassist", name.clone(), format!("UserAssist key deleted: {}", path)));
    }
    if contains_ci(path, "\\Shell\\MuiCache") {
        return Some(("registry:muicache", name.clone(), format!("MUICache key deleted: {}", path)));
    }
    if contains_ci(path, "Compatibility Assistant\\Store") {
        return Some(("registry:pca_store", name.clone(), format!("PCA store key deleted: {}", path)));
    }
    // generic: a deleted key with a value named after a program (the way MUICache, the
    // compatibility layers and the Run dialog keep what ran). A key whose values are settings
    // that hold a command is configuration, and gives no row.
    let exec_values: Vec<String> = dk
        .values
        .iter()
        .filter_map(|v| v.text().map(|t| format!("{}={}", v.name, t)))
        .filter(|t| looks_executable(t))
        .collect();
    let of_a_program = dk.values.iter().any(|v| v.text().is_some_and(|t| names_a_program(&v.name, &t)));
    if !exec_values.is_empty() && of_a_program {
        return Some(("registry:deleted_key", exec_values[0].split_once('=').map(|(_, v)| v.to_string()).unwrap_or_default(), format!("Deleted key {}: {}", path, exec_values.join(" | "))));
    }
    None
}

/// Rows for one hive. `user` and `computer` are the ones the live parse decided.
pub fn events_for_hive(bytes: &[u8], computer: &str, user: &str, _source: &str) -> (Vec<Event>, usize, usize) {
    let Some(image) = HiveImage::new(bytes) else { return (Vec::new(), 0, 0) };
    let scan = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| image.scan())) {
        Ok(s) => s,
        Err(_) => return (Vec::new(), 0, 0),
    };
    let deleted = Provenance::new(Origin::Deleted, "");
    let hive_time = filetime_to_iso(image.hive_timestamp());
    let mut events = Vec::new();
    let mk = |ts: String, artifact: &str, user: String, proc: String, details: String| Event {
        source_file: String::new(),
        timestamp: ts,
        computer: computer.to_string(),
        artifact: deleted.apply(artifact),
        event_id: 0,
        pid: 0,
        subject_username: user.clone(),
        target_username: user,
        processname: proc,
        commandline: Some(details),
        parentprocessname: String::new(),
        meta: None,
    };

    for dk in &scan.deleted_keys {
        let lower = dk.path.to_ascii_lowercase();
        // BAM: the deleted key is a user's SID folder; its values are the executions
        if lower.contains("\\bam\\state\\usersettings\\") {
            let sid = after(&dk.path, "UserSettings\\").unwrap_or("").split('\\').next().unwrap_or("").to_string();
            let who = if sid.starts_with("S-1-") { resolve_sid(&sid) } else { user.to_string() };
            for v in &dk.values {
                if let Some(bin) = binary(v) {
                    if bin.len() >= 8 {
                        let ft = u64::from_le_bytes(bin[..8].try_into().unwrap());
                        if plausible_filetime(ft) {
                            if let Some(ts) = filetime_to_iso(ft) {
                                events.push(mk(ts, "registry:bam", who.clone(), v.name.clone(), format!("BAM entry recovered from deleted key {}", dk.path)));
                            }
                        }
                    }
                }
            }
            continue;
        }
        let Some((artifact, proc, details)) = classify_key(dk) else { continue };
        let Some(ts) = filetime_to_iso(dk.key.timestamp_filetime) else { continue };
        events.push(mk(ts, artifact, user.to_string(), proc, format!("{} (key last written)", details)));
    }

    // Orphan values: freed vk cells no deleted key points to. BAM executions carry their own
    // FILETIME; a value named after a program only has the hive's last write as an upper
    // bound. A freed setting that holds a command (a Run value, an `ImagePath`) is not a row.
    for v in &scan.orphan_values {
        if let Some(bin) = binary(v) {
            if bin.len() >= 8 && (v.name.contains(":\\") || v.name.to_ascii_lowercase().starts_with("\\device\\")) {
                let ft = u64::from_le_bytes(bin[..8].try_into().unwrap());
                if plausible_filetime(ft) {
                    if let Some(ts) = filetime_to_iso(ft) {
                        events.push(mk(ts, "registry:bam", user.to_string(), v.name.clone(), "BAM entry recovered from a freed value (key unknown)".to_string()));
                    }
                }
            }
            continue;
        }
        if let Some(text) = v.text() {
            if looks_executable(&text) && !text.trim().is_empty() && names_a_program(&v.name, &text) {
                if let Some(ts) = hive_time.clone() {
                    events.push(mk(
                        ts,
                        "registry:deleted_value",
                        user.to_string(),
                        text.clone(),
                        format!("Freed value {} = {} (key unknown; time is the hive's last write)", v.name, text),
                    ));
                }
            }
        }
    }
    (events, scan.deleted_keys.len(), scan.orphan_values.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    const NK_FIXED: usize = 0x4c;
    const VK_FIXED: usize = 0x14;

    /// Builds a tiny hive: root key "ROOT", live child "Run" with a freed value, a freed key
    /// "Evil" under Services with an ImagePath, and a freed BAM user key with one entry.
    fn synthetic_hive() -> Vec<u8> {
        let mut h = vec![0u8; 4096 + 8192];
        h[0..4].copy_from_slice(b"regf");
        h[0x0c..0x14].copy_from_slice(&133_552_399_310_000_000u64.to_le_bytes());
        h[0x24..0x28].copy_from_slice(&0x20u32.to_le_bytes()); // root cell offset
        let bins = 4096;
        h[bins..bins + 4].copy_from_slice(b"hbin");
        h[bins + 8..bins + 12].copy_from_slice(&8192u32.to_le_bytes());
        let mut cursor = 0x20usize; // relative to bins

        // helper closures write cells and return their relative offset
        let put_nk = |h: &mut Vec<u8>, cursor: &mut usize, allocated: bool, name: &str, parent: u32, root: bool, ts: u64, vcount: u32, vlist: u32| -> u32 {
            let size = (4 + NK_FIXED + name.len()).div_ceil(8) * 8;
            let off = *cursor;
            let abs = bins + off;
            let s = if allocated { -(size as i32) } else { size as i32 };
            h[abs..abs + 4].copy_from_slice(&s.to_le_bytes());
            let p = abs + 4;
            h[p..p + 2].copy_from_slice(b"nk");
            let flags: u16 = 0x20 | if root { 0x04 } else { 0 };
            h[p + 2..p + 4].copy_from_slice(&flags.to_le_bytes());
            h[p + 4..p + 12].copy_from_slice(&ts.to_le_bytes());
            h[p + 0x10..p + 0x14].copy_from_slice(&parent.to_le_bytes());
            h[p + 0x24..p + 0x28].copy_from_slice(&vcount.to_le_bytes());
            h[p + 0x28..p + 0x2c].copy_from_slice(&vlist.to_le_bytes());
            h[p + 0x48..p + 0x4a].copy_from_slice(&(name.len() as u16).to_le_bytes());
            h[p + NK_FIXED..p + NK_FIXED + name.len()].copy_from_slice(name.as_bytes());
            *cursor += size;
            off as u32
        };
        let put_vk = |h: &mut Vec<u8>, cursor: &mut usize, allocated: bool, name: &str, data: &[u8], dtype: u32| -> u32 {
            // data cell
            let dsize = (4 + data.len()).div_ceil(8) * 8;
            let doff = *cursor;
            h[bins + doff..bins + doff + 4].copy_from_slice(&(-(dsize as i32)).to_le_bytes());
            h[bins + doff + 4..bins + doff + 4 + data.len()].copy_from_slice(data);
            *cursor += dsize;
            let size = (4 + VK_FIXED + name.len()).div_ceil(8) * 8;
            let off = *cursor;
            let abs = bins + off;
            let s = if allocated { -(size as i32) } else { size as i32 };
            h[abs..abs + 4].copy_from_slice(&s.to_le_bytes());
            let p = abs + 4;
            h[p..p + 2].copy_from_slice(b"vk");
            h[p + 2..p + 4].copy_from_slice(&(name.len() as u16).to_le_bytes());
            h[p + 4..p + 8].copy_from_slice(&(data.len() as u32).to_le_bytes());
            h[p + 8..p + 12].copy_from_slice(&(doff as u32).to_le_bytes());
            h[p + 12..p + 16].copy_from_slice(&dtype.to_le_bytes());
            h[p + 16..p + 18].copy_from_slice(&1u16.to_le_bytes());
            h[p + VK_FIXED..p + VK_FIXED + name.len()].copy_from_slice(name.as_bytes());
            *cursor += size;
            off as u32
        };
        let put_list = |h: &mut Vec<u8>, cursor: &mut usize, offs: &[u32]| -> u32 {
            let size = (4 + offs.len() * 4).div_ceil(8) * 8;
            let off = *cursor;
            // The deleted keys below must point to free list cells. An allocated
            // list belongs to a live key and its values would be orphans here.
            h[bins + off..bins + off + 4].copy_from_slice(&(size as i32).to_le_bytes());
            for (i, o) in offs.iter().enumerate() {
                h[bins + off + 4 + i * 4..bins + off + 8 + i * 4].copy_from_slice(&o.to_le_bytes());
            }
            *cursor += size;
            off as u32
        };

        let ts = 133_552_399_310_000_000u64;
        let root = put_nk(&mut h, &mut cursor, true, "ROOT", 0, true, ts, 0, 0xffff_ffff);
        assert_eq!(root, 0x20);
        let cs = put_nk(&mut h, &mut cursor, true, "ControlSet001", root, false, ts, 0, 0xffff_ffff);
        let services = put_nk(&mut h, &mut cursor, true, "Services", cs, false, ts, 0, 0xffff_ffff);
        let image: Vec<u8> = "C:\\Temp\\evil.exe -svc\0".encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        let vk_image = put_vk(&mut h, &mut cursor, false, "ImagePath", &image, 1);
        let list = put_list(&mut h, &mut cursor, &[vk_image]);
        put_nk(&mut h, &mut cursor, false, "EvilSvc", services, false, ts + 10_000_000, 1, list);
        // BAM user key, deleted, with one binary entry
        let bam = put_nk(&mut h, &mut cursor, true, "bam", services, false, ts, 0, 0xffff_ffff);
        let state = put_nk(&mut h, &mut cursor, true, "State", bam, false, ts, 0, 0xffff_ffff);
        let us = put_nk(&mut h, &mut cursor, true, "UserSettings", state, false, ts, 0, 0xffff_ffff);
        let mut entry = (ts + 20_000_000).to_le_bytes().to_vec();
        entry.extend_from_slice(&[0u8; 16]);
        let vk_bam = put_vk(&mut h, &mut cursor, false, "\\Device\\HarddiskVolume3\\Temp\\evil.exe", &entry, 3);
        let list2 = put_list(&mut h, &mut cursor, &[vk_bam]);
        put_nk(&mut h, &mut cursor, false, "S-1-5-18", us, false, ts, 1, list2);
        // orphan Run value: what was set to run, no row
        let cmd: Vec<u8> = "cmd.exe /c evil\0".encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        put_vk(&mut h, &mut cursor, false, "Updater", &cmd, 1);
        // orphan value named after a program, as MUICache keeps them
        let label: Vec<u8> = "evil.exe\0".encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        put_vk(&mut h, &mut cursor, false, "C:\\Temp\\evil.exe.FriendlyAppName", &label, 1);
        h
    }

    #[test]
    fn recovers_bam_and_a_value_named_after_a_program_and_leaves_what_was_set_to_run() {
        let hive = synthetic_hive();
        let (events, dkeys, orphans) = events_for_hive(&hive, "H", "SYSTEM", "SYSTEM");
        assert_eq!(dkeys, 2);
        assert_eq!(orphans, 2);
        let arts: Vec<&str> = events.iter().map(|e| e.artifact.as_str()).collect();
        assert_eq!(arts.len(), 2, "{:?}", events);
        // the deleted service key and the freed Run value are persistence: faramir's
        assert!(events.iter().all(|e| !e.artifact.starts_with("registry:services") && !e.commandline.as_deref().unwrap_or("").contains("EvilSvc") && !e.processname.contains("cmd.exe /c evil")), "{:?}", events);
        let bam = events.iter().find(|e| e.artifact == "registry:bam:deleted").unwrap();
        assert_eq!(bam.subject_username, "NT AUTHORITY\\SYSTEM");
        assert_eq!(bam.timestamp, "2024-03-18T12:52:13.000000Z");
        let orphan = events.iter().find(|e| e.artifact == "registry:deleted_value:deleted").unwrap();
        assert_eq!(orphan.processname, "evil.exe");
        assert!(orphan.commandline.as_deref().unwrap().contains("C:\\Temp\\evil.exe.FriendlyAppName"), "{:?}", orphan);
        assert_eq!(orphan.timestamp, "2024-03-18T12:52:11.000000Z");
    }

    #[test]
    fn a_value_is_of_a_program_by_its_name_or_as_an_entry_of_the_run_dialog() {
        assert!(names_a_program("C:\\Tools\\x.exe.FriendlyAppName", "x"));
        assert!(names_a_program("\\Device\\HarddiskVolume3\\x.exe", "x"));
        assert!(names_a_program("a", "cmd.exe /c whoami\\1"));
        for (name, text) in [("ImagePath", "C:\\Windows\\x.exe"), ("Updater", "C:\\x.exe"), ("Debugger", "cmd.exe"), ("a", "C:\\x.exe"), ("MRUList", "a")] {
            assert!(!names_a_program(name, text), "{}", name);
        }
    }

    #[test]
    fn garbage_is_rejected() {
        assert!(HiveImage::new(&[0u8; 100]).is_none());
        let mut junk = vec![0u8; 4096 + 4096];
        junk[..4].copy_from_slice(b"regf");
        let (events, k, o) = events_for_hive(&junk, "H", "u", "s");
        assert!(events.is_empty() && k == 0 && o == 0);
    }
}
