//! Jump Lists and shortcuts (`Recent\AutomaticDestinations\*.automaticDestinations-ms`,
//! `Recent\CustomDestinations\*.customDestinations-ms`, `Recent\*.lnk`): which application
//! opened which file or ran which command, and when. Automatic destinations carry a
//! last-access time and an access count per target.
//!
//! What a shortcut proves depends on where it lies. Windows writes one into a profile's
//! `Recent` folder (and Office into `Office\Recent`) each time the user opens the target, so
//! that shortcut is evidence of an opening and its last write is when the target was last
//! opened that way. A shortcut anywhere else (the desktop, the Start menu, `Startup`, a
//! folder of downloads) only shows that somebody or some installer made a shortcut: its
//! target need never have run, and its file time is when the shortcut was written. Those
//! give no row. A shortcut that starts something at logon is persistence, which is not
//! this tool's to report.

use std::path::Path;

use lnk_core::{parse_automatic_destinations, parse_custom_destinations, parse_shell_link, JumpListKind, ShellLink};

use super::text::{file_mtime_iso, user_from_path};
use crate::parsers::evtx::Event;
use crate::utils::epoch_to_iso;

/// Well-known AppIDs (CRC64 of the application path or explicit AppUserModelId), so the
/// row names the program instead of a hash. Unknown ids are kept as they are.
const KNOWN_APP_IDS: &[(&str, &str)] = &[
    ("f01b4d95cf55d32a", "Windows Explorer"),
    ("1b4dd67f29cb1962", "Windows Explorer (Windows 7)"),
    ("5f7b5f1e01b83767", "Quick Access"),
    ("7e4dca80246863e3", "Control Panel"),
    ("9b9cdc69c1c24e2b", "Notepad"),
    ("918e0ecb43d17e23", "Notepad (32-bit)"),
    ("bc0c37e84e063727", "cmd.exe"),
    ("1bc392b8e104a00e", "Remote Desktop Connection"),
    ("5d696d521de238c3", "Google Chrome"),
    ("6824f4a902c78fbd", "Mozilla Firefox"),
    ("9d1f905ce5044aee", "Microsoft Edge"),
    ("28c8b86deab549a1", "Internet Explorer"),
    ("12dc1ea8e34b5a6", "Paint"),
    ("a52b0784bd667468", "Photos"),
    ("83b03b46dcd30a0e", "Windows Media Player"),
    ("290532160612e071", "WinRAR"),
    ("4975d6798a8bdf66", "7-Zip"),
    ("23646679aaccfae0", "Adobe Reader"),
    ("a7bd71699cd38d1c", "Word 2010"),
    ("9839aec31243a928", "Excel 2010"),
    ("ae6df75df512bd06", "PowerPoint 2010"),
];

fn app_label(app_id: &str) -> String {
    let lower = app_id.to_ascii_lowercase();
    match KNOWN_APP_IDS.iter().find(|(id, _)| *id == lower) {
        Some((_, name)) => format!("{} ({})", name, app_id),
        None => app_id.to_string(),
    }
}

pub fn is_jumplist(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.ends_with(".automaticdestinations-ms") || n.ends_with(".customdestinations-ms")
}

pub fn is_lnk(name: &str) -> bool {
    name.to_ascii_lowercase().ends_with(".lnk")
}

/// Is this shortcut one Windows or Office wrote because the user opened its target: a file
/// directly in a folder called `Recent`?
pub fn is_recent_lnk(path: &Path) -> bool {
    path.parent().and_then(|p| p.file_name()).is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case("Recent"))
}

/// Why a shortcut outside `Recent` gives no row, for the log.
pub const NOT_RECENT: &str = "outside a Recent folder: a shortcut on the desktop, in the Start menu or anywhere else shows that the shortcut was made, not that its target was opened";

/// Target and command line of a shell link, best effort.
fn describe(link: &ShellLink) -> (String, String) {
    let target = link
        .link_info
        .as_ref()
        .and_then(|i| i.local_base_path.clone())
        .or_else(|| link.link_target_idlist.as_ref().and_then(|l| l.path.clone()))
        .or_else(|| link.string_data.relative_path.clone())
        .or_else(|| link.link_info.as_ref().and_then(|i| i.common_network_relative_link.as_ref()).map(|_| "(network path)".to_string()))
        .unwrap_or_default();
    let mut details = String::new();
    if let Some(a) = &link.string_data.arguments {
        if !a.is_empty() {
            details.push_str(&format!(" args: {}", a));
        }
    }
    if let Some(w) = &link.string_data.working_dir {
        if !w.is_empty() {
            details.push_str(&format!(" cwd: {}", w));
        }
    }
    if let Some(t) = &link.tracker {
        if !t.machine_id.is_empty() {
            details.push_str(&format!(" machine: {}", t.machine_id));
        }
    }
    if link.header.write_time > 0 {
        if let Some(w) = epoch_to_iso(link.header.write_time, 0) {
            details.push_str(&format!(" target modified {}", w));
        }
    }
    (target, details)
}

pub fn parse_jumplist(path: &Path, computer: &str) -> Vec<Event> {
    parse_jumplist_in(path, path, computer)
}

pub(super) fn parse_jumplist_in(path: &Path, evidence_path: &Path, computer: &str) -> Vec<Event> {
    let Ok(data) = std::fs::read(path) else { return Vec::new() };
    let name = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    let lower = name.to_ascii_lowercase();
    let list = if lower.ends_with(".automaticdestinations-ms") {
        parse_automatic_destinations(&data, Some(&name))
    } else {
        parse_custom_destinations(&data, Some(&name))
    };
    let Some(list) = list else { return Vec::new() };
    let user = user_from_path(evidence_path);
    let mtime = file_mtime_iso(path);
    let app = app_label(&list.app_id.clone().unwrap_or_else(|| name.split('.').next().unwrap_or(&name).to_string()));
    let mut events = Vec::new();
    for entry in &list.entries {
        let (target, details) = describe(&entry.link);
        let (ts, extra) = match &entry.destlist {
            Some(d) if d.last_access > 0 => (
                epoch_to_iso(d.last_access, 0),
                format!(
                    " entry {}{}{}",
                    d.entry_number,
                    d.access_count.map(|c| format!(" accessed {} time(s)", c)).unwrap_or_default(),
                    if d.pinned { " pinned" } else { "" }
                ),
            ),
            _ => (if mtime.is_empty() { None } else { Some(mtime.clone()) }, " (list file time: the entry has no time of its own)".to_string()),
        };
        let Some(ts) = ts else { continue };
        let kind = match list.kind {
            JumpListKind::Automatic => "jumplist:automatic",
            JumpListKind::Custom => "jumplist:custom",
            _ => "jumplist",
        };
        if target.is_empty() && details.is_empty() {
            continue;
        }
        events.push(Event {
            source_file: String::new(),
            timestamp: ts,
            computer: computer.to_string(),
            artifact: kind.to_string(),
            event_id: 0,
            pid: 0,
            subject_username: user.clone(),
            target_username: String::new(),
            processname: target.clone(),
            // an automatic list is kept by Windows for what the application opened; a custom
            // list is whatever the application chose to show (its tasks, what it pinned)
            commandline: Some(match list.kind {
                JumpListKind::Custom => format!("Listed by app {} in its custom jump list, which is not by itself an opening:{}{}", app, extra, details),
                _ => format!("Opened by app {}:{}{}", app, extra, details),
            }),
            parentprocessname: app.to_string(),
            meta: None,
        });
    }
    events
}

/// The row of a shortcut of a `Recent` folder: its target was opened, last at the time the
/// shortcut was written. Nothing for a shortcut anywhere else ([`is_recent_lnk`]).
pub fn parse_lnk(path: &Path, computer: &str) -> Vec<Event> {
    parse_lnk_in(path, path, computer)
}

pub(super) fn parse_lnk_in(path: &Path, evidence_path: &Path, computer: &str) -> Vec<Event> {
    if !is_recent_lnk(path) {
        return Vec::new();
    }
    let Ok(data) = std::fs::read(path) else { return Vec::new() };
    let Some(link) = parse_shell_link(&data) else { return Vec::new() };
    let mtime = file_mtime_iso(path);
    if mtime.is_empty() {
        return Vec::new();
    }
    let (target, details) = describe(&link);
    if target.is_empty() {
        return Vec::new();
    }
    vec![Event {
        source_file: String::new(),
        timestamp: mtime,
        computer: computer.to_string(),
        artifact: "lnk".to_string(),
        event_id: 0,
        pid: 0,
        subject_username: user_from_path(evidence_path),
        target_username: String::new(),
        processname: target,
        commandline: Some(format!("Opened by the user (Recent shortcut; the time is the shortcut's last write, when the target was last opened):{}", details)),
        parentprocessname: String::new(),
        meta: None,
    }]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A shortcut to `target` as Windows writes it: the 76-byte header, then the relative
    /// path as its only string.
    fn shell_link(target: &str) -> Vec<u8> {
        let mut l = vec![0u8; 76];
        l[..4].copy_from_slice(&0x4Cu32.to_le_bytes());
        l[4..20].copy_from_slice(&[0x01, 0x14, 0x02, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46]);
        l[20..24].copy_from_slice(&(0x08u32 | 0x80).to_le_bytes()); // HasRelativePath, IsUnicode
        l[60..64].copy_from_slice(&1u32.to_le_bytes());
        l.extend_from_slice(&(target.encode_utf16().count() as u16).to_le_bytes());
        l.extend(target.encode_utf16().flat_map(|u| u.to_le_bytes()));
        l.extend_from_slice(&0u32.to_le_bytes());
        l
    }

    /// Only a shortcut of a `Recent` folder is an opening; the same shortcut on the desktop,
    /// in `Startup` or in a folder of its own is a shortcut somebody made.
    #[test]
    fn a_shortcut_is_an_opening_only_in_a_recent_folder() {
        let root = std::env::temp_dir().join(format!("caarea_lnk_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let profile = root.join("C").join("Users").join("alice");
        let places = [
            ("AppData/Roaming/Microsoft/Windows/Recent", true),
            ("AppData/Roaming/Microsoft/Office/Recent", true),
            ("Desktop", false),
            ("AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup", false),
            ("Downloads/Recent files", false),
        ];
        let when = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_772_359_200); // 2026-03-01T10:00:00Z
        for (place, _) in places {
            let dir = profile.join(place);
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("report.docx.lnk");
            std::fs::write(&path, shell_link(r".\..\Documents\report.docx")).unwrap();
            std::fs::File::options().write(true).open(&path).unwrap().set_modified(when).unwrap();
        }
        for (place, opening) in places {
            let path = profile.join(place).join("report.docx.lnk");
            assert_eq!(is_recent_lnk(&path), opening, "{}", place);
            let rows = parse_lnk(&path, "WS01");
            assert_eq!(rows.len(), usize::from(opening), "{}: {:?}", place, rows);
            if let Some(row) = rows.first() {
                assert_eq!((row.artifact.as_str(), row.timestamp.as_str(), row.subject_username.as_str()), ("lnk", "2026-03-01T10:00:00.000000Z", "alice"));
                assert!(row.processname.ends_with("report.docx"), "{}", row.processname);
                assert!(row.commandline.as_deref().unwrap().starts_with("Opened by the user (Recent shortcut; the time is the shortcut's last write"), "{:?}", row.commandline);
            }
        }
        // through the folder: two rows, and the three other shortcuts counted as left out
        let rows = crate::parsers::windows::process_windows_target(&root, true, None);
        assert_eq!(rows.iter().filter(|e| e.artifact == "lnk").count(), 2, "{:?}", rows);
        assert!(rows.iter().all(|e| e.source_file.contains("Recent/report.docx.lnk")), "{:?}", rows);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn names() {
        assert!(is_jumplist("5f7b5f1e01b83767.automaticDestinations-ms"));
        assert!(is_jumplist("x.customDestinations-ms"));
        assert!(is_lnk("Report.docx.lnk"));
        assert!(!is_lnk("Report.docx"));
        assert!(parse_shell_link(&[0u8; 10]).is_none());
        assert_eq!(app_label("F01B4D95CF55D32A"), "Windows Explorer (F01B4D95CF55D32A)");
        assert_eq!(app_label("deadbeef"), "deadbeef");
    }
}
