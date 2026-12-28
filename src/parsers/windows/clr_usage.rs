//! .NET usage logs (`AppData\Local\Microsoft\CLR_v4.0\UsageLogs\<program>.exe.log`, also
//! `CLR_v4.0_32`, `CLR_v2.0` and the profile of SYSTEM under `config\systemprofile`): the
//! runtime writes one file per program the first time that program loads it under a
//! user, and rewrites it on later runs. The file is named after the program, whatever
//! that program is: a tool written in .NET, or a host an assembly was loaded into
//! (`execute-assembly`). Inside are the assemblies the runtime loaded.
//!
//! The row is the last write of the file: the last time that user ran that program with
//! the runtime. The first time is the file's creation, which a copy does not keep.

use std::path::Path;

use super::text::{decode_text, file_mtime_iso, user_from_path};
use crate::parsers::evtx::Event;

/// `...\CLR_v<version>\UsageLogs\<name>.log`
pub fn is_usage_log(path: &Path) -> bool {
    let parts = crate::utils::path_parts(path);
    let n = parts.len();
    n >= 3 && parts[n - 1].to_ascii_lowercase().ends_with(".log") && parts[n - 2].eq_ignore_ascii_case("UsageLogs") && parts[n - 3].to_ascii_lowercase().starts_with("clr_v")
}

/// The assemblies named in the log, the ones outside the framework's own folders first.
fn assemblies(text: &str) -> Vec<String> {
    let (mut own, mut framework) = (Vec::new(), Vec::new());
    for line in text.lines() {
        // 3,"System, Version=4.0.0.0, Culture=neutral, PublicKeyToken=...","C:\Windows\assembly\NativeImages...\System.ni.dll",0
        let mut quoted = line.split('"').skip(1).step_by(2);
        let Some(identity) = quoted.next() else { continue };
        if !identity.contains("Version=") {
            continue;
        }
        let name = identity.split(',').next().unwrap_or(identity).trim().to_string();
        let from = quoted.next().unwrap_or("").to_ascii_lowercase();
        let list = if from.contains("\\windows\\assembly\\") || from.contains("\\microsoft.net\\") { &mut framework } else { &mut own };
        if !name.is_empty() && !list.contains(&name) {
            list.push(name);
        }
    }
    own.extend(framework);
    own
}

pub fn parse_file(path: &Path, computer: &str) -> Vec<Event> {
    parse_file_in(path, path, computer)
}

pub(super) fn parse_file_in(path: &Path, evidence_path: &Path, computer: &str) -> Vec<Event> {
    let mtime = file_mtime_iso(path);
    if mtime.is_empty() {
        return Vec::new();
    }
    let file = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    let program = file[..file.len().saturating_sub(4)].to_string();
    if program.is_empty() {
        return Vec::new();
    }
    let parts = crate::utils::path_parts(path);
    let runtime = parts.get(parts.len().saturating_sub(3)).cloned().unwrap_or_default();
    let names = std::fs::read(path).map(|raw| assemblies(&decode_text(&raw))).unwrap_or_default();
    let mut said = format!(".NET runtime loaded in {} ({})", program, runtime);
    if !names.is_empty() {
        let shown: Vec<&str> = names.iter().take(12).map(|s| s.as_str()).collect();
        said.push_str(&format!("; assemblies: {}{}", shown.join(", "), if names.len() > shown.len() { format!(" and {} more", names.len() - shown.len()) } else { String::new() }));
    }
    let mut user = user_from_path(evidence_path);
    if user.is_empty() && crate::utils::path_parts(evidence_path).iter().any(|p| p.eq_ignore_ascii_case("systemprofile")) {
        user = "SYSTEM".to_string();
    }
    vec![Event {
        source_file: " (file time: the last run)".to_string(),
        timestamp: mtime,
        computer: computer.to_string(),
        artifact: "dotnet:usagelog".to_string(),
        event_id: 0,
        pid: 0,
        subject_username: user,
        target_username: String::new(),
        processname: program,
        commandline: Some(said),
        parentprocessname: String::new(),
        meta: None,
    }]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_file_is_named_after_the_program_and_lists_what_was_loaded() {
        let dir = std::env::temp_dir().join(format!("caarea_clr_{}", std::process::id())).join("Users").join("alice").join("AppData").join("Local").join("Microsoft").join("CLR_v4.0").join("UsageLogs");
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("Rubeus.exe.log");
        std::fs::write(&log, "1,\"fusion\",\"GAC\",0\r\n3,\"System, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089\",\"C:\\Windows\\assembly\\NativeImages_v4.0.30319_64\\System\\x\\System.ni.dll\",0\r\n3,\"Helper, Version=1.0.0.0, Culture=neutral, PublicKeyToken=null\",\"C:\\Users\\Public\\Helper.dll\",0\r\n").unwrap();
        assert!(is_usage_log(&log));
        assert!(!is_usage_log(&dir.join("..").join("other.log")) && !is_usage_log(Path::new("/var/log/UsageLogs/x.log")));
        let rows = parse_file(&log, "WS01");
        let _ = std::fs::remove_dir_all(std::env::temp_dir().join(format!("caarea_clr_{}", std::process::id())));
        assert_eq!(rows.len(), 1);
        assert_eq!((rows[0].artifact.as_str(), rows[0].processname.as_str(), rows[0].subject_username.as_str()), ("dotnet:usagelog", "Rubeus.exe", "alice"));
        assert_eq!(rows[0].commandline.as_deref(), Some(".NET runtime loaded in Rubeus.exe (CLR_v4.0); assemblies: Helper, System"));
    }
}
