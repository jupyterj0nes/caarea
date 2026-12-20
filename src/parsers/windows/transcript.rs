//! PowerShell transcripts (`PowerShell_transcript.<host>.<random>.<yyyymmddhhmmss>.txt`):
//! what `Start-Transcript`, or the policy "Turn on PowerShell Transcription", writes for
//! every session. The header names the user, the host application with its whole command
//! line and the process id; the body is what was typed and what was answered.
//!
//! The times of a transcript are the local time of the host, with no zone. The file's own
//! last write time is UTC and falls on the last line written: the difference between the
//! two, rounded to a quarter of an hour, is the zone, and it is applied when it is one a
//! zone can have. When it is not (a file copied without its times), the times are kept as
//! written and the row says so.

use std::path::Path;

use chrono::{NaiveDateTime, TimeZone, Utc};

use super::text::{decode_text, file_mtime_iso, user_from_path};
use crate::parsers::evtx::Event;

pub fn is_transcript(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.starts_with("powershell_transcript.") && n.ends_with(".txt")
}

fn local_time(s: &str) -> Option<NaiveDateTime> {
    NaiveDateTime::parse_from_str(s.trim(), "%Y%m%d%H%M%S").ok()
}

/// The command a prompt line carries: `PS C:\Users\x> whoami`, `[srv01]: PS C:\> hostname`.
fn typed(line: &str) -> Option<&str> {
    let rest = match line.strip_prefix('[') {
        Some(r) => r.split_once("]: ")?.1,
        None => line,
    };
    let rest = rest.strip_prefix("PS ")?;
    let (_, command) = rest.split_once("> ")?;
    let command = command.trim();
    (!command.is_empty()).then_some(command)
}

/// The program of a command line: up to the end of a quoted path, or the first word.
fn program(command_line: &str) -> String {
    let c = command_line.trim();
    if let Some(rest) = c.strip_prefix('"') {
        return rest.split('"').next().unwrap_or(rest).to_string();
    }
    let lower = c.to_ascii_lowercase();
    match lower.find(".exe") {
        Some(at) if lower[at + 4..].chars().next().is_none_or(|ch| ch.is_whitespace()) => c[..at + 4].to_string(),
        _ => c.split_whitespace().next().unwrap_or("").to_string(),
    }
}

struct Session {
    start: Option<NaiveDateTime>,
    end: Option<NaiveDateTime>,
    user: String,
    run_as: String,
    host: String,
    pid: u32,
    /// (local time if the command has its own, the command)
    commands: Vec<(Option<NaiveDateTime>, String)>,
}

fn sessions(text: &str) -> Vec<Session> {
    let mut out: Vec<Session> = Vec::new();
    let mut in_header = false;
    let mut command_time: Option<NaiveDateTime> = None;
    for line in text.lines() {
        let line = line.trim_end().trim_start_matches('\u{feff}');
        if line.ends_with("transcript start") {
            out.push(Session { start: None, end: None, user: String::new(), run_as: String::new(), host: String::new(), pid: 0, commands: Vec::new() });
            in_header = true;
            command_time = None;
            continue;
        }
        let Some(s) = out.last_mut() else { continue };
        if in_header {
            if line.starts_with("****") {
                in_header = false;
            } else if let Some((key, value)) = line.split_once(':') {
                let value = value.trim();
                match key.trim() {
                    "Start time" => s.start = local_time(value),
                    "Username" => s.user = value.to_string(),
                    "RunAs User" => s.run_as = value.to_string(),
                    "Host Application" => s.host = value.to_string(),
                    "Process ID" => s.pid = value.parse().unwrap_or(0),
                    _ => {}
                }
            }
            continue;
        }
        if let Some(value) = line.strip_prefix("Command start time: ") {
            command_time = local_time(value);
        } else if let Some(value) = line.strip_prefix("End time: ") {
            s.end = local_time(value);
        } else if let Some(command) = typed(line) {
            s.commands.push((command_time.take(), command.to_string()));
        }
    }
    out
}

pub fn parse_file(path: &Path, computer: &str) -> Vec<Event> {
    let Ok(raw) = std::fs::read(path) else { return Vec::new() };
    parse_text(&decode_text(&raw), &file_mtime_iso(path), &user_from_path(path), computer)
}

/// `mtime` is the file's last write time in canonical UTC, or empty.
pub fn parse_text(text: &str, mtime: &str, path_user: &str, computer: &str) -> Vec<Event> {
    let found = sessions(text);
    // the last local time written, against the UTC time of the last write
    let last_local = found.iter().flat_map(|s| s.commands.iter().filter_map(|c| c.0).chain(s.end).chain(s.start)).max();
    let written = chrono::DateTime::parse_from_rfc3339(mtime).ok().map(|d| d.naive_utc());
    let zone_minutes: Option<i64> = match (last_local, written) {
        (Some(local), Some(utc)) => {
            let diff = (local - utc).num_seconds();
            let quarters = (diff as f64 / 900.0).round() as i64;
            ((diff - quarters * 900).abs() <= 300 && quarters.abs() <= 56).then_some(quarters * 15)
        }
        _ => None,
    };
    let stamp = |local: NaiveDateTime, order: i64| -> String {
        let utc = local - chrono::Duration::minutes(zone_minutes.unwrap_or(0)) + chrono::Duration::microseconds(order);
        crate::utils::iso_utc(&Utc.from_utc_datetime(&utc))
    };
    let said = match zone_minutes {
        Some(m) => format!(" (host time UTC{}{:02}:{:02})", if m < 0 { '-' } else { '+' }, m.abs() / 60, m.abs() % 60),
        None => " (local time of the host, zone unknown: not converted)".to_string(),
    };
    let mut events = Vec::new();
    for s in found {
        let Some(start) = s.start else { continue };
        let user = if s.user.is_empty() { path_user.to_string() } else { s.user.clone() };
        let run_as = if s.run_as.is_empty() { user.clone() } else { s.run_as.clone() };
        let host_program = program(&s.host);
        events.push(Event {
            source_file: format!(":session start{}", said),
            timestamp: stamp(start, 0),
            computer: computer.to_string(),
            artifact: "powershell:transcript:start".to_string(),
            event_id: 0,
            pid: s.pid,
            subject_username: user.clone(),
            target_username: run_as.clone(),
            processname: if host_program.is_empty() { "powershell.exe".to_string() } else { host_program.clone() },
            commandline: Some(s.host.clone()),
            parentprocessname: String::new(),
            meta: None,
        });
        let total = s.commands.len();
        for (i, (own, command)) in s.commands.into_iter().enumerate() {
            let first = command.split_whitespace().find(|t| *t != "&" && *t != ".").unwrap_or("").trim_matches(|c| c == '"' || c == '\'');
            events.push(Event {
                source_file: match own {
                    Some(_) => format!(":command {} of {}{}", i + 1, total, said),
                    None => format!(":command {} of {}, at the time the session started{}", i + 1, total, said),
                },
                // a command with no time of its own keeps the order it was typed in
                timestamp: stamp(own.unwrap_or(start), i as i64 + 1),
                computer: computer.to_string(),
                artifact: "powershell:transcript".to_string(),
                event_id: 0,
                pid: s.pid,
                subject_username: run_as.clone(),
                target_username: String::new(),
                processname: first.to_string(),
                commandline: Some(command),
                parentprocessname: if host_program.is_empty() { "powershell.exe".to_string() } else { host_program.clone() },
                meta: None,
            });
        }
    }
    events
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEXT: &str = "\u{feff}**********************\r\nWindows PowerShell transcript start\r\nStart time: 20220721023749\r\nUsername: WS01\\alice\r\nRunAs User: WS01\\admin\r\nMachine: WS01 (Microsoft Windows NT 10.0.17763.0)\r\nHost Application: C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe -nop -w hidden\r\nProcess ID: 6456\r\n**********************\r\nPS C:\\Windows\\system32> whoami\r\nws01\\admin\r\n**********************\r\nCommand start time: 20220721023755\r\n**********************\r\nPS C:\\Users\\alice> & 'C:\\Users\\Public\\a.exe' -x\r\n**********************\r\nWindows PowerShell transcript end\r\nEnd time: 20220721023759\r\n**********************\r\n";

    #[test]
    fn a_session_and_what_was_typed_in_it() {
        // written at 00:37:59 UTC: the host is two hours ahead
        let rows = parse_text(TEXT, "2022-07-21T00:37:59.400000Z", "alice", "WS01");
        assert_eq!(rows.len(), 3);
        let s = &rows[0];
        assert_eq!((s.artifact.as_str(), s.pid, s.timestamp.as_str()), ("powershell:transcript:start", 6456, "2022-07-21T00:37:49.000000Z"));
        assert_eq!((s.subject_username.as_str(), s.target_username.as_str()), ("WS01\\alice", "WS01\\admin"));
        assert_eq!(s.processname, "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe");
        assert_eq!(s.commandline.as_deref(), Some("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe -nop -w hidden"));
        assert!(s.source_file.contains("UTC+02:00"), "{}", s.source_file);
        // no time of its own: the session's, in the order typed
        assert_eq!((rows[1].processname.as_str(), rows[1].timestamp.as_str()), ("whoami", "2022-07-21T00:37:49.000001Z"));
        // its own time, and the call operator is not the program
        assert_eq!((rows[2].processname.as_str(), rows[2].timestamp.as_str()), ("C:\\Users\\Public\\a.exe", "2022-07-21T00:37:55.000002Z"));
        assert_eq!(rows[2].subject_username, "WS01\\admin");
    }

    #[test]
    fn a_file_without_its_times_keeps_the_times_as_written_and_says_so() {
        let rows = parse_text(TEXT, "2024-01-01T10:00:00.000000Z", "", "WS01");
        assert_eq!(rows[0].timestamp, "2022-07-21T02:37:49.000000Z");
        assert!(rows[0].source_file.contains("zone unknown"));
        assert!(is_transcript("PowerShell_transcript.WS01.Ab3xQ.20220721023749.txt") && !is_transcript("transcript.txt"));
    }

    #[test]
    fn a_remote_prompt_and_a_quoted_host() {
        assert_eq!(typed("[srv01]: PS C:\\Users\\a\\Documents> hostname"), Some("hostname"));
        assert_eq!(typed("PS C:\\> "), None);
        assert_eq!(program("\"C:\\Program Files\\PowerShell\\7\\pwsh.exe\" -NoLogo"), "C:\\Program Files\\PowerShell\\7\\pwsh.exe");
        assert_eq!(program("powershell -c x"), "powershell");
    }
}
