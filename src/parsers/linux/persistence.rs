use crate::utils::systemtime_to_iso;
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::Path;

use crate::parsers::evtx::Event;

/// Parses cron job definition files (/etc/crontab, /etc/cron.d/*, /var/spool/cron/*)
pub fn parse_cron_table_file(file_path: &Path, computer_name: &str) -> Vec<Event> {
    let mut events = Vec::new();
    let file = match File::open(file_path) {
        Ok(f) => f,
        Err(_) => return events,
    };

    let filename = file_path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    // a user's table by the folders right above it (`spool/cron/<user>`, `spool/cron/crontabs/<user>`),
    // not by the word anywhere in the path: the case folder may be called anything
    let is_spool = file_path.components().rev().skip(1).take(3).any(|c| c.as_os_str().to_string_lossy().eq_ignore_ascii_case("spool"));

    let fallback_timestamp = fs::metadata(file_path)
        .ok()
        .and_then(|m| m.modified().ok())
        .map(systemtime_to_iso)
        .unwrap_or_else(|| "1970-01-01T00:00:00.000000Z".to_string());

    let reader = BufReader::new(file);

    for line_res in reader.lines() {
        let line = match line_res {
            Ok(l) => l,
            Err(_) => continue,
        };

        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("SHELL=") || trimmed.starts_with("PATH=") || trimmed.starts_with("MAILTO=") || trimmed.starts_with("HOME=") {
            continue;
        }

        // Crontab format in /etc/cron.d: min hour dom mon dow user command
        // User crontab in /var/spool/cron: min hour dom mon dow command
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();

        if is_spool {
            // Format: min hour dom mon dow command
            if tokens.len() >= 6 || (tokens[0].starts_with('@') && tokens.len() >= 2) {
                let (user, cmd_tokens) = if tokens[0].starts_with('@') {
                    (filename.to_string(), &tokens[1..])
                } else {
                    (filename.to_string(), &tokens[5..])
                };

                let command = cmd_tokens.join(" ");
                let process_name = cmd_tokens.first().unwrap_or(&"cron").to_string();

                events.push(Event {
                    source_file: String::new(),
                    timestamp: fallback_timestamp.clone(),
                    computer: computer_name.to_string(),
                    artifact: "linux:cron:scheduled_job".to_string(),
                    event_id: 0,
                    pid: 0,
                    subject_username: user.clone(),
                    target_username: user,
                    processname: process_name,
                    commandline: Some(format!("User Cron: {} (Spool: {})", command, filename)),
                    parentprocessname: "crond".to_string(),
                    meta: None,
                });
            }
        } else {
            // System cron.d format: min hour dom mon dow USER command
            // `@reboot root /tmp/.x/run.sh` has no five time fields
            let at = tokens[0].starts_with('@');
            if tokens.len() >= 7 || (at && tokens.len() >= 3) {
                let first = if at { 1 } else { 5 };
                let user = tokens[first].to_string();
                let command = tokens[first + 1..].join(" ");
                let process_name = tokens.get(first + 1).unwrap_or(&"cron").to_string();

                events.push(Event {
                    source_file: String::new(),
                    timestamp: fallback_timestamp.clone(),
                    computer: computer_name.to_string(),
                    artifact: "linux:cron:scheduled_job".to_string(),
                    event_id: 0,
                    pid: 0,
                    subject_username: user.clone(),
                    target_username: user,
                    processname: process_name,
                    commandline: Some(format!("System Cron.d: {} (File: {})", command, filename)),
                    parentprocessname: "crond".to_string(),
                    meta: None,
                });
            }
        }
    }

    events
}

/// Parses systemd service unit files (/etc/systemd/system/*.service)
pub fn parse_systemd_service_file(file_path: &Path, computer_name: &str) -> Vec<Event> {
    let mut events = Vec::new();
    let file = match File::open(file_path) {
        Ok(f) => f,
        Err(_) => return events,
    };

    let filename = file_path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let fallback_timestamp = fs::metadata(file_path)
        .ok()
        .and_then(|m| m.modified().ok())
        .map(systemtime_to_iso)
        .unwrap_or_else(|| "1970-01-01T00:00:00.000000Z".to_string());

    let reader = BufReader::new(file);
    let mut exec_starts = Vec::new();
    let mut user = "root".to_string();
    let mut description = String::new();

    for line_res in reader.lines() {
        let line = match line_res {
            Ok(l) => l,
            Err(_) => continue,
        };

        let trimmed = line.trim();
        if trimmed.starts_with("ExecStart=") || trimmed.starts_with("ExecStartPre=") || trimmed.starts_with("ExecStartPost=") {
            // everything after the first `=`: the command has its own (`--c2=1.2.3.4`)
            if let Some((_, cmd)) = trimmed.split_once('=') {
                exec_starts.push(cmd.trim().to_string());
            }
        } else if trimmed.starts_with("User=") {
            if let Some((_, u)) = trimmed.split_once('=') {
                user = u.trim().to_string();
            }
        } else if trimmed.starts_with("Description=") {
            if let Some((_, d)) = trimmed.split_once('=') {
                description = d.trim().to_string();
            }
        }
    }

    for exec in exec_starts {
        let proc_name = exec.split_whitespace().next().unwrap_or(&exec).to_string();
        events.push(Event {
            source_file: String::new(),
            timestamp: fallback_timestamp.clone(),
            computer: computer_name.to_string(),
            artifact: "linux:systemd:service".to_string(),
            event_id: 0,
            pid: 0,
            subject_username: user.clone(),
            target_username: user.clone(),
            processname: proc_name,
            commandline: Some(format!("Systemd Unit: {} (Desc: {}, Exec: {})", filename, description, exec)),
            parentprocessname: "systemd".to_string(),
            meta: None,
        });
    }

    events
}

/// `/var/lib/systemd/timers/stamp-<unit>.timer`: systemd touches the stamp when a persistent
/// timer fires, so its modification time is the last trigger of that unit.
pub fn parse_timer_stamp(file_path: &Path, computer_name: &str) -> Vec<Event> {
    let name = file_path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let unit = name.trim_start_matches("stamp-").to_string();
    let Some(ts) = fs::metadata(file_path).ok().and_then(|m| m.modified().ok()).map(systemtime_to_iso) else {
        return Vec::new();
    };
    vec![Event {
        source_file: String::new(),
        timestamp: ts,
        computer: computer_name.to_string(),
        artifact: "linux:systemd:timer_triggered".to_string(),
        event_id: 0,
        pid: 0,
        subject_username: "root".to_string(),
        target_username: "root".to_string(),
        processname: unit.trim_end_matches(".timer").to_string(),
        commandline: Some(format!("systemd timer last fired: {} (stamp file time)", unit)),
        parentprocessname: "systemd".to_string(),
        meta: None,
    }]
}

/// `*.timer` units (`/etc/systemd/system`): what they run and when. The row time is the unit
/// file's modification time (when the timer was installed or changed).
pub fn parse_timer_unit(file_path: &Path, computer_name: &str) -> Vec<Event> {
    let Ok(text) = fs::read_to_string(file_path) else { return Vec::new() };
    let filename = file_path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let Some(ts) = fs::metadata(file_path).ok().and_then(|m| m.modified().ok()).map(systemtime_to_iso) else {
        return Vec::new();
    };
    let mut schedule: Vec<String> = Vec::new();
    let mut unit = String::new();
    let mut description = String::new();
    for line in text.lines() {
        let t = line.trim();
        if let Some((k, v)) = t.split_once('=') {
            match k.trim() {
                "OnCalendar" | "OnBootSec" | "OnStartupSec" | "OnUnitActiveSec" | "OnActiveSec" | "OnUnitInactiveSec" => {
                    schedule.push(format!("{}={}", k.trim(), v.trim()))
                }
                "Unit" => unit = v.trim().to_string(),
                "Description" => description = v.trim().to_string(),
                _ => {}
            }
        }
    }
    if unit.is_empty() {
        unit = format!("{}.service", filename.trim_end_matches(".timer"));
    }
    vec![Event {
        source_file: String::new(),
        timestamp: ts,
        computer: computer_name.to_string(),
        artifact: "linux:systemd:timer".to_string(),
        event_id: 0,
        pid: 0,
        subject_username: "root".to_string(),
        target_username: "root".to_string(),
        processname: unit,
        commandline: Some(format!("systemd timer {}: {} ({})", filename, schedule.join(", "), description)),
        parentprocessname: "systemd".to_string(),
        meta: None,
    }]
}

/// Parses running_processes_full_paths.txt to detect deleted binaries executing in memory
pub fn parse_running_processes_paths(file_path: &Path, computer_name: &str) -> Vec<Event> {
    let mut events = Vec::new();
    let file = match File::open(file_path) {
        Ok(f) => f,
        Err(_) => return events,
    };

    let fallback_timestamp = fs::metadata(file_path)
        .ok()
        .and_then(|m| m.modified().ok())
        .map(systemtime_to_iso)
        .unwrap_or_else(|| "1970-01-01T00:00:00.000000Z".to_string());

    let reader = BufReader::new(file);

    for line_res in reader.lines() {
        let line = match line_res {
            Ok(l) => l,
            Err(_) => continue,
        };

        // Format: lrwxrwxrwx 1 root root 0 Sep 26 00:14 /proc/10615/exe -> /bin/bash (deleted)
        if line.contains("-> ") {
            let parts: Vec<&str> = line.split("-> ").collect();
            if parts.len() >= 2 {
                let target = parts[1].trim();

                let is_deleted = target.contains("(deleted)");
                let is_suspicious_path = target.starts_with("/tmp/") || target.starts_with("/dev/shm/") || target.starts_with("/var/tmp/");

                if is_deleted || is_suspicious_path {
                    let pid_part = parts[0].split("/proc/").nth(1).and_then(|s| s.split('/').next()).unwrap_or("0");
                    let pid: u32 = pid_part.parse().unwrap_or(0);

                    let artifact_label = if is_deleted {
                        "linux:process:deleted_binary_in_memory"
                    } else {
                        "linux:process:temp_path_execution"
                    };

                    events.push(Event {
                        source_file: String::new(),
                        timestamp: fallback_timestamp.clone(),
                        computer: computer_name.to_string(),
                        artifact: artifact_label.to_string(),
                        event_id: 0,
                        pid,
                        subject_username: "root".to_string(),
                        target_username: "root".to_string(),
                        processname: target.split_whitespace().next().unwrap_or(target).to_string(),
                        commandline: Some(format!("Executing Binary Link: {}", target)),
                        parentprocessname: String::new(),
                        meta: None,
                    });
                }
            }
        }
    }

    events
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn test_parse_cron_d() {
        let temp_file = std::env::temp_dir().join(format!("test_crond_{}.txt", std::process::id()));
        {
            let mut f = File::create(&temp_file).unwrap();
            writeln!(f, "SHELL=/bin/bash").unwrap();
            writeln!(f, "* * * * * root /tmp/.rcr/run_dumps.sh").unwrap();
        }

        let events = parse_cron_table_file(&temp_file, "TESTHOST");
        let _ = std::fs::remove_file(&temp_file);

        assert_eq!(events.len(), 1);
        assert_eq!(events[0].processname, "/tmp/.rcr/run_dumps.sh");
        assert_eq!(events[0].subject_username, "root");
        assert!(events[0].commandline.as_ref().unwrap().contains("/tmp/.rcr/run_dumps.sh"));
    }
}

#[cfg(test)]
mod review_tests {
    use super::*;
    use std::io::Write;

    fn temp(name: &str, text: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("caarea_pers_{}_{}", std::process::id(), name));
        let _ = std::fs::create_dir_all(&dir);
        let p = dir.join(name);
        File::create(&p).unwrap().write_all(text.as_bytes()).unwrap();
        p
    }

    #[test]
    fn a_reboot_line_of_cron_d_is_a_job() {
        let p = temp("crontab", "@reboot root /tmp/.x/run.sh --quiet\n");
        let events = parse_cron_table_file(&p, "H");
        let _ = std::fs::remove_dir_all(p.parent().unwrap());
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0].subject_username, "root");
        assert_eq!(events[0].processname, "/tmp/.x/run.sh");
    }

    #[test]
    fn exec_start_keeps_what_follows_its_own_equals_signs() {
        let p = temp("evil.service", "[Unit]\nDescription=a=b\n[Service]\nExecStart=/usr/bin/env X=1 /tmp/evil --c2=1.2.3.4\n");
        let events = parse_systemd_service_file(&p, "H");
        let _ = std::fs::remove_dir_all(p.parent().unwrap());
        assert!(events.iter().any(|e| e.commandline.as_deref().unwrap_or("").contains("/usr/bin/env X=1 /tmp/evil --c2=1.2.3.4")), "{events:?}");
    }
}
