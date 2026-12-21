//! What systemd leaves when a timer fires. The units themselves (`*.timer`, `*.service`) and
//! the cron tables say what a host is set to run, which is persistence and is read by faramir:
//! they give no row here.

use crate::utils::systemtime_to_iso;
use std::fs;
use std::path::Path;

use crate::parsers::evtx::Event;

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stamp_is_a_timer_that_fired_at_the_time_of_the_file() {
        let dir = std::env::temp_dir().join(format!("caarea_stamp_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let p = dir.join("stamp-apt-daily.timer");
        fs::write(&p, "").unwrap();
        let fired = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_709_294_400); // 2024-03-01T12:00:00Z
        fs::OpenOptions::new().write(true).open(&p).unwrap().set_modified(fired).unwrap();
        let events = parse_timer_stamp(&p, "H");
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].artifact, "linux:systemd:timer_triggered");
        assert_eq!(events[0].processname, "apt-daily");
        assert!(events[0].timestamp.starts_with("2024-03-01T12:00:00"), "{}", events[0].timestamp);
    }
}
