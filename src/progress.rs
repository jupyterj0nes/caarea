//! The run told as JSON lines (`--progress-json`): one object a line on stdout, each with an
//! `event` and the seconds since the run started. It is what the window draws while a run
//! goes on, and what a script reads instead of the console's words. Off, nothing is printed
//! and a call costs one atomic load.

use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::Instant;

use serde_json::{json, Map, Value};

static ON: AtomicBool = AtomicBool::new(false);
static START: OnceLock<Instant> = OnceLock::new();
static LAST_TICK_MS: AtomicU64 = AtomicU64::new(0);

/// Turns the JSON lines on for the rest of the run.
pub fn enable() {
    START.get_or_init(Instant::now);
    ON.store(true, Ordering::Relaxed);
}

pub fn on() -> bool {
    ON.load(Ordering::Relaxed)
}

fn elapsed_ms() -> u64 {
    START.get().map(|s| s.elapsed().as_millis() as u64).unwrap_or(0)
}

/// The line as it is printed: one object with the event, the seconds and the fields.
pub fn line(event: &str, seconds: f64, fields: Value) -> String {
    let mut m = Map::new();
    m.insert("event".into(), json!(event));
    m.insert("t".into(), json!((seconds * 1000.0).round() / 1000.0));
    if let Value::Object(f) = fields {
        m.extend(f);
    }
    Value::Object(m).to_string()
}

/// Keep the total Linux count in the family event for older progress readers.
/// Each row belongs to exactly one detail group, including new parser types.
pub(crate) fn linux_group(artifact: &str) -> &'static str {
    match artifact.split(':').nth(1) {
        Some("journal" | "syslog") => "logs",
        Some("cron" | "systemd" | "cloud_init" | "container") => "jobs",
        Some("package") => "packages",
        _ => "activity",
    }
}

/// Prints one event. A line is written whole and flushed, so a reader never sees half of one.
pub fn emit(event: &str, fields: Value) {
    if !on() {
        return;
    }
    let text = line(event, elapsed_ms() as f64 / 1000.0, fields);
    let out = std::io::stdout();
    let mut out = out.lock();
    let _ = writeln!(out, "{}", text);
    let _ = out.flush();
}

/// An event that repeats (bytes carved so far): printed at most four times a second.
pub fn tick(event: &str, fields: impl FnOnce() -> Value) {
    if !on() {
        return;
    }
    let now = elapsed_ms();
    let last = LAST_TICK_MS.load(Ordering::Relaxed);
    if now.saturating_sub(last) < 250 {
        return;
    }
    if LAST_TICK_MS.compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed).is_ok() {
        emit(event, fields());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_artifacts_have_one_display_group() {
        for (artifact, family) in [
            ("linux:journal:process", "logs"),
            ("linux:audit:execve", "activity"),
            ("linux:cron", "jobs"),
            ("linux:systemd:service", "jobs"),
            ("linux:package:dpkg", "packages"),
        ] {
            assert_eq!(linux_group(artifact), family);
        }
    }

    #[test]
    fn a_line_is_one_json_object() {
        let l = line("family", 1.2345, json!({"family": "evtx", "rows": 12, "target": "C:\\ev \"x\""}));
        assert!(l.starts_with('{') && l.ends_with('}'), "{}", l);
        assert!(!l.contains('\n'));
        let v: Value = serde_json::from_str(&l).unwrap();
        assert_eq!(v["event"], "family");
        assert_eq!(v["t"], 1.235);
        assert_eq!(v["rows"], 12);
        assert_eq!(v["target"], "C:\\ev \"x\"");
    }
}
