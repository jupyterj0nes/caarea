//! Microsoft Defender support logs (`ProgramData\Microsoft\Windows Defender\Support\
//! MPLog-*.log`, `MPDetection-*.log`): process images the engine looked at, with their PID
//! and the time, plus detections. Lines are `<ISO time> <text>`; the file is UTF-16 on
//! most builds and UTF-8 on some.
//!
//! A behaviour-monitoring report is a block of `Key:value` lines between `BEGIN BM telemetry`
//! and `END BM telemetry`, with no time in front. It names the process it is about: its PID,
//! its image and when it was created. The row is that process at its creation time.

use std::path::Path;

use super::text::decode_text;
use crate::parsers::evtx::Event;
use crate::utils::{filetime_to_iso, normalize_iso};

const BM_BEGIN: &str = "BEGIN BM telemetry";
const BM_END: &str = "END BM telemetry";

pub fn is_mplog(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    (n.starts_with("mplog-") || n.starts_with("mpdetection-")) && n.ends_with(".log")
}

fn field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let start = line.find(key)? + key.len();
    let rest = line[start..].trim_start_matches([':', ' ']);
    let end = rest.find(',').unwrap_or(rest.len());
    let v = rest[..end].trim();
    if v.is_empty() {
        None
    } else {
        Some(v)
    }
}

fn split_time(line: &str) -> Option<(String, &str)> {
    let (ts, rest) = line.split_once(' ')?;
    // `2021-07-22T15:30:00.123Z`, and the same without the `Z` in some builds: both are UTC.
    // (A line that was taken as having no time took the time of the line before it, which
    // can be years off, and its detection was lost.)
    let b = ts.as_bytes();
    if ts.len() < 19 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || !b[..4].iter().all(u8::is_ascii_digit) {
        return None;
    }
    if ts.ends_with('Z') {
        return Some((normalize_iso(ts)?, rest.trim()));
    }
    if !b[19..].iter().all(|c| c.is_ascii_digit() || *c == b'.') {
        return None;
    }
    Some((normalize_iso(&format!("{ts}Z"))?, rest.trim()))
}

fn mk(computer: &str, ts: String, artifact: &str, proc: String, pid: u32, details: String, user: String) -> Event {
    Event {
        source_file: String::new(),
        timestamp: ts,
        computer: computer.to_string(),
        artifact: artifact.to_string(),
        event_id: 0,
        pid,
        subject_username: user,
        target_username: String::new(),
        processname: proc,
        commandline: Some(details),
        parentprocessname: "MsMpEng.exe".to_string(),
        meta: None,
    }
}

/// The row of one behaviour-monitoring block. `lines` are the lines between `BEGIN BM
/// telemetry` and `END BM telemetry` (those two may be among them, they are passed over).
/// The row is the process the block names: its `ImagePath`, its `ProcessID` and, as the time,
/// its `ProcessCreationTime` (a FILETIME, UTC). What the engine saw, and when it reported it
/// (`CreationTime`, in the host's clock, as written), go in the description.
///
/// `logged` is the time of the log line before the block, used only when the block gives no
/// creation time; with neither, or with no image, there is no row. A block that has its own
/// time gives the same row wherever it is read from, a file or bytes carved from a disk.
pub fn bm_block_event(lines: &[&str], logged: Option<&str>, computer: &str) -> Option<Event> {
    let value = |key: &str| {
        lines.iter().find_map(|l| {
            let (k, v) = l.trim().split_once(':')?;
            (k.trim() == key && !v.trim().is_empty()).then(|| v.trim())
        })
    };
    let image = value("ImagePath")?;
    let created = value("ProcessCreationTime").and_then(|t| t.parse::<u64>().ok()).and_then(filetime_to_iso);
    let ts = created.or_else(|| logged.map(|t| t.to_string()))?;
    let pid = value("ProcessID").and_then(|p| p.parse().ok()).unwrap_or(0);
    let mut details = "Defender behaviour-monitoring telemetry".to_string();
    if let Some(name) = value("TelemetryName") {
        details.push_str(&format!(": {}", name));
    }
    for (key, word) in [("SignatureID", "signature"), ("ThreatLevel", "threat level"), ("SessionID", "session")] {
        if let Some(v) = value(key) {
            details.push_str(&format!(" | {} {}", word, v));
        }
    }
    // `Friendly: Y; Reason: ; Modules: ; Parents: ` says nothing: kept when a part is filled
    if let Some(taint) = value("Taint Info") {
        let filled = taint.split(';').any(|part| part.split_once(':').is_some_and(|(k, v)| k.trim() != "Friendly" && !v.trim().is_empty()));
        if filled {
            details.push_str(&format!(" | taint {}", taint));
        }
    }
    if let Some(ops) = value("Operations").filter(|o| *o != "None") {
        details.push_str(&format!(" | operations {}", ops));
    }
    if let Some(reported) = value("CreationTime") {
        details.push_str(&format!(" | reported {} (local)", reported));
    }
    Some(mk(computer, ts, "defender:mplog:bm", image.to_string(), pid, details, String::new()))
}

/// The behaviour-monitoring rows of a piece of a Defender log, whole or not: one per block
/// that has both its `BEGIN BM telemetry` and its `END BM telemetry` line in `text`
/// ([`bm_block_event`]). The other lines are only read for their time; one of them inside a
/// block (no line of a block has a time in front) means the block was cut, and it gives no row.
pub fn bm_events(text: &str, computer: &str) -> Vec<Event> {
    let mut events = Vec::new();
    let mut last_time: Option<String> = None;
    let mut block: Option<Vec<&str>> = None;
    for raw in text.lines() {
        let line = raw.trim();
        let (ts, body) = match split_time(line) {
            Some((t, b)) => (Some(t), b),
            None => (None, line),
        };
        if body.starts_with(BM_BEGIN) {
            block = Some(Vec::new());
        } else if body.starts_with(BM_END) {
            if let Some(lines) = block.take() {
                events.extend(bm_block_event(&lines, last_time.as_deref(), computer));
            }
        } else if ts.is_some() {
            block = None;
        } else if let Some(lines) = block.as_mut() {
            lines.push(body);
        }
        if ts.is_some() {
            last_time = ts;
        }
    }
    events
}

pub fn parse_text(text: &str, _source: &str, computer: &str) -> Vec<Event> {
    let mut events = Vec::new();
    let mut last_time: Option<String> = None;
    // the lines of the behaviour-monitoring block being read
    let mut bm: Option<Vec<&str>> = None;
    let mk = |ts: String, artifact: &str, proc: String, pid: u32, details: String, user: String| mk(computer, ts, artifact, proc, pid, details, user);
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let (ts, body) = match split_time(line) {
            Some((t, b)) => (Some(t), b),
            None => (None, line),
        };
        // a block ends at its END line. One the log never closed ends at the next BEGIN or at
        // the next line with a time in front (no line of a block has one): it still names its
        // process, and the lines after it are read as the log lines they are
        let in_block = bm.is_some() && ts.is_none() && !body.starts_with(BM_BEGIN) && !body.starts_with(BM_END);
        if !in_block {
            if let Some(lines) = bm.take() {
                events.extend(bm_block_event(&lines, last_time.as_deref(), computer));
            }
        }
        if ts.is_some() {
            last_time = ts.clone();
        }
        if body.starts_with(BM_BEGIN) {
            bm = Some(Vec::new());
            continue;
        }
        if body.starts_with(BM_END) {
            continue;
        }
        if let Some(lines) = bm.as_mut() {
            lines.push(body);
            continue;
        }
        // Scan telemetry with the process that triggered the scan
        if let Some(image) = field(body, "ProcessImageName") {
            let pid = field(body, "Pid").and_then(|p| p.parse().ok()).unwrap_or(0);
            let impact = field(body, "EstimatedImpact").unwrap_or("");
            let total = field(body, "TotalTime").unwrap_or("");
            let count = field(body, "Count").unwrap_or("");
            if let Some(t) = ts.clone().or_else(|| last_time.clone()) {
                events.push(mk(
                    t,
                    "defender:mplog:process",
                    image.to_string(),
                    pid,
                    format!("Defender scanned on behalf of process: impact {} total {} count {}", impact, total, count).trim().to_string(),
                    String::new(),
                ));
            }
            continue;
        }
        // Detections (MPDetection.log and MPLog)
        if let Some(t) = ts {
            let upper = body.to_ascii_uppercase();
            if upper.starts_with("DETECTION") || upper.contains("THREAT NAME") || upper.contains("DETECTIONEVENT") {
                let file = body
                    .find("file:")
                    .map(|p| body[p + 5..].split([' ', ',', ';']).next().unwrap_or("").to_string())
                    .unwrap_or_default();
                let user = field(body, "user").map(|u| u.to_string()).unwrap_or_default();
                events.push(mk(t, "defender:detection", if file.is_empty() { "Defender detection".to_string() } else { file }, 0, body.to_string(), user));
            }
        }
    }
    if let Some(lines) = bm.take() {
        events.extend(bm_block_event(&lines, last_time.as_deref(), computer));
    }
    events
}

pub fn parse_file(path: &Path, computer: &str) -> Vec<Event> {
    let Ok(raw) = std::fs::read(path) else { return Vec::new() };
    let source = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    parse_text(&decode_text(&raw), &source, computer)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A line whose time has no `Z` keeps its own time, and its detection is a row.
    #[test]
    fn a_time_without_the_z_is_still_the_time_of_its_line() {
        let text = "2021-07-22T15:30:00.100Z ProductId: 2\n\
2026-10-27T09:03:00.000 DETECTION Virus:DOS/EICAR_Test_File file:C:\\Temp\\eicar.com\n";
        let rows = parse_text(text, "MPLog-x.log", "H");
        assert_eq!(rows.len(), 1, "{:?}", rows.iter().map(|r| &r.artifact).collect::<Vec<_>>());
        assert_eq!((rows[0].artifact.as_str(), rows[0].timestamp.as_str()), ("defender:detection", "2026-10-27T09:03:00.000000Z"));
        assert!(split_time("not-a-time-at-all-here rest").is_none());
    }

    #[test]
    fn parses_process_bm_and_detection_lines() {
        let text = "2026-10-26T10:44:16.612Z ProductId: 2\n\
2026-10-27T09:01:02.123Z ProcessImageName: C:\\Temp\\evil.exe, Pid: 4242, TotalTime: 15, Count: 3, MaxTime: 10, MaxTimeFile: \\Device\\x.dll, EstimatedImpact: 2%\n\
2026-10-27T09:02:00.000Z BEGIN BM telemetry\nImagePath:D:\\tools\\installer.exe\nImagePath:D:\\tools\\installer.exe\nEND BM telemetry\n\
2026-10-27T09:03:00.000Z DETECTION Virus:DOS/EICAR_Test_File file:C:\\Temp\\eicar.com\n\
BEGIN BM telemetry\nProcessID:9\nImagePath:C:\\cut.exe\n";
        let rows = parse_text(text, "MPLog-x.log", "H");
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[0].artifact, "defender:mplog:process");
        assert_eq!(rows[0].processname, "C:\\Temp\\evil.exe");
        assert_eq!(rows[0].pid, 4242);
        assert_eq!(rows[0].timestamp, "2026-10-27T09:01:02.123000Z");
        assert_eq!(rows[1].artifact, "defender:mplog:bm");
        assert_eq!(rows[1].processname, "D:\\tools\\installer.exe");
        // a block with no time of its own: the time of the log line before it, and no PID
        assert_eq!((rows[1].timestamp.as_str(), rows[1].pid), ("2026-10-27T09:02:00.000000Z", 0));
        assert_eq!(rows[1].commandline.as_deref(), Some("Defender behaviour-monitoring telemetry"));
        // a block cut by the end of the file still names its process
        assert_eq!((rows[3].processname.as_str(), rows[3].pid), ("C:\\cut.exe", 9));
        assert_eq!(rows[3].artifact, "defender:mplog:bm");
        assert_eq!(rows[2].artifact, "defender:detection");
        assert_eq!(rows[2].processname, "C:\\Temp\\eicar.com");
    }

    /// Two blocks as a Windows Server 2022 engine wrote them (lab host SRV01), with the
    /// log lines around them.
    const REAL_BLOCKS: &str = "2026-10-26T03:45:17.366Z Process scan (poststartupscan) completed.\r\n\r\n\
BEGIN BM telemetry\r\n\
GUID:{7D1C3B94-A58C-6D40-E038-D3E8F4B8F372}\r\n\
TelemetryName:Behavior:Win32/InternetSettingPermitEntry.A\r\n\
SignatureID:162398050470635\r\n\
ProcessID:1120\r\n\
ProcessCreationTime:134374599554427662\r\n\
SessionID:1\r\n\
CreationTime:10-25-2026 20:45:56\r\n\
ImagePath:D:\\sbomcomponents\\components\\GoogleCloudSDKInstaller.exe\r\n\
ImagePathHash:E882ED52F619B537A45027BC148BC5F4B720C9544C52E6A6123D12039A64211C\r\n\
END BM telemetry\r\n\r\n\
2026-10-26T04:05:23.931Z Catchup scan skipped, system in OOBE state\r\n\r\n\
BEGIN BM telemetry\r\n\
GUID:{07162296-CF2B-FDA9-5CCA-48C9859503D5}\r\n\
SignatureID:320727648398909\r\n\
SigSha:3b2d7a320dea6de289cf2191f7d09486c5116637\r\n\
ThreatLevel:0\r\n\
ProcessID:1640\r\n\
ProcessCreationTime:134374857220412918\r\n\
SessionID:0\r\n\
CreationTime:10-25-2026 21:05:23\r\n\
ImagePath:C:\\Windows\\System32\\svchost.exe\r\n\
Taint Info:Friendly: Y; Reason: ; Modules: ; Parents: \r\n\
Operations:None\r\n\
END BM telemetry\r\n\r\n\
2026-10-26T04:05:24.072Z Task(Scan -ScheduleJob) is scheduled to run\r\n";

    #[test]
    fn a_behaviour_monitoring_block_gives_the_process_it_names_at_its_creation_time() {
        let rows = parse_text(REAL_BLOCKS, "MPLog-20261026-034338.log", "SRV01");
        assert_eq!(rows.len(), 2, "{rows:?}");
        let installer = &rows[0];
        assert_eq!(installer.artifact, "defender:mplog:bm");
        assert_eq!(installer.processname, "D:\\sbomcomponents\\components\\GoogleCloudSDKInstaller.exe");
        assert_eq!(installer.pid, 1120);
        // the block's ProcessCreationTime, not the 03:45:17 of the line before it
        assert_eq!(installer.timestamp, "2026-10-26T03:45:55.442766Z");
        assert_eq!(
            installer.commandline.as_deref(),
            Some("Defender behaviour-monitoring telemetry: Behavior:Win32/InternetSettingPermitEntry.A | signature 162398050470635 | session 1 | reported 10-25-2026 20:45:56 (local)")
        );
        let svchost = &rows[1];
        assert_eq!((svchost.processname.as_str(), svchost.pid), ("C:\\Windows\\System32\\svchost.exe", 1640));
        assert_eq!(svchost.timestamp, "2026-10-26T10:55:22.041291Z");
        // an empty taint line and `Operations:None` say nothing and are left out
        assert_eq!(svchost.commandline.as_deref(), Some("Defender behaviour-monitoring telemetry | signature 320727648398909 | threat level 0 | session 0 | reported 10-25-2026 21:05:23 (local)"));
        assert!(rows.iter().all(|e| e.computer == "SRV01"));
    }

    #[test]
    fn a_block_read_from_a_piece_of_the_log_gives_the_same_row_as_from_the_file() {
        let whole = parse_text(REAL_BLOCKS, "MPLog-x.log", "H");
        assert_eq!(bm_events(REAL_BLOCKS, "H"), whole);
        // a piece that starts inside the first block and ends inside the last line: the
        // block that is whole gives its row, the one that lost its BEGIN gives none
        let from = REAL_BLOCKS.find("SessionID:1").unwrap();
        let piece = &REAL_BLOCKS[from..REAL_BLOCKS.len() - 20];
        assert_eq!(bm_events(piece, "H"), vec![whole[1].clone()]);
        // the lines of one block alone
        let lines: Vec<&str> = REAL_BLOCKS.lines().skip_while(|l| !l.starts_with("GUID:{0716")).take_while(|l| !l.starts_with("END")).collect();
        assert_eq!(bm_block_event(&lines, None, "H"), Some(whole[1].clone()));
        // a block the log never closed: in a file it still names its process, at the time of
        // the line before it, and the log lines after it are read; in a piece it gives no row
        let unclosed = "2026-10-27T09:00:00.000Z x\nBEGIN BM telemetry\nProcessID:5\nImagePath:C:\\open.exe\n\
2026-10-27T09:01:02.123Z ProcessImageName: C:\\Temp\\evil.exe, Pid: 4242, TotalTime: 15, Count: 3, EstimatedImpact: 2%\n";
        let rows = parse_text(unclosed, "MPLog-x.log", "H");
        assert_eq!(rows.iter().map(|e| (e.artifact.as_str(), e.processname.as_str(), e.pid, e.timestamp.as_str())).collect::<Vec<_>>(), vec![
            ("defender:mplog:bm", "C:\\open.exe", 5, "2026-10-27T09:00:00.000000Z"),
            ("defender:mplog:process", "C:\\Temp\\evil.exe", 4242, "2026-10-27T09:01:02.123000Z"),
        ]);
        assert!(bm_events(unclosed, "H").is_empty());
        // no creation time in the block: the time given, and without one no row
        let bare = ["ProcessID:77", "ImagePath:C:\\x.exe"];
        assert_eq!(bm_block_event(&bare, Some("2026-10-27T09:02:00.000000Z"), "H").map(|e| (e.timestamp, e.pid)), Some(("2026-10-27T09:02:00.000000Z".to_string(), 77)));
        assert_eq!(bm_block_event(&bare, None, "H"), None);
        assert_eq!(bm_block_event(&["ProcessID:77", "ProcessCreationTime:134374857220412918"], None, "H"), None);
        // a taint line or an operations line that says something is kept
        let tainted = ["ImagePath:C:\\x.exe", "ProcessCreationTime:134374857220412918", "Taint Info:Friendly: N; Reason: 3; Modules: ; Parents: C:\\y.exe", "Operations:FileCreate"];
        assert_eq!(
            bm_block_event(&tainted, None, "H").unwrap().commandline.as_deref(),
            Some("Defender behaviour-monitoring telemetry | taint Friendly: N; Reason: 3; Modules: ; Parents: C:\\y.exe | operations FileCreate")
        );
    }
}
