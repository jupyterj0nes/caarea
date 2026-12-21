use crate::hunt::{Tail, EMPTY_TAIL};
use crate::parsers::evtx::Event;
use crate::utils::escape_csv;
use std::fs::File;
use std::io::{Write, BufWriter};
use chrono::Local;

/// Logs a message with Caarea branding and a human-readable timestamp
fn log_message(silent: bool, message: &str) {
    if !silent {
        let timestamp = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        println!("[CAAREA {}] {}", timestamp, message);
    }
}

/// Merges execution and registry events, sorting them chronologically
pub fn create_timeline(mut events: Vec<Event>, mut registry: Vec<Event>) -> Vec<Event> {
    events.append(&mut registry);
    events.sort_by(|a, b| a.timestamp.cmp(&b.timestamp));
    events
}

/// One host under two names is one host: a fully qualified name (`DC01.dev.corp.test`,
/// as the event logs of a domain member write it) is folded into the short name
/// (`DC01`, as the registry writes it) when both are in the run and the first label is
/// the short name, whatever the case. The short name is written as the evidence writes it;
/// of several casings, the one with most rows (then the first in order), and the rows of the
/// other casings go under it too: `ws01` and `WS01` are one machine. Only the `computer` of
/// a row changes.
///
/// Nothing else is folded: not a name that is only there in full (no short form to take), not
/// an IP address, not two names that only look alike, not an earlier name of the machine.
/// And not a short name seen under two domains (`srv01.a.example` and `srv01.b.example` are
/// two machines, and a bare `srv01` could be either): each of those names stays as written.
/// Gives what was folded, in order: the full name, the short one, the rows changed.
pub fn fold_host_names(events: &mut [Event]) -> Vec<(String, String, usize)> {
    use std::collections::BTreeMap;
    let mut rows_of: BTreeMap<&str, usize> = BTreeMap::new();
    for e in events.iter() {
        *rows_of.entry(e.computer.as_str()).or_default() += 1;
    }
    // the short names of the run by their lower-case form: the casing with most rows
    let mut short: BTreeMap<String, (&str, usize)> = BTreeMap::new();
    for (&name, &rows) in rows_of.iter().filter(|(n, _)| !n.is_empty() && !n.contains('.')) {
        let best = short.entry(name.to_lowercase()).or_insert((name, rows));
        if rows > best.1 {
            *best = (name, rows);
        }
    }
    // the domains each first label is seen under (lower case, without a last dot). A label
    // under two domains is two machines, and the short name could be either of them:
    // nothing of that label is folded
    let full = |name: &'_ str| -> Option<(String, String)> {
        let (label, domain) = name.split_once('.')?;
        (!label.is_empty() && name.parse::<std::net::IpAddr>().is_err()).then(|| (label.to_lowercase(), domain.trim_end_matches('.').to_lowercase()))
    };
    let mut domains_of: BTreeMap<String, std::collections::BTreeSet<String>> = BTreeMap::new();
    for (label, domain) in rows_of.keys().filter_map(|n| full(n)) {
        domains_of.entry(label).or_default().insert(domain);
    }
    let two_machines = |label: &str| domains_of.get(label).is_some_and(|d| d.len() > 1);
    let mut folded: Vec<(String, String, usize)> = Vec::new();
    for (&name, &rows) in rows_of.iter() {
        let Some((label, _)) = full(name) else { continue };
        if two_machines(&label) {
            continue;
        }
        if let Some((to, _)) = short.get(&label) {
            folded.push((name.to_string(), to.to_string(), rows));
        }
    }
    // the short name written with other capitals: a host name does not tell them apart
    for (&name, &rows) in rows_of.iter().filter(|(n, _)| !n.is_empty() && !n.contains('.') && !two_machines(&n.to_lowercase())) {
        if let Some((to, _)) = short.get(&name.to_lowercase()).filter(|(to, _)| *to != name) {
            folded.push((name.to_string(), to.to_string(), rows));
        }
    }
    if !folded.is_empty() {
        let to: std::collections::HashMap<&str, &str> = folded.iter().map(|(from, to, _)| (from.as_str(), to.as_str())).collect();
        for e in events.iter_mut() {
            if let Some(short) = to.get(e.computer.as_str()) {
                e.computer = short.to_string();
            }
        }
    }
    folded
}

/// Header of the timeline: fourteen event columns in the verticals of masstin's timeline
/// (the same kind of value in the same position: time, host, event type, id, how the row was
/// obtained, who it ran as, the image, its parent, who ran it, the process id, the command
/// line, the file it was read from; `reserved_1` and `reserved_2` where masstin's domains
/// have no execution equivalent), then the analysis tail the four tools share.
pub const HEADER: &str = "\"timestamp\",\"computer\",\"artifact\",\"event_id\",\"state\",\"target_username\",\"reserved_1\",\"processname\",\"parentprocessname\",\"subject_username\",\"reserved_2\",\"pid\",\"commandline\",\"source_file\",\"hunt\",\"hunt_score\",\"hunt_why\",\"verdict\",\"notes\"";

/// Number of columns every timeline has: fourteen of the event, five of the tail.
pub const COLUMNS: usize = 19;

/// The order of the timeline: by time, then by every event column, so two runs (and any
/// thread count) write the same bytes. After deduplication no two rows are equal on all of
/// them, so the order is total.
pub fn event_order(a: &Event, b: &Event) -> std::cmp::Ordering {
    a.timestamp
        .cmp(&b.timestamp)
        .then_with(|| a.computer.cmp(&b.computer))
        .then_with(|| a.artifact.cmp(&b.artifact))
        .then_with(|| a.event_id.cmp(&b.event_id))
        .then_with(|| a.pid.cmp(&b.pid))
        .then_with(|| a.subject_username.cmp(&b.subject_username))
        .then_with(|| a.target_username.cmp(&b.target_username))
        .then_with(|| a.processname.cmp(&b.processname))
        .then_with(|| a.parentprocessname.cmp(&b.parentprocessname))
        .then_with(|| a.commandline.cmp(&b.commandline))
        .then_with(|| a.source_file.cmp(&b.source_file))
}

/// The event columns of one row, in the order of [`HEADER`], without the tail.
pub fn event_csv(event: &Event) -> String {
    let state = crate::provenance::split(&event.artifact).1.origin.to_string();
    format!(
        "\"{}\",\"{}\",\"{}\",{},\"{}\",\"{}\",\"\",\"{}\",\"{}\",\"{}\",\"\",{},\"{}\",\"{}\"",
        escape_csv(&event.timestamp),
        escape_csv(&event.computer),
        escape_csv(&event.artifact),
        event.event_id,
        state,
        escape_csv(&event.target_username),
        escape_csv(&event.processname),
        escape_csv(&event.parentprocessname),
        escape_csv(&event.subject_username),
        event.pid,
        escape_csv(event.commandline.as_deref().unwrap_or("N/A")),
        escape_csv(&event.source_file),
    )
}

/// Exports the timeline to a CSV file: the fourteen event columns, then the tail of each row.
/// Whether the file written beside the output holds every row: its last byte is a line end
/// and it has a line for the header and one for each event at least.
fn writer_finished(writing: &str, events: usize) -> bool {
    use std::io::{BufRead, BufReader};
    let Ok(f) = File::open(writing) else { return false };
    let mut lines = 0usize;
    let mut last = 0u8;
    let mut r = BufReader::new(f);
    let mut buf = Vec::new();
    while let Ok(n) = r.read_until(b'\n', &mut buf) {
        if n == 0 {
            break;
        }
        lines += 1;
        last = buf[n - 1];
        buf.clear();
    }
    last == b'\n' && lines > events
}

/// `tails` lines up with `events`; where it is shorter (no hunt) the tail is empty.
pub fn export_timeline(events: &[Event], tails: &[Tail], output_file: &str, silent: bool) -> std::io::Result<()> {
    // written beside it and put in its place when whole: a run that is stopped, or a disk
    // that fills, leaves the timeline that was there as it was, never half of a new one
    let writing = format!("{}.writing", output_file);
    let done = (|| -> std::io::Result<()> {
        let mut writer = BufWriter::new(File::create(&writing)?);
        write_rows(&mut writer, events, tails)?;
        writer.flush()?;
        drop(writer);
        std::fs::rename(&writing, output_file)
    })();
    if let Err(e) = done {
        // Written whole and only its place could not be taken (the timeline that is there is
        // open in another program): hours of work are not thrown away, the file is kept
        // and named.
        if writer_finished(&writing, events.len()) {
            return Err(std::io::Error::new(e.kind(), format!("{}: {} — the new timeline is whole in {}: close whatever holds the other and rename it", output_file, e, writing)));
        }
        let _ = std::fs::remove_file(&writing);
        return Err(e);
    }
    log_message(silent, &format!("✅ Timeline successfully saved to: {}", output_file));
    Ok(())
}

fn write_rows(writer: &mut impl Write, events: &[Event], tails: &[Tail]) -> std::io::Result<()> {

    writeln!(writer, "{}", HEADER)?;

    // Save each event to the file with properly escaped CSV cells, then its tail
    // (bare `,,,,,` when nothing judged the row).
    for (i, event) in events.iter().enumerate() {
        let tail = tails.get(i).map(Tail::csv).unwrap_or_else(|| EMPTY_TAIL.to_string());
        writeln!(writer, "{}{}", event_csv(event), tail)?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn on(computer: &str) -> Event {
        Event {
            source_file: "export/logs/Security.evtx".to_string(),
            timestamp: "2026-10-28T20:20:00.000000Z".to_string(),
            computer: computer.to_string(),
            artifact: "evtx:4688".to_string(),
            event_id: 4688,
            pid: 4321,
            subject_username: "DC01.dev.corp.test\\admin".to_string(),
            target_username: "DEV\\svc".to_string(),
            processname: "C:\\Windows\\System32\\cmd.exe".to_string(),
            commandline: Some("cmd.exe /c ping DC01.dev.corp.test".to_string()),
            parentprocessname: "explorer.exe".to_string(),
            meta: None,
        }
    }

    #[test]
    fn a_full_host_name_is_folded_into_the_short_one_when_both_are_there() {
        let mut events: Vec<Event> = ["DC01", "DC01.dev.corp.test", "DC01.dev.corp.test", "dc01.DEV.corp.test", "SRV01.dev.corp.test", "WIN-9NNLCJ81NUL"].into_iter().map(on).collect();
        let before = events.clone();
        let folded = fold_host_names(&mut events);
        assert_eq!(folded, vec![("DC01.dev.corp.test".to_string(), "DC01".to_string(), 2), ("dc01.DEV.corp.test".to_string(), "DC01".to_string(), 1)]);
        let hosts: Vec<&str> = events.iter().map(|e| e.computer.as_str()).collect();
        // the name that is only there in full keeps it, and so does the earlier name of the machine
        assert_eq!(hosts, ["DC01", "DC01", "DC01", "DC01", "SRV01.dev.corp.test", "WIN-9NNLCJ81NUL"]);
        // the computer alone changes: no other column, though the full name is in two of them
        for (was, is) in before.iter().zip(&events) {
            assert_eq!(Event { computer: String::new(), ..was.clone() }, Event { computer: String::new(), ..is.clone() });
        }
        // nothing to fold: nothing said, nothing changed
        let mut again = events.clone();
        assert!(fold_host_names(&mut again).is_empty());
        assert_eq!(again, events);
    }

    /// `srv01.a.example` and `srv01.b.example` are two machines of two domains. With a bare
    /// `srv01` in the run nothing says which of the two it is: none of the three is folded.
    #[test]
    fn two_full_names_with_one_first_label_are_two_machines() {
        let names = ["srv01", "srv01.a.example", "SRV01.A.EXAMPLE", "srv01.b.example", "WS01", "ws01.a.example"];
        let mut events: Vec<Event> = names.into_iter().map(on).collect();
        let folded = fold_host_names(&mut events);
        // one full name in two casings is one machine, and with its short name it still folds
        assert_eq!(folded, vec![("ws01.a.example".to_string(), "WS01".to_string(), 1)]);
        assert_eq!(events.iter().map(|e| e.computer.as_str()).collect::<Vec<_>>(), ["srv01", "srv01.a.example", "SRV01.A.EXAMPLE", "srv01.b.example", "WS01", "WS01"]);
        // the same domain written with and without its last dot is one name
        let mut dotted: Vec<Event> = ["DC01", "dc01.corp.test", "DC01.corp.test."].into_iter().map(on).collect();
        assert_eq!(fold_host_names(&mut dotted).len(), 2);
        assert!(dotted.iter().all(|e| e.computer == "DC01"));
    }

    #[test]
    fn names_that_only_look_alike_and_addresses_are_not_folded() {
        let names = [
            "WS1", "WS10.corp.test", "WS1-OLD.corp.test", "XWS1.corp.test", // alike, not the same label
            "10", "10.0.0.5", "fe80::1", "192.168.1.20", // an address is not a name with a domain
            "lab-srv01", "SRV01.dev.corp.test", // an earlier name of the machine
            "web01.corp.test", "web01.corp", // two full names, no short one
            "Unknown", "", ".corp.test",
        ];
        let mut events: Vec<Event> = names.into_iter().map(on).collect();
        assert!(fold_host_names(&mut events).is_empty());
        assert_eq!(events.iter().map(|e| e.computer.as_str()).collect::<Vec<_>>(), names);
    }

    #[test]
    fn the_short_name_is_written_as_most_rows_write_it() {
        let mut events: Vec<Event> = ["ws01", "WS01", "WS01", "Ws01.corp.test"].into_iter().map(on).collect();
        assert_eq!(fold_host_names(&mut events), vec![("Ws01.corp.test".to_string(), "WS01".to_string(), 1), ("ws01".to_string(), "WS01".to_string(), 1)]);
        // the other casing of the short name is the same machine
        assert_eq!(events.iter().map(|e| e.computer.as_str()).collect::<Vec<_>>(), ["WS01", "WS01", "WS01", "WS01"]);
        // with no full name in the run too
        let mut two: Vec<Event> = ["srv", "SRV", "srv", "Unknown"].into_iter().map(on).collect();
        assert_eq!(fold_host_names(&mut two), vec![("SRV".to_string(), "srv".to_string(), 1)]);
        // as many rows each: the first in order, the same on every run
        let mut tie: Vec<Event> = ["ws01", "WS01", "ws01.corp.test"].into_iter().map(on).collect();
        assert_eq!(fold_host_names(&mut tie)[0].1, "WS01");
    }

    #[test]
    fn test_header_and_row_have_nineteen_columns_in_masstins_verticals() {
        let names: Vec<&str> = HEADER.split(',').map(|c| c.trim_matches('"')).collect();
        assert_eq!(names.len(), COLUMNS);
        assert_eq!(COLUMNS, 19);
        // the verticals of masstin's timeline: time, host, type, id, how obtained, target user,
        // (domain), the image, (source address: the parent), subject user, (domain), session id
        // (the pid), detail (the command line), the file it came from, then the tail
        assert_eq!(names[0], "timestamp");
        assert_eq!(names[1], "computer");
        assert_eq!(names[2], "artifact");
        assert_eq!(names[4], "state");
        assert_eq!(names[5], "target_username");
        assert_eq!(names[6], "reserved_1");
        assert_eq!(names[7], "processname");
        assert_eq!(names[8], "parentprocessname");
        assert_eq!(names[9], "subject_username");
        assert_eq!(names[10], "reserved_2");
        assert_eq!(names[11], "pid");
        assert_eq!(names[12], "commandline");
        assert_eq!(names[13], "source_file");
        assert_eq!(&names[14..], ["hunt", "hunt_score", "hunt_why", "verdict", "notes"]);
        let e = Event {
            source_file: "export/logs/Security.evtx".to_string(),
            timestamp: "2026-10-28T20:20:00.000000Z".to_string(),
            computer: "SRV01".to_string(),
            artifact: "evtx:4688:vss [2026-09-04T08:12:53Z]".to_string(),
            event_id: 4688,
            pid: 4321,
            subject_username: "DEV\\admin".to_string(),
            target_username: String::new(),
            processname: "C:\\Windows\\System32\\cmd.exe".to_string(),
            commandline: Some("cmd.exe /c whoami".to_string()),
            parentprocessname: "explorer.exe".to_string(),
            meta: None,
        };
        let row = event_csv(&e);
        assert_eq!(row.matches(',').count(), 13, "{}", row);
        assert!(row.contains(",4688,\"vss\",\"\",\"\",\"C:\\Windows\\System32\\cmd.exe\",\"explorer.exe\",\"DEV\\admin\",\"\",4321,"), "{}", row);
        assert!(row.ends_with(",\"export/logs/Security.evtx\""), "{}", row);
        let live = Event { artifact: "evtx:4688".to_string(), ..e.clone() };
        assert!(event_csv(&live).contains(",4688,\"live\","));
    }
}
