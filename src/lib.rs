pub mod carve;
pub mod casefile;
pub mod cli;
pub mod hunt;
pub mod ingest;
pub mod parsers;
pub mod progress;
pub mod provenance;
pub mod state;
pub mod threads;
pub mod timeline;
#[cfg(feature = "ui")]
pub mod ui;
pub mod utils;

use std::hash::{Hash, Hasher};
use std::error::Error;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use chrono::Local;
use rayon::prelude::*;
use parsers::evtx::{self, Event};
use parsers::linux::HostTimezone;
use parsers::registry;
pub use provenance::{artifact_base, Provenance};

/// Applies a provenance (shadow copy, recovered, carved) to every event of a directory.
/// Live provenance leaves the artifact names untouched.
pub fn tag_events(events: &mut [Event], prov: &Provenance) {
    if prov.is_live() {
        return;
    }
    for e in events.iter_mut() {
        e.artifact = prov.apply(&e.artifact);
    }
}

/// Drops the process one priority step below normal (Windows `BELOW_NORMAL_PRIORITY_CLASS`,
/// Unix `nice(5)`): the worker pool keeps every core while nothing else wants them.
fn lower_process_priority() {
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, SetPriorityClass, BELOW_NORMAL_PRIORITY_CLASS};
        SetPriorityClass(GetCurrentProcess(), BELOW_NORMAL_PRIORITY_CLASS);
    }
    #[cfg(unix)]
    unsafe {
        libc::nice(5);
    }
}

/// Phase timer for `CAAREA_TIMING=1`: one line per phase on stderr, nothing otherwise.
struct Phase {
    name: String,
    start: std::time::Instant,
    on: bool,
}

impl Phase {
    fn start(name: impl Into<String>) -> Phase {
        Phase { name: name.into(), start: std::time::Instant::now(), on: std::env::var_os("CAAREA_TIMING").is_some() }
    }
}

impl Drop for Phase {
    fn drop(&mut self) {
        if self.on {
            eprintln!("[timing] {:<40} {:>9.3} s", self.name, self.start.elapsed().as_secs_f64());
        }
    }
}

/// Logs a message with Caarea branding and a human-readable timestamp
fn log_message(silent: bool, message: &str) {
    if !silent {
        let timestamp = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        println!("[CAAREA {}] {}", timestamp, message);
    }
}

/// The console block that closes a hunt: each of the rows that deserve reading first with its
/// state, its score, when and what ran, who created it, every rule that fired on it and, in
/// words, why that matters.
fn format_top_rows(rows: &[hunt::TopRow]) -> Vec<String> {
    let mut out = Vec::new();
    for r in rows {
        let f = r.findings[0];
        let when = f.timestamp.split('.').next().unwrap_or(&f.timestamp).trim_end_matches('Z');
        let times = if r.count > 1 {
            let last = r.last.split('.').next().unwrap_or(&r.last).trim_end_matches('Z');
            format!("{}Z  ({} rows, until {}Z)", when, r.count, last)
        } else {
            format!("{}Z", when)
        };
        out.push(format!("  {:<10} {:>3}  {}  {}", r.tail.hunt, r.tail.hunt_score.unwrap_or(0), times, f.processname));
        if !f.parentprocessname.is_empty() {
            out.push(format!("  {:16}created by {}", "", f.parentprocessname));
        }
        for g in &r.findings {
            out.push(format!("  {:16}{} ({}): {} [{}]", "", g.rule_id, g.level().word(), g.title, g.mitre));
            for line in wrap_words(&g.explanation, 92) {
                out.push(format!("  {:16}   {}", "", line));
            }
        }
        if f.lineage.contains('>') {
            out.push(format!("  {:16}lineage: {}", "", f.lineage));
        }
        out.push(String::new());
    }
    out
}

/// Word wrap at `width` columns; a word longer than the width stays on its own line.
fn wrap_words(text: &str, width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut line = String::new();
    for word in text.split_whitespace() {
        if !line.is_empty() && line.chars().count() + 1 + word.chars().count() > width {
            lines.push(std::mem::take(&mut line));
        }
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(word);
    }
    if !line.is_empty() {
        lines.push(line);
    }
    lines
}

fn event_view(event: &Event) -> &str {
    evidencefs::provenance::view_key(&event.source_file)
}

/// Remove duplicate executions within each tagged filesystem view. Untagged
/// inputs keep the original preference for the best available provenance. When twins collide the one with the best provenance is
/// kept, in this order: live, shadow copy, recovered structure, transaction log, carved,
/// carved and recovered. Among shadow copies the oldest snapshot wins; among carved rows the
/// lowest offset.
pub fn dedup_events(events: &mut Vec<Event>) -> usize {
    let before = events.len();
    events.par_sort_by(|a, b| {
        let (base_a, prov_a) = provenance::split(&a.artifact);
        let (base_b, prov_b) = provenance::split(&b.artifact);
        a.timestamp
            .cmp(&b.timestamp)
            .then_with(|| a.computer.cmp(&b.computer))
            .then_with(|| base_a.cmp(base_b))
            .then_with(|| a.event_id.cmp(&b.event_id))
            .then_with(|| a.pid.cmp(&b.pid))
            .then_with(|| a.subject_username.cmp(&b.subject_username))
            .then_with(|| a.target_username.cmp(&b.target_username))
            .then_with(|| a.processname.cmp(&b.processname))
            .then_with(|| a.commandline.cmp(&b.commandline))
            .then_with(|| a.parentprocessname.cmp(&b.parentprocessname))
            .then_with(|| event_view(a).cmp(event_view(b)))
            .then_with(|| prov_a.precedence().cmp(&prov_b.precedence()))
    });
    events.dedup_by(|later, first| {
        later.timestamp == first.timestamp
            && later.computer == first.computer
            && artifact_base(&later.artifact) == artifact_base(&first.artifact)
            && later.event_id == first.event_id
            && later.pid == first.pid
            && later.subject_username == first.subject_username
            && later.target_username == first.target_username
            && later.processname == first.processname
            && later.commandline == first.commandline
            && later.parentprocessname == first.parentprocessname
            && event_view(later) == event_view(first)
    });
    // A carved copy has no path, and with it no user where the user is read from the path
    // (an error report under a profile). It is the twin of the row that names the user.
    let twin_key = |e: &Event| {
        let mut h = std::collections::hash_map::DefaultHasher::new();
        (event_view(e), &e.timestamp, &e.computer, artifact_base(&e.artifact), e.event_id, e.pid, &e.target_username, &e.processname, &e.commandline, &e.parentprocessname).hash(&mut h);
        h.finish()
    };
    let carved = |e: &Event| matches!(provenance::split(&e.artifact).1.origin, provenance::Origin::Carved | provenance::Origin::CarvedDeleted);
    if events.iter().any(|e| carved(e) && e.subject_username.is_empty()) {
        let named: std::collections::HashSet<u64> = events.iter().filter(|e| !carved(e) && !e.subject_username.is_empty()).map(twin_key).collect();
        events.retain(|e| !(carved(e) && e.subject_username.is_empty() && named.contains(&twin_key(e))));
    }
    // A carved Defender behaviour-monitoring block that was cut says less than the block read
    // whole (from the log, or from another place on the disk) and nothing else: same process,
    // same time, each part of what it says among the parts of the other. It is its copy.
    let bm = |e: &Event| artifact_base(&e.artifact) == "defender:mplog:bm";
    if events.iter().any(|e| carved(e) && bm(e)) {
        let process = |e: &Event| (event_view(e).to_owned(), e.timestamp.clone(), e.computer.clone(), e.pid, e.processname.clone());
        let mut said: std::collections::HashMap<_, Vec<String>> = std::collections::HashMap::new();
        for e in events.iter().filter(|e| bm(e)) {
            said.entry(process(e)).or_default().push(e.commandline.clone().unwrap_or_default());
        }
        events.retain(|e| {
            if !(carved(e) && bm(e)) {
                return true;
            }
            let mine = e.commandline.as_deref().unwrap_or_default();
            let parts: Vec<&str> = mine.split(" | ").collect();
            !said[&process(e)].iter().any(|fuller| fuller.len() > mine.len() && parts.iter().all(|p| fuller.split(" | ").any(|f| f == *p)))
        });
    }
    before - events.len()
}

/// Resolves the effective TOI window from `--toi/--toi-window` or `--start-time/--end-time`.
fn resolve_time_window(
    toi: Option<&str>,
    toi_window_hours: f64,
    start_time: Option<&str>,
    end_time: Option<&str>,
) -> Result<(Option<String>, Option<String>), String> {
    use cli::{E_ARG_NO_EFFECT, E_ARG_TIME, E_ARG_WINDOW};
    if toi.is_some() && (start_time.is_some() || end_time.is_some()) {
        return Err(format!("[{}] --toi cannot be given with --start-time or --end-time: one says a moment and a width, the others the two ends", E_ARG_NO_EFFECT));
    }
    ends_in_order("--start-time", start_time, "--end-time", end_time)?;
    if let Some(center) = toi {
        let center_dt = utils::parse_flexible_time(center)
            .ok_or_else(|| format!("[{}] cannot parse --toi value '{}' (a date and time such as 2026-11-03T09:30:00Z)", E_ARG_TIME, center))?;
        if !toi_window_hours.is_finite() || toi_window_hours < 0.0 {
            return Err(format!("[{}] --toi-window must be a number of hours from 0 on (6, 0.5)", E_ARG_WINDOW));
        }
        // The CSV has microsecond precision and sorts by four-digit UTC year.
        use chrono::Datelike;
        let half = chrono::Duration::microseconds((toi_window_hours * 3_600_000_000.0).round() as i64);
        let bound = |dt: Option<chrono::DateTime<chrono::Utc>>| {
            dt.filter(|d| (0..=9999).contains(&d.year())).map(|d| utils::iso_utc(&d))
                .ok_or_else(|| format!("[{E_ARG_WINDOW}] --toi-window extends beyond the supported UTC years 0000 to 9999"))
        };
        return Ok((Some(bound(center_dt.checked_sub_signed(half))?), Some(bound(center_dt.checked_add_signed(half))?)));
    }
    Ok((start_time.map(|s| s.to_string()), end_time.map(|s| s.to_string())))
}

/// The two ends of a span as they were given: each must read as a date or a date and time,
/// and the first must not be after the second (nothing would be between them).
fn ends_in_order(from_name: &str, from: Option<&str>, to_name: &str, to: Option<&str>) -> Result<(), String> {
    let mut read: [Option<String>; 2] = [None, None];
    for (n, (name, value, is_end)) in [(from_name, from, false), (to_name, to, true)].into_iter().enumerate() {
        if let Some(v) = value {
            read[n] = Some(utils::parse_toi_bound(v, is_end).ok_or_else(|| format!("[{}] cannot parse {} value '{}' (a date such as 2026-11-03, or a date and time such as 2026-11-03T09:30:00Z)", cli::E_ARG_TIME, name, v))?);
        }
    }
    if let [Some(a), Some(b)] = &read {
        if a > b {
            return Err(format!("[{}] {} ({}) is after {} ({}): nothing is between them", cli::E_ARG_TIME, from_name, a, to_name, b));
        }
    }
    Ok(())
}

/// Where a file given with `-f` goes: to the family that reads it, or nowhere, with the
/// reason to print. No file is left out without a word.
#[derive(Debug, PartialEq, Eq)]
enum FileRoute {
    Evtx,
    Hive,
    Windows,
    Ntfs,
    Linux,
    Skip(String),
}

/// Decides the route of a `-f` file from its first bytes, its name and the modules asked for
/// (`all`, `evtx`, `registry`, `windows`, `linux`). A file a family would read, when that
/// family was left out with `--modules`, is skipped and said so; so is a registry transaction
/// log (it starts with `regf` as a hive does).
fn route_file(path: &Path, header: &[u8], modules: &str) -> FileRoute {
    let run = |family: &str| modules == family || modules == "all";
    let shown = path.display();
    let name = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    if utils::is_evtx(header) {
        if run("evtx") {
            FileRoute::Evtx
        } else {
            FileRoute::Skip(format!("⚠️ {} is an event log and --modules leaves event logs out: skipped", shown))
        }
    } else if utils::is_registry_hive(header) {
        if registry::is_transaction_log_name(&name) {
            FileRoute::Skip(format!("⚠️ {} is a registry transaction log, not a hive: it belongs with its hive, which replays it when both sit in the same folder. Give the hive, or the folder, instead: skipped", shown))
        } else if run("registry") {
            FileRoute::Hive
        } else {
            FileRoute::Skip(format!("⚠️ {} is a registry hive and --modules leaves the registry out: skipped", shown))
        }
    } else if parsers::windows::is_windows_file(path, header) {
        if run("windows") {
            FileRoute::Windows
        } else {
            FileRoute::Skip(format!("⚠️ {} is a Windows artifact and --modules leaves the Windows artifacts out: skipped", shown))
        }
    } else if parsers::ntfs::is_ntfs_file(path, header) {
        if run("windows") {
            FileRoute::Ntfs
        } else {
            FileRoute::Skip(format!("⚠️ {} is an $MFT or a change journal and --modules leaves the Windows artifacts out: skipped", shown))
        }
    } else if run("linux") {
        FileRoute::Linux
    } else if parsers::linux::is_linux_artifact(path) {
        FileRoute::Skip(format!("⚠️ {} is a Linux artifact and --modules leaves the Linux artifacts out: skipped", shown))
    } else {
        FileRoute::Skip(format!("⚠️ No parser of the modules asked for (--modules {}) recognises the file, skipped: {}", modules, shown))
    }
}

/// The case files and the cache are inputs to later runs, even with --overwrite.
fn check_reserved(name: &str, output: &str, reserved: &[std::path::PathBuf]) -> Result<(), cli::ArgError> {
    if let Some(path) = reserved.iter().find(|p| cli::same_file(output, &p.to_string_lossy())) {
        return Err(cli::refused(cli::E_ARG_PLACE, format!("{name} '{output}' would replace '{}'. Choose a file separate from the timeline and its state", path.display())));
    }
    Ok(())
}

/// `--state CSV`: where what caarea keeps of a timeline is, and what it holds, one line a
/// key; with `--state-part NAME`, that part alone, written to `--state-output FILE` (the
/// standard output when the file is `-` or not given). The process table and the findings
/// come out as the CSV they are, any other part as JSON. Nothing is changed.
fn state_command(timeline: &Path, part: Option<&str>, output: Option<&str>, overwrite: bool) -> Result<(), Box<dyn Error>> {
    let Some(part) = part else {
        let said = state::describe(timeline);
        for line in &said {
            println!("{}", line);
        }
        // a file that does not read is an error for whoever runs this from a script
        return match said.iter().find(|l| l.contains("[E-STATE-")) {
            Some(line) => Err(line.clone().into()),
            None => Ok(()),
        };
    };
    if let Some(file) = output.filter(|o| *o != "-") {
        let mut reserved = state::reserved_files(timeline);
        reserved.push(timeline.to_owned());
        check_reserved("--state-output", file, &reserved)?;
    }
    let text = state::part(timeline, part)?;
    match output.filter(|o| *o != "-") {
        None => {
            print!("{}", text);
            if !text.ends_with('\n') {
                println!();
            }
        }
        Some(file) => {
            if Path::new(file).exists() && !overwrite {
                return Err(format!("[{}] '{}' already exists. Use '--overwrite' to replace it.", state::E_PART, file).into());
            }
            state::write_whole(Path::new(file), &text).map_err(|e| format!("[{}] the part `{}` could not be written to {}: {}", state::E_PART, part, file, e))?;
            println!("The part `{}` of {} is written to {}", part, timeline.display(), file);
        }
    }
    Ok(())
}

/// Assign an analyst's hint only to rows that did not identify their own computer.
fn name_file_rows<'a>(path: &Path, rows: impl IntoIterator<Item = &'a mut Event>, hostname: Option<&str>) {
    let mut unknown = 0;
    for row in rows.into_iter().filter(|e| e.computer == "Unknown") {
        match hostname {
            Some(name) => row.computer = name.to_string(),
            None => unknown += 1,
        }
    }
    if unknown > 0 {
        eprintln!("[{}] {}: the file does not say which computer it is from; its {} row(s) have computer Unknown. --hostname NAME names it", cli::W_HOST_UNKNOWN, path.display(), unknown);
    }
}

/// Main function to run the tool
pub fn run() -> Result<(), Box<dyn Error>> {
    // Child-process mode used by the carver: parse one EVTX file and exit. A corrupt carved
    // chunk can abort the process on an allocation failure; it must not take the run with it.
    let argv: Vec<String> = std::env::args().collect();
    if argv.len() >= 3 && argv[1] == carve::evtx::VALIDATE_ARG {
        let code = match carve::evtx::parse_fully(Path::new(&argv[2])) {
            Ok(_) => 0,
            Err(_) => 2,
        };
        std::process::exit(code);
    }
    // Build CLI and parse arguments
    let matches = match cli::build_cli().try_get_matches() {
        Ok(m) => m,
        Err(e) => {
            // --help and --version are answers, not errors: printed, exit code 0
            if !e.use_stderr() {
                e.exit();
            }
            let said = e.render().to_string();
            return Err(cli::refused(cli::E_ARG_SYNTAX, said.trim_start_matches("error: ").trim_end()).into());
        }
    };
    // an option that has nothing to act on in this way of running is refused, not dropped
    cli::out_of_place(&matches)?;

    // To agentc00pr with no window of caarea: timelines written before, and its window on them.
    if let Some(folder) = matches.get_one::<String>("to_agentc00pr") {
        #[cfg(feature = "ui")]
        {
            let timelines: Vec<std::path::PathBuf> = matches.get_many::<String>("ui_timeline").map(|v| v.map(std::path::PathBuf::from).collect()).unwrap_or_default();
            if let Some(none) = timelines.iter().find(|t| !t.is_file()) {
                return Err(cli::refused(cli::E_ARG_PLACE, format!("--ui-timeline {}: no such timeline", none.display())).into());
            }
            let said = ui::agentlink::take(folder, matches.get_one::<String>("agentc00pr_name").map(|s| s.as_str()), &timelines)?;
            println!("{said}");
            return Ok(());
        }
        #[cfg(not(feature = "ui"))]
        {
            let _ = folder;
            return Err("this build of caarea has no window, and --to-agentc00pr is part of it".into());
        }
    }
    // What is kept of a timeline, with no evidence read: where, what, and one part of it out.
    if let Some(csv) = matches.get_one::<String>("state") {
        if let Some(add) = matches.get_one::<String>("state_add") {
            // (hidden: the tests of the file routine, several processes at once)
            let parts: Vec<&str> = add.splitn(3, ':').collect();
            let (tool, key, times) = match parts.as_slice() {
                [tool, key, times] => (*tool, *key, times.parse::<u64>().map_err(|_| cli::refused(cli::E_ARG_VALUE, format!("--state-add '{}': TIMES is not a number", add)))?),
                _ => return Err(cli::refused(cli::E_ARG_VALUE, format!("--state-add '{}' is not TOOL:KEY:TIMES", add)).into()),
            };
            let mut busy = 0u64;
            for _ in 0..times {
                // a file held for five seconds is said and tried again: the count is of writings made
                while let Err(e) = state::add_one(Path::new(csv), tool, key) {
                    if !e.to_string().contains(state::E_BUSY) {
                        return Err(e.into());
                    }
                    busy += 1;
                }
            }
            println!("{} writings made, {} waits that ended busy", times, busy);
            return Ok(());
        }
        return state_command(Path::new(csv), matches.get_one::<String>("state_part").map(|s| s.as_str()), matches.get_one::<String>("state_output").map(|s| s.as_str()), matches.get_flag("overwrite"));
    }
    // The window: no evidence is read here, the timelines it opens were written before.
    if matches.get_flag("ui") {
        #[cfg(feature = "ui")]
        {
            let paths = |name: &str| -> Vec<std::path::PathBuf> { matches.get_many::<String>(name).map(|v| v.map(std::path::PathBuf::from).collect()).unwrap_or_default() };
            let mut named: Vec<ui::agentlink::Named> = Vec::new();
            for e in matches.get_many::<String>("ui_event").into_iter().flatten() {
                named.push(ui::agentlink::Named::parse(e).ok_or_else(|| cli::refused(cli::E_ARG_VALUE, format!("--ui-event '{}' names no row: TIME,USER,ORIGIN,HOST,ARTIFACT,COMMAND with at least one of them given", e)))?);
            }
            if let Some(file) = matches.get_one::<String>("ui_events_file") {
                named.extend(ui::agentlink::named_in_file(Path::new(file)).map_err(|e| cli::refused(cli::E_ARG_VALUE, format!("--ui-events-file {}", e)))?);
            }
            if named.iter().any(|n| n.exact.is_some()) && named.iter().any(|n| n.exact.is_none()) {
                return Err(cli::refused(cli::E_ARG_VALUE, "Use either CAAREA references or named events in one selection").into());
            }
            let mut filters = Vec::new();
            for f in matches.get_many::<String>("ui_filter").into_iter().flatten() {
                filters.push(ui::data::Clause::parse(f).map_err(|e| cli::refused(cli::E_ARG_VALUE, format!("--ui-filter '{}': {}", f, e)))?);
            }
            let shot_after = matches.get_one::<f64>("ui_shot_after").copied();
            if shot_after.is_some_and(|s| !s.is_finite() || s < 0.0) {
                return Err(cli::refused(cli::E_ARG_VALUE, "--ui-shot-after is a number of seconds from 0 on (0.3, 5)").into());
            }
            let shot_scale = matches.get_one::<f32>("ui_shot_scale").copied();
            if shot_scale.is_some_and(|s| !(1.0..=3.0).contains(&s)) {
                return Err(cli::refused(cli::E_ARG_VALUE, "--ui-shot-scale is the pixels for each point of the picture, a number from 1 to 3").into());
            }
            let mut evidence = paths("directories");
            evidence.extend(paths("files"));
            let start = ui::StartOptions {
                timelines: paths("ui_timeline"),
                case: matches.get_one::<String>("ui_case").map(std::path::PathBuf::from),
                evidence,
                go: matches.get_flag("ui_go"),
                named,
                filters,
                demo: matches.get_one::<String>("ui_demo").cloned(),
                agent: matches.get_flag("ui_agentc00pr"),
                hunt: matches.get_flag("ui_hunt"),
                view: matches.get_one::<String>("ui_view").cloned(),
                host: matches.get_one::<String>("ui_host").cloned(),
                row: matches.get_one::<String>("ui_row").cloned(),
                session: matches.get_one::<String>("ui_session").cloned(),
                rules: ui::rules::default_file(),
                fire: matches.get_flag("ui_fire"),
                rule: matches.get_one::<String>("ui_rule").cloned(),
                still: matches.get_flag("ui_still"),
                motion: matches.get_flag("ui_motion"),
                on_cpu: false,
                shot_size: match matches.get_one::<String>("ui_shot_size") {
                    Some(text) => Some(ui::shot_size(text).map_err(|e| cli::refused(cli::E_ARG_VALUE, e))?),
                    None => None,
                },
                sources: matches.get_flag("ui_sources"),
                renderer: matches.get_one::<String>("ui_renderer").cloned(),
                shot: matches.get_one::<String>("ui_shot").map(std::path::PathBuf::from),
                shot_after,
                shot_scale: shot_scale.unwrap_or(1.0),
            };
            return ui::run(start).map_err(|e| e.into());
        }
        #[cfg(not(feature = "ui"))]
        return Err("this caarea was built without the window (--no-default-features); build it with `cargo build --release`".into());
    }

    // Every option is checked before anything is read, written or said: one that cannot be
    // honoured ends the command here (`cli::ArgError`, exit code 2).
    let directories = matches.get_many::<String>("directories").map(|v| v.cloned().collect());
    let files = matches.get_many::<String>("files").map(|v| v.cloned().collect());
    let modules = matches.get_one::<String>("modules").map(|s| s.as_str()).unwrap_or("all");
    let output = matches.get_one::<String>("output").ok_or_else(|| cli::refused(cli::E_ARG_PLACE, "-o/--output is required: the path of the timeline CSV to write"))?;
    // The run as JSON lines: the console's words are left out, stdout carries the lines alone
    // (an option refused is then one `error` line there, for the program that reads them).
    let progress_json = matches.get_flag("progress_json");
    if progress_json {
        progress::enable();
    }
    let silent = matches.get_flag("silent") || progress_json;
    let overwrite = matches.get_flag("overwrite");
    let given = |id: &str| matches.value_source(id) == Some(clap::parser::ValueSource::CommandLine);
    let threads_asked = match matches.get_one::<usize>("threads").copied() {
        Some(0) => return Err(cli::refused(cli::E_ARG_VALUE, "--threads 0: a number of threads from 1 on (1 runs serial). Leave the option out to let caarea decide from the machine").into()),
        Some(n) => Some(n),
        None => match std::env::var("RAYON_NUM_THREADS") {
            Ok(text) if !text.trim().is_empty() => Some(text.trim().parse::<usize>().map_err(|_| cli::refused(cli::E_ARG_VALUE, format!("RAYON_NUM_THREADS holds '{}', which is not a number of threads. Unset it, or give --threads N", text)))?),
            _ => None,
        },
    };
    let toi = matches.get_one::<String>("toi").map(|s| s.as_str());
    if given("toi_window") && toi.is_none() {
        return Err(cli::refused(cli::E_ARG_WINDOW, "--toi-window is the width around --toi, and no --toi was given: it would keep every row. Add --toi TIMESTAMP, or leave --toi-window out").into());
    }
    let toi_window: f64 = match matches.get_one::<String>("toi_window") {
        Some(s) => s.trim().parse().map_err(|_| cli::refused(cli::E_ARG_WINDOW, format!("cannot parse --toi-window value '{}' (a number of hours, such as 6 or 0.5)", s)))?,
        None => 24.0,
    };
    let start_arg = matches.get_one::<String>("start_time").map(|s| s.as_str());
    let end_arg = matches.get_one::<String>("end_time").map(|s| s.as_str());
    let (start_time, end_time) = resolve_time_window(toi, toi_window, start_arg, end_arg).map_err(cli::ArgError)?;
    let tz_override: Option<HostTimezone> = match matches.get_one::<String>("tz") {
        Some(spec) => Some(HostTimezone::from_spec(spec).ok_or_else(|| cli::refused(cli::E_ARG_ZONE, format!("cannot parse --tz value '{}' (use an IANA name such as Europe/Madrid, UTC, or ±HH:MM)", spec)))?),
        None => None,
    };
    // the computer the analyst says the -f files are from: written only where a file does
    // not say its own
    let hostname: Option<String> = match matches.get_one::<String>("hostname") {
        Some(_) if files.is_none() => return Err(cli::refused(cli::E_ARG_NO_EFFECT, "--hostname names the computer of the files given with -f, and no -f was given (a folder, an image or a package given with -d says its computer itself)").into()),
        Some(name) => {
            let name = name.trim();
            let good = !name.is_empty() && name.len() <= 255 && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
            if !good || name.eq_ignore_ascii_case("Unknown") {
                return Err(cli::refused(cli::E_ARG_VALUE, format!("--hostname '{}' is not a computer name: letters, digits, '-', '_' and '.', up to 255, and not Unknown", name)).into());
            }
            Some(name.to_string())
        }
        None => None,
    };
    let mut limits: [Option<u64>; 2] = [None, None];
    for (n, (id, name)) in [("stage_limit", "--stage-limit"), ("sparse_limit", "--sparse-limit")].into_iter().enumerate() {
        if let Some(text) = matches.get_one::<String>(id) {
            limits[n] = Some(ingest::parse_size(text).ok_or_else(|| cli::refused(cli::E_ARG_VALUE, format!("{} '{}' is not a size: a number of bytes from 1 on, or one with K, M, G or T after it (64G, 500M)", name, text)))?);
        }
    }
    let carve = matches.get_flag("carve");
    let hunt = matches.get_flag("hunt");
    // The findings and the process table are kept in the one file of the timeline; each is
    // also written as a CSV of its own where an option names the file.
    let hunt_csv = matches.get_one::<String>("hunt_output").cloned();
    let procs_csv = matches.get_one::<String>("process_tree_output").cloned();
    if !hunt && hunt_csv.is_some() {
        return Err(cli::refused(cli::E_ARG_NO_EFFECT, "--hunt-output says where the findings go, and without --hunt there are none. Add --hunt.").into());
    }
    // the span of the hunt, read now and not after the evidence
    let hunt_from = matches.get_one::<String>("hunt_from").map(|s| s.as_str());
    let hunt_to = matches.get_one::<String>("hunt_to").map(|s| s.as_str());
    ends_in_order("--hunt-from", hunt_from, "--hunt-to", hunt_to).map_err(cli::ArgError)?;
    let process_tree = matches.get_flag("process_tree") || procs_csv.is_some();
    cli::validate_input(&directories, &files, output, modules, true, true).map_err(cli::ArgError)?;
    let reserved = state::reserved_files(Path::new(output));
    for path in &reserved {
        // The case marker is read only. The state and cache can be updated even by
        // a run that merely drops obsolete tables from a previous timeline.
        if path.file_name().is_some_and(|n| n == casefile::CASE_MARK) {
            continue;
        }
        if let Some(why) = cli::output_is_evidence("Timeline state", &path.to_string_lossy(), &directories, &files) {
            return Err(cli::ArgError(why).into());
        }
    }
    // an output is one file: two that name the same one would write over each other
    let outputs = [("--output", Some(output)), ("--process-tree-output", procs_csv.as_ref()), ("--hunt-output", hunt_csv.as_ref())];
    for (n, (name, path)) in outputs.iter().enumerate() {
        let Some(path) = path else { continue };
        cli::validate_csv_place(name, path)?;
        if let Some(why) = cli::output_is_evidence(name, path, &directories, &files) {
            return Err(cli::ArgError(why).into());
        }
        check_reserved(name, path, &reserved)?;
        if let Some((other, _)) = outputs[..n].iter().find(|(_, p)| p.is_some_and(|p| cli::same_file(p, path))) {
            return Err(cli::refused(cli::E_ARG_PLACE, format!("{} names the same file as {} ('{}'): each output needs a file of its own", name, other, path)).into());
        }
    }
    for (what, named) in [("Process table", &procs_csv), ("Hunt output", &hunt_csv)] {
        if let Some(path) = named.as_deref().filter(|p| Path::new(p).exists() && !overwrite) {
            return Err(cli::refused(cli::E_ARG_EXISTS, format!("{} file '{}' already exists. Use '--overwrite' to replace it.", what, path)).into());
        }
    }
    // (the output last of the checks, and the folders said: nothing was printed until here)
    cli::validate_input(&directories, &files, output, modules, silent || progress_json, overwrite).map_err(cli::ArgError)?;

    // The worker pool and the memory budget, decided from the machine unless --threads or
    // RAYON_NUM_THREADS says otherwise (`threads`). Nothing downstream depends on either: the
    // parsers collect in file order, wave after wave, and the timeline is sorted on a total
    // order, so the CSV is the same byte with 1 thread or 96 and whatever the memory.
    let decision = threads::decide(threads_asked);
    threads::install(&decision)?;
    // Normal priority by default: a low-priority run is starved for tens of seconds while the
    // antivirus scans the evidence or the CSV just written (measured 10 to 73 s against 1.5 to
    // 4 s). `--priority low` yields the cores to whatever else the machine is doing.
    if matches.get_one::<String>("priority").map(|p| p == "low").unwrap_or(false) {
        lower_process_priority();
    }

    let run_started = std::time::Instant::now();

    log_message(silent, &format!("CAAREA v{} - Execution Artifacts Timeliner", env!("CARGO_PKG_VERSION")));
    log_message(silent, "Extracting and analyzing execution artifacts for digital forensics and incident response (DFIR)");
    log_message(silent, &threads::banner(&decision));
    progress::emit("start", serde_json::json!({"version": env!("CARGO_PKG_VERSION"), "threads": rayon::current_num_threads(), "output": output, "carve": carve, "hunt": hunt}));

    if let Some(ref tz) = tz_override {
        log_message(silent, &format!("🕒 Linux host time zone forced by --tz: {}", tz.name));
    }

    if start_time.is_some() || end_time.is_some() {
        log_message(
            silent,
            &format!(
                "🎯 Time of Interest (TOI) filter active: [{} .. {}] (all timestamps UTC)",
                start_time.as_deref().unwrap_or("Beginning"),
                end_time.as_deref().unwrap_or("End")
            ),
        );
    }

    // Prepare evidence targets (unpacking triage archives, ZIP, TAR.GZ, disk images if present)
    let stage_dir = matches.get_one::<String>("stage_dir").map(std::path::PathBuf::from);
    ingest::set_stage_limits(limits[0], limits[1]);
    // said on every run: the switch is of the process, and the window runs several
    ingest::follow_links_outside(matches.get_flag("follow_links"));
    let mut workspace = {
        let _t = Phase::start("ingest (stage archives, images, carve)");
        ingest::prepare_evidence(directories.as_deref(), files.as_deref(), silent, stage_dir.as_deref(), carve)?
    };

    let run_evtx = modules == "evtx" || modules == "all";
    let run_registry = modules == "registry" || modules == "all";
    let run_windows = modules == "windows" || modules == "all";
    let run_linux = modules == "linux" || modules == "all";

    // Records carved directly bypass the directory parsers. Apply their module
    // selection here too, before reporting row counts or resolving parents.
    let selected = |e: &Event| match e.artifact.split(':').next() {
        Some("linux") => run_linux,
        Some("evtx") => run_evtx,
        Some("ntfs" | "prefetch") => run_windows,
        _ => modules == "all",
    };
    for (path, range) in workspace.file_blob_rows.drain(..) {
        name_file_rows(&path, workspace.events[range].iter_mut().filter(|e| selected(e)), hostname.as_deref());
    }
    workspace.events.retain(selected);
    let mut all_events: Vec<Event> = vec![];
    let targets_total = workspace.directories.len() + workspace.files.len();
    let mut targets_done = 0usize;
    progress::emit("targets", serde_json::json!({"of": targets_total, "directories": workspace.directories.len(), "files": workspace.files.len(), "carved_rows": workspace.events.len()}));

    // Process directories. In "all" mode every parser family runs on every directory: a
    // mixed evidence folder (KAPE zips next to UAC tarballs) must not lose one platform.
    for dir in &workspace.directories {
        let path = Path::new(dir);
        let hint = workspace.hostname_hint(dir);
        let origin = workspace.origin(dir);
        // the folder is walked once, in sorted order, for every family (`parsers::scope`)
        let listing = {
            let _t = Phase::start(format!("list {}", path.display()));
            parsers::scope::Listing::of(path, hint)
        };
        // a collection or a root file system by its folders; else by the names of its files:
        // Linux when it holds Linux artifacts and no Windows one (a carved journal)
        let looks_linux = parsers::linux::is_linux_target(path);
        let linux_alone = !looks_linux && listing.holds_linux_alone();
        log_message(
            silent,
            &format!(
                "📁 Target {} detected as {}{}{}",
                path.display(),
                if looks_linux {
                    "Linux / UAC"
                } else if linux_alone {
                    "Linux"
                } else {
                    "Windows / generic"
                },
                hint.map(|h| format!(" [host hint: {}]", h)).unwrap_or_default(),
                origin.map(|o| format!(" [{}]", o)).unwrap_or_default()
            ),
        );

        let label = workspace.container_label(dir).unwrap_or_else(|| dir.clone());
        let found = origin.map(|o| o.origin.segment().to_string()).filter(|s| !s.is_empty()).unwrap_or_else(|| "live".to_string());
        progress::emit("target_start", serde_json::json!({"n": targets_done + 1, "of": targets_total, "target": label, "linux": looks_linux || linux_alone, "host": hint, "found": found}));
        let mut dir_events: Vec<Event> = Vec::new();
        // each family of sources says what it gave as it ends
        let family = |name: &str, before: usize, events: &[Event]| {
            progress::emit("family", serde_json::json!({"family": name, "rows": events.len() - before, "target": label}));
        };
        if run_evtx {
            let _t = Phase::start(format!("evtx {}", path.display()));
            let before = dir_events.len();
            dir_events.extend(evtx::process_evtx_listing(&listing, silent)?);
            family("evtx", before, &dir_events);
        }
        if run_registry {
            let _t = Phase::start(format!("registry {}", path.display()));
            let before = dir_events.len();
            dir_events.extend(registry::process_registry_listing(&listing, silent)?);
            family("registry", before, &dir_events);
        }
        if run_windows {
            {
                let _t = Phase::start(format!("windows artifacts {}", path.display()));
                let before = dir_events.len();
                dir_events.extend(parsers::windows::process_windows_listing(&listing, silent));
                family("windows", before, &dir_events);
            }
            let _t = Phase::start(format!("ntfs {}", path.display()));
            let before = dir_events.len();
            dir_events.extend(parsers::ntfs::process_ntfs_listing(&listing, silent));
            family("ntfs", before, &dir_events);
        }
        if run_linux {
            let _t = Phase::start(format!("linux {}", path.display()));
            let before = dir_events.len();
            dir_events.extend(parsers::linux::process_linux_listing(&listing, silent, tz_override.as_ref())?);
            if progress::on() {
                let mut groups = std::collections::BTreeMap::new();
                for e in &dir_events[before..] {
                    *groups.entry(progress::linux_group(&e.artifact)).or_insert(0_u64) += 1;
                }
                progress::emit("family", serde_json::json!({
                    "family": "linux", "rows": dir_events.len() - before, "target": label, "groups": groups
                }));
            }
        }
        if let Some(blob) = workspace.file_blob_dirs.get(dir) {
            name_file_rows(blob, &mut dir_events, hostname.as_deref());
        }
        targets_done += 1;
        let host = dir_events.first().map(|e| e.computer.clone());
        progress::emit("target_done", serde_json::json!({"n": targets_done, "of": targets_total, "target": label, "rows": dir_events.len(), "host": host, "total": all_events.len() + dir_events.len()}));
        if let Some(prov) = origin {
            tag_events(&mut dir_events, prov);
        }
        if let Some(label) = workspace.container_label(dir) {
            for e in dir_events.iter_mut() {
                let native = format!("{}:{}", label, e.source_file);
                e.source_file = if evidencefs::provenance::acquisition().is_some() {
                    let staged = Path::new(dir).join(e.source_file.trim_start_matches(['/', '\\']));
                    match evidencefs::provenance::lookup(&staged) {
                        Some(loc) => loc.tag(&native),
                        None => native,
                    }
                } else {
                    native
                };
            }
        }
        all_events.extend(dir_events);
    }

    // Process individual files. The computer of a row is the one its file says; a file that
    // does not say it (NTUSER.DAT, Amcache.hve, a Prefetch, a shell history) leaves `Unknown`,
    // said with W-HOST-01, or takes --hostname: nothing else of the run is taken to say it.
    for file in &workspace.files {
        let path = Path::new(file);
        let rows_before = all_events.len();
        progress::emit("target_start", serde_json::json!({"n": targets_done + 1, "of": targets_total, "target": file, "file": true}));

        // Detect file type by header / magic bytes
        let mut header = [0u8; 8];
        let bytes_read = File::open(path).and_then(|mut f| f.read(&mut header)).unwrap_or(0);
        match route_file(path, &header[..bytes_read], modules) {
            // a damaged file is said and the run goes on, as it does for one inside a folder
            FileRoute::Evtx => match evtx::process_evtx_target(path, silent) {
                Ok(rows) => all_events.extend(rows),
                Err(e) => log_message(silent, &format!("⚠️ Warning: cannot parse {}: {}", path.display(), e)),
            },
            FileRoute::Hive => match registry::parse_registry_file(path, silent) {
                Ok(rows) => all_events.extend(rows),
                Err(e) => log_message(silent, &format!("⚠️ Warning: cannot parse hive {}: {}", path.display(), e)),
            },
            FileRoute::Windows => all_events.extend(parsers::windows::process_windows_file(path, &header[..bytes_read], silent).unwrap_or_default()),
            FileRoute::Ntfs => all_events.extend(parsers::ntfs::process_ntfs_file(path, &header[..bytes_read], silent).unwrap_or_default()),
            FileRoute::Linux => {
                let parent = path.parent();
                // (a line that names its host, as syslog does, keeps it; the others say none)
                let hostname = "Unknown".to_string();
                let tz = tz_override
                    .clone()
                    .or_else(|| parent.map(HostTimezone::detect))
                    .unwrap_or_else(HostTimezone::utc);
                let mut linux_events = parsers::linux::process_linux_file_tz(path, &hostname, &tz);
                utils::stamp_source_file(&mut linux_events, &utils::source_file_name(path, path));
                if linux_events.is_empty() {
                    log_message(silent, &format!("⚠️ No parser recognised file: {}", path.display()));
                }
                all_events.extend(linux_events);
            }
            FileRoute::Skip(why) => log_message(silent, &why),
        }
        // each row says the file it came from, as a row of a folder does (a Linux file has
        // said it already); a row whose file does not say its computer is said, or named
        let rows = &mut all_events[rows_before..];
        utils::stamp_source_file(rows, &utils::source_file_name(path, path));
        name_file_rows(path, rows, hostname.as_deref());
        targets_done += 1;
        progress::emit("target_done", serde_json::json!({"n": targets_done, "of": targets_total, "target": file, "rows": all_events.len() - rows_before, "total": all_events.len()}));
    }

    // Rows produced by ingestion itself (carved records)
    progress::emit("reading_done", serde_json::json!({"rows": all_events.len() + workspace.events.len()}));
    all_events.append(&mut workspace.events);

    // One host under its short name and its full one (the registry writes `DC01`, the
    // event logs of a domain member `DC01.dev.corp.test`) is one host: folded before the
    // duplicates, the process tree and the hunt are worked out per host.
    let folded = {
        let _t = Phase::start("fold host names");
        timeline::fold_host_names(&mut all_events)
    };
    if !folded.is_empty() {
        let said: Vec<String> = folded.iter().map(|(from, to, rows)| format!("{} -> {} ({} rows)", from, to, rows)).collect();
        log_message(silent, &format!("🖥️ One host under two names, its rows put under one: {}", said.join("; ")));
    }

    // Remove exact duplicates (same artifact collected twice)
    let removed = {
        let _t = Phase::start(format!("dedup ({} rows)", all_events.len()));
        dedup_events(&mut all_events)
    };
    if removed > 0 {
        log_message(silent, &format!("Removed {} exact duplicate events.", removed));
    }

    // Name the creators the parsers could only number (auditd, pacct, pre-Windows 10 4688).
    let resolved = {
        let _t = Phase::start("resolve parents (process tree)");
        hunt::tree::resolve_parents(&mut all_events)
    };
    if resolved > 0 {
        log_message(silent, &format!("Resolved the parent process of {} rows by creator PID.", resolved));
    }

    // Hunt over the whole timeline (rows outside the window feed the tree but report nothing).
    if hunt {
        progress::emit("hunting", serde_json::json!({"rows": all_events.len()}));
    }
    let findings = if hunt {
        // the hunt's own span, when given: every row stays, only these report
        let from = hunt_from.or(start_time.as_deref());
        let to = hunt_to.or(end_time.as_deref());
        let s = from.and_then(|s| utils::parse_toi_bound(s, false));
        let e = to.and_then(|e| utils::parse_toi_bound(e, true));
        let _t = Phase::start("hunt rules");
        Some(hunt::run(&all_events, s.as_deref(), e.as_deref()))
    } else {
        None
    };
    let tails = findings.as_deref().map(|f| hunt::tails(all_events.len(), f)).unwrap_or_default();
    let top_lines: Vec<String> = findings.as_deref().map(|f| format_top_rows(&hunt::top_rows(f, &tails, 5))).unwrap_or_default();
    let pre_filter_count = all_events.len();

    // Apply Time of Interest (TOI) filter if requested; the tails travel with their rows
    let mut rows: Vec<(Event, hunt::Tail)> = all_events.into_iter().zip(tails.into_iter().chain(std::iter::repeat(hunt::Tail::default()))).collect();
    rows = utils::filter_rows_by_toi(rows, start_time.as_deref(), end_time.as_deref());
    if start_time.is_some() || end_time.is_some() {
        log_message(
            silent,
            &format!(
                "Filtered {} events to {} events within Time of Interest window.",
                pre_filter_count,
                rows.len()
            ),
        );
    }

    // Sort and export the timeline
    {
        let _t = Phase::start(format!("sort ({} rows)", rows.len()));
        rows.par_sort_by(|a, b| timeline::event_order(&a.0, &b.0));
    }
    let (sorted_timeline, row_tails): (Vec<Event>, Vec<hunt::Tail>) = rows.into_iter().unzip();
    log_message(silent, &format!("Saving timeline to: {}", output));
    progress::emit("writing", serde_json::json!({"rows": sorted_timeline.len(), "output": output}));
    {
        let _t = Phase::start("write csv");
        timeline::export_timeline(&sorted_timeline, &row_tails, output, silent)?;
    }

    // What goes with the timeline is kept in its one file (`state`): the process table and
    // the findings of this run, each saying which content of the timeline it is of. A table
    // of a run before, of the timeline this run wrote over, is taken out.
    let timeline_path = Path::new(output);
    let process_lines = process_tree.then(|| hunt::tree::process_table(&sorted_timeline));
    let finding_lines = findings.as_deref().map(hunt::findings_lines);
    let kept_in = state::tables_place(timeline_path);
    if process_lines.is_some() || finding_lines.is_some() {
        let _t = Phase::start("keep the tables with the timeline");
        let print = state::Print::of_file(timeline_path)?;
        let procs = match &process_lines {
            Some(lines) => Some(state::table_record(&print, timeline_path, hunt::tree::PROCESS_TABLE_HEADER, lines)?),
            None => None,
        };
        let found = match &finding_lines {
            Some(lines) => Some(state::table_record(&print, timeline_path, hunt::FINDINGS_HEADER, lines)?),
            None => None,
        };
        state::change(timeline_path, &|m| {
            for (key, record) in [("procs", &procs), ("hunt", &found)] {
                match record {
                    Some(r) => m.insert(key.to_string(), r.clone()),
                    None => m.remove(key),
                };
            }
        })
        .map_err(|e| format!("the timeline is written ({}), and what goes with it could not be kept: {}", output, e))?;
    } else if let Err(e) = state::forget(timeline_path, &["procs", "hunt"]) {
        log_message(silent, &format!("⚠️ {}", e));
    }

    if let Some(lines) = &process_lines {
        log_message(silent, &format!("🌳 Process table: {} processes kept in: {} (part `procs`)", lines.len(), kept_in));
        if let Some(path) = &procs_csv {
            hunt::tree::export_process_table(lines, path)?;
            log_message(silent, &format!("🌳 Process table also written as CSV to: {}", path));
        }
    }

    if let Some(findings) = findings {
        if let Some(path) = &hunt_csv {
            hunt::export_findings(&findings, path)?;
        }
        let hunt_output = hunt_csv.clone().unwrap_or_else(|| format!("{} (part `hunt`; as a CSV with --hunt-output, or later with --state {} --state-part hunt --state-output FILE)", kept_in, output));
        let judged = row_tails.iter().filter(|t| !t.is_empty()).count();
        let significant = row_tails.iter().filter(|t| t.hunt == hunt::HUNT_SIGNIFICANT).count();
        let candidate = row_tails.iter().filter(|t| t.hunt == hunt::HUNT_CANDIDATE).count();
        log_message(silent, &format!("🔎 Hunt: {} findings saved to: {} ({} timeline rows judged: {} significant, {} candidate)", findings.len(), hunt_output, judged, significant, candidate));
        let rules: Vec<serde_json::Value> = hunt::summary(&findings).into_iter().map(|(rule, n)| serde_json::json!({"rule": rule, "n": n})).collect();
        progress::emit("hunt", serde_json::json!({"findings": findings.len(), "judged": judged, "significant": significant, "candidate": candidate, "rules": rules, "output": hunt_csv.clone().unwrap_or_else(|| kept_in.clone())}));
        for (rule, n) in hunt::summary(&findings) {
            log_message(silent, &format!("   {:<28} {}", rule, n));
        }
        if !top_lines.is_empty() && !silent {
            println!();
            println!("   The rows that deserve reading first (every hit, one per line, in {}):", hunt_csv.clone().unwrap_or_else(|| format!("the `hunt` part of {}", kept_in)));
            println!();
            for line in &top_lines {
                println!("{}", line);
            }
        }
    }

    // Show total extracted events at the end
    log_message(silent, "✅ Processing completed successfully!");
    log_message(silent, &format!("Extracted a total of {} execution events.", sorted_timeline.len()));
    progress::emit("end", serde_json::json!({"rows": sorted_timeline.len(), "output": output, "seconds": run_started.elapsed().as_secs_f64()}));

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(ts: &str, proc_name: &str, cmd: &str, pid: u32) -> Event {
        Event {
            source_file: String::new(),
            timestamp: ts.to_string(),
            computer: "H".to_string(),
            artifact: "linux:shell:bash_history".to_string(),
            event_id: 0,
            pid,
            subject_username: "u".to_string(),
            target_username: "u".to_string(),
            processname: proc_name.to_string(),
            commandline: Some(cmd.to_string()),
            parentprocessname: "bash".to_string(),
            meta: None,
        }
    }

    #[test]
    fn test_dedup_preserves_identical_events_in_distinct_views() {
        let make = |source: &str| {
            let mut row = ev("2026-10-28T13:31:52.000000Z", "ls", "ls", 0);
            row.source_file = source.into();
            row
        };
        let mut rows = vec![
            make("efs1|a|LVM-g|members|vg/lv|live|history"),
            make("efs1|a|disk|0x0|partition@0x0|live|history"),
            make("efs1|a|LVM-g|members|vg/lv|vg/snap|history"),
            make("efs1|a|LVM-g|members|vg/lv|live|copy"),
        ];
        assert_eq!(dedup_events(&mut rows), 1);
        assert_eq!(rows.len(), 3);
    }

    #[test]
    fn test_dedup_keeps_distinct_events_sharing_timestamp() {
        let ts = "2026-10-28T13:31:52.000000Z";
        let mut events = vec![
            ev(ts, "cd", "cd /tmp", 0),
            ev(ts, "cd", "cd /dev/shm", 0),
            ev(ts, "chmod", "chmod +x x.sh", 0),
            ev(ts, "chmod", "chmod 777 /tmp", 0),
            ev(ts, "chmod", "chmod 777 /tmp", 0), // true duplicate
            ev(ts, "cmd.exe", "cmd /c a", 10),
            ev(ts, "cmd.exe", "cmd /c a", 11), // same command, different pid: distinct
        ];
        let removed = dedup_events(&mut events);
        assert_eq!(removed, 1);
        assert_eq!(events.len(), 6);
    }

    #[test]
    fn test_dedup_prefers_live_over_shadow_copy_twins() {
        let ts = "2026-09-04T08:00:00.000000Z";
        let live = ev(ts, "cmd.exe", "cmd /c live", 10);
        let mut old_copy = ev(ts, "cmd.exe", "cmd /c live", 10);
        let mut only_in_vss = ev(ts, "evil.exe", "evil.exe -x", 11);
        let mut only_in_vss_newer = ev(ts, "evil.exe", "evil.exe -x", 11);
        tag_events(std::slice::from_mut(&mut old_copy), &Provenance::vss("2026-09-01T00:00:00Z"));
        tag_events(std::slice::from_mut(&mut only_in_vss_newer), &Provenance::vss("2026-09-02T00:00:00Z"));
        tag_events(std::slice::from_mut(&mut only_in_vss), &Provenance::vss("2026-09-01T00:00:00Z"));
        assert_eq!(only_in_vss.artifact, "linux:shell:bash_history:vss [2026-09-01T00:00:00Z]");
        assert_eq!(artifact_base(&only_in_vss.artifact), "linux:shell:bash_history");

        let mut events = vec![old_copy, only_in_vss_newer, live.clone(), only_in_vss];
        let removed = dedup_events(&mut events);
        assert_eq!(removed, 2);
        assert_eq!(events.len(), 2);
        assert!(events.iter().any(|e| e == &live), "live twin must survive untagged");
        assert!(events.iter().any(|e| e.artifact.ends_with(":vss [2026-09-01T00:00:00Z]") && e.processname == "evil.exe"));
    }

    #[test]
    fn carved_twins_keep_the_lowest_numeric_byte_offset() {
        for origin in [provenance::Origin::Carved, provenance::Origin::CarvedDeleted] {
            for prefix in ["", "pagefile.sys "] {
                let mut events: Vec<_> = ["@0x100", "@0xff"].into_iter().map(|pos| {
                    let mut e = ev("2026-09-04T08:00:00.000000Z", "x.exe", "x.exe", 1);
                    tag_events(std::slice::from_mut(&mut e), &Provenance::new(origin, format!("{prefix}{pos}")));
                    e
                }).collect();
                assert_eq!(dedup_events(&mut events), 1);
                assert_eq!(provenance::split(&events[0].artifact).1.detail, format!("{prefix}@0xff"));
            }
        }
    }

    #[test]
    fn fractional_toi_window_keeps_microseconds() {
        let (start, end) = resolve_time_window(Some("2026-09-24T12:00:00.123456Z"), 0.0001, None, None).unwrap();
        assert_eq!(start.as_deref(), Some("2026-09-24T11:59:59.763456Z"));
        assert_eq!(end.as_deref(), Some("2026-09-24T12:00:00.483456Z"));
    }

    #[test]
    fn toi_window_must_have_representable_bounds() {
        for width in [24.0, 1.0e15] {
            let err = resolve_time_window(Some("9999-12-31T12:00:00Z"), width, None, None).unwrap_err();
            assert!(err.contains("E-ARG-03"), "{err}");
        }
    }

    #[test]
    fn test_dedup_precedence_is_live_vss_deleted_carved() {
        use provenance::Origin;
        let ts = "2026-09-04T08:00:00.000000Z";
        let mk = |origin: Origin, detail: &str| {
            let mut e = ev(ts, "x.exe", "x.exe", 1);
            tag_events(std::slice::from_mut(&mut e), &Provenance::new(origin, detail));
            e
        };
        let mut events = vec![
            mk(Origin::CarvedDeleted, "@0x10"),
            mk(Origin::Carved, "@0x20"),
            mk(Origin::Carved, "@0x10"),
            mk(Origin::Deleted, ""),
            mk(Origin::Vss, "2026-09-02T00:00:00Z"),
        ];
        assert_eq!(dedup_events(&mut events), 4);
        assert_eq!(events[0].artifact, "linux:shell:bash_history:vss [2026-09-02T00:00:00Z]");

        let mut carved_only = vec![mk(Origin::Carved, "@0x20"), mk(Origin::Carved, "@0x10")];
        assert_eq!(dedup_events(&mut carved_only), 1);
        assert_eq!(carved_only[0].artifact, "linux:shell:bash_history:carved [@0x10]");

        // a carved copy that could not name the user is the twin of the row that does
        let mut nameless = mk(Origin::Carved, "@0x30");
        nameless.subject_username = String::new();
        let mut twins = vec![nameless.clone(), ev(ts, "x.exe", "x.exe", 1)];
        assert_eq!(dedup_events(&mut twins), 1);
        assert_eq!(twins[0].subject_username, "u");
        // alone, or beside another command, it stays
        let mut alone = vec![nameless, ev(ts, "y.exe", "y.exe", 1)];
        assert_eq!(dedup_events(&mut alone), 0);

        // a carved behaviour-monitoring block that was cut is the copy of the whole one
        let block = |artifact: &str, said: &str| Event { artifact: artifact.to_string(), commandline: Some(said.to_string()), ..ev(ts, "evil.exe", "", 7) };
        let whole = block("defender:mplog:bm", "Defender behaviour-monitoring telemetry: T | signature 9 | session 2 | reported 10-27-2026 09:01:02 (local)");
        let mut cut = block("defender:mplog:bm", "Defender behaviour-monitoring telemetry: T | session 2");
        tag_events(std::slice::from_mut(&mut cut), &Provenance::new(Origin::Carved, "@0x9000"));
        let other = Event { commandline: Some("Defender behaviour-monitoring telemetry: T | session 3".to_string()), ..cut.clone() };
        let mut blocks = vec![cut.clone(), other.clone(), whole.clone()];
        assert_eq!(dedup_events(&mut blocks), 1);
        assert!(blocks.contains(&whole) && blocks.contains(&other) && !blocks.contains(&cut));

        let live = ev(ts, "x.exe", "x.exe", 1);
        let mut with_live = vec![mk(Origin::Deleted, ""), live.clone()];
        assert_eq!(dedup_events(&mut with_live), 1);
        assert_eq!(with_live[0], live);
    }

    #[test]
    fn every_file_left_out_says_why() {
        let dir = std::env::temp_dir().join(format!("caarea_route_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = |name: &str, bytes: &[u8]| {
            let p = dir.join(name);
            std::fs::write(&p, bytes).unwrap();
            p
        };
        let skipped = |r: FileRoute, needle: &str| match r {
            FileRoute::Skip(why) => assert!(why.contains(needle) && (why.contains("skipped") || why.contains("not parsed")), "{why}"),
            other => panic!("expected a skip saying '{needle}', got {other:?}"),
        };
        let evtx = file("Security.evtx.bak", b"ElfFile\0");
        assert_eq!(route_file(&evtx, b"ElfFile\0", "all"), FileRoute::Evtx);
        skipped(route_file(&evtx, b"ElfFile\0", "linux"), "event log");

        let hive = file("SOFTWARE", b"regf\0\0\0\0");
        assert_eq!(route_file(&hive, b"regf\0\0\0\0", "registry"), FileRoute::Hive);
        skipped(route_file(&hive, b"regf\0\0\0\0", "evtx"), "registry hive");
        // a transaction log starts with regf: said, never parsed as a hive, whatever the modules
        for log in ["SYSTEM.LOG1", "NTUSER.DAT.LOG2"] {
            let p = file(log, b"regf\0\0\0\0");
            skipped(route_file(&p, b"regf\0\0\0\0", "all"), "transaction log");
        }

        // a Prefetch file under another name goes by its first bytes
        let pf = file("renamed.bin", b"MAM\x04\0\0\0\0");
        assert_eq!(route_file(&pf, b"MAM\x04\0\0\0\0", "all"), FileRoute::Windows);
        skipped(route_file(&pf, b"MAM\x04\0\0\0\0", "evtx"), "Windows artifact");

        let mft = file("$MFT", b"FILE0\0\x03\0");
        assert_eq!(route_file(&mft, b"FILE0\0\x03\0", "windows"), FileRoute::Ntfs);
        skipped(route_file(&mft, b"FILE0\0\x03\0", "registry"), "$MFT");
        // `FILE` at the start of something that is no record: not an $MFT
        let notes = file("notes.txt", b"FILE0 is the first one");
        assert_eq!(route_file(&notes, b"FILE0 is", "all"), FileRoute::Linux);
        skipped(route_file(&notes, b"FILE0 is", "windows"), "No parser");

        let audit = file("audit.log", b"type=SYS");
        assert_eq!(route_file(&audit, b"type=SYS", "all"), FileRoute::Linux);
        skipped(route_file(&audit, b"type=SYS", "evtx"), "Linux artifact");
        // a log compressed with bzip2 is read as a .gz one is
        let bz = file("auth.log.2.bz2", b"BZh91AY&");
        assert_eq!(route_file(&bz, b"BZh91AY&", "all"), FileRoute::Linux);
        skipped(route_file(&bz, b"BZh91AY&", "evtx"), "Linux artifact");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_resolve_time_window() {
        let (s, e) = resolve_time_window(Some("2026-09-24T12:00:00Z"), 6.0, None, None).unwrap();
        assert_eq!(s.as_deref(), Some("2026-09-24T06:00:00.000000Z"));
        assert_eq!(e.as_deref(), Some("2026-09-24T18:00:00.000000Z"));
        let (s2, e2) = resolve_time_window(None, 24.0, Some("2025-01-01"), None).unwrap();
        assert_eq!(s2.as_deref(), Some("2025-01-01"));
        assert!(e2.is_none());
        assert!(resolve_time_window(Some("not a date"), 1.0, None, None).is_err());
        // an end that is no date, and a moment given with an end, are said, not ignored
        assert!(resolve_time_window(None, 24.0, Some("yesterday"), None).unwrap_err().contains("--start-time"));
        assert!(resolve_time_window(None, 24.0, None, Some("32/13/2026")).unwrap_err().contains("--end-time"));
        assert!(resolve_time_window(Some("2026-09-24T12:00:00Z"), 6.0, Some("2025-01-01"), None).unwrap_err().contains("--toi"));
    }
}
