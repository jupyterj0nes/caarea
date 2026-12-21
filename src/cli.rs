use clap::{Arg, ArgAction, Command};
use std::env;
use std::path::Path;

/// Valid values for `--modules`
pub const VALID_MODULES: [&str; 5] = ["all", "evtx", "registry", "windows", "linux"];

/// Function to define CLI arguments
pub fn build_cli() -> Command {
    Command::new("caarea")
        .version(env!("CARGO_PKG_VERSION"))
        .about("CAAREA - Chronological Artifacts & Activity Reconstruction Engine for Analysis.\nBuilds a unified execution timeline from Windows and Linux forensic evidence.")
        .arg(
            Arg::new("directories")
                .short('d')
                .long("directory")
                .value_name("PATH")
                .help("Evidence directory or triage folder to scan (repeatable)")
                .action(ArgAction::Append),
        )
        .arg(
            Arg::new("files")
                .short('f')
                .long("file")
                .value_name("PATH")
                .help("Single artifact, archive or disk image to process: EVTX, hive, E01/RAW/VMDK/VHD(X)/QCOW2 or any file whose content is a disk image (a cloud snapshot with no extension), ZIP/TAR, log (repeatable)")
                .action(ArgAction::Append),
        )
        .arg(
            Arg::new("modules")
                .short('m')
                .long("modules")
                .value_name("MODULES")
                .help("Parsers to run: evtx, registry, windows (prefetch and other file artifacts), linux, all")
                .default_value("all"),
        )
        .arg(
            Arg::new("output")
                .short('o')
                .long("output")
                .value_name("PATH")
                .help("Destination CSV timeline path")
                .required_unless_present_any(["ui", "to_agentc00pr", "state"]),
        )
        .arg(
            Arg::new("progress_json")
                .long("progress-json")
                .help("Print the run as JSON lines on stdout instead of the console's words: what was found under the evidence, each image, archive and target as it is read, the bytes carved, the hunt, the timeline written. It is what the window draws while a run goes on")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("toi")
                .short('t')
                .long("toi")
                .value_name("TIMESTAMP")
                .help("Time of Interest (ISO-8601) to center the timeline window on"),
        )
        .arg(
            Arg::new("toi_window")
                .short('w')
                .long("toi-window")
                .value_name("HOURS")
                .help("Hours before/after the TOI to include")
                .default_value("24"),
        )
        .arg(
            Arg::new("start_time")
                .long("start-time")
                .value_name("TIMESTAMP")
                .help("Keep events from this timestamp on (e.g. '2025-01-01' or '2025-01-01T00:00:00Z')"),
        )
        .arg(
            Arg::new("end_time")
                .long("end-time")
                .value_name("TIMESTAMP")
                .help("Keep events up to this timestamp (a bare date includes the whole day)"),
        )
        .arg(
            Arg::new("tz")
                .long("tz")
                .value_name("ZONE")
                // (a zone west of UTC starts with a hyphen: `--tz -05:00`)
                .allow_hyphen_values(true)
                .help("Time zone of the Linux host(s) for zone-less logs (classic syslog, dpkg, ps): IANA name, UTC or ±HH:MM. Default: detected from /etc/timezone, /etc/localtime, timedatectl or date output"),
        )
        .arg(
            Arg::new("carve")
                .long("carve")
                .help("Also scan the raw bytes of every disk image or live volume (and of any -f file that is not a known artifact: pagefile, memory dump, unallocated dump) for registry hives, EVTX chunks, MFT records, index entries, journal records and Prefetch files that no file system points to. Reads the whole image; rows carry the carved origin and the byte offset")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("hunt")
                .long("hunt")
                .help("Run the process hunt over the finished timeline: core processes with the wrong parent, sensitive parents creating what they never create, Office / web server / database / service shells, dead creators, duplicate lsass. Each row judged says so in its own columns (hunt, hunt_score, hunt_why). The detailed findings (one line a rule hit: score, ATT&CK technique, process lineage, explanation) are kept in the one file caarea has for the timeline, as its `hunt` part: <output>.caarea next to it, or, when the timeline is inside a case of agentc00pr (a folder above it holds a case.json), the cache of that case, CASE/cache/caarea/<path of the timeline from the case folder>.json, and nothing next to the timeline (case.agentc00pr stays small; the cache can be deleted and --hunt run again). No <output>.hunt.csv is written; --hunt-output FILE writes them as a CSV too, and `--state <output> --state-part hunt --state-output FILE` writes them out later")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("hunt_from")
                .long("hunt-from")
                .value_name("TIMESTAMP")
                .requires("hunt")
                .help("The hunt reports only what happened from this moment on: the earliest the attacker could have been in. Every row stays in the timeline and what ran before still builds the process tree (default: --start-time, else everything)"),
        )
        .arg(
            Arg::new("hunt_to")
                .long("hunt-to")
                .value_name("TIMESTAMP")
                .requires("hunt")
                .help("The hunt reports only what happened up to this moment; a bare date includes the whole day (default: --end-time, else everything)"),
        )
        .arg(
            Arg::new("hunt_output")
                .long("hunt-output")
                .value_name("PATH")
                .help("Also write the hunt findings as a CSV of their own to this file (it needs --hunt). Without it the findings are only the `hunt` part of the one file next to the timeline. An existing file is replaced only with --overwrite"),
        )
        .arg(
            Arg::new("process_tree")
                .long("process-tree")
                .help("Also work out the process table: for every row that starts a process, the row of the process that created it, whether that creator had already exited, the creator PID, when the process exited and the logon session it ran in. The window (--ui) draws the tree of processes and the logon sessions from it. It is kept in the one file caarea has for the timeline, as its `procs` part (<output>.caarea next to it; inside a case of agentc00pr, CASE/cache/caarea/<path of the timeline from the case folder>.json, and nothing next to the timeline: case.agentc00pr stays small, and the cache can be deleted and --process-tree run again), packed, with a mark of the timeline content it was worked out from: a table of another content is not used. No <output>.procs.csv is written; --process-tree-output FILE writes it as a CSV too")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("process_tree_output")
                .long("process-tree-output")
                .value_name("PATH")
                .help("Also write the process table as a CSV of its own to this file (columns row, parent_row, parent_state, ppid, exit, session). It turns --process-tree on. An existing file is replaced only with --overwrite"),
        )
        .arg(
            Arg::new("state")
                .long("state")
                .value_name("CSV")
                .conflicts_with_all(["ui", "to_agentc00pr", "directories", "files"])
                .help_heading("What is kept of a timeline")
                .help("Say where caarea keeps what it remembers of this timeline and what that holds, one line a part, and exit. No evidence is read and nothing is changed. The first line says which of two places is used and why. Outside a case of agentc00pr: BASE.caarea next to the timeline, BASE being NAME without a .caarea at its end (WS01.caarea.csv -> WS01.caarea). Inside one (the nearest folder above the timeline that holds a case.json is the case): the one file of the case, CASE/case.agentc00pr, under timelines[\"<path of the CSV from the case folder>\"].caarea, and nothing next to the timeline; the two tables (procs, hunt) are then in CASE/cache/caarea/<that path>.json, which a second line names. Every writing of these files is made under a lock on the file itself, so two programs writing at once lose nothing: a writer waits up to 5 seconds for another (E-STATE-04 after that), and a folder that gives no locks (a network share) is written with a read-back check and a warning (W-STATE-10). A BASE.caarea or a NAME.agentc00pr an older version left next to the timeline is read where it is and moved there, checked and removed, the next time caarea writes. Its parts: the case made in the window (caarea_case, name, created, settings, evidence, last_run), window (view, host and filters the window was left on), agentc00pr (the case it was taken to), procs (the process table of --process-tree) and hunt (the findings of --hunt). Example: caarea --state WS01.csv. A part of it this caarea does not read (a value of another type, a word a later caarea added: \"threads\": \"many\") is said after the parts with W-STATE-11: that part alone is left aside, the rest is read, and every writing puts it back as found. A table kept that is of another content of the timeline is said with W-STATE-06, and W-STATE-16 then says the commands that give it back (it cannot be worked out from the CSV: the creator PID, the process GUIDs and the logon sessions are not in its columns). --state-adopt FILE... takes files an older caarea left, from any folder, into what is kept for this timeline. Exit code 1 when that file is there and cannot be read (E-STATE-01) or belongs to another timeline (E-STATE-07)"),
        )
        .arg(
            Arg::new("state_adopt")
                .long("state-adopt")
                .value_name("FILE")
                .num_args(1..)
                .action(ArgAction::Append)
                .requires("state")
                .conflicts_with_all(["state_part", "state_add"])
                .help_heading("What is kept of a timeline")
                .help("With --state: take files an older caarea wrote for a timeline into what is kept for the timeline of --state: its BASE.caarea, or, inside a case of agentc00pr, the case.agentc00pr of the case (its tables into CASE/cache/caarea/<path of the timeline>.json). The files can be in any folder and carry the name of another timeline: for a timeline that was copied somewhere, give the files that were next to the original. It is a copy: the files given are only read, never changed, moved or removed. Several files go after one --state-adopt, or with --state-adopt again. Each is told by its content, and by the end of its name where the content does not say. A process table (NAME.procs.csv, or any CSV whose header is row,parent_row,parent_state,ppid,exit,session) goes under procs only when it has a line for exactly each row of this timeline that starts a process; the findings of the hunt (NAME.hunt.csv, header rank,...,time_created,...) go under hunt only when each finding has the time of a row of this timeline. The timeline is read once, whole, for that check, and the table is kept with the mark of the content it fits. A NAME.caarea (caarea's own file of the other timeline), the caarea object of a per-timeline NAME.agentc00pr, and the file of a case's cache give each of their keys but `timeline`, which names the other one; their tables only when they are of this content. Each file ends in one outcome: taken (written, and read back to check); kept_existing (the timeline already keeps that key or a table that is in use: what is kept is never written over, W-STATE-12; a table kept that is of another content or does not unpack is used by nothing and gives way); empty (no bytes, or no key to take, W-STATE-13); unreadable (not there, not JSON, not what its name says, a line that is not a line of the table: E-STATE-03, and the other files are still taken); stale (a real table, of another content of the timeline: W-STATE-06); not_mine (not a file caarea keeps things in, a file of another tool, a timeline, the case.agentc00pr of a whole case: W-STATE-14); not_written (what is kept could not be written, with the code of why: E-STATE-01, E-STATE-02, E-STATE-04, E-STATE-07). Each writing is one, under the lock of its file, so other programs writing at the same moment lose nothing; when nothing is taken nothing is written, so running it twice leaves the files as they were, byte for byte. Exit code: 0 when every file was taken or left for one of the reasons above; 3 when what is kept could not be written; 1 when the timeline of --state is not there or is not a caarea timeline (E-STATE-15); 2 for a mistake in the options. --state-json prints the result for a program. Example: caarea --state /cases/one/processed/WS01/caarea/WS01.caarea.csv --state-adopt /results/WS01.procs.csv /results/WS01.hunt.csv /results/WS01.caarea --state-json"),
        )
        .arg(
            Arg::new("state_json")
                .long("state-json")
                .requires("state_adopt")
                .action(ArgAction::SetTrue)
                .help_heading("What is kept of a timeline")
                .help("With --state-adopt: print the result as one JSON object on the standard output and nothing else there (the lines for a person go to the standard error): {\"caarea_adopt\": 1, \"timeline\": the CSV with its path resolved, \"kept_in\": the file what is kept is in, \"slot\": the timeline's key in the file of a case or null, \"tables_in\": the file of the case's cache the tables are in or null, \"changed\": whether anything was written, \"rev\": the count of writings of kept_in (0 for caarea's own file, null when it does not exist), \"error\": null or why what is kept could not be written, with its code in front, \"files\": [one object a file given, in the order given]}. Each file: {\"path\": as given, \"kind\": procs_table | hunt_table | state | agentc00pr_state | cache | other, \"outcome\": taken | kept_existing | empty | unreadable | stale | not_mine | not_written, \"code\": the code of why it was not taken or null when it was, \"key\": procs or hunt for a table file, null for a file of several keys, \"keys_taken\": [the keys written], \"keys_kept\": [the keys the timeline already had], \"keys_stale\": [the tables of the file that are of another content or do not unpack], \"unread\": [the parts this caarea does not read, as settings.threads: taken as found, W-STATE-11], \"detail\": a sentence}. The same names as masstin's `-a state --adopt --json`, with caarea_adopt for masstin_adopt"),
        )
        .arg(
            Arg::new("state_add")
                .long("state-add")
                .value_name("TOOL:KEY:TIMES")
                .requires("state")
                .hide(true)
                .help("For the tests of the file routine: add one, TIMES times, to the number KEY of the object of TOOL kept for the timeline of --state, each addition a writing of its own (read, change, write under the lock). With several processes doing it at once, the number at the end is the sum of all of them: no writing is lost. Prints how many writings it made"),
        )
        .arg(
            Arg::new("state_part")
                .long("state-part")
                .value_name("NAME")
                .requires("state")
                .help_heading("What is kept of a timeline")
                .help("With --state: write this part out instead of the summary. procs and hunt come out as the CSV they are (what <output>.procs.csv and <output>.hunt.csv used to hold), any other part as JSON, and `all` is the whole of what is kept as JSON. To --state-output FILE, or to the standard output without it. Example: caarea --state WS01.csv --state-part procs --state-output WS01.procs.csv. Exit code 1 (E-STATE-05) when the timeline has no such part"),
        )
        .arg(
            Arg::new("state_output")
                .long("state-output")
                .value_name("FILE")
                .requires("state_part")
                .help_heading("What is kept of a timeline")
                .help("With --state-part: the file the part is written to (`-` is the standard output). An existing file is replaced only with --overwrite"),
        )
        .arg(
            Arg::new("ui")
                .long("ui")
                .help("Open the window: timelines written before (--ui-timeline, or dropped on it), their rows, and the processes of each host as a tree with their lifetimes")
                .help_heading("Window")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("ui_timeline")
                .long("ui-timeline")
                .value_name("CSV")
                .help_heading("Window")
                .help("A timeline to open in the window, or to take to agentc00pr with --to-agentc00pr (repeatable). It needs --ui or --to-agentc00pr")
                .action(ArgAction::Append),
        )
        .arg(
            Arg::new("ui_view")
                .long("ui-view")
                .value_name("VIEW")
                .requires("ui")
                .help_heading("Window")
                .value_parser(["timeline", "processes", "hunt"])
                .help("The view the window opens on"),
        )
        .arg(
            Arg::new("ui_host")
                .long("ui-host")
                .value_name("HOST")
                .requires("ui")
                .help_heading("Window")
                .help("The host the window opens on"),
        )
        .arg(
            Arg::new("ui_row")
                .long("ui-row")
                .value_name("TIME")
                .requires("ui")
                .help_heading("Window")
                .help("The row selected when the timeline opens: the first whose time starts with TIME (2026-10-28T20:19:53)"),
        )
        .arg(
            Arg::new("ui_session")
                .long("ui-session")
                .value_name("ID")
                .requires("ui")
                .help_heading("Window")
                .help("Open the processes on this logon session, by its id (0x3e7, or the ses of auditd): everything it ran"),
        )
        .arg(
            Arg::new("ui_fire")
                .long("ui-fire")
                .requires("ui")
                .help_heading("Window")
                .help("Fire your rules once the timeline has opened (with --ui-view hunt, what they catch is listed)")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("ui_rule")
                .long("ui-rule")
                .value_name("ID")
                .requires("ui")
                .help_heading("Window")
                .help("Open the hunt on this rule of yours, by its id (OFFICE-SHELL)"),
        )
        .arg(
            Arg::new("ui_sources")
                .long("ui-sources")
                .requires("ui")
                .help_heading("Window")
                .help("Open the tracks of the timeline into every source of execution")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("ui_still")
                .long("ui-still")
                .requires("ui")
                .help_heading("Window")
                .conflicts_with("ui_motion")
                .help("Open with motion off: nothing twinkles, drifts or runs, and the window draws a frame only when something changes (a key, the pointer, a thread that has an answer). It is how the window opens by itself when the CPU draws it")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("ui_motion")
                .long("ui-motion")
                .requires("ui")
                .help_heading("Window")
                .help("Keep motion on where the window turns it off by itself: when the CPU draws it (--ui-renderer software or picture, a remote desktop, a machine without a GPU driver; every moving frame is rasterised whole by the CPU) and after frames that were slow for a while (24 frames in a row more than 80 ms apart, said once as W-DRAW-03). The Motion box in the header does the same from the window")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("ui_renderer")
                .long("ui-renderer")
                .value_name("RENDERER")
                .requires("ui")
                .help_heading("Window")
                .value_parser(["glow", "software", "picture"])
                .help("What draws the window: glow (OpenGL), software (the CPU: a remote desktop, a machine without a GPU) or picture (no window at all: the frames are drawn in memory until the picture --ui-shot asks for is written, for a host with no screen). Default: decided from the machine: the CPU on a remote desktop and where there is no GPU driver, OpenGL elsewhere; when OpenGL cannot open the window, one line says so (W-DRAW-01) and the same command starts again drawn by the CPU, and this one ends with its exit code. With glow asked for by name nothing else is tried (E-DRAW-02). The environment variable CAAREA_UI_RENDERER says the same when the option is not given. Drawn by the CPU the window opens with motion off (see --ui-motion)"),
        )
        .arg(
            Arg::new("ui_shot")
                .long("ui-shot")
                .value_name("PNG")
                .requires("ui")
                .help_heading("Window")
                .help("Save a picture of the window to this file and close"),
        )
        .arg(
            Arg::new("ui_case")
                .long("ui-case")
                .value_name("FILE")
                .requires("ui")
                .help_heading("Window")
                .help("A case to open (<name>.caarea), or the file a new case is kept in when evidence is given with -d / -f"),
        )
        .arg(
            Arg::new("ui_go")
                .long("ui-go")
                .requires("ui")
                .help_heading("Window")
                .help("Read the evidence given with -d / -f at once, without waiting for the button")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("ui_event")
                .long("ui-event")
                .value_name("ROW")
                .requires("ui")
                .help_heading("Window")
                .help("Open on this row alone (repeatable): TIME,USER,ORIGIN,HOST,ARTIFACT,COMMAND, as agentc00pr names a row. An empty field is not asked about; the origin is the process or its parent; the command is everything after the fifth comma")
                .action(ArgAction::Append),
        )
        .arg(
            Arg::new("ui_events_file")
                .long("ui-events-file")
                .value_name("FILE")
                .requires("ui")
                .help_heading("Window")
                .help("The rows to open on, one --ui-event a line"),
        )
        .arg(
            Arg::new("ui_filter")
                .long("ui-filter")
                .value_name("FILTER")
                .requires("ui")
                .help_heading("Window")
                .help("Narrow the rows (repeatable): contains=COLUMN:TEXT or not-contains=COLUMN:TEXT, what a right click on a cell does. Columns: time, host, artifact, found, user, process, parent, command, source, pid, hunt, why, verdict, notes; no column is any column")
                .action(ArgAction::Append),
        )
        .arg(
            Arg::new("ui_demo")
                .long("ui-demo")
                .value_name("PICTURE")
                .requires("ui")
                .help_heading("Window")
                .value_parser(["read", "carve", "hunt", "found"])
                .help("Show a picture of a run with no run going on"),
        )
        .arg(
            Arg::new("ui_hunt")
                .long("ui-hunt")
                .requires("ui")
                .help_heading("Window")
                .help("Open on the dialog that asks the hunt from when the attacker could have been in")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("to_agentc00pr")
                .long("to-agentc00pr")
                .value_name("FOLDER")
                .requires("ui_timeline")
                .conflicts_with("ui")
                .help_heading("Window")
                .help("Take the timelines given with --ui-timeline to agentc00pr and open its window on them, as \"agentc00pr\" in the window does, with no window of caarea: FOLDER is the folder of a case of agentc00pr (a timeline it does not have yet is added to it) or a folder that is not a case yet (the case is made there, see --agentc00pr-name). agentc00pr is the one AGENTC00PR_EXE names, the one next to caarea, or the one on the PATH. No evidence is read. Exit code 1, with the reason, when agentc00pr is not found or does not take a timeline"),
        )
        .arg(
            Arg::new("agentc00pr_name")
                .long("agentc00pr-name")
                .value_name("NAME")
                .requires("to_agentc00pr")
                .help_heading("Window")
                .help("With --to-agentc00pr and a folder that is not a case yet: the name of the new case of agentc00pr (the name of the folder when not given)"),
        )
        .arg(
            Arg::new("ui_agentc00pr")
                .long("ui-agentc00pr")
                .requires("ui")
                .help_heading("Window")
                .help("Open on the dialog that takes the timeline to a case of agentc00pr")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("ui_shot_after")
                .long("ui-shot-after")
                .value_name("SECONDS")
                .requires("ui_shot")
                .help_heading("Window")
                .value_parser(clap::value_parser!(f64))
                .help("Seconds to wait before the picture. Not given: the picture is taken 2 seconds after what is opening has opened (the timeline read, the rows narrowed, the looks under the evidence ended, a run ended; a picture of a run shown with --ui-demo counts as opened). Given: that many seconds after the start, whatever is going on"),
        )
        .arg(
            Arg::new("ui_shot_scale")
                .long("ui-shot-scale")
                .value_name("FACTOR")
                .requires("ui_shot")
                .help_heading("Window")
                .value_parser(clap::value_parser!(f32))
                .help("With --ui-renderer picture: pixels for each point of the picture, 1 to 3 (default 1: 1500 x 940; 2 gives 3000 x 1880)"),
        )
        .arg(
            Arg::new("ui_shot_size")
                .long("ui-shot-size")
                .value_name("WxH")
                .requires("ui_shot")
                .help_heading("Window")
                .help("With --ui-renderer picture: the size of the window drawn, in points, as WIDTHxHEIGHT (default 1500x940; from 640x480 to 7680x4320). The picture has that many pixels times --ui-shot-scale: 1280x720 is a small laptop, 1920x1080 with --ui-shot-scale 2 is a 3840 x 2160 screen"),
        )
        .arg(
            Arg::new("follow_links")
                .long("follow-links")
                .action(ArgAction::SetTrue)
                .help("Follow the links and junctions that lead out of a folder given with -d (a case folder made of links to folders elsewhere). Left out, such a link is not followed: in a mounted image it leads to the disk of this machine"),
        )
        .arg(
            Arg::new("stage_dir")
                .long("stage-dir")
                .value_name("PATH")
                .help("Keep the artifacts extracted from images, live volumes and archives in this folder instead of a temporary one that is deleted at the end"),
        )
        .arg(
            Arg::new("overwrite")
                .long("overwrite")
                .help("Overwrite the output file if it already exists")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("silent")
                .short('s')
                .long("silent")
                .help("Suppress verbose logging output")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("threads")
                .long("threads")
                .value_name("N")
                .value_parser(clap::value_parser!(usize))
                .help("Worker threads for the parsers and the hunt (default: every core the process may use, or RAYON_NUM_THREADS; 1 runs serial); the CSV is the same whatever the count"),
        )
        .arg(
            Arg::new("priority")
                .long("priority")
                .value_name("low|normal")
                .default_value("normal")
                .value_parser(["low", "normal"])
                .help("Process priority: normal (default) competes as an equal, low yields the CPU to whatever else the machine is doing"),
        )
}

/// Validate input parameters
pub fn validate_input(
    directories: &Option<Vec<String>>,
    files: &Option<Vec<String>>,
    output: &str,
    modules: &str,
    silent: bool,
    overwrite: bool,
) -> Result<(), String> {
    if !VALID_MODULES.contains(&modules) {
        return Err(format!(
            "❌ Error: Unknown module '{}'. Valid values: {}",
            modules,
            VALID_MODULES.join(", ")
        ));
    }

    if directories.as_ref().map(|d| d.is_empty()).unwrap_or(true) && files.as_ref().map(|f| f.is_empty()).unwrap_or(true) {
        return Err("❌ Error: Provide at least one evidence source with -d/--directory or -f/--file.".to_string());
    }

    // Convert output path to absolute
    let output_path = normalize_path(output);

    // Validate directories
    if let Some(dirs) = directories {
        for dir in dirs {
            let normalized = normalize_path(dir);
            if !Path::new(&normalized).is_dir() {
                return Err(format!("❌ Error: Directory '{}' does not exist.", normalized));
            }
            if !silent {
                println!("📂 Processing directory: {}", normalized);
            }
        }
    }

    // Validate files (a raw volume such as \\.\C: is opened later, not checked here)
    if let Some(files) = files {
        for file in files {
            if crate::ingest::live::is_live_volume(file) {
                continue;
            }
            let normalized = normalize_path(file);
            if !Path::new(&normalized).is_file() {
                return Err(format!("❌ Error: File '{}' does not exist.", normalized));
            }
        }
    }

    // Validate output directory
    let parent_dir = Path::new(&output_path)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| env::current_dir().unwrap_or_default());

    if !parent_dir.exists() {
        return Err(format!("❌ Error: Output directory '{}' does not exist.", parent_dir.display()));
    }

    // Check if output file already exists and handle `overwrite`
    if Path::new(&output_path).exists() && !overwrite {
        return Err(format!(
            "❌ Error: Output file '{}' already exists. Use '--overwrite' to replace it.",
            output_path
        ));
    }

    Ok(())
}

/// Normalize paths (convert to absolute)
fn normalize_path(path: &str) -> String {
    let abs_path = std::fs::canonicalize(path).unwrap_or_else(|_| env::current_dir().unwrap_or_default().join(path));
    abs_path.display().to_string()
}
