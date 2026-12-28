use clap::{Arg, ArgAction, Command};
use std::env;
use std::path::Path;

/// Valid values for `--modules`
pub const VALID_MODULES: [&str; 5] = ["all", "evtx", "registry", "windows", "linux"];

/// The command line could not be read: an option that is none, a value missing or not
/// among those the option takes, two options that exclude each other, one that needs another.
pub const E_ARG_SYNTAX: &str = "E-ARG-01";
/// A moment that cannot be read, or two ends given the wrong way round.
pub const E_ARG_TIME: &str = "E-ARG-02";
/// `--toi-window` that is no width, or given without `--toi`.
pub const E_ARG_WINDOW: &str = "E-ARG-03";
/// An option with nothing to act on in the way caarea was asked to run.
pub const E_ARG_NO_EFFECT: &str = "E-ARG-04";
/// `--tz` that names no zone.
pub const E_ARG_ZONE: &str = "E-ARG-05";
/// A value outside what its option takes.
pub const E_ARG_VALUE: &str = "E-ARG-06";
/// The evidence or the place of an output: none given, not there, one file for two outputs.
pub const E_ARG_PLACE: &str = "E-ARG-07";
/// A file to write is already there and `--overwrite` was not given.
pub const E_ARG_EXISTS: &str = "E-ARG-08";
/// An output is one of the evidence files read, or a file already inside an evidence
/// folder: never written, `--overwrite` or not.
pub const E_ARG_EVIDENCE: &str = "E-ARG-09";
/// A file given with -f that does not say which computer it is from: its rows have computer
/// `Unknown` (unless --hostname names it). Said on the standard error; the run goes on.
pub const W_HOST_UNKNOWN: &str = "W-HOST-01";

/// An option that cannot be honoured. Its text starts with its code in brackets; the
/// command ends with exit code 2 before anything is read or written.
#[derive(Debug)]
pub struct ArgError(pub String);

impl std::fmt::Display for ArgError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ArgError {}

/// An [`ArgError`] with its code in front.
pub fn refused(code: &str, text: impl std::fmt::Display) -> ArgError {
    ArgError(format!("[{}] {}", code, text))
}

/// The exit codes and the codes of an option refused, as `--help` ends.
const AFTER_HELP: &str = "Exit codes:
  0  done: the timeline is written, the question answered, the window closed
  1  the work failed: evidence that could not be read, a file that could not be written,
     a state file that does not read (E-STATE-..), a window that could not open (E-DRAW-..)
     (a file left out of the staging for its size, E-STAGE-01 / E-STAGE-02, is said and
     the run goes on: exit code 0, see --stage-limit and --sparse-limit)
  2  an option could not be honoured. Nothing was read and nothing written. The standard
     error holds one line that starts with its code, the standard output nothing:
       E-ARG-01  the command line could not be read: an option that is none, a value missing or
                 not among those the option takes (-m cloud, --threads many), two options that
                 exclude each other, an option given without the one it needs (--hunt-from
                 without --hunt, --ui-shot-after without --ui-shot)
       E-ARG-02  a moment that is no date or date and time (--toi, --start-time, --end-time,
                 --hunt-from, --hunt-to), or a start that is after its end
       E-ARG-03  --toi-window that is not a number of hours from 0 on, or given without --toi
       E-ARG-04  an option that would have no effect: --hunt-output without --hunt, --hostname
                 without -f, --toi with
                 --start-time or --end-time, --ui-timeline without --ui or --to-agentc00pr, a
                 --ui-... option without --ui, --state-part without --state, an
                 option of a run (-o, --hunt, --carve, --threads, ...) given with --state, --ui
                 or --to-agentc00pr, which read no evidence themselves
       E-ARG-05  --tz that is no IANA name, UTC or +HH:MM / -HH:MM
       E-ARG-06  a value outside what the option takes: --threads 0, RAYON_NUM_THREADS that is no
                 number, --ui-shot-scale outside 1 to 3, --ui-shot-after below 0, --ui-shot-size
                 that is no WIDTHxHEIGHT, --stage-limit or --sparse-limit that is no size, a --ui-event, a line of --ui-events-file or a
                 --ui-filter that cannot be read, a --hostname that is no computer name
       E-ARG-07  the evidence or the place of an output: no -d and no -f, no -o, a folder or a file that
                 is not there, an output in a folder that is not there, two outputs (-o,
                 --process-tree-output, --hunt-output) that name one file, however each is
                 written (a.csv and ./a.csv, a link and what it points at), or an export
                 over the timeline, its state, the case files or its cache
       E-ARG-08  a file to write is already there and --overwrite was not given
       E-ARG-09  an output is one of the evidence files read (-f), or a file already inside an
                 evidence folder (-d): never written, with --overwrite or without it

Warnings (standard error; the run goes on, exit code 0):
       W-HOST-01  a file given with -f does not say which computer it is from (NTUSER.DAT,
                  Amcache.hve, SOFTWARE, a Prefetch, an $MFT, a shell history): its rows have
                  computer Unknown. Nothing else given in the run is taken to say it;
                  --hostname NAME names it";

/// Function to define CLI arguments
pub fn build_cli() -> Command {
    Command::new("caarea")
        .version(env!("CARGO_PKG_VERSION"))
        .about("CAAREA - Chronological Artifacts & Activity Reconstruction Engine for Analysis.\nBuilds a unified execution timeline from Windows and Linux forensic evidence.")
        .after_help(AFTER_HELP)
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
                .help("Single artifact, archive or disk image to process: EVTX, hive, E01/RAW/VMDK/VHD(X)/QCOW2 or any file whose content is a disk image (a cloud snapshot with no extension), ZIP/TAR, log (repeatable). Each row says the file it came from in source_file. The computer of a row is the one the file itself says (the Computer of an event, the ComputerName of a SYSTEM hive, the host of a syslog line); a file that does not say it (NTUSER.DAT, Amcache.hve, SOFTWARE, a Prefetch, an $MFT, a shell history) gives its rows computer Unknown, and the run says so for that file with W-HOST-01: no other file of the run (a SYSTEM hive given with it, a hostname file in its folder, the name of the folder) is taken to say it. --hostname names it")
                .action(ArgAction::Append),
        )
        .arg(
            Arg::new("hostname")
                .long("hostname")
                .value_name("NAME")
                .help("The computer the files given with -f are from, as the analyst knows it: written in the computer column of every row of a -f file that does not say its own (those that would be Unknown, W-HOST-01). A row whose file says its computer (an event, a SYSTEM hive, a syslog line) keeps what the file says. Every -f file of the run takes the same name: give the files of one computer in one run. Not for -d (a folder, an image or a package says its computer itself): --hostname without -f is refused (E-ARG-04). Letters, digits, '-', '_' and '.', up to 255 (E-ARG-06 otherwise). Example: caarea -f Amcache.hve -f NTUSER.DAT --hostname WS01 -o ws01.csv"),
        )
        .arg(
            Arg::new("modules")
                .short('m')
                .long("modules")
                .value_name("MODULES")
                .help("Parsers to run: evtx, registry, windows (prefetch and other file artifacts), linux, all")
                .value_parser(VALID_MODULES)
                .default_value("all"),
        )
        .arg(
            Arg::new("output")
                .short('o')
                .long("output")
                .value_name("PATH")
                .help("Destination CSV timeline path. Needed by every run on evidence (E-ARG-07 without it); an existing file is replaced only with --overwrite (E-ARG-08)"),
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
                // (a width below zero is refused by caarea with its own words, not taken as an option)
                .allow_negative_numbers(true)
                .help("With --toi: the hours before and after that moment to keep, a number from 0 on (6, 0.5). Not given: 24. Given without --toi, or not a number, the run stops (E-ARG-03)")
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
                .help("Run the process hunt over the finished timeline: core processes with the wrong parent, sensitive parents creating what they never create, Office / web server / database / service shells, dead creators, duplicate lsass. Each row judged says so in its own columns (hunt, hunt_score, hunt_why). The detailed findings (one line a rule hit: score, ATT&CK technique, process lineage, explanation) are kept in the one file caarea has for the timeline, as its `hunt` part: <output>.caarea next to it, or, when the timeline is inside a case of agentc00pr (a folder above it holds a case.json), the cache of that case, CASE/cache/caarea/<path of the timeline from the case folder>.json, and nothing next to the timeline (case.agentc00pr stays small; the cache can be deleted and --hunt run again). --hunt-output FILE writes them as a CSV too, and `--state <output> --state-part hunt --state-output FILE` writes them out later")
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
                .help("Also work out the process table: for every row that starts a process, the row of the process that created it, whether that creator had already exited, the creator PID, when the process exited and the logon session it ran in. The window (--ui) draws the tree of processes and the logon sessions from it. It is kept in the one file caarea has for the timeline, as its `procs` part (<output>.caarea next to it; inside a case of agentc00pr, CASE/cache/caarea/<path of the timeline from the case folder>.json, and nothing next to the timeline: case.agentc00pr stays small, and the cache can be deleted and --process-tree run again), packed, with a mark of the timeline content it was worked out from: a table of another content is not used. --process-tree-output FILE writes it as a CSV too")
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
                .help("Say where caarea keeps what it remembers of this timeline and what that holds, one line a part, and exit. No evidence is read and nothing is changed. The first line says which of two places is used and why. Outside a case of agentc00pr: BASE.caarea next to the timeline, BASE being NAME without a .caarea at its end (WS01.caarea.csv -> WS01.caarea); when WS01.csv is in the same folder and keeps something, it has WS01.caarea and WS01.caarea.csv keeps WS01.caarea.caarea for as long as that is so (what WS01.caarea.csv had in WS01.caarea is moved there, whole, by the first writing of WS01.csv). Inside one (the nearest folder above the timeline that holds a case.json is the case): the one file of the case, CASE/case.agentc00pr, under timelines[\"<path of the CSV from the case folder>\"].caarea, and nothing next to the timeline; the two tables (procs, hunt) are then in CASE/cache/caarea/<that path>.json, which a second line names. Every writing of these files is made under a lock on the file itself, so two programs writing at once lose nothing: a writer waits up to 5 seconds for another (E-STATE-04 after that), and a folder that gives no locks (a network share) is written with a read-back check and a warning (W-STATE-10). These are the only places read and written: a file an earlier build left elsewhere or under another name is not looked at. Its parts: the case made in the window (caarea_case, name, created, settings, evidence, last_run), window (view, host and filters the window was left on), agentc00pr (the case it was taken to), procs (the process table of --process-tree) and hunt (the findings of --hunt). Example: caarea --state WS01.csv. A part of it this caarea does not read (a value of another type, a word a later caarea added: \"threads\": \"many\") is said after the parts with W-STATE-11: that part alone is left aside, the rest is read, and every writing puts it back as found. A table kept that is of another content of the timeline is said with W-STATE-06, and W-STATE-16 then says the command that makes it again, a run of caarea on the evidence with --process-tree or --hunt that writes this timeline (it cannot be worked out from the CSV: the creator PID, the process GUIDs and the logon sessions are not in its columns). Exit code 1 when that file is there and cannot be read (E-STATE-01) or belongs to another timeline (E-STATE-07)"),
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
                .help("With --state: write this part out instead of the summary. procs and hunt come out as the CSV they are, any other part as JSON, and `all` is the whole of what is kept as JSON. To --state-output FILE, or to the standard output without it. Example: caarea --state WS01.csv --state-part procs --state-output processes.csv. Exit code 1 (E-STATE-05) when the timeline has no such part"),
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
                .help("Open on this row alone (repeatable): TIME,USER,ORIGIN,HOST,ARTIFACT,COMMAND, for a manual query. An empty field is not asked about; the origin is the process or its parent; the command is everything after the fifth comma")
                .action(ArgAction::Append),
        )
        .arg(
            Arg::new("ui_events_file")
                .long("ui-events-file")
                .value_name("FILE")
                .requires("ui")
                .help_heading("Window")
                .help("One --ui-event per line, or a CAAREA selection file from agentc00pr"),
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
                .help("Take the timelines given with --ui-timeline to agentc00pr and open its window on them, as \"agentc00pr\" in the window does, with no window of caarea: FOLDER is the folder of a case of agentc00pr (a timeline it does not have yet is added to it) or a folder that is not a case yet (the case is made there, see --agentc00pr-name). agentc00pr is the one AGENTC00PR_EXE names, a binary next to caarea, a sibling project build, or the one on the PATH. No evidence is read. A timeline that is not there is refused before agentc00pr is asked anything (E-ARG-07, exit code 2). Exit code 1, with the reason, when agentc00pr is not found or does not take a timeline (a case open in a window of agentc00pr is saved by that window: add the timeline from there, or close it)"),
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
            Arg::new("stage_limit")
                .long("stage-limit")
                .value_name("SIZE")
                .help("The most bytes one file may take on the staging disk when it is unpacked from an archive or copied out of a disk image: a number of bytes, or one with K, M, G or T (powers of 1024). Not given: 64G. A few kilobytes of archive, or the run list of a sparse file in an image, can claim any length; a file over the limit is not staged, is named with E-STAGE-01 and the run goes on with the rest. Raise it for an archive that holds a disk image larger than that (--stage-limit 300G). A value that is no size, or 0, is refused (E-ARG-06)"),
        )
        .arg(
            Arg::new("sparse_limit")
                .long("sparse-limit")
                .value_name("SIZE")
                .help("The longest hole read at the start of a sparse stream of a disk image before its data, which is how the NTFS change journal ($UsnJrnl:$J) is kept: the hole is as long as everything the journal ever held, the data its last megabytes. SIZE as in --stage-limit. Not given: 4T. A stream whose hole is longer is not staged and is named with E-STAGE-02. A value that is no size, or 0, is refused (E-ARG-06)"),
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
                .help("Worker threads for the parsers and the hunt, from 1 on; 1 runs serial. Not given: RAYON_NUM_THREADS when it is set, else decided from the machine (the cores but one, fewer while it is busy). 0 is refused (E-ARG-06): leave the option out to let caarea decide. The CSV is the same whatever the count"),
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

/// The options given on the command line that have nothing to act on in the way caarea
/// was asked to run: with `--state`, `--ui` or `--to-agentc00pr` no evidence is read by this
/// command, so an option of a run (`-o`, `--hunt`, `--carve`, `--threads`, ...) would be
/// dropped in silence. The first one found is refused by name.
pub fn out_of_place(matches: &clap::ArgMatches) -> Result<(), ArgError> {
    let given = |id: &str| matches.value_source(id) == Some(clap::parser::ValueSource::CommandLine);
    type Allowed = Box<dyn Fn(&str) -> bool>;
    let (with, why, allowed): (&str, &str, Allowed) = if given("to_agentc00pr") {
        ("--to-agentc00pr", "which only takes timelines written before (--ui-timeline) to a case of agentc00pr (--agentc00pr-name for a new one)", Box::new(|id| matches!(id, "to_agentc00pr" | "agentc00pr_name" | "ui_timeline")))
    } else if given("state") {
        let writes = given("state_output");
        ("--state", "which reads no evidence and only says what is kept of a timeline (--state-part, --state-output, and --overwrite with --state-output)", Box::new(move |id| matches!(id, "state" | "state_add" | "state_part" | "state_output") || (id == "overwrite" && writes)))
    } else if given("ui") {
        ("--ui", "which opens the window: it takes evidence (-d, -f) and the --ui-... options, and the options of a run are set in the window", Box::new(|id| id == "ui" || id.starts_with("ui_") || matches!(id, "directories" | "files")))
    } else {
        if given("ui_timeline") {
            return Err(refused(E_ARG_NO_EFFECT, "--ui-timeline names a timeline for the window (--ui) or for agentc00pr (--to-agentc00pr): give one of the two"));
        }
        // a run on evidence: the options of the other ways of running need the one they go with
        let cmd = build_cli();
        for arg in cmd.get_arguments() {
            let id = arg.get_id().as_str();
            let needs = if id.starts_with("state_") {
                "--state"
            } else if id.starts_with("ui_") {
                "--ui"
            } else if id == "agentc00pr_name" {
                "--to-agentc00pr"
            } else {
                continue;
            };
            if given(id) {
                return Err(refused(E_ARG_NO_EFFECT, format!("--{} has no effect without {}: it is an option of {}, and this command reads evidence into a timeline", arg.get_long().unwrap_or(id), needs, needs)));
            }
        }
        return Ok(());
    };
    let cmd = build_cli();
    for arg in cmd.get_arguments() {
        let id = arg.get_id().as_str();
        if given(id) && !allowed(id) {
            let name = arg.get_long().map(|l| format!("--{}", l)).unwrap_or_else(|| id.to_string());
            return Err(refused(E_ARG_NO_EFFECT, format!("{} has no effect with {}, {}. Leave it out, or run caarea on the evidence without {}", name, with, why, with)));
        }
    }
    Ok(())
}

/// Validate input parameters. Nothing is printed until every check has passed.
pub fn validate_input(
    directories: &Option<Vec<String>>,
    files: &Option<Vec<String>>,
    output: &str,
    modules: &str,
    silent: bool,
    overwrite: bool,
) -> Result<(), String> {
    if !VALID_MODULES.contains(&modules) {
        return Err(format!("[{}] Unknown module '{}'. Valid values: {}", E_ARG_SYNTAX, modules, VALID_MODULES.join(", ")));
    }

    if directories.as_ref().map(|d| d.is_empty()).unwrap_or(true) && files.as_ref().map(|f| f.is_empty()).unwrap_or(true) {
        return Err(format!("[{}] Provide at least one evidence source with -d/--directory or -f/--file.", E_ARG_PLACE));
    }

    // Convert output path to absolute
    let output_path = normalize_path(output);

    // Validate directories
    let mut reading = Vec::new();
    if let Some(dirs) = directories {
        for dir in dirs {
            let normalized = normalize_path(dir);
            if !Path::new(&normalized).is_dir() {
                return Err(format!("[{}] Directory '{}' does not exist.", E_ARG_PLACE, normalized));
            }
            reading.push(normalized);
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
                return Err(format!("[{}] File '{}' does not exist.", E_ARG_PLACE, normalized));
            }
        }
    }

    validate_csv_place("--output", &output_path).map_err(|e| e.0)?;

    // Check if output file already exists and handle `overwrite`
    if Path::new(&output_path).exists() && !overwrite {
        return Err(format!("[{}] Output file '{}' already exists. Use '--overwrite' to replace it.", E_ARG_EXISTS, output_path));
    }

    if !silent {
        for dir in reading {
            println!("📂 Processing directory: {}", dir);
        }
    }

    Ok(())
}

/// All CSV destinations must be usable before the timeline is replaced.
pub fn validate_csv_place(name: &str, path: &str) -> Result<(), ArgError> {
    let file = Path::new(path);
    let parent = file.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    if !parent.is_dir() {
        return Err(refused(E_ARG_PLACE, format!("{name} needs an existing output directory: '{}'", parent.display())));
    }
    if file.file_name().is_none() || file.is_dir() {
        return Err(refused(E_ARG_PLACE, format!("{name} needs a file name: '{path}'")));
    }
    Ok(())
}

/// Normalize paths (convert to absolute): the same text for every way of writing one place
/// (`./a.csv` and `a.csv`, `dir/../a.csv`, a link and what it points at). A file not made
/// yet is its folder made whole, with its name.
pub fn normalize_path(path: &str) -> String {
    whole_path(Path::new(path)).display().to_string()
}

fn whole_path(p: &Path) -> std::path::PathBuf {
    if let Ok(w) = std::fs::canonicalize(p) {
        return w;
    }
    let dir = p.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
    match (std::fs::canonicalize(dir), p.file_name()) {
        (Ok(d), Some(name)) => d.join(name),
        _ => env::current_dir().unwrap_or_default().join(p),
    }
}

/// Whether two paths name one file: one place written two ways, or two names of one file
/// (a hard link) when both are there.
pub fn same_file(a: &str, b: &str) -> bool {
    let (left, right) = (normalize_path(a), normalize_path(b));
    if left == right {
        return true;
    }
    // Neither destination may exist yet. Canonicalizing the directory alone
    // leaves different spellings of the last component on a case-insensitive disk.
    #[cfg(any(windows, target_os = "macos"))]
    if left.to_lowercase() == right.to_lowercase() {
        #[cfg(windows)]
        return true;
        #[cfg(target_os = "macos")]
        if let Some(dir) = Path::new(&left).parent() {
            use std::os::unix::ffi::OsStrExt;
            if let Ok(path) = std::ffi::CString::new(dir.as_os_str().as_bytes()) {
                // SAFETY: path owns the terminated string throughout this call.
                if unsafe { libc::pathconf(path.as_ptr(), libc::_PC_CASE_SENSITIVE) } == 0 {
                    return true;
                }
            }
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(x), Ok(y)) = (std::fs::metadata(a), std::fs::metadata(b)) {
            return x.dev() == y.dev() && x.ino() == y.ino();
        }
    }
    false
}

/// Why an output may not be written whatever `--overwrite` says: it is one of the evidence
/// files read (`-f`), or a file already inside an evidence folder (`-d`). `None` when it is
/// neither. A raw volume (`\\.\C:`) is not a file to compare.
pub fn output_is_evidence(name: &str, output: &str, directories: &Option<Vec<String>>, files: &Option<Vec<String>>) -> Option<String> {
    if let Some(f) = files.iter().flatten().filter(|f| !crate::ingest::live::is_live_volume(f)).find(|f| same_file(output, f)) {
        return Some(format!("[{}] {} '{}' is the evidence file '{}': it would be written over. Name another file for the output", E_ARG_EVIDENCE, name, output, f));
    }
    if Path::new(output).exists() {
        let here = whole_path(Path::new(output));
        if let Some(d) = directories.iter().flatten().find(|d| here.starts_with(whole_path(Path::new(d)))) {
            return Some(format!("[{}] {} '{}' is a file inside the evidence folder '{}' and may be evidence: it would be written over. Name a file outside it", E_ARG_EVIDENCE, name, output, d));
        }
    }
    None
}

#[cfg(test)]
mod output_place_tests {
    use super::*;

    fn scratch(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("caarea_place_{}_{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("sub")).unwrap();
        d
    }

    fn s(p: &std::path::Path) -> String {
        p.display().to_string()
    }

    #[test]
    fn new_destinations_follow_the_case_rules_of_the_output_directory() {
        let d = scratch("new_case");
        let lower = s(&d.join("audit.caarea"));
        let upper = s(&d.join("AUDIT.CAAREA"));
        assert_eq!(same_file(&lower, &upper), d.join("SUB").is_dir());
        assert!(!Path::new(&lower).exists());
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn one_place_written_two_ways_is_one_file_made_or_not() {
        let d = scratch("ways");
        let a = d.join("a.csv");
        for other in [d.join(".").join("a.csv"), d.join("sub").join("..").join("a.csv")] {
            assert!(same_file(&s(&a), &s(&other)), "not made yet: {}", other.display());
        }
        std::fs::write(&a, "x").unwrap();
        assert!(same_file(&s(&a), &s(&d.join(".").join("a.csv"))), "made");
        assert!(!same_file(&s(&a), &s(&d.join("b.csv"))));
    }

    #[cfg(unix)]
    #[test]
    fn a_link_and_a_hard_link_are_the_file_they_name() {
        let d = scratch("links");
        let ev = d.join("MFT");
        std::fs::write(&ev, "FILE0").unwrap();
        std::os::unix::fs::symlink(&ev, d.join("soft")).unwrap();
        std::fs::hard_link(&ev, d.join("hard")).unwrap();
        let files = Some(vec![s(&ev)]);
        for out in ["soft", "hard"] {
            let why = output_is_evidence("--output", &s(&d.join(out)), &None, &files);
            assert!(why.is_some_and(|w| w.starts_with("[E-ARG-09]")), "{out}");
        }
    }

    #[test]
    fn a_new_file_in_an_evidence_folder_is_no_evidence_one_there_is() {
        let d = scratch("folder");
        let dirs = Some(vec![s(&d)]);
        assert!(output_is_evidence("--output", &s(&d.join("new.csv")), &dirs, &None).is_none());
        std::fs::write(d.join("sub").join("Amcache.hve"), "regf").unwrap();
        assert!(output_is_evidence("--output", &s(&d.join("sub").join("Amcache.hve")), &dirs, &None).is_some_and(|w| w.contains("evidence folder")));
    }
}
