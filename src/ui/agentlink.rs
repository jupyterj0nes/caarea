//! Both ways with agentc00pr, the case workbench of the family. A row is named the same way
//! in both directions, as masstin and faramir name theirs:
//! `TIME,USER,ORIGIN,HOST,ARTIFACT,COMMAND`. For an execution the origin is the process
//! (or its parent): the columns a connection has its source in. An empty field is not asked
//! about; the command is everything after the fifth comma. All of it is command lines.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use super::data::Row;

/// The most rows handed to agentc00pr at once.
pub const MOST_ROWS: usize = 2000;

/// A row named from outside (`--ui-event`).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Named {
    /// The time as given, `YYYY-MM-DD HH:MM:SS[.fff]`: a whole second is that second, a
    /// fraction that instant.
    pub time: String,
    pub user: String,
    pub origin: String,
    pub host: String,
    pub artifact: String,
    pub command: String,
}

fn short_host(h: &str) -> String {
    h.split('.').next().unwrap_or(h).to_ascii_lowercase()
}

/// `2026-11-03T09:14:31.000000Z` and `2026-11-03 09:14:31.000` as one text to compare.
fn plain_time(t: &str) -> String {
    t.trim().trim_end_matches('Z').replace('T', " ")
}

/// The time of a row (`...T...`) is the plain time `named` (`... ...`), byte for byte but
/// for the T. Nothing is copied: this is asked of every row.
fn same_time(row: &str, named: &str) -> bool {
    row.len() == named.len() && row.bytes().zip(named.bytes()).all(|(a, b)| a == b || (a == b'T' && b == b' '))
}

impl Named {
    pub fn parse(text: &str) -> Option<Named> {
        let text = text.trim().trim_end_matches('\r');
        if text.is_empty() || text.starts_with('#') {
            return None;
        }
        let mut it = text.splitn(6, ',');
        let mut next = || it.next().unwrap_or("").trim().to_string();
        let n = Named { time: plain_time(&next()), user: next(), origin: next(), host: next(), artifact: next(), command: next() };
        (n != Named::default()).then_some(n)
    }

    pub fn matches(&self, r: &Row) -> bool {
        if !self.time.is_empty() {
            let row_time = r.ts.trim().trim_end_matches('Z');
            let whole_second = !self.time.contains('.');
            let same = if whole_second {
                row_time.len() >= self.time.len() && row_time.is_char_boundary(self.time.len()) && same_time(&row_time[..self.time.len()], &self.time)
            } else {
                // to the precision given: zeros at the end of a fraction do not count
                same_time(row_time.trim_end_matches('0').trim_end_matches('.'), self.time.trim_end_matches('0').trim_end_matches('.'))
            };
            if !same {
                return false;
            }
        }
        if !self.user.is_empty() && !(r.target_user.eq_ignore_ascii_case(&self.user) || r.user.eq_ignore_ascii_case(&self.user)) {
            return false;
        }
        // the origin is the process or what started it, by its whole path or by its file name
        if !self.origin.is_empty() {
            fn file(p: &str) -> &str {
                p.trim().trim_matches('"').rsplit(['\\', '/']).next().unwrap_or("")
            }
            let same = |cell: &str| cell.trim().eq_ignore_ascii_case(&self.origin) || file(cell).eq_ignore_ascii_case(&self.origin);
            if !(same(&r.process) || same(&r.parent)) {
                return false;
            }
        }
        if !self.host.is_empty() && short_host(&r.host) != short_host(&self.host) {
            return false;
        }
        if !self.artifact.is_empty() && !r.artifact.eq_ignore_ascii_case(&self.artifact) {
            return false;
        }
        self.command.is_empty() || r.cmd.trim() == self.command
    }
}

/// The rows named in a file, one a line; blank lines and lines that start with `#` are not rows.
pub fn named_in_file(path: &Path) -> Result<Vec<Named>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {}", path.display(), e))?;
    let mut named = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let plain = line.trim();
        // an empty line and a comment are no rows; any other line must name one
        if plain.is_empty() || plain.starts_with('#') {
            continue;
        }
        named.push(Named::parse(line).ok_or_else(|| format!("{}: line {} names no row ('{}'): TIME,USER,ORIGIN,HOST,ARTIFACT,COMMAND with at least one of them given", path.display(), n + 1, plain))?);
    }
    Ok(named)
}

/// A path as two ways of writing it compare: absolute, `/` between its parts, no case.
fn norm(path: &str) -> String {
    let p = Path::new(path);
    let whole = if p.is_absolute() { p.to_path_buf() } else { std::env::current_dir().map(|d| d.join(p)).unwrap_or_else(|_| p.to_path_buf()) };
    whole.to_string_lossy().replace('\\', "/").trim_end_matches('/').to_lowercase()
}

/// Whether the case of agentc00pr in this folder already has this timeline: it lies under
/// the folder of the case (what agentc00pr's own runs wrote, which `case.json` names by a
/// relative path), or the case names it among its evidence.
pub fn in_case(folder: &str, timeline: &Path) -> bool {
    let want = norm(&timeline.to_string_lossy());
    if want.starts_with(&format!("{}/", norm(folder))) {
        return true;
    }
    let Ok(text) = std::fs::read_to_string(Path::new(folder).join("case.json")) else { return false };
    let Ok(case) = serde_json::from_str::<serde_json::Value>(&text) else { return false };
    case.get("evidence").and_then(|e| e.as_array()).is_some_and(|evidence| {
        evidence.iter().any(|e| ["original_path", "hunted_copy"].iter().any(|key| e.get(*key).and_then(|p| p.as_str()).is_some_and(|p| !p.is_empty() && norm(p) == want)))
    })
}

/// A row as agentc00pr is told of it.
pub fn event_of_row(r: &Row) -> String {
    // a field with a comma would shift the ones after it, and `-` means nothing
    let clean = |s: &str| if s.contains(',') || s.contains('\n') || s.trim() == "-" { String::new() } else { s.trim().to_string() };
    // agentc00pr compares USER with the target user of its row and with nothing else: the
    // subject sent in its place would name a row agentc00pr does not find
    let user: &str = &r.target_user;
    let command = if r.cmd.contains('\n') || r.cmd.contains('\r') { String::new() } else { r.cmd.trim().to_string() };
    let time = if r.secs.is_finite() { plain_time(&r.ts) } else { String::new() };
    format!("{},{},{},{},{},{}", time, clean(user), clean(&r.process), clean(&r.host), clean(&r.artifact), command)
}

fn exe_name() -> &'static str {
    if cfg!(windows) {
        "agentc00pr.exe"
    } else {
        "agentc00pr"
    }
}

/// agentc00pr: where it said it is when it opened this window, then next to caarea, then on the PATH.
pub fn find_exe() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("AGENTC00PR_EXE").map(PathBuf::from).filter(|p| p.is_file()) {
        return Some(p);
    }
    if let Some(p) = std::env::current_exe().ok().and_then(|e| e.parent().map(|d| d.join(exe_name()))).filter(|p| p.is_file()) {
        return Some(p);
    }
    std::env::var_os("PATH").and_then(|paths| std::env::split_paths(&paths).map(|d| d.join(exe_name())).find(|p| p.is_file()))
}

/// The case of agentc00pr this window was opened from, when it was.
pub fn opened_from() -> Option<String> {
    std::env::var("AGENTC00PR_CASE").ok().filter(|c| Path::new(c).join("case.json").is_file())
}

fn hidden(exe: &Path) -> Command {
    let mut cmd = Command::new(exe);
    cmd.stdin(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    cmd
}

/// A line of `agentc00pr --cases`: `name   folder  ·  2 evidence, …`.
pub fn parse_case_line(line: &str) -> Option<(String, String)> {
    let line = line.split('·').next().unwrap_or(line).trim_end();
    let (name, folder) = line.split_once("  ")?;
    let (name, folder) = (name.trim(), folder.trim());
    (!name.is_empty() && !folder.is_empty()).then(|| (name.to_string(), folder.to_string()))
}

/// The cases agentc00pr has: name and folder.
pub fn cases(exe: &Path) -> Vec<(String, String)> {
    match hidden(exe).arg("--cases").output() {
        Ok(out) => String::from_utf8_lossy(&out.stdout).lines().filter_map(parse_case_line).collect(),
        Err(_) => Vec::new(),
    }
}

/// The arguments that take timelines into a case of agentc00pr.
pub fn add_args(folder: &str, new_name: Option<&str>, timelines: &[PathBuf]) -> Vec<String> {
    let mut a = vec!["--case".to_string(), folder.to_string()];
    if let Some(n) = new_name {
        a.push("--new-case".to_string());
        a.push(n.to_string());
    }
    for t in timelines {
        a.push("--add".to_string());
        a.push(t.to_string_lossy().to_string());
    }
    a.push("--scan".to_string());
    a
}

/// Takes the timelines into the case; an error carries what agentc00pr said.
pub fn add(exe: &Path, folder: &str, new_name: Option<&str>, timelines: &[PathBuf]) -> Result<(), String> {
    let out = hidden(exe).args(add_args(folder, new_name, timelines)).output().map_err(|e| format!("agentc00pr could not be started: {e}"))?;
    let said = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    if said.contains("being processed by the window") {
        return Err("that case is open in a window of agentc00pr, which is the one that saves it: add the timeline from there, or close it and try again".to_string());
    }
    if !out.status.success() {
        return Err(said.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("agentc00pr refused the timeline").trim().to_string());
    }
    Ok(())
}

/// `--to-agentc00pr`: takes timelines to a case of agentc00pr and opens its window on it,
/// with no window of caarea. `folder` is a case of agentc00pr or a folder where one is made
/// (named `name`, or as the folder). What was done comes back in words.
pub fn take(folder: &str, name: Option<&str>, timelines: &[PathBuf]) -> Result<String, String> {
    let exe = find_exe().ok_or("❌ Error: agentc00pr was not found next to caarea nor on the PATH (AGENTC00PR_EXE names it otherwise)")?;
    let mut whole = Vec::new();
    for t in timelines {
        if !t.is_file() {
            return Err(format!("❌ Error: {}: no such timeline", t.display()));
        }
        whole.push(std::fs::canonicalize(t).unwrap_or_else(|_| t.clone()));
    }
    let folder_path = Path::new(folder);
    let folder_abs = if folder_path.is_absolute() { folder_path.to_path_buf() } else { std::env::current_dir().map(|d| d.join(folder_path)).unwrap_or_else(|_| folder_path.to_path_buf()) };
    let folder = folder_abs.to_string_lossy().to_string();
    let is_case = folder_abs.join("case.json").is_file();
    let new_name = if is_case {
        None
    } else {
        let given = name.map(str::trim).filter(|n| !n.is_empty()).map(str::to_string);
        Some(given.or_else(|| folder_abs.file_name().map(|n| n.to_string_lossy().to_string())).ok_or_else(|| format!("❌ Error: {folder}: a new case needs a name (--agentc00pr-name)"))?)
    };
    let missing: Vec<PathBuf> = whole.iter().filter(|t| !in_case(&folder, t)).cloned().collect();
    if !missing.is_empty() || new_name.is_some() {
        add(&exe, &folder, new_name.as_deref(), &missing).map_err(|e| format!("❌ Error: agentc00pr did not take it: {e}"))?;
    }
    open(&exe, &folder, &[]).map_err(|e| format!("❌ Error: {e}"))?;
    Ok(match (&new_name, missing.len()) {
        (Some(n), added) => format!("agentc00pr: case \"{n}\" made in {folder} with {added} timeline(s); its window opens on it"),
        (None, 0) => format!("agentc00pr: the case in {folder} already has the timeline(s); its window opens on it"),
        (None, added) => format!("agentc00pr: {added} timeline(s) added to the case in {folder}; its window opens on it"),
    })
}

/// The start of the name of a file of rows written for agentc00pr.
const EVENTS_FILE: &str = "caarea-events-";

/// Opens agentc00pr's window on the case, on these rows alone when any are given. The rows
/// go in a file in the temporary folder, which agentc00pr reads as it starts: its path comes
/// back, for the window to remove it once it has been read (`remove_events`).
pub fn open(exe: &Path, folder: &str, events: &[String]) -> Result<Option<PathBuf>, String> {
    let mut cmd = hidden(exe);
    cmd.args(["--case", folder, "--panel", "investigate", "--load-all"]);
    let mut file = None;
    if !events.is_empty() {
        let f = std::env::temp_dir().join(format!("{}{}-{}.txt", EVENTS_FILE, std::process::id(), chrono::Utc::now().timestamp_millis()));
        std::fs::write(&f, events.join("\n")).map_err(|e| format!("{}: {}", f.display(), e))?;
        cmd.arg("--events-file").arg(&f);
        file = Some(f);
    }
    match cmd.stdout(Stdio::null()).stderr(Stdio::null()).spawn() {
        Ok(_) => Ok(file),
        Err(e) => {
            // nobody will read it
            if let Some(f) = file {
                let _ = std::fs::remove_file(f);
            }
            Err(format!("agentc00pr could not be started: {e}"))
        }
    }
}

/// How long a file of rows is left for agentc00pr to read as it starts.
pub const EVENTS_KEPT: std::time::Duration = std::time::Duration::from_secs(120);

/// Removes the files of rows in `dir` that were written longer ago than `kept`: they hold
/// command lines, and agentc00pr read them when it started. Says how many were removed.
/// Files of any window: one that was ended before it could clean leaves its own behind.
pub fn remove_events(dir: &Path, kept: std::time::Duration) -> usize {
    let mut removed = 0;
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if !name.starts_with(EVENTS_FILE) || !name.ends_with(".txt") {
            continue;
        }
        let age = e.metadata().and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok());
        if age.is_some_and(|a| a >= kept) && std::fs::remove_file(e.path()).is_ok() {
            removed += 1;
        }
    }
    removed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row() -> Row {
        Row {
            ts: "2026-11-03T09:14:31.250000Z".into(),
            secs: 1.0,
            host: "WS-FIN-07.contoso.local".into(),
            artifact: "evtx:4688".into(),
            target_user: "".into(),
            user: "CONTOSO\\m.ortega".into(),
            process: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe".into(),
            parent: "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE".into(),
            cmd: "powershell -nop -w hidden -file C:\\Users\\Public\\stage.ps1, then".into(),
            ..Default::default()
        }
    }

    #[test]
    fn a_timeline_under_the_case_or_named_by_it_is_already_in_it() {
        let d = std::env::temp_dir().join(format!("caarea_incase_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("case/processed")).unwrap();
        let folder = d.join("case").to_string_lossy().to_string();
        let elsewhere = d.join("Elsewhere").join("t.csv");
        std::fs::write(d.join("case/case.json"), serde_json::json!({"evidence": [{"original_path": elsewhere.to_string_lossy().to_uppercase()}], "runs": [{"output": "processed/ws/caarea.csv"}]}).to_string()).unwrap();
        // what agentc00pr wrote itself is named by a relative path: it is in the case by where it lies
        assert!(in_case(&folder, &d.join("case/processed/ws/caarea.csv")));
        assert!(in_case(&folder, &elsewhere), "named among the evidence, whatever the case of its letters");
        assert!(!in_case(&folder, &d.join("other.csv")));
        assert!(!in_case(&d.join("nothing").to_string_lossy(), &d.join("other.csv")));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_row_told_to_agentc00pr_names_itself_back() {
        let r = row();
        let line = event_of_row(&r);
        assert_eq!(line, "2026-11-03 09:14:31.250000,,C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe,WS-FIN-07.contoso.local,evtx:4688,powershell -nop -w hidden -file C:\\Users\\Public\\stage.ps1, then");
        let n = Named::parse(&line).unwrap();
        assert_eq!(n.command, "powershell -nop -w hidden -file C:\\Users\\Public\\stage.ps1, then", "the command keeps its commas");
        assert!(n.matches(&r));
        let mut other = row();
        other.cmd = "powershell".into();
        assert!(!n.matches(&other));
    }

    #[test]
    fn an_empty_field_is_not_asked_about_and_time_is_as_precise_as_given() {
        let r = row();
        assert!(Named::parse("2026-11-03 09:14:31,,,WS-FIN-07").unwrap().matches(&r), "a whole second, the short host");
        assert!(Named::parse("2026-11-03 09:14:31.25,,,ws-fin-07.contoso.local").unwrap().matches(&r));
        assert!(!Named::parse("2026-11-03 09:14:31.5,,,").unwrap().matches(&r));
        assert!(!Named::parse("2026-11-03 09:14:32,,,").unwrap().matches(&r));
        assert!(Named::parse(",m.ortega,,").is_some_and(|n| !n.matches(&r)), "the account is its whole name");
        assert!(Named::parse(",,C:\\Program Files\\Microsoft Office\\root\\Office16\\winword.exe,,EVTX:4688").unwrap().matches(&r), "the origin is the process or its parent");
        assert!(Named::parse("").is_none() && Named::parse("# a comment").is_none() && Named::parse(",,,").is_none());
    }

    #[test]
    fn the_cases_of_agentc00pr_and_the_command_that_adds_to_one() {
        assert_eq!(parse_case_line("acme   D:\\cases\\acme  ·  2 evidence, 1 timeline"), Some(("acme".into(), "D:\\cases\\acme".into())));
        assert_eq!(parse_case_line("no folder"), None);
        let a = add_args("D:\\cases\\acme", Some("acme"), &[PathBuf::from("a.csv"), PathBuf::from("b.csv")]);
        assert_eq!(a.join(" "), "--case D:\\cases\\acme --new-case acme --add a.csv --add b.csv --scan");
    }

    #[test]
    fn the_rows_written_for_agentc00pr_are_removed_once_read() {
        let dir = std::env::temp_dir().join(format!("caarea_events_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ours = dir.join(format!("{}123-456.txt", EVENTS_FILE));
        let other = dir.join("somebody-else.txt");
        std::fs::write(&ours, "2026-11-03 09:14:31,,cmd.exe,WS,,cmd /c whoami").unwrap();
        std::fs::write(&other, "x").unwrap();
        // just written: agentc00pr may not have read it yet
        assert_eq!(remove_events(&dir, std::time::Duration::from_secs(120)), 0);
        assert!(ours.is_file());
        // past its time: gone, and nothing else with it
        assert_eq!(remove_events(&dir, std::time::Duration::ZERO), 1);
        assert!(!ours.exists() && other.is_file());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
