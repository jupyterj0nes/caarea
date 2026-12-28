//! One file next to a timeline (`caarea::state`), from the command line: what a run leaves
//! there, that no other file is looked at, and `--state` to read it back.

use std::path::{Path, PathBuf};
use std::process::Command;

fn folder(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("caarea_statecli_{}_{}", tag, std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("ev")).unwrap();
    d
}

fn names(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().to_string()).filter(|n| n != "ev").collect();
    v.sort();
    v
}

/// An audit log with three programs run: a shell, what it started, and what that started.
fn evidence(dir: &Path, seconds: u64) {
    let line = |at: u64, id: u32, ppid: u32, pid: u32, exe: &str| {
        format!(
            "type=SYSCALL msg=audit({}.100:{}): arch=c000003e syscall=59 success=yes exit=0 a0=1 a1=0 a2=0 a3=a items=2 ppid={} pid={} auid=1000 uid=1000 gid=1000 euid=1000 suid=1000 fsuid=1000 egid=1000 sgid=1000 fsgid=1000 tty=pts0 ses=3 comm=\"{}\" exe=\"{}\" key=\"exec\"\ntype=EXECVE msg=audit({}.100:{}): argc=1 a0=\"{}\"\n",
            at,
            id,
            ppid,
            pid,
            exe.rsplit('/').next().unwrap(),
            exe,
            at,
            id,
            exe
        )
    };
    let log = format!("{}{}{}", line(seconds, 1, 1, 100, "/bin/bash"), line(seconds + 5, 2, 100, 200, "/usr/bin/curl"), line(seconds + 9, 3, 200, 300, "/bin/sh"));
    std::fs::write(dir.join("ev").join("audit.log"), log).unwrap();
}

fn caarea(args: &[&str]) -> (bool, String, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_caarea")).args(args).output().unwrap();
    (o.status.success(), String::from_utf8_lossy(&o.stdout).to_string(), String::from_utf8_lossy(&o.stderr).to_string())
}

fn json(path: &Path) -> serde_json::Value {
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// `WS01.csv` and `WS01.caarea.csv` in one folder each keep their own file: `WS01.csv` has
/// `WS01.caarea`, the other the doubled name, whichever of the two was written first.
#[test]
fn two_timelines_that_would_share_a_name_keep_a_file_each() {
    for dotted_first in [false, true] {
        let d = folder(if dotted_first { "shared_dotted_first" } else { "shared_plain_first" });
        evidence(&d, 1_790_000_000);
        let ev = d.join("ev");
        let (plain, dotted) = (d.join("WS01.csv"), d.join("WS01.caarea.csv"));
        let run = |out: &Path, hunt: bool| {
            let mut args = vec!["-d", ev.to_str().unwrap(), "-o", out.to_str().unwrap(), "--process-tree", "-m", "linux", "--silent"];
            if hunt {
                args.push("--hunt");
            }
            let (ok, said, err) = caarea(&args);
            assert!(ok, "{said}\n{err}");
        };
        // the dotted timeline also keeps the findings, so the two files are told apart
        if dotted_first {
            run(&dotted, true);
            assert_eq!(names(&d), ["WS01.caarea", "WS01.caarea.csv"], "alone, it has the name");
            assert_eq!(json(&d.join("WS01.caarea"))["timeline"], "WS01.caarea.csv");
            let before = json(&d.join("WS01.caarea"));
            // a reading on behalf of WS01.csv moves nothing
            std::fs::copy(&dotted, &plain).unwrap();
            let (ok, said, _) = caarea(&["--state", plain.to_str().unwrap()]);
            assert!(!ok && said.contains("E-STATE-07"), "{said}");
            assert_eq!(names(&d), ["WS01.caarea", "WS01.caarea.csv", "WS01.csv"]);
            run_overwrite(&ev, &plain);
            assert_eq!(json(&d.join("WS01.caarea.caarea")), before, "the object moved whole");
        } else {
            run(&plain, false);
            run(&dotted, true);
        }
        assert_eq!(names(&d), ["WS01.caarea", "WS01.caarea.caarea", "WS01.caarea.csv", "WS01.csv"]);
        let (own, doubled) = (json(&d.join("WS01.caarea")), json(&d.join("WS01.caarea.caarea")));
        assert_eq!((own["timeline"].clone(), doubled["timeline"].clone()), (serde_json::json!("WS01.csv"), serde_json::json!("WS01.caarea.csv")));
        assert!(own.get("procs").is_some() && own.get("hunt").is_none(), "{own}");
        assert!(doubled.get("procs").is_some() && doubled.get("hunt").is_some(), "{doubled}");
        // --state says which file each is in, and the parts come out of the right one
        let (ok, said, _) = caarea(&["--state", plain.to_str().unwrap()]);
        assert!(ok && said.contains("Kept in:") && !said.contains("WS01.caarea.caarea") && !said.contains("E-STATE-07"), "{said}");
        let (ok, said, _) = caarea(&["--state", dotted.to_str().unwrap()]);
        assert!(ok && said.contains("WS01.caarea.caarea") && said.contains("doubled name"), "{said}");
        let (ok, _, _) = caarea(&["--state", plain.to_str().unwrap(), "--state-part", "hunt"]);
        assert!(!ok, "WS01.csv keeps no findings: the ones of the other timeline are not its own");
        let (ok, findings, _) = caarea(&["--state", dotted.to_str().unwrap(), "--state-part", "hunt"]);
        assert!(ok && !findings.is_empty(), "{findings}");
        let _ = std::fs::remove_dir_all(&d);
    }
}

fn run_overwrite(ev: &Path, out: &Path) {
    let (ok, said, err) = caarea(&["-d", ev.to_str().unwrap(), "-o", out.to_str().unwrap(), "--process-tree", "-m", "linux", "--silent", "--overwrite"]);
    assert!(ok, "{said}\n{err}");
}

#[test]
fn a_run_leaves_the_timeline_and_one_file_and_the_parts_come_out_on_request() {
    let d = folder("run");
    evidence(&d, 1_762_160_400);
    let (out, ev) = (d.join("WS01.csv"), d.join("ev"));
    let (ok, said, err) = caarea(&["-d", ev.to_str().unwrap(), "-o", out.to_str().unwrap(), "--process-tree", "--hunt", "-m", "linux"]);
    assert!(ok, "{said}{err}");
    assert_eq!(names(&d), ["WS01.caarea", "WS01.csv"], "no .procs.csv, no .hunt.csv");
    assert!(said.contains("processes kept in") && said.contains("WS01.caarea"), "{said}");
    let kept = json(&d.join("WS01.caarea"));
    assert_eq!(kept["timeline"], "WS01.csv");
    assert_eq!(kept["procs"]["count"], 3);
    assert_eq!(kept["procs"]["of"]["rows"], 3);
    assert_eq!(kept["procs"]["packing"], "csv.deflate.base64");
    assert!(kept["hunt"]["count"].is_u64());
    assert!(kept.get("caarea_case").is_none(), "a run makes no case");

    // where it is kept and what it holds
    let (ok, said, _) = caarea(&["--state", out.to_str().unwrap()]);
    assert!(ok);
    assert!(said.contains("Kept in:") && said.contains("WS01.caarea"), "{said}");
    assert!(said.contains("3 process(es) of --process-tree") && said.contains("of the timeline as it is now"), "{said}");
    assert!(said.contains("finding(s) of --hunt"), "{said}");

    // the process table as the CSV it is: to the standard output, and to a file
    let (ok, table, _) = caarea(&["--state", out.to_str().unwrap(), "--state-part", "procs"]);
    assert!(ok);
    let lines: Vec<&str> = table.lines().collect();
    assert_eq!(lines[0], "row,parent_row,parent_state,ppid,exit,session");
    assert_eq!(lines.len(), 4);
    assert!(lines[2].starts_with("1,0,found,100,") && lines[3].starts_with("2,1,found,200,"), "{table}");
    let named = d.join("procs.csv");
    let (ok, _, _) = caarea(&["--state", out.to_str().unwrap(), "--state-part", "procs", "--state-output", named.to_str().unwrap()]);
    assert!(ok);
    assert_eq!(std::fs::read_to_string(&named).unwrap(), table);
    // not written over without --overwrite
    let (ok, _, err) = caarea(&["--state", out.to_str().unwrap(), "--state-part", "hunt", "--state-output", named.to_str().unwrap()]);
    assert!(!ok && err.contains("E-STATE-05") && err.contains("--overwrite"), "{err}");
    assert_eq!(std::fs::read_to_string(&named).unwrap(), table);
    let (ok, _, _) = caarea(&["--state", out.to_str().unwrap(), "--state-part", "hunt", "--state-output", named.to_str().unwrap(), "--overwrite"]);
    assert!(ok);
    assert!(std::fs::read_to_string(&named).unwrap().starts_with("rank,significant,p_value,q_value,score,level"));
    // a part it does not have, and the whole of it
    let (ok, _, err) = caarea(&["--state", out.to_str().unwrap(), "--state-part", "views"]);
    assert!(!ok && err.contains("E-STATE-05") && err.contains("procs"), "{err}");
    let (ok, all, _) = caarea(&["--state", out.to_str().unwrap(), "--state-part", "all"]);
    assert!(ok && serde_json::from_str::<serde_json::Value>(&all).unwrap()["procs"]["count"] == 3);
    std::fs::remove_file(&named).unwrap();

    // the files named are written too, and the one file still holds both
    let (procs, hunt) = (d.join("p.csv"), d.join("h.csv"));
    let (ok, said, err) = caarea(&["-d", ev.to_str().unwrap(), "-o", out.to_str().unwrap(), "--overwrite", "--hunt", "--hunt-output", hunt.to_str().unwrap(), "--process-tree-output", procs.to_str().unwrap(), "-m", "linux"]);
    assert!(ok, "{said}{err}");
    assert_eq!(std::fs::read_to_string(&procs).unwrap(), table, "--process-tree-output alone asks for the table");
    assert!(std::fs::read_to_string(&hunt).unwrap().starts_with("rank,significant"));
    assert_eq!(names(&d), ["WS01.caarea", "WS01.csv", "h.csv", "p.csv"]);
    assert_eq!(json(&d.join("WS01.caarea"))["procs"]["count"], 3);

    // a run with neither takes the tables of the run before out: they are of a timeline it wrote over
    let (ok, _, _) = caarea(&["-d", ev.to_str().unwrap(), "-o", out.to_str().unwrap(), "--overwrite", "--silent", "-m", "linux"]);
    assert!(ok);
    let kept = json(&d.join("WS01.caarea"));
    assert!(kept.get("procs").is_none() && kept.get("hunt").is_none(), "{kept}");
    // and a run with neither on a timeline with nothing kept makes no file
    let other = d.join("plain.csv");
    let (ok, _, _) = caarea(&["-d", ev.to_str().unwrap(), "-o", other.to_str().unwrap(), "--silent", "-m", "linux"]);
    assert!(ok);
    assert!(!d.join("plain.caarea").exists());
    let (ok, said, _) = caarea(&["--state", other.to_str().unwrap()]);
    assert!(ok && said.contains("Nothing is kept yet"), "{said}");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn inside_a_case_of_agentc00pr_a_run_writes_the_one_file_of_the_case_and_nothing_next_to_the_timeline() {
    let d = folder("agent");
    evidence(&d, 1_762_160_400);
    std::fs::write(d.join("case.json"), r#"{"name": "acme"}"#).unwrap();
    std::fs::write(d.join("case.agentc00pr"), r#"{"agentc00pr_file": 2, "timelines": {"processed/WS01/masstin/logons.csv": {"masstin": {"views": [1]}}}}"#).unwrap();
    let host = d.join("processed").join("WS01").join("caarea");
    std::fs::create_dir_all(&host).unwrap();
    let (out, ev) = (host.join("WS01.caarea.csv"), d.join("ev"));
    let (ok, said, err) = caarea(&["-d", ev.to_str().unwrap(), "-o", out.to_str().unwrap(), "--process-tree", "--hunt", "-m", "linux", "--silent"]);
    assert!(ok, "{said}{err}");
    assert_eq!(names(&host), ["WS01.caarea.csv"], "next to the timeline: exactly the CSV");
    let v = json(&d.join("case.agentc00pr"));
    let ours = &v["timelines"]["processed/WS01/caarea/WS01.caarea.csv"]["caarea"];
    // the two tables of the run are in the cache of the case; nothing of this timeline is
    // remembered yet, so the file of the case has no entry for it
    assert!(ours.is_null(), "{v}");
    let cached = json(&d.join("cache").join("caarea").join("processed").join("WS01").join("caarea").join("WS01.caarea.csv.json"));
    assert_eq!(cached["procs"]["count"], 3);
    assert!(cached["hunt"]["count"].as_u64().is_some());
    assert_eq!(cached["timeline"], "processed/WS01/caarea/WS01.caarea.csv");
    assert_eq!(v["timelines"]["processed/WS01/masstin/logons.csv"], serde_json::json!({"masstin": {"views": [1]}}));
    assert_eq!(std::fs::read_to_string(d.join("case.json")).unwrap(), r#"{"name": "acme"}"#);
    // --state says which of the two places, and why; the parts come out of it the same
    let (ok, said, _) = caarea(&["--state", out.to_str().unwrap()]);
    assert!(ok && said.contains("case.agentc00pr") && said.contains("inside the agentc00pr case") && said.contains("processed/WS01/caarea/WS01.caarea.csv") && said.contains("Tables: ") && said.contains("cache"), "{said}");
    let (ok, table, _) = caarea(&["--state", out.to_str().unwrap(), "--state-part", "procs"]);
    assert!(ok && table.starts_with("row,parent_row,parent_state,ppid,exit,session"), "{table}");
    // the same run outside a case: caarea's own file, the name not doubled, and no case file
    let plain = folder("agent_outside");
    let out = plain.join("WS01.caarea.csv");
    let (ok, _, _) = caarea(&["-d", ev.to_str().unwrap(), "-o", out.to_str().unwrap(), "--process-tree", "-m", "linux", "--silent"]);
    assert!(ok);
    assert_eq!(names(&plain), ["WS01.caarea", "WS01.caarea.csv"]);
    let (ok, said, _) = caarea(&["--state", out.to_str().unwrap()]);
    assert!(ok && said.contains("in no agentc00pr case"), "{said}");
    for dir in [d, plain] {
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// A run keeps its tables in the one file and looks at no other: a `NAME.procs.csv` or a
/// `NAME.hunt.csv` next to the timeline is not read, not removed and not spoken of. A one
/// file that does not read stops the keeping, and says so.
#[test]
fn a_run_looks_at_no_other_file_next_to_the_timeline_and_a_broken_file_stops_it() {
    let d = folder("before");
    evidence(&d, 1_762_160_400);
    let (out, ev) = (d.join("t.csv"), d.join("ev"));
    let table = "row,parent_row,parent_state,ppid,exit\n0,,unknown,0,\n";
    std::fs::write(d.join("t.procs.csv"), table).unwrap();
    std::fs::write(d.join("t.hunt.csv"), "rank\n").unwrap();
    let (ok, said, err) = caarea(&["-d", ev.to_str().unwrap(), "-o", out.to_str().unwrap(), "--process-tree", "--hunt", "-m", "linux"]);
    assert!(ok, "{said}{err}");
    assert!(!said.contains("t.procs.csv") && !said.contains("t.hunt.csv") && !said.contains("older caarea"), "{said}");
    assert_eq!(names(&d), ["t.caarea", "t.csv", "t.hunt.csv", "t.procs.csv"]);
    assert_eq!((std::fs::read_to_string(d.join("t.procs.csv")).unwrap().as_str(), std::fs::read_to_string(d.join("t.hunt.csv")).unwrap().as_str()), (table, "rank\n"));
    assert_eq!(json(&d.join("t.caarea"))["procs"]["count"], 3, "the table of this run, not the one line of the other file");
    // the one file does not read: the timeline is written, the table is not kept, and it says why
    std::fs::write(d.join("t.caarea"), "{ broken").unwrap();
    let (ok, _, err) = caarea(&["-d", ev.to_str().unwrap(), "-o", out.to_str().unwrap(), "--process-tree", "--overwrite", "-m", "linux", "--silent"]);
    assert!(!ok && err.contains("E-STATE-01") && err.contains("the timeline is written"), "{err}");
    assert_eq!(std::fs::read_to_string(d.join("t.caarea")).unwrap(), "{ broken");
    let (ok, said, err) = caarea(&["--state", out.to_str().unwrap()]);
    assert!(!ok && said.contains("E-STATE-01") && err.contains("E-STATE-01"), "{said}{err}");
    let _ = std::fs::remove_dir_all(&d);
}

/// Several processes write the one file of a case at the same time, hundreds of writings
/// each, two tools and two timelines: every writing is there at the end. A writing is one
/// run of the whole routine (lock, read, change, write beside, rename), and each adds one to
/// a number: a writing lost would leave the sum short.
#[test]
fn several_processes_writing_the_file_of_a_case_at_once_lose_no_writing() {
    const PROCESSES: u64 = 6;
    const TIMES: u64 = 300;
    let d = folder("lossless");
    std::fs::write(d.join("case.json"), "{}").unwrap();
    let host = d.join("processed").join("WS01").join("caarea");
    std::fs::create_dir_all(&host).unwrap();
    let timelines = [host.join("WS01.csv"), host.join("SRV01.csv")];
    // something of somebody else's in the file, to be found as it was
    std::fs::write(d.join("case.agentc00pr"), r#"{"agentc00pr_file": 2, "unknown": {"deep": [1, {"x": 2}]}, "timelines": {"other.csv": {"faramir": {"k": [1]}}}}"#).unwrap();
    let exe = env!("CARGO_BIN_EXE_caarea");
    let children: Vec<std::process::Child> = (0..PROCESSES)
        .map(|i| {
            // three processes a timeline; two of the three as caarea, one as another tool,
            // all of them on the same number of their tool
            let tool = if i % 3 == 2 { "masstin" } else { "caarea" };
            let timeline = &timelines[(i % 2) as usize];
            std::process::Command::new(exe).args(["--state", timeline.to_str().unwrap(), "--state-add", &format!("{}:n:{}", tool, TIMES)]).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).spawn().unwrap()
        })
        .collect();
    for child in children {
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        assert!(String::from_utf8_lossy(&out.stdout).starts_with(&format!("{} writings made", TIMES)));
    }
    let v = json(&d.join("case.agentc00pr"));
    let mut sum = 0;
    for (slot, timeline) in [("processed/WS01/caarea/WS01.csv", 0u64), ("processed/WS01/caarea/SRV01.csv", 1)] {
        for tool in ["caarea", "masstin"] {
            let writers = (0..PROCESSES).filter(|i| i % 2 == timeline && (i % 3 == 2) == (tool == "masstin")).count() as u64;
            assert_eq!(v["timelines"][slot][tool]["n"].as_u64().unwrap_or(0), writers * TIMES, "{slot} {tool}: {v}");
            sum += writers * TIMES;
        }
    }
    assert_eq!(sum, PROCESSES * TIMES, "every process counted");
    assert_eq!(v["rev"], PROCESSES * TIMES, "and the file counted every writing");
    assert_eq!(v["unknown"], serde_json::json!({"deep": [1, {"x": 2}]}));
    assert_eq!(v["timelines"]["other.csv"], serde_json::json!({"faramir": {"k": [1]}}));
    assert_eq!(names(&d), ["case.agentc00pr", "case.json", "processed"], "no lock file and no temporary file is left");
    assert_eq!(names(&host), Vec::<String>::new(), "and nothing next to the timelines");

    // outside a case the same routine writes caarea's own file: four processes, one number
    let plain = folder("lossless_own");
    let timeline = plain.join("WS01.csv");
    let children: Vec<std::process::Child> = (0..4).map(|_| std::process::Command::new(exe).args(["--state", timeline.to_str().unwrap(), "--state-add", &format!("caarea:n:{}", TIMES)]).stdout(std::process::Stdio::null()).spawn().unwrap()).collect();
    for mut child in children {
        assert!(child.wait().unwrap().success());
    }
    assert_eq!(json(&plain.join("WS01.caarea"))["n"], 4 * TIMES);
    assert_eq!(names(&plain), ["WS01.caarea"]);
    for dir in [d, plain] {
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// The command with its exit code.
fn run(args: &[&str]) -> (i32, String, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_caarea")).args(args).output().unwrap();
    (o.status.code().unwrap_or(-1), String::from_utf8_lossy(&o.stdout).to_string(), String::from_utf8_lossy(&o.stderr).to_string())
}

/// An audit log with four programs run, two of them from scratch folders: the hunt has findings.
fn evidence_hunted(dir: &Path, seconds: u64) {
    evidence(dir, seconds);
    let log = std::fs::read_to_string(dir.join("ev").join("audit.log")).unwrap().replace("/usr/bin/curl", "/tmp/.hidden/payload").replace("/bin/sh", "/dev/shm/x").replace("\"curl\"", "\"payload\"").replace("\"sh\"", "\"x\"");
    std::fs::write(dir.join("ev").join("audit.log"), log).unwrap();
}

/// A run with both tables in `<d>/<name>`: the timeline `WS01.csv` and its one file
/// `WS01.caarea`, and each table written out as a CSV next to them (`WS01.procs.csv`,
/// `WS01.hunt.csv`) with `--state-part`.
fn results(d: &Path, name: &str, seconds: u64) -> PathBuf {
    let r = d.join(name);
    std::fs::create_dir_all(&r).unwrap();
    evidence_hunted(d, seconds);
    let csv = r.join("WS01.csv");
    let (ok, said, err) = caarea(&["-d", d.join("ev").to_str().unwrap(), "-o", csv.to_str().unwrap(), "--process-tree", "--hunt", "-m", "linux", "--silent"]);
    assert!(ok, "{said}{err}");
    for part in ["procs", "hunt"] {
        let (ok, _, err) = caarea(&["--state", csv.to_str().unwrap(), "--state-part", part, "--state-output", r.join(format!("WS01.{part}.csv")).to_str().unwrap()]);
        assert!(ok, "{err}");
    }
    assert!(json(&r.join("WS01.caarea"))["hunt"]["count"].as_u64().unwrap() >= 2, "the hunt has findings");
    r
}

/// The timeline of `r` copied into a case of agentc00pr under another name, as an import does.
fn copy_into_a_case(d: &Path, r: &Path) -> (PathBuf, PathBuf) {
    let case = d.join("case");
    let host = case.join("processed").join("WS01").join("caarea");
    std::fs::create_dir_all(&host).unwrap();
    std::fs::write(case.join("case.json"), r#"{"name": "one"}"#).unwrap();
    let copy = host.join("WS01.caarea.csv");
    std::fs::copy(r.join("WS01.csv"), &copy).unwrap();
    (case, copy)
}

/// The timeline of `r` copied to a folder that is no case, under another name.
fn copy_outside(d: &Path, r: &Path) -> PathBuf {
    let to = d.join("copy");
    std::fs::create_dir_all(&to).unwrap();
    let copy = to.join("SRV01.csv");
    std::fs::copy(r.join("WS01.csv"), &copy).unwrap();
    copy
}

/// Every file of a folder with its bytes.
fn bytes_of(dir: &Path) -> std::collections::BTreeMap<String, Vec<u8>> {
    std::fs::read_dir(dir).unwrap().map(|e| e.unwrap()).filter(|e| e.path().is_file()).map(|e| (e.file_name().to_string_lossy().to_string(), std::fs::read(e.path()).unwrap())).collect()
}

#[test]
fn writing_a_timeline_preserves_a_file_already_beside_it() {
    let d = folder("writing");
    evidence(&d, 1_790_000_000);
    let saved = d.join("a.csv.writing");
    std::fs::write(&saved, "an earlier run waiting to be recovered").unwrap();
    let (ok, _, err) = caarea(&["-d", d.join("ev").to_str().unwrap(), "-o", d.join("a.csv").to_str().unwrap(), "--silent"]);
    assert!(ok, "{err}");
    assert_eq!(names(&d), ["a.csv", "a.csv.writing"]);
    assert_eq!(std::fs::read_to_string(saved).unwrap(), "an earlier run waiting to be recovered");
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn a_state_export_cannot_replace_the_timeline_or_its_state() {
    let d = folder("export_in_place");
    let r = results(&d, "r", 1_790_000_000);
    let csv = r.join("WS01.csv");
    for path in [&csv, &r.join("WS01.caarea")] {
        let before = bytes_of(&r);
        let (exit, out, err) = run(&["--state", csv.to_str().unwrap(), "--state-part", "procs", "--state-output", path.to_str().unwrap(), "--overwrite"]);
        assert!(exit == 2 && out.is_empty() && err.contains("E-ARG-07"), "{exit} {out}{err}");
        assert_eq!(bytes_of(&r), before);
    }
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn a_csv_cannot_take_the_place_of_case_files_or_the_cache() {
    let d = folder("reserved");
    evidence(&d, 1_790_000_000);
    let ev = d.join("ev");
    let csv = d.join("WS01.csv");
    let marker = d.join("case.json");
    for reserved in ["WS01.caarea", "case.json", "case.agentc00pr", "cache/caarea/WS01.csv.json"] {
        if reserved == "case.json" {
            std::fs::write(&marker, "{}").unwrap();
            std::fs::create_dir_all(d.join("cache/caarea")).unwrap();
        }
        let dest = d.join(reserved);
        let before = bytes_of(&d);
        let (exit, out, err) = run(&["-d", ev.to_str().unwrap(), "-o", csv.to_str().unwrap(), "--hunt", "--hunt-output", dest.to_str().unwrap(), "--overwrite", "--silent"]);
        assert!(exit == 2 && out.is_empty() && err.contains("E-ARG-07"), "{reserved}: {exit} {out}{err}");
        assert_eq!(bytes_of(&d), before);
        assert!(!csv.exists() && !d.join("cache/caarea/WS01.csv.json").exists());
    }
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn the_implicit_state_output_cannot_write_into_an_input_file() {
    let d = folder("evidence_as_state");
    let source = d.join("host.caarea");
    std::fs::write(&source, "{}").unwrap();
    let csv = d.join("host.csv");
    let (exit, out, err) = run(&["-f", source.to_str().unwrap(), "-o", csv.to_str().unwrap(), "--process-tree", "--silent"]);
    assert!(exit == 2 && out.is_empty() && err.contains("E-ARG-09"), "{exit} {out}{err}");
    assert_eq!(std::fs::read_to_string(source).unwrap(), "{}");
    assert!(!csv.exists());
    let _ = std::fs::remove_dir_all(d);
}

/// Neither table can be worked out from the timeline (the CSV has no creator PID, no
/// process GUID, no logon session): where one is needed and not kept, the numbered message
/// says so and gives the command that makes it, and that command does. A picture of the
/// window writes nothing and removes nothing, and no file in another place is looked at.
#[test]
fn a_table_that_is_not_kept_is_said_with_the_command_that_makes_it_and_a_picture_writes_nothing() {
    let d = folder("no_table");
    let r = results(&d, "r", 1_762_160_400);
    let here = d.join("here");
    std::fs::create_dir_all(&here).unwrap();
    let csv = here.join("WS01.csv");
    std::fs::copy(r.join("WS01.csv"), &csv).unwrap();
    // asked for from the command line: the code, why, and the command
    for (part, option) in [("procs", "--process-tree"), ("hunt", "--hunt")] {
        let (exit, out, err) = run(&["--state", csv.to_str().unwrap(), "--state-part", part]);
        assert!(exit == 1 && out.is_empty() && err.contains("E-STATE-05") && err.contains("W-STATE-16"), "{exit} {out}{err}");
        assert!(err.contains("cannot be worked out from the timeline alone") && err.contains("creator PID") && err.contains(&format!("-o \"{}\" --overwrite {option}", csv.display())), "{err}");
        assert!(!err.contains("--state-adopt") && !err.contains("older caarea"), "{err}");
    }
    assert_eq!(names(&here), ["WS01.csv"], "asking makes nothing");

    // the window: a picture of a timeline whose case names the evidence, with the tables
    // of the run in files next to it. Those files are not read, and nothing is written.
    std::fs::write(here.join("WS01.caarea"), serde_json::json!({"caarea_case": 1, "name": "acme", "timeline": "WS01.csv", "evidence": [{"path": "/ev/disk one.E01", "is_dir": false, "status": "read"}, {"path": "/ev/triage", "is_dir": true, "status": "read"}], "window": {"view": "timeline", "host": null, "filters": []}}).to_string()).unwrap();
    for name in ["WS01.hunt.csv", "WS01.procs.csv"] {
        std::fs::write(here.join(name), std::fs::read(r.join(name)).unwrap()).unwrap();
    }
    std::fs::write(here.join("WS01.agentc00pr"), r#"{"agentc00pr_file": 1, "caarea": {"timeline": "WS01.csv", "window": {"view": "hunt"}}}"#).unwrap();
    #[cfg(feature = "ui")]
    let png = d.join("shot.png");
    #[cfg(feature = "ui")]
    {
        let before = bytes_of(&here);
        let (exit, out, err) = run(&["--ui", "--ui-renderer", "picture", "--ui-timeline", csv.to_str().unwrap(), "--ui-view", "processes", "--ui-shot", png.to_str().unwrap(), "--ui-shot-after", "0.3"]);
        assert_eq!(exit, 0, "{out}{err}");
        assert!(png.is_file());
        assert!(err.contains("[W-STATE-16]") && err.contains(&format!("-f \"/ev/disk one.E01\" -d \"/ev/triage\" -o \"{}\" --overwrite --process-tree", csv.display())), "the window says it with the evidence of the case, though a WS01.procs.csv that fits is next to the timeline: {err}");
        assert!(!err.contains("--state-adopt"), "{err}");
        assert_eq!(bytes_of(&here), before, "a picture writes nothing, and no file was taken in or removed");
    }
    let (ok, said, _) = caarea(&["--state", csv.to_str().unwrap()]);
    assert!(ok && !said.contains("  procs ") && !said.contains("  hunt ") && said.contains("how the window was left: view timeline"), "what is kept is the one file, and it has no table: {said}");
    // inside a case of agentc00pr: files next to the timeline are not what is kept of it
    let (case, inside) = copy_into_a_case(&d, &r);
    let host = inside.parent().unwrap().to_path_buf();
    std::fs::write(host.join("WS01.caarea"), r#"{"timeline": "WS01.caarea.csv", "window": {"view": "hunt"}}"#).unwrap();
    std::fs::write(host.join("WS01.caarea.procs.csv"), std::fs::read(r.join("WS01.procs.csv")).unwrap()).unwrap();
    let before = bytes_of(&host);
    #[cfg(feature = "ui")]
    {
        let (exit, _, err) = run(&["--ui", "--ui-renderer", "picture", "--ui-timeline", inside.to_str().unwrap(), "--ui-view", "processes", "--ui-shot", png.to_str().unwrap(), "--ui-shot-after", "0.3"]);
        assert!(exit == 0 && err.contains("[W-STATE-16]"), "{err}");
    }
    assert_eq!(bytes_of(&host), before);
    assert_eq!(names(&case), ["case.json", "processed"], "no file of the case, no cache");
    let (ok, said, _) = caarea(&["--state", inside.to_str().unwrap()]);
    assert!(ok && said.contains("Nothing is kept yet"), "{said}");

    // the command of the message, as it is given: the evidence again, writing this timeline
    for name in ["WS01.caarea", "WS01.hunt.csv", "WS01.procs.csv", "WS01.agentc00pr"] {
        std::fs::remove_file(here.join(name)).unwrap();
    }
    let (ok, _, err) = caarea(&["-d", d.join("ev").to_str().unwrap(), "-o", csv.to_str().unwrap(), "--overwrite", "--process-tree", "--hunt", "-m", "linux", "--silent"]);
    assert!(ok, "{err}");
    let (ok, said, _) = caarea(&["--state", csv.to_str().unwrap()]);
    assert!(ok && said.matches("of the timeline as it is now").count() == 2 && !said.contains("W-STATE-"), "{said}");
    #[cfg(feature = "ui")]
    {
        let (exit, _, err) = run(&["--ui", "--ui-renderer", "picture", "--ui-timeline", csv.to_str().unwrap(), "--ui-view", "processes", "--ui-shot", png.to_str().unwrap(), "--ui-shot-after", "0.3"]);
        assert!(exit == 0 && !err.contains("W-STATE-16"), "{err}");
    }
    // a table kept of another content (the timeline was written again since): the warning
    // of that and the same message, and the same command puts the right one in its place
    let mut stale = json(&here.join("WS01.caarea"));
    stale["procs"]["of"]["rows"] = serde_json::json!(99);
    std::fs::write(here.join("WS01.caarea"), stale.to_string()).unwrap();
    let (ok, said, _) = caarea(&["--state", csv.to_str().unwrap()]);
    assert!(ok && said.contains("[W-STATE-06]") && said.contains("[W-STATE-16] The process table") && !said.contains("[W-STATE-16] The findings"), "{said}");
    #[cfg(feature = "ui")]
    {
        let (exit, _, err) = run(&["--ui", "--ui-renderer", "picture", "--ui-timeline", csv.to_str().unwrap(), "--ui-view", "processes", "--ui-shot", png.to_str().unwrap(), "--ui-shot-after", "0.3"]);
        assert!(exit == 0 && err.contains("[W-STATE-16]"), "{err}");
    }
    let (ok, _, err) = caarea(&["-d", d.join("ev").to_str().unwrap(), "-o", csv.to_str().unwrap(), "--overwrite", "--process-tree", "--hunt", "-m", "linux", "--silent"]);
    assert!(ok, "{err}");
    let (ok, said, _) = caarea(&["--state", csv.to_str().unwrap()]);
    assert!(ok && !said.contains("W-STATE-"), "{said}");
    // the options that took in the files of another run are gone
    for gone in ["--state-adopt", "--state-json"] {
        let (exit, _, err) = run(&["--state", csv.to_str().unwrap(), gone]);
        assert!(exit == 2 && err.contains("unexpected argument"), "{gone}: {exit} {err}");
    }
    let (_, help, _) = run(&["--help"]);
    assert!(!help.contains("state-adopt") && !help.contains("state-json") && !help.contains("older caarea") && !help.contains(".procs.csv") && !help.contains(".hunt.csv"), "the help speaks of one layout");
    assert!(help.contains("not looked at"), "and says that no other file is read");
    let _ = std::fs::remove_dir_all(&d);
}

// ---------------------------------------------------------------- read part by part

/// One value of another type, or a word a later caarea added, does not make the rest
/// unread: `--state` names the part (`W-STATE-11`) and still lists everything, and every
/// writing of the file leaves the part exactly as it was found.
#[test]
fn a_part_this_caarea_does_not_read_is_named_alone_and_written_back_as_found() {
    let d = folder("unread");
    let r = results(&d, "r", 1_762_160_400);
    let copy = copy_outside(&d, &r);
    let own = d.join("copy").join("SRV01.caarea");
    let later = serde_json::json!({
        "caarea_case": 1, "timeline": "SRV01.csv", "name": 7, "created": "2026-11-03T10:00:00Z",
        "settings": {"carve": "deep", "hunt": true, "modules": "cloud", "threads": "many", "tz": 3, "pace": 2},
        "evidence": [{"path": "/ev/a.E01", "is_dir": "no", "status": 4, "sha256": "abc"}, {"path": "/ev/triage", "is_dir": true, "status": "read"}, {"id": 9}],
        "window": {"view": "galaxy", "host": 5, "filters": ["contains=process:payload", 7, "glob=*.exe"], "pinned": true},
        "agentc00pr": {"case": ["a"]},
        "later_key": {"deep": [1, {"x": 2}]}
    });
    std::fs::write(&own, serde_json::to_string_pretty(&later).unwrap()).unwrap();
    let (exit, said, err) = run(&["--state", copy.to_str().unwrap()]);
    assert_eq!(exit, 0, "a part that is not read is a warning, not a failure: {said}{err}");
    // everything is still listed
    assert!(said.contains("a case made in the window") && said.contains("3 piece(s) of evidence") && said.contains("how the evidence of the case is read") && said.contains("how the window was left"), "{said}");
    for part in ["`name` holds 7", "`settings.carve` holds \"deep\"", "`settings.modules` holds \"cloud\"", "`settings.threads` holds \"many\"", "`settings.tz` holds 3", "`evidence[0].is_dir` holds \"no\"", "`evidence[0].status` holds 4", "`window.view` holds \"galaxy\"", "`window.host` holds 5", "`window.filters[1]` holds 7", "`window.filters[2]` holds \"glob=*.exe\"", "`agentc00pr.case` holds [\"a\"]"] {
        assert!(said.contains(part), "--state does not name {part}: {said}");
    }
    assert_eq!(said.matches("[W-STATE-11]").count(), 12, "each part once, and no other: {said}");
    assert!(!said.contains("settings.hunt") && !said.contains("settings.pace") && !said.contains("later_key`") && !said.contains("evidence[1]") && !said.contains("evidence[2]") && !said.contains("filters[0]"), "{said}");
    assert!(said.contains("written back as found") || said.contains("puts it back as found"), "{said}");
    // the whole comes out as it is
    let (ok, all, _) = caarea(&["--state", copy.to_str().unwrap(), "--state-part", "all"]);
    assert!(ok);
    assert_eq!(serde_json::from_str::<serde_json::Value>(&all).unwrap(), later);
    // other writings of the same file: a number added, a run that keeps its tables. The
    // parts not read are there as they were found, every one.
    let (ok, _, err) = caarea(&["--state", copy.to_str().unwrap(), "--state-add", "caarea:n:3"]);
    assert!(ok, "{err}");
    let (ok, _, err) = caarea(&["-d", d.join("ev").to_str().unwrap(), "-o", copy.to_str().unwrap(), "--overwrite", "--process-tree", "--hunt", "-m", "linux", "--silent"]);
    assert!(ok, "{err}");
    let mut kept = json(&own);
    assert_eq!(kept["n"], 3);
    assert!(kept["procs"]["table"].is_string() && kept["hunt"]["table"].is_string());
    for k in ["n", "procs", "hunt"] {
        kept.as_object_mut().unwrap().remove(k);
    }
    assert_eq!(kept, later, "nothing of what was found changed: not the parts this caarea does not read, not the keys it does not know");
    let _ = std::fs::remove_dir_all(&d);
}
