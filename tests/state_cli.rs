//! One file next to a timeline (`caarea::state`), from the command line: what a run leaves
//! there, what it no longer writes, and `--state` to read it back.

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

#[test]
fn a_table_of_before_is_removed_by_the_run_that_keeps_the_new_one_and_a_broken_file_stops_it() {
    let d = folder("before");
    evidence(&d, 1_762_160_400);
    let (out, ev) = (d.join("t.csv"), d.join("ev"));
    std::fs::write(d.join("t.procs.csv"), "row,parent_row,parent_state,ppid,exit\n0,,unknown,0,\n").unwrap();
    std::fs::write(d.join("t.hunt.csv"), "rank\n").unwrap();
    let (ok, said, err) = caarea(&["-d", ev.to_str().unwrap(), "-o", out.to_str().unwrap(), "--process-tree", "--overwrite", "-m", "linux"]);
    assert!(ok, "{said}{err}");
    assert!(said.contains("t.procs.csv was written by an older caarea"), "{said}");
    assert_eq!(names(&d), ["t.caarea", "t.csv", "t.hunt.csv"], "the findings of before stay: this run made none");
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
