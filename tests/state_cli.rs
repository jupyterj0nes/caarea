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

// ---------------------------------------------------------------- `--state --state-adopt`

/// The command with its exit code.
fn run(args: &[&str]) -> (i32, String, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_caarea")).args(args).output().unwrap();
    (o.status.code().unwrap_or(-1), String::from_utf8_lossy(&o.stdout).to_string(), String::from_utf8_lossy(&o.stderr).to_string())
}

/// `--state CSV --state-adopt FILES… --state-json`: the exit code and the object it prints.
/// The standard output must hold that object and nothing else.
fn adopt(csv: &Path, files: &[&Path]) -> (i32, serde_json::Value) {
    let mut args = vec!["--state", csv.to_str().unwrap(), "--state-json", "--state-adopt"];
    args.extend(files.iter().map(|f| f.to_str().unwrap()));
    let (code, out, err) = run(&args);
    let v = serde_json::from_str(&out).unwrap_or_else(|e| panic!("the standard output is not one JSON object ({e}): {out}\n{err}"));
    (code, v)
}

/// An audit log with four programs run, two of them from scratch folders: the hunt has findings.
fn evidence_hunted(dir: &Path, seconds: u64) {
    evidence(dir, seconds);
    let log = std::fs::read_to_string(dir.join("ev").join("audit.log")).unwrap().replace("/usr/bin/curl", "/tmp/.hidden/payload").replace("/bin/sh", "/dev/shm/x").replace("\"curl\"", "\"payload\"").replace("\"sh\"", "\"x\"");
    std::fs::write(dir.join("ev").join("audit.log"), log).unwrap();
}

/// What an older caarea left for a timeline, in `<d>/<name>`: the timeline `WS01.csv`, its
/// process table and its findings each in a file of its own, caarea's own file with a case
/// made in the window, and a per-timeline file of agentc00pr's.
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
    let mut own = json(&r.join("WS01.caarea"));
    assert!(own["hunt"]["count"].as_u64().unwrap() >= 2, "the hunt has findings: {}", own["hunt"]["count"]);
    own["caarea_case"] = serde_json::json!(1);
    own["name"] = serde_json::json!("acme");
    own["created"] = serde_json::json!("2026-11-03T10:00:00Z");
    own["settings"] = serde_json::json!({"carve": true, "modules": "linux", "later_option": 3});
    own["evidence"] = serde_json::json!([{"path": "/ev/audit.log", "is_dir": false, "status": "read", "sha256": "abc"}]);
    own["window"] = serde_json::json!({"view": "processes", "host": "ev", "filters": ["contains=process:payload"]});
    own["agentc00pr"] = serde_json::json!({"case": "/cases/one"});
    own["somebody"] = serde_json::json!({"else": [1, {"deep": 2}]});
    std::fs::write(r.join("WS01.caarea"), serde_json::to_string_pretty(&own).unwrap()).unwrap();
    std::fs::write(r.join("WS01.agentc00pr"), r#"{"agentc00pr_file": 1, "caarea": {"timeline": "WS01.csv", "window": {"view": "hunt"}, "from_agent": 7}, "masstin": {"views": [1]}}"#).unwrap();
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

fn keys(v: &serde_json::Value) -> Vec<String> {
    let mut k: Vec<String> = v.as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect();
    k.sort();
    k
}

const SLOT: &str = "processed/WS01/caarea/WS01.caarea.csv";

#[test]
fn adopt_takes_every_kind_into_the_case_from_another_folder_and_leaves_the_files_given_as_they_were() {
    let d = folder("adopt_case");
    let r = results(&d, "r", 1_762_160_400);
    let (case, copy) = copy_into_a_case(&d, &r);
    let host = copy.parent().unwrap().to_path_buf();
    // the tables another case kept in its cache, and a file of another tool
    let own = json(&r.join("WS01.caarea"));
    std::fs::write(r.join("WS01.csv.json"), serde_json::json!({"cache_format": 1, "tool": "caarea", "timeline": "processed/WS01/caarea/WS01.csv", "procs": own["procs"]}).to_string()).unwrap();
    std::fs::write(r.join("WS01.masstin"), r#"{"masstin_case": 1, "views": {"views": []}}"#).unwrap();
    let before = bytes_of(&r);
    let files = [r.join("WS01.procs.csv"), r.join("WS01.hunt.csv"), r.join("WS01.caarea"), r.join("WS01.agentc00pr"), r.join("WS01.csv.json"), r.join("WS01.masstin")];
    let files: Vec<&Path> = files.iter().map(|p| p.as_path()).collect();
    let (code, report) = adopt(&copy, &files);
    assert_eq!(code, 0, "{report}");
    assert_eq!(report["caarea_adopt"], 1);
    assert_eq!(report["timeline"], std::path::absolute(&copy).unwrap().to_str().unwrap());
    assert_eq!(report["kept_in"], case.join("case.agentc00pr").to_str().unwrap());
    assert_eq!(report["slot"], SLOT);
    let cache = case.join("cache").join("caarea").join("processed").join("WS01").join("caarea").join("WS01.caarea.csv.json");
    assert_eq!(report["tables_in"], cache.to_str().unwrap());
    assert_eq!((report["changed"].clone(), report["rev"].clone(), report["error"].clone()), (serde_json::json!(true), serde_json::json!(1), serde_json::Value::Null), "{report}");
    let f = report["files"].as_array().unwrap();
    assert_eq!(f.len(), 6);
    for (i, given) in files.iter().enumerate() {
        assert_eq!(f[i]["path"], given.to_str().unwrap(), "the path as given, in the order given");
    }
    let said: Vec<(&str, &str, &str)> = f.iter().map(|x| (x["kind"].as_str().unwrap(), x["outcome"].as_str().unwrap(), x["code"].as_str().unwrap_or("-"))).collect();
    assert_eq!(said, [("procs_table", "taken", "-"), ("hunt_table", "taken", "-"), ("state", "taken", "-"), ("agentc00pr_state", "taken", "-"), ("cache", "kept_existing", "W-STATE-12"), ("other", "not_mine", "W-STATE-14")], "{report}");
    assert_eq!((f[0]["key"].as_str(), f[1]["key"].as_str(), f[2]["key"].as_str()), (Some("procs"), Some("hunt"), None));
    assert_eq!((keys(&f[0]["keys_taken"]), keys(&f[1]["keys_taken"])), (vec!["procs".to_string()], vec!["hunt".to_string()]));
    // caarea's own file of the other timeline: every key but the one that names it; its
    // tables were taken from the two CSV files first, and are the same
    assert_eq!(keys(&f[2]["keys_taken"]), ["agentc00pr", "caarea_case", "created", "evidence", "name", "settings", "somebody", "window"]);
    assert_eq!(keys(&f[2]["keys_kept"]), ["hunt", "procs"]);
    assert!(f[2]["detail"].as_str().unwrap().contains("already kept"), "{}", f[2]["detail"]);
    // the per-timeline file of agentc00pr's: caarea's object only, and not over `window`
    assert_eq!((keys(&f[3]["keys_taken"]), keys(&f[3]["keys_kept"])), (vec!["from_agent".to_string()], vec!["window".to_string()]));
    assert!(f[4]["detail"].as_str().unwrap().contains("the same as the file's"), "{}", f[4]["detail"]);
    for x in f {
        assert!(x["unread"].as_array().unwrap().is_empty() && x["keys_stale"].as_array().unwrap().is_empty() && x["detail"].as_str().is_some_and(|d| !d.is_empty()), "{x}");
    }

    // nothing next to the timeline; what is remembered in the file of the case, the tables in its cache
    assert_eq!(names(&host), ["WS01.caarea.csv"]);
    assert_eq!(names(&case), ["cache", "case.agentc00pr", "case.json", "processed"]);
    let kept = json(&case.join("case.agentc00pr"));
    let ours = &kept["timelines"][SLOT]["caarea"];
    assert_eq!(ours["timeline"], "WS01.caarea.csv", "it names this timeline, not the one the files were of");
    assert_eq!(ours["window"], own["window"], "the file given first wins a key two files have");
    for k in ["caarea_case", "name", "created", "settings", "evidence", "agentc00pr", "somebody"] {
        assert_eq!(ours[k], own[k], "{k} as the file had it, the keys caarea does not know too");
    }
    assert_eq!(ours["from_agent"], 7);
    assert!(ours.get("procs").is_none() && ours.get("hunt").is_none() && ours.get("masstin").is_none(), "{ours}");
    let cached = json(&cache);
    assert_eq!((cached["cache_format"].clone(), cached["tool"].clone(), cached["timeline"].clone()), (serde_json::json!(1), serde_json::json!("caarea"), serde_json::json!(SLOT)));
    for k in ["procs", "hunt"] {
        // the mark of the content: the one the run that wrote the original gave it
        assert_eq!(cached[k]["of"], serde_json::json!({"timeline": "WS01.caarea.csv", "rows": own[k]["of"]["rows"], "mark": own[k]["of"]["mark"]}), "{k}");
        assert_eq!(cached[k]["count"], own[k]["count"]);
        let (ok, text, _) = caarea(&["--state", copy.to_str().unwrap(), "--state-part", k]);
        assert!(ok);
        assert_eq!(text, std::fs::read_to_string(r.join(format!("WS01.{k}.csv"))).unwrap(), "the table reads back as the file given");
    }
    let (ok, said, _) = caarea(&["--state", copy.to_str().unwrap()]);
    assert!(ok && said.matches("of the timeline as it is now").count() == 2 && !said.contains("W-STATE-"), "{said}");
    assert_eq!(bytes_of(&r), before, "the files given: not a byte changed, none removed, none added");
    assert_eq!(std::fs::read_to_string(case.join("case.json")).unwrap(), r#"{"name": "one"}"#);

    // a second run changes nothing: the same bytes, the same count of writings
    let (file, table) = (std::fs::read(case.join("case.agentc00pr")).unwrap(), std::fs::read(&cache).unwrap());
    let (code, again) = adopt(&copy, &files);
    assert_eq!(code, 0);
    assert_eq!((again["changed"].clone(), again["rev"].clone()), (serde_json::json!(false), serde_json::json!(1)), "{again}");
    let outcomes: Vec<&str> = again["files"].as_array().unwrap().iter().map(|x| x["outcome"].as_str().unwrap()).collect();
    assert_eq!(outcomes, ["kept_existing", "kept_existing", "kept_existing", "kept_existing", "kept_existing", "not_mine"]);
    assert!(again["files"].as_array().unwrap().iter().all(|x| x["keys_taken"].as_array().unwrap().is_empty()));
    assert_eq!((std::fs::read(case.join("case.agentc00pr")).unwrap(), std::fs::read(&cache).unwrap()), (file, table));
    assert_eq!(bytes_of(&r), before);
    assert_eq!(names(&host), ["WS01.caarea.csv"]);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn adopt_outside_a_case_writes_the_own_file_and_says_it_to_a_person() {
    let d = folder("adopt_own");
    let r = results(&d, "r", 1_762_160_400);
    let copy = copy_outside(&d, &r);
    let before = bytes_of(&r);
    let (code, out, err) = run(&["--state", copy.to_str().unwrap(), "--state-adopt", r.join("WS01.caarea").to_str().unwrap(), "--state-adopt", r.join("WS01.procs.csv").to_str().unwrap()]);
    assert_eq!(code, 0, "{out}{err}");
    let own = d.join("copy").join("SRV01.caarea");
    assert!(out.contains("Timeline: ") && out.contains(&format!("Kept in: {}", own.display())) && !out.contains("Tables:"), "{out}");
    assert!(out.contains("WS01.caarea: taken: read into") && out.contains("WS01.procs.csv: kept_existing") && out.contains("[W-STATE-12]") && out.contains("1 of 2 file(s) taken; the files given are as they were"), "{out}");
    assert_eq!(names(&d.join("copy")), ["SRV01.caarea", "SRV01.csv"], "the CSV and one file");
    let (kept, theirs) = (json(&own), json(&r.join("WS01.caarea")));
    assert_eq!(kept["timeline"], "SRV01.csv");
    for k in ["caarea_case", "name", "settings", "evidence", "window", "agentc00pr", "somebody"] {
        assert_eq!(kept[k], theirs[k], "{k}");
    }
    for k in ["procs", "hunt"] {
        assert_eq!(kept[k]["of"], serde_json::json!({"timeline": "SRV01.csv", "rows": theirs[k]["of"]["rows"], "mark": theirs[k]["of"]["mark"]}));
        assert_eq!(kept[k]["table"], theirs[k]["table"]);
    }
    let (ok, said, _) = caarea(&["--state", copy.to_str().unwrap()]);
    assert!(ok && said.matches("of the timeline as it is now").count() == 2 && said.contains("a case made in the window"), "{said}");
    // the same again, for a program: nothing is written, the file is the same byte for byte
    let was = std::fs::read(&own).unwrap();
    let (code, report) = adopt(&copy, &[&r.join("WS01.caarea"), &r.join("WS01.procs.csv"), &r.join("WS01.hunt.csv")]);
    assert_eq!((code, report["changed"].clone(), report["slot"].clone(), report["tables_in"].clone()), (0, serde_json::json!(false), serde_json::Value::Null, serde_json::Value::Null), "{report}");
    assert_eq!(report["rev"], 0, "caarea's own file counts no writings");
    assert_eq!(std::fs::read(&own).unwrap(), was);
    assert_eq!(bytes_of(&r), before);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn adopt_leaves_alone_what_is_absent_empty_corrupt_of_another_timeline_or_of_another_tool_and_still_takes_the_rest() {
    let d = folder("adopt_left");
    let r = results(&d, "r", 1_762_160_400);
    // the same programs at another moment: a timeline of another content, with its own files
    let other = results(&d, "other", 1_762_250_000);
    let own = json(&r.join("WS01.caarea"));
    let table = std::fs::read_to_string(r.join("WS01.procs.csv")).unwrap();
    let lines: Vec<&str> = table.lines().collect();
    let w = |name: &str, text: &str| std::fs::write(r.join(name), text).unwrap();
    w("empty.procs.csv", "");
    w("blank.hunt.csv", " \n\n");
    w("badline.procs.csv", &format!("{}\n0,,weird,x,,\n", lines[0]));
    w("named.procs.csv", "a,b,c\n1,2,3\n");
    w("named.hunt.csv", "rank,significant\n1,yes\n");
    w("short.procs.csv", &format!("{}\n", lines[..lines.len() - 1].join("\n")));
    w("more.procs.csv", &format!("{}\n9999,,unknown,0,,\n", table.trim_end()));
    w("twice.procs.csv", &format!("{}\n{}\n", table.trim_end(), lines[1]));
    w("parent.procs.csv", &table.replacen("1,0,found", "1,77,found", 1));
    w("broken.caarea", "{ broken");
    w("list.caarea", "[1, 2]");
    w("nothing.caarea", r#"{"timeline": "WS01.csv"}"#);
    let theirs = json(&other.join("WS01.caarea"));
    w("old.caarea", &serde_json::json!({"timeline": "WS01.csv", "procs": theirs["procs"], "hunt": theirs["hunt"]}).to_string());
    w("cut.caarea", &serde_json::json!({"timeline": "WS01.csv", "procs": {"format": 1, "of": own["procs"]["of"], "count": 4, "packing": "csv.deflate.base64", "table": "AAAA"}}).to_string());
    w("theirs.agentc00pr", r#"{"agentc00pr_file": 1, "masstin": {"views": [1]}}"#);
    w("bad.agentc00pr", r#"{"agentc00pr_file": 1, "caarea": [1]}"#);
    w("case.agentc00pr", r#"{"agentc00pr_file": 2, "timelines": {"a.csv": {"caarea": {"window": {"view": "hunt"}}}}}"#);
    w("WS01.masstin", r#"{"masstin_case": 1}"#);
    w("WS01.views.json", r#"{"views": []}"#);
    w("WS01.faramir", r#"{"window": {}}"#);
    w("notes.txt", "hello");
    let cases: Vec<(PathBuf, &str, &str, &str)> = vec![
        (r.join("missing.procs.csv"), "procs_table", "unreadable", "E-STATE-03"),
        (r.join("missing.caarea"), "state", "unreadable", "E-STATE-03"),
        (r.join("empty.procs.csv"), "procs_table", "empty", "W-STATE-13"),
        (r.join("blank.hunt.csv"), "hunt_table", "empty", "W-STATE-13"),
        (r.join("badline.procs.csv"), "procs_table", "unreadable", "E-STATE-03"),
        (r.join("named.procs.csv"), "procs_table", "unreadable", "E-STATE-03"),
        (r.join("named.hunt.csv"), "hunt_table", "unreadable", "E-STATE-03"),
        (r.join("short.procs.csv"), "procs_table", "stale", "W-STATE-06"),
        (r.join("more.procs.csv"), "procs_table", "stale", "W-STATE-06"),
        (r.join("twice.procs.csv"), "procs_table", "stale", "W-STATE-06"),
        (r.join("parent.procs.csv"), "procs_table", "stale", "W-STATE-06"),
        (other.join("WS01.hunt.csv"), "hunt_table", "stale", "W-STATE-06"),
        (r.join("broken.caarea"), "state", "unreadable", "E-STATE-03"),
        (r.join("list.caarea"), "state", "unreadable", "E-STATE-03"),
        (r.join("nothing.caarea"), "state", "empty", "W-STATE-13"),
        (r.join("old.caarea"), "state", "stale", "W-STATE-06"),
        (r.join("cut.caarea"), "state", "unreadable", "W-STATE-08"),
        (r.join("theirs.agentc00pr"), "other", "not_mine", "W-STATE-14"),
        (r.join("bad.agentc00pr"), "agentc00pr_state", "unreadable", "E-STATE-03"),
        (r.join("case.agentc00pr"), "other", "not_mine", "W-STATE-14"),
        (r.join("WS01.masstin"), "other", "not_mine", "W-STATE-14"),
        (r.join("WS01.views.json"), "other", "not_mine", "W-STATE-14"),
        (r.join("WS01.faramir"), "other", "not_mine", "W-STATE-14"),
        (r.join("notes.txt"), "other", "not_mine", "W-STATE-14"),
        (r.join("missing.txt"), "other", "not_mine", "W-STATE-14"),
        // a timeline is not a file kept for one
        (r.join("WS01.csv"), "other", "not_mine", "W-STATE-14"),
    ];
    let before = (bytes_of(&r), bytes_of(&other));
    // each alone, into a case and into a folder that is none: left, said, and not a failure
    let (case, inside) = copy_into_a_case(&d, &r);
    let outside = copy_outside(&d, &r);
    for (file, kind, outcome, code) in &cases {
        for copy in [&inside, &outside] {
            let (exit, report) = adopt(copy, &[file]);
            let f = &report["files"][0];
            assert_eq!((exit, f["kind"].as_str(), f["outcome"].as_str(), f["code"].as_str()), (0, Some(*kind), Some(*outcome), Some(*code)), "{}: {report}", file.display());
            assert_eq!((report["changed"].clone(), report["error"].clone()), (serde_json::json!(false), serde_json::Value::Null), "{}", file.display());
            assert!(f["keys_taken"].as_array().unwrap().is_empty() && f["detail"].as_str().unwrap().contains("not taken") || *outcome == "empty", "{f}");
        }
        assert_eq!(names(&case), ["case.json", "processed"], "{}: nothing written into the case", file.display());
        assert_eq!(names(&d.join("copy")), ["SRV01.csv"], "{}: nothing written next to the copy", file.display());
    }
    // a table of another content says which rows it is of
    let (_, report) = adopt(&inside, &[&r.join("old.caarea")]);
    assert_eq!(keys(&report["files"][0]["keys_stale"]), ["hunt", "procs"], "{report}");
    assert!(report["files"][0]["detail"].as_str().unwrap().contains("another content of the timeline"), "{report}");
    // a timeline with a row less takes none of them
    let fewer = d.join("fewer.csv");
    let rows = std::fs::read_to_string(r.join("WS01.csv")).unwrap();
    std::fs::write(&fewer, rows.lines().take(3).map(|l| format!("{l}\n")).collect::<String>()).unwrap();
    let (exit, report) = adopt(&fewer, &[&r.join("WS01.procs.csv"), &r.join("WS01.hunt.csv"), &r.join("WS01.caarea")]);
    assert_eq!((exit, report["files"][0]["outcome"].as_str(), report["files"][1]["outcome"].as_str()), (0, Some("stale"), Some("stale")), "{report}");
    assert_eq!((report["files"][2]["outcome"].as_str(), keys(&report["files"][2]["keys_stale"])), (Some("taken"), vec!["hunt".to_string(), "procs".to_string()]), "what is remembered goes along, the tables of the other content do not: {report}");
    assert!(json(&d.join("fewer.caarea")).get("procs").is_none());
    // a table that names the wrong process as a creator (the PID of the row it names is another)
    w("pid.procs.csv", &table.replacen("1,0,found,100", "1,0,found,4242", 1));
    let (_, report) = adopt(&inside, &[&r.join("pid.procs.csv")]);
    assert!(report["files"][0]["outcome"] == "stale" && report["files"][0]["detail"].as_str().unwrap().contains("PID 4242"), "{report}");

    // several at once: what is good is taken, the rest is left, each for its reason
    let mixed = serde_json::json!({"timeline": "WS01.csv", "window": {"view": "hunt"}, "procs": theirs["procs"], "hunt": 7});
    w("mixed.caarea", &mixed.to_string());
    let before_mixed = bytes_of(&r);
    let (exit, report) = adopt(&inside, &[&r.join("missing.procs.csv"), &r.join("WS01.procs.csv"), &r.join("broken.caarea"), &other.join("WS01.hunt.csv"), &r.join("mixed.caarea"), &r.join("WS01.masstin")]);
    assert_eq!(exit, 0, "{report}");
    let outcomes: Vec<&str> = report["files"].as_array().unwrap().iter().map(|x| x["outcome"].as_str().unwrap()).collect();
    assert_eq!(outcomes, ["unreadable", "taken", "unreadable", "stale", "taken", "not_mine"], "{report}");
    let f = &report["files"][4];
    assert_eq!((keys(&f["keys_taken"]), keys(&f["keys_stale"])), (vec!["window".to_string()], vec!["hunt".to_string(), "procs".to_string()]), "{f}");
    assert!(f["detail"].as_str().unwrap().contains("W-STATE-06") && f["detail"].as_str().unwrap().contains("W-STATE-08"), "{f}");
    assert_eq!(json(&case.join("case.agentc00pr"))["timelines"][SLOT]["caarea"], serde_json::json!({"timeline": "WS01.caarea.csv", "window": {"view": "hunt"}}));
    let (ok, said, _) = caarea(&["--state", inside.to_str().unwrap()]);
    assert!(ok && said.contains("process(es) of --process-tree") && !said.contains("finding(s) of --hunt"), "{said}");
    assert_eq!(bytes_of(&r), before_mixed);
    assert_eq!(bytes_of(&other), before.1);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn adopt_never_writes_over_what_is_kept_and_a_table_nothing_uses_gives_way() {
    let d = folder("adopt_kept");
    let r = results(&d, "r", 1_762_160_400);
    let copy = copy_outside(&d, &r);
    let own = d.join("copy").join("SRV01.caarea");
    std::fs::write(&own, r#"{"timeline": "SRV01.csv", "window": {"view": "timeline", "mine": true}, "name": "kept here", "later": [1]}"#).unwrap();
    let (exit, report) = adopt(&copy, &[&r.join("WS01.caarea"), &r.join("WS01.agentc00pr")]);
    assert_eq!(exit, 0, "{report}");
    let f = &report["files"][0];
    assert_eq!((f["outcome"].as_str(), keys(&f["keys_kept"])), (Some("taken"), vec!["name".to_string(), "window".to_string()]), "{f}");
    assert!(f["detail"].as_str().unwrap().contains("`name`") && f["detail"].as_str().unwrap().contains("already kept"), "{f}");
    let kept = json(&own);
    assert_eq!((kept["window"].clone(), kept["name"].clone(), kept["later"].clone()), (serde_json::json!({"view": "timeline", "mine": true}), serde_json::json!("kept here"), serde_json::json!([1])), "what was kept is as it was");
    assert_eq!(kept["from_agent"], 7);
    assert!(kept["procs"]["table"].is_string());
    // a file whose every key is kept, and not the same: said so, nothing written
    std::fs::write(r.join("win.caarea"), r#"{"timeline": "WS01.csv", "window": {"view": "hunt"}}"#).unwrap();
    let was = std::fs::read(&own).unwrap();
    let (exit, report) = adopt(&copy, &[&r.join("win.caarea")]);
    assert_eq!((exit, report["files"][0]["outcome"].as_str(), report["files"][0]["code"].as_str(), report["changed"].as_bool()), (0, Some("kept_existing"), Some("W-STATE-12"), Some(false)), "{report}");
    assert!(report["files"][0]["detail"].as_str().unwrap().contains("not the same as the file's"), "{report}");
    assert_eq!(std::fs::read(&own).unwrap(), was);

    // a table kept that is in use is never written over, even by another that fits
    let table = std::fs::read_to_string(r.join("WS01.procs.csv")).unwrap();
    let no_sessions: String = table.lines().map(|l| format!("{}\n", l.rsplit_once(',').unwrap().0)).collect();
    std::fs::write(r.join("before.procs.csv"), &no_sessions).unwrap();
    let (exit, report) = adopt(&copy, &[&r.join("before.procs.csv")]);
    assert_eq!((exit, report["files"][0]["outcome"].as_str(), report["changed"].as_bool()), (0, Some("kept_existing"), Some(false)), "{report}");
    assert_eq!(std::fs::read(&own).unwrap(), was);
    // one that nothing uses (of another content: W-STATE-06) gives way to one that fits
    let mut stale = json(&own);
    stale["procs"]["of"]["mark"] = serde_json::json!("0000000000000000");
    std::fs::write(&own, stale.to_string()).unwrap();
    let (ok, said, _) = caarea(&["--state", copy.to_str().unwrap()]);
    assert!(ok && said.contains("W-STATE-06") && said.contains("W-STATE-16") && said.contains("--state-adopt"), "{said}");
    let (exit, report) = adopt(&copy, &[&r.join("before.procs.csv"), &r.join("WS01.hunt.csv")]);
    assert_eq!((exit, report["files"][0]["outcome"].as_str(), report["files"][1]["outcome"].as_str()), (0, Some("taken"), Some("kept_existing")), "{report}");
    assert!(report["files"][0]["detail"].as_str().unwrap().contains("in the place of `procs` kept before"), "{report}");
    let (ok, text, _) = caarea(&["--state", copy.to_str().unwrap(), "--state-part", "procs"]);
    assert!(ok);
    assert_eq!(text, no_sessions, "the table of the file given, with the header it had");
    let (ok, said, _) = caarea(&["--state", copy.to_str().unwrap()]);
    assert!(ok && !said.contains("W-STATE-06"), "{said}");
    // and one that does not unpack (W-STATE-08), inside a case
    let (case, inside) = copy_into_a_case(&d, &r);
    let (exit, _) = adopt(&inside, &[&r.join("WS01.procs.csv")]);
    assert_eq!(exit, 0);
    let cache = case.join("cache").join("caarea").join("processed").join("WS01").join("caarea").join("WS01.caarea.csv.json");
    let mut cut = json(&cache);
    cut["procs"]["table"] = serde_json::json!("AAAA");
    cut["later"] = serde_json::json!({"x": 1});
    std::fs::write(&cache, cut.to_string()).unwrap();
    let (exit, report) = adopt(&inside, &[&r.join("WS01.procs.csv")]);
    assert_eq!((exit, report["files"][0]["outcome"].as_str()), (0, Some("taken")), "{report}");
    let (ok, text, _) = caarea(&["--state", inside.to_str().unwrap(), "--state-part", "procs"]);
    assert!(ok && text == table, "{text}");
    assert_eq!(json(&cache)["later"], serde_json::json!({"x": 1}), "a key of the cache caarea does not know stays");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn adopt_ends_with_3_when_what_is_kept_cannot_be_written() {
    let d = folder("adopt_corrupt");
    let r = results(&d, "r", 1_762_160_400);
    let copy = copy_outside(&d, &r);
    let own = d.join("copy").join("SRV01.caarea");
    std::fs::write(&own, "{ broken").unwrap();
    let (exit, report) = adopt(&copy, &[&r.join("WS01.procs.csv"), &r.join("WS01.masstin.none"), &r.join("WS01.caarea")]);
    assert_eq!(exit, 3, "{report}");
    assert!(report["error"].as_str().unwrap().contains("E-STATE-01"), "{report}");
    assert_eq!(report["changed"], false);
    let said: Vec<(&str, &str)> = report["files"].as_array().unwrap().iter().map(|x| (x["outcome"].as_str().unwrap(), x["code"].as_str().unwrap())).collect();
    assert_eq!(said, [("not_written", "E-STATE-01"), ("not_mine", "W-STATE-14"), ("not_written", "E-STATE-01")], "{report}");
    assert_eq!(std::fs::read_to_string(&own).unwrap(), "{ broken", "a file that does not read is never written over");
    // for a person: the line, and the same exit code
    let (exit, out, _) = run(&["--state", copy.to_str().unwrap(), "--state-adopt", r.join("WS01.procs.csv").to_str().unwrap()]);
    assert!(exit == 3 && out.contains("Not written: ") && out.contains("E-STATE-01") && out.contains("not_written"), "{exit} {out}");
    // nothing to write: the same file does not matter
    let (exit, report) = adopt(&copy, &[&r.join("missing.hunt.csv"), &r.join("WS01.csv")]);
    assert_eq!((exit, report["error"].clone()), (0, serde_json::Value::Null), "{report}");

    // the file under this timeline's name is the one of another timeline
    let named = d.join("named");
    std::fs::create_dir_all(&named).unwrap();
    std::fs::copy(r.join("WS01.csv"), named.join("acme.csv")).unwrap();
    std::fs::write(named.join("acme.caarea"), r#"{"timeline": "other.csv", "window": {"view": "hunt"}}"#).unwrap();
    let (exit, report) = adopt(&named.join("acme.csv"), &[&r.join("WS01.procs.csv")]);
    assert_eq!((exit, report["files"][0]["outcome"].as_str(), report["files"][0]["code"].as_str()), (3, Some("not_written"), Some("E-STATE-07")), "{report}");
    assert_eq!(json(&named.join("acme.caarea")), serde_json::json!({"timeline": "other.csv", "window": {"view": "hunt"}}));

    // inside a case whose file does not read: nothing is written, not the tables either
    let (case, inside) = copy_into_a_case(&d, &r);
    std::fs::write(case.join("case.agentc00pr"), "not json").unwrap();
    let (exit, report) = adopt(&inside, &[&r.join("WS01.caarea")]);
    assert_eq!((exit, report["files"][0]["outcome"].as_str(), report["files"][0]["code"].as_str()), (3, Some("not_written"), Some("E-STATE-01")), "{report}");
    assert_eq!(std::fs::read_to_string(case.join("case.agentc00pr")).unwrap(), "not json");
    assert_eq!(names(&case), ["case.agentc00pr", "case.json", "processed"], "no cache was made");

    // a folder that cannot be written
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let locked = d.join("locked");
        std::fs::create_dir_all(&locked).unwrap();
        std::fs::copy(r.join("WS01.csv"), locked.join("WS01.csv")).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o555)).unwrap();
        let (exit, report) = adopt(&locked.join("WS01.csv"), &[&r.join("WS01.procs.csv")]);
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
        // (root writes anywhere: the test says nothing then)
        if report["changed"] == false {
            assert_eq!((exit, report["files"][0]["outcome"].as_str(), report["files"][0]["code"].as_str()), (3, Some("not_written"), Some("E-STATE-02")), "{report}");
            assert_eq!(names(&locked), ["WS01.csv"]);
        }
    }
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn adopt_only_reads_a_file_given_that_is_the_timelines_own_file_of_before() {
    // a doubled name next to the timeline is what caarea would move (and remove) on its
    // next writing: given to --state-adopt, it is copied and stays
    let d = folder("adopt_own_place");
    let r = results(&d, "r", 1_762_160_400);
    let csv = d.join("WS01.caarea.csv");
    std::fs::copy(r.join("WS01.csv"), &csv).unwrap();
    let doubled = d.join("WS01.caarea.caarea");
    std::fs::write(&doubled, r#"{"timeline": "WS01.caarea.csv", "window": {"view": "hunt"}}"#).unwrap();
    let (exit, report) = adopt(&csv, &[&doubled, &r.join("WS01.procs.csv")]);
    assert_eq!(exit, 0, "{report}");
    assert_eq!((report["files"][0]["outcome"].as_str(), report["files"][1]["outcome"].as_str()), (Some("taken"), Some("taken")), "{report}");
    assert_eq!(std::fs::read_to_string(&doubled).unwrap(), r#"{"timeline": "WS01.caarea.csv", "window": {"view": "hunt"}}"#, "given: only read");
    let kept = json(&d.join("WS01.caarea"));
    assert_eq!((kept["timeline"].clone(), kept["window"].clone()), (serde_json::json!("WS01.caarea.csv"), serde_json::json!({"view": "hunt"})));
    assert!(kept["procs"]["table"].is_string());
    // the file that holds what is kept, given to itself: everything is already there
    let (exit, report) = adopt(&csv, &[&d.join("WS01.caarea")]);
    assert_eq!((exit, report["files"][0]["outcome"].as_str(), report["changed"].as_bool()), (0, Some("kept_existing"), Some(false)), "{report}");
    // the old tables next to the timeline itself, given: taken, and they stay too
    let here = folder("adopt_own_tables");
    let csv = here.join("WS01.csv");
    for name in ["WS01.csv", "WS01.procs.csv", "WS01.hunt.csv"] {
        std::fs::copy(r.join(name), here.join(name)).unwrap();
    }
    let (exit, report) = adopt(&csv, &[&here.join("WS01.procs.csv"), &here.join("WS01.hunt.csv")]);
    assert_eq!((exit, report["files"][0]["outcome"].as_str(), report["files"][1]["outcome"].as_str()), (0, Some("taken"), Some("taken")), "{report}");
    assert_eq!(names(&here), ["WS01.caarea", "WS01.csv", "WS01.hunt.csv", "WS01.procs.csv"]);
    for dir in [d, here] {
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn adopt_is_asked_for_a_timeline_that_is_there_and_help_explains_it() {
    let d = folder("adopt_usage");
    let r = results(&d, "r", 1_762_160_400);
    let table = r.join("WS01.procs.csv");
    // no such timeline, and a file that is not one: nothing is looked at
    let (exit, out, err) = run(&["--state", d.join("missing.csv").to_str().unwrap(), "--state-adopt", table.to_str().unwrap(), "--state-json"]);
    assert!(exit == 1 && out.is_empty() && err.contains("E-STATE-15") && err.contains("is not there"), "{exit} {out}{err}");
    std::fs::write(d.join("notes.csv"), "a,b\n1,2\n").unwrap();
    let (exit, _, err) = run(&["--state", d.join("notes.csv").to_str().unwrap(), "--state-adopt", table.to_str().unwrap()]);
    assert!(exit == 1 && err.contains("E-STATE-15") && err.contains("is not a caarea timeline"), "{exit} {err}");
    std::fs::write(d.join("empty.csv"), "").unwrap();
    let (exit, _, err) = run(&["--state", d.join("empty.csv").to_str().unwrap(), "--state-adopt", table.to_str().unwrap()]);
    assert!(exit == 1 && err.contains("E-STATE-15"), "{exit} {err}");
    assert_eq!(names(&d), ["empty.csv", "notes.csv", "r"]);
    // mistakes in the options are the command line's (2)
    let csv = r.join("WS01.csv");
    for bad in [vec!["--state", csv.to_str().unwrap(), "--state-json"], vec!["--state-adopt", table.to_str().unwrap()], vec!["--state", csv.to_str().unwrap(), "--state-adopt"], vec!["--state", csv.to_str().unwrap(), "--state-adopt", table.to_str().unwrap(), "--state-part", "procs"]] {
        let (exit, out, err) = run(&bad);
        assert!(exit == 2 && out.is_empty(), "{bad:?}: {exit} {out}{err}");
    }
    // --state-adopt given twice is the same as its files after one
    let copy = copy_outside(&d, &r);
    let (exit, out, _) = run(&["--state", copy.to_str().unwrap(), "--state-adopt", table.to_str().unwrap(), "--state-adopt", r.join("WS01.hunt.csv").to_str().unwrap(), "--state-json"]);
    assert_eq!(exit, 0);
    let report: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!((report["files"].as_array().unwrap().len(), report["files"][1]["outcome"].as_str()), (2, Some("taken")));
    let (exit, help, _) = run(&["--help"]);
    assert_eq!(exit, 0);
    let help = help.split_whitespace().collect::<Vec<_>>().join(" ");
    for want in ["--state-adopt", "--state-json", "kept_existing", "not_mine", "not_written", "stale", "unreadable", "W-STATE-11", "W-STATE-12", "W-STATE-13", "W-STATE-14", "E-STATE-15", "W-STATE-16", "W-STATE-06", "E-STATE-03", "never changed, moved or removed", "caarea_adopt", "3 when what is kept could not be written", "keys_taken", "tables_in", "byte for byte"] {
        assert!(help.contains(want), "--help does not say `{want}`");
    }
    let _ = std::fs::remove_dir_all(&d);
}

/// Four adopters at once, with two programs that keep writing the same file of the case
/// (another tool's object and caarea's own): every writing of the two is there at the end,
/// every key and every table was taken, and each by one adopter alone.
#[test]
fn adopt_at_the_same_time_as_other_writers_loses_nothing_and_takes_each_key_once() {
    const TIMES: u64 = 200;
    let d = folder("adopt_same_time");
    let r = results(&d, "r", 1_762_160_400);
    let (case, copy) = copy_into_a_case(&d, &r);
    std::fs::write(case.join("case.agentc00pr"), r#"{"agentc00pr_file": 2, "unknown": {"deep": [1]}, "timelines": {"other.csv": {"faramir": {"k": [1]}}}}"#).unwrap();
    let exe = env!("CARGO_BIN_EXE_caarea");
    let before = bytes_of(&r);
    let writers: Vec<std::process::Child> = ["masstin", "caarea"].iter().map(|tool| std::process::Command::new(exe).args(["--state", copy.to_str().unwrap(), "--state-add", &format!("{}:n:{}", tool, TIMES)]).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::piped()).spawn().unwrap()).collect();
    // each adopter gives the tables in files of their own and the file that holds them all:
    // the two tables are asked for twice in each, by four programs
    let adopters: Vec<std::process::Child> = (0..4)
        .map(|i| {
            let mut files = vec![r.join("WS01.procs.csv"), r.join("WS01.hunt.csv"), r.join("WS01.caarea")];
            files.rotate_left(i % 3);
            let mut args = vec!["--state".to_string(), copy.to_str().unwrap().to_string(), "--state-json".to_string(), "--state-adopt".to_string()];
            args.extend(files.iter().map(|f| f.to_str().unwrap().to_string()));
            std::process::Command::new(exe).args(&args).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).spawn().unwrap()
        })
        .collect();
    let mut taken: std::collections::BTreeMap<String, usize> = Default::default();
    for child in adopters {
        let out = child.wait_with_output().unwrap();
        assert_eq!(out.status.code(), Some(0), "{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(report["error"], serde_json::Value::Null, "{report}");
        for f in report["files"].as_array().unwrap() {
            assert!(matches!(f["outcome"].as_str(), Some("taken" | "kept_existing")), "{f}");
            for k in keys(&f["keys_taken"]) {
                *taken.entry(k).or_default() += 1;
            }
        }
    }
    for child in writers {
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    }
    let want: Vec<&str> = vec!["agentc00pr", "caarea_case", "created", "evidence", "hunt", "name", "procs", "settings", "somebody", "window"];
    assert_eq!(taken.keys().map(|k| k.as_str()).collect::<Vec<_>>(), want, "every key was taken");
    assert!(taken.values().all(|n| *n == 1), "each by one adopter alone: {taken:?}");
    let v = json(&case.join("case.agentc00pr"));
    let ours = &v["timelines"][SLOT]["caarea"];
    assert_eq!((v["timelines"][SLOT]["masstin"]["n"].as_u64(), ours["n"].as_u64()), (Some(TIMES), Some(TIMES)), "no writing of the two programs was lost: {v}");
    let own = json(&r.join("WS01.caarea"));
    for k in ["caarea_case", "name", "created", "settings", "evidence", "window", "agentc00pr", "somebody"] {
        assert_eq!(ours[k], own[k], "{k}");
    }
    assert_eq!((v["unknown"].clone(), v["timelines"]["other.csv"].clone()), (serde_json::json!({"deep": [1]}), serde_json::json!({"faramir": {"k": [1]}})));
    for k in ["procs", "hunt"] {
        let (ok, text, _) = caarea(&["--state", copy.to_str().unwrap(), "--state-part", k]);
        assert!(ok);
        assert_eq!(text, std::fs::read_to_string(r.join(format!("WS01.{k}.csv"))).unwrap(), "{k}: both tables are in the cache, whole");
    }
    assert_eq!(names(&case), ["cache", "case.agentc00pr", "case.json", "processed"], "no temporary file is left");
    assert_eq!(names(copy.parent().unwrap()), ["WS01.caarea.csv"]);
    let cache_dir = case.join("cache").join("caarea").join("processed").join("WS01").join("caarea");
    assert_eq!(names(&cache_dir), ["WS01.caarea.csv.json"], "nor in the cache");
    assert_eq!(bytes_of(&r), before);
    let _ = std::fs::remove_dir_all(&d);
}

// ---------------------------------------------------------------- a table that is not kept, and a picture

/// Neither table can be worked out from the timeline (the CSV has no creator PID, no
/// process GUID, no logon session): where one is needed and not kept, the numbered message
/// says so and gives the commands, and those commands do give it. A picture of the window
/// writes nothing and removes nothing.
#[test]
fn a_table_that_is_not_kept_is_said_with_the_commands_that_give_it_and_a_picture_writes_nothing() {
    let d = folder("no_table");
    let r = results(&d, "r", 1_762_160_400);
    let here = d.join("here");
    std::fs::create_dir_all(&here).unwrap();
    let csv = here.join("WS01.csv");
    std::fs::copy(r.join("WS01.csv"), &csv).unwrap();
    // asked for from the command line: the code, why, and the commands
    for (part, option) in [("procs", "--process-tree"), ("hunt", "--hunt")] {
        let (exit, out, err) = run(&["--state", csv.to_str().unwrap(), "--state-part", part]);
        assert!(exit == 1 && out.is_empty() && err.contains("E-STATE-05") && err.contains("W-STATE-16"), "{exit} {out}{err}");
        assert!(err.contains("cannot be worked out from the timeline alone") && err.contains("creator PID") && err.contains(&format!("-o again/WS01.csv {option}")) && err.contains("--state-adopt again/WS01.caarea"), "{err}");
    }
    assert_eq!(names(&here), ["WS01.csv"], "asking makes nothing");

    // the window: a picture with what an older caarea left next to the timeline, and a
    // case that names the evidence. The files are as they were afterwards.
    std::fs::write(here.join("WS01.caarea"), serde_json::json!({"caarea_case": 1, "name": "acme", "timeline": "WS01.csv", "evidence": [{"path": "/ev/disk one.E01", "is_dir": false, "status": "read"}, {"path": "/ev/triage", "is_dir": true, "status": "read"}], "window": {"view": "timeline", "host": null, "filters": []}}).to_string()).unwrap();
    std::fs::write(here.join("WS01.hunt.csv"), std::fs::read(r.join("WS01.hunt.csv")).unwrap()).unwrap();
    let before = bytes_of(&here);
    let png = d.join("shot.png");
    let (exit, out, err) = run(&["--ui", "--ui-renderer", "picture", "--ui-timeline", csv.to_str().unwrap(), "--ui-view", "processes", "--ui-shot", png.to_str().unwrap(), "--ui-shot-after", "0.3"]);
    assert_eq!(exit, 0, "{out}{err}");
    assert!(png.is_file());
    assert!(err.contains("[W-STATE-16]") && err.contains("-f \"/ev/disk one.E01\" -d \"/ev/triage\" -o again/WS01.csv --process-tree"), "the window says it with the evidence of the case: {err}");
    assert_eq!(bytes_of(&here), before, "a picture writes nothing: the case is not saved, the findings of before are not taken in");
    // the same picture with a table of before that fits: it is drawn from, and stays where it is
    std::fs::write(here.join("WS01.procs.csv"), std::fs::read(r.join("WS01.procs.csv")).unwrap()).unwrap();
    let before = bytes_of(&here);
    let (exit, _, err) = run(&["--ui", "--ui-renderer", "picture", "--ui-timeline", csv.to_str().unwrap(), "--ui-view", "processes", "--ui-shot", png.to_str().unwrap(), "--ui-shot-after", "0.3"]);
    assert!(exit == 0 && !err.contains("W-STATE-16"), "{err}");
    assert_eq!(bytes_of(&here), before);
    // inside a case of agentc00pr too: no file of the case, no cache
    let (case, inside) = copy_into_a_case(&d, &r);
    let host = inside.parent().unwrap().to_path_buf();
    std::fs::write(host.join("WS01.caarea"), r#"{"timeline": "WS01.caarea.csv", "window": {"view": "hunt"}}"#).unwrap();
    std::fs::write(host.join("WS01.caarea.procs.csv"), std::fs::read(r.join("WS01.procs.csv")).unwrap()).unwrap();
    let before = bytes_of(&host);
    let (exit, _, err) = run(&["--ui", "--ui-renderer", "picture", "--ui-timeline", inside.to_str().unwrap(), "--ui-shot", png.to_str().unwrap(), "--ui-shot-after", "0.3"]);
    assert_eq!(exit, 0, "{err}");
    assert_eq!(bytes_of(&host), before);
    assert_eq!(names(&case), ["case.json", "processed"]);

    // the two commands of the message, as they are given: the same evidence into another
    // file, and its table taken. This timeline is not touched.
    for name in ["WS01.caarea", "WS01.hunt.csv", "WS01.procs.csv"] {
        std::fs::remove_file(here.join(name)).unwrap();
    }
    let timeline = std::fs::read(&csv).unwrap();
    let again = d.join("again");
    std::fs::create_dir_all(&again).unwrap();
    let (ok, _, err) = caarea(&["-d", d.join("ev").to_str().unwrap(), "-o", again.join("WS01.csv").to_str().unwrap(), "--process-tree", "--hunt", "-m", "linux", "--silent"]);
    assert!(ok, "{err}");
    let (exit, report) = adopt(&csv, &[&again.join("WS01.caarea")]);
    assert_eq!((exit, report["files"][0]["outcome"].as_str(), keys(&report["files"][0]["keys_taken"])), (0, Some("taken"), vec!["hunt".to_string(), "procs".to_string()]), "{report}");
    assert_eq!(std::fs::read(&csv).unwrap(), timeline);
    let (ok, said, _) = caarea(&["--state", csv.to_str().unwrap()]);
    assert!(ok && said.matches("of the timeline as it is now").count() == 2, "{said}");
    // a table kept of another content (the timeline was written again since): the same
    // message, and the same commands put the right one in its place
    let mut stale = json(&here.join("WS01.caarea"));
    stale["procs"]["of"]["rows"] = serde_json::json!(99);
    std::fs::write(here.join("WS01.caarea"), stale.to_string()).unwrap();
    let (ok, said, _) = caarea(&["--state", csv.to_str().unwrap()]);
    assert!(ok && said.contains("[W-STATE-06]") && said.contains("[W-STATE-16] The process table") && !said.contains("[W-STATE-16] The findings"), "{said}");
    let (exit, _, err) = run(&["--ui", "--ui-renderer", "picture", "--ui-timeline", csv.to_str().unwrap(), "--ui-view", "processes", "--ui-shot", png.to_str().unwrap(), "--ui-shot-after", "0.3"]);
    assert!(exit == 0 && err.contains("[W-STATE-16]"), "{err}");
    let (exit, report) = adopt(&csv, &[&again.join("WS01.caarea")]);
    assert_eq!((exit, report["files"][0]["outcome"].as_str(), keys(&report["files"][0]["keys_taken"]), keys(&report["files"][0]["keys_kept"])), (0, Some("taken"), vec!["procs".to_string()], vec!["hunt".to_string()]), "{report}");
    let (ok, said, _) = caarea(&["--state", csv.to_str().unwrap()]);
    assert!(ok && !said.contains("W-STATE-"), "{said}");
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
    // other writings of the same file: a table taken in, a number added, a run of the
    // file routine. The parts not read are there as they were found, every one.
    let (exit, report) = adopt(&copy, &[&r.join("WS01.procs.csv"), &r.join("WS01.caarea")]);
    assert_eq!(exit, 0, "{report}");
    let (ok, _, err) = caarea(&["--state", copy.to_str().unwrap(), "--state-add", "caarea:n:3"]);
    assert!(ok, "{err}");
    let mut kept = json(&own);
    assert_eq!(kept["n"], 3);
    assert!(kept["procs"]["table"].is_string() && kept["hunt"]["table"].is_string() && kept["somebody"].is_object());
    for k in ["n", "procs", "hunt", "somebody"] {
        kept.as_object_mut().unwrap().remove(k);
    }
    assert_eq!(kept, later, "nothing of what was found changed: not the parts this caarea does not read, not the keys it does not know");
    // a file given that has such a part is taken as found, and the part is named
    std::fs::write(r.join("later.caarea"), serde_json::json!({"timeline": "WS01.csv", "settings": {"threads": "many"}, "window": {"view": "galaxy"}}).to_string()).unwrap();
    let fresh = d.join("fresh");
    std::fs::create_dir_all(&fresh).unwrap();
    std::fs::copy(r.join("WS01.csv"), fresh.join("WS01.csv")).unwrap();
    let (exit, report) = adopt(&fresh.join("WS01.csv"), &[&r.join("later.caarea")]);
    assert_eq!((exit, report["files"][0]["outcome"].as_str(), keys(&report["files"][0]["unread"])), (0, Some("taken"), vec!["settings.threads".to_string(), "window.view".to_string()]), "{report}");
    assert!(report["files"][0]["detail"].as_str().unwrap().contains("W-STATE-11"), "{report}");
    assert_eq!(json(&fresh.join("WS01.caarea")), serde_json::json!({"timeline": "WS01.csv", "settings": {"threads": "many"}, "window": {"view": "galaxy"}}));
    let _ = std::fs::remove_dir_all(&d);
}
