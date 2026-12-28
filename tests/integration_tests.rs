use caarea::parsers::evtx::Event;
use caarea::parsers::registry::parse_registry_file;
use caarea::timeline::create_timeline;
use caarea::utils::{escape_csv, filter_by_toi, filetime_to_iso, resolve_sid};
use std::path::Path;

#[test]
fn carved_records_obey_the_module_and_file_host_of_the_run() {
    let d = std::env::temp_dir().join(format!("caarea_pacct_blob_{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    let blob = d.join("memory.bin");
    // A single Linux acct_v3 entry in an otherwise empty memory capture.
    let mut bytes = vec![0u8; 65536];
    let r = &mut bytes[2048..2112];
    r[1] = 3;
    r[16..20].copy_from_slice(&244u32.to_le_bytes());
    r[24..28].copy_from_slice(&1_790_000_000u32.to_le_bytes());
    r[48..54].copy_from_slice(b"whoami");
    std::fs::write(&blob, &bytes).unwrap();
    for module in ["evtx", "registry", "windows", "linux", "all"] {
        let out = d.join(format!("{module}.csv"));
        let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_caarea"));
        cmd.arg("-f").arg(&blob).args(["--carve", "--progress-json", "-m", module, "-o"]).arg(&out);
        if module != "all" {
            cmd.args(["--hostname", "LNX01"]);
        }
        let run = cmd.output().unwrap();
        let err = String::from_utf8_lossy(&run.stderr);
        assert!(run.status.success(), "{err}");
        let csv = std::fs::read_to_string(out).unwrap();
        let rows = usize::from(matches!(module, "linux" | "all"));
        assert_eq!(csv.lines().count(), rows + 1, "{module}: {csv}");
        let progress: Vec<serde_json::Value> = String::from_utf8(run.stdout).unwrap().lines().map(|s| serde_json::from_str(s).unwrap()).collect();
        assert_eq!(progress.iter().find(|p| p["event"] == "reading_done").unwrap()["rows"], rows);
        assert_eq!(err.contains("W-HOST-01"), module == "all");
        if rows > 0 {
            let host = if module == "all" { "Unknown" } else { "LNX01" };
            assert!(csv.contains(&format!("\"{host}\",\"linux:process:pacct:carved [memory.bin @0x800]\"")), "{csv}");
        }
    }
    assert_eq!(std::fs::read(blob).unwrap(), bytes);
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn two_same_named_blobs_keep_both_histories_and_the_analysts_hostname() {
    let d = std::env::temp_dir().join(format!("caarea_history_blob_{}", std::process::id()));
    let out = d.join("history.csv");
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_caarea"));
    for which in ["one", "two"] {
        std::fs::create_dir_all(d.join(which)).unwrap();
        let blob = d.join(which).join("memory.bin");
        let mut bytes = vec![0u8; 65536];
        bytes.extend(format!("#1710766400\necho {which}\n\0").as_bytes());
        std::fs::write(&blob, bytes).unwrap();
        cmd.arg("-f").arg(blob);
    }
    let run = cmd.args(["--hostname", "LNX02", "--carve", "-m", "linux", "-o"]).arg(&out).output().unwrap();
    assert!(run.status.success(), "{}", String::from_utf8_lossy(&run.stderr));
    let csv = std::fs::read_to_string(out).unwrap();
    assert_eq!(csv.lines().count(), 3, "{csv}");
    assert!(csv.contains("echo one") && csv.contains("echo two"), "{csv}");
    assert_eq!(csv.matches("\"LNX02\",\"linux:shell:bash_history:carved").count(), 2, "{csv}");
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn test_default_hive_parsing_if_available() {
    let default_hive = Path::new(r"C:\Users\Default\NTUSER.DAT");
    if default_hive.exists() {
        let events = parse_registry_file(default_hive, true).expect("Should parse NTUSER.DAT");
        assert!(!events.is_empty(), "Expected at least one event from Default NTUSER.DAT");
        for event in &events {
            assert!(event.artifact.starts_with("registry:"));
            assert!(!event.timestamp.is_empty());
        }
    }
}

#[test]
fn test_event_timeline_sorting() {
    let e1 = Event {
        source_file: String::new(),
        timestamp: "2025-01-01T12:00:00Z".to_string(),
        computer: "HOST1".to_string(),
        artifact: "evtx:4688".to_string(),
        event_id: 4688,
        pid: 1001,
        subject_username: "user".to_string(),
        target_username: "user".to_string(),
        processname: "cmd.exe".to_string(),
        commandline: Some("cmd.exe /c whoami".to_string()),
        parentprocessname: "explorer.exe".to_string(),
        meta: None,
    };
    let e2 = Event {
        source_file: String::new(),
        timestamp: "2024-12-31T23:59:59Z".to_string(),
        computer: "HOST1".to_string(),
        artifact: "registry:bam".to_string(),
        event_id: 0,
        pid: 0,
        subject_username: "user".to_string(),
        target_username: "user".to_string(),
        processname: r"\Device\HarddiskVolume2\Windows\notepad.exe".to_string(),
        commandline: None,
        parentprocessname: "N/A".to_string(),
        meta: None,
    };

    let timeline = create_timeline(vec![e1.clone()], vec![e2.clone()]);
    assert_eq!(timeline.len(), 2);
    assert_eq!(timeline[0].timestamp, "2024-12-31T23:59:59Z");
    assert_eq!(timeline[1].timestamp, "2025-01-01T12:00:00Z");
}

#[test]
fn test_toi_window_filtering() {
    let events = vec![
        Event {
            source_file: String::new(),
            timestamp: "2025-08-24T08:00:00Z".to_string(),
            computer: "SRV01".to_string(),
            artifact: "registry:shimcache".to_string(),
            event_id: 0,
            pid: 0,
            subject_username: "SYSTEM".to_string(),
            target_username: "N/A".to_string(),
            processname: "malware.exe".to_string(),
            commandline: None,
            parentprocessname: "N/A".to_string(),
            meta: None,
        },
        Event {
            source_file: String::new(),
            timestamp: "2025-08-25T14:30:00Z".to_string(),
            computer: "SRV01".to_string(),
            artifact: "evtx:4688".to_string(),
            event_id: 4688,
            pid: 4096,
            subject_username: "admin".to_string(),
            target_username: "admin".to_string(),
            processname: "powershell.exe".to_string(),
            commandline: Some("powershell.exe -enc ...".to_string()),
            parentprocessname: "cmd.exe".to_string(),
            meta: None,
        },
        Event {
            source_file: String::new(),
            timestamp: "2025-08-27T00:00:00Z".to_string(),
            computer: "SRV01".to_string(),
            artifact: "registry:tasks:last_start".to_string(),
            event_id: 0,
            pid: 0,
            subject_username: "SYSTEM".to_string(),
            target_username: "N/A".to_string(),
            processname: "cleanup.exe".to_string(),
            commandline: None,
            parentprocessname: "taskeng.exe".to_string(),
            meta: None,
        },
    ];

    let toi = filter_by_toi(events, Some("2025-08-25 00:00:00"), Some("2025-08-26 23:59:59"));
    assert_eq!(toi.len(), 1);
    assert_eq!(toi[0].artifact, "evtx:4688");
    assert_eq!(toi[0].processname, "powershell.exe");
}

#[test]
fn test_csv_field_escaping() {
    assert_eq!(escape_csv("cmd /c \"echo hello\""), "cmd /c \"\"echo hello\"\"");
}

#[test]
fn test_sid_resolution() {
    assert_eq!(resolve_sid("S-1-5-18"), "NT AUTHORITY\\SYSTEM");
    assert_eq!(resolve_sid("S-1-5-19"), "NT AUTHORITY\\LOCAL SERVICE");
    assert_eq!(resolve_sid("S-1-5-20"), "NT AUTHORITY\\NETWORK SERVICE");
    assert_eq!(resolve_sid("S-1-5-32-544"), "BUILTIN\\Administrators");
}

#[test]
fn test_filetime_conversion() {
    assert_eq!(filetime_to_iso(0), None);
    let dt = filetime_to_iso(133500000000000000).expect("Valid timestamp");
    assert!(dt.contains("2024-01-17"));
}

#[test]
fn test_triage_zip_ingest() {
    use caarea::ingest::prepare_evidence;
    use std::io::Write;
    use zip::write::FileOptions;
    use zip::ZipWriter;

    let temp_zip_path = std::env::temp_dir().join(format!("test_kape_{}.zip", std::process::id()));
    {
        let file = std::fs::File::create(&temp_zip_path).expect("Create test zip");
        let mut zip = ZipWriter::new(file);

        // Add _kape.cli
        zip.start_file("_kape.cli", FileOptions::default()).expect("Add kape cli");
        zip.write_all(b"--tsource C: --tdest D:\\out").expect("Write kape cli");

        // Copy default NTUSER.DAT if available or synthetic regf
        let default_hive = Path::new(r"C:\Users\Default\NTUSER.DAT");
        if default_hive.exists() {
            let hive_bytes = std::fs::read(default_hive).expect("Read default hive");
            zip.start_file("C/Users/Default/NTUSER.DAT", FileOptions::default()).expect("Add hive");
            zip.write_all(&hive_bytes).expect("Write hive");
        }

        zip.finish().expect("Finish zip");
    }

    let files = vec![temp_zip_path.to_string_lossy().to_string()];
    let workspace = prepare_evidence(None, Some(&files), true, None, false).expect("Prepare evidence");

    assert!(!workspace.directories.is_empty(), "Extracted triage dir should be present");

    // Clean up
    drop(workspace);
    let _ = std::fs::remove_file(&temp_zip_path);
}

/// An option that cannot do what it says is refused with its name, not ignored.
#[test]
fn options_that_cannot_be_honoured_are_refused_by_name() {
    let d = std::env::temp_dir().join(format!("caarea_opts_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("ev")).unwrap();
    let out = d.join("t.csv");
    let run = |extra: &[&str]| {
        let o = std::process::Command::new(env!("CARGO_BIN_EXE_caarea"))
            .args(["-d", d.join("ev").to_str().unwrap(), "-o", out.to_str().unwrap(), "--overwrite", "--silent"])
            .args(extra)
            .output()
            .unwrap();
        (o.status.success(), format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)))
    };
    for (extra, named) in [
        (&["--start-time", "yesterday"][..], "--start-time"),
        (&["--end-time", "32/13/2026"][..], "--end-time"),
        (&["--toi", "2026-11-03T09:00:00Z", "--toi-window", "abc"][..], "--toi-window"),
        (&["--toi", "2026-11-03T09:00:00Z", "--start-time", "2026-11-01"][..], "--toi cannot"),
        (&["--hunt-output", d.join("h.csv").to_str().unwrap()][..], "--hunt-output"),
    ] {
        let (ok, said) = run(extra);
        assert!(!ok && said.contains(named), "{:?}: {}", extra, said);
    }
    // a file named for the table or for the findings is not written over without --overwrite
    std::fs::write(d.join("t.procs.csv"), "kept").unwrap();
    std::fs::write(d.join("named.csv"), "kept").unwrap();
    let with = |extra: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_caarea"))
            .args(["-d", d.join("ev").to_str().unwrap(), "-o", d.join("t.csv").to_str().unwrap(), "--silent"])
            .args(extra)
            .output()
            .unwrap()
    };
    for extra in [&["--process-tree-output", d.join("named.csv").to_str().unwrap()][..], &["--hunt", "--hunt-output", d.join("named.csv").to_str().unwrap()][..]] {
        let o = with(extra);
        assert!(!o.status.success(), "{:?}", extra);
        assert!(String::from_utf8_lossy(&o.stderr).contains("--overwrite"), "{:?}: {}", extra, String::from_utf8_lossy(&o.stderr));
        assert_eq!(std::fs::read_to_string(d.join("named.csv")).unwrap(), "kept");
        assert!(!d.join("t.csv").exists(), "the run stopped before it wrote anything");
    }
    // a file that only has the name an earlier build gave its table is no file of this run:
    // the run does not stop for it, does not read it and does not remove it
    let o = with(&["--process-tree"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(d.join("t.csv").is_file() && d.join("t.caarea").is_file());
    assert_eq!(std::fs::read_to_string(d.join("t.procs.csv")).unwrap(), "kept");
    let _ = std::fs::remove_dir_all(&d);
}

/// Every option that cannot be honoured stops the command before anything is read or
/// written, with a numbered error on the standard error and exit code 2. Nothing is taken
/// as a default in silence: not a value that cannot be read, not an option that has no
/// effect in the way caarea was asked to run.
#[test]
fn an_option_that_cannot_be_honoured_ends_with_its_number_and_exit_code_2() {
    let d = std::env::temp_dir().join(format!("caarea_args_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("ev")).unwrap();
    std::fs::write(d.join("ev").join("readme.txt"), "nothing to read").unwrap();
    std::fs::write(d.join("there.csv"), "kept").unwrap();
    let (ev, out, there) = (d.join("ev"), d.join("t.csv"), d.join("there.csv"));
    let (ev, out, there) = (ev.to_str().unwrap(), out.to_str().unwrap(), there.to_str().unwrap());
    let missing = d.join("none").join("t.csv");
    let (missing, no_dir) = (missing.to_str().unwrap(), d.join("none"));
    let no_dir = no_dir.to_str().unwrap();
    let evidence_file = d.join("ev").join("readme.txt");
    let evidence_file = evidence_file.to_str().unwrap();
    let dotted_out = d.join(".").join("t.csv").display().to_string();
    let up_out = d.join("ev").join("..").join("t.csv").display().to_string();
    let dotted_evidence = d.join("ev").join(".").join("readme.txt").display().to_string();
    let call = |args: &[&str], env: &[(&str, &str)]| {
        let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_caarea"));
        c.args(args).env_remove("RAYON_NUM_THREADS");
        for (k, v) in env {
            c.env(k, v);
        }
        let o = c.output().unwrap();
        (o.status.code().unwrap_or(-1), String::from_utf8_lossy(&o.stdout).to_string(), String::from_utf8_lossy(&o.stderr).to_string())
    };
    let run = ["-d", ev, "-o", out, "--silent"];
    let with = |extra: &[&str]| -> Vec<String> { run.iter().chain(extra).map(|s| s.to_string()).collect() };
    let own = |args: &[&str]| -> Vec<String> { args.iter().map(|s| s.to_string()).collect() };
    let t = "2026-11-03T09:00:00Z";
    // (the arguments, the code, a word of the message that names what was wrong)
    let cases: Vec<(Vec<String>, &str, &str)> = vec![
        // the command line itself
        (with(&["--bogus"]), "E-ARG-01", "--bogus"),
        (with(&["--threads", "many"]), "E-ARG-01", "--threads"),
        (with(&["-m", "cloud"]), "E-ARG-01", "cloud"),
        (with(&["--priority", "high"]), "E-ARG-01", "high"),
        (with(&["--ui-view", "hunt"]), "E-ARG-01", "--ui"),
        (with(&["--state-part", "procs"]), "E-ARG-04", "--state"),
        (with(&["--agentc00pr-name", "x"]), "E-ARG-01", "--to-agentc00pr"),
        (with(&["--hunt-from", "2026-11-01"]), "E-ARG-01", "--hunt"),
        // a moment that cannot be read, two ends the wrong way round
        (with(&["--start-time", "yesterday"]), "E-ARG-02", "--start-time"),
        (with(&["--end-time", "32/13/2026"]), "E-ARG-02", "--end-time"),
        (with(&["--toi", "noon"]), "E-ARG-02", "--toi"),
        (with(&["--start-time", "2026-11-05", "--end-time", "2026-11-01"]), "E-ARG-02", "after"),
        (with(&["--hunt", "--hunt-from", "last week"]), "E-ARG-02", "--hunt-from"),
        (with(&["--hunt", "--hunt-to", "soon"]), "E-ARG-02", "--hunt-to"),
        (with(&["--hunt", "--hunt-from", "2026-11-05", "--hunt-to", "2026-11-01"]), "E-ARG-02", "after"),
        // the width of the window around --toi
        (with(&["--toi", t, "--toi-window", "abc"]), "E-ARG-03", "--toi-window"),
        (with(&["--toi", t, "-w", "NaN"]), "E-ARG-03", "--toi-window"),
        (with(&["--toi", t, "-w=-2"]), "E-ARG-03", "--toi-window"),
        (with(&["--toi", t, "-w", "inf"]), "E-ARG-03", "--toi-window"),
        (with(&["--toi-window", "6"]), "E-ARG-03", "--toi"),
        // an option with nothing to act on
        (with(&["--toi", t, "--start-time", "2026-11-01"]), "E-ARG-04", "--toi cannot"),
        (with(&["--hunt-output", there, "--overwrite"]), "E-ARG-04", "--hunt-output"),
        (own(&["--state", there, "--hunt"]), "E-ARG-04", "--hunt"),
        (own(&["--state", there, "-o", out]), "E-ARG-04", "--output"),
        (own(&["--state", there, "--overwrite"]), "E-ARG-04", "--overwrite"),
        (own(&["--state", there, "--threads", "2"]), "E-ARG-04", "--threads"),
        (own(&["--ui", "--ui-renderer", "picture", "--ui-shot", missing, "-o", out]), "E-ARG-04", "--output"),
        (own(&["--ui", "--ui-renderer", "picture", "--ui-shot", missing, "--hunt"]), "E-ARG-04", "--hunt"),
        (own(&["--ui", "--ui-renderer", "picture", "--ui-shot", missing, "--toi", t]), "E-ARG-04", "--toi"),
        (own(&["--to-agentc00pr", no_dir, "--ui-timeline", there, "--carve"]), "E-ARG-04", "--carve"),
        (own(&["--ui-timeline", there]), "E-ARG-04", "--ui-timeline"),
        // the zone
        (with(&["--tz", "Mars/Olympus"]), "E-ARG-05", "--tz"),
        // a value out of what the option takes
        (with(&["--threads", "0"]), "E-ARG-06", "--threads"),
        #[cfg(feature = "ui")]
        (own(&["--ui", "--ui-renderer", "picture", "--ui-shot", missing, "--ui-shot-scale", "0"]), "E-ARG-06", "--ui-shot-scale"),
        #[cfg(feature = "ui")]
        (own(&["--ui", "--ui-renderer", "picture", "--ui-shot", missing, "--ui-shot-scale", "NaN"]), "E-ARG-06", "--ui-shot-scale"),
        #[cfg(feature = "ui")]
        (own(&["--ui", "--ui-renderer", "picture", "--ui-shot", missing, "--ui-shot-after=-1"]), "E-ARG-06", "--ui-shot-after"),
        #[cfg(feature = "ui")]
        (own(&["--ui", "--ui-renderer", "picture", "--ui-shot", missing, "--ui-shot-size", "big"]), "E-ARG-06", "--ui-shot-size"),
        #[cfg(feature = "ui")]
        (own(&["--ui", "--ui-renderer", "picture", "--ui-shot", missing, "--ui-event", ",,,,,"]), "E-ARG-06", "--ui-event"),
        #[cfg(feature = "ui")]
        (own(&["--ui", "--ui-renderer", "picture", "--ui-shot", missing, "--ui-events-file", missing]), "E-ARG-06", "--ui-events-file"),
        #[cfg(feature = "ui")]
        (own(&["--ui", "--ui-renderer", "picture", "--ui-shot", missing, "--ui-filter", "nonsense"]), "E-ARG-06", "--ui-filter"),
        (own(&["--state", there, "--state-add", "caarea:n"]), "E-ARG-06", "--state-add"),
        // the evidence and the place of the output
        (own(&["-o", out]), "E-ARG-07", "-d"),
        (own(&["-d", ev]), "E-ARG-07", "--output"),
        (own(&[]), "E-ARG-07", "--output"),
        (own(&["-d", no_dir, "-o", out]), "E-ARG-07", "none"),
        (own(&["-f", missing, "-o", out]), "E-ARG-07", "none"),
        (own(&["-d", ev, "-o", missing]), "E-ARG-07", "none"),
        (with(&["--process-tree-output", missing]), "E-ARG-07", "none"),
        (with(&["--hunt", "--hunt-output", missing]), "E-ARG-07", "none"),
        (with(&["--hunt", "--hunt-output", ev, "--overwrite"]), "E-ARG-07", "--hunt-output"),
        (with(&["--process-tree-output", out]), "E-ARG-07", "--process-tree-output"),
        (with(&["--hunt", "--hunt-output", out]), "E-ARG-07", "--hunt-output"),
        (with(&["--hunt", "--hunt-output", there, "--process-tree-output", there, "--overwrite"]), "E-ARG-07", "--hunt-output"),
        // one file written two ways is still one file
        (with(&["--hunt", "--hunt-output", &dotted_out]), "E-ARG-07", "--hunt-output"),
        (with(&["--process-tree-output", &up_out]), "E-ARG-07", "--process-tree-output"),
        // the evidence itself, --overwrite or not
        (own(&["-f", evidence_file, "-o", evidence_file, "--overwrite"]), "E-ARG-09", "evidence file"),
        (own(&["-f", evidence_file, "-o", &dotted_evidence]), "E-ARG-09", "evidence file"),
        (own(&["-d", ev, "-o", evidence_file, "--overwrite"]), "E-ARG-09", "evidence folder"),
        (with(&["--hunt", "--hunt-output", evidence_file, "--overwrite"]), "E-ARG-09", "evidence folder"),
        // a file that is there and no --overwrite
        (own(&["-d", ev, "-o", there]), "E-ARG-08", "--overwrite"),
        (with(&["--process-tree-output", there]), "E-ARG-08", "--overwrite"),
        (with(&["--hunt", "--hunt-output", there]), "E-ARG-08", "--overwrite"),
    ];
    let mut wrong = Vec::new();
    for (args, code, word) in &cases {
        let args: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
        let (exit, said, err) = call(&args, &[]);
        // exit code 2, its code and what was wrong on the standard error, once, and nothing said
        if exit != 2 || !err.contains(&format!("[{code}]")) || !err.contains(word) || err.matches("[E-ARG-").count() != 1 || !said.is_empty() {
            wrong.push(format!("{:?} should end with 2 and say [{code}] and `{word}`: exit {exit}\n{said}{err}", &args[..]));
        }
    }
    assert!(wrong.is_empty(), "{} of {} cases:\n{}", wrong.len(), cases.len(), wrong.join("\n"));
    // a variable of the environment that sets the threads, and cannot be read
    let (exit, _, err) = call(&run, &[("RAYON_NUM_THREADS", "many")]);
    assert!(exit == 2 && err.contains("[E-ARG-06]") && err.contains("RAYON_NUM_THREADS"), "{exit} {err}");
    // none of them wrote, removed or changed anything
    assert!(!d.join("t.csv").exists() && !d.join("t.caarea").exists() && !d.join("none").exists());
    assert_eq!(std::fs::read_to_string(d.join("there.csv")).unwrap(), "kept");
    assert_eq!(std::fs::read_to_string(d.join("ev").join("readme.txt")).unwrap(), "nothing to read", "the evidence is untouched");
    // --help and --version are no error; each code is in the help, with what it means
    let (exit, help, _) = call(&["--help"], &[]);
    assert_eq!(exit, 0);
    for code in ["E-ARG-01", "E-ARG-02", "E-ARG-03", "E-ARG-04", "E-ARG-05", "E-ARG-06", "E-ARG-07", "E-ARG-08", "E-ARG-09"] {
        assert!(help.contains(code), "--help does not explain {code}");
    }
    assert!(help.contains("Exit code") || help.contains("exit code"), "--help says the exit codes");
    assert_eq!(call(&["--version"], &[]).0, 0);
    // and what can be honoured still runs: the same command with good values
    let (exit, _, err) = call(&with(&["--toi", t, "-w", "0.5", "--tz", "-05:00", "--threads", "2", "--hunt", "--hunt-from", "2026-11-01", "--hunt-to", "2026-11-05", "-m", "linux"]).iter().map(|s| s.as_str()).collect::<Vec<_>>(), &[("RAYON_NUM_THREADS", "2")]);
    assert_eq!(exit, 0, "{err}");
    assert!(d.join("t.csv").is_file());
    let _ = std::fs::remove_dir_all(&d);
}

#[cfg(not(feature = "ui"))]
#[test]
fn a_build_without_the_window_explains_which_commands_need_it() {
    for (args, reason) in [(vec!["--ui"], "without the window"), (vec!["--to-agentc00pr", "case", "--ui-timeline", "WS01.csv"], "no window")] {
        let o = std::process::Command::new(env!("CARGO_BIN_EXE_caarea")).args(&args).output().unwrap();
        assert_eq!(o.status.code(), Some(1), "{args:?}");
        assert!(o.stdout.is_empty());
        assert!(String::from_utf8_lossy(&o.stderr).contains(reason), "{args:?}");
    }
}

/// `--to-agentc00pr`: what the window's "agentc00pr" does, from the command line. A script in
/// the place of agentc00pr writes down what it is asked.
#[cfg(all(unix, feature = "ui"))]
#[test]
fn a_timeline_is_taken_to_agentc00pr_from_the_command_line() {
    use std::os::unix::fs::PermissionsExt;
    let d = std::env::temp_dir().join(format!("caarea_toagent_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("case")).unwrap();
    let asked = d.join("asked.txt");
    let fake = d.join("agentc00pr");
    std::fs::write(&fake, format!("#!/bin/sh\necho \"$@\" >> '{}'\n", asked.display())).unwrap();
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    let csv = d.join("t.csv");
    std::fs::write(&csv, "timestamp\n").unwrap();
    let run = |args: &[&str]| {
        let o = std::process::Command::new(env!("CARGO_BIN_EXE_caarea")).env("AGENTC00PR_EXE", &fake).args(args).output().unwrap();
        (o.status.success(), format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)))
    };
    let wait = |lines: usize| {
        for _ in 0..100 {
            if std::fs::read_to_string(&asked).map(|s| s.lines().count() >= lines).unwrap_or(false) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        std::fs::read_to_string(&asked).unwrap_or_default()
    };
    // a folder that is not a case: the case is made, the timeline added, the window opened
    let folder = d.join("case");
    let (ok, said) = run(&["--to-agentc00pr", folder.to_str().unwrap(), "--agentc00pr-name", "Intrusion", "--ui-timeline", csv.to_str().unwrap()]);
    assert!(ok && said.contains("\"Intrusion\""), "{said}");
    let lines = wait(2);
    let mut lines = lines.lines();
    let (added, opened) = (lines.next().unwrap(), lines.next().unwrap());
    assert!(added.contains("--new-case Intrusion") && added.contains("--add") && added.contains("t.csv") && added.contains("--scan"), "{added}");
    assert!(opened.contains("--panel investigate") && opened.contains("--load-all"), "{opened}");
    // a timeline the case names already is not added again
    std::fs::write(folder.join("case.json"), format!("{{\"evidence\":[{{\"original_path\":{:?}}}]}}", std::fs::canonicalize(&csv).unwrap())).unwrap();
    let (ok, said) = run(&["--to-agentc00pr", folder.to_str().unwrap(), "--ui-timeline", csv.to_str().unwrap()]);
    assert!(ok && said.contains("already has"), "{said}");
    assert_eq!(wait(3).lines().count(), 3, "only the window is asked for");
    // what cannot be done is said
    let before = wait(3);
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_caarea")).env("AGENTC00PR_EXE", &fake).args(["--to-agentc00pr", folder.to_str().unwrap(), "--ui-timeline", d.join("none.csv").to_str().unwrap()]).output().unwrap();
    let said = String::from_utf8_lossy(&o.stderr);
    assert!(o.status.code() == Some(2) && said.contains("[E-ARG-07]") && said.contains("no such timeline") && !said.contains("Error: ❌"), "a timeline that is not there is an option that cannot be honoured: {said}");
    assert_eq!(wait(3), before, "and agentc00pr is not asked anything");
    let (ok, said) = run(&["--ui-timeline", csv.to_str().unwrap()]);
    assert!(!ok && said.contains("--ui-timeline"), "{said}");
    let _ = std::fs::remove_dir_all(&d);
}

/// `--to-agentc00pr` against agentc00pr itself, built in the folder next to this one: the
/// case is made with the timeline in it, a second run adds nothing, a second timeline is
/// added, and the window it opens holds the rows. agentc00pr's settings and cache go to a
/// temporary folder, and its window is drawn to a picture (`--renderer picture --shot`):
/// no window is opened and the settings of the person who runs this are not touched.
#[cfg(all(unix, feature = "ui"))]
#[test]
#[ignore = "needs a companion AgentC00pr build (AGENTC00PR_EXE)"]
fn a_timeline_is_taken_to_the_real_agentc00pr() {
    use std::os::unix::fs::PermissionsExt;
    let real = std::env::var_os("AGENTC00PR_EXE").map(std::path::PathBuf::from).unwrap_or_else(|| {
        let profile = if cfg!(debug_assertions) { "debug" } else { "release" };
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../agentc00pr/target").join(profile).join("agentc00pr")
    });
    assert!(real.is_file(), "{} is not there: build agentc00pr first", real.display());
    let d = std::env::temp_dir().join(format!("caarea_realagent_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    for sub in ["ev", "cfg", "cache"] {
        std::fs::create_dir_all(d.join(sub)).unwrap();
    }
    // agentc00pr as it is, but for the call that opens its window: that one draws a picture
    let (calls, shot) = (d.join("calls.txt"), d.join("window.png"));
    let wrapper = d.join("agentc00pr");
    std::fs::write(
        &wrapper,
        format!("#!/bin/sh\necho \"$@\" >> '{calls}'\nfor a in \"$@\"; do\n  if [ \"$a\" = \"--panel\" ]; then\n    exec '{real}' \"$@\" --renderer picture --shot '{shot}' --shot-after 1\n  fi\ndone\nexec '{real}' \"$@\"\n", calls = calls.display(), real = real.display(), shot = shot.display()),
    )
    .unwrap();
    std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755)).unwrap();
    let caarea = |args: &[&str]| {
        let o = std::process::Command::new(env!("CARGO_BIN_EXE_caarea")).env("AGENTC00PR_EXE", &wrapper).env("AGENTC00PR_CONFIG_DIR", d.join("cfg")).env("AGENTC00PR_CACHE_DIR", d.join("cache")).env_remove("AGENTC00PR_CASE").args(args).output().unwrap();
        (o.status.code().unwrap_or(-1), format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)))
    };
    // a timeline of one process start, written by caarea itself
    std::fs::write(d.join("ev").join("audit.log"), "type=SYSCALL msg=audit(1762160400.100:1): arch=c000003e syscall=59 success=yes exit=0 a0=1 a1=0 a2=0 a3=a items=2 ppid=1 pid=100 auid=1000 uid=1000 gid=1000 euid=1000 suid=1000 fsuid=1000 egid=1000 sgid=1000 fsgid=1000 tty=pts0 ses=3 comm=\"bash\" exe=\"/bin/bash\" key=\"exec\"\ntype=EXECVE msg=audit(1762160400.100:1): argc=1 a0=\"/bin/bash\"\n").unwrap();
    let (csv, second) = (d.join("WS01.csv"), d.join("SRV01.csv"));
    let (exit, said) = caarea(&["-d", d.join("ev").to_str().unwrap(), "-o", csv.to_str().unwrap(), "-m", "linux", "--silent"]);
    assert_eq!(exit, 0, "{said}");
    std::fs::copy(&csv, &second).unwrap();
    let case = d.join("case");
    let picture = |after: usize| {
        // the window call returns at once: its picture is there when agentc00pr has drawn it
        for _ in 0..600 {
            if shot.is_file() && std::fs::read_to_string(&calls).map(|c| c.lines().filter(|l| l.contains("--panel")).count() >= after).unwrap_or(false) {
                return std::fs::metadata(&shot).unwrap().len();
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        panic!("agentc00pr drew no picture of its window: {}", std::fs::read_to_string(&calls).unwrap_or_default());
    };
    let evidence = || -> Vec<(String, String)> {
        let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(case.join("case.json")).unwrap()).unwrap();
        v["evidence"].as_array().unwrap().iter().map(|e| (e["original_path"].as_str().unwrap_or("").rsplit('/').next().unwrap().to_string(), e["csv_tool"].as_str().unwrap_or("").to_string())).collect()
    };
    // a folder that is no case: made, named, with the timeline known as caarea's
    let (exit, said) = caarea(&["--to-agentc00pr", case.to_str().unwrap(), "--agentc00pr-name", "acme", "--ui-timeline", csv.to_str().unwrap()]);
    assert!(exit == 0 && said.contains("case \"acme\" made") && said.contains("1 timeline(s)"), "{exit} {said}");
    assert_eq!(evidence(), [("WS01.csv".to_string(), "caarea".to_string())]);
    assert!(picture(1) > 10_000, "the window was drawn");
    std::fs::remove_file(&shot).unwrap();
    // the same again: nothing added
    let (exit, said) = caarea(&["--to-agentc00pr", case.to_str().unwrap(), "--ui-timeline", csv.to_str().unwrap()]);
    assert!(exit == 0 && said.contains("already has"), "{exit} {said}");
    picture(2);
    std::fs::remove_file(&shot).unwrap();
    // a second timeline: that one alone is added
    // (while the window of the run before is closing, agentc00pr refuses to write the case
    // under it, and caarea says so: waited for, as a person would)
    let mut tries = 0;
    let (exit, said) = loop {
        let (exit, said) = caarea(&["--to-agentc00pr", case.to_str().unwrap(), "--ui-timeline", csv.to_str().unwrap(), "--ui-timeline", second.to_str().unwrap()]);
        tries += 1;
        if !(exit == 1 && said.contains("open in a window of agentc00pr")) || tries == 100 {
            break (exit, said);
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    };
    assert!(exit == 0 && said.contains("1 timeline(s) added"), "{exit} {said}");
    assert_eq!(evidence().iter().map(|e| e.0.as_str()).collect::<Vec<_>>(), ["WS01.csv", "SRV01.csv"]);
    picture(3);
    // The picture can reach disk just before the renderer releases the case.
    let marker = case.join("staging/jobs.json");
    for _ in 0..100 {
        if !marker.exists() { break; }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(!marker.exists(), "the renderer must release the case on close");
    // Both files contain the very same Linux execution. An exact visit to one
    // must not match the other, in memory or in a mapped timeline.
    let (t, errors) = caarea::ui::data::Timeline::load(&[csv.clone(), second.clone()]);
    assert!(errors.is_empty());
    assert_eq!(t.rows.len(), 2);
    for picked in [vec![1usize], vec![0, 1]] {
        let (_, events) = caarea::ui::selection::selection(&t, &picked).unwrap();
        let selection = d.join("visit.txt");
        std::fs::write(&selection, events.join("\n")).unwrap();
        for mapped in [false, true] {
            let output = d.join(format!("rows-{}-{mapped}.csv", picked.len()));
            let mut query = std::process::Command::new(&real);
            query.env("AGENTC00PR_CONFIG_DIR", d.join("cfg")).env("AGENTC00PR_CACHE_DIR", d.join("cache"))
                .arg("--case").arg(&case).arg("--rows").arg(&output).arg("--events-file").arg(&selection);
            if mapped { query.arg("--timeline-on-disk"); }
            let answer = query.output().unwrap();
            assert!(answer.status.success(), "{}", String::from_utf8_lossy(&answer.stderr));
            let out = std::fs::read_to_string(&output).unwrap();
            assert_eq!(out.lines().count(), 1 + picked.len(), "{out}");
        }
    }
    let asked = std::fs::read_to_string(&calls).unwrap();
    let adds: Vec<&str> = asked.lines().filter(|l| l.contains("--add")).collect();
    assert!(adds[0].contains("--new-case acme") && adds[0].contains("WS01.csv"), "{asked}");
    assert!(adds.len() >= 2 && adds[1..].iter().all(|l| l.contains("SRV01.csv") && !l.contains("WS01.csv") && !l.contains("--new-case")), "the timeline the case has is not added again: {asked}");
    assert!(d.join("cfg").join("config.toml").is_file(), "agentc00pr kept its settings in the folder given");
    let _ = std::fs::remove_dir_all(&d);
}

/// `--tz -05:00`: a zone west of UTC starts with a hyphen and is still the value of `--tz`.
#[test]
fn a_time_zone_west_of_utc_is_taken_as_the_value_of_tz() {
    let d = std::env::temp_dir().join(format!("caarea_tzneg_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("ev")).unwrap();
    let out = d.join("o.csv");
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_caarea")).args(["-d", d.join("ev").to_str().unwrap(), "-o", out.to_str().unwrap(), "--tz", "-05:00", "--silent"]).output().unwrap();
    let said = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
    assert!(!said.contains("unexpected argument"), "{said}");
    let _ = std::fs::remove_dir_all(&d);
}

/// A file given with -f says its computer or none: a shell history (no host in it) is
/// `Unknown` and said with W-HOST-01, never the host of an etc/hostname beside it nor the name
/// of its folder; a syslog line keeps the host it names. --hostname names the first only, and
/// is refused without -f or with no computer name.
#[test]
fn a_file_given_alone_says_its_own_computer_or_none_and_hostname_names_the_rest() {
    let d = std::env::temp_dir().join(format!("caarea_fhost_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    let ev = d.join("FOLDERHOST");
    std::fs::create_dir_all(ev.join("etc")).unwrap();
    std::fs::write(ev.join("etc").join("hostname"), "FILEHOST\n").unwrap();
    std::fs::write(ev.join(".bash_history"), "#1766224800\nwhoami\n#1766224860\nid\n").unwrap();
    std::fs::write(ev.join("auth.log"), "Dec 20 10:00:00 web01 sudo:   alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/id\n").unwrap();
    let hist = ev.join(".bash_history");
    let auth = ev.join("auth.log");
    let run = |extra: &[&str], out: &str| {
        let mut args = vec!["-f", hist.to_str().unwrap(), "-f", auth.to_str().unwrap(), "-o", out, "--overwrite", "--silent"];
        args.extend_from_slice(extra);
        let o = std::process::Command::new(env!("CARGO_BIN_EXE_caarea")).args(&args).output().unwrap();
        (o.status.code().unwrap_or(-1), String::from_utf8_lossy(&o.stderr).to_string())
    };
    // the computer of each row by the file it came from
    let hosts = |out: &Path| -> Vec<(String, String)> {
        let text = std::fs::read_to_string(out).unwrap();
        let rows = csv_rows(&text);
        let at = |name: &str| rows[0].iter().position(|h| h == name).unwrap();
        let (c, s) = (at("computer"), at("source_file"));
        let mut v: Vec<(String, String)> = rows[1..].iter().map(|r| (r[s].clone(), r[c].clone())).collect();
        v.sort();
        v.dedup();
        v
    };

    let out = d.join("plain.csv");
    let (code, err) = run(&[], out.to_str().unwrap());
    assert_eq!(code, 0, "{err}");
    let said = hosts(&out);
    assert!(said.contains(&(".bash_history".to_string(), "Unknown".to_string())), "{said:?}");
    assert!(said.contains(&("auth.log".to_string(), "web01".to_string())), "{said:?}");
    assert!(!said.iter().any(|(_, h)| h == "FILEHOST" || h == "FOLDERHOST"), "{said:?}");
    let warned: Vec<&str> = err.lines().filter(|l| l.starts_with("[W-HOST-01]")).collect();
    assert_eq!(warned.len(), 1, "{err}");
    assert!(warned[0].contains(".bash_history") && warned[0].contains("2 row(s)") && warned[0].contains("--hostname"), "{err}");

    let out = d.join("named.csv");
    let (code, err) = run(&["--hostname", "SRV09"], out.to_str().unwrap());
    assert_eq!(code, 0, "{err}");
    assert!(!err.contains("W-HOST-01"), "{err}");
    let said = hosts(&out);
    assert!(said.contains(&(".bash_history".to_string(), "SRV09".to_string())), "{said:?}");
    assert!(said.contains(&("auth.log".to_string(), "web01".to_string())), "{said:?}");
    assert!(!said.iter().any(|(_, h)| h == "Unknown"), "{said:?}");

    for (bad, code) in [("WS 01", "E-ARG-06"), ("Unknown", "E-ARG-06"), ("", "E-ARG-06")] {
        let (rc, err) = run(&["--hostname", bad], d.join("bad.csv").to_str().unwrap());
        assert_eq!(rc, 2, "{bad}: {err}");
        assert!(err.contains(code), "{bad}: {err}");
    }
    assert!(!d.join("bad.csv").exists());
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_caarea"))
        .args(["-d", ev.to_str().unwrap(), "-o", d.join("dir.csv").to_str().unwrap(), "--hostname", "SRV09", "--silent"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("[E-ARG-04]"), "{}", String::from_utf8_lossy(&o.stderr));
    let _ = std::fs::remove_dir_all(&d);
}

/// The records of a CSV text, quotes and doubled quotes read, a newline inside quotes kept.
fn csv_rows(text: &str) -> Vec<Vec<String>> {
    let (mut rows, mut row, mut field, mut quoted) = (Vec::new(), Vec::new(), String::new(), false);
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        match (ch, quoted) {
            ('"', true) if chars.peek() == Some(&'"') => { chars.next(); field.push('"'); }
            ('"', _) => quoted = !quoted,
            (',', false) => row.push(std::mem::take(&mut field)),
            ('\r', false) => {}
            ('\n', false) => { row.push(std::mem::take(&mut field)); rows.push(std::mem::take(&mut row)); }
            (c, _) => field.push(c),
        }
    }
    if !field.is_empty() || !row.is_empty() { row.push(field); rows.push(row); }
    rows
}
