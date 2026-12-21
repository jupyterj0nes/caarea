use caarea::parsers::evtx::Event;
use caarea::parsers::registry::parse_registry_file;
use caarea::timeline::create_timeline;
use caarea::utils::{escape_csv, filter_by_toi, filetime_to_iso, resolve_sid};
use std::path::Path;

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

/// `--to-agentc00pr`: what the window's "agentc00pr" does, from the command line. A script in
/// the place of agentc00pr writes down what it is asked.
#[cfg(unix)]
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
    let (ok, said) = run(&["--to-agentc00pr", folder.to_str().unwrap(), "--ui-timeline", d.join("none.csv").to_str().unwrap()]);
    assert!(!ok && said.contains("no such timeline"), "{said}");
    let (ok, said) = run(&["--ui-timeline", csv.to_str().unwrap()]);
    assert!(!ok && said.contains("--ui-timeline"), "{said}");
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
