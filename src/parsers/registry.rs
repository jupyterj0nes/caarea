use chrono::Local;
use indicatif::{ProgressBar, ProgressStyle};
use rayon::prelude::*;
use sootmark_registry::{amcache, bam, mru, persistence, programs, shimcache, system, tasks, userassist, Data, Hive};
use std::collections::{HashMap, HashSet};
use std::error::Error;
use std::fs;
use std::path::Path;

use crate::parsers::evtx::Event;
use crate::utils::{filetime_to_iso, is_registry_hive, resolve_sid};

/// Logs a message with Caarea branding and a human-readable timestamp
fn log_message(silent: bool, message: &str) {
    if !silent {
        let timestamp = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        println!("[CAAREA {}] {}", timestamp, message);
    }
}

/// The user a hive belongs to, from where it sits or how it was named:
/// `Users\john\NTUSER.DAT` is john's, and so is `john_NTUSER.DAT`, the name a hive staged out
/// of an image is given. Only the hive's own name is taken off, so a user called `svc_backup`,
/// `anne-marie` or `c` keeps the whole name.
fn infer_user_from_path(path: &Path) -> Option<String> {
    let comps = crate::utils::path_parts(path);
    let n = comps.len();
    let filename = comps.last()?.clone();
    let lower_name = filename.to_lowercase();
    let is_profiles = |c: &str| c.eq_ignore_ascii_case("Users") || c.eq_ignore_ascii_case("Documents and Settings");

    // UsrClass.dat sits four folders down the profile: Users\<user>\AppData\Local\Microsoft\Windows
    if lower_name == "usrclass.dat" && n >= 7 && is_profiles(&comps[n - 7]) && comps[n - 2].eq_ignore_ascii_case("Windows") && comps[n - 3].eq_ignore_ascii_case("Microsoft") {
        return Some(comps[n - 6].clone());
    }
    // Check parent directory if filename is standard NTUSER.DAT or UsrClass.dat
    if lower_name == "ntuser.dat" || lower_name == "usrclass.dat" {
        // the folder it is in, when that is a profile and not `Users` itself or a drive
        return n.checked_sub(2).map(|i| comps[i].clone()).filter(|parent| !is_profiles(parent) && !parent.ends_with(':'));
    }

    // Names given to a hive taken out of its folder: `<user>_NTUSER.DAT`, `<user>-UsrClass.dat`
    for hive in ["ntuser.dat", "usrclass.dat"] {
        if lower_name.ends_with(hive) {
            let user = &filename[..filename.len() - hive.len()];
            let user = user.strip_suffix(['_', '-']).unwrap_or(user);
            return Some(user.to_string()).filter(|u| !u.is_empty());
        }
    }
    // ... or the other way round: `NTUSER_<user>.DAT`
    for hive in ["ntuser", "usrclass"] {
        if lower_name.starts_with(hive) {
            let rest = filename[hive.len()..].strip_prefix(['_', '-'])?;
            let lower_rest = rest.to_lowercase();
            let user = [".dat", ".hve"].iter().find(|ext| lower_rest.ends_with(*ext)).map(|ext| &rest[..rest.len() - ext.len()]).unwrap_or(rest);
            return Some(user.to_string()).filter(|u| !u.is_empty());
        }
    }

    None
}

/// True for the SYSTEM hive (also in reconstructed names such as `HOST_SYSTEM`)
pub fn is_system_hive_name(path: &Path) -> bool {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_uppercase())
        .unwrap_or_default();
    name == "SYSTEM" || name.ends_with("_SYSTEM") || name.ends_with("-SYSTEM")
}

/// The account in a task's `Author`, when it is one: `DOMAIN\user`, or a SID. Anything else
/// (a company name, a resource reference, a bare word) is not known to be a user.
fn account_of_author(author: &str) -> Option<String> {
    let a = author.trim();
    if a.starts_with("S-1-") && a[4..].bytes().all(|b| b.is_ascii_digit() || b == b'-') {
        return Some(resolve_sid(a));
    }
    let (domain, user) = a.split_once('\\')?;
    let plain = |t: &str| !t.is_empty() && !t.contains(['\\', '/', '%', '$', '(', ')', ',', '@', ':']);
    (plain(domain) && plain(user)).then(|| a.to_string())
}

/// The row of one Amcache entry.
///
/// Its time is the last write of the entry's key: the one time Amcache itself stamps, when
/// the inventory wrote the entry down. That is when Windows took note of the file (because it
/// ran, or because the compatibility inventory walked the disk): the file was on the machine
/// then, which is not proof that it ran, and the command line says so. The dates Amcache
/// copied from the file (the link date of its PE header, its modification and creation times,
/// a program's install date) say nothing of the entry: they are written in the text, never
/// used as the time of the row.
///
/// The command line starts with `SHA1: ..., Class: ...` and what the row means comes after
/// ` | `; the clean reference compares the part before it (`hunt::clean::identity`).
fn amcache_event(entry: &amcache::Entry, computer: &str) -> Option<Event> {
    let timestamp = filetime_to_iso(entry.last_written)?;
    let path = entry.get("LowerCaseLongPath").or_else(|| entry.get("FullPath")).or_else(|| entry.get("FilePaths")).unwrap_or(&entry.key);
    let sha1 = entry.get("SHA1").or_else(|| entry.get("FileId")).map(crate::parsers::syscache::file_id_sha1);
    let what = match entry.class {
        amcache::Class::File => "the file was on the machine and was inventoried, which is not proof that it ran",
        amcache::Class::Program => "the program was installed and was inventoried, which is not proof that it ran",
        amcache::Class::Shortcut => "the shortcut was in the Start menu and was inventoried, which is not proof that its target ran",
        amcache::Class::DriverBinary => "the driver was on the machine and was inventoried, which is not proof that it was loaded",
        amcache::Class::DriverPackage => "the driver package was on the machine and was inventoried",
        amcache::Class::DevicePnp | amcache::Class::DeviceContainer => "the device was known to the machine and was inventoried",
    };
    let mut said = format!("SHA1: {}, Class: {} | Amcache entry written at this time (key last write): {}", sha1.as_deref().unwrap_or("N/A"), entry.class.name(), what);
    // the dates of the file itself, as Amcache copied them
    let dates = [
        ("link date", entry.link_date().or_else(|| entry.unix_time("DriverTimeStamp"))),
        ("file modified", entry.filetime("FileModified")),
        ("file created", entry.filetime("FileCreated")),
        ("installed", entry.install_date()),
    ];
    for (name, time) in dates {
        if let Some(iso) = time.and_then(filetime_to_iso) {
            said.push_str(&format!("; {} {}", name, iso));
        }
    }
    Some(Event {
        source_file: String::new(),
        timestamp,
        computer: computer.to_string(),
        artifact: format!("registry:amcache:{}", entry.class.name()),
        event_id: 0,
        pid: 0,
        subject_username: String::new(),
        target_username: String::new(),
        processname: path.to_string(),
        commandline: Some(said),
        parentprocessname: String::new(),
        meta: None,
    })
}

/// One value of Office's `TrustRecords`: the FILETIME at which the document was trusted
/// (its first eight bytes) and what the user allowed. The last four bytes are `FF FF FF 7F`
/// when "Enable Content" was pressed, which is what lets macros run; anything else is a
/// document taken out of Protected View for editing.
fn trust_record(data: &[u8]) -> (Option<u64>, &'static str) {
    let time = data.get(..8).map(|b| u64::from_le_bytes(b.try_into().unwrap())).filter(|&t| t != 0);
    let what = match data.len().checked_sub(4).and_then(|at| data.get(at..)) {
        Some([0xFF, 0xFF, 0xFF, 0x7F]) => "Trusted Document / Macro Execution Enabled",
        Some(_) => "Trusted Document / Editing Enabled (content not enabled)",
        None => "Trusted Document",
    };
    (time, what)
}

/// A transaction log or a saved copy of a hive (`SYSTEM.LOG1`, `NTUSER.DAT.LOG2`, `.SAV`): it
/// starts with `regf` as a hive does, and belongs with its hive, which replays it.
pub fn is_transaction_log_name(name: &str) -> bool {
    let n = name.to_uppercase();
    // by its ending, not by `.LOG` anywhere: the hive of a profile called `j.logan` is
    // staged as `j.logan_NTUSER.DAT`
    n.ends_with(".LOG") || n.ends_with(".LOG1") || n.ends_with(".LOG2") || n.ends_with(".SAV")
}

/// The names a hive goes by: `SYSTEM`, `SOFTWARE`, `NTUSER.DAT`, anything `.HVE`.
pub(crate) fn is_standard_hive_name(name: &str) -> bool {
    let filename = name.to_uppercase();
    // `ntuser.ini`, `ntuser.pol` and the transaction files of the kernel (`.blf`,
    // `.regtrans-ms`) sit beside the hive and are not one
    if [".INI", ".POL", ".BLF", ".REGTRANS-MS"].iter().any(|e| filename.ends_with(e)) {
        return false;
    }
    filename == "SYSTEM"
        || filename == "SOFTWARE"
        || filename == "SAM"
        || filename == "SECURITY"
        || filename == "DEFAULT"
        || filename.ends_with("NTUSER.DAT")
        || filename.ends_with("USRCLASS.DAT")
        || filename.ends_with("AMCACHE.HVE")
        || filename.ends_with(".HVE")
        || filename.contains("NTUSER")
        || filename.contains("USRCLASS")
}

/// Is this name settled for the registry family without opening the file: a hive's name, or
/// a transaction log's (never parsed on its own)?
pub fn is_hive_or_log_name(name: &str) -> bool {
    is_transaction_log_name(name) || is_standard_hive_name(name)
}

/// Reads the computer name stored in a SYSTEM hive, if any
pub fn detect_computer_name(path: &Path) -> Option<String> {
    let raw = fs::read(path).ok()?;
    if !is_registry_hive(&raw) {
        return None;
    }
    let data = crate::parsers::tx_log::replay_hive_logs(path, &raw, true);
    let hive = Hive::parse(&data[..]).ok()?;
    let identity = system::identity(&hive);
    identity
        .entries
        .first()
        .and_then(|id| id.computer_name.as_ref().map(|c| c.name.clone()))
        .filter(|n| !n.trim().is_empty())
}

/// Parses an offline Windows Registry hive file and extracts forensic execution artifacts
pub fn parse_registry_file(file_path: &Path, silent: bool) -> Result<Vec<Event>, Box<dyn Error>> {
    parse_registry_file_with_defaults(file_path, silent, None)
}

/// Same as [`parse_registry_file`] with a fallback computer name for hives that do not carry
/// one themselves (NTUSER.DAT, UsrClass.dat, SOFTWARE, Amcache.hve), typically taken from the
/// SYSTEM hive collected alongside.
pub fn parse_registry_file_with_defaults(
    file_path: &Path,
    silent: bool,
    default_computer: Option<&str>,
) -> Result<Vec<Event>, Box<dyn Error>> {
    let raw_data = fs::read(file_path)?;
    if !is_registry_hive(&raw_data) {
        return Ok(vec![]);
    }

    // 🔄 Automatically detect and replay transaction logs (.LOG, .LOG1, .LOG2) in memory
    let data = crate::parsers::tx_log::replay_hive_logs(file_path, &raw_data, silent);

    let hive = Hive::parse(&data[..]).map_err(|e| format!("Failed to parse registry hive: {}", e))?;
    let mut events = Vec::new();

    // Determine computer name and user SID mappings from SYSTEM / SOFTWARE identity if available
    let identity_found = system::identity(&hive);
    let id_opt = identity_found.entries.first();

    let mut computer_name = default_computer.unwrap_or("Unknown").to_string();
    let mut sid_to_user: HashMap<String, String> = HashMap::new();

    if let Some(id) = id_opt {
        if let Some(ref comp) = id.computer_name {
            computer_name = comp.name.clone();
        }

        // Map user profile SIDs to username from ProfileImagePath (e.g. C:\Users\anitkuma -> anitkuma)
        for profile in &id.profiles {
            let mut username = profile.sid.clone();
            if let Some(ref img_path) = profile.image_path {
                if let Some(inferred) = img_path.rsplit('\\').next() {
                    if !inferred.is_empty() {
                        username = inferred.to_string();
                    }
                }
            }
            sid_to_user.insert(profile.sid.clone(), username.clone());

            // Extract logon event if available
            if let Some(loaded_ft) = profile.loaded {
                if let Some(ts) = filetime_to_iso(loaded_ft) {
                    events.push(Event {
                        source_file: String::new(),
                        timestamp: ts,
                        computer: computer_name.clone(),
                        artifact: "registry:profile_logon".to_string(),
                        event_id: 0,
                        pid: 0,
                        subject_username: username.clone(),
                        target_username: username.clone(),
                        processname: "UserLogon".to_string(),
                        commandline: Some(format!("Profile SID: {}, Path: {:?}", profile.sid, profile.image_path)),
                        parentprocessname: "winlogon.exe".to_string(),
                        meta: None,
                    });
                }
            }

            // Extract logoff event if available
            if let Some(unloaded_ft) = profile.unloaded {
                if let Some(ts) = filetime_to_iso(unloaded_ft) {
                    events.push(Event {
                        source_file: String::new(),
                        timestamp: ts,
                        computer: computer_name.clone(),
                        artifact: "registry:profile_logoff".to_string(),
                        event_id: 0,
                        pid: 0,
                        subject_username: username.clone(),
                        target_username: username,
                        processname: "UserLogoff".to_string(),
                        commandline: Some(format!("Profile SID: {}, Path: {:?}", profile.sid, profile.image_path)),
                        parentprocessname: "winlogon.exe".to_string(),
                        meta: None,
                    });
                }
            }
        }
    }

    let user_from_filename = infer_user_from_path(file_path);

    // ==========================================
    // 1. BAM / DAM (Background / Desktop Activity Moderator)
    // ==========================================
    if let Ok(Some(current_cs)) = hive.current_control_set() {
        if let Ok(bam_entries) = bam::entries(&hive, &current_cs) {
            for entry in bam_entries {
                if let Some(timestamp) = filetime_to_iso(entry.last_run) {
                    let user = sid_to_user
                        .get(&entry.sid)
                        .cloned()
                        .unwrap_or_else(|| resolve_sid(&entry.sid));

                    events.push(Event {
                        source_file: String::new(),
                        timestamp,
                        computer: computer_name.clone(),
                        artifact: format!("registry:{}", entry.service), // "registry:bam" or "registry:dam"
                        event_id: 0,
                        pid: 0,
                        subject_username: user.clone(),
                        target_username: user,
                        processname: entry.program.clone(),
                        commandline: Some(format!("Key: {}", entry.key)),
                        parentprocessname: String::new(),
                        meta: None,
                    });
                }
            }
        }

        // ==========================================
        // 2. ShimCache / AppCompatCache
        // ==========================================
        let appcompat_path = format!(r"{}\Control\Session Manager\AppCompatCache", current_cs);
        if let Ok(Some(key)) = hive.open(&appcompat_path) {
            if let Ok(Some(val)) = key.value("AppCompatCache") {
                if let Data::Bytes(bytes) = val.data() {
                    if let Ok((_format, shim_entries)) = shimcache::parse(&bytes) {
                        for entry in shim_entries {
                            if let Some(timestamp) = filetime_to_iso(entry.last_modified) {
                                let exec_str = match entry.executed {
                                    Some(true) => "Executed: True",
                                    Some(false) => "Executed: False",
                                    None => "Executed: Unknown/NotRecorded",
                                };
                                events.push(Event {
                                    source_file: String::new(),
                                    timestamp,
                                    computer: computer_name.clone(),
                                    artifact: "registry:shimcache".to_string(),
                                    event_id: 0,
                                    pid: 0,
                                    subject_username: String::new(),
                                    target_username: String::new(),
                                    processname: entry.path.clone(),
                                    commandline: Some(format!("Position: {}, {}", entry.position, exec_str)),
                                    parentprocessname: String::new(),
                                    meta: None,
                                });
                            }
                        }
                    }
                }
            }
        }

        // ==========================================
        // 3. Services Execution / Persistence
        // ==========================================
        let services_path = format!(r"{}\Services", current_cs);
        if let Ok(Some(services_key)) = hive.open(&services_path) {
            if let Ok(subkeys) = services_key.subkeys() {
                for svc_key in subkeys {
                    let svc_name = svc_key.name.clone();
                    let mut image_path = None;
                    let mut service_dll = None;
                    let mut display_name = None;

                    if let Ok(Some(val)) = svc_key.value("ImagePath") {
                        if let Data::String(s) = val.data() {
                            image_path = Some(s);
                        }
                    }
                    if let Ok(Some(val)) = svc_key.value("DisplayName") {
                        if let Data::String(s) = val.data() {
                            display_name = Some(s);
                        }
                    }
                    if let Ok(Some(params)) = svc_key.subkey("Parameters") {
                        if let Ok(Some(val)) = params.value("ServiceDll") {
                            if let Data::String(s) = val.data() {
                                service_dll = Some(s);
                            }
                        }
                    }

                    if image_path.is_some() || service_dll.is_some() {
                        if let Some(timestamp) = filetime_to_iso(svc_key.last_written) {
                            let proc_name = image_path.unwrap_or_else(|| service_dll.clone().unwrap_or_default());
                            let details = format!(
                                "Service: {}, Display: {}, Dll: {}",
                                svc_name,
                                display_name.as_deref().unwrap_or("N/A"),
                                service_dll.as_deref().unwrap_or("N/A")
                            );
                            events.push(Event {
                                source_file: String::new(),
                                timestamp,
                                computer: computer_name.clone(),
                                artifact: "registry:services".to_string(),
                                event_id: 0,
                                pid: 0,
                                subject_username: String::new(),
                                target_username: String::new(),
                                processname: proc_name,
                                commandline: Some(details),
                                parentprocessname: "services.exe".to_string(),
                                meta: None,
                            });
                        }
                    }
                }
            }
        }
    }

    // ==========================================
    // 4. UserAssist (NTUSER.DAT)
    // ==========================================
    // The user of a row is the profile the hive was found in. A hive that names no profile
    // (SOFTWARE, SYSTEM, a user hive taken out of its folder under a bare name) gives rows
    // without a user: nothing in the hive says who.
    let user_name = user_from_filename.clone().unwrap_or_default();
    if let Ok(Some(ua_key)) = hive.open(r"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist") {
        if let Ok(guid_keys) = ua_key.subkeys() {
            for guid_key in guid_keys {
                if let Ok(Some(count_key)) = guid_key.subkey("Count") {
                    if let Ok(values) = count_key.values() {
                        for val in values.into_iter().flatten() {
                            if let Data::Bytes(bytes) = val.data() {
                                if let Some(counts) = userassist::counts(&bytes) {
                                    if counts.last_run > 0 {
                                        if let Some(timestamp) = filetime_to_iso(counts.last_run) {
                                            let decoded = userassist::decode(&val.name);
                                            let resolved_path = userassist::path(&decoded);
                                            let details = format!(
                                                "RunCount: {}, FocusCount: {:?}, FocusMs: {:?}",
                                                counts.run_count, counts.focus_count, counts.focus_ms
                                            );

                                            events.push(Event {
                                                source_file: String::new(),
                                                timestamp,
                                                computer: computer_name.clone(),
                                                artifact: "registry:userassist".to_string(),
                                                event_id: 0,
                                                pid: 0,
                                                subject_username: user_name.clone(),
                                                target_username: user_name.clone(),
                                                processname: resolved_path,
                                                commandline: Some(details),
                                                parentprocessname: "explorer.exe".to_string(),
                                                meta: None,
                                            });
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // ==========================================
    // 5. MRU (RunMRU, RecentDocs, TypedPaths)
    // ==========================================
    let mru_found = mru::entries(&hive);
    for entry in mru_found.entries {
        if let Some(timestamp) = filetime_to_iso(entry.key_last_written) {
            let artifact_name = match entry.list {
                mru::List::RunMru => "registry:runmru",
                mru::List::RecentDocs => "registry:recentdocs",
                mru::List::TypedPaths => "registry:typedpaths",
                mru::List::WordWheelQuery => "registry:wordwheelquery",
            };
            events.push(Event {
                source_file: String::new(),
                timestamp,
                computer: computer_name.clone(),
                artifact: artifact_name.to_string(),
                event_id: 0,
                pid: 0,
                subject_username: user_name.clone(),
                target_username: user_name.clone(),
                processname: entry.text.clone(),
                commandline: Some(format!("List: {:?}, Position: {:?}, Key: {}", entry.list, entry.position, entry.key)),
                parentprocessname: "explorer.exe".to_string(),
                meta: None,
            });
        }
    }

    // ==========================================
    // 6. Run & RunOnce Keys (SOFTWARE / NTUSER.DAT)
    // ==========================================
    let run_paths = [
        r"Software\Microsoft\Windows\CurrentVersion\Run",
        r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        r"Microsoft\Windows\CurrentVersion\Run",
        r"Microsoft\Windows\CurrentVersion\RunOnce",
        r"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run",
        r"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
        r"Wow6432Node\Microsoft\Windows\CurrentVersion\Run",
        r"Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
    ];

    for path in run_paths {
        if let Ok(Some(key)) = hive.open(path) {
            if let Some(timestamp) = filetime_to_iso(key.last_written) {
                if let Ok(values) = key.values() {
                    for val in values.into_iter().flatten() {
                        let mut cmd_str = String::new();
                        if let Data::String(s) = val.data() {
                            cmd_str = s;
                        }
                        if !cmd_str.is_empty() {
                            events.push(Event {
                                source_file: String::new(),
                                timestamp: timestamp.clone(),
                                computer: computer_name.clone(),
                                artifact: "registry:runkeys".to_string(),
                                event_id: 0,
                                pid: 0,
                                subject_username: user_name.clone(),
                                target_username: user_name.clone(),
                                processname: val.name.clone(),
                                commandline: Some(format!("Key: {}\\{}, Cmd: {}", path, val.name, cmd_str)),
                                parentprocessname: "explorer.exe".to_string(),
                                meta: None,
                            });
                        }
                    }
                }
            }
        }
    }

    // ==========================================
    // 6b. MUICache (UsrClass.dat) and the Program Compatibility Assistant store (NTUSER.DAT):
    //     programs launched by the user, keyed by path. Only the key time is known.
    // ==========================================
    let mui_paths = [
        r"Local Settings\Software\Microsoft\Windows\Shell\MuiCache",
        r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache",
    ];
    for path in mui_paths {
        if let Ok(Some(key)) = hive.open(path) {
            if let (Some(timestamp), Ok(values)) = (filetime_to_iso(key.last_written), key.values()) {
                let mut seen: HashSet<String> = HashSet::new();
                for val in values.into_iter().flatten() {
                    let name = val.name.clone();
                    let lower = name.to_ascii_lowercase();
                    let (exe, what) = if let Some(p) = lower.strip_suffix(".friendlyappname") {
                        (name[..p.len()].to_string(), "FriendlyAppName")
                    } else if let Some(p) = lower.strip_suffix(".applicationcompany") {
                        (name[..p.len()].to_string(), "ApplicationCompany")
                    } else {
                        continue;
                    };
                    if !seen.insert(exe.to_ascii_lowercase()) {
                        continue;
                    }
                    let label = match val.data() {
                        Data::String(s) => s,
                        _ => String::new(),
                    };
                    events.push(Event {
                        source_file: String::new(),
                        timestamp: timestamp.clone(),
                        computer: computer_name.clone(),
                        artifact: "registry:muicache".to_string(),
                        event_id: 0,
                        pid: 0,
                        subject_username: user_name.clone(),
                        target_username: user_name.clone(),
                        processname: exe,
                        commandline: Some(format!("MUICache {}: {} (key time)", what, label)),
                        parentprocessname: "explorer.exe".to_string(),
                        meta: None,
                    });
                }
            }
        }
    }
    let pca_store = r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store";
    if let Ok(Some(key)) = hive.open(pca_store) {
        if let (Some(timestamp), Ok(values)) = (filetime_to_iso(key.last_written), key.values()) {
            for val in values.into_iter().flatten() {
                let name = val.name.clone();
                if name.is_empty() {
                    continue;
                }
                events.push(Event {
                    source_file: String::new(),
                    timestamp: timestamp.clone(),
                    computer: computer_name.clone(),
                    artifact: "registry:pca_store".to_string(),
                    event_id: 0,
                    pid: 0,
                    subject_username: user_name.clone(),
                    target_username: user_name.clone(),
                    processname: name,
                    commandline: Some("Program Compatibility Assistant store entry (key time)".to_string()),
                    parentprocessname: "PcaSvc".to_string(),
                    meta: None,
                });
            }
        }
    }

    // ==========================================
    // 6c. RecentApps (Windows 10 1607-1709), FeatureUsage (1903+) and the
    //     CapabilityAccessManager consent store (camera, microphone, location use per app)
    // ==========================================
    if let Ok(Some(ra)) = hive.open(r"Software\Microsoft\Windows\CurrentVersion\Search\RecentApps") {
        if let Ok(apps) = ra.subkeys() {
            for app in apps {
                let mut app_id = String::new();
                let mut last: Option<u64> = None;
                let mut count: u32 = 0;
                if let Ok(values) = app.values() {
                    for v in values.into_iter().flatten() {
                        match (v.name.as_str(), v.data()) {
                            ("AppId", Data::String(s)) => app_id = s,
                            ("LastAccessedTime", Data::Qword(q)) => last = Some(q),
                            ("LastAccessedTime", Data::Bytes(b)) if b.len() >= 8 => last = Some(u64::from_le_bytes(b[..8].try_into().unwrap())),
                            ("LaunchCount", Data::Dword(d)) => count = d,
                            _ => {}
                        }
                    }
                }
                if let Some(ts) = last.and_then(filetime_to_iso) {
                    if !app_id.is_empty() {
                        events.push(Event {
                            source_file: String::new(),
                            timestamp: ts,
                            computer: computer_name.clone(),
                            artifact: "registry:recentapps".to_string(),
                            event_id: 0,
                            pid: 0,
                            subject_username: user_name.clone(),
                            target_username: user_name.clone(),
                            processname: app_id.clone(),
                            commandline: Some(format!("RecentApps last access (launch count {})", count)),
                            parentprocessname: "explorer.exe".to_string(),
                            meta: None,
                        });
                    }
                }
            }
        }
    }
    for (sub, what) in [("AppSwitched", "app switched to"), ("AppLaunch", "app launched"), ("ShowJumpView", "jump list opened"), ("AppBadgeUpdated", "badge updated")] {
        let path = format!(r"Software\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage\{}", sub);
        if let Ok(Some(key)) = hive.open(&path) {
            if let (Some(ts), Ok(values)) = (filetime_to_iso(key.last_written), key.values()) {
                for v in values.into_iter().flatten() {
                    let n = if let Data::Dword(d) = v.data() { d } else { 0 };
                    if v.name.is_empty() {
                        continue;
                    }
                    events.push(Event {
                        source_file: String::new(),
                        timestamp: ts.clone(),
                        computer: computer_name.clone(),
                        artifact: "registry:featureusage".to_string(),
                        event_id: 0,
                        pid: 0,
                        subject_username: user_name.clone(),
                        target_username: user_name.clone(),
                        processname: v.name.clone(),
                        commandline: Some(format!("FeatureUsage {}: {} time(s) (key time)", what, n)),
                        parentprocessname: "explorer.exe".to_string(),
                        meta: None,
                    });
                }
            }
        }
    }
    for root in [
        r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore",
        r"Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore",
    ] {
        if let Ok(Some(store)) = hive.open(root) {
            if let Ok(caps) = store.subkeys() {
                for cap in caps {
                    let Ok(Some(nonpackaged)) = hive.open(&format!("{}\\{}\\NonPackaged", root, cap.name)) else { continue };
                    let Ok(apps) = nonpackaged.subkeys() else { continue };
                    for app in apps {
                        let exe = app.name.replace('#', "\\");
                        let mut start: Option<u64> = None;
                        let mut stop: Option<u64> = None;
                        if let Ok(values) = app.values() {
                            for v in values.into_iter().flatten() {
                                let q = match v.data() {
                                    Data::Qword(q) => q,
                                    Data::Bytes(b) if b.len() >= 8 => u64::from_le_bytes(b[..8].try_into().unwrap()),
                                    _ => continue,
                                };
                                match v.name.as_str() {
                                    "LastUsedTimeStart" => start = Some(q),
                                    "LastUsedTimeStop" => stop = Some(q),
                                    _ => {}
                                }
                            }
                        }
                        if let Some(ts) = start.and_then(filetime_to_iso) {
                            let until = stop.and_then(filetime_to_iso).unwrap_or_else(|| "still in use".to_string());
                            events.push(Event {
                                source_file: String::new(),
                                timestamp: ts,
                                computer: computer_name.clone(),
                                artifact: "registry:capability_access".to_string(),
                                event_id: 0,
                                pid: 0,
                                subject_username: user_name.clone(),
                                target_username: user_name.clone(),
                                processname: exe.clone(),
                                commandline: Some(format!("Used {} (until {})", cap.name, until)),
                                parentprocessname: "CapabilityAccessManager".to_string(),
                                meta: None,
                            });
                        }
                    }
                }
            }
        }
    }

    // ==========================================
    // 7. Scheduled Tasks (TaskCache in SOFTWARE)
    // ==========================================
    let tasks_found = tasks::tasks(&hive);
    for task in tasks_found.entries {
        let mut action_cmd = String::new();
        let mut action_prog = String::new();

        if let Some(tasks::Actions::Decoded { actions, .. }) = &task.actions {
            // a task can hold several actions: the row is named after the first program and
            // its command line carries every one, in the order the task runs them
            let mut every: Vec<String> = Vec::new();
            for action in actions {
                if let tasks::Action::Exec { command, arguments, .. } = action {
                    if action_prog.is_empty() {
                        action_prog = command.clone();
                    }
                    every.push(format!("{} {}", command, arguments).trim().to_string());
                }
            }
            action_cmd = every.join(" ; ");
        }

        // `Author` is free text: an account for a task somebody registered, a company name or
        // a resource reference (`$(@%SystemRoot%\system32\x.dll,-600)`) for the ones Windows
        // and installers ship. Only an account goes to the user column.
        let author = task.author.as_deref().and_then(account_of_author).unwrap_or_default();
        if let Some(dyn_info) = task.dynamic {
            if let Some(ts) = filetime_to_iso(dyn_info.last_start) {
                let proc = if !action_prog.is_empty() { action_prog.clone() } else { task.path.clone() };
                events.push(Event {
                    source_file: String::new(),
                    timestamp: ts,
                    computer: computer_name.clone(),
                    artifact: "registry:tasks:last_start".to_string(),
                    event_id: 0,
                    pid: 0,
                    subject_username: author.clone(),
                    target_username: String::new(),
                    processname: proc,
                    commandline: Some(format!("Task: {}, Actions: {}", task.path, action_cmd)),
                    parentprocessname: "taskeng.exe".to_string(),
                    meta: None,
                });
            }

            if let Some(ts_reg) = filetime_to_iso(dyn_info.registered) {
                let proc = if !action_prog.is_empty() { action_prog } else { task.path.clone() };
                events.push(Event {
                    source_file: String::new(),
                    timestamp: ts_reg,
                    computer: computer_name.clone(),
                    artifact: "registry:tasks:registered".to_string(),
                    event_id: 0,
                    pid: 0,
                    subject_username: author,
                    target_username: String::new(),
                    processname: proc,
                    commandline: Some(format!("Task: {}, Actions: {}", task.path, action_cmd)),
                    parentprocessname: "schtasks.exe".to_string(),
                    meta: None,
                });
            }
        }
    }

    // ==========================================
    // 8. Persistence (Winlogon, IFEO, SilentProcessExit, AppInit)
    // ==========================================
    let pers_found = persistence::entries(&hive);
    for entry in pers_found.entries {
        if entry.deviates {
            if let Some(timestamp) = filetime_to_iso(entry.key_last_written) {
                events.push(Event {
                    source_file: String::new(),
                    timestamp,
                    computer: computer_name.clone(),
                    artifact: format!("registry:persistence:{}", entry.mechanism.name()),
                    event_id: 0,
                    pid: 0,
                    subject_username: String::new(),
                    target_username: String::new(),
                    processname: entry.value.clone(),
                    commandline: Some(format!("Key: {}, Data: {}", entry.key, entry.data)),
                    parentprocessname: String::new(),
                    meta: None,
                });
            }
        }
    }

    // ==========================================
    // 9. Installed Programs (Uninstall in SOFTWARE / NTUSER.DAT)
    // ==========================================
    let progs_found = programs::programs(&hive);
    for prog in progs_found.entries {
        let ft = prog
            .install_date()
            .and_then(|st| st.wall_clock_filetime())
            .unwrap_or(prog.key_last_written);

        if let Some(timestamp) = filetime_to_iso(ft) {
            let proc_name = prog
                .display_name
                .clone()
                .unwrap_or_else(|| prog.key_name.clone());
            let details = format!(
                "Version: {}, Publisher: {}, Uninstall: {}",
                prog.display_version.as_deref().unwrap_or("N/A"),
                prog.publisher.as_deref().unwrap_or("N/A"),
                prog.uninstall_string.as_deref().unwrap_or("N/A")
            );

            events.push(Event {
                source_file: String::new(),
                timestamp,
                computer: computer_name.clone(),
                artifact: "registry:installed_program".to_string(),
                event_id: 0,
                pid: 0,
                subject_username: if prog.user { user_name.clone() } else { String::new() },
                target_username: String::new(),
                processname: proc_name,
                commandline: Some(details),
                parentprocessname: "installer".to_string(),
                meta: None,
            });
        }
    }

    // ==========================================
    // 10. Amcache.hve (Applications, Executables & SHA-1)
    // ==========================================
    if let Ok(Some(amcache_data)) = amcache::read(&hive) {
        events.extend(amcache_data.entries.iter().filter_map(|entry| amcache_event(entry, &computer_name)));
    }

    // ==========================================
    // 11. Microsoft Office TrustRecords (Macros / Trusted Documents)
    // ==========================================
    if let Ok(Some(office_key)) = hive.open(r"Software\Microsoft\Office") {
        if let Ok(versions) = office_key.subkeys() {
            for ver_key in versions {
                if let Ok(apps) = ver_key.subkeys() {
                    for app_key in apps {
                        let tr_path = format!(
                            r"Software\Microsoft\Office\{}\{}\Security\Trusted Documents\TrustRecords",
                            ver_key.name, app_key.name
                        );
                        if let Ok(Some(tr_key)) = hive.open(&tr_path) {
                            if let Some(key_time) = filetime_to_iso(tr_key.last_written) {
                                if let Ok(values) = tr_key.values() {
                                    for val in values.into_iter().flatten() {
                                        // each record is its own FILETIME (when the document was
                                        // trusted) and, in its last four bytes, what was allowed
                                        let (own_time, what) = match val.data() {
                                            Data::Bytes(b) => trust_record(&b),
                                            _ => (None, "Trusted Document"),
                                        };
                                        let timestamp = own_time.and_then(filetime_to_iso).unwrap_or_else(|| key_time.clone());
                                        events.push(Event {
                                            source_file: String::new(),
                                            timestamp,
                                            computer: computer_name.clone(),
                                            artifact: "registry:msoffice:trustrecords".to_string(),
                                            event_id: 0,
                                            pid: 0,
                                            subject_username: user_name.clone(),
                                            target_username: user_name.clone(),
                                            processname: val.name.clone(),
                                            commandline: Some(format!("Office: {}/{} {}", ver_key.name, app_key.name, what)),
                                            parentprocessname: format!("{}.exe", app_key.name),
                                            meta: None,
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // ==========================================
    // 12. Smaller traces of a program having run under a user, or on the machine. Each is a
    //     key or a value named after the program; the time is the key's last write.
    // ==========================================
    let mut small = |artifact: &str, time: u64, program: String, said: String, parent: &str, user: &str| {
        if let Some(timestamp) = filetime_to_iso(time) {
            events.push(Event {
                source_file: String::new(),
                timestamp,
                computer: computer_name.clone(),
                artifact: artifact.to_string(),
                event_id: 0,
                pid: 0,
                subject_username: user.to_string(),
                target_username: String::new(),
                processname: program,
                commandline: Some(said),
                parentprocessname: parent.to_string(),
                meta: None,
            });
        }
    };
    // Sysinternals: each tool keeps `EulaAccepted` under a key of its own, written the first
    // time this user ran it (PsExec, ProcDump, SDelete...)
    if let Ok(Some(key)) = hive.open(r"Software\Sysinternals") {
        if let Ok(tools) = key.subkeys() {
            for tool in tools {
                let accepted = tool.values().map(|vs| vs.into_iter().flatten().any(|v| v.name.eq_ignore_ascii_case("EulaAccepted"))).unwrap_or(false);
                if accepted {
                    small("registry:sysinternals", tool.last_written, tool.name.clone(), format!("Sysinternals {}: licence accepted, which the tool asks the first time a user runs it", tool.name), "", &user_name);
                }
            }
        }
    }
    // compatibility layers and the Compatibility Assistant's persisted list: values named
    // after the full path of a program
    for (path, artifact, what) in [
        (r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers", "registry:appcompat:layers", "Compatibility layer set for the program"),
        (r"Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers", "registry:appcompat:layers", "Compatibility layer set for the program (machine-wide)"),
        (r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Persisted", "registry:pca_persisted", "Program Compatibility Assistant: program seen running"),
    ] {
        if let Ok(Some(key)) = hive.open(path) {
            if let Ok(values) = key.values() {
                for val in values.into_iter().flatten() {
                    if !val.name.contains('\\') {
                        continue;
                    }
                    let flags = match val.data() {
                        Data::String(text) if !text.trim().is_empty() => format!(": {}", text.trim()),
                        _ => String::new(),
                    };
                    small(artifact, key.last_written, val.name.clone(), format!("{}{} (key time: the last change to the list)", what, flags), "", &user_name);
                }
            }
        }
    }
    // Remote Desktop client: one key per host this user connected to with mstsc
    if let Ok(Some(key)) = hive.open(r"Software\Microsoft\Terminal Server Client\Servers") {
        if let Ok(servers) = key.subkeys() {
            for server in servers {
                let hint = server
                    .values()
                    .ok()
                    .and_then(|vs| vs.into_iter().flatten().find(|v| v.name.eq_ignore_ascii_case("UsernameHint")).and_then(|v| match v.data() {
                        Data::String(text) => Some(text),
                        _ => None,
                    }))
                    .unwrap_or_default();
                let said = if hint.is_empty() { format!("Remote Desktop to {}", server.name) } else { format!("Remote Desktop to {} as {}", server.name, hint) };
                small("registry:rdp_client", server.last_written, "mstsc.exe".to_string(), said, "", &user_name);
            }
        }
    }
    // Open / Save dialogs: the programs that showed one, most recent first
    for path in [
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\LastVisitedPidlMRU",
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\LastVisitedPidlMRULegacy",
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\LastVisitedMRU",
    ] {
        if let Ok(Some(key)) = hive.open(path) {
            if let Ok(values) = key.values() {
                let values: Vec<_> = values.into_iter().flatten().collect();
                // MRUListEx: the value names as u32, most recent first, ended by 0xFFFFFFFF
                let order: Vec<String> = values
                    .iter()
                    .find(|v| v.name.eq_ignore_ascii_case("MRUListEx"))
                    .and_then(|v| match v.data() {
                        Data::Bytes(b) => Some(b.chunks_exact(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).take_while(|n| *n != u32::MAX).map(|n| n.to_string()).collect()),
                        _ => None,
                    })
                    .unwrap_or_default();
                for val in &values {
                    let Data::Bytes(b) = val.data() else { continue };
                    if val.name.eq_ignore_ascii_case("MRUListEx") {
                        continue;
                    }
                    // the program's file name, UTF-16, ended by a NUL; the folder follows
                    let units: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|u| *u != 0).collect();
                    let program = String::from_utf16_lossy(&units);
                    if program.len() < 3 || !program.contains('.') || program.chars().any(|c| c.is_control()) {
                        continue;
                    }
                    let said = match order.iter().position(|n| *n == val.name) {
                        Some(0) => "Open / Save dialog shown by this program: the most recent of the list, at the key time".to_string(),
                        Some(pos) => format!("Open / Save dialog shown by this program (position {} of the list: before the key time)", pos),
                        None => "Open / Save dialog shown by this program (before the key time)".to_string(),
                    };
                    small("registry:lastvisitedmru", key.last_written, program, said, "explorer.exe", &user_name);
                }
            }
        }
    }
    // Tracing: a key `<program>_RASAPI32` is made the first time a program loads the
    // remote-access API, which anything that talks HTTP through WinINet does
    if let Ok(Some(key)) = hive.open(r"Microsoft\Tracing") {
        if let Ok(programs) = key.subkeys() {
            for program in programs {
                let Some(name) = program.name.strip_suffix("_RASAPI32") else { continue };
                small("registry:tracing", program.last_written, format!("{}.exe", name.trim_end_matches(".exe")), "Tracing key of the remote-access API made for this program: it ran and used the network".to_string(), "", "");
            }
        }
    }
    drop(small);

    // Freed cells: keys and values deleted from the hive but not yet overwritten
    let source = file_path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    if crate::parsers::syscache::is_syscache_name(&source) {
        events.extend(crate::parsers::syscache::events(&hive, &computer_name, &source));
    }
    let (recovered, deleted_keys, orphan_values) =
        crate::parsers::registry_deleted::events_for_hive(&data[..], &computer_name, &user_name, &source);
    if deleted_keys > 0 || orphan_values > 0 {
        log_message(
            silent,
            &format!(
                "  ♻️ {}: {} deleted key(s), {} freed value(s) -> {} recovered execution rows",
                source,
                deleted_keys,
                orphan_values,
                recovered.len()
            ),
        );
    }
    events.extend(recovered);

    events.sort_by(|a, b| a.timestamp.cmp(&b.timestamp));
    print_registry_statistics(file_path, &events, silent);

    Ok(events)
}

/// Scans a directory for Windows Registry hive files, sorted. Links to folders are followed
/// once each and cannot loop (`utils::walk_tree`).
pub fn find_registry_files(target: &Path) -> Vec<String> {
    if target.is_file() {
        return if is_likely_registry_file(target) { vec![target.to_string_lossy().to_string()] } else { Vec::new() };
    }
    if target.is_dir() {
        return registry_files_in(&crate::parsers::scope::Listing::of(target, None));
    }
    Vec::new()
}

/// The hives of a folder already walked: by name, or by their first bytes when the name says
/// nothing. Transaction logs are left to their hives.
pub fn registry_files_in(listing: &crate::parsers::scope::Listing) -> Vec<String> {
    listing
        .files
        .iter()
        .filter(|f| {
            let name = f.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
            !is_transaction_log_name(&name) && (is_standard_hive_name(&name) || listing.sniffed(f) == Some(crate::utils::Sniffed::Hive))
        })
        .map(|f| f.to_string_lossy().to_string())
        .collect()
}

/// Quick check if a file might be a Windows Registry hive by name or header signature
fn is_likely_registry_file(path: &Path) -> bool {
    let filename = match path.file_name() {
        Some(name) => name.to_string_lossy().to_string(),
        None => return false,
    };

    // Ignore known transaction logs and backup files
    if is_transaction_log_name(&filename) {
        return false;
    }
    if is_standard_hive_name(&filename) {
        return true;
    }

    // Fallback: Check magic bytes if file can be opened and read
    crate::utils::sniff_file(path) == Some(crate::utils::Sniffed::Hive)
}

/// Processes a Registry target (single file or recursive directory) and returns extracted events
pub fn process_registry_target(target: &Path, silent: bool) -> Result<Vec<Event>, Box<dyn Error>> {
    process_registry_target_with_hint(target, silent, None)
}

/// Same as [`process_registry_target`] with a hostname hint discovered during ingestion (triage
/// package name). The computer name stored in a SYSTEM hive found alongside still wins.
pub fn process_registry_target_with_hint(
    target: &Path,
    silent: bool,
    hint: Option<&str>,
) -> Result<Vec<Event>, Box<dyn Error>> {
    if target.is_dir() {
        return process_registry_listing(&crate::parsers::scope::Listing::of(target, hint), silent);
    }
    let mut all_events = Vec::new();
    if target.is_file() {
        all_events = parse_registry_file_with_defaults(target, silent, hint)?;
        crate::utils::stamp_source_file(&mut all_events, &crate::utils::source_file_name(target, target));
    }
    Ok(all_events)
}

/// [`process_registry_target_with_hint`] on a folder already walked.
pub fn process_registry_listing(listing: &crate::parsers::scope::Listing, silent: bool) -> Result<Vec<Event>, Box<dyn Error>> {
    let target = listing.root.as_path();
    let mut all_events = Vec::new();
    {
        log_message(silent, &format!("Scanning directory for Registry hives: {}", target.display()));
        let reg_files = registry_files_in(listing);
        log_message(silent, &format!("Found {} Registry hive files", reg_files.len()));

        if reg_files.is_empty() {
            return Ok(all_events);
        }

        // The SYSTEM hive is the only one that knows the computer name: the events of
        // NTUSER.DAT / SOFTWARE / Amcache take the name of the nearest SYSTEM hive above them
        // in the tree (`scope`), so two hosts in one folder keep their own; the name learnt
        // from the package is used when the tree holds no SYSTEM hive.
        let hosts = listing.windows_hosts();
        let has_name = hosts.summary() != "Unknown";
        if has_name {
            log_message(silent, &format!("🖥️ Computer name for hives in this target: {}", hosts.summary()));
        }
        let default_for = |path: &Path| -> Option<&str> { hosts.named(path).or(listing.hint.as_deref()) };

        let pb = ProgressBar::new(reg_files.len() as u64);
        pb.set_style(
            ProgressStyle::default_bar()
                .template("[{elapsed_precise}] {bar:40.green/blue} {pos}/{len} {msg}")
                .unwrap(),
        );

        // One hive per thread, in the waves the memory budget allows (`threads::waves`), each
        // collected in file order.
        let sizes = crate::threads::sizes_of(&reg_files);
        let waves = crate::threads::waves(&sizes, crate::threads::HIVE_COST_PER_BYTE, crate::threads::file_budget(), crate::threads::workers());
        if waves.len() > 1 {
            log_message(silent, &format!("Memory budget: {} hives parsed in {} waves", reg_files.len(), waves.len()));
        }
        for wave in waves {
            let files = &reg_files[wave];
            let processed: Vec<Vec<Event>> = crate::threads::on_idle_cores(|| files
                .par_iter()
                .filter_map(|file| {
                    let path = Path::new(file);
                    log_message(silent, &format!("Processing Registry hive: {}", path.display()));
                    let res = match parse_registry_file_with_defaults(path, silent, default_for(path)) {
                        Ok(mut events) => {
                            crate::utils::stamp_source_file(&mut events, &crate::utils::source_file_name(target, path));
                            Some(events)
                        }
                        Err(e) => {
                            log_message(silent, &format!("⚠️ Warning: cannot parse hive {}: {}", path.display(), e));
                            None
                        }
                    };
                    pb.inc(1);
                    res
                })
                .collect());
            all_events.extend(processed.into_iter().flatten());
        }

        pb.finish_and_clear();
    }

    Ok(all_events)
}

/// Backward compatibility entry point
pub fn parse_registry(file_path: &str, silent: bool) -> Result<Vec<Event>, Box<dyn Error>> {
    parse_registry_file(Path::new(file_path), silent)
}

/// Prints statistics for a processed Registry hive
fn print_registry_statistics(file_path: &Path, events: &[Event], silent: bool) {
    if events.is_empty() {
        log_message(silent, &format!("No relevant execution events found in: {}", file_path.display()));
        return;
    }

    let first_event = &events.first().unwrap().timestamp;
    let last_event = &events.last().unwrap().timestamp;
    let total_events = events.len();

    let unique_artifacts: HashSet<_> = events.iter().map(|e| e.artifact.clone()).collect();
    let unique_users: HashSet<_> = events.iter().map(|e| e.subject_username.clone()).collect();

    log_message(silent, &format!(
        "\nSTATS Registry Analysis: {}\n\
        ├─ First Event: {}\n\
        ├─ Last Event: {}\n\
        ├─ Total Events: {}\n\
        ├─ Unique Users: {}\n\
        ├─ Unique Artifacts: {:?}\n\
        └─────────────────────────\n",
        file_path.display(),
        first_event,
        last_event,
        total_events,
        unique_users.len(),
        unique_artifacts
    ));
}

/// A hive made for a test: keys with a last-write time, values and subkeys, written as
/// Windows lays them out (`regf` base block, one `hbin`, `nk` / `vk` / `li` cells).
#[cfg(test)]
pub(crate) mod testhive {
    pub struct K {
        pub name: String,
        pub written: u64,
        pub values: Vec<(String, u32, Vec<u8>)>,
        pub subs: Vec<K>,
    }

    pub fn key(name: &str, written: u64) -> K {
        K { name: name.to_string(), written, values: Vec::new(), subs: Vec::new() }
    }

    impl K {
        pub fn sub(mut self, k: K) -> K {
            self.subs.push(k);
            self
        }
        /// A `REG_SZ` value.
        pub fn sz(mut self, name: &str, text: &str) -> K {
            let data: Vec<u8> = text.encode_utf16().chain([0]).flat_map(|u| u.to_le_bytes()).collect();
            self.values.push((name.to_string(), 1, data));
            self
        }
        /// A `REG_DWORD` value.
        pub fn dword(mut self, name: &str, n: u32) -> K {
            self.values.push((name.to_string(), 4, n.to_le_bytes().to_vec()));
            self
        }
        /// A `REG_QWORD` value.
        pub fn qword(mut self, name: &str, n: u64) -> K {
            self.values.push((name.to_string(), 11, n.to_le_bytes().to_vec()));
            self
        }
        /// The path `a\b\c` as nested keys, the last one being `leaf`.
        pub fn under(path: &str, written: u64, leaf: K) -> K {
            path.rsplit('\\').fold(leaf, |inner, name| key(name, written).sub(inner))
        }
    }

    fn cell(bins: &mut Vec<u8>, body: &[u8]) -> u32 {
        let at = bins.len();
        let size = (4 + body.len()).div_ceil(8) * 8;
        bins.extend_from_slice(&(-(size as i32)).to_le_bytes());
        bins.extend_from_slice(body);
        bins.resize(at + size, 0);
        at as u32
    }

    fn put(bins: &mut Vec<u8>, k: &K, parent: u32, root: bool) -> u32 {
        // the key's own cell first, so its offset is known to its children; filled in after
        let mut nk = vec![0u8; 0x4c + k.name.len()];
        nk[..2].copy_from_slice(b"nk");
        nk[2..4].copy_from_slice(&(0x20u16 | if root { 0x04 } else { 0 }).to_le_bytes());
        nk[4..12].copy_from_slice(&k.written.to_le_bytes());
        nk[0x10..0x14].copy_from_slice(&parent.to_le_bytes());
        nk[0x14..0x18].copy_from_slice(&(k.subs.len() as u32).to_le_bytes());
        nk[0x1c..0x20].copy_from_slice(&u32::MAX.to_le_bytes());
        nk[0x24..0x28].copy_from_slice(&(k.values.len() as u32).to_le_bytes());
        nk[0x28..0x2c].copy_from_slice(&u32::MAX.to_le_bytes());
        nk[0x2c..0x30].copy_from_slice(&u32::MAX.to_le_bytes());
        nk[0x30..0x34].copy_from_slice(&u32::MAX.to_le_bytes());
        nk[0x48..0x4a].copy_from_slice(&(k.name.len() as u16).to_le_bytes());
        nk[0x4c..].copy_from_slice(k.name.as_bytes());
        let me = cell(bins, &nk);
        if !k.values.is_empty() {
            let mut list = Vec::new();
            for (name, kind, data) in &k.values {
                let mut vk = vec![0u8; 0x14 + name.len()];
                vk[..2].copy_from_slice(b"vk");
                vk[2..4].copy_from_slice(&(name.len() as u16).to_le_bytes());
                if data.len() <= 4 {
                    // four bytes or fewer are kept in the offset field itself
                    vk[4..8].copy_from_slice(&(data.len() as u32 | 0x8000_0000).to_le_bytes());
                    vk[8..8 + data.len()].copy_from_slice(data);
                } else {
                    let at = cell(bins, data);
                    vk[4..8].copy_from_slice(&(data.len() as u32).to_le_bytes());
                    vk[8..12].copy_from_slice(&at.to_le_bytes());
                }
                vk[12..16].copy_from_slice(&kind.to_le_bytes());
                vk[16..18].copy_from_slice(&1u16.to_le_bytes());
                vk[0x14..].copy_from_slice(name.as_bytes());
                list.extend_from_slice(&cell(bins, &vk).to_le_bytes());
            }
            let at = cell(bins, &list);
            bins[me as usize + 4 + 0x28..me as usize + 4 + 0x2c].copy_from_slice(&at.to_le_bytes());
        }
        if !k.subs.is_empty() {
            let mut list = b"li".to_vec();
            list.extend_from_slice(&(k.subs.len() as u16).to_le_bytes());
            for sub in &k.subs {
                list.extend_from_slice(&put(bins, sub, me, false).to_le_bytes());
            }
            let at = cell(bins, &list);
            bins[me as usize + 4 + 0x1c..me as usize + 4 + 0x20].copy_from_slice(&at.to_le_bytes());
        }
        me
    }

    /// The bytes of a hive whose root holds `subs`.
    pub fn hive(subs: Vec<K>) -> Vec<u8> {
        let root = K { name: "ROOT".to_string(), written: 132_000_000_000_000_000, values: Vec::new(), subs };
        let mut bins = vec![0u8; 0x20];
        bins[..4].copy_from_slice(b"hbin");
        let at = put(&mut bins, &root, u32::MAX, true);
        let size = bins.len().div_ceil(4096) * 4096;
        // what is left of the bin is one free cell
        let free = (size - bins.len()) as i32;
        if free >= 8 {
            bins.extend_from_slice(&free.to_le_bytes());
        }
        bins.resize(size, 0);
        bins[8..12].copy_from_slice(&(size as u32).to_le_bytes());
        let mut h = vec![0u8; 4096];
        h[..4].copy_from_slice(b"regf");
        h[4..8].copy_from_slice(&1u32.to_le_bytes());
        h[8..12].copy_from_slice(&1u32.to_le_bytes());
        h[12..20].copy_from_slice(&root.written.to_le_bytes());
        h[20..24].copy_from_slice(&1u32.to_le_bytes());
        h[24..28].copy_from_slice(&5u32.to_le_bytes());
        h[36..40].copy_from_slice(&at.to_le_bytes());
        h[40..44].copy_from_slice(&(size as u32).to_le_bytes());
        let sum = (0..127).fold(0u32, |x, i| x ^ u32::from_le_bytes(h[4 * i..4 * i + 4].try_into().unwrap()));
        h[508..512].copy_from_slice(&sum.to_le_bytes());
        h.extend_from_slice(&bins);
        h
    }

    /// The hive written under `name` in a folder of its own; the folder is the caller's to remove.
    pub fn written_as(test: &str, name: &str, subs: Vec<K>) -> (std::path::PathBuf, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("caarea_hive_{}_{}", test, std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, hive(subs)).unwrap();
        (dir, path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::testhive::{key, written_as, K};

    /// 2026-03-01T10:00:00Z and one hour later, as FILETIMEs.
    const T1: u64 = 134_168_328_000_000_000;
    const T2: u64 = T1 + 36_000_000_000;

    /// A row of a hive that names no user has no user: `SYSTEM` and `N/A` were words the
    /// parser made up, and a filter on the user column took them for accounts.
    #[test]
    fn rows_of_a_machine_hive_have_no_user_and_rows_of_a_profile_have_its_user() {
        let services = K::under(r"ControlSet001\Services", T1, key("upd", T1).sz("ImagePath", r"C:\Windows\upd.exe").sz("DisplayName", "Updater"));
        let select = key("Select", T1).dword("Current", 1);
        let (dir, system) = written_as("users", "config/SYSTEM", vec![services, select]);
        let events = parse_registry_file(&system, true).unwrap();
        let svc = events.iter().find(|e| e.artifact == "registry:services").expect("the service row");
        assert_eq!((svc.processname.as_str(), svc.timestamp.as_str()), (r"C:\Windows\upd.exe", "2026-03-01T10:00:00.000000Z"));
        for e in &events {
            assert_eq!((e.subject_username.as_str(), e.target_username.as_str()), ("", ""), "{:?}", e);
        }
        // the Run key of SOFTWARE is the machine's, of NTUSER.DAT in a profile the user's, and
        // a user hive that names nobody gives no user (it used to be "User")
        let run = || K::under(r"Software\Microsoft\Windows\CurrentVersion", T1, key("Run", T1).sz("upd", r"C:\Users\Public\upd.exe"));
        let machine = K::under(r"Microsoft\Windows\CurrentVersion", T1, key("Run", T1).sz("upd", r"C:\Users\Public\upd.exe"));
        for (name, subs, user) in [("config/SOFTWARE", vec![machine], ""), ("Users/alice/NTUSER.DAT", vec![run()], "alice"), ("loose/NTUSER.DAT.copy", vec![run()], "")] {
            let (_, path) = written_as("users", name, subs);
            let events = parse_registry_file(&path, true).unwrap();
            let row = events.iter().find(|e| e.artifact == "registry:runkeys").unwrap_or_else(|| panic!("{}: {:?}", name, events));
            assert_eq!(row.subject_username, user, "{}", name);
            assert!(events.iter().all(|e| !matches!(e.subject_username.as_str(), "SYSTEM" | "User" | "N/A") && e.target_username != "N/A"), "{}: {:?}", name, events);
        }
        let _ = std::fs::remove_dir_all(&dir);
        // the author of a task is a user only when it is an account
        assert_eq!(account_of_author(r"CORP\alice").as_deref(), Some(r"CORP\alice"));
        assert_eq!(account_of_author("S-1-5-18").as_deref(), Some(r"NT AUTHORITY\SYSTEM"));
        for not_an_account in ["Microsoft Corporation", r"$(@%SystemRoot%\system32\dfrgui.exe,-600)", "", "Microsoft", r"C:\Windows\x.exe"] {
            assert_eq!(account_of_author(not_an_account), None, "{}", not_an_account);
        }
    }

    /// The time of an Amcache row is when the entry was written, never a date of the file,
    /// and the row says what that time means.
    #[test]
    fn an_amcache_row_is_dated_by_its_key_and_says_what_that_means() {
        // the layout of Windows 10: named values, the link date as text
        let file = key("evil.exe|1a2b3c", T2)
            .sz("LowerCaseLongPath", r"c:\users\public\evil.exe")
            .sz("FileId", "0000da39a3ee5e6b4b0d3255bfef95601890afd80709")
            .sz("LinkDate", "07/16/2016 22:55:48");
        // the layout of Windows 8: numbered values, the link date in seconds since 1970, the
        // file's own modification and creation times as FILETIMEs
        let old = key("10000abcd", T2)
            .sz("15", r"C:\Windows\Temp\old.exe")
            .sz("101", "0000da39a3ee5e6b4b0d3255bfef95601890afd80709")
            .dword("f", 1_468_709_748)
            .qword("11", T1 - 864_000_000_000 * 400)
            .qword("12", T1 - 864_000_000_000 * 300);
        let root = key("Root", T1).sub(key("InventoryApplicationFile", T1).sub(file)).sub(key("File", T1).sub(key("vol-1", T1).sub(old)));
        let (dir, path) = written_as("amcache", "Amcache.hve", vec![root]);
        let events = parse_registry_file(&path, true).unwrap();
        let rows: Vec<&Event> = events.iter().filter(|e| e.artifact == "registry:amcache:file").collect();
        assert_eq!(rows.len(), 2, "{:?}", events);
        for row in &rows {
            // the key's last write, whatever dates of the file the entry holds
            assert_eq!(row.timestamp, "2026-03-01T11:00:00.000000Z", "{:?}", row);
            let said = row.commandline.as_deref().unwrap();
            assert!(said.starts_with("SHA1: da39a3ee5e6b4b0d3255bfef95601890afd80709, Class: file | Amcache entry written at this time (key last write)"), "{}", said);
            assert!(said.contains("not proof that it ran") && said.contains("; link date 2016-07-16T22:55:48.000000Z"), "{}", said);
            assert_eq!((row.subject_username.as_str(), row.target_username.as_str()), ("", ""));
        }
        let old = rows.iter().find(|r| r.processname.ends_with("old.exe")).unwrap().commandline.clone().unwrap();
        assert!(old.contains("; file modified 2025-01-25T10:00:00.000000Z; file created 2025-05-05T10:00:00.000000Z"), "{}", old);
        // what comes after ` | ` is not part of what the clean reference compares
        assert_eq!(crate::hunt::clean::identity("registry:amcache:file", "c:\\x.exe", &old), crate::hunt::clean::identity("registry:amcache:file", "c:\\x.exe", "SHA1: da39a3ee5e6b4b0d3255bfef95601890afd80709, Class: file"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_user_of_a_staged_hive_is_the_whole_name_before_the_hive_s() {
        let user = |p: &str| infer_user_from_path(Path::new(p));
        // as a hive staged out of an image is named: <user>_NTUSER.DAT
        assert_eq!(user("/stage/live/svc_backup_NTUSER.DAT").as_deref(), Some("svc_backup"));
        assert_eq!(user("/stage/live/anne-marie_NTUSER.DAT").as_deref(), Some("anne-marie"));
        assert_eq!(user("/stage/live/c_NTUSER.DAT").as_deref(), Some("c"));
        assert_eq!(user("/stage/live/e_UsrClass.dat").as_deref(), Some("e"));
        assert_eq!(user("/stage/live/administrator.SRV01_UsrClass.dat").as_deref(), Some("administrator.SRV01"));
        assert_eq!(user("/stage/live/john.doe_ntuser.dat").as_deref(), Some("john.doe"));
        assert_eq!(user("/triage/anita-NTUSER.DAT").as_deref(), Some("anita"));
        assert_eq!(user("/triage/NTUSER_bob.DAT").as_deref(), Some("bob"));
        // in its own folder
        assert_eq!(user(r"C:\Users\john\NTUSER.DAT").as_deref(), Some("john"));
        assert_eq!(user("/x/C/Users/svc_sql/AppData/Local/Microsoft/Windows/UsrClass.dat").as_deref(), Some("svc_sql"));
        assert_eq!(user("/x/Users/NTUSER.DAT"), None);
        // not a user hive
        assert_eq!(user("/x/config/SOFTWARE"), None);
        assert_eq!(user("/x/_NTUSER.DAT"), None);
    }

    #[test]
    fn hives_are_found_by_name_or_first_bytes_and_logs_are_left_to_their_hive() {
        let root = std::env::temp_dir().join(format!("caarea_reg_find_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("b")).unwrap();
        for (name, bytes) in [("b/SOFTWARE", &b"regf...."[..]), ("b/SOFTWARE.LOG1", b"regf...."), ("b/NTUSER.DAT.LOG2", b"regf...."), ("a_hive_under_another_name.bin", b"regf\x01\0\0\0"), ("notes.txt", b"regular file"), ("empty", b"")] {
            std::fs::write(root.join(name), bytes).unwrap();
        }
        let found: Vec<String> = find_registry_files(&root).iter().map(|f| crate::utils::source_file_name(&root, Path::new(f))).collect();
        assert_eq!(found, vec!["a_hive_under_another_name.bin", "b/SOFTWARE"]);
        assert!(is_transaction_log_name("SYSTEM.LOG1") && is_transaction_log_name("ntuser.dat.LOG2") && is_transaction_log_name("SAM.sav"));
        assert!(!is_transaction_log_name("SYSTEM") && !is_transaction_log_name("NTUSER.DAT"));
        // the hive of a profile whose name has `.log` in it is a hive
        assert!(!is_transaction_log_name("j.logan_NTUSER.DAT") && !is_transaction_log_name("svc.logistics_UsrClass.dat"));
        assert!(is_transaction_log_name("j.logan_NTUSER.DAT.LOG1") && is_transaction_log_name("ntuser.dat.LOG"));
        // a TrustRecord: its own time, and whether content was enabled
        let mut record = 133_500_000_000_000_000u64.to_le_bytes().to_vec();
        record.extend_from_slice(&[0u8; 12]);
        record.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0x7F]);
        assert_eq!(trust_record(&record), (Some(133_500_000_000_000_000), "Trusted Document / Macro Execution Enabled"));
        let n = record.len();
        record[n - 4..].copy_from_slice(&[1, 0, 0, 0]);
        assert_eq!(trust_record(&record).1, "Trusted Document / Editing Enabled (content not enabled)");
        assert_eq!(trust_record(&[1, 2]), (None, "Trusted Document"));
        let _ = std::fs::remove_dir_all(&root);
    }
}
