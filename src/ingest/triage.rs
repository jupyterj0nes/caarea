use std::path::Path;

/// Supported forensic triage package types
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriageType {
    Kape,
    Velociraptor,
    CortexXdr,
    /// The forensic triage Cortex XDR runs from its console and offers for
    /// download ("online"), as opposed to the offline collector's package.
    CortexXdrOnline,
    CyLROrLive,
    Uac,
    Generic,
}

impl TriageType {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Kape => "KAPE",
            Self::Velociraptor => "Velociraptor",
            Self::CortexXdr => "Cortex XDR",
            Self::CortexXdrOnline => "Cortex XDR online triage",
            Self::CyLROrLive => "CyLR",
            Self::Uac => "UAC",
            Self::Generic => "Generic Triage",
        }
    }
}

/// Metadata discovered about a triage package
#[derive(Debug, Clone)]
pub struct TriageInfo {
    pub kind: TriageType,
    pub source_path: String,
    pub hostname: Option<String>,
}

/// Check whether a filename follows Velociraptor naming convention:
/// `<LETTER>_<YYYYMMDD>-<HHMMSS>_<username>` or `Extracted_<LETTER>_<YYYYMMDD>-<HHMMSS>_<username>`
fn is_velociraptor_filename(stem: &str) -> bool {
    let without_prefix = stem.strip_prefix("Extracted_").unwrap_or(stem);
    let bytes = without_prefix.as_bytes();
    if bytes.len() < 19 {
        return false;
    }
    if !bytes[0].is_ascii_alphabetic() || bytes[1] != b'_' {
        return false;
    }
    // 8 digits date
    if !bytes[2..10].iter().all(|b| b.is_ascii_digit()) || bytes[10] != b'-' {
        return false;
    }
    // 6 digits time
    if !bytes[11..17].iter().all(|b| b.is_ascii_digit()) || bytes[17] != b'_' {
        return false;
    }
    bytes.len() > 18
}

/// Check if archive path lives under a directory named Velociraptor
fn is_velociraptor_path(path: &str) -> bool {
    let lower = path.replace('\\', "/").to_lowercase();
    lower.contains("/velociraptor/")
}

/// Tables the Cortex XDR online triage writes as `<name>/<name>[_<os>].csv`
/// (`netstat/netstat.csv`, `process_listing/process_listing_linux.csv`). They
/// are what tells one of its packages from any other zip of folders when it
/// brought no raw files along.
const CORTEX_ONLINE_TABLES: &[&str] = &[
    "process_listing", "netstat", "bodyfile", "lsof", "uname", "mount", "env", "systemctl", "systemd", "history",
    "auditd", "sudo_log", "syslog", "lastb", "known_hosts", "authorized_keys", "modinfo", "ufw", "etc", "config",
];

/// The folder and the file of an entry that is a file directly inside a
/// folder at the top of the archive, which is how the package lays everything.
fn folder_and_file(entry: &str) -> Option<(String, String)> {
    let norm = entry.replace('\\', "/");
    let mut parts = norm.trim_start_matches("./").split('/');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(dir), Some(file), None) if !dir.is_empty() && !file.is_empty() => Some((dir.to_string(), file.to_string())),
        _ => None,
    }
}

/// `<collector>/<collector>_<32 hex>_<32 hex>.zip`: the raw files one
/// collector of the Cortex XDR online triage brought, with their manifest.
pub fn is_cortex_online_collector_zip(entry: &str) -> bool {
    let Some((dir, file)) = folder_and_file(entry) else { return false };
    let Some(rest) = file.strip_suffix(".zip").and_then(|f| f.strip_prefix(dir.as_str())) else { return false };
    let ids: Vec<&str> = rest.split('_').collect();
    // "", <investigation id>, <collection id>
    ids.len() == 3 && ids[0].is_empty() && ids[1..].iter().all(|i| i.len() == 32 && i.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// A table of the Cortex XDR online triage: a `.csv` named after the folder
/// it is in, the folder being one of the collectors that write a table.
pub fn is_cortex_online_table(entry: &str) -> bool {
    let Some((dir, file)) = folder_and_file(entry) else { return false };
    file.ends_with(".csv") && file.starts_with(dir.as_str()) && CORTEX_ONLINE_TABLES.contains(&dir.as_str())
}

/// The package Cortex XDR offers for download after an online triage: one
/// folder per collector at the top, holding either a table (`.csv`) or the
/// collector's raw files in a zip named after it.
///
/// Collectors are counted, not files: five spreadsheets in one `config/`
/// folder are not five collectors. A zip named as a collector's (two 32-digit
/// identifiers) is nearly proof by itself; tables alone say it only when five
/// collectors wrote one and the archive is nothing but folders of files, as
/// the package is.
pub fn is_cortex_online_layout(entries: &[String]) -> bool {
    use std::collections::HashSet;
    let folder = |e: &String| folder_and_file(e).map(|(dir, _)| dir);
    let collectors: HashSet<String> = entries.iter().filter(|n| is_cortex_online_collector_zip(n)).filter_map(folder).collect();
    let tables: HashSet<String> = entries.iter().filter(|n| is_cortex_online_table(n)).filter_map(folder).collect();
    if collectors.len() >= 2 || (!collectors.is_empty() && tables.len() >= 2) {
        return true;
    }
    tables.len() >= 5 && entries.iter().filter(|e| !e.ends_with('/') && !e.ends_with('\\')).all(|e| folder_and_file(e).is_some())
}

/// Detects what kind of triage package an archive is, based on its entry names and path
pub fn detect_triage_type(archive_path: &str, entries: &[String]) -> Option<TriageType> {
    // 1. UAC (Unix-like Artifacts Collector)
    let has_uac_log = entries.iter().any(|n| {
        let t = n.replace('\\', "/");
        let clean = t.trim_start_matches("./");
        clean == "uac.log" || clean.ends_with("/uac.log")
    });
    let has_uac_layout = entries.iter().any(|n| {
        let t = n.replace('\\', "/");
        let clean = t.trim_start_matches("./");
        clean.starts_with("[root]/") || clean.contains("/[root]/") || clean.starts_with("live_response/")
    });
    if has_uac_log && has_uac_layout {
        return Some(TriageType::Uac);
    }
    let stem = Path::new(archive_path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    if stem.starts_with("uac-") {
        return Some(TriageType::Uac);
    }

    // 2. Cortex XDR Offline Collector
    let has_outer_manifest = entries.iter().any(|n| n.to_lowercase() == "output/manifest.json");
    let has_outer_payload = entries.iter().any(|n| n.to_lowercase() == "output/cortex-xdr-payload.log");
    if has_outer_manifest && has_outer_payload {
        return Some(TriageType::CortexXdr);
    }

    // 2b. Cortex XDR online triage (downloaded from the console)
    if is_cortex_online_layout(entries) {
        return Some(TriageType::CortexXdrOnline);
    }

    // 3. Velociraptor
    let has_client_info = entries.iter().any(|n| n == "client_info.json" || n.ends_with("/client_info.json"));
    let has_collection_context = entries.iter().any(|n| n == "collection_context.json" || n.ends_with("/collection_context.json"));
    let has_uploads_json = entries.iter().any(|n| n == "uploads.json" || n.ends_with("/uploads.json"));
    if has_client_info && (has_collection_context || has_uploads_json) {
        return Some(TriageType::Velociraptor);
    }
    let has_metadata = entries.iter().any(|n| n == "metadata.json" || n.ends_with("/metadata.json"));
    let has_data_zip = entries.iter().any(|n| n == "data.zip" || n.ends_with("/data.zip"));
    if has_metadata && has_data_zip {
        return Some(TriageType::Velociraptor);
    }
    let has_vr_uploads = entries.iter().any(|n| {
        let norm = n.replace('\\', "/");
        norm.contains("uploads/auto/") || norm.contains("uploads/ntfs/")
    });
    if has_vr_uploads || is_velociraptor_filename(stem) || is_velociraptor_path(archive_path) {
        return Some(TriageType::Velociraptor);
    }

    // 4. KAPE
    let has_kape_cli = entries.iter().any(|n| {
        let lower = n.to_lowercase();
        lower == "_kape.cli" || lower.ends_with("/_kape.cli") || lower.ends_with("/kape.log")
    });
    if has_kape_cli {
        return Some(TriageType::Kape);
    }
    let kape_layout_count = entries.iter().filter(|n| {
        let norm = n.replace('\\', "/").to_lowercase();
        norm.contains("/c/windows/system32/winevt/logs/") || norm.starts_with("c/windows/system32/winevt/logs/")
    }).count();
    if kape_layout_count >= 3 {
        return Some(TriageType::Kape);
    }

    // 5. CyLR
    let has_cylr = entries.iter().any(|n| {
        let lower = n.to_lowercase();
        lower.contains("cylr") || lower.ends_with(".cylr.log")
    });
    if has_cylr {
        return Some(TriageType::CyLROrLive);
    }

    None
}

/// Best-effort hostname extraction from triage archive filename
pub fn extract_triage_hostname(archive_path: &str, kind: TriageType) -> Option<String> {
    let stem = Path::new(archive_path)
        .file_stem()?
        .to_str()?;

    match kind {
        TriageType::Uac => {
            // uac-<hostname>-<os>-<timestamp>
            let parts: Vec<&str> = stem.split('-').collect();
            if parts.len() >= 4 {
                let host = parts[1..parts.len() - 2].join("-");
                if !host.is_empty() && !host.eq_ignore_ascii_case("unknown") {
                    return Some(host);
                }
            }
            None
        }
        TriageType::CortexXdr => {
            // offline_collector_output_<HOST>_<YYYY-MM-DD>_<HH-MM-SS>
            let prefix = "offline_collector_output_";
            if let Some(rest) = stem.strip_prefix(prefix) {
                let bytes = rest.as_bytes();
                for (i, &b) in bytes.iter().enumerate() {
                    if b == b'_' && i + 5 < bytes.len() {
                        let next4 = &bytes[i + 1..i + 5];
                        if next4.iter().all(|c| c.is_ascii_digit()) && bytes[i + 5] == b'-' {
                            return Some(rest[..i].to_string());
                        }
                    }
                }
            }
            None
        }
        // the name of the download says nothing reliable: the host is read
        // from the package's own tables (archive::cortex_online_hostname)
        TriageType::CortexXdrOnline => None,
        TriageType::Velociraptor => {
            // Collection-<HOST>-<TIMESTAMP>
            if let Some(rest) = stem.strip_prefix("Collection-") {
                let bytes = rest.as_bytes();
                for (i, &b) in bytes.iter().enumerate() {
                    if b == b'-' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit() {
                        return Some(rest[..i].to_string());
                    }
                }
            }
            None
        }
        TriageType::Kape | TriageType::CyLROrLive => {
            // KAPE names its container `<YYYY-MM-DD>T<HHMMSS>_<base name>`, and the base
            // name is the machine's when `%m` is asked for
            if kind == TriageType::Kape {
                let b = stem.as_bytes();
                let stamped = b.len() > 18
                    && b[4] == b'-'
                    && b[7] == b'-'
                    && b[10] == b'T'
                    && b[17] == b'_'
                    && b[..17].iter().enumerate().all(|(i, c)| matches!(i, 4 | 7 | 10) || c.is_ascii_digit());
                if stamped {
                    return Some(stem[18..].to_string()).filter(|h| looks_like_hostname(h));
                }
            }
            // the usual script around either tool: <hostname>_<YYYYMMDD>[_<HHMMSS>]
            if let Some((head, tail)) = stem.split_once('_') {
                let date = tail.len() >= 8 && tail.bytes().take(8).all(|c| c.is_ascii_digit()) && tail.as_bytes().get(8).is_none_or(|c| !c.is_ascii_alphanumeric());
                return if date && looks_like_hostname(head) { Some(head.to_string()) } else { None };
            }
            // CyLR names its archive after the machine and nothing else
            if kind == TriageType::CyLROrLive && looks_like_hostname(stem) {
                return Some(stem.to_string());
            }
            None
        }
        // an archive no triage tool is known in: its name was chosen by a person, and
        // says nothing of a host (`triage_20260406.zip` is not the host "triage")
        TriageType::Generic => None,
    }
}

/// A NetBIOS or DNS host name: letters, digits, dashes and dots, not all digits.
fn looks_like_hostname(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'.')
        && s.bytes().any(|c| c.is_ascii_alphabetic())
        && !s.starts_with(['-', '.'])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_triage_detect_velociraptor() {
        let entries = vec![
            "client_info.json".to_string(),
            "collection_context.json".to_string(),
            "uploads/auto/C/Windows/System32/winevt/Logs/Security.evtx".to_string(),
        ];
        let kind = detect_triage_type("Collection-SRV-DC01-20260406T100000Z.zip", &entries);
        assert_eq!(kind, Some(TriageType::Velociraptor));

        let host = extract_triage_hostname("Collection-SRV-DC01-20260406T100000Z.zip", TriageType::Velociraptor);
        assert_eq!(host, Some("SRV-DC01".to_string()));
    }

    #[test]
    fn test_triage_detect_kape() {
        let entries = vec![
            "_kape.cli".to_string(),
            "C/Windows/System32/winevt/Logs/Security.evtx".to_string(),
            "C/Windows/System32/config/SYSTEM".to_string(),
        ];
        let kind = detect_triage_type("DESKTOP-ABC123_20260406_183000.zip", &entries);
        assert_eq!(kind, Some(TriageType::Kape));

        let host = extract_triage_hostname("DESKTOP-ABC123_20260406_183000.zip", TriageType::Kape);
        assert_eq!(host, Some("DESKTOP-ABC123".to_string()));
    }

    #[test]
    fn test_triage_detect_cortex_xdr() {
        let entries = vec![
            "output/manifest.json".to_string(),
            "output/cortex-xdr-payload.log".to_string(),
        ];
        let kind = detect_triage_type("offline_collector_output_WEBSERV01_2026-04-06_12-00-00.zip", &entries);
        assert_eq!(kind, Some(TriageType::CortexXdr));

        let host = extract_triage_hostname("offline_collector_output_WEBSERV01_2026-04-06_12-00-00.zip", TriageType::CortexXdr);
        assert_eq!(host, Some("WEBSERV01".to_string()));
    }

    #[test]
    fn test_triage_detect_cortex_xdr_online() {
        let id = "0123456789abcdef0123456789abcdef";
        let entries = vec![
            "process_listing/process_listing_linux.csv".to_string(),
            "netstat/netstat.csv".to_string(),
            format!("auth_logs/auth_logs_{id}_{id}.zip"),
            format!("bash_history_all_users/bash_history_all_users_{id}_{id}.zip"),
        ];
        assert_eq!(detect_triage_type("websrv01.zip", &entries), Some(TriageType::CortexXdrOnline));
        assert_eq!(extract_triage_hostname("websrv01_2026.zip", TriageType::CortexXdrOnline), None);
        assert!(is_cortex_online_collector_zip(&format!("auth_logs/auth_logs_{id}_{id}.zip")));
        assert!(is_cortex_online_collector_zip(&format!("auth_logs\\auth_logs_{id}_{id}.zip")));
        // another folder's name, a short id, a deeper path
        assert!(!is_cortex_online_collector_zip(&format!("auth_logs/cron_files_{id}_{id}.zip")));
        assert!(!is_cortex_online_collector_zip("auth_logs/auth_logs_0123_4567.zip"));
        assert!(!is_cortex_online_collector_zip(&format!("a/auth_logs/auth_logs_{id}_{id}.zip")));
        // five tables in one folder are one collector, not five; five folders of the
        // known names holding other people's files are not tables; and a package is
        // folders of files and nothing else
        let one_folder: Vec<String> = (0..5).map(|i| format!("config/config_{i}.csv")).collect();
        assert!(!is_cortex_online_layout(&one_folder));
        assert_eq!(detect_triage_type("backup.zip", &one_folder), None);
        let other_names: Vec<String> = ["config/app.csv", "etc/hosts.csv", "history/2025.csv", "env/prod.csv", "mount/a.csv"].iter().map(|s| s.to_string()).collect();
        assert!(!is_cortex_online_layout(&other_names));
        let five: Vec<String> = ["netstat/netstat.csv", "uname/uname.csv", "mount/mount.csv", "env/env.csv", "lsof/lsof_linux.csv"].iter().map(|s| s.to_string()).collect();
        assert!(is_cortex_online_layout(&five));
        let mut mixed = five.clone();
        mixed.push("C/Windows/System32/config/SYSTEM".to_string());
        assert!(!is_cortex_online_layout(&mixed), "tables beside a tree of files are somebody's archive");
        assert!(is_cortex_online_table("process_listing/process_listing_linux.csv") && !is_cortex_online_table("config/app.csv") && !is_cortex_online_table("a/netstat/netstat.csv"));
        // a zip of somebody's spreadsheets is not one, nor one collector zip alone
        let other: Vec<String> = ["sales/2026.csv", "sales/2025.csv", "hr/people.csv", "it/assets.csv", "it/users.csv"].iter().map(|s| s.to_string()).collect();
        assert!(!is_cortex_online_layout(&other));
        assert!(!is_cortex_online_layout(&[format!("cron_files/cron_files_{id}_{id}.zip")]));
        // the offline collector's package is a different thing
        let offline = vec!["output/manifest.json".to_string(), "output/cortex-xdr-payload.log".to_string()];
        assert_eq!(detect_triage_type("offline_collector_output_H_2026-04-06_12-00-00.zip", &offline), Some(TriageType::CortexXdr));
    }

    #[test]
    fn test_triage_detect_uac() {
        let entries = vec![
            "uac.log".to_string(),
            "[root]/var/log/syslog".to_string(),
        ];
        let kind = detect_triage_type("uac-ubuntuhost-linux-20260406120000.tar.gz", &entries);
        assert_eq!(kind, Some(TriageType::Uac));

        let host = extract_triage_hostname("uac-ubuntuhost-linux-20260406120000.tar.gz", TriageType::Uac);
        assert_eq!(host, Some("ubuntuhost".to_string()));
    }

    #[test]
    fn a_host_is_read_only_from_a_name_a_tool_writes() {
        // an archive of no known tool: its name is a person's
        for name in ["triage_20260406.zip", "evidence_2026.zip", "WS07_20260406_183000.zip", "case-12.zip"] {
            assert_eq!(extract_triage_hostname(name, TriageType::Generic), None, "{}", name);
        }
        // KAPE's own stamp before the base name, and the script's date after the host
        assert_eq!(extract_triage_hostname("2026-04-06T183000_WS07.zip", TriageType::Kape).as_deref(), Some("WS07"));
        assert_eq!(extract_triage_hostname("WS07_20260406_183000.zip", TriageType::Kape).as_deref(), Some("WS07"));
        assert_eq!(extract_triage_hostname("WS07_20260406.zip", TriageType::CyLROrLive).as_deref(), Some("WS07"));
        assert_eq!(extract_triage_hostname("WS07.zip", TriageType::CyLROrLive).as_deref(), Some("WS07"));
        // not a date, not a host
        assert_eq!(extract_triage_hostname("kape_2026.zip", TriageType::Kape), None);
        assert_eq!(extract_triage_hostname("my files_20260406.zip", TriageType::Kape), None);
        assert_eq!(extract_triage_hostname("output.zip", TriageType::Kape), None);
    }
}
