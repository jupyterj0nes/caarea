//! What each source of execution is and what a row of it proves, in a sentence or two: said
//! where a source is pointed at, so the window teaches the evidence while it shows it.

/// What a group of sources is evidence of (by its place in `timeline::LANES`).
pub fn group(lane: usize) -> &'static str {
    match lane {
        0 => "A record written when a process was created: who started it, from what, with which command line. The strongest proof that something ran.",
        1 => "What was typed or run inside a shell or an interpreter: the text of the command, not only the name of the program.",
        2 => "What the system keeps after a program has run (Prefetch, Amcache, ShimCache, BAM, UserAssist, SRUM). They outlive the logs; most prove a run, some only that the file was there.",
        3 => "The ways a program runs without anyone starting it by hand: a service, a scheduled task, a Run key, WMI, cron, systemd. Where persistence lives.",
        4 => "What an antivirus, AppLocker or an EDR saw or stopped. They name files and command lines the logs may not hold.",
        5 => "Software installed or removed: packages, MSI, the list of installed programs.",
        6 => "Traces of the file system: a file created, renamed or deleted. They say a file was there and when, not that it ran.",
        _ => "Boots, logons and what fits nowhere else: the frame the rest is read in.",
    }
}

/// What the start of the name of a source says of it: the longest start that fits is the one.
const SOURCES: &[(&str, &str)] = &[
    ("evtx:4688", "Security 4688: a process was created. It names the new process, its creator and the account; the command line is there only when its auditing is on, and the path of the creator from Windows 10."),
    ("evtx:4689", "Security 4689: a process ended. With its 4688 it says how long the process lived."),
    ("evtx:sysmon:1", "Sysmon 1: a process was created, with command line, hashes, its creator and the creator's command line, and the logon session. The richest record of a start."),
    ("evtx:sysmon:5", "Sysmon 5: a process ended."),
    ("evtx:sysmon:6", "Sysmon 6: a driver was loaded, with its signature."),
    ("evtx:sysmon:7", "Sysmon 7: a process loaded a library."),
    ("evtx:sysmon:11", "Sysmon 11: a file was created, and by which process. A file, not a run."),
    ("evtx:powershell:4104", "PowerShell 4104 (script block logging): the text of the script as it ran, after any decoding. A long script comes in several pieces."),
    ("evtx:powershell:4103", "PowerShell 4103 (module logging): each command of a pipeline with the values it was given."),
    ("evtx:400", "Windows PowerShell 400: the engine started. HostApplication is the command line that started it, kept even on systems with no other PowerShell logging."),
    ("evtx:800", "Windows PowerShell 800: the details of a pipeline that ran."),
    ("powershell:history", "The history file of PSReadLine: what was typed at an interactive PowerShell, in order. The lines have no time of their own: the time is the file's."),
    ("evtx:7045", "System 7045: a service was installed, with its program and the account it runs as. A favourite of lateral movement and persistence."),
    ("evtx:7036", "System 7036: a service started or stopped."),
    ("evtx:7034", "System 7034: a service ended unexpectedly."),
    ("evtx:4697", "Security 4697: a service was installed, and who installed it."),
    ("evtx:4698", "Security 4698: a scheduled task was created, with its whole definition."),
    ("evtx:4699", "Security 4699: a scheduled task was deleted."),
    ("evtx:4700", "Security 4700: a scheduled task was enabled."),
    ("evtx:4701", "Security 4701: a scheduled task was disabled."),
    ("evtx:4702", "Security 4702: a scheduled task was changed."),
    ("evtx:taskscheduler:106", "Task Scheduler 106: a task was registered, and by which account."),
    ("evtx:taskscheduler:129", "Task Scheduler 129: the scheduler created the process of a task. The task did run."),
    ("evtx:taskscheduler:200", "Task Scheduler 200: an action of a task started, with the program it ran."),
    ("evtx:taskscheduler:201", "Task Scheduler 201: an action of a task ended, with its result."),
    ("evtx:taskscheduler:100", "Task Scheduler 100: a task started."),
    ("evtx:taskscheduler:102", "Task Scheduler 102: a task ended."),
    ("evtx:taskscheduler:14", "Task Scheduler 140/141: a task was changed or deleted."),
    ("evtx:taskscheduler", "Task Scheduler operational log: the life of a scheduled task, from being registered to each run."),
    ("evtx:wmi:5861", "WMI 5861: a permanent event consumer was bound to a filter. This is WMI persistence: something will run when the filter matches."),
    ("evtx:wmi", "WMI activity log: queries and operations run through WMI, with the process and account that asked."),
    ("evtx:bits", "BITS client log: a transfer job was created, started or ended, with its address. BITS downloads in the background and survives reboots."),
    ("evtx:applocker", "AppLocker: a program was allowed, would have been blocked or was blocked. It names the file and the account even when nothing else logs the run."),
    ("evtx:defender", "Microsoft Defender operational log: something was detected or acted on, with the file and often the process."),
    ("defender:detection", "A Defender detection: what was found, where, and under which account."),
    ("defender:mplog", "The support log of Defender (MPLog): processes and files it looked at while they ran. It keeps command lines that no event log has."),
    ("evtx:msi", "Windows Installer: a product was installed or removed."),
    ("evtx:shell", "Explorer's log of what it starts at logon from the Run keys and the Startup folder."),
    ("evtx:1000", "Application 1000: a program crashed. A program that crashed had run."),
    ("evtx:1001", "Application 1001 (Windows Error Reporting): the report of a crash, with the program and the module at fault."),
    ("wer", "A Windows Error Reporting file: a program crashed, and so had run."),
    ("evtx:4608", "Security 4608: Windows started. A boot, the frame the rest is read in."),
    ("evtx:12", "System 12: the operating system started."),
    ("evtx:1102", "Security 1102: the Security log was cleared, and by whom."),
    ("evtx:104", "System 104: an event log was cleared."),
    ("evtx:orphan_record", "A record of an event log found outside its place in the file: older than what the log now holds."),
    ("prefetch", "Prefetch: Windows writes it in the first seconds of a run. It proves the program ran, how many times, and when the last eight were. Off by default on servers."),
    ("ntfs:usn:prefetch", "The change journal saw a Prefetch file written: a run, even when the Prefetch file itself is gone."),
    ("registry:amcache", "Amcache: programs and files Windows took note of, with path and SHA-1. It proves the file was there; not, by itself, that it ran."),
    ("registry:shimcache", "ShimCache (AppCompatCache): files Windows checked for compatibility, in order. From Windows 10 it does not prove a run, only that the file was seen."),
    ("registry:bam", "BAM: the last time each account ran each program, kept by the system for about a week."),
    ("registry:dam", "DAM: like BAM, on devices with connected standby."),
    ("registry:userassist", "UserAssist: programs an account started from the desktop, with how many times and the last one. Only what went through Explorer."),
    ("registry:runmru", "RunMRU: what an account typed in the Run box (Win+R), in order."),
    ("registry:runkeys", "A Run key: a program that starts at every logon. Persistence, whether or not it has run yet."),
    ("registry:persistence", "A place in the registry that makes a program run by itself: persistence, whether or not it has run yet."),
    ("registry:services", "A service in the registry: what it runs and how it starts. Says it is installed, not that it ran."),
    ("registry:tasks", "A scheduled task in the registry, with when it was registered and last started."),
    ("task:xml", "The definition of a scheduled task on disk: what it runs, when, and as whom."),
    ("registry:installed_program", "A program in the list of installed software."),
    ("registry:muicache", "MuiCache: the display name of programs an account ran from the desktop. No time of its own."),
    ("registry:featureusage", "FeatureUsage: programs an account used from the taskbar, with a count."),
    ("registry:recentapps", "RecentApps: programs an account ran recently, with the last time."),
    ("registry:recentdocs", "RecentDocs: files an account opened from Explorer."),
    ("registry:typedpaths", "TypedPaths: what an account typed in the address bar of Explorer."),
    ("registry:wordwheelquery", "WordWheelQuery: what an account searched for in Explorer."),
    ("registry:msoffice", "Office TrustRecords: documents whose macros or editing an account allowed."),
    ("registry:capability_access", "Capability access: programs that used the microphone, the camera or the location, with when."),
    ("registry:syscache", "Syscache: programs Windows hashed before running them, on Windows 7 and Server 2008 R2."),
    ("registry:pca_store", "The compatibility assistant's store: programs an account ran that it took note of."),
    ("registry:profile", "The load or unload of an account's profile: a logon or a logoff."),
    ("registry:deleted", "A registry key or value recovered after it was deleted."),
    ("srum", "SRUM: how much each program used, hour by hour and per account (network bytes, processor time), kept for about a month."),
    ("pca", "The Program Compatibility Assistant of Windows 11: programs started from the desktop, each with its time."),
    ("recentfilecache", "RecentFileCache: programs run recently, on Windows 7 (before Amcache)."),
    ("lnk", "A shortcut of a Recent folder: Windows or Office wrote it when the user opened the file or program. It keeps the path of what was opened; the time is the last opening. Shortcuts anywhere else are not taken: they show a shortcut was made, not that its target ran."),
    ("jumplist", "A jump list: what an account opened with each program, the most recent first."),
    ("timeline", "The Windows activity history: what an account had open and in use, with how long."),
    ("ntfs:usn", "The change journal of the volume: a file was created, renamed or deleted. It says the file was there and when."),
    ("ntfs:mft", "The file table of the volume: a file with its times. A file, not a run."),
    ("ntfs:i30", "A folder's index: a file that was in the folder, even after it was deleted."),
    ("linux:audit:execve", "auditd: a program was executed, with its arguments. The login account (auid) stays the same through sudo and su, and the session ties together what one login ran."),
    ("linux:audit:user_cmd", "auditd: a command run through sudo, with who asked for it."),
    ("linux:audit:session", "auditd: a login session began or ended."),
    ("linux:audit:service", "auditd: systemd started or stopped a service."),
    ("linux:audit:avc", "auditd: SELinux denied something a process tried to do."),
    ("linux:audit", "A record of the Linux audit system."),
    ("linux:process:pacct", "Process accounting: every process that ended, with its account and how long it ran. No arguments."),
    ("linux:process:temp_path", "A process seen running from a temporary folder."),
    ("linux:process:deleted_binary", "A process whose program had been deleted from disk while it ran: seen in memory only."),
    ("linux:process", "A process seen running when the evidence was taken."),
    ("linux:shell", "A shell history file: what was typed, in order. The lines have a time only where the shell was told to keep it."),
    ("linux:repl", "The history of an interpreter (Python, a database client...): what was typed inside it."),
    ("linux:pager", "The history of less: what was searched for, and commands run from inside it."),
    ("linux:editor", "The history of vim: files edited and commands run from inside it."),
    ("linux:journal:sudo", "sudo, from the journal: a command run as another account, with who asked and from where."),
    ("linux:syslog:sudo", "sudo, from the system log: a command run as another account, with who asked and from where."),
    ("linux:journal:su", "su, from the journal: an account became another."),
    ("linux:syslog:su", "su, from the system log: an account became another."),
    ("linux:journal:pkexec", "pkexec: a program run as root through the desktop's authorisation."),
    ("linux:journal:cron", "cron, from the journal: a scheduled job ran."),
    ("linux:syslog:cron", "cron, from the system log: a scheduled job ran."),
    ("linux:cron", "A job in a crontab: what it runs and when. Persistence, whether or not it has run yet."),
    ("linux:journal:systemd", "systemd started a unit."),
    ("linux:systemd", "A systemd unit or timer on disk: what it runs and when. Persistence, whether or not it has run yet."),
    ("linux:journal:process", "A process named in the journal."),
    ("linux:package", "A package installed, upgraded or removed."),
    ("linux:utmp", "The login records: a boot, a login or a logout."),
    ("linux:web", "A request in a web server's log that ran, or tried to run, a command on the server."),
    ("linux:container", "A container was created or started."),
    ("linux:cloud_init", "A command cloud-init ran when the machine was first set up."),
    ("linux:crash", "A program crashed: it had run."),
    ("linux:gui", "Files an account opened from the desktop."),
];

/// What a source is and what a row of it proves: nothing for one not known here.
pub fn source(artifact: &str) -> Option<&'static str> {
    let a = crate::provenance::artifact_base(artifact);
    SOURCES.iter().filter(|(start, _)| a.starts_with(start)).max_by_key(|(start, _)| start.len()).map(|(_, said)| *said)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_source_is_told_by_the_longest_start_of_its_name() {
        assert!(source("evtx:4688").unwrap().starts_with("Security 4688"));
        assert!(source("evtx:taskscheduler:129").unwrap().contains("created the process"));
        assert!(source("evtx:taskscheduler:119").unwrap().starts_with("Task Scheduler operational"));
        assert!(source("ntfs:usn:prefetch_created").unwrap().contains("Prefetch file written"));
        assert!(source("ntfs:usn:file_create").unwrap().starts_with("The change journal"));
        assert!(source("prefetch:carved [@0x200]").unwrap().starts_with("Prefetch"));
        assert!(source("registry:bam:deleted").unwrap().starts_with("BAM"));
        assert!(source("linux:journal:sudo").unwrap().starts_with("sudo"));
        assert_eq!(source("something:else"), None);
        // every start is written once, and every group says something
        let mut starts: Vec<&str> = SOURCES.iter().map(|s| s.0).collect();
        starts.sort_unstable();
        starts.dedup();
        assert_eq!(starts.len(), SOURCES.len());
        assert!((0..8).all(|lane| !group(lane).is_empty()));
    }
}
