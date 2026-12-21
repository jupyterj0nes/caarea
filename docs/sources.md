# What CAAREA reads

[← README](../README.md)

Every source below lands in the same nineteen-column CSV ([the format](csv-format.md)). Every row is evidence that something ran, was opened or was installed at a moment: what only says that a host is *set* to run something is not read here ([What is left to faramir](#what-is-left-to-faramir)). Windows and Linux evidence can sit in the same run: a KAPE zip from the file server and a UAC tarball from the web server end up in one timeline, sorted together, each row stamped with its host.

## Windows

| Source | Events / keys | Notes |
| :--- | :--- | :--- |
| Security.evtx | 4688 process creation, 4689 process exit, 4608 startup (boot marker), 4697 service install, 4698-4702 task created / deleted / enabled / disabled / updated, 4648 logon with explicit credentials (the program that did it), 4611 logon process registered with LSA, 5145 a pipe of remote execution opened on `IPC$` (`svcctl`, `atsvc`, `winreg`, `PSEXESVC…`), 1102 audit log cleared | `DOMAIN\user`, PID from `NewProcessId`, task command pulled out of the task XML |
| System.evtx | 7045 service installed, 7034 service crashed, 7036 service state change, 7000 / 7009 service that did not start, 7031 service died and its recovery action, 7040 start type changed to or from disabled, USER32 1074 shutdown asked (program, user, reason), PrintService 316 driver added / 808 plug-in the spooler could not load, 104 log cleared, Kernel-General 12 OS started (boot marker), MsiInstaller 1033/1034/11707/11724 | account from `AccountName` |
| Application.evtx | 1000 application error, 1001 Windows Error Reporting, MsiInstaller 1040 transaction begins / 11708 installation failed, SideBySide 33 program that could not start, MSSQL 15457 option changed (`xp_cmdshell`), Program Compatibility Assistant 17, Application-Experience 500 compatibility fix applied | faulting binary, module, exception |
| Sysmon | 1 process creation, 5 process end, 6 driver loaded, 7 image loaded, 11 file created; what a running process did: 2 creation time changed, 3 network connection, 8 thread started in another process, 10 process opened, 15 named stream written, 17 pipe created, 19 / 20 / 21 WMI filter, consumer and binding, 22 DNS query, 23 / 26 file deleted, 25 process tampering, 27 executable blocked, 28 shredding blocked, 29 executable written | image, command line, parent image, user |
| PowerShell (Windows PowerShell and PowerShell 7, `PowerShellCore`) | 400 engine start, 403 engine stop, 600 provider start (the host's command line), 800 pipeline, 4100 error with context, 4103 module logging, 4104 ScriptBlock, 53504 IPC thread (a PowerShell process started, with its PID) | full script block text, command invocation with parameters |
| TaskScheduler/Operational | 100, 102, 106, 107, 108, 110 (run by a user), 118, 119, 129, 140, 141, 142 (disabled), 200, 201 | started, completed, registered, triggered, launched, updated, deleted, action started / completed |
| WMI-Activity/Operational | 5857 provider loaded, 5858 query, 5859/5860 permanent / temporary consumer, 5861 consumer bound | query text, client PID |
| AppLocker | 8002-8007, 8020-8022 | allowed, audited, blocked executables, scripts and packaged apps |
| Windows Defender/Operational | 1006-1008, 1015, 1116, 1117, 1118 / 1119 action failed, 5001 real-time protection disabled, 5007 setting changed (an exclusion added) | threat, path, process, action |
| Shell-Core/Operational | 9707 / 9708 | Run / RunOnce command started / finished |
| BITS-Client/Operational | 3, 4, 59, 60 | job created / completed, transfer started / stopped with URL |
| Prefetch (`*.pf`) | up to eight run times per executable, run count, files loaded, volume | XP to Windows 11; the Windows 10/11 `MAM` compression is decoded in-process. Servers do not write Prefetch unless enabled |
| PSReadLine `ConsoleHost_history.txt` | every command typed in an interactive PowerShell | no per-line time: rows carry the file time, in order |
| PowerShell transcripts `PowerShell_transcript.*.txt` | each session (user, run-as user, the host application with its command line, PID) and each command typed | times are the host's local time: the zone is taken from the file's own last write, and the row says when it could not be |
| .NET usage logs `CLR_v4.0\UsageLogs\<program>.log` (also `CLR_v4.0_32`, `CLR_v2.0`, the profile of SYSTEM) | one row per program that loaded the .NET runtime under a user, with the assemblies loaded | names the host an assembly was loaded into (`execute-assembly`); the row is the file's last write |
| WER `Report.wer` | crashed program, module, exception, PID | `ReportArchive` and `ReportQueue` |
| Defender `MPLog-*.log`, `MPDetection-*.log` | processes the engine scanned on behalf of (with PID), the process each behaviour-monitoring report names (image and PID), detections | a behaviour-monitoring row is dated by the block's own `ProcessCreationTime`, when the process started; the report's name, signature and its own time (host clock) are in the command line |
| PCA `PcaAppLaunchDic.txt`, `PcaGeneralDb*.txt` (Windows 11) | program launches with time, exit code | |
| SRUM `SRUDB.dat` | per application and user: runs with start and duration (app timeline, Windows 10 1709+ clients), CPU time and bytes read / written per hour, network bytes per hour (data usage); up to 60 days back. Not read: network connectivity, energy, push notifications and the SDP tables | pure-Rust ESE reader, dirty databases read as far as their pages allow |
| Jump Lists (`*.automaticDestinations-ms`, `*.customDestinations-ms`) and `Recent\*.lnk` | which application opened which target and when, access counts, command-line arguments, origin machine | a shortcut of a `Recent` folder (Windows' or Office's) is an opening of its target, dated by the shortcut's own file time (its last write is the last opening); a shortcut anywhere else (desktop, Start menu, `Startup`) gives no row, because it shows that a shortcut was made and not that its target ran; an entry of a custom Jump List says it was listed by the application, which is not by itself an opening; well-known AppIDs are named |
| Windows Timeline `ActivitiesCache.db` | applications opened (with the document or URI) and the seconds each one held the focus, per account, about 30 days back; rows still queued in `ActivityOperation` included | SQLite read from a scratch copy with its write-ahead log, the evidence is never written |
| `RecentFileCache.bcf` (Windows 7 / 2008 R2) | executables run since the last ProgramDataUpdater pass | no per-entry time: rows carry the file time, in order |
| `Syscache.hve` (Windows 7 / 2008 R2) | executables processed by the Application Experience service: MFT reference, SHA-1, program id; key write time | parsed as a hive, freed cells included |
| `$MFT` | executables and scripts written outside the system folders (created and modified times, size, resident script content quoted), Prefetch, logs, hives and histories anywhere; freed records carry the `deleted` origin | `$SI` created before `$FN` created is noted |
| `$UsnJrnl:$J` | every program run (its Prefetch file is created or rewritten), binaries dropped, renamed, modified or deleted, event logs truncated, histories and reports removed | folders come from the `$MFT` of the same volume, and only when the `$MFT` record still is the folder the journal named (same sequence number, or one more on a freed record): a record given to another folder since gives `C:\[UNKNOWN]\name` and says why. A copy of any size is read, a piece at a time, holes included |
| SYSTEM / SOFTWARE | BAM/DAM, ShimCache, TaskCache (the last start the scheduler recorded for each task; a task that never started gives no row), installed programs, compatibility layers (`AppCompatFlags\Layers`), `Tracing\<program>_RASAPI32` (a program that ran and used the network) | |
| NTUSER.DAT / UsrClass.dat | UserAssist, RunMRU, RecentDocs, TypedPaths, WordWheelQuery, MUICache, Compatibility Assistant store, RecentApps, FeatureUsage, CapabilityAccessManager (camera, microphone, location use per program), Office TrustRecords (each with its own time, and whether content was enabled), Sysinternals `EulaAccepted` (first run of each tool by the user), Compatibility Assistant `Persisted`, compatibility layers, Remote Desktop client servers (`Terminal Server Client\Servers`), Open / Save dialog programs (`LastVisitedPidlMRU`), profile load/unload | user taken from the path (`Users\<name>\NTUSER.DAT`) |
| Amcache.hve | files and programs with SHA-1 | |

A row takes its computer from the event itself or, for the files that carry no name (hives other than SYSTEM, Prefetch, WER, Defender logs, PCA, SRUM, `$MFT`), from the nearest SYSTEM hive above the file. Where a tree holds no SYSTEM hive, its event logs name it: the `Computer` most of their newest records carry (a renamed machine has its old name only in old records). The name of the package the evidence came in is used when the tree names nothing. One host met under its short name and its full one (`DC01` in the registry, `DC01.dev.corp.test` in the event logs of a domain member) is put under the short name when both are in the run; a host only ever named in full keeps the full name. A short name written with other capitals (`ws01`, `WS01`) is one host, under the casing most rows carry. A short name met under two domains is two machines (`srv01.a.example` and `srv01.b.example`), and a bare `srv01` in the same run could be either: none of those names is changed.

Every `.evtx` in a folder is parsed and filtered by provider and event id, so renamed channel files are fine. Dirty hives are repaired before parsing: `.LOG1`/`.LOG2` entries are verified (Marvin32 hashes), applied in sequence order and only when they belong to that hive. The result matches, byte for byte, what Windows itself produces when it loads the same hive. Freed registry cells and unused `$MFT` records are read by default and carry the `deleted` origin in `artifact`. Of the freed cells, the ones a run leaves are rows: BAM entries, UserAssist, MUICache, the Compatibility Assistant store, Amcache entries, and any other key or value named after a program (`C:\Tools\x.exe.FriendlyAppName`) or typed in the Run dialog. A freed setting whose data is a command (a deleted service, a Run value, a scheduled task) is not.

## Linux

| Source | What is extracted |
| :--- | :--- |
| `pacct` / `psacct` / `acct` | every terminated process: command, UID, PID, PPID, flags (`struct acct_v3` and legacy `struct acct`, both byte orders) |
| `audit.log` | `USER_CMD` (sudo) and `execve` calls rebuilt from `SYSCALL` + `EXECVE` + `CWD` + `PROCTITLE`, hex decoded |
| systemd journal (`/var/log/journal/**/*.journal`, `*.journal~`) | `sudo` (a refused one says so), `su`, `pkexec` and cron command lines, units started by systemd, and the first message of every process that logged (PID and command line from the trusted fields). This is where Fedora, RHEL 8+, Arch and Debian 12 keep what `auth.log` used to hold |
| `auth.log`, `secure`, `cron`, `syslog`, `messages`, `kern.log` | cron jobs, `sudo` commands, `su` switches, kernel segfaults; classic and RFC 3339 timestamps; rotated `.gz`, `.xz` and `.bz2` copies are read too |
| `.bash_history`, `.zsh_history`, `fish_history` | shell commands (with epoch stamps when present), as `linux:shell:*` |
| `.python_history`, `.mysql_history`, `.psql_history`, `.sqlite_history`, `.node_repl_history`, `.irb_history`, `.rediscli_history` | what was typed into the interpreter, as `linux:repl:*`: the interpreter is the process, the statement its command line |
| `.lesshst`, `.viminfo` | commands run from `less` (`linux:pager:*`), files edited |
| `dpkg.log`, `apt/history.log`, `dnf.rpm.log`, `yum.log`, `pacman.log`, `zypp/history`, UAC rpm query | package installs, and the exact `apt`, `pacman` and `zypper` command lines with the user who ran them |
| `/var/lib/systemd/timers/stamp-*` | when each persistent timer last fired (`linux:systemd:timer_triggered`): systemd touches the stamp when the timer fires, so the row is dated by the file |
| Core dumps: `systemd-coredump` in the journal (`COREDUMP_EXE`, `COREDUMP_CMDLINE`, signal, uid, PID) and in text syslog | a process that died on a signal: it ran | |
| `wtmp`, `btmp`, `utmp` | logins, logouts, boots, failed logins |
| Docker `config.v2.json`, containerd task `config.json`, podman `containers.json` | containers created, started and finished: image, command, user, PID |
| `cloud-init.log`, `/var/mail/*` | user-data and `runcmd` scripts run at first boot; cron job output mails with the command in the subject |
| `recently-used.xbel` | documents opened from the desktop |
| UAC `ps -axo ... lstart`, `running_processes_full_paths.txt` | running processes, deleted binaries still in memory, executions from `/tmp` and `/dev/shm` |

A rotated log compressed with gzip, xz or bzip2 (`auth.log.2.gz`, `audit.log.1.xz`, `syslog.3.bz2`) is inflated and read as the plain one, whatever the log: up to 1 GB inflated, the rest is cut. One that is damaged or cut short gives no rows.

Linux logs that only carry wall-clock time are corrected with the host's own time zone, found in the evidence: see [Time zones](time-zones.md).

## What is left to faramir

caarea answers *what ran*. What a host is *configured* to run is persistence, and [faramir](https://github.com/jupyterj0nes/faramir) reads it, live and deleted. These sources name a command and carry no evidence that it ran, so caarea does not read them, does not copy them out of an image or a package, and writes no row for them:

| Not read by caarea | The rows it used to give | What caarea still has of it |
| :--- | :--- | :--- |
| The `Services` key of SYSTEM | `registry:services` | a service installed (7045, 4697), started or stopped (7036), crashed (7034, 7031), failed to start (7000, 7009) |
| `Run` / `RunOnce` keys | `registry:runkeys` | a Run command started and finished (Shell-Core 9707 / 9708) |
| The registration of a scheduled task in TaskCache | `registry:tasks:registered` | the last start of the task from the same key (`registry:tasks:last_start`), and the TaskScheduler and Security events |
| Task definitions, `System32\Tasks\**` | `task:xml` | the same events; a task file written or deleted is a `$MFT` / `$UsnJrnl` row |
| Winlogon, Image File Execution Options, SilentProcessExit, AppInit | `registry:persistence:*` | nothing: they are settings |
| The WMI repository `OBJECTS.DATA` | `wmi:commandline_consumer`, `wmi:script_consumer`, `wmi:event_filter`, `wmi:binding` | a consumer registered or bound (WMI-Activity 5859 to 5861, Sysmon 19 to 21) |
| Deleted services, Run keys and tasks in freed hive cells, and freed settings that hold a command | `registry:services:deleted`, `registry:runkeys:deleted`, `registry:tasks:deleted`, most `registry:deleted_key:deleted` / `registry:deleted_value:deleted` | freed cells a run leaves (see above) |
| `/etc/crontab`, `/etc/cron.d/*`, `/var/spool/cron/**` | `linux:cron:scheduled_job` | each run of a job: cron in the journal and in syslog, the mail cron sends with its output |
| systemd `.service` and `.timer` units | `linux:systemd:service`, `linux:systemd:timer` | units started (journal, syslog, auditd) and the last time a timer fired (stamp files) |

An event log record that says a service was installed or a task registered stays: it is a dated action somebody took, with the account that took it, and it is how remote execution through a service or a task shows. The hunt says of such a row that the program *is set to run*, not that it ran.

Web server access logs (`access.log`, `access_log`) are not read either: a line says what a client asked and what the server answered, not that anything ran on the host. A webshell that runs a command leaves its own process: the web server's process starting a shell in 4688, Sysmon 1 or auditd `execve`, which caarea reads and the hunt judges (`WEB-SERVER-SHELL`).

## Disk images and live volumes

E01/Ex01, raw/dd and virtual disks (VMware VMDK: monolithic or split, sparse or flat; Hyper-V VHD and VHDX, fixed or dynamic; QEMU QCOW2, the disks of KVM / libvirt, Proxmox, OpenStack and Nutanix AHV: versions 2 and 3, compressed with deflate or zstd, an overlay together with its backing files when they are in the same folder) are read in place, without converting or mounting. MBR and GPT partition tables, NTFS traversal, BitLocker detection (encrypted volumes are reported and skipped; decrypt first). Linux images are read the same way: ext2/3/4 and XFS (v4 and v5) partitions, bare partition images and ext4 or XFS logical volumes inside LVM2 are walked with pure-Rust readers (`ext4-view`, `rust-fs-xfs`, the driver faramir uses) and the files listed above (plus `/etc/hostname`, `/etc/localtime` and its symlink target) are staged with their original paths. XFS has no block journal, so nothing deleted comes back from it the way the ext4 journal gives it; `--carve` still reads the raw bytes. btrfs is not read yet.

From the live volume and from **every Volume Shadow Copy**: event logs, `config` hives with their transaction logs, `Amcache.hve`, `NTUSER.DAT` and `UsrClass.dat` of every profile, Prefetch, WER reports, Defender logs, PCA logs, SRUM, `RecentFileCache.bcf`, `Syscache.hve`, `$MFT`, `$UsnJrnl:$J` and, per profile, the PowerShell history, Recent shortcuts and Jump Lists and the Timeline database. Shadow copies are read with [vshadow-rs](https://github.com/jupyterj0nes/vshadow-rs), pure Rust, straight from the image. Events that only exist in a shadow copy are tagged with the snapshot time (`evtx:4688:vss [2026-09-04T08:12:53Z]`); a live event and its snapshot twin are not shown twice.

A running Windows host is read the same way through its volume device (`caarea -f \\.\C: -o out.csv`, as administrator), and a running Linux host through its block device (`caarea -f /dev/sda1`). `--stage-dir` keeps the artifacts extracted from images, live volumes and archives.

## Triage packages and archives

KAPE, Velociraptor, UAC, Cortex XDR and CyLR packages are recognised zipped or unpacked, and so are plain zips and tarballs nested in each other (five levels deep). Archives are unpacked into an isolated, per-run temporary folder; entries cannot escape it, symlinks are never followed, and packages with the same file name from different hosts never overwrite each other. The evidence itself is only ever read.
