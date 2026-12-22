# Changelog

## Unreleased

### Persistence is faramir's: what is only set to run is no longer read

caarea answers what ran. A source that names a command and carries no evidence that it ran is persistence, and [faramir](https://github.com/jupyterj0nes/faramir) reads it, live and deleted. These are no longer read, no longer copied out of an image or a package, and give no row (there is no option that brings them back):

- **Registry**: the `Services` key (`registry:services`), `Run` / `RunOnce` (`registry:runkeys`), the registration of a task in TaskCache (`registry:tasks:registered`), Winlogon / Image File Execution Options / SilentProcessExit / AppInit (`registry:persistence:*`). TaskCache keeps its one execution row, the last start of each task (`registry:tasks:last_start`, dated by that start).
- **Freed hive cells**: a deleted service, Run key or task (`registry:services:deleted`, `registry:runkeys:deleted`, `registry:tasks:deleted`), and of the two catch-all kinds (`registry:deleted_key:deleted`, `registry:deleted_value:deleted`) every key or value that is a setting holding a command (`ImagePath`, `InstallLocation`, a Run value). Those two kinds stay for what a run leaves: a key or value named after a program, an entry of the Run dialog. BAM, UserAssist, MUICache, the Compatibility Assistant store and Amcache in freed cells are unchanged.
- **Files**: task definitions under `System32\Tasks` (`task:xml`) and the WMI repository `OBJECTS.DATA` (`wmi:commandline_consumer`, `wmi:script_consumer`, `wmi:event_filter`, `wmi:binding`).
- **Linux**: crontabs (`linux:cron:scheduled_job`) and systemd units and timers (`linux:systemd:service`, `linux:systemd:timer`). The stamp a timer leaves when it fires stays (`linux:systemd:timer_triggered`).

What stays of each is the evidence that it ran or that somebody set it up at a moment: the event log records (7045, 4697, 7036, 4698 to 4702, TaskScheduler, WMI-Activity, Sysmon 19 to 21, Shell-Core 9707 / 9708), cron and systemd in the journal and syslog, timer stamps. [docs/sources.md](docs/sources.md#what-is-left-to-faramir) has the table. Measured on the repository's two disk images and on public test sets (plaso, Velociraptor, EVTX-ATTACK-SAMPLES), old build against new: 788 rows leave, every one of a kind above, and no other row changes, in content or in order.

### What a row says is what the evidence says

- **A file given with `-f` says the computer it says, or none.** A row whose file does not name its computer (NTUSER.DAT, Amcache.hve, SOFTWARE, a Prefetch, an `$MFT`) took the `ComputerName` of a SYSTEM hive given in the same run, and a Linux file the host of an `etc/hostname` next to it or the name of its folder: files given together are not shown by that to be of one machine. Those rows are now `Unknown`, and the run says so for each file (`W-HOST-01`, with the count of its rows). `--hostname NAME` writes the computer the analyst knows the files are from, in the rows that would be `Unknown` only: a row whose file names its computer (an event, a SYSTEM hive, a syslog line) keeps it. `--hostname` without `-f` is refused (`E-ARG-04`): a folder, an image or a package says its computer itself. Each row of a `-f` file keeps its file in `source_file`.
- The user columns hold users. A service install (7045) has the account that installed it as subject and the account the service runs as as target; the start type is no longer put there, nor the integrity level of a Sysmon 1, nor a literal `SYSTEM` where the record names nobody, nor the address of a web client. A row of a machine hive has no user; a row of a profile hive has the user of the profile.
- An Amcache row is dated by the last write of its key, and its text says so (`Amcache entry written at this time (key last write)`): that is when the entry was written, not when the program ran.
- A shortcut (`.lnk`) is an opening only in a `Recent` folder. One on the desktop, in the Start Menu or in Startup says where a program is, not that it was opened, and gives no row; the image lists no longer stage those folders.
- USN journal: the parent of a record is the folder only when the sequence number of the reference is the one the MFT record has now; a record number given to another folder since no longer lends its path. A copy of `$J` of any size is read in pieces to its end (one over 2 GB was not).
- Hunt: the title of a finding says "ran" only of a row that is a run; of a file seen, a service installed or a task registered it says that.
- Bash history: a command of several lines after a time stamp is one row, as bash reads it; `#1` or any `#` and digits that is no time between 1990 and 2100 is a line of the command, not a row of 1970.
- Two full host names with one first label (`ws01.corp.example`, `ws01.lab.example`) are two machines: nothing of that label is folded, the bare short name included.
- `GEN-DUPLICATE-CORE` counts processes, not rows: the start Security (4688) and Sysmon (1) both write is one process (the PID within one boot), and a row with no PID counts as none.
- Carving: a journald file is taken as far as its objects go, not as long as its header says. A header that claims megabytes no longer hides the structures inside that span, and a header with no object after it carves nothing.

### An option that cannot be honoured stops the run

- Every option that used to be ignored in silence now ends before anything is read, with a numbered error (`E-ARG-01` to `E-ARG-08`) and exit code 2: `--toi-window` without `--toi`, a start after the end (`--start-time`/`--end-time`, `--hunt-from`/`--hunt-to`), `--threads 0`, a `RAYON_NUM_THREADS` that is no number, two outputs that name one file, options of a run given with `--state`, `--ui` or `--to-agentc00pr` and the reverse, a `--ui-event` or a line of `--ui-events-file` that names no row, a `--ui-shot-size`/`--ui-shot-scale`/`--ui-shot-after` that cannot be read, a timeline given to `--to-agentc00pr` that is not there. `--help` and docs/cli.md ("Exit codes and options refused") list the exit codes and the codes.
- `--stage-limit SIZE` (64G unless given): the most bytes one file may take on the staging disk when it is unpacked from an archive or copied out of a disk image. A few kilobytes of archive, or the run list of a sparse file, can claim any length; a file over the limit is not staged, is named with `E-STAGE-01`, and the run goes on. `--sparse-limit SIZE` (4T unless given): the longest hole read at the start of a sparse stream (`$UsnJrnl:$J`) looking for its data, `E-STAGE-02` past it.

### One layout for what is kept, files of earlier builds no longer taken in, a state read part by part

- **Files of earlier builds are no longer taken in.** caarea reads and writes exactly one layout: `BASE.caarea` next to a timeline outside a case, `case.agentc00pr` (and `cache/caarea/` for the two tables) inside a case of agentc00pr. Any other file is not looked at: a `NAME.procs.csv` or `NAME.hunt.csv` next to the timeline, a per-timeline `NAME.agentc00pr`, the doubled name `NAME.caarea.caarea`, a `NAME.caarea` next to a timeline that is inside a case. Such a file is not read, not moved, not removed and not spoken of, by a run, by `--state` or by the window. The code that moved them into place on the next writing is gone, and so are the options `--state-adopt` and `--state-json`, the codes `E-STATE-03`, `W-STATE-12`, `W-STATE-13`, `W-STATE-14` and `E-STATE-15`, and exit code 3. To have the table of a timeline written by an earlier build, run caarea again on the evidence.
- `WS01.csv` and `WS01.caarea.csv` in one folder both ask for `WS01.caarea`, and each keeps its own file, as in masstin and allymacb: `WS01.csv` has `WS01.caarea`, and `WS01.caarea.csv` keeps `WS01.caarea.caarea` for as long as that is so. When `WS01.caarea.csv` was there first, the first writing of `WS01.csv` moves its object to the doubled name (written, read back, then removed from where it was) and takes the name; a window that has that case open saves it in its new file. A doubled file is not looked at while `WS01.caarea` is free or is the file of `WS01.caarea.csv` itself. `E-STATE-07` is left for a name taken by a timeline with no other name to go to. Inside a case nothing changes: each timeline has its own key.
- A run with `--process-tree` or `--hunt` no longer stops for, or removes, a `<output>.procs.csv` / `<output>.hunt.csv` that is next to the output: it is no file of the run. A file named with `--process-tree-output` or `--hunt-output` is still not written over without `--overwrite`.
- A table that is not kept is no longer only "guessed from names": the window (Processes view), `--state` and `--state-part` say `W-STATE-16` with the command that makes it, a run of caarea on the evidence with `--process-tree` / `--hunt` that writes the timeline. caarea does not compute it when the timeline is opened, because it cannot: the creator PID, the Sysmon process GUIDs and the logon sessions the tree is resolved from are not columns of the CSV, and the findings depend on that tree and on rows the timeline may not hold.
- What is kept is read part by part. A value of another type or a word a later caarea added (`"threads": "many"`, `"view": "galaxy"`) no longer costs anything else: that part alone is left aside, named once (`W-STATE-11`, in `--state` and in the window), and written back exactly as found by every writing. Before, the window read its default and the next save wrote the default over the value, and a save of how the window was left replaced the whole `window` object with the three keys this version knows.
- A picture (`--ui-shot`) writes nothing: no state file is made or changed and the case is not saved.
- Inside a case, two programs keeping a table each at the same moment (one `procs`, one `hunt`) both find theirs in the cache: the file of the cache is now written under its own lock, a change at a time.
- New codes, in docs/cli.md ("Codes"): `W-STATE-11`, `W-STATE-16`.

## v0.5.0 (2026-12-14)

### One file for what is kept of a timeline, and a window that adapts to the machine

- Everything caarea keeps of `WS01.csv` is in `WS01.caarea` next to it, or, when the timeline is inside a case of agentc00pr (a folder above it holds a `case.json`), in the one `case.agentc00pr` of that case, with nothing next to the timeline. `<output>.procs.csv` and `<output>.hunt.csv` are no longer written by default: the process table and the findings go into that file, packed (30.1 MB of table is 11.0 MB there, read back in 0.1 s); inside a case they go to `<case>/cache/caarea/<timeline>.json` instead, so `case.agentc00pr` stays small (520 bytes for a timeline of two million rows) and the cache can be deleted. `--process-tree-output` and `--hunt-output` still write them as CSV. `--state`, `--state-part` and `--state-output` say and print what is kept. Files of older versions are taken in, checked and removed.
- Writing the state file is lossless: an exclusive lock on the file itself (no lock file), a check that the name still leads to the file locked, read, change of caarea's own object, temporary file, flush, rename. Six processes of 300 writings each on one `case.agentc00pr` lose none. A writer waits 5 seconds for the lock (`E-STATE-04` after that), a reader tries again for 2 seconds, a folder that gives no locks is written with a read-back check and said once (`W-STATE-10`), every writing adds one to `"rev"`, and the window writes through one thread that never makes it wait.
- A process table computed from another content of the timeline is no longer shown: the record says which content it is of, and the window says `W-STATE-06`.
- When OpenGL cannot open the window the same command starts again drawn by the CPU (`W-DRAW-01`); the fall back inside the same process could not work. Drawn by the CPU the window opens still (`--ui-motion` keeps motion); slow frames turn motion off once (`W-DRAW-03`); a timeline larger than the free memory is not read (`E-LOAD-01`).
- A key with Ctrl, Alt or Command held, or under a dialog, is no longer a shortcut. A mark on a second timeline during a run is written at once.
- `--ui-shot-size WxH`; a picture of `--ui-demo` no longer waits fifteen minutes without `--ui-shot-after`.
- At 1280 points the time column is read whole, the words of the hunt band wrap before the Fire button, the times under the lifetimes no longer overlap, and a short window keeps five rows of table.
- The codes are listed in docs/cli.md ("Codes").

### The window: the rows by the keyboard, an encoded command decoded

- The arrows, or `J` and `K`, select the row below and the row above; `Shift+N` goes to the flagged row before, as `N` goes to the next.
- Under a command line that carries `-EncodedCommand`, the side panel shows the script decoded, with its own copy button.
- Choosing a host with no process start no longer closes the window, and "Go to the worst" reaches its row with a host chosen (from the review).

### A second review before 0.5.0: the way back to agentc00pr, sudo, core dumps

- **To agentc00pr and back.** A timeline that agentc00pr produced itself is in its case by where it lies: caarea took it for missing (the case names it by a relative path), tried to add it again and was refused by the window that holds the case. And a row whose account is only in `subject_username` (every Sysmon 1, most 4688, 7045: a quarter of the rows of the public attack samples) was sent with that account as its user, which agentc00pr compares with the target user only: it opened with no row. Both fixed.
- **sudo.** The command of a row is the first `COMMAND=` after `USER=`: a command line that itself held ` ; COMMAND=` hid what really ran. A reason for a refusal is sudo's first field, not a folder called `command not allowed` in `PWD=`; `NOT authorized on host` and a missing terminal are refusals too.
- **Core dumps in the journal** were not recognised: the kernel keeps 15 characters of the name (`systemd-coredum`).
- **A Linux image cannot write outside the staging folder.** The home folders walked come from the image's `/etc/passwd`: one written with `\` or a drive letter would, on Windows, have replaced the staging folder it was joined to (a UNC path sends the file, and the analyst's credentials, to another server). Each part of a path of the image is now a name inside the folder.
- **PowerShell transcripts.** The zone of the host is worked out only from the footer of a session (`End time`), which is written as the file is closed: a session that was killed has none, and its last command, minutes older than the last write, gave a zone that was not the host's. A command with no time of its own goes after the last time known before it, not back to the start of the session; where the other commands of the session have a time, the row says it may be a line of output. The machine the header names is the row's host when nothing else names it.
- **The hunt no longer says "ran" of what did not run.** The name and folder rules read `processname` as a program: the package of an installer event, the destination of a BITS download and the page of a web request the server refused (a 404 for a name a scanner made up) are not one, and are left out of those rules. `..` in a path is not a hidden folder.
- **An archive cannot fill the staging disk.** An entry is written up to the size the archive gives for it and no further, and is not started when that size does not fit in what the disk has free (Linux and macOS; half a gigabyte is always left). A sparse tar entry or a compressed run of zeros a few bytes long could claim terabytes.
- **`--to-agentc00pr FOLDER`** (with `--ui-timeline`, and `--agentc00pr-name` for a new case) takes timelines to a case of agentc00pr and opens its window on them from the command line, as the window's `agentc00pr` button does.
- **`--tz -05:00` works** (a zone west of UTC was read as an unknown option; the window could not run a case with one).
- **No timestamp outside the years 1601–9999.** A field of all ones, or milliseconds read as seconds, gave rows dated `+30828-…`, wider than every other timestamp and sorted before all of them; such a value is now no time.
- **A timeline that was written whole is not thrown away** when it cannot take the place of the old one (open in another program): it stays in `<output>.writing` and the error names it.
- Hunt: `md5sum` is not the kernel thread `md` (and `jbd2/…`, `ext4-rsv-conversion`, `zswap-shrink` are recognised now); `watchdog` and `watchdogd` are also real daemons and left the list; `python3.10`, `perl5.34` count as interpreters under a web server or a service account; the files of `C:\Windows\Installer` itself are not "random names".
- USN journal: only a file named `PROGRAM-XXXXXXXX.pf`, in the Prefetch folder when the path is known, says a program ran.
- PCA: the exit code was written twice.
- **MPLog: a line whose time has no `Z` keeps its own time.** It took the time of the line before it (years off in the public sample) and its detection gave no row.
- Process tree: the `smss.exe` of each new session is not a boot (only the one System starts, PID 4, is; logs that do not name the creator rely on `wininit.exe` and the boot events), and a `wininit.exe` run from outside System32 is not one either.
- Window: the note being typed is kept when the table is replaced (a run ends, another case opens), and the marks made during a run are not forgotten when reading the new timeline fails.
- Docs: artifact names of Defender and WER, how duplicates are told, how carved EVTX is checked.
- Defender 1008 is an action that failed, not a detection. `regsvr32 -i:` (with a dash) and `url.dll,OpenURLA` fire as their `/i:` and `OpenURL` forms do.

### Four hunt rules no longer fire on what Windows and administrators do

- `CMD-REGSVR32`: `regsvr32 /s scrobj.dll` registers a library; the rule asks for `/i:` as well.
- `CMD-RUNDLL32`: `url.dll,FileProtocolHandler` with a web address or a document is what the shell does; the rule asks for a program, a script, or a handler such as `file:` or `ms-...:`.
- `CMD-MSIEXEC-REMOTE`: the address has to be the package (`/i https://...`), not a property (`SERVERURL=https://...`).
- `CMD-REVERSE-SHELL`: `</dev/tcp/host/22` is a port check; the rule asks for the socket to be given to a shell (`>&`, `<>`, `sh -i`).

On the public attack samples the findings of these rules are the same as before.

### Options that cannot be honoured are refused, not ignored

A `--start-time` or `--end-time` that is no date ran before with no filter at all, and `--toi-window abc` ran as 24 hours. Now each stops the run with its name, as do `--toi` given with `--start-time` or `--end-time` and `--hunt-output` without `--hunt`. `--process-tree` no longer replaces an existing `<output>.procs.csv` without `--overwrite`.

### Linux: processes that dumped core, units started in text syslog

- **Core dumps**: `systemd-coredump` in the journal (executable, command line, signal, uid, PID of the process that died) and in text syslog.
- **Text syslog**: units started by systemd (`Started ...`), as the journal already gave.
- A `sudo` that was refused says so, and its row is named after the command.

What a host is configured to run (`at` jobs, `rc.local`, `ld.so.preload`, shell profiles, autostart, SSH forced commands, udev rules) is persistence: [faramir](https://github.com/jupyterj0nes/faramir) reads it. caarea keeps to what ran.

### New sources: PowerShell transcripts, .NET usage logs, six registry traces

- **PowerShell transcripts** (`PowerShell_transcript.*.txt`): a row per session (user, run-as user, the host application with its whole command line, PID) and a row per command typed. A transcript writes the host's local time with no zone: the zone is worked out from the file's own last write, which is UTC and falls on the last line, and applied when it comes out as a zone can be; when it does not, the times stay as written and the row says so.
- **.NET usage logs** (`AppData\Local\Microsoft\CLR_v4.0\UsageLogs\<program>.log`, the 32-bit and 2.0 folders, the profile of SYSTEM): the runtime writes one file per program that loads it, named after the program, so a host an assembly was loaded into (`execute-assembly`) is named there. The row carries the assemblies loaded, the ones outside the framework first.
- **Registry**: Sysinternals `EulaAccepted` (the first run of each tool by each user), compatibility layers, the Compatibility Assistant's `Persisted` list, the Remote Desktop client's servers, the programs that showed an Open / Save dialog (`LastVisitedPidlMRU`, with their position in the list), and `Tracing\<program>_RASAPI32` (a program that ran and used the network).

Disk images stage the new files (usage logs of every profile and of SYSTEM, transcripts under `Documents`).

### Forty more event ids: what a running process did, and what was asked of the host

Read from the event logs now, each mapped from real records of public attack samples and tested:

- **Sysmon**: 2 (creation time changed), 3 (network connection), 8 (thread started in another process), 10 (process opened: who read LSASS), 15 (named stream), 17 (pipe created), 19 / 20 / 21 (WMI filter, consumer, binding: the consumer row is named after what it runs), 22 (DNS query), 23 / 26 (file deleted), 25 (process tampering), 27 / 28 / 29 (executable blocked, shredding blocked, executable written).
- **Security**: 4648 (a program logging on with other credentials: runas, schtasks, PsExec), 4611 (logon process registered with LSA), 5145 only for the pipes that carry remote execution on `IPC$` (`svcctl`, `atsvc`, `winreg`, `PSEXESVC…`, the default pipe names of Cobalt Strike): a share is opened thousands of times a day and none of that is execution.
- **Services**: 7000 and 7009 (a service that did not start: what is left of a PsExec clone whose binary is not a service), 7031 (died, and the recovery action), 7040 only when a service goes into or out of `disabled`.
- **PowerShell**: 403, 600 (both carry the command line of the host), 4100, 53504 (a PowerShell process started, with its PID); 4103 and 4104 of PowerShell 7, which logs under the provider `PowerShellCore` and was not read.
- **Task Scheduler**: 110 (run by a user), 142 (disabled).
- **Defender**: 1006-1008, 1118, 1119, 5001 (protection off), 5007 (a setting changed: an exclusion added).
- **Others**: USER32 1074 (who shut the machine down, with which program), MsiInstaller 1040 and 11708, SideBySide 33, SQL Server 15457 (`xp_cmdshell` enabled), Program Compatibility Assistant 17, Application-Experience 500, PrintService 316 and 808.

A NUL byte inside a field (a `%00` decoded from a web request) is written as `\0`: it made CSV readers refuse the whole timeline.

### A review of the whole code: what it found and what was fixed

Every part of the code was read against the formats it parses and against evidence written to break it. Fixed, each with a test:

**Evidence that writes outside the staging folder.** A file name inside a disk image was joined to the staging folder as it came. An NTFS index holds whatever was written to it, so an entry of `Windows\System32\Tasks` called `..\..\x` or `/home/u/.zshenv` was written wherever it said. Names with a separator, a drive or `..` are now skipped, in NTFS, ext4 and XFS; a mount point of `/etc/fstab` with `..` in it is not a mount point.

**Evidence that stops the run.** A Prefetch file whose compressed stream declares a match of 4 GB (memory), a QCOW2 header whose backing-file offset wraps (panic), a collector archive that declares a size of 2^62 (memory), a damaged `PcaGeneralDb` line (panic), and a long file name in Cyrillic or Chinese under `--hunt` (panic in the clean reference's masking).

**Rows that were lost.**
- The registry hives of a profile whose name holds `.log` (`j.logan_NTUSER.DAT`) were taken for transaction logs and skipped.
- An `audit.log` written with `name_format` (every line starts `node=<host>`) gave no rows, parsed or carved.
- A `.zsh_history` without `EXTENDED_HISTORY` (the default of zsh) gave no rows; one with it lost every line of a command after the first, and every command with a non-ASCII character.
- `@reboot` and `@daily` lines of `/etc/crontab` and `/etc/cron.d`.
- sudo lines with `GROUP=`, `TSID=` or `ENV=` between `USER=` and `COMMAND=`.
- The command history of vim on a host in English; the stamps of a tcsh history, which came out as commands.

**Rows that said the wrong thing.**
- `ExecStart=/usr/bin/env X=1 /tmp/evil --c2=203.0.113.4` was cut at the second `=`.
- The `COMMAND=` of sudo in the journal was cut at the first ` ; ` or `]` of the command itself.
- A sudo that was **refused** (not in sudoers, command not allowed, wrong password) looked like one that ran: it now starts `[sudo refused: <why>]`.
- A scheduled task with several actions kept only the last: the row is named after the first and its command line carries all of them.
- Every Office TrustRecord took the time of its key and was called "Macro Execution Enabled". Each now takes its own time, and says whether content was enabled or the document was only opened for editing.
- A SHA-1 from Syscache that begins with zeros lost them; the one from Amcache kept the `0000` in front of it.

**The hunt.**
- A program under `C:\Program Files (x86)\` lost its name (cut at ` (`), so 32-bit Office, Edge and Acrobat starting a shell fired no rule.
- Command-line rules: `-window hidden` and every other prefix of `-WindowStyle`; `net user /add name`; a service whose image is `%SystemRoot%\System32\cmd.exe` or under `SysWOW64`; `-DisableRealtimeMonitoring:$true`, `net stop windefend`; `sh -c "$(curl …)"`, `curl … | sudo -E bash -`. No longer fired by `reg save` of a subkey of `HKLM\SYSTEM`, nor by a line appended to a log with `>>`.
- The built-in clean reference of Linux lost the rows that were specific to the host it was measured on.

**The window.** Choosing a host with no process start after looking at the tree of another closed the window; "Go to the worst" did not reach its row when a host was chosen.

### The window: a double click, evidence dropped on it, a case, the timeline

A timeline was read in a spreadsheet, and built on the command line. caarea now has a window, as masstin and faramir do (egui; part of the default build, `--no-default-features` leaves it out). A double click opens it; from a shell caarea is still the command line, and `caarea --ui` opens the window.

- **Evidence in.** Disk images, packages or a folder dropped on the window. It looks under them in the background and says what a run will open; six options, each in words with its flag (hunt, carve, sources, a span of time, Linux time zone, threads and priority); the same run as a command line to copy.
- **The case.** `<name>.caarea`, a small JSON next to its timeline: the evidence, the options, the last run, how the window was left. Reading again carries verdicts and notes onto the new rows.
- **The run.** The same binary as a child process with `--progress-json` (new: one JSON object a line), drawn as it goes: the pieces and the parser families while reading, the image as a grid with percentage, bytes and time left while carving, the hunt, what it found. `Stop` ends it at once.
- **The timeline.** A card per host, tracks of what ran over time (eight groups of sources, each in its colour, that `Unfold all N sources` opens into one line for every artifact, or a click on the name of a group opens alone; a click on a source keeps its rows; a dot for the rows of a moment, a diamond for each row the hunt flagged that says what it is under the pointer and opens its row on a click), the rows (filtered on every core, only those in sight drawn), the selected row in words. A right click on a cell: `Contains` / `Does not contain` its text, as chips that add up; copy the cell, the command or the row. `--ui-filter contains=COLUMN:TEXT`.
- **The hunt.** `Hunt` in the header: what it flagged, the worst row, the rules that fired, and running it, which asks from when the attacker could have been in. New flags `--hunt-from` / `--hunt-to`: the hunt reports only that span; every row stays in the timeline and feeds the process tree.
- **The look.** Inter for what the window says and JetBrains Mono for what the evidence says (SIL Open Font License, in `resources/fonts`). Rows the hunt flagged are tinted and carry their score in a plate; a host card draws when the host was busy; the panel of a row puts what the hunt said first. `--ui-row TIME` opens with that row selected.
- **The story.** Over the tracks, the rows the hunt flagged gathered into chapters (flagged rows of a host less than ten minutes apart): a numbered card each, with what ran, when, for how long and the rule that spoke the most, the time between them said, a band for each in the tracks. A click keeps its span and opens its first row; `C` is the next. In the processes, the one in focus is said as a sentence. A view come to rises under a line that crosses it.
- **Dates.** `FROM` / `TO` boxes under the tracks, `Reset the view`, and a span around the selected row.
- **Processes.** The process tree of a host to walk, and the same processes over time from start to exit. A creator no row starts (a shell that ran before the logs begin) is drawn at the head of the line, known by its image and PID, with every process it started; the panel of a process goes to its creator. The brothers of the process in focus are a row to walk along (the ones around it are drawn, in their order), and a click on `+ N more` draws the ones it stands for.
- **Logon sessions.** The process table has a sixth column, `session`: the logon ID of Security 4688 (the target's, when the event names one) and of Sysmon 1, the `ses` of auditd. In the processes, `Sessions` lists the accounts of a host and their sessions; a click on one is everything it ran, in order, told apart in the tree; its rows go to the timeline alone. The panel of a row names its session. `--ui-session ID`.
- **Rules of your own** (`Hunt`, key `3`). Twenty-eight rules to start from, parent and child first (who started what, drawn as creator, arrow, process; and `WINDOWS-FAMILY-TREE`, the whole table of who starts what in Windows that the engine's genealogy uses, a line a fact to read and change), each a sentence: read them, change their lists and conditions, write new ones, and `Fire` holds them against every row; what fired is ranked by rule and listed by row. Kept in `rules.json` with the settings of the account; nothing is written into the CSV. `--ui-view hunt`, `--ui-rule ID`, `--ui-fire`.
- **What a source proves.** The name of a group or a source in the tracks, and the panel of a row, say what the artifact is and what a row of it is worth.
- **agentc00pr.** The timeline, a row or the rows shown go into a case of agentc00pr and open there; `--ui-event` / `--ui-events-file` open the window on rows named the way agentc00pr names them to masstin and faramir.
- `verdict` and `notes` are written back into the CSV; every other column is kept byte for byte. `--ui-still`, `--ui-renderer software`, `--ui-shot`, `--ui-demo`.

- **Asleep when not looked at.** With `Motion` on the window drew thirty frames a second behind another window or minimised too (a third of a core, for hours). It now moves only while it is in front.

On Windows the binary carries the icon of the hound. [The window](docs/window.md).

### The binary starts on a host with no Visual C++ runtime

The Windows build imported `VCRUNTIME140.dll`; on a Windows Server that never had the runtime installed (a lab domain controller) caarea did not start at all (exit `0xC0000135`), so it could not be run in place there. The C runtime is now linked into the binary (`.cargo/config.toml`, `+crt-static`); the same build read that host's live volume (333,857 rows).

### `--process-tree`: the tree the hunt resolved, next to the timeline

The CSV names a parent but not its PID. `--process-tree` writes `<output>.procs.csv`: for each row that starts a process, the row of its parent (by PID and time, or by Sysmon GUID), whether that parent had exited, the parent PID and the exit time when the logs give one. The window draws its tree from it.

### Threads as masstin decides them

The pool took every core. It now leaves one to the system (`CAAREA_RESERVE_CORES` leaves more; a run from the window leaves two and runs below normal priority unless the box is cleared), is one thread on a machine of one to three cores, and is a ceiling: each wave of files measures what the machine has idle and puts that to work, less the cores left, so the run gives way while the machine is busy (`threads::on_idle_cores`). An EVTX takes a thread for every four chunks instead of the whole pool. The Windows file artifacts of a folder (Prefetch, shortcuts, Jump Lists...) are parsed a file per thread, in file order; they were read one after another. `--threads N` fixes the figure as before. The lab: 1.4 s measured, 1.3 s with `--threads 12`, 2.4 s with one thread; the three CSVs are the same bytes.

### What a parser reads from a folder, it reads from a package

A review of how every artifact is picked, on every way in:

- **Archives.** The filter that decides what is unpacked had its own list, shorter than the parsers' rules. It now asks the parsers (`parsers::linux::is_linux_artifact`, `ntfs::is_mft_name` / `is_usn_name`). Read from a zip, a tarball or a UAC package now, as from a folder: journald files, `wtmp` / `btmp` / `utmp`, `cloud-init.log`, mail spools, container configs, `pacman.log`, `dnf.rpm.log`, timer stamps, units under `systemd/user`, rotated web logs (`access_log-2026...`), `$MFT.bin`, `$UsnJrnl-$J`, task definitions exported as `.xml`.
- **Scheduled tasks with a dot in their name** (`.NET Framework NGEN v4.0.30319`, `updater.exe`) were never read, on any way in: only files with no dot under `Tasks` were looked at.
- **Linux logs.** Numbered rotations (`secure.1`, `cron.2`) were collected and not read. A rotated `apt/history.log.1.gz` lost its folder when inflated and with it its parser. SUSE's `/var/spool/cron/tabs/<user>`. A compressed file is inflated only when a parser wants what is inside: a 5 GB tarball lying in the folder is no longer put in memory.
- **The case folder's name no longer leaks into the rows.** A cron table was read as a user's when the word `spool` was anywhere in its path; a shell history took its user from the first `home` in the path, the analyst's own on a Linux workstation.
- **ext4 images keep each file's own time**, as XFS, NTFS and archives did: cron tables, units, timer stamps and the year of a syslog were dated by the moment of the extraction.
- **NTFS images:** `Syscache.hve` comes with its transaction logs.
- **Said, not silent:** a zip whose password is none of the known ones (it looked read and empty); a damaged event log or hive given with `-f` is a warning and the run goes on (it ended the run); a file left out by `--modules`.

### Every way in reads the same places

A second pass over the same review, checked on the lab (a Windows Server and an Ubuntu host read live):

- **Files NTFS keeps compressed** (`ProgramData\Microsoft\Windows\WER` on a server) were copied out of an image or a live volume as their compressed bytes, and gave nothing. They are inflated (LZNT1, `ingest::lznt1`): four reports of the lab server went from no row to four.
- **A disk image inside an archive** (a KAPE `--vhdx --zip` package) is staged as an image, with its shadow copies and its carving.
- **Linux images with more than one volume.** Each volume is put at its mount point (`/etc/fstab` by UUID, label, PARTUUID, device or LVM name; by what the volume holds when no table names it), so `/var/log` on its own partition is read. Logical volumes are read in place across their segments. A volume group that lies on several physical volumes of the disk is put together first: each one was read on its own, so a volume was said "not read" while it was, and a file in a segment of the other physical volume was not copied (lab image, two physical volumes, XFS and ext4 volumes: 2,666 rows before, 2,919 after, no warning). More places are taken: units under `/usr/lib/systemd`, `/lib/systemd`, `/run/systemd` and the user folders, podman's `containers.json`, and the histories of the home of every account of `/etc/passwd` (`/var/lib/pgsql`, `/opt/app`...).
- **NTFS images and live volumes:** each user's own WER reports, and the shortcuts of the Startup folders, the Desktop and Office's Recent.
- **A folder with several hosts.** Every family walks the folder the same way (a link or junction followed once, entries in name order, loops add nothing), and each file takes the host name and the time zone of its own tree: the nearest SYSTEM hive above it on Windows, the root it lies under on Linux. Only event logs and hives followed links before, so a case folder made of links gave their rows alone. What the evidence says beats the name of the package; a package with a generic name gives no host.
- **Known by content:** an event log, a hive or a Prefetch file under another name is read from a folder; an ext volume needs a whole superblock, not the two bytes of its magic; a file given with `-f` that starts with `FILE` needs a valid first record to be an `$MFT`.
- **Histories of interpreters** (`.python_history`, `.mysql_history`, `.psql_history`, `.sqlite_history`, `.node_repl_history`, `.irb_history`, `.rediscli_history`) and of `less` were written as shell commands run by bash. They carry their own names (`linux:repl:*`, `linux:pager:*`): the interpreter is the process, the statement its command line.
- **A user is a user of the evidence:** a hive staged as `svc_backup_NTUSER.DAT` keeps the whole name; a report under `ProgramData` unpacked beneath the analyst's profile no longer takes the analyst's name; `ntuser.ini`, `.blf` and `.regtrans-ms` are not hives.
- **Said, not silent:** `.7z`, `.rar`, `.tar.xz`, `.tar.bz2`, `.zst` and bzip2 logs (not read, each said once: a bzip2 log in a folder was said twice); a file that could not be copied out of an image, with its name; a cut-off tarball; a volume with no change journal; every file `-f` leaves out, with the reason. A `.gz` or `.xz` log stops inflating at 1 GB.
- **`\\.\PhysicalDriveN`** is read as a disk, sized by the system.
- **The look at the evidence** (the window's inventory) counts by the tests a run makes: a hive by its magic, a zip by its entries, containers that will not be opened apart.

### A host is one host: named by its event logs, and under one name

- **No more `Unknown` beside a named host.** The files that carry no computer name (task XML, WER, Defender logs, PCA, SRUM, Prefetch, `$MFT`, hives other than SYSTEM) took it from the nearest SYSTEM hive, and were `Unknown` in a tree that had none. Such a tree is now named by its event logs: the `Computer` most of their newest records carry (a renamed machine has its old name only in old records; the newest chunk of a few logs is read, not every record). A hive still wins where there is one, and both win over the name of the package. The same name goes to what is carved from an image with no hives, and to a paging file or a memory dump carved beside other evidence.
- **`DC01` and `DC01.dev.corp.test` are one host.** The registry writes the short name, the event logs of a domain member the full one, and the timeline had two hosts. A full name is now put under the short one when both are in the run and the first label is the short name, whatever the case; the run says which. The short name written with other capitals (`ws01` and `WS01`) goes under the casing most rows carry. A host only ever named in full keeps its name; addresses, names that only look alike and earlier names of a machine are left as they are. Only the `computer` column changes. On the lab triage: 183 `Unknown` rows and 3,811 rows under the full name are now the 4,711 rows of `SRV01`.

### Defender behaviour-monitoring rows carry the process

A `BEGIN BM telemetry` block of `MPLog` gave a row with PID 0 at the time of the log line before it. The row is now the process the block names: its `ProcessID`, its image and, as the time, its `ProcessCreationTime`. The report's name, signature, session and its own time (host clock) are in the command line. One row per report (the lab triage: 14 rows before, 36 now).

### Logs compressed with bzip2 are read

A rotated `.bz2` log (`auth.log.2.bz2`) was named in a warning and left out. It is now inflated and read as `.gz` and `.xz` are (pure-Rust `bzip2-rs`), up to 1 GB inflated. A file written as several streams one after the other (pbzip2, `bzip2` given several files) is read to its last stream.

### Links that lead out of the evidence are not followed

A symbolic link or a junction under a folder given with `-d` is followed only when what it leads to lies inside that folder: in a mounted image or a copied tree an absolute link (`var/log -> /mnt/data/log`, the junction `Users\All Users -> C:\ProgramData`) leads to the disk of the machine caarea runs on, and its files were read as evidence. The links left alone are said once per run, and the window's look under a folder counts them on its card, so a case folder made of links does not read as empty with no reason given. `--follow-links` (in the window, a box of the sixth option, kept in the case) follows them, for a case folder made of links to folders kept elsewhere.

### Images: names, archives, LVM on several disks, 4096-byte sectors

- Two images with the same name in one run (`a\disk.vhdx` and `b\disk.vhdx`, `disk.vhdx` and `disk.raw`) are each staged in a folder of their own. The first keeps the plain name; a later one gets the name, a dash and eight digits made of its path (`disk-5f3a9c21`), the same from run to run, and `source_file` shows it. An image given twice is read once. A volume group with one disk given as an image and another inside an archive (`-f sda.img -f sdb.zip`), or its disks in two archives, is read whole: an image with LVM disks whose group is short of a disk waits until the archives are unpacked, and they are read together (the images of a group were only put together when all were given directly, or all in one archive). A folder kept with `--stage-dir` remembers its image (a file `.caarea-image` in it): another image of the same name given to a later run gets a folder of its own.
- A disk image unpacked from an archive is removed from the staging folder, with its other segments, once it is read and carved, also under `--stage-dir`. Only the copy caarea unpacked is removed, never a file given as evidence.
- LVM: a volume group that lies on the disks of several images given in one run is read across them (groups matched by name and UUID). A disk of a group that was not given is named by its PV UUID. A `mirror` or `raid1` volume is read from its first whole leg. A volume that is not read says the type of its segments (`thin` and its pool, `striped` over several disks, `raid5`...). The legs of a mirror and the data of a pool are no longer read as volumes of their own. Checked on images made by LVM itself on the lab host: a volume going from one disk to the other (both orders, and under one `-d`), one disk alone, a RAID 1 from either leg.
- Disks with 4096-byte sectors (4Kn): the GPT is looked for at byte 512 and then at byte 4096, in images and on `\\.\PhysicalDriveN`; an MBR partition is looked for at its 4096-byte address when its 512-byte one holds nothing. Checked on a 4Kn GPT disk made on the lab host (ext4 and NTFS partitions).

### Messages

- The "Analyzing Linux execution artifacts for host" line is printed only for a host that has Linux artifacts, no longer on a Windows tree.
- A target with Linux artifacts and no Windows one (a carved journal) is announced as Linux, not as "Windows / generic".

### Carving

- Uncompressed Prefetch of Windows 11 (version 31) is carved, as versions 17 to 30 were.
- With `--carve`, the paging, swap and hibernation files and the memory dumps (`.dmp`, `.mem`, `.vmem`, `.lime`) found inside a folder are carved; only those given with `-f` were.
- When the file-system pass cannot read a volume, its allocated `$MFT` records are carved too: they were skipped as already read.
- The summary of an image counts what its paging files gave (hives known and duplicate, read errors, stalls).
- Text is carved where it proves itself and carries its own time: WER reports (whole), Defender `MPLog` lines, the two PCA files, and on Linux sources the lines of a web access log that give a time zone. Only what the parser of the file turns into a row is kept; the end of each block is read again in front of the next, so a line or a report cut by a block is seen whole. A carved row carries the host of its disk.
- A carved copy of a report that is still a file had no user (the user is read from the path) and stood beside the row it copies; it is folded into it. Audit lines and shell history cut by the end of a block are read whole in front of the next block: a part of a line was kept.
- On the lab server, live with `--carve` (51 GB, 16 min on two cores): a report, 100 Defender lines and 200 PCA lines written under names no parser claims came back from the raw bytes, at their offsets, with the host of the disk.
- Deleted files, checked on file systems that do not discard what is freed (lab, images built on Linux): on ext4, 60 of 60 audit records, 80 of 80 web lines, 40 of 40 history commands and the journal came back; on NTFS, 200 of 200 PCA lines, 100 of 100 Defender lines and 3 of 3 reports. On a disk that takes discards (the lab's cloud disk, a VHDX) the freed clusters read as zeros and there is nothing to find.
- **Text inside NTFS-compressed clusters.** `ProgramData\Microsoft\Windows\WER` is a compressed folder on a server: once a `Report.wer` was deleted, its clusters held LZNT1 and the search for its words found nothing. `--carve` now looks at the start of every sector for the header of a compressed chunk followed by what LZNT1 writes first for UTF-16 text, inflates the unit that starts there (each chunk must give its 4096 bytes) and reads the text with the carvers of plain text: reports, Defender log lines, PCA lines. The rows say so and carry the offset of the clusters: `wer:carved [@0x1d3c000 1 report(s) from compressed clusters]`. A report found both ways is written once, and one that is still a file folds into its live row. A report longer than one unit (64 KB) is followed while what comes next reads as report lines: to the next cluster, or sixteen clusters after the start of the unit, where Windows writes the next one; when the next unit is in neither place it ends at the last whole line read. Checked on the lab: four reports deleted from a compressed folder of an NTFS volume written on Linux came back, four of four; three kept in a compressed folder written by Windows Server came back from the raw clusters, the one of 94 KB cut at its first unit.
- Defender behaviour-monitoring blocks (`BEGIN BM telemetry` ... `END BM telemetry`) are carved, plain or compressed: the process a block names, with its PID, at its `ProcessCreationTime`. A block cut short is kept only when image, PID and creation time are in the whole lines left, and is left out when the whole block is in the run too.
- `CAAREA_TIMING=1` splits the time of a carve by source. The aligned scan has a one-word first test: 0.8 s to 0.7 s on the two test images, with the new text carving in.

### A picture of the window where there is no screen

`--ui-shot` needed a window to open, so it could not run over SSH, on a build machine or in a sandbox. `--ui-renderer picture` opens none: the same frames are drawn by the CPU in memory until the picture is written, 1500 x 940, or more with `--ui-shot-scale` (2 gives 3000 x 1880). Every `--ui-*` option that says what the window opens on works with it.

### The hunt reads the command line

The rules judged who started a process and where its program lives. They now read what the command says (`src/hunt/command.rs`, rule ids `CMD-`): on every source that keeps a command, Security 4688 with command-line auditing, Sysmon 1, the PowerShell logs and histories, service and task events, auditd, shell histories.

- **PowerShell.** `-EncodedCommand` under any prefix of its name is decoded (Base64 of UTF-16): the script goes into the title of `CMD-PS-ENCODED` and the other rules read it, so a download cradle inside an encoded command is reported as that. A hidden window, a script downloaded and run in memory, a file fetched from the network.
- **Signed programs made to run something else.** `mshta` with an address or inline script, `regsvr32` with a scriptlet, `rundll32` with `javascript:` or an entry point that starts a program, `wmic /format:` with a stylesheet, `msiexec` with a URL, `certutil -decode`.
- **Impact, traces, credentials.** Shadow copies, backups and recovery options removed; an event log or the USN journal cleared, auditing or Defender turned off; `sekurlsa::`, `comsvcs.dll MiniDump`, `procdump` on LSASS, `ntdsutil ifm`, `reg save HKLM\SAM`.
- **Accounts and persistence.** `net user /add`, an account added to a privileged group, a Run key written with `reg add`, a task or a service created from the command line (higher when what it runs is a shell or lives in a scratch folder), a new service whose image path is a command line (7045 / 4697: PsExec clones, `smbexec`).
- **Obfuscation.** Carets inside words, character codes, strings glued from pieces, backticks inside words.
- **Linux.** Reverse shells (`/dev/tcp/`, `nc -e`, `mkfifo` with `nc`, `socat exec:`, `pty.spawn`), `curl | sh` and `base64 -d | sh`, `LD_PRELOAD`, the history or a system log cleared, `chattr +i`.

A ScriptBlock (4104) is the text of a script, where a cmdlet is named by code that only defines it: only the rules that are sure on a script read it. Twenty-six of the patterns never fire on the rows of the clean reference hosts and are measured so (39 points); `CMD-PS-ENCODED`, `CMD-PS-HIDDEN` and `CMD-SCHTASKS-CREATE/plain` do fire there (a management agent runs encoded commands) and say `rarity not measured` until the reference is counted again. [The rule table](docs/hunting.md).

### A SRUM row of a stock program is `habitual`

A row a clean reference host also produces is vouched for by its identity: artifact, program and command line, with what varies between hosts masked. The command line of a SRUM row is figures of that host (how long the program ran, CPU cycles, bytes read, written, sent and received), so no SRUM row ever matched, and `DismHost.exe` under a GUID folder of `Windows\Temp` stayed `candidate` on a clean host. A SRUM row is now vouched for by its program: the whole path (`\Device\HarddiskVolume3\...` read as the system drive), masked the same way, named by any row of the reference. A bare name vouches for nothing.

### AppLocker: the signer is not the parent

AppLocker 8002 to 8007 and 8020 to 8022 wrote `Fqbn`, who signed the file (`O=MICROSOFT CORPORATION, ...\CONHOST.EXE\10.0.14393.0`), into `parentprocessname`. The event names no parent: the column is now empty, and the signer follows the verdict in `commandline` (`...; signed: O=...`), left out for a file that is not signed.

### A Windows path is a Windows path on Linux and macOS

Run on Linux or macOS, caarea took a path written with backslashes for one single name where it looked for the profile of a user hive, the profile of a text artifact or the folder of a crontab. Paths are split on both separators on every system (`utils::path_parts`). Three tests failed on macOS for it; the suite now passes there.

### The timeline is written whole or not at all

The CSV is written beside itself and put in place when complete, and the write is flushed and checked: a run that is stopped, or a disk that fills, leaves the timeline that was there. The window said so and it was not true.

The window, where it did its work on the frame's own thread or kept more than it needed:

- **Filtering** is done by a worker; the rows shown stay until the new ones arrive, Find waits 150 ms after the last key, and only the newest answer is taken.
- **A verdict or a note** rewrites only its two fields: the rest of the file is copied byte for byte (line ends, short records, bytes that are not UTF-8), by one writer thread, under a temporary name of its own. A write that fails is said and made again; closing writes what is pending, a note still being typed included.
- **Memory:** a row is 224 bytes at most plus its time and its command line (it was about 392 plus fifteen strings); the file is streamed, the columns with few values are shared.
- **The table scrolls by row number**, so the row clicked is the row drawn at five million rows.
- **A run that is stopped** ends with its children (a Job object on Windows), and the wait no longer holds the lock a stop needs. A thread that died is said once instead of waited for.
- **The case file** keeps keys it does not know at every level, and merges with what another program wrote meanwhile.
- **Filters:** spaces at the ends of a value count; "Show it in the timeline" clears only what hides the row and says what; a timeline of an older caarea (other columns) is refused instead of read with its columns shifted.
- Scans of dropped evidence stop when asked and run three at a time; `WHERE TO START` lists a process once; the events file left for agentc00pr is removed.

In the window: a run does not start while the timeline is still being read (the marks it carries over were taken from an empty table); marks made during a run that is stopped or fails are written; a second timeline dropped while the first is loading keeps both; a reading that breaks is said instead of waiting for ever; the header no longer goes over every row on every frame, and frames are thirty a second on both renderers; rows named by the thousand are matched by their second; a filter on a name with letters outside ASCII finds it; the time is filtered as the table shows it; a stopped run's unpacked evidence is removed from the temporary folder.

Tests: the CSV round trip, the tree from the table and guessed from names, the lanes, the layout of the tree the filters of a cell, rows named by agentc00pr, the case file, the inventory of a folder, the progress lines the wheel, the keys, a drag and a right click fed to the window as events (324 unit tests; 261 without the window).

## v0.4.3 (2026-11-25)

### QCOW2 disk images are read

The disks of KVM / libvirt, Proxmox, OpenStack and Nutanix AHV were not known as images: a `.qcow2` gave no timeline. They are now read in place like any other virtual disk, by their content (a cloud image with no extension too): versions 2 and 3, any cluster size, clusters compressed with deflate or zstd, zero clusters, extended L2 entries. An overlay, as a snapshot leaves, holds only the changes: it is read together with its backing file, the whole chain, when the backing file is in the same folder (the path it had on the hypervisor does not matter). What is not read is said with its reason: encrypted images (AES, LUKS), images with an external data file, QCOW version 1, an overlay whose backing file is missing. Internal snapshots are not read: the disk is its current state.

## v0.4.2 (2026-11-20)

### A disk image is recognised by its content, not only by its name

A cloud snapshot with no extension (an Azure OS disk export, `snap-<host>_os_disk-<date>`) gave `No parser recognised file` and an empty timeline. A file whose name is not an image's is now opened as one when its first 4 KiB or its last 512 bytes say so: EWF, VHD (footer at the start or, fixed, at the end), VHDX and VMDK sparse by their magic; a raw disk or volume by its GPT header, an MBR with a valid partition entry, an NTFS boot sector, an ext or XFS superblock or an LVM label. Files under 64 KiB, hives, event logs and later EWF segments (`.E02`..., which start with the same magic) are never taken for one. The content also chooses the reader, in the image pipeline and in `--carve`: a fixed VHD named `.dd` is read as a VHD, a raw disk named `.vhd` as raw, a VHDX by its magic whatever its name. Tests: `tests/image_sniff.rs` (signatures, the lab's XFS images with no extension, as a fixed VHD with no extension and as a raw disk named `.vhd`, the files that must not match, and the binary end to end).

### Cortex XDR online triage packages recognised and rebuilt as the tree of the host

The zip the console offers after a triage (one folder per collector, raw files under made-up names, `manifest.json` saying where each was) was read as a generic archive: the events of one package spread over three computer names and whatever is known by its path was not found. Each file is now put back at its real path, with the modification time the triage's own listing (`bodyfile.csv`) has for it, and the package is one evidence root under the host its tables name. An event dated by a file the listing does not name carries no time, not the moment the file was unpacked; an event with a time of its own keeps it. On a real package: 331 events under 3 computers before, 595 under 1 after. Tested on Linux packages.

## v0.4.1 (2026-11-09)

### Sized from the machine: threads from the cores, waves from the memory

No fixed figure anywhere (`src/threads.rs`). The pool takes every core the process may use, from `available_parallelism`, which honours affinity masks and container CPU quotas: twelve on a desktop of twelve, ninety-six on a server of ninety-six. What a big machine could overrun is memory, not CPU: an EVTX file costs five times its size while its records are in flight (measured: 10,308 KB of Security log peaks 48 MB above the baseline; 168 files of 203 MB peak 154 MB on one thread and 600 MB on twelve, about 40 MB per thread), and the parsers take one file per thread. The EVTX files and the hives of a directory are now parsed in waves: within a wave, the files that can be in flight at once (as many as threads) cost at most a budget of a quarter of the memory free at start (512 MiB at least, 2 GiB when the system does not say; the cgroup limit caps it inside a Linux container; `CAAREA_FILE_BUDGET=<bytes>` overrides). On a machine with memory to spare every directory is one wave and nothing changes; the waves cost 20 % when every file is one of its own (168 waves: 6.9 s against 4.4) and 15 % at a 300 MB budget. The console says what was decided: `Threads: 12 (12 cores; --threads changes it, 1 runs serial); memory budget 3.0 GiB for the files in flight (11.9 GiB free)`.

The order does not depend on any of it: the waves are cut in file order and collected one after the other. Checked byte for byte over the two-host lab (default budget, one-byte budget, one-byte budget on one thread) and over the 168-file set and six Linux hosts (default, one-byte and 300 MB budgets). The thread policy, the waves and the console line have unit tests (161 tests in all).

## v0.4.0 (2026-11-09)

### The same bytes on one thread or twelve, and faster where it was measured to pay

Reliability first. Two runs now write the same CSV byte for byte, and so do `--threads 1` and the full pool: the timeline is sorted on a total order (time, then every event column: `timeline::event_order`), the findings table on score, time, rule, row, pattern and title, and the Linux parsers read their files in path order. Archives keep each file's own modification time when they are unpacked (zip and tar), so the cron and systemd rows that fall back on the file time carry the host's date, not the extraction's; that was the one source of differences between runs. `tests/determinism.rs` runs the whole pipeline on the pool and on one thread over the XFS lab image and compares the files.

Then speed, measured on a 12-core machine (`CAAREA_TIMING=1` prints the time of every phase on stderr), change by change:

- **EVTX**: the `evtx` crate parses its chunks on rayon's pool, but our `par_bridge` consumed its iterator under the bridge's lock and serialised that work; the iterator is now drained from one thread and the records, taken as JSON values with no text round trip, are turned into rows in ordered batches of 4,096. One Security.evtx of 8,377 records: 1.03 s to 0.46 to 0.66 s. DeepBlueCLI (21 files): 1.28 s to 0.80 to 1.07 s.
- **Hunt**: the naming and path rules judge every row on its own, so the rows go to the pool. DeepBlueCLI: 0.74 s to 0.18 to 0.21 s.
- **Linux**: one file per task, in path order. Six hosts: 1.56 s to 0.72 s.
- Deduplication and the final sort use `par_sort`; measured no change (the sort was not the cost), kept for the order guarantee.
- Whole runs: DeepBlueCLI with `--hunt` 2.9 to 4.0 s before, 1.5 to 2.3 s after; the two-host lab 4.1 to 4.6 s before, 3.9 to 4.3 after (the tgz extraction dominates); 168 EVTX 6.7 to 7.1 s before, 5.9 to 6.0 after.

The policy: the pool takes every logical core (`--threads N` or `RAYON_NUM_THREADS` to say otherwise) and the process runs at normal priority (`--priority low` drops it one step below). Low was the default for a day and was measured against the previous build, five interleaved runs each, medians: DeepBlueCLI (21 EVTX) 3.46 s before, 1.44 s at normal, 1.67 s at low; the two-host lab 5.13, 3.47, 3.82; six Linux hosts 2.32, 1.30, 1.26. The bytes were the same every time, but five low-priority runs out of twenty-six took 10, 17, 38, 51 and 73 seconds while the antivirus scanned the CSV just written, and no normal-priority run did; a tool whose running time depends on what else the machine is doing is not reliable, so normal is the default and low the option. On a machine whose case folder is excluded from real-time scanning, low costs 10 to 25 % under load and nothing when idle.

Verified for this release, with the binary built from the release commit: the timeline and the findings have the same SHA-256 on the default pool twice, on one thread, on two threads and at both priorities, over the two-host lab (110,563 rows), six Linux hosts and DeepBlueCLI (the findings in full and 15 of the 21 timelines file by file; the antivirus quarantines the other six before they can be read, because of the strings they carry).

Not done, by measurement: the families of one directory in parallel would save about 1 s of 4 on the mixed lab triage but needs the console collected per family first (planned); several `-d` at once, image and shadow-copy extraction and carving are bound by the disk, not the CPU (0.26 cores measured on the ext4 image), and stay in series.

### XFS volumes

- Disk images with XFS partitions (GPT, MBR or a bare partition image) and XFS logical volumes inside LVM2 are read like the ext4 ones: the same files staged into the same tree, hostname and time zone included, through the `rust-fs-xfs` driver faramir uses (`src/ingest/xfs_image.rs`; v4 and v5 with checksums). XFS keeps no block journal, so nothing deleted comes back from it; `--carve` still reads the raw bytes. Tested on faramir's lab images (`tests/fixtures/linux_disk`: a GPT XFS partition and an LVM XFS logical volume with one canary per technique).

### `parentprocessname` names a process, `source_file` names the file

- The rows that put the file or the container they were read from into `parentprocessname` (Prefetch, Amcache, `$MFT` and `$UsnJrnl` rows, Defender logs, WER reports, the PowerShell history, `utmp`, container configs, the carver's rows) now leave it to `source_file`, which has the relative path, and say the launching component when there is one (`MsMpEng.exe`, `WerFault.exe`, `powershell.exe`, `dockerd`, `crond`) or nothing when the source names no creator. `N/A` is gone: the column is empty. The PowerShell history keeps its line in `source_file` (`PSReadLine/ConsoleHost_history.txt:line 3 of 5 (file time)`); the journal's audit rows no longer carry `(journal audit transport)` in the parent, `source_file` says it is the journal.

### Nineteen columns, in masstin's verticals

The timeline has the width and the column order of masstin's, like faramir's and allymacb's: fourteen event columns, each in the position of the masstin column closest in meaning and under caarea's own name, then the five-column tail. Readers of the fifteen-column layout need updating; the ten columns of v0.3.0 keep their values, byte for byte (compared on the DeepBlueCLI set, 13,590 rows), only their positions change.

- `timestamp, computer, artifact, event_id, state, target_username, reserved_1, processname, parentprocessname, subject_username, reserved_2, pid, commandline, source_file` and then `hunt, hunt_score, hunt_why, verdict, notes` ([docs/csv-format.md](docs/csv-format.md) has the table against masstin's). `target_username` moves ahead of `subject_username`, `parentprocessname` next to `processname` (masstin's source address: where it came from), `pid` to masstin's session id.
- **`state`** (vertical 5, masstin's logon type, faramir's `state`): how the row was obtained, `live`, `vss`, `deleted`, `txlog`, `carved`, `carved:deleted`, the segment `artifact` already carried, now on its own so it filters in one click.
- **`source_file`** (vertical 14, masstin's `log_filename`): the file the row was read from, relative to the evidence it came in, with the container first when there is one (`export/logs/Security.evtx`, `web01-logs:var/log/auth.log`, `disk:partition_0_vss_0/Windows/System32/config/SYSTEM`, the carved blob's name, the file name for `-f`). Every parser family stamps it per file (`utils::stamp_source_file`), the ingest adds the container (`EvidenceWorkspace::container_label`). The README's old "no source file column by design" is gone with it.
- `reserved_1` and `reserved_2` are always empty: masstin's domains have no execution equivalent.
- `timeline::event_csv` writes the fourteen; a unit test pins the header, the verticals and a row.

## v0.3.0 (2026-11-05)

### The hunt closes with the rows that deserve reading first

- `--hunt` ends its console output with up to five entries: the strongest state, the highest score, the strongest rule, the earliest; the state and the score, when and what ran, who created it, every rule that fired with its level and technique, the explanation in words (`why_unusual`) and the lineage. Rows with the same process and the same rules are one entry with a count and the span they cover; rows a clean host vouches for are left out (`hunt::top_rows`). The findings table and the timeline are unchanged.

### A README to read in two minutes, the detail in `docs/`

- The README opens with the logo (`resources/caarea_logo.png`: the carea leonés, the herding dog of León the tool is named after, drawn as a process tree), a recording of `caarea --hunt` over the public DeepBlueCLI set (`resources/demo-hunt.gif`, made with vhs) and a figure of three judged rows (`resources/hunt-rows.svg`), then says what the tool does, how to start, what comes out, what it reads and how it hunts, each in a screenful with a link to its page.
- The reference moved to `docs/`: `sources.md` (every source with event ids, keys and notes), `csv-format.md` (the fifteen columns and the tail, with a judged row), `hunting.md` (tail semantics, findings table, rule catalogue, process tree, the measurement of `hunt_score`, the clean reference), `carving.md`, `time-zones.md`, `cli.md`. Nothing was dropped; the text is the README's, with the paragraphs that had grown together split by topic. The example row of the dropper now reads as CAAREA writes it today (PID 3744, no parent name: a Windows 7 4688 whose creator is not in the log).

### What a clean host executes is vouched for

- **The clean reference is built in.** `src/hunt/clean/windows.tsv` and `linux.tsv` (written by `scripts/measure_clean.py` from the two clean reference hosts, the lab's beacon and the collection's own activity left out: 2,752 and 520 distinct artifact/process/command triples) become host-independent identities at start-up (`src/hunt/clean.rs`: environment variables expanded; user names, SIDs, GUIDs, version folders, random temp names, numbers and hashes neutralised; the per-session Temp subfolder dropped). A row with such an identity is `habitual`, score 0, its rule clauses kept and `on the clean reference hosts` added: the convention of the four tools for an entry something vouches for. On the clean SRV02 the 26 `candidate` rows (DISM, Defender stubs and cloud-agent scripts in scratch folders, three stock names the shape test took for generated) become `habitual`; nothing is `candidate` or `significant` on either clean host.
- **Measured on a planted host.** DC02 (same image, never measured) with eight executions planted and a WMI event consumer firing PowerShell: 5 of 9 found (`significant` for the system name outside its folder and the double extension, `candidate` for the two scratch folders and for each of the 1,740 WMI-launched PowerShell starts), no unplanted row flagged. The misses are rule gaps: an encoded command line launched from `cmd.exe`, a binary under `ProgramData`, `certutil -decode`, `rundll32` on a non-DLL.

### Rule rarity measured on clean hosts

- **The table in `src/hunt/rarity.rs` is measured on two clean lab hosts collected live** (SRV02, Windows Server 2016; WEB01, Ubuntu 22.04; 8,671 rows, nothing planted) instead of the attacked SRV01 with its plants filtered out. Three patterns fire on stock rows and are worth less than the bound: `PATH-SCRATCH/windows-writable` (18 hits, 27 points: `dismhost.exe`, Defender update stubs and the cloud agent's startup scripts run from `Windows\TEMP`), `PATH-SCRATCH/temp` (4, 33) and `NAM-RANDOM/generated` (4, 33: `SMSvcHost.exe`, `NGenTask.exe`, `BthUdTask.exe`). Every other pattern gets the bound the corpus gives, 39. The reference's limit is recorded with it: the default audit policy leaves the genealogy rules with 61 parentless process rows, so their 39 is a bound, not a measurement.

### The analysis tail speaks the convention of the four tools

The five columns that close the timeline (`hunt`, `hunt_score`, `hunt_why`, `verdict`, `notes`) now say the same thing in masstin, caarea, faramir and allymacb: masstin's `docs/csv-format.md`, *The same tail in caarea, faramir and allymacb*, is the reference. A case tool maps the tail once.

- **`hunt` admits six words only**: `significant`, `candidate`, `habitual`, `not_evaluated`, `baseline`, or empty. The first build of the tail wrote faramir's `malicious`, `suspicious`, `review` and reserved `anomalous`; they are gone. A high rule (catalogue score 85 and up) gives `significant`, a medium rule (60 to 84) `candidate`, a low rule leaves the state as it is; a statistical test (phase H4) will give `significant` when q ≤ alpha and `candidate` above, and owns the other three words. When a test and a rule both speak, the stronger state wins. `suspicious` is the analyst's word and lives in `verdict`.
- **`hunt_why` names the source.** A rule's clause begins with its id and level, `rule GEN-OFFICE-SHELL (high): winword.exe launched cmd.exe [T1566.001]`; a test's clause is in words, without the prefix. The strongest rule first, clauses separated by `; `, the lineage last as before. A reader that wants only the rules filters on `rule `.
- **`hunt_score` is rarity, not the author's confidence.** The column held the rule's catalogue score (85 for what was then `malicious`); that is not a `hunt_score`. It is now masstin's scale, `-10 · log10` of a probability, 0 to 100: a test contributes `-10 · log10(q)`, a rule contributes the same scale **measured**, how often its pattern fires on stock, clean reference hosts (one in 128 rows is 21 points; a pattern that never fired on the reference rows is 90). Contributions add, capped at 100. A rule not measured yet contributes 0 and `hunt_why` says `(rarity not measured)`. The table is `src/hunt/rarity.rs`, written by `scripts/measure_rarity.ps1` from the findings of `caarea --hunt` over the reference evidence with the lab's planted rows left out; `PATH-SCRATCH`, `NAM-RANDOM`, `NAM-LOOKALIKE`, `NAM-SYSTEM-PATH`, `PATH-REMOTE` and `GEN-RESTRICTED-PARENT` are measured per pattern. Measured on the two lab hosts (SRV01, WEB01; 5,936 rows): no pattern fired on a stock row, so every rule is at 90 until a larger stock corpus is measured.
- **The catalogue score stays in the code and in the findings table**, which gains `level`, `rarity` and `pattern` after `score` (`rank, significant, p_value, q_value, score, level, rarity, signature, pattern, mitre, ...`); `significant` is `yes` for a high rule.
- The ten event columns are unchanged: compared before and after on SRV01 (4,918 rows) and the DeepBlueCLI EVTX set (13,590 rows), identical cell by cell; on WEB01 (1,018 rows) the only cells that differ are the timestamps of twelve cron and systemd rows, which carry the modification time of the files extracted from the archive and so change with every run (the Linux persistence parser's fallback, not this change).

### Process hunting (phase 11, H0 to H2)

- `--hunt`: the process tree of every host (PID and time, Sysmon GUIDs, exits, boot markers from Security 4608, Kernel-General 12, the first `smss.exe` / `wininit.exe`), genealogy rules from SANS *Hunt Evil* and Elastic's parent-child rule, naming and path rules (system binaries outside their folder, look-alike and generated names, double extensions, RTLO, scratch and user-writable folders, archive temp, ADS, shares), each with an ATT&CK technique, a lineage and an explanation; findings in `<output>.hunt.csv`.
- The timeline has fifteen columns: the ten event columns and the analysis tail, empty when the parsers write it. Security 4608 and Kernel-General 12 are parsed as `evtx:4608` / `evtx:12`.
- Parent resolution by creator PID on every timeline (auditd, pacct, 4688 before Windows 10).

## v0.2.0

Everything before phase 11: the parsers, images, shadow copies, carving and the Linux sources described in the README.
