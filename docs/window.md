# The window

A double click on `caarea` opens its window. So does `caarea --ui` from a shell. Evidence goes in by dropping it, a case keeps what was given and how it was read, and the timeline that comes out is read in the same window: rows, tracks over time, the process tree of each host.

```
caarea --ui                                   the window, empty
caarea --ui -d C:\evidence                    the window, with that evidence waiting
caarea --ui --ui-case investigation.caarea    a case, as it was left
caarea --ui --ui-timeline case.csv            a timeline already written
```

The window is part of the binary. `cargo build --release --no-default-features` builds the command line alone, without the window stack; that binary answers `--ui` with a message that says so. Started from a shell with no arguments caarea is still the command line: only a start with a console of its own (Explorer, a shortcut) opens the window.

## Evidence in

Drop disk images, triage packages, single artifacts or a folder that holds any of them on the window, or use `Add a folder...` / `Add files...`. A `.caarea` case or a timeline CSV that caarea wrote opens as it is; anything else is evidence, and the first piece asks where the case is kept.

The window then looks under what it was given, in the background, level by level, and says what a run will open: disk images (by name and by content), triage packages with their kind and host, archives, Linux trees, and how many loose event logs, hives, Prefetch files and NTFS artifacts lie in folders. Links and junctions are followed, once, when they stay inside the folder given; the ones that lead out of it are counted on the card, with what to tick if what they lead to is the evidence (`follow links out of the folder`, in the options). A look that takes too long stops and says so; the run looks at everything again.

![What was found, and how it is read](../resources/window_setup.png)

Under the evidence, how it is read, each option with what it does and the flag it stands for:

| | Option | Flag |
| :--- | :--- | :--- |
| 1 | Hunt the timeline (on by default), and from when the attacker could have been in | `--hunt`, `--hunt-from`, `--hunt-to` |
| 2 | Carve what was deleted: the raw bytes of every image and unknown file | `--carve` |
| 3 | Which sources: everything, or one parser family | `-m` |
| 4 | A span of time | `--start-time`, `--end-time` |
| 5 | Linux time zone, for logs that carry none | `--tz` |
| 6 | The machine: the cores but two and below normal priority unless changed | `--threads`, `--priority low` |

The same run is shown as a command line, to copy. `Create the case and read N pieces` starts it.

## The run

caarea reads the case in a process of its own (the same binary, with `--progress-json`), so the window never waits on it and `Stop` ends it at once: the timeline stays as it was and what the run unpacked is removed. The window draws what that process says:

- **Reading the evidence.** The pieces as they are opened, a tile per parser family with the rows it has given, the target being read.
- **Carving.** The image as a grid that fills as the raw bytes are read, with the real figure: `41 % · 52.3 GB of 127.0 GB · about 6 min left`.
- **On the scent.** The hunt: the hound over its trails, a scent running every one of them, and what stands out bursting as the front of light passes. The hunt itself takes a moment; its picture is held a few seconds.
- **What the hunt found.** Significant and candidate rows and the rules that fired. Then the timeline opens.

![Carving](../resources/window_carve.png)

A run over a case that already has a timeline (more evidence added, other options) shows as a band at the bottom while the rows stay readable. Verdicts and notes are carried onto the new rows by what the row is (time, host, artifact, process, command line, source); the status line says how many were kept and how many no longer have a row.

`--ui-demo read|carve|hunt|found` shows each picture with no run going on.

## The case: `<name>.caarea`

A JSON file next to the timeline it names (`<name>.csv`): the one file caarea keeps for that timeline (for a timeline inside a case of agentc00pr there is no such file next to it: the case is kept in the `case.agentc00pr` of that case, under the timeline's path; see "What is kept of a timeline" in [cli.md](cli.md)). It holds the process table and the findings of the last run, packed (inside a case of agentc00pr those two are in the `cache/caarea/` folder of the case instead), and the evidence by path, the options, what the last run gave, and how the window was left (view, host, filters). It holds no rows; the timeline is the CSV. It is written under a lock on the file itself, to a temporary file that then replaces the original, by a thread of its own, so the window does not wait on the disk and two windows on one case lose nothing; keys caarea does not know are kept as they are. Opening a timeline that has a case next to it opens the case. A timeline inside a case of agentc00pr opened on its own, with no case of caarea's (the way agentc00pr opens one), still opens as the window was left on it: view, host and filters are kept under that timeline in the `case.agentc00pr` of the case, written only once the analyst changes something. A view or filter given on the command line wins over what was kept. Outside a case of agentc00pr a timeline opened on its own makes no file next to it. `Evidence...` goes back to the evidence and options at any time: add more, carve this time, read again.

## The timeline

![The timeline, a row the hunt flagged selected](../resources/window_timeline.png)

**Hosts.** One card per computer, with what the hunt flagged on it and a small line of when it was busy over the time of the whole timeline. A click keeps the rows of that host.

**The story.** Over the tracks, the rows the hunt flagged as chapters: flagged rows of one host less than ten minutes apart are one chapter, a burst of activity to read whole. Each card has its number, what ran the most in it, when it began and how long it went on, how many rows it gathers and the rule that spoke the most; between two cards, the time that went by. A click keeps the span of time of the chapter and opens its first row; `C` goes to the next one, `The whole story` back to the whole timeline. The chapters are of the host chosen (or of every host), not of what else narrows the rows, and each is a band under its number in the tracks. A click on the title folds the strip.

**Tracks.** What ran over time, by source. Closed, one line a group: process starts, commands and scripts, traces of a run (Prefetch, Amcache, ShimCache, BAM, UserAssist, SRUM, crash reports), services, tasks and autoruns, security products, installs, files on disk, sessions and the rest. Each group has its colour, the one every row of the table that came from it carries beside its artifact; a group nothing came from is named in one line under the others, not drawn empty. `Unfold all N sources` opens them: under each group, one line for every artifact it gathers among the rows shown (`evtx:4688`, `registry:bam`, `linux:audit:execve`...), the busiest first, each with its number of rows; `Fold into N groups` closes them. A click on the name of a group opens or closes that group alone, and a click on the name of a source keeps its rows. A dot is the rows of a moment (the more rows, the taller the column of dots, or the larger the dot); the pointer over a line says the moment and how many rows of that line are there, and a click goes to the first of them. The moments named under the tracks are whole ones (hours, minutes, days), with the day said where it turns. A diamond is a row the hunt flagged, on the line of its source: the pointer over it says the process, its score, the time, the command line and why it was flagged, and a click opens that row. A drag keeps that span of time. The selected row is a thin line across the tracks.

**Dates.** Under the tracks, `FROM` and `TO` take a date or a date and time (UTC); `Keep this span` keeps the rows between them, an empty box being the start or the end. `Reset the view` goes back to the whole timeline. With a row selected, `±10 min`, `±1 h` and `±1 day` keep that much around it.

**The hunt.** `Hunt` in the header says how many rows the hunt flagged and opens its menu: only what it flagged, the worst row, that row in the process tree, the rules that fired (a click on one keeps its rows), and `Run the hunt...`. Running it asks first **from when the attacker could have been in** (and, if wanted, up to when): the hunt reports what happened from that moment on, every row stays in the timeline and what ran before still builds the process tree. Empty hunts everything. It reads the evidence of the case again; a timeline with no case cannot be hunted from the window.

**Rows.** `Find in the rows` looks in every column; `Only flagged` keeps what the hunt marked; `N` goes to the next flagged row and `Shift+N` to the one before; the arrows, or `J` and `K`, go to the row below and above the one selected. The side panel shows, under a command line that carries `-EncodedCommand`, the script decoded. Filtering uses every core, and only the rows in sight are drawn, so a timeline of millions of rows scrolls like one of a thousand.

**A right click on a cell** opens a box with the text of that cell, to edit, and two buttons: `Contains` keeps the rows whose column holds that text, `Does not contain` leaves them out. Case does not matter; an empty text asks for the rows where the column is empty (or, with `Does not contain`, not empty). A click on the name of a column opens the same box, empty. Each filter is a chip above the rows (`process contains "powershell"`, `command without "-noprofile"`); a click lets it go. Filters add up: a row must pass them all. The same menu copies the cell, the command or the whole row as it is in the CSV, keeps one host or one process, takes an hour around the row, follows the row into the processes view, marks a verdict, and sends the row to agentc00pr.

**Processes** (key `2`). The processes of one host as a trail to walk: the process in focus between the line that led to it and what it started, a click to move, and under the tree the same processes over time from start to exit. At the foot of the tree, the process in focus is said as a sentence: who started it and when, as which account and in which logon session, how long it lived, what it started and what the hunt said of it. `WHERE TO START` lists what the hunt flagged, the highest score first. Beside the process in focus stand its brothers, the processes the same creator started: the flagged first, then in the order they started, the focus at its place among them and the ones around it drawn, so a click on the next one moves along the row. `+ N more` stands for the ones not drawn; a click on it draws them (up to sixty), until the focus moves.

**The creator of a process.** The panel of a process has `Go to its creator`, which stands on the process that started it (in the timeline, it goes to that row). A creator can have no row of its own: a shell that was running before the logs begin, a service host whose start was not logged. It is then known only by what the rows of its children say of it, its image and its PID, and it is drawn all the same, fainter, at the head of the line with `no row of its own`, the other processes it started beside the one in focus. Two creators of one name and different PIDs are two boxes. A timeline with no process table (`--process-tree` was not asked) gives no PID, and each such process then has a creator box of its own.

![The processes of a host](../resources/window_processes.png)

**Logon sessions.** Beside the tree, `Sessions` lists the accounts of the host, each with its logon sessions: the id the log gives (the logon ID of Security 4688 and Sysmon 1, the `ses` of auditd), when it began and ended, how many processes it started and how many of them the hunt flagged. A click on a session opens it: everything it ran, in the order it ran, to walk with a click; in the tree its processes carry a dot and the others fade, and the lines of time under the tree are those of the session. A click on an account does the same with all its sessions together. `Its rows in the timeline` goes to the timeline with those rows alone. The panel of a row names its session, with `Everything this session ran`. A boot hands the ids out again, so the same id after a boot is another session. `0x3e7`, `0x3e4` and `0x3e5` are the system's own (SYSTEM, network service, local service) and say so. A timeline whose process table was written before sessions were kept has none: reading the evidence again gives them.

## The hunt of your own

![Rules of your own, fired](../resources/window_hunt.png)

**Hunt** (key `3`). The rules the engine runs while it reads the evidence are compiled in. This view holds rules of another kind, the analyst's: each is a sentence (`it fires on a row when its creator is winword.exe, excel.exe... and its process is cmd.exe, powershell.exe...`), and each can be read, changed, switched off, copied or written from nothing.

- **The rules**, at the left, each with its switch, the colour of its level and what it caught in the last fire. The window comes with twenty-eight, in two families. **Parent → child**, who started what: a shell under an Office program, a browser, a web or database server, the service manager, WMI, the spooler or the logon screen; anything under PsExec; what `lsass.exe` starts; on Linux, a shell under a server and a cron job run from `/tmp`. They are what the genealogy of the engine looks for, here to read and to change, and the editor draws each as the creator, an arrow and the process it starts. **Commands, paths and the rest**: encoded PowerShell, download cradles, cleared logs, deleted shadow copies, a program run from a folder anyone can write to. A file of rules kept by an earlier caarea is offered the new ones once; one that was deleted does not come back. Below them, the rules of the engine that flagged rows of this timeline, to read (a click lists their rows).
- **A rule.** An id, a level, the ATT&CK technique, a title, and conditions that must all hold. A condition is a field of the row (`process`, `path`, `creator`, `an ancestor`, `command`, `user`, `artifact`, `host`), a way to compare (`is`, `contains`, `starts with`, `ends with`, `matches` a regular expression, `is not`, `does not contain`) and a list of texts, separated by commas, any of which will do. Case does not matter. `an ancestor` looks up the process tree, as far as the table of processes goes. Under the conditions, what the rule is written to find and what else it may be; and, as it is typed, how many rows of this timeline it would catch.
- **The table of Windows.** `WINDOWS-FAMILY-TREE` is one rule that holds everything the engine's genealogy knows about who starts what in Windows (the SANS *Hunt Evil* poster and Elastic's unusual parent-child rule), as a table to read and to change, a line a fact: `svchost.exe < services.exe, msmpeng.exe` (only these start it), `lsass.exe > werfault.exe` (it starts only these), `winword.exe, excel.exe ! cmd.exe, powershell.exe` (it never starts these); a line that begins with `#` is a note. A row fires when its process and its creator break a line, and says which. Only the rows of a process start are asked (Security 4688, Sysmon 1, auditd, process accounting); a row that names no creator breaks nothing, and neither does a process started by one of its own name. A rule of your own can hold a table too: the field `family table`.
- **Fire** (the button, or `F`). Every rule that is on is held against every row, of the host chosen or of all. What fired is ranked by rule and listed by row; a click on a row reads it in the panel, a double click goes to it in the timeline, `These rows in the timeline` keeps them there alone. The panel of a row says which of the rules caught it.

A fire writes nothing into the CSV: `hunt`, `hunt_score` and `hunt_why` stay the engine's. The rules are kept in `rules.json` under the settings of the account (`%APPDATA%\caarea` on Windows, `~/.config/caarea` elsewhere) and come back with every case. They see what the timeline holds, so they cannot ask what only the engine knows while it reads (the integrity level of a process, a parent that had exited).

**What a source proves.** The pointer on the name of a group or of a source in the tracks says what it is and what a row of it is worth (Prefetch proves a run; ShimCache, from Windows 10, only that the file was seen), and the panel of a row says the same of its artifact.

**Verdict and note.** `confirmed`, `suspicious`, `benign` and a free note are written into the `verdict` and `notes` columns of the CSV, the two of the [analysis tail](csv-format.md#the-analysis-tail) that are the analyst's. Every other column is written back byte for byte.

## agentc00pr

caarea writes the same 19 columns as masstin and faramir, so its timeline goes into a case of [agentc00pr](https://github.com/jupyterj0nes/agentc00pr), the workbench of the family, next to theirs.

**From here to there.** `agentc00pr` in the header takes the timeline into a case of agentc00pr (one it has, or a new one) and opens its window on it. `In agentc00pr` on a row, or `The N rows shown in agentc00pr` in the menu, opens it on those rows (2,000 at most). agentc00pr is found by `AGENTC00PR_EXE`, then next to caarea, then on the `PATH`. A window opened from a case of agentc00pr (`AGENTC00PR_CASE`) goes back to that case without asking.

**From there to here.** In agentc00pr's Investigate, a right click on a caarea row has `Exactly this row in caarea's window` and `Its process tree in caarea`. agentc00pr names a row as `TIME,USER,ORIGIN,HOST,ARTIFACT,COMMAND`, the same way it names one to masstin and faramir. `--ui-event` (repeatable) and `--ui-events-file` (one row a line) open the window on those rows alone: an empty field is not asked about, the time counts to the precision given, the host by its short name, the origin against the process and against what started it (whole path or file name), and the command is everything after the fifth comma. One row alone opens selected. A visit to named rows does not change how the window of the case was left.

```
caarea --ui --ui-timeline case.csv --ui-event "2026-10-28T20:19:57,,cmd.exe,SRV01,evtx:4688,"
```

## The process tree needs the process table

The CSV names the parent of a process but not its PID, so it cannot say which of ten `svchost.exe` started a row. `--process-tree` keeps, in the one file next to the timeline (part `procs`; `--process-tree-output` also writes it as a CSV): for each row that starts a process, the row of its parent as the hunt's tree resolved it, whether that parent had already exited, the parent PID, the exit time when the logs give one, and the logon session the process ran in (`session`: the logon ID of Windows, the `ses` of auditd). A run from the window always writes it. Without it the tree is guessed from names and the window says so: the Processes view carries a line that starts with `[W-STATE-16]`, and pointing at it shows the command that makes the table (caarea run again on the evidence with `--process-tree`, writing this timeline; `Fire` in the window does the same and keeps the verdicts and notes). caarea does not compute the table when the timeline is opened: the creator PID, the process GUIDs and the logon sessions it is resolved from are not columns of the CSV (see "A table that is not kept cannot be made from the CSV" in [cli.md](cli.md)).

## Options

| Option | |
| :--- | :--- |
| `--ui` | Open the window. `-o` is not required with it. |
| `-d`, `-f` with `--ui` | Evidence that waits in the window, as if dropped. |
| `--ui-case <FILE>` | A case to open, or the file a new case is kept in when evidence is given. |
| `--ui-go` | Read the evidence given at once, without waiting for the button. |
| `--ui-timeline <CSV>` | A timeline to open; repeat it for several. |
| `--ui-view timeline\|processes\|hunt` | The view to start on. |
| `--ui-host <NAME>` | The host to start on. |
| `--ui-filter <FILTER>` | `contains=COLUMN:TEXT` or `not-contains=COLUMN:TEXT`, repeatable: what a right click on a cell does. Columns: `time`, `host`, `artifact`, `found`, `user`, `process`, `parent`, `command`, `source`, `pid`, `hunt`, `why`, `verdict`, `notes`. |
| `--ui-event <ROW>` `--ui-events-file <FILE>` | Open on these rows alone, named as agentc00pr names them. |
| `--ui-hunt` | Open on the dialog that asks the hunt its dates. |
| `--ui-agentc00pr` | Open on the dialog that takes the timeline to agentc00pr. |
| `--to-agentc00pr <FOLDER>` | With no window of caarea: take the timelines given with `--ui-timeline` to the case of agentc00pr in that folder (or make the case there) and open agentc00pr's window on it. What the window's `agentc00pr` button does, for a script. |
| `--agentc00pr-name <NAME>` | With `--to-agentc00pr` and a folder that is not a case yet: the name of the new case. |
| `--ui-demo read\|carve\|hunt\|found` | A picture of a run, with no run. |
| `--ui-row TIME` | The row selected when the timeline opens: the first whose time starts with `TIME`. |
| `--ui-session ID` | Open the processes on that logon session (`0x6847b7`), on the host of `--ui-host` or the first that has it. |
| `--ui-rule ID` | Open the hunt on that rule of yours. |
| `--ui-fire` | Fire your rules once the timeline has opened. |
| `--ui-sources` | The tracks of the timeline opened into every source of execution. |
| `--ui-still` | No motion: the same picture, nothing moves, and the window draws a frame only when something changes. Also the `Motion` box. It is how the window opens when the CPU draws it. |
| `--ui-motion` | Keep motion on where the window turns it off by itself: drawn by the CPU, and after frames that were slow for a while (`W-DRAW-03`). |
| `--ui-shot-size WxH` | With `--ui-renderer picture`: the size drawn, in points (default `1500x940`, from `640x480` to `7680x4320`). `1920x1080` with `--ui-shot-scale 2` is a 3840 x 2160 picture. |
| `--ui-renderer glow\|software\|picture` | `glow` draws on the GPU; `software` on the CPU, for a remote desktop or a machine without a usable GPU. Chosen by itself when not given. `picture` opens no window: the same frames are drawn in memory until the picture `--ui-shot` asks for is written, for a host with no screen (a server over SSH, a build machine). `--ui-shot-scale 2` doubles its pixels (3000 x 1880). |
| `--ui-shot <PNG>` `--ui-shot-after <SECONDS>` | Save a picture of the window and close. Without the seconds, the picture waits for the run to end. A picture looks and does not write: no state file is made or changed, the case is not saved. |

## `--progress-json`

What the window reads is there for any other program: with `--progress-json` a run prints one JSON object a line on standard output and nothing else (`start`, `inventory`, `image_start`, `image_done`, `carve_start`, `carve_progress`, `target_start`, `family`, `target_done`, `reading_done`, `hunting`, `hunt`, `writing`, `end`, `error`), each with `t`, the seconds since the start.

## How it is drawn

With no `--ui-renderer`, the machine decides: the CPU draws on a remote desktop and where there is no GPU driver, OpenGL elsewhere. When OpenGL cannot open the window, one line says so (`W-DRAW-01`) and the same command is started again with `CAAREA_UI_RENDERER=software`; the first process waits and ends with the exit code of the second. A process can make one window-system loop in its life, so the CPU window cannot open in the process where OpenGL failed. With `--ui-renderer glow` nothing else is tried (`E-DRAW-02`).

Drawn by the CPU the window opens still: every moving frame would be rasterised whole. With motion on, 24 frames in a row more than 80 ms apart turn it off and say so once (`W-DRAW-03`). A window with nothing going on asks for no frame, and one behind another window does not move. A frame draws the rows in sight only: over 250,000 rows it costs what it costs over 400 (a test holds it to that).

Keys are shortcuts only when no text is being typed, no dialog or menu is open and no Ctrl, Alt or Command is held: `Ctrl+F` does not fire the rules. `Escape` under a dialog closes the dialog and nothing else. Shift is part of `Shift+N` alone.

In a table narrower than 1000 points (a 1280 window with the side panel) the FOUND column is left out and the time keeps its full width; the panel at the right says how the row was found. In a short window the story and the tracks are moved by a bar of their own and leave the table five rows.

A timeline that would take more memory than is free (about twice its size on disk) is not read (`E-LOAD-01`). A mark made on a second timeline while a run writes the first goes into its file at once.

## What it does not do yet

It does not merge the rows of several sources that speak of the same execution.
