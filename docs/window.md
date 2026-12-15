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

A small JSON file next to the timeline it names (`<name>.csv`, with `<name>.procs.csv` and `<name>.hunt.csv`): the evidence by path, the options, what the last run gave, and how the window was left (view, host, filters). It holds no rows; the timeline is the CSV. It is written to a temporary file that then replaces the original, and keys caarea does not know are kept as they are. Opening a timeline that has a case next to it opens the case. `Evidence...` goes back to the evidence and options at any time: add more, carve this time, read again.

## The timeline

![The timeline, narrowed by two filters](../resources/window_timeline.png)

**Hosts.** One card per computer, with what the hunt flagged on it. A click keeps the rows of that host.

**Tracks.** What ran over time, by source. Closed, one line a group: process starts, commands and scripts, traces of a run (Prefetch, Amcache, ShimCache, BAM, UserAssist, SRUM, crash reports), services, tasks and autoruns, security products, installs, files on disk, sessions and the rest. `Every source` opens them: under each group, one line for every artifact it gathers among the rows shown (`evtx:4688`, `registry:bam`, `linux:audit:execve`...), the busiest first, each with its number of rows; `Groups only` closes them. A dot is the rows of a moment (the more rows, the taller the column of dots, or the larger the dot); the pointer over a line says the moment and how many rows of that line are there, and a click goes to the first of them. A diamond is a row the hunt flagged, on the line of its source: the pointer over it says the process, its score, the time, the command line and why it was flagged, and a click opens that row. A drag keeps that span of time. The selected row is a thin line across the tracks.

**Dates.** Under the tracks, `FROM` and `TO` take a date or a date and time (UTC); `Keep this span` keeps the rows between them, an empty box being the start or the end. `Reset the view` goes back to the whole timeline. With a row selected, `±10 min`, `±1 h` and `±1 day` keep that much around it.

**The hunt.** `Hunt` in the header says how many rows the hunt flagged and opens its menu: only what it flagged, the worst row, that row in the process tree, the rules that fired (a click on one keeps its rows), and `Run the hunt...`. Running it asks first **from when the attacker could have been in** (and, if wanted, up to when): the hunt reports what happened from that moment on, every row stays in the timeline and what ran before still builds the process tree. Empty hunts everything. It reads the evidence of the case again; a timeline with no case cannot be hunted from the window.

**Rows.** `Find in the rows` looks in every column; `Only flagged` keeps what the hunt marked; `N` goes to the next flagged row. Filtering uses every core, and only the rows in sight are drawn, so a timeline of millions of rows scrolls like one of a thousand.

**A right click on a cell** opens a box with the text of that cell, to edit, and two buttons: `Contains` keeps the rows whose column holds that text, `Does not contain` leaves them out. Case does not matter; an empty text asks for the rows where the column is empty (or, with `Does not contain`, not empty). A click on the name of a column opens the same box, empty. Each filter is a chip above the rows (`process contains "powershell"`, `command without "-noprofile"`); a click lets it go. Filters add up: a row must pass them all. The same menu copies the cell, the command or the whole row as it is in the CSV, keeps one host or one process, takes an hour around the row, follows the row into the processes view, marks a verdict, and sends the row to agentc00pr.

**Processes** (key `2`). The processes of one host as a trail to walk: the process in focus between the line that led to it and what it started, a click to move, and under the tree the same processes over time from start to exit. `WHERE TO START` lists what the hunt flagged, the highest score first. Beside the process in focus stand its brothers, the processes the same creator started: the flagged first, then in the order they started, the focus at its place among them and the ones around it drawn, so a click on the next one moves along the row. `+ N more` stands for the ones not drawn; a click on it draws them (up to sixty), until the focus moves.

**The creator of a process.** The panel of a process has `Go to its creator`, which stands on the process that started it (in the timeline, it goes to that row). A creator can have no row of its own: a shell that was running before the logs begin, a service host whose start was not logged. It is then known only by what the rows of its children say of it, its image and its PID, and it is drawn all the same, fainter, at the head of the line with `no row of its own`, the other processes it started beside the one in focus. Two creators of one name and different PIDs are two boxes. A timeline with no process table (`--process-tree` was not asked) gives no PID, and each such process then has a creator box of its own.

![The processes of a host](../resources/window_processes.png)

**Verdict and note.** `confirmed`, `suspicious`, `benign` and a free note are written into the `verdict` and `notes` columns of the CSV, the two of the [analysis tail](csv-format.md#the-analysis-tail) that are the analyst's. Every other column is written back byte for byte.

## agentc00pr

caarea writes the same 19 columns as masstin and faramir, so its timeline goes into a case of [agentc00pr](https://github.com/jupyterj0nes/agentc00pr), the workbench of the family, next to theirs.

**From here to there.** `agentc00pr` in the header takes the timeline into a case of agentc00pr (one it has, or a new one) and opens its window on it. `In agentc00pr` on a row, or `The N rows shown in agentc00pr` in the menu, opens it on those rows (2,000 at most). agentc00pr is found by `AGENTC00PR_EXE`, then next to caarea, then on the `PATH`. A window opened from a case of agentc00pr (`AGENTC00PR_CASE`) goes back to that case without asking.

**From there to here.** In agentc00pr's Investigate, a right click on a caarea row has `Exactly this row in caarea's window` and `Its process tree in caarea`. agentc00pr names a row as `TIME,USER,ORIGIN,HOST,ARTIFACT,COMMAND`, the same way it names one to masstin and faramir. `--ui-event` (repeatable) and `--ui-events-file` (one row a line) open the window on those rows alone: an empty field is not asked about, the time counts to the precision given, the host by its short name, the origin against the process and against what started it (whole path or file name), and the command is everything after the fifth comma. One row alone opens selected. A visit to named rows does not change how the window of the case was left.

```
caarea --ui --ui-timeline case.csv --ui-event "2026-10-28T20:19:57,,cmd.exe,DEV-SRV01,evtx:4688,"
```

## The process tree needs the process table

The CSV names the parent of a process but not its PID, so it cannot say which of ten `svchost.exe` started a row. `--process-tree` writes, next to the timeline, `<output>.procs.csv`: for each row that starts a process, the row of its parent as the hunt's tree resolved it, whether that parent had already exited, the parent PID and the exit time when the logs give one. A run from the window always writes it. Without it the tree is guessed from names and the window says so.

## Options

| Option | |
| :--- | :--- |
| `--ui` | Open the window. `-o` is not required with it. |
| `-d`, `-f` with `--ui` | Evidence that waits in the window, as if dropped. |
| `--ui-case <FILE>` | A case to open, or the file a new case is kept in when evidence is given. |
| `--ui-go` | Read the evidence given at once, without waiting for the button. |
| `--ui-timeline <CSV>` | A timeline to open; repeat it for several. |
| `--ui-view timeline\|processes` | The view to start on. |
| `--ui-host <NAME>` | The host to start on. |
| `--ui-filter <FILTER>` | `contains=COLUMN:TEXT` or `not-contains=COLUMN:TEXT`, repeatable: what a right click on a cell does. Columns: `time`, `host`, `artifact`, `found`, `user`, `process`, `parent`, `command`, `source`, `pid`, `hunt`, `why`, `verdict`, `notes`. |
| `--ui-event <ROW>` `--ui-events-file <FILE>` | Open on these rows alone, named as agentc00pr names them. |
| `--ui-hunt` | Open on the dialog that asks the hunt its dates. |
| `--ui-agentc00pr` | Open on the dialog that takes the timeline to agentc00pr. |
| `--ui-demo read\|carve\|hunt\|found` | A picture of a run, with no run. |
| `--ui-sources` | The tracks of the timeline opened into every source of execution. |
| `--ui-still` | No motion: the same picture, nothing moves, and the window sleeps. Also the `Motion` box. |
| `--ui-renderer glow\|software` | `glow` draws on the GPU; `software` on the CPU, for a remote desktop or a machine without a usable GPU. Chosen by itself when not given. |
| `--ui-shot <PNG>` `--ui-shot-after <SECONDS>` | Save a picture of the window and close. Without the seconds, the picture waits for the run to end. |

## `--progress-json`

What the window reads is there for any other program: with `--progress-json` a run prints one JSON object a line on standard output and nothing else (`start`, `inventory`, `image_start`, `image_done`, `carve_start`, `carve_progress`, `target_start`, `family`, `target_done`, `reading_done`, `hunting`, `hunt`, `writing`, `end`, `error`), each with `t`, the seconds since the start.

## What it does not do yet

It does not merge the rows of several sources that speak of the same execution.
