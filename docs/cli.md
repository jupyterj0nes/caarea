# Command reference

[← README](../README.md)

```text
caarea [OPTIONS] --output <PATH>

  -d, --directory <PATH>      Evidence directory or triage folder (repeatable)
  -f, --file <PATH>           Disk image, archive or single artifact (repeatable)
  -o, --output <PATH>         Destination CSV
  -m, --modules <MODULES>     evtx | registry | windows | linux | all   [default: all]
  -t, --toi <TIMESTAMP>       Centre of a time window of interest (ISO-8601)
  -w, --toi-window <HOURS>    Hours before and after the TOI       [default: 24]
      --start-time <TS>       Keep events from this time on
      --end-time <TS>         Keep events up to this time (a bare date includes the whole day)
      --tz <ZONE>             Time zone of the Linux hosts for zone-less logs (default: detected)
      --carve                 Also scan raw bytes (images, live volumes, pagefiles, blobs) for structures
                              no file system points to; off by default, reads the whole image
      --hunt                  Run the process hunt over the timeline; findings kept in the one file
                              next to it (<output stem>.caarea, part `hunt`)
      --hunt-output <PATH>    Also write the findings as a CSV at this path
      --process-tree          Keep which row started which in the same file (part `procs`)
      --process-tree-output <PATH>  Also write that table as a CSV at this path
      --state <CSV>           Say what is kept of a timeline and where (--state-part, --state-output)
      --stage-dir <PATH>      Keep the artifacts extracted from images, live volumes and archives here
      --stage-limit <SIZE>    The most bytes one file may take when it is unpacked or copied out of an
                              image (default 64G; K, M, G, T); over it: not staged, E-STAGE-01
      --sparse-limit <SIZE>   The longest hole read at the start of a sparse stream of an image, as
                              $UsnJrnl:$J has (default 4T); over it: not staged, E-STAGE-02
      --follow-links          Follow the links and junctions that lead out of a folder given with -d
      --overwrite             Replace the output file if it exists
      --threads <N>           Worker threads for the parsers and the hunt (default: the cores but one,
                              fewer while the machine is busy; or RAYON_NUM_THREADS); the CSV is the
                              same whatever the count
      --priority <low|normal> Process priority (default: normal; low yields the CPU to anything else)
  -s, --silent                Print nothing but errors
  -h, --help / -V, --version
```

## What to give it

| You have | Run |
| :--- | :--- |
| A disk image (E01, Ex01, raw, dd, 001) or a virtual disk (VMDK, VHD, VHDX, QCOW2) | `caarea -f disk.E01 -o out.csv` |
| A disk image with no extension or another one (a cloud snapshot such as an Azure OS disk export): recognised by its content | `caarea -f snap-HOST_os_disk-20261116 -o out.csv` |
| A running Windows host (triage in place, as administrator) | `caarea -f \\.\C: -o out.csv --stage-dir D:\case\extracted` |
| A running Linux host (as root) | `caarea -f /dev/sda1 -o out.csv` |
| Triage packages (KAPE, Velociraptor, UAC, Cortex XDR, CyLR), zipped or not | `caarea -d /path/to/packages -o out.csv` |
| A folder you collected by hand (`C:\Windows\System32\winevt\Logs`, `/var/log`, ...) | `caarea -d /path/to/folder -o out.csv` |
| Single files (an EVTX, a hive, an `audit.log`). Each row names its file in `source_file`. Its computer is the one the file itself says (the `Computer` of an event, the `ComputerName` of a SYSTEM hive, the host of a syslog line); a file that does not say it (NTUSER.DAT, Amcache.hve, SOFTWARE, a Prefetch, an `$MFT`, a shell history) gives `Unknown` and the run says so with `W-HOST-01`. Nothing else given in the run is taken to say it, not a SYSTEM hive given with it nor the name of its folder: `--hostname NAME` names it, as the analyst knows it, for the rows that would be `Unknown` | `caarea -f Amcache.hve -f NTUSER.DAT --hostname WS01 -o ws01.csv` |
| A pagefile, a memory dump, a blob of unallocated clusters | `caarea -f pagefile.sys -o out.csv --carve` |

`-d` and `-f` repeat and mix. `-m` runs one parser family only (`evtx`, `registry`, `windows` for Prefetch and the other Windows file artifacts, `linux`), which is also the way to get one CSV per family when you need to know which source a row came from.

## Several images, and what a folder may lead to

For Windows file artifacts such as error reports and console history, CAAREA infers a profile name only from folders inside the collected tree. A loose file supplied with `-f` can still name a user in its contents. To include a profile from the directory layout, give `-d` the collected `Users` folder or a folder above it. Moving the extraction to another analyst's home with `--stage-dir` preserves these attributions.

**Two images with one name.** What is taken from an image is staged in a folder named after the image (`disk` for `disk.vhdx`), and `source_file` starts with it (`disk/live/partition_0/...`). When two images of a run have the same name (`-f a\disk.vhdx -f b\disk.vhdx`, two of them under one `-d`, or `disk.vhdx` and `disk.raw`), the first keeps the plain name and each later one gets its own: the name, a dash and eight hexadecimal digits made of its full path (`disk-5f3a9c21/live/...`), the same from one run to the next. The console says which image got which folder. An image given twice is read once. A folder kept with `--stage-dir` holds a small file, `.caarea-image`, with the path of its image: a later run gives the folder back to that image, and another image of the same name gets its own.

**An image inside an archive.** A disk image found in an archive (a zipped VHDX, as a triage tool ships it) is unpacked to the staging folder, read as an image given directly, carved when `--carve` asks, and then its unpacked copy is removed, with its other segments: only what was taken from it stays, also under `--stage-dir`. One line says what was removed. An image you gave yourself is never removed.

**A volume group on several disks.** Pass all disks from one acquisition together with repeated `-f` or one `-d`. CAAREA also groups disks extracted from archives. The VG UUID distinguishes groups with the same name. The first member in path order owns the staged group, so reversing the same disk arguments preserves the source prefix. The shared evidencefs reader supports linear and striped LVs, synchronized LVM RAID 0, 1, 5 (left-symmetric), 6 (zero-restart), 10 (near pairs), and dm-thin with internal snapshots. If a required PV is missing, check the diagnostics for the affected LV. Other complete volumes can still produce events. For legacy `mirror` segments CAAREA retains its separate single-leg reader.

**Disks with 4096-byte sectors.** A GPT is looked for with sectors of 512 bytes and then of 4096 (a 4Kn disk), in an image and on `\\.\PhysicalDriveN` alike; an MBR partition that holds nothing at its 512-byte address is looked for at its 4096-byte one.

**Links in a folder.** A symbolic link or a junction met under a folder given with `-d` is followed only when what it leads to lies inside that folder. In a mounted image or a copied tree an absolute link (`var/log -> /mnt/data/log`, the junction `Users\All Users -> C:\ProgramData`) leads to the disk of the machine caarea runs on, and those files are not evidence. The links left alone are said once per run: how many, and the first of them. If what one leads to is evidence, give that folder with `-d` too. `--follow-links` follows them all, for a case folder made of links to folders kept elsewhere; in the window it is the box `follow links out of the folder` of the sixth option.

## Windows of time

The window width accepts fractional hours and is rounded to the nearest microsecond. For example, `--toi-window 0.0001` includes the 360 milliseconds on either side of the selected instant. Both bounds must fit a four-digit UTC year.

`--toi 2026-09-24T12:00:00Z --toi-window 6` keeps the events six hours either side of the moment of interest; `--start-time` and `--end-time` set the window by its edges. Rows outside the window are not written, but they still feed the process tree, so a parent that started before the window is still named in `parentprocessname` and still counts for the hunt's genealogy.

## Threads, memory and priority

Nothing is fixed: the run is sized from the machine it finds (`src/threads.rs`), and the console says what it decided:

```
Threads: 11 (12 cores, 1 left to the rest of the machine; fewer while it is busy; --threads fixes it, 1 runs serial); memory budget 3.0 GiB for the files in flight (11.9 GiB free)
```

**Threads.** As masstin decides them. The parsers and the hunt share one worker pool: the cores the process may use but one, left to the system (eleven on a desktop of twelve, ninety-five on a server of ninety-six, one thread on a machine of one to three; fewer inside a container with a CPU quota or under an affinity mask). `CAAREA_RESERVE_CORES=N` leaves more; a run started from the window leaves two, for the window and the desktop. The pool is the ceiling: when a wave of files starts, the run measures what the machine has idle at that moment (150 ms, at most once a second) and puts to work the idle cores less the ones it leaves, one at least, so it gives way while something else is busy and takes the cores back when they are free. An EVTX file gets a thread for every four of its 64 KiB chunks, so a small log does not wake the pool for nothing. `--threads N` or `RAYON_NUM_THREADS` fix the figure and nothing is measured; `--threads 1` runs everything in series. The CSV is the same byte for byte whatever was decided.

**Memory.** A file being parsed costs several times its size while its records are in flight (an EVTX measured five times: a 10 MB Security log peaks 48 MB above the baseline), and the parsers take one file per thread, so a server with many cores holds many files at once. The files of a directory are therefore parsed in waves: within a wave, the files that can be in flight together (as many as threads) cost at most the budget, a quarter of the memory free when the run starts (512 MiB at least; 2 GiB when the system does not say; inside a Linux container the cgroup limit caps it). On a machine with memory to spare every directory is one wave and nothing changes: 168 EVTX files of 203 MB are one wave on a 3 GiB budget and peak at 600 MB on twelve threads. With little memory the waves keep the run out of swap, at a measured cost of 20 % when every file is a wave of its own (168 waves: 6.9 s against 4.4) and 15 % with a 300 MB budget. `CAAREA_FILE_BUDGET=<bytes>` sets the budget by hand.

**Priority.** The process runs at normal priority, as any other program does. `--priority low` drops it one step below normal, so the scheduler gives a core back the moment the console or anything else wants one; it was the default once, and measured a run starved for 10 to 73 seconds (against 1.5 to 4) whenever the antivirus was scanning the evidence or the CSV just written, so it is the option, not the default. If the case folder is excluded from real-time scanning, `low` costs 10 to 25 % under load and nothing on an idle machine.

None of this changes the output: files are listed and sorted first, parsed in that order wave after wave, rows collected in that order, and the timeline sorted on a total order (time, then every event column), so the CSV is the same byte with one thread or ninety-six, whatever the memory. The same bytes were checked on the default budget, on a one-byte budget (one file per wave) and on one thread over the two-host lab, 168 EVTX files and six Linux hosts; a test runs the pipeline on one thread and on the pool and compares the files. `CAAREA_TIMING=1` prints the time of every phase on stderr.

## The window

`--process-tree` keeps, in the one file next to the timeline (see below), which row started which. `--ui` opens the window, and so does a double click on the binary: evidence is dropped on it (or given with `-d` / `-f`), a case (`--ui-case <name>.caarea`) keeps it with the options of the run, and the timeline is read there (`--ui-timeline`, `--ui-view`, `--ui-host`, `--ui-filter contains=COLUMN:TEXT`, `--ui-event` for rows named by agentc00pr, `--ui-row`, `--ui-session`, `--ui-rule`, `--ui-fire`, `--ui-sources`, `--ui-still`, `--ui-motion`, `--ui-renderer`, `--ui-shot`, `--ui-shot-size`). `-o` is not required with it. `--progress-json` prints the run as one JSON object a line, for a program that drives caarea. A build with `--no-default-features` has no window. [The window →](window.md)

## What comes back

The timeline, optional CSV exports, state file and case cache need distinct destinations. A state export also needs a destination separate from its source timeline. These checks apply even with `--overwrite`. CAAREA checks the CSV directories before processing and preserves any earlier `.writing` recovery file.

The CSV is written at the end of the run, in one piece; an existing file is not touched unless `--overwrite` is given. The same holds for the findings and for the process table. An option that cannot be honoured stops the command before anything is read or written, with a numbered error and exit code 2: a `--start-time`, `--end-time` or `--toi-window` that cannot be read, `--toi-window` without `--toi`, `--toi` given with `--start-time` or `--end-time`, `--hunt-output` without `--hunt`, and every other case of "Exit codes and options refused" below. No value is replaced by a default in silence. `--hunt-from` and `--hunt-to` give the hunt a span of its own: it reports only what happened between them (from when the attacker could have been in), while every row stays in the timeline and what ran before still builds the process tree. `--hunt` writes its verdict into the tail of each row it judges and keeps the detailed findings with the timeline (part `hunt` of the one file, below); `--hunt-output` also writes them as a CSV. The console prints what was found per source and, with `--hunt`, how many rows were judged, which rules fired and the rows that deserve reading first with the reason in words; `-s` keeps only errors. Nothing is ever written into the evidence: archives and images are unpacked to a per-run temporary folder that is removed afterwards, or kept where `--stage-dir` says.

## What is kept of a timeline: one file

Everything caarea remembers of a timeline `DIR/WS01.csv` is in one file, never in several. Where that file is depends on whether the timeline is inside a case of agentc00pr:

- Inside a case: one file for the whole case, `<case folder>/case.agentc00pr`, and nothing next to the timeline (the two tables, which a run can work out again, are in the cache folder of the case: below). A timeline is inside a case when a folder above it holds a `case.json`; the nearest one is the case. `AGENTC00PR_CASE` plays no part in this. The file is `{"agentc00pr_file": 2, "timelines": {"processed/WS01/caarea/WS01.csv": {"caarea": {...}}}}`: the key of a timeline is its path from the case folder with forward slashes, and caarea writes only its own object there. Other top-level keys, other timelines and the objects of other tools stay as found. Every writing adds one to the top-level `"rev"` of the file, so a program that read it under an older number knows it has changed. caarea never writes `case.json`.
- Outside a case: `DIR/WS01.caarea` next to the timeline. A timeline named `WS01.caarea.csv` uses `WS01.caarea` too. The file says which timeline it is of under `"timeline"`. When `WS01.csv` and `WS01.caarea.csv` are both in the folder and both keep something, each has its own file: `WS01.csv` has `WS01.caarea`, and `WS01.caarea.csv` keeps `WS01.caarea.caarea` (the doubled name) for as long as `WS01.caarea` is the file of `WS01.csv`. If `WS01.caarea.csv` was there first and had taken `WS01.caarea`, the first writing of `WS01.csv` moves that object to `WS01.caarea.caarea` (written there, read back, and only then removed from `WS01.caarea`) and takes the name; a reading moves nothing. `--state` names the file in use and says why when it is the doubled one. `E-STATE-07` is left for a name taken by a timeline that has no other name to go to (`acme.caarea` that says it is of `other.csv`), and for a doubled name that is already a file. Inside a case none of this applies: each timeline has its own key.

These are the only places caarea reads and writes. A file an earlier build left elsewhere or under another name (`WS01.procs.csv`, `WS01.hunt.csv`, a `WS01.agentc00pr` for one timeline, a `WS01.caarea.caarea` while `WS01.caarea` is free or is the file of `WS01.caarea.csv` itself, a `WS01.caarea` next to a timeline that is inside a case) is a file like any other: it is not read, not moved and not removed, and nothing is said of it.

Under its own keys caarea keeps the case (`evidence`, `settings`, `last_run`), how the window was left (`window`), the process table of `--process-tree` (`procs`) and the findings of `--hunt` (`hunt`).

Where the two tables are: outside a case, in `WS01.caarea` with the rest. Inside a case they are not in `case.agentc00pr`, which every tool of the case reads and writes and which must stay small: they are in `<case folder>/cache/caarea/<path of the timeline from the case folder>.json` (for `processed/WS01/caarea/WS01.csv`: `cache/caarea/processed/WS01/caarea/WS01.csv.json`), a file `{"cache_format": 1, "tool": "caarea", "timeline": "...", "procs": {...}, "hunt": {...}}`. That folder can be deleted at any time: the window then guesses the tree from names until `--process-tree` or `--hunt` is run again. `--state` names the file and `--state-part procs` reads from it, the same as outside a case.

The two tables are the same CSV text a file would hold, deflated and written as base64, with the timeline content they were computed from (`of`: file name, row count and a mark made of the time, artifact and PID of every row; verdicts and notes do not change it). A table whose mark is not the one of the timeline that is open is not used: the window says `W-STATE-06` and guesses the tree from names.

Measured on a synthetic timeline of two million rows (510 MB, 600,077 process starts): the process table is 30.1 MB as CSV and 11.0 MB packed; it is packed in 0.9 s at the end of the run, read back and unpacked in 0.1 s. Outside a case, writing another key into the 11 MB `WS01.caarea` takes 13 ms. Inside a case, caarea's object in `case.agentc00pr` for that timeline is 520 bytes (the table is the 11.0 MB cache file), writing a key into it takes 6 ms, and the first picture of the window comes after 2.6 s in both places.

How the file is written, so that two programs writing it at the same time lose nothing (`case.agentc00pr` is written by every tool of the case, and by several windows):

1. The writer takes an exclusive lock on the file itself (there is no lock file), waiting up to 5 seconds for a writer that holds it; after that it says `E-STATE-04` and keeps what it had to write for its next writing.
2. It checks that the name still leads to the file it locked (another writer may have replaced it meanwhile) and starts again when it does not.
3. Holding the lock it reads the file, changes its own object only, writes the result to a temporary file with a name of its own (`case.agentc00pr.caarea-tmp-<pid>-<n>`, `WS01.caarea.caarea-tmp-<pid>-<n>`), flushes it to the disk and renames it over the file. A reader sees the file of before or the file of after, never half of one.

Readers take no lock. A reading that meets a writer (on Windows the lock stops other programs reading for the milliseconds a writing takes) is tried again for up to 2 seconds before anything is said.

A folder that gives no file locks (SMB and NFS shares often refuse them) does not stop the writing: caarea reads again just before the rename, renames, reads back to check its object is there and writes again when it is not, and says `W-STATE-10` once for that folder: two programs saving there in the same instant could lose a change.

The window never waits for any of this: one thread of its own writes the file, takes the changes of the window in order, puts those that come within 300 ms into one writing, and writes what is left when the window closes.

Keys caarea does not know are kept at every level. A file that cannot be read as JSON is never overwritten.

Checked by tests: six caarea processes at once, 300 writings each, as two tools on two timelines of one case, leave 1,800 writings in the file and `"rev": 1800`; eight threads the same.

```console
$ caarea --state WS01.csv
Kept in: WS01.caarea (the timeline is in no agentc00pr case: no folder above it holds a case.json; caarea's own file, next to the timeline)
  procs          1453 process(es) of --process-tree (8196 bytes packed), of the timeline as it is now
  timeline       the timeline it is of: WS01.csv
$ caarea --state WS01.csv --state-part procs --state-output processes.csv
```

| Option | |
| :--- | :--- |
| `--process-tree` | Compute the process table and keep it in the one file (part `procs`). |
| `--process-tree-output <PATH>` | Also write the process table as a CSV at this path. Implies `--process-tree`. |
| `--hunt` | Run the hunt; the findings are kept in the one file (part `hunt`). |
| `--hunt-output <PATH>` | Also write the findings as a CSV at this path. |
| `--state <CSV>` | Say which file holds what is kept of this timeline and what is in it. No evidence is read. |
| `--state-part <NAME>` | With `--state`: print that part (`procs` and `hunt` as CSV, the rest as JSON). |
| `--state-output <FILE>` | With `--state-part`: write the part to this file (not replaced without `--overwrite`). |

### A table that is not kept cannot be made from the CSV: `W-STATE-16`

When the window, `--state` or `--state-part` needs the process table or the findings and none is kept for the timeline, or the one kept is of another content, caarea does not work one out from the timeline. It cannot, and this is what is missing:

- **The process table.** Which row started which is resolved from the creator PID of each start (Security 4688 `ProcessId`, Sysmon `ParentProcessId`, auditd `ppid`), from the Sysmon process GUID pair where there is one, and from the exits. A matching GUID still requires a start at or before the child in the same boot. A conflicting GUID leaves the link unknown even when the PID matches. The `session` column is the logon ID or the auditd `ses`. None of these is a column of the timeline: the CSV has the PID of the process and the name of its parent, not the parent's PID, no GUID and no logon session. Ten `svchost.exe` with one parent name cannot be told apart from it.
- **The findings.** The hunt runs over that same resolved tree and over rows the timeline may not hold (rows outside `--toi` or `--start-time` still count as parents and as history), and its result depends on `--hunt-from` and `--hunt-to`.

A table made from names alone would be kept under `procs` with the mark of the timeline, and every later reader would take a guess for the resolved tree. So the window draws the tree guessed from names, says so in its Processes view under `W-STATE-16`, and the message gives the command that makes the table: caarea run again on the evidence, writing this timeline, with `--process-tree` and `--hunt`:

```console
$ caarea -d /evidence/WS01 -o WS01.csv --overwrite --process-tree --hunt
```

Inside a case of agentc00pr the same command writes the timeline into the case and the table into the cache of the case. Give it the options the timeline was written with (`-m`, `--toi`, `--start-time`, `--carve`, ...). When the timeline has a case made in the window, the message names its evidence in the command. A run from the command line writes the timeline anew, so the verdicts and notes typed into it are not in the new one: a run from the window (`Fire`) makes the table and keeps them. A table of another run is not taken from another file: there is no option for that.

### Read part by part: `W-STATE-11`

What is kept is read one part at a time. A part this caarea does not read, a value of another type or a word a later caarea added (`"threads": "many"`, `"modules": "cloud"`, `"view": "galaxy"`, a filter this one has no word for), does not make the rest unread:

- that part alone is left aside and its default is used (a view not known opens as the timeline; `modules` not known is never handed to a run);
- `--state` lists every other part as usual and then names each part not read, once, with what it holds and what was expected: ``[W-STATE-11] `settings.threads` holds "many", which this caarea does not read (a number of threads is expected, 0 for every core)``; the window says the first on its status line with the count of the others, and all of them on the standard error;
- every writing, by the window or by a run, puts the part back exactly as it was found. A change made in this caarea to that very part is not kept: the value found wins until the file is corrected or opened with the caarea that wrote it.

The parts checked: `name`, `created`, `timeline` (text); `caarea_case` (a number); `settings.carve`, `.hunt`, `.low_priority`, `.follow_links` (true or false), `.start`, `.end`, `.tz`, `.hunt_from`, `.hunt_to` (text), `.threads` (a number), `.modules` (one of `all`, `evtx`, `registry`, `windows`, `linux`); `evidence` (a list) and, in each piece that has a `path`, `is_dir` and `status`; `window.view` (`timeline`, `processes`, `hunt`), `window.host`, each of `window.filters`; `agentc00pr.case`; `procs` and `hunt` (objects). Keys caarea does not know are not checked: they are kept as they are, as before.

Two things are still decided for the whole object and not by part, on purpose: a file that is not JSON is never read or written over (`E-STATE-01`), and a `caarea_case` higher than this caarea's is a format it does not read (`E-STATE-09`): the window does not open it as a case, and leaves it as it is.

### A picture writes nothing

A window opened for a picture (`--ui-shot`, with any `--ui-renderer`) looks and does not write: no state file is made or changed, the case is not saved, and how the window was left is not kept. The picture of a timeline can be taken from a read-only folder, and taking it twice leaves the same files. A run the picture starts (`--ui-fire`) is another process and writes its timeline and its tables as any run does.

## Exit codes and options refused

| Exit code | |
| :--- | :--- |
| `0` | Done: the timeline is written, the question answered, the window closed. `--help` and `--version` too. |
| `1` | The work failed: evidence that could not be read, a file that could not be written, a state file that does not read (`E-STATE-..`), a window that could not open (`E-DRAW-..`). |
| `2` | An option could not be honoured. Nothing was read and nothing was written. |

With exit code 2 the standard error holds one line, `Error: [E-ARG-NN] ...`, and the standard output nothing (with `--progress-json`, one `error` line). Every option is checked before the evidence is opened, so a typing mistake costs no run: `--hunt-from` is read at the start, not after the hours an image takes.

| Code | What was wrong | Examples |
| :--- | :--- | :--- |
| `E-ARG-01` | The command line could not be read: an option that is none, a value missing or not among those the option takes, two options that exclude each other, an option without the one it needs. The message is the parser's, with the usage. | `--bogus`, `-m cloud`, `--threads many`, `--priority high`, `--hunt-from` without `--hunt`, `--ui-view` without `--ui` |
| `E-ARG-02` | A moment that is no date or date and time, or a start that is after its end (nothing would be between them). | `--start-time yesterday`, `--toi noon`, `--start-time 2026-11-05 --end-time 2026-11-01`, the same with `--hunt-from` / `--hunt-to` |
| `E-ARG-03` | `--toi-window` is missing its `--toi`, has an invalid number of hours or would put a bound outside the supported years. | `-w abc`, `-w NaN`, `-w=-2`, `--toi-window 6` alone |
| `E-ARG-04` | An option that would have no effect. `--state`, `--ui` and `--to-agentc00pr` read no evidence themselves, so an option of a run given with one of them is refused, and so is an option of theirs given to a run. | `--hunt-output` without `--hunt`, `--hostname` without `-f`, `--toi` with `--start-time`, `--state X.csv --hunt`, `--state X.csv --overwrite` (without `--state-output`), `--ui -o out.csv`, `--to-agentc00pr DIR --ui-timeline X.csv --carve`, `--ui-timeline X.csv` alone, `--state-part procs` without `--state` |
| `E-ARG-05` | `--tz` that is no IANA name, `UTC` or `±HH:MM`. | `--tz Mars/Olympus` |
| `E-ARG-06` | A value outside what the option takes. | `--threads 0`, `RAYON_NUM_THREADS=many`, `--ui-shot-scale 0`, `--ui-shot-after=-1`, `--ui-shot-size big`, a `--ui-event`, a line of `--ui-events-file` or a `--ui-filter` that cannot be read, a `--hostname` that is no computer name (`--hostname "WS 01"`, `--hostname Unknown`) |
| `E-ARG-07` | An input or output is missing, a CSV directory is unavailable, or an output conflicts with another destination, the source timeline, the state or the case files. | `-o out.csv --process-tree-output out.csv` |
| `E-ARG-08` | A file to write is already there and `--overwrite` was not given (`-o`, `--process-tree-output`, `--hunt-output`). | |
| `E-ARG-09` | An output (including the automatic state file or cache) is one of the evidence files read with `-f`, written any way (`./MFT`, a link, a hard link), or a file already inside a `-d` folder. Never written, with `--overwrite` or without it. | `-f MFT -o MFT --overwrite`, `-d ev -o ev/readme.txt --overwrite` |

What the window is asked to show and does not find in the timeline (`--ui-host`, `--ui-row`, `--ui-session`, `--ui-rule`) is not an error of the command line: the window opens and says it on its status line.

## Codes

Every failure of the above, and of the drawing of the window, carries a code at the start of its line.

| Code | What happened | What to do |
| :--- | :--- | :--- |
| `E-STATE-01` | The state file is not JSON, or not an object. It is left as it is and nothing is written. | Repair or remove the file named. |
| `E-STATE-02` | The state file could not be written (read-only folder, disk full). The timeline CSV is written; what goes with it is not kept. | Free space or give write access, and run again. |
| `E-STATE-04` | Another program held the lock on the state file for 5 seconds. Nothing was written; in the window what was to be written is kept and goes with the next writing. | Run again, or go on working, when the other program is done. |
| `E-STATE-05` | `--state-part` names a part the file does not hold. | `--state CSV` lists the parts. |
| `W-STATE-06` | A process table or findings were computed from another content of the timeline (the CSV was written again since). They are not used. | Run `--process-tree` / `--hunt` again. |
| `E-STATE-07` | `<stem>.caarea` says it is of another timeline, and that timeline has no other name to go to: it is not `<stem>.caarea.csv` (whose object would move to `<stem>.caarea.caarea`), or `<stem>.caarea.caarea` is already a file. It is not touched and nothing is written for this timeline. (`WS01.csv` and `WS01.caarea.csv` in one folder do not meet it: each keeps its own file.) | Open the timeline it names, or rename or move one of the two. |
| `W-STATE-08` | A table in the file cannot be unpacked (cut short, edited by hand). It is not used. | Run again to write it anew. |
| `E-STATE-09` | The file was written by a later caarea, in a format this one does not read. | Use that version. |
| `W-STATE-10` | The folder gives no file locks (a network share). The file is written and read back to check it, but two programs saving in the same instant could lose a change. Said once a folder. | Keep the case on a local disk, or do not save from two programs at once. |
| `W-STATE-11` | A part of what is kept holds a value this caarea does not read (another type, a word a later caarea added). That part alone is left aside, the rest is read, and every writing puts it back as found. | Open the timeline with the caarea that wrote it, or correct the value in the file. |
| `W-STATE-16` | A process table or the findings are needed and none is kept that fits the timeline. They cannot be worked out from the CSV (no creator PID, no process GUID, no logon session in its columns): the window guesses the tree from names. | Run the command the message gives: caarea again on the evidence, writing this timeline, with `--process-tree` / `--hunt` (the verdicts and notes typed into the timeline are not in the new one). Or `Fire` in the window, which keeps them. |
| `E-STAGE-01` | One file would take more bytes on the staging disk than `--stage-limit` allows (64G unless given): an entry of an archive by the length the archive gives for it, a file of a disk image by the length of its run list, holes included. A few kilobytes of archive, or a run list of a few bytes, can claim any length. The file is not staged and is named; the rest is read and the run ends with exit code 0. | If the file is evidence (a disk image inside a zip, a very large `$MFT`), run again with `--stage-limit` above the size the message gives. |
| `E-STAGE-02` | The hole at the start of a sparse stream of a disk image (`$UsnJrnl:$J`) is longer than `--sparse-limit` allows (4T unless given). The hole is read looking for the data and is never written. The stream is not staged and is named. | `--sparse-limit` with a larger size, if the volume is that old and that busy. |
| `E-STAGE-03` | A physical volume is missing. Incomplete linear volumes are skipped. The command fails if nothing remains to analyse. | Supply all disks from one LVM group in the same run. |
| `W-DRAW-01` | OpenGL could not open the window. The same command was started again drawn by the CPU (`CAAREA_UI_RENDERER=software`), and this one ends with its exit code. | Nothing; `--ui-renderer software` asks for it from the start. |
| `E-DRAW-02` | The window could not be opened or ended with an error: OpenGL asked for by name and failed, the CPU window failed, a renderer name that is none. | Leave `--ui-renderer` out, or use `software` or `picture`. |
| `W-HOST-01` | A file given with `-f` does not say which computer it is from (NTUSER.DAT, Amcache.hve, SOFTWARE, a Prefetch, an `$MFT`, a shell history): its rows have computer `Unknown`. Said once a file, with the count of its rows, on the standard error; the run goes on. No other file of the run is taken to say it. | `--hostname NAME`, when you know which computer the file is from. |
| `W-DRAW-03` | 24 frames in a row came more than 80 ms apart while things moved. Motion was turned off; said once. | The `Motion` box turns it on again; `--ui-motion` keeps it on. |
| `E-LOAD-01` | The timeline would take more memory than is free (about twice its size). It is not read. | Close other programs, open a shorter timeline, or `CAAREA_UI_MEMORY_CHECK=off`. |


### Progress details

With `--progress-json`, the Linux `family` event retains the total in `rows`. The `groups` object breaks that total down into `logs`, `activity`, `jobs` and `packages`. Missing groups have zero rows. The optional `carve_hit` event reports a representative `offset` in bytes, `source` and `kind` (`hive`, `prefetch`, `orphan_evtx` or `freed_mft`). For a full count, use the recovered rows in the timeline.
