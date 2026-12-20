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
| Single files (an EVTX, a hive, an `audit.log`) | `caarea -f Security.evtx -f SYSTEM -f audit.log -o out.csv` |
| A pagefile, a memory dump, a blob of unallocated clusters | `caarea -f pagefile.sys -o out.csv --carve` |

`-d` and `-f` repeat and mix. `-m` runs one parser family only (`evtx`, `registry`, `windows` for Prefetch and the other Windows file artifacts, `linux`), which is also the way to get one CSV per family when you need to know which source a row came from.

## Several images, and what a folder may lead to

**Two images with one name.** What is taken from an image is staged in a folder named after the image (`disk` for `disk.vhdx`), and `source_file` starts with it (`disk/live/partition_0/...`). When two images of a run have the same name (`-f a\disk.vhdx -f b\disk.vhdx`, two of them under one `-d`, or `disk.vhdx` and `disk.raw`), the first keeps the plain name and each later one gets its own: the name, a dash and eight hexadecimal digits made of its full path (`disk-5f3a9c21/live/...`), the same from one run to the next. The console says which image got which folder. An image given twice is read once. A folder kept with `--stage-dir` holds a small file, `.caarea-image`, with the path of its image: a later run gives the folder back to that image, and another image of the same name gets its own.

**An image inside an archive.** A disk image found in an archive (a zipped VHDX, as a triage tool ships it) is unpacked to the staging folder, read as an image given directly, carved when `--carve` asks, and then its unpacked copy is removed, with its other segments: only what was taken from it stays, also under `--stage-dir`. One line says what was removed. An image you gave yourself is never removed.

**A volume group on several disks.** The images of every disk of an LVM2 volume group must be given together, in one run (several `-f`, or one `-d` that holds them): the group is then read once, with the first of its images, and its logical volumes are followed from one disk to the next. Groups are matched by name and UUID, so two hosts that both have a `vg0` stay apart. An image may also lie inside an archive (`-f sda.img -f sdb.zip`, or two archives): an image with LVM disks whose group is short of a disk waits until the archives are unpacked, and the group is read then. When a disk of a group is not given, a warning names it by its PV UUID (what `pvs -o +pv_uuid` shows on the host) and the volumes that lie on it are not read, or only in part. A mirror (`mirror`, `raid1`) is read from its first leg that is whole on what was given; whether the legs held the same data is not checked. Thin volumes, RAID 0/4/5/6/10, volumes striped over several disks, cache and VDO volumes are not read: the console names the volume and the type of its segments as the metadata gives it.

**Disks with 4096-byte sectors.** A GPT is looked for with sectors of 512 bytes and then of 4096 (a 4Kn disk), in an image and on `\\.\PhysicalDriveN` alike; an MBR partition that holds nothing at its 512-byte address is looked for at its 4096-byte one.

**Links in a folder.** A symbolic link or a junction met under a folder given with `-d` is followed only when what it leads to lies inside that folder. In a mounted image or a copied tree an absolute link (`var/log -> /mnt/data/log`, the junction `Users\All Users -> C:\ProgramData`) leads to the disk of the machine caarea runs on, and those files are not evidence. The links left alone are said once per run: how many, and the first of them. If what one leads to is evidence, give that folder with `-d` too. `--follow-links` follows them all, for a case folder made of links to folders kept elsewhere; in the window it is the box `follow links out of the folder` of the sixth option.

## Windows of time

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

The CSV is written at the end of the run, in one piece; an existing file is not touched unless `--overwrite` is given. The same holds for the findings and for the process table. An option that cannot do what it says stops the run with its name: a `--start-time`, `--end-time` or `--toi-window` that cannot be read, `--toi` given with `--start-time` or `--end-time`, `--hunt-output` without `--hunt`. `--hunt-from` and `--hunt-to` give the hunt a span of its own: it reports only what happened between them (from when the attacker could have been in), while every row stays in the timeline and what ran before still builds the process tree. `--hunt` writes a second CSV next to it (`<output>.hunt.csv` unless `--hunt-output` names it). The console prints what was found per source and, with `--hunt`, how many rows were judged, which rules fired and the rows that deserve reading first with the reason in words; `-s` keeps only errors. Nothing is ever written into the evidence: archives and images are unpacked to a per-run temporary folder that is removed afterwards, or kept where `--stage-dir` says.

## What is kept of a timeline: one file

Everything caarea remembers of a timeline `DIR/WS01.csv` is in one file, never in several. Where that file is depends on whether the timeline is inside a case of agentc00pr:

- Inside a case: one file for the whole case, `<case folder>/case.agentc00pr`, and nothing next to the timeline (the two tables, which a run can work out again, are in the cache folder of the case: below). A timeline is inside a case when a folder above it holds a `case.json`; the nearest one is the case. `AGENTC00PR_CASE` plays no part in this. The file is `{"agentc00pr_file": 2, "timelines": {"processed/WS01/caarea/WS01.csv": {"caarea": {...}}}}`: the key of a timeline is its path from the case folder with forward slashes, and caarea writes only its own object there. Other top-level keys, other timelines and the objects of other tools stay as found. Every writing adds one to the top-level `"rev"` of the file, so a program that read it under an older number knows it has changed. caarea never writes `case.json`.
- Outside a case: `DIR/WS01.caarea` next to the timeline. A timeline named `WS01.caarea.csv` uses `WS01.caarea` too (the name is never doubled); when `WS01.csv` and `WS01.caarea.csv` are both in the folder, the file says which one it is of under `"timeline"`, the plain name keeps `WS01.caarea` and the other one uses `WS01.caarea.caarea`.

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
$ caarea --state WS01.csv --state-part procs --state-output WS01.procs.csv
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

Files of older versions are taken in once: inside a case, a `<stem>.caarea` (or its doubled name) and caarea's key of a per-timeline `<stem>.agentc00pr` next to the timeline go into `case.agentc00pr` (their tables into the cache of the case); outside a case that key goes into `<stem>.caarea`. Everywhere, a `<stem>.procs.csv` that has a line for exactly every row that starts a process, a `<stem>.hunt.csv` whose findings are all rows of the timeline. Each is copied in, read back, and only then removed. One that does not fit the timeline is left where it is and said (`W-STATE-06`).

## Codes

Every failure of the above, and of the drawing of the window, carries a code at the start of its line.

| Code | What happened | What to do |
| :--- | :--- | :--- |
| `E-STATE-01` | The state file is not JSON, or not an object. It is left as it is and nothing is written. | Repair or remove the file named. |
| `E-STATE-02` | The state file could not be written (read-only folder, disk full). The timeline CSV is written; what goes with it is not kept. | Free space or give write access, and run again. |
| `E-STATE-03` | A file of an older version could not be taken in (copied, read back, removed). It is left where it is. | Check access to the folder. |
| `E-STATE-04` | Another program held the lock on the state file for 5 seconds. Nothing was written; in the window what was to be written is kept and goes with the next writing. | Run again, or go on working, when the other program is done. |
| `E-STATE-05` | `--state-part` names a part the file does not hold. | `--state CSV` lists the parts. |
| `W-STATE-06` | A process table or findings were computed from another content of the timeline (the CSV was written again since). They are not used. | Run `--process-tree` / `--hunt` again. |
| `E-STATE-07` | `<stem>.caarea` says it is of another timeline of the same name. It is not touched. | Open the timeline it names, or move one of the two. |
| `W-STATE-08` | A table in the file cannot be unpacked (cut short, edited by hand). It is not used. | Run again to write it anew. |
| `E-STATE-09` | The file was written by a later caarea, in a format this one does not read. | Use that version. |
| `W-STATE-10` | The folder gives no file locks (a network share). The file is written and read back to check it, but two programs saving in the same instant could lose a change. Said once a folder. | Keep the case on a local disk, or do not save from two programs at once. |
| `W-DRAW-01` | OpenGL could not open the window. The same command was started again drawn by the CPU (`CAAREA_UI_RENDERER=software`), and this one ends with its exit code. | Nothing; `--ui-renderer software` asks for it from the start. |
| `E-DRAW-02` | The window could not be opened or ended with an error: OpenGL asked for by name and failed, the CPU window failed, a renderer name that is none, `--ui-shot-size` that is no size. | Leave `--ui-renderer` out, or use `software` or `picture`. |
| `W-DRAW-03` | 24 frames in a row came more than 80 ms apart while things moved. Motion was turned off; said once. | The `Motion` box turns it on again; `--ui-motion` keeps it on. |
| `E-LOAD-01` | The timeline would take more memory than is free (about twice its size). It is not read. | Close other programs, open a shorter timeline, or `CAAREA_UI_MEMORY_CHECK=off`. |
