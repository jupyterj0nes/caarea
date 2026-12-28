# Carving

[← README](../README.md)

`--carve` is off by default and changes nothing about the normal run. With it, every disk image or live volume is read a second time from the first byte to the last, and so are the `pagefile.sys`, `swapfile.sys` and `hiberfil.sys` of each NTFS partition (in place, through their data runs). A plain `-f` file that no parser recognises (a pagefile copied out, a memory dump, a dump of unallocated clusters) is scanned the same way. One pass looks for every structure at once:

| Structure | How it proves itself | What you get |
| :--- | :--- | :--- |
| Registry hives (`regf`) | primary hive, sane sizes, hive-bin chain followed offset by offset, root key verified; copies identical to a hive already extracted are skipped | a hive file in the staging folder, parsed by the normal registry pipeline, freed cells included |
| EVTX chunks (`ElfChnk`) | each 64 KB chunk is accepted by its checksums | one synthetic EVTX per source, checked in a child process and parsed by the normal EVTX pipeline |
| Orphan event records (`**\0\0`) | size and trailing size agree, BinXML preamble, time between 2000 and 2040 | the record's time and id, as a trace of a cleared log |
| `$MFT` records (`FILE`) | header geometry and update-sequence fixups | created and modified rows for binaries, scripts and forensic files |
| `$I30` index blocks (`INDX`) | fixups, then the entries left in the slack after a deletion | the deleted child's name and times |
| USN journal records | coherent length, version 2 or 3, plausible time, printable name | the same rows as the live journal: Prefetch runs, drops, renames, deletions, log truncation |
| Prefetch (`MAM`, `SCCA`) | the file decompresses and parses | one row per run |
| systemd journal files (`LPKSHHRH`) | header, then at least one object that follows it (a type journald writes, reserved bytes at zero, a length that fits) | the header and the objects that follow it one after the other, read by the journal parser (Linux images and blobs). The length the header gives is not used as a measure: journald asks for the file megabytes ahead of what it has written, and a file in several runs has another file's clusters after its first one. The scan goes on right after the last object, so what lies inside the length the header speaks of is still carved |
| `pacct` records | version 3, printable command, start time between 2000 and 2040, small ids, zeroes in the three unused counters described in [acct(5)](https://man7.org/linux/man-pages/man5/acct.5.html) | one row per process, same columns as the live parser |
| utmp records | session type, printable user and line, plausible time with valid microseconds, zeroed reserved tail, at most one of line, user and host with stray bytes after a NUL | logins, logouts, boots |
| auditd lines | `type=... msg=audit(<10-digit epoch>...)` at the start of a text run | assembled like `audit.log`: `execve` with argv and cwd, `USER_CMD` |
| shell history with stamps | `#<epoch>` line followed by a command | the command at that time |
| Windows Error Reporting reports (`Report.wer`) | UTF-16 text that starts `Version=1`, `EventType=`, holds an `EventTime` between 2000 and 2040 and names a program; taken whole, up to 1 MB | the report, read by the WER parser: the program that crashed or hung, when, with its signature |
| Defender support log lines (`MPLog-*.log`, `MPDetection-*.log`) | an ISO time at the start of a line, UTF-16 or UTF-8, and the Defender parser makes a row of the line alone | the process the engine scanned for, with its PID; detections |
| Defender behaviour-monitoring blocks (`BEGIN BM telemetry` to `END BM telemetry` in `MPLog-*.log`) | UTF-16; the block holds an `ImagePath`, a `ProcessID` and a `ProcessCreationTime` between 2000 and 2040, and the Defender parser makes its row of the block alone | the process the block names, with its PID, at the time it was created |
| Program Compatibility Assistant lines (`PcaAppLaunchDic.txt`, `PcaGeneralDb*.txt`) | `<path>\|<yyyy-MM-dd HH:mm:ss.fff>` ending the line, or that time starting it followed by `\|<type>\|<path>`; UTF-16 or ANSI; the path is a path | the last launch of a program; one monitored launch with its exit code |
| The same Windows text in the clusters of a file NTFS keeps compressed (the `WER` folder of `ProgramData` on a server) | a sector starts with the header of a compressed LZNT1 chunk and the first literal bytes of UTF-16 text; each chunk read gives exactly 4096 bytes; the text that comes out passes the tests of its own row above | the same reports, Defender lines and blocks, and PCA lines, marked `from compressed clusters` |

Inside a folder given with `-d`, the files that hold memory are carved too: `pagefile.sys`, `swapfile.sys`, `hiberfil.sys` and the dumps named `.dmp`, `.mem`, `.vmem`, `.lime`. Prefetch is found compressed (`MAM`) and plain in every version, 17 to 31. When the file-system pass could not read a volume, its allocated `$MFT` records are carved as well.

An NTFS entry recovered without its parent can appear as `[CARVED]\name.exe`. The USN reader displays `C:\[UNKNOWN]\name.exe` and reports `folder unknown` when it cannot resolve the parent. Filename checks still run on these rows. The hunt rules require an observed directory before they can report a misplaced system executable.

## What is not carved, and why

A carved row must carry its own time and prove itself with no file system around it. These have a parser and are not carved:

| Artifact | Why not |
| :--- | :--- |
| Shortcuts (`.lnk`), Jump Lists, PSReadLine history, RecentFileCache | the row's time is the file's modification time, which is in the `$MFT` record and not in the content: a carved copy has no time of its own (the freed `$MFT` record itself is carved, and names the file) |
| syslog, `secure`, `auth.log`, cron logs | lines carry no year |
| dpkg, apt, yum logs, cloud-init | local time with no zone in the line |
| SRUM, Windows Timeline | databases of pages (ESE, SQLite): a page alone does not say which table or record it belongs to |
| A Defender behaviour-monitoring block with no `ProcessCreationTime`, or one that lost its first line | the block has no time in front of it: the only time of its own is the creation time of the process it names. In a live log such a block takes the time of the line before it; a carved block has no line before it |
| Compressed text whose clusters are not one after the other on the disk | LZNT1 has no checksum and a unit does not say where its next cluster is: the chunks are read while they follow each other and each gives its 4096 bytes, and the text ends at the last whole line before the gap |
| container configurations (`config.v2.json`, containerd `config.json`, podman `containers.json`) | JSON with its times inside: these could be carved and are not yet. The containers' own output (`<id>-json.log`) has no parser: it is what a program printed, not what ran |

Linux structures are looked for in images with ext4 or LVM partitions and in blobs; Windows structures everywhere. The journal of a running system also receives kernel audit records when no `auditd` is installed; those are assembled into `execve` rows like an `audit.log`.

The module filter also applies to individual records recovered from raw bytes. With `-f`, `--hostname` supplies the computer name for recovered records that lack one. CAAREA stages same-named captures separately. Among otherwise identical carved rows of the same origin, the lowest numeric byte offset wins.

Rows from carving carry the `carved` origin with the byte offset, and the container when it is not the disk itself: `evtx:4688:carved [@0x1c3f80000]`, `prefetch:carved [pagefile @0x4f000]`. A carved row identical to a live one is dropped by the usual deduplication. Carving only recovers structures that carry their own time; it never guesses a timestamp.

Text is carved a line at a time (a report and a behaviour-monitoring block, whole): each line is found from a short fixed part, bounded in length, checked against its shape and then given to the parser of the live file, and only what that parser makes a row of is kept. The lines of one kind are written, each once, to one file under the carve folder in the place the normal pipeline reads (`wer_carved/ProgramData/Microsoft/Windows/WER/ReportArchive/carved_<offset>/Report.wer`, `mplog_carved/.../Support/MPLog-carved.log`, `pca_carved/Windows/appcompat/pca/`), so the rows are that parser's own; they carry the offset of the first line of the file. A line cut by the end of a read is seen whole in the next one. Each carved folder is told the host of the disk, so its rows carry the same computer as the live ones and fold into them. Three limits: a report cut short by an overwrite gives the row its remaining start allows (the program may be named by its signature, not its path); a carved report has no user, since the user of a live one comes from the profile folder it sits in; and one source gives 50,000 reports at most.

A behaviour-monitoring block is written to the same `MPLog-carved.log` and counts as one line. When the text stops before `END BM telemetry` (the next cluster belongs to another file), the whole lines that are left are kept if the image, the PID and the creation time are all among them, and dropped if not; the row of such a block describes less than the whole one (the lines it lost). When the whole block is in the run too, read from the log or carved elsewhere, the cut one is its copy and is left out: same process, same creation time, and every part of what it says among the parts of the other. Blocks are looked for in UTF-16 only, the encoding of every log seen with them.

NTFS keeps some folders compressed, and then the clusters of a file hold LZNT1, not text: a deleted `Report.wer` of a server is invisible to a search for its words. A compressed file is cut in units of sixteen clusters; each unit is compressed whole, zeros after the end of the file included, and written as a run of chunks from the start of a cluster, each chunk standing for 4096 bytes. The scan looks at the first bytes of every sector for the header of a compressed chunk followed by what LZNT1 writes first for UTF-16 text (a report starts `8B B6 00 FF FE 56 00 65 00`: header, a flag byte, the byte-order mark, `Ve`), which costs a compare for each 512 bytes. Where it matches, the chunks are inflated one after the other while each gives exactly its 4096 bytes, and the text is read by the same carvers as plain text: reports, Defender lines and blocks, PCA lines. What they keep goes to folders of its own (`wer_lznt1_carved`, `mplog_lznt1_carved`, `pca_lznt1_carved`), and the rows say so and carry the offset of the compressed clusters, not of a line: `wer:carved [@0x1d3c000 1 report(s) from compressed clusters]`. A report found both ways is written once, and a carved report folds into the live one like any other. The limits:

- A unit that saved no cluster is stored as it is: its text is found by the plain search, not by this one.
- A unit is read while its chunks hold. When a cluster of it was given to another file, the text ends at the last whole line of the chunks before it; a report cut this way gives the row its start allows, as a plain one does.
- Only a report is followed past its first unit (64 KB of text), to one of two places: the cluster right after the unit (a volume written by ntfs-3g, or put in order since) or sixteen clusters after the start of the unit, where Windows writes the next one (it keeps for each unit the room of its sixteen clusters and gives back what compression saved; seen with `fsutil file queryextents` on a Windows Server 2022 volume). When the next unit is in neither place, or was stored as it is, the report ends with the units read so far. The next unit must read as report lines (`Key=value`) to be taken.
- The units of a log are read one by one, each found by its own start: the line that crosses from one unit to the next is lost, since the unit that follows on the disk can be another file's. A unit whose first characters are not plain ASCII is not found.
- Units are taken to be sixteen clusters of 4 KB, the size of a volume formatted by default. On a volume with smaller clusters a unit is shorter: it is still read, but a report is not followed past it.
- Text that is not UTF-16 is not looked for in compressed clusters.

EVTX chunks are never parsed in the main process: each is accepted by its CRC32 and validated in a child process with bisection, so a malformed chunk cannot take the run down. On a 50 GB live workstation volume with 4 GB of RAM a carve pass takes about fifteen minutes; on that host 37,223 of the 69,795 rows existed only carved (an older, cleared Security log, index slack, journal records). `hiberfil.sys` is scanned raw: its Xpress-compressed pages are not decoded yet.

The scanner, the guarded sources and the structural validators are the [blockcarve](https://github.com/jupyterj0nes/blockcarve) crate, shared with masstin, faramir and allymacb, so the four tools read raw bytes the same way and accept a structure for the same reasons.
