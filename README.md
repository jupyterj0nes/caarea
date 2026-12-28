<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="resources/readme/caarea-dark.png">
    <img src="resources/caarea_logo.png" width="430" alt="CAAREA">
  </picture>
</p>

<h1 align="center">Process hunting for Windows and Linux</h1>

<p align="center">
  Trace a command line back to its parent process, user account and source artifact.<br>
  CAAREA reads disk images, triage packages and loose logs into a single UTC timeline.
</p>

<p align="center">
  <a href="https://github.com/jupyterj0nes/caarea/releases"><img alt="Latest release" src="https://img.shields.io/github/v/release/jupyterj0nes/caarea?label=release&amp;color=147d73"></a>
  <a href="#quick-start"><img alt="Runs on Windows, Linux and macOS" src="https://img.shields.io/badge/runs_on-Windows%20%7C%20Linux%20%7C%20macOS-334866"></a>
  <a href="#quick-start"><img alt="Stable Rust" src="https://img.shields.io/badge/Rust-stable-b65b32?logo=rust"></a>
  <a href="docs/window.md"><img alt="CLI and GUI" src="https://img.shields.io/badge/interface-CLI%20%2B%20GUI-147d73"></a>
</p>

<p align="center">
  <a href="#quick-start"><strong>Quick start</strong></a> ·
  <a href="#what-it-reads">Sources</a> ·
  <a href="#how-hunting-works">Hunting</a> ·
  <a href="#documentation">Docs</a>
</p>

![CAAREA ingests a case folder, recovers deleted records, runs a hunt and traces a shadow copy deletion attempt back to PowerShell.](resources/readme/caarea-hero.gif)

<p align="center">
  <strong>Two disk images and five Sysmon logs</strong> · 14,732 events · 75 record types · 6,688 recovered by carving<br>
  <a href="resources/readme/caarea-walkthrough.mp4?raw=true">Development preview (MP4, 1:58)</a> · <a href="#three-alerts-one-powershell-process">Inspect the process tree</a>
</p>

> **Development preview** · The video shows an upcoming GUI. The new rule editor, Linux process presets, statistical hunts and GIF/MP4 export are still in development. The public source includes the timeline, process viewer and rule-based hunting.

## Quick start

Clone [evidencefs](https://github.com/jupyterj0nes/evidencefs) next to `caarea`. Build the GUI and CLI from the CAAREA repository root with stable Rust. Older [releases](https://github.com/jupyterj0nes/caarea/releases) may include only the CLI.

```bash
cargo build --release --locked
```

To open the GUI, double-click `target\release\caarea.exe` on Windows or run `./target/release/caarea --ui` on Linux or macOS. Drop a case folder into the window, review the detected sources and choose where to save the timeline.

For batch processing, put `caarea` on your `PATH`. Use `-d` for a folder and `-f` for a single file or image. Parsing and hunting share a thread pool. Use `--threads N` to cap parallelism.

```bash
# Parse a mixed case, retain parent links and run the built-in rules.
caarea -d ./evidence -o timeline.csv --process-tree --hunt

# Check which data was saved, then open the timeline.
caarea --state timeline.csv
caarea --ui --ui-timeline timeline.csv
```

Keep **`timeline.csv`** and **`timeline.caarea`** together. The [19-column CSV](docs/csv-format.md) holds the events, scores, reasons, verdicts and notes. The [companion file](docs/cli.md#what-is-kept-of-a-timeline-one-file) preserves the resolved parent links and detailed findings. The CSV alone cannot distinguish every instance of a process with the same name.

<details>
<summary><strong>More CLI examples</strong> · Disk images, carving, mixed hosts and server builds</summary>

```bash
# Read an image directly. Carving adds a second pass over the raw bytes.
caarea -f workstation.E01 -o workstation.csv --carve --process-tree

# Combine collections and save a separate findings table.
caarea -d ./windows -d ./linux -o case.csv --hunt --hunt-output findings.csv

# Limit resource use on a busy workstation.
caarea -d ./triage -o triage.csv --threads 4 --priority low

# Build just the CLI for a headless system.
cargo build --release --locked --no-default-features
```

See a [terminal run](resources/demo-hunt.gif) and [example findings](resources/hunt-rows.svg). The [command reference](docs/cli.md) covers live volumes, staging, time filters and exit codes. Run `caarea --help` to check your build.

</details>

## Three alerts, one PowerShell process

The demo combines lab images with five Sysmon logs from [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES). For the Sysmon host, the hunt cutoff was **14:46 UTC on 19 July 2019**. Three separate instances of `cmd.exe` launched recovery utilities in a span of 11.3 seconds.

| UTC | Parent PID | Child process and requested action |
|---|---:|---|
| 14:47:40.706 | 6896 | `vssadmin.exe` · Delete shadow copies |
| 14:47:45.624 | 4500 | `wbadmin.exe` · Delete the backup catalog |
| 14:47:52.010 | 6216 | `bcdedit.exe` · Disable recovery |

All three shells trace back to **`powershell.exe`, PID 3912**, which started at **14:43:03 UTC**. The analyst kept the earlier logs and set the cutoff in the preview’s **Hunting → Set up hunt** dialog. That preserved the PowerShell creation event in the tree. Sysmon Event ID 1 records the attempted actions. Check the system state to establish whether they succeeded.

![Three branches of the same PowerShell process lead to the three recovery alerts. The clock follows the original UTC timestamps.](resources/readme/caarea-tree.gif)

In the preview, open **Processes → Export GIF / MP4** to [prepare a client presentation](docs/window.md#export-a-process-tree-for-a-client). Choose the clock, speed, captions and logo. The preview starts with executable names hidden. Both formats use [FFmpeg](https://ffmpeg.org/download.html) locally. MP4 requires `libx264`.

## What it reads

CAAREA reads **60+ sources** across Windows and Linux. You can mix these inputs in one case without mounting the images.

| Input | Examples |
|---|---|
| Disk images and volumes | E01, Ex01, raw/dd, VMDK, VHD, VHDX, QCOW2, NTFS, Volume Shadow Copies, ext2/3/4, XFS and LVM2 |
| Triage packages | KAPE, Velociraptor, UAC, Cortex XDR and CyLR collections, ZIP and tar archives |
| Windows event logs | Security 4688/4689, Sysmon, PowerShell, Task Scheduler, WMI, AppLocker, Defender and BITS |
| Windows artifacts | Prefetch, Amcache, SRUM, Jump Lists, UserAssist, BAM/DAM, PSReadLine, WER, `$MFT` and `$UsnJrnl` |
| Linux artifacts | `auditd`, `pacct`, systemd journal, syslog, cron, shell histories, package managers, login records and container metadata |

Each row records the source file and how CAAREA recovered it. Sysmon Event ID 1 identifies a process start. An Amcache entry alone can establish that a file was present. Check the [artifact reference](docs/artifacts.md) before attributing an execution to a user.

CAAREA reads freed registry cells and unused `$MFT` records by default. Enable [carving](docs/carving.md) to scan for orphaned EVTX records, registry hives, NTFS index blocks, USN records, Prefetch files and Linux journal data. Check the byte offset and original source when reviewing a recovered record.

## How hunting works

| Mode | What CAAREA checks |
|---|---|
| [Built-in rules](docs/hunting.md) | `--hunt` flags unexpected ancestry, suspicious paths, look-alike names and command lines. Review `hunt`, `hunt_score` and `hunt_why` in the CSV. |
| [Custom rules](docs/window.md#process-rules) | Match paths, accounts, arguments and ancestry. The preview adds Windows and Linux presets for allowed parents, allowed children and forbidden pairs. |
| [Statistical hunting](docs/window.md#statistical-hunting) | In the preview, **Hunting → Statistics** compares each executable or parent-child pair’s share of process starts before and after the cutoff, per host and source. |

The built-in score measures rarity on reference hosts. The statistics tab uses a one-sided Fisher exact test with Benjamini–Hochberg correction across comparable patterns. Interactive hunts leave the CSV scores unchanged.

![The statistics view compares 0 of 31 starts before the cutoff with 254 of 586 in the case. Both PING.EXE and its parent-child pair show a significant increase.](resources/readme/caarea-statistics.png)

**Why two findings?** In this exercise, `PING.EXE` rose from 0% to 43.3% of process starts. All 254 launches came from `cmd.exe`. The two findings describe the same events. Review the commands before assigning a verdict.

<details>
<summary><strong>Evidence limits and validation</strong></summary>

- The [process tree](docs/hunting.md#the-process-tree-behind-it) uses Sysmon GUIDs, creator PIDs, recorded exits and boot boundaries where available. Missing process starts can leave gaps. Security 4688 may omit the command line.
- Supply decrypted BitLocker volumes. Btrfs and compressed Windows hibernation pages are unsupported.
- [Classic syslog](docs/time-zones.md) can omit the year. A short baseline, repeated launches or changes in logging can distort frequency comparisons.
- Run `cargo test --release --locked` for parser, image, process tree and UI tests. The [EVTX validation script](scripts/validate_evtx_corpus.ps1) compares supported event counts against `Get-WinEvent`. The [determinism test](tests/determinism.rs) compares single-threaded and multithreaded output.

</details>

## Documentation

| Task | Reference |
|---|---|
| Identify supported event IDs and artifacts | [Sources](docs/sources.md) · [Artifact guides](docs/artifacts.md) · [Carving](docs/carving.md) |
| Work a case in the GUI | [Timeline](docs/window.md#the-timeline) · [Startup guides](docs/window.md#startup-guide-for-windows-and-linux) · [Process tree export](docs/window.md#export-a-process-tree-for-a-client) |
| Interpret a finding | [Rule catalog and scoring](docs/hunting.md) · [Statistical tests](docs/window.md#statistical-hunting) |
| Automate processing | [CLI](docs/cli.md) · [CSV schema](docs/csv-format.md) · [Time zones](docs/time-zones.md) · [agentc00pr](docs/window.md#agentc00pr) |
| Follow development | [Changelog](CHANGELOG.md) · [Roadmap](ROADMAP.md) · [Issues](https://github.com/jupyterj0nes/caarea/issues) |
| Read the field guide | [English](https://weinvestigateanything.com/en/tools/caarea-execution/) · [Español](https://weinvestigateanything.com/es/tools/caarea-execution/) |

## About

CAAREA grew out of `process_hunter`, a Python CLI for investigating process trees. CAAREA stands for *Chronological Artifacts & Activity Reconstruction Engine for Analysis*. The logo depicts the carea leonés, a herding dog from León, Spain.

CAAREA covers execution. [masstin](https://github.com/jupyterj0nes/masstin) tracks lateral movement, [faramir](https://github.com/jupyterj0nes/faramir) examines persistence and [allymacb](https://github.com/jupyterj0nes/allymacb) builds file system timelines. All four share the [same five analysis columns](docs/csv-format.md#the-analysis-tail). CAAREA uses [blockcarve](https://github.com/jupyterj0nes/blockcarve) and [vshadow-rs](https://github.com/jupyterj0nes/vshadow-rs) for recovery.

**Toño Díaz** · [@jupyterj0nes](https://github.com/jupyterj0nes) · [LinkedIn](https://www.linkedin.com/in/antoniodiazcastano/) · [weinvestigateanything.com](https://weinvestigateanything.com)
