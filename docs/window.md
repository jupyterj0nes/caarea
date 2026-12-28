# The window

> **Version note** · This guide includes the development preview shown in the [walkthrough](../README.md). The public source supports timeline review, process trees and custom rules. The updated source chart, rule editor, startup guides, statistical hunts and process tree exports are in development.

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

- **Reading the evidence.** The top row separates Windows event logs, registry, file artifacts and NTFS. The second row separates Linux logs, user activity, jobs and services, and package history. Counts accumulate across targets. Only groups that contributed rows to the current target send pulses. Older progress logs with a single Linux count show **Linux total**.
- **Carving.** The grid tracks scan progress. Green marks validated registry hives, lavender marks Prefetch, gold marks orphan EVTX records and pink marks freed MFT entries. Marks use real byte offsets and reset on each volume. When marks share a cell, freed MFT takes priority over orphan records, then Prefetch, then registry. For each type, progress reports at most one representative location per 1/1024 of the volume. The rows retain individual offsets. A recovered signature alone cannot establish deletion or execution.
- **On the scent.** The hunt: the hound over its trails, a scent running every one of them, and what stands out bursting as the front of light passes. The hunt itself takes a moment; its picture is held a few seconds.
- **What the hunt found.** Significant and candidate rows and the rules that fired. Then the timeline opens.

![Carving](../resources/window_carve.png)

A run over a case that already has a timeline (more evidence added, other options) shows as a band at the bottom while the rows stay readable. Verdicts and notes are carried onto the new rows by what the row is (time, host, artifact, process, command line, source); the status line says how many were kept and how many no longer have a row.

`--ui-demo read|carve|hunt|found` shows each picture with no run going on.

## The case: `<name>.caarea`

A JSON file next to the timeline it names (`<name>.csv`): the one file caarea keeps for that timeline (for a timeline inside a case of agentc00pr there is no such file next to it: the case is kept in the `case.agentc00pr` of that case, under the timeline's path; see "What is kept of a timeline" in [cli.md](cli.md)). It holds the process table and the findings of the last run, packed (inside a case of agentc00pr those two are in the `cache/caarea/` folder of the case instead), and the evidence by path, the options, what the last run gave, and how the window was left (view, host, filters). It holds no rows; the timeline is the CSV. It is written under a lock on the file itself, to a temporary file that then replaces the original, by a thread of its own, so the window does not wait on the disk and two windows on one case lose nothing; keys caarea does not know are kept as they are. Opening a timeline that has a case next to it opens the case. A timeline inside a case of agentc00pr opened on its own, with no case of caarea's (the way agentc00pr opens one), still opens as the window was left on it: view, host and filters are kept under that timeline in the `case.agentc00pr` of the case, written only once the analyst changes something. A view or filter given on the command line wins over what was kept. Outside a case of agentc00pr a timeline opened on its own makes no file next to it. `Evidence...` goes back to the evidence and options at any time: add more, carve this time, read again.

## The timeline

![The timeline, a row the hunt flagged selected](../resources/window_timeline.png)

Choose **Table only** to give the event rows more space. Compare **Process** with **Started by** on each row. **Show sources** brings back the source chart. Both views keep the same filters and time range.

**Hosts.** One card per computer, with what the hunt flagged on it and a small line of when it was busy over the time of the whole timeline. A click keeps the rows of that host.

**The story.** Over the tracks, the rows the hunt flagged as chapters: flagged rows of one host less than ten minutes apart are one chapter, a burst of activity to read whole. Each card has its number, what ran the most in it, when it began and how long it went on, how many rows it gathers and the rule that spoke the most; between two cards, the time that went by. A click keeps the span of time of the chapter and opens its first row; `C` goes to the next one, `The whole story` back to the whole timeline. The chapters are of the host chosen (or of every host), not of what else narrows the rows, and each is a band under its number in the tracks. A click on the title folds the strip.

**Sources only** gives the chart its own view. Use **Unfold all** and scroll to inspect individual source rows. **Back to timeline** restores the table with the same scope and open groups. **Table only** maximizes room for event columns.

**Tracks.** What ran over time, by source. Closed, one line a group: process starts, commands and scripts, traces of a run (Prefetch, Amcache, ShimCache, BAM, UserAssist, SRUM, crash reports), services, tasks and autoruns, security products, installs, files on disk, sessions and the rest. Each group has its colour, the one every row of the table that came from it carries beside its artifact; a group nothing came from is named in one line under the others, not drawn empty. `Unfold all N sources` opens them: under each group, one line for every artifact it gathers among the rows shown (`evtx:4688`, `registry:bam`, `linux:audit:execve`...), the busiest first, each with its number of rows; `Fold into N groups` closes them. A click on the name of a group opens or closes that group alone, and a click on the name of a source keeps its rows. A dot is the rows of a moment (the more rows, the taller the column of dots, or the larger the dot); the pointer over a line says the moment and how many rows of that line are there, and a click goes to the first of them. The moments named under the tracks are whole ones (hours, minutes, days), with the day said where it turns. A diamond is a row the hunt flagged, on the line of its source: the pointer over it says the process, its score, the time, the command line and why it was flagged, and a click opens that row. A drag keeps that span of time. The selected row is a thin line across the tracks.

**Dates.** Under the tracks, `FROM` and `TO` take a date or a date and time (UTC); `Keep this span` keeps the rows between them, an empty box being the start or the end. `Reset the view` goes back to the whole timeline. With a row selected, `±10 min`, `±1 h` and `±1 day` keep that much around it.

**Built-in detections.** Open `Engine` in the header to see how many events the engine flagged, filter the timeline by its findings or inspect the highest-scoring row. With the original case available, `Run the hunt...` reads the evidence again. Choose a start and end time to limit reporting, or leave both empty. Earlier events still contribute to the process tree and all rows remain in the timeline. If you have only a CSV, use [Hunting](#hunting) to test your own rules.

**Reading long commands.** Time stays pinned to the left when the table is wider than the view. Scroll sideways with a trackpad, Shift + wheel or the bottom scrollbar. **Cmd →** jumps to command lines and **← Back** returns to the first columns. **Fit** fits the columns to the view. Choose **Wide** to restore the wider layout. Process commands have a coloured background. The process viewer, the command and the severity badge identify the strongest matching rule from the last completed hunt. Hover over a truncated command or click its row to inspect the details.

**Rows.** `Find in the rows` looks in every column; `Only flagged` keeps what the hunt marked; `N` goes to the next flagged row and `Shift+N` to the one before; the arrows, or `J` and `K`, go to the row below and above the one selected. The side panel shows, under a command line that carries `-EncodedCommand`, the script decoded. Filtering uses every core, and only the rows in sight are drawn, so a timeline of millions of rows scrolls like one of a thousand.

**A right click on a cell** opens a box with the text of that cell, to edit, and two buttons: `Contains` keeps the rows whose column holds that text, `Does not contain` leaves them out. Case does not matter; an empty text asks for the rows where the column is empty (or, with `Does not contain`, not empty). A click on the name of a column opens the same box, empty. Each filter is a chip above the rows (`process contains "powershell"`, `command without "-noprofile"`); a click lets it go. Filters add up: a row must pass them all. The same menu copies the cell, the command or the whole row as it is in the CSV, keeps one host or one process, takes an hour around the row, follows the row into the processes view, marks a verdict, and sends the row to agentc00pr.

**Processes** (key `2`). The processes of one host as a trail to walk: the process in focus between the line that led to it and what it started, a click to move, and under the tree the same processes over time from start to exit. At the foot of the tree, the process in focus is said as a sentence: who started it and when, as which account and in which logon session, how long it lived, what it started and what the hunt said of it. `WHERE TO START` lists what the hunt flagged, the highest score first. Beside the process in focus stand its brothers, the processes the same creator started: the flagged first, then in the order they started, the focus at its place among them and the ones around it drawn, so a click on the next one moves along the row. `+ N more` stands for the ones not drawn; a click on it draws them (up to sixty), until the focus moves.

**The creator of a process.** The panel of a process has `Go to its creator`, which stands on the process that started it (in the timeline, it goes to that row). A creator can have no row of its own: a shell that was running before the logs begin, a service host whose start was not logged. It is then known only by what the rows of its children say of it, its image and its PID, and it is drawn all the same, fainter, at the head of the line with `no row of its own`, the other processes it started beside the one in focus. Two creators of one name and different PIDs are two boxes. A timeline with no process table (`--process-tree` was not asked) gives no PID, and each such process then has a creator box of its own.

![The processes of a host](../resources/window_processes.png)

**Logon sessions.** Beside the tree, `Sessions` lists the accounts of the host, each with its logon sessions: the id the log gives (the logon ID of Security 4688 and Sysmon 1, the `ses` of auditd), when it began and ended, how many processes it started and how many of them the hunt flagged. A click on a session opens it: everything it ran, in the order it ran, to walk with a click; in the tree its processes carry a dot and the others fade, and the lines of time under the tree are those of the session. A click on an account does the same with all its sessions together. `Its rows in the timeline` goes to the timeline with those rows alone. The panel of a row names its session, with `Everything this session ran`. A boot hands the ids out again, so the same id after a boot is another session. `0x3e7`, `0x3e4` and `0x3e5` are the system's own (SYSTEM, network service, local service) and say so. A timeline whose process table was written before sessions were kept has none: reading the evidence again gives them.

### Export a process tree for a client

Select a process start in **Timeline** and open **Processes**. In the all-host view, the tree follows the selected event even if another host appears first in the list. Select the process at the centre of your explanation and click **Export GIF / MP4**.

![An anonymized process tree in the client presentation preview](../resources/window_presentation.png)

The studio opens paused. Choose **Play**, **Replay** or drag the playhead to check the timing. In **Steps**, use **Emphasize in amber** to draw attention to a process or **Alert** to add a pink alert label. This label is an editorial choice and leaves the event verdict untouched. With a single branch, the optional offsets and evidence clock also show the time of each start under its node.

#### Design and privacy

- **Design** changes the title, subtitle, footer, accent colour and optional two-second opening card. Toggle the CAAREA mark, glowing traces and path emphasis independently.
- **Add logo** accepts a local PNG, JPEG, BMP or GIF up to 12 MiB and 4096 × 4096 pixels. A transparent PNG works well on the dark background. GIF logos use their first frame. Choose the header, footer or a subdued central watermark. Adjust size and opacity in the preview.
- **Keep style** stores the logo and visual settings in this window. **Apply style** reuses them on another tree. **Clear style** forgets this template. Text, process labels, UTC time and step overrides stay with the current presentation. Closing the studio discards these edits.
- The studio starts with generic process labels and elapsed time. Only enable **Show executable names** and **UTC date & time** after reviewing the data. The renderer excludes hostnames, accounts, paths, command lines and PIDs. Check any text and graphics you add yourself.

#### Evidence time and playback

The tree contains up to three ancestors, the selection and three generations of descendants. It retains up to four children per process, eight leaf positions and fifteen nodes. The footer counts immediate links left out at the boundary. All shown processes remain visible at the end.

**Timing** offers three ways to animate the tree.

| Mode | Behaviour |
| --- | --- |
| Fit | Targets a duration in tenths of a second while spreading out bursts. A minimum reading interval, custom holds and step overrides can extend the target. An opening card adds two seconds. |
| Fixed speed | Advances the clock by the selected number of evidence seconds per video second between events. Very close events can share a frame. |
| Per step | Gives each transition the same screen time. |

When the process table provides consistent start times, nodes appear chronologically. Simultaneous events retain parent-before-child order. The clock moves linearly from one start to the next. The speed badge divides the evidence gap by that transition’s playback duration. For example, 10 seconds of evidence in 2 seconds of video reads **5×**. **HOLD** marks still intervals and equal timestamps. **END** marks the final review. Node offsets refer to the first process shown. Inferred links or missing or contradictory timestamps switch to a sequence without a clock, offsets or time multiplier.

**Steps** lets you select an arrival, write a caption, emphasize that node, change the incoming transition time or pause after it. An empty caption uses the process labels. The speed indicator reflects each override.

#### Output

**Output** controls frame size and quality. Both exports are silent. GIF loops with a shared colour palette. MP4 uses H.264.

| Format | Full size | Compact | High | Balanced |
| --- | --- | --- | --- | --- |
| MP4 | 1920 × 1080 | 1280 × 720 | 30 fps | 24 fps |
| GIF | 1280 × 720 | 960 × 540 | 25 fps | 20 fps |

Exports run locally in the background with FFmpeg. Use a new filename and keep CAAREA open until the progress indicator finishes. The limit is 180 seconds. To shorten a long sequence choose **Fit** or increase the speed. On macOS, CAAREA also checks the standard Homebrew locations for FFmpeg.

## Hunting

Open **Hunting** with `3`. Pick a host or **Every host**. You can build and run rules directly on a timeline, even without the original disk or logs.

### Process rules

Open **Process rules** and select **Windows** or **Linux · systemd**. Each platform has three editable presets. The parent is always on the left and the child on the right. Change either field or choose another example from the menu. Switching platforms or questions preserves each draft while the window stays open. Creating a rule adds a source condition for the selected platform.

| Choice | What triggers a finding |
|---|---|
| **Allowed parents** | A selected child was started by a parent outside the list. |
| **Allowed children** | A selected parent started a child outside the list. |
| **Forbidden pair** | A selected parent directly started one of the listed children. |

![Setting up a forbidden pair for the IIS worker on simulated data](../resources/window_process_rules.png)

Try **Forbidden pair** on Windows to review shells launched by the IIS worker. Switch to Linux to review direct shell launches by nginx or Apache. Both examples are editable policies. Hosting hooks and local launchers may justify exceptions. You can also type executable names separated by commas. Check the sentence below the fields. **Create rule & preview** adds a separate rule and shows its matches. Set the severity and choose **Run hunt** to check all enabled rules. Use **Open in timeline** to inspect just the selected rule’s results.

Family rules require a process start with a named parent. The check skips identical names and unresolved parent IDs. A bare PID cannot identify an executable. Review the event details and related logs before attributing a launch to a particular web request.

### Startup guide for Windows and Linux

![Windows process guide checking explorer.exe as the parent of svchost.exe on simulated data](../resources/window_hunt.png)

Open **Startup guide** or **Explore startup paths**. Select **Windows** for common startup and sign-in paths. Select **Linux · systemd** for an example system manager, services and login paths. For the actual chain recorded on a machine, open **Processes** and select that host.

1. Follow `System → smss.exe → smss.exe (session 0) → wininit.exe → services.exe → svchost.exe`. Select a node to highlight its path and read its role. Search for processes outside the diagram by name.
2. Select **Defaults** for the supplied reference or **My table** for the current platform’s family rule. **Hunt this table** enables or disables the saved policy. Browsing the map leaves the policy unchanged. The supplied entry for `svchost.exe` allows `services.exe` and `msmpeng.exe`. Use **Check a parent** to try `explorer.exe`. The answer applies to the selected table. An unknown pair needs independent review.
3. Choose **Flag other parents** to copy just the selected child's expected parents into an independent rule. Change either field, set severity and inspect the preview. **+ Track this pair** instead creates an exact creator and process comparison.
4. To change the local reference, choose **My table → Edit parents**, enter comma-separated names and choose **Save to my table**. Use **Edit full rule** for grouped or repeated entries and other kinds of restrictions. A separate rule you created earlier keeps its own list.

#### Windows sessions

The [Microsoft Press startup walkthrough](https://www.microsoftpressstore.com/articles/article.aspx?p=2201310) describes the initial Session Manager, boot-time checks such as [Autochk](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/autochk), and a temporary Session Manager for each session. The repeated names represent separate processes. A short-lived parent may be gone by acquisition time.

- Session 0 starts its own CSRSS and Wininit. Wininit starts the Service Control Manager and LSASS. A service host can contain one or more services depending on [service grouping](https://learn.microsoft.com/en-us/windows/application-management/svchost-service-refactoring). The print spooler is an example of a service that might be disabled.
- Interactive sessions have their own CSRSS and Winlogon. LogonUI handles the credential interface when needed. Userinit starts the configured shell, commonly Explorer. Check the [Winlogon configuration](https://learn.microsoft.com/en-us/troubleshoot/windows-server/user-profiles-and-logon/cannot-log-on-windows) on the host.

Use [Security 4688](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4688) and [Sysmon event 1](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) to check a recorded chain. Verify the event version, creator, path, session, timing and available process identifiers. Account for PID reuse. The diagram is an example and selecting a node leaves detection policy unchanged.

#### Linux with systemd

The [kernel documentation on initramfs](https://docs.kernel.org/filesystems/ramfs-rootfs-initramfs.html) explains how early userspace can hand control to the real root filesystem. The map starts with the system manager as PID 1. The [systemd boot sequence](https://www.freedesktop.org/software/systemd/man/latest/bootup.html) describes unit dependencies and parallel activation. Ordering alone cannot establish which process started another. Verify the unit, its overrides, the parent recorded at execution and any intervening wrappers.

- The system manager can launch journald, udevd, logind and a [per-user manager](https://www.freedesktop.org/software/systemd/man/latest/user@.service.html). A user session may use [dbus-broker-launch](https://manpages.debian.org/bookworm/dbus-broker/dbus-broker-launch.1.en.html) to start its message bus. Both managers can be named `systemd`. Check the PID and user to distinguish them.
- [OpenSSH release notes](https://www.openssh.com/releasenotes.html) document the split into listener and `sshd-session` in 9.8 and the separate `sshd-auth` in 10.0. The map illustrates one path. Packaging, privilege separation, socket activation and the login shell can change the observed chain.
- Check [cron's SHELL setting](https://manpages.debian.org/bookworm/cron/crontab.5), mailers, PAM and job wrappers before restricting direct children. A [web server launching a shell](https://www.elastic.co/docs/reference/security/prebuilt-rules/rules/linux/persistence_webserver_unusual_command_execution) merits inspection of related requests and deployment scripts.

The supplied `LINUX-FAMILY-TREE` is off by default. Review local exceptions in **My table** before enabling it. Check the actual init system first, especially in containers or on hosts using another service manager. Linux family rules use named parents in audit EXECVE or process accounting starts.

### Build a rule

1. Choose **Parent → child** for a pair such as `spoolsv.exe → cmd.exe`. You can also start with **Process name**, **Command line**, **+ New rule** or **+ Use pair**. The suggested pairs come from a sample of up to 4,096 process starts in scope among the first 16,384 rows.
2. Enter a unique rule ID and a title. Set the severity and optionally add an ATT&CK technique. Use **Duplicate** to try a variation.
3. Add `, powershell.exe` to the process value. Commas separate alternatives within one condition. For a regular expression use a single pattern. Matching ignores case.
4. Choose **+ User** and type the account name. All populated conditions must hold on the same row. The editor skips empty conditions and warns about incomplete rules. A rule with no populated conditions matches nothing.
5. Check **Live preview** as you edit. The preview tests just this rule, even if disabled. On timelines above 400,000 rows, enable the rule and use **Run hunt** to check the full timeline.

Each condition compares a process name, path, creator, ancestor, command, user, artifact or host. The ancestor field follows the available process tree. The sentence below the editor describes the rule. Expand **Investigation notes & possible false positives** to record how to interpret it.

### Run and inspect

Choose **Set up hunt** (`F`) to review the hosts, UTC cutoff, optional end, enabled rules and statistical tests. The host selector defaults to the current host selection. For incident review, set **Case start / cutoff** to the start of the case. Leave **Optional end** blank to include all available events from the cutoff. Supply an upper bound only when the investigation requires one.

A blank date range includes every row for a rules-only run. A date without a time includes the whole final day. Both boundaries are inclusive. With date limits, rows without a valid timestamp cannot match. A previous parent outside the period can still explain an in-scope event. Timeline display filters do not constrain the hunt.

Use **All**, **None** or individual switches. The search box filters the list only. **Run hunt** applies the switches and starts analysis. **Cancel** discards the draft. The last dates and test choices stay in memory for this timeline. The noninteractive `--ui-fire` shortcut continues to run the enabled rules without the setup dialog.

#### Statistical hunting

Enable **Process frequency**, **Parent → child frequency** or both, and supply a cutoff. These tests can run with all rules disabled. Open **Statistics** in the results. Use **Compare** to see a pattern’s share of starts before and after the cutoff. Each block represents one eligible start, with matching starts in color. Larger samples use percentage bars. The panel groups the blocks by match. Click the pattern name to open the corresponding events in the timeline.

The **Significant increases** filter opens first if any test passes. **All patterns** includes every pattern present in the case. **Column guide** explains the fields. A rule label means that at least one of the selected events also matched a rule. The comparison initially favors the earliest event with the highest rule severity among the significant results when available.

| Field | Interpretation |
|---|---|
| Process / parent → child | A process name or a direct launch. A process and a pair may describe the same events. |
| Starts before | Matches out of eligible process starts before the UTC cutoff, on the same host and from the same artifact type. |
| Starts in case | The same count from the cutoff onward. Pair comparisons require two names in both periods. |
| Share change | The second fraction minus the first, in percentage points. A rise from 10% to 15% adds 5 points. |
| Significant? | **Yes** means an increase with adjusted q ≤ 0.05. **Untested** indicates missing history for that comparison. |
| Host and detail | **Host** names the computer. Choose **Compare** to update the chart or select the pattern to open the corresponding events. |

A process seen in 0 of 39 earlier starts and 2 of 13 in the case is new to that sample. Its share rose by 15.4 percentage points. With q = 0.8000 it would appear under **All patterns** only.

Hover over a row for the one-sided Fisher exact test and its adjusted q. Benjamini–Hochberg correction covers the comparable patterns across both tests, including names seen only before the cutoff. Counts combine files for the same host and artifact type. Repeated launches can be correlated. Gaps in logging, a short baseline or a previously compromised system can distort the comparison. Review the underlying events before drawing a conclusion.

These results are independent of rule severity. They do not update the CSV score or change a verdict. The interactive tests are separate from the ingestion engine's `--hunt` rules.

The animated surface replays selected rule matches after the hunt finishes. Each peak identifies a real matching event from the review groups, with up to six examples. Peaks are ordered by event row. Their height is decorative. The header counts all matching events. Click a mark in the time strip to inspect its event, or choose **Open in timeline** to review all matches together.

Press `Esc` or choose **Close inspector** to return to the editor. On narrow windows this also brings the library back. If you change rules or hosts, the overview labels the previous hunt until you run it again. Turn off **Motion** or start with `--ui-still` to skip the animation. Use `--ui-motion` to enable it with the software renderer.

### Review a hunt

**Overview** ranks rules by review groups. Repeated matches are grouped by rule, input file, host, artifact type and parent/child basenames. Individual recovery offsets stay in the underlying rows. The list shows higher severities first and smaller groups first within a severity. A group can contain several executions or different command lines. **CMDS** counts distinct nonempty command fields, including record descriptions supplied by artifact parsers.

Select a group to open its events in the timeline, or choose **All matches** to review each rule hit. A single event can match multiple rules. The header counts distinct matching events. Click a rule bar to open its matching events directly in the timeline. A single match opens with the event selected. Choose the rule in the library to review or edit its conditions. A rule hit calls for review and does not establish compromise.

### Rule library

From **Overview**, select **Review rules** to page through the full list and see which rules are enabled. Use the switch on a card to enable or disable that rule. Select the card body to open its editor. **Run hunt** includes enabled rules from every page. The Windows guide can be consulted without editing any rule.

Search by ID, title or technique. Each editable rule has a switch, severity colour and count from the last hunt. The 29 starter rules cover parent-child relationships and single events on Windows and Linux. **Restore starter rules** asks before replacing local changes to those rules. The read-only **Built-in detections** section lists rules recorded when the evidence was processed.

**Windows family table** uses one restriction per line. A line beginning with `#` is a comment.

| Example | What the rule checks |
|---|---|
| `svchost.exe < services.exe, msmpeng.exe` | Flag a different creator for this child. |
| `lsass.exe > werfault.exe` | Flag another child of this creator. |
| `spoolsv.exe ! cmd.exe, powershell.exe` | Flag either of these children of this creator. |

Family rules check process starts such as Security 4688 and Sysmon 1. They skip missing creators and same-name pairs. See [process hunting](hunting.md#rules-of-your-own-in-the-window) for the distinction between analysis during acquisition and local analyst rules.

Running these rules leaves the CSV and its `hunt`, `hunt_score` and `hunt_why` columns unchanged. Rules are saved per account in `%APPDATA%\caarea\rules.json` on Windows or `$XDG_CONFIG_HOME/caarea/rules.json` (by default `~/.config/caarea/rules.json`) elsewhere. They can test only the data available in the timeline and its process table.

## Reading an event

**What a source proves.** The pointer on the name of a group or of a source in the tracks says what it is and what a row of it is worth (Prefetch proves a run; ShimCache, from Windows 10, only that the file was seen), and the panel of a row says the same of its artifact.

**Verdict and note.** `confirmed`, `suspicious`, `benign` and a free note are written into the `verdict` and `notes` columns of the CSV, the two of the [analysis tail](csv-format.md#the-analysis-tail) that are the analyst's. Every other column is written back byte for byte.

## agentc00pr

caarea writes the same 19 columns as masstin and faramir, so its timeline goes into a case of [agentc00pr](https://github.com/jupyterj0nes/agentc00pr), the workbench of the family, next to theirs.

### Send events to AgentC00pr

Click a timeline row or an event marker. **Ctrl / Cmd + click** adds or removes an event. **Shift + click** selects a range in the filtered table. The focused row has a thicker line, and the inspector shows its CSV and record number when several files are open.

| Starting point | What travels |
|---|---|
| **agentc00pr** in the header | The focused row, the selection, all visible rows, or the whole case |
| Timeline selection button or right-click menu | Selected events, including rows from several CSVs |
| Inspector | The focused event or the current selection |
| Processes | The focused start, the tree drawn on screen, all descendants with their root, or the selected sessions |
| Hunting | A rule’s matches, a review group, or a single match. Right-click a group or row to send it directly |
| Statistical hunting | The in-case events for the chosen comparison. Right-click another pattern to send that group |

Only the timelines behind the selection are offered for addition to the destination case. Multiple hits on one event count once. The transfer includes the entire selection, including selections larger than 2,000 rows. The window asks for a destination on the first visit unless a case is already linked. A window opened from AgentC00pr sends its original sources back to the same case. If that case is already open and a new CSV is missing, add it from the AgentC00pr window first.

### Come back from Investigate

Use **Open N in CAAREA** in the selection bar, the row menu or the **CAAREA** menu in the inspector. A mixed selection shows how many events can travel. For a notable, use **CAAREA ↗**. The source must be loaded and the notable must match a single row. For **Process tree**, focus one event. CAAREA falls back to the timeline when it cannot identify a process start.

**Context ±5 min** in Investigate brings in nearby events from all loaded sources. The row menu also offers one minute and one hour. **Back to CAAREA events** restores the incoming selection. **Back to previous filters** restores the prior Investigate filters and leaves the visit. Check the shown count against the requested count if a file changed or only a time window is loaded.

### Follow a finding across the two windows

1. In CAAREA, send a rule’s matching events to AgentC00pr. Check the count above **Investigate**.
2. Focus a timestamped event and choose **Context ±5 min** to compare it with nearby logons and persistence records from loaded sources.
3. Choose **Back to CAAREA events**, then open the **Process tree** for one execution. CAAREA opens a separate window on that source.
4. Send the branch back to AgentC00pr. Its open case window now shows the branch. **Back to previous filters** restores the view from before the first visit.

Each visit sends the selection at that moment. Changes to the selection in one window do not update the other until you send it again.

### Compatibility

Update both programs together. The windows pass local `caarea-v1` references through `--events-file` and `--ui-events-file`. Each identifies a timeline, the UTC microsecond (or an untimed record), its zero-based position among equal times, and a check of the event fields. Hunt results, verdicts and notes can change without invalidating the reference. The check is for matching records, not for authenticating evidence. Temporary selections omit raw commands, user names and paths.

CAAREA looks for `AGENTC00PR_EXE`, an adjacent executable, a sibling build in this workspace, then `PATH`. AgentC00pr passes its own executable and case through `AGENTC00PR_EXE` and `AGENTC00PR_CASE`. Direct CLI queries still accept `TIME,USER,ORIGIN,HOST,ARTIFACT,COMMAND`. Empty fields match broadly, and ORIGIN can match a process or its parent. A manual query can return several rows.

```
caarea --ui --ui-timeline case.csv --ui-event "2026-10-28T20:19:57,,cmd.exe,SRV01,evtx:4688,"
```

## The process tree needs the process table

The CSV names the parent of a process but not its PID, so it cannot say which of ten `svchost.exe` started a row. `--process-tree` keeps, in the one file next to the timeline (part `procs`; `--process-tree-output` also writes it as a CSV): for each row that starts a process, the row of its parent as the hunt's tree resolved it, whether that parent had already exited, the parent PID, the exit time when the logs give one, and the logon session the process ran in (`session`: the logon ID of Windows, the `ses` of auditd). A run from the window always writes it. Without it the tree is guessed from names and the window says so: the Processes view carries a line that starts with `[W-STATE-16]`, and pointing at it shows the command that makes the table (caarea run again on the evidence with `--process-tree`, writing this timeline; with a case open, choose `Engine` and then `Run the hunt...` to rebuild it and keep verdicts and notes). caarea does not compute the table when the timeline is opened: the creator PID, the process GUIDs and the logon sessions it is resolved from are not columns of the CSV (see "A table that is not kept cannot be made from the CSV" in [cli.md](cli.md)).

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
| `--ui-rule ID` | Open Hunting with this rule selected. |
| `--ui-fire` | Run all enabled rules when the timeline opens. |
| `--ui-sources` | The tracks of the timeline opened into every source of execution. |
| `--ui-still` | No motion: the same picture, nothing moves, and the window draws a frame only when something changes. Also the `Motion` box. It is how the window opens when the CPU draws it. |
| `--ui-motion` | Keep motion on where the window turns it off by itself: drawn by the CPU, and after frames that were slow for a while (`W-DRAW-03`). |
| `--ui-shot-size WxH` | With `--ui-renderer picture`: the size drawn, in points (default `1500x940`, from `640x480` to `7680x4320`). `1920x1080` with `--ui-shot-scale 2` is a 3840 x 2160 picture. |
| `--ui-renderer glow\|software\|picture` | `glow` draws on the GPU; `software` on the CPU, for a remote desktop or a machine without a usable GPU. Chosen by itself when not given. `picture` opens no window: the same frames are drawn in memory until the picture `--ui-shot` asks for is written, for a host with no screen (a server over SSH, a build machine). `--ui-shot-scale 2` doubles its pixels (3000 x 1880). |
| `--ui-shot <PNG>` `--ui-shot-after <SECONDS>` | Save a picture of the window and close. Without the seconds, the picture waits for the run to end. A picture looks and does not write: no state file is made or changed, the case is not saved. |

## `--progress-json`

What the window reads is there for any other program: with `--progress-json` a run prints one JSON object a line on standard output and nothing else (`start`, `inventory`, `image_start`, `image_done`, `carve_start`, `carve_progress`, `carve_hit`, `carve_done`, `target_start`, `family`, `target_done`, `reading_done`, `hunting`, `hunt`, `writing`, `end`, `error`), each with `t`, the seconds since the start.

## How it is drawn

With no `--ui-renderer`, the machine decides: the CPU draws on a remote desktop and where there is no GPU driver, OpenGL elsewhere. When OpenGL cannot open the window, one line says so (`W-DRAW-01`) and the same command is started again with `CAAREA_UI_RENDERER=software`; the first process waits and ends with the exit code of the second. A process can make one window-system loop in its life, so the CPU window cannot open in the process where OpenGL failed. With `--ui-renderer glow` nothing else is tried (`E-DRAW-02`).

Drawn by the CPU the window opens still: every moving frame would be rasterised whole. With motion on, 24 frames in a row more than 80 ms apart turn it off and say so once (`W-DRAW-03`). A window with nothing going on asks for no frame, and one behind another window does not move. A frame draws the rows in sight only: over 250,000 rows it costs what it costs over 400 (a test holds it to that).

Keys are shortcuts only when no text is being typed, no dialog or menu is open and no Ctrl, Alt or Command is held: `Ctrl+F` does not fire the rules. `Escape` under a dialog closes the dialog and nothing else. Shift is part of `Shift+N` alone.

In a table narrower than 1000 points (a 1280 window with the side panel) the FOUND column is left out and the time keeps its full width; the panel at the right says how the row was found. In a short window the story and the tracks are moved by a bar of their own and leave the table five rows.

A timeline that would take more memory than is free (about twice its size on disk) is not read (`E-LOAD-01`). A mark made on a second timeline while a run writes the first goes into its file at once.

## What it does not do yet

It does not merge the rows of several sources that speak of the same execution.
