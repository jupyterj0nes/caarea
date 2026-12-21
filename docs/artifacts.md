# Execution artifacts, one page each

Every source caarea reads has a reference page on the blog: where the artifact lives, what it records, what a row lets you state and what it does not, a commented example and how caarea reads it. The pages exist in English and Spanish.

The full list of sources, with event ids and keys, is in [sources.md](sources.md). The values in the middle column are the ones the `artifact` column of the CSV carries; a `*` stands for the rest of the name.

## Windows

| Artifact | `artifact` values in the CSV | What it proves and what it does not |
|---|---|---|
| Prefetch (`*.pf`) | `prefetch` | [Read more →](https://weinvestigateanything.com/en/artifacts/windows-prefetch-forensics/) |
| ShimCache / AppCompatCache | `registry:shimcache` | [Read more →](https://weinvestigateanything.com/en/artifacts/windows-shimcache-appcompatcache/) |
| Amcache.hve, Syscache.hve | `registry:amcache:*`, `registry:syscache` | [Read more →](https://weinvestigateanything.com/en/artifacts/windows-amcache/) |
| UserAssist | `registry:userassist` | [Read more →](https://weinvestigateanything.com/en/artifacts/windows-userassist/) |
| BAM and DAM | `registry:bam`, `registry:dam` | [Read more →](https://weinvestigateanything.com/en/artifacts/windows-bam-dam/) |
| SRUM (`SRUDB.dat`) | `srum:app_resource`, `srum:network_usage`, `srum:app_timeline` | [Read more →](https://weinvestigateanything.com/en/artifacts/windows-srum/) |
| Jump Lists and `.lnk` shortcuts | `jumplist:automatic`, `jumplist:custom`, `lnk` | [Read more →](https://weinvestigateanything.com/en/artifacts/windows-jump-lists-lnk/) |
| Per-user registry traces: MuiCache, RunMRU, RecentDocs, TypedPaths, FeatureUsage, RecentApps, Office TrustRecords | `registry:muicache`, `registry:runmru`, `registry:recentdocs`, `registry:typedpaths`, `registry:wordwheelquery`, `registry:featureusage`, `registry:recentapps`, `registry:capability_access`, `registry:msoffice:trustrecords` | [Read more →](https://weinvestigateanything.com/en/artifacts/windows-registry-user-traces/) |
| PCA text files of Windows 11 | `pca:launch`, `pca:general` | [Read more →](https://weinvestigateanything.com/en/artifacts/windows-pca-launch-dictionary/) |
| Windows Timeline (`ActivitiesCache.db`) | `timeline:activity`, `timeline:focus`, `timeline:clipboard` | [Read more →](https://weinvestigateanything.com/en/artifacts/windows-timeline-activitiescache/) |
| Security 4688 / 4689 | `evtx:4688`, `evtx:4689` | [Read more →](https://weinvestigateanything.com/en/artifacts/windows-4688-process-creation/) |
| Sysmon | `evtx:sysmon:*` | [Read more →](https://weinvestigateanything.com/en/artifacts/windows-sysmon-execution/) |
| PowerShell logs and console history | `evtx:powershell:*`, `powershell:history` | [Read more →](https://weinvestigateanything.com/en/artifacts/windows-powershell-execution-logs/) |
| Services: 7045, 4697, 7036 (the `Services` key is persistence: faramir reads it) | `evtx:7045`, `evtx:4697`, `evtx:7036` | [Read more →](https://weinvestigateanything.com/en/artifacts/windows-services-execution/) |
| Scheduled tasks: 4698, TaskScheduler log, the last start in TaskCache (task definitions are persistence: faramir reads them) | `evtx:4698`, `evtx:taskscheduler:*`, `registry:tasks:last_start` | [Read more →](https://weinvestigateanything.com/en/artifacts/windows-scheduled-tasks-execution/) |
| WMI: WMI-Activity, Sysmon 19-21 (the repository is persistence: faramir reads it) | `evtx:wmi:*`, `evtx:sysmon:19` to `21` | [Read more →](https://weinvestigateanything.com/en/artifacts/windows-wmi-execution/) |
| Microsoft Defender: Operational events and MPLog | `evtx:defender:*`, `defender:mplog:*`, `defender:detection` | [Read more →](https://weinvestigateanything.com/en/artifacts/windows-defender-execution-traces/) |
| Other events: AppLocker, BITS, Shell-Core, MSI, crashes, 4648, 5145, log clearing | `evtx:applocker:*`, `evtx:bits:*`, `evtx:shell:*`, `evtx:msi:*`, `evtx:1000`, `evtx:4648`, `evtx:5145`, `evtx:1102` | [Read more →](https://weinvestigateanything.com/en/artifacts/windows-other-execution-events/) |
| `$MFT` and `$UsnJrnl` | `ntfs:mft:*`, `ntfs:usn:*` | [Read more →](https://weinvestigateanything.com/en/artifacts/windows-mft-usnjrnl-executables/) |
| Windows Error Reporting (`Report.wer`) | `wer` | [Read more →](https://weinvestigateanything.com/en/artifacts/windows-wer-crash-reports/) |

## Linux

| Artifact | `artifact` values in the CSV | What it proves and what it does not |
|---|---|---|
| auditd (`audit.log`) | `linux:audit:*` | [Read more →](https://weinvestigateanything.com/en/artifacts/linux-auditd-execve/) |
| Shell histories | `linux:shell:*`, `linux:repl:*`, `linux:editor:*`, `linux:pager:*` | [Read more →](https://weinvestigateanything.com/en/artifacts/linux-shell-histories/) |
| systemd journal and text syslog: sudo, su, cron, units, core dumps | `linux:journal:*`, `linux:syslog:*` | [Read more →](https://weinvestigateanything.com/en/artifacts/linux-journald-syslog-execution/) |
| Process accounting (`pacct`) | `linux:process:*` | [Read more →](https://weinvestigateanything.com/en/artifacts/linux-process-accounting-pacct/) |
| The last time a systemd timer fired, the mail of a cron job (crontabs and units are persistence: faramir reads them) | `linux:systemd:timer_triggered`, `linux:cron:mail` | [Read more →](https://weinvestigateanything.com/en/artifacts/linux-cron-systemd-persistence/) |
| Logins, package logs, web access logs, containers, cloud-init | `linux:utmp:*`, `linux:package:*`, `linux:web:*`, `linux:container:*`, `linux:cloud_init:*` | [Read more →](https://weinvestigateanything.com/en/artifacts/linux-logins-packages-web/) |
