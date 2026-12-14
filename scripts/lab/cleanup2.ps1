$ErrorActionPreference = 'Continue'
# Undoes plant2.ps1.
$u = $env:USERPROFILE
& schtasks /Delete /TN 'rf.dotted.task' /F 2>$null | Out-Null
Remove-Item "$u\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\rf-start.lnk" -Force -ErrorAction SilentlyContinue
Remove-Item "$u\Desktop\rf-desk.lnk" -Force -ErrorAction SilentlyContinue
Remove-Item "$u\AppData\Local\Microsoft\Windows\WER\ReportArchive\AppCrash_rfuser.exe_rf000001" -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item 'C:\RangeForge\rfdel' -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item 'C:\RangeForge\rfkeep' -Recurse -Force -ErrorAction SilentlyContinue
"task left: $([bool](schtasks /Query /TN 'rf.dotted.task' 2>$null))"
'cleaned'
# what the runs of that day left: stages, timelines, logs, the zips sent back
Get-ChildItem C:\RangeForge\live -Filter '*-20261214T*' -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item C:\RangeForge\live\wer2.zip, C:\RangeForge\live\mp3.zip -Force -ErrorAction SilentlyContinue
"left in live: $(@(Get-ChildItem C:\RangeForge\live -ErrorAction SilentlyContinue).Count) item(s)"
