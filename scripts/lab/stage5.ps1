$ErrorActionPreference = 'Continue'
# Reads the live system volume keeping what was extracted, and packs a small part of it
# (hives, tasks, error reports, a few logs) as the triage of this host: two of these from
# two hosts make the folder with several hosts the December checks need. Lab only.
$st = 'C:\RangeForge\st5'
Remove-Item $st -Recurse -Force -ErrorAction SilentlyContinue
& C:\RangeForge\inbox\caarea.exe -f ('\\.\' + 'C:') -o C:\RangeForge\st5.csv --stage-dir $st --overwrite -s 2>&1 | Select-Object -Last 3
"rows $(@([IO.File]::ReadLines('C:\RangeForge\st5.csv')).Count - 1)"
$root = (Get-ChildItem $st -Recurse -Directory -Filter partition_0 | Select-Object -First 1).FullName
"root $root"
Get-ChildItem $root -Directory | ForEach-Object { "{0,-22} {1,6} files {2,8:n0} KB" -f $_.Name, @(Get-ChildItem $_.FullName -Recurse -File).Count, ((Get-ChildItem $_.FullName -Recurse -File | Measure-Object Length -Sum).Sum / 1KB) }
$pick = "C:\RangeForge\pick5\$env:COMPUTERNAME"
Remove-Item C:\RangeForge\pick5 -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force $pick | Out-Null
foreach ($d in Get-ChildItem $root -Directory) {
    if ($d.Name -in 'ntfs') { continue }
    if ($d.Name -eq 'Logs') {
        New-Item -ItemType Directory -Force "$pick\Logs" | Out-Null
        Get-ChildItem $d.FullName -File | Where-Object { $_.Name -match 'TaskScheduler|PowerShell|System\.evtx|WMI-Activity' } | Copy-Item -Destination "$pick\Logs"
    } elseif ($d.Name -eq 'config') {
        New-Item -ItemType Directory -Force "$pick\config" | Out-Null
        Get-ChildItem $d.FullName -File | Where-Object { $_.Name -in 'SYSTEM', 'SOFTWARE' } | Copy-Item -Destination "$pick\config"
    } else {
        Copy-Item $d.FullName "$pick\$($d.Name)" -Recurse
    }
}
$zip = "C:\RangeForge\pick5-$env:COMPUTERNAME.zip"
Remove-Item $zip -ErrorAction SilentlyContinue
Compress-Archive -Path $pick -DestinationPath $zip
"zip $zip $((Get-Item $zip).Length) bytes"
Remove-Item $st, C:\RangeForge\pick5, C:\RangeForge\st5.csv -Recurse -Force -ErrorAction SilentlyContinue
