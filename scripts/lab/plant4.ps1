$ErrorActionPreference = 'Continue'
# A small NTFS volume in a VHDX of its own, so that nothing else writes on it: live
# artifacts in the places of a Windows tree, and text artifacts that are written, flushed
# and then deleted. --carve has to bring the deleted ones back from the free clusters.
# Undone by cleanup4.ps1. Lab only.
$vhd = 'C:\RangeForge\rfv.vhdx'
# a delete on these disks is passed down as a discard, and the freed clusters read as zeros:
# it is turned off for the time of the plant, as on a disk that does not take discards
$was = ((& fsutil behavior query DisableDeleteNotify) | Select-String 'NTFS DisableDeleteNotify = (\d)').Matches[0].Groups[1].Value
"NTFS DisableDeleteNotify was $was"
& fsutil behavior set DisableDeleteNotify NTFS 1 | Out-Null
$utf16 = New-Object Text.UnicodeEncoding($false, $false)
if (Test-Path $vhd) { "select vdisk file=$vhd`r`ndetach vdisk" | Set-Content C:\RangeForge\dp.txt; diskpart /s C:\RangeForge\dp.txt | Out-Null; Remove-Item $vhd -Force }
@"
create vdisk file=$vhd maximum=300 type=expandable
select vdisk file=$vhd
attach vdisk
create partition primary
format fs=ntfs quick label=RFV
assign letter=R
"@ | Set-Content C:\RangeForge\dp.txt
diskpart /s C:\RangeForge\dp.txt | Select-String 'success|error|fail' | ForEach-Object { $_.Line.Trim() }

# the live part: a tree as a triage tool leaves it
New-Item -ItemType Directory -Force R:\Windows\System32\config, R:\Windows\Prefetch, R:\Windows\System32\Tasks, 'R:\ProgramData\Microsoft\Windows\WER\ReportArchive\AppCrash_rfvlive' | Out-Null
& reg save HKLM\SYSTEM R:\Windows\System32\config\SYSTEM /y | Out-Null
& reg save HKLM\SOFTWARE R:\Windows\System32\config\SOFTWARE /y | Out-Null
Copy-Item C:\Windows\Prefetch\*.pf R:\Windows\Prefetch -ErrorAction SilentlyContinue
Copy-Item C:\Windows\System32\Tasks\* R:\Windows\System32\Tasks -Recurse -ErrorAction SilentlyContinue
$t0 = (Get-Date).ToUniversalTime().AddHours(-3)
$ft = $t0.ToFileTimeUtc()
function Wer($app) {
    @('Version=1', 'EventType=APPCRASH', "EventTime=$ft", 'ReportType=2', 'Consent=1', 'Sig[0].Name=Application Name', "Sig[0].Value=$app", 'Sig[1].Name=Application Version', 'Sig[1].Value=1.0.0.0', 'Sig[2].Name=Fault Module Name', 'Sig[2].Value=rfmod.dll', 'Sig[3].Name=Exception Code', 'Sig[3].Value=c0000005', 'FriendlyEventName=Stopped working', 'ConsentKey=APPCRASH', "AppName=$app", "AppPath=C:\Users\Public\$app", 'NsPartner=windows', 'NsGroup=windows8', 'ApplicationIdentity=00000000000000000000000000000000') -join "`r`n"
}
[IO.File]::WriteAllBytes('R:\ProgramData\Microsoft\Windows\WER\ReportArchive\AppCrash_rfvlive\Report.wer', [byte[]](0xFF, 0xFE) + $utf16.GetBytes((Wer 'rfvlive.exe') + "`r`n"))

# the deleted part
New-Item -ItemType Directory -Force R:\gone | Out-Null
$pca = (0..199 | ForEach-Object { 'C:\Users\Public\rfgonepca{0:d3}.exe|{1}' -f $_, $t0.AddSeconds($_ * 7).ToString('yyyy-MM-dd HH:mm:ss.fff') }) -join "`r`n"
[IO.File]::WriteAllBytes('R:\gone\PcaGeneralDb0.txt', $utf16.GetBytes($pca + "`r`n"))
$mp = (0..99 | ForEach-Object { '{0} ProcessImageName: rfgonemp{1:d3}.exe, Pid: {2}, TotalTime: 12, Count: 3, MaxTime: 4, MaxTimeFile: \Device\HarddiskVolume3\x, EstimatedImpact: 2%' -f $t0.AddSeconds($_ * 11).ToString('yyyy-MM-ddTHH:mm:ss.fffZ'), $_, (4000 + $_) }) -join "`r`n"
[IO.File]::WriteAllBytes('R:\gone\MPLog-20261214-000000.log', $utf16.GetBytes($mp + "`r`n"))
[IO.File]::WriteAllBytes('R:\gone\Report.wer', [byte[]](0xFF, 0xFE) + $utf16.GetBytes((Wer 'rfgonewer.exe') + "`r`n"))
Copy-Item C:\Windows\Prefetch\*.pf R:\gone -ErrorAction SilentlyContinue
$pfGone = @(Get-ChildItem R:\gone -Filter *.pf).Count
& fsutil volume flush R: | Out-Null
Get-ChildItem R:\gone | Where-Object Extension -ne '.pf' | ForEach-Object { "written $($_.Name) $($_.Length)" }
"prefetch files written to be deleted: $pfGone; kept in Windows\Prefetch: $(@(Get-ChildItem R:\Windows\Prefetch -Filter *.pf).Count)"
Remove-Item R:\gone -Recurse -Force
& fsutil volume flush R: | Out-Null
"gone exists: $(Test-Path R:\gone)"
& fsutil behavior set DisableDeleteNotify NTFS $was | Out-Null
(& fsutil behavior query DisableDeleteNotify) | Select-String NTFS | ForEach-Object { $_.Line.Trim() }
'planted'
