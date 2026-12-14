$ErrorActionPreference = 'Continue'
# Leaves text artifacts under names no parser claims, in a folder that stays: --carve has to
# find them in the raw bytes of the volume. Undone by cleanup2.ps1. Lab only.
$utf16 = New-Object Text.UnicodeEncoding($false, $false)
$keep = 'C:\RangeForge\rfkeep'
New-Item -ItemType Directory -Force $keep | Out-Null
$t0 = (Get-Date).ToUniversalTime().AddHours(-3)
$pad = [byte[]]::new(8192)
$pca = (0..199 | ForEach-Object { 'C:\Users\Public\rfpca{0:d3}.exe|{1}' -f $_, $t0.AddSeconds($_ * 7).ToString('yyyy-MM-dd HH:mm:ss.fff') }) -join "`r`n"
[IO.File]::WriteAllBytes("$keep\a.bin", $pad + $utf16.GetBytes($pca + "`r`n") + $pad)
$mp = (0..99 | ForEach-Object { '{0} ProcessImageName: rfmp{1:d3}.exe, Pid: {2}, TotalTime: 12, Count: 3, MaxTime: 4, MaxTimeFile: \Device\HarddiskVolume3\x, EstimatedImpact: 2%' -f $t0.AddSeconds($_ * 11).ToString('yyyy-MM-ddTHH:mm:ss.fffZ'), $_, (4000 + $_) }) -join "`r`n"
[IO.File]::WriteAllBytes("$keep\b.bin", $pad + $utf16.GetBytes($mp + "`r`n") + $pad)
$ft = $t0.ToFileTimeUtc()
$wer = @('Version=1', 'EventType=APPCRASH', "EventTime=$ft", 'ReportType=2', 'Consent=1', 'Sig[0].Name=Application Name', 'Sig[0].Value=rfcarved.exe', 'Sig[1].Name=Application Version', 'Sig[1].Value=1.0.0.0', 'Sig[2].Name=Fault Module Name', 'Sig[2].Value=rfmod.dll', 'Sig[3].Name=Exception Code', 'Sig[3].Value=c0000005', 'FriendlyEventName=Stopped working', 'ConsentKey=APPCRASH', 'AppName=rfcarved.exe', 'AppPath=C:\Users\Public\rfcarved.exe', 'NsPartner=windows', 'NsGroup=windows8', 'ApplicationIdentity=00000000000000000000000000000000') -join "`r`n"
[IO.File]::WriteAllBytes("$keep\c.bin", $pad + [byte[]](0xFF, 0xFE) + $utf16.GetBytes($wer + "`r`n") + $pad)
& fsutil volume flush C: 2>$null | Out-Null
Get-ChildItem $keep | ForEach-Object { "kept $($_.Name) $($_.Length)" }
# room for the run: the stages of the runs before
Get-ChildItem C:\RangeForge\live -Directory -Filter '*-20261214T*' | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
'planted'
