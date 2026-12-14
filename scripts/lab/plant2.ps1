$ErrorActionPreference = 'Continue'
# Plants what the December checks need on a lab host: a scheduled task with a dotted name,
# shortcuts in the user's Startup folder and Desktop, a per-user WER report, and three text
# artifacts (WER, Defender MPLog, PCA) that are written and then deleted, for --carve to
# find in free space. Everything is undone by cleanup2.ps1. Lab only.
$u = $env:USERPROFILE
$utf16 = New-Object Text.UnicodeEncoding($false, $true)

# T1 a task whose file name has a dot in it
& schtasks /Create /TN 'rf.dotted.task' /TR 'C:\Users\Public\rfdot.exe -x' /SC ONCE /ST 23:59 /SD 12/31/2030 /RU SYSTEM /F | Out-Null

# T2 shortcuts outside Recent
$ws = New-Object -ComObject WScript.Shell
foreach ($p in "$u\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\rf-start.lnk", "$u\Desktop\rf-desk.lnk") {
    New-Item -ItemType Directory -Force (Split-Path $p) | Out-Null
    $l = $ws.CreateShortcut($p)
    $l.TargetPath = 'C:\Windows\System32\cmd.exe'
    $l.Arguments = '/c echo rfmarker'
    $l.Save()
}

function New-Wer([string] $exe, [datetime] $when) {
    $ft = $when.ToFileTimeUtc()
    $lines = @(
        'Version=1', 'EventType=APPCRASH', "EventTime=$ft", 'ReportType=2', 'Consent=1', "UploadTime=$ft",
        'ReportStatus=268435456', 'ReportIdentifier=5d1f3c1e-0000-4000-8000-0000000000aa',
        'Sig[0].Name=Application Name', "Sig[0].Value=$exe",
        'Sig[1].Name=Application Version', 'Sig[1].Value=1.0.0.0',
        'Sig[2].Name=Application Timestamp', 'Sig[2].Value=65000000',
        'Sig[3].Name=Fault Module Name', 'Sig[3].Value=rfmod.dll',
        'Sig[4].Name=Fault Module Version', 'Sig[4].Value=1.0.0.0',
        'Sig[5].Name=Fault Module Timestamp', 'Sig[5].Value=65000000',
        'Sig[6].Name=Exception Code', 'Sig[6].Value=c0000005',
        'Sig[7].Name=Exception Offset', 'Sig[7].Value=0000000000001234',
        'DynamicSig[1].Name=OS Version', 'DynamicSig[1].Value=10.0.20348.2.0.0.272.7',
        'DynamicSig[2].Name=Locale ID', 'DynamicSig[2].Value=1033',
        'UI[2]=C:\Users\Public\' + $exe, "UI[3]=$exe has stopped working",
        'LoadedModule[0]=C:\Users\Public\' + $exe, 'LoadedModule[1]=C:\Windows\SYSTEM32\ntdll.dll',
        'LoadedModule[2]=C:\Windows\System32\KERNEL32.DLL', 'LoadedModule[3]=C:\Windows\System32\KERNELBASE.dll',
        'FriendlyEventName=Stopped working', 'ConsentKey=APPCRASH', "AppName=$exe",
        'AppPath=C:\Users\Public\' + $exe, 'NsPartner=windows', 'NsGroup=windows8',
        'ApplicationIdentity=00000000000000000000000000000000'
    )
    ($lines -join "`r`n") + "`r`n"
}

# T3 a report in the user's own archive
$dir = "$u\AppData\Local\Microsoft\Windows\WER\ReportArchive\AppCrash_rfuser.exe_rf000001"
New-Item -ItemType Directory -Force $dir | Out-Null
[IO.File]::WriteAllText("$dir\Report.wer", (New-Wer 'rfuser.exe' (Get-Date).AddMinutes(-30)), $utf16)

# T4 written, then deleted: what --carve has to find in free space
$del = 'C:\RangeForge\rfdel'
New-Item -ItemType Directory -Force $del | Out-Null
[IO.File]::WriteAllText("$del\Report.wer", (New-Wer 'rfcarved.exe' (Get-Date).AddMinutes(-45)), $utf16)
$mp = Get-ChildItem 'C:\ProgramData\Microsoft\Windows Defender\Support\MPLog-*.log' -ErrorAction SilentlyContinue | Sort-Object Length -Descending | Select-Object -First 1
if ($mp) {
    $fs = [IO.File]::Open($mp.FullName, 'Open', 'Read', 'ReadWrite')
    $take = [int][Math]::Min($fs.Length, 262144)
    $take -= $take % 2
    $buf = New-Object byte[] $take
    [void]$fs.Read($buf, 0, $take)
    $fs.Close()
    [IO.File]::WriteAllBytes("$del\MPLog-rfcarved.log", $buf)
    "mplog copied $take bytes of $($mp.Name)"
} else { 'no MPLog on this host' }
$t0 = (Get-Date).ToUniversalTime().AddHours(-2)
$pca = 0..199 | ForEach-Object { 'C:\Users\Public\rfpca{0:d3}.exe|{1}' -f $_, $t0.AddSeconds($_ * 7).ToString('yyyy-MM-dd HH:mm:ss.fff') }
[IO.File]::WriteAllText("$del\PcaAppLaunchDic.txt", (($pca -join "`r`n") + "`r`n"), $utf16)
Get-ChildItem $del | ForEach-Object { "planted $($_.Name) $($_.Length) bytes" }
# on the disk before they go, so the bytes are in clusters and not only in the cache
& fsutil volume flush C: 2>$null | Out-Null
Start-Sleep -Seconds 3
Remove-Item $del -Recurse -Force
& fsutil volume flush C: 2>$null | Out-Null
"deleted: $(-not (Test-Path $del))"
'planted'
