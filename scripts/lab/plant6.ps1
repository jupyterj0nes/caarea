$ErrorActionPreference = 'Continue'
# A small NTFS volume in a VHDX with a compressed folder, as ProgramData\Microsoft\Windows\WER
# is on a server: reports kept under names no parser claims, and reports written and then
# deleted. --carve has to read them out of the compressed clusters. Then the VHDX is read.
# This one keeps every file (the deleting is done on a Linux host, on a copy: a VHDX on a
# cloud disk gives the freed clusters back as zeros) and has reports of several units.
# Undone by cleanup4.ps1. Lab only.
$vhd = 'C:\RangeForge\rfv.vhdx'
$exe = 'C:\RangeForge\inbox\caarea.exe'
$utf16 = New-Object Text.UnicodeEncoding($false, $false)
$was = ((& fsutil behavior query DisableDeleteNotify) | Select-String 'NTFS DisableDeleteNotify = (\d)').Matches[0].Groups[1].Value
& fsutil behavior set DisableDeleteNotify NTFS 1 | Select-Object -First 1
if (Test-Path $vhd) { "select vdisk file=$vhd`r`ndetach vdisk" | Set-Content C:\RangeForge\dp.txt; diskpart /s C:\RangeForge\dp.txt | Out-Null; Remove-Item $vhd -Force }
@"
create vdisk file=$vhd maximum=40 type=fixed
select vdisk file=$vhd
attach vdisk
create partition primary
format fs=ntfs quick label=RFV
assign letter=R
"@ | Set-Content C:\RangeForge\dp.txt
diskpart /s C:\RangeForge\dp.txt | Select-String 'error|fail' | ForEach-Object { $_.Line.Trim() }
New-Item -ItemType Directory -Force R:\z | Out-Null
& compact /c R:\z | Select-String 'compress' | Select-Object -First 1 | ForEach-Object { $_.Line.Trim() }
$t0 = (Get-Date).ToUniversalTime().AddHours(-3)
function Wer($app, $n, $modules) {
    $ft = $t0.AddSeconds($n).ToFileTimeUtc()
    $l = @('Version=1', 'EventType=APPCRASH', "EventTime=$ft", 'ReportType=2', 'Consent=1', 'Sig[0].Name=Application Name', "Sig[0].Value=$app", 'Sig[1].Name=Application Version', 'Sig[1].Value=1.0.0.0', 'Sig[2].Name=Fault Module Name', 'Sig[2].Value=rfmod.dll', 'Sig[3].Name=Exception Code', 'Sig[3].Value=c0000005')
    $l += (0..($modules - 1) | ForEach-Object { 'LoadedModule[{0}]=C:\Windows\System32\mod{1:d3}-{2}.dll' -f $_, ($_ * 7919 % 997), $n })
    $l += @('FriendlyEventName=Stopped working', 'ConsentKey=APPCRASH', "AppName=$app", "AppPath=C:\Users\Public\$app", 'NsPartner=windows', 'NsGroup=windows8', 'ApplicationIdentity=00000000000000000000000000000000')
    [byte[]](0xFF, 0xFE) + $utf16.GetBytes(($l -join "`r`n") + "`r`n")
}
$sizes = 60, 260, 900, 2500
foreach ($i in 0..3) {
    [IO.File]::WriteAllBytes("R:\z\k$i.bin", (Wer "rfzkept$i.exe" $i $sizes[$i]))
    [IO.File]::WriteAllBytes("R:\z\g$i.wer", (Wer "rfzgone$i.exe" (10 + $i) $sizes[$i]))
}
& fsutil volume flush R: | Out-Null
Get-ChildItem R:\z | ForEach-Object { "written $($_.Name) $($_.Length) bytes, attributes $($_.Attributes)" }
& compact R:\z\k2.bin | Select-String ':' | Select-Object -First 3 | ForEach-Object { $_.Line.Trim() }
& fsutil file queryextents R:\z\g3.wer | Select-Object -First 6 | ForEach-Object { $_.Trim() }
& fsutil behavior set DisableDeleteNotify NTFS $was | Out-Null
"select vdisk file=$vhd`r`ndetach vdisk" | Set-Content C:\RangeForge\dp.txt; diskpart /s C:\RangeForge\dp.txt | Out-Null
New-Item -ItemType Directory -Force C:\RangeForge\v4 | Out-Null
& $exe -f $vhd --carve -o C:\RangeForge\v4\z.csv --overwrite 2>&1 | Out-File C:\RangeForge\v4\z.log -Encoding utf8
"exit $LASTEXITCODE"
Get-Content C:\RangeForge\v4\z.log | Select-String 'error report' | ForEach-Object { $_.Line.Trim() }
foreach ($w in 'rfzkept', 'rfzgone') {
    $m = @(); foreach ($l in [IO.File]::ReadLines('C:\RangeForge\v4\z.csv')) { if ($l -match $w) { $m += $l } }
    "$w : $($m.Count)"; $m | ForEach-Object { '   ' + ($_ -split ',')[7] + ' ' + ($_ -split ',')[2] }
}
