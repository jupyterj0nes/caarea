$ErrorActionPreference = 'Continue'
# A long report in a compressed folder of C:, where NTFS leaves each unit sixteen clusters
# after the one before. The clusters the file lies in, gaps included, are read from the raw
# volume into a file and that file is carved: the report has to come back whole. Lab only;
# the folder and the files are removed at the end.
$d = 'C:\RangeForge\zz6'
$exe = 'C:\RangeForge\inbox\caarea.exe'
New-Item -ItemType Directory -Force $d | Out-Null
& compact /c $d | Out-Null
$utf16 = New-Object Text.UnicodeEncoding($false, $false)
$ft = (Get-Date).ToUniversalTime().AddHours(-2).ToFileTimeUtc()
$l = @('Version=1', 'EventType=APPCRASH', "EventTime=$ft", 'ReportType=2', 'Consent=1', 'Sig[0].Name=Application Name', 'Sig[0].Value=rfstride.exe')
$l += (0..2499 | ForEach-Object { 'LoadedModule[{0}]=C:\Windows\System32\mod{1:d3}-s.dll' -f $_, ($_ * 7919 % 997) })
$l += @('FriendlyEventName=Stopped working', 'AppName=rfstride.exe', 'AppPath=C:\Users\Public\rfstride.exe', 'NsPartner=windows')
[IO.File]::WriteAllBytes("$d\s.bin", [byte[]](0xFF, 0xFE) + $utf16.GetBytes(($l -join "`r`n") + "`r`n"))
& fsutil volume flush C: | Out-Null
Start-Sleep -Seconds 3
$ext = & fsutil file queryextents "$d\s.bin"
$ext | Select-Object -First 4 | ForEach-Object { $_.Trim() }
$real = $ext | Where-Object { $_ -notmatch 'ffffffffffffffff' } | ForEach-Object { if ($_ -match 'Clusters: 0x([0-9a-f]+)\s+LCN: 0x([0-9a-f]+)') { [pscustomobject]@{ n = [Convert]::ToInt64($Matches[1], 16); lcn = [Convert]::ToInt64($Matches[2], 16) } } }
$first = ($real | Measure-Object lcn -Minimum).Minimum
$last = ($real | ForEach-Object { $_.lcn + $_.n } | Measure-Object -Maximum).Maximum
"extents with data: $($real.Count), clusters $first to $last ($($last - $first) clusters on the disk for $([Math]::Ceiling((Get-Item "$d\s.bin").Length / 4096)) of the file)"
$len = ($last - $first + 16) * 4096
$fs = New-Object IO.FileStream('\\.\C:', [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
$null = $fs.Seek($first * 4096, [IO.SeekOrigin]::Begin)
$buf = New-Object byte[] $len
$got = 0; while ($got -lt $len) { $n = $fs.Read($buf, $got, [Math]::Min(1MB, $len - $got)); if ($n -le 0) { break }; $got += $n }
$fs.Close()
New-Item -ItemType Directory -Force C:\RangeForge\v4 | Out-Null
[IO.File]::WriteAllBytes('C:\RangeForge\v4\raw6.bin', $buf)
"raw bytes read: $got"
& $exe -f C:\RangeForge\v4\raw6.bin --carve -o C:\RangeForge\v4\s.csv --overwrite 2>&1 | Out-File C:\RangeForge\v4\s.log -Encoding utf8
"exit $LASTEXITCODE"
Get-Content C:\RangeForge\v4\s.log | Select-String 'error report' | ForEach-Object { $_.Line.Trim() }
$m = @(); foreach ($x in [IO.File]::ReadLines('C:\RangeForge\v4\s.csv')) { if ($x -match 'rfstride') { $m += $x } }
"rfstride rows: $($m.Count)"; $m | ForEach-Object { '   ' + ($_ -split ',')[7] + ' ' + ($_ -split ',')[2] }
$rep = Get-ChildItem $env:TEMP -Recurse -Filter Report.wer -ErrorAction SilentlyContinue | Select-Object -First 3
Remove-Item $d -Recurse -Force
