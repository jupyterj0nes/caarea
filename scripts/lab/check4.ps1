$ErrorActionPreference = 'Continue'
# Reads the planted VHDX four ways (the volume while attached, the VHDX file, the VHDX
# inside a zip as a triage tool ships it, and the physical disk of the host) and counts
# what came back. Lab only.
$exe = 'C:\RangeForge\inbox\caarea.exe'
$out = 'C:\RangeForge\v4'
$vhd = 'C:\RangeForge\rfv.vhdx'
New-Item -ItemType Directory -Force $out | Out-Null
function Count($csv, $what) {
    $n = 0; $first = $null
    if (Test-Path $csv) { foreach ($l in [IO.File]::ReadLines($csv)) { if ($l -match $what) { $n++; if (-not $first) { $first = $l } } } }
    "  $what : $n" + $(if ($first) { "   e.g. " + $first.Substring(0, [Math]::Min(230, $first.Length)) })
}
function Run($name, $args2) {
    $csv = "$out\$name.csv"; $log = "$out\$name.log"
    $sw = [Diagnostics.Stopwatch]::StartNew()
    & $exe @args2 -o $csv --overwrite 2>&1 | Out-File $log -Encoding utf8
    "== $name : exit $LASTEXITCODE, $([int]$sw.Elapsed.TotalSeconds) s, rows $(if (Test-Path $csv) { @([IO.File]::ReadLines($csv)).Count - 1 } else { 'no csv' })"
    Get-Content $log | Select-String -Pattern 'hive\(s\) carved|rror|Windows artifacts|not read|elevat|Partition|partition table' | Select-Object -First 14 | ForEach-Object { '  | ' + $_.Line.Trim() }
    Count $csv 'rfgonepca'; Count $csv 'rfgonemp'; Count $csv 'rfgonewer'; Count $csv 'rfvlive'
}
if (-not $which) { $which = $args[0] }
if ($which -eq 'volume') {
    Run 'volume' @('-f', ('\\.\' + 'R:'), '--carve')
}
if ($which -eq 'vhdx') {
    "select vdisk file=$vhd`r`ndetach vdisk" | Set-Content C:\RangeForge\dp.txt; diskpart /s C:\RangeForge\dp.txt | Select-String 'success|error' | ForEach-Object { $_.Line.Trim() }
    "vhdx $((Get-Item $vhd).Length) bytes"
    Run 'vhdx' @('-f', $vhd, '--carve')
    New-Item -ItemType Directory -Force "$out\kape" | Out-Null
    Remove-Item "$out\kape\DEV-SRV01.zip" -ErrorAction SilentlyContinue
    Compress-Archive -Path $vhd -DestinationPath "$out\kape\DEV-SRV01.zip"
    "zip $((Get-Item "$out\kape\DEV-SRV01.zip").Length) bytes"
    Run 'zip' @('-f', "$out\kape\DEV-SRV01.zip", '--carve')
    Run 'zipdir' @('-d', "$out\kape")
}
if ($which -eq 'disk') {
    Run 'disk' @('-f', ('\\.\' + 'PhysicalDrive0'))
    $csv = "$out\disk.csv"
    if (Test-Path $csv) { $h = @{}; foreach ($l in [IO.File]::ReadLines($csv)) { $k = ($l -split ',')[0..0] -join ''; }; Get-Content $csv -TotalCount 2 }
}

