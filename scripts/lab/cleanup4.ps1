$ErrorActionPreference = 'Continue'
# Removes what plant4.ps1, check4.ps1 and stage5.ps1 left on a Windows lab host.
$vhd = 'C:\RangeForge\rfv.vhdx'
if (Test-Path $vhd) {
    "select vdisk file=$vhd`r`ndetach vdisk" | Set-Content C:\RangeForge\dp.txt
    diskpart /s C:\RangeForge\dp.txt | Out-Null
    Remove-Item $vhd -Force
}
Remove-Item C:\RangeForge\dp.txt, C:\RangeForge\v4, C:\RangeForge\st5, C:\RangeForge\st5.csv, C:\RangeForge\st5.log, C:\RangeForge\pick5 -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item C:\RangeForge\pick5-*.zip -Force -ErrorAction SilentlyContinue
Get-ChildItem $env:TEMP -Directory -Filter 'caarea_ingest_*' -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
(& fsutil behavior query DisableDeleteNotify) | Select-String NTFS | ForEach-Object { $_.Line.Trim() }
"left in C:\RangeForge: $((Get-ChildItem C:\RangeForge -ErrorAction SilentlyContinue | ForEach-Object Name) -join ', ')"
"R: present: $(Test-Path R:\)"
