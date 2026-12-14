$ErrorActionPreference = 'Continue'
# Where does NTFS put the units of a compressed file longer than one unit? Text files of a few
# sizes are written in a compressed folder and their extents are listed. The folder is removed
# at the end. Lab only.
$d = 'C:\RangeForge\zz6'
New-Item -ItemType Directory -Force $d | Out-Null
& compact /c $d | Out-Null
$utf16 = New-Object Text.UnicodeEncoding($false, $false)
foreach ($n in 900, 2000, 5000) {
    $l = (0..($n - 1) | ForEach-Object { 'LoadedModule[{0}]=C:\Windows\System32\mod{1:d3}-{2}.dll' -f $_, ($_ * 7919 % 997), $n })
    $f = "$d\t$n.bin"
    [IO.File]::WriteAllBytes($f, [byte[]](0xFF, 0xFE) + $utf16.GetBytes(($l -join "`r`n") + "`r`n"))
}
& fsutil volume flush C: | Out-Null
Start-Sleep -Seconds 3
foreach ($f in Get-ChildItem $d) {
    "== $($f.Name) $($f.Length) bytes"
    & fsutil file queryextents $f.FullName | ForEach-Object { $_.Trim() }
}
Remove-Item $d -Recurse -Force
