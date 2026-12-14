$st = Get-ChildItem C:\RangeForge\live\carve-* -Directory | Sort-Object Name | Select-Object -Last 1
$mp = Get-ChildItem $st.FullName -Recurse -File | Where-Object { $_.Name -like 'MPLog-*' -or $_.Name -like 'MPDetection-*' }
$mp | ForEach-Object { "$($_.Length) $($_.FullName.Substring($st.FullName.Length))" }
Remove-Item C:\RangeForge\live\mp3.zip -Force -ErrorAction SilentlyContinue
Compress-Archive -Path $mp.FullName -DestinationPath C:\RangeForge\live\mp3.zip -Force
"zip $((Get-Item C:\RangeForge\live\mp3.zip).Length)"
Get-ChildItem "$($st.FullName)\live_C\carved" -Directory | Where-Object Name -notlike 'hive*' | ForEach-Object { $_.Name } | Select-Object -First 20
