$csv = Get-ChildItem C:\RangeForge\live\dev-srv01-*.csv | Sort-Object LastWriteTime | Select-Object -Last 1
"csv $($csv.Name)"
foreach ($m in 'rf.dotted.task', 'rf-start.lnk', 'rf-desk.lnk', 'rfuser.exe', 'rfcarved', 'rfpca') {
    $hits = Select-String -Path $csv.FullName -SimpleMatch $m
    "== $m : $(@($hits).Count) line(s)"
    $hits | Select-Object -First 2 | ForEach-Object { $l = $_.Line; if ($l.Length -gt 420) { $l = $l.Substring(0, 420) }; $l }
}
"== wer rows"
Select-String -Path $csv.FullName -Pattern '^"[^"]*","[^"]*","wer' | Select-Object -First 6 | ForEach-Object { $l = $_.Line; if ($l.Length -gt 300) { $l = $l.Substring(0, 300) }; $l }
"== wer files staged"
Get-ChildItem C:\RangeForge\live\stage-* -Directory | Sort-Object Name | Select-Object -Last 1 | ForEach-Object { Get-ChildItem $_.FullName -Recurse -Filter Report.wer | ForEach-Object { "$($_.Length) $($_.FullName.Substring($_.FullName.IndexOf('partition_0')))" } }
"== warnings in the log"
$log = Get-ChildItem C:\RangeForge\live\caarea-live-*.log | Sort-Object LastWriteTime | Select-Object -Last 1
Select-String -Path $log.FullName -Pattern 'could not|cannot|not read|left out|skipp|Unknown|Linux' | Select-Object -First 15 | ForEach-Object { $l = $_.Line.Trim(); if ($l.Length -gt 260) { $l = $l.Substring(0, 260) }; $l }
"== hosts"
Import-Csv $csv.FullName | Group-Object computer | Sort-Object Count -Descending | Select-Object -First 6 | ForEach-Object { "$($_.Count) $($_.Name)" }
