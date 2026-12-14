$csv = Get-ChildItem C:\RangeForge\live\carve-*.csv | Where-Object Name -notlike '*hunt*' | Sort-Object LastWriteTime | Select-Object -Last 1
$log = Get-ChildItem C:\RangeForge\live\carve-*.log | Sort-Object LastWriteTime | Select-Object -Last 1
"csv $($csv.Name) $($csv.Length) log $($log.Name)"
function Cut([string] $l, [int] $n) { if ($l.Length -gt $n) { $l.Substring(0, $n) } else { $l } }
"== log"
Select-String -Path $log.FullName -Pattern 'Windows artifacts|Carv|carved|scanned|WER|MPLog|PCA|could not|cannot|TM\.blf|regtrans|Extracted a total' | Select-Object -First 40 | ForEach-Object { Cut $_.Line.Trim() 420 }
foreach ($m in "rfcarved.exe", "rfpca", "rfmp0", "rfuser.exe") {
    $hits = @(Select-String -Path $csv.FullName -SimpleMatch $m)
    "== $m : $($hits.Count) line(s)"
    $hits | Select-Object -First 3 | ForEach-Object { Cut $_.Line 520 }
}
"== artifacts with carved in the name"
Import-Csv $csv.FullName | Where-Object { $_.artifact -like '*carved*' -or $_.state -eq 'carved' } | Group-Object { ($_.artifact -split ':carved')[0] } | Sort-Object Count -Descending | Select-Object -First 25 | ForEach-Object { "$($_.Count) $($_.Name)" }
"== wer rows"
Import-Csv $csv.FullName | Where-Object { $_.artifact -like 'wer*' } | ForEach-Object { Cut "$($_.timestamp) [$($_.artifact)] [$($_.state)] user=[$($_.subject_username)] $($_.processname) :: $($_.commandline)" 260 }
