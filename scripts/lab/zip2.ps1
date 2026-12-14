$st = Get-ChildItem C:\RangeForge\live\stage-* -Directory | Sort-Object Name | Select-Object -Last 1
Remove-Item C:\RangeForge\live\wer2.zip -Force -ErrorAction SilentlyContinue
Compress-Archive -Path "$($st.FullName)\live_C\live\partition_0\WER" -DestinationPath C:\RangeForge\live\wer2.zip -Force
"zip $((Get-Item C:\RangeForge\live\wer2.zip).Length)"
