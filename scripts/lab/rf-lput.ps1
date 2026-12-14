<#
.SYNOPSIS
  Send one file to a Linux RangeForge host: an IAP tunnel to its SSH port and OpenSSH with
  the key gcloud keeps, the file on standard input (plink, which `gcloud compute ssh` drives
  on Windows, does not carry standard input).

.EXAMPLE
  .\rf-lput.ps1 -Instance rf-1a1a0fd2c8e-leo-lnx01 -Source D:\x\caarea-src.tgz -RemotePath caarea-src.tgz
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $Instance,
    [Parameter(Mandatory)] [string] $Source,
    [Parameter(Mandatory)] [string] $RemotePath,
    [string] $User = $env:USERNAME,
    [string] $Project = 'project-239e9680-1102-4329-a27',
    [string] $Zone = 'europe-west1-d'
)
$ErrorActionPreference = 'Stop'
$key = Join-Path $env:USERPROFILE '.ssh\google_compute_engine'
$listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
$listener.Start(); $Port = $listener.LocalEndpoint.Port; $listener.Stop()
$tunnelLog = Join-Path $env:TEMP "rf-tunnel-$Instance-$Port.log"
$gcloudArgs = "gcloud.cmd compute start-iap-tunnel $Instance 22 --local-host-port=localhost:$Port --zone=$Zone --project=$Project"
$tunnel = Start-Process -FilePath 'cmd.exe' -ArgumentList @('/c', $gcloudArgs) -PassThru -WindowStyle Hidden -RedirectStandardError $tunnelLog
try {
    $ready = $false
    for ($i = 0; $i -lt 60 -and -not $ready; $i++) {
        Start-Sleep -Milliseconds 500
        try { $c = [System.Net.Sockets.TcpClient]::new(); $c.Connect('127.0.0.1', $Port); $c.Close(); $ready = $true } catch { }
        if ($tunnel.HasExited) { throw "IAP tunnel exited: $(Get-Content $tunnelLog -Raw)" }
    }
    if (-not $ready) { throw "IAP tunnel did not open on port $Port" }
    $sshCmd = "ssh -i `"$key`" -o StrictHostKeyChecking=no -o UserKnownHostsFile=NUL -o LogLevel=ERROR -p $Port $User@127.0.0.1 `"cat > '$RemotePath'; sha256sum '$RemotePath'`" < `"$Source`""
    & cmd.exe /c $sshCmd
    if ($LASTEXITCODE -ne 0) { throw "ssh exit code $LASTEXITCODE" }
    "local sha256 $((Get-FileHash $Source -Algorithm SHA256).Hash.ToLower())"
}
finally {
    if ($tunnel -and -not $tunnel.HasExited) { & taskkill /PID $tunnel.Id /T /F 2>&1 | Out-Null }
    Remove-Item $tunnelLog -ErrorAction SilentlyContinue
}
