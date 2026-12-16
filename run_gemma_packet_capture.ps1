param(
    [string]$Model = 'gemma-4-26b-a4b-it',
    [string]$OutputRoot = (Join-Path $PSScriptRoot 'runs'),
    [ValidateSet('WiFi', 'USB')]
    [string]$Network = 'WiFi'
)

$ErrorActionPreference = 'Stop'
$principal = [Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'PktMon packet capture requires an Administrator PowerShell window.'
}
$keyFile = Join-Path $PSScriptRoot '.env'
if (-not (Test-Path -LiteralPath $keyFile)) { throw "Missing key file: $keyFile" }
if ($Model -notmatch '^[a-zA-Z0-9._-]+$') {
    throw 'Model contains unsupported characters.'
}

$runId = Get-Date -Format 'yyyyMMdd_HHmmss'
$runDir = Join-Path $OutputRoot $runId
New-Item -ItemType Directory -Force -Path $runDir | Out-Null
$etl = Join-Path $runDir 'packets.etl'
$pcap = Join-Path $runDir 'packets.pcapng'
$csv = Join-Path $runDir 'events.csv'
$log = Join-Path $runDir 'run_info.txt'
$url = "https://generativelanguage.googleapis.com/v1beta/models/$($Model):streamGenerateContent?alt=sse"

"model=$Model`nnetwork=$Network`nrequest_start_utc=$([DateTime]::UtcNow.ToString('o'))" | Set-Content -LiteralPath $log -Encoding UTF8
$started = $false
$clientExitCode = -1
try {
    & pktmon start --capture --comp nics --pkt-size 0 --file-name $etl
    if ($LASTEXITCODE -ne 0) { throw "PktMon start failed (exit $LASTEXITCODE)." }
    $started = $true
    Start-Sleep -Seconds 1
    & python (Join-Path $PSScriptRoot 'capture_sse_timing.py') --url $url --body-file (Join-Path $PSScriptRoot 'gemma_request.json') --gemini-key-file $keyFile --gemini-key-name Google_key --output $csv
    $clientExitCode = $LASTEXITCODE
} finally {
    if ($started) {
        & pktmon stop
    }
    "request_end_utc=$([DateTime]::UtcNow.ToString('o'))`nclient_exit_code=$clientExitCode" | Add-Content -LiteralPath $log -Encoding UTF8
}
if ($started) {
    & pktmon etl2pcap $etl --out $pcap
    if ($LASTEXITCODE -ne 0) { throw "PktMon conversion failed (exit $LASTEXITCODE). ETL remains at $etl" }
    if ($Network -eq 'WiFi') {
        $wifiPcap = Join-Path $runDir 'packets_wifi.pcapng'
        & python (Join-Path $PSScriptRoot 'fix_pktmon_wifi_pcapng.py') $pcap $wifiPcap
        if ($LASTEXITCODE -eq 0) { Write-Host "Saved Wi-Fi-decodable packets: $wifiPcap" }
    } else {
        Write-Host 'USB mode: kept the original pcapng; Wi-Fi frame conversion was skipped.'
    }
}
if ($clientExitCode -ne 0) { throw "Gemma client failed (exit $clientExitCode). Capture remains at $runDir" }
Write-Host "Saved SSE events: $csv"
Write-Host "Saved real packets: $pcap"
