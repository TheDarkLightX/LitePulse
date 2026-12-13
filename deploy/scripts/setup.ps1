# One-command startup of the PulseChain Lite RPC:
#   .\scripts\setup.ps1 [-Lan] [-Proxy] [-Consensus lighthouse|prysm] [-NoWait] [-Startup Manual|Once|Auto]
# Experimental validator modes (blocks not yet validated within the slot):
#   .\scripts\setup.ps1 -Mode validator|full -ExperimentalValidator [-Validator]
param(
    [ValidateSet("rpc", "validator", "full")] [string]$Mode = "rpc",
    [ValidateSet("lighthouse", "prysm")] [string]$Consensus = "lighthouse",
    [switch]$Lan,
    [switch]$Proxy,
    [switch]$Validator,
    [switch]$ExperimentalValidator,
    [switch]$NoWait,
    [int]$WaitMinutes = 20,
    [ValidateSet("Manual", "Once", "Auto")] [string]$Startup
)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

. "$PSScriptRoot\require-docker.ps1"

$experimental = $Mode -ne "rpc" -or $Validator
if ($experimental -and -not $ExperimentalValidator) {
    Stop-WithMessage "Validator modes are disabled in this release (blocks are not validated fast enough over p2p yet). Use the default rpc mode, or add -ExperimentalValidator to run them anyway."
}
if ($Validator -and $Mode -eq "rpc") {
    Stop-WithMessage "-Validator needs -Mode validator or -Mode full."
}
Assert-Docker

$profiles = @($Consensus)
if ($Proxy) { $profiles += "proxy" }
if ($Validator) { $profiles += $(if ($Consensus -eq "prysm") { "validator-prysm" } else { "validator" }) }

$EnvFile = Join-Path $Root ".env"
$envText = Get-Content $EnvFile -Raw
function Set-EnvValue([string]$key, [string]$value) {
    if ($script:envText -match "(?m)^$key=") {
        $script:envText = [regex]::Replace($script:envText, "(?m)^$key=.*$", "$key=$value")
    } else {
        $script:envText = $script:envText.TrimEnd() + "`n$key=$value`n"
    }
}
# A named Docker Desktop volume lives in a VM. Only label a host disk
# when the bind mount resolves to a single identifiable physical disk.
$dataDir = if ($env:DATA_DIR) { $env:DATA_DIR } else {
    ([regex]::Match($envText, "(?m)^DATA_DIR=(.*)$").Groups[1].Value).Trim()
}
if (-not $dataDir) { $dataDir = "./data" }
$kind = "unknown (may be SSD)"
if ($dataDir -match '^(\.|/|[A-Za-z]:)' -and -not $env:DOCKER_HOST) {
    try {
        $drive = [IO.Path]::GetPathRoot($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($dataDir))
        $disk = Get-Partition -DriveLetter $drive[0] -ErrorAction Stop | Get-Disk -ErrorAction Stop
        if ($disk.SerialNumber) {
            $physical = @(Get-PhysicalDisk -ErrorAction Stop | Where-Object { $_.SerialNumber -eq $disk.SerialNumber })
            if ($physical.Count -eq 1 -and $physical[0].MediaType -in @("SSD", "HDD")) {
                $kind = [string]$physical[0].MediaType
            }
        }
    } catch { $kind = "unknown (may be SSD)" }
}
Write-Warning "Chain data in $dataDir on $kind storage. Continuous writes can wear out an SSD even with a small database."
Write-Warning "An earlier 1,000 MiB Docker test wrote 434 GB in 47.6 hours. Your rate may differ."
if (-not $Startup) {
    $Startup = "Manual"
    if (-not [Console]::IsInputRedirected -and -not [Console]::IsOutputRedirected) {
        Write-Host "Manual leaves services stopped (stops an existing stack). Once runs in the background until stopped or rebooted."
        Write-Host "Auto runs now and when Docker restarts unless stopped."
        try {
            $answer = Read-Host "Type Manual, Once or Auto [Manual]"
            if ($answer -in @("Once", "Auto")) { $Startup = $answer }
        } catch { $Startup = "Manual" }
    }
}
$env:LITEPULSE_RESTART = if ($Startup -eq "Auto") { "unless-stopped" } else { "no" }
# Stop all previous profiles before replacing the selection in .env.
$previous = if ($env:COMPOSE_PROFILES) { $env:COMPOSE_PROFILES } else {
    ([regex]::Match($envText, "(?m)^COMPOSE_PROFILES=(.*)$").Groups[1].Value).Trim()
}
if ($Startup -eq "Manual" -or $previous -ne ($profiles -join ",")) {
    docker compose -f docker-compose.yml -f docker-compose.litepulse.yml --profile '*' stop
    if ($LASTEXITCODE -ne 0) { Stop-WithMessage "Could not stop the previous stack. Settings are unchanged." }
}
$env:COMPOSE_PROFILES = $profiles -join ","
Set-EnvValue "LITEPULSE_RESTART" $env:LITEPULSE_RESTART
Set-EnvValue "PULSELITE_MODE" $Mode
Set-EnvValue "PULSELITE_EXPERIMENTAL_VALIDATOR" $(if ($experimental) { "true" } else { "false" })
Set-EnvValue "LIGHTHOUSE_EXTRA_FLAGS" $(if ($experimental) { "" } else { "--disable-deposit-contract-sync" })
if (-not $experimental -and $envText -match "(?m)^LH_DB_BUDGET_MB=0\r?$") {
    Set-EnvValue "LH_DB_BUDGET_MB" "2000"
}
Set-EnvValue "COMPOSE_PROFILES" ($profiles -join ",")
Set-EnvValue "RPC_BIND" $(if ($Lan) { "0.0.0.0" } else { "127.0.0.1" })
[IO.File]::WriteAllText($EnvFile, $envText)

# A host-path DATA_DIR gets its JWT here; a named volume gets it from pulselite.
if ($dataDir -match '^(\.|/|[A-Za-z]:)') {
    $DataPath = if ([IO.Path]::IsPathRooted($dataDir)) { $dataDir } else { Join-Path $Root $dataDir }
    New-Item -ItemType Directory -Force -Path $DataPath | Out-Null
    $Jwt = Join-Path $DataPath "jwt.hex"
    if (-not (Test-Path $Jwt) -or (Get-Item $Jwt).Length -eq 0) {
        $bytes = New-Object byte[] 32
        [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
        [IO.File]::WriteAllText($Jwt, (($bytes | ForEach-Object { $_.ToString("x2") }) -join ""))
        Write-Host "Created shared JWT secret $Jwt"
    }
}

if ($Startup -eq "Manual") {
    docker compose create --build
    if ($LASTEXITCODE -ne 0) { Stop-WithMessage "Could not prepare the containers." }
    Write-Host "Configured and stopped. Automatic startup is off. Run 'docker compose up -d' to start."
    exit 0
}
Write-Host "Stop with 'docker compose stop'. Restart policy: $env:LITEPULSE_RESTART"
Write-Host "Starting PulseChain Lite: mode=$Mode consensus=$Consensus profiles=$($profiles -join ',')"
docker compose up -d --build
if ($LASTEXITCODE -ne 0) { Stop-WithMessage "Starting the containers failed (see the messages above). Fix the problem and run setup again." }

$port = ([regex]::Match($envText, "(?m)^RPC_PORT=(\d+)").Groups[1].Value)
if (-not $port) { $port = "8545" }
$url = "http://127.0.0.1:$port"
Write-Host ""
Write-Host "Dashboard + RPC: $url  (open it in a browser)"
if ($Lan) { Write-Host "From other devices: http://<this-computer's-LAN-IP>:$port" }
if ($NoWait) { exit 0 }

Write-Host "Waiting for the node to become ready (Ctrl+C to stop waiting; the node keeps running)..."
$deadline = (Get-Date).AddMinutes($WaitMinutes)
$last = ""
while ((Get-Date) -lt $deadline) {
    try {
        $s = Invoke-RestMethod -TimeoutSec 5 "$url/api/status"
    } catch {
        $s = $null
    }
    if ($s -and $s.ready) {
        Write-Host ""
        Write-Host "READY: serving verified state and accepting transactions." -ForegroundColor Green
        Write-Host "Wallet settings: RPC URL $url | Chain ID 369 | Symbol PLS | Explorer https://scan.pulsechain.com"
        exit 0
    }
    $msg = if ($s) { $s.summary } else { "starting containers..." }
    if ($msg -ne $last) { Write-Host ("  [{0}] {1}" -f (Get-Date -Format HH:mm:ss), $msg); $last = $msg }
    Start-Sleep -Seconds 5
}
Write-Host "Not ready after $WaitMinutes minutes; it may still be syncing. Check $url or 'docker compose logs -f'." -ForegroundColor Yellow
