# One-command start of LitePulse and lighthouse-pulse in Docker:
#   .\scripts\setup.ps1 [-Lan] [-Proxy] [-Build] [-NoWait | -WaitMinutes N]
#     -Lan            also answer other devices on your network (no token; never forward it to the internet)
#     -Proxy          one endpoint on 127.0.0.1:8080: JSON-RPC at /, Beacon API at /eth/...
#     -Build          build LitePulse from this checkout instead of pulling the published image
#     -NoWait         start and return without waiting for readiness
#     -WaitMinutes N  stop waiting after N minutes (default 0: wait until ready; Ctrl+C stops waiting)
# Opt-in: the Go service LitePulse was forked from (DevJuyoung's PulseChain Lite RPC) in its place:
#   .\scripts\setup.ps1 -Go [-Lan] [-Proxy] [-NoWait | -WaitMinutes N]
# and its experimental validator modes (blocks not yet validated within the slot):
#   .\scripts\setup.ps1 -Go -Mode validator|full -ExperimentalValidator [-Validator]
# On Windows, double-click setup.cmd (in the folder above) to run this script.
param(
    [ValidateSet("rpc", "validator", "full")] [string]$Mode = "rpc",
    # lighthouse-pulse is the only consensus client; the parameter stays for older command lines.
    [ValidateSet("lighthouse")] [string]$Consensus = "lighthouse",
    [switch]$Go,
    [switch]$Build,
    [switch]$Lan,
    [switch]$Proxy,
    [switch]$Validator,
    [switch]$ExperimentalValidator,
    [switch]$NoWait,
    # 0 waits until ready: the time to the first verified read has no measured upper bound
    # (crates/litepulse/QUICKSTART.md, "How long it takes"), so a limit is the caller's choice.
    [ValidateRange(0, [int]::MaxValue)] [int]$WaitMinutes = 0
)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

. "$PSScriptRoot\require-docker.ps1"

$experimental = $Mode -ne "rpc" -or $Validator
if ($experimental -and -not $Go) {
    Stop-WithMessage "Validator modes belong to the Go service. Add -Go to run it in LitePulse's place."
}
if ($experimental -and -not $ExperimentalValidator) {
    Stop-WithMessage "Validator modes are disabled in this release (blocks are not validated fast enough over p2p yet). Use the default rpc mode, or add -ExperimentalValidator to run them anyway."
}
if ($Validator -and $Mode -eq "rpc") {
    Stop-WithMessage "-Validator needs -Mode validator or -Mode full."
}
if ($Build -and $Go) {
    Stop-WithMessage "-Build applies to LitePulse; the Go service is always built from this checkout."
}
Assert-Docker

# Before 0.2.1 this stack ran as the Compose project "pulselite", whose containers hold the same ports.
$earlier = & docker ps -q --filter "label=com.docker.compose.project=pulselite"
if ($earlier) {
    Stop-WithMessage "The earlier stack (Compose project `"pulselite`") is still running and holds the same ports. Stop it with`n  docker compose -p pulselite down`n(its data volume is kept), then run setup again."
}

$profiles = @($(if ($Go) { "go" } else { "litepulse" }))
if ($Proxy) { $profiles += "proxy" }
if ($Validator) { $profiles += "validator" }

$EnvFile = Join-Path $Root ".env"
$envText = Get-Content $EnvFile -Raw
function Set-EnvValue([string]$key, [string]$value) {
    if ($script:envText -match "(?m)^$key=") {
        $script:envText = [regex]::Replace($script:envText, "(?m)^$key=.*$", "$key=$value")
    } else {
        $script:envText = $script:envText.TrimEnd() + "`n$key=$value`n"
    }
}
Set-EnvValue "PULSELITE_MODE" $Mode
Set-EnvValue "PULSELITE_EXPERIMENTAL_VALIDATOR" $(if ($experimental) { "true" } else { "false" })
Set-EnvValue "LIGHTHOUSE_EXTRA_FLAGS" $(if ($experimental) { "" } else { "--disable-deposit-contract-sync" })
Set-EnvValue "LH_FRESH_START" $(if ($experimental) { "false" } else { "true" })
Set-EnvValue "LH_DB_BUDGET_MB" $(if ($experimental) { "0" } else { "2000" })
Set-EnvValue "COMPOSE_PROFILES" ($profiles -join ",")
Set-EnvValue "COMPOSE_PATH_SEPARATOR" ","
Set-EnvValue "COMPOSE_FILE" $(if ($Build) { "docker-compose.yml,docker-compose.source.yml" } else { "docker-compose.yml" })
Set-EnvValue "RPC_BIND" $(if ($Lan) { "0.0.0.0" } else { "127.0.0.1" })
[IO.File]::WriteAllText($EnvFile, $envText)

# Compose leaves the services of profiles no longer selected running. Stop and remove them, so that, for
# example, the Go service does not keep LitePulse's port.
$unused = @($(if ($Go) { "litepulse" } else { "execution" }))
if (-not $Proxy) { $unused += "proxy" }
if (-not $Validator) { $unused += "validator" }
& {
    $ErrorActionPreference = "SilentlyContinue" # docker writes progress to stderr
    $saved = $env:COMPOSE_PROFILES
    $env:COMPOSE_PROFILES = "litepulse,go,proxy,validator"
    $null = & docker compose rm --stop --force @unused 2>&1
    $env:COMPOSE_PROFILES = $saved
}

$up = @("compose", "up", "-d", "--remove-orphans")
if ($Go -or $Build) { $up += "--build" }
$service = if ($Go) { "the Go service" } else { "LitePulse" }
$source = if ($Go -or $Build) { "built from this checkout" } else { "the published image" }
Write-Host "Starting $service ($source) with lighthouse-pulse: profiles=$($profiles -join ',')"
& docker @up
if ($LASTEXITCODE -ne 0) {
    if (-not $Go -and -not $Build) {
        Stop-WithMessage "Starting the containers failed (see the messages above). If the LitePulse image could not be downloaded, check the connection, or build it from this checkout with -Build. Then run setup again."
    }
    Stop-WithMessage "Starting the containers failed (see the messages above). Fix the problem and run setup again."
}

$port = ([regex]::Match($envText, "(?m)^RPC_PORT=(\d+)").Groups[1].Value)
if (-not $port) { $port = "8545" }
$url = "http://127.0.0.1:$port"
Write-Host ""
Write-Host "Dashboard + RPC: $url  (open it in a browser)"
if ($Lan) {
    Write-Host "From other devices: http://<this-computer's-LAN-IP>:$port"
    Write-Host "Anyone on your network can use it, without a token. Never forward this port to the internet." -ForegroundColor Yellow
}
if ($NoWait) { exit 0 }

if ($WaitMinutes -gt 0) {
    Write-Host "Waiting up to $WaitMinutes minutes for the node to become ready (Ctrl+C stops waiting; the node keeps running)..."
    $deadline = (Get-Date).AddMinutes($WaitMinutes)
} else {
    Write-Host "Waiting for the node to become ready. A first start can take minutes or longer (Ctrl+C stops waiting; the node keeps running)..."
    $deadline = [datetime]::MaxValue
}
# LitePulse's own readiness cadence (crates/litepulse/src/status.rs, STATUS_POLL_INTERVAL, taken from the
# Go service): a poll every 5 s, each request allowed one interval.
$pollSeconds = 5
$last = ""
while ((Get-Date) -lt $deadline) {
    try {
        $s = Invoke-RestMethod -TimeoutSec $pollSeconds "$url/api/status"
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
    Start-Sleep -Seconds $pollSeconds
}
Write-Host "Not ready after $WaitMinutes minutes; it may still be syncing. Check $url or 'docker compose logs -f'." -ForegroundColor Yellow
exit 1
