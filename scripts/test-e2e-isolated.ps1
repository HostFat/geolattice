<#
.SYNOPSIS
  Isolated Ephemeral-Node E2E Runner for GeoLattice.
  Starts a completely isolated temporary Freenet node (--skip-load-from-network) on localhost
  so running mobile, stress, live, and heavy E2E gates NEVER pollutes the user's primary
  Freenet node (port 7509), NEVER modifies their user-delegate workspace, and NEVER publishes
  test contracts onto the public Freenet network.
.PARAMETER Suite
  Which E2E gates to run: "all" (default) or any comma-separated subset of mobile,stress,live,heavy.
#>
[CmdletBinding()]
param(
    [int]$WsPort = 17511,
    [int]$P2pPort = 31411,
    [string]$Suite = "all"
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$StateDir = Join-Path $env:APPDATA "geolattice"
$RunId = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
$TmpRoot = Join-Path $env:TEMP "geolattice-e2e-iso-$RunId"

$WebappState = Join-Path $StateDir "webapp.state"
$WebappParams = Join-Path $StateDir "webapp.parameters"
$WebContainerWasm = Join-Path $StateDir "web.contract.wasm"
$ContractIdFile = Join-Path $StateDir "contract-id.txt"

foreach ($req in @($WebappState, $WebappParams, $WebContainerWasm, $ContractIdFile)) {
    if (-not (Test-Path $req)) {
        throw "Missing deployed WebContainer artifact: $req. Run scripts/deploy-freenet.ps1 first."
    }
}
$WebappId = (Get-Content $ContractIdFile -Raw).Trim()

# Prefer the exact running freenet.exe binary (e.g. latest 0.2.177+), falling back to PATH
$FreenetBin = $env:FREENET_BIN
if (-not $FreenetBin) {
    $runningProc = Get-Process freenet -ErrorAction SilentlyContinue | Where-Object { $_.Path } | Select-Object -First 1
    if ($runningProc -and (Test-Path $runningProc.Path)) {
        $FreenetBin = $runningProc.Path
    } else {
        $FreenetBin = (Get-Command freenet -ErrorAction Stop).Source
    }
}
$FreenetVerStr = (& $FreenetBin --version | Select-Object -First 1)
Write-Host "[e2e-isolated] Using Freenet binary: $FreenetBin ($FreenetVerStr)"
$supportsGeoBridge = $false
if ($FreenetVerStr -match "(\d+)\.(\d+)\.(\d+)") {
    $maj = [int]$Matches[1]; $min = [int]$Matches[2]; $pat = [int]$Matches[3]
    if ($maj -gt 0 -or $min -gt 2 -or ($min -eq 2 -and $pat -ge 178)) { $supportsGeoBridge = $true }
}

$allSuites = @(
    @{ Name = "basemap"; Script = "ui\tests\e2e-basemap-freenet.mjs" },
    @{ Name = "mobile";  Script = "ui\tests\e2e-mobile-audit.mjs" },
    @{ Name = "stress";  Script = "ui\tests\e2e-stress-freenet.mjs" },
    @{ Name = "live";    Script = "ui\tests\e2e-live-freenet.mjs" },
    @{ Name = "heavy";   Script = "ui\tests\e2e-heavy-freenet.mjs" }
)
$gpsSuite = @{ Name = "gps"; Script = "ui\tests\e2e-gps-freenet.mjs" }
$selected = if ($Suite -eq "all") {
    if ($supportsGeoBridge) { @($gpsSuite) + $allSuites } else { $allSuites }
} else {
    $wanted = $Suite.Split(",") | ForEach-Object { $_.Trim().ToLowerInvariant() }
    (@($gpsSuite) + $allSuites) | Where-Object { $wanted -contains $_.Name }
}
if (-not $selected -or $selected.Count -eq 0) {
    throw "No matching suites for -Suite '$Suite'. Valid names: gps, basemap, mobile, stress, live, heavy, all."
}

$proc = $null
try {
    New-Item -ItemType Directory -Path "$TmpRoot\cfg","$TmpRoot\data","$TmpRoot\log" -Force | Out-Null

    Write-Host "[e2e-isolated] Starting isolated ephemeral Freenet node (WS=127.0.0.1:$WsPort, P2P=127.0.0.1:$P2pPort, offline from public network)..."
    $proc = Start-Process -FilePath $FreenetBin -ArgumentList @(
        "network",
        "--is-gateway",
        "--skip-load-from-network",
        "--ws-api-address", "127.0.0.1",
        "--ws-api-port", "$WsPort",
        "--network-address", "127.0.0.1",
        "--network-port", "$P2pPort",
        "--public-network-address", "127.0.0.1",
        "--public-network-port", "$P2pPort",
        "--config-dir", "$TmpRoot\cfg",
        "--data-dir", "$TmpRoot\data",
        "--log-dir", "$TmpRoot\log",
        "--log-level", "warn",
        "--transport-snapshot-interval-secs", "0"
    ) -PassThru -NoNewWindow

    $ready = $false
    for ($i = 0; $i -lt 40; $i++) {
        Start-Sleep -Milliseconds 500
        try {
            $null = Invoke-WebRequest -Uri "http://127.0.0.1:$WsPort/" -TimeoutSec 2 -UseBasicParsing -ErrorAction Stop
            $ready = $true
            break
        } catch {
            if ($_.Exception.Response) { $ready = $true; break }
        }
    }
    if (-not $ready) { throw "Isolated Freenet node did not become ready on port $WsPort" }

    Write-Host "[e2e-isolated] Publishing GeoLattice WebContainer ($WebappId) onto isolated node (port $WsPort)..."
    & fdev --port $WsPort publish --code $WebContainerWasm --parameters $WebappParams contract --state $WebappState
    if ($LASTEXITCODE -ne 0) { throw "fdev publish to isolated node failed ($LASTEXITCODE)" }

    $basemapManifest = Join-Path $RepoRoot ".verify-tmp\basemap-b\manifest.json"
    if (Test-Path $basemapManifest) {
        Write-Host "[e2e-isolated] Publishing London-region Tier B HD basemap tiles + 73k global search chunks onto isolated node (port $WsPort)..."
        & node (Join-Path $RepoRoot "scripts\publish-basemap-freenet.mjs") --port $WsPort --only-region "51.5,-0.1"
        if ($LASTEXITCODE -ne 0) { throw "publish-basemap-freenet to isolated node failed ($LASTEXITCODE)" }
    }

    $env:GEOLATTICE_NODE_PORT = "$WsPort"
    $env:GEOLATTICE_LIVE_URL = "http://127.0.0.1:$WsPort/v1/contract/web/$WebappId/"

    $idx = 0
    foreach ($s in $selected) {
        $idx++
        Write-Host "=== [$idx/$($selected.Count)] $($s.Name) ($($s.Script)) on isolated port $WsPort ==="
        node (Join-Path $RepoRoot $s.Script)
        if ($LASTEXITCODE -ne 0) {
            throw "Isolated E2E suite '$($s.Name)' failed with exit code $LASTEXITCODE"
        }
    }

    Write-Host "[e2e-isolated] SUCCESS! All $($selected.Count) E2E gate(s) passed on isolated ephemeral node (port 7509 & public Freenet untouched)!"
} finally {
    Remove-Item Env:\GEOLATTICE_NODE_PORT -ErrorAction SilentlyContinue
    Remove-Item Env:\GEOLATTICE_LIVE_URL -ErrorAction SilentlyContinue
    if ($proc -and -not $proc.HasExited) {
        Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
    }
    Start-Sleep -Milliseconds 500
    Remove-Item -Recurse -Force $TmpRoot -ErrorAction SilentlyContinue
}
