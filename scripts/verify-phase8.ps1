<#
.SYNOPSIS
Phase 8 end-to-end verification against a REAL isolated `freenet network` gateway node
(NOT `freenet local`), real compiled contracts + `user-delegate v0.2`, and real headless
Chromium browser (Playwright).
#>
[CmdletBinding()]
param(
    [int]$WsPort = 7511,
    [int]$NetPort = 31339
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$freenetBin = Join-Path $env:LOCALAPPDATA "Freenet\bin\freenet.exe"
$fdevBin = Join-Path $env:LOCALAPPDATA "Freenet\bin\fdev.exe"
if (-not (Test-Path $freenetBin)) { throw "freenet.exe not found at $freenetBin" }
if (-not (Test-Path $fdevBin)) { throw "fdev.exe not found at $fdevBin" }

$runRoot = Join-Path $repoRoot ".verify-tmp\phase8-e2e"
if (Test-Path $runRoot) { Remove-Item -Recurse -Force $runRoot }
$cfgDir = Join-Path $runRoot "node\config"
$dataDir = Join-Path $runRoot "node\data"
$logDir = Join-Path $runRoot "node\logs"
New-Item -ItemType Directory -Force -Path $cfgDir, $dataDir, $logDir | Out-Null

# 1. Build UI + run Vitest unit tests
Write-Host "[verify-phase8] Building UI and running Vitest suite..."
& npm run build --prefix (Join-Path $repoRoot "ui")
if ($LASTEXITCODE -ne 0) { throw "UI build failed" }
& npm test --prefix (Join-Path $repoRoot "ui")
if ($LASTEXITCODE -ne 0) { throw "UI Vitest failed" }

# 2. Build real WASMs for layer, spatial-bucket, user-delegate v0.2
$wasmOut = Join-Path $runRoot "wasms"
& (Join-Path $PSScriptRoot "build-contracts.ps1") -Kind "contract" -Name "layer" -TargetDir (Join-Path $runRoot "t-layer") -OutDir $wasmOut
& (Join-Path $PSScriptRoot "build-contracts.ps1") -Kind "contract" -Name "spatial-bucket" -TargetDir (Join-Path $runRoot "t-sb") -OutDir $wasmOut
& (Join-Path $PSScriptRoot "build-contracts.ps1") -Kind "delegate" -Name "user-delegate" -TargetDir (Join-Path $runRoot "t-del") -OutDir $wasmOut

# 3. Build e2e-real-node client
Write-Host "[verify-phase8] Building tools/e2e-real-node..."
Push-Location (Join-Path $repoRoot "tools\e2e-real-node")
try {
    & cargo build --release --locked --offline
    if ($LASTEXITCODE -ne 0) { throw "e2e-real-node build failed" }
} finally {
    Pop-Location
}
$e2eExe = Join-Path $repoRoot "tools\e2e-real-node\target\release\geolattice-e2e-real-node.exe"

# 4. Start isolated REAL `freenet network` gateway node (NOT `freenet local`)
Write-Host "[verify-phase8] Starting isolated freenet network gateway on ws=$WsPort net=$NetPort..."
$nodeArgs = @(
    "network",
    "--is-gateway",
    "--skip-load-from-network",
    "--network-port", "$NetPort",
    "--public-network-address", "127.0.0.1",
    "--public-network-port", "$NetPort",
    "--ws-api-port", "$WsPort",
    "--config-dir", $cfgDir,
    "--data-dir", $dataDir,
    "--log-dir", $logDir
)
$nodeProc = Start-Process -FilePath $freenetBin -ArgumentList $nodeArgs -PassThru -NoNewWindow `
    -RedirectStandardOutput (Join-Path $logDir "stdout.log") `
    -RedirectStandardError (Join-Path $logDir "stderr.log")

try {
    # Wait for HTTP/WS port to accept connections (up to 30s)
    $ready = $false
    for ($i = 0; $i -lt 60; $i++) {
        if ($nodeProc.HasExited) {
            Get-Content (Join-Path $logDir "stderr.log") -ErrorAction SilentlyContinue | Write-Host
            throw "freenet node exited prematurely with code $($nodeProc.ExitCode)"
        }
        try {
            $resp = Invoke-WebRequest -Uri "http://127.0.0.1:$WsPort/" -TimeoutSec 1 -UseBasicParsing -ErrorAction Stop
            if ($resp.StatusCode -eq 200) { $ready = $true; break }
        } catch {
            Start-Sleep -Milliseconds 500
        }
    }
    if (-not $ready) { throw "Timed out waiting for freenet node on port $WsPort" }
    Write-Host "[verify-phase8] Isolated freenet network node is LIVE on http://127.0.0.1:$WsPort/"

    # 5. Live Rust WebApi E2E: PUT/UPDATE/GET Layer + SpatialBucket + RegisterDelegate user-delegate v0.3
    & $e2eExe `
        "ws://127.0.0.1:$WsPort/v1/contract/command?encodingProtocol=native" `
        (Join-Path $wasmOut "layer.wasm") `
        (Join-Path $wasmOut "spatial-bucket.wasm") `
        (Join-Path $wasmOut "user-delegate.wasm")
    if ($LASTEXITCODE -ne 0) { throw "e2e-real-node failed" }

    # Verify in live Freenet node logs that user-delegate instantiated cleanly (0 unknown imports)
    # and explicitly logged fail-closed "unauthorized delegate origin"!
    Start-Sleep -Milliseconds 300
    $unknownImports = Get-ChildItem $logDir -File | Select-String -Pattern "unknown import"
    if ($unknownImports) {
        $unknownImports | Write-Host
        throw "Wasmtime instantiation failed with unknown import!"
    }
    $originDenied = Get-ChildItem $logDir -File | Select-String -Pattern "unauthorized delegate origin"
    if (-not $originDenied) {
        Get-ChildItem $logDir -File | ForEach-Object { Get-Content $_.FullName -Tail 20 } | Write-Host
        throw "Expected live Wasmtime user-delegate to log 'unauthorized delegate origin'!"
    }
    Write-Host "[verify-phase8] OK: Live Freenet node Wasmtime instantiated user-delegate v0.3 (0 unknown imports) and logged fail-closed 'unauthorized delegate origin'."

    # 6. Real Chromium browser E2E against built ui/dist + live node
    Push-Location (Join-Path $repoRoot "ui")
    try {
        & node "tests\e2e-browser.mjs" "http://127.0.0.1:$WsPort"
        if ($LASTEXITCODE -ne 0) { throw "Playwright browser E2E failed" }
    } finally {
        Pop-Location
    }

    Write-Host "[verify-phase8] ALL PHASE 8 REAL-NODE + REAL-BROWSER E2E GATES PASSED."
} finally {
    if ($nodeProc -and -not $nodeProc.HasExited) {
        Write-Host "[verify-phase8] Stopping isolated freenet node (PID=$($nodeProc.Id))..."
        Stop-Process -Id $nodeProc.Id -Force -ErrorAction SilentlyContinue
    }
}
