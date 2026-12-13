<#
.SYNOPSIS
Phase 9 final pre-publish gate:
1. Build UI (`tsc --noEmit && vite build`), run Vitest suite, and run strict Zero-CDN audit.
2. Build real reproducible WASMs for `layer`, `maintainer-registry`, `deny-shard`, `user-delegate`.
3. Start an isolated REAL `freenet network` gateway (`ws=7512`, `net=31340`).
4. Run `tools/phase9-upgrade-e2e`:
   - Live `v1.0 -> v1.1` `LayerContract` upgrade via `freenet-migrate::ProbeDriver` + interrupted migration retry.
   - `user-delegate` `v1.0 -> v1.1` upgrade (Ed25519 + ML-KEM-768 PQ) + interrupted re-import (`AlreadyMigrated`) + live RegisterDelegate.
   - Live Denylist Genesis Ceremony (`MaintainerRegistryContract` epoch 0 -> 1 + `DenyShardContract` Hard entry + 2-sig revocation).
5. Verify 0 `unknown import` errors in live node logs.
6. Run real Chromium Playwright smoke test (`ui/tests/e2e-browser.mjs`) including Author/Source/Denylist transparency modal.
#>
[CmdletBinding()]
param(
    [int]$WsPort = 7512,
    [int]$NetPort = 31340
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$freenetBin = Join-Path $env:LOCALAPPDATA "Freenet\bin\freenet.exe"
if (-not (Test-Path $freenetBin)) { throw "freenet.exe not found at $freenetBin" }

$runRoot = Join-Path $repoRoot ".verify-tmp\phase9-final"
if (Test-Path $runRoot) { Remove-Item -Recurse -Force $runRoot }
$cfgDir = Join-Path $runRoot "node\config"
$dataDir = Join-Path $runRoot "node\data"
$logDir = Join-Path $runRoot "node\logs"
New-Item -ItemType Directory -Force -Path $cfgDir, $dataDir, $logDir | Out-Null

# 1. UI build + Vitest + Zero-CDN audit
Write-Host "[verify-phase9] Building UI, running Vitest, and auditing Zero-CDN..."
& npm run build --prefix (Join-Path $repoRoot "ui")
if ($LASTEXITCODE -ne 0) { throw "UI build failed" }
& npm test --prefix (Join-Path $repoRoot "ui")
if ($LASTEXITCODE -ne 0) { throw "UI tests failed" }
$cdnHits = Get-ChildItem (Join-Path $repoRoot "ui\dist") -Recurse -File -Include *.html,*.js,*.css |
    Select-String -Pattern "https?://(?!127\.0\.0\.1|localhost)|cdn\.|fonts\.googleapis|unpkg\.com|jsdelivr"
if ($cdnHits) {
    $cdnHits | Write-Host
    throw "Zero-CDN violation in ui/dist"
}
Write-Host "[verify-phase9] OK: ZERO_CDN_OK in ui/dist"

# 2. Build real WASMs
$wasmOut = Join-Path $runRoot "wasms"
& (Join-Path $PSScriptRoot "build-contracts.ps1") -Kind "contract" -Name "layer" -TargetDir (Join-Path $runRoot "t-layer") -OutDir $wasmOut
& (Join-Path $PSScriptRoot "build-contracts.ps1") -Kind "contract" -Name "maintainer-registry" -TargetDir (Join-Path $runRoot "t-mr") -OutDir $wasmOut
& (Join-Path $PSScriptRoot "build-contracts.ps1") -Kind "contract" -Name "deny-shard" -TargetDir (Join-Path $runRoot "t-ds") -OutDir $wasmOut
& (Join-Path $PSScriptRoot "build-contracts.ps1") -Kind "delegate" -Name "user-delegate" -TargetDir (Join-Path $runRoot "t-del") -OutDir $wasmOut

# 3. Build phase9-upgrade-e2e
Write-Host "[verify-phase9] Building tools/phase9-upgrade-e2e..."
Push-Location (Join-Path $repoRoot "tools\phase9-upgrade-e2e")
try {
    & cargo build --release --locked --offline
    if ($LASTEXITCODE -ne 0) { throw "phase9-upgrade-e2e build failed" }
} finally {
    Pop-Location
}
$p9Exe = Join-Path $repoRoot "tools\phase9-upgrade-e2e\target\release\geolattice-phase9-upgrade-e2e.exe"

# 4. Start isolated REAL `freenet network` gateway
Write-Host "[verify-phase9] Starting isolated freenet network gateway on ws=$WsPort net=$NetPort..."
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
    Write-Host "[verify-phase9] Isolated freenet network node is LIVE on http://127.0.0.1:$WsPort/"

    # 5. Live v1.0->v1.1 upgrade + interrupted migration + Delegate upgrade + Denylist genesis ceremony
    & $p9Exe `
        "ws://127.0.0.1:$WsPort/v1/contract/command?encodingProtocol=native" `
        (Join-Path $wasmOut "layer.wasm") `
        (Join-Path $wasmOut "maintainer-registry.wasm") `
        (Join-Path $wasmOut "deny-shard.wasm") `
        (Join-Path $wasmOut "user-delegate.wasm")
    if ($LASTEXITCODE -ne 0) { throw "phase9-upgrade-e2e failed" }

    $unknownImports = Get-ChildItem $logDir -File | Select-String -Pattern "unknown import"
    if ($unknownImports) {
        $unknownImports | Write-Host
        throw "Wasmtime unknown import detected in node logs!"
    }

    # 6. Post-publish style Chromium Playwright smoke test against live node
    Push-Location (Join-Path $repoRoot "ui")
    try {
        & node "tests\e2e-browser.mjs" "http://127.0.0.1:$WsPort"
        if ($LASTEXITCODE -ne 0) { throw "Chromium post-publish smoke test failed" }
    } finally {
        Pop-Location
    }

    Write-Host "[verify-phase9] ALL PHASE 9 FINAL PRE-PUBLISH GATES PASSED."
} finally {
    if ($nodeProc -and -not $nodeProc.HasExited) {
        Write-Host "[verify-phase9] Stopping isolated freenet node (PID=$($nodeProc.Id))..."
        Stop-Process -Id $nodeProc.Id -Force -ErrorAction SilentlyContinue
    }
}
