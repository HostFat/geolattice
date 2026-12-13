<#
.SYNOPSIS
Phase 4 full verification gate for all 5 Light core contracts:
1. Root workspace tests + `geolattice-verify-gate`.
2. Isolated `cargo test --locked --offline` on all 5 contracts.
3. Two independent clean throwaway WASM builds of ALL 5 contracts with strict
   byte-identical BLAKE3 verification and zero machine-path leaks.
4. Real `fdev verify-merge` with `--params`, `--state`, and `--transition` on
   all 5 compiled `.wasm` contracts.
#>
[CmdletBinding()]
param(
    [string]$FdevPath = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$tmpRoot = Join-Path $repoRoot ".verify-tmp\phase4"
if (Test-Path $tmpRoot) {
    Remove-Item -Recurse -Force $tmpRoot
}
New-Item -ItemType Directory -Force -Path $tmpRoot | Out-Null

if (-not $FdevPath) {
    $cmd = Get-Command fdev -ErrorAction SilentlyContinue
    if ($cmd) {
        $FdevPath = $cmd.Source
    } elseif (Test-Path (Join-Path $env:LOCALAPPDATA "Freenet\bin\fdev.exe")) {
        $FdevPath = Join-Path $env:LOCALAPPDATA "Freenet\bin\fdev.exe"
    } else {
        throw "fdev executable not found; pass -FdevPath"
    }
}

Write-Host "[verify-phase4] Using fdev: $FdevPath"
& $FdevPath --version
if ($LASTEXITCODE -ne 0) { throw "fdev --version failed" }

# 1. Root workspace tests + verify-gate binary
Push-Location $repoRoot
try {
    & cargo test --locked --offline
    if ($LASTEXITCODE -ne 0) { throw "Root workspace cargo test failed" }
    & cargo build --release --locked --offline -p geolattice-verify-gate
    if ($LASTEXITCODE -ne 0) { throw "Failed to build geolattice-verify-gate" }
} finally {
    Pop-Location
}

$verifyGate = Join-Path $repoRoot "target\release\geolattice-verify-gate.exe"
$cargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $env:USERPROFILE ".cargo" }
$rustupHome = if ($env:RUSTUP_HOME) { $env:RUSTUP_HOME } else { Join-Path $env:USERPROFILE ".rustup" }

$contracts = @("layer", "spatial-bucket", "shard-manifest", "mod-filter", "signal")
$builtWasms = @{}

foreach ($c in $contracts) {
    Write-Host "[verify-phase4] Running isolated unit tests for contracts/$c..."
    Push-Location (Join-Path $repoRoot "contracts\$c")
    try {
        & cargo test --locked --offline
        if ($LASTEXITCODE -ne 0) { throw "cargo test failed for $c" }
    } finally {
        Pop-Location
    }

    $targetA = Join-Path $tmpRoot "$c-target-a"
    $targetB = Join-Path $tmpRoot "$c-target-b"
    $outA = Join-Path $tmpRoot "$c-out-a"
    $outB = Join-Path $tmpRoot "$c-out-b"

    & (Join-Path $PSScriptRoot "build-contracts.ps1") -Kind "contract" -Name $c -TargetDir $targetA -OutDir $outA
    & (Join-Path $PSScriptRoot "build-contracts.ps1") -Kind "contract" -Name $c -TargetDir $targetB -OutDir $outB

    $wasmA = Join-Path $outA "$c.wasm"
    $wasmB = Join-Path $outB "$c.wasm"
    $hashA = ((& $verifyGate hash $wasmA) -split "\s+")[0]
    $hashB = ((& $verifyGate hash $wasmB) -split "\s+")[0]
    if ($hashA -ne $hashB) {
        throw "REPRODUCIBILITY FAILURE for ${c}: Build A ($hashA) != Build B ($hashB)"
    }
    Write-Host "[verify-phase4] OK: $c Build A == Build B (blake3=$hashA, $((Get-Item $wasmA).Length) bytes)"

    & $verifyGate check-wasm $wasmA `
        $env:USERNAME `
        $env:USERPROFILE `
        $cargoHome `
        $rustupHome `
        $repoRoot `
        "AppData" `
        ".cargo\registry" `
        ".rustup"
    if ($LASTEXITCODE -ne 0) { throw "Machine path leak check failed for $c" }

    $builtWasms[$c] = $wasmA
}

# 3. Generate corpora & run `fdev verify-merge` on all 5 contracts
$corpusRoot = Join-Path $tmpRoot "corpora"
& $verifyGate gen-phase4-corpora $corpusRoot
if ($LASTEXITCODE -ne 0) { throw "gen-phase4-corpora failed" }

Write-Host "[verify-phase4] Running fdev verify-merge on layer..."
$ld = Join-Path $corpusRoot "layer"
& $FdevPath verify-merge `
    --wasm $builtWasms["layer"] `
    --params (Join-Path $ld "params.bin") `
    --state (Join-Path $ld "s0.bin") `
    --state (Join-Path $ld "s1.bin") `
    --state (Join-Path $ld "s2.bin") `
    --state (Join-Path $ld "s3.bin") `
    --state (Join-Path $ld "s_all.bin") `
    --transition (Join-Path $ld "s0.bin") (Join-Path $ld "s1.bin") `
    --transition (Join-Path $ld "s0.bin") (Join-Path $ld "s2.bin") `
    --transition (Join-Path $ld "s0.bin") (Join-Path $ld "s3.bin") `
    --transition (Join-Path $ld "s1.bin") (Join-Path $ld "s_all.bin") `
    --transition (Join-Path $ld "s2.bin") (Join-Path $ld "s_all.bin") `
    --transition (Join-Path $ld "s3.bin") (Join-Path $ld "s_all.bin")
if ($LASTEXITCODE -ne 0) { throw "fdev verify-merge failed for layer" }

Write-Host "[verify-phase4] Running fdev verify-merge on spatial-bucket..."
$sbd = Join-Path $corpusRoot "spatial-bucket"
& $FdevPath verify-merge `
    --wasm $builtWasms["spatial-bucket"] `
    --params (Join-Path $sbd "params.bin") `
    --state (Join-Path $sbd "s0.bin") `
    --state (Join-Path $sbd "s1.bin") `
    --state (Join-Path $sbd "s2.bin") `
    --state (Join-Path $sbd "s3.bin") `
    --state (Join-Path $sbd "s12.bin") `
    --transition (Join-Path $sbd "s0.bin") (Join-Path $sbd "s1.bin") `
    --transition (Join-Path $sbd "s0.bin") (Join-Path $sbd "s2.bin") `
    --transition (Join-Path $sbd "s1.bin") (Join-Path $sbd "s12.bin") `
    --transition (Join-Path $sbd "s2.bin") (Join-Path $sbd "s12.bin")
if ($LASTEXITCODE -ne 0) { throw "fdev verify-merge failed for spatial-bucket" }

Write-Host "[verify-phase4] Running fdev verify-merge on shard-manifest..."
$smd = Join-Path $corpusRoot "shard-manifest"
& $FdevPath verify-merge `
    --wasm $builtWasms["shard-manifest"] `
    --params (Join-Path $smd "params.bin") `
    --state (Join-Path $smd "s0.bin") `
    --state (Join-Path $smd "s1.bin") `
    --state (Join-Path $smd "s2.bin") `
    --state (Join-Path $smd "s3.bin") `
    --state (Join-Path $smd "s_all.bin") `
    --transition (Join-Path $smd "s0.bin") (Join-Path $smd "s1.bin") `
    --transition (Join-Path $smd "s1.bin") (Join-Path $smd "s2.bin") `
    --transition (Join-Path $smd "s0.bin") (Join-Path $smd "s3.bin") `
    --transition (Join-Path $smd "s2.bin") (Join-Path $smd "s_all.bin") `
    --transition (Join-Path $smd "s3.bin") (Join-Path $smd "s_all.bin")
if ($LASTEXITCODE -ne 0) { throw "fdev verify-merge failed for shard-manifest" }

Write-Host "[verify-phase4] Running fdev verify-merge on mod-filter..."
$mfd = Join-Path $corpusRoot "mod-filter"
& $FdevPath verify-merge `
    --wasm $builtWasms["mod-filter"] `
    --params (Join-Path $mfd "params.bin") `
    --state (Join-Path $mfd "s0.bin") `
    --state (Join-Path $mfd "s1.bin") `
    --state (Join-Path $mfd "s2.bin") `
    --state (Join-Path $mfd "s_all.bin") `
    --transition (Join-Path $mfd "s0.bin") (Join-Path $mfd "s1.bin") `
    --transition (Join-Path $mfd "s0.bin") (Join-Path $mfd "s2.bin") `
    --transition (Join-Path $mfd "s1.bin") (Join-Path $mfd "s_all.bin") `
    --transition (Join-Path $mfd "s2.bin") (Join-Path $mfd "s_all.bin")
if ($LASTEXITCODE -ne 0) { throw "fdev verify-merge failed for mod-filter" }

Write-Host "[verify-phase4] Running fdev verify-merge on signal..."
$sgd = Join-Path $corpusRoot "signal"
& $FdevPath verify-merge `
    --wasm $builtWasms["signal"] `
    --params (Join-Path $sgd "params.bin") `
    --state (Join-Path $sgd "s0.bin") `
    --state (Join-Path $sgd "s1.bin") `
    --state (Join-Path $sgd "s2.bin") `
    --state (Join-Path $sgd "s3.bin") `
    --state (Join-Path $sgd "s_all.bin") `
    --transition (Join-Path $sgd "s0.bin") (Join-Path $sgd "s1.bin") `
    --transition (Join-Path $sgd "s1.bin") (Join-Path $sgd "s2.bin") `
    --transition (Join-Path $sgd "s0.bin") (Join-Path $sgd "s3.bin") `
    --transition (Join-Path $sgd "s2.bin") (Join-Path $sgd "s_all.bin") `
    --transition (Join-Path $sgd "s3.bin") (Join-Path $sgd "s_all.bin")
if ($LASTEXITCODE -ne 0) { throw "fdev verify-merge failed for signal" }

Write-Host "[verify-phase4] ALL PHASE 4 GATES PASSED."
