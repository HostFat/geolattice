<#
.SYNOPSIS
Phase 0 full verification gate:
1. Workspace & isolated contract unit tests.
2. Two clean throwaway WASM builds of `noop-smoke` with strict byte-for-byte
   BLAKE3 equality check.
3. Machine-path leak scan on the resulting `.wasm`.
4. Real `fdev verify-merge` execution with `--params`, `--state`, and
   `--transition <BASE> <RESULT>`.
#>
[CmdletBinding()]
param(
    [string]$FdevPath = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$tmpRoot = Join-Path $repoRoot ".verify-tmp"
if (Test-Path $tmpRoot) {
    Remove-Item -Recurse -Force $tmpRoot
}
New-Item -ItemType Directory -Force -Path $tmpRoot | Out-Null

# Locate fdev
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

Write-Host "[verify-phase0] Using fdev: $FdevPath"
& $FdevPath --version
if ($LASTEXITCODE -ne 0) { throw "fdev --version failed" }

# 1. Build verify-gate and run unit tests
Write-Host "[verify-phase0] Running root workspace tests..."
Push-Location $repoRoot
try {
    & cargo test --locked
    if ($LASTEXITCODE -ne 0) { throw "Root workspace cargo test failed" }
    & cargo build --release --locked -p geolattice-verify-gate
    if ($LASTEXITCODE -ne 0) { throw "Failed to build geolattice-verify-gate" }
} finally {
    Pop-Location
}

Write-Host "[verify-phase0] Running isolated noop-smoke unit tests..."
Push-Location (Join-Path $repoRoot "contracts\noop-smoke")
try {
    & cargo test --locked
    if ($LASTEXITCODE -ne 0) { throw "noop-smoke cargo test failed" }
} finally {
    Pop-Location
}

$verifyGate = Join-Path $repoRoot "target\release\geolattice-verify-gate.exe"

# 2. Two independent clean throwaway builds
$targetA = Join-Path $tmpRoot "target-a"
$targetB = Join-Path $tmpRoot "target-b"
$outA = Join-Path $tmpRoot "out-a"
$outB = Join-Path $tmpRoot "out-b"

& (Join-Path $PSScriptRoot "build-contracts.ps1") -Kind "contract" -Name "noop-smoke" -TargetDir $targetA -OutDir $outA
& (Join-Path $PSScriptRoot "build-contracts.ps1") -Kind "contract" -Name "noop-smoke" -TargetDir $targetB -OutDir $outB

$wasmA = Join-Path $outA "noop-smoke.wasm"
$wasmB = Join-Path $outB "noop-smoke.wasm"

$hashLineA = (& $verifyGate hash $wasmA)
$hashLineB = (& $verifyGate hash $wasmB)
Write-Host "[verify-phase0] Build A: $hashLineA"
Write-Host "[verify-phase0] Build B: $hashLineB"

$hashA = ($hashLineA -split "\s+")[0]
$hashB = ($hashLineB -split "\s+")[0]
if ($hashA -ne $hashB) {
    throw "REPRODUCIBILITY FAILURE: Build A ($hashA) != Build B ($hashB)"
}
Write-Host "[verify-phase0] OK: Build A and Build B are byte-identical (blake3=$hashA)"

# 3. Check for machine path leaks
$cargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $env:USERPROFILE ".cargo" }
$rustupHome = if ($env:RUSTUP_HOME) { $env:RUSTUP_HOME } else { Join-Path $env:USERPROFILE ".rustup" }

& $verifyGate check-wasm $wasmA `
    $env:USERNAME `
    $env:USERPROFILE `
    $cargoHome `
    $rustupHome `
    $repoRoot `
    "AppData" `
    ".cargo\registry" `
    ".rustup"
if ($LASTEXITCODE -ne 0) { throw "Machine path leak check failed" }

# 4. Generate smoke corpus & run real `fdev verify-merge`
$corpusDir = Join-Path $tmpRoot "corpus"
& $verifyGate gen-smoke-corpus $corpusDir
if ($LASTEXITCODE -ne 0) { throw "gen-smoke-corpus failed" }

Write-Host "[verify-phase0] Running fdev verify-merge..."
& $FdevPath verify-merge `
    --wasm $wasmA `
    --params (Join-Path $corpusDir "params.bin") `
    --state (Join-Path $corpusDir "s0.bin") `
    --state (Join-Path $corpusDir "s1.bin") `
    --state (Join-Path $corpusDir "s2.bin") `
    --state (Join-Path $corpusDir "s3.bin") `
    --state (Join-Path $corpusDir "s12.bin") `
    --state (Join-Path $corpusDir "s123.bin") `
    --transition (Join-Path $corpusDir "s0.bin") (Join-Path $corpusDir "s1.bin") `
    --transition (Join-Path $corpusDir "s1.bin") (Join-Path $corpusDir "s12.bin") `
    --transition (Join-Path $corpusDir "s2.bin") (Join-Path $corpusDir "s12.bin") `
    --transition (Join-Path $corpusDir "s12.bin") (Join-Path $corpusDir "s123.bin")
if ($LASTEXITCODE -ne 0) { throw "fdev verify-merge failed with exit code $LASTEXITCODE" }

Write-Host "[verify-phase0] ALL PHASE 0 GATES PASSED."
