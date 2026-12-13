<#
.SYNOPSIS
Phase 1 verification gate:
1. Root workspace + golden vector tests (`geolattice-common`).
2. `delegates/user-delegate` unit tests (fail-closed origin, key custody,
   domain-tag signing, `freenet-migrate` export -> successor import).
3. Two clean throwaway WASM builds of `user-delegate` with strict byte-identical
   BLAKE3 equality check.
4. Machine-path leak scan on `user-delegate.wasm`.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$tmpRoot = Join-Path $repoRoot ".verify-tmp\phase1"
if (Test-Path $tmpRoot) {
    Remove-Item -Recurse -Force $tmpRoot
}
New-Item -ItemType Directory -Force -Path $tmpRoot | Out-Null

Write-Host "[verify-phase1] Running root workspace + golden vector tests..."
Push-Location $repoRoot
try {
    & cargo test --locked --offline
    if ($LASTEXITCODE -ne 0) { throw "Root workspace cargo test failed" }
    & cargo build --release --locked --offline -p geolattice-verify-gate
    if ($LASTEXITCODE -ne 0) { throw "Failed to build geolattice-verify-gate" }
} finally {
    Pop-Location
}

Write-Host "[verify-phase1] Running isolated user-delegate unit tests..."
Push-Location (Join-Path $repoRoot "delegates\user-delegate")
try {
    & cargo test --locked --offline
    if ($LASTEXITCODE -ne 0) { throw "user-delegate cargo test failed" }
} finally {
    Pop-Location
}

$verifyGate = Join-Path $repoRoot "target\release\geolattice-verify-gate.exe"

$targetA = Join-Path $tmpRoot "target-a"
$targetB = Join-Path $tmpRoot "target-b"
$outA = Join-Path $tmpRoot "out-a"
$outB = Join-Path $tmpRoot "out-b"

& (Join-Path $PSScriptRoot "build-contracts.ps1") -Kind "delegate" -Name "user-delegate" -TargetDir $targetA -OutDir $outA
& (Join-Path $PSScriptRoot "build-contracts.ps1") -Kind "delegate" -Name "user-delegate" -TargetDir $targetB -OutDir $outB

$wasmA = Join-Path $outA "user-delegate.wasm"
$wasmB = Join-Path $outB "user-delegate.wasm"

$hashLineA = (& $verifyGate hash $wasmA)
$hashLineB = (& $verifyGate hash $wasmB)
Write-Host "[verify-phase1] Build A: $hashLineA"
Write-Host "[verify-phase1] Build B: $hashLineB"

$hashA = ($hashLineA -split "\s+")[0]
$hashB = ($hashLineB -split "\s+")[0]
if ($hashA -ne $hashB) {
    throw "REPRODUCIBILITY FAILURE: Build A ($hashA) != Build B ($hashB)"
}
Write-Host "[verify-phase1] OK: user-delegate Build A and Build B are byte-identical (blake3=$hashA)"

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
if ($LASTEXITCODE -ne 0) { throw "Machine path leak check failed on user-delegate.wasm" }

Write-Host "[verify-phase1] ALL PHASE 1 GATES PASSED."
