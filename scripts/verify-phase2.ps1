<#
.SYNOPSIS
Phase 2 full verification gate:
1. Unit + golden tests on `common`, `vocab`, `maintainer-registry`, `deny-shard`.
2. Two independent clean throwaway WASM builds of ALL THREE contracts with
   strict byte-identical BLAKE3 verification and zero machine-path leaks.
3. Real `fdev verify-merge` with `--params`, `--state`, and `--transition` on
   all three compiled `.wasm` contracts.
#>
[CmdletBinding()]
param(
    [string]$FdevPath = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$tmpRoot = Join-Path $repoRoot ".verify-tmp\phase2"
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

Write-Host "[verify-phase2] Using fdev: $FdevPath"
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

$contracts = @("vocab", "maintainer-registry", "deny-shard")
$builtWasms = @{}

foreach ($c in $contracts) {
    Write-Host "[verify-phase2] Running isolated unit tests for contracts/$c..."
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
    Write-Host "[verify-phase2] OK: $c Build A == Build B (blake3=$hashA, $((Get-Item $wasmA).Length) bytes)"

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

# 3. Generate corpora & run `fdev verify-merge` on all 3 contracts
$corpusRoot = Join-Path $tmpRoot "corpora"
& $verifyGate gen-phase2-corpora $corpusRoot
if ($LASTEXITCODE -ne 0) { throw "gen-phase2-corpora failed" }

Write-Host "[verify-phase2] Running fdev verify-merge on vocab..."
$vd = Join-Path $corpusRoot "vocab"
& $FdevPath verify-merge `
    --wasm $builtWasms["vocab"] `
    --params (Join-Path $vd "params.bin") `
    --state (Join-Path $vd "s0.bin") `
    --transition (Join-Path $vd "s0.bin") (Join-Path $vd "s0.bin")
if ($LASTEXITCODE -ne 0) { throw "fdev verify-merge failed for vocab" }

Write-Host "[verify-phase2] Running fdev verify-merge on maintainer-registry..."
$rd = Join-Path $corpusRoot "maintainer-registry"
& $FdevPath verify-merge `
    --wasm $builtWasms["maintainer-registry"] `
    --params (Join-Path $rd "params.bin") `
    --state (Join-Path $rd "s0.bin") `
    --state (Join-Path $rd "s1a.bin") `
    --state (Join-Path $rd "s1b.bin") `
    --state (Join-Path $rd "s1ab.bin") `
    --state (Join-Path $rd "s2.bin") `
    --transition (Join-Path $rd "s0.bin") (Join-Path $rd "s1a.bin") `
    --transition (Join-Path $rd "s0.bin") (Join-Path $rd "s1b.bin") `
    --transition (Join-Path $rd "s1a.bin") (Join-Path $rd "s1ab.bin") `
    --transition (Join-Path $rd "s1b.bin") (Join-Path $rd "s1ab.bin") `
    --transition (Join-Path $rd "s1ab.bin") (Join-Path $rd "s2.bin")
if ($LASTEXITCODE -ne 0) { throw "fdev verify-merge failed for maintainer-registry" }

Write-Host "[verify-phase2] Running fdev verify-merge on deny-shard..."
$dd = Join-Path $corpusRoot "deny-shard"
& $FdevPath verify-merge `
    --wasm $builtWasms["deny-shard"] `
    --params (Join-Path $dd "params.bin") `
    --state (Join-Path $dd "s0.bin") `
    --state (Join-Path $dd "s1.bin") `
    --state (Join-Path $dd "s_rev.bin") `
    --state (Join-Path $dd "s_cosign.bin") `
    --state (Join-Path $dd "s_ep1.bin") `
    --state (Join-Path $dd "s_all.bin") `
    --transition (Join-Path $dd "s0.bin") (Join-Path $dd "s1.bin") `
    --transition (Join-Path $dd "s1.bin") (Join-Path $dd "s_rev.bin") `
    --transition (Join-Path $dd "s1.bin") (Join-Path $dd "s_cosign.bin") `
    --transition (Join-Path $dd "s_rev.bin") (Join-Path $dd "s_all.bin") `
    --transition (Join-Path $dd "s_cosign.bin") (Join-Path $dd "s_all.bin") `
    --transition (Join-Path $dd "s_ep1.bin") (Join-Path $dd "s_all.bin")
if ($LASTEXITCODE -ne 0) { throw "fdev verify-merge failed for deny-shard" }

Write-Host "[verify-phase2] ALL PHASE 2 GATES PASSED."
