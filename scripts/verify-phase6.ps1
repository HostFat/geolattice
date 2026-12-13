<#
.SYNOPSIS
Phase 6 full verification gate:
1. Root workspace tests (default + `--features pq-crypto`) + `geolattice-verify-gate` release build.
2. `delegates/user-delegate` v0.2 unit tests (`v1->v2->v3` migration + hybrid PQ EXIF) +
   two independent clean reproducible WASM builds (Build A == Build B, 0 leaks).
3. Isolated `cargo test --locked --offline` + two clean reproducible WASM builds +
   leak check + real `fdev verify-merge` on all 4 Heavy contracts:
   `point-heavy`, `tile-index`, `media-manifest`, `media-chunk`.
#>
[CmdletBinding()]
param(
    [string]$FdevPath = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$tmpRoot = Join-Path $repoRoot ".verify-tmp\phase6"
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

Write-Host "[verify-phase6] Using fdev: $FdevPath"
& $FdevPath --version
if ($LASTEXITCODE -ne 0) { throw "fdev --version failed" }

# 1. Root workspace tests (default + pq-crypto) + verify-gate binary
Push-Location $repoRoot
try {
    & cargo test --locked --offline
    if ($LASTEXITCODE -ne 0) { throw "Root workspace cargo test failed" }
    & cargo test --locked --offline -p geolattice-common --features pq-crypto
    if ($LASTEXITCODE -ne 0) { throw "geolattice-common pq-crypto test failed" }
    & cargo build --release --locked --offline -p geolattice-verify-gate
    if ($LASTEXITCODE -ne 0) { throw "Failed to build geolattice-verify-gate" }
} finally {
    Pop-Location
}

$verifyGate = Join-Path $repoRoot "target\release\geolattice-verify-gate.exe"
$cargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $env:USERPROFILE ".cargo" }
$rustupHome = if ($env:RUSTUP_HOME) { $env:RUSTUP_HOME } else { Join-Path $env:USERPROFILE ".rustup" }

# 2. Upgraded user-delegate (v0.2 with ML-KEM-768 + X25519 + XChaCha20-Poly1305)
Write-Host "[verify-phase6] Running isolated unit tests for delegates/user-delegate (v0.2)..."
Push-Location (Join-Path $repoRoot "delegates\user-delegate")
try {
    & cargo test --locked --offline
    if ($LASTEXITCODE -ne 0) { throw "cargo test failed for user-delegate" }
} finally {
    Pop-Location
}

$delTargetA = Join-Path $tmpRoot "user-delegate-target-a"
$delTargetB = Join-Path $tmpRoot "user-delegate-target-b"
$delOutA = Join-Path $tmpRoot "user-delegate-out-a"
$delOutB = Join-Path $tmpRoot "user-delegate-out-b"
& (Join-Path $PSScriptRoot "build-contracts.ps1") -Kind "delegate" -Name "user-delegate" -TargetDir $delTargetA -OutDir $delOutA
& (Join-Path $PSScriptRoot "build-contracts.ps1") -Kind "delegate" -Name "user-delegate" -TargetDir $delTargetB -OutDir $delOutB
$delWasmA = Join-Path $delOutA "user-delegate.wasm"
$delWasmB = Join-Path $delOutB "user-delegate.wasm"
$delHashA = ((& $verifyGate hash $delWasmA) -split "\s+")[0]
$delHashB = ((& $verifyGate hash $delWasmB) -split "\s+")[0]
if ($delHashA -ne $delHashB) {
    throw "REPRODUCIBILITY FAILURE for user-delegate: Build A ($delHashA) != Build B ($delHashB)"
}
Write-Host "[verify-phase6] OK: user-delegate v0.2 Build A == Build B (blake3=$delHashA, $((Get-Item $delWasmA).Length) bytes)"
& $verifyGate check-wasm $delWasmA `
    $env:USERNAME `
    $env:USERPROFILE `
    $cargoHome `
    $rustupHome `
    $repoRoot `
    "AppData" `
    ".cargo\registry" `
    ".rustup"
if ($LASTEXITCODE -ne 0) { throw "Machine path leak check failed for user-delegate" }

# 3. 4 Heavy contracts
$contracts = @("point-heavy", "tile-index", "media-manifest", "media-chunk")
$builtWasms = @{}

foreach ($c in $contracts) {
    Write-Host "[verify-phase6] Running isolated unit tests for contracts/$c..."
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
    Write-Host "[verify-phase6] OK: $c Build A == Build B (blake3=$hashA, $((Get-Item $wasmA).Length) bytes)"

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

# 4. Generate corpora & run `fdev verify-merge` on all 4 Heavy contracts
$corpusRoot = Join-Path $tmpRoot "corpora"
& $verifyGate gen-phase6-corpora $corpusRoot
if ($LASTEXITCODE -ne 0) { throw "gen-phase6-corpora failed" }

Write-Host "[verify-phase6] Running fdev verify-merge on point-heavy..."
$ph = Join-Path $corpusRoot "point-heavy"
& $FdevPath verify-merge `
    --wasm $builtWasms["point-heavy"] `
    --params (Join-Path $ph "params.bin") `
    --state (Join-Path $ph "s0.bin") `
    --state (Join-Path $ph "s1.bin") `
    --state (Join-Path $ph "s2.bin") `
    --state (Join-Path $ph "s3.bin") `
    --state (Join-Path $ph "s_all.bin") `
    --transition (Join-Path $ph "s0.bin") (Join-Path $ph "s1.bin") `
    --transition (Join-Path $ph "s1.bin") (Join-Path $ph "s2.bin") `
    --transition (Join-Path $ph "s1.bin") (Join-Path $ph "s3.bin") `
    --transition (Join-Path $ph "s2.bin") (Join-Path $ph "s_all.bin") `
    --transition (Join-Path $ph "s3.bin") (Join-Path $ph "s_all.bin")
if ($LASTEXITCODE -ne 0) { throw "fdev verify-merge failed for point-heavy" }

Write-Host "[verify-phase6] Running fdev verify-merge on tile-index..."
$ti = Join-Path $corpusRoot "tile-index"
& $FdevPath verify-merge `
    --wasm $builtWasms["tile-index"] `
    --params (Join-Path $ti "params.bin") `
    --state (Join-Path $ti "s0.bin") `
    --state (Join-Path $ti "s1.bin") `
    --state (Join-Path $ti "s2.bin") `
    --state (Join-Path $ti "s3.bin") `
    --state (Join-Path $ti "s12.bin") `
    --transition (Join-Path $ti "s0.bin") (Join-Path $ti "s1.bin") `
    --transition (Join-Path $ti "s0.bin") (Join-Path $ti "s2.bin") `
    --transition (Join-Path $ti "s1.bin") (Join-Path $ti "s12.bin") `
    --transition (Join-Path $ti "s2.bin") (Join-Path $ti "s12.bin")
if ($LASTEXITCODE -ne 0) { throw "fdev verify-merge failed for tile-index" }

Write-Host "[verify-phase6] Running fdev verify-merge on media-manifest..."
$mm = Join-Path $corpusRoot "media-manifest"
& $FdevPath verify-merge `
    --wasm $builtWasms["media-manifest"] `
    --params (Join-Path $mm "params.bin") `
    --state (Join-Path $mm "s0.bin") `
    --state (Join-Path $mm "s1.bin") `
    --state (Join-Path $mm "s2.bin") `
    --transition (Join-Path $mm "s0.bin") (Join-Path $mm "s1.bin") `
    --transition (Join-Path $mm "s0.bin") (Join-Path $mm "s2.bin")
if ($LASTEXITCODE -ne 0) { throw "fdev verify-merge failed for media-manifest" }

Write-Host "[verify-phase6] Running fdev verify-merge on media-chunk..."
$mc = Join-Path $corpusRoot "media-chunk"
& $FdevPath verify-merge `
    --wasm $builtWasms["media-chunk"] `
    --params (Join-Path $mc "params.bin") `
    --state (Join-Path $mc "s0.bin") `
    --state (Join-Path $mc "s1.bin") `
    --transition (Join-Path $mc "s0.bin") (Join-Path $mc "s1.bin")
if ($LASTEXITCODE -ne 0) { throw "fdev verify-merge failed for media-chunk" }

Write-Host "[verify-phase6] ALL PHASE 6 GATES PASSED."
