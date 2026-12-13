<#
.SYNOPSIS
Phase 5 full verification gate for LDI (`ldi-announce`, `ldi-refine`) and `join`:
1. Root workspace tests + `geolattice-verify-gate` release build.
2. Isolated `cargo test --locked --offline` on all 3 Phase 5 contracts.
3. Two independent clean throwaway WASM builds of ALL 3 contracts with strict
   byte-identical BLAKE3 verification and zero machine-path leaks.
4. Real `fdev verify-merge` with `--params`, `--state`, and `--transition` on
   all 3 compiled `.wasm` contracts.
5. Real Global hotspot load test (`ldi-hotspot 4096`).
#>
[CmdletBinding()]
param(
    [string]$FdevPath = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$tmpRoot = Join-Path $repoRoot ".verify-tmp\phase5"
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

Write-Host "[verify-phase5] Using fdev: $FdevPath"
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

$contracts = @("ldi-announce", "ldi-refine", "join")
$builtWasms = @{}

foreach ($c in $contracts) {
    Write-Host "[verify-phase5] Running isolated unit tests for contracts/$c..."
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
    Write-Host "[verify-phase5] OK: $c Build A == Build B (blake3=$hashA, $((Get-Item $wasmA).Length) bytes)"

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
& $verifyGate gen-phase5-corpora $corpusRoot
if ($LASTEXITCODE -ne 0) { throw "gen-phase5-corpora failed" }

Write-Host "[verify-phase5] Running fdev verify-merge on ldi-announce..."
$la = Join-Path $corpusRoot "ldi-announce"
& $FdevPath verify-merge `
    --wasm $builtWasms["ldi-announce"] `
    --params (Join-Path $la "params.bin") `
    --state (Join-Path $la "s0.bin") `
    --state (Join-Path $la "s1.bin") `
    --state (Join-Path $la "s2.bin") `
    --state (Join-Path $la "s3.bin") `
    --state (Join-Path $la "s4.bin") `
    --state (Join-Path $la "s12.bin") `
    --transition (Join-Path $la "s0.bin") (Join-Path $la "s1.bin") `
    --transition (Join-Path $la "s0.bin") (Join-Path $la "s2.bin") `
    --transition (Join-Path $la "s0.bin") (Join-Path $la "s3.bin") `
    --transition (Join-Path $la "s1.bin") (Join-Path $la "s12.bin") `
    --transition (Join-Path $la "s2.bin") (Join-Path $la "s12.bin")
if ($LASTEXITCODE -ne 0) { throw "fdev verify-merge failed for ldi-announce" }

Write-Host "[verify-phase5] Running fdev verify-merge on ldi-refine..."
$lr = Join-Path $corpusRoot "ldi-refine"
& $FdevPath verify-merge `
    --wasm $builtWasms["ldi-refine"] `
    --params (Join-Path $lr "params.bin") `
    --state (Join-Path $lr "s0.bin") `
    --state (Join-Path $lr "s1.bin") `
    --state (Join-Path $lr "s2.bin") `
    --state (Join-Path $lr "s3.bin") `
    --transition (Join-Path $lr "s0.bin") (Join-Path $lr "s1.bin") `
    --transition (Join-Path $lr "s0.bin") (Join-Path $lr "s2.bin") `
    --transition (Join-Path $lr "s1.bin") (Join-Path $lr "s2.bin") `
    --transition (Join-Path $lr "s0.bin") (Join-Path $lr "s3.bin")
if ($LASTEXITCODE -ne 0) { throw "fdev verify-merge failed for ldi-refine" }

Write-Host "[verify-phase5] Running fdev verify-merge on join..."
$jn = Join-Path $corpusRoot "join"
& $FdevPath verify-merge `
    --wasm $builtWasms["join"] `
    --params (Join-Path $jn "params.bin") `
    --state (Join-Path $jn "s0.bin") `
    --state (Join-Path $jn "s1.bin") `
    --state (Join-Path $jn "s2.bin") `
    --state (Join-Path $jn "s3.bin") `
    --state (Join-Path $jn "s_all.bin") `
    --transition (Join-Path $jn "s0.bin") (Join-Path $jn "s1.bin") `
    --transition (Join-Path $jn "s0.bin") (Join-Path $jn "s2.bin") `
    --transition (Join-Path $jn "s0.bin") (Join-Path $jn "s3.bin") `
    --transition (Join-Path $jn "s2.bin") (Join-Path $jn "s_all.bin") `
    --transition (Join-Path $jn "s3.bin") (Join-Path $jn "s_all.bin")
if ($LASTEXITCODE -ne 0) { throw "fdev verify-merge failed for join" }

# 4. Run Global hotspot load test up to N = 4096
Write-Host "[verify-phase5] Running Global hotspot load test (N=4096)..."
& $verifyGate ldi-hotspot 4096
if ($LASTEXITCODE -ne 0) { throw "ldi-hotspot load test failed" }

Write-Host "[verify-phase5] ALL PHASE 5 GATES PASSED."
