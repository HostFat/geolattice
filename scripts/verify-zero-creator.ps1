<#
.SYNOPSIS
Zero-Creator-Power v0.2 contract verification gate:
1. Unit + golden tests on `common` and all 5 upgraded/new isolated contracts:
   `pow-signal` (v0.1), `media-chunk` (v0.2), `layer` (v0.2), `mod-filter` (v0.2), `ldi-announce` (v0.2).
2. Dual independent clean throwaway WASM builds (Build A == Build B) + zero machine path leaks.
3. Real `fdev verify-merge --params --state --transition` on all 5 compiled WASM contracts.
#>
[CmdletBinding()]
param(
    [string]$FdevPath = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$tmpRoot = Join-Path $repoRoot ".verify-tmp\zero-creator"
if (Test-Path $tmpRoot) { Remove-Item -Recurse -Force $tmpRoot }
New-Item -ItemType Directory -Force -Path $tmpRoot | Out-Null

if (-not $FdevPath) {
    $cmd = Get-Command fdev -ErrorAction SilentlyContinue
    if ($cmd) { $FdevPath = $cmd.Source }
    elseif (Test-Path (Join-Path $env:LOCALAPPDATA "Freenet\bin\fdev.exe")) {
        $FdevPath = Join-Path $env:LOCALAPPDATA "Freenet\bin\fdev.exe"
    } else { throw "fdev executable not found" }
}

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

$contracts = @("pow-signal", "media-chunk", "layer", "mod-filter", "ldi-announce")
$builtWasms = @{}

foreach ($c in $contracts) {
    Write-Host "[verify-zero-creator] Testing contracts/$c..."
    Push-Location (Join-Path $repoRoot "contracts\$c")
    try {
        & cargo test --locked --offline
        if ($LASTEXITCODE -ne 0) { throw "cargo test failed for $c" }
    } finally {
        Pop-Location
    }

    $tA = Join-Path $tmpRoot "$c-a"
    $tB = Join-Path $tmpRoot "$c-b"
    $oA = Join-Path $tmpRoot "$c-out-a"
    $oB = Join-Path $tmpRoot "$c-out-b"
    & (Join-Path $PSScriptRoot "build-contracts.ps1") -Kind "contract" -Name $c -TargetDir $tA -OutDir $oA
    & (Join-Path $PSScriptRoot "build-contracts.ps1") -Kind "contract" -Name $c -TargetDir $tB -OutDir $oB

    $wA = Join-Path $oA "$c.wasm"
    $wB = Join-Path $oB "$c.wasm"
    $hA = ((& $verifyGate hash $wA) -split "\s+")[0]
    $hB = ((& $verifyGate hash $wB) -split "\s+")[0]
    if ($hA -ne $hB) { throw "REPRODUCIBILITY FAILURE for ${c}: $hA != $hB" }
    Write-Host "[verify-zero-creator] OK: $c Build A == Build B (blake3=$hA, $((Get-Item $wA).Length) bytes)"

    & $verifyGate check-wasm $wA $env:USERNAME $env:USERPROFILE $cargoHome $rustupHome $repoRoot "AppData" ".cargo\registry" ".rustup"
    if ($LASTEXITCODE -ne 0) { throw "Machine path leak check failed for $c" }

    $builtWasms[$c] = $wA
}

$corpusRoot = Join-Path $tmpRoot "corpora"
& $verifyGate gen-zero-creator-corpora $corpusRoot
if ($LASTEXITCODE -ne 0) { throw "gen-zero-creator-corpora failed" }

foreach ($c in @("pow-signal", "layer", "mod-filter", "ldi-announce")) {
    Write-Host "[verify-zero-creator] Running fdev verify-merge on $c..."
    $d = Join-Path $corpusRoot $c
    & $FdevPath verify-merge `
        --wasm $builtWasms[$c] `
        --params (Join-Path $d "params.bin") `
        --state (Join-Path $d "s0.bin") `
        --state (Join-Path $d "s1.bin") `
        --state (Join-Path $d "s2.bin") `
        --state (Join-Path $d "s12.bin") `
        --transition (Join-Path $d "s0.bin") (Join-Path $d "s1.bin") `
        --transition (Join-Path $d "s0.bin") (Join-Path $d "s2.bin") `
        --transition (Join-Path $d "s1.bin") (Join-Path $d "s12.bin") `
        --transition (Join-Path $d "s2.bin") (Join-Path $d "s12.bin")
    if ($LASTEXITCODE -ne 0) { throw "fdev verify-merge failed for $c" }
}

Write-Host "[verify-zero-creator] Running fdev verify-merge on media-chunk..."
$md = Join-Path $corpusRoot "media-chunk"
& $FdevPath verify-merge `
    --wasm $builtWasms["media-chunk"] `
    --params (Join-Path $md "params.bin") `
    --state (Join-Path $md "s_empty.bin") `
    --state (Join-Path $md "s_live.bin") `
    --state (Join-Path $md "s_ret_mod.bin") `
    --state (Join-Path $md "s_ret_owner.bin") `
    --state (Join-Path $md "s_ret_win.bin") `
    --transition (Join-Path $md "s_empty.bin") (Join-Path $md "s_live.bin") `
    --transition (Join-Path $md "s_live.bin") (Join-Path $md "s_ret_mod.bin") `
    --transition (Join-Path $md "s_live.bin") (Join-Path $md "s_ret_owner.bin") `
    --transition (Join-Path $md "s_ret_mod.bin") (Join-Path $md "s_ret_win.bin") `
    --transition (Join-Path $md "s_ret_owner.bin") (Join-Path $md "s_ret_win.bin")
if ($LASTEXITCODE -ne 0) { throw "fdev verify-merge failed for media-chunk" }

Write-Host "[verify-zero-creator] ALL ZERO-CREATOR-POWER v0.2 CONTRACT GATES PASSED."
