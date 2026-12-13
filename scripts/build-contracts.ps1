<#
.SYNOPSIS
Canonical reproducible WASM build script for GeoLattice contracts and delegates.
NEVER build a committable contract or delegate outside this script: the
remapping names (`/cargo`, `/rustup`, `/build`) are part of the byte identity.
#>
[CmdletBinding()]
param(
    [ValidateSet("contract", "delegate")]
    [string]$Kind = "contract",
    [string]$Name = "noop-smoke",
    [string]$TargetDir = "",
    [string]$OutDir = "",
    [switch]$AllowLockGeneration
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$subDir = if ($Kind -eq "contract") { "contracts\$Name" } else { "delegates\$Name" }
$crateDir = Join-Path $repoRoot $subDir
if (-not (Test-Path (Join-Path $crateDir "Cargo.toml"))) {
    throw "$Kind crate not found at $crateDir"
}

$featureFlag = if ($Kind -eq "contract") { "freenet-main-contract" } else { "freenet-main-delegate" }

$cargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $env:USERPROFILE ".cargo" }
$rustupHome = if ($env:RUSTUP_HOME) { $env:RUSTUP_HOME } else { Join-Path $env:USERPROFILE ".rustup" }

# Frozen canonical remap roots (part of artifact identity!).
$rustflags = @(
    "--remap-path-prefix=$cargoHome=/cargo"
    "--remap-path-prefix=$rustupHome=/rustup"
    "--remap-path-prefix=$repoRoot=/build"
    "--remap-path-prefix=$($cargoHome -replace '\\','/')=/cargo"
    "--remap-path-prefix=$($rustupHome -replace '\\','/')=/rustup"
    "--remap-path-prefix=$($repoRoot -replace '\\','/')=/build"
) -join " "

$effectiveTarget = if ($TargetDir) { $TargetDir } else { Join-Path $crateDir "target" }
$effectiveOut = if ($OutDir) { $OutDir } else { Join-Path $repoRoot "build\${Kind}s" }
New-Item -ItemType Directory -Force -Path $effectiveTarget | Out-Null
New-Item -ItemType Directory -Force -Path $effectiveOut | Out-Null

$lockFile = Join-Path $crateDir "Cargo.lock"
$cargoArgs = @(
    "build",
    "--release",
    "--target", "wasm32-unknown-unknown",
    "--features", $featureFlag
)
if (Test-Path $lockFile) {
    $cargoArgs += "--locked"
} elseif (-not $AllowLockGeneration) {
    throw "Missing isolated Cargo.lock at $lockFile (pass -AllowLockGeneration once when adding a new $Kind)"
}

Write-Host "[build-contracts] Building $Kind/$Name -> $effectiveTarget"
Push-Location $crateDir
try {
    $prevRustflags = $env:CARGO_BUILD_RUSTFLAGS
    $prevTarget = $env:CARGO_TARGET_DIR
    $env:CARGO_BUILD_RUSTFLAGS = $rustflags
    $env:CARGO_TARGET_DIR = $effectiveTarget
    try {
        & cargo @cargoArgs
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build failed for $Kind/$Name with exit code $LASTEXITCODE"
        }
    } finally {
        $env:CARGO_BUILD_RUSTFLAGS = $prevRustflags
        $env:CARGO_TARGET_DIR = $prevTarget
    }
} finally {
    Pop-Location
}

$wasmFiles = @(Get-ChildItem -Path (Join-Path $effectiveTarget "wasm32-unknown-unknown\release") -Filter "*.wasm")
if ($wasmFiles.Count -ne 1) {
    throw "Expected exactly 1 .wasm output for $Kind/$Name, found $($wasmFiles.Count)"
}

$srcWasm = $wasmFiles[0].FullName
$dstWasm = Join-Path $effectiveOut "$Name.wasm"
Copy-Item -Force -Path $srcWasm -Destination $dstWasm
Write-Host "[build-contracts] Emitted $dstWasm ($((Get-Item $dstWasm).Length) bytes)"
