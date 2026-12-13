<#
.SYNOPSIS
Deploy GeoLattice to a live Freenet node as a signed WebContainer (`web-container-tool` + `fdev publish`).

Supports:
- Rolling updatable container (signing key persisted in `%APPDATA%\geolattice\web-container-keys.toml`, NEVER committed to git).
- `-ImmutableRelease` burn-key snapshot (ephemeral key destroyed immediately after signing).
- Automatic `version.txt` stamping, `tar.xz` packing, `webapp.state` assembly, and live HTTP verification.
#>
[CmdletBinding()]
param(
    [int]$Version = 0,
    [int]$ApiPort = 7509,
    [switch]$SkipUiBuild,
    [switch]$SkipTests,
    [switch]$DryRun,
    [switch]$ImmutableRelease,
    [string]$WebContractWasm = "",
    [string]$StateDir = $(Join-Path $env:APPDATA "geolattice")
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$fdev = Join-Path $env:LOCALAPPDATA "Freenet\bin\fdev.exe"
if (-not (Test-Path $fdev)) { throw "fdev.exe not found at $fdev" }

$wctCandidates = @(
    (Join-Path $env:TEMP "web-container-tool.exe"),
    "C:\Users\hostf\code\freenet\freenet-shared\target\release\web-container-tool.exe"
)
$webContainerTool = $wctCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $webContainerTool) { throw "web-container-tool.exe not found" }

# Locate upstream Freenet web.contract.wasm
if (-not $WebContractWasm) {
    $wcCandidates = @(
        (Join-Path $StateDir "web.contract.wasm"),
        (Join-Path $env:APPDATA "fora\web.contract.wasm")
    )
    $WebContractWasm = $wcCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
}
if (-not $WebContractWasm -or -not (Test-Path $WebContractWasm)) {
    throw "web.contract.wasm not found; pass -WebContractWasm"
}

function Write-WebContainerState {
    param([string]$MetadataPath, [string]$ArchivePath, [string]$StatePath)
    $metaBytes = [IO.File]::ReadAllBytes($MetadataPath)
    $archBytes = [IO.File]::ReadAllBytes($ArchivePath)
    $ms = New-Object System.IO.MemoryStream
    try {
        $ml = [BitConverter]::GetBytes([uint64]$metaBytes.Length)
        [Array]::Reverse($ml)
        $ms.Write($ml, 0, 8)
        $ms.Write($metaBytes, 0, $metaBytes.Length)
        $al = [BitConverter]::GetBytes([uint64]$archBytes.Length)
        [Array]::Reverse($al)
        $ms.Write($al, 0, 8)
        $ms.Write($archBytes, 0, $archBytes.Length)
        [IO.File]::WriteAllBytes($StatePath, $ms.ToArray())
    } finally {
        $ms.Dispose()
    }
}

function New-TarXzArchive {
    param([string]$SourceDir, [string]$ArchivePath, [int]$CompressionLevel = 6)
    $items = @(Get-ChildItem $SourceDir -Force | Select-Object -ExpandProperty Name)
    if ($items.Count -eq 0) { throw "Empty source dir $SourceDir" }
    if (Test-Path $ArchivePath) { Remove-Item $ArchivePath -Force }
    $tarVer = (& tar --version 2>$null) -join " "
    if ($tarVer -match "bsdtar") {
        & tar -cJf $ArchivePath --options "xz:compression-level=$CompressionLevel,xz:threads=0" -C $SourceDir @items
    } else {
        $env:XZ_OPT = "-$CompressionLevel -T0"
        & tar -cJf $ArchivePath -C $SourceDir @items
    }
    if ($LASTEXITCODE -ne 0) { throw "tar failed creating $ArchivePath" }
}

# 1. Sync single-source contract hashes & build UI, then verify Zero-CDN
if (-not $SkipUiBuild) {
    Write-Host "[deploy-freenet] Syncing contract BLAKE3 hashes from migrations/registry.toml..."
    & node (Join-Path $repoRoot "scripts\sync-contract-hashes.mjs")
    if ($LASTEXITCODE -ne 0) { throw "sync-contract-hashes.mjs failed" }
    Write-Host "[deploy-freenet] Building GeoLattice UI..."
    & npm run build --prefix (Join-Path $repoRoot "ui")
    if ($LASTEXITCODE -ne 0) { throw "UI build failed" }
}
$distDir = Join-Path $repoRoot "ui\dist"
$cdnHits = Get-ChildItem $distDir -Recurse -File -Include *.html,*.js,*.css |
    Select-String -Pattern "https?://(?!127\.0\.0\.1|localhost)|cdn\.|fonts\.googleapis|unpkg\.com|jsdelivr"
if ($cdnHits) {
    $cdnHits | Write-Host
    throw "Zero-CDN violation in ui/dist"
}

if (($ImmutableRelease -or $DryRun) -and -not $SkipTests) {
    Write-Host "[deploy-freenet] Running mandatory pre-release unit & scalability tests..."
    & npm test --prefix (Join-Path $repoRoot "ui")
    if ($LASTEXITCODE -ne 0) { throw "Pre-release unit tests failed" }
}

# 2. Prepare state/key directory
$workDir = $StateDir
$ephemeral = $false
if ($ImmutableRelease) {
    $workDir = Join-Path $env:TEMP ("geolattice-immutable-" + [Guid]::NewGuid().ToString("N"))
    $ephemeral = $true
}
New-Item -ItemType Directory -Force -Path $workDir | Out-Null

$localWebContract = Join-Path $workDir "web.contract.wasm"
if ((Resolve-Path $WebContractWasm).Path -ne (Resolve-Path $localWebContract -ErrorAction SilentlyContinue)?.Path) {
    Copy-Item $WebContractWasm $localWebContract -Force
}

$keyFile = Join-Path $workDir "web-container-keys.toml"
$parameters = Join-Path $workDir "webapp.parameters"
$metadata = Join-Path $workDir "webapp.metadata"
$archive = Join-Path $workDir "webapp.bootstrap.tar.xz"
$state = Join-Path $workDir "webapp.state"
$versionFile = Join-Path $workDir "version"

try {
    if (-not (Test-Path $keyFile)) {
        Write-Host "[deploy-freenet] Generating new WebContainer Ed25519 signing key at $keyFile..."
        & $webContainerTool generate --output $keyFile
        if ($LASTEXITCODE -ne 0) { throw "web-container-tool generate failed" }
    }

    $nextVer = 1
    if (-not $ephemeral -and (Test-Path $versionFile)) {
        $nextVer = [int]((Get-Content $versionFile -Raw).Trim()) + 1
    }
    if ($Version -gt 0) { $nextVer = $Version }

    # Pre-derive exact WebContainer ContractInstanceId (depends only on web-container-keys.toml + web.contract.wasm)
    if (-not (Test-Path $parameters)) {
        $probeDir = Join-Path $workDir "probe-empty"
        $probeArch = Join-Path $workDir "probe.tar.xz"
        $probeMeta = Join-Path $workDir "probe.metadata"
        New-Item -ItemType Directory -Force -Path $probeDir | Out-Null
        Set-Content -Path (Join-Path $probeDir "init.txt") -Value "init" -NoNewline -Encoding utf8
        New-TarXzArchive -SourceDir $probeDir -ArchivePath $probeArch -CompressionLevel 1
        $env:PROJECT_ID = "geolattice"
        & $webContainerTool sign --key-file $keyFile --input $probeArch --output $probeMeta --parameters $parameters --version $nextVer
        if ($LASTEXITCODE -ne 0) { throw "web-container-tool probe sign failed" }
        Remove-Item $probeDir -Recurse -Force -ErrorAction SilentlyContinue
        Remove-Item $probeArch, $probeMeta -Force -ErrorAction SilentlyContinue
    }
    $contractId = (& $fdev get-contract-id --code $localWebContract --parameters $parameters).Trim()
    if ($LASTEXITCODE -ne 0 -or -not $contractId) { throw "fdev get-contract-id failed" }

    Set-Content -Path (Join-Path $distDir "version.txt") -Value "$nextVer" -NoNewline -Encoding utf8
    Set-Content -Path (Join-Path $distDir "webapp-id.txt") -Value "$contractId" -NoNewline -Encoding utf8

    Write-Host "[deploy-freenet] Packing ui/dist into tar.xz (version $nextVer, webapp=$contractId)..."
    New-TarXzArchive -SourceDir $distDir -ArchivePath $archive -CompressionLevel 6
    $archSize = (Get-Item $archive).Length
    Write-Host "[deploy-freenet] Archive size: $archSize bytes ($([Math]::Round($archSize/1024, 1)) KB)"

    if ($DryRun) {
        Write-Host "[deploy-freenet] DRY RUN OK — pre-flight checks, Zero-CDN, unit tests & tar.xz packaging passed (nothing published, key untouched)."
        return
    }

    $env:PROJECT_ID = "geolattice"
    & $webContainerTool sign --key-file $keyFile --input $archive --output $metadata --parameters $parameters --version $nextVer
    if ($LASTEXITCODE -ne 0) { throw "web-container-tool sign failed" }

    Write-WebContainerState -MetadataPath $metadata -ArchivePath $archive -StatePath $state

    Write-Host "[deploy-freenet] Publishing GeoLattice v$nextVer to Freenet node (port $ApiPort)..."
    Write-Host "[deploy-freenet] Contract ID: $contractId"
    & $fdev publish --code $localWebContract --parameters $parameters contract --state $state
    if ($LASTEXITCODE -ne 0) { throw "fdev publish failed" }

    if ($ephemeral) {
        $logPath = Join-Path $StateDir "immutable-releases.log"
        New-Item -ItemType Directory -Force -Path $StateDir | Out-Null
        $stamp = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        Add-Content -Path $logPath -Value "$stamp version=$nextVer contract_id=$contractId url=https://freenet.org/open/#$contractId/"
        Write-Host "[deploy-freenet] Recorded immutable release in $logPath"
    } else {
        Set-Content -Path $versionFile -Value "$nextVer" -NoNewline -Encoding utf8
        Set-Content -Path (Join-Path $workDir "contract-id.txt") -Value "$contractId" -NoNewline -Encoding utf8
    }

    # Verify live HTTP gateway serves our exact version.txt
    $verUrl = "http://127.0.0.1:$ApiPort/v1/contract/web/$contractId/version.txt?t=$(Get-Random)"
    $liveVer = (Invoke-RestMethod -Uri $verUrl -TimeoutSec 10).ToString().Trim()
    if ($liveVer -ne "$nextVer") {
        throw "Live version mismatch: expected $nextVer, got $liveVer"
    }
    Write-Host "[deploy-freenet] SUCCESS! Live on Freenet (version=$liveVer):"
    Write-Host "  Local URL:   http://127.0.0.1:$ApiPort/v1/contract/web/$contractId/"
    Write-Host "  Freenet URL: https://freenet.org/open/#$contractId/"
} finally {
    if ($ephemeral -and (Test-Path $workDir)) {
        Remove-Item $workDir -Recurse -Force -ErrorAction SilentlyContinue
        Write-Host "[deploy-freenet] Ephemeral burn-key destroyed."
    }
}
