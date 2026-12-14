<#
.SYNOPSIS
Publishes GeoLattice Tier B HD Basemap tiles (54 immutable contracts) and
Global Search Index chunks (4 immutable contracts) to a Freenet node.
Idempotent: skips chunks already present on the node unless -Force is set.
#>
[CmdletBinding()]
param(
    [int]$Port = 7509,
    [switch]$Force,
    [string]$OnlyRegion = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$scriptPath = Join-Path $repoRoot "scripts\publish-basemap-freenet.mjs"

$nodeArgs = @($scriptPath, "--port", "$Port")
if ($Force) { $nodeArgs += "--force" }
if ($OnlyRegion) { $nodeArgs += @("--only-region", $OnlyRegion) }

& node @nodeArgs
if ($LASTEXITCODE -ne 0) {
    throw "publish-basemap-freenet failed with exit code $LASTEXITCODE"
}
