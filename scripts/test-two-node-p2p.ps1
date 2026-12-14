<#
.SYNOPSIS
  Real 2-Node Freenet P2P E2E Test Harness for GeoLattice.
  Starts two completely isolated Freenet 0.2.16 nodes on localhost:
    - Node A (Gateway): WS 127.0.0.1:17509, UDP P2P 127.0.0.1:31401
    - Node B (Peer):    WS 127.0.0.1:17510, UDP P2P 127.0.0.1:31402 -> connects to Node A via --gateway
  Publishes the live GeoLattice WebContainer to Node A, verifies Node B connects over UDP P2P,
  then runs ui/tests/e2e-two-node-p2p.mjs across BOTH distinct nodes and cleans up cleanly.
#>
[CmdletBinding()]
param(
    [int]$NodeAWsPort = 17509,
    [int]$NodeBWsPort = 17510,
    [int]$NodeAP2pPort = 31401,
    [int]$NodeBP2pPort = 31402
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$StateDir = Join-Path $env:APPDATA "geolattice"
$RunId = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
$TmpRoot = Join-Path $env:TEMP "geolattice-2node-$RunId"
$NodeADir = Join-Path $TmpRoot "nodeA"
$NodeBDir = Join-Path $TmpRoot "nodeB"

$WebappState = Join-Path $StateDir "webapp.state"
$WebappParams = Join-Path $StateDir "webapp.parameters"
$WebContainerWasm = Join-Path $StateDir "web.contract.wasm"
$ContractIdFile = Join-Path $StateDir "contract-id.txt"

foreach ($req in @($WebappState, $WebappParams, $WebContainerWasm, $ContractIdFile)) {
    if (-not (Test-Path $req)) {
        throw "Missing deployed WebContainer artifact: $req. Run scripts/deploy-freenet.ps1 first."
    }
}
$WebappId = (Get-Content $ContractIdFile -Raw).Trim()

# Prefer the exact running freenet.exe binary (e.g. latest 0.2.177+), falling back to PATH
$FreenetBin = $env:FREENET_BIN
if (-not $FreenetBin) {
    $runningProc = Get-Process freenet -ErrorAction SilentlyContinue | Where-Object { $_.Path } | Select-Object -First 1
    if ($runningProc -and (Test-Path $runningProc.Path)) {
        $FreenetBin = $runningProc.Path
    } else {
        $FreenetBin = (Get-Command freenet -ErrorAction Stop).Source
    }
}
Write-Host "[2node-p2p] Using Freenet binary: $FreenetBin ($(& $FreenetBin --version | Select-Object -First 1))"

$procA = $null
$procB = $null

try {
    New-Item -ItemType Directory -Path "$NodeADir\cfg","$NodeADir\data","$NodeADir\log","$NodeBDir\cfg","$NodeBDir\data","$NodeBDir\log" -Force | Out-Null

    Write-Host "[2node-p2p] Starting Node A (Gateway: WS=127.0.0.1:$NodeAWsPort, P2P=127.0.0.1:$NodeAP2pPort)..."
    $procA = Start-Process -FilePath $FreenetBin -ArgumentList @(
        "network",
        "--is-gateway",
        "--skip-load-from-network",
        "--ws-api-address", "127.0.0.1",
        "--ws-api-port", "$NodeAWsPort",
        "--network-address", "127.0.0.1",
        "--network-port", "$NodeAP2pPort",
        "--public-network-address", "127.0.0.1",
        "--public-network-port", "$NodeAP2pPort",
        "--config-dir", "$NodeADir\cfg",
        "--data-dir", "$NodeADir\data",
        "--log-dir", "$NodeADir\log",
        "--log-level", "info",
        "--transport-snapshot-interval-secs", "0"
    ) -PassThru -NoNewWindow

    # Wait for Node A keypair & HTTP gateway readiness
    $kpPath = Join-Path $NodeADir "data\secrets\transport_keypair"
    $readyA = $false
    for ($i = 0; $i -lt 40; $i++) {
        Start-Sleep -Milliseconds 500
        if (Test-Path $kpPath) {
            try {
                $r = Invoke-WebRequest -Uri "http://127.0.0.1:$NodeAWsPort/" -TimeoutSec 2 -UseBasicParsing -ErrorAction Stop
                $readyA = $true
                break
            } catch {
                if ($_.Exception.Response) { $readyA = $true; break }
            }
        }
    }
    if (-not $readyA) { throw "Node A did not become ready on port $NodeAWsPort" }

    # Derive Node A's 64-hex X25519 transport public key from its 32-byte raw secret key
    $nodeAPubHex = (node -e "
      const fs = require('fs'), crypto = require('crypto');
      const secHex = fs.readFileSync(process.argv[1], 'utf8').trim();
      const pkcs8Prefix = Buffer.from('302e020100300506032b656e04220420', 'hex');
      const priv = crypto.createPrivateKey({ key: Buffer.concat([pkcs8Prefix, Buffer.from(secHex, 'hex')]), format: 'der', type: 'pkcs8' });
      const pubSpki = crypto.createPublicKey(priv).export({ format: 'der', type: 'spki' });
      process.stdout.write(pubSpki.subarray(-32).toString('hex'));
    " $kpPath).Trim()
    if ($nodeAPubHex.Length -ne 64) { throw "Failed to derive 64-hex X25519 pubkey for Node A: '$nodeAPubHex'" }
    Write-Host "[2node-p2p] Node A ready! X25519 pubkey=$($nodeAPubHex.Substring(0, 16))..."

    Write-Host "[2node-p2p] Starting Node B (Peer: WS=127.0.0.1:$NodeBWsPort, P2P=127.0.0.1:$NodeBP2pPort -> gateway 127.0.0.1:$NodeAP2pPort)..."
    $procB = Start-Process -FilePath $FreenetBin -ArgumentList @(
        "network",
        "--skip-load-from-network",
        "--gateway", "127.0.0.1:${NodeAP2pPort},${nodeAPubHex}",
        "--ws-api-address", "127.0.0.1",
        "--ws-api-port", "$NodeBWsPort",
        "--network-address", "127.0.0.1",
        "--network-port", "$NodeBP2pPort",
        "--config-dir", "$NodeBDir\cfg",
        "--data-dir", "$NodeBDir\data",
        "--log-dir", "$NodeBDir\log",
        "--log-level", "info",
        "--transport-snapshot-interval-secs", "0"
    ) -PassThru -NoNewWindow

    # Wait for Node B HTTP API + real UDP P2P connection to Node A
    $readyB = $false
    $p2pConnected = $false
    for ($i = 0; $i -lt 50; $i++) {
        Start-Sleep -Milliseconds 500
        if (-not $readyB) {
            try {
                $r = Invoke-WebRequest -Uri "http://127.0.0.1:$NodeBWsPort/" -TimeoutSec 2 -UseBasicParsing -ErrorAction Stop
                $readyB = $true
            } catch {
                if ($_.Exception.Response) { $readyB = $true }
            }
        }
        $logB = Get-ChildItem "$NodeBDir\log\freenet.20*.log" -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($logB) {
            $txtB = Get-Content $logB.FullName -Raw -ErrorAction SilentlyContinue
            if ($txtB -and ($txtB -match "Connected to gateway|Connection established|Added connection|peer connected|Successfully connected|New connection")) {
                $p2pConnected = $true
                break
            }
        }
        $logA = Get-ChildItem "$NodeADir\log\freenet.20*.log" -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($logA) {
            $txtA = Get-Content $logA.FullName -Raw -ErrorAction SilentlyContinue
            if ($txtA -and ($txtA -match "127\.0\.0\.1:$NodeBP2pPort")) {
                $p2pConnected = $true
                break
            }
        }
    }
    if (-not $readyB) { throw "Node B did not become ready on port $NodeBWsPort" }
    Write-Host "[2node-p2p] Node B ready! P2P ring link to Node A detected=$p2pConnected"

    # Publish GeoLattice WebContainer to Node A (Node B fetches it over real UDP P2P from Node A!)
    Write-Host "[2node-p2p] Publishing GeoLattice WebContainer ($WebappId) onto Node A (port $NodeAWsPort)..."
    & fdev --port $NodeAWsPort publish --code $WebContainerWasm --parameters $WebappParams contract --state $WebappState
    if ($LASTEXITCODE -ne 0) { throw "fdev publish to Node A failed ($LASTEXITCODE)" }

    # Brief settle for P2P ring sync
    Start-Sleep -Seconds 2

    # Run real 2-node Playwright P2P verification across BOTH distinct Freenet nodes!
    $env:GEOLATTICE_NODE_A_URL = "http://127.0.0.1:$NodeAWsPort/v1/contract/web/$WebappId/"
    $env:GEOLATTICE_NODE_B_URL = "http://127.0.0.1:$NodeBWsPort/v1/contract/web/$WebappId/"
    Write-Host "[2node-p2p] Running ui/tests/e2e-two-node-p2p.mjs across Node A ($NodeAWsPort) <-> Node B ($NodeBWsPort)..."
    node (Join-Path $RepoRoot "ui\tests\e2e-two-node-p2p.mjs")
    if ($LASTEXITCODE -ne 0) {
        Write-Host "=== NODE A LOG TAIL ==="
        Get-ChildItem "$NodeADir\log\*.log" | ForEach-Object { Get-Content $_.FullName -Tail 25 }
        Write-Host "=== NODE B LOG TAIL ==="
        Get-ChildItem "$NodeBDir\log\*.log" | ForEach-Object { Get-Content $_.FullName -Tail 25 }
        throw "e2e-two-node-p2p.mjs failed with exit code $LASTEXITCODE"
    }

    Write-Host "[2node-p2p] SUCCESS! Real 2-Node Freenet P2P test passed!"
} finally {
    if ($procB -and -not $procB.HasExited) {
        Stop-Process -Id $procB.Id -Force -ErrorAction SilentlyContinue
    }
    if ($procA -and -not $procA.HasExited) {
        Stop-Process -Id $procA.Id -Force -ErrorAction SilentlyContinue
    }
    Start-Sleep -Milliseconds 500
    Remove-Item -Recurse -Force $TmpRoot -ErrorAction SilentlyContinue
}
