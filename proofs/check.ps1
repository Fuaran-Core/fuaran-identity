#Requires -Version 7.0
# Fuaran.Identity — the proof leg. Adapted from the kit's templates/check.ps1 and edited at the three
# declarations below; nothing else in this file is this repository's, and nothing in the kit is copied.
#
# THE KIT IS A PINNED RELEASE ASSET. `proofs/proofs-kit.json` names it — `kit`, `asset`, `url`,
# `sha256`, and `leg` — and the lower half of this file downloads it into proofs/.kit/ (or takes the
# local file -KitAsset / FUARAN_PROOFS_KIT_ASSET names: the offline path), refuses it unless its
# sha256 matches the pin, unpacks it fresh, and runs the engine from it with the asset's prover pin,
# its read-only models and its runtime floor. Nothing of the kit is copied here. Its `leg` field
# selects the prover backend: absent is the legacy leg, `custard` the Custard extraction leg.
#
# THE ENGINE IS `kit/check-proof-leg.ps1` in the asset and this file is the caller: it hands the kit
# what this repository has — the models (read from modules.json), where the oracle host lives, and
# which test families the host step runs — and the kit runs the leg.
#
# The flags this file forwards are the leg's public surface:
#   -Runs N          N cold-cache verifications of every model (CI asks for 3)
#   -Extract         rewrite the committed oracle/*.fs from a fresh extraction, then commit them
#   -SkipOracleHost  leave the host families to the repository's own gate, which runs the suite
#   -Strict          the recorded run: a cost overrun stays a finding (never red); an incomplete
#                    budget declaration is red
#   -CacheDir <dir>  put the checked-module cache somewhere you name
#   -KitAsset <file> the kit asset as a local file instead of the pin's url (verified all the same)
[CmdletBinding()]
param(
    [switch] $Extract,
    [switch] $SkipOracleHost,
    [switch] $Strict,
    [string] $CacheDir,
    [int]    $Runs = 1,
    [string] $KitAsset
)

$ErrorActionPreference = 'Stop'

# ---- the roster: modules.json ---------------------------------------------------------------------
$roster = @((Get-Content (Join-Path $PSScriptRoot 'modules.json') -Raw | ConvertFrom-Json).modules)
$kinds = @('extracted', 'proofOnly', 'generated', 'shared')
$misdeclared = @($roster | Where-Object { $kinds -notcontains $_.kind -or $null -eq $_.opens } | ForEach-Object { $_.module })
if ($roster.Count -eq 0 -or $misdeclared.Count -gt 0) {
    Write-Host "==== proofs: modules.json is not a roster: no module, or $($misdeclared -join ', ') declare(s) no kind among $($kinds -join ', ') or no opens list" -ForegroundColor Red
    exit 2
}
$modules = @($roster | ForEach-Object { $_.module })
$proofOnly = @($roster | Where-Object { $_.kind -in 'proofOnly', 'generated' } | ForEach-Object { $_.module })

# ---- DECLARATION 1: the host families --------------------------------------------------------------
$hostFilters = @(
    @{
        Filter  = 'Proofs.Oracle'
        Failure = 'the oracle host (Proofs.Oracle) is RED — the extracted SessionModel oracle and Fuaran.Identity disagree over the verdict corpus or generated session sequences, or the perturbed decision probe passed'
    }
    @{
        Filter  = 'Proofs.Ladder'
        Failure = 'the claims ladder (Proofs.Ladder) is RED — proofs.json and this tree disagree; the failing row is named above'
    }
)

# ---- DECLARATION 2: where the host lives ---------------------------------------------------------
$hostProject = 'tests/Fuaran.Identity.Tests'
$hostProjectFile = 'tests/Fuaran.Identity.Tests/Fuaran.Identity.Tests.fsproj'

# ---- DECLARATION 3: the Fable side (the custard leg) ---------------------------------------------
$fableOracle = 'tests/Fuaran.Identity.Tests/Fable'

# ---- nothing below here is per-repository ----------------------------------------------------------

# ---- the kit: the pinned release asset, verified before anything runs ------------------------------
$kitPinFile = Join-Path $PSScriptRoot 'proofs-kit.json'
$kitPin = if (Test-Path $kitPinFile) { Get-Content $kitPinFile -Raw | ConvertFrom-Json } else { $null }
if ($null -eq $kitPin -or $kitPin.kind -ne 'proofsKitPin' -or -not $kitPin.asset -or -not $kitPin.url -or $kitPin.sha256 -notmatch '^[0-9a-f]{64}$') {
    Write-Host "==== proofs: $kitPinFile is not a kit pin (kind proofsKitPin, kit, asset, url, a 64-hex sha256)" -ForegroundColor Red
    exit 2
}
$kitLeg = if ($null -eq $kitPin.PSObject.Properties['leg']) { 'legacy' } else { [string]$kitPin.leg }
$legPin = @{ legacy = 'fstar-pin.json'; custard = 'fstar-pin-custard.json' }[$kitLeg]
if (-not $legPin) {
    Write-Host "==== proofs: $kitPinFile names leg '$kitLeg'; the kit runs 'legacy' (or no leg field) and 'custard'" -ForegroundColor Red
    exit 2
}
$kitRoot = Join-Path $PSScriptRoot '.kit'
New-Item -ItemType Directory -Force $kitRoot | Out-Null
$archive = Join-Path $kitRoot $kitPin.asset
if (-not $KitAsset) { $KitAsset = $env:FUARAN_PROOFS_KIT_ASSET }
if ($KitAsset) {
    $kitSource = [System.IO.Path]::GetFullPath($KitAsset)
    Copy-Item $kitSource $archive -Force
}
else {
    $kitSource = $kitPin.url
    $held = (Test-Path $archive) -and (Get-FileHash $archive -Algorithm SHA256).Hash.ToLowerInvariant() -eq $kitPin.sha256
    if (-not $held) { Invoke-WebRequest -Uri $kitPin.url -OutFile $archive -UseBasicParsing }
}
$kitSha = (Get-FileHash $archive -Algorithm SHA256).Hash.ToLowerInvariant()
if ($kitSha -ne $kitPin.sha256) {
    Remove-Item $archive -Force
    Write-Host "==== proofs: REFUSED the kit asset from $kitSource — its sha256 is $kitSha, the pin ($kitPinFile) is $($kitPin.sha256). Nothing ran." -ForegroundColor Red
    exit 2
}
foreach ($stale in @(Get-ChildItem $kitRoot -Directory -Filter 'run-*' -ErrorAction SilentlyContinue)) {
    $stalePid = 0
    if ([int]::TryParse($stale.Name.Substring(4), [ref] $stalePid) -and $stalePid -ne $PID -and -not (Get-Process -Id $stalePid -ErrorAction SilentlyContinue)) {
        Remove-Item $stale.FullName -Recurse -Force -ErrorAction SilentlyContinue
    }
}
$kit = Join-Path $kitRoot "run-$PID"
if (Test-Path $kit) { Remove-Item $kit -Recurse -Force }
New-Item -ItemType Directory -Force $kit | Out-Null
[System.Formats.Tar.TarFile]::ExtractToDirectory($archive, $kit, $false)
Write-Host "==== proofs: kit $($kitPin.kit) ($($kitPin.asset), sha256 $kitSha) from $kitSource" -ForegroundColor Cyan
$env:FUARAN_PROOFS_KIT_DIR = $kit

$legArgs = @{
    Modules         = $modules
    ProofOnly       = $proofOnly
    ProofsDir       = $PSScriptRoot
    HostProject     = $hostProject
    HostProjectFile = $hostProjectFile
    HostFilters     = $hostFilters
    Runs            = $Runs
    PinFile         = Join-Path $kit $legPin
    ModelDirs       = @(Join-Path $kit 'models')
}
if ($kitLeg -eq 'legacy') { $legArgs.FloorDir = Join-Path $kit 'oracle' }
elseif ($fableOracle) { $legArgs.FableOracle = Join-Path (Split-Path $PSScriptRoot -Parent) $fableOracle }
if ($Extract) { $legArgs.Extract = $true }
if ($SkipOracleHost) { $legArgs.SkipOracleHost = $true }
if ($Strict) { $legArgs.Strict = $true }
if ($CacheDir) { $legArgs.CacheDir = $CacheDir }
New-Item -ItemType Directory -Force (Join-Path $PSScriptRoot 'obj') | Out-Null
$legArgs.SummaryFile = Join-Path $PSScriptRoot 'obj/last-run.json'

& (Join-Path $kit 'kit/check-proof-leg.ps1') @legArgs
if ($LASTEXITCODE -ne 0) { Remove-Item $kit -Recurse -Force -ErrorAction SilentlyContinue; exit $LASTEXITCODE }

& (Join-Path $kit 'kit/check-proof-leg.tests.ps1') -ProofsDir $PSScriptRoot -PinFile (Join-Path $kit $legPin)
$testsExit = $LASTEXITCODE
Remove-Item $kit -Recurse -Force -ErrorAction SilentlyContinue
exit $testsExit
