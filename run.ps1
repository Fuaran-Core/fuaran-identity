#Requires -Version 7.0
<#
.SYNOPSIS
    Check the Fuaran.Identity repository: tools, publication boundary, formatting, build, package and tests on .NET,
    and the shared suite and verdict corpus under Fable on Node.

.DESCRIPTION
    Run `pwsh ./run.ps1`. Stages, in order; the first failure stops the run and exits non-zero, naming the stage:

      1. tools     dotnet tool restore (Fantomas, Fable).
      2. boundary  the publication-boundary sweep (gates/check-publication-boundary.ps1).
      3. format    dotnet fantomas --check src tests.
      4. build     dotnet build Fuaran.Identity.slnx (single-node, non-shared compilation).
      5. tests     Fuaran.Identity packed to artifacts/pack/, then Expecto on .NET (shared unit + corpus cases,
                   concurrency cases, and package nuspec/fable-source assertions).
      6. fable     tests/Fuaran.Identity.Tests/Node transpiled with Fable and run under Node over the same shared cases
                   and verdict corpus.
#>
[CmdletBinding()]
param(
    [string] $Lane = 'full',
    [switch] $SkipBoundary,
    [switch] $SkipFormat,
    [switch] $SkipBuild,
    [switch] $SkipTests,
    [switch] $SkipFable
)

$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$null = $Lane

function Write-Stage([string] $Name) { Write-Host "`n=== $Name ===" -ForegroundColor Cyan }
$skipped = [System.Collections.Generic.List[string]]::new()
function Write-Skip([string] $Name, [string] $Why) {
    $skipped.Add($Name)
    Write-Host "`n=== ${Name}: SKIPPED ($Why) ===" -ForegroundColor Yellow
}

function Stop-OnFailure([string] $Name) {
    if ($global:LASTEXITCODE -ne 0) {
        Write-Host "FAIL - $Name (exit $global:LASTEXITCODE)" -ForegroundColor Red
        exit $global:LASTEXITCODE
    }
    Write-Host "PASS - $Name" -ForegroundColor Green
}

$packages = @(
    'Fuaran.Identity'
)

# 1. tools
Write-Stage 'tools'
$global:LASTEXITCODE = 0
dotnet tool restore
Stop-OnFailure 'tools'

# 2. boundary
if ($SkipBoundary) {
    Write-Skip 'boundary' '-SkipBoundary'
}
else {
    Write-Stage 'boundary'
    $global:LASTEXITCODE = 0
    & (Join-Path $PSScriptRoot 'gates/check-publication-boundary.ps1')
    Stop-OnFailure 'boundary'
}

# 3. format
if ($SkipFormat) {
    Write-Skip 'format' '-SkipFormat'
}
else {
    Write-Stage 'format'
    $global:LASTEXITCODE = 0
    dotnet fantomas --check src tests
    Stop-OnFailure 'format'
}

# 4. build
if ($SkipBuild) {
    Write-Skip 'build' '-SkipBuild'
}
else {
    Write-Stage 'build'
    $global:LASTEXITCODE = 0
    dotnet build Fuaran.Identity.slnx --nologo -c Debug -m:1 -nr:false -p:UseSharedCompilation=false
    Stop-OnFailure 'build'
}

# 5. tests
if ($SkipTests) {
    Write-Skip 'tests' '-SkipTests'
}
else {
    Write-Stage 'tests'
    $packOut = Join-Path 'artifacts' 'pack'
    if (Test-Path -LiteralPath $packOut) { Remove-Item -LiteralPath $packOut -Recurse -Force }
    foreach ($package in $packages) {
        $global:LASTEXITCODE = 0
        $project = Join-Path 'src' $package "$package.fsproj"
        if ($SkipBuild) {
            dotnet pack $project -c Debug -o $packOut --nologo -m:1 -nr:false -p:UseSharedCompilation=false
        }
        else {
            dotnet pack $project -c Debug -o $packOut --nologo --no-build -m:1 -nr:false -p:UseSharedCompilation=false
        }
        Stop-OnFailure "tests (pack src/$package)"
    }

    foreach ($suite in @('Fuaran.Identity.Tests')) {
        $global:LASTEXITCODE = 0
        if ($SkipBuild) {
            dotnet run --project (Join-Path 'tests' $suite) -c Debug -- --summary
        }
        else {
            dotnet run --project (Join-Path 'tests' $suite) -c Debug --no-build -- --summary
        }
        Stop-OnFailure "tests ($suite)"
    }
}

# 6. fable
if ($SkipFable) {
    Write-Skip 'fable' '-SkipFable'
}
else {
    Write-Stage 'fable'
    $nodeProject = Join-Path 'tests' 'Fuaran.Identity.Tests' 'Node'
    $nodeOut = Join-Path $nodeProject 'output'
    if (Test-Path -LiteralPath $nodeOut) { Remove-Item -LiteralPath $nodeOut -Recurse -Force }
    $global:LASTEXITCODE = 0
    dotnet fable (Join-Path $nodeProject 'Fuaran.Identity.Tests.Node.fsproj') -o $nodeOut --noCache
    Stop-OnFailure 'fable (transpile tests/Fuaran.Identity.Tests/Node)'

    $global:LASTEXITCODE = 0
    $node = Get-Command node -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -eq $node) {
        Write-Host 'the Node runner needs node, and there is no node on PATH' -ForegroundColor Red
        $global:LASTEXITCODE = 1
    }
    else {
        & $node.Source (Join-Path $nodeOut 'Main.js')
    }
    Stop-OnFailure 'fable (the shared cases under Node)'
}

if ($skipped.Count -gt 0) {
    Write-Host "`nEvery stage that ran passed. SKIPPED, and not checked by this run: $($skipped -join ', ')." -ForegroundColor Yellow
}
else {
    Write-Host "`nEvery stage passed." -ForegroundColor Green
}
