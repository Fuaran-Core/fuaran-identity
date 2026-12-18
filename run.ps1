#Requires -Version 7.0
[CmdletBinding()]
param(
    [switch] $SkipBoundary
)
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
$global:LASTEXITCODE = 0
if (-not $SkipBoundary) {
    & (Join-Path $PSScriptRoot 'gates/check-publication-boundary.ps1')
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}
Write-Host 'PASS - seed verify gate' -ForegroundColor Green
exit 0
