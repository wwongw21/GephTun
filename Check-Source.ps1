# Verify the entire current candidate before running any isolated checks.
[CmdletBinding()]
param([switch]$VerifyPackage)
$ErrorActionPreference = 'Stop'
$package = Join-Path $PSScriptRoot 'GephTun'
& (Join-Path $package 'Verify-GephTun.ps1') -SourceTree
if ($VerifyPackage) { return }
Write-Host 'Running isolated controller tests with substitute OS and network operations.'
& (Join-Path $package 'tests/Controller.Tests.ps1')
