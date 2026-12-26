# Run only the isolated supervisor suite. Package verification remains separate.
[CmdletBinding()]
param([switch]$VerifyPackage)
$ErrorActionPreference = 'Stop'
$package = Join-Path $PSScriptRoot 'GephTun'
$manifest = Get-Content -LiteralPath (Join-Path $package 'PACKAGE-MANIFEST.json') -Raw -Encoding UTF8 | ConvertFrom-Json
$changed = @(
    foreach ($entry in $manifest.Files) {
        $path = Join-Path $package $entry.Path
        if (-not (Test-Path -LiteralPath $path -PathType Leaf) -or
            (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $entry.Sha256) {
            $entry.Path
        }
    }
)
if ($changed.Count) {
    Write-Warning "Package verification blocked by $($changed.Count) manifest differences."
    foreach ($name in $changed) { Write-Warning $name }
}
if ($VerifyPackage) {
    & (Join-Path $package 'Verify-GephTun.ps1') -SourceTree
    return
}
if ($changed | Where-Object { $_ -notlike 'docs/history/1.3.9/*' }) {
    throw 'Unexpected source changes. Review before running the isolated suite.'
}
Write-Host 'Running controller tests with substitute OS and network operations. No package approval.'
& (Join-Path $package 'tests/Controller.Tests.ps1')
