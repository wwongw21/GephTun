# Verify the entire current candidate before running any isolated checks.
[CmdletBinding()]
param([switch]$VerifyPackage)
$ErrorActionPreference = 'Stop'
$package = Join-Path $PSScriptRoot 'GephTun'

# This is the source distribution digest in QUICKSTART.md. The verifier and
# its dot-sourced helpers are themselves package members, so check them here.
$sourceManifestSha256 = '00d3dd5832f46f23c696b79a66b75c5e13f46a7ffbdea0dc5e535945d79b3c20'

function Assert-LocalEntry([string]$Path) {
    if ([IO.File]::GetAttributes($Path) -band [IO.FileAttributes]::ReparsePoint) {
        throw "Redirected source path: $Path"
    }
}

function Assert-SourceDirectory([string]$Directory) {
    foreach ($item in Get-ChildItem -LiteralPath $Directory -Force) {
        Assert-LocalEntry $item.FullName
        $relative = $item.FullName.Substring($package.Length + 1).Replace([IO.Path]::DirectorySeparatorChar, '/')
        # Match the sealed verifier's -SourceTree metadata exclusions.
        if ($relative -cin @('.git', '.gitignore', '.gitattributes', 'AGENTS.md')) { continue }
        if ($item.PSIsContainer) {
            Assert-SourceDirectory $item.FullName
            continue
        }
        if ($relative -ceq 'PACKAGE-MANIFEST.json') { continue }
        $entry = $remaining[$relative]
        if ($null -eq $entry) { throw "Unlisted source file: $relative" }
        if ($item.Length -ne $entry.Bytes -or
            (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash -ne $entry.Sha256) {
            throw "Source file differs from manifest: $relative"
        }
        [void]$remaining.Remove($relative)
    }
}

for ($parent = $package; $parent; $parent = [IO.Path]::GetDirectoryName($parent)) {
    Assert-LocalEntry $parent
}
$manifestPath = Join-Path $package 'PACKAGE-MANIFEST.json'
Assert-LocalEntry $manifestPath
# Parse the same bytes we checked, including any original line endings.
$bytes = [IO.File]::ReadAllBytes($manifestPath)
$stream = [IO.MemoryStream]::new($bytes)
try {
    if ((Get-FileHash -InputStream $stream -Algorithm SHA256).Hash -ne $sourceManifestSha256) {
        throw 'Source manifest differs from the documented candidate.'
    }
} finally { $stream.Dispose() }
$manifest = [Text.Encoding]::UTF8.GetString($bytes) | ConvertFrom-Json
$remaining = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
foreach ($entry in $manifest.Files) { $remaining.Add($entry.Path, $entry) }
Assert-SourceDirectory $package
if ($remaining.Count) { throw "Missing source files: $($remaining.Keys -join ', ')" }

$validation = Get-Content -LiteralPath (Join-Path $package 'tests/current-validation.json') -Raw -Encoding UTF8 | ConvertFrom-Json
$evidence = Join-Path $PSScriptRoot 'evidence'
$receipt = Join-Path $evidence 'CSHARP-COMPILE-RECEIPT.json'
Assert-LocalEntry $evidence
Assert-LocalEntry $receipt
if ((Get-FileHash -LiteralPath $receipt -Algorithm SHA256).Hash -ne $validation.CSharpCompileReceiptSha256) {
    throw 'Compile-only receipt differs from the source validation record.'
}

# Keep the full release, qualification and receipt checks in the verifier.
$result = & (Join-Path $package 'Verify-GephTun.ps1') -SourceTree
if (-not $? -or $result -is [array] -or $result.Success -isnot [bool] -or -not $result.Success -or
    $result.Files -isnot [int] -or $result.Files -ne $manifest.Files.Count -or
    $result.ProductionQualified -isnot [bool] -or $result.ProductionQualified -or
    $result.NativeWindowsAcceptance -cne 'NOT_RUN' -or $result.Version -cne $manifest.Version -or
    $result.CandidateRevision -cne $manifest.CandidateRevision) {
    throw 'Package verifier did not confirm the complete source candidate.'
}
$result
if ($VerifyPackage) { return }
Write-Host 'Running isolated controller tests with substitute OS and network operations.'
& (Join-Path $package 'tests/Controller.Tests.ps1')
# A nested script's exit 1 does not automatically fail pwsh -File.
if (-not $?) { throw 'Isolated controller tests failed.' }
