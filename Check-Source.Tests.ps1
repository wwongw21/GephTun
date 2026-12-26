# Exercise the standalone launcher against a temporary, entirely synthetic package.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$root = Join-Path ([IO.Path]::GetTempPath()) ('source checks ' + [guid]::NewGuid())
$package = Join-Path $root 'GephTun'
$checker = Join-Path $root 'Check-Source.ps1'
$trace = Join-Path $root 'trace.txt'
$mode = Join-Path $root 'mode.txt'

function Test-Check([string]$Case, [string]$Calls, [string]$Failure = '', [switch]$VerifyPackage) {
    [IO.File]::WriteAllText($trace, '')
    [IO.File]::WriteAllText($mode, $Case)
    $message = ''
    try { $null = & $checker -VerifyPackage:$VerifyPackage }
    catch { $message = $_.Exception.Message }
    $actual = [IO.File]::ReadAllText($trace)
    if ($actual -cne $Calls -or ($Failure -and -not $message.Contains($Failure)) -or (!$Failure -and $message)) {
        throw "Unexpected outcome for $Case (calls '$actual', error '$message')"
    }
    Write-Host "PASS $Case"
}

try {
    [void][IO.Directory]::CreateDirectory((Join-Path $package 'tests'))
    [void][IO.Directory]::CreateDirectory((Join-Path $root 'evidence'))
    $receipt = Join-Path $root 'evidence/CSHARP-COMPILE-RECEIPT.json'
    $manifest = Join-Path $package 'PACKAGE-MANIFEST.json'
    $verifier = Join-Path $package 'Verify-GephTun.ps1'
    $controller = Join-Path $package 'tests/Controller.Tests.ps1'
    [IO.File]::WriteAllText($receipt, '{}')
    $validation = @{ CSharpCompileReceiptSha256 = (Get-FileHash -LiteralPath $receipt).Hash }
    [IO.File]::WriteAllText((Join-Path $package 'tests/current-validation.json'), ($validation | ConvertTo-Json))
    [IO.File]::WriteAllText($verifier, @'
param([switch]$SourceTree)
if (!$SourceTree) { throw 'Missing source flag' }
[IO.File]::AppendAllText((Join-Path $PSScriptRoot '../trace.txt'), 'V')
$case = [IO.File]::ReadAllText((Join-Path $PSScriptRoot '../mode.txt'))
if ($case -eq 'missing result') { return }
[pscustomobject]@{
    Success=($case -ne 'reported failure')
    Files=3
    Version='1'
    CandidateRevision='fixture'
    ProductionQualified=($case -eq 'unexpected qualification')
    NativeWindowsAcceptance=if ($case -eq 'unexpected acceptance') { 'PASS' } else { 'NOT_RUN' }
}
if ($case -eq 'verifier exit') { exit 1 }
'@)
    [IO.File]::WriteAllText($controller, @'
[IO.File]::AppendAllText((Join-Path $PSScriptRoot '../../trace.txt'), 'C')
if ([IO.File]::ReadAllText((Join-Path $PSScriptRoot '../../mode.txt')) -eq 'controller exit') { exit 1 }
'@)
    $files = foreach ($name in 'Verify-GephTun.ps1','tests/Controller.Tests.ps1','tests/current-validation.json') {
        $path = Join-Path $package $name
        @{Path=$name; Bytes=(Get-Item -LiteralPath $path).Length; Sha256=(Get-FileHash -LiteralPath $path).Hash}
    }
    $json = @{Version='1'; CandidateRevision='fixture'; Files=$files} | ConvertTo-Json -Depth 4
    [IO.File]::WriteAllText($manifest, $json)

    # Only the temporary launcher's pin is for the synthetic files.
    $candidate = (Get-FileHash -LiteralPath (Join-Path $PSScriptRoot 'GephTun/PACKAGE-MANIFEST.json')).Hash.ToLowerInvariant()
    $source = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'Check-Source.ps1'))
    [IO.File]::WriteAllText($checker, $source.Replace($candidate, (Get-FileHash -LiteralPath $manifest).Hash))

    Test-Check 'verify only' 'V' -VerifyPackage
    Test-Check 'complete' 'VC'
    foreach ($case in 'reported failure','missing result','verifier exit','unexpected qualification','unexpected acceptance') {
        Test-Check $case 'V' 'Package verifier did not confirm'
    }
    Test-Check 'controller exit' 'VC' 'Isolated controller tests failed'

    [IO.File]::AppendAllText($manifest, ' ')
    Test-Check 'changed manifest' '' 'Source manifest differs' -VerifyPackage
    [IO.File]::WriteAllText($manifest, $json)
    [IO.File]::WriteAllText($receipt, '[]')
    Test-Check 'changed receipt' '' 'Compile-only receipt differs'
    [IO.File]::WriteAllText($receipt, '{}')
    $extra = Join-Path $package 'extra.txt'
    [IO.File]::WriteAllText($extra, '')
    Test-Check 'unlisted file' '' 'Unlisted source file'
    [IO.File]::Delete($extra)
    $body = [IO.File]::ReadAllText($verifier)
    [IO.File]::WriteAllText($verifier, $body.Replace('fixture', 'changed'))
    Test-Check 'same-size verifier change' '' 'Source file differs'
    [IO.File]::WriteAllText($verifier, $body)
    [IO.File]::Delete($controller)
    Test-Check 'incomplete package' '' 'Missing source files' -VerifyPackage
} finally {
    if ([IO.Directory]::Exists($root)) { [IO.Directory]::Delete($root, $true) }
}
