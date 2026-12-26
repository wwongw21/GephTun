# Check the current GephTun candidate

From the repository root, run these commands in PowerShell 7.

```powershell
pwsh -NoProfile -File ./Check-Source.Tests.ps1
pwsh -NoProfile -File ./Check-Source.ps1
pwsh -NoProfile -File ./GephTun/tests/Verify-IdentityCandidate.Tests.ps1
```

The first command tests the root checker against temporary fixtures.
The checker validates the documented manifest digest, package files and
external compile receipt before loading any candidate scripts. It then runs
the package verifier and isolated controller suite. Use `-VerifyPackage` to
skip the controller suite. Run the last command only after the checker
passes. It exercises the receipt and package verifier with temporary fixtures.

## Source history

The original [package manifest](https://github.com/wwongw21/GephTun/blob/22ac99d00d8c5f63a53a29f7e95ead9fc790eb01/GephTun/PACKAGE-MANIFEST.json) predates path redaction
in six archived files under `GephTun/docs/history/1.3.9/`.
The current copies contain `<USERPROFILE>` placeholders and match the
preserved 1.5.0 base and development copies byte for byte. The source
distribution records their actual sizes and SHA-256 values. All other
manifest entries, the files themselves, binaries, verification logic,
external compile receipt and qualification records are unchanged.

| Archived file | Original bytes | Source bytes |
| --- | ---: | ---: |
| original-archive-index.json | 1125 | 1105 |
| original-cleanup-summary.json | 560 | 555 |
| README.md | 3997 | 3994 |
| receipts/controller-results.json | 114471 | 114466 |
| RECONCILIATION.json | 15102130 | 15017825 |
| VALIDATION.md | 4057 | 4042 |

The original manifest is preserved in Git at `22ac99d00d8c5f63a53a29f7e95ead9fc790eb01`.
Its SHA-256 is `da52a68e95248da7b57297983c538dce34821f170e7c8d79d4397d68639d5adc`.
The source distribution manifest SHA-256 is `00d3dd5832f46f23c696b79a66b75c5e13f46a7ffbdea0dc5e535945d79b3c20`.

## Scope

All 146 entries verified. The isolated controller checks and 21 verifier
tests passed on Linux. This is an unqualified Windows candidate. No live
tunnel, firewall changes, driver installation or reboot was tested.
