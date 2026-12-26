# GephTun quick start

Run from the repository root with PowerShell 7.

```sh
pwsh -NoProfile -File ./Check-Source.ps1
```

Checks the manifest under GephTun/ and runs the controller suite with simulated OS and network operations. Six historical files in docs/history/1.3.9 differ from the manifest. The script reports each path.

## Verification

The isolated controller suite passed. Adding -VerifyPackage invokes the original strict verifier, which exited 1.

## Limits

Package verification remains blocked. Reconcile the six files with trusted release evidence before deployment. No hashes were rewritten and no live tunnel was started.
