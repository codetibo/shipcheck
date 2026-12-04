# Security

> **SHIP** — no blocking security findings

Last scan `20261204152346-1639b4ae75` on 2026-12-04T15:23:47.306Z · score 90/100 · policy blocks on CRITICAL, HIGH.

| Critical | High | Medium | Low | Total |
| ---: | ---: | ---: | ---: | ---: |
| 0 | 0 | 5 | 0 | 5 |

## What is blocking

Nothing. No finding at or above the policy threshold is open.

## Scanners

| Scanner | Status | Detail | Findings |
| --- | --- | --- | ---: |
| secrets | ok | 35 files scanned for credentials; 1 commit scanned for historical credentials | 0 |
| sast | ok | 18 source files analysed (245 KB) | 4 |
| iac | ok | 2 infrastructure/config files checked | 1 |
| sca | ok | 3 packages audited via OSV (3 npm), 0 advisory matches. | 0 |

## Reproduce

```bash
npx shipcheck scan          # scan + verdict
npx shipcheck prove --all    # re-run proofs
npx shipcheck serve          # local dashboard
```

## Review

- Full evidence and fixes: [`.shipcheck/findings.md`](.shipcheck/findings.md)
- Machine-readable result: [`.shipcheck/last-scan.json`](.shipcheck/last-scan.json)
- Proof harnesses: [`.shipcheck/proofs/`](.shipcheck/proofs)
- Policy: [`.shipcheck.json`](.shipcheck.json)

_Findings marked proven have been executed. Confirmed findings come from static evidence. Unverified findings are heuristics and do not block by default._

