# Security

> **SHIP** — no blocking security findings

Last scan `20261204154008-a582093fcf` on 2026-12-04T15:40:09.543Z · score 87/100 · policy blocks on CRITICAL, HIGH.

| Critical | High | Medium | Low | Total |
| ---: | ---: | ---: | ---: | ---: |
| 0 | 0 | 6 | 0 | 6 |

## What is blocking

Nothing. No finding at or above the policy threshold is open.

## Scanners

| Scanner | Status | Detail | Findings |
| --- | --- | --- | ---: |
| secrets | ok | 37 files scanned for credentials; 6 commits scanned for historical credentials | 0 |
| sast | ok | 19 source files analysed (251 KB) | 5 |
| iac | ok | 3 infrastructure/config files checked | 1 |
| sca | ok | 3 packages audited via OSV (3 npm), 0 advisory matches. | 0 |

## Reproduce

```bash
npx shipcheck scan          # scan + verdict
npx shipcheck prove --all    # re-run proofs
npx shipcheck serve          # local dashboard
```

## Review

- Full evidence and fixes: `.shipcheck/findings.md`
- Machine-readable result: `.shipcheck/last-scan.json`
- Proof harnesses: `.shipcheck/proofs/`
- Policy: [`.shipcheck.json`](.shipcheck.json)

_The `.shipcheck/` artifacts are written by `shipcheck scan` and are gitignored by default, so they exist only on the machine that ran it. Run the scan to regenerate them._

_Findings marked proven have been executed. Confirmed findings come from static evidence. Unverified findings are heuristics and do not block by default._

