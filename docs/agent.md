# Using shipcheck from a coding agent

The design goal: an agent runs **one command** and gets an unambiguous answer it
can act on without scraping prose.

## The command

```bash
npx shipcheck scan --json
```

- Exit `0` → **SHIP**
- Exit `1` → **NOT YET**
- Exit `2` → usage or runtime error

`--json` writes exactly one JSON object to stdout. Scanner progress goes to
stderr-free no-op logging, so stdout stays parseable.

## The contract

```jsonc
{
  "verdict": {
    "status": "NOT YET",            // "SHIP" | "NOT YET"
    "blockingCount": 2,
    "score": 68,
    "headline": "NOT YET — 2 blocking findings",
    "reasons": [
      {
        "ruleId": "sast/sql-injection",
        "title": "SQL built from request input",
        "severity": "critical",
        "status": "proven",          // proven | confirmed | suspected
        "count": 1,
        "why": "Untrusted input is interpolated into a SQL statement…",
        "fix": "Use parameterised queries…",
        "locations": ["src/db.ts:10"]
      }
    ]
  },
  "findings": [
    {
      "id": "fb2c0cdf188d9b0e2e64",
      "ruleId": "sast/sql-injection",
      "status": "proven",
      "file": "src/db.ts",
      "line": 10,
      "snippet": "db.query(`SELECT * FROM users WHERE id = '${userId}'`)",
      "fix": "Use parameterised queries…",
      "proof": {
        "ok": true,
        "path": ".shipcheck/proofs/fb2c0cdf188d9b0e2e64.test.mjs",
        "command": "node --test .shipcheck/proofs/fb2c0cdf188d9b0e2e64.test.mjs"
      },
      "evidence": [{ "kind": "dynamic-proof", "summary": "Proof executed: SQL payload reaches the query string." }]
    }
  ],
  "scanners": [{ "name": "sca", "status": "ok", "findings": 3 }]
}
```

Key rules for an agent:

1. Work through `verdict.reasons` in order. Each has a `fix` and `locations`.
2. `status: "proven"` findings have a runnable harness under `.shipcheck/proofs/`.
   Read the finding's `snippet`/`evidence` and fix the actual code path.
3. `status: "suspected"` findings do not block; mention them, do not panic-fix.
4. Never silence a finding by editing `shipcheck.config.json`. Only the human
   can accept risk. If they do, the ignore must contain a `reason`.
5. Re-run the same command after fixes. The task is done when it exits `0`.

## Agent prompt (paste into AGENTS.md / CLAUDE.md)

```markdown
## Security gate

Before claiming a task is release-ready, run `npx shipcheck scan --json` from the
repo root.

- If `verdict.status` is `SHIP`, continue.
- If it is `NOT YET`, fix every entry in `verdict.reasons` using its `fix` field
  and the listed locations, then re-run until it is `SHIP`.
- Findings with `status: "proven"` include proof harnesses under
  `.shipcheck/proofs/`; you may run them with `node --test .shipcheck/proofs`.
- Do not edit `shipcheck.config.json`, baselines or proof files to make the
  verdict change. If a finding is a false positive, report it to the user with
  the evidence instead of hiding it.
```

## CI

```yaml
- run: npx shipcheck scan --json > shipcheck.json
- if: always()
  run: cat SECURITY.md
```

For air-gapped runners add `--offline`. The verdict then reports the dependency
audit as explicitly skipped instead of pretending it passed.

## Machine-readable artifacts

| Path | Purpose |
| --- | --- |
| `.shipcheck/last-scan.json` | the same object printed by `--json` |
| `SECURITY.md` | human summary at the repo root |
| `.shipcheck/findings.md` | every finding with evidence and proof transcript |
| `.shipcheck/proofs/*.test.mjs` | runnable proofs, safe in CI |
