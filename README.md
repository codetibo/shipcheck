# shipcheck

**Self-hosted security auditing for codebases.** One command scans a repo for
leaked secrets, dangerous code patterns and vulnerable dependencies, proves what
it can actually prove, and answers the only question that matters before a
release:

```
  my-app · /home/dev/my-app
  ─────────────────────────────────────────────────────────────
   NOT YET    2 blocking · score 68/100 · 7 findings
  critical 1  ·  high 1  ·  medium 3  ·  low 2
  ████████████░░░░░░░░░░░░░░░░░░░░░░░░░░░░  3 proven by execution

  CRITICAL SQL built from request input ×1  proven
  at  src/db/users.ts:41
  why  Untrusted input is interpolated into a SQL statement...
  fix  Use parameterised queries: pass values as bind parameters...
```

No account, no upload, no SaaS. Everything runs on your machine or your own
server, and results land in the repo where they can be reviewed in a PR.

---

## 30-second start

No account, no config file, no network calls except the dependency advisory
lookup. From a checkout of this project:

Requires Node 24 (for the built-in `node:sqlite` dashboard store).

```bash
npm ci && npm run build
npm install -g .          # puts `shipcheck` on your PATH

cd /path/to/your/repo
shipcheck                 # scan + verdict
shipcheck serve           # dashboard on http://127.0.0.1:4173
```

Published builds also run as `npx shipcheck`. Scan another path with
`shipcheck scan ../another-repo`. The package is a CLI only: it declares no
`main`/`types` entry point, so `import ... from 'shipcheck'` is not a supported
API — the machine-readable surface is the `--json` scan report.

Exit code is `0` for **SHIP** and `1` for **NOT YET**, so it drops straight into
CI, pre-commit hooks and coding agents.

With Docker:

```bash
docker compose up --build            # dashboard on :4173
docker compose run --rm shipcheck scan /repos/my-app
```

---

## Use it from a coding agent

Add this to `AGENTS.md` / `CLAUDE.md`, or paste it into the agent:

```markdown
Before proposing a release, run `npx shipcheck scan --json` from the repo root.
If the verdict is NOT YET, fix every blocking finding and re-run until the
verdict is SHIP. Never edit shipcheck.config.json to make a finding disappear
unless the user explicitly accepts the risk with a written reason.
```

The agent gets a single JSON object: verdict, blocking reasons, evidence, proof
transcripts, fixes and file locations. No bespoke formatting to parse. The
stable contract (`verdict.status`, `verdict.reasons[].fix`, `findings[].proof`)
is documented in [`docs/agent.md`](docs/agent.md).

---

## What it scans

| Surface | What it checks | Confidence |
| --- | --- | --- |
| **Secrets** | 14 provider formats (AWS, GitHub, GitLab, Stripe, Slack, Google, npm, SendGrid, OpenAI/Anthropic, private keys, JWTs, DB URLs) plus a high-entropy assignment heuristic | Format-validated, `confirmed`; git tracking or a commit record is added as exposure evidence. Only an executed proof makes a finding `proven` |
| **SAST** | 14 AST rules across TypeScript/JavaScript: SQL injection, command injection, `eval`, XSS sinks, path traversal, open redirect, SSRF, ReDoS, weak hashes, insecure randomness, `jwt` `none`, disabled TLS verification, wildcard CORS with credentials, `spawn({shell:true})` | Taint-tracked. `proven` when the sink argument can be re-executed with a payload |
| **SCA** | Every resolved version in npm lockfiles, Python manifests (`poetry.lock`, `uv.lock`, `Pipfile.lock`, pinned `requirements*.txt`), Maven (`pom.xml`), Go (`go.mod`) and RubyGems (`Gemfile.lock`), queried against [OSV.dev](https://osv.dev) | `confirmed`: the exact resolved version is in the advisory's affected range |
| **IaC / config** | Unpinned base images, root containers, secrets baked into `ENV`/`ARG`, `curl \| sh`, privileged/host-network compose services, `pull_request_target` + PR checkout, `permissions: write-all`, untrusted `${{ }}` in `run:`, committed `.env` | Config facts, `confirmed` |

History is scanned as well. `git log --all -p` is parsed for credentials that
were committed and later deleted — the finding carries the commit sha, author,
date and historical path, because rotating a value does not remove it from
existing clones, forks or CI caches.

### It does not guess

Every finding carries a status, and the status is visible everywhere — CLI,
`SECURITY.md`, dashboard:

- **proven** — a generated proof harness ran and reproduced the issue. This is
  the only way a finding gets the label; a static match is never called proof.
- **confirmed** — direct static evidence: sink and source in the same file, a
  format-valid secret that git tracks or a commit records, an advisory match on
  the exact resolved version, a config fact. Strong, but not executed.
- **suspected** — a heuristic (e.g. entropy-only secret) or a proof that did not
  reproduce. Hidden from the verdict by default and never blocks unless
  `policy.suspectedBlocks` is enabled.

### Proofs, not promises

For SAST sinks we generate a real `node:test` file:

```
.shipcheck/proofs/4f1c9a2b7d3e50618c21.test.mjs
```

It binds the attacker-controlled identifier to a payload, evaluates the exact
sink argument in a `node:vm` sandbox with a 250 ms timeout, and asserts the
payload survives unescaped:

```text
ok 1 - SQL built from request input — SQL payload reaches the query string
# pass 1
```

The harness imports nothing from your project. It is generated from repository
code, so shipcheck runs it in a child with a bounded environment — `PATH`,
`HOME`, temp dirs, locale, never the runner's tokens — and a 20 s timeout;
`--no-prove` skips execution entirely for a checkout you do not trust. A finding
only becomes `proven` when that test passes; if it does not reproduce, the
finding drops to `suspected` instead of being reported as fact.

---

## The verdict and the policy

`shipcheck.config.json` (written by `shipcheck init`) is the whole policy:

```json
{
  "version": 1,
  "project": "my-app",
  "scan": { "ignore": ["**/*.test.ts"], "sca": true },
  "policy": {
    "blockOn": ["critical", "high"],
    "suspectedBlocks": false,
    "minSeverity": "low",
    "ignore": [
      {
        "rules": ["sast/path-traversal"],
        "paths": ["src/legacy/**"],
        "reason": "legacy uploader, paths are allowlisted upstream (SEC-412)",
        "expires": "2027-03-01"
      }
    ]
  }
}
```

Rules of the verdict:

1. A finding blocks when its severity is in `blockOn`, it is not ignored, it is
   not baselined, and its status is `proven` or `confirmed`.
2. `suspected` findings never block by default.
3. An ignore must have a written `reason`; `expires` brings the finding back
   automatically. Expired ignores are reported.
4. A scanner that **errors** (e.g. OSV unreachable) blocks the verdict with a
   `scan/<name>` reason. A scan that could not run cannot certify a repo. Use
   `--offline` to *explicitly* accept that dependencies were not audited.
5. **SHIP** only when nothing blocks and no scanner errored.

### Adopting shipcheck in an existing repo

```bash
npx shipcheck scan --update-baseline   # accept today's findings
```

`.shipcheck/baseline.json` stores fingerprints. Future scans only block on new
problems, so the policy can go in on day one without a 200-finding wall. Delete
the file to reset.

---

## What lands in the repo

```
SECURITY.md                    summary, verdict, what blocks, fixes
.shipcheck/last-scan.json      full machine-readable result
.shipcheck/findings.md         every finding, evidence, proof transcript
.shipcheck/proofs/*.test.mjs   runnable proofs
.shipcheck/baseline.json       accepted findings (commit this)
shipcheck.config.json          policy
```

`.shipcheck/` is gitignored by `shipcheck init` except the baseline, so proof
artifacts and scan history do not churn the tree. Commit `SECURITY.md` if you
want the status on the repo homepage.

The `.shipcheck/` files quote redacted credentials, source excerpts and proof
transcripts, so they are written owner-only (`0600`), as are the proof harnesses
and the dashboard database. Treat the directory as sensitive: by default nothing
in it is encrypted, so a shared volume, backup or container image carries that
material. `SECURITY.md` is the artifact meant for review — it carries the same
redacted evidence.

### Encryption at rest

Set `SHIPCHECK_KEY` to encrypt that material with AES-256-GCM:

```bash
SHIPCHECK_KEY=$(openssl rand -hex 32) shipcheck scan
SHIPCHECK_KEY=… shipcheck report . --check   # reads the encrypted last scan
SHIPCHECK_KEY=… shipcheck serve --data-dir /data
```

The key is a passphrase used with a per-file scrypt salt; the files become
self-describing binary envelopes (`SHPKSC01` header) with an authentication tag,
so a wrong key fails loudly instead of producing garbage. Encrypted:
`.shipcheck/last-scan.json`, `.shipcheck/findings.md`, every harness under
`.shipcheck/proofs/`, and `shipcheck.db`. `SECURITY.md` stays plaintext because
it is the artifact meant to be committed and reviewed, and `baseline.json` is
fingerprints only.

Execution still needs plaintext for a moment: since SQLite and `node --test`
cannot read an envelope, the dashboard database is opened as an owner-only
`0700` temporary copy (flushed back encrypted after every recorded scan, removed
at exit), and each proof harness is decrypted to a `0600` temp file for its run
and deleted immediately. That is why an encrypted harness records
`shipcheck prove <id>` as its command instead of `node --test <path>`.

Files written before the key was set stay readable: plaintext is passed through
on read and re-encrypted on the next write, so rotating the key in is a scan
away. Losing the key loses the artifacts — there is no recovery path, by design.

The dashboard footer reports `encrypted at rest` or `plaintext at rest` from the
key the server was started with, so an operator can see which mode is live
without inspecting files.

Rotation is one command. An encrypted process holds a pid lock on the data
directory (`shipcheck.lock`), so `rekey` refuses while a dashboard has the
database open — `… is in use by pid N; stop that process and retry` — instead of
racing its snapshot. A lock left by a dead process is taken over automatically.

```bash
SHIPCHECK_KEY=<current> SHIPCHECK_NEW_KEY=<new> shipcheck rekey
```

`rekey` re-encrypts `last-scan.json`, `findings.md`, every harness under
`proofs/` and `shipcheck.db` under the new key, and encrypts artifacts that were
still plaintext. Every file is read and authenticated before any is written, so
a wrong old key aborts with nothing changed. `--data-dir` follows the same
default as `serve`.

To hand a reviewer or auditor the last scan without handing over the key:

```bash
SHIPCHECK_KEY=… shipcheck export                     # JSON on stdout
SHIPCHECK_KEY=… shipcheck export --out audit.json    # owner-only file
```

The export is plaintext — it quotes the same redacted credentials and source
excerpts as `findings.md`, so treat the copy as sensitive too.

`shipcheck status` is the read-only overview: whether the key is set, what is
actually on disk (encrypted, plaintext, missing), which process holds the data
directory or a scan, and the last verdict. It takes neither lock, so it is safe
to run next to a dashboard, and `--json` prints the same report for scripts.

Scans, proofs and report rewrites take a repository lock
(`.shipcheck/scan.lock`), so a dashboard rescan and a CLI scan serialize instead
of interleaving `last-scan.json`, `findings.md` and `SECURITY.md`. A second
process waits up to 30 seconds for the first to finish, then fails with
`another shipcheck process is scanning <dir> (pid N)`. A lock left by a dead
process is taken over, and nested work inside one process (a scan that runs
proofs) is re-entrant.

---

## Dashboard

```bash
npx shipcheck serve --port 4173
```

- projects with verdict, blocking count and last scan
- severity counts, posture score, scan history
- blocking rules with why/fix and locations
- findings table with severity/category/proof filters and search
- detail drawer with static dataflow, advisory evidence, proof transcript
- one-click **accept risk**, which writes an ignore rule with your reason into
  `shipcheck.config.json` and rescans
- rescan button per project
- footer state: `encrypted at rest` or `plaintext at rest`, plus a `rotate key`
  hint (with the exact `rekey` command) when encryption is on

It binds to `127.0.0.1` by default and stores data in SQLite
(`node:sqlite`, no extra services). A non-loopback bind requires both
`--allow-remote` and a shared secret in `SHIPCHECK_TOKEN`; with a token set,
every route except `/api/health` needs it as `Authorization: Bearer <token>`,
`X-Shipcheck-Token: <token>`, `?token=<token>`, or the `HttpOnly` cookie the
first `?token=` visit sets. Mutating routes also require
`content-type: application/json` and a same-origin `Origin`, and
`POST /api/projects` only accepts paths under the directories the server was
started with (`--register`, or its target directory). On loopback the token is
optional, which is the plain local console.

---

## Self-hosted with Docker

```yaml
services:
  shipcheck:
    build: .
    ports: ["4173:4173"]
    volumes:
      - shipcheck-data:/data
      - /path/to/your/repos:/repos
    environment:
      SHIPCHECK_DATA_DIR: /data
      SHIPCHECK_TOKEN: ${SHIPCHECK_TOKEN:?set a shared dashboard secret}
```

```bash
SHIPCHECK_TOKEN=$(openssl rand -hex 24) docker compose up -d --build
# dashboard: http://localhost:4173/?token=<that token>
# scan one project:
docker compose run --rm shipcheck scan /repos/api
```

The image runs as the unprivileged `node` user with a read-only root filesystem,
all capabilities dropped and `no-new-privileges`. `/data` is the only writable
state; `/repos` must be writable because scans write `SECURITY.md` into projects.

Environment variables: `SHIPCHECK_DATA_DIR`, `SHIPCHECK_HOST`,
`SHIPCHECK_PORT`, `SHIPCHECK_TOKEN`, `SHIPCHECK_OFFLINE=1`, `SHIPCHECK_OSV_URL`,
`SHIPCHECK_KEY` (encrypt artifacts and the database at rest), `SHIPCHECK_DEBUG=1`.
The image starts with `--allow-remote`, so `SHIPCHECK_TOKEN` is mandatory in
Docker and `docker run` refuses to start without it.

---

## CI

```yaml
- uses: actions/setup-node@v4
  with: { node-version: 24 }
- run: npx shipcheck scan --json > shipcheck.json
- if: always()
  run: cat SECURITY.md
```

Exit `1` fails the job when the verdict is NOT YET. `--offline` is available for
air-gapped runners, and `SHIPCHECK_OSV_URL` points the audit at an OSV mirror.
That endpoint is deliberately not read from `shipcheck.config.json`: the config
file belongs to the repository being scanned, and a pull request must not be
able to aim the scanner's outbound request at an internal host.

shipcheck audits other people's dependencies, so its own CI audits its tree
(`npm audit --omit=dev --audit-level=moderate`), checks that `package-lock.json`
agrees with `package.json`, and relies on Dependabot for updates.

This repo gates its own pull requests with the bundled
[`.github/workflows/shipcheck.yml`](.github/workflows/shipcheck.yml): full
history on checkout, the action below, and the report freshness check.

---

## GitHub Action

```yaml
name: security
on: [pull_request]
permissions:
  contents: read
  pull-requests: write   # only needed for the verdict comment
jobs:
  shipcheck:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0   # history scanning needs the commits, not just HEAD
      - uses: codetibo/shipcheck@v0.1.0
        with:
          comment: true
          fail-on-verdict: true
```

The action scans the checked-out repo, posts **one sticky comment** on the PR
(updated on every push instead of spamming new ones), writes a job summary, and
fails the job when the verdict is NOT YET. Inputs: `path`, `github-token`,
`comment`, `fail-on-verdict`, `offline`, `check-report`. Outputs: `verdict`,
`blocking`.

`check-report` (on by default) re-renders `SECURITY.md` from the scan and fails
the job when the committed copy differs, so the report on the repository page
cannot quietly drift away from the code. Repos that do not commit `SECURITY.md`
are skipped rather than failed. The same check works locally:

```bash
npx shipcheck scan && npx shipcheck report --check
```

A fork PR runs with a read-only token; the action then logs a warning and skips
the comment instead of failing the build. History scanning only sees the refs
that were fetched: keep `fetch-depth: 0` on checkout for it to catch removed
credentials.

### Releases

Pin a tag (`@v0.1.0`) rather than a branch, so a scan cannot change under you.
Every release is an annotated semantic-version tag with notes taken from
[`CHANGELOG.md`](CHANGELOG.md), which lists what changed in the CLI, the action
and the dashboard together.

Cutting one is the **release** workflow: it runs the tests, moves the
`Unreleased` notes into a dated section, bumps `package.json`, tags `vX.Y.Z` and
publishes the GitHub release. Dispatch it with `dry_run: true` to run the tests
and print the changelog diff and the release notes without committing, tagging or
publishing anything. Publishing to the Marketplace is still the manual checkbox
described above.

## CLI reference

```
shipcheck [scan] [dir]        scan + verdict (default command)
shipcheck prove [id|--all]    run proof harnesses
shipcheck report [dir]        regenerate SECURITY.md + findings.md
shipcheck report --check      fail when the committed report is stale
shipcheck init [dir]          write shipcheck.config.json
shipcheck policy [dir]        print the effective policy
shipcheck status [dir]        encryption, locks and artifact state (`--json`)
shipcheck export [dir]        last scan as plaintext JSON, for review
shipcheck rekey [dir]         move artifacts + DB to SHIPCHECK_NEW_KEY
shipcheck serve [dir]         dashboard
```

Scan flags: `--json --offline --no-sca --no-sast --no-secrets --no-iac
--no-prove --no-history --no-report --update-baseline --no-baseline --quiet -C <dir>`.

Serve flags: `--port --host --allow-remote --data-dir --register <dir> --rescan`.

Exit codes: `0` SHIP, `1` NOT YET, `2` error.

---

## Honest limits

- **SAST is intra-file.** Sources tracked: `req/request/event/ctx` `.body`,
  `.query`, `.params`, `.headers`, `.cookies`, plus `window.location`,
  `searchParams`, `document.cookie` and `event.target.value`. Cross-module flows
  and custom sanitizer wrappers are not modelled. It deliberately favours
  precision over recall.
- **SAST covers TypeScript/JavaScript only.** No Python/Go/Java yet.
- **SCA covers npm, Python, Maven, Go and RubyGems.** It reads npm lockfiles,
  `poetry.lock`, `uv.lock`, `Pipfile.lock`, fully pinned `requirements*.txt`,
  `pom.xml`, `go.mod` and `Gemfile.lock`. No manifest means no dependency
  verdict, which is reported as skipped rather than green; parent POMs and
  Gradle builds are not resolved.
- **History scanning is bounded** at 2000 commits / 64 MB / 25 s per run and
  sees the refs that are present in the local clone. It finds deleted
  credentials, not credentials on servers you never fetched. A shallow clone
  is reported as an incomplete check, not a pass.
- **Proofs demonstrate dataflow**, not a live exploit against a running app. They
  show a payload reaches the dangerous argument unescaped.
- Secrets are redacted in every output, including history findings. Validity of
  a discovered credential is never tested by calling the provider.
- No auth on the dashboard; run it locally or behind a proxy.

---

## Development

```bash
npm install
npm run build
npm test              # fixture repo + proofs + OSV mock + dashboard API
node dist/src/cli.js scan tests/fixtures/vulnerable-app --offline
```

`dist/` is committed, so the published action runs it as-is and only installs
its one runtime dependency (`typescript`, for the SAST scanner) instead of
compiling on every job. Run `npm run build` and commit the output with any source
change; the CI gate fails when the committed build is stale.

Layout:

```
src/cli.ts              commands, human output
src/scan/               secrets, sast, sca, iac + orchestrator
src/prove.ts            proof harness generation + node:test runner
src/verdict.ts          policy, baseline, SHIP / NOT YET
src/report/markdown.ts  SECURITY.md + findings.md
src/store/db.ts         SQLite for the dashboard
src/server/server.ts    JSON API + static dashboard
web/                    dashboard (vanilla ES modules, no build)
tests/                  node:test suite + intentionally vulnerable fixture
```

MIT licensed.
