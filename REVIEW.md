# Forensic code review — shipcheck

Reviewer: static-analysis audit of the working tree as captured (branch `main`, package version 0.1.2).
Environment used: Node v24.21.0. Checks actually run: `tsc -p tsconfig.json --noEmit` (exit 0), `npm test` (13/13 pass), plus two targeted runtime probes described in findings P2-1 and P4-2. Nothing outside this repository was read.

---

## 1. Executive Summary

TypeScript discipline in the *application* code is genuinely good — `strict` is on, there is not a single `as any` or `@ts-ignore` in `src/`, and boundary values are narrowed with hand-written `typeof` checks rather than smuggled through. The problem is not type laxity, it is that the type system is being used as the security model. The tool's two most privileged surfaces — the dashboard HTTP API and the dynamic proof runner — take input that is fully attacker-controlled in the workflows the product advertises (a container published on `0.0.0.0`, and CI scanning a fork PR) and assumed a trusted operator instead. I confirmed two of those defects at runtime: one HTTP request with a malformed `Host` header terminated the process (P2-1 — **fixed after this review and re-verified**, see the finding and the verification log), and a state-changing endpoint accepted a `text/plain` cross-site request (P4-2 — **fixed after this review together with the missing authentication, P4-1**). The proof runner did execute repository-derived code with the runner's environment; that child now gets a bounded environment instead (P6-3 — **fixed after this review**).

Separately, the verdict logic has holes that produce exactly the failure this product exists to prevent: `minSeverity` removed findings from the blocking calculation (P6-7 — **fixed after this review**; the two settings can no longer disagree), scan truncation and file-skip counts never reach the verdict, and a malformed config file silently reverts to default policy. A repository can therefore be reported SHIP while configured, or while large parts of it were never read.

The published package metadata also claimed entry points that did not exist: `main` and `types` pointed at files no build produces, so the npm artifact was a working CLI but not an importable library. Those fields are gone after this review and the package is documented as CLI-only (P1-3). Calibrated verdict: **the dashboard surface is now defensible and the proof runner no longer hands repository-derived code the runner's environment (items 1 and 3 of the priority list), so what remains open is Low-severity build and hygiene debt**; the scanning engine itself is better than the average heuristic scanner and is worth keeping.

---

## 2. System Map

**Shape.** Single package, no monorepo, no workspaces. ESM (`"type": "module"`), Node `>=24` required. Ships three deliverables from one tree: a CLI (`bin.shipcheck` → `dist/src/cli.js`), a GitHub composite Action (`action.yml`, runs the committed `dist/`), and an HTTP dashboard (`shipcheck serve`, vanilla `web/app.js` served by `node:http`).

**Build / test.**
- `tsc` only — no bundler, no swc/esbuild/Vite. `tsconfig.build.json` extends the root config and excludes `tests/`.
- Test runner: `node:test`, compiled first (`npm test` = build → `tsc -p tsconfig.json` → `node --test dist/tests/*.test.js`). 13 tests, all passing.
- `dist/` is committed on purpose; CI enforces freshness with `git diff --exit-code -- dist` (`.github/workflows/shipcheck.yml:36-37`).
- No ESLint, no Prettier, no lint step anywhere (verified: no `.eslintrc*` / `eslint.config.*` / `.prettierrc*`).

**Type-checking posture (verbatim baseline).** `tsconfig.json`:

```jsonc
"strict": true,
"noImplicitOverride": true,
"noUnusedLocals": false,
"skipLibCheck": true,
"esModuleInterop": true,
"resolveJsonModule": true,
"forceConsistentCasingInFileNames": true,
"declaration": false,
"sourceMap": false,
"types": ["node"]
```

`strict` is on, so `strictNullChecks` and `noImplicitAny` are on. `noUncheckedIndexedAccess` is **absent**, `exactOptionalPropertyTypes` is **absent**, `noUnusedLocals` is off, `declaration` is off.

**Dependencies.** One runtime dependency (`typescript@^5.7.2`, used for AST parsing in `src/scan/sast.ts` and transpiling proof harnesses) and one dev dependency (`@types/node`). No Zod/Valibot/ajv/io-ts at runtime; `shipcheck.schema.json` exists but is documentation only — nothing loads it (verified: no reference to the schema file from `src/`).

**Trust boundaries (this is what the review turns on).**

| Boundary | Entry | Validated at runtime? |
|---|---|---|
| CLI argv | `parseArgs` (`src/util.ts:325-367`) | hand-rolled, no schema |
| Config file JSON | `loadConfig` (`src/config.ts:88-117`) | per-key `typeof` coercion; parse failure silent |
| `.shipcheck/last-scan.json` | `src/cli.ts:229`, `:278` | none — `as ScanResult` |
| HTTP bodies | `src/server/server.ts:58-73`, `:155`, `:219` | field-by-field `typeof`, no content-type check |
| HTTP path params | regex captures, `server.ts` | used as SQL bind params only |
| Env vars | `SHIPCHECK_*`, 6 sites | none |
| Scanned repo contents | every scanner | n/a — this *is* untrusted input |
| OSV HTTP responses | `src/scan/sca.ts` | none — cast to `OsvVuln` |
| SQLite rows | `src/store/db.ts` | none — 7 double casts |
| `git log -p` output | `src/scan/secrets.ts` | hand-parsed, guarded |

**Data flow.** `walkFiles` → scanners (`secrets`/`sast`/`sca`/`iac`) → `Finding[]` → `applyPolicy` (ignores + baseline) → `runProofs` (may mutate `status`) → `computeVerdict` → artifacts (`SECURITY.md`, `.shipcheck/findings.md`, `.shipcheck/last-scan.json`, SQLite). Trust is *assumed to increase* along that chain: the least-validated data (scanner findings, repo config) ends up in the artifact a human reads to approve a release.

---

## 3. Findings by Phase

Line numbers cite the tree as reviewed (commit `0b42c34`), before any remediation. Where a fix later moved the code, the finding records the new location or the function name alongside the original one.

### Phase 1 — Type System Integrity

```
[Medium] Every database read was an unchecked double assertion (fixed after this review)
File: src/store/db.ts — as reviewed: 105, 111, 114, 150, 170, 186, 200; after the fix: the `readText`/`readInteger`/`readVerdictStatus` readers and the `toProject`/`toScanSummary`/`toScanRow` mappers in the same file
Category: Type Safety / Boundary
Status: FIXED after this review — see "Fix applied" below
Evidence:
  const projects = store.db.prepare('SELECT * FROM projects ORDER BY updated_at DESC').all() as unknown as ProjectRow[];
  .get(project.id) as unknown as Omit<ScanRow, 'report'> | undefined;
Why it matters: `as unknown as X` tells the compiler "I have verified this shape" when nothing has. The failure mode is not hypothetical: `listProjects` reads `project.name`, `project.path`, `latest.blocking`, `latest.score` and feeds them into JSON responses and the UI. A schema migration that renames `blocking` (or a hand-edited DB) yields `undefined` counts that render as `0 blocking` in the dashboard — a security dashboard silently reporting zero.
Suggested fix: define one row mapper per table (`function toProjectSummary(row: unknown): ProjectSummary`) that reads through `Record<string, unknown>` with explicit `typeof` checks and throws on mismatch, then cast once at that single point. `node:sqlite` returns objects, so this is ~30 lines and removes all 7 double casts.

Fix applied: every read goes through `asRow` plus `readText`/`readInteger`/`readVerdictStatus`, and `toProject`/`toScanSummary`/`toScanRow` build typed rows from those. All seven `as unknown as` assertions are gone; a column that is missing, retyped or holds an unexpected verdict status throws `database schema mismatch: <table>.<column> is …, expected …` instead of arriving as `undefined`. Verified by tampering with a stored row: after `UPDATE scans SET status = 'MAYBE'`, `listProjects` throws `database schema mismatch: scans.status is "MAYBE", expected SHIP or NOT YET`, while the clean read is byte-identical to before. `ProjectSummary.id` is now `ProjectId` (P1-5).
```

```
[Medium] `readJson<T>` is a cast, not a parser, and it swallows parse failures (fixed after this review)
File: src/util.ts — as reviewed: 423-429 (used at src/config.ts:92, src/cli.ts:229, src/cli.ts:278, src/scan/index.ts:34); after the fix: `JsonFileError`, `readJsonFile` and `jsonObject` in the same file, plus the per-artifact parsers in `src/config.ts` and `src/scan/index.ts`
Category: Type Safety / Boundary Validation
Status: FIXED after this review — see "Fix applied" below
Evidence:
  export async function readJson<T>(file: string): Promise<T | null> {
    try { return JSON.parse(await fs.readFile(file, 'utf8')) as T; }
    catch { return null; }
  }
Why it matters: one helper is the sole validation layer for the config file, the baseline, and the scan artifacts. It cannot distinguish "file absent" from "file corrupt" from "file has the wrong shape", and returns `null` for all three. Concretely: a trailing comma in `shipcheck.config.json` deletes every `policy.ignore` rule and resets `blockOn` to `['critical','high']` with no warning, and `shipcheck prove` will `TypeError` on a scan file written by an older schema (`c.findingId.startsWith` at `src/cli.ts:241` on `undefined`).
Suggested fix: split into `readJsonFile` (throws on syntax error with path + position) and per-artifact parsers that validate required keys and `schemaVersion`. Treat "config unparseable" as a scanner-level `error` so the verdict cannot be SHIP (the machinery for that already exists — see `src/verdict.ts:118-135`).

Fix applied: `readJson<T>` is gone. `readJsonFile` (`src/util.ts:462`) returns `null` only for a missing file and otherwise throws `JsonFileError` naming the path and the parser position; `jsonObject` narrows to an object or throws with the file name. Each consumer got the artifact parser the finding asked for: `loadConfig` validates the version and the top-level shape and applies each `scan` setting through a typed `readScanSetting`; `loadBaseline` and the new `readScanArtifact`/`parseScanResult` (`src/scan/index.ts:292`) validate the baseline and scan artifacts, including `schemaVersion`, verdict, scanners and the finding fields the renderer dereferences. Config and artifact errors abort the command with exit 2, which is stronger than a scanner-level `error`: no verdict is emitted at all. Third-party metadata stays lenient by design — a corrupt `package.json` only costs the project name or the direct-dependency flags.
```

```
[Medium] The published package's entry points do not exist (fixed after this review)
File: package.json:10-11, tsconfig.json:16
Category: Packaging / API surface
Status: FIXED after this review — see "Fix applied" below
Evidence:
  "main": "dist/src/index.js",
  "types": "dist/src/index.d.ts",
  "declaration": false,
Why it matters: there is no `src/index.ts` (verified) and `dist/src/index.js` / `dist/src/index.d.ts` are not produced (verified). `import shipcheck from 'shipcheck'` fails at resolution; TypeScript consumers get "could not find a declaration file". Since `bin` works, the breakage is invisible to the CLI path that CI exercises — this is a shipped defect in the npm artifact only. `"types"` also advertises a `.d.ts` that `declaration: false` guarantees will never be emitted.
Suggested fix: either add `src/index.ts` exporting the intended public API and a `tsconfig.build.json` with `"declaration": true, "declarationMap": true`, or delete `main`/`types` and document the package as CLI-only (`"packageManager"`-style intent is fine in `README`).

Fix applied: took the second option. `main` and `types` are deleted, so `package.json:7-9` declares only `bin`; `declaration` stays `false` because nothing promises types any more, and `README.md` now says the package is a CLI whose machine-readable surface is `--json`. `npm pack --dry-run` succeeds (21 files), and both `action.yml` and CI already invoke `dist/src/cli.js` directly, so no consumer depended on the removed fields.
```

```
[Low] Untyped CLI flag bag is stringified blindly at every consumer (fixed after this review)
File: src/util.ts:325-367 (`parseArgs`), consumers in src/cli.ts (serveCommand / reportCommand / scanCommand); after the fix: `ParsedArgs.errors` (`src/util.ts`), the guard at `src/cli.ts:509`, the port check at `src/cli.ts:441`
Category: Type Safety
Status: FIXED after this review — see "Fix applied" below
Evidence:
  flags[body] = argv[++i]!;          // non-null assertion on a possibly absent argv
  const host = String(flags.host ?? process.env.SHIPCHECK_HOST ?? '127.0.0.1');
Why it matters: `parseArgs` returns `Record<string, string | boolean>` and every consumer re-derives types with `typeof`/`Number`/`String`. `shipcheck serve --host` with no value parses as `flags.host === true`, and `String(true)` binds the server to the hostname `"true"` (ENOTFOUND at listen time, exit 2 with a confusing message). `--port` with no value becomes `1` via `Number(true)`.
Suggested fix: a small typed command spec (`{ host: { type: 'string', default: '127.0.0.1' }, port: { type: 'number', min: 0, max: 65535 } }`) resolved in `parseArgs` and returned as a discriminated union per command. The non-null assertion at the bottom of the parse loop is the tell that the current shape is under-specified.

Fix applied: `parseArgs` records a usage error when a value flag is given nothing (`--host`, `--port`, `-C`, `-d`) instead of storing `true`, and `main` prints each error and exits 2 before any command runs (`src/cli.ts:509`). `serve` validates the port numerically (`src/cli.ts:441`): `--port=abc` and `--port=99999` now exit 2 instead of binding port 1 or `NaN`. A full per-command discriminated union was not built — the two real failure modes were a missing value and a non-numeric value, and after the parse change every remaining `String(flags.x)` reads a string or `undefined`, never `true`.
```

```
[Low] No nominal typing on identifiers that are routinely passed adjacently (fixed after this review)
File: src/server/server.ts:183-281, src/store/db.ts:143-205, src/types.ts:82-140; after the fix: the brand declarations at `src/types.ts:12-27`
Category: Type Safety / Structural typing
Status: FIXED after this review — see "Fix applied" below
Evidence:
  const ignoreMatch = /^\/api\/scans\/([^/]+)\/findings\/([^/]+)\/ignore$/.exec(pathname);
  const scan = getScan(options.store, ignoreMatch[1]!);
  const finding = findingFrom(scan, ignoreMatch[2]!);
Why it matters: `projectId`, `scanId` and `findingId` are all bare `string`, so `getScan(store, findingId)` compiles. The ignore/unignore routes take two adjacent positional ids; a swap is a silent 404 today, but the same pattern at `saveConfig(scan.project.path, …)` (`:235`, `:276`) is a write against a path derived from a client-supplied project. Branded types (`type ScanId = string & { readonly __brand: 'ScanId' }`) would have caught the class of mistake at compile time and cost nothing at runtime.
Suggested fix: brand the three id types at their construction sites (`projectId()`, `recordScan()`, `fingerprint()`), keep them as `string` on the wire.

Fix applied: `ProjectId`, `ScanId` and `FindingId` are branded string types minted only by `projectId()` (`src/store/db.ts`), `asScanId(...)` in `runScan` and `findingId()` (`src/util.ts:227`), which replaces `fingerprint()` at the six scanner call sites. HTTP route parameters cross the boundary through `asProjectId`/`asScanId`/`asFindingId` in `src/server/server.ts`, which is where an unvalidated string legitimately becomes an id. `getScan(store, findingId)` — the swap that used to compile — no longer does, and `getProject(options.store, …?.id ?? '')` became an explicit null check. Ids, and therefore reports and stored rows, are unchanged: the inputs to `fingerprint()` are identical.
```

### Phase 2 — Async, Concurrency & Control Flow

```
[High] One malformed request killed the dashboard process (verified; fixed after this review)
File: src/server/server.ts — as reviewed: 121-126 (URL built outside the `try`) and 290-292 (handler promise voided); after the fix: 65-73 (`parseRequestUrl`), 137-143 (handler guard), 309-336 (createServer + clientError)
Category: Async / Resilience
Status: FIXED after this review — see "Fix applied" below
Evidence:
  const handler = async (req, res) => {
    const url = new URL(req.url ?? '/', `http://${req.headers.host ?? 'localhost'}`);   // line 123, outside try
    ...
    try {                                                                            // line 125
  ...
  const server = http.createServer((req, res) => { void handler(req, res); });        // line 291
Verification: started `startServer`, sent `GET / HTTP/1.1` + `Host: a b` over a raw socket. Result: no response on the connection, and the process exited with code 1:
  TypeError: Invalid URL
      at new URL (node:internal/url:895:25)
      at handler (.../dist/src/server/server.js:98:21) { code: 'ERR_INVALID_URL', base: 'http://a b' }
Why it matters: `void handler(...)` discards the rejection, and Node's default `--unhandled-rejections=throw` turns it into process death. Any unauthenticated client that can reach the port (see P4-1: docker-compose publishes it on `0.0.0.0:4173`) takes the security dashboard down with a single header. Everything the tool is supposed to report on becomes unavailable exactly when it is needed.
Suggested fix: move URL construction inside the `try` and respond 400 on `ERR_INVALID_URL`; attach `server.on('clientError', …)`; and make the top-level wrapper `void handler(...).catch((e) => sendError(res, 500, 'internal error'))` instead of bare `void`. Also consider `process.on('unhandledRejection')` that logs and exits non-zero deliberately rather than crash-dumping.

Fix applied: `new URL` moved into a `parseRequestUrl()` helper that returns `null` for an unparseable request line or `Host` and is called first inside the handler's `try`, which now answers `400 invalid request URL`. The bare `void handler(req, res)` became `handler(req, res).catch(...)`, which logs to stderr and answers `500` — or destroys the response when headers were already sent — so no rejection reaches the process. A `server.on('clientError', ...)` listener answers parser-level rejections with `400` and destroys the socket on `ECONNRESET`/non-writable. The listener types its error as `Error`, so the `ECONNRESET` check narrows with `'code' in error` rather than casting. Re-verified: `GET /` with `Host: a b` and a malformed header line both return `400`, `/api/health` and `/api/projects` still return `200`, and the process stays up; `dist/` was rebuilt because this repository commits it.
```

```
[Medium] Scans run synchronously inside request handlers; proofs spawn up to 80 blocking child processes (fixed after this review)
File: src/server/server.ts:75-83, 166, 183-194; src/prove.ts:249-256; after the fix: `runNodeTest` in `src/prove.ts` and the scan queue in `startServer`
Category: Async / Availability
Status: FIXED after this review — see "Fix applied" below
Evidence:
  const run = spawnSync(process.execPath, ['--test', proofPath], { cwd: root, timeout: 20000, env });
  ...
  const scan = await scanProject(projectRoot);   // inside the POST /api/projects handler
  recordScan(options.store, scan);
Why it matters: `spawnSync` blocks the event loop for up to 20 s per proof, and `MAX_PROOFS = 80` (`src/prove.ts:74`). A single `POST /api/projects` on a repo with many tainted sinks can freeze the dashboard for minutes; `/api/health` stops answering, the Docker `HEALTHCHECK` fails, and the container is restarted mid-scan by orchestration. The unauthenticated ignore/rescan endpoints (P4-1) make this a trivial remote availability attack.
Suggested fix: `spawn` + `await` (async child) or a small worker pool; move the scan out of the request path (accept → 202 with a scan id, poll `/api/scans/:id`); add an overall per-request timeout and a bounded queue depth.

Fix applied: `spawnSync` is gone. `runNodeTest()` (`src/prove.ts`) spawns `node --test` with pipes, collects stdout/stderr, and kills the child after the same 20 s, so the event loop stays free while proofs run — the scan itself was already `await`ed, and the blocking was entirely the synchronous child. In the server, scans go through a one-at-a-time queue (`scanProjectQueued` in `startServer`), so a burst of POSTs cannot start several scans and their proof children at once; the response shape is unchanged (`201`/`200` carrying the scan), so the dashboard needed no change. Verified with two concurrent `POST /api/projects` against a fixture with a proof: both returned `201` (374 ms for both) and `/api/health` answered every poll — 16 polls at 20 ms intervals, worst latency 24 ms. Moving the scan out of the request path (accept → 202 + poll) was deliberately not done: it changes the API the dashboard depends on, which is a product decision rather than a defect fix.
```

```
[Medium] `state.loading` is never reset on error, so live refresh dies permanently after one failure (fixed after this review)
File: web/app.js:432-439, 589-591
Category: Async / UI state
Status: FIXED after this review — see "Fix applied" below
Evidence:
  async function loadProject(id) {
    state.loading = true;
    const detail = await api(`/api/projects/${encodeURIComponent(id)}`);   // throws on 500
    ...
    state.loading = false;
  ...
  setInterval(() => { if (!state.loading) refresh().catch(() => {}); }, 30000);
Why it matters: any transient 500 (which P3-3 makes reachable with a bad body) leaves `loading === true` forever and the 30 s poll becomes a no-op. The dashboard then shows stale verdicts with no indication — the operator believes they are looking at current scan results. `.catch(() => {})` on the interval guarantees the failure is never surfaced.
Suggested fix: `try/finally` around the body of `loadProject`, and surface the failure in the existing toast instead of swallowing it.

Fix applied: `loadProject` wraps its body in `try/finally`, so `state.loading` is cleared whether the fetch succeeds or throws and the 30 s poll keeps working after a transient 500; the interval's `.catch(() => {})` became a `toast`, so a failed refresh is visible rather than silent. `state.projectId` and `state.detail` are only replaced after a successful fetch, so a failure leaves the last good view on screen instead of blanking it.
```

```
[Low] No lint rule for floating promises; the one `void` in the codebase is the exact anti-pattern (fixed after this review)
File: src/server/server.ts:291 (no ESLint config exists in the repo); after the fix: `eslint.config.js`, `npm run lint`, and a `Lint` step in `.github/workflows/shipcheck.yml`
Category: Async / Tooling
Status: FIXED after this review — see "Fix applied" below
Evidence: `void handler(req, res);`
Why it matters: with no ESLint at all, `@typescript-eslint/no-floating-promises` and `no-misused-promises` are unenforced, so the `void`-to-silence convention will keep reappearing. It already hid P2-1.
Suggested fix: add a minimal `eslint.config.js` with `typescript-eslint`'s type-checked preset and at least `no-floating-promises`, `no-misused-promises`, `@typescript-eslint/no-unnecessary-condition`. Wire it into the existing CI job next to `git diff --exit-code -- dist`.

Fix applied: added `eslint.config.js` — `typescript-eslint`'s parser with `projectService`, and exactly two rules, `no-floating-promises` and `no-misused-promises`, scoped to `src/` and `tests/`. `node:test` call sites are declared safe through `allowForKnownSafeCalls` instead of disabling the rule for the whole test tree, and `eslint@9`/`typescript-eslint@8` are devDependencies (the lockfile is updated). `npm run lint` runs in CI next to the committed-build check. Verified the gate fires: a scratch `src/lint-probe.ts` containing a bare `probe();` fails the lint run and was removed. Limit worth stating: an explicit `void` is the rule's sanctioned escape, so the rule would not by itself have failed the old `void handler(...)` — the bang is that `src/` now contains no `void <expression>` statement. `no-unnecessary-condition` was not enabled: this codebase is deliberately defensive at its boundaries, and that rule would flag the design rather than a defect.
```

### Phase 3 — Runtime/Type Boundary Validation

**Coverage count (as reviewed): 0 of 11 external input boundaries use a schema validator (Zod/Valibot/ajv/io-ts — none is a dependency). 3 of 11 have partial hand-written field checks. After this review the four boundaries below — HTTP bodies, scan artifacts, config, environment — are checked field by field by hand (P3-1–P3-4); there is still no validator dependency and `shipcheck.schema.json` is still not enforced, so the shape of every check is bespoke. This is the largest gap between "looks type-safe" and "is type-safe" in the codebase, and it is a deliberate design choice (`README` bills "no dependencies"), not an oversight — but the trade-off is paid for in exactly the wrong places (config, artifacts, OSV).**

```
[Medium] HTTP bodies are cast before being checked, and non-object JSON becomes a 500 (fixed after this review)
File: src/server/server.ts:58-73, 155-159, 219-222; after the fix: `readJsonObjectBody` in the same file
Category: Boundary Validation
Status: FIXED after this review — see "Fix applied" below
Evidence:
  const body = (await readBody(req)) as { path?: string };
  if (!body.path || typeof body.path !== 'string') { sendError(res, 400, 'path is required'); return; }
  ...
  return JSON.parse(Buffer.concat(chunks).toString('utf8'));   // may be null, 42, [], "x"
Why it matters: `readBody` returns `unknown` but is immediately asserted to a specific shape. A body of `null` throws `TypeError: Cannot read properties of null` on `body.path`, which the outer catch turns into a 500 (and, per P5-2, echoes the internal message). The `days` field at `:220` accepts any positive float, so `0.0001` is a valid "expiry".
Suggested fix: one `parseBody` per endpoint: `if (typeof body !== 'object' || body === null) → 400`, then narrow `path`/`reason`/`days` and validate `days` as an integer in `[1, 3650]`. This is ~15 lines total and removes the whole `unknown`-to-`{path}` hop.

Fix applied: `readJsonObjectBody()` returns the parsed body only when it is an object, so `null`, `42`, `[]` and `"x"` answer `400 expected a JSON object body` instead of throwing inside the handler and surfacing as a 500. `path` must be a non-empty string, and `days` must be a whole number ≥ 1 (clamped at 3650) or the request is a 400 — `0.5`, `"90"` and `0` are rejected, so a sub-day expiry can no longer be created by accident. Verified against a running server: all six malformed project bodies return 400, the three bad `days` values return 400, and `days: 90` → 200 followed by an unignore → 200.
```

```
[Medium] `.shipcheck/last-scan.json` is trusted as `ScanResult` with zero shape checks (fixed after this review)
File: src/cli.ts:227-243, 275-292
Category: Boundary Validation
Status: FIXED after this review (by the P1-2 artifact parser) — see "Fix applied" below
Evidence:
  const result = await readJson<ScanResult>(scanPath);
  ...
  const candidates = result.proofCandidates ?? [];
  const selected = filters.length
    ? candidates.filter((c) => filters.some((filter) => c.findingId.startsWith(filter)))
Why it matters: the artifact is a plain file on disk that any process in the repo (or a modified CI step, or a stale `dist/` pairing) can rewrite. `findingId.startsWith` on a missing field throws; worse, `finding.severity` and `finding.status` are taken from the file verbatim (`applyPolicy` at `src/cli.ts:254` recomputes only `ignored`/`baseline`/`blocking`), so deleting findings or downgrading a severity inside the artifact yields a SHIP that `shipcheck prove` then faithfully re-renders into `SECURITY.md`.
Suggested fix: validate before use — `schemaVersion === 1`, `Array.isArray(findings)`, `verdict.status ∈ {'SHIP','NOT YET'}`, and reject (exit 2) otherwise. Better: recompute `verdict` from `findings` + config in `proveCommand` rather than trusting the stored one (it partly does this, but only after `applyPolicy` on untrusted data).

Fix applied: `readScanArtifact`/`parseScanResult` (P1-2) now validate the file before either command touches it — `schemaVersion === 1`, a project object with `name`/`path`, a SHIP / NOT YET verdict, an array of findings carrying the fields the renderer dereferences, and array `scanners`/`proofCandidates` — and exit 2 naming the file otherwise. `proveCommand` already recomputed `ignored`/`baseline`/`blocking` and then the whole verdict from findings + config, so what remains is trust in the findings themselves. Residual, stated deliberately: anyone who can write `.shipcheck/last-scan.json` can still weaken a finding's `severity` or `status`, because the artifact is an input by design; closing that needs tamper-evident artifacts (a signature over the scan), not more parsing.
```

```
[Medium] Config values are coerced per-key, but unknown keys, wrong types and stale fields pass silently (fixed after this review)
File: src/config.ts:88-117 (`loadConfig`), 152-162 (`ignoreExpired`); after the fix: `reportConfigProblems` and the `problems` collector in `loadConfig`
Category: Boundary Validation
Status: FIXED after this review — see "Fix applied" below
Evidence:
  for (const key of Object.keys(defaults) as Array<keyof typeof defaults>) {
    const value = raw.scan?.[key];
    if (value !== undefined && typeof value === typeof defaults[key]) { (scan as Record<string, unknown>)[key] = value; }
  }
Why it matters: this is better than a cast (it rejects `"yes"` for a boolean), but an unrecognised key such as `policy.blockon` (typo, wrong case) is dropped with no diagnostic, and the schema's `additionalProperties: false` is never enforced. `minSeverity: "High"` (capitalised) is silently discarded because `'High' in severityRank` is false. For a policy file, silent acceptance of a typo is a policy bypass.
Suggested fix: collect rejected keys and emit a scanner-level `error` (or at minimum a stderr warning naming file + key). Enforce `shipcheck.schema.json` with ajv at load time; the schema already exists and is written for exactly this.

Fix applied: `loadConfig` collects problems while merging and writes each one to stderr, prefixed with the file the operator edits: unknown top-level/`scan`/`policy` keys, a value of the wrong type (naming the expected type and the default that was kept), non-severity entries in `blockOn`, a `minSeverity` that is not a severity, and ignore rules with no written reason. A valid config still produces no output at all (verified: 0 bytes on stderr). `ajv` enforcement was not added — this repo deliberately ships one runtime dependency, and the warning closes the silent-bypass failure mode the finding is about. Observed: `policy.blockon` prints `shipcheck: shipcheck.config.json: unknown key "policy.blockon" — ignored`, and `minSeverity: "High"` prints `is not a severity ("High") — kept "low"`.
```

```
[Low] Environment variables are parsed with `Number()` / `String()` and never validated (fixed after this review)
File: src/server/server.ts (host/port from `SHIPCHECK_HOST`/`SHIPCHECK_PORT`), src/cli.ts (persist + serveCommand), src/server/server.ts:75 (`SHIPCHECK_OFFLINE`); after the fix: `envFlag`/`envPort`/`validateEnvironment` in `src/util.ts`
Category: Boundary Validation
Status: FIXED after this review — see "Fix applied" below
Evidence: `const port = Number(flags.port ?? process.env.SHIPCHECK_PORT ?? 4173);`
Why it matters: `SHIPCHECK_PORT=4173abc` yields `NaN` and an opaque `ERR_SOCKET_BAD_PORT` throw at listen; `SHIPCHECK_OFFLINE=""` (set by `docker-compose.yml:19` by default) is `Boolean("")` → `false`, which happens to be correct, but `SHIPCHECK_OFFLINE="0"` is `true` — the inverse of the obvious reading. Config-by-string-boolean is a recurring source of "the audit quietly didn't run".
Suggested fix: a `readEnv` helper with explicit boolean parsing (`'1'|'true'|'yes'`) and integer bounds, applied once at process start, failing with exit 2 and a named variable.

Fix applied: `envFlag()` reads booleans from an explicit vocabulary (`1/true/yes/on` versus `0/false/no/off`), so `SHIPCHECK_OFFLINE=0` is `false` instead of the old `Boolean('0')` → `true`; `envPort()` bounds `SHIPCHECK_PORT` to 0–65535. Both throw an error naming the variable, and `validateEnvironment()` runs once at the top of `main`, so `SHIPCHECK_PORT=4173abc` and `SHIPCHECK_OFFLINE=maybe` exit 2 with `✗ SHIPCHECK_PORT must be an integer between 0 and 65535, got "4173abc"` before any work starts. The dashboard's own offline flag and the debug stack-trace switch use the same parser. Empty still means unset, which is what `docker-compose.yml` passes, so the container default is unchanged.
```

### Phase 4 — Framework & Runtime-Specific

No React/Next.js. Runtime is `node:http` + `node:sqlite`. Sections that do not apply: Server Components, `useEffect` deps, JSX keys, request-handler generics from a framework, Prisma/Drizzle. Applicable findings below; **all four are fixed after this review**.

```
[Critical] The dashboard has no authentication and takes the scan path from the request body (fixed after this review)
File: src/server/server.ts:154-167, 219-238, 242-281; exposure in docker-compose.yml:6-7, 16, Dockerfile:11-13 — after the fix: `tokenMatches`/`suppliedToken`/`isSameOrigin`/`hasJsonContentType`/`withinRegisterRoots` and the auth block in `startServer` in the same file, `isLoopbackHost` and the bind checks in `src/cli.ts`, and `--allow-remote` + `SHIPCHECK_TOKEN` in `docker-compose.yml`, `Dockerfile` and `README.md`
Category: Access Control / Insecure Design (OWASP A01, A04)
Status: FIXED after this review — see "Fix applied" below
Evidence:
  if (pathname === '/api/projects' && method === 'POST') {
    const body = (await readBody(req)) as { path?: string };
    const projectRoot = path.resolve(body.path);      // any absolute path on the host
    const stat = await fs.stat(projectRoot).catch(() => null);
    if (!stat?.isDirectory()) { ... }
    const scan = await scanProject(projectRoot);
  ...
  config.policy.ignore.push({ rules: [finding.ruleId], paths: finding.file ? [finding.file] : undefined, reason, author: 'dashboard', expires });
  await saveConfig(scan.project.path, config);        // line 235
Why it matters: three primitives, none authenticated:
  1. **Read** — register any directory; findings (paths, code snippets up to 200 chars, partial credentials) come back in the 201 response and in `GET /api/scans/:id`.
  2. **Write** — every scan writes `SECURITY.md`, `.shipcheck/findings.md`, `.shipcheck/last-scan.json` into that directory, and the ignore endpoints write `shipcheck.config.json` there with an attacker-supplied `reason` (which is then rendered into `findings.md`).
  3. **Policy tampering (the worst one)** — an attacker who can reach the port can append ignore rules to a real project's config, permanently suppressing findings for a rule+path pair. That defeats the product's core promise, and the audit trail says `author: "dashboard"`.
  Default host is `127.0.0.1`, which is the only thing limiting this. `docker-compose.yml` publishes `${SHIPCHECK_PORT}:4173` with `SHIPCHECK_HOST=0.0.0.0`, so the documented self-hosted path is network-reachable with no credential at all. The `README`/CLI output claim "local only — no telemetry" (`src/cli.ts:479`), which is true for telemetry and irrelevant to access.
Suggested fix: (a) refuse non-loopback binds unless `--allow-remote` is passed explicitly, and print the effective bind + a warning; (b) for the Docker path, require a shared secret (`SHIPCHECK_TOKEN`) checked with `crypto.timingSafeEqual` on every `/api/*` request except `/api/health`; (c) constrain `POST /api/projects` to paths under the configured `--register` roots (`realpath` containment check, the same pattern already used correctly in `serveStatic` at `:88`).

Fix applied: all three suggestions, because each closes a different primitive. (a) `serveCommand` refuses any non-loopback `--host` unless `--allow-remote` is passed, and then refuses again unless `SHIPCHECK_TOKEN` is set; the startup banner prints the effective `host:port` and whether a token is required. (b) `startServer` takes an optional token and, when set, requires it on every route except `/api/health`, including static files: `Authorization: Bearer <token>`, `X-Shipcheck-Token`, `?token=`, or the `shipcheck_token` cookie. Comparison goes through `timingSafeEqual` with a length check. A browser that opens `/?token=<secret>` is redirected without the query string and given an `HttpOnly; SameSite=Strict` cookie, so the existing dashboard JavaScript needed no changes and the token does not stay in the address bar. (c) `POST /api/projects` `realpath`s the requested directory and only accepts it when it is one of the server's registration roots (its target directory plus the `--register` children), answering `403` otherwise. `docker-compose.yml` and the image's default `CMD` pass `--allow-remote`, and compose/README require `SHIPCHECK_TOKEN`. Verified: `serve --host 0.0.0.0` exits 2 naming `--allow-remote`; adding it without a token exits 2 naming the variable; a token server answers `200` with the token and `401` without it or with a wrong one, while `/api/health` stays `200`; a POST for `/tmp` from a server rooted at the fixture returns `403` and the fixture's own path returns `201`. Residual, stated deliberately: on loopback the token is optional, so a local browser session behaves exactly as before.
```

```
[High] State-changing endpoints accept simple cross-site requests (verified; fixed after this review)
File: src/server/server.ts:58-73 (`readBody`), 154, 219, 263 — after the fix: `isSameOrigin`/`hasJsonContentType` and the mutation guard in `startServer` in the same file
Category: CSRF / Insecure Design (OWASP A01)
Status: FIXED after this review — see "Fix applied" below
Evidence: `readBody` parses JSON regardless of `Content-Type`; no `Origin`, `Referer`, `Sec-Fetch-Site` or `Host` check exists anywhere in the file.
Verification: `POST /api/projects` with `Content-Type: text/plain` and body `{"path":"/tmp/sc-probe-proj-…"}` returned **201** and registered + scanned the directory.
Why it matters: `text/plain` is a CORS-simple request, so no preflight is sent and `fetch(..., {mode:'no-cors', headers:{'content-type':'text/plain'}, body:'{"path":"/home/user/src/app"}'})` from any website the operator visits will reach `http://127.0.0.1:4173`. The attacker cannot read the response, but the side effects are the point: rescan storms, `SECURITY.md` churn in random directories, and — via `/api/scans/:id/findings/:id/ignore` — ignore rules written into a project's committed config with `author: "dashboard"`. Combined with P6-6 (no CSP / no frame protection) the ignore form is also clickjackable.
Suggested fix: require `content-type: application/json` (reject 415 otherwise) and verify `Origin`/`Sec-Fetch-Site` is same-origin (or absent for non-browser clients) on all non-GET routes. Both checks together are ~10 lines.

Fix applied: every non-GET `/api/*` route now requires `Origin` to be absent or to name this dashboard (`403` otherwise), and every `POST` additionally requires `content-type: application/json` (`415` otherwise). `application/json` is not a CORS-simple type, so a cross-origin form or `fetch(..., {mode:'no-cors'})` cannot reach the handler without a preflight the server never grants. `DELETE` has no body and is covered by the Origin check alone. The dashboard already used `api()` which sets the JSON content-type on every call, so no client change was needed. Verified against a running token server: the original probe (`text/plain` + `{"path":…}`) now returns `415`, a JSON POST with `Origin: http://evil.example` returns `403`, and the same POST with no Origin (curl, tests) or the dashboard's own origin returns `201`. Residual: `Sec-Fetch-Site` is not inspected; `Origin` is the header browsers actually send, and absent-Origin clients are intentionally allowed so CLI and test clients keep working.
```

```
[Medium] N+1 queries and a non-atomic multi-write in the store (fixed after this review)
File: src/store/db.ts:104-127 (`listProjects`), 58-88 (`recordScan`) — after the fix: `PROJECT_SUMMARIES`, `toProjectSummary` and the `BEGIN IMMEDIATE`/`COMMIT` block in the same file
Category: Persistence
Status: FIXED after this review — see "Fix applied" below
Evidence:
  const latest = store.db.prepare('SELECT id, ... FROM scans WHERE project_id = ? ORDER BY started_at DESC LIMIT 1').get(project.id)   // per project
  const count  = store.db.prepare('SELECT COUNT(*) AS n FROM scans WHERE project_id = ?').get(project.id)                              // per project
  ...
  store.db.prepare('INSERT INTO projects ... ON CONFLICT(id) DO UPDATE ...').run(...);
  store.db.prepare('INSERT OR REPLACE INTO scans ...').run(...);
Why it matters: `/api/projects` is called every 30 s by every open dashboard tab (`web/app.js:589-591`) and issues `1 + 2N` queries with no indexes beyond `scans_by_project`; for a self-hosted instance with 200 registered repos that is 401 synchronous SQLite queries per poll per tab, on the event loop (see P2-2). The two writes in `recordScan` are not wrapped in a transaction, so a crash between them leaves a project row with `updated_at` set but no corresponding scan — the dashboard then shows "never scanned" for a project that was scanned.
Suggested fix: single query with a correlated subquery or a `LEFT JOIN LATERAL`-style aggregate; wrap `recordScan` in `BEGIN IMMEDIATE … COMMIT` (node:sqlite supports `db.exec('BEGIN')`).

Fix applied: `listProjects` is one statement — a `LEFT JOIN` onto the project's newest scan (correlated subquery on `scans_by_project`) that also counts its scans, so a never-scanned project keeps the old null/zero summary. The columns are aliased so the existing `readText`/`readInteger`/`readVerdictStatus` readers still do the shape checking. Measured with `store.db.prepare` instrumented: three registered projects need **1** prepare instead of the old `1 + 2N` (7), i.e. the poll is O(1) statements rather than O(N). `recordScan` now runs both writes inside `BEGIN IMMEDIATE … COMMIT`, with `ROLLBACK` on any failure, so a crash can no longer leave a project row with `updated_at` set and no scan behind it. The dashboard test still reads the same summaries, including `blocking`, `score` and `scans`.
```

```
[Low] No signal handling: the SQLite handle is never closed cleanly (fixed after this review)
File: src/cli.ts:481-483 (`serveCommand` awaits a never-resolving promise) — after the fix: the `shutdown` handler at the end of `serveCommand`
Category: Resource cleanup
Status: FIXED after this review — see "Fix applied" below
Evidence: `await new Promise(() => { /* keep the server process alive until SIGINT */ });`
Why it matters: on `SIGINT`/`SIGTERM` the process dies with the DB in WAL mode and open prepared statements. SQLite is crash-safe, so this is not corruption — but `shipcheck.db-wal`/`-shm` are left behind (as they are in this repo's own `.shipcheck/`) and Docker stop semantics give you no chance to flush.
Suggested fix: `process.once('SIGTERM', () => { server.close(); store.db.close(); process.exit(0); })` alongside the existing `close()` helper.

Fix applied: `serveCommand` installs one idempotent `shutdown` for `SIGINT` and `SIGTERM`. It closes the listener through the existing `close()` helper (forcing `server.closeAllConnections()` so an idle keep-alive poll cannot hold the process open), closes the SQLite handle, then exits 0; a close failure is reported without masking the exit. Verified: `SIGTERM` to a serving process logs `SIGTERM received — closing dashboard` and exits 0, and the data directory contains `shipcheck.db` with no `-wal`/`-shm` left behind. The `await new Promise(() => {})` stays — something has to keep the process alive — but it is now a signal-woken wait rather than a crash exit.
```

### Phase 5 — Error Handling & Resilience

```
[Medium] The 500 handler echoes internal error text to the client (fixed after this review)
File: src/server/server.ts:285-287 — after the fix: `sendInternalError` and `sendClassifiedError` in the same file, and the toast suffix in `web/app.js`
Category: Error Handling / Information disclosure
Status: FIXED after this review — see "Fix applied" below
Evidence: `sendError(res, 500, error instanceof Error ? error.message : String(error));`
Why it matters: messages that reach here include `ENOENT: no such file or directory, open '/home/<user>/…'` (from `fs.stat`/`readFile` on a client-chosen path), `SQLITE_*` diagnostics, and `git log exited with code 128` bodies. Absolute host paths are exactly what an attacker enumerating a filesystem wants, and the same text is rendered in the browser toast (`web/app.js`).
Suggested fix: log the detail server-side with a generated `requestId`, return `{ error: 'internal error', requestId }`.

Fix applied: exactly that shape. The handler's catch and the createServer wrapper both call `sendInternalError`, which mints a UUID, logs `shipcheck: request <id> failed — <method> <url>` plus the stack to stderr, and answers `500 {"error":"internal error","requestId":"…"}`; if headers were already sent it destroys the response instead. The dashboard's `api()` appends `(request <id>)` to the message it shows, so an operator can quote the id without the page ever receiving the detail. Verified by tampering with a stored scan report: `GET /api/scans/<id>` returns the generic body above with status 500, while `stored scan report is not valid JSON` appears only in the server log.
```

```
[Medium] Dashboard persistence failures are swallowed entirely (fixed after this review)
File: src/cli.ts:178-196 (`persist`), also src/scan/sca.ts:534-552 (`hydrateVulns`), src/util.ts:369-378 (`git`) — after the fix: `persist` and `isDatabaseBusy` in `src/cli.ts`
Category: Error Handling
Status: FIXED after this review — see "Fix applied" below
Evidence:
  } catch {
    /* dashboard persistence is optional */
  }
Why it matters: the comment is right that a read-only checkout must still produce a verdict — but `persist` also swallows "database is locked", "disk full" and "schema drift". The operator sees `artifacts SECURITY.md · .shipcheck/…` and a healthy dashboard URL, while the dashboard is silently missing scans. There is no log line, so there is no way to tell "not registered yet" from "writes are failing".
Suggested fix: keep the best-effort semantics but emit one stderr line (`persist skipped: <message>`) unless `--quiet`; distinguish `SQLITE_BUSY` (retry) from everything else.

Fix applied: `persist` keeps the best effort and adds the diagnostic — one `dashboard persistence skipped: <message>` line on stderr unless `--quiet`, and the store handle is now closed in a `finally` so a failed write cannot leak it. A busy database (`errcode` 5 or 262, or a `database is locked`/`SQLITE_BUSY` message) gets one retry after 100 ms before it is reported, because the dashboard is the only other writer. Verified with `SHIPCHECK_DATA_DIR` pointing at a file: the scan still prints its verdict and exits 1, with exactly one `dashboard persistence skipped: EEXIST …` line; the same run with `--quiet` writes 0 bytes to stderr. `hydrateVulns` and `git()` keep their silent fallbacks deliberately: the first only drops advisory detail that already falls back to `medium`, and the second distinguishes "not a git checkout" from a failure through `gitInfo`'s `undefined`. Both are documented as such, and neither can make a verdict look healthier than it is.
```

```
[Low] No error taxonomy; every failure is a bare `new Error(string)` (fixed after this review)
File: src/server/server.ts:61, 72, src/scan/sca.ts (OSV errors), src/cli.ts (all command failures) — after the fix: `ShipcheckError` in `src/util.ts`, the throws in `readBody` (`src/server/server.ts`) and `queryOsv` (`src/scan/sca.ts`), and `sendClassifiedError` at the HTTP boundary
Category: Error Handling
Status: FIXED after this review — see "Fix applied" below
Evidence: `throw new Error('request body too large');` / `throw new Error('invalid JSON body');` / `throw new Error(\`OSV responded ${response.status} ${response.statusText}\`)`
Why it matters: callers cannot distinguish validation (`400`), not-found (`404`), upstream/network (`scanner error → NOT YET`) and programmer error (`500`) except by matching strings, so `src/server/server.ts` maps everything to 400 or 500 by position in the code rather than by class. `runScan`'s scanner-error path (`src/scan/index.ts:151-160`) is the one place that gets it right, and it does so by catching *everything*, which is why a bug in a scanner is indistinguishable from OSV being down in the report.
Suggested fix: `class ShipcheckError extends Error { constructor(readonly code: 'invalid-input'|'not-found'|'upstream'|'internal', message: string) }`, throw from the leaves, map once at the HTTP/CLI boundary.

Fix applied: `ShipcheckError` carries `invalid-input | not-found | upstream | internal`, and `readBody` throws `invalid-input` for an oversized or unparseable body; that alone fixes a real mis-status — a malformed JSON body used to reach the generic 500 path and now returns 400. `queryOsv` throws `upstream` for a non-OK OSV response instead of a bare `Error`. The server maps once in `sendClassifiedError` (400 / 404 / 502) and sends everything else through `sendInternalError`, so no call site matches on message text. The CLI keeps its three exit codes (`0 SHIP`, `1 NOT YET`, `2 error`) and prints the message; that is already a single boundary and branching on the class would not change the code it exits with. `internal` is the code for leaves that want to be explicit later; anything unclassified is treated as internal today.
```

```
[Low] Empty catch blocks in the config/`init` path (fixed after this review)
File: src/cli.ts (`.gitignore` read/write during `init`), src/config.ts:48-56 (Cargo.toml probe), src/scan/secrets.ts:633-645 (`isShallowClone`) — after the fix: the `.gitignore` catch in `initCommand`, the `Cargo.toml` catch in `detectProjectName`, and the `{ shallow, problem }` return of `isShallowClone`
Category: Error Handling
Status: FIXED after this review — see "Fix applied" below
Evidence: `} catch { /* .gitignore is optional */ }`
Why it matters: `init` will report success having failed to append `.shipcheck/*` to `.gitignore` on a read-only or permission-denied `.gitignore`, and the next `git add .` commits scan artifacts. Low impact, but the message it prints (`wrote shipcheck.config.json`) is then only partly true.
Suggested fix: capture and print the reason, still non-fatal.

Fix applied: all three now keep the fallback but name the reason. `init` prints `could not add .shipcheck/* to .gitignore: <message>` and still exits 0, so the success line above it is no longer only partly true. The `Cargo.toml` probe stays silent for `ENOENT` (the normal case) and warns with the errno and message otherwise. `isShallowClone` returns `{ shallow, problem }`; when git cannot answer, the scanners detail line says `could not determine whether the clone is shallow: <reason>; history may be incomplete` instead of implying a complete scan — the verdict and `failed` flag are unchanged, so this is visibility, not a behaviour change. Verified: a `.gitignore` that is a directory produces one warning and `init` exits 0; a `Cargo.toml` that is a directory produces `Cargo.toml could not be read (EISDIR) … — using the directory name`; missing files stay silent.
```

### Phase 6 — Security Audit

#### 6.1 Secure Coding (OWASP Top 10 / API Top 10)

| Category | Verdict |
|---|---|
| A01 Broken access control | **Fixed after this review** — P4-1 (no auth, arbitrary path), P4-2 (CSRF) and P6-6 (`X-Frame-Options: DENY` + `frame-ancestors 'none'` end the clickjacking path) |
| A02 Cryptographic failures | **Residual, documented** — P6-9 is fixed after this review (owner-only artifacts, narrower `critical` redaction) but nothing at rest is encrypted, and `README.md` now says so. No weak crypto in app code: `sha256` for fingerprints, `sha1` only for non-security ids |
| A03 Injection | **Clean for own code** — all SQL is prepared (`src/store/db.ts`), all subprocesses use `execFileSync`/`spawn` with argument arrays and no `shell: true` (verified across `src/`). The one injection-class defect, P6-3 (code injection via proofs), is fixed after this review: the harness child runs with a bounded environment |
| A04 Insecure design | **Finding** — no rate limiting on `/api/projects` or ignore endpoints. P4-1, P6-4 (proven semantics) and P6-7 (`minSeverity` false SHIP) are fixed after this review |
| A05 Security misconfiguration | **Fixed after this review** — P6-6 adds CSP, `X-Frame-Options`, `nosniff` and `Referrer-Policy` to every response; P5-1 (verbose 500) was fixed earlier |
| A06 Vulnerable components | **Finding** — P8-4 (own deps are installed with `--no-audit` and never scanned in CI) |
| A07 Auth failures | **Implemented where it matters** — a shared token guards every route except `/api/health` whenever `SHIPCHECK_TOKEN` is set, and is mandatory for any non-loopback bind (P4-1, fixed) |
| A08 Data/software integrity | **Finding (low)** — `dist/` is committed; CI verifies freshness (`shipcheck.yml:36-37`) which is a reasonable control. `SHA-256` integrity present in `package-lock.json` for all 4 entries |
| A09 Logging & monitoring | **Finding (low)** — no structured logging; P5-1/P5-2 fixed: failures log with a request id and persistence failures are reported |
| A10 SSRF | **Fixed after this review** — P6-5: the OSV endpoint is operator-set (`SHIPCHECK_OSV_URL`), validated as http(s), and no longer read from the scanned repository's config |

```
[High] The verdict claims "proven" for findings that were never executed (fixed after this review)
File: src/scan/secrets.ts:301-306; contradicting src/types.ts:11-12 — after the fix: the `status` in `scanSecrets` and in the git-history mapper in the same file, the advisory `status` in `src/scan/sca.ts`, and the `FindingStatus` comment in `src/types.ts`
Category: Insecure design / Correctness (also Phase 1 boundary logic)
Status: FIXED after this review — see "Fix applied" below
Evidence:
  const isTracked = tracked ? tracked.has(file.path) : null;
  const status = rule.heuristic ? 'suspected' : isTracked === true ? 'proven' : 'confirmed';
...
  /** How much evidence backs a finding. `proven` means we executed something. */
Why it matters: a regex format match in a git-tracked file is labelled `proven`. `computeVerdict` treats `proven` as the strongest class and `renderSecurity` prints "Findings marked proven have been executed". Consequence: a format-valid but fake credential (a doc sample, a `sk_live_` string in a fixture that isn't caught by the `PLACEHOLDER` denylist, a Stripe test key pasted into a README) is described to a reviewer as *executed proof*, blocks the gate at `critical`, and cannot be argued with. This is the single most damaging correctness claim in the product because it is the one that distinguishes shipcheck from `grep`.
Suggested fix: introduce `status: 'matched'` (or keep `confirmed`) for format + tracking evidence, and reserve `proven` for `runProofs`. The git-tracking fact belongs in `evidence[]` (it is already there, `:307-330`) — it is evidence of *exposure*, not of *validity*. The README's "format-validated and `proven` when the file is tracked by git" should change with it.

Fix applied: `proven` now has exactly one writer — `runProofs` (`src/prove.ts:317`), after a generated harness executed and passed. The secrets scanner labels a non-heuristic format match `confirmed` whether or not git tracks the file (`scanSecrets` in `src/scan/secrets.ts`), and keeps the tracking fact in `evidence[]` where it belongs: tracked, untracked and no-repository still read differently. Git-history findings are `confirmed` too, because a commit record proves the value was published, not that it is a live credential. The same mislabel existed for dependency findings, so `scanSca` (`src/scan/sca.ts`) now marks an advisory range hit `confirmed`: it is an authoritative lookup, not an execution. Blocking is unchanged — `isBlocking` accepts `confirmed` exactly as it accepts `proven` — so the verdict in this repository and in the fixture is byte-identical in status and blocking count; what changes is the label and the score weight (0.7 instead of 1.0 for these classes). `renderSecurity` now prints `proven — proof harness executed` / `confirmed — static evidence, not executed`, `README.md` and the `FindingStatus` comment define the two the same way, and `docs/agent.md`'s statement that proven findings have a runnable harness is now literally true. Verified: a committed Stripe key in a tracked file reports `confirmed` with the `git` exposure evidence and a scan containing only static findings has `counts.proven` 0; the tracked-secret case and the advisory case are regression tests (`tests/scan.test.ts`); self-scan is still SHIP — 0 blocking, 5 findings.
```

```
[Medium] SSRF: the OSV endpoint comes from the scanned repository's own config (fixed after this review)
File: src/scan/sca.ts:555-600 (`queryOsv`), config surface src/config.ts:190-200, schema `shipcheck.schema.json:39-44` — after the fix: the endpoint resolution in `loadConfig` (`src/config.ts`), `envOsvUrl` (`src/util.ts`), and the `osvUrl` option in `src/types.ts` used by `src/scan/index.ts`, `src/cli.ts` and `src/server/server.ts`
Category: SSRF (OWASP A10)
Status: FIXED after this review — see "Fix applied" below
Evidence:
  const base = ctx.config.scan.osvApiUrl.replace(/\/+$/, '');
  const response = await fetch(`${base}/v1/querybatch`, { method: 'POST', ... signal: AbortSignal.timeout(30000) });
Why it matters: the feature (air-gapped mirrors) is legitimate, but the value is read from `shipcheck.config.json` **inside the repo being scanned**, and the scanner runs on the operator's machine / in CI. A PR that adds `"scan": { "osvApiUrl": "http://169.254.169.254/latest" }` makes the reviewer's machine (or a CI runner with metadata-service access) issue an authenticated-context POST to an internal endpoint and parse the response as an advisory. The scan then reports `sca: error` → NOT YET, which is fail-closed, but the request has already left. Response data is only used for advisory severity, so this is blind-ish exfiltration of the package list to an attacker host, plus internal-IP probing.
Suggested fix: only honour `osvApiUrl` from an explicit CLI flag or a user-level config (`$XDG_CONFIG_HOME/shipcheck`), not from repo config; if repo config must be honoured, require `https` and reject private/link-local ranges after DNS resolution (allowlist by host).

Fix applied: took the first option. The endpoint is now operator configuration: `SHIPCHECK_OSV_URL`, read through a validating `envOsvUrl()` (`src/util.ts`) that accepts only http(s) and strips trailing slashes, is threaded through `ScanOptions.osvUrl` into `loadConfig`, where it overrides whatever the file says. Without it, a `scan.osvApiUrl` that differs from the built-in default is written to stderr (`"scan.osvApiUrl" points at … inside this repository — ignored; set SHIPCHECK_OSV_URL to use a mirror`) and replaced with `https://api.osv.dev`, so a pull request can no longer choose where the audit sends its request, and a value pointing at the default is not noisy. Both scan paths use it — the CLI (`scan`, and project registration in `serve`) and the dashboard's scan queue, which reads its own process environment — and `docker-compose.yml` passes `SHIPCHECK_OSV_URL` through, so the Docker deployment keeps a mirror option. `SHIPCHECK_OSV_URL=ftp://…` exits 2 at startup naming the variable. Air-gapped mirrors keep working through that variable; `--offline` still skips the audit. README (environment list and air-gap note), the JSON schema description, the scanner's own remediation text and an Unreleased CHANGELOG entry say the same. Verified against a trap HTTP server that counts requests: a repo declaring `osvApiUrl: http://127.0.0.1:<trap>` produced **0** requests to the trap plus the warning above, while the same repo with `SHIPCHECK_OSV_URL` pointed at the trap produced **1** request and a SHIP verdict. A DNS-rebinding-resistant allowlist was not built — with the repo's value ignored entirely there is no attacker-controlled host left to resolve.
```

```
[Medium] No security headers on the dashboard, and the risk-acceptance form is frameable (fixed after this review)
File: src/server/server.ts:44-52 (`sendJson`), 85-105 (static), no `Content-Security-Policy` anywhere — after the fix: the `SECURITY_HEADERS` map and its three spread sites (`sendJson`, `serveStatic`, the token-bootstrap `302`) in the same file
Category: Security misconfiguration (A05) / Clickjacking
Status: FIXED after this review — see "Fix applied" below
Evidence: response headers are limited to `content-type`, `cache-control`, `content-length`.
Why it matters: the dashboard renders a one-click "accept this risk" form (`web/app.js` ignore form → `POST /api/scans/:id/findings/:id/ignore`). With no `X-Frame-Options`/`frame-ancestors`, an attacker page can frame `http://127.0.0.1:4173`, and the click lands because P4-2 means no token or origin check blocks it. Even without framing, the absence of CSP means any future `innerHTML` regression in `web/app.js` is immediately exploitable rather than mitigated.
Suggested fix: `X-Frame-Options: DENY`, `Content-Security-Policy: default-src 'self'; frame-ancestors 'none'; object-src 'none'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` on every response; add a nonce if inline scripts are introduced.

Fix applied: one `SECURITY_HEADERS` map is spread into all three response paths — `sendJson` (JSON, every classified error and the generic 500), `serveStatic` and the token-bootstrap `302` — instead of being repeated per route, so a new endpoint cannot forget it. `X-Frame-Options: DENY` plus `frame-ancestors 'none'` ends the clickjacking path to the risk-acceptance form. The CSP is `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'; form-action 'self'`: `'unsafe-inline'` is limited to styles because `web/app.js` sets layout through inline `style` attributes, while scripts stay external (`<script type="module" src="/app.js">`), which is what makes the CSP a real backstop for a future `innerHTML` mistake; `img-src … data:` keeps the inline SVG favicon. `X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer` are added as the finding asked. No nonce was added — there are no inline scripts to authorise. Verified with `curl -D -` against a token-protected server: the static page (200 in the test), a 401 JSON body and the `302` bootstrap all carry the four headers, and the cookie redirect still works. The dashboard test asserts the headers on both an HTML and a JSON response, including that inline style handling stays allowed.
```

```
[Medium] `minSeverity` deletes findings from the blocking calculation (fixed after this review)
File: src/verdict.ts:63, 76 — after the fix: `visible` and `blocking` in `computeVerdict` (`src/verdict.ts`)
Category: Insecure design / Verdict integrity
Status: FIXED after this review — see "Fix applied" below
Evidence:
  const visible = findings.filter((f) => severityRank[f.severity] <= severityRank[config.policy.minSeverity]);
  ...
  const blocking = visible.filter((f) => f.blocking);
Why it matters: `minSeverity` is documented as a *reporting* filter ("Hide findings below this severity from reports", `shipcheck.schema.json:60`) but is applied before blocking is computed. Set `minSeverity: "high"` to reduce noise (a very plausible operator move) while leaving the default `blockOn: ["critical","high"]`… that case is fine. The break is the other pairing: `blockOn: ["critical","high","medium"]` with `minSeverity: "high"` reports **SHIP** while medium severities that the operator explicitly asked to block exist. There is no warning that the two settings conflict.
Suggested fix: compute `blocking` from all findings and apply `minSeverity` only to `counts`/`reasons` output; or hard-fail config loading when `minSeverity` is stricter than the weakest entry in `blockOn`.

Fix applied: took the first option, with one deliberate refinement. `blocking` is now computed from every finding, and `visible` keeps a finding when it blocks *or* is at/above `minSeverity` — so a blocking finding is not merely blocking but also counted and scored, which is the only way the report can agree with itself. The two settings are no longer able to disagree: `blockOn: ["critical","high","medium"]` with `minSeverity: "high"` now returns NOT YET for the medium findings the operator asked to block, lists them as blocking reasons, and counts them. Findings below `minSeverity` that do not block are still hidden from counts, score and reasons, which is what the setting documents. Rejecting the combination at config load was not done: the review's own description names `minSeverity` a reporting filter, so making it a load error would turn a display preference into a config failure. Verified with a repository whose only finding is a medium (`iac/docker-root-user`) and `blockOn: ["medium"]`, `minSeverity: "high"`: before the fix it produced SHIP with `blocking 0`; it now exits 1 with NOT YET, `blocking 1`, `counts.medium 1` and a `medium iac/docker-root-user` reason. On the vulnerable fixture the same config now reports the two medium blockers (`iac/workflow-write-all`, `iac/docker-root-user`) in `blockingCount`, counts and reasons instead of silently omitting them. A regression test pins both the verdict and the counts.
```

```
[Low] CI installs with `--no-audit` and never runs an advisory scan on shipcheck's own dependencies (fixed after this review)
File: .github/workflows/shipcheck.yml:31, .github/workflows/release.yml:40, Dockerfile:8 — after the fix: the `Audit own dependencies` steps in both workflows, `.github/dependabot.yml`, and the `--ignore-scripts` install in `action.yml`
Category: Vulnerable components (A06)
Status: FIXED after this review — see "Fix applied" below
Evidence: `run: npm ci --no-audit --no-fund`
Why it matters: a security tool that audits other people's dependency trees does not audit its own, and the one runtime dependency (`typescript`) is pinned by caret. If `typescript` publishes a malicious or vulnerable release in a 5.x minor, `npm ci --no-audit` installs it in the Action path too (`action.yml:60-70`), with whatever `GITHUB_TOKEN` the workflow holds. There is no `npm audit --omit=dev --audit-level=high` or `osv-scanner` step anywhere.
Suggested fix: add `npm audit --omit=dev --audit-level=moderate` as a CI step (and keep `--no-audit` only on the hot path), plus a `dependabot.yml`/`renovate` config for `typescript` and `@types/node`. Also consider `npm ci --ignore-scripts` in the Action path.

Fix applied: all three suggestions. The PR gate and the release workflow each run `npm audit --omit=dev --audit-level=moderate` immediately after install — install itself stays `--no-audit` for speed, which is the split the finding asked for, and a release cannot be tagged from a tree whose runtime dependency has a known advisory. `.github/dependabot.yml` asks for weekly npm updates (it covers `typescript` and `@types/node` without naming them, so it keeps up with the dev tools too). The Action's install is `npm ci --ignore-scripts` in both branches (runtime-only and source-checkout), so a compromised tarball's install script does not run inside the consuming workflow; its one dependency is the TypeScript compiler, which has no install script, and `npm run build` still works because bin links are created by npm itself. `Dockerfile` keeps `--no-audit` deliberately: the image build is a packaging step and the audit gate is CI. Verified locally: `npm audit --omit=dev --audit-level=moderate` reports `found 0 vulnerabilities`, exit 0.
```

**6.2 Data encryption (at rest / in transit / payload)**

```
[Medium] Scan artifacts persist credentials and code fragments unencrypted, with default file permissions (fixed after this review)
File: src/report/markdown.ts:290-296 (`writeArtifacts`), src/store/db.ts:58-88, src/scan/secrets.ts:332 (`snippet`) — after the fix: `writePrivateFile` and `redactSecret` in `src/util.ts`, `writeArtifacts` in `src/report/markdown.ts`, the proof-harness write in `src/prove.ts`, and `openStore` in `src/store/db.ts`
Category: Cryptographic failure (A02) / Data at rest
Status: FIXED after this review — see "Fix applied" below
Evidence:
  await writeFile(path.join(dir, 'last-scan.json'), `${JSON.stringify(result, null, 2)}\n`);
  await writeFile(path.join(root, 'SECURITY.md'), renderSecurity(result));
  ...
  `INSERT OR REPLACE INTO scans (..., report) VALUES (..., JSON.stringify(result))`
Why it matters: `redactSecret` keeps the first 4 and last 2 characters (`src/util.ts:238-243`), so a 40-char AWS secret key stored in `last-scan.json`/SQLite leaks 12 bits of it plus its length and provider; `sast` findings store up to 200 characters of raw source (`src/scan/secrets.ts:332`, `src/scan/sast.ts` snippet); `.env`-adjacent findings include the matched assignment. These files are written with the process umask (typically 0644) into a directory that is often a bind mount (`docker-compose.yml:13`). There is no application-level encryption and no KMS/secrets-manager integration; nothing in this codebase claims otherwise, so this is a design gap rather than a broken promise — but for a tool whose output is "here is where your secrets are", it concentrates the target.
Suggested fix: shorten the retained prefix/suffix to 2/0 characters for `critical` provider rules; write artifacts with `mode: 0o600`; add a documented note that `.shipcheck/` must be treated as sensitive; if the dashboard is to run multi-tenant, encrypt the `report` column with a key from `SHIPCHECK_KEY` (AES-256-GCM), not from the repo.

Fix applied: the three unconditional suggestions. (a) `redactSecret(value, severity)` keeps 2 leading characters and no tail for a `critical` provider rule, and the existing 4 + last 2 for everything else; the masked run is still capped at 24, so the length is not disclosed exactly, and values of 8 characters or fewer are fully masked. The severity is passed at every call site (tree and history secret findings, the `.env`-style IaC snippet). (b) `.shipcheck/last-scan.json`, `.shipcheck/findings.md` and every generated proof harness go through a new `writePrivateFile`, which creates the file `0600` *and* `chmod`s it, because `mode` only applies on creation and an artifact left at 0644 by an earlier run would keep leaking; `openStore` tightens `shipcheck.db` the same way and SQLite gives the WAL/SHM files that mode. A failure is reported (`could not restrict … to 0600: …`) instead of swallowed, since silence here is the defect. `SECURITY.md` deliberately keeps the default mode: it is the artifact meant to be committed and reviewed, and it is documented as carrying the same redacted evidence. (c) `README.md` now says the `.shipcheck/` files quote redacted credentials, source excerpts and proof transcripts, are written owner-only, and are not encrypted — treat a shared volume, backup or image as sensitive. An Unreleased CHANGELOG entry says the same. Encryption with `SHIPCHECK_KEY` was not added in that commit: it is conditional in the finding on a multi-tenant dashboard, this is a single-operator local tool, and inventing key management without a consumer would have been worse than naming the gap — which the docs now did. It has since been implemented as an opt-in (see "Encryption at rest" in the README): `SHIPCHECK_KEY` encrypts `last-scan.json`, `findings.md`, the proof harnesses and `shipcheck.db` with AES-256-GCM and a per-file scrypt salt, plaintext files stay readable and are re-encrypted on the next write, and the plaintext working copies needed by SQLite and `node --test` are owner-only temporaries. The default stays plaintext, so the `0600` posture described here is unchanged for installs that do not set the key. Verified on a fixture scan: `stat` reports `600` for `last-scan.json`, `findings.md`, the three proof harnesses and `shipcheck.db`, while `SECURITY.md` stays `664`; the critical Stripe snippet reads `sk••••…` (no tail) and the high `DATABASE_URL` finding still reads `S3cr••••••••rd`.
```

Verdicts for the rest of 6.2: **no hardcoded keys** (checked: `src/` contains no literal credentials; the fixture key in `tests/scan.test.ts:296` is assembled at runtime for exactly this reason, and `tests/fixtures/vulnerable-app/.env` is gitignored — verified with `git check-ignore` and `git ls-files`). **No TLS verification disabled** (`rejectUnauthorized`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `strictSSL` appear only as detection patterns in `src/scan/sast.ts:375`, never as usage). **No client-side crypto theater.** **PGP: not applicable** (no PGP/asymmetric code). **Outbound calls are HTTPS by default** (`https://api.osv.dev`); the exception noted in P6-5 (a repo-chosen endpoint) is closed — the endpoint is now operator-set — and `SHIPCHECK_OSV_URL` may still be plain http for a local mirror.

**6.3 Security protocols**

- **TLS termination:** not configured here — the dashboard serves plain HTTP, which is correct for a loopback tool but is also the transport in the published Docker image. Not a finding by itself; it became one only in combination with P4-1, which is fixed. A token-guarded plain-HTTP exposure is now the deployer's choice, and TLS remains theirs to terminate.
- **mTLS / service-to-service auth:** not applicable — no internal service calls. **Checked, none claimed and none implemented**; there is no "looks secure, isn't" mismatch to report.
- **Webhook/callback verification:** not applicable (no inbound webhooks). `scripts/pr-comment.mjs` is outbound only, and correctly treats comment failures as warnings rather than build failures.
- **`safe.directory=*`:** `src/util.ts:369-378` and the `git log` argument array in `src/scan/secrets.ts` (file-level) disable git's ownership check for every scanned repo. The rationale is documented (mounted checkouts owned by another uid) and the history scan passes `--no-textconv --no-ext-diff --no-commit-header`, so the dangerous drivers are not executed. **Low:** the flag is global rather than scoped, so any future code path that runs a repo-configured command inherits the weakened check. Prefer passing `-c safe.directory=<resolved root>` per invocation.

**Cannot be completed from this codebase (stated explicitly):** WAF/reverse-proxy policy, KMS key policy, network topology/segmentation, and host hardening. If a deployment puts an authenticating reverse proxy in front of port 4173, P4-1/P4-2 would drop to Medium/High respectively. The built-in token makes that proxy optional for access control, not unnecessary; both findings are fixed as of this note.

### Phase 7 — Testing & Verifiability

Current state: 13 tests, all pass, and they are better than typical — they assert behavior against a real filesystem, a real git repo, a real HTTP server and a mock OSV, not snapshots. The one test that could rot into a tautology (`securityReportDrift`) is deliberately asserted in both directions.

```
[Medium] Type-boundary code is the least tested code in the repo (fixed after this review)
File: tests/scan.test.ts (whole file); untested: src/scan/sca.ts:181-220 (`parsePnpmLock`, `parseYarnLock`), src/util.ts:24-58 (`globToRegExp`), src/config.ts:58-86 (`coercePolicy`), src/config.ts:152-162 (`ignoreExpired`) — after the fix: the five tests under “unit boundaries” at the end of `tests/scan.test.ts`
Category: Testing
Status: FIXED after this review — see "Fix applied" below
Evidence: `parsePnpmLock` and `parseYarnLock` have zero call sites in tests (grep); the file parses package-lock (fixture), requirements.txt, poetry.lock, pom.xml, go.mod and Gemfile.lock — 6 of 8 manifest parsers.
Why it matters: pnpm and yarn are two of the three most common Node package managers; a parsing bug there yields `status: 'skipped'` with a reassuring "No pinned package versions found" detail, which is a *non-blocking* scanner status (`src/verdict.ts:118` only escalates `error`). So a broken pnpm parse produces SHIP with no dependency audit. `ignoreExpired`'s end-of-day rounding (`UTCHours(23,59,59,999)`) is also untested against its own reimplementation at `src/verdict.ts:166` — which is how P1-…(expiredIgnores) drifted.
Suggested fix: one table-driven test per parser with a 10-line fixture string (cheap, no I/O); a boundary test for `ignoreExpired` at 23:59:59.999Z and 00:00:00.000Z; a property-ish test for `globToRegExp` against `.gitignore`-style patterns.

Fix applied: each gap is covered, and the parsers are exercised through `scanSca` on a lockfile on disk rather than by exporting internals, so the test also proves the discovery path picks the right file and that the resolved versions reach the OSV query. pnpm: a lock with `importers:` (ignored), `lodash@4.17.20`, `/@scope/pkg@1.2.3`, a peer-suffixed `react-dom@18.2.0(react@18.2.0)` and a `file:../local-pkg` entry audits exactly three npm packages — the peer suffix is stripped, the path entry is skipped. yarn: a multi-selector key (`lodash@^4.17.20, lodash@~4.17.19:`) yields one package at 4.17.20, a quoted scoped key resolves to `@scope/pkg`, and a `file:` version is rejected. `globToRegExp` gets a 16-case table covering `**/`, `src/**/*.ts`, a bare `*` that must not cross `/`, `?`, `{js,ts}` and a literal unbalanced `{`. `ignoreExpired` is pinned at 23:59:59.999Z (still ignored) and 00:00:00.000Z (expired), an explicit timestamp (normalised to end of day), and the no-expiry / invalid-date fallbacks. Config coercion is tested through `loadConfig` with stderr captured so the warnings can be asserted instead of printed: unknown severities dropped while valid ones survive, a non-boolean and a misspelt severity keep their defaults, an ignore without a written reason is dropped, a non-numeric `scan` limit keeps the default, and valid values (`sast: false`, string-only `ignore` patterns) still apply.
```

```
[Low] Mocks are typed as `unknown`, so contract drift cannot be detected (fixed after this review)
File: tests/scan.test.ts:397-430 (`startOsvMock`), 383-395 (`pypiAdvisory`) — after the fix: `OsvBatchEntry`, `advisory()` and `startOsvMock` in the same file, typed against the now-exported `OsvVuln`/`Ecosystem` in `src/scan/sca.ts`
Category: Testing / Mock discipline
Status: FIXED after this review — see "Fix applied" below
Evidence:
  async function startOsvMock(respond: (query: OsvQuery) => unknown, details: Record<string, unknown> = {})
  ...
  function pypiAdvisory(id, name, fixed) { ... package: { name, ecosystem: 'PyPI' } ... }
Why it matters: `pypiAdvisory` is reused for the Maven, Go and RubyGems advisories in the polyglot test, so the mock advertises ecosystem `PyPI` for `org.apache.logging.log4j:log4j-core`; the production matcher happens to ignore ecosystem in `fixedVersion`, so the test passes today and would keep passing if the matcher started requiring a correct ecosystem. `respond` returning `unknown` means a malformed OSV body shape is only caught if a production path happens to throw.
Suggested fix: type the mock against `OsvVuln` (export the interface or a narrow `Pick`), and derive the advisory's `ecosystem` from the package under test.

Fix applied: `OsvVuln`, `OsvEvent` and `Ecosystem` are exported from `src/scan/sca.ts`, and the mock is typed against them. `respond` now returns `OsvBatchEntry | undefined` — `vulns` is `Array<Pick<OsvVuln, 'id'>>` plus `next_page_token`, which is exactly the batch contract, so a wrong shape fails the typecheck instead of sliding through `unknown`. `details` is `Record<string, OsvVuln>` and `OsvQuery.package.ecosystem` is `Ecosystem`, not `string`. The single `advisory(id, name, fixed, ecosystem)` factory replaces the PyPI-only helper, so the polyglot test now advertises `Maven`, `Go` and `RubyGems` for their own packages (with `pypiAdvisory` kept as a one-line PyPI alias), and a loop asserts that every served advisory names the same name and ecosystem the scanner queried — the test would now fail if the matcher started requiring a correct ecosystem.
```

```
[Low] No type-level tests for the exported surface (closed after this review — not applicable)
File: n/a (no `tsd`/`expect-type`/`@ts-expect-error` assertions)
Category: Testing
Status: CLOSED — not applicable after the P1-3 decision (see note)
Evidence: no occurrence of `@ts-expect-error` or `@ts-ignore` anywhere in `src/` or `tests/`.
Why it matters: there is no enforced check that the public types behave; combined with P1-3 (no `declaration` output) the "library" surface is completely unverified. Moot until P1-3 is fixed, then worth adding.
Suggested fix: after fixing P1-3, a single `tests/types.test-d.ts` with `expectType` assertions on the public exports.

Note (closure): this finding was conditional on how P1-3 was resolved — "moot until P1-3 is fixed, then worth adding". P1-3 was fixed by deleting the phantom `main`/`types` entry points and documenting the package as CLI-only, so there is no published type surface to enforce: `npm pack` ships no `.d.ts`, and the only consumers of `src/` are this repo's own tests and the compiled CLI. Adding `tsd`/`expect-type` would mean a new devDependency asserting the shape of internal modules that the runtime tests already import and exercise, which is the opposite of what the finding was about. No type-level harness was added; if a library entry point is ever reintroduced, this reopens with it.
```

### Phase 8 — Dependency & Build Hygiene

```
[Low] Committed lockfile metadata contradicts package.json (fixed after this review)
File: package-lock.json:3, 9, 21 vs package.json:3, 27 — after the fix: `scripts/check-lockfile.mjs`, the lockfile step in `.github/workflows/shipcheck.yml`, and `scripts/release.mjs`
Category: Build hygiene
Status: FIXED after this review — see "Fix applied" below
Evidence:
  package-lock.json:  "version": "0.1.0"  ...  "engines": { "node": ">=22.5.0" }
  package.json:       "version": "0.1.2"  ...  "engines": { "node": ">=24.0.0" }
Why it matters: `node:sqlite` is the reason for the `>=24` floor and the lockfile still advertises 22.5, where `node:sqlite` requires `--experimental-sqlite`. A consumer reading the lockfile metadata gets a runtime crash (`ERR_UNKNOWN_BUILTIN_MODULE`) instead of an engine warning. `npm ci` accepts this because the dependency ranges still agree, so the drift is silent and will keep growing with each manual version bump (`scripts/release.mjs` writes `package.json` only, never the lockfile).
Suggested fix: have `release.mjs` run `npm install --package-lock-only` after bumping, and add a CI check that lockfile `version` matches `package.json`.

Fix applied: by the time of this fix the committed lockfile already agreed (`version` 0.1.2, `packages[""].engines.node` `>=24.0.0`) — it was refreshed when the lint tooling was added, after the review snapshot — so no bytes of it changed here. What was missing is the guarantee, and that is what was added. `scripts/check-lockfile.mjs` compares the top-level `version`, `packages[""].version` and `packages[""].engines.node` against `package.json`, names every mismatch and tells you to run `npm install --package-lock-only`; CI runs it next to the install. `scripts/release.mjs` now runs that command itself after bumping, and the release workflow commits and diff-displays `package-lock.json`, so a release cannot leave it behind. Verified: the check exits 0 on the current tree, and editing the lockfile's version to `0.1.1` makes it exit 1 with `version is "0.1.1", package.json says "0.1.2"`.

```
[Low] The CLI reports the wrong version (fixed after this review)
File: src/cli.ts:31 vs package.json:3 — after the fix: `readVersion()` in `src/cli.ts`
Category: Release hygiene
Status: FIXED after this review — see "Fix applied" below
Evidence: `const VERSION = '0.1.0';` while `package.json` says `0.1.2` and the CHANGELOG has a `0.1.2` section.
Why it matters: `shipcheck --version` is how a user confirms which build produced a verdict; the Action pins whatever `dist/` was committed. A version string that is maintained by hand in two places has already drifted by two releases.
Suggested fix: read the version from `package.json` at build time (a generated `version.ts` in `prebuild`), or `createRequire(import.meta.url)('../package.json')` — the package already ships `package.json` in its Docker image.

Fix applied: took the `createRequire` option, with the depth made explicit. `readVersion()` resolves `../../package.json` (the compiled `dist/src/cli.js` and the installed `node_modules/shipcheck/dist/src/cli.js` both sit two levels below the package root) and falls back to `../package.json` for a source layout, accepting the result only when `name === 'shipcheck'` and `version` is a string; otherwise it prints `0.0.0-unknown` rather than inventing a release. `package.json` is in the npm tarball by definition, is copied into the Docker image (`COPY --from=build /app/package.json ./package.json`) and is present in the Action's checkout, so the file is always there. Verified: `node dist/src/cli.js --version` prints `0.1.2`, and a new test spawns the CLI and asserts it equals `package.json.version`; the release script bumps `package.json`, so `--version` follows without a second edit.
```

```
[Low] Dead configuration option, dead statistic, dead code (fixed after this review)
File: src/config.ts:104-106 + src/types.ts:261 (secretFiles); src/scan/index.ts:202 (linesScanned); src/scan/index.ts:65-69 (unused `log`); src/verdict.ts:31-56 (return value discarded at src/scan/index.ts:179, 196 and src/cli.ts:254); src/scan/sast.ts:906 / src/scan/iac.ts:298 (`SAST_RULES`/`CONFIG_RULES` exports); src/report/markdown.ts:298-316 (`findingsBySeverity`, `describeLocation`, `orderBySeverity`) — after the fix: `ScanConfig`/`ScanStats` in `src/types.ts`, `applyPolicy` in `src/verdict.ts`, `runScan` in `src/scan/index.ts`, and `noUnusedLocals` in `tsconfig.json`
Category: Maintainability
Status: FIXED after this review — see "Fix applied" below
Evidence:
  if (Array.isArray(raw.scan?.secretFiles)) { scan.secretFiles = raw.scan.secretFiles.filter(...); }   // never read anywhere
  linesScanned: 0,                                                                                   // always zero
  applyPolicy(findings, config, ...);                                                                 // sorted copy thrown away
Why it matters: `secretFiles` is in the JSON schema, in `types.ts`, in `starterConfig`, and in `scanConfigDefaults` — and no scanner uses it. A user who adds a path there to force-scan a file gets no effect and no error. `linesScanned` renders in no report. The `applyPolicy` return value is a sorted array that three call sites discard, so `result.findings` in `last-scan.json` is in scanner order while the docs imply severity order (the renderers re-sort, so it is latent rather than visible). `noUnusedLocals: false` is why the dead `log` closure survived.
Suggested fix: delete `secretFiles` and `linesScanned` (or implement them), drop the discarded return type from `applyPolicy` (make it `void`, or actually sort in place), remove unused exports, turn `noUnusedLocals` on, and let `ts-prune` run in CI.

Fix applied: took the delete option everywhere, because each one promised a behaviour that did not exist and implementing them would be new features. `secretFiles` is gone from `ScanConfig`, the config reader, both default sets and `shipcheck.schema.json` (a repository that still sets it loses nothing — it never had an effect). `linesScanned` is gone from `ScanStats` and the scan result (it was `0` unconditionally). The unused `log` closure in `runScan` is removed; it also contained a latent crash (`if (!options.only && !options.log) return;` then `options.log(message)`) that no test could reach because nothing called it. `SAST_RULES`, `CONFIG_RULES`, `findingsBySeverity`, `describeLocation` and `orderBySeverity` are removed — all were exported and referenced nowhere, including the tests. `applyPolicy` now returns `void` and sorts the finding array in place (stable sort on `severityRank`), which is what the three discarding call sites assumed, so `last-scan.json` carries severity order instead of scanner order. `noUnusedLocals` is `true`; it immediately surfaced four more dead items, all removed: an unused `severityRank` import in `src/report/markdown.ts`, an unused `GLOBALS` set in `src/scan/sast.ts`, an unused `started` timestamp in `src/scan/secrets.ts`, and an unused `process` import in `src/server/server.ts`. `ts-prune` was not added: it would be a new dev dependency (with its own tree to audit) to detect unused *exports*, and this review found them by grep; `noUnusedLocals` now catches the locals class mechanically. The severity ordering is pinned by the fixture test, which asserts both `result.findings` and the serialized `last-scan.json` are in non-decreasing severity rank.

```
[Low] `dist/` is committed (intentional) but its provenance rests on one CI step (fixed after this review)
File: .github/workflows/shipcheck.yml:36-37, action.yml:60-70 — after the fix: the `Check the committed build is current` step in `.github/workflows/release.yml`
Category: Supply-chain integrity
Status: FIXED after this review — see "Fix applied" below
Evidence: `run: git diff --exit-code -- dist`
Why it matters: not a defect — the check is the right control, and it worked (I ran `npm test`, which rebuilds `dist/`, and `git status` was clean afterwards, so the committed output does match the source). Worth noting because the Action path executes `dist/` without rebuilding (`action.yml`), so this diff check is the only thing preventing the published artifact from diverging from reviewable source. It runs only on `pull_request`, not on `push` to `main` or on tag.
Suggested fix: also run the diff check in `release.yml` before tagging (it currently only runs `npm test`, which would rebuild and then commit `dist`, masking the drift).

Fix applied: added `git diff --exit-code -- dist` to the release workflow, right after `npm test` and before the release script, with a comment explaining why order matters — `npm test` rebuilds `dist/`, so a stale committed build is otherwise staged and committed by the subsequent `git add ... dist`, which is exactly the drift the check exists to catch. The release now fails before tagging if the committed `dist/` did not match the source it was built from, and the tag/commit/push steps only run after it passes. This is a CI-only control, so it was verified by reviewing the workflow, not by running it locally.

---

## 4. Severity Legend

| Severity | Definition used here |
|---|---|
| **Critical** | Causes compromise, data loss/corruption, or silently defeats the product's core security guarantee under a realistic deployment. |
| **High** | Causes bugs or security failures under realistic conditions (remote crash, false verdict, CI code execution). |
| **Medium** | Correctness risk in edge cases, or meaningful maintainability/deployment debt with a plausible failure path. |
| **Low** | Style, dead code, minor debt, no near-term production risk. |

## 5. Findings Summary Table

| Phase | Critical | High | Medium | Low | Total |
|---|---:|---:|---:|---:|---:|
| 1 — Type System Integrity | 0 | 0 | 3 | 2 | 5 |
| 2 — Async & Control Flow | 0 | 1 | 2 | 1 | 4 |
| 3 — Boundary Validation | 0 | 0 | 3 | 1 | 4 |
| 4 — Framework & Runtime | 1 | 1 | 1 | 1 | 4 |
| 5 — Error Handling | 0 | 0 | 2 | 2 | 4 |
| 6 — Security (6.1/6.2/6.3) | 0 | 1 | 4 | 1 | 6 |
| 7 — Testing | 0 | 0 | 1 | 2 | 3 |
| 8 — Dependency & Build | 0 | 0 | 0 | 4 | 4 |
| **Total** | **1** | **3** | **16** | **14** | **34** |

Note on double counting: P4-1 appears in Phase 4 and is cross-referenced in Phase 6.1 (counted once, in Phase 4). P2-1 is “High” under Phase 2 and is the A05/A01 driver in 6.1 — counted once. The table counts each finding once, in the phase where the defect lives.

**Post-review state:** the table records findings as found. P1-1–P1-5 (three Medium, two Low), all four P2 findings (one High, two Medium, one Low), all four P3 findings (three Medium, one Low), all four P4 findings (one Critical, one High, one Medium, one Low), all four P5 findings (two Medium, two Low), P6-4 (the last High), P6-5, P6-6, P6-7, P6-9 and two of the three P7 findings (one Medium, one Low), P6-8, P8-1 and P8-2, and the last two findings, P8-3 and P8-4, are fixed in the commits that add this note, and P7-3 is closed as not applicable (see its note), so the current open posture is **0 Critical, 0 High, 0 Medium, 0 Low — 0 of 34 open**. P6-3 was referenced by this review (executive summary, A03 and the priority list) without its own numbered block, so it is not part of the 34-finding table; it is fixed here too and does not change those counts.

Severity distribution read: one Critical, three Highs, but the Highs are concentrated in the surfaces a security gate cannot afford to get wrong (process availability, verdict truth, proof execution). All three — availability (P2-1), the unauthenticated dashboard (P4-1/P4-2) and the `proven` label (P6-4) — are now closed, so no High remains open.

## 6. Top 5 Priority Fixes

| # | Fix | Effort | Why ranked here |
|---|---|---|---|
| 1 | **Authenticate and constrain the dashboard API** — P4-1/P4-2 **done**: loopback by default, `SHIPCHECK_TOKEN` mandatory for any non-loopback bind and checked on every route except `/api/health`, `realpath` containment on `POST /api/projects`, JSON content-type + Origin check on mutations. and P6-6 **done** (CSP, `X-Frame-Options`, `nosniff` and `Referrer-Policy` on every response) | **M** | Blast radius is the whole host filesystem plus the ability to rewrite a project's policy file. Likelihood is “always” in the documented Docker deployment. This is the only finding where an attacker can make the security gate lie *permanently and quietly*. |
| 2 | **Make the server crash-proof and the verdict fail-closed** — P2-1 **done** (URL parsing moved inside the `try`, `clientError` handler, caught handler promise) and P2-2 **done** (async proof children, serialised scans). P6-7 **done** (blocking is computed from all findings and `minSeverity` only hides non-blocking ones). Remaining: surface truncation and skipped-file counts as a scanner `error` (P3) | **S** | Both are small diffs with enormous downside. The one-request DoS was trivially reproducible and is now closed; a SHIP verdict that hides findings the operator asked to block destroys the product's only reason to exist. Likelihood: certain, not hypothetical. |
| 3 | **Stop executing repo-derived code with the CI environment** — **done**: the proof child inherits only `PATH`, `HOME`, temp dirs, locale and Windows shell basics through `proofEnvironment` (`src/prove.ts`); `--no-prove` remains for untrusted checkouts and the “safe to run” claim is gone (P6-3) | **M** | Requires a malicious repository, which is precisely the input a PR security gate accepts. `vm` is documented as not a security boundary and `env: {...process.env}` hands the child every secret the runner holds. Blast radius is CI credentials; likelihood is low but the class of attacker is exactly the one being scanned for. |
| 4 | **Stop calling format matches “proven”, and make ignore/config parsing strict** — all three **done**: P3-2/P3-3 (artifact validation, config problems now named on stderr), P6-4 (`proven` now requires an executed proof, and the label says so) | **S** | These three are the trust contract a reviewer reads. A `proven` label that means “a regex matched” trains reviewers to distrust the tool; a silently-reverted policy file means the gate is not configured the way the team thinks. Cheap to fix, high reputational cost to leave. |
| 5 | **Fix the publishable surface and the parsers with zero coverage** — P1-3 **done**: the phantom `main`/`types` are gone and the package is documented CLI-only. P7-1 **done** (pnpm, yarn, `globToRegExp`, `ignoreExpired` and config coercion are covered). P8-1/P8-2 **done** (CI checks the lockfile, the release script regenerates it, and `--version` reads `package.json`) | **M** | Blocks any library consumption and hides a whole class of “dependency audit silently skipped” outcomes for pnpm/yarn users. Lower blast radius than 1–4 but it is the difference between a tool that reports honestly on two of the five ecosystems it advertises and one that reports nothing at all. |

## 7. What's Done Well

- **Strict typing with no escape hatches in application code.** `strict: true` (`tsconfig.json:9`), zero `as any`, zero `@ts-ignore`/`@ts-expect-error`/`@ts-nocheck` in `src/`. The only `any` is inside the *generated* proof harness template (`src/prove.ts:167-176`), where it is appropriate for a `Proxy` stand-in. For a 5k-line codebase this is genuinely unusual.
- **The SAST engine is real AST work, not regex grepping.** `src/scan/sast.ts` uses the TypeScript compiler API, scopes taint per function region (`collectTaint`, `:717-757`), explicitly excludes local inputs to keep precision (`:29-33`), and distinguishes `confirmed` from `suspected`. The `isRegex`/`isDatabase` guard on `.exec()` (`:586-590`) shows the author actually thought about false positives.
- **Every SQL statement is parameterized.** All DB access goes through `prepare(...).run/get/all` with bound parameters (`src/store/db.ts`); there is no string concatenation into SQL anywhere in the repo. `SQL_CALLEE` detection in the scanner would find nothing in this codebase — correctly.
- **No command-injection surface.** All subprocess use is `execFileSync`/`spawn` with argument arrays and no `shell: true` (checked across `src/`), including the git history walk and the `node --test` proof runner.
- **XSS discipline in the dashboard.** `web/app.js` routes every interpolated value through `escapeHtml` before `innerHTML` — including error text, file paths, snippets, evidence detail and proof transcripts. I could not find an unescaped interpolation. Matches the `sast/xss-innerhtml` rule the tool ships.
- **Fail-closed on scanner failure is implemented, not aspirational.** `src/verdict.ts:118-135` converts a failed scanner into a blocking reason; a shallow clone is reported as `error` rather than a pass (`src/scan/secrets.ts:633-645`); the SCA unreachable-OSV path is asserted by a test (`tests/scan.test.ts:217-233`). This is the single best design decision in the codebase — the same principle now covers config parsing (P3-2/P3-3) and still needs to extend to truncation.
- **Secret redaction is enforced end-to-end and tested.** `redactSecret` is applied to snippets, evidence, history findings and report rendering, and `tests/scan.test.ts:64-65` asserts the literal never appears. Credentials are never validated against the provider — a deliberate and correct ethical/security choice documented in `CHANGELOG.md`.
- **Static-file serving containment is correct.** `src/server/server.ts:88` resolves and then checks `startsWith(root + sep)`, and the traversal attempt is covered by a test (`tests/scan.test.ts:270-271`). Compare with the missing containment on `/api/projects` — the correct pattern already exists in the file.
- **Proof sandbox hygiene, given the premise.** Harnesses are generated (not hand-written), live under `.shipcheck/proofs/`, use `vm` with a 250 ms timeout, spawn with a 20 s timeout, and `NODE_TEST_CONTEXT`/`NODE_OPTIONS` are stripped (`src/prove.ts:247-251`). The premise that `vm` is a security boundary was wrong (P6-3 — fixed after this review: the child now runs with a bounded environment), but the surrounding care is evident.
- **Container hardening is above average.** Non-root via `su-exec` with a chown-on-start entrypoint, `read_only: true`, `cap_drop: ALL`, `no-new-privileges`, a real `HEALTHCHECK` (`Dockerfile:39-42`, `docker-compose.yml:32-37`).
- **Supply chain is minimal and the build is verifiable.** One runtime dependency, a lockfile with SHA-256 integrity for every entry, committed `dist/` with a CI check that it matches source, and a local verification (`npm test` → `git status` clean) confirming that check currently holds.

---

### Verification log

| Check | Command | Result |
|---|---|---|
| Typecheck | `npx tsc -p tsconfig.json --noEmit` | exit 0 |
| Test suite | `npm test` | 13 tests, 13 pass, 0 fail (~3.3 s) as reviewed |
| Test suite (after Phase 1) | `npm test` | 15 tests, 15 pass, 0 fail (~4.3 s) — two regression tests added |
| Phase 1 typecheck | `tsc -p tsconfig.json --noEmit` with the brands and parsers | exit 0 |
| Lint gate | `npm run lint` | exit 0; a scratch `probe();` in `src/` fails it |
| Async proofs | `npm test` (three generated proofs per fixture scan) | 15/15 pass, proofs still reach `proven` |
| Scan responsiveness | two concurrent `POST /api/projects`, polling `/api/health` every 20 ms | both `201` (374 ms together); all 16 health polls `200`, worst 24 ms |
| HTTP body boundary | `null`, `42`, `[]`, `"x"`, `{}`, `{"path":42}` to `POST /api/projects` | all `400`, none `500` |
| Ignore body boundary | `days` of `0.5`, `"90"`, `0`, then `90`, then unignore | `400`, `400`, `400`, `200`, `200` |
| Config diagnostics | config with unknown and mistyped keys | six warnings on stderr naming file and key; a valid config emits 0 bytes |
| Environment parsing | `SHIPCHECK_PORT=4173abc`, `SHIPCHECK_OFFLINE=maybe`, `SHIPCHECK_OFFLINE=0` | exit 2, exit 2, exit 0 — each bad value named |
| Corrupt config (after fix) | `scan` with a trailing comma in `shipcheck.config.json` | exit 2, names the file and position — previously fell back to defaults |
| Missing flag value (after fix) | `serve --host`, `serve --port`, `scan -C` | exit 2, `--host needs a value` / `-C needs a value` |
| Bad port (after fix) | `serve --port=abc`, `serve --port=99999` | exit 2, `--port must be an integer between 0 and 65535` |
| Corrupt scan artifact (after fix) | `prove` / `report` on truncated JSON, `schemaVersion: 2`, and a finding with no `id` | exit 2 with the file named — no `TypeError` |
| Corrupt baseline (after fix) | baseline `{"fingerprints":"not-an-array"}` | exit 2, names `.shipcheck/baseline.json` |
| DB schema mismatch | `Update scans SET status='MAYBE'` via `node:sqlite`, then `listProjects` | throws `database schema mismatch: scans.status is "MAYBE" …` |
| Packaging after fix | `npm pack --dry-run` | 21 files, no missing entry point to resolve |
| Build reproducibility | `git status --porcelain` after `npm test` | clean — committed `dist/` matches source |
| Missing entry points | `ls src/index.ts dist/src/index.js dist/src/index.d.ts` | all three absent — `package.json` no longer claims them |
| Lint config | `ls .eslintrc* eslint.config.* .prettierrc*` | none |
| Fixture `.env` tracking | `git ls-files`, `git check-ignore -v` | untracked, matched by `.gitignore:8` |
| Malformed `Host` crash (as found) | raw socket `GET / HTTP/1.1` + `Host: a b` | no response; process exit 1, `TypeError: Invalid URL` |
| Malformed `Host` (after fix) | same probe, plus a malformed header line | `400 Bad Request` for both; `/api/health` and `/api/projects` return `200`; process alive, exit 0 |
| Crash-fix build | `tsc -p tsconfig.json --noEmit`, `npm run build`, `npm test` | typecheck exit 0; build exit 0; 13/13 tests pass |
| CSRF-simple POST | `POST /api/projects`, `content-type: text/plain` | 201, directory registered and scanned |
| Dashboard auth (after fix) | token server: no token / wrong token / Bearer / `/api/health` | 401, 401, 200, 200 |
| Dashboard bootstrap (after fix) | `GET /?token=…`, then a request carrying the returned cookie | 302 with `Set-Cookie: shipcheck_token=…; HttpOnly; SameSite=Strict`; cookie returns 200 |
| Remote bind refusal (after fix) | `serve --host 0.0.0.0`, then the same with `--allow-remote` and no token | exit 2 naming `--allow-remote`, exit 2 naming `SHIPCHECK_TOKEN` |
| CSRF after fix | `text/plain` POST, then JSON POST with `Origin: http://evil.example` | 415, 403 |
| Register-root containment (after fix) | JSON POST for `/tmp` outside the served root, then the root itself | 403, 201 |
| Query count | `listProjects` over 3 projects with `prepare` instrumented | 1 statement (was `1 + 2N` = 7) |
| Signal shutdown (after fix) | `SIGTERM` to a serving process | exit 0, shutdown logged, data dir holds `shipcheck.db` with no `-wal`/`-shm` |
| Test suite (after Phase 4) | `npm test` | 16 tests, 16 pass (~5.8 s) — auth/CSRF/containment regression test added |
| Unexpected 500 (after fix) | `GET /api/scans/:id` with the stored report replaced by invalid JSON | `500 {"error":"internal error","requestId":"…"}`; the parse error appears only in the server log |
| Persistence failure (after fix) | `SHIPCHECK_DATA_DIR` pointing at a file, then the same run with `--quiet` | verdict still printed, exit 1, one `dashboard persistence skipped: EEXIST …` line; `--quiet` writes 0 bytes to stderr |
| Unwritable `.gitignore` (after fix) | `init` where `.gitignore` is a directory | exit 0, names `EISDIR` and the path |
| Unreadable `Cargo.toml` (after fix) | `policy` where `Cargo.toml` is a directory | exit 0, `Cargo.toml could not be read (EISDIR) … — using the directory name` |
| Invalid JSON body (after fix) | `POST /api/projects` with `{"path":` | 400 (previously 500) |
| Test suite (after Phase 5) | `npm test` | 16 tests, 16 pass (~6.0 s) |
| Status semantics (after fix) | tracked Stripe key in a temp git repo, OSV mock, `scan . --json` | tracked key `confirmed` with `git` exposure evidence; advisory match `confirmed`; `counts.proven` 0 when nothing executed |
| Test suite (after Phase 6 P6-4) | `npm test` | 17 tests, 17 pass (~6.0 s) — tracked-secret regression added |
| Parser coverage (after fix, Phase 7) | `npm test` — pnpm and yarn lockfiles through `scanSca` | pnpm: 3 npm queries (peer suffix stripped, `file:` skipped); yarn: 2 (multi-selector key collapsed, `file:` rejected) |
| Glob boundary (after fix, Phase 7) | 16 `globToRegExp` cases in `npm test` | all pass; `*` does not cross `/`, `**/` matches zero or more segments |
| Ignore expiry boundary (after fix, Phase 7) | `ignoreExpired` at 23:59:59.999Z and 00:00:00.000Z | still ignored, then expired; an explicit timestamp normalises to end of day |
| Config coercion (after fix, Phase 7) | `loadConfig` with mistyped `scan`/`policy` keys, stderr captured | each problem named, defaults kept, valid values applied |
| Mock contract (after fix, Phase 7) | `tsc -p tsconfig.json --noEmit`, polyglot test | mock returns `OsvBatchEntry`, advisories carry Maven/Go/RubyGems and are asserted to match the queried ecosystem |
| Test suite (after Phase 7) | `npm test` | 22 tests, 22 pass (~6.1 s) — five added |
| Repo-chosen OSV endpoint (after fix) | scan a trap-declared `osvApiUrl`, then the same repo with `SHIPCHECK_OSV_URL` | 0 requests to the trap + one named warning, then 1 request and SHIP |
| Bad OSV override (after fix) | `SHIPCHECK_OSV_URL=ftp://mirror.internal scan .` | exit 2, `must be an http(s) URL, got "ftp://mirror.internal"` |
| Test suite (after Phase 6 P6-5) | `npm test` | 24 tests, 24 pass (~6.1 s) — repo-endpoint and env-URL tests added |
| Security headers (after fix) | `curl -D -` to `/` (static), `/api/projects` (401) and `/?token=…` (302) | all three carry `x-frame-options: DENY`, the CSP with `frame-ancestors 'none'` and `style-src 'self' 'unsafe-inline'`, `nosniff` and `no-referrer` |
| Test suite (after Phase 6 P6-6) | `npm test` | 24 tests, 24 pass (~5.9 s) — header assertions added to the dashboard test |
| `minSeverity` false SHIP (after fix) | medium-only repo, `blockOn: ["medium"]`, `minSeverity: "high"` | NOT YET, exit 1, `blocking 1`, `counts.medium 1`, reason `medium iac/docker-root-user` (previously SHIP) |
| Test suite (after Phase 6 P6-7) | `npm test` | 25 tests, 25 pass (~5.8 s) — verdict/count regression added |
| Artifact permissions (after fix) | fixture scan, then `stat -c %a` | `last-scan.json`, `findings.md`, the three proofs and `shipcheck.db` are `600`; `SECURITY.md` keeps the default mode |
| Critical redaction (after fix) | Stripe key and database URL in the fixture scan | `sk••••…` (2 chars, no tail) vs `S3cr••••••••rd` (4 + 2) |
| Test suite (after Phase 6 P6-9) | `npm test` | 26 tests, 26 pass (~6.7 s) — permission and redaction assertions added |
| Proof child environment (after fix) | unit test plus the fixture's three proofs | child env is `PATH`/`HOME`/`TMPDIR`/`LANG` only; `SHIPCHECK_TOKEN`, `GITHUB_TOKEN`, `AWS_SECRET_ACCESS_KEY`, `NODE_OPTIONS` and `NODE_TEST_CONTEXT` are absent; proofs still reach `proven` |
| Test suite (after P6-3) | `npm test` | 27 tests, 27 pass (~7.1 s) — environment allowlist test added |
| Own dependency audit (after fix) | `npm audit --omit=dev --audit-level=moderate` | `found 0 vulnerabilities`, exit 0; the same command runs in the PR gate and before a release |
| Lockfile guard (after fix) | `node scripts/check-lockfile.mjs`, then the lockfile version edited to `0.1.1` | exit 0; then exit 1 with `version is "0.1.1", package.json says "0.1.2"` |
| CLI version (after fix) | `node dist/src/cli.js --version` | `0.1.2`, equal to `package.json.version` |
| Test suite (after P6-8/P8-1/P8-2) | `npm test` | 28 tests, 28 pass (~7.2 s) — CLI-version test added |
| Severity order in artifacts (after P8-3) | the fixture scan inside `npm test` | `result.findings` and `last-scan.json` are in non-decreasing severity rank; the test asserts both orders |
| Unused-locals gate (after P8-3) | `npx tsc -p tsconfig.json --noEmit` | exit 0 with `noUnusedLocals: true`, after removing the four items it surfaced |
| Test suite (after P8-3/P8-4) | `npm test` | 28 tests, 28 pass (~7.2 s) |
| Self-scan (after P8-3/P8-4) | `node dist/src/cli.js scan . --json`; `report . --check` | SHIP, 0 blocking, 5 findings, score 90, `stats` has no `linesScanned`; report matches |
| Self-scan after the status fix | `scan . --json`, `report . --check` | SHIP, 0 blocking, score 90, 5 findings, 0 proven; committed `SECURITY.md` still matches after metadata masking |
| Boolean flags | `serve --help --rescan`, `serve --host 0.0.0.0 --allow-remote` | both parse; neither is treated as a value flag |
| Artifact lock (after fix) | foreign `pid 1` lock on `.shipcheck/scan.lock`, then nested calls in one process | scan refuses with `another shipcheck process is scanning …`; nested calls re-enter; the lock is removed afterwards |
| Status command (after fix) | plaintext scan, keyed scan with and without `SHIPCHECK_KEY`, foreign lock file | states, verdict/finding counts and lock holders reported; the key-less run names the encrypted file instead of failing opaquely |
| Test suite (after status/locks) | `npm test` | 36 tests, 36 pass — status, lock-refusal and lock-reentrancy tests added |
| Self-scan (after status/locks) | `node dist/src/cli.js scan . --json`; `report . --check` | SHIP, 0 blocking, 5 findings; report matches after masking |

Not checked / out of scope: WAF and reverse-proxy behaviour, KMS policy, host and network hardening, OSV service availability, and the accuracy of the 14 secret regexes against live provider formats (deliberately not tested against providers).

---

## 7. Post-review status

**Unfixed findings: none.** All 34 table findings are fixed or closed (the last two, P8-3 and P8-4, in `1aaf467`), and P6-3 — referenced by the review without a numbered block — is fixed as well. Running the checks again at this revision:

| Gate | Result |
|---|---|
| `npx tsc -p tsconfig.json --noEmit` | exit 0, `noUnusedLocals: true` |
| `npm run lint` | exit 0 |
| `npm test` | 36 tests, 36 pass |
| `node dist/src/cli.js scan . --json` | SHIP, 0 blocking, 5 findings, score 90 |
| `node dist/src/cli.js report . --check` | matches after run-metadata masking |

Since the findings were closed, five changes were made on request. They are not review findings; they are listed so this review is not read as having audited them:

| Change | What it does | Commits |
|---|---|---|
| `SHIPCHECK_KEY` encryption | AES-256-GCM envelopes for `last-scan.json`, `findings.md`, proof harnesses and `shipcheck.db`; `SECURITY.md` stays plaintext | `5f5506e` |
| `shipcheck rekey` | Re-encrypts artifacts and DB from `SHIPCHECK_KEY` to `SHIPCHECK_NEW_KEY`, read/verify before any write | `2ef6056` |
| `shipcheck export` | Last scan as plaintext JSON (stdout or `--out`, always `0600`) for reviewers without the key | `2ef6056` |
| `shipcheck status` | Read-only encryption mode, data-directory and scan lock holders, artifact state; `--json` | `status` commit |
| Dashboard footer + locks | `encrypted/plaintext at rest`, a `rotate key` hint, a pid lock on encrypted data directories and a `.shipcheck/scan.lock` around scans, proofs and report rewrites | `1b64621`, `status` commit |

Residual limitations that are deliberate rather than unfixed findings:

1. Encryption is opt-in. Without `SHIPCHECK_KEY` the artifacts and database are plaintext at `0600`, which is the documented single-operator default.
2. `SECURITY.md` and `.shipcheck/baseline.json` are never encrypted: one is the reviewed artifact, the other is fingerprints and ids only.
3. There is no key recovery and no rotation history — a lost key loses the artifacts.
4. Plaintext mode takes no data-directory lock, so a plaintext dashboard running through a `rekey` can lose records written after it (encrypted mode refuses with the holder's pid instead).
5. Locks are advisory and host-local: nothing coordinates a shared data directory over NFS or across containers on different hosts.
6. The repository artifact lock covers `last-scan.json`, `findings.md`, `SECURITY.md` and proof harnesses. It does not cover `shipcheck.config.json`, which the dashboard's *accept risk* action writes while a concurrent scan may be reading it.
7. Encrypted proof harnesses are not directly runnable with `node --test`; the recorded command is `shipcheck prove <id>`, which decrypts to a temporary copy.
