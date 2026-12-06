# Changelog

Notable changes to shipcheck. The CLI, the dashboard and the GitHub Action ship
from the same tag.

The format is [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the
project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html). Action
users can pin a tag: `uses: codetibo/shipcheck@v0.1.0`.

## [Unreleased]

### Changed

- Proof harnesses run in a child with a bounded environment (`PATH`, `HOME`,
  temp dirs, locale) instead of a copy of the runner's. Repository code under
  scan can no longer read `GITHUB_TOKEN`, cloud keys or any other secret the
  runner holds; `--no-prove` still skips execution, and the docs no longer call
  a generated harness safe to run.
- Scan artifacts under `.shipcheck/` and the generated proof harnesses are
  written owner-only (`0600`), and the dashboard database is tightened the same
  way. A `critical` secret now keeps two characters of context when redacted
  instead of four. Nothing is encrypted — the directory is documented as
  sensitive.
- The OSV endpoint is operator configuration. `scan.osvApiUrl` in a repository
  config is named on stderr and ignored, because that file travels with the code
  being scanned and could aim the audit at a metadata service or an internal
  host. Use `SHIPCHECK_OSV_URL` (validated as an http(s) URL) for a mirror.
- `proven` now means what it says: a generated proof harness executed and
  reproduced the issue. A secret whose format matched (even in a git-tracked
  file or a commit record) and a dependency whose resolved version falls in an
  advisory's affected range are `confirmed`, with the tracking/commit and the
  advisory as evidence. Blocking is unchanged — both statuses block — but the
  label and the score weight no longer claim an execution that did not happen.

## [0.1.2] — 2026-12-04

### Fixed

- The action is named `shipcheck security gate`. The Marketplace refuses an
  action whose name matches a GitHub user or organisation, and an unrelated
  account owns the `shipcheck` login.

## [0.1.1] — 2026-12-04

### Added

- **Release workflow** — the `release` workflow runs the tests, moves these notes
  into a dated section, bumps `package.json`, tags `vX.Y.Z` and publishes the
  GitHub release. `dry_run: true` exercises the whole path and stops before any
  git write. Marketplace publication stays a manual checkbox.

### Changed

- The built `dist/` is committed, so the published action scans without
  compiling anything; it still installs its single runtime dependency.

## [0.1.0] — 2026-12-04

First public release.

### Added

- **One command, one verdict** — `shipcheck [scan]` prints SHIP or NOT YET with
  the blocking reasons, file locations and fixes. Exit `0` / `1` / `2`.
- **Secrets** — 14 provider formats plus a high-entropy assignment heuristic.
  Findings are format-validated and `proven` when the file is tracked by git or
  found in a commit.
- **Git history scanning** — `git log --all -p` finds credentials that were
  committed and later removed, with the commit, author and date, bounded to 2000
  commits / 64 MB / 25 s. A shallow clone is reported as an incomplete check
  rather than a pass.
- **SAST** — 14 taint-tracked rules for TypeScript/JavaScript (SQL and command
  injection, `eval`, XSS sinks, path traversal, open redirect, SSRF, ReDoS, weak
  hashes, insecure randomness, `jwt` `none`, disabled TLS verification, wildcard
  CORS with credentials, `spawn({shell:true})`).
- **SCA** — npm lockfiles, Python (`requirements*.txt`, `poetry.lock`, `uv.lock`,
  `Pipfile.lock`), Maven `pom.xml`, Go `go.mod` and RubyGems `Gemfile.lock`,
  resolved against OSV with the nearest fixed version and an upgrade command.
- **IaC** — Dockerfile, compose, CI and `.env` checks.
- **Proofs** — findings that can be demonstrated get a `node:test` harness under
  `.shipcheck/proofs/`; a finding is only `proven` when that test passes.
- **Policy** — `blockOn` severities, written-reason ignores with expiry, and a
  fingerprint baseline so an existing repo can adopt the gate without blocking
  on day one.
- **Artifacts** — `SECURITY.md`, `.shipcheck/findings.md`,
  `.shipcheck/last-scan.json` and the proof harnesses.
- **Dashboard** — `shipcheck serve` serves a dependency-free UI over SQLite with
  projects, findings, severity, policy and a git-history filter.
- **GitHub Action** — scans the checkout, posts one sticky PR comment, writes a
  job summary, exposes `verdict` and `blocking` outputs, and fails the job on
  NOT YET. `check-report` also fails when the committed `SECURITY.md` no longer
  matches a fresh scan.
- **Docker** — `Dockerfile` and `docker-compose.yml` for self-hosting the
  dashboard, with git available for history scanning.
- **Contracts** — `docs/agent.md` for the JSON output, and
  `shipcheck.schema.json` for the config file.

### Security

- Credentials are redacted in every output, including history findings, and are
  never validated against the provider.
- Scanner failures block unless `--offline` is passed, so a broken audit cannot
  look green.

[Unreleased]: https://github.com/codetibo/shipcheck/compare/v0.1.2...HEAD
[0.1.2]: https://github.com/codetibo/shipcheck/releases/tag/v0.1.2
[0.1.1]: https://github.com/codetibo/shipcheck/releases/tag/v0.1.1
[0.1.0]: https://github.com/codetibo/shipcheck/releases/tag/v0.1.0
