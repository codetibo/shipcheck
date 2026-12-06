import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { emptyConfig, ignoreExpired, loadConfig } from '../src/config.js';
import { decrypt, encrypt, isEncrypted } from '../src/crypto.js';
import { securityReportDrift } from '../src/report/markdown.js';
import { readScanArtifact, saveBaseline, runScan } from '../src/scan/index.js';
import { proofEnvironment } from '../src/prove.js';
import { scanSca } from '../src/scan/sca.js';
import type { Ecosystem, OsvVuln } from '../src/scan/sca.js';
import { startServer } from '../src/server/server.js';
import { getScan, listProjects, openStore, recordScan } from '../src/store/db.js';
import { withArtifactLock } from '../src/store/lock.js';
import { collectStatus } from '../src/status.js';
import { rekeyStore } from '../src/rekey.js';
import { asScanId } from '../src/types.js';
import type { ScanContext, ScanResult } from '../src/types.js';
import { envOsvUrl, globToRegExp, scanConfigDefaults, severityRank } from '../src/util.js';

const FIXTURE = path.resolve('tests/fixtures/vulnerable-app');

async function copyFixture(): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'shipcheck-test-'));
  const root = path.join(dir, 'app');
  await fs.cp(FIXTURE, root, { recursive: true });
  return root;
}

/** Run with SHIPCHECK_KEY set (or removed when `key` is null), then restore it. */
async function withKey<T>(key: string | null, run: () => Promise<T> | T): Promise<T> {
  const previous = process.env.SHIPCHECK_KEY;
  if (key === null) delete process.env.SHIPCHECK_KEY;
  else process.env.SHIPCHECK_KEY = key;
  try {
    return await run();
  } finally {
    if (previous === undefined) delete process.env.SHIPCHECK_KEY;
    else process.env.SHIPCHECK_KEY = previous;
  }
}

async function scan(root: string, overrides: Partial<Parameters<typeof runScan>[0]> = {}): Promise<ScanResult> {
  return runScan({
    root,
    offline: true,
    updateBaseline: false,
    ignoreBaseline: false,
    log: () => {},
    ...overrides,
  });
}

test('scan finds the fixture vulnerabilities, proves the SAST sinks and writes artifacts', async () => {
  const root = await copyFixture();
  const result = await scan(root);

  assert.equal(result.verdict.status, 'NOT YET');
  assert.ok(result.verdict.blockingCount >= 5, 'expected several blocking findings');
  assert.ok(result.stats.filesScanned > 0);

  const sql = result.findings.find((finding) => finding.ruleId === 'sast/sql-injection');
  assert.ok(sql, 'SQL injection should be reported');
  assert.equal(sql.status, 'proven', `SQL injection should be proven, got ${sql.status}`);
  assert.ok(sql.proof?.ok, 'proof should pass');
  assert.match(sql.proof?.output ?? '', /pass 1|pass 2/);
  assert.match(sql.proof?.path ?? '', /^\.shipcheck\/proofs\/.+\.test\.mjs$/);
  assert.ok(sql.evidence.some((evidence) => evidence.kind === 'dynamic-proof'));

  const command = result.findings.find((finding) => finding.ruleId === 'sast/command-injection');
  assert.ok(command, 'command injection should be reported');
  assert.equal(command.status, 'proven');

  const xss = result.findings.find((finding) => finding.ruleId === 'sast/xss-innerhtml');
  assert.ok(xss, 'XSS sink should be reported');
  assert.equal(xss.status, 'proven');

  const secret = result.findings.find((finding) => finding.ruleId === 'secrets/generic-credential');
  assert.ok(secret, 'hardcoded credential should be detected');
  assert.equal(secret.category, 'secrets');
  assert.ok(secret.snippet, 'secret finding needs a redacted snippet');
  assert.ok(!secret.snippet!.includes('Zx8Qp2Vr7Lm4Xw9Tn6Bs3Hd5'), 'secret must never be printed in full');
  assert.equal(
    secret.status,
    'suspected',
    'the entropy-only rule is a heuristic and must stay unverified',
  );

  assert.ok(
    result.findings.some((finding) => finding.ruleId === 'iac/docker-latest-tag'),
    'unpinned Docker base image should be reported',
  );
  assert.ok(
    result.findings.some((finding) => finding.ruleId === 'iac/workflow-pull-request-target'),
    'pull_request_target workflow should be reported',
  );

  const security = await fs.readFile(path.join(root, 'SECURITY.md'), 'utf8');
  assert.match(security, /NOT YET/);
  assert.match(security, /What is blocking/);

  const findingsMd = await fs.readFile(path.join(root, '.shipcheck', 'findings.md'), 'utf8');
  assert.match(findingsMd, /Proof:/);
  assert.match(findingsMd, /SQL payload reaches the query string/);

  const json = JSON.parse(await fs.readFile(path.join(root, '.shipcheck', 'last-scan.json'), 'utf8')) as ScanResult;
  assert.equal(json.schemaVersion, 1);
  assert.equal(json.verdict.status, 'NOT YET');

  // Policy is applied in place, so the serialized findings are in severity order
  // rather than scanner order (the renderers used to re-sort on their own).
  const ranks = result.findings.map((finding) => severityRank[finding.severity]);
  assert.deepEqual([...ranks].sort((a, b) => a - b), ranks, 'findings should be in severity order');
  assert.deepEqual(
    json.findings.map((finding) => finding.ruleId),
    result.findings.map((finding) => finding.ruleId),
    'last-scan.json should keep the severity order',
  );

  const proofs = await fs.readdir(path.join(root, '.shipcheck', 'proofs'));
  assert.ok(proofs.length >= 3, 'expected proof harnesses on disk');
});

test('ignores with a reason remove findings from the verdict, and expiry restores them', async () => {
  const root = await copyFixture();
  await fs.writeFile(
    path.join(root, 'shipcheck.config.json'),
    JSON.stringify({
      version: 1,
      policy: {
        blockOn: ['critical', 'high'],
        ignore: [{ rules: ['sast/*'], reason: 'fixture: reviewing in a PR', expires: '2999-01-01' }],
      },
    }),
  );

  const result = await scan(root);
  const sql = result.findings.find((finding) => finding.ruleId === 'sast/sql-injection');
  assert.ok(sql?.ignored, 'SQL injection should be ignored by policy');
  assert.equal(sql?.ignored?.reason, 'fixture: reviewing in a PR');
  assert.equal(sql?.blocking, false);
  assert.ok(result.verdict.policy.ignoreCount >= 3);
  assert.ok(!result.verdict.reasons.some((reason) => reason.category === 'sast'));

  await fs.writeFile(
    path.join(root, 'shipcheck.config.json'),
    JSON.stringify({
      version: 1,
      policy: {
        blockOn: ['critical', 'high'],
        ignore: [{ rules: ['sast/*'], reason: 'stale exception', expires: '2000-01-01' }],
      },
    }),
  );
  const stale = await scan(root);
  const sqlAgain = stale.findings.find((finding) => finding.ruleId === 'sast/sql-injection');
  assert.equal(sqlAgain?.ignored, null, 'expired ignores must not apply');
  assert.equal(sqlAgain?.blocking, true);
  assert.ok(stale.verdict.policy.expiredIgnores >= 1);
});

test('a malformed config file fails the scan instead of silently resetting policy', async () => {
  const root = await copyFixture();
  await fs.writeFile(
    path.join(root, 'shipcheck.config.json'),
    '{"version":1,"policy":{"blockOn":["critical"],}}\n',
  );
  await assert.rejects(
    scan(root),
    /shipcheck\.config\.json: is not valid JSON/,
    'a syntax error must name the file, not fall back to defaults',
  );

  // A value of the wrong type is still ignored key by key, not fatal.
  await fs.writeFile(
    path.join(root, 'shipcheck.config.json'),
    JSON.stringify({ version: 1, policy: { ignore: 'nope' } }),
  );
  const result = await scan(root, { writeReport: false });
  assert.equal(result.verdict.policy.ignoreCount, 0);
  assert.deepEqual(result.verdict.policy.blockOn, ['critical', 'high']);
});

test('a value flag with no value is a usage error, not the string "true"', async () => {
  const cli = path.resolve('dist/src/cli.js');
  const run = (args: string[]) =>
    new Promise<{ status: number; stderr: string }>((resolve) => {
      const child = spawn(process.execPath, [cli, ...args]);
      let stderr = '';
      child.stderr.on('data', (chunk) => {
        stderr += chunk;
      });
      child.on('close', (code) => resolve({ status: code ?? -1, stderr }));
    });

  const missing = await run(['serve', 'tests/fixtures/vulnerable-app', '--port']);
  assert.equal(missing.status, 2);
  assert.match(missing.stderr, /--port needs a value/);

  const notANumber = await run(['serve', 'tests/fixtures/vulnerable-app', '--port=abc']);
  assert.equal(notANumber.status, 2);
  assert.match(notANumber.stderr, /--port must be an integer/);
});

test('a baseline lets an existing repo adopt the policy without blocking on day one', async () => {
  const root = await copyFixture();
  const first = await scan(root);
  assert.equal(first.verdict.status, 'NOT YET');
  await saveBaseline(root, first.findings);

  const second = await scan(root);
  assert.equal(second.verdict.status, 'SHIP', second.verdict.reasons.map((r) => r.ruleId).join(', '));
  assert.ok(second.verdict.policy.baselineCount > 0);
  assert.equal(second.verdict.blockingCount, 0);

  // A new problem after the baseline still blocks.
  await fs.writeFile(
    path.join(root, 'src/new.ts'),
    `export function leak(req: { query: Record<string, string> }) {\n  const cmd = req.query.cmd;\n  exec(\`ls \${cmd}\`);\n}\n`,
  );
  const third = await scan(root);
  assert.equal(third.verdict.status, 'NOT YET');
});

test('SCA resolves lockfile versions and maps OSV advisories to a confirmed finding', async () => {
  const root = await copyFixture();
  const server = http.createServer((req, res) => {
    let body = '';
    req.on('data', (chunk) => {
      body += chunk;
    });
    req.on('end', () => {
      const parsed = JSON.parse(body) as { queries: Array<{ package: { name: string }; version: string }> };
      const results = parsed.queries.map((query) =>
        query.package.name === 'lodash' && query.version === '4.17.20'
          ? {
              vulns: [
                {
                  id: 'GHSA-test-0001',
                  summary: 'Prototype pollution in lodash',
                  details: 'Untrusted input can reach Object.prototype with a crafted key.',
                  database_specific: { severity: 'HIGH' },
                  affected: [
                    {
                      package: { name: 'lodash', ecosystem: 'npm' },
                      ranges: [{ type: 'SEMVER', events: [{ fixed: '4.17.21' }] }],
                    },
                  ],
                  references: [{ type: 'ADVISORY', url: 'https://example.invalid/advisory' }],
                },
              ],
            }
          : {},
      );
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ results }));
    });
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const address = server.address();
  const port = typeof address === 'object' && address ? address.port : 0;

  const config = emptyConfig('fixture');
  config.scan = { ...scanConfigDefaults(), osvApiUrl: `http://127.0.0.1:${port}` };
  const ctx: ScanContext = {
    root,
    config,
    log: () => {},
    files: async () => [],
  };

  try {
    const result = await scanSca(ctx);
    assert.equal(result.status, 'ok');
    assert.equal(result.findings.length, 1);
    const finding = result.findings[0]!;
    assert.equal(finding.ruleId, 'sca/GHSA-test-0001');
    assert.equal(
      finding.status,
      'confirmed',
      'an advisory range match is a lookup, not an execution',
    );
    assert.equal(finding.severity, 'high');
    assert.equal(finding.dependency?.name, 'lodash');
    assert.equal(finding.dependency?.version, '4.17.20');
    assert.equal(finding.dependency?.fixedIn, '4.17.21');
    assert.equal(finding.dependency?.direct, true);
    assert.ok(finding.evidence.some((evidence) => evidence.kind === 'advisory'));
    assert.match(finding.fix, /4\.17\.21/);
  } finally {
    server.close();
  }
});

test('a dependency audit that cannot run makes the verdict incomplete instead of silently passing', async () => {
  const root = await copyFixture();
  const result = await runScan({
    root,
    offline: false,
    osvUrl: 'http://127.0.0.1:9',
    updateBaseline: false,
    ignoreBaseline: false,
    log: () => {},
  });
  const sca = result.scanners.find((scanner) => scanner.name === 'sca');
  assert.equal(sca?.status, 'error');
  assert.ok(result.verdict.reasons.some((reason) => reason.ruleId === 'scan/sca'));
  assert.equal(result.verdict.status, 'NOT YET');
});

test('a repository cannot aim the dependency audit at its own endpoint', async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'shipcheck-osv-'));
  await fs.writeFile(path.join(root, 'package.json'), JSON.stringify({ name: 'osv-fixture' }));
  await fs.writeFile(
    path.join(root, 'shipcheck.config.json'),
    JSON.stringify({ version: 1, scan: { osvApiUrl: 'http://169.254.169.254/latest' } }),
  );

  const stderr = captureStderr();
  const config = await (async () => {
    try {
      return await loadConfig(root);
    } finally {
      stderr.restore();
    }
  })();

  assert.equal(config.scan.osvApiUrl, 'https://api.osv.dev', 'the repository value is not used');
  assert.match(
    stderr.output.join(''),
    /"scan\.osvApiUrl" points at "http:\/\/169\.254\.169\.254\/latest" inside this repository — ignored; set SHIPCHECK_OSV_URL/,
    'the ignored endpoint must be named, not silently dropped',
  );

  const trusted = await loadConfig(root, { osvUrl: 'http://127.0.0.1:9999/' });
  assert.equal(trusted.scan.osvApiUrl, 'http://127.0.0.1:9999/', 'the operator override is used');
});

test('SHIPCHECK_OSV_URL is validated as an http(s) URL', () => {
  assert.equal(envOsvUrl({ SHIPCHECK_OSV_URL: 'https://mirror.internal/osv/' }), 'https://mirror.internal/osv');
  assert.equal(envOsvUrl({}), undefined);
  assert.equal(envOsvUrl({ SHIPCHECK_OSV_URL: '   ' }), undefined);
  for (const value of ['file:///etc/passwd', 'not a url', 'ftp://mirror.internal']) {
    assert.throws(
      () => envOsvUrl({ SHIPCHECK_OSV_URL: value }),
      /SHIPCHECK_OSV_URL must be an http\(s\) URL/,
      `${value} must be rejected`,
    );
  }
});

test('dashboard API serves projects, findings and the static app', async () => {
  const root = await copyFixture();
  const result = await scan(root, { writeReport: false });

  const dataDir = await fs.mkdtemp(path.join(os.tmpdir(), 'shipcheck-db-'));
  const store = openStore(dataDir);
  recordScan(store, result);

  const running = await startServer({ store, host: '127.0.0.1', port: 0 });
  try {
    const projects = (await (await fetch(`${running.url}/api/projects`)).json()) as {
      projects: Array<{ id: string; name: string; verdict: string }>;
    };
    assert.equal(projects.projects.length, 1);
    assert.equal(projects.projects[0]!.name, 'vulnerable-app');
    assert.equal(projects.projects[0]!.verdict, 'NOT YET');

    const detail = (await (await fetch(`${running.url}/api/projects/${projects.projects[0]!.id}`)).json()) as {
      latest: ScanResult;
      history: unknown[];
    };
    assert.equal(detail.latest.findings.length, result.findings.length);
    assert.ok(detail.history.length >= 1);

    const summary = (await (await fetch(`${running.url}/api/summary`)).json()) as { blocking: number };
    assert.ok(summary.blocking > 0);

    const page = await fetch(`${running.url}/`);
    const html = await page.text();
    assert.match(html, /shipcheck/);
    assert.match(html, /app\.js/);

    // A frameable dashboard could have its "accept this risk" button clicked
    // by another page, so these headers are part of the security contract.
    assert.equal(page.headers.get('x-frame-options'), 'DENY');
    const csp = page.headers.get('content-security-policy') ?? '';
    assert.match(csp, /default-src 'self'/);
    assert.match(csp, /frame-ancestors 'none'/);
    assert.match(csp, /script-src 'self'/);
    assert.match(csp, /style-src 'self' 'unsafe-inline'/, 'inline style attributes in app.js must keep working');
    assert.equal(page.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(page.headers.get('referrer-policy'), 'no-referrer');
    assert.equal(
      (await fetch(`${running.url}/api/projects`)).headers.get('x-frame-options'),
      'DENY',
      'JSON responses carry the same headers',
    );

    const health = await fetch(`${running.url}/api/health`);
    assert.equal(health.status, 200);

    const traversal = await fetch(`${running.url}/%2e%2e%2fpackage.json`);
    assert.notEqual(traversal.status, 200);
  } finally {
    await running.close();
    store.db.close();
  }
});

test('dashboard mutations need the token, JSON and a registered root', async () => {
  const root = await copyFixture();
  const result = await scan(root, { writeReport: false });

  const dataDir = await fs.mkdtemp(path.join(os.tmpdir(), 'shipcheck-db-'));
  const store = openStore(dataDir);
  recordScan(store, result);

  // Assembled at runtime so this file never contains a literal a scanner flags.
  const token = ['p4', 'shared', 'secret', '0123456789'].join('-');
  const running = await startServer({ store, host: '127.0.0.1', port: 0, token, registerRoots: [root] });
  const url = running.url;
  const auth = { authorization: `Bearer ${token}` };
  try {
    // The health probe stays open so the container HEALTHCHECK keeps working.
    assert.equal((await fetch(`${url}/api/health`)).status, 200);
    assert.equal((await fetch(`${url}/api/projects`)).status, 401);
    assert.equal((await fetch(`${url}/api/projects`, { headers: auth })).status, 200);

    // A browser lands once with the token and keeps an HttpOnly cookie after.
    const bootstrap = await fetch(`${url}/?token=${encodeURIComponent(token)}`, { redirect: 'manual' });
    assert.equal(bootstrap.status, 302);
    const cookie = (bootstrap.headers.get('set-cookie') ?? '').split(';')[0]!;
    assert.match(cookie, /^shipcheck_token=/);
    assert.equal((await fetch(`${url}/api/projects`, { headers: { cookie } })).status, 200);

    // text/plain is a CORS-simple request, so it used to skip the preflight.
    const simple = await fetch(`${url}/api/projects`, {
      method: 'POST',
      headers: { 'content-type': 'text/plain', ...auth },
      body: JSON.stringify({ path: root }),
    });
    assert.equal(simple.status, 415);

    // Body parsing failures are input errors, not 500s (P5-3).
    const malformed = await fetch(`${url}/api/projects`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...auth },
      body: '{"path":',
    });
    assert.equal(malformed.status, 400);

    const crossSite = await fetch(`${url}/api/projects`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', origin: 'http://evil.example', ...auth },
      body: JSON.stringify({ path: root }),
    });
    assert.equal(crossSite.status, 403);

    const outside = await fs.mkdtemp(path.join(os.tmpdir(), 'shipcheck-outside-'));
    const escaped = await fetch(`${url}/api/projects`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...auth },
      body: JSON.stringify({ path: outside }),
    });
    assert.equal(escaped.status, 403);

    const accepted = await fetch(`${url}/api/projects`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...auth },
      body: JSON.stringify({ path: root }),
    });
    assert.equal(accepted.status, 201);
  } finally {
    await running.close();
    store.db.close();
  }
});

/* ------------------------------------------------------- git history */

function runGit(root: string, args: string[]): string {
  return execFileSync('git', ['-C', root, ...args], {
    encoding: 'utf8',
    env: {
      ...process.env,
      GIT_AUTHOR_NAME: 'Shipcheck Test',
      GIT_AUTHOR_EMAIL: 'test@shipcheck.local',
      GIT_COMMITTER_NAME: 'Shipcheck Test',
      GIT_COMMITTER_EMAIL: 'test@shipcheck.local',
      GIT_CONFIG_GLOBAL: '/dev/null',
      GIT_CONFIG_SYSTEM: '/dev/null',
    },
  });
}

/** Built at runtime so this file never contains a literal that scanners flag. */
const FAKE_STRIPE_KEY = ['sk', 'live', '9fK2mQ7pX4vN8sT1wZ6yB3cD'].join('_');

test('a tracked secret is confirmed by exposure, not called proven without an executed proof', async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'shipcheck-tracked-'));
  await fs.mkdir(path.join(root, 'src'), { recursive: true });
  await fs.writeFile(path.join(root, 'package.json'), JSON.stringify({ name: 'tracked-fixture' }));
  await fs.writeFile(
    path.join(root, 'src', 'billing.ts'),
    `export const billingKey = '${FAKE_STRIPE_KEY}';\n`,
  );
  runGit(root, ['init', '-q']);
  runGit(root, ['add', '.']);
  runGit(root, ['commit', '-qm', 'add billing integration']);

  const result = await scan(root);
  const tracked = result.findings.find(
    (finding) => finding.ruleId === 'secrets/stripe-key' && !finding.history,
  );
  assert.ok(tracked, 'expected the tracked key to be reported');
  assert.equal(
    tracked.status,
    'confirmed',
    'git tracking proves exposure, not validity: only an executed proof may be proven',
  );
  assert.equal(
    tracked.snippet?.includes(FAKE_STRIPE_KEY.slice(0, 4)),
    false,
    'a critical credential keeps two characters of context, not four',
  );
  assert.ok(
    tracked.evidence.some(
      (evidence) => evidence.kind === 'git' && /tracked by git/.test(evidence.summary),
    ),
    'the tracking fact stays as exposure evidence',
  );
  assert.equal(result.verdict.counts.proven, 0, 'nothing was executed, so nothing is proven');
});

test('git history finds secrets that were removed from HEAD', async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'shipcheck-history-'));
  await fs.mkdir(path.join(root, 'src'), { recursive: true });
  await fs.writeFile(path.join(root, 'package.json'), JSON.stringify({ name: 'history-fixture' }));
  await fs.writeFile(
    path.join(root, 'src', 'billing.ts'),
    `export const billingKey = '${FAKE_STRIPE_KEY}';\n`,
  );
  runGit(root, ['init', '-q']);
  runGit(root, ['add', '.']);
  runGit(root, ['commit', '-qm', 'add billing integration']);

  await fs.writeFile(
    path.join(root, 'src', 'billing.ts'),
    'export const billingKey = process.env.STRIPE_KEY;\n',
  );
  runGit(root, ['add', '.']);
  runGit(root, ['commit', '-qm', 'move billing key to env']);

  const result = await scan(root);

  const treeFindings = result.findings.filter(
    (finding) => finding.ruleId === 'secrets/stripe-key' && !finding.history,
  );
  assert.equal(treeFindings.length, 0, 'the key is gone from the working tree');

  const history = result.findings.find(
    (finding) => finding.ruleId === 'secrets/stripe-key' && finding.history,
  );
  assert.ok(history, 'expected a history finding for the removed key');
  assert.equal(
    history.status,
    'confirmed',
    'a commit record is exposure evidence; only an executed proof may be proven',
  );
  assert.equal(history.category, 'secrets');
  assert.equal(history.file, 'src/billing.ts');
  assert.match(history.history!.commit, /^[0-9a-f]{40}$/);
  assert.equal(history.history!.stillInHead, false);
  assert.ok(!history.snippet!.includes(FAKE_STRIPE_KEY), 'history snippets stay redacted');
  assert.match(history.message, /git history/i);
  assert.match(history.fix, /filter-repo|BFG/);
  assert.ok(
    history.evidence.some((evidence) => evidence.kind === 'git' && /commit/i.test(evidence.summary)),
    'evidence should name the commit',
  );

  const withoutHistory = await scan(root, { history: false, writeReport: false });
  assert.ok(
    !withoutHistory.findings.some((finding) => finding.history),
    '--no-history must skip history scanning',
  );
});

test('a shallow clone is reported as an incomplete history, not a pass', async () => {
  const source = await fs.mkdtemp(path.join(os.tmpdir(), 'shipcheck-shallow-src-'));
  await fs.writeFile(path.join(source, 'package.json'), JSON.stringify({ name: 'shallow-fixture' }));
  await fs.writeFile(path.join(source, 'leak.ts'), `export const token = '${FAKE_STRIPE_KEY}';\n`);
  runGit(source, ['init', '-q']);
  runGit(source, ['add', '.']);
  runGit(source, ['commit', '-qm', 'add credential']);
  await fs.writeFile(path.join(source, 'leak.ts'), 'export const token = process.env.TOKEN;\n');
  runGit(source, ['add', '.']);
  runGit(source, ['commit', '-qm', 'remove credential']);

  const parent = await fs.mkdtemp(path.join(os.tmpdir(), 'shipcheck-shallow-'));
  const clone = path.join(parent, 'clone');
  execFileSync('git', ['clone', '--depth', '1', '--no-local', `file://${source}`, clone], {
    stdio: 'ignore',
  });

  const result = await scan(clone, { offline: false });
  const secrets = result.scanners.find((scanner) => scanner.name === 'secrets');
  assert.equal(secrets?.status, 'error', 'incomplete history must not look green');
  assert.match(secrets?.detail ?? '', /shallow/i);
  assert.equal(result.verdict.status, 'NOT YET');
  assert.ok(
    !result.findings.some((finding) => finding.history),
    'a depth-1 clone cannot see the removed commit',
  );
});

/* ------------------------------------------------------------ python */

interface OsvQuery {
  package: { name: string; ecosystem: Ecosystem };
  version: string;
}

/** The shape `querybatch` answers with: ids only, hydrated by a second fetch. */
interface OsvBatchEntry {
  vulns?: Array<Pick<OsvVuln, 'id'>>;
  next_page_token?: string;
}

function advisory(id: string, name: string, fixed: string, ecosystem: Ecosystem): OsvVuln {
  return {
    id,
    summary: `Known issue in ${name}`,
    database_specific: { severity: 'HIGH' },
    affected: [
      {
        package: { name, ecosystem },
        ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed }] }],
      },
    ],
  };
}

const pypiAdvisory = (id: string, name: string, fixed: string): OsvVuln =>
  advisory(id, name, fixed, 'PyPI');

async function startOsvMock(
  respond: (query: OsvQuery) => OsvBatchEntry | undefined,
  details: Record<string, OsvVuln> = {},
) {
  const queries: OsvQuery[] = [];
  const detailRequests: string[] = [];
  const server = http.createServer((req, res) => {
    if ((req.method ?? 'GET') === 'GET' && req.url?.startsWith('/v1/vulns/')) {
      const id = decodeURIComponent(req.url.slice('/v1/vulns/'.length));
      detailRequests.push(id);
      const detail = details[id];
      if (!detail) {
        res.writeHead(404);
        res.end('{"message":"not found"}');
        return;
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify(detail));
      return;
    }
    let body = '';
    req.on('data', (chunk) => {
      body += chunk;
    });
    req.on('end', () => {
      const parsed = JSON.parse(body) as { queries: OsvQuery[] };
      for (const query of parsed.queries) queries.push(query);
      const results = parsed.queries.map((query) => respond(query) ?? {});
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ results }));
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const address = server.address();
  const port = typeof address === 'object' && address ? address.port : 0;
  return {
    url: `http://127.0.0.1:${port}`,
    queries,
    detailRequests,
    close: () => server.close(),
  };
}

async function scaContext(root: string, osvApiUrl: string): Promise<ScanContext> {
  const config = emptyConfig('python-fixture');
  config.scan = { ...scanConfigDefaults(), osvApiUrl };
  return { root, config, log: () => {}, files: async () => [] };
}

test('Python requirements.txt resolves pinned versions and maps PyPI advisories', async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'shipcheck-pip-'));
  await fs.writeFile(
    path.join(root, 'requirements.txt'),
    'Django==4.2.0\nrequests==2.31.0\nflask>=3.0  # range, not auditable\n-r base.txt\n',
  );

  const advisoryRecord = pypiAdvisory('GHSA-py-1', 'django', '4.2.1');
  const mock = await startOsvMock(
    (query) => (query.package.name === 'django' ? { vulns: [{ id: advisoryRecord.id }] } : {}),
    { [advisoryRecord.id]: advisoryRecord },
  );
  try {
    const result = await scanSca(await scaContext(root, mock.url));
    assert.equal(result.status, 'ok');
    assert.deepEqual(mock.detailRequests, ['GHSA-py-1'], 'batch ids must be hydrated');
    assert.equal(mock.queries.length, 2, 'only pinned requirements are auditable');
    assert.ok(mock.queries.every((query) => query.package.ecosystem === 'PyPI'));
    assert.deepEqual(mock.queries.map((query) => query.package.name).sort(), ['django', 'requests']);

    const finding = result.findings[0]!;
    assert.equal(finding.dependency?.ecosystem, 'PyPI');
    assert.equal(finding.dependency?.version, '4.2.0');
    assert.equal(finding.dependency?.fixedIn, '4.2.1');
    assert.equal(finding.dependency?.direct, true);
    assert.match(finding.fix, /pip install "django==4\.2\.1"/);
    assert.match(finding.title, /django==4\.2\.0/);
  } finally {
    mock.close();
  }
});

test('poetry.lock is parsed for PyPI packages', async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'shipcheck-poetry-'));
  await fs.writeFile(
    path.join(root, 'poetry.lock'),
    [
      '[[package]]',
      'name = "Django"',
      'version = "4.2.0"',
      '',
      '[package.dependencies]',
      'asgiref = ">=3.6"',
      '',
      '[[package]]',
      'name = "asgiref"',
      'version = "3.7.2"',
      '',
    ].join('\n'),
  );

  const advisoryRecord = {
    id: 'GHSA-py-2',
    summary: 'Known issue in django',
    severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }],
    affected: [
      {
        package: { name: 'django', ecosystem: 'PyPI' },
        ranges: [
          { type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '4.2.3' }, { fixed: '4.2.10' }] },
        ],
      },
    ],
  };
  const mock = await startOsvMock(
    (query) => (query.package.name === 'django' ? { vulns: [{ id: advisoryRecord.id }] } : {}),
    { [advisoryRecord.id]: advisoryRecord },
  );
  try {
    const result = await scanSca(await scaContext(root, mock.url));
    assert.equal(result.status, 'ok');
    assert.deepEqual(mock.queries.map((query) => query.package.name).sort(), ['asgiref', 'django']);
    assert.ok(mock.queries.every((query) => query.package.ecosystem === 'PyPI'));
    assert.equal(result.findings.length, 1);
    assert.equal(result.findings[0]!.severity, 'critical', 'CVSS vector maps to a base score');
    assert.equal(result.findings[0]!.dependency?.fixedIn, '4.2.3', 'closest fix above 4.2.0');
  } finally {
    mock.close();
  }
});

test('Maven, Go and RubyGems manifests are audited through OSV', async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'shipcheck-polyglot-'));
  await fs.writeFile(
    path.join(root, 'pom.xml'),
    `<project><dependencies>
      <dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.14.1</version></dependency>
      <dependency><groupId>junit</groupId><artifactId>junit</artifactId><version>4.13.2</version><scope>test</scope></dependency>
    </dependencies></project>`,
  );
  await fs.writeFile(
    path.join(root, 'go.mod'),
    'module example.com/app\n\ngo 1.22\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.6.0\n\tgithub.com/stretchr/testify v1.7.0 // indirect\n)\n',
  );
  await fs.writeFile(
    path.join(root, 'Gemfile.lock'),
    'GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.2.0)\n      concurrent-ruby (~> 1.0)\n\nPLATFORMS\n  ruby\n',
  );
  await fs.writeFile(path.join(root, 'Gemfile'), 'source "https://rubygems.org"\ngem "rack"\n');

  const advisories: Record<string, OsvVuln> = {
    'GHSA-mvn': advisory('GHSA-mvn', 'org.apache.logging.log4j:log4j-core', '2.17.1', 'Maven'),
    'GHSA-go': advisory('GHSA-go', 'github.com/gin-gonic/gin', '1.7.0', 'Go'),
    'GHSA-ruby': advisory('GHSA-ruby', 'rack', '2.2.6', 'RubyGems'),
  };
  const advisoryIdFor: Record<string, string> = {
    'org.apache.logging.log4j:log4j-core': 'GHSA-mvn',
    'github.com/gin-gonic/gin': 'GHSA-go',
    rack: 'GHSA-ruby',
  };
  const mock = await startOsvMock(
    (query) =>
      advisoryIdFor[query.package.name]
        ? { vulns: [{ id: advisoryIdFor[query.package.name] }] }
        : {},
    advisories,
  );
  try {
    const result = await scanSca(await scaContext(root, mock.url));
    assert.equal(result.status, 'ok');
    assert.deepEqual(
      [...new Set(mock.queries.map((query) => query.package.ecosystem))].sort(),
      ['Go', 'Maven', 'RubyGems'],
    );
    assert.ok(mock.queries.every((query) => query.package.ecosystem !== 'PyPI'));
    assert.deepEqual(
      mock.queries.map((query) => query.package.name).sort(),
      ['github.com/gin-gonic/gin', 'github.com/stretchr/testify', 'org.apache.logging.log4j:log4j-core', 'rack'],
      'test-scope Maven deps are skipped, indirect Go deps are audited',
    );
    for (const detail of Object.values(advisories)) {
      const affected = detail.affected?.[0]?.package;
      assert.ok(
        mock.queries.some(
          (query) =>
            query.package.name === affected?.name &&
            query.package.ecosystem === affected?.ecosystem,
        ),
        `the mock advisory for ${affected?.name} must name the ecosystem it is served for`,
      );
    }

    assert.equal(result.findings.length, 3);
    const maven = result.findings.find((finding) => finding.dependency?.ecosystem === 'Maven')!;
    assert.equal(maven.severity, 'high');
    assert.equal(maven.dependency?.direct, true);
    assert.match(maven.fix, /update org\.apache\.logging\.log4j:log4j-core to 2\.17\.1 in pom\.xml/);

    const go = result.findings.find((finding) => finding.dependency?.ecosystem === 'Go')!;
    assert.equal(go.dependency?.fixedIn, '1.7.0');
    assert.match(go.fix, /go get github\.com\/gin-gonic\/gin@v1\.7\.0/);

    const ruby = result.findings.find((finding) => finding.dependency?.ecosystem === 'RubyGems')!;
    assert.equal(ruby.dependency?.name, 'rack');
    assert.equal(ruby.dependency?.fixedIn, '2.2.6');
    assert.equal(ruby.dependency?.direct, true);
    assert.match(ruby.fix, /bundle update rack/);
  } finally {
    mock.close();
  }
});

/* -------------------------------------------------- PR verdict comment */

test('PR comment script posts once and updates the sticky comment', async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'shipcheck-comment-'));
  const scanFile = path.join(root, 'scan.json');
  const summaryFile = path.join(root, 'summary.md');

  const report = {
    verdict: {
      status: 'NOT YET',
      score: 62,
      blockingCount: 2,
      headline: 'NOT YET — 2 blocking findings',
      counts: { critical: 1, high: 1, medium: 0, low: 0, info: 0, total: 2, proven: 1 },
      policy: {
        blockOn: ['critical', 'high'],
        suspectedBlocks: false,
        ignoreCount: 0,
        expiredIgnores: 0,
        baselineCount: 0,
      },
      reasons: [
        {
          ruleId: 'sast/sql-injection',
          title: 'SQL built from request input',
          severity: 'critical',
          status: 'proven',
          count: 1,
          why: 'Request input reaches a SQL statement.',
          fix: 'Use parameterised queries.',
          findingIds: ['abc'],
          locations: ['src/db.ts:10'],
        },
      ],
    },
    scanners: [{ name: 'sast', status: 'ok', findings: 1, durationMs: 5 }],
    findings: [],
  };
  await fs.writeFile(scanFile, JSON.stringify(report));

  let posted: string | null = null;
  const requests: Array<{ method: string; url: string; body: string }> = [];
  const server = http.createServer((req, res) => {
    let body = '';
    req.on('data', (chunk) => {
      body += chunk;
    });
    req.on('end', () => {
      requests.push({ method: req.method ?? '', url: req.url ?? '', body });
      if ((req.method ?? 'GET') === 'GET') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify(posted ? [{ id: 99, body: posted }] : []));
        return;
      }
      posted = (JSON.parse(body) as { body: string }).body;
      res.writeHead(201, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ id: 123 }));
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const address = server.address();
  const port = typeof address === 'object' && address ? address.port : 0;

  const env = {
    ...process.env,
    GITHUB_TOKEN: 'test-token',
    GITHUB_API_URL: `http://127.0.0.1:${port}`,
    GITHUB_REPOSITORY: 'acme/app',
    PR_NUMBER: '7',
    SCAN_JSON: scanFile,
    GITHUB_STEP_SUMMARY: summaryFile,
    GITHUB_EVENT_PATH: '',
  };

  const runScript = () =>
    new Promise<{ status: number; stderr: string }>((resolve) => {
      const child = spawn(process.execPath, [path.resolve('scripts/pr-comment.mjs')], { env });
      let stderr = '';
      child.stderr.on('data', (chunk) => {
        stderr += chunk;
      });
      child.on('close', (code) => resolve({ status: code ?? -1, stderr }));
    });

  try {
    const first = await runScript();
    assert.equal(first.status, 0, first.stderr);
    const post = requests.find((request) => request.method === 'POST');
    assert.ok(post, 'expected a POST on the first run');
    assert.match(post!.url, /\/repos\/acme\/app\/issues\/7\/comments/);
    assert.match(post!.body, /shipcheck-report/);
    assert.match(post!.body, /NOT YET/);
    assert.match(post!.body, /SQL built from request input/);
    assert.match(post!.body, /Use parameterised queries/);

    const summary = await fs.readFile(summaryFile, 'utf8');
    assert.match(summary, /NOT YET/);

    const second = await runScript();
    assert.equal(second.status, 0, second.stderr);
    const patch = requests.find((request) => request.method === 'PATCH');
    assert.ok(patch, 'expected a PATCH for the existing sticky comment');
    assert.match(patch!.url, /\/repos\/acme\/app\/issues\/comments\/99/);
  } finally {
    server.close();
  }
});

test('the committed report check ignores run metadata and catches real drift', async () => {
  const root = await copyFixture();
  const result = await scan(root);
  const committed = await fs.readFile(path.join(root, 'SECURITY.md'), 'utf8');

  const current = securityReportDrift(committed, result);
  assert.equal(current.differences, 0, `a fresh scan should match its own report: ${current.details.join('; ')}`);

  const later = { ...result, id: asScanId('20990101000000-ffffffff'), finishedAt: '2099-01-01T00:00:00.000Z' };
  assert.equal(
    securityReportDrift(committed, later).differences,
    0,
    'the scan id and finish time change on every run and must not count as drift',
  );

  const busier = {
    ...result,
    scanners: result.scanners.map((scanner) =>
      scanner.name === 'secrets'
        ? { ...scanner, detail: '999 files scanned for credentials; 999 commits scanned for historical credentials' }
        : scanner,
    ),
  };
  assert.equal(
    securityReportDrift(committed, busier).differences,
    0,
    'file and commit counts change with every commit and must not count as drift',
  );

  const broken = {
    ...result,
    scanners: result.scanners.map((scanner) =>
      scanner.name === 'sca' ? { ...scanner, status: 'error' as const } : scanner,
    ),
  };
  assert.ok(securityReportDrift(committed, broken).differences >= 1, 'a scanner that stops working is drift');

  const stale = committed.replace('> **NOT YET**', '> **SHIP**');
  assert.notEqual(stale, committed, 'fixture verdict should be NOT YET');
  const drift = securityReportDrift(stale, result);
  assert.ok(drift.differences >= 1, 'a changed verdict must count as drift');
  assert.match(drift.details.join('\n'), /line \d+/);
});

/* ------------------------------------------------------ unit boundaries */

test('pnpm-lock.yaml resolves scoped, peer-suffixed and path entries', async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'shipcheck-pnpm-'));
  await fs.writeFile(
    path.join(root, 'package.json'),
    JSON.stringify({ name: 'pnpm-fixture', dependencies: { lodash: '^4.17.20' } }),
  );
  await fs.writeFile(
    path.join(root, 'pnpm-lock.yaml'),
    [
      "lockfileVersion: '9.0'",
      '',
      'importers:',
      '',
      '  .:',
      '    dependencies:',
      '      lodash:',
      '        specifier: ^4.17.20',
      '        version: 4.17.20',
      '',
      'packages:',
      '',
      '  lodash@4.17.20:',
      '    resolution: {integrity: sha512-lodash}',
      '',
      '  /@scope/pkg@1.2.3:',
      '    resolution: {integrity: sha512-scoped}',
      '',
      '  react-dom@18.2.0(react@18.2.0):',
      '    resolution: {integrity: sha512-dom}',
      '',
      '  file:../local-pkg:',
      '    resolution: {directory: ../local-pkg, type: directory}',
      '',
    ].join('\n'),
  );

  const mock = await startOsvMock(() => undefined);
  try {
    const result = await scanSca(await scaContext(root, mock.url));
    assert.equal(result.status, 'ok');
    assert.deepEqual(
      mock.queries.map((query) => `${query.package.name}@${query.version}`).sort(),
      ['@scope/pkg@1.2.3', 'lodash@4.17.20', 'react-dom@18.2.0'],
      'peer suffixes are stripped and path entries are not versions',
    );
    assert.ok(mock.queries.every((query) => query.package.ecosystem === 'npm'));
    assert.equal(result.findings.length, 0);
  } finally {
    mock.close();
  }
});

test('yarn.lock resolves scoped keys and the first selector of a multi-key block', async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'shipcheck-yarn-'));
  await fs.writeFile(
    path.join(root, 'yarn.lock'),
    [
      '# yarn lockfile v1',
      '',
      'lodash@^4.17.20, lodash@~4.17.19:',
      '  version "4.17.20"',
      '  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.20.tgz"',
      '',
      '"@scope/pkg@^1.0.0":',
      '  version "1.2.3"',
      '  resolved "https://registry.yarnpkg.com/@scope/pkg/-/pkg-1.2.3.tgz"',
      '',
      'left-pad@^1.0.0:',
      '  version "file:../left-pad"',
      '',
    ].join('\n'),
  );

  const mock = await startOsvMock(() => undefined);
  try {
    const result = await scanSca(await scaContext(root, mock.url));
    assert.equal(result.status, 'ok');
    assert.deepEqual(
      mock.queries.map((query) => `${query.package.name}@${query.version}`).sort(),
      ['@scope/pkg@1.2.3', 'lodash@4.17.20'],
      'a multi-selector block is one package, and file: versions are not auditable',
    );
    assert.ok(mock.queries.every((query) => query.package.ecosystem === 'npm'));
  } finally {
    mock.close();
  }
});

test('glob patterns map to anchored regexes that never cross a path separator', () => {
  const cases: Array<[pattern: string, target: string, expected: boolean]> = [
    ['**/node_modules/**', 'node_modules/a/b.js', true],
    ['**/node_modules/**', 'src/node_modules/b.js', true],
    ['**/node_modules/**', 'src/nested/b.js', false],
    ['src/**/*.ts', 'src/a.ts', true],
    ['src/**/*.ts', 'src/x/y.ts', true],
    ['src/**/*.ts', 'test/a.ts', false],
    ['src/*.ts', 'src/a/b.ts', false],
    ['**/*.test.ts', 'a.test.ts', true],
    ['**/*.test.ts', 'deep/a.test.ts', true],
    ['*.{js,ts}', 'a.ts', true],
    ['*.{js,ts}', 'a.jsx', false],
    ['file?.txt', 'file1.txt', true],
    ['file?.txt', 'file12.txt', false],
    ['a.b', 'a.b', true],
    ['a.b', 'axb', false],
    ['{unclosed', '{unclosed', true],
  ];
  for (const [pattern, target, expected] of cases) {
    assert.equal(
      globToRegExp(pattern).test(target),
      expected,
      `${pattern} should ${expected ? 'match' : 'not match'} ${target}`,
    );
  }
});

test('an ignore stays in force through the end of its UTC expiry day', () => {
  const rule = { rules: ['sast/*'], reason: 'legacy uploader', expires: '2027-03-01' };
  assert.equal(ignoreExpired(rule, new Date('2027-03-01T12:00:00.000Z')), false);
  assert.equal(
    ignoreExpired(rule, new Date('2027-03-01T23:59:59.999Z')),
    false,
    'the last millisecond of the stated day is still inside the ignore',
  );
  assert.equal(ignoreExpired(rule, new Date('2027-03-02T00:00:00.000Z')), true);
  assert.equal(
    ignoreExpired({ ...rule, expires: '2027-03-01T09:00:00Z' }, new Date('2027-03-01T22:00:00Z')),
    false,
    'a timestamp is normalised to the end of its UTC day, not used as-is',
  );
  assert.equal(ignoreExpired({ ...rule, expires: undefined }, new Date('2030-01-01T00:00:00.000Z')), false);
  assert.equal(ignoreExpired({ ...rule, expires: 'not-a-date' }, new Date('2030-01-01T00:00:00.000Z')), false);
});

/** Collect the warnings a config load writes, without printing them in the test log. */
function captureStderr(): { output: string[]; restore: () => void } {
  const output: string[] = [];
  const stream = process.stderr as { write: typeof process.stderr.write };
  const original = stream.write;
  stream.write = (chunk: string | Uint8Array) => {
    output.push(typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf8'));
    return true;
  };
  return {
    output,
    restore: () => {
      stream.write = original;
    },
  };
}

test('config coercion keeps valid values, defaults the rest, and names each problem', async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'shipcheck-coerce-'));
  await fs.writeFile(path.join(root, 'package.json'), JSON.stringify({ name: 'coerce-fixture' }));
  await fs.writeFile(
    path.join(root, 'shipcheck.config.json'),
    JSON.stringify({
      version: 1,
      scan: { maxFiles: 'lots', sast: false, ignore: ['dist/**', 42] },
      policy: {
        blockOn: ['critical', 'High', 7],
        suspectedBlocks: 'yes',
        minSeverity: 'High',
        ignore: [
          { rules: ['sast/*'], reason: 'reviewed in SEC-412', expires: '2999-01-01' },
          { rules: ['sca/*'], reason: 'permanent' },
          { rules: ['iac/*'] },
        ],
      },
    }),
  );

  const stderr = captureStderr();
  const config = await (async () => {
    try {
      return await loadConfig(root);
    } finally {
      stderr.restore();
    }
  })();

  assert.deepEqual(config.policy.blockOn, ['critical'], 'valid severities survive, unknown ones are dropped');
  assert.equal(config.policy.suspectedBlocks, false, 'a non-boolean keeps the default');
  assert.equal(config.policy.minSeverity, 'low', 'a misspelt severity keeps the default');
  assert.deepEqual(
    config.policy.ignore.map((rule) => rule.reason),
    ['reviewed in SEC-412', 'permanent'],
    'an ignore without a written reason is dropped',
  );
  assert.equal(config.scan.sast, false, 'valid booleans still apply');
  assert.equal(config.scan.maxFiles, scanConfigDefaults().maxFiles, 'a non-numeric limit keeps the default');
  assert.deepEqual(config.scan.ignore, ['dist/**'], 'non-string patterns are dropped');

  const warnings = stderr.output.join('');
  assert.match(warnings, /"policy\.blockOn" has unknown severities \["High",7\]/);
  assert.match(warnings, /"policy\.suspectedBlocks" should be a boolean/);
  assert.match(warnings, /"policy\.minSeverity" is not a severity \("High"\)/);
  assert.match(warnings, /"policy\.ignore\[2\]" has no written reason/);
  assert.match(warnings, /"scan\.maxFiles" should be number, got string/);
});

test('minSeverity hides findings from reports without unblocking the verdict', async () => {
  const root = await copyFixture();
  await fs.writeFile(
    path.join(root, 'shipcheck.config.json'),
    JSON.stringify({
      version: 1,
      policy: { blockOn: ['critical', 'high', 'medium'], minSeverity: 'high' },
    }),
  );

  const result = await scan(root, { prove: false });
  assert.equal(result.verdict.status, 'NOT YET');
  assert.equal(result.verdict.blockingCount, result.findings.filter((f) => f.blocking).length);
  assert.ok(
    result.verdict.reasons.some((reason) => reason.severity === 'medium'),
    'a medium finding that blocks must still be explained',
  );
  assert.equal(result.verdict.counts.medium, 2, 'and still counted, or the report contradicts itself');

  const expectedTotal = result.findings.filter(
    (finding) => finding.blocking || finding.severity === 'critical' || finding.severity === 'high',
  ).length;
  assert.equal(
    result.verdict.counts.total,
    expectedTotal,
    'only non-blocking findings below minSeverity stay hidden',
  );
});

test('the CLI reports the version from package.json', async () => {
  const pkg = JSON.parse(await fs.readFile(path.resolve('package.json'), 'utf8')) as {
    version: string;
  };
  const printed = execFileSync(process.execPath, [path.resolve('dist/src/cli.js'), '--version'], {
    encoding: 'utf8',
  }).trim();
  assert.equal(printed, pkg.version, 'a second hand-maintained version string is how --version drifted');
  assert.notEqual(printed, '0.0.0-unknown', 'the package.json lookup must find this package');
});

test('proof children inherit a bounded environment instead of the runner secrets', () => {
  const env = proofEnvironment({
    PATH: '/usr/local/bin:/usr/bin',
    HOME: '/home/runner',
    TMPDIR: '/tmp',
    LANG: 'C.UTF-8',
    SHIPCHECK_TOKEN: 'dashboard-secret',
    GITHUB_TOKEN: 'ghs_example',
    AWS_SECRET_ACCESS_KEY: 'aws-example',
    NODE_OPTIONS: '--require ./malicious.js',
    NODE_TEST_CONTEXT: 'child-v8',
  });
  assert.deepEqual(env, {
    PATH: '/usr/local/bin:/usr/bin',
    HOME: '/home/runner',
    TMPDIR: '/tmp',
    LANG: 'C.UTF-8',
  });
});

test('scan artifacts, proofs and the dashboard database are owner-only', async () => {
  const root = await copyFixture();
  const result = await scan(root);

  const modeOf = async (file: string): Promise<number> => (await fs.stat(file)).mode & 0o777;
  assert.equal(await modeOf(path.join(root, '.shipcheck', 'last-scan.json')), 0o600);
  assert.equal(await modeOf(path.join(root, '.shipcheck', 'findings.md')), 0o600);

  const proofs = await fs.readdir(path.join(root, '.shipcheck', 'proofs'));
  assert.ok(proofs.length > 0, 'the fixture produces proof harnesses');
  for (const proof of proofs) {
    assert.equal(await modeOf(path.join(root, '.shipcheck', 'proofs', proof)), 0o600, proof);
  }

  const dataDir = await fs.mkdtemp(path.join(os.tmpdir(), 'shipcheck-db-mode-'));
  const store = openStore(dataDir);
  try {
    recordScan(store, result);
    assert.equal(
      await modeOf(path.join(dataDir, 'shipcheck.db')),
      0o600,
      'the report column holds redacted credentials too',
    );
  } finally {
    store.db.close();
  }
});

test('encryption envelopes round-trip and reject a wrong key', () => {
  const passphrase = 'test-passphrase';
  const sealed = encrypt('{"hello":"world"}', passphrase);
  assert.ok(isEncrypted(sealed), 'encrypt must produce an envelope');
  assert.equal(sealed.subarray(0, 8).toString('ascii'), 'SHPKSC01');
  assert.equal(decrypt(sealed, passphrase).toString('utf8'), '{"hello":"world"}');
  assert.throws(() => decrypt(sealed, 'other-passphrase'), /wrong SHIPCHECK_KEY/);

  // Legacy plaintext is passed through, so enabling the key never strands files.
  const plain = Buffer.from('{"legacy":true}');
  assert.ok(decrypt(plain, passphrase).equals(plain));

  // Every envelope gets its own salt, so the same plaintext does not repeat.
  assert.notEqual(encrypt('same', passphrase).toString('hex'), encrypt('same', passphrase).toString('hex'));
});

test('SHIPCHECK_KEY encrypts scan artifacts and proof harnesses at rest', async () => {
  const root = await copyFixture();
  const result = await withKey('test-key', () => scan(root));

  const lastScan = path.join(root, '.shipcheck', 'last-scan.json');
  const sealed = await fs.readFile(lastScan);
  assert.ok(isEncrypted(sealed), 'last-scan.json should be an envelope');
  assert.ok(!sealed.toString('utf8').includes('sql-injection'), 'ciphertext must not leak rule ids');
  assert.ok(isEncrypted(await fs.readFile(path.join(root, '.shipcheck', 'findings.md'))));

  // SECURITY.md is the reviewable artifact and stays plaintext on purpose.
  assert.match(await fs.readFile(path.join(root, 'SECURITY.md'), 'utf8'), /NOT YET/);

  // Proofs still run: the child gets a temporary plaintext copy, the file kept
  // under .shipcheck/proofs is the envelope.
  const proofDir = path.join(root, '.shipcheck', 'proofs');
  const proofs = await fs.readdir(proofDir);
  assert.ok(proofs.length > 0, 'the fixture produces proof harnesses');
  for (const proof of proofs) {
    assert.ok(isEncrypted(await fs.readFile(path.join(proofDir, proof))), proof);
  }
  const sql = result.findings.find((finding) => finding.ruleId === 'sast/sql-injection');
  assert.equal(sql?.status, 'proven', 'the harness must still execute under encryption');
  assert.match(sql?.proof?.command ?? '', /^shipcheck prove /);

  // Reading needs the key, and a wrong key is not silently accepted.
  await withKey('test-key', async () => {
    const reread = await readScanArtifact(lastScan);
    assert.ok(reread);
    assert.equal(reread.findings.length, result.findings.length);
  });
  await assert.rejects(withKey(null, () => readScanArtifact(lastScan)), /encrypted with SHIPCHECK_KEY/);
  await assert.rejects(withKey('wrong-key', () => readScanArtifact(lastScan)), /wrong SHIPCHECK_KEY/);
});

test('SHIPCHECK_KEY encrypts the dashboard database at rest', async () => {
  const root = await copyFixture();
  const result = await scan(root, { writeReport: false });
  const dataDir = await fs.mkdtemp(path.join(os.tmpdir(), 'shipcheck-db-key-'));

  await withKey('db-key', async () => {
    const store = openStore(dataDir);
    try {
      recordScan(store, result);
    } finally {
      store.db.close();
    }
  });

  const dbFile = path.join(dataDir, 'shipcheck.db');
  const sealed = await fs.readFile(dbFile);
  assert.ok(isEncrypted(sealed), 'the database should be an envelope');
  assert.ok(!sealed.toString('utf8').includes('vulnerable-app'), 'ciphertext must not leak project names');

  await withKey('db-key', async () => {
    const store = openStore(dataDir);
    try {
      assert.equal(listProjects(store).length, 1);
      assert.equal(getScan(store, result.id)?.findings.length, result.findings.length);
    } finally {
      store.db.close();
    }
  });

  await assert.rejects(withKey(null, async () => openStore(dataDir).db.close()), /encrypted with SHIPCHECK_KEY/);
  await assert.rejects(withKey('wrong-key', async () => openStore(dataDir).db.close()), /wrong SHIPCHECK_KEY/);
});

test('rekey moves artifacts, proofs and the database to the new key', async () => {
  const root = await copyFixture();
  const result = await withKey('old-key', () => scan(root));
  const dataDir = await fs.mkdtemp(path.join(os.tmpdir(), 'shipcheck-rekey-'));
  await withKey('old-key', () => {
    const store = openStore(dataDir);
    try {
      recordScan(store, result);
    } finally {
      store.db.close();
    }
  });

  const lastScan = path.join(root, '.shipcheck', 'last-scan.json');
  const before = await fs.readFile(lastScan);

  // A wrong old key is refused before any file is rewritten.
  await assert.rejects(rekeyStore(root, dataDir, 'not-the-key', 'new-key'), /wrong SHIPCHECK_KEY/);
  assert.ok((await fs.readFile(lastScan)).equals(before), 'an aborted rotation must not touch files');

  const report = await rekeyStore(root, dataDir, 'old-key', 'new-key');
  assert.ok(report.rekeyed.some((file) => file.endsWith('last-scan.json')));
  assert.ok(report.rekeyed.some((file) => file.endsWith('shipcheck.db')));
  assert.ok(report.rekeyed.some((file) => file.includes(`${path.sep}proofs${path.sep}`)));

  await withKey('new-key', async () => {
    assert.equal((await readScanArtifact(lastScan))?.findings.length, result.findings.length);
    const store = openStore(dataDir);
    try {
      assert.equal(listProjects(store).length, 1);
      assert.equal(getScan(store, result.id)?.findings.length, result.findings.length);
    } finally {
      store.db.close();
    }
  });
  await assert.rejects(withKey('old-key', () => readScanArtifact(lastScan)), /wrong SHIPCHECK_KEY/);

  // The same command encrypts artifacts that never had a key.
  const plainRoot = await copyFixture();
  await scan(plainRoot);
  const migrated = await rekeyStore(plainRoot, path.join(plainRoot, '.shipcheck'), 'unused', 'plain-key');
  assert.ok(migrated.encrypted.some((file) => file.endsWith('last-scan.json')));
  assert.ok(isEncrypted(await fs.readFile(path.join(plainRoot, '.shipcheck', 'last-scan.json'))));
  assert.ok(migrated.absent.some((file) => file.endsWith('shipcheck.db')));
});

test('export writes a decrypted copy and the dashboard reports encryption and history', async () => {
  await withKey('dash-key', async () => {
    const root = await copyFixture();
    const result = await scan(root);
    const dataDir = await fs.mkdtemp(path.join(os.tmpdir(), 'shipcheck-enc-dash-'));
    const store = openStore(dataDir);
    recordScan(store, result);
    // A distinct id, otherwise INSERT OR REPLACE keeps a single history row.
    recordScan(store, { ...result, id: asScanId(`${result.id}-2`) });

    // Through the real CLI, so flag parsing is covered too: an envelope in, a
    // plaintext owner-only copy out.
    const out = path.join(root, 'exported-scan.json');
    execFileSync(process.execPath, [path.resolve('dist/src/cli.js'), 'export', root, '--out', out]);
    const exported = JSON.parse(await fs.readFile(out, 'utf8')) as ScanResult;
    assert.equal(exported.findings.length, result.findings.length);
    assert.equal((await fs.stat(out)).mode & 0o777, 0o600, 'a decrypted copy stays owner-only');

    const running = await startServer({ store, host: '127.0.0.1', port: 0 });
    try {
      const projects = (await (await fetch(`${running.url}/api/projects`)).json()) as {
        projects: Array<{ id: string }>;
      };
      const detail = (await (
        await fetch(`${running.url}/api/projects/${projects.projects[0]!.id}`)
      ).json()) as { latest: ScanResult | null; history: unknown[] };
      assert.equal(detail.latest?.findings.length, result.findings.length);
      assert.ok(detail.history.length >= 2, 'history survives the encrypted round-trip');
      const summary = (await (await fetch(`${running.url}/api/summary`)).json()) as {
        encrypted: boolean;
      };
      assert.equal(summary.encrypted, true);
    } finally {
      await running.close();
      store.db.close();
    }
  });
});

test('a live encrypted store blocks openStore and rekey', async () => {
  const root = await copyFixture();
  const result = await withKey('lock-key', () => scan(root));
  const dataDir = await fs.mkdtemp(path.join(os.tmpdir(), 'shipcheck-lock-'));
  await withKey('lock-key', () => {
    const store = openStore(dataDir);
    try {
      recordScan(store, result);
    } finally {
      store.db.close();
    }
  });

  // Stand in for a dashboard process that still has the database open.
  const lockFile = path.join(dataDir, 'shipcheck.lock');
  await fs.writeFile(lockFile, `${JSON.stringify({ pid: 1 })}\n`, { mode: 0o600 });
  await assert.rejects(withKey('lock-key', async () => openStore(dataDir).db.close()), /in use by pid 1/);
  await assert.rejects(rekeyStore(root, dataDir, 'lock-key', 'next-key'), /in use by pid 1/);

  // The same process may rotate after recording, and the new key opens it.
  await fs.rm(lockFile);
  await rekeyStore(root, dataDir, 'lock-key', 'next-key');
  await withKey('next-key', async () => {
    const store = openStore(dataDir);
    try {
      assert.equal(listProjects(store).length, 1);
    } finally {
      store.db.close();
    }
  });
});

test('status reports encryption mode, locks and artifact state', async () => {
  const root = await copyFixture();
  const result = await scan(root);

  const plain = await collectStatus(root, path.join(root, '.shipcheck'));
  assert.equal(plain.keySet, false);
  assert.equal(plain.artifacts.lastScan.state, 'plaintext');
  assert.equal(plain.lastScan?.verdict, result.verdict.status);
  assert.equal(plain.lastScan?.findings, result.findings.length);
  assert.equal(plain.lock.held, false);
  assert.equal(plain.scanLock.held, false);
  assert.ok(plain.artifacts.proofs > 0);
  assert.equal(plain.artifacts.security.state, 'plaintext');

  const keyed = await copyFixture();
  await withKey('status-key', () => scan(keyed));
  await withKey('status-key', async () => {
    const sealed = await collectStatus(keyed, path.join(keyed, '.shipcheck'));
    assert.equal(sealed.keySet, true);
    assert.equal(sealed.artifacts.lastScan.state, 'encrypted');
    assert.equal(sealed.artifacts.findings.state, 'encrypted');
    assert.equal(sealed.artifacts.security.state, 'plaintext', 'SECURITY.md stays reviewable');
    assert.equal(sealed.lastScan?.findings, result.findings.length);
    assert.equal(sealed.lastScanError, null);
  });
  const lockedOut = await collectStatus(keyed, path.join(keyed, '.shipcheck'));
  assert.match(lockedOut.lastScanError ?? '', /encrypted with SHIPCHECK_KEY/);
  assert.equal(lockedOut.lastScan, null);

  // Foreign holders are visible without taking either lock.
  const lockDir = path.join(keyed, '.shipcheck');
  await fs.writeFile(path.join(lockDir, 'scan.lock'), `${JSON.stringify({ pid: 1 })}\n`, { mode: 0o600 });
  const scanHolder = await collectStatus(keyed, lockDir);
  assert.equal(scanHolder.scanLock.held, true);
  assert.equal(scanHolder.scanLock.pid, 1);
  assert.equal(scanHolder.scanLock.alive, true);
  await fs.rm(path.join(lockDir, 'scan.lock'));
});

test('an artifact lock held by another process stops a scan until it clears', async () => {
  const root = await copyFixture();
  await fs.mkdir(path.join(root, '.shipcheck'), { recursive: true });
  const lockFile = path.join(root, '.shipcheck', 'scan.lock');
  await fs.writeFile(lockFile, `${JSON.stringify({ pid: 1 })}\n`, { mode: 0o600 });
  await assert.rejects(
    withArtifactLock(root, async () => undefined, 50),
    /another shipcheck process is scanning/,
  );

  await fs.rm(lockFile);
  // Nested calls in one process are re-entrant and release only at the end.
  const seen: string[] = [];
  await withArtifactLock(root, async () => {
    seen.push('outer');
    await withArtifactLock(root, async () => {
      seen.push('inner');
    });
    await withArtifactLock(root, async () => {
      seen.push('after-inner');
    });
  });
  assert.deepEqual(seen, ['outer', 'inner', 'after-inner']);
  assert.equal((await collectStatus(root, path.join(root, '.shipcheck'))).scanLock.held, false);
});
