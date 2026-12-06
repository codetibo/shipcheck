#!/usr/bin/env node
import fs from 'node:fs/promises';
import { createRequire } from 'node:module';
import path from 'node:path';
import process from 'node:process';
import { loadConfig, saveConfig, starterConfig, emptyConfig } from './config.js';
import { encryptionKey } from './crypto.js';
import { runProofs } from './prove.js';
import { rekeyStore } from './rekey.js';
import { collectStatus } from './status.js';
import { loadBaseline, readScanArtifact, refreshArtifacts, runScan, } from './scan/index.js';
import { applyPolicy, computeVerdict } from './verdict.js';
import { renderSecurity, securityReportDrift } from './report/markdown.js';
import { findProjectIdByPath, openStore, recordScan, } from './store/db.js';
import { startServer } from './server/server.js';
import { color, envFlag, envOsvUrl, envPort, parseArgs, plural, SEVERITY_COLOR, severityBar, truncate, validateEnvironment, writePrivateFile, } from './util.js';
/**
 * Read the version from the package that ships this file instead of keeping a
 * second copy by hand — `--version` drifted two releases behind that way.
 * The compiled and installed layout is `<root>/dist/src/cli.js`, so the package
 * is two levels up; a source layout (`node src/cli.ts`) is one. Both depths are
 * tried and the package name is checked, not just the file's existence.
 */
function readVersion() {
    const require = createRequire(import.meta.url);
    for (const candidate of ['../../package.json', '../package.json']) {
        try {
            const pkg = require(candidate);
            if (pkg.name === 'shipcheck' && typeof pkg.version === 'string')
                return pkg.version;
        }
        catch {
            // Wrong depth for this layout; try the next one.
        }
    }
    return '0.0.0-unknown';
}
const VERSION = readVersion();
const SEVERITY_LABEL = {
    critical: 'CRITICAL',
    high: 'HIGH',
    medium: 'MEDIUM',
    low: 'LOW',
    info: 'INFO',
};
const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low'];
function wrap(text, width, indent) {
    const words = text.split(/\s+/).filter(Boolean);
    const lines = [];
    let line = '';
    for (const word of words) {
        if (line && (line + word).length > width) {
            lines.push(line.trimEnd());
            line = `${word} `;
        }
        else {
            line += `${word} `;
        }
    }
    if (line.trim())
        lines.push(line.trimEnd());
    return lines.join(`\n${indent}`);
}
function displayPath(target) {
    const relative = path.relative(process.cwd(), target);
    return relative && !relative.startsWith('..') ? relative : target;
}
function printHelp() {
    console.log(`
  ${color.bold('shipcheck')} ${color.gray(`v${VERSION}`)} — self-hosted security auditing

  ${color.bold('Usage')}
    shipcheck                        scan the current repo, print the verdict
    shipcheck scan [dir]             same, explicit
    shipcheck prove [id|--all]       run proof harnesses for findings
    shipcheck report [dir]           regenerate SECURITY.md + .shipcheck/findings.md
    shipcheck report --check         fail when the committed SECURITY.md is stale
    shipcheck init [dir]             write shipcheck.config.json
    shipcheck policy [dir]           print the effective policy
    shipcheck export [dir]           write the last scan as plaintext JSON for review
    shipcheck rekey [dir]            re-encrypt artifacts + DB under SHIPCHECK_NEW_KEY
    shipcheck status [dir]           encryption, lock and artifact state
    shipcheck serve [dir]            local dashboard (default 127.0.0.1:4173)

  ${color.bold('Scan options')}
    --json              machine-readable output (one object)
    --offline           skip the OSV dependency audit explicitly
    SHIPCHECK_OSV_URL=<url>  OSV mirror; repo config cannot set the endpoint
    --no-sca            skip dependencies
    --no-sast           skip code analysis
    --no-secrets        skip credential scanning
    --no-iac            skip Dockerfile / CI / env checks
    --no-prove          do not run dynamic proofs
    --no-history        do not scan git history for removed secrets
    --no-report         do not write SECURITY.md / .shipcheck artifacts
    --update-baseline   accept current findings as the baseline
    --no-baseline       ignore an existing baseline for this run
    --quiet             verdict only
    -C <dir>            run against another directory

  ${color.bold('Report options')}
    --check             compare the committed SECURITY.md with a fresh render
    --from <file>       scan JSON to render from (default .shipcheck/last-scan.json)
    --against <file>    report file to compare (default SECURITY.md)

  ${color.bold('Serve options')}
    --port <n>          default 4173
    --host <addr>       default 127.0.0.1 (use 0.0.0.0 in Docker)
    --allow-remote      allow a non-loopback --host (requires SHIPCHECK_TOKEN)
    --data-dir <dir>    default <repo>/.shipcheck (or SHIPCHECK_DATA_DIR)
    --register <dir>    register a project (or every project in a folder)
    --rescan            rescan registered projects on startup

  ${color.bold('Export options')}
    --from <file>       scan JSON to export (default .shipcheck/last-scan.json)
    --out <file>        write there instead of stdout (always 0600)

  ${color.bold('Encryption')}
    SHIPCHECK_KEY=<pass>       encrypt .shipcheck artifacts, proofs and the DB
    SHIPCHECK_NEW_KEY=<pass>   target key for the rekey command

  ${color.bold('Serve auth')}
    SHIPCHECK_TOKEN=<secret>   required for every route except /api/health,
                               and mandatory for a non-loopback bind

  ${color.bold('Exit codes')}
    0 SHIP    1 NOT YET    2 error / bad usage
`);
}
/* -------------------------------------------------------------------- scan */
function printHuman(result, artifactsWritten = true) {
    const v = result.verdict;
    const statusBadge = v.status === 'SHIP' ? color.bgGreen(`  ${v.status}  `) : color.bgRed(` ${v.status} `);
    const git = result.project.git?.branch ? ` ${color.gray(`(${result.project.git.branch}${result.project.git.dirty ? '*' : ''})`)}` : '';
    console.log('');
    console.log(`  ${color.bold(result.project.name)}${git} ${color.gray('·')} ${color.gray(result.project.path)}`);
    console.log(color.gray(`  ${'─'.repeat(74)}`));
    console.log(`  ${statusBadge}   ${color.bold(`${v.blockingCount} blocking`)} ${color.gray('·')} score ${color.bold(`${v.score}/100`)} ${color.gray(`· ${plural(v.counts.total, 'finding')}`)}`);
    const counts = SEVERITY_ORDER.map((severity) => v.counts[severity] > 0
        ? SEVERITY_COLOR[severity](`${severity} ${v.counts[severity]}`)
        : color.gray(`${severity} 0`)).join(color.gray('  ·  '));
    console.log(`  ${counts}`);
    console.log(`  ${severityBar(v.counts, 40)}  ${color.gray(`${v.counts.proven} proven by execution`)}`);
    console.log('');
    if (v.reasons.length === 0) {
        console.log(`  ${color.green('✓')} ${v.headline}`);
    }
    else {
        console.log(`  ${color.bold(v.headline)}`);
    }
    for (const reason of v.reasons.slice(0, 10)) {
        const severity = SEVERITY_COLOR[reason.severity](SEVERITY_LABEL[reason.severity].padEnd(8));
        const status = reason.status === 'proven'
            ? color.green('proven')
            : reason.status === 'confirmed'
                ? color.yellow('confirmed')
                : color.gray('unverified');
        console.log('');
        console.log(`  ${severity} ${color.bold(reason.title)} ${color.gray(`×${reason.count}`)}  ${status}`);
        if (reason.locations.length) {
            console.log(`  ${color.gray('at ')} ${color.cyan(reason.locations.slice(0, 4).join(', '))}`);
        }
        console.log(`  ${color.gray('why')}  ${wrap(reason.why, 84, '       ')}`);
        console.log(`  ${color.gray('fix')}  ${wrap(reason.fix, 84, '       ')}`);
    }
    if (v.reasons.length > 10) {
        console.log(color.gray(`\n  … and ${v.reasons.length - 10} more blocking rules (see .shipcheck/findings.md)`));
    }
    const skipped = result.scanners.filter((s) => s.status !== 'ok');
    if (skipped.length) {
        console.log('');
        for (const scanner of skipped) {
            console.log(`  ${color.gray('•')} ${color.gray(`${scanner.name} ${scanner.status}`)} ${color.gray(scanner.detail ?? '')}`);
        }
    }
    if (v.policy.baselineCount || v.policy.ignoreCount) {
        const parts = [];
        if (v.policy.baselineCount)
            parts.push(`${v.policy.baselineCount} baselined`);
        if (v.policy.ignoreCount)
            parts.push(`${v.policy.ignoreCount} ignored`);
        console.log(`\n  ${color.gray(`accepted: ${parts.join(' · ')}`)}`);
    }
    console.log('');
    if (artifactsWritten) {
        console.log(color.gray(`  artifacts  SECURITY.md · .shipcheck/findings.md · .shipcheck/last-scan.json`));
    }
    console.log(color.gray(`  next       npx shipcheck prove --all   |   npx shipcheck serve`));
    console.log('');
}
/** SQLITE_BUSY (5) and SQLITE_BUSY_SNAPSHOT (262): another writer holds the lock. */
function isDatabaseBusy(error) {
    if (typeof error !== 'object' || error === null)
        return false;
    const errcode = 'errcode' in error ? error.errcode : undefined;
    if (errcode === 5 || errcode === 262)
        return true;
    return error instanceof Error && /database is locked|SQLITE_BUSY/.test(error.message);
}
async function persist(root, result, quiet = false) {
    const dataDir = process.env.SHIPCHECK_DATA_DIR
        ? path.resolve(process.env.SHIPCHECK_DATA_DIR)
        : path.join(root, '.shipcheck');
    const write = () => {
        const store = openStore(dataDir);
        try {
            recordScan(store, result);
        }
        finally {
            // Close even when the write throws, so a failed persist does not leak the handle.
            store.db.close();
        }
    };
    // Recording is best effort: a read-only checkout must still produce a verdict.
    // The failure is still reported, because "not registered yet" and "writes are
    // failing" look identical from the dashboard otherwise.
    let failure = null;
    try {
        write();
    }
    catch (error) {
        failure = error;
        if (isDatabaseBusy(error)) {
            await new Promise((resolve) => setTimeout(resolve, 100));
            try {
                write();
                failure = null;
            }
            catch (retryError) {
                failure = retryError;
            }
        }
    }
    if (failure !== null && !quiet) {
        const reason = failure instanceof Error ? failure.message : String(failure);
        console.error(color.yellow(`  dashboard persistence skipped: ${reason}`));
    }
}
async function scanCommand(root, flags) {
    const all = ['secrets', 'sast', 'sca', 'iac'];
    const enabled = all.filter((name) => !flags[`no-${name}`]);
    if (enabled.length === 0) {
        console.error('All scanners are disabled; nothing to do.');
        return 2;
    }
    const only = enabled.length === all.length ? undefined : [...enabled];
    const result = await runScan({
        root,
        offline: Boolean(flags.offline),
        osvUrl: envOsvUrl(),
        only,
        updateBaseline: Boolean(flags['update-baseline']),
        ignoreBaseline: Boolean(flags['no-baseline']),
        prove: !flags['no-prove'],
        history: flags['no-history'] ? false : undefined,
        writeReport: !flags['no-report'],
        log: flags.json || flags.quiet ? () => { } : (message) => console.log(color.gray(`  ${message}`)),
    });
    await persist(root, result, Boolean(flags.quiet));
    if (flags.json) {
        console.log(JSON.stringify(result, null, 2));
    }
    else if (flags.quiet) {
        console.log(`${result.verdict.status} — ${result.verdict.headline.split(' — ').slice(1).join(' — ') || result.verdict.headline}`);
    }
    else {
        printHuman(result, !flags['no-report']);
    }
    return result.verdict.status === 'SHIP' ? 0 : 1;
}
/* ------------------------------------------------------------------- prove */
async function proveCommand(root, positionals, flags) {
    const scanPath = path.join(root, '.shipcheck', 'last-scan.json');
    const result = await readScanArtifact(scanPath);
    if (!result) {
        console.error(`No scan found at ${path.relative(process.cwd(), scanPath)}. Run \`shipcheck scan\` first.`);
        return 2;
    }
    const candidates = result.proofCandidates ?? [];
    if (candidates.length === 0) {
        console.log(color.gray('No provable findings in the last scan (proofs only apply to tainted SAST sinks).'));
        return 0;
    }
    const filters = positionals.filter((p) => !p.startsWith('-'));
    const selected = filters.length
        ? candidates.filter((c) => filters.some((filter) => c.findingId.startsWith(filter)))
        : candidates;
    if (selected.length === 0) {
        console.error(`No proof candidates matched ${filters.join(', ')}.`);
        return 2;
    }
    const summary = await runProofs(root, result.findings, selected, (message) => {
        if (!flags.quiet)
            console.log(color.gray(`  ${message}`));
    });
    const config = await loadConfig(root);
    const baseline = flags['no-baseline'] ? null : await loadBaseline(root);
    applyPolicy(result.findings, config, baseline?.set ?? null, Boolean(baseline));
    result.verdict = computeVerdict({
        findings: result.findings,
        config,
        scanners: result.scanners,
        baselineEnabled: Boolean(baseline),
    });
    await refreshArtifacts(root, result);
    await persist(root, result, Boolean(flags.quiet));
    console.log('');
    console.log(`  ${color.bold('proofs')} ${summary.proven} passed · ${summary.failed} did not reproduce · ${summary.attempted} executed`);
    console.log(`  ${color.gray('harnesses')} .shipcheck/proofs/`);
    console.log(`  ${color.gray('verdict')} ${result.verdict.status} — ${result.verdict.headline.replace(/^(SHIP|NOT YET) — /, '')}`);
    console.log('');
    return summary.failed > 0 ? 1 : 0;
}
/* ------------------------------------------------------------------ report */
async function reportCommand(root, flags) {
    const from = typeof flags.from === 'string'
        ? path.resolve(process.cwd(), flags.from)
        : path.join(root, '.shipcheck', 'last-scan.json');
    const result = await readScanArtifact(from);
    if (!result) {
        console.error(`No scan found at ${displayPath(from)}. Run \`shipcheck scan\` first.`);
        return 2;
    }
    if (!flags.check) {
        await refreshArtifacts(root, result);
        console.log(color.green('✓') + ` wrote SECURITY.md and .shipcheck/findings.md`);
        console.log(color.gray(truncate(renderSecurity(result).split('\n')[2] ?? '', 100)));
        return 0;
    }
    const against = typeof flags.against === 'string'
        ? path.resolve(process.cwd(), flags.against)
        : path.join(root, 'SECURITY.md');
    const committed = await fs.readFile(against, 'utf8').catch(() => null);
    // Name the report rather than the file that was read: in CI `--against` points
    // at a copy of the committed report under the runner's temp directory.
    const label = 'SECURITY.md';
    if (committed === null) {
        console.log(color.gray(`${label} is not committed; nothing to compare.`));
        return 0;
    }
    const drift = securityReportDrift(committed, result);
    if (drift.differences === 0) {
        console.log(color.green('✓') + ` ${label} matches the latest scan`);
        return 0;
    }
    console.log(color.red('✗') +
        ` ${label} is stale — ${plural(drift.differences, 'line')} differ${drift.differences === 1 ? 's' : ''} from a fresh render`);
    for (const detail of drift.details)
        console.log(`  ${color.gray(detail.replace(/\n/g, '\n  '))}`);
    if (drift.differences > drift.details.length) {
        console.log(color.gray(`  …and ${drift.differences - drift.details.length} more.`));
    }
    console.log('');
    console.log(`  Refresh and commit it:`);
    console.log(color.gray(`    npx shipcheck scan && git add ${label}`));
    return 1;
}
/* ----------------------------------------------------------------- export */
/**
 * Write the last scan back out as plaintext, for a reviewer or an auditor who
 * should not need the key. The copy is still sensitive: it quotes redacted
 * credentials and source excerpts.
 */
async function exportCommand(root, flags) {
    const from = typeof flags.from === 'string'
        ? path.resolve(process.cwd(), flags.from)
        : path.join(root, '.shipcheck', 'last-scan.json');
    const result = await readScanArtifact(from);
    if (!result) {
        console.error(`No scan found at ${displayPath(from)}. Run \`shipcheck scan\` first.`);
        return 2;
    }
    const json = `${JSON.stringify(result, null, 2)}\n`;
    if (typeof flags.out !== 'string') {
        process.stdout.write(json);
        return 0;
    }
    const out = path.resolve(process.cwd(), flags.out);
    await writePrivateFile(out, json);
    console.log(color.green('✓') +
        ` wrote ${displayPath(out)} — ${plural(result.findings.length, 'finding')}, unencrypted (0600)`);
    return 0;
}
/* ------------------------------------------------------------------ rekey */
/** Move the artifacts and the database from `SHIPCHECK_KEY` to `SHIPCHECK_NEW_KEY`. */
async function rekeyCommand(root, flags) {
    const oldKey = encryptionKey();
    const newKey = process.env.SHIPCHECK_NEW_KEY;
    if (!oldKey || !newKey) {
        console.error(`${color.red('✗')} set SHIPCHECK_KEY to the current key and SHIPCHECK_NEW_KEY to the new one`);
        return 2;
    }
    if (oldKey === newKey) {
        console.error(`${color.red('✗')} SHIPCHECK_NEW_KEY must differ from SHIPCHECK_KEY`);
        return 2;
    }
    const dataDir = typeof flags['data-dir'] === 'string'
        ? path.resolve(flags['data-dir'])
        : process.env.SHIPCHECK_DATA_DIR
            ? path.resolve(process.env.SHIPCHECK_DATA_DIR)
            : path.join(root, '.shipcheck');
    const report = await rekeyStore(root, dataDir, oldKey, newKey);
    const total = report.rekeyed.length + report.encrypted.length;
    if (total === 0) {
        console.log(color.yellow('nothing to re-encrypt: no scan artifacts or database found'));
        return 0;
    }
    for (const file of report.rekeyed)
        console.log(color.gray(`  rekeyed   ${displayPath(file)}`));
    for (const file of report.encrypted)
        console.log(color.gray(`  encrypted ${displayPath(file)}`));
    console.log('');
    console.log(color.green('✓') + ` ${plural(total, 'file')} now use the new key`);
    console.log(color.gray('  set SHIPCHECK_KEY to the new key for future scans'));
    return 0;
}
/* ----------------------------------------------------------------- status */
function formatBytes(bytes) {
    if (bytes === 0)
        return '0 B';
    if (bytes < 1024)
        return `${bytes} B`;
    return `${(bytes / 1024).toFixed(1)} KB`;
}
function describeArtifact(label, file, root) {
    if (file.state === 'missing')
        return `${label} ${color.gray('missing')}`;
    const relative = path.relative(root, file.path).split(path.sep).join('/');
    const sealed = file.state === 'encrypted' ? color.green('encrypted') : color.yellow('plaintext');
    return `${label} ${relative} · ${sealed} · ${formatBytes(file.bytes)}`;
}
function statusLabel(name) {
    return color.gray(`${name.padEnd(10)} `);
}
async function statusCommand(root, flags) {
    const dataDir = typeof flags['data-dir'] === 'string'
        ? path.resolve(flags['data-dir'])
        : process.env.SHIPCHECK_DATA_DIR
            ? path.resolve(process.env.SHIPCHECK_DATA_DIR)
            : path.join(root, '.shipcheck');
    const report = await collectStatus(root, dataDir);
    if (flags.json) {
        console.log(JSON.stringify(report, null, 2));
        return 0;
    }
    const keyLine = report.keySet
        ? color.green('SHIPCHECK_KEY set')
        : report.artifacts.lastScan.state === 'encrypted'
            ? color.yellow('SHIPCHECK_KEY not set — last scan is encrypted and cannot be read')
            : color.yellow('SHIPCHECK_KEY not set');
    const storeLock = report.lock.held
        ? report.lock.alive
            ? color.yellow(`held by pid ${report.lock.pid}`)
            : color.gray(`stale lock from pid ${report.lock.pid ?? 'unknown'}`)
        : color.green('free');
    const scanLock = report.scanLock.held && report.scanLock.alive
        ? color.yellow(`scan running (pid ${report.scanLock.pid})`)
        : color.green('free');
    console.log('');
    console.log(`  ${color.bold('shipcheck status')}`);
    console.log(`  ${statusLabel('root')}${report.root}`);
    console.log(`  ${statusLabel('encryption')}${keyLine}`);
    console.log(`  ${statusLabel('store lock')}${storeLock}`);
    console.log(`  ${statusLabel('scan lock')}${scanLock}`);
    console.log(`  ${describeArtifact(statusLabel('last scan'), report.artifacts.lastScan, report.root)}`);
    if (report.lastScan) {
        console.log(`              ${report.lastScan.verdict} · ${plural(report.lastScan.findings, 'finding')} · finished ${report.lastScan.finishedAt}`);
    }
    else if (report.lastScanError) {
        console.log(`              ${color.gray(report.lastScanError)}`);
    }
    console.log(`  ${describeArtifact(statusLabel('findings'), report.artifacts.findings, report.root)}`);
    console.log(`  ${describeArtifact(statusLabel('report'), report.artifacts.security, report.root)}`);
    console.log(`  ${describeArtifact(statusLabel('database'), report.artifacts.database, report.root)}`);
    console.log(`  ${statusLabel('proofs')}${plural(report.artifacts.proofs, 'harness', 'harnesses')}`);
    console.log(`  ${statusLabel('baseline')}${report.artifacts.baseline ? 'present' : color.gray('absent')}`);
    console.log('');
    if (report.keySet) {
        console.log(color.gray('  rotate with: SHIPCHECK_KEY=<current> SHIPCHECK_NEW_KEY=<new> shipcheck rekey'));
    }
    console.log('');
    return 0;
}
/* ------------------------------------------------------------------- init */
async function initCommand(root) {
    const existing = await loadConfig(root);
    if (existing.configPath) {
        console.log(`Config already exists: ${path.relative(process.cwd(), existing.configPath)}`);
        return 0;
    }
    const config = emptyConfig(existing.project, path.join(root, 'shipcheck.config.json'));
    config.raw = starterConfig(existing.project);
    const file = await saveConfig(root, config);
    await fs.mkdir(path.join(root, '.shipcheck'), { recursive: true });
    const gitignorePath = path.join(root, '.gitignore');
    try {
        const current = await fs.readFile(gitignorePath, 'utf8').catch(() => '');
        if (!current.includes('.shipcheck')) {
            const suffix = `${current.endsWith('\n') || current === '' ? '' : '\n'}\n# shipcheck scan artifacts\n.shipcheck/*\n!.shipcheck/baseline.json\n`;
            await fs.writeFile(gitignorePath, current + suffix, 'utf8');
        }
    }
    catch (error) {
        // Non-fatal, but the "wrote shipcheck.config.json" message above would
        // otherwise imply the artifacts are ignored when they are not.
        console.error(color.yellow(`  could not add .shipcheck/* to .gitignore: ${error instanceof Error ? error.message : String(error)}`));
    }
    console.log(`
  ${color.green('✓')} wrote ${color.cyan(displayPath(file))}

  ${color.bold('Next')}
    ${color.gray('$')} npx shipcheck            # scan + verdict
    ${color.gray('$')} npx shipcheck serve      # dashboard at http://127.0.0.1:4173

  Policy lives in ${color.cyan('shipcheck.config.json')}:
    ${color.gray('blockOn')}      severities that turn the verdict into NOT YET
    ${color.gray('ignore')}       accepted findings, each with a written reason
    ${color.gray('suspectedBlocks')}  whether unproven heuristics can block (default: false)

  Dropping into an existing repo? Baseline today's findings so only new
  problems block:
    ${color.gray('$')} npx shipcheck scan --update-baseline
`);
    return 0;
}
/* ----------------------------------------------------------------- policy */
async function policyCommand(root) {
    const config = await loadConfig(root);
    console.log(`  ${color.bold('project')}  ${config.project}`);
    console.log(`  ${color.gray('config ')}  ${config.configPath ? displayPath(config.configPath) : color.gray('none (defaults)')}`);
    console.log(`  ${color.gray('blockOn')}  ${config.policy.blockOn.join(', ') || 'nothing'}`);
    console.log(`  ${color.gray('minSeverity')}  ${config.policy.minSeverity}`);
    console.log(`  ${color.gray('suspectedBlocks')}  ${config.policy.suspectedBlocks}`);
    console.log(`  ${color.gray('ignored')}  ${config.policy.ignore.length} rule${config.policy.ignore.length === 1 ? '' : 's'}`);
    for (const rule of config.policy.ignore) {
        const scope = [...(rule.rules ?? []), ...(rule.paths ?? [])].join(' ') || 'everything';
        const expiry = rule.expires ? color.yellow(`expires ${rule.expires}`) : color.green('permanent');
        console.log(`    ${color.gray('•')} ${scope} — ${rule.reason} ${color.gray('(')}${expiry}${color.gray(')')}`);
    }
    return 0;
}
/* ------------------------------------------------------------------ serve */
async function registerProject(root, store, log, force = false) {
    const existing = findProjectIdByPath(store, root);
    if (existing && !force)
        return;
    log(`scanning ${root}`);
    const result = await runScan({
        root,
        offline: envFlag('SHIPCHECK_OFFLINE') === true,
        osvUrl: envOsvUrl(),
        updateBaseline: false,
        ignoreBaseline: false,
        log: () => { },
    });
    recordScan(store, result);
    log(`registered ${result.project.name}: ${result.verdict.status}`);
}
const PROJECT_MARKERS = [
    'package.json',
    'package-lock.json',
    'pnpm-lock.yaml',
    'yarn.lock',
    'bun.lockb',
    'Cargo.toml',
    'go.mod',
    'requirements.txt',
    'pyproject.toml',
    '.git',
];
async function looksLikeProjectDir(dir) {
    for (const marker of PROJECT_MARKERS) {
        const exists = await fs
            .access(path.join(dir, marker))
            .then(() => true)
            .catch(() => false);
        if (exists)
            return true;
    }
    return false;
}
const LOOPBACK_HOSTS = new Set(['localhost', '::1', '[::1]']);
function isLoopbackHost(host) {
    const value = host.trim().toLowerCase();
    return LOOPBACK_HOSTS.has(value) || /^127(\.\d{1,3}){3}$/.test(value);
}
async function serveCommand(target, flags, explicitTarget) {
    const host = String(flags.host ?? process.env.SHIPCHECK_HOST ?? '127.0.0.1');
    const rawPort = flags.port ?? envPort('SHIPCHECK_PORT') ?? 4173;
    const port = Number(rawPort);
    // A port with no value used to become 1 and a non-number became NaN; both
    // surfaced later as an unrelated listen failure.
    if (!Number.isInteger(port) || port < 0 || port > 65535) {
        console.error(`${color.red('✗')} --port must be an integer between 0 and 65535, got ${JSON.stringify(rawPort)}`);
        return 2;
    }
    // Exposing the dashboard beyond this host is a deliberate act: it serves scan
    // results and can write ignore rules into every registered project. A
    // non-loopback bind needs both an explicit flag and a shared secret.
    const remote = !isLoopbackHost(host);
    if (remote && !flags['allow-remote']) {
        console.error(`${color.red('✗')} --host ${host} is not loopback; pass --allow-remote to expose the dashboard`);
        return 2;
    }
    const token = (process.env.SHIPCHECK_TOKEN ?? '').trim() || undefined;
    if (remote && token === undefined) {
        console.error(`${color.red('✗')} refusing to bind ${host} without SHIPCHECK_TOKEN — set a shared secret or use --host 127.0.0.1`);
        return 2;
    }
    const dataDir = flags['data-dir']
        ? path.resolve(String(flags['data-dir']))
        : process.env.SHIPCHECK_DATA_DIR
            ? path.resolve(process.env.SHIPCHECK_DATA_DIR)
            : path.join(target, '.shipcheck');
    const store = openStore(dataDir);
    const log = (message) => console.log(color.gray(`  ${message}`));
    const roots = new Set();
    if (explicitTarget)
        roots.add(target);
    if (typeof flags.register === 'string') {
        const base = path.resolve(String(flags.register));
        // `--register` means "the projects inside this folder", not the folder.
        // This keeps a compose deployment from registering the app image itself.
        if (await looksLikeProjectDir(base))
            roots.add(base);
        const entries = await fs.readdir(base, { withFileTypes: true }).catch(() => []);
        for (const entry of entries) {
            if (!entry.isDirectory() || entry.name.startsWith('.'))
                continue;
            const child = path.join(base, entry.name);
            if (await looksLikeProjectDir(child))
                roots.add(child);
        }
    }
    if (!explicitTarget && typeof flags.register !== 'string')
        roots.add(target);
    for (const root of roots) {
        const stat = await fs.stat(root).catch(() => null);
        if (!stat?.isDirectory()) {
            log(`skip ${root} — not a directory`);
            continue;
        }
        try {
            await registerProject(root, store, log, Boolean(flags.rescan));
        }
        catch (error) {
            console.error(color.yellow(`  could not register ${root}: ${error instanceof Error ? error.message : String(error)}`));
        }
    }
    const running = await startServer({ store, host, port, token, registerRoots: [...roots] });
    console.log('');
    console.log(`  ${color.bgGreen(' shipcheck ')} ${color.bold('dashboard')}  ${color.cyan(running.url)}`);
    console.log(color.gray(`  bind ${host}:${port} · ${token === undefined ? 'no token (loopback only)' : 'token required'}`));
    console.log(color.gray(`  data ${dataDir}`));
    console.log(color.gray('  no telemetry, no outbound calls except OSV when scanning'));
    console.log('');
    // Close the listener and the SQLite handle on the way out. Without this the
    // process dies mid-request with WAL files and prepared statements open.
    let shuttingDown = false;
    const shutdown = async (signal) => {
        if (shuttingDown)
            return;
        shuttingDown = true;
        console.log('');
        console.log(color.gray(`  ${signal} received — closing dashboard`));
        try {
            const closed = running.close();
            running.server.closeAllConnections();
            await closed;
        }
        catch (error) {
            console.error(color.yellow(`  could not close the listener: ${error instanceof Error ? error.message : String(error)}`));
        }
        try {
            store.db.close();
        }
        catch (error) {
            console.error(color.yellow(`  could not close the database: ${error instanceof Error ? error.message : String(error)}`));
        }
        process.exit(0);
    };
    process.once('SIGINT', () => {
        void shutdown('SIGINT');
    });
    process.once('SIGTERM', () => {
        void shutdown('SIGTERM');
    });
    await new Promise(() => {
        /* keep the server process alive until a signal arrives */
    });
    return 0;
}
/* ------------------------------------------------------------------- main */
async function main() {
    // Environment is configuration too: validate it once, up front, so a bad value
    // is reported with the variable's name instead of as a listen/scan mystery.
    try {
        validateEnvironment();
    }
    catch (error) {
        console.error(`${color.red('✗')} ${error instanceof Error ? error.message : String(error)}`);
        return 2;
    }
    const parsed = parseArgs(process.argv.slice(2));
    const flags = parsed.flags;
    if (flags.help || parsed.command === 'help') {
        printHelp();
        return 0;
    }
    if (flags.version || parsed.command === 'version') {
        console.log(VERSION);
        return 0;
    }
    if (parsed.errors.length > 0) {
        for (const problem of parsed.errors)
            console.error(`${color.red('✗')} ${problem}`);
        console.error(color.gray('  run `shipcheck --help` for usage'));
        return 2;
    }
    const cwd = typeof flags.C === 'string' ? path.resolve(String(flags.C)) : process.cwd();
    const target = parsed.positionals[0] ? path.resolve(cwd, parsed.positionals[0]) : cwd;
    switch (parsed.command) {
        case 'scan':
            return scanCommand(target, flags);
        case 'init':
            return initCommand(target);
        case 'prove': {
            // `shipcheck prove 4f1c9a` is a finding filter, not a directory. Only treat
            // the first positional as a target when it is an existing directory.
            const first = parsed.positionals[0];
            const firstIsDir = first ? Boolean((await fs.stat(path.resolve(cwd, first)).catch(() => null))?.isDirectory()) : false;
            const proveRoot = firstIsDir && first ? path.resolve(cwd, first) : cwd;
            const filters = firstIsDir ? parsed.positionals.slice(1) : parsed.positionals;
            return proveCommand(proveRoot, filters, flags);
        }
        case 'report':
            return reportCommand(target, flags);
        case 'export':
            return exportCommand(target, flags);
        case 'rekey':
            return rekeyCommand(target, flags);
        case 'status':
            return statusCommand(target, flags);
        case 'policy':
            return policyCommand(target);
        case 'serve':
        case 'dashboard':
            return serveCommand(target, flags, Boolean(parsed.positionals[0]));
        default:
            console.error(`Unknown command: ${parsed.command}`);
            printHelp();
            return 2;
    }
}
main()
    .then((code) => {
    process.exitCode = code;
})
    .catch((error) => {
    console.error('');
    console.error(color.red('shipcheck failed:'));
    console.error(error instanceof Error ? error.message : String(error));
    if (envFlag('SHIPCHECK_DEBUG') === true) {
        console.error(error instanceof Error ? error.stack : '');
    }
    process.exitCode = 2;
});
