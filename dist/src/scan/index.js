import path from 'node:path';
import { loadConfig } from '../config.js';
import { runProofs } from '../prove.js';
import { withArtifactLock } from '../store/lock.js';
import { applyPolicy, computeVerdict } from '../verdict.js';
import { writeArtifacts } from '../report/markdown.js';
import { ensureDir, fingerprint, isJsonObject, isSeverity, JsonFileError, jsonObject, readJsonFile, shortId, walkFiles, writeFile, } from '../util.js';
import { asScanId } from '../types.js';
import { scanSecrets } from './secrets.js';
import { scanSast } from './sast.js';
import { scanSca } from './sca.js';
import { scanIac } from './iac.js';
export const BASELINE_FILE = '.shipcheck/baseline.json';
export async function loadBaseline(root) {
    const file = path.join(root, BASELINE_FILE);
    const data = await readJsonFile(file);
    if (data === null)
        return null;
    const record = jsonObject(data, file);
    const list = record.fingerprints;
    if (list !== undefined && !Array.isArray(list)) {
        // A baseline we cannot read must not silently become "nothing baselined":
        // that flips accepted findings back on, which is safe, but it also hides
        // that the file is corrupt.
        throw new JsonFileError(file, 'has a fingerprints value that is not an array');
    }
    const fingerprints = [];
    if (Array.isArray(list)) {
        for (const entry of list) {
            if (typeof entry !== 'string') {
                throw new JsonFileError(file, 'has a non-string entry in fingerprints');
            }
            fingerprints.push(entry);
        }
    }
    const createdAt = typeof record.createdAt === 'string' ? record.createdAt : undefined;
    return { set: new Set(fingerprints), createdAt };
}
export async function saveBaseline(root, findings) {
    const fingerprints = findings.filter((f) => !f.ignored).map((f) => f.id);
    const target = path.join(root, BASELINE_FILE);
    await writeFile(target, `${JSON.stringify({ createdAt: new Date().toISOString(), fingerprints }, null, 2)}\n`);
    return target;
}
export async function runScan(options) {
    // The dashboard and the CLI scan the same tree; serialise the artifact writes.
    return withArtifactLock(path.resolve(options.root), () => runScanLocked(options));
}
async function runScanLocked(options) {
    const root = path.resolve(options.root);
    const startedAt = new Date();
    const config = await loadConfig(root, { osvUrl: options.osvUrl });
    if (options.history === false)
        config.scan.gitHistory = false;
    const progress = (message) => {
        options.onProgress?.(message);
    };
    let indexPromise = null;
    const ensureIndex = () => {
        indexPromise ??= walkFiles(root, {
            ignore: config.scan.ignore,
            maxFileSizeKb: config.scan.maxFileSizeKb,
            maxFiles: config.scan.maxFiles,
        });
        return indexPromise;
    };
    const ctx = {
        root,
        config,
        log: (message) => {
            if (options.log)
                options.log(message);
        },
        files: async () => (await ensureIndex()).files,
    };
    const wanted = (name) => !options.only || options.only.includes(name);
    const entries = [];
    if (!wanted('secrets')) {
        entries.push({ name: 'secrets', run: async () => skipped('disabled for this run') });
    }
    else if (!config.scan.secrets) {
        entries.push({ name: 'secrets', run: async () => skipped('disabled in config (scan.secrets: false)') });
    }
    else {
        entries.push({ name: 'secrets', run: () => scanSecrets(ctx) });
    }
    if (!wanted('sast')) {
        entries.push({ name: 'sast', run: async () => skipped('disabled for this run') });
    }
    else if (!config.scan.sast) {
        entries.push({ name: 'sast', run: async () => skipped('disabled in config (scan.sast: false)') });
    }
    else {
        entries.push({ name: 'sast', run: () => scanSast(ctx) });
    }
    if (!wanted('iac')) {
        entries.push({ name: 'iac', run: async () => skipped('disabled for this run') });
    }
    else if (!config.scan.iac) {
        entries.push({ name: 'iac', run: async () => skipped('disabled in config (scan.iac: false)') });
    }
    else {
        entries.push({ name: 'iac', run: () => scanIac(ctx) });
    }
    if (!wanted('sca')) {
        entries.push({ name: 'sca', run: async () => skipped('disabled for this run') });
    }
    else if (!config.scan.sca) {
        entries.push({ name: 'sca', run: async () => skipped('disabled in config (scan.sca: false)') });
    }
    else if (options.offline) {
        entries.push({
            name: 'sca',
            run: async () => skipped('offline: dependency audit skipped explicitly (--offline)'),
        });
    }
    else {
        entries.push({ name: 'sca', run: () => scanSca(ctx) });
    }
    const results = [];
    const findings = [];
    const candidates = [];
    let index = { files: [], skipped: 0, truncated: false };
    for (const entry of entries) {
        progress(`running ${entry.name}`);
        const start = Date.now();
        try {
            const result = await entry.run();
            results.push({
                name: entry.name,
                status: result.status,
                detail: result.detail,
                findings: result.findings.length,
                durationMs: Date.now() - start,
            });
            findings.push(...result.findings);
            if (result.proofCandidates)
                candidates.push(...result.proofCandidates);
        }
        catch (error) {
            results.push({
                name: entry.name,
                status: 'error',
                detail: error instanceof Error ? error.message : String(error),
                findings: 0,
                durationMs: Date.now() - start,
            });
        }
    }
    try {
        index = await ensureIndex();
    }
    catch (error) {
        results.push({
            name: 'secrets',
            status: 'error',
            detail: `file walk failed: ${error instanceof Error ? error.message : String(error)}`,
            findings: 0,
            durationMs: 0,
        });
    }
    const baselineInfo = options.ignoreBaseline ? null : await loadBaseline(root);
    const baselineEnabled = Boolean(baselineInfo);
    // Annotate ignores/baseline before proofs so we do not spend time proving
    // findings a human already accepted.
    applyPolicy(findings, config, baselineInfo?.set ?? null, baselineEnabled);
    progress(`running proofs (${candidates.length} candidate${candidates.length === 1 ? '' : 's'})`);
    if (options.prove !== false && candidates.length > 0) {
        try {
            await runProofs(root, findings, candidates, (message) => {
                if (options.log)
                    options.log(message);
            });
        }
        catch (error) {
            results.push({
                name: 'sast',
                status: 'error',
                detail: `proof runner failed: ${error instanceof Error ? error.message : String(error)}`,
                findings: 0,
                durationMs: 0,
            });
        }
    }
    applyPolicy(findings, config, baselineInfo?.set ?? null, baselineEnabled);
    const stats = {
        filesScanned: index.files.length,
        filesSkipped: index.skipped,
        bytesScanned: index.files.reduce((total, file) => total + file.size, 0),
    };
    const verdict = computeVerdict({
        findings,
        config,
        scanners: results,
        baselineEnabled,
    });
    const finishedAt = new Date();
    const git = await import('../util.js').then(({ gitInfo }) => gitInfo(root));
    const result = {
        schemaVersion: 1,
        id: asScanId(`${startedAt.toISOString().replace(/[-:.TZ]/g, '').slice(0, 14)}-${shortId()}`),
        startedAt: startedAt.toISOString(),
        finishedAt: finishedAt.toISOString(),
        durationMs: finishedAt.getTime() - startedAt.getTime(),
        project: {
            name: config.project,
            path: root,
            git,
        },
        verdict,
        findings,
        scanners: results,
        stats,
        configPath: config.configPath ? path.relative(root, config.configPath).split(path.sep).join('/') : null,
        options: {
            offline: options.offline,
            sca: config.scan.sca && !options.offline,
            usedBaseline: baselineEnabled,
            baselineUpdated: false,
        },
        proofCandidates: candidates,
    };
    if (options.updateBaseline) {
        await saveBaseline(root, findings);
        result.options.baselineUpdated = true;
    }
    if (options.writeReport !== false) {
        await writeArtifacts(root, result);
    }
    return result;
}
function skipped(detail) {
    return { status: 'skipped', detail, findings: [] };
}
/** Regenerate the repo artifacts (last-scan.json, findings.md, SECURITY.md). */
export async function refreshArtifacts(root, result) {
    await withArtifactLock(path.resolve(root), () => writeArtifacts(path.resolve(root), result));
}
export async function ensureShipcheckDir(root) {
    const dir = path.join(root, '.shipcheck');
    await ensureDir(dir);
    return dir;
}
/* ------------------------------------------------ reading scan artifacts */
/**
 * Read an artifact written by `runScan` (or by an older shipcheck).
 * `parseScanResult` checks the fields the CLI, the verdict and the report
 * renderer dereference, so a stale schema fails with a sentence naming the
 * file instead of a `TypeError` deep inside a renderer.
 */
export async function readScanArtifact(file) {
    const data = await readJsonFile(file);
    if (data === null)
        return null;
    return parseScanResult(data, file);
}
export function parseScanResult(value, file) {
    const record = jsonObject(value, file);
    if (record.schemaVersion !== 1) {
        throw new JsonFileError(file, `has schemaVersion ${JSON.stringify(record.schemaVersion ?? null)}; this build reads 1`);
    }
    const project = record.project;
    if (!isJsonObject(project) || typeof project.name !== 'string' || typeof project.path !== 'string') {
        throw new JsonFileError(file, 'has no project name/path');
    }
    const verdict = record.verdict;
    if (!isJsonObject(verdict) || (verdict.status !== 'SHIP' && verdict.status !== 'NOT YET')) {
        throw new JsonFileError(file, 'has no SHIP / NOT YET verdict');
    }
    if (!Array.isArray(record.findings)) {
        throw new JsonFileError(file, 'has no findings array');
    }
    record.findings.forEach((finding, index) => validateFinding(finding, file, index));
    if (!Array.isArray(record.scanners)) {
        throw new JsonFileError(file, 'has no scanners array');
    }
    if (record.proofCandidates !== undefined && !Array.isArray(record.proofCandidates)) {
        throw new JsonFileError(file, 'has a proofCandidates value that is not an array');
    }
    // Those are the fields consumers rely on; the rest is this package's own
    // output and is covered by the schemaVersion check above.
    return value;
}
function validateFinding(value, file, index) {
    const where = `findings[${index}]`;
    if (!isJsonObject(value))
        throw new JsonFileError(file, `${where} is not an object`);
    for (const key of ['id', 'ruleId', 'title', 'message', 'why', 'fix']) {
        if (typeof value[key] !== 'string') {
            throw new JsonFileError(file, `${where}.${key} is missing or not a string`);
        }
    }
    if (typeof value.severity !== 'string' || !isSeverity(value.severity)) {
        throw new JsonFileError(file, `${where}.severity is not one of critical/high/medium/low/info`);
    }
    if (!Array.isArray(value.evidence)) {
        throw new JsonFileError(file, `${where}.evidence is not an array`);
    }
    if (typeof value.blocking !== 'boolean') {
        throw new JsonFileError(file, `${where}.blocking is not a boolean`);
    }
}
export { fingerprint };
