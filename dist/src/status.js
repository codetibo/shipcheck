/**
 * Read-only snapshot of a repository's shipcheck state: whether the key is set
 * and what is actually on disk (encrypted, plaintext or missing), which process
 * holds the data directory, and whether the last scan can be read with the key
 * this process has.
 *
 * Nothing here writes or claims anything, so `shipcheck status` is safe to run
 * next to a dashboard.
 */
import fs from 'node:fs/promises';
import path from 'node:path';
import { encryptionKey, isEncrypted } from './crypto.js';
import { readScanArtifact } from './scan/index.js';
import { artifactLockStatus, storeLockStatus } from './store/lock.js';
async function firstBytes(file, length) {
    const handle = await fs.open(file, 'r');
    try {
        const buffer = Buffer.alloc(length);
        const { bytesRead } = await handle.read(buffer, 0, length, 0);
        return buffer.subarray(0, bytesRead);
    }
    finally {
        await handle.close();
    }
}
export async function describeFile(file) {
    let stat;
    try {
        stat = await fs.stat(file);
    }
    catch {
        return { path: file, state: 'missing', bytes: 0, modifiedAt: null };
    }
    let state = 'plaintext';
    try {
        state = isEncrypted(await firstBytes(file, 8)) ? 'encrypted' : 'plaintext';
    }
    catch {
        // Unreadable is closer to plaintext than to a decryptable envelope.
        state = 'plaintext';
    }
    return { path: file, state, bytes: stat.size, modifiedAt: stat.mtime.toISOString() };
}
export async function collectStatus(root, dataDir) {
    const resolvedRoot = path.resolve(root);
    const dir = path.join(resolvedRoot, '.shipcheck');
    const lastScanPath = path.join(dir, 'last-scan.json');
    const [lastScan, findings, security, database] = await Promise.all([
        describeFile(lastScanPath),
        describeFile(path.join(dir, 'findings.md')),
        describeFile(path.join(resolvedRoot, 'SECURITY.md')),
        describeFile(path.join(dataDir, 'shipcheck.db')),
    ]);
    let proofs = 0;
    try {
        proofs = (await fs.readdir(path.join(dir, 'proofs'), { withFileTypes: true })).filter((entry) => entry.isFile()).length;
    }
    catch {
        proofs = 0;
    }
    const baseline = await fs
        .stat(path.join(dir, 'baseline.json'))
        .then(() => true)
        .catch(() => false);
    const report = {
        root: resolvedRoot,
        dataDir: path.resolve(dataDir),
        keySet: encryptionKey() !== null,
        lock: storeLockStatus(dataDir),
        scanLock: artifactLockStatus(resolvedRoot),
        artifacts: { lastScan, findings, security, database, proofs, baseline },
        lastScan: null,
        lastScanError: null,
    };
    if (lastScan.state !== 'missing') {
        try {
            const result = await readScanArtifact(lastScanPath);
            if (result) {
                report.lastScan = {
                    verdict: result.verdict.status,
                    findings: result.findings.length,
                    finishedAt: result.finishedAt,
                };
            }
        }
        catch (error) {
            report.lastScanError = error instanceof Error ? error.message : String(error);
        }
    }
    return report;
}
