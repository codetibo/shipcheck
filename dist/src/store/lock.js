/**
 * One-process-at-a-time guard for an encrypted data directory.
 *
 * With `SHIPCHECK_KEY` the live database is a temporary plaintext copy that is
 * flushed back as an envelope after every recorded scan. Two processes doing
 * that at once would each overwrite the other's snapshot, and `rekey` would be
 * silently undone by the next scan from a dashboard started under the old key.
 * Plaintext mode keeps SQLite's own concurrency: nothing here runs for it.
 *
 * Ownership is the pid in the lock file, not an in-process flag, so a process
 * that opens and closes several stores (or rotates after recording) is
 * re-entrant while a different live pid still blocks.
 */
import fs from 'node:fs';
import path from 'node:path';
const LOCK_FILE = 'shipcheck.lock';
function readPid(file) {
    try {
        const parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
        return typeof parsed.pid === 'number' && Number.isInteger(parsed.pid) ? parsed.pid : null;
    }
    catch {
        // An unreadable lock is treated as stale: blocking forever is worse than a
        // possible missed collision.
        return null;
    }
}
function isAlive(pid) {
    if (pid === process.pid)
        return true;
    try {
        process.kill(pid, 0);
        return true;
    }
    catch (error) {
        // EPERM means the process exists but belongs to another user.
        return error.code === 'EPERM';
    }
}
/**
 * Take the data directory's lock, or throw when another live process holds it.
 */
export function claimStoreLock(dataDir) {
    const file = path.join(dataDir, LOCK_FILE);
    fs.mkdirSync(dataDir, { recursive: true });
    for (let attempt = 0; attempt < 2; attempt++) {
        try {
            fs.writeFileSync(file, `${JSON.stringify({ pid: process.pid, since: new Date().toISOString() })}\n`, {
                mode: 0o600,
                flag: 'wx',
            });
            process.once('exit', () => {
                try {
                    fs.unlinkSync(file);
                }
                catch {
                    /* exit-time cleanup is best effort */
                }
            });
            return;
        }
        catch (error) {
            if (error.code !== 'EEXIST')
                throw error;
            const pid = readPid(file);
            // Our own earlier open in this process: the lock is already held.
            if (pid === process.pid)
                return;
            if (pid !== null && isAlive(pid)) {
                throw new Error(`${path.join(dataDir, 'shipcheck.db')} is in use by pid ${pid}; stop that process and retry`);
            }
            // Stale lock: take it over.
            try {
                fs.unlinkSync(file);
            }
            catch {
                /* another process removed it first */
            }
        }
    }
    throw new Error(`could not take the data directory lock ${file}; remove it if no shipcheck process is running`);
}
