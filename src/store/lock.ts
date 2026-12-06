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
const ARTIFACT_LOCK = 'scan.lock';

/** Per-root nesting depth in this process, so a scan that proves does not release early. */
const artifactDepth = new Map<string, number>();

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function readLockFile(file: string): { pid: number | null; since: string | null } {
  try {
    const parsed = JSON.parse(fs.readFileSync(file, 'utf8')) as { pid?: unknown; since?: unknown };
    return {
      pid: typeof parsed.pid === 'number' && Number.isInteger(parsed.pid) ? parsed.pid : null,
      since: typeof parsed.since === 'string' ? parsed.since : null,
    };
  } catch {
    return { pid: null, since: null };
  }
}

/**
 * Serialise writers of a repository's `.shipcheck` artifacts (scan, prove,
 * report) across processes. Both the CLI and the dashboard scan the same files,
 * so without this a dashboard rescan and a CI scan can interleave `last-scan`,
 * `findings.md` and `SECURITY.md`.
 *
 * The caller may already hold the lock in this process (a scan that runs
 * proofs): nesting is counted, and only the outermost call removes the file.
 */
export async function withArtifactLock<T>(
  root: string,
  run: () => Promise<T>,
  waitMs = 30_000,
): Promise<T> {
  const file = path.join(root, '.shipcheck', ARTIFACT_LOCK);
  const nested = artifactDepth.get(file) ?? 0;
  if (nested > 0) {
    artifactDepth.set(file, nested + 1);
    try {
      return await run();
    } finally {
      artifactDepth.set(file, nested);
    }
  }

  fs.mkdirSync(path.dirname(file), { recursive: true });
  const started = Date.now();
  for (;;) {
    try {
      fs.writeFileSync(file, `${JSON.stringify({ pid: process.pid, since: new Date().toISOString() })}\n`, {
        mode: 0o600,
        flag: 'wx',
      });
      break;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error;
      const { pid } = readLockFile(file);
      if (pid === process.pid) break; // a lock this process already owns
      if (pid !== null && isAlive(pid)) {
        if (Date.now() - started >= waitMs) {
          throw new Error(`another shipcheck process is scanning ${root} (pid ${pid}); try again when it finishes`);
        }
        await sleep(250);
        continue;
      }
      try {
        fs.unlinkSync(file);
      } catch {
        /* another process removed the stale lock first */
      }
    }
  }

  artifactDepth.set(file, 1);
  try {
    return await run();
  } finally {
    artifactDepth.delete(file);
    try {
      fs.unlinkSync(file);
    } catch {
      /* already gone */
    }
  }
}

/** Read (never take) the artifact lock that a running scan holds. */
export function artifactLockStatus(root: string): LockStatus {
  const file = path.join(root, '.shipcheck', ARTIFACT_LOCK);
  if (!fs.existsSync(file)) return { path: file, held: false, pid: null, alive: false, since: null };
  const { pid, since } = readLockFile(file);
  return { path: file, held: true, pid, alive: pid !== null && isAlive(pid), since };
}

export interface LockStatus {
  path: string;
  /** The lock file exists, so some process owns (or owned) the directory. */
  held: boolean;
  pid: number | null;
  /** Whether a lock exists and its pid is still running. */
  alive: boolean;
  since: string | null;
}

/** Read the lock without taking it, for `shipcheck status`. */
export function storeLockStatus(dataDir: string): LockStatus {
  const file = path.join(dataDir, LOCK_FILE);
  if (!fs.existsSync(file)) return { path: file, held: false, pid: null, alive: false, since: null };
  const { pid, since } = readLockFile(file);
  return { path: file, held: true, pid, alive: pid !== null && isAlive(pid), since };
}

function readPid(file: string): number | null {
  try {
    const parsed = JSON.parse(fs.readFileSync(file, 'utf8')) as { pid?: unknown };
    return typeof parsed.pid === 'number' && Number.isInteger(parsed.pid) ? parsed.pid : null;
  } catch {
    // An unreadable lock is treated as stale: blocking forever is worse than a
    // possible missed collision.
    return null;
  }
}

function isAlive(pid: number): boolean {
  if (pid === process.pid) return true;
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    // EPERM means the process exists but belongs to another user.
    return (error as NodeJS.ErrnoException).code === 'EPERM';
  }
}

/**
 * Take the data directory's lock, or throw when another live process holds it.
 */
export function claimStoreLock(dataDir: string): void {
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
        } catch {
          /* exit-time cleanup is best effort */
        }
      });
      return;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error;
      const pid = readPid(file);
      // Our own earlier open in this process: the lock is already held.
      if (pid === process.pid) return;
      if (pid !== null && isAlive(pid)) {
        throw new Error(
          `${path.join(dataDir, 'shipcheck.db')} is in use by pid ${pid}; stop that process and retry`,
        );
      }
      // Stale lock: take it over.
      try {
        fs.unlinkSync(file);
      } catch {
        /* another process removed it first */
      }
    }
  }
  throw new Error(`could not take the data directory lock ${file}; remove it if no shipcheck process is running`);
}
