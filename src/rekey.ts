/**
 * Re-encrypt the at-rest artifacts under a new `SHIPCHECK_KEY`.
 *
 * Everything is read and verified first, then written, so a wrong old key or a
 * file that is not what it claims aborts before any artifact is touched. A file
 * that is still plaintext (written before the key was set) is simply encrypted
 * with the new key, which makes this a one-command migration too.
 */
import { randomBytes } from 'node:crypto';
import { existsSync } from 'node:fs';
import fs from 'node:fs/promises';
import path from 'node:path';
import { CryptoError, decrypt, encrypt, isEncrypted } from './crypto.js';
import { claimStoreLock } from './store/lock.js';

const SQLITE_HEADER = Buffer.from('SQLite format 3\0', 'latin1');

export interface RekeyReport {
  /** Envelopes that were rewritten under the new key. */
  rekeyed: string[];
  /** Plaintext files that are now encrypted. */
  encrypted: string[];
  /** Expected artifacts that do not exist (nothing to do for them). */
  absent: string[];
}

async function listDir(dir: string): Promise<string[]> {
  try {
    const entries = await fs.readdir(dir, { withFileTypes: true });
    return entries.filter((entry) => entry.isFile()).map((entry) => path.join(dir, entry.name)).sort();
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return [];
    throw error;
  }
}

export async function rekeyStore(
  root: string,
  dataDir: string,
  oldKey: string,
  newKey: string,
): Promise<RekeyReport> {
  const shipcheckDir = path.join(root, '.shipcheck');
  const files = [
    path.join(shipcheckDir, 'last-scan.json'),
    path.join(shipcheckDir, 'findings.md'),
    ...(await listDir(path.join(shipcheckDir, 'proofs'))),
    path.join(dataDir, 'shipcheck.db'),
  ];

  // Refuse while an encrypted dashboard (or another scan) is holding the data
  // directory: it would flush its old-key snapshot over the rotated one.
  if (existsSync(path.join(dataDir, 'shipcheck.db'))) claimStoreLock(dataDir);

  const report: RekeyReport = { rekeyed: [], encrypted: [], absent: [] };
  const planned: Array<{ file: string; sealed: Buffer; wasEncrypted: boolean }> = [];

  for (const file of files) {
    let bytes: Buffer;
    try {
      bytes = await fs.readFile(file);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') {
        report.absent.push(file);
        continue;
      }
      throw error;
    }
    const wasEncrypted = isEncrypted(bytes);
    let plain = bytes;
    if (wasEncrypted) {
      try {
        plain = decrypt(bytes, oldKey);
      } catch (error) {
        throw new CryptoError(
          `${file}: ${error instanceof Error ? error.message : String(error)} (is SHIPCHECK_KEY the current key?)`,
        );
      }
    }
    const database = path.basename(file) === 'shipcheck.db';
    // A wrong key on a plaintext database cannot be detected by GCM, so check
    // the header instead of sealing an arbitrary file.
    if (database && !plain.subarray(0, SQLITE_HEADER.length).equals(SQLITE_HEADER)) {
      throw new Error(`${file}: does not look like a SQLite database; refusing to rewrite it`);
    }
    planned.push({ file, sealed: encrypt(plain, newKey), wasEncrypted });
  }

  for (const item of planned) {
    const temp = `${item.file}.${randomBytes(6).toString('hex')}.tmp`;
    await fs.writeFile(temp, item.sealed, { mode: 0o600 });
    await fs.rename(temp, item.file);
    try {
      await fs.chmod(item.file, 0o600);
    } catch {
      /* POSIX modes are best effort on mounted volumes; the write already used 0600 */
    }
    (item.wasEncrypted ? report.rekeyed : report.encrypted).push(item.file);
  }
  return report;
}
