/**
 * Optional encryption at rest, enabled by `SHIPCHECK_KEY`.
 *
 * When the variable is set, the artifacts that quote credentials and source
 * (`.shipcheck/last-scan.json`, `.shipcheck/findings.md`), the generated proof
 * harnesses and the dashboard's SQLite database are written as AES-256-GCM
 * envelopes instead of plaintext. `SECURITY.md` stays plaintext on purpose: it
 * is the artifact meant to be committed and reviewed.
 *
 * The key is a passphrase, not a raw key: each file gets its own random scrypt
 * salt, so the same passphrase produces a different key per file. The envelope
 * is self-describing and binary:
 *
 *   magic "SHPKSC01" (8) | salt (16) | iv (12) | GCM tag (16) | ciphertext
 *
 * Files without the magic are read as plaintext, so enabling the variable does
 * not strand existing artifacts and disabling it leaves them readable.
 */
import { createCipheriv, createDecipheriv, createHash, randomBytes, scryptSync } from 'node:crypto';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';

const MAGIC = Buffer.from('SHPKSC01', 'ascii');
const SALT_BYTES = 16;
const IV_BYTES = 12;
const TAG_BYTES = 16;
const HEADER_BYTES = MAGIC.length + SALT_BYTES + IV_BYTES + TAG_BYTES;
const AAD = Buffer.from('shipcheck-artifact-v1', 'utf8');
const SCRYPT = { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };

export class CryptoError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'CryptoError';
  }
}

/** The passphrase from `SHIPCHECK_KEY`, or null when encryption is off. */
export function encryptionKey(): string | null {
  const key = process.env.SHIPCHECK_KEY;
  return typeof key === 'string' && key.length > 0 ? key : null;
}

/** Whether `bytes` is one of our envelopes (as opposed to a legacy plaintext file). */
export function isEncrypted(bytes: Buffer): boolean {
  return bytes.length >= MAGIC.length && bytes.subarray(0, MAGIC.length).equals(MAGIC);
}

// scrypt is deliberately slow; a scan touches a handful of files, but the
// dashboard re-encrypts its database on every recorded scan. Cache per
// (passphrase, salt) so a single process pays the cost once per file.
const derived = new Map<string, Buffer>();

function deriveKey(passphrase: string, salt: Buffer): Buffer {
  const id = `${createHash('sha256').update(passphrase).digest('hex')}:${salt.toString('hex')}`;
  const hit = derived.get(id);
  if (hit) return hit;
  const key = scryptSync(passphrase, salt, 32, SCRYPT);
  derived.set(id, key);
  return key;
}

export function encrypt(plain: string | Buffer, passphrase: string): Buffer {
  const salt = randomBytes(SALT_BYTES);
  const iv = randomBytes(IV_BYTES);
  const cipher = createCipheriv('aes-256-gcm', deriveKey(passphrase, salt), iv);
  cipher.setAAD(AAD);
  const body = Buffer.concat([
    cipher.update(typeof plain === 'string' ? Buffer.from(plain, 'utf8') : plain),
    cipher.final(),
  ]);
  return Buffer.concat([MAGIC, salt, iv, cipher.getAuthTag(), body]);
}

/** Decrypt an envelope; plaintext is returned unchanged (legacy files). */
export function decrypt(bytes: Buffer, passphrase: string): Buffer {
  if (!isEncrypted(bytes)) return bytes;
  if (bytes.length < HEADER_BYTES) throw new CryptoError('encrypted artifact is truncated');
  const salt = bytes.subarray(MAGIC.length, MAGIC.length + SALT_BYTES);
  const iv = bytes.subarray(MAGIC.length + SALT_BYTES, MAGIC.length + SALT_BYTES + IV_BYTES);
  const tag = bytes.subarray(MAGIC.length + SALT_BYTES + IV_BYTES, HEADER_BYTES);
  const decipher = createDecipheriv('aes-256-gcm', deriveKey(passphrase, salt), iv);
  decipher.setAAD(AAD);
  decipher.setAuthTag(tag);
  try {
    return Buffer.concat([decipher.update(bytes.subarray(HEADER_BYTES)), decipher.final()]);
  } catch {
    // GCM authentication failed: wrong passphrase or modified file. The two are
    // indistinguishable without leaking which one it was.
    throw new CryptoError('cannot decrypt (wrong SHIPCHECK_KEY, or the file was modified)');
  }
}

/**
 * Decrypt a file read from disk. When the file is an envelope and no key is
 * set, this throws instead of returning ciphertext to a JSON parser.
 */
export function decryptFileBytes(bytes: Buffer, file: string): Buffer {
  if (!isEncrypted(bytes)) return bytes;
  const passphrase = encryptionKey();
  if (!passphrase) {
    throw new CryptoError(`${file}: encrypted with SHIPCHECK_KEY; set it to read this file`);
  }
  try {
    return decrypt(bytes, passphrase);
  } catch (error) {
    throw new CryptoError(`${file}: ${error instanceof Error ? error.message : String(error)}`);
  }
}

export async function readProtectedBytes(file: string): Promise<Buffer> {
  return decryptFileBytes(await fsp.readFile(file), file);
}

export async function readProtectedText(file: string): Promise<string> {
  return (await readProtectedBytes(file)).toString('utf8');
}

function restrictMode(file: string): void {
  try {
    fs.chmodSync(file, 0o600);
  } catch (error) {
    // Non-fatal on a filesystem without POSIX modes, but never silent: the
    // content is credentials and source snippets.
    console.error(
      `shipcheck: could not restrict ${file} to 0600: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
}

/** Encrypt with the current `SHIPCHECK_KEY`, if any. */
export function encryptIfEnabled(data: Buffer): Buffer {
  const passphrase = encryptionKey();
  return passphrase ? encrypt(data, passphrase) : data;
}

/** Owner-only write, encrypted when a key is configured. */
export async function writeProtectedText(file: string, content: string): Promise<void> {
  await fsp.mkdir(path.dirname(file), { recursive: true });
  await fsp.writeFile(file, encryptIfEnabled(Buffer.from(content, 'utf8')), { mode: 0o600 });
  restrictMode(file);
}

/**
 * Synchronous variant for the SQLite flush, which runs inside `recordScan`.
 * Writes through a temp file and renames so a crash cannot leave a half-written
 * envelope where the database used to be.
 */
export function writeProtectedSync(file: string, data: Buffer): void {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const temp = `${file}.${randomBytes(6).toString('hex')}.tmp`;
  fs.writeFileSync(temp, encryptIfEnabled(data), { mode: 0o600 });
  fs.renameSync(temp, file);
  restrictMode(file);
}
