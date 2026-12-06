import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs/promises';
import path from 'node:path';
import { CryptoError, readProtectedText } from './crypto.js';
import { asFindingId } from './types.js';
import type { FileIndexEntry, FindingId, ScanConfig, Severity } from './types.js';

/* ------------------------------------------------------------------ paths */

export function toPosix(p: string): string {
  return p.split(path.sep).join('/');
}

export function fromRoot(root: string, absPath: string): string {
  return toPosix(path.relative(root, absPath));
}

export function resolveFrom(root: string, p: string): string {
  return path.isAbsolute(p) ? p : path.resolve(root, p);
}

/* ------------------------------------------------------------------ globs */

/** Minimal glob matcher supporting **, *, ? and {a,b}. No dependencies. */
export function globToRegExp(pattern: string): RegExp {
  let out = '';
  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i]!;
    if (ch === '*') {
      if (pattern[i + 1] === '*') {
        const next = pattern[i + 2];
        if (next === '/') {
          out += '(?:.*/)?';
          i += 2;
        } else {
          out += '.*';
          i += 1;
        }
      } else {
        out += '[^/]*';
      }
    } else if (ch === '?') {
      out += '[^/]';
    } else if (ch === '{') {
      const end = pattern.indexOf('}', i);
      if (end !== -1) {
        const parts = pattern
          .slice(i + 1, end)
          .split(',')
          .map((part) => part.replace(/[.+^$()|[\]\\]/g, '\\$&'));
        out += `(?:${parts.join('|')})`;
        i = end;
      } else {
        out += '\\{';
      }
    } else if ('.+^$()|[]\\'.includes(ch)) {
      out += `\\${ch}`;
    } else {
      out += ch;
    }
  }
  return new RegExp(`^${out}$`);
}

const globCache = new Map<string, RegExp>();

export function matchGlob(filePath: string, pattern: string): boolean {
  let re = globCache.get(pattern);
  if (!re) {
    re = globToRegExp(pattern);
    globCache.set(pattern, re);
  }
  if (re.test(filePath)) return true;
  // A bare directory pattern like "dist" or "src/legacy" should match contents.
  if (!pattern.includes('*')) {
    const dir = pattern.replace(/\/+$/, '');
    return filePath === dir || filePath.startsWith(`${dir}/`);
  }
  return false;
}

export function matchesAny(filePath: string, patterns: string[]): boolean {
  return patterns.some((p) => matchGlob(filePath, p));
}

/* --------------------------------------------------------------- file walk */

export const DEFAULT_IGNORE = [
  '**/node_modules/**',
  'node_modules/**',
  '.git/**',
  '**/.git/**',
  '.hg/**',
  '.svn/**',
  '**/dist/**',
  '**/build/**',
  '**/out/**',
  '**/.next/**',
  '**/.nuxt/**',
  '**/.svelte-kit/**',
  '**/.turbo/**',
  '**/coverage/**',
  '**/.cache/**',
  '**/vendor/**',
  '**/__pycache__/**',
  '**/.venv/**',
  '**/.shipcheck/**',
  '**/*.min.js',
  '**/*.map',
  '**/*.lock',
  '**/*.snap',
];

const BINARY_EXT = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.bmp', '.avif', '.svg',
  '.woff', '.woff2', '.ttf', '.otf', '.eot', '.mp3', '.mp4', '.mov', '.webm',
  '.zip', '.gz', '.tgz', '.bz2', '.xz', '.7z', '.rar', '.pdf', '.jar', '.exe',
  '.dll', '.so', '.dylib', '.wasm', '.class', '.pyc', '.o', '.a', '.sqlite',
  '.db', '.psd', '.ai', '.sketch', '.fig',
]);

export function isBinaryExt(ext: string): boolean {
  return BINARY_EXT.has(ext.toLowerCase());
}

export interface WalkOptions {
  ignore: string[];
  maxFileSizeKb: number;
  maxFiles: number;
}

export interface WalkResult {
  files: FileIndexEntry[];
  skipped: number;
  truncated: boolean;
}

export async function walkFiles(root: string, opts: WalkOptions): Promise<WalkResult> {
  const ignore = [...DEFAULT_IGNORE, ...opts.ignore];
  const maxBytes = Math.max(1, opts.maxFileSizeKb) * 1024;
  const files: FileIndexEntry[] = [];
  let skipped = 0;
  let truncated = false;
  const dirs: string[] = [root];

  while (dirs.length > 0) {
    const dir = dirs.pop()!;
    let entries;
    try {
      entries = await fs.readdir(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      const abs = path.join(dir, entry.name);
      const rel = fromRoot(root, abs);
      if (entry.isSymbolicLink()) {
        skipped++;
        continue;
      }
      if (entry.isDirectory()) {
        if (matchesAny(`${rel}/`, ignore) || matchesAny(rel, ignore)) {
          skipped++;
          continue;
        }
        dirs.push(abs);
        continue;
      }
      if (!entry.isFile()) {
        skipped++;
        continue;
      }
      if (matchesAny(rel, ignore)) {
        skipped++;
        continue;
      }
      const ext = path.extname(entry.name).toLowerCase();
      if (isBinaryExt(ext)) {
        skipped++;
        continue;
      }
      if (files.length >= opts.maxFiles) {
        truncated = true;
        continue;
      }
      let size = 0;
      try {
        size = (await fs.stat(abs)).size;
      } catch {
        skipped++;
        continue;
      }
      if (size > maxBytes) {
        skipped++;
        continue;
      }
      files.push({ path: rel, absPath: abs, size, ext });
    }
  }
  files.sort((a, b) => a.path.localeCompare(b.path));
  return { files, skipped, truncated };
}

/** Returns null for binary/broken files instead of throwing. */
export async function readTextFile(absPath: string): Promise<string | null> {
  try {
    const buf = await fs.readFile(absPath);
    if (buf.includes(0)) return null;
    return buf.toString('utf8');
  } catch {
    return null;
  }
}

/* ------------------------------------------------------------------ crypto */

export function sha256(value: string): string {
  return createHash('sha256').update(value).digest('hex');
}

export function fingerprint(parts: Array<string | undefined | null>): string {
  return sha256(parts.filter((p) => p !== undefined && p !== null).join('\u0000')).slice(0, 20);
}

/** The one place a finding id is minted from its identifying parts. */
export function findingId(parts: Array<string | undefined | null>): FindingId {
  return asFindingId(fingerprint(parts));
}

/** Shannon entropy in bits per character (0 for a constant string). */
export function shannonEntropy(value: string): number {
  if (!value.length) return 0;
  const counts = new Map<string, number>();
  for (const ch of value) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / value.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

/**
 * Keep enough context to recognise a credential, not enough to use it. A
 * `critical` provider format (a live key, a private key block) keeps two leading
 * characters and no tail; everything else keeps four and the last two. The
 * masked run is capped, so the length is not disclosed exactly either.
 */
export function redactSecret(secret: string, severity: Severity = 'high'): string {
  if (secret.length <= 8) return '*'.repeat(secret.length);
  const head = severity === 'critical' ? 2 : 4;
  const tail = severity === 'critical' ? 0 : 2;
  const masked = '•'.repeat(Math.min(24, Math.max(4, secret.length - head - tail)));
  return `${secret.slice(0, head)}${masked}${tail > 0 ? secret.slice(-tail) : ''}`;
}

/* -------------------------------------------------------------------- time */

export function nowIso(): string {
  return new Date().toISOString();
}

export function shortId(): string {
  return createHash('sha1').update(`${nowIso()}:${Math.random()}`).digest('hex').slice(0, 10);
}

/* ------------------------------------------------------------------- ansi */

const supportsColor =
  process.env.NO_COLOR === undefined &&
  process.env.FORCE_COLOR !== '0' &&
  process.stdout.isTTY === true;

function paint(open: string, close: string) {
  return (text: string) => (supportsColor ? `\u001b[${open}m${text}\u001b[${close}m` : text);
}

export const color = {
  bold: paint('1', '22'),
  dim: paint('2', '22'),
  red: paint('31', '39'),
  green: paint('32', '39'),
  yellow: paint('33', '39'),
  blue: paint('34', '39'),
  magenta: paint('35', '39'),
  cyan: paint('36', '39'),
  gray: paint('90', '39'),
  bgRed: paint('41;97', '49;39'),
  bgGreen: paint('42;30', '49;39'),
};

export const SEVERITY_COLOR: Record<Severity, (s: string) => string> = {
  critical: color.magenta,
  high: color.red,
  medium: color.yellow,
  low: color.blue,
  info: color.gray,
};

export function severityBar(counts: Record<Severity, number>, width = 28): string {
  const total = SEVERITIES.reduce((sum, severity) => sum + (counts[severity] ?? 0), 0);
  if (total === 0) return color.green('▔'.repeat(width));
  const risk = counts.critical + counts.high;
  const filled = Math.min(width, Math.max(risk > 0 ? 1 : 0, Math.round((risk / total) * width)));
  const paint = counts.critical > 0 ? color.magenta : counts.high > 0 ? color.red : color.yellow;
  return paint('█'.repeat(filled)) + color.gray('░'.repeat(width - filled));
}

/* -------------------------------------------------------------------- args */

export interface ParsedArgs {
  command: string;
  positionals: string[];
  flags: Record<string, string | boolean>;
  /** Usage errors found while parsing, reported before any command runs. */
  errors: string[];
}

const BOOLEAN_FLAGS = new Set([
  'json',
  'offline',
  'quiet',
  'help',
  'version',
  'update-baseline',
  'no-baseline',
  'no-report',
  'no-prove',
  'no-history',
  'no-sca',
  'no-sast',
  'no-secrets',
  'no-iac',
  'all',
  'open',
  'check',
  'rescan',
  'allow-remote',
]);

export function parseArgs(argv: string[]): ParsedArgs {
  const flags: Record<string, string | boolean> = {};
  const positionals: string[] = [];
  const errors: string[] = [];
  let command = 'scan';

  let i = 0;
  if (argv[0] && !argv[0].startsWith('-')) {
    command = argv[0];
    i = 1;
  }
  for (; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg === '--') {
      positionals.push(...argv.slice(i + 1));
      break;
    }
    if (arg.startsWith('--')) {
      const body = arg.slice(2);
      const eq = body.indexOf('=');
      if (eq !== -1) {
        flags[body.slice(0, eq)] = body.slice(eq + 1);
      } else if (BOOLEAN_FLAGS.has(body)) {
        flags[body] = true;
      } else {
        const value = argv[i + 1];
        if (value === undefined || value.startsWith('--')) {
          // A value flag with nothing to bind is a usage error, not `true`:
          // `--host` used to become the hostname "true" and `--port` port 1.
          flags[body] = true;
          errors.push(`--${body} needs a value`);
        } else {
          flags[body] = value;
          i += 1;
        }
      }
    } else if (arg.startsWith('-') && arg.length > 1) {
      const key = arg.slice(1);
      if (key === 'C' || key === 'd') {
        const value = argv[i + 1];
        if (value === undefined || value.startsWith('-')) {
          errors.push(`-${key} needs a value`);
        } else {
          flags[key] = value;
          i += 1;
        }
      } else {
        flags[key] = true;
      }
    } else {
      positionals.push(arg);
    }
  }
  return { command, positionals, flags, errors };
}

/* --------------------------------------------------------------------- env */

const ENV_TRUE = new Set(['1', 'true', 'yes', 'on']);
const ENV_FALSE = new Set(['0', 'false', 'no', 'off']);

/**
 * The failure classes the HTTP and CLI boundaries map, so nothing has to match
 * on error strings to choose a status code.
 */
export type ShipcheckErrorCode = 'invalid-input' | 'not-found' | 'upstream' | 'internal';

export class ShipcheckError extends Error {
  constructor(
    readonly code: ShipcheckErrorCode,
    message: string,
  ) {
    super(message);
    this.name = 'ShipcheckError';
  }
}

/** A malformed environment variable, reported with the variable's name. */
export class EnvError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'EnvError';
  }
}

/**
 * Read a boolean env var from an explicit vocabulary. `Boolean('0')` is `true`,
 * which silently inverts an intent like `SHIPCHECK_OFFLINE=0`. Empty means unset.
 */
export function envFlag(name: string, env: NodeJS.ProcessEnv = process.env): boolean | undefined {
  const raw = env[name];
  if (raw === undefined) return undefined;
  const value = raw.trim().toLowerCase();
  if (value === '') return undefined;
  if (ENV_TRUE.has(value)) return true;
  if (ENV_FALSE.has(value)) return false;
  throw new EnvError(`${name} must be 1/true/yes/on or 0/false/no/off, got ${JSON.stringify(raw)}`);
}

/** Read an integer env var bounded to a port; empty means unset. */
export function envPort(name: string, env: NodeJS.ProcessEnv = process.env): number | undefined {
  const raw = env[name];
  if (raw === undefined || raw.trim() === '') return undefined;
  const port = Number(raw);
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw new EnvError(`${name} must be an integer between 0 and 65535, got ${JSON.stringify(raw)}`);
  }
  return port;
}

/**
 * The OSV endpoint is the scanner's outbound address, so the operator sets it,
 * not the repository being scanned. Empty means unset; only http(s) is allowed.
 */
export function envOsvUrl(env: NodeJS.ProcessEnv = process.env): string | undefined {
  const raw = env.SHIPCHECK_OSV_URL;
  if (raw === undefined) return undefined;
  const value = raw.trim();
  if (value === '') return undefined;
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    throw new EnvError(`SHIPCHECK_OSV_URL must be an http(s) URL, got ${JSON.stringify(raw)}`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new EnvError(`SHIPCHECK_OSV_URL must be an http(s) URL, got ${JSON.stringify(raw)}`);
  }
  return value.replace(/\/+$/, '');
}

/** Check every variable the tool reads once, at start-up, so the failure names it. */
export function validateEnvironment(env: NodeJS.ProcessEnv = process.env): void {
  envFlag('SHIPCHECK_OFFLINE', env);
  envFlag('SHIPCHECK_DEBUG', env);
  envPort('SHIPCHECK_PORT', env);
  envOsvUrl(env);
}

/* --------------------------------------------------------------------- git */

function git(root: string, args: string[]): string | null {
  try {
    // Read-only scans run against mounted checkouts whose owner often differs
    // from the container user; git refuses those without this.
    return execFileSync('git', ['-C', root, '-c', 'safe.directory=*', ...args], {
      stdio: ['ignore', 'pipe', 'ignore'],
      encoding: 'utf8',
      timeout: 5000,
    }).trim();
  } catch {
    return null;
  }
}

export function gitInfo(root: string) {
  const branch = git(root, ['rev-parse', '--abbrev-ref', 'HEAD']);
  if (branch === null) return undefined;
  const commit = git(root, ['rev-parse', '--short', 'HEAD']) ?? undefined;
  const remote = git(root, ['config', '--get', 'remote.origin.url']) ?? undefined;
  const status = git(root, ['status', '--porcelain']);
  return { branch, commit, remote, dirty: status !== null && status.length > 0 };
}

/** Files tracked by git, used to decide whether a secret is really exposed. */
export function trackedFiles(root: string): Set<string> | null {
  const out = git(root, ['ls-files', '-z']);
  if (out === null) return null;
  const set = new Set<string>();
  for (const entry of out.split('\u0000')) {
    if (entry) set.add(toPosix(entry));
  }
  return set;
}

/* -------------------------------------------------------------------- misc */

export async function ensureDir(dir: string): Promise<void> {
  await fs.mkdir(dir, { recursive: true });
}

export async function writeFile(file: string, content: string): Promise<void> {
  await ensureDir(path.dirname(file));
  await fs.writeFile(file, content, 'utf8');
}

/**
 * Artifacts that quote credentials or source are written owner-only. `mode`
 * only applies when the file is created, so an artifact left at 0644 by an
 * older run is tightened too.
 */
export async function writePrivateFile(file: string, content: string): Promise<void> {
  await ensureDir(path.dirname(file));
  await fs.writeFile(file, content, { encoding: 'utf8', mode: 0o600 });
  await fs.chmod(file, 0o600).catch((error: unknown) => {
    // Non-fatal, but a silent failure would leave the artifact world-readable.
    console.error(
      `shipcheck: could not restrict ${file} to 0600: ${error instanceof Error ? error.message : String(error)}`,
    );
  });
}

export async function pathExists(p: string): Promise<boolean> {
  try {
    await fs.access(p);
    return true;
  } catch {
    return false;
  }
}

/**
 * A file that exists but cannot be understood. Carries the path so the CLI can
 * name the file the operator has to fix instead of silently defaulting.
 */
export class JsonFileError extends Error {
  constructor(file: string, detail: string) {
    super(`${file}: ${detail}`);
    this.name = 'JsonFileError';
  }
}

/**
 * Read and parse a JSON file. Returns `null` only when the file does not exist;
 * an unreadable or malformed file throws with the path and the parser message.
 * Callers narrow the result with an artifact-specific parser (see
 * `parseConfigDocument`, `parseScanResult`).
 */
export async function readJsonFile(file: string): Promise<unknown> {
  let text: string;
  try {
    // Encrypted artifacts pass through here too; the helper returns plaintext
    // files unchanged and names the file when a key is missing or wrong.
    text = await readProtectedText(file);
  } catch (error) {
    const code = error instanceof Error && 'code' in error ? String(error.code) : '';
    if (code === 'ENOENT') return null;
    if (error instanceof CryptoError) throw new JsonFileError(file, error.message.replace(`${file}: `, ''));
    throw new JsonFileError(file, `cannot be read${code ? ` (${code})` : ''}`);
  }
  try {
    return JSON.parse(text);
  } catch (error) {
    throw new JsonFileError(
      file,
      `is not valid JSON — ${error instanceof Error ? error.message : String(error)}`,
    );
  }
}

export function isJsonObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** Narrow parsed JSON to an object, naming the file when it is not one. */
export function jsonObject(value: unknown, file: string): Record<string, unknown> {
  if (!isJsonObject(value)) {
    const found = value === null ? 'null' : Array.isArray(value) ? 'an array' : typeof value;
    throw new JsonFileError(file, `must contain a JSON object, found ${found}`);
  }
  return value;
}

export function truncate(value: string, max: number): string {
  if (value.length <= max) return value;
  return `${value.slice(0, max - 1)}…`;
}

export function plural(count: number, one: string, many = `${one}s`): string {
  return `${count} ${count === 1 ? one : many}`;
}

export const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

export function sortBySeverity<T extends { severity: Severity }>(items: T[]): T[] {
  const rank: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  return [...items].sort((a, b) => rank[a.severity] - rank[b.severity]);
}

export const severityRank: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

export function isSeverity(value: string): value is Severity {
  return (['critical', 'high', 'medium', 'low', 'info'] as string[]).includes(value);
}

export function scanConfigDefaults(): ScanConfig {
  return {
    ignore: [],
    secrets: true,
    sast: true,
    sca: true,
    iac: true,
    maxFileSizeKb: 512,
    maxFiles: 20000,
    gitHistory: true,
    osvApiUrl: 'https://api.osv.dev',
  };
}
