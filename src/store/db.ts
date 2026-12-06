import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { decryptFileBytes, encryptionKey, isEncrypted, writeProtectedSync } from '../crypto.js';
import { claimStoreLock } from './lock.js';
import { asProjectId, asScanId } from '../types.js';
import type { ProjectId, ScanId, ScanResult, VerdictStatus } from '../types.js';
import { fingerprint } from '../util.js';

export interface Store {
  db: DatabaseSync;
  dir: string;
  /**
   * Flush the database back into its encrypted envelope when SHIPCHECK_KEY is
   * set; a no-op otherwise. Call after every committed mutation.
   */
  persist: () => void;
}

export interface ProjectSummary {
  id: ProjectId;
  name: string;
  path: string;
  updatedAt: string | null;
  scans: number;
  verdict: VerdictStatus | null;
  blocking: number;
  total: number;
  score: number | null;
}

const SCHEMA = `
CREATE TABLE IF NOT EXISTS projects (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  path TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS scans (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL,
  started_at TEXT NOT NULL,
  finished_at TEXT NOT NULL,
  status TEXT NOT NULL,
  blocking INTEGER NOT NULL,
  total INTEGER NOT NULL,
  score INTEGER NOT NULL,
  duration_ms INTEGER NOT NULL,
  report TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS scans_by_project ON scans (project_id, started_at DESC);
`;

export function projectId(projectPath: string): ProjectId {
  return asProjectId(fingerprint(['project', path.resolve(projectPath)]));
}

/** True when the file starts with our envelope magic (a few bytes, not the whole DB). */
function startsEncrypted(file: string): boolean {
  const fd = fs.openSync(file, 'r');
  try {
    const head = Buffer.alloc(8);
    const read = fs.readSync(fd, head, 0, 8, 0);
    return isEncrypted(head.subarray(0, read));
  } finally {
    fs.closeSync(fd);
  }
}

export function openStore(dataDir: string): Store {
  fs.mkdirSync(dataDir, { recursive: true });
  const file = path.join(dataDir, 'shipcheck.db');
  const passphrase = encryptionKey();
  const exists = fs.existsSync(file);

  // The encrypted workflow keeps the live database in a temporary copy and
  // flushes it back, which assumes one process. Plaintext mode keeps SQLite's
  // own concurrency and takes no lock.
  if (passphrase) claimStoreLock(dataDir);

  if (!passphrase && exists && startsEncrypted(file)) {
    throw new Error(`${file}: encrypted with SHIPCHECK_KEY; set it to open the dashboard database`);
  }

  // SQLite cannot read an envelope, so with a key the canonical file stays
  // encrypted and the live database is an owner-only temporary copy that is
  // flushed back after every recorded scan.
  let workingDir: string | null = null;
  let dbPath = file;
  if (passphrase) {
    workingDir = fs.mkdtempSync(path.join(os.tmpdir(), 'shipcheck-db-'));
    dbPath = path.join(workingDir, 'shipcheck.db');
    if (exists) {
      // A database written before the key was set is imported as plaintext and
      // becomes encrypted on the first flush.
      const stored = fs.readFileSync(file);
      fs.writeFileSync(dbPath, isEncrypted(stored) ? decryptFileBytes(stored, file) : stored, { mode: 0o600 });
    }
    const dir = workingDir;
    process.once('exit', () => {
      try {
        fs.rmSync(dir, { recursive: true, force: true });
      } catch {
        /* exit-time cleanup is best effort */
      }
    });
  }

  const db = new DatabaseSync(dbPath);
  if (passphrase) {
    // WAL would leave plaintext pages in a sidecar next to the temporary copy;
    // MEMORY keeps the whole rollback journal off the filesystem.
    db.exec('PRAGMA journal_mode = MEMORY;');
  } else {
    // The report column holds redacted credentials and source snippets. SQLite
    // creates the WAL/SHM files with this file's mode, so tightening the database
    // tightens the whole set. Best-effort: a mounted volume may not support it.
    try {
      fs.chmodSync(file, 0o600);
    } catch (error) {
      // Non-fatal on a filesystem without POSIX modes, but not silent: the report
      // column is the thing being protected.
      console.error(
        `shipcheck: could not restrict ${file} to 0600: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
    db.exec('PRAGMA journal_mode = WAL;');
  }
  db.exec(SCHEMA);

  const persist = (): void => {
    if (!passphrase) return;
    writeProtectedSync(file, fs.readFileSync(dbPath));
  };
  return { db, dir: dataDir, persist };
}

export function recordScan(store: Store, result: ScanResult): void {
  const id = projectId(result.project.path);
  // Both rows or neither. A crash between the two writes used to leave a project
  // whose updated_at preceded any scan behind it, which the dashboard renders as
  // "never scanned".
  store.db.exec('BEGIN IMMEDIATE');
  try {
    store.db
      .prepare(
        `INSERT INTO projects (id, name, path, updated_at) VALUES (?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET name = excluded.name, path = excluded.path, updated_at = excluded.updated_at`,
      )
      .run(id, result.project.name, result.project.path, result.finishedAt);
    store.db
      .prepare(
        `INSERT OR REPLACE INTO scans (id, project_id, started_at, finished_at, status, blocking, total, score, duration_ms, report)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        result.id,
        id,
        result.startedAt,
        result.finishedAt,
        result.verdict.status,
        result.verdict.blockingCount,
        result.verdict.counts.total,
        result.verdict.score,
        result.durationMs,
        JSON.stringify(result),
      );
    store.db.exec('COMMIT');
    // Flushed outside the transaction, so the envelope only ever sees committed
    // state and a crash mid-write leaves the previous snapshot intact.
    store.persist();
  } catch (error) {
    try {
      store.db.exec('ROLLBACK');
    } catch {
      /* the transaction is already gone; the original error is the useful one */
    }
    throw error;
  }
}

/* ------------------------------------------------------------- row readers */

/**
 * `node:sqlite` returns whatever is in the file, so every column is read
 * through an explicit type check. A renamed or retyped column then fails here,
 * loudly, instead of arriving as `undefined` and rendering as "0 blocking" in
 * the dashboard.
 */
type Row = Record<string, unknown>;

function asRow(value: unknown, table: string): Row {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new Error(`database returned a non-object row from ${table}`);
  }
  return value as Row;
}

function describe(value: unknown): string {
  return value === null ? 'null' : Array.isArray(value) ? 'an array' : typeof value;
}

function readText(row: Row, column: string, table: string): string {
  const value = row[column];
  if (typeof value !== 'string') {
    throw new Error(`database schema mismatch: ${table}.${column} is ${describe(value)}, expected text`);
  }
  return value;
}

function readInteger(row: Row, column: string, table: string): number {
  const value = row[column];
  if (typeof value === 'number' && Number.isFinite(value)) return value;
  throw new Error(`database schema mismatch: ${table}.${column} is ${describe(value)}, expected a number`);
}

function readVerdictStatus(row: Row, column: string, table: string): VerdictStatus {
  const value = readText(row, column, table);
  if (value !== 'SHIP' && value !== 'NOT YET') {
    throw new Error(
      `database schema mismatch: ${table}.${column} is ${JSON.stringify(value)}, expected SHIP or NOT YET`,
    );
  }
  return value;
}

interface ScanSummaryRow {
  id: ScanId;
  started_at: string;
  finished_at: string;
  status: VerdictStatus;
  blocking: number;
  total: number;
  score: number;
  duration_ms: number;
}

interface ScanRow extends ScanSummaryRow {
  report: string;
}

function toScanSummary(row: Row): ScanSummaryRow {
  return {
    id: asScanId(readText(row, 'id', 'scans')),
    started_at: readText(row, 'started_at', 'scans'),
    finished_at: readText(row, 'finished_at', 'scans'),
    status: readVerdictStatus(row, 'status', 'scans'),
    blocking: readInteger(row, 'blocking', 'scans'),
    total: readInteger(row, 'total', 'scans'),
    score: readInteger(row, 'score', 'scans'),
    duration_ms: readInteger(row, 'duration_ms', 'scans'),
  };
}

function toScanRow(row: Row): ScanRow {
  return { ...toScanSummary(row), report: readText(row, 'report', 'scans') };
}

function parseReport(text: string): ScanResult {
  try {
    return JSON.parse(text) as ScanResult;
  } catch (error) {
    throw new Error(
      `stored scan report is not valid JSON: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
}

/**
 * One statement for the whole list. The dashboard polls this every 30 s per
 * open tab, and the previous `1 + 2N` queries ran synchronously on the event
 * loop. The scan columns are NULL for a project that has never been scanned.
 */
const PROJECT_SUMMARIES = `
SELECT
  p.id AS project_id,
  p.name AS project_name,
  p.path AS project_path,
  s.id AS id,
  s.started_at AS started_at,
  s.finished_at AS finished_at,
  s.status AS status,
  s.blocking AS blocking,
  s.total AS total,
  s.score AS score,
  s.duration_ms AS duration_ms,
  (SELECT COUNT(*) FROM scans counted WHERE counted.project_id = p.id) AS scan_count
FROM projects p
LEFT JOIN scans s ON s.id = (
  SELECT latest.id FROM scans latest WHERE latest.project_id = p.id ORDER BY latest.started_at DESC LIMIT 1
)
ORDER BY p.updated_at DESC
`;

function toProjectSummary(row: Row): ProjectSummary {
  const id = asProjectId(readText(row, 'project_id', 'projects'));
  const name = readText(row, 'project_name', 'projects');
  const projectPath = readText(row, 'project_path', 'projects');
  const scans = readInteger(row, 'scan_count', 'scans');
  const hasScan = row.id !== null && row.id !== undefined;
  const latest = hasScan ? toScanSummary(row) : null;
  return {
    id,
    name,
    path: projectPath,
    updatedAt: latest?.finished_at ?? null,
    scans,
    verdict: latest?.status ?? null,
    blocking: latest?.blocking ?? 0,
    total: latest?.total ?? 0,
    score: latest?.score ?? null,
  };
}

export function listProjects(store: Store): ProjectSummary[] {
  return store.db
    .prepare(PROJECT_SUMMARIES)
    .all()
    .map((row) => toProjectSummary(asRow(row, 'projects')));
}

export interface ProjectDetail {
  project: ProjectSummary;
  latest: ScanResult | null;
  history: Array<{
    id: string;
    startedAt: string;
    finishedAt: string;
    status: VerdictStatus;
    blocking: number;
    total: number;
    score: number;
  }>;
}

export function getProject(store: Store, id: ProjectId): ProjectDetail | null {
  const project = listProjects(store).find((p) => p.id === id);
  if (!project) return null;
  const rows = store.db
    .prepare(
      'SELECT id, started_at, finished_at, status, blocking, total, score, duration_ms, report FROM scans WHERE project_id = ? ORDER BY started_at DESC LIMIT 30',
    )
    .all(id)
    .map((row) => toScanRow(asRow(row, 'scans')));
  const latest = rows[0] ? parseReport(rows[0].report) : null;
  return {
    project,
    latest,
    history: rows.map((row) => ({
      id: row.id,
      startedAt: row.started_at,
      finishedAt: row.finished_at,
      status: row.status,
      blocking: row.blocking,
      total: row.total,
      score: row.score,
    })),
  };
}

export function getScan(store: Store, scanId: ScanId): ScanResult | null {
  const row = store.db.prepare('SELECT report FROM scans WHERE id = ?').get(scanId);
  if (row === undefined) return null;
  return parseReport(readText(asRow(row, 'scans'), 'report', 'scans'));
}

export interface DashboardSummary {
  projects: number;
  scans: number;
  blocking: number;
  findings: number;
  ship: number;
  notYet: number;
}

export function dashboardSummary(store: Store): DashboardSummary {
  const projects = listProjects(store);
  const row = store.db.prepare('SELECT COUNT(*) AS n FROM scans').get();
  const scans = row === undefined ? 0 : readInteger(asRow(row, 'scans'), 'n', 'scans');
  return {
    projects: projects.length,
    scans,
    blocking: projects.reduce((total, p) => total + p.blocking, 0),
    findings: projects.reduce((total, p) => total + p.total, 0),
    ship: projects.filter((p) => p.verdict === 'SHIP').length,
    notYet: projects.filter((p) => p.verdict === 'NOT YET').length,
  };
}

export function findProjectIdByPath(store: Store, projectPath: string): ProjectId | null {
  const row = store.db.prepare('SELECT id FROM projects WHERE path = ?').get(path.resolve(projectPath));
  if (row === undefined) return null;
  return asProjectId(readText(asRow(row, 'projects'), 'id', 'projects'));
}
