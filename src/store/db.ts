import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { asProjectId, asScanId } from '../types.js';
import type { ProjectId, ScanId, ScanResult, VerdictStatus } from '../types.js';
import { fingerprint } from '../util.js';

export interface Store {
  db: DatabaseSync;
  dir: string;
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

export function openStore(dataDir: string): Store {
  fs.mkdirSync(dataDir, { recursive: true });
  const db = new DatabaseSync(path.join(dataDir, 'shipcheck.db'));
  db.exec('PRAGMA journal_mode = WAL;');
  db.exec(SCHEMA);
  return { db, dir: dataDir };
}

export function recordScan(store: Store, result: ScanResult): void {
  const id = projectId(result.project.path);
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

interface ProjectRow {
  id: ProjectId;
  name: string;
  path: string;
  updated_at: string;
}

function toProject(row: Row): ProjectRow {
  return {
    id: asProjectId(readText(row, 'id', 'projects')),
    name: readText(row, 'name', 'projects'),
    path: readText(row, 'path', 'projects'),
    updated_at: readText(row, 'updated_at', 'projects'),
  };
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

export function listProjects(store: Store): ProjectSummary[] {
  const projects = store.db
    .prepare('SELECT * FROM projects ORDER BY updated_at DESC')
    .all()
    .map((row) => toProject(asRow(row, 'projects')));
  const latestStatement = store.db.prepare(
    'SELECT id, started_at, finished_at, status, blocking, total, score, duration_ms FROM scans WHERE project_id = ? ORDER BY started_at DESC LIMIT 1',
  );
  const countStatement = store.db.prepare('SELECT COUNT(*) AS n FROM scans WHERE project_id = ?');
  return projects.map((project) => {
    const latestRow = latestStatement.get(project.id);
    const latest = latestRow === undefined ? null : toScanSummary(asRow(latestRow, 'scans'));
    const countRow = countStatement.get(project.id);
    const scans = countRow === undefined ? 0 : readInteger(asRow(countRow, 'scans'), 'n', 'scans');
    return {
      id: project.id,
      name: project.name,
      path: project.path,
      updatedAt: latest?.finished_at ?? null,
      scans,
      verdict: latest?.status ?? null,
      blocking: latest?.blocking ?? 0,
      total: latest?.total ?? 0,
      score: latest?.score ?? null,
    };
  });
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
