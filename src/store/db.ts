import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import type { ScanResult, VerdictStatus } from '../types.js';
import { fingerprint } from '../util.js';

export interface Store {
  db: DatabaseSync;
  dir: string;
}

export interface ProjectSummary {
  id: string;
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

export function projectId(projectPath: string): string {
  return fingerprint(['project', path.resolve(projectPath)]);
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

interface ProjectRow {
  id: string;
  name: string;
  path: string;
  updated_at: string;
}

interface ScanRow {
  id: string;
  started_at: string;
  finished_at: string;
  status: string;
  blocking: number;
  total: number;
  score: number;
  duration_ms: number;
  report: string;
}

export function listProjects(store: Store): ProjectSummary[] {
  const projects = store.db.prepare('SELECT * FROM projects ORDER BY updated_at DESC').all() as unknown as ProjectRow[];
  return projects.map((project) => {
    const latest = store.db
      .prepare(
        'SELECT id, started_at, finished_at, status, blocking, total, score, duration_ms FROM scans WHERE project_id = ? ORDER BY started_at DESC LIMIT 1',
      )
      .get(project.id) as unknown as Omit<ScanRow, 'report'> | undefined;
    const count = store.db
      .prepare('SELECT COUNT(*) AS n FROM scans WHERE project_id = ?')
      .get(project.id) as unknown as { n: number } | undefined;
    return {
      id: project.id,
      name: project.name,
      path: project.path,
      updatedAt: latest?.finished_at ?? null,
      scans: Number(count?.n ?? 0),
      verdict: (latest?.status as VerdictStatus | undefined) ?? null,
      blocking: Number(latest?.blocking ?? 0),
      total: Number(latest?.total ?? 0),
      score: latest ? Number(latest.score) : null,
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

export function getProject(store: Store, id: string): ProjectDetail | null {
  const project = listProjects(store).find((p) => p.id === id);
  if (!project) return null;
  const rows = store.db
    .prepare(
      'SELECT id, started_at, finished_at, status, blocking, total, score, report FROM scans WHERE project_id = ? ORDER BY started_at DESC LIMIT 30',
    )
    .all(id) as unknown as ScanRow[];
  const latest = rows[0] ? (JSON.parse(rows[0].report) as ScanResult) : null;
  return {
    project,
    latest,
    history: rows.map((row) => ({
      id: row.id,
      startedAt: row.started_at,
      finishedAt: row.finished_at,
      status: row.status as VerdictStatus,
      blocking: Number(row.blocking),
      total: Number(row.total),
      score: Number(row.score),
    })),
  };
}

export function getScan(store: Store, scanId: string): ScanResult | null {
  const row = store.db
    .prepare('SELECT report FROM scans WHERE id = ?')
    .get(scanId) as unknown as { report: string } | undefined;
  if (!row) return null;
  return JSON.parse(row.report) as ScanResult;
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
  const scans = store.db.prepare('SELECT COUNT(*) AS n FROM scans').get() as unknown as { n: number };
  return {
    projects: projects.length,
    scans: Number(scans?.n ?? 0),
    blocking: projects.reduce((total, p) => total + p.blocking, 0),
    findings: projects.reduce((total, p) => total + p.total, 0),
    ship: projects.filter((p) => p.verdict === 'SHIP').length,
    notYet: projects.filter((p) => p.verdict === 'NOT YET').length,
  };
}

export function findProjectIdByPath(store: Store, projectPath: string): string | null {
  const row = store.db
    .prepare('SELECT id FROM projects WHERE path = ?')
    .get(path.resolve(projectPath)) as unknown as { id: string } | undefined;
  return row?.id ?? null;
}
