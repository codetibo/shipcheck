import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fingerprint } from '../util.js';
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
export function projectId(projectPath) {
    return fingerprint(['project', path.resolve(projectPath)]);
}
export function openStore(dataDir) {
    fs.mkdirSync(dataDir, { recursive: true });
    const db = new DatabaseSync(path.join(dataDir, 'shipcheck.db'));
    db.exec('PRAGMA journal_mode = WAL;');
    db.exec(SCHEMA);
    return { db, dir: dataDir };
}
export function recordScan(store, result) {
    const id = projectId(result.project.path);
    store.db
        .prepare(`INSERT INTO projects (id, name, path, updated_at) VALUES (?, ?, ?, ?)
       ON CONFLICT(id) DO UPDATE SET name = excluded.name, path = excluded.path, updated_at = excluded.updated_at`)
        .run(id, result.project.name, result.project.path, result.finishedAt);
    store.db
        .prepare(`INSERT OR REPLACE INTO scans (id, project_id, started_at, finished_at, status, blocking, total, score, duration_ms, report)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
        .run(result.id, id, result.startedAt, result.finishedAt, result.verdict.status, result.verdict.blockingCount, result.verdict.counts.total, result.verdict.score, result.durationMs, JSON.stringify(result));
}
export function listProjects(store) {
    const projects = store.db.prepare('SELECT * FROM projects ORDER BY updated_at DESC').all();
    return projects.map((project) => {
        const latest = store.db
            .prepare('SELECT id, started_at, finished_at, status, blocking, total, score, duration_ms FROM scans WHERE project_id = ? ORDER BY started_at DESC LIMIT 1')
            .get(project.id);
        const count = store.db
            .prepare('SELECT COUNT(*) AS n FROM scans WHERE project_id = ?')
            .get(project.id);
        return {
            id: project.id,
            name: project.name,
            path: project.path,
            updatedAt: latest?.finished_at ?? null,
            scans: Number(count?.n ?? 0),
            verdict: latest?.status ?? null,
            blocking: Number(latest?.blocking ?? 0),
            total: Number(latest?.total ?? 0),
            score: latest ? Number(latest.score) : null,
        };
    });
}
export function getProject(store, id) {
    const project = listProjects(store).find((p) => p.id === id);
    if (!project)
        return null;
    const rows = store.db
        .prepare('SELECT id, started_at, finished_at, status, blocking, total, score, report FROM scans WHERE project_id = ? ORDER BY started_at DESC LIMIT 30')
        .all(id);
    const latest = rows[0] ? JSON.parse(rows[0].report) : null;
    return {
        project,
        latest,
        history: rows.map((row) => ({
            id: row.id,
            startedAt: row.started_at,
            finishedAt: row.finished_at,
            status: row.status,
            blocking: Number(row.blocking),
            total: Number(row.total),
            score: Number(row.score),
        })),
    };
}
export function getScan(store, scanId) {
    const row = store.db
        .prepare('SELECT report FROM scans WHERE id = ?')
        .get(scanId);
    if (!row)
        return null;
    return JSON.parse(row.report);
}
export function dashboardSummary(store) {
    const projects = listProjects(store);
    const scans = store.db.prepare('SELECT COUNT(*) AS n FROM scans').get();
    return {
        projects: projects.length,
        scans: Number(scans?.n ?? 0),
        blocking: projects.reduce((total, p) => total + p.blocking, 0),
        findings: projects.reduce((total, p) => total + p.total, 0),
        ship: projects.filter((p) => p.verdict === 'SHIP').length,
        notYet: projects.filter((p) => p.verdict === 'NOT YET').length,
    };
}
export function findProjectIdByPath(store, projectPath) {
    const row = store.db
        .prepare('SELECT id FROM projects WHERE path = ?')
        .get(path.resolve(projectPath));
    return row?.id ?? null;
}
