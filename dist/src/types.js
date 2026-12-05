/**
 * Shared data model for scans, findings, proofs and the verdict.
 *
 * The model is intentionally flat and JSON-serialisable: the same object is
 * written to `.shipcheck/last-scan.json`, stored in SQLite for the dashboard,
 * and printed by `shipcheck scan --json`.
 */
export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
/** Boundary constructors: the only place a plain string becomes an id. */
export const asProjectId = (value) => value;
export const asScanId = (value) => value;
export const asFindingId = (value) => value;
