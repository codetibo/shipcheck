/**
 * Shared data model for scans, findings, proofs and the verdict.
 *
 * The model is intentionally flat and JSON-serialisable: the same object is
 * written to `.shipcheck/last-scan.json`, stored in SQLite for the dashboard,
 * and printed by `shipcheck scan --json`.
 */

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const;
export type Severity = (typeof SEVERITIES)[number];

/**
 * Branded identifiers. They are plain strings at runtime and on the wire; the
 * brand exists so a scan id cannot be passed where a finding id is expected,
 * which positional routing makes easy to do by accident.
 */
declare const brand: unique symbol;
type Branded<B extends string> = string & { readonly [brand]: B };

export type ProjectId = Branded<'ProjectId'>;
export type ScanId = Branded<'ScanId'>;
export type FindingId = Branded<'FindingId'>;

/** Boundary constructors: the only place a plain string becomes an id. */
export const asProjectId = (value: string): ProjectId => value as ProjectId;
export const asScanId = (value: string): ScanId => value as ScanId;
export const asFindingId = (value: string): FindingId => value as FindingId;

/**
 * How much evidence backs a finding. `proven` is reserved for a generated
 * proof harness that executed and reproduced the issue. Static evidence — a
 * git-tracked format match, an advisory range hit, a config fact — is
 * `confirmed`. Heuristics are `suspected`.
 */
export type FindingStatus = 'proven' | 'confirmed' | 'suspected' | 'refuted';

export type Category = 'secrets' | 'sast' | 'sca' | 'iac' | 'config';

export type ProofKind = 'sql' | 'command' | 'html' | 'path' | 'redirect' | 'ssrf' | 'regex';

/**
 * A reproducible proof we can run in a sandbox: the exact expression the
 * tainted value flows into, the payloads bound for its identifiers, and how
 * each identifier should be materialised ('payload' string or a taint proxy).
 */
export interface ProofCandidate {
  findingId: FindingId;
  kind: ProofKind;
  expression: string;
  sink: string;
  source: string;
  bindings: Record<string, 'payload' | 'taint'>;
}

export type VerdictStatus = 'SHIP' | 'NOT YET';

export type ScannerStatus = 'ok' | 'skipped' | 'error';

export interface Evidence {
  kind:
    | 'dynamic-proof'
    | 'static-dataflow'
    | 'advisory'
    | 'format'
    | 'git'
    | 'config';
  summary: string;
  detail?: string;
  proofPath?: string;
  transcript?: string;
}

export interface ProofRef {
  /** Absolute-on-disk path is never stored; this is repo-relative. */
  path: string;
  command: string;
  ok: boolean;
  payload?: string;
  output?: string;
}

export interface HistoryRef {
  /** Full sha of the commit where the credential was first observed. */
  commit: string;
  author?: string;
  date?: string;
  /** Path in that commit's tree. */
  path: string;
  /** Number of commits that added a line containing the credential. */
  occurrences: number;
  /** False when the value no longer exists in the scanned checkout. */
  stillInHead: boolean;
}

export interface DependencyRef {
  name: string;
  version: string;
  ecosystem: string;
  fixedIn?: string;
  direct?: boolean;
  manifest?: string;
}

export interface Finding {
  id: FindingId;
  ruleId: string;
  title: string;
  severity: Severity;
  category: Category;
  status: FindingStatus;
  message: string;
  /** Plain-language explanation of the risk, shown in the dashboard drawer. */
  why: string;
  fix: string;
  cwe?: string;
  owasp?: string;
  references?: string[];
  file?: string;
  line?: number;
  column?: number;
  snippet?: string;
  dependency?: DependencyRef;
  /** Set for credentials recovered from git history rather than the working tree. */
  history?: HistoryRef;
  evidence: Evidence[];
  proof?: ProofRef;
  ignored?: { reason: string; expires?: string; ruleIndex: number } | null;
  baseline?: boolean;
  blocking: boolean;
}

export interface VerdictReason {
  ruleId: string;
  title: string;
  severity: Severity;
  category: Category;
  count: number;
  status: FindingStatus;
  why: string;
  fix: string;
  findingIds: FindingId[];
  locations: string[];
}

export interface Verdict {
  status: VerdictStatus;
  /** 0-100 hygiene score. Informational only; the verdict is policy based. */
  score: number;
  blockingCount: number;
  counts: Record<Severity, number> & { total: number; proven: number };
  reasons: VerdictReason[];
  policy: {
    blockOn: Severity[];
    suspectedBlocks: boolean;
    ignoreCount: number;
    expiredIgnores: number;
    baselineCount: number;
  };
  headline: string;
}

export interface ScannerReport {
  name: 'secrets' | 'sast' | 'sca' | 'iac';
  status: ScannerStatus;
  detail?: string;
  findings: number;
  durationMs: number;
}

export interface ProjectInfo {
  name: string;
  path: string;
  git?: {
    branch?: string;
    commit?: string;
    remote?: string;
    dirty?: boolean;
  };
  packageManager?: string;
}

export interface ScanStats {
  filesScanned: number;
  filesSkipped: number;
  bytesScanned: number;
  linesScanned: number;
}

export interface ScanResult {
  schemaVersion: 1;
  id: ScanId;
  startedAt: string;
  finishedAt: string;
  durationMs: number;
  project: ProjectInfo;
  verdict: Verdict;
  findings: Finding[];
  scanners: ScannerReport[];
  stats: ScanStats;
  configPath: string | null;
  options: {
    offline: boolean;
    sca: boolean;
    usedBaseline: boolean;
    baselineUpdated: boolean;
  };
  /** Sinks persisted so `shipcheck prove` can regenerate harnesses. */
  proofCandidates?: ProofCandidate[];
}

export interface ScanOptions {
  root: string;
  offline: boolean;
  /** Override config toggles from the CLI. */
  only?: Array<'secrets' | 'sast' | 'sca' | 'iac'>;
  updateBaseline: boolean;
  ignoreBaseline: boolean;
  /** Set false to skip dynamic proofs (`--no-prove`). */
  prove?: boolean;
  /** Set false to skip git history scanning (`--no-history`). */
  history?: boolean;
  /** Set false to skip writing repo artifacts (`--no-report`). */
  writeReport?: boolean;
  /** Operator-level OSV endpoint (`SHIPCHECK_OSV_URL`); repo config is not trusted for it. */
  osvUrl?: string;
  log: (message: string) => void;
  onProgress?: (message: string) => void;
}

export interface ScanContext {
  root: string;
  config: ResolvedConfig;
  log: (message: string) => void;
  /** Lazily built, shared file index so scanners walk the tree once. */
  files: () => Promise<FileIndexEntry[]>;
}

export interface FileIndexEntry {
  /** Repo-relative POSIX path. */
  path: string;
  absPath: string;
  size: number;
  ext: string;
}

export interface ScannerResult {
  status: ScannerStatus;
  detail?: string;
  findings: Finding[];
  stats?: Partial<ScanStats>;
  /** SAST sinks that can be re-executed by the proof runner. */
  proofCandidates?: ProofCandidate[];
}

export type Scanner = (ctx: ScanContext) => Promise<ScannerResult>;

export interface IgnoreRule {
  rules?: string[];
  paths?: string[];
  reason: string;
  author?: string;
  expires?: string;
}

export interface PolicyConfig {
  /** Severities that block a release. Anything below is advisory. */
  blockOn: Severity[];
  /** Do heuristic-only findings block? Off by default: guesses never block. */
  suspectedBlocks: boolean;
  /** Hide findings below this severity from reports. */
  minSeverity: Severity;
  /** Findings accepted with a written reason and optional expiry. */
  ignore: IgnoreRule[];
}

export interface ScanConfig {
  ignore: string[];
  secrets: boolean;
  sast: boolean;
  sca: boolean;
  iac: boolean;
  maxFileSizeKb: number;
  maxFiles: number;
  /** Additional glob patterns treated as secret-bearing files. */
  secretFiles: string[];
  /** Scan committed history for credentials that were later removed. */
  gitHistory: boolean;
  /** OSV API base URL, overridable for air-gapped mirrors. */
  osvApiUrl: string;
}

export interface ShipcheckConfig {
  $schema?: string;
  version: 1;
  project?: string;
  scan?: Partial<ScanConfig>;
  policy?: Partial<PolicyConfig>;
}

export interface ResolvedConfig {
  version: 1;
  project: string;
  scan: ScanConfig;
  policy: PolicyConfig;
  configPath: string | null;
  raw: ShipcheckConfig;
}
