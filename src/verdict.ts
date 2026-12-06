import type {
  Finding,
  ResolvedConfig,
  ScanResult,
  ScannerReport,
  Severity,
  Verdict,
  VerdictReason,
} from './types.js';
import { evaluateIgnore } from './config.js';
import { severityRank } from './util.js';

const SEVERITY_WEIGHT: Record<Severity, number> = {
  critical: 25,
  high: 10,
  medium: 3,
  low: 1,
  info: 0,
};

/** Findings that still need proof but are flagged by a human can block too. */
export function isBlocking(finding: Finding, config: ResolvedConfig): boolean {
  if (finding.ignored) return false;
  if (finding.baseline) return false;
  if (!config.policy.blockOn.includes(finding.severity)) return false;
  if (finding.status === 'proven' || finding.status === 'confirmed') return true;
  if (finding.status === 'suspected') return config.policy.suspectedBlocks;
  return false;
}

export function applyPolicy(
  raw: Finding[],
  config: ResolvedConfig,
  baseline: Set<string> | null,
  baselineEnabled: boolean,
): void {
  for (const finding of raw) {
    const ignore = evaluateIgnore(config.policy, finding);
    if (ignore.ignored) {
      finding.ignored = {
        reason: config.policy.ignore[ignore.ruleIndex!]!.reason,
        expires: config.policy.ignore[ignore.ruleIndex!]!.expires,
        ruleIndex: ignore.ruleIndex!,
      };
    } else {
      finding.ignored = null;
    }
    finding.baseline = Boolean(baselineEnabled && baseline && baseline.has(finding.id));
    finding.blocking = isBlocking(finding, config);
  }
  // Sort in place: callers reported `result.findings` in scanner order while the
  // reports re-sorted, so severity order never reached last-scan.json.
  raw.sort((a, b) => severityRank[a.severity] - severityRank[b.severity]);
}

export interface VerdictInput {
  findings: Finding[];
  config: ResolvedConfig;
  scanners: ScannerReport[];
  baselineEnabled: boolean;
}

export function computeVerdict(input: VerdictInput): Verdict {
  const { findings, config, scanners } = input;
  // `minSeverity` is a reporting filter, not policy. A finding the operator put
  // in `blockOn` still blocks, and a blocking finding is never hidden from the
  // counts or the reasons that explain the verdict — otherwise
  // `blockOn: ["critical","high","medium"]` with `minSeverity: "high"` can
  // return SHIP while medium findings it asked to block are open.
  const visible = findings.filter(
    (f) => f.blocking || severityRank[f.severity] <= severityRank[config.policy.minSeverity],
  );
  const counts: Verdict['counts'] = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
    total: visible.length,
    proven: 0,
  };
  for (const finding of visible) {
    counts[finding.severity]++;
    if (finding.status === 'proven') counts.proven++;
  }

  const blocking = findings.filter((f) => f.blocking);
  const groups = new Map<string, Finding[]>();
  for (const finding of blocking) {
    const list = groups.get(finding.ruleId) ?? [];
    list.push(finding);
    groups.set(finding.ruleId, list);
  }

  const reasons: VerdictReason[] = [...groups.entries()]
    .map(([ruleId, group]) => {
      const first = group[0]!;
      const status: Finding['status'] = group.some((f) => f.status === 'proven')
        ? 'proven'
        : group.some((f) => f.status === 'confirmed')
          ? 'confirmed'
          : 'suspected';
      return {
        ruleId,
        title: first.title,
        severity: group.reduce(
          (worst, f) => (severityRank[f.severity] < severityRank[worst] ? f.severity : worst),
          first.severity,
        ),
        category: first.category,
        count: group.length,
        status,
        why: first.why,
        fix: first.fix,
        findingIds: group.map((f) => f.id),
        locations: group
          .map((f) =>
            f.file
              ? `${f.file}${f.line ? `:${f.line}` : ''}`
              : f.dependency
                ? `${f.dependency.name}@${f.dependency.version}`
                : 'repository',
          )
          .slice(0, 12),
      } satisfies VerdictReason;
    })
    .sort((a, b) => severityRank[a.severity] - severityRank[b.severity] || b.count - a.count);

  const failedScanners = scanners.filter((s) => s.status === 'error');
  for (const scanner of failedScanners) {
    reasons.push({
      ruleId: `scan/${scanner.name}`,
      title: `${scanner.name} scan did not complete`,
      severity: 'high',
      category: 'config',
      count: 1,
      status: 'confirmed',
      why: 'A scan that could not run cannot certify the repository. Unaudited surfaces must be reported, not assumed clean.',
      fix: scanner.name === 'sca'
        ? 'Re-run with network access (or set `SHIPCHECK_OSV_URL` to a mirror), or run with `--offline` to explicitly accept that dependencies were not audited.'
        : `Resolve the error and re-run: ${scanner.detail ?? 'see scan output'}`,
      findingIds: [],
      locations: [],
    });
  }

  const provenWeight = visible.reduce((total, f) => {
    if (f.ignored || f.baseline) return total;
    const factor = f.status === 'proven' ? 1 : f.status === 'confirmed' ? 0.7 : f.status === 'suspected' ? 0.3 : 0;
    return total + SEVERITY_WEIGHT[f.severity] * factor;
  }, 0);
  const score = Math.max(0, Math.min(100, Math.round(100 - provenWeight)));

  const ignoredCount = findings.filter((f) => f.ignored).length;
  const baselineCount = findings.filter((f) => f.baseline && !f.ignored).length;

  const status = blocking.length === 0 && failedScanners.length === 0 ? 'SHIP' : 'NOT YET';
  const headline =
    status === 'SHIP'
      ? ignoredCount + baselineCount > 0
        ? `SHIP — no blocking security findings (${baselineCount} baselined, ${ignoredCount} ignored)`
        : 'SHIP — no blocking security findings'
      : `NOT YET — ${blocking.length} blocking finding${blocking.length === 1 ? '' : 's'}${failedScanners.length ? `, ${failedScanners.length} scanner error${failedScanners.length === 1 ? '' : 's'}` : ''}`;

  return {
    status,
    score,
    blockingCount: blocking.length,
    counts,
    reasons,
    policy: {
      blockOn: config.policy.blockOn,
      suspectedBlocks: config.policy.suspectedBlocks,
      ignoreCount: ignoredCount,
      expiredIgnores: config.policy.ignore.filter((rule) => {
        const expiry = rule.expires ? new Date(rule.expires) : null;
        return expiry !== null && !Number.isNaN(expiry.getTime()) && expiry < new Date();
      }).length,
      baselineCount,
    },
    headline,
  };
}

export function scanSummary(result: ScanResult): string {
  const { verdict } = result;
  return `${verdict.status} (${verdict.counts.total} findings, ${verdict.blockingCount} blocking, score ${verdict.score})`;
}
