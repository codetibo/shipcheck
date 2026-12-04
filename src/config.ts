import fs from 'node:fs/promises';
import path from 'node:path';
import {
  matchesAny,
  pathExists,
  readJson,
  scanConfigDefaults,
  severityRank,
} from './util.js';
import type {
  Finding,
  IgnoreRule,
  PolicyConfig,
  ResolvedConfig,
  Severity,
  ShipcheckConfig,
} from './types.js';

export const CONFIG_FILENAMES = ['shipcheck.config.json', '.shipcheck.json', '.shipcheckrc.json'];

export const DEFAULT_POLICY: PolicyConfig = {
  blockOn: ['critical', 'high'],
  suspectedBlocks: false,
  minSeverity: 'low',
  ignore: [],
};

export function emptyConfig(project: string, configPath: string | null = null): ResolvedConfig {
  return {
    version: 1,
    project,
    scan: scanConfigDefaults(),
    policy: { ...DEFAULT_POLICY, ignore: [] },
    configPath,
    raw: { version: 1 },
  };
}

export async function findConfigFile(root: string): Promise<string | null> {
  for (const name of CONFIG_FILENAMES) {
    const candidate = path.join(root, name);
    if (await pathExists(candidate)) return candidate;
  }
  return null;
}

async function detectProjectName(root: string): Promise<string> {
  const pkg = await readJson<{ name?: string }>(path.join(root, 'package.json'));
  if (pkg?.name) return pkg.name.replace(/^@[^/]+\//, '');
  const cargo = await fs
    .readFile(path.join(root, 'Cargo.toml'), 'utf8')
    .then((text) => /^\s*name\s*=\s*"([^"]+)"/m.exec(text)?.[1])
    .catch(() => undefined);
  if (cargo) return cargo;
  return path.basename(root);
}

function coercePolicy(input: Partial<PolicyConfig> | undefined): PolicyConfig {
  const policy: PolicyConfig = {
    ...DEFAULT_POLICY,
    ignore: [],
    blockOn: [...DEFAULT_POLICY.blockOn],
  };
  if (!input) return policy;
  if (Array.isArray(input.blockOn)) {
    const valid = input.blockOn.filter((s): s is Severity =>
      ['critical', 'high', 'medium', 'low', 'info'].includes(s),
    );
    if (valid.length) policy.blockOn = valid;
  }
  if (typeof input.suspectedBlocks === 'boolean') policy.suspectedBlocks = input.suspectedBlocks;
  if (input.minSeverity && input.minSeverity in severityRank) policy.minSeverity = input.minSeverity;
  if (Array.isArray(input.ignore)) {
    policy.ignore = input.ignore
      .filter((rule): rule is IgnoreRule => Boolean(rule) && typeof rule === 'object' && typeof rule.reason === 'string')
      .map((rule) => ({
        rules: Array.isArray(rule.rules) ? rule.rules.filter((r) => typeof r === 'string') : undefined,
        paths: Array.isArray(rule.paths) ? rule.paths.filter((p) => typeof p === 'string') : undefined,
        reason: rule.reason,
        author: typeof rule.author === 'string' ? rule.author : undefined,
        expires: typeof rule.expires === 'string' ? rule.expires : undefined,
      }));
  }
  return policy;
}

export async function loadConfig(root: string): Promise<ResolvedConfig> {
  const configPath = await findConfigFile(root);
  const project = await detectProjectName(root);
  if (!configPath) return emptyConfig(project);

  const raw = (await readJson<ShipcheckConfig>(configPath)) ?? { version: 1 };
  const defaults = scanConfigDefaults();
  const scan = { ...defaults };
  for (const key of Object.keys(defaults) as Array<keyof typeof defaults>) {
    const value = raw.scan?.[key];
    if (value !== undefined && typeof value === typeof defaults[key]) {
      (scan as Record<string, unknown>)[key] = value;
    }
  }
  if (Array.isArray(raw.scan?.ignore)) {
    scan.ignore = raw.scan.ignore.filter((v): v is string => typeof v === 'string');
  }
  if (Array.isArray(raw.scan?.secretFiles)) {
    scan.secretFiles = raw.scan.secretFiles.filter((v): v is string => typeof v === 'string');
  }

  return {
    version: 1,
    project: typeof raw.project === 'string' && raw.project.trim() ? raw.project.trim() : project,
    scan,
    policy: coercePolicy(raw.policy),
    configPath,
    raw,
  };
}

export function serializeConfig(config: ResolvedConfig): ShipcheckConfig {
  const raw: ShipcheckConfig = {
    version: 1,
    project: config.project,
    scan: config.scan,
    policy: { ...config.policy },
  };
  return raw;
}

export async function saveConfig(root: string, config: ResolvedConfig): Promise<string> {
  const target = config.configPath ?? path.join(root, 'shipcheck.config.json');
  await fs.writeFile(target, `${JSON.stringify(serializeConfig(config), null, 2)}\n`, 'utf8');
  return target;
}

export function policyIgnoreMatches(rule: IgnoreRule, finding: Finding): boolean {
  if (rule.rules && rule.rules.length > 0) {
    const hit = rule.rules.some((pattern) =>
      pattern.includes('*') ? matchesAny(finding.ruleId, [pattern]) : finding.ruleId === pattern,
    );
    if (!hit) return false;
  } else {
    // A rule without explicit rule ids applies to everything it path-matches;
    // require a path so an accidental `{reason}` cannot mute the whole repo.
    if (!rule.paths?.length) return false;
  }
  if (rule.paths && rule.paths.length > 0) {
    if (!finding.file) return false;
    if (!matchesAny(finding.file, rule.paths)) return false;
  }
  return true;
}

export function ignoreExpired(rule: IgnoreRule, at = new Date()): boolean {
  if (!rule.expires) return false;
  const expiry = new Date(rule.expires);
  if (Number.isNaN(expiry.getTime())) return false;
  // An expiry means "ignored through the end of that day".
  expiry.setUTCHours(23, 59, 59, 999);
  return at > expiry;
}

export interface IgnoreEvaluation {
  ignored: boolean;
  ruleIndex: number | null;
  expiredRuleIndexes: number[];
}

export function evaluateIgnore(policy: PolicyConfig, finding: Finding): IgnoreEvaluation {
  const expired: number[] = [];
  for (let i = 0; i < policy.ignore.length; i++) {
    const rule = policy.ignore[i]!;
    if (!policyIgnoreMatches(rule, finding)) continue;
    if (ignoreExpired(rule)) {
      expired.push(i);
      continue;
    }
    return { ignored: true, ruleIndex: i, expiredRuleIndexes: expired };
  }
  return { ignored: false, ruleIndex: null, expiredRuleIndexes: expired };
}

/** Config used by `shipcheck init`, kept small enough to review in a PR. */
export function starterConfig(project: string): ShipcheckConfig {
  return {
    version: 1,
    project,
    scan: {
      ignore: [],
      secrets: true,
      sast: true,
      sca: true,
      iac: true,
      maxFileSizeKb: 512,
      maxFiles: 20000,
      secretFiles: [],
      gitHistory: true,
      osvApiUrl: 'https://api.osv.dev',
    },
    policy: {
      blockOn: ['critical', 'high'],
      suspectedBlocks: false,
      minSeverity: 'low',
      ignore: [],
    },
  };
}
