import fs from 'node:fs/promises';
import path from 'node:path';
import { isJsonObject, isSeverity, JsonFileError, jsonObject, matchesAny, pathExists, readJsonFile, scanConfigDefaults, } from './util.js';
export const CONFIG_FILENAMES = ['shipcheck.config.json', '.shipcheck.json', '.shipcheckrc.json'];
export const DEFAULT_POLICY = {
    blockOn: ['critical', 'high'],
    suspectedBlocks: false,
    minSeverity: 'low',
    ignore: [],
};
export function emptyConfig(project, configPath = null) {
    return {
        version: 1,
        project,
        scan: scanConfigDefaults(),
        policy: { ...DEFAULT_POLICY, ignore: [] },
        configPath,
        raw: { version: 1 },
    };
}
export async function findConfigFile(root) {
    for (const name of CONFIG_FILENAMES) {
        const candidate = path.join(root, name);
        if (await pathExists(candidate))
            return candidate;
    }
    return null;
}
async function detectProjectName(root) {
    // Third-party metadata: unreadable or malformed here falls back to the
    // other markers rather than failing the scan.
    const pkg = await readJsonFile(path.join(root, 'package.json')).catch(() => null);
    if (isJsonObject(pkg) && typeof pkg.name === 'string' && pkg.name) {
        return pkg.name.replace(/^@[^/]+\//, '');
    }
    const cargo = await fs
        .readFile(path.join(root, 'Cargo.toml'), 'utf8')
        .then((text) => /^\s*name\s*=\s*"([^"]+)"/m.exec(text)?.[1])
        .catch(() => undefined);
    if (cargo)
        return cargo;
    return path.basename(root);
}
/**
 * Apply one `scan` setting, narrowed to the type its default declares. A value
 * of the wrong type keeps its default — the same leniency as before — but it
 * can no longer land in the resolved config as the wrong type.
 */
function readScanSetting(scan, key, value) {
    switch (key) {
        case 'ignore':
        case 'secretFiles':
            if (Array.isArray(value)) {
                scan[key] = value.filter((entry) => typeof entry === 'string');
            }
            return;
        case 'maxFileSizeKb':
        case 'maxFiles':
            if (typeof value === 'number')
                scan[key] = value;
            return;
        case 'osvApiUrl':
            if (typeof value === 'string')
                scan.osvApiUrl = value;
            return;
        case 'secrets':
        case 'sast':
        case 'sca':
        case 'iac':
        case 'gitHistory':
            if (typeof value === 'boolean')
                scan[key] = value;
            return;
        default:
            return;
    }
}
function stringList(value) {
    if (!Array.isArray(value))
        return undefined;
    const list = value.filter((entry) => typeof entry === 'string');
    return list.length > 0 ? list : undefined;
}
function coercePolicy(input) {
    const policy = {
        ...DEFAULT_POLICY,
        ignore: [],
        blockOn: [...DEFAULT_POLICY.blockOn],
    };
    if (!input)
        return policy;
    const blockOn = input.blockOn;
    if (Array.isArray(blockOn)) {
        const valid = blockOn.filter((s) => typeof s === 'string' && isSeverity(s));
        if (valid.length)
            policy.blockOn = valid;
    }
    if (typeof input.suspectedBlocks === 'boolean')
        policy.suspectedBlocks = input.suspectedBlocks;
    if (typeof input.minSeverity === 'string' && isSeverity(input.minSeverity)) {
        policy.minSeverity = input.minSeverity;
    }
    const ignore = input.ignore;
    if (Array.isArray(ignore)) {
        const rules = [];
        for (const entry of ignore) {
            if (!isJsonObject(entry))
                continue;
            // An ignore without a written reason is not a policy, it is a mute button.
            if (typeof entry.reason !== 'string')
                continue;
            const rule = { reason: entry.reason };
            const paths = stringList(entry.paths);
            const patterns = stringList(entry.rules);
            if (patterns)
                rule.rules = patterns;
            if (paths)
                rule.paths = paths;
            if (typeof entry.author === 'string')
                rule.author = entry.author;
            if (typeof entry.expires === 'string')
                rule.expires = entry.expires;
            rules.push(rule);
        }
        policy.ignore = rules;
    }
    return policy;
}
export async function loadConfig(root) {
    const configPath = await findConfigFile(root);
    const project = await detectProjectName(root);
    if (!configPath)
        return emptyConfig(project);
    // The file existed a moment ago, so a null here means it vanished; either
    // way there is no config to apply. A malformed file is different: it throws,
    // because silently reverting to defaults used to drop every ignore rule.
    const document = await readJsonFile(configPath);
    if (document === null)
        return emptyConfig(project);
    const parsed = jsonObject(document, configPath);
    if (parsed.version !== undefined && parsed.version !== 1) {
        throw new JsonFileError(configPath, `declares version ${JSON.stringify(parsed.version)}; this build understands version 1`);
    }
    const defaults = scanConfigDefaults();
    const scan = { ...defaults };
    if (parsed.scan !== undefined) {
        const scanRaw = jsonObject(parsed.scan, configPath);
        for (const key of Object.keys(defaults)) {
            const value = scanRaw[key];
            if (value !== undefined && typeof value === typeof defaults[key]) {
                readScanSetting(scan, key, value);
            }
        }
    }
    const policy = coercePolicy(parsed.policy === undefined ? undefined : jsonObject(parsed.policy, configPath));
    const resolvedProject = typeof parsed.project === 'string' && parsed.project.trim() ? parsed.project.trim() : project;
    return {
        version: 1,
        project: resolvedProject,
        scan,
        policy,
        configPath,
        raw: { version: 1, project: resolvedProject, scan, policy },
    };
}
export function serializeConfig(config) {
    const raw = {
        version: 1,
        project: config.project,
        scan: config.scan,
        policy: { ...config.policy },
    };
    return raw;
}
export async function saveConfig(root, config) {
    const target = config.configPath ?? path.join(root, 'shipcheck.config.json');
    await fs.writeFile(target, `${JSON.stringify(serializeConfig(config), null, 2)}\n`, 'utf8');
    return target;
}
export function policyIgnoreMatches(rule, finding) {
    if (rule.rules && rule.rules.length > 0) {
        const hit = rule.rules.some((pattern) => pattern.includes('*') ? matchesAny(finding.ruleId, [pattern]) : finding.ruleId === pattern);
        if (!hit)
            return false;
    }
    else {
        // A rule without explicit rule ids applies to everything it path-matches;
        // require a path so an accidental `{reason}` cannot mute the whole repo.
        if (!rule.paths?.length)
            return false;
    }
    if (rule.paths && rule.paths.length > 0) {
        if (!finding.file)
            return false;
        if (!matchesAny(finding.file, rule.paths))
            return false;
    }
    return true;
}
export function ignoreExpired(rule, at = new Date()) {
    if (!rule.expires)
        return false;
    const expiry = new Date(rule.expires);
    if (Number.isNaN(expiry.getTime()))
        return false;
    // An expiry means "ignored through the end of that day".
    expiry.setUTCHours(23, 59, 59, 999);
    return at > expiry;
}
export function evaluateIgnore(policy, finding) {
    const expired = [];
    for (let i = 0; i < policy.ignore.length; i++) {
        const rule = policy.ignore[i];
        if (!policyIgnoreMatches(rule, finding))
            continue;
        if (ignoreExpired(rule)) {
            expired.push(i);
            continue;
        }
        return { ignored: true, ruleIndex: i, expiredRuleIndexes: expired };
    }
    return { ignored: false, ruleIndex: null, expiredRuleIndexes: expired };
}
/** Config used by `shipcheck init`, kept small enough to review in a PR. */
export function starterConfig(project) {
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
