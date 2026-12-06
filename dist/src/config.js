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
        .catch((error) => {
        // Absent is normal; unreadable is not, and silently falling back to the
        // directory name hides a permission or filesystem problem.
        const code = error instanceof Error && 'code' in error ? String(error.code) : '';
        if (code !== 'ENOENT') {
            console.error(`shipcheck: Cargo.toml could not be read${code ? ` (${code})` : ''}: ${error instanceof Error ? error.message : String(error)} — using the directory name`);
        }
        return undefined;
    });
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
const KNOWN_TOP_LEVEL_KEYS = new Set(['$schema', 'version', 'project', 'scan', 'policy']);
const KNOWN_POLICY_KEYS = new Set(['blockOn', 'suspectedBlocks', 'minSeverity', 'ignore']);
/** Name every config problem on stderr, prefixed with the file the operator edits. */
function reportConfigProblems(file, problems) {
    if (problems.length === 0)
        return;
    const relative = path.relative(process.cwd(), file);
    const label = relative && !relative.startsWith('..') ? relative : file;
    for (const problem of problems) {
        process.stderr.write(`shipcheck: ${label}: ${problem}\n`);
    }
}
function stringList(value) {
    if (!Array.isArray(value))
        return undefined;
    const list = value.filter((entry) => typeof entry === 'string');
    return list.length > 0 ? list : undefined;
}
function coercePolicy(input, problems) {
    const policy = {
        ...DEFAULT_POLICY,
        ignore: [],
        blockOn: [...DEFAULT_POLICY.blockOn],
    };
    if (!input)
        return policy;
    for (const key of Object.keys(input)) {
        if (!KNOWN_POLICY_KEYS.has(key))
            problems.push(`unknown key "policy.${key}" — ignored`);
    }
    const blockOn = input.blockOn;
    if (blockOn !== undefined) {
        if (!Array.isArray(blockOn)) {
            problems.push('"policy.blockOn" should be an array of severities — kept the default');
        }
        else {
            const valid = blockOn.filter((s) => typeof s === 'string' && isSeverity(s));
            const rejected = blockOn.filter((s) => !(typeof s === 'string' && isSeverity(s)));
            if (rejected.length > 0) {
                problems.push(`"policy.blockOn" has unknown severities ${JSON.stringify(rejected)} — ignored`);
            }
            if (valid.length)
                policy.blockOn = valid;
        }
    }
    if (typeof input.suspectedBlocks === 'boolean') {
        policy.suspectedBlocks = input.suspectedBlocks;
    }
    else if (input.suspectedBlocks !== undefined) {
        problems.push('"policy.suspectedBlocks" should be a boolean — kept the default');
    }
    // `"High"` used to be dropped without a word, which reads as "the strictest
    // policy I typed is in force" when it is not.
    const minSeverity = input.minSeverity;
    if (typeof minSeverity === 'string' && isSeverity(minSeverity)) {
        policy.minSeverity = minSeverity;
    }
    else if (minSeverity !== undefined) {
        problems.push(`"policy.minSeverity" is not a severity (${JSON.stringify(minSeverity)}) — kept "${policy.minSeverity}"`);
    }
    const ignore = input.ignore;
    if (ignore !== undefined && !Array.isArray(ignore)) {
        problems.push('"policy.ignore" should be an array of rules — ignored');
    }
    else if (Array.isArray(ignore)) {
        const rules = [];
        for (const [index, entry] of ignore.entries()) {
            if (!isJsonObject(entry)) {
                problems.push(`"policy.ignore[${index}]" is not an object — ignored`);
                continue;
            }
            // An ignore without a written reason is not a policy, it is a mute button.
            if (typeof entry.reason !== 'string') {
                problems.push(`"policy.ignore[${index}]" has no written reason — ignored`);
                continue;
            }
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
            else if (entry.expires !== undefined) {
                problems.push(`"policy.ignore[${index}].expires" should be a date string — the rule stays permanent`);
            }
            rules.push(rule);
        }
        policy.ignore = rules;
    }
    return policy;
}
export async function loadConfig(root, options = {}) {
    const configPath = await findConfigFile(root);
    const project = await detectProjectName(root);
    const trustedOsvUrl = options.osvUrl?.trim() || undefined;
    if (!configPath) {
        const config = emptyConfig(project);
        if (trustedOsvUrl)
            config.scan.osvApiUrl = trustedOsvUrl;
        return config;
    }
    // The file existed a moment ago, so a null here means it vanished; either
    // way there is no config to apply. A malformed file is different: it throws,
    // because silently reverting to defaults used to drop every ignore rule.
    const document = await readJsonFile(configPath);
    if (document === null) {
        const config = emptyConfig(project);
        if (trustedOsvUrl)
            config.scan.osvApiUrl = trustedOsvUrl;
        return config;
    }
    const parsed = jsonObject(document, configPath);
    if (parsed.version !== undefined && parsed.version !== 1) {
        throw new JsonFileError(configPath, `declares version ${JSON.stringify(parsed.version)}; this build understands version 1`);
    }
    // Typos keep working, but they are named on stderr: a silently dropped
    // `policy.blockon` is a policy bypass, not a convenience.
    const problems = [];
    for (const key of Object.keys(parsed)) {
        if (!KNOWN_TOP_LEVEL_KEYS.has(key))
            problems.push(`unknown key "${key}" — ignored`);
    }
    const defaults = scanConfigDefaults();
    const scan = { ...defaults };
    if (parsed.scan !== undefined) {
        const scanRaw = jsonObject(parsed.scan, configPath);
        for (const key of Object.keys(scanRaw)) {
            if (!(key in defaults))
                problems.push(`unknown key "scan.${key}" — ignored`);
        }
        for (const key of Object.keys(defaults)) {
            const value = scanRaw[key];
            if (value === undefined)
                continue;
            const expected = Array.isArray(defaults[key]) ? 'array' : typeof defaults[key];
            const actual = Array.isArray(value) ? 'array' : typeof value;
            if (expected !== actual) {
                problems.push(`"scan.${key}" should be ${expected}, got ${actual} — kept the default`);
                continue;
            }
            readScanSetting(scan, key, value);
        }
    }
    // The OSV endpoint is where the scanner sends its outbound request, so it is
    // operator configuration, not repository configuration: a pull request could
    // otherwise aim the audit at a metadata service or an internal host. The
    // operator's SHIPCHECK_OSV_URL always wins; a value in this file is named and
    // ignored rather than trusted.
    if (trustedOsvUrl) {
        scan.osvApiUrl = trustedOsvUrl;
    }
    else if (scan.osvApiUrl !== defaults.osvApiUrl) {
        problems.push(`"scan.osvApiUrl" points at ${JSON.stringify(scan.osvApiUrl)} inside this repository — ignored; set SHIPCHECK_OSV_URL to use a mirror`);
        scan.osvApiUrl = defaults.osvApiUrl;
    }
    const policy = coercePolicy(parsed.policy === undefined ? undefined : jsonObject(parsed.policy, configPath), problems);
    if (parsed.project !== undefined && typeof parsed.project !== 'string') {
        problems.push('"project" should be a string — using the detected name');
    }
    const resolvedProject = typeof parsed.project === 'string' && parsed.project.trim() ? parsed.project.trim() : project;
    reportConfigProblems(configPath, problems);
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
