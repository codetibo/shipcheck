import fs from 'node:fs/promises';
import path from 'node:path';
import { findingId, pathExists, isJsonObject, readJsonFile, ShipcheckError, sortBySeverity, truncate, } from '../util.js';
const OSV_CHUNK = 500;
const MAX_PACKAGES = 3000;
/* ------------------------------------------------------------ manifests */
const NPM_MANIFESTS = [
    ['package-lock.json', 'package-lock'],
    ['npm-shrinkwrap.json', 'package-lock'],
    ['pnpm-lock.yaml', 'pnpm'],
    ['yarn.lock', 'yarn'],
];
const PYTHON_LOCKFILES = [
    ['poetry.lock', 'poetry'],
    ['uv.lock', 'uv'],
    ['Pipfile.lock', 'pipfile-lock'],
];
async function discoverManifests(root) {
    const manifests = [];
    for (const [file, kind] of NPM_MANIFESTS) {
        if (await pathExists(path.join(root, file))) {
            manifests.push({ file, ecosystem: 'npm', kind });
            break;
        }
    }
    let pythonLock = null;
    for (const [file, kind] of PYTHON_LOCKFILES) {
        if (await pathExists(path.join(root, file))) {
            pythonLock = { file, ecosystem: 'PyPI', kind };
            break;
        }
    }
    if (pythonLock) {
        manifests.push(pythonLock);
    }
    else {
        // No lockfile: pinned requirements files still let us audit exact versions.
        const entries = await fs.readdir(root, { withFileTypes: true }).catch(() => []);
        const requirements = entries
            .filter((entry) => entry.isFile() && /^requirements([._-].*)?\.txt$/i.test(entry.name))
            .map((entry) => entry.name)
            .sort()
            .slice(0, 5);
        for (const file of requirements) {
            manifests.push({ file, ecosystem: 'PyPI', kind: 'requirements' });
        }
    }
    if (await pathExists(path.join(root, 'pom.xml'))) {
        manifests.push({ file: 'pom.xml', ecosystem: 'Maven', kind: 'pom' });
    }
    if (await pathExists(path.join(root, 'go.mod'))) {
        manifests.push({ file: 'go.mod', ecosystem: 'Go', kind: 'go-mod' });
    }
    if (await pathExists(path.join(root, 'Gemfile.lock'))) {
        manifests.push({ file: 'Gemfile.lock', ecosystem: 'RubyGems', kind: 'gemfile-lock' });
    }
    return manifests;
}
/* -------------------------------------------------------------- parsing */
function normalizePyName(name) {
    return name.toLowerCase().replace(/[._-]+/g, '-');
}
function addPackage(target, name, version, manifest, direct) {
    if (!name || !version)
        return;
    if (version.startsWith('file:') || version.startsWith('link:') || version.startsWith('path:'))
        return;
    if (version.includes('*') || version.includes('$'))
        return;
    const key = `${manifest.ecosystem}:${name}@${version}`;
    if (!target.has(key)) {
        target.set(key, {
            name,
            version,
            manifest: manifest.file,
            ecosystem: manifest.ecosystem,
            direct,
        });
    }
}
function parsePackageLock(json, manifest) {
    const out = new Map();
    if (!json || typeof json !== 'object')
        return out;
    const doc = json;
    if (doc.packages) {
        for (const [key, value] of Object.entries(doc.packages)) {
            if (!value || typeof value !== 'object')
                continue;
            if (!key.includes('node_modules/'))
                continue;
            const segment = key.slice(key.lastIndexOf('node_modules/') + 'node_modules/'.length);
            const name = typeof value.name === 'string' && value.name ? value.name : segment;
            if (value.link)
                continue;
            addPackage(out, name, value.version ?? '', manifest);
        }
        return out;
    }
    const walk = (deps) => {
        if (!deps)
            return;
        for (const [name, value] of Object.entries(deps)) {
            if (!value || typeof value !== 'object')
                continue;
            const dep = value;
            if (dep.version)
                addPackage(out, name, dep.version, manifest);
            walk(dep.dependencies);
        }
    };
    walk(doc.dependencies);
    return out;
}
function parsePnpmLock(text, manifest) {
    const out = new Map();
    let inPackages = false;
    for (const rawLine of text.split(/\r?\n/)) {
        if (/^\S/.test(rawLine)) {
            inPackages = /^packages:/.test(rawLine);
            continue;
        }
        if (!inPackages)
            continue;
        const match = /^\s{2}(\/?[^\s:]+):\s*$/.exec(rawLine);
        if (!match)
            continue;
        let entry = match[1].replace(/^\//, '');
        const peer = entry.indexOf('(');
        if (peer !== -1)
            entry = entry.slice(0, peer);
        const at = entry.lastIndexOf('@');
        if (at <= 0)
            continue;
        const name = entry.slice(0, at);
        const version = entry.slice(at + 1);
        if (!/^\d/.test(version))
            continue;
        addPackage(out, name, version, manifest);
    }
    return out;
}
function parseYarnLock(text, manifest) {
    const out = new Map();
    let currentName = null;
    for (const line of text.split(/\r?\n/)) {
        if (!line.trim() || line.startsWith('#'))
            continue;
        if (!/^\s/.test(line)) {
            const key = line.replace(/:$/, '').split(',')[0].trim().replace(/^"|"$/g, '');
            const at = key.lastIndexOf('@');
            currentName = at > 0 ? key.slice(0, at) : null;
            continue;
        }
        const versionMatch = /^\s+version\s+"?([^"\s]+)"?/.exec(line);
        if (versionMatch && currentName && /^\d/.test(versionMatch[1])) {
            addPackage(out, currentName, versionMatch[1], manifest);
        }
    }
    return out;
}
function parseRequirements(text, manifest) {
    const out = new Map();
    for (const raw of text.split(/\r?\n/)) {
        let line = raw.trim();
        if (!line || line.startsWith('#'))
            continue;
        line = line.split(/\s+#/)[0].trim();
        if (/^(?:-r|--requirement|-c|--constraint|-e|--editable|--index-url|--extra-index-url|-f|--find-links|--trusted-host|--hash)/i.test(line))
            continue;
        if (/^(?:git\+|https?:\/\/|file:)/i.test(line))
            continue;
        line = line.split(';')[0].trim();
        const match = /^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*===?\s*(\d[^\s,]*)$/.exec(line);
        if (!match)
            continue;
        addPackage(out, normalizePyName(match[1]), match[2], manifest, true);
    }
    return out;
}
/** poetry.lock and uv.lock share the `[[package]]` name/version TOML shape. */
function parseTomlLock(text, manifest) {
    const out = new Map();
    let name = null;
    let version = null;
    let inPackage = false;
    const flush = () => {
        if (inPackage && name && version) {
            addPackage(out, normalizePyName(name), version, manifest, false);
        }
        name = null;
        version = null;
    };
    for (const raw of text.split(/\r?\n/)) {
        const line = raw.trim();
        if (line.startsWith('[[package]]')) {
            flush();
            inPackage = true;
            continue;
        }
        if (line.startsWith('[')) {
            if (inPackage)
                flush();
            inPackage = false;
            continue;
        }
        if (!inPackage)
            continue;
        const nameMatch = /^name\s*=\s*"([^"]+)"/.exec(line);
        if (nameMatch) {
            name = nameMatch[1];
            continue;
        }
        const versionMatch = /^version\s*=\s*"([^"]+)"/.exec(line);
        if (versionMatch)
            version = versionMatch[1];
    }
    flush();
    return out;
}
function parsePipfileLock(text, manifest) {
    const out = new Map();
    const doc = JSON.parse(text);
    for (const bucket of [doc.default, doc.develop]) {
        for (const [name, info] of Object.entries(bucket ?? {})) {
            if (!info || typeof info !== 'object')
                continue;
            const version = typeof info.version === 'string' ? info.version : '';
            const exact = /^==(.+)$/.exec(version);
            if (exact)
                addPackage(out, normalizePyName(name), exact[1], manifest, true);
        }
    }
    return out;
}
function parsePomXml(text, manifest) {
    const out = new Map();
    const cleaned = text.replace(/<!--[\s\S]*?-->/g, '');
    for (const match of cleaned.matchAll(/<dependency>([\s\S]*?)<\/dependency>/g)) {
        const block = match[1] ?? '';
        const group = /<groupId>\s*([^<]+?)\s*<\/groupId>/.exec(block)?.[1];
        const artifact = /<artifactId>\s*([^<]+?)\s*<\/artifactId>/.exec(block)?.[1];
        const version = /<version>\s*([^<]+?)\s*<\/version>/.exec(block)?.[1];
        const scope = /<scope>\s*([^<]+?)\s*<\/scope>/.exec(block)?.[1];
        if (!group || !artifact || !version)
            continue;
        if (scope === 'test' || scope === 'provided' || scope === 'system')
            continue;
        addPackage(out, `${group.trim()}:${artifact.trim()}`, version.trim(), manifest, true);
    }
    return out;
}
function parseGoMod(text, manifest) {
    const out = new Map();
    let inRequire = false;
    const add = (line, indirect) => {
        const match = /^(\S+)\s+(v\S+)$/.exec(line);
        if (!match)
            return;
        addPackage(out, match[1], match[2].replace(/^v/, ''), manifest, !indirect);
    };
    for (const raw of text.split('\n')) {
        const indirect = /\/\/\s*indirect\b/.test(raw);
        const line = raw.replace(/\/\/.*$/, '').trim();
        if (!line)
            continue;
        if (line === 'require (') {
            inRequire = true;
            continue;
        }
        if (line === ')') {
            inRequire = false;
            continue;
        }
        if (line.startsWith('require ')) {
            add(line.slice('require '.length).trim(), indirect);
            continue;
        }
        if (inRequire)
            add(line, indirect);
    }
    return out;
}
function parseGemfileLock(text, manifest, directNames) {
    const out = new Map();
    let inSpecs = false;
    for (const raw of text.split('\n')) {
        if (/^\s*specs:\s*$/.test(raw)) {
            inSpecs = true;
            continue;
        }
        if (/^\S/.test(raw)) {
            inSpecs = false;
            continue;
        }
        if (!inSpecs)
            continue;
        const match = /^ {4}([A-Za-z0-9_.-]+) \(([^)]+)\)\s*$/.exec(raw);
        if (!match)
            continue;
        const name = match[1];
        const version = match[2].trim().split(/\s+/)[0].split('-')[0];
        addPackage(out, name, version, manifest, directNames.has(name));
    }
    return out;
}
async function gemfileDirectNames(root) {
    const text = await fs.readFile(path.join(root, 'Gemfile'), 'utf8').catch(() => '');
    const names = new Set();
    for (const match of text.matchAll(/^\s*gem\s+['"]([^'"]+)['"]/gm))
        names.add(match[1]);
    return names;
}
async function parseManifest(root, manifest) {
    const text = await fs.readFile(path.join(root, manifest.file), 'utf8');
    switch (manifest.kind) {
        case 'package-lock':
            return parsePackageLock(JSON.parse(text), manifest);
        case 'pnpm':
            return parsePnpmLock(text, manifest);
        case 'yarn':
            return parseYarnLock(text, manifest);
        case 'requirements':
            return parseRequirements(text, manifest);
        case 'poetry':
        case 'uv':
            return parseTomlLock(text, manifest);
        case 'pipfile-lock':
            return parsePipfileLock(text, manifest);
        case 'pom':
            return parsePomXml(text, manifest);
        case 'go-mod':
            return parseGoMod(text, manifest);
        case 'gemfile-lock':
            return parseGemfileLock(text, manifest, await gemfileDirectNames(root));
    }
}
/* ----------------------------------------------------------- project meta */
async function npmDirectDependencies(root) {
    // Third-party metadata: an unreadable package.json must not fail the
    // dependency audit, it only means direct/indirect cannot be told apart.
    const pkg = await readJsonFile(path.join(root, 'package.json')).catch(() => null);
    const direct = new Set();
    if (!isJsonObject(pkg))
        return direct;
    for (const bucket of ['dependencies', 'devDependencies', 'optionalDependencies']) {
        const value = pkg[bucket];
        if (!isJsonObject(value))
            continue;
        for (const name of Object.keys(value))
            direct.add(name);
    }
    return direct;
}
const CVSS_AV = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
const CVSS_AC = { L: 0.77, H: 0.44 };
const CVSS_UI = { N: 0.85, R: 0.62 };
const CVSS_CIA = { H: 0.56, L: 0.22, N: 0 };
const CVSS_PR_UNCHANGED = { N: 0.85, L: 0.62, H: 0.27 };
const CVSS_PR_CHANGED = { N: 0.85, L: 0.68, H: 0.5 };
/** Base score for a CVSS v3 vector. Many OSV advisories carry only the vector. */
function cvssV3BaseScore(vector) {
    if (!vector.startsWith('CVSS:3'))
        return null;
    const parts = new Map();
    for (const chunk of vector.split('/').slice(1)) {
        const separator = chunk.indexOf(':');
        if (separator === -1)
            continue;
        parts.set(chunk.slice(0, separator), chunk.slice(separator + 1));
    }
    const scope = parts.get('S');
    const av = parts.get('AV');
    const ac = parts.get('AC');
    const pr = parts.get('PR');
    const ui = parts.get('UI');
    const c = parts.get('C');
    const i = parts.get('I');
    const a = parts.get('A');
    if (!scope || !av || !ac || !pr || !ui || !c || !i || !a)
        return null;
    if (!(av in CVSS_AV) || !(ac in CVSS_AC) || !(ui in CVSS_UI))
        return null;
    if (!(c in CVSS_CIA) || !(i in CVSS_CIA) || !(a in CVSS_CIA))
        return null;
    const prWeights = scope === 'C' ? CVSS_PR_CHANGED : CVSS_PR_UNCHANGED;
    if (!(pr in prWeights))
        return null;
    const exploitability = 8.22 * CVSS_AV[av] * CVSS_AC[ac] * prWeights[pr] * CVSS_UI[ui];
    const iss = 1 - (1 - CVSS_CIA[c]) * (1 - CVSS_CIA[i]) * (1 - CVSS_CIA[a]);
    const impact = scope === 'C' ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15) : 6.42 * iss;
    if (impact <= 0)
        return 0;
    const base = scope === 'C' ? Math.min(1.08 * (impact + exploitability), 10) : Math.min(impact + exploitability, 10);
    return Math.ceil(base * 10) / 10;
}
function scoreToSeverity(score) {
    if (score >= 9)
        return 'critical';
    if (score >= 7)
        return 'high';
    if (score >= 4)
        return 'medium';
    return 'low';
}
function mapSeverity(vuln) {
    const value = String(vuln.database_specific?.severity ?? '').toUpperCase();
    if (value === 'CRITICAL')
        return { severity: 'critical', known: true };
    if (value === 'HIGH')
        return { severity: 'high', known: true };
    if (value === 'MODERATE' || value === 'MEDIUM')
        return { severity: 'medium', known: true };
    if (value === 'LOW')
        return { severity: 'low', known: true };
    const cvss = vuln.database_specific?.cvss?.score;
    if (typeof cvss === 'number')
        return { severity: scoreToSeverity(cvss), known: true };
    for (const entry of vuln.severity ?? []) {
        if (!entry.score || !entry.score.startsWith('CVSS:3'))
            continue;
        const score = cvssV3BaseScore(entry.score);
        if (score !== null)
            return { severity: scoreToSeverity(score), known: true };
    }
    return { severity: 'medium', known: false };
}
function compareVersions(a, b) {
    const pa = a.split(/[.+-]/).map((part) => parseInt(part, 10) || 0);
    const pb = b.split(/[.+-]/).map((part) => parseInt(part, 10) || 0);
    for (let index = 0; index < Math.max(pa.length, pb.length); index++) {
        const diff = (pa[index] ?? 0) - (pb[index] ?? 0);
        if (diff !== 0)
            return diff;
    }
    return a.localeCompare(b);
}
/**
 * Smallest published fix that is newer than the resolved version. Advisories
 * often list every maintained branch (2.2.x, 3.2.x, 4.0.x); suggesting the
 * global minimum would tell a 4.0 user to downgrade.
 */
function fixedVersion(vuln, packageName, currentVersion) {
    const fixed = [];
    for (const affected of vuln.affected ?? []) {
        if (affected.package?.name && affected.package.name.toLowerCase() !== packageName.toLowerCase())
            continue;
        for (const range of affected.ranges ?? []) {
            for (const event of range.events ?? []) {
                if (typeof event.fixed === 'string')
                    fixed.push(event.fixed);
            }
        }
    }
    const sorted = fixed.filter((version) => /^\d+\.\d+/.test(version)).sort(compareVersions);
    const newer = sorted.find((version) => compareVersions(version, currentVersion) > 0);
    return newer ?? sorted[0];
}
/** `querybatch` returns advisory ids only; full records need a second fetch. */
async function hydrateVulns(base, ids) {
    const details = new Map();
    const queue = [...ids];
    const worker = async () => {
        while (queue.length > 0) {
            const id = queue.pop();
            try {
                const response = await fetch(`${base}/v1/vulns/${encodeURIComponent(id)}`, {
                    signal: AbortSignal.timeout(15000),
                });
                if (!response.ok)
                    continue;
                details.set(id, (await response.json()));
            }
            catch {
                /* keep the batch summary; severity falls back to medium */
            }
        }
    };
    await Promise.all(Array.from({ length: Math.min(8, ids.length) }, worker));
    return details;
}
async function queryOsv(ctx, packages) {
    const out = new Map();
    const base = ctx.config.scan.osvApiUrl.replace(/\/+$/, '');
    for (let i = 0; i < packages.length; i += OSV_CHUNK) {
        const chunk = packages.slice(i, i + OSV_CHUNK);
        const response = await fetch(`${base}/v1/querybatch`, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({
                queries: chunk.map((pkg) => ({
                    package: { name: pkg.name, ecosystem: pkg.ecosystem },
                    version: pkg.version,
                })),
            }),
            signal: AbortSignal.timeout(30000),
        });
        if (!response.ok) {
            throw new ShipcheckError('upstream', `OSV responded ${response.status} ${response.statusText}`);
        }
        const body = (await response.json());
        chunk.forEach((pkg, index) => {
            const vulns = body.results?.[index]?.vulns ?? [];
            if (vulns.length)
                out.set(`${pkg.ecosystem}:${pkg.name}@${pkg.version}`, vulns);
        });
    }
    const missing = new Set();
    for (const vulns of out.values()) {
        for (const vuln of vulns)
            if (!vuln.affected)
                missing.add(vuln.id);
    }
    if (missing.size > 0) {
        const details = await hydrateVulns(base, [...missing].slice(0, 500));
        for (const [key, vulns] of out) {
            out.set(key, vulns.map((vuln) => details.get(vuln.id) ?? vuln));
        }
    }
    return out;
}
/* ------------------------------------------------------------------ scan */
function upgradeCommand(pkg, fixed) {
    switch (pkg.ecosystem) {
        case 'PyPI':
            return `pip install "${pkg.name}==${fixed}"`;
        case 'Maven':
            return `update ${pkg.name} to ${fixed} in ${pkg.manifest}`;
        case 'Go':
            return `go get ${pkg.name}@v${fixed}`;
        case 'RubyGems':
            return `bundle update ${pkg.name} --conservative`;
        default:
            return `npm install ${pkg.name}@${fixed}`;
    }
}
export async function scanSca(ctx) {
    const manifests = await discoverManifests(ctx.root);
    if (manifests.length === 0) {
        const otherFiles = [
            ['Cargo.toml', 'Cargo.lock'],
            ['composer.json', 'composer.lock'],
        ];
        const unsupported = [];
        for (const [file, lock] of otherFiles) {
            if (await pathExists(path.join(ctx.root, file)))
                unsupported.push(lock);
        }
        const hasPyproject = await pathExists(path.join(ctx.root, 'pyproject.toml'));
        const hint = unsupported.length
            ? `Found ${unsupported.join(', ')}; dependency auditing currently supports npm, Python (PyPI), Maven, Go and RubyGems manifests.`
            : hasPyproject
                ? 'pyproject.toml declares version ranges only. Add poetry.lock, uv.lock or a fully pinned requirements.txt to audit exact versions.'
                : 'No supported manifest found (package-lock.json, pnpm-lock.yaml, yarn.lock, poetry.lock, uv.lock, Pipfile.lock, pinned requirements*.txt, pom.xml, go.mod or Gemfile.lock).';
        return {
            status: 'skipped',
            detail: `Exact dependency versions could not be resolved. ${hint}`,
            findings: [],
        };
    }
    const packages = new Map();
    const notes = [];
    for (const manifest of manifests) {
        try {
            const parsed = await parseManifest(ctx.root, manifest);
            for (const [key, value] of parsed)
                packages.set(key, value);
        }
        catch (error) {
            notes.push(`${manifest.file} could not be parsed: ${error instanceof Error ? error.message : String(error)}`);
        }
    }
    if (packages.size === 0) {
        return {
            status: 'skipped',
            detail: `No pinned package versions found in ${manifests.map((manifest) => manifest.file).join(', ')}. ${notes.join(' ')}`.trim(),
            findings: [],
        };
    }
    const list = [...packages.values()].slice(0, MAX_PACKAGES);
    const npmDirect = await npmDirectDependencies(ctx.root);
    for (const pkg of list) {
        if (pkg.ecosystem === 'npm' && pkg.direct === undefined) {
            pkg.direct = npmDirect.has(pkg.name);
        }
    }
    const ecosystems = [...new Set(list.map((pkg) => pkg.ecosystem))];
    ctx.log(`auditing ${list.length} resolved packages (${ecosystems.join(', ')}) against OSV advisories`);
    let advisories;
    try {
        advisories = await queryOsv(ctx, list);
    }
    catch (error) {
        return {
            status: 'error',
            detail: `Dependency audit could not reach OSV: ${error instanceof Error ? error.message : String(error)}`,
            findings: [],
        };
    }
    const findings = [];
    const seen = new Set();
    for (const pkg of list) {
        const vulns = advisories.get(`${pkg.ecosystem}:${pkg.name}@${pkg.version}`) ?? [];
        for (const vuln of vulns) {
            if (vuln.withdrawn)
                continue;
            const dedupeKey = `${pkg.ecosystem}:${pkg.name}:${vuln.id}`;
            if (seen.has(dedupeKey))
                continue;
            seen.add(dedupeKey);
            const { severity, known } = mapSeverity(vuln);
            const fixed = fixedVersion(vuln, pkg.name, pkg.version);
            const direct = pkg.direct === true;
            const evidence = [
                {
                    kind: 'advisory',
                    summary: `${vuln.id} applies to ${pkg.name}@${pkg.version} (${pkg.ecosystem}, resolved from ${pkg.manifest}).`,
                    detail: truncate(vuln.summary ?? vuln.details ?? 'No summary provided by the advisory.', 400),
                },
            ];
            if (!known) {
                evidence.push({
                    kind: 'advisory',
                    summary: 'Advisory carries no severity rating; defaulted to medium.',
                });
            }
            if (fixed) {
                evidence.push({ kind: 'advisory', summary: `Fixed in ${pkg.name}@${fixed}.` });
            }
            const dependency = {
                name: pkg.name,
                version: pkg.version,
                ecosystem: pkg.ecosystem,
                fixedIn: fixed,
                direct,
                manifest: pkg.manifest,
            };
            const versionLabel = `${pkg.name}${pkg.ecosystem === 'PyPI' ? '==' : '@'}${pkg.version}`;
            findings.push({
                id: findingId(['sca', pkg.ecosystem, pkg.name, vuln.id]),
                ruleId: `sca/${vuln.id}`,
                title: `${versionLabel} is affected by ${vuln.id}`,
                severity,
                category: 'sca',
                // The resolved version falls inside the advisory's affected range: an
                // authoritative lookup, but not an execution, so it is `confirmed`.
                status: 'confirmed',
                message: truncate(vuln.summary ?? vuln.id, 180),
                why: truncate(vuln.details ?? vuln.summary ?? 'Known vulnerability in a resolved dependency version.', 400),
                fix: fixed
                    ? `Upgrade from ${versionLabel} to ${fixed} or later (${direct ? 'direct' : 'transitive'} dependency). Run \`${upgradeCommand(pkg, fixed)}\` and re-scan.`
                    : `No fixed version published. Pin a safe version, replace ${pkg.name}, or apply the advisory's mitigation.`,
                references: [
                    `https://osv.dev/vulnerability/${vuln.id}`,
                    ...(vuln.aliases ?? []).slice(0, 3).map((alias) => `https://osv.dev/vulnerability/${alias}`),
                ],
                dependency,
                evidence,
                ignored: null,
                blocking: false,
            });
        }
    }
    const ecoSummary = ecosystems
        .map((ecosystem) => `${list.filter((pkg) => pkg.ecosystem === ecosystem).length} ${ecosystem}`)
        .join(', ');
    const noteText = notes.length ? ` Note: ${notes.join('; ')}` : '';
    return {
        status: 'ok',
        detail: `${list.length} packages audited via OSV (${ecoSummary}), ${findings.length} advisory matches.${noteText}`,
        findings: sortBySeverity(findings),
        stats: {},
    };
}
