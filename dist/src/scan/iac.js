import path from 'node:path';
import { findingId, pathExists, readTextFile, redactSecret, trackedFiles, truncate, } from '../util.js';
function lastUser(lines) {
    for (let i = lines.length - 1; i >= 0; i--) {
        const match = /^\s*USER\s+(\S+)/i.exec(lines[i]);
        if (match)
            return match[1];
    }
    return null;
}
const SECRET_ENV = /^\s*(?:ENV|ARG)\s+[A-Z0-9_]*(?:PASSWORD|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY)[A-Z0-9_]*[= ]\s*(\S+)/i;
const RULES = [
    {
        id: 'iac/docker-latest-tag',
        title: 'Docker base image is not pinned',
        severity: 'low',
        why: 'A floating tag (`latest` or no tag) silently changes the image on rebuilds and makes builds non-reproducible.',
        fix: 'Pin the base image by digest or a specific version tag, e.g. `node:22.11.0-alpine3.20`.',
        test: (line, ctx) => {
            if (ctx.kind !== 'dockerfile')
                return false;
            const match = /^\s*FROM\s+(\S+)/i.exec(line);
            if (!match)
                return false;
            const image = match[1];
            if (image.startsWith('${') || image.includes('/') && !image.includes(':'))
                return false;
            return image.endsWith(':latest') || (!image.includes(':') && !image.includes('@') && !image.includes('$'));
        },
    },
    {
        id: 'iac/docker-root-user',
        title: 'Container runs as root',
        severity: 'medium',
        why: 'A root process that is compromised gets full control of the container and can escalate further on mounted volumes.',
        fix: 'Add `USER node` (or a dedicated non-root user) as the last USER instruction in the Dockerfile.',
        test: (line, ctx) => {
            if (ctx.kind !== 'dockerfile')
                return false;
            if (!/^\s*FROM\s/i.test(line))
                return false;
            const user = lastUser(ctx.lines);
            return user === null || user === 'root' || user === '0';
        },
    },
    {
        id: 'iac/docker-secret-env',
        title: 'Secret value baked into the image',
        severity: 'high',
        cwe: 'CWE-798',
        why: 'Values in `ENV`/`ARG` are persisted in image history and layers — anyone who can pull the image can read them.',
        fix: 'Pass runtime values at deploy time (`docker run --env-file`, secrets manager). Build-time secrets belong in BuildKit `--mount=type=secret`.',
        test: (line, ctx) => {
            if (ctx.kind !== 'dockerfile')
                return false;
            const match = SECRET_ENV.exec(line);
            if (!match)
                return false;
            const value = match[1];
            return value.length >= 6 && !/^["']?(?:\$\{|example|changeme|placeholder|xxx)/i.test(value);
        },
    },
    {
        id: 'iac/docker-curl-pipe-shell',
        title: 'Remote script piped into a shell',
        severity: 'high',
        cwe: 'CWE-829',
        why: '`curl … | sh` executes whatever the remote server returns at build time — an unreviewed, mutable script with full build privileges.',
        fix: 'Download the script, pin it by checksum, and run it from a reviewed, versioned source.',
        test: (line, ctx) => ctx.kind === 'dockerfile' && /\bcurl\b[^|]*\|\s*(?:sudo\s+)?(?:ba)?sh\b/.test(line),
    },
    {
        id: 'iac/compose-privileged',
        title: 'Privileged container in compose',
        severity: 'high',
        why: '`privileged: true` gives the container essentially all host capabilities and access to host devices.',
        fix: 'Remove `privileged: true` and add only the specific `cap_add` entries the service needs.',
        test: (line, ctx) => ctx.kind === 'compose' && /^\s*privileged:\s*true\s*$/i.test(line),
    },
    {
        id: 'iac/compose-host-network',
        title: 'Compose service shares the host network',
        severity: 'medium',
        why: '`network_mode: host` removes network isolation, exposing host services and ports to the container.',
        fix: 'Use a dedicated bridge network and publish only the ports that are needed.',
        test: (line, ctx) => ctx.kind === 'compose' && /^\s*network_mode:\s*["']?host["']?\s*$/i.test(line),
    },
    {
        id: 'iac/workflow-pull-request-target',
        title: 'CI runs untrusted PR code with a privileged token',
        severity: 'high',
        cwe: 'CWE-94',
        why: '`pull_request_target` runs with the base repo token and secrets. Checking out the PR head and running install/build gives fork authors code execution with those secrets.',
        fix: 'Use `pull_request` for workflows that build PR code, and never check out `head.sha` in a `pull_request_target` workflow.',
        test: (line, ctx) => ctx.kind === 'workflow' &&
            !/^\s*#/.test(line) &&
            /^\s*(?:on|pull_request_target)\s*:?\s*pull_request_target\s*$/i.test(line.trim()) === false &&
            /^\s*pull_request_target\s*:/i.test(line) &&
            /github\.event\.pull_request\.head|refs\/pull/i.test(ctx.all),
    },
    {
        id: 'iac/workflow-write-all',
        title: 'Workflow grants write-all permissions',
        severity: 'medium',
        why: 'A workflow with `permissions: write-all` can push code, publish packages and modify releases if any step is compromised.',
        fix: 'Set least-privilege permissions, e.g. `permissions: { contents: read }`, per job.',
        test: (line, ctx) => ctx.kind === 'workflow' && /^\s*permissions:\s*write-all\s*$/i.test(line),
    },
    {
        id: 'iac/workflow-script-injection',
        title: 'Untrusted context interpolated into a run step',
        severity: 'high',
        cwe: 'CWE-94',
        why: 'Expressions like `${{ github.event.pull_request.title }}` inside `run:` are substituted into the shell before execution, so titles, branch names and commit messages can inject commands.',
        fix: 'Pass untrusted values through `env:` and quote them in the script (`"$TITLE"`), never interpolate `${{ }}` directly into `run:`.',
        test: (line, ctx) => ctx.kind === 'workflow' &&
            /^\s*(?:-\s*)?run:\s*/.test(line) &&
            /\$\{\{\s*github\.(?:event|head_ref)|github\.event\.(?:pull_request|issue|comment|commits?)/.test(line),
    },
    {
        id: 'iac/env-committed',
        title: '.env file is committed to git',
        severity: 'high',
        cwe: 'CWE-538',
        why: 'A tracked `.env` publishes every value in it to everyone with repository access, including CI secret scanners and forks.',
        fix: 'Add `.env` to `.gitignore`, remove it from the index (`git rm --cached .env`), commit a `.env.example` and rotate any real values.',
        test: (_line, ctx) => ctx.kind === 'env',
    },
];
const LABEL = {
    dockerfile: 'Dockerfile',
    compose: 'docker compose',
    workflow: 'GitHub workflow',
    env: 'environment file',
};
function kindFor(filePath) {
    const base = path.basename(filePath);
    if (/^Dockerfile(\..+)?$/i.test(base) || /\.Dockerfile$/i.test(base))
        return 'dockerfile';
    if (/^(docker-)?compose\.ya?ml$/i.test(base))
        return 'compose';
    if (/^\.github\/workflows\/.*\.ya?ml$/i.test(filePath))
        return 'workflow';
    if (/^\.env(\.|$)/.test(base) && !/\.(example|sample|template)$/.test(base))
        return 'env';
    return null;
}
export async function scanIac(ctx) {
    const files = await ctx.files();
    const tracked = trackedFiles(ctx.root);
    const findings = [];
    const seen = new Set();
    let scanned = 0;
    const ignoreFile = await readTextFile(path.join(ctx.root, '.gitignore'));
    const gitignoreHasEnv = ignoreFile ? /^[\s!]*\.env/m.test(ignoreFile) || /(^|\n)\s*\*?\.env\*?\s*(\n|$)/.test(ignoreFile) : true;
    for (const file of files) {
        const kind = kindFor(file.path);
        if (!kind)
            continue;
        const text = await readTextFile(file.absPath);
        if (text === null)
            continue;
        scanned++;
        const lines = text.split(/\r?\n/);
        const context = { kind, lines, path: file.path, all: text };
        for (const rule of RULES) {
            if (findings.length >= 200)
                break;
            if (rule === RULES[0] && kind !== 'dockerfile')
                continue;
            let hitLine = -1;
            for (let i = 0; i < lines.length; i++) {
                const line = lines[i];
                if (line.length > 2000)
                    continue;
                if (!rule.test(line, context))
                    continue;
                // Only one find for the env-file rule per file.
                if (rule.id === 'iac/env-committed') {
                    if (!tracked || !tracked.has(file.path))
                        continue;
                    hitLine = 1;
                    break;
                }
                hitLine = i + 1;
                break;
            }
            if (hitLine === -1)
                continue;
            if (rule.id === 'iac/docker-root-user') {
                const user = lastUser(lines);
                if (user && user !== 'root' && user !== '0')
                    continue;
            }
            if (rule.id === 'iac/env-committed' && !gitignoreHasEnv) {
                // still report: committed env is the bigger problem
            }
            const key = `${rule.id}:${file.path}:${hitLine}`;
            if (seen.has(key))
                continue;
            seen.add(key);
            const line = lines[hitLine - 1] ?? '';
            const snippet = truncate(rule.id === 'iac/docker-secret-env'
                ? line.replace(/(=\s*)(\S+)/, (_m, prefix, value) => `${prefix}${redactSecret(value, rule.severity)}`)
                : line.trim(), 200);
            const evidence = [
                {
                    kind: 'config',
                    summary: `${LABEL[kind]} check matched at ${file.path}:${rule.id === 'iac/env-committed' ? 1 : hitLine}.`,
                    detail: rule.id === 'iac/env-committed'
                        ? `.env files are read by tools that load environment overrides; committed values are shared with every clone.`
                        : rule.why,
                },
            ];
            if (rule.id === 'iac/env-committed') {
                evidence.push({ kind: 'git', summary: 'File is tracked by git — its contents are in repository history.' });
            }
            findings.push({
                id: findingId([rule.id, file.path, String(hitLine)]),
                ruleId: rule.id,
                title: rule.title,
                severity: rule.severity,
                category: 'iac',
                status: 'confirmed',
                message: `${rule.title} at ${file.path}:${rule.id === 'iac/env-committed' ? 1 : hitLine}.`,
                why: rule.why,
                fix: rule.fix,
                cwe: rule.cwe,
                file: file.path,
                line: rule.id === 'iac/env-committed' ? 1 : hitLine,
                snippet,
                evidence,
                ignored: null,
                blocking: false,
            });
        }
    }
    // .env exists but .gitignore does not cover it and the file is untracked:
    // that is a foot-gun rather than an exposure, report it as low.
    if (!gitignoreHasEnv) {
        const envExists = await pathExists(path.join(ctx.root, '.env'));
        if (envExists) {
            const envTracked = tracked ? tracked.has('.env') : false;
            if (!envTracked) {
                findings.push({
                    id: findingId(['iac/gitignore-missing-env', '.env']),
                    ruleId: 'iac/gitignore-missing-env',
                    title: '.env is not covered by .gitignore',
                    severity: 'low',
                    category: 'iac',
                    status: 'confirmed',
                    message: 'A .env file exists but .gitignore does not exclude it.',
                    why: 'The next `git add .` will commit local secrets.',
                    fix: 'Add `.env` to `.gitignore` and commit `.env.example` with placeholder values.',
                    file: '.gitignore',
                    line: 1,
                    evidence: [{ kind: 'config', summary: '.env exists on disk and .gitignore has no matching rule.' }],
                    ignored: null,
                    blocking: false,
                });
            }
        }
    }
    return {
        status: 'ok',
        detail: `${scanned} infrastructure/config files checked`,
        findings,
        stats: {},
    };
}
export const CONFIG_RULES = RULES;
