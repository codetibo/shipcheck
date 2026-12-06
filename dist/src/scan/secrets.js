import { execFileSync, spawn } from 'node:child_process';
import path from 'node:path';
import readline from 'node:readline';
import { findingId, matchesAny, pathExists, readTextFile, redactSecret, sha256, shannonEntropy, trackedFiles, truncate, } from '../util.js';
const PROVIDER_FIX = (provider) => `Rotate the ${provider} credential now, purge it from git history (git filter-repo), and load it from an environment variable or secret manager instead.`;
const AWS_KEY_SOURCE = String.raw `\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ABIA|ACCA)[A-Z0-9]{16}\b`;
const RULES = [
    {
        id: 'secrets/private-key',
        title: 'Private key material committed to the repo',
        provider: 'private key',
        severity: 'critical',
        cwe: 'CWE-321',
        why: 'A private key in source lets anyone holding the repo impersonate the key owner: sign tokens, decrypt traffic, or SSH in.',
        fix: 'Remove the key from the repository, rotate/reissue it, and store it in a secret manager or agent. Purge it from git history.',
        source: String.raw `-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----`,
    },
    {
        id: 'secrets/aws-access-key',
        title: 'AWS access key ID',
        provider: 'AWS',
        severity: 'critical',
        cwe: 'CWE-798',
        why: 'A leaked AWS access key ID paired with its secret key grants API access to your account; attackers routinely drain cloud accounts within minutes.',
        fix: `${PROVIDER_FIX('AWS')} Confirm with \`aws sts get-caller-identity\` if the key is still live.`,
        source: AWS_KEY_SOURCE,
    },
    {
        id: 'secrets/aws-secret-key',
        title: 'AWS secret access key',
        provider: 'AWS',
        severity: 'critical',
        cwe: 'CWE-798',
        why: 'The secret access key is the other half of an AWS credential pair; exposed, it allows full programmatic access to the account.',
        fix: PROVIDER_FIX('AWS'),
        source: String.raw `\baws[_-]?secret[_-]?access[_-]?key\b["'\s]*[:=]\s*["']?([A-Za-z0-9/+=]{40})["']?`,
        flags: 'i',
        group: 1,
    },
    {
        id: 'secrets/github-token',
        title: 'GitHub token',
        provider: 'GitHub',
        severity: 'critical',
        cwe: 'CWE-798',
        why: 'A GitHub token can read or write repositories, issues and CI secrets depending on its scopes, and is a common supply-chain entry point.',
        fix: PROVIDER_FIX('GitHub'),
        source: String.raw `\b(gh[pousr]_[A-Za-z0-9]{36,255})\b`,
        group: 1,
    },
    {
        id: 'secrets/gitlab-token',
        title: 'GitLab personal access token',
        provider: 'GitLab',
        severity: 'critical',
        cwe: 'CWE-798',
        why: 'A GitLab PAT grants API access to projects, pipelines and sometimes the registry.',
        fix: PROVIDER_FIX('GitLab'),
        source: String.raw `\b(glpat-[A-Za-z0-9_-]{20,})\b`,
        group: 1,
    },
    {
        id: 'secrets/stripe-key',
        title: 'Stripe live secret key',
        provider: 'Stripe',
        severity: 'critical',
        cwe: 'CWE-798',
        why: 'A live Stripe secret key can create charges, issue refunds and read customer payment data.',
        fix: PROVIDER_FIX('Stripe'),
        source: String.raw `\b([sr]k_live_[0-9a-zA-Z]{24,99})\b`,
        group: 1,
    },
    {
        id: 'secrets/slack-token',
        title: 'Slack token',
        provider: 'Slack',
        severity: 'high',
        cwe: 'CWE-798',
        why: 'A Slack token can read channel history and post messages as your app or bot.',
        fix: PROVIDER_FIX('Slack'),
        source: String.raw `\b(xox[baprs]-[0-9a-zA-Z]{10,48}(?:-[0-9a-zA-Z]{10,48}){0,2})\b`,
        group: 1,
    },
    {
        id: 'secrets/google-api-key',
        title: 'Google API key',
        provider: 'Google',
        severity: 'high',
        cwe: 'CWE-798',
        why: 'An unrestricted Google API key can run billable API calls and read Google services enabled for the project.',
        fix: PROVIDER_FIX('Google'),
        source: String.raw `\b(AIza[0-9A-Za-z_-]{35})\b`,
        group: 1,
    },
    {
        id: 'secrets/openai-key',
        title: 'OpenAI / Anthropic style API key',
        provider: 'LLM provider',
        severity: 'high',
        cwe: 'CWE-798',
        why: 'An LLM API key bills to your account and can expose data across your organization.',
        fix: PROVIDER_FIX('LLM provider'),
        source: String.raw `\b(sk-(?:proj-|ant-)?[A-Za-z0-9_-]{24,})\b`,
        group: 1,
        validate: (value) => !/^sk-(?:live|test)_/.test(value) && !value.includes('example'),
    },
    {
        id: 'secrets/npm-token',
        title: 'npm access token',
        provider: 'npm',
        severity: 'high',
        cwe: 'CWE-798',
        why: 'An npm token can publish packages under your name — a direct path to a supply-chain attack.',
        fix: PROVIDER_FIX('npm'),
        source: String.raw `\b(npm_[A-Za-z0-9]{36})\b`,
        group: 1,
    },
    {
        id: 'secrets/sendgrid-key',
        title: 'SendGrid API key',
        provider: 'SendGrid',
        severity: 'high',
        cwe: 'CWE-798',
        why: 'A SendGrid key can send email as your domain and read email activity.',
        fix: PROVIDER_FIX('SendGrid'),
        source: String.raw `\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b`,
        group: 1,
    },
    {
        id: 'secrets/database-url',
        title: 'Database URL with embedded password',
        provider: 'database',
        severity: 'high',
        cwe: 'CWE-798',
        why: 'A connection string with a password gives direct database access from anywhere it is readable.',
        fix: 'Rotate the database password, reference it from the environment (DATABASE_URL) and keep real values out of the repo.',
        source: String.raw `\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^:\s/"']+:([^@\s/"']{6,})@`,
        group: 1,
    },
    {
        id: 'secrets/jwt',
        title: 'JSON Web Token in source',
        provider: 'JWT',
        severity: 'medium',
        cwe: 'CWE-798',
        why: 'A committed JWT may embed long-lived claims; if it is a service token it can be replayed until it expires.',
        fix: 'Confirm whether the token is public (e.g. an anon key) or a service credential. Rotate service tokens and load them from the environment.',
        source: String.raw `\b(eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b`,
        group: 1,
    },
    {
        id: 'secrets/generic-credential',
        title: 'Hardcoded credential in an assignment',
        provider: 'credential',
        severity: 'medium',
        cwe: 'CWE-798',
        why: 'A credential-shaped value is assigned a literal. If it is real, anyone with repo access can use it.',
        fix: 'Move the value to an environment variable or secret manager, rotate it if it was ever real.',
        source: String.raw `\b([A-Za-z0-9_.-]*(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|private[_-]?key|access[_-]?key|auth[_-]?token|client[_-]?secret|encryption[_-]?key|signing[_-]?key)[A-Za-z0-9_.-]*)\s*[:=]\s*['"\x60]([^'"\x60\n]{12,200})['"\x60]`,
        flags: 'i',
        group: 2,
        minEntropy: 3.4,
        heuristic: true,
        validate: (value) => !/\s/.test(value) &&
            !/[<>]/.test(value) &&
            !value.startsWith('/') &&
            !/^[a-z]+:[a-z]/i.test(value) &&
            !/^(true|false|null|undefined)$/i.test(value) &&
            !/(\.\.\.|next_|nextjs|webpack)/i.test(value),
    },
];
const PLACEHOLDER = /(?:^|[^a-z])(?:example|sample|placeholder|dummy|fake|redacted|xxxx+|your[_-]?(?:key|token|secret|api)?|changeme|replace[_-]?me|test[_-]?(?:key|token)|notreal|insert[_-]?here|_here|<[^>]*>|\{\{.*?\}\}|\$\{.*?\}|\.\.\.)/i;
const SECRET_SKIP_FILE = /(?:^|\/)(?:package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|yarn\.lock|bun\.lock|go\.sum|poetry\.lock|Cargo\.lock)$/;
const MAX_FINDINGS = 500;
const MAX_PER_FILE = 30;
function isPlaceholder(value) {
    return PLACEHOLDER.test(value);
}
function providerFor(rule) {
    return rule.provider;
}
/** Shared matcher used for the working tree and for git history diffs. */
function findLineMatches(line) {
    const out = [];
    if (line.length > 4000)
        return out;
    for (const rule of RULES) {
        const re = new RegExp(rule.source, `${rule.flags ?? ''}g`);
        let match;
        while ((match = re.exec(line)) !== null) {
            if (match[0].length === 0) {
                re.lastIndex++;
                continue;
            }
            const value = match[rule.group ?? 0] ?? match[0];
            if (!value || value.length < 8)
                continue;
            if (isPlaceholder(value) || isPlaceholder(match[0]))
                continue;
            if (rule.validate && !rule.validate(value))
                continue;
            const entropy = shannonEntropy(value);
            if (rule.minEntropy !== undefined && entropy < rule.minEntropy)
                continue;
            out.push({ rule, value, matchText: match[0], entropy });
            if (rule.heuristic)
                break;
        }
    }
    return out;
}
export async function scanSecrets(ctx) {
    const started = Date.now();
    const files = await ctx.files();
    const tracked = trackedFiles(ctx.root);
    const findings = [];
    const secretHashes = new Set();
    let scanned = 0;
    for (const file of files) {
        if (findings.length >= MAX_FINDINGS)
            break;
        if (SECRET_SKIP_FILE.test(file.path))
            continue;
        const text = await readTextFile(file.absPath);
        if (text === null)
            continue;
        scanned++;
        const lines = text.split(/\r?\n/);
        const seen = new Set();
        let fileFindings = 0;
        for (let i = 0; i < lines.length; i++) {
            const line = lines[i];
            if (line.length > 4000)
                continue;
            const lineNo = i + 1;
            for (const match of findLineMatches(line)) {
                if (findings.length >= MAX_FINDINGS || fileFindings >= MAX_PER_FILE)
                    break;
                const { rule, entropy } = match;
                const { value } = match;
                const key = `${rule.id}:${lineNo}:${value}`;
                if (seen.has(key))
                    continue;
                seen.add(key);
                secretHashes.add(sha256(value));
                const isTracked = tracked ? tracked.has(file.path) : null;
                // Git tracking proves exposure, not validity: the match is still
                // static evidence, so it cannot be `proven`. Only a proof harness
                // that actually ran may claim that.
                const status = rule.heuristic ? 'suspected' : 'confirmed';
                const evidence = [
                    {
                        kind: 'format',
                        summary: `${rule.provider} format matched: ${value.length} chars, ${entropy.toFixed(2)} bits/char entropy`,
                        detail: `Matched ${rule.title.toLowerCase()} pattern "${truncate(match.matchText.replace(value, redactSecret(value, rule.severity)), 180)}".`,
                    },
                ];
                if (isTracked === true) {
                    evidence.push({
                        kind: 'git',
                        summary: 'File is tracked by git — the secret is (or was) part of the published repo.',
                    });
                }
                else if (isTracked === false) {
                    evidence.push({
                        kind: 'git',
                        summary: 'File is present on disk but not tracked by git.',
                        detail: 'It still leaks to anyone with filesystem access or a source archive that includes ignored files.',
                    });
                }
                else {
                    evidence.push({
                        kind: 'git',
                        summary: 'No git repository detected — exposure could not be checked.',
                    });
                }
                const snippet = truncate(line.replace(value, redactSecret(value, rule.severity)).trim(), 200);
                findings.push({
                    id: findingId([rule.id, file.path, snippet, String(lineNo)]),
                    ruleId: rule.id,
                    title: rule.title,
                    severity: rule.severity,
                    category: 'secrets',
                    status,
                    message: `A ${providerFor(rule)} credential is exposed at ${file.path}:${lineNo}.`,
                    why: rule.why,
                    fix: rule.fix,
                    cwe: rule.cwe,
                    file: file.path,
                    line: lineNo,
                    snippet,
                    evidence,
                    ignored: null,
                    blocking: false,
                    ...(isTracked === true ? { references: ['https://cwe.mitre.org/data/definitions/798.html'] } : {}),
                });
                fileFindings++;
            }
        }
    }
    let history;
    if (ctx.config.scan.gitHistory === false) {
        history = { findings: [], detail: 'git history scanning disabled' };
    }
    else {
        history = await scanGitHistory(ctx, secretHashes);
    }
    findings.push(...history.findings);
    return {
        // A repo we cannot read history from must not look green: git may be
        // missing, the checkout may be shallow, or ownership checks may fail.
        status: history.failed ? 'error' : 'ok',
        detail: `${scanned} files scanned for credentials; ${history.detail}`,
        findings,
        stats: {},
    };
}
/* ---------------------------------------------------------- git history */
const HISTORY_FINDING_CAP = 200;
const HISTORY_COMMIT_CAP = 2000;
const HISTORY_BYTE_CAP = 64 * 1024 * 1024;
const HISTORY_TIME_MS = 25_000;
const HISTORY_MARKER = '\u0001shipcheck-commit\u0001';
const REMOVE_FROM_HISTORY = 'https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository';
function unquotePath(value) {
    const trimmed = value.trim();
    if (trimmed.startsWith('"') && trimmed.endsWith('"')) {
        try {
            return JSON.parse(trimmed);
        }
        catch {
            return trimmed.slice(1, -1);
        }
    }
    return trimmed;
}
/**
 * Recover credentials that were committed and later deleted. Deleting a file or
 * rotating the value does not remove it from clones: `git log -p` still has it.
 * We parse added lines from `git log --all -p -U0`, so the finding points at the
 * commit and the historical path, and never stores the credential in clear text.
 */
async function scanGitHistory(ctx, treeHashes) {
    if (!(await pathExists(path.join(ctx.root, '.git')))) {
        return { findings: [], detail: 'no git repository, history not scanned' };
    }
    const started = Date.now();
    const records = new Map();
    let commits = 0;
    let bytes = 0;
    let truncated = false;
    const args = [
        '-C',
        ctx.root,
        '-c',
        'safe.directory=*',
        'log',
        '--all',
        '--no-merges',
        '--full-history',
        '-p',
        '-U0',
        '--no-color',
        '--no-ext-diff',
        '--no-textconv',
        '--diff-filter=ACMRT',
        `--format=${HISTORY_MARKER}%H%x09%an%x09%aI`,
    ];
    let failure = null;
    try {
        await new Promise((resolve, reject) => {
            const child = spawn('git', args, { cwd: ctx.root, stdio: ['ignore', 'pipe', 'pipe'] });
            let stderr = '';
            let settled = false;
            const finish = (error) => {
                if (settled)
                    return;
                settled = true;
                if (error)
                    reject(error);
                else
                    resolve();
            };
            child.stderr.setEncoding('utf8');
            child.stderr.on('data', (chunk) => {
                stderr += chunk;
            });
            const rl = readline.createInterface({ input: child.stdout, crlfDelay: Infinity });
            let commit = '';
            let author = '';
            let date = '';
            let file = null;
            let currentLine = 0;
            rl.on('line', (line) => {
                if (truncated)
                    return;
                bytes += line.length + 1;
                if (bytes > HISTORY_BYTE_CAP || Date.now() - started > HISTORY_TIME_MS) {
                    truncated = true;
                    child.kill();
                    return;
                }
                if (line.startsWith(HISTORY_MARKER)) {
                    const [sha, name, when] = line.slice(HISTORY_MARKER.length).split('\t');
                    commit = sha ?? '';
                    author = name ?? '';
                    date = when ?? '';
                    commits++;
                    if (commits > HISTORY_COMMIT_CAP) {
                        truncated = true;
                        child.kill();
                    }
                    return;
                }
                if (line.startsWith('diff --git ')) {
                    const match = / b\/(.+)$/.exec(line);
                    file = match ? unquotePath(match[1]) : null;
                    currentLine = 0;
                    return;
                }
                if (line.startsWith('Binary files ') || line.startsWith('GIT binary patch')) {
                    file = null;
                    return;
                }
                if (line.startsWith('+++ ')) {
                    const target = line.slice(4).trim();
                    file = target === '/dev/null' ? null : unquotePath(target.replace(/^b\//, ''));
                    return;
                }
                const hunk = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/.exec(line);
                if (hunk) {
                    currentLine = Number(hunk[1]);
                    return;
                }
                if (!file || !line.startsWith('+') || line.startsWith('+++'))
                    return;
                const content = line.slice(1);
                const lineNo = currentLine;
                currentLine++;
                if (content.length > 4000)
                    return;
                if (SECRET_SKIP_FILE.test(file))
                    return;
                if (matchesAny(file, ctx.config.scan.ignore))
                    return;
                for (const match of findLineMatches(content)) {
                    const digest = sha256(match.value);
                    // Still present in the checkout: the working-tree finding covers it.
                    if (treeHashes.has(digest))
                        continue;
                    const key = `${match.rule.id}:${digest}`;
                    const existing = records.get(key);
                    if (existing) {
                        existing.lastCommit = commit;
                        existing.occurrences++;
                        continue;
                    }
                    if (records.size >= HISTORY_FINDING_CAP) {
                        truncated = true;
                        continue;
                    }
                    records.set(key, {
                        rule: match.rule,
                        value: match.value,
                        path: file,
                        line: lineNo,
                        commit,
                        author,
                        date,
                        lastCommit: commit,
                        occurrences: 1,
                    });
                }
            });
            child.on('error', (error) => finish(error));
            child.on('close', (code) => {
                if (code !== 0 && commits === 0) {
                    finish(new Error(stderr.trim() || `git log exited with code ${code}`));
                    return;
                }
                finish();
            });
        });
    }
    catch (error) {
        failure = error instanceof Error ? error.message : String(error);
    }
    if (failure) {
        return { findings: [], detail: `git history not scanned: ${failure}`, failed: true };
    }
    const findings = [...records.values()].map((record) => {
        const shortSha = record.commit.slice(0, 10);
        const redacted = redactSecret(record.value, record.rule.severity);
        const evidence = [
            {
                kind: 'git',
                summary: `Committed ${record.date.slice(0, 10) || 'at an unknown date'} by ${record.author || 'unknown author'} (${shortSha}).`,
                detail: `Commit ${record.commit} added this value at ${record.path}:${record.line}; last touched in ${record.lastCommit.slice(0, 10)}. Any clone of the repository still contains it.`,
            },
            {
                kind: 'format',
                summary: `${record.rule.provider} format matched: ${record.value.length} chars`,
                detail: `Observed value: ${redacted}. Credential validity was not tested.`,
            },
            {
                kind: 'git',
                summary: 'Not present in the current checkout — removed, but recoverable from history.',
            },
        ];
        return {
            id: findingId([record.rule.id, 'git-history', record.path, sha256(record.value).slice(0, 12)]),
            ruleId: record.rule.id,
            title: `${record.rule.title} (removed from HEAD, still in git history)`,
            severity: record.rule.severity,
            category: 'secrets',
            // Format match plus a commit record: strong evidence of exposure, but
            // nothing was executed. Only a proof harness can make a finding `proven`.
            status: 'confirmed',
            message: `A ${record.rule.provider} credential appears in git history at ${record.path}:${record.line} (commit ${shortSha}).`,
            why: `${record.rule.why} Deleting the file does not remove the value: it is stored in the commit object and is served by any clone or fork.`,
            fix: `${record.rule.fix} Because the value is in history, rotate it and rewrite history with git filter-repo (or BFG), then force-push and let collaborators re-clone.`,
            cwe: record.rule.cwe,
            references: [REMOVE_FROM_HISTORY],
            file: record.path,
            line: record.line,
            snippet: truncate(redacted, 200),
            history: {
                commit: record.commit,
                author: record.author,
                date: record.date,
                path: record.path,
                occurrences: record.occurrences,
                stillInHead: false,
            },
            evidence,
            ignored: null,
            blocking: false,
        };
    });
    findings.sort((a, b) => a.severity.localeCompare(b.severity) || a.file.localeCompare(b.file));
    const shallowState = isShallowClone(ctx.root);
    const shallow = shallowState.shallow;
    // git could not answer: say so instead of implying the clone is complete.
    const unknown = shallowState.problem
        ? ` (could not determine whether the clone is shallow: ${shallowState.problem}; history may be incomplete)`
        : '';
    return {
        findings,
        detail: (shallow
            ? `shallow clone: only the fetched commits were scanned (${commits} commit${commits === 1 ? '' : 's'}); run git fetch --unshallow to audit the rest`
            : `${commits} commit${commits === 1 ? '' : 's'} scanned for historical credentials${truncated ? ' (truncated)' : ''}`) + unknown,
        ...(shallow ? { failed: true } : {}),
    };
}
/**
 * A depth-limited clone hides the commits where removed credentials live.
 * `problem` is set when git could not answer (no git, not a repository, a
 * timeout), which is reported rather than being read as "not shallow".
 */
function isShallowClone(root) {
    try {
        return {
            shallow: execFileSync('git', ['-C', root, '-c', 'safe.directory=*', 'rev-parse', '--is-shallow-repository'], { stdio: ['ignore', 'pipe', 'ignore'], encoding: 'utf8', timeout: 5000 }).trim() === 'true',
            problem: null,
        };
    }
    catch (error) {
        return { shallow: false, problem: error instanceof Error ? error.message : String(error) };
    }
}
