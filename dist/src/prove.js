import { spawn } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import ts from 'typescript';
import { encryptionKey, encrypt } from './crypto.js';
import { withArtifactLock } from './store/lock.js';
import { ensureDir, truncate, writePrivateFile } from './util.js';
/**
 * Turning findings into proofs.
 *
 * For a SAST sink we generate a `node:test` file that evaluates the exact sink
 * argument in a `node:vm` sandbox, with the attacker-controlled identifier
 * bound to a payload. The test passes only if the payload shows up in the sink
 * argument unescaped. The harness lives under `.shipcheck/proofs/` and the
 * evaluation is bounded by a 250 ms timeout.
 *
 * The harness is generated from repository code, so it is not trusted: it runs
 * in a child process with a bounded environment (`proofEnvironment`) and a 20 s
 * timeout, and `--no-prove` skips execution entirely. `node:vm` is a correctness
 * boundary for the evaluation, not a security sandbox.
 *
 * The proof demonstrates the dataflow (payload reaches the dangerous argument).
 * It is not a live exploit against a running application.
 */
const PAYLOADS = {
    sql: {
        payload: "' OR 1=1 -- ",
        expect: "' OR 1=1",
        summary: 'SQL payload reaches the query string',
    },
    command: {
        payload: '; touch /tmp/shipcheck-poc #',
        expect: '; touch /tmp/shipcheck-poc',
        summary: 'Shell metacharacters reach the command string',
    },
    html: {
        payload: '<img src=x onerror="alert(1)">',
        expect: '<img src=x',
        summary: 'HTML payload reaches the DOM sink',
    },
    path: {
        payload: '../../../../etc/passwd',
        expect: 'etc/passwd',
        summary: 'Traversal payload escapes the base directory',
    },
    redirect: {
        payload: 'https://evil.example/login',
        expect: 'evil.example',
        summary: 'Attacker origin reaches the redirect target',
    },
    ssrf: {
        payload: 'http://169.254.169.254/latest/meta-data/',
        expect: '169.254.169.254',
        summary: 'Metadata endpoint reaches the outbound request',
    },
    regex: {
        payload: '.*',
        expect: '.*',
        summary: 'Attacker pattern reaches the regex source',
    },
};
const GLOBALS = new Set([
    'undefined', 'null', 'true', 'false', 'this', 'new', 'typeof', 'instanceof',
    'await', 'async', 'function', 'return', 'void', 'delete', 'in', 'of', 'for',
    'if', 'else', 'while', 'switch', 'catch', 'try', 'throw', 'class', 'const',
    'let', 'var', 'import', 'export', 'from', 'default', 'extends', 'yield',
    'Math', 'JSON', 'Number', 'String', 'Boolean', 'Object', 'Array', 'Promise',
    'URL', 'Buffer', 'Symbol', 'RegExp', 'Date', 'Map', 'Set', 'parseInt',
    'parseFloat', 'isNaN', 'encodeURIComponent', 'decodeURIComponent',
]);
const REAL_GLOBALS = new Set([
    'Math', 'JSON', 'Number', 'String', 'Boolean', 'Object', 'Array', 'Promise',
    'URL', 'Buffer', 'Symbol', 'RegExp', 'Date', 'Map', 'Set', 'parseInt',
    'parseFloat', 'isNaN', 'encodeURIComponent', 'decodeURIComponent',
]);
const MAX_PROOFS = 80;
function transpile(source) {
    try {
        const out = ts.transpileModule(source, {
            compilerOptions: {
                target: ts.ScriptTarget.ES2022,
                module: ts.ModuleKind.ESNext,
                isolatedModules: true,
            },
            reportDiagnostics: true,
        });
        const errors = (out.diagnostics ?? []).filter((d) => d.category === ts.DiagnosticCategory.Error);
        if (errors.length > 0)
            return null;
        return out.outputText;
    }
    catch {
        return null;
    }
}
function transpileExpression(expression) {
    const statement = transpile(`(${expression});`);
    if (!statement)
        return null;
    return statement
        .replace(/^\s*["']use strict["'];?/, '')
        .replace(/;\s*$/, '')
        .trim();
}
function identifiers(expression) {
    let sourceFile;
    try {
        sourceFile = ts.createSourceFile('proof.ts', `(${expression});`, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
    }
    catch {
        return [];
    }
    const names = new Set();
    const visit = (node) => {
        if (ts.isIdentifier(node)) {
            const parent = node.parent;
            const isPropertyName = parent !== undefined &&
                ((ts.isPropertyAccessExpression(parent) && parent.name === node) ||
                    (ts.isPropertyAssignment(parent) && parent.name === node) ||
                    (ts.isMethodDeclaration(parent) && parent.name === node) ||
                    (ts.isPropertyDeclaration(parent) && parent.name === node));
            if (!isPropertyName) {
                const name = node.text;
                if (!GLOBALS.has(name) && /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(name))
                    names.add(name);
            }
        }
        node.forEachChild(visit);
    };
    visit(sourceFile);
    return [...names];
}
function generateSource(candidate, title, jsExpression) {
    const { payload, expect, summary } = PAYLOADS[candidate.kind];
    const sandboxLines = [];
    for (const name of identifiers(candidate.expression)) {
        const mode = candidate.bindings[name];
        const value = mode === 'payload'
            ? 'PAYLOAD'
            : mode === 'taint'
                ? 'taint()'
                : name === 'path'
                    ? 'nodePath'
                    : REAL_GLOBALS.has(name)
                        ? name
                        : 'stub()';
        sandboxLines.push(`sandbox[${JSON.stringify(name)}] = ${value};`);
    }
    return `/**
 * Generated by shipcheck (${candidate.kind} proof).
 * Generated from the code under scan, so it is not trusted code: shipcheck
 * runs it in a child with a bounded environment. It imports nothing from the
 * project and evaluates one expression in node:vm with a 250ms timeout.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import nodePath from 'node:path';
import vm from 'node:vm';

const PAYLOAD = ${JSON.stringify(payload)};
const EXPECTED = ${JSON.stringify(expect)};
const SOURCE = ${JSON.stringify(jsExpression)};

function stub(): any {
  const fn: any = (value: unknown) => value;
  const proxy: any = new Proxy(fn, {
    get: (_target, key) => (key === 'then' ? undefined : proxy),
  });
  return proxy;
}

function taint(): any {
  const proxy: any = new Proxy(function () {}, {
    get: (_target, key) =>
      key === Symbol.toPrimitive || key === 'toString' ? () => PAYLOAD : proxy,
    apply: () => proxy,
  });
  return proxy;
}

const sandbox: Record<string, any> = {};
${sandboxLines.join('\n')}

test(${JSON.stringify(`${title} — ${summary}`)}, () => {
  const result = vm.runInNewContext(SOURCE, sandbox, { timeout: 250 });
  const out = typeof result === 'string' ? result : String(result);
  assert.ok(
    out.includes(EXPECTED),
    'payload did not reach ${candidate.sink.replace(/\\/g, '\\\\').replace(/'/g, "\\'")} unescaped; got: ' +
      String(out).slice(0, 300)
  );
});
`;
}
const PROOF_TIMEOUT_MS = 20_000;
/**
 * The environment a proof child inherits: enough for Node to start and for a
 * harness to reach temp space and pick a locale, nothing more. The harness is
 * generated from the repository under scan, so handing it `{...process.env}`
 * handed a malicious checkout every CI token and cloud key the runner held.
 */
const PROOF_ENV_ALLOWLIST = [
    'PATH',
    'HOME',
    'USERPROFILE',
    'TMPDIR',
    'TMP',
    'TEMP',
    'LANG',
    'LC_ALL',
    'TZ',
    'SystemRoot',
    'windir',
    'ComSpec',
    'PATHEXT',
];
export function proofEnvironment(env = process.env) {
    const bounded = {};
    for (const name of PROOF_ENV_ALLOWLIST) {
        const value = env[name];
        if (value !== undefined)
            bounded[name] = value;
    }
    return bounded;
}
/**
 * Run one harness without blocking the event loop. The previous `spawnSync`
 * stopped the process — and with it the dashboard, its health check and any
 * other request — for up to 20 s per proof, up to `MAX_PROOFS` times.
 */
function runNodeTest(proofPath, cwd, env) {
    return new Promise((resolve) => {
        const child = spawn(process.execPath, ['--test', proofPath], {
            cwd,
            env,
            stdio: ['ignore', 'pipe', 'pipe'],
        });
        let stdout = '';
        let stderr = '';
        const timer = setTimeout(() => child.kill('SIGKILL'), PROOF_TIMEOUT_MS);
        child.stdout.on('data', (chunk) => {
            stdout += chunk.toString();
        });
        child.stderr.on('data', (chunk) => {
            stderr += chunk.toString();
        });
        child.on('error', (error) => {
            clearTimeout(timer);
            resolve({ status: null, stdout, stderr: `${stderr}${error.message}` });
        });
        child.on('close', (status) => {
            clearTimeout(timer);
            resolve({ status, stdout, stderr });
        });
    });
}
export async function runProofs(root, findings, candidates, log) {
    // Harness files live next to the scan artifacts; take the same repo lock.
    return withArtifactLock(path.resolve(root), () => runProofsLocked(root, findings, candidates, log));
}
async function runProofsLocked(root, findings, candidates, log) {
    const summary = { attempted: 0, proven: 0, failed: 0 };
    if (candidates.length === 0)
        return summary;
    const byId = new Map(findings.map((finding) => [finding.id, finding]));
    const dir = path.join(root, '.shipcheck', 'proofs');
    await ensureDir(dir);
    let generated = 0;
    for (const candidate of candidates) {
        if (generated >= MAX_PROOFS)
            break;
        const finding = byId.get(candidate.findingId);
        if (!finding || finding.ignored || finding.baseline)
            continue;
        if (finding.status === 'refuted')
            continue;
        const jsExpression = transpileExpression(candidate.expression);
        if (!jsExpression) {
            finding.evidence.push({
                kind: 'dynamic-proof',
                summary: 'Proof harness could not be generated for this expression.',
            });
            continue;
        }
        const js = transpile(generateSource(candidate, finding.title, jsExpression));
        if (!js) {
            finding.evidence.push({
                kind: 'dynamic-proof',
                summary: 'Proof harness failed to compile; finding stays at static confidence.',
            });
            continue;
        }
        generated++;
        const fileName = `${finding.id}.test.mjs`;
        const proofPath = path.join(dir, fileName);
        // With SHIPCHECK_KEY the harness is stored as an envelope. node cannot
        // execute an envelope, so the child runs an owner-only temporary copy that
        // is removed as soon as it finishes; only the encrypted file is kept.
        const passphrase = encryptionKey();
        let run;
        if (passphrase) {
            const tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'shipcheck-proof-'));
            try {
                const tempPath = path.join(tempDir, 'proof.test.mjs');
                await fs.writeFile(tempPath, js, { mode: 0o600 });
                // Repository-derived code runs in this child, so it gets the bounded
                // set: no runner secrets, and no NODE_TEST_CONTEXT to make the harness
                // skip itself when shipcheck is executed by a test.
                run = await runNodeTest(tempPath, root, proofEnvironment());
            }
            finally {
                await fs.rm(tempDir, { recursive: true, force: true }).catch(() => undefined);
            }
            await fs.writeFile(proofPath, encrypt(js, passphrase), { mode: 0o600 });
        }
        else {
            await writePrivateFile(proofPath, js);
            run = await runNodeTest(proofPath, root, proofEnvironment());
        }
        summary.attempted++;
        const output = `${run.stdout}\n${run.stderr}`.trim();
        const ok = run.status === 0 && !/not ok|AssertionError/.test(output);
        const relative = path.relative(root, proofPath).split(path.sep).join('/');
        finding.proof = {
            path: relative,
            // An encrypted harness cannot be handed to node directly; `shipcheck prove`
            // decrypts it (to a temporary copy) and runs it again.
            command: passphrase ? `shipcheck prove ${finding.id.slice(0, 8)}` : `node --test ${relative}`,
            ok,
            payload: PAYLOADS[candidate.kind].payload,
            output: truncate(output.split('\n').slice(-14).join('\n'), 900),
        };
        finding.evidence.push({
            kind: 'dynamic-proof',
            summary: ok
                ? `Proof executed: ${PAYLOADS[candidate.kind].summary}.`
                : 'Proof harness ran but the payload did not reproduce; treat this finding as unverified.',
            detail: `Sink: ${candidate.sink}`,
            proofPath: relative,
            transcript: finding.proof.output,
        });
        if (ok) {
            finding.status = 'proven';
            summary.proven++;
        }
        else {
            finding.status = 'suspected';
            summary.failed++;
        }
        log(`proof ${ok ? 'passed' : 'did not reproduce'}: ${finding.ruleId} ${finding.file ?? ''}:${finding.line ?? ''}`);
    }
    return summary;
}
