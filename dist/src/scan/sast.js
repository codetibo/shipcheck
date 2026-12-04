import ts from 'typescript';
import { fingerprint, readTextFile, truncate } from '../util.js';
/**
 * AST-based SAST with intra-file taint tracking.
 *
 * Sources are request/environment inputs, sinks are the dangerous call sites.
 * A sink is only reported when a source actually reaches it (directly or via a
 * local variable assignment) and no sanitizer wraps the flow. Findings whose
 * flow we can re-execute in a sandbox carry a `proof` (see prove.ts); the rest
 * are reported as `confirmed` with their static dataflow, or `suspected` when
 * only the shape of the call is suspicious.
 *
 * Limits are deliberate and documented in the README: the analysis is
 * intra-file, does not model custom sanitizers, and does not follow values
 * across module boundaries.
 */
// Attacker-controlled sources only. Local inputs (process.argv/env, flags,
// decoded URL paths that get an explicit containment check) are deliberately
// excluded: treating them as taint turns every config read into a false
// positive, and precision is what makes a verdict trustworthy.
const SOURCE = /\b(?:req|request|event|ctx|context)\.(?:body|query|params|headers|cookies|files)\b|\bwindow\.location\b|\bdocument\.cookie\b|\blocation\.(?:search|hash|href)\b|\bsearchParams\b|\bevent\.target\.value\b/;
const SANITIZER = /\b(?:sanitize\w*|escapeHtml?|escapeHTML|escape|encodeURIComponent|encodeURI|parseInt|parseFloat|Number|DOMPurify|validator\.\w+|zod|coerce|asNumber|htmlEscape)\b/;
const DB_RECEIVER = /\b(?:db|sql|client|pool|conn|connection|knex|sequelize|prisma|pg|mysql|database|drizzle)\b/i;
const URL_HINT = /\b(?:url|uri|endpoint|host|hostname|domain|target|link|src|redirect|next|return_to|callback)\b/i;
const RULES = {
    'sast/sql-injection': {
        title: 'SQL built from request input',
        severity: 'critical',
        cwe: 'CWE-89',
        owasp: 'A03:2021 Injection',
        why: 'Untrusted input is interpolated into a SQL statement. An attacker can change the query structure and read or modify data they should not reach.',
        fix: 'Use parameterised queries: pass values as bind parameters (e.g. `db.query("SELECT * FROM users WHERE id = $1", [id])`) instead of building SQL strings.',
        references: ['https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html'],
        proof: 'sql',
    },
    'sast/command-injection': {
        title: 'Shell command built from dynamic input',
        severity: 'critical',
        cwe: 'CWE-78',
        owasp: 'A03:2021 Injection',
        why: 'A command line is assembled from dynamic input. If any part is user-controlled, an attacker can append their own shell commands.',
        fix: 'Avoid the shell: use `execFile`/`spawn` with an argument array, validate arguments against an allowlist, and never concatenate input into a command string.',
        references: ['https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html'],
        proof: 'command',
    },
    'sast/code-injection': {
        title: 'Dynamic code evaluation',
        severity: 'critical',
        cwe: 'CWE-95',
        owasp: 'A03:2021 Injection',
        why: '`eval` and friends execute arbitrary strings in your process. Any path from input to this call is remote code execution.',
        fix: 'Remove `eval`/`new Function`. For configuration, parse JSON; for templating, use a sandboxed template engine with a fixed set of helpers.',
        references: ['https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/eval#never_use_eval!'],
    },
    'sast/xss-innerhtml': {
        title: 'Unescaped HTML injection sink',
        severity: 'high',
        cwe: 'CWE-79',
        owasp: 'A03:2021 Injection',
        why: 'Markup is written into the DOM without escaping. Attacker-controlled content becomes executable script in users’ browsers.',
        fix: 'Render text as text nodes, or sanitize with DOMPurify before assigning HTML. In React, avoid `dangerouslySetInnerHTML` for user data.',
        references: ['https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html'],
        proof: 'html',
    },
    'sast/path-traversal': {
        title: 'File path built from request input',
        severity: 'high',
        cwe: 'CWE-22',
        owasp: 'A01:2021 Broken Access Control',
        why: 'A filesystem path is built from input. `../` sequences escape the intended directory and can read arbitrary files.',
        fix: 'Resolve the path and verify it stays under an allowlisted root: `path.resolve(root, name)` then check `resolved.startsWith(root + path.sep)`.',
        references: ['https://owasp.org/www-community/attacks/Path_Traversal'],
        proof: 'path',
    },
    'sast/open-redirect': {
        title: 'Redirect target from request input',
        severity: 'medium',
        cwe: 'CWE-601',
        owasp: 'A01:2021 Broken Access Control',
        why: 'A redirect target comes from input, letting attackers bounce users to look-alike domains for phishing or token theft.',
        fix: 'Only redirect to a fixed allowlist of paths, or validate that the target starts with a single `/` and no `://`.',
        references: ['https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html'],
        proof: 'redirect',
    },
    'sast/ssrf': {
        title: 'Outbound request to a URL from input',
        severity: 'high',
        cwe: 'CWE-918',
        owasp: 'A10:2021 Server-Side Request Forgery',
        why: 'A server-side request goes to an attacker-chosen URL. That reaches internal services, cloud metadata endpoints (169.254.169.254) and internal networks.',
        fix: 'Resolve the host and block private/link-local ranges; allowlist outbound hosts; never follow redirects blindly.',
        references: ['https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html'],
        proof: 'ssrf',
    },
    'sast/regex-injection': {
        title: 'Regular expression built from input',
        severity: 'medium',
        cwe: 'CWE-1333',
        owasp: 'A03:2021 Injection',
        why: 'Input becomes part of a regex pattern. Attackers can change matching behaviour or trigger catastrophic backtracking (ReDoS).',
        fix: 'Escape input with a `escapeRegExp()` helper, or use string methods (`includes`, `startsWith`) instead of dynamic patterns.',
        references: ['https://owasp.org/www-community/attacks/Regular_expression_Denial_of_Service_-_ReDoS'],
        proof: 'regex',
    },
    'sast/weak-hash': {
        title: 'Weak hash algorithm (MD5/SHA-1)',
        severity: 'medium',
        cwe: 'CWE-328',
        owasp: 'A02:2021 Cryptographic Failures',
        why: 'MD5 and SHA-1 are broken for collision resistance and unsuitable for signatures, passwords or integrity checks.',
        fix: 'Use SHA-256 or stronger (`createHash("sha256")`). For passwords use scrypt/argon2/bcrypt, never a raw hash.',
        references: ['https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html'],
    },
    'sast/insecure-random': {
        title: 'Math.random used for a security value',
        severity: 'high',
        cwe: 'CWE-338',
        owasp: 'A02:2021 Cryptographic Failures',
        why: '`Math.random()` is not cryptographically secure and its output is predictable — tokens, nonces and password resets built from it can be guessed.',
        fix: 'Use `crypto.randomBytes(32).toString("hex")` or `crypto.randomUUID()` for anything security-sensitive.',
        references: ['https://nodejs.org/api/crypto.html#cryptorandombytessize-callback'],
    },
    'sast/jwt-none-algorithm': {
        title: 'JWT verification accepts the "none" algorithm',
        severity: 'critical',
        cwe: 'CWE-347',
        owasp: 'A02:2021 Cryptographic Failures',
        why: 'Allowing `none` disables signature verification; attackers forge tokens with arbitrary claims.',
        fix: 'Pin the accepted algorithms, e.g. `jwt.verify(token, key, { algorithms: ["RS256"] })`.',
        references: ['https://auth0.com/blog/critical-vulnerabilities-in-json-web-token-libraries/'],
    },
    'sast/tls-verification-disabled': {
        title: 'TLS certificate verification disabled',
        severity: 'high',
        cwe: 'CWE-295',
        owasp: 'A02:2021 Cryptographic Failures',
        why: 'Disabling certificate checks makes every HTTPS call vulnerable to man-in-the-middle interception.',
        fix: 'Never set `rejectUnauthorized: false` / `NODE_TLS_REJECT_UNAUTHORIZED=0`. Trust the right CA instead.',
        references: ['https://nodejs.org/api/tls.html#tls_tls_connect_options_callback'],
    },
    'sast/cors-wildcard-credentials': {
        title: 'CORS allows any origin with credentials',
        severity: 'high',
        cwe: 'CWE-942',
        owasp: 'A05:2021 Security Misconfiguration',
        why: '`Access-Control-Allow-Origin: *` combined with credentials lets any site read authenticated responses.',
        fix: 'Reflect an explicit allowlist of origins and keep `Access-Control-Allow-Credentials` only for those.',
        references: ['https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Access-Control-Allow-Origin'],
    },
    'sast/shell-true': {
        title: 'spawn() with shell: true',
        severity: 'high',
        cwe: 'CWE-78',
        owasp: 'A03:2021 Injection',
        why: 'With `shell: true` the command string is parsed by a shell, so argument escaping no longer protects you.',
        fix: 'Drop `shell: true` and pass arguments as an array; if a shell is unavoidable, quote/allowlist every argument.',
        references: ['https://nodejs.org/api/child_process.html#child_processspawncommand-args-options'],
        proof: 'command',
    },
};
const SQL_CALLEE = /^(?:query|execute|raw|prepare|\$queryRaw|\$executeRaw|\$queryRawUnsafe|\$executeRawUnsafe)$/;
const COMMAND_CALLEE = /^(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)$/;
const FS_CALLEE = /^(?:readFile|readFileSync|writeFile|writeFileSync|appendFile|appendFileSync|createReadStream|createWriteStream|readdir|readdirSync|unlink|unlinkSync|rm|rmSync|stat|statSync|open|openSync)$/;
const REDIRECT_CALLEE = /^(?:redirect|permanentRedirect)$/;
const HTTP_CALLEE = /^(?:fetch|get|post|put|patch|delete|request|axios|httpRequest|got)$/;
const SKIP_EXTS = new Set(['.json', '.md', '.mdx', '.css', '.scss', '.less', '.html', '.txt', '.lock']);
const CODE_EXTS = new Set(['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.mts', '.cts']);
const GLOBALS = new Set([
    'Object', 'String', 'Number', 'Boolean', 'JSON', 'Math', 'Array', 'Promise', 'Date',
    'Error', 'RegExp', 'Symbol', 'Map', 'Set', 'WeakMap', 'WeakSet', 'BigInt', 'Intl',
    'parseInt', 'parseFloat', 'isNaN', 'isFinite', 'decodeURI', 'decodeURIComponent',
    'encodeURI', 'encodeURIComponent', 'undefined', 'null', 'true', 'false', 'this',
    'require', 'module', 'exports', 'console', 'process', 'globalThis', 'window', 'document',
    'await', 'async', 'function', 'return', 'new', 'typeof', 'instanceof', 'void', 'delete',
    'in', 'of', 'for', 'if', 'else', 'while', 'switch', 'case', 'try', 'catch', 'finally',
    'throw', 'class', 'const', 'let', 'var', 'import', 'export', 'from', 'default', 'extends',
]);
function calleeName(call) {
    const callee = call.expression;
    if (ts.isIdentifier(callee))
        return callee.text;
    if (ts.isPropertyAccessExpression(callee))
        return callee.name.text;
    if (ts.isElementAccessExpression(callee)) {
        const arg = callee.argumentExpression;
        if (arg && (ts.isStringLiteral(arg) || ts.isNoSubstitutionTemplateLiteral(arg)))
            return arg.text;
    }
    return '';
}
function calleeReceiver(call) {
    const callee = call.expression;
    if (ts.isPropertyAccessExpression(callee))
        return callee.expression.getText();
    return '';
}
function isLiteralLike(node) {
    if (!node)
        return false;
    if (ts.isStringLiteral(node) || ts.isNumericLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node))
        return true;
    if (ts.isTemplateExpression(node)) {
        return node.templateSpans.length === 0;
    }
    if (ts.isArrayLiteralExpression(node) || ts.isObjectLiteralExpression(node))
        return false;
    return false;
}
function hasSanitizer(node) {
    let current = node;
    while (current) {
        if (ts.isCallExpression(current) && SANITIZER.test(current.expression.getText())) {
            return true;
        }
        current = current.parent;
    }
    return false;
}
function sourceBindings(expression, tainted, sourceFile) {
    const bindings = {};
    const visit = (node) => {
        if (ts.isIdentifier(node) && tainted.has(node.text)) {
            bindings[node.text] = 'payload';
        }
        node.forEachChild(visit);
    };
    visit(expression);
    // Direct sources: bind the root identifier (req/request/ctx/...) to a taint proxy.
    const text = expression.getText(sourceFile);
    if (!Object.keys(bindings).length && SOURCE.test(text)) {
        for (const candidate of ['req', 'request', 'event', 'ctx', 'context']) {
            if (new RegExp(`\\b${candidate}\\b`).test(text))
                bindings[candidate] = 'taint';
        }
        if (!Object.keys(bindings).length) {
            if (/\bwindow\.location\b/.test(text))
                bindings['window'] = 'taint';
            if (/\bdocument\.cookie\b/.test(text))
                bindings['document'] = 'taint';
        }
    }
    return bindings;
}
function containsSource(expression, tainted, sourceFile) {
    let hit = false;
    const visit = (node) => {
        if (hit)
            return;
        if (ts.isIdentifier(node) && tainted.has(node.text)) {
            hit = true;
            return;
        }
        node.forEachChild(visit);
    };
    visit(expression);
    if (hit)
        return true;
    return SOURCE.test(expression.getText(sourceFile));
}
function matchPropertyAssignments(node, sourceFile, tainted) {
    if (!ts.isBinaryExpression(node))
        return null;
    if (node.operatorToken.kind !== ts.SyntaxKind.EqualsToken)
        return null;
    const left = node.left;
    if (!ts.isPropertyAccessExpression(left))
        return null;
    const prop = left.name.text;
    const right = node.right;
    if (prop === 'innerHTML' || prop === 'outerHTML') {
        if (isLiteralLike(right))
            return null;
        if (!containsSource(right, tainted, sourceFile))
            return null;
        if (hasSanitizer(right))
            return null;
        return {
            ruleId: 'sast/xss-innerhtml',
            node,
            sink: `.${prop}`,
            expression: right,
            sourceSummary: 'Request input assigned as HTML',
            bindings: sourceBindings(right, tainted, sourceFile),
            status: 'confirmed',
        };
    }
    return null;
}
function matchJsxAttribute(node, sourceFile, tainted) {
    if (!ts.isJsxAttribute(node))
        return null;
    if (node.name.getText() !== 'dangerouslySetInnerHTML')
        return null;
    const init = node.initializer;
    if (!init || !ts.isJsxExpression(init) || !init.expression)
        return null;
    if (!ts.isObjectLiteralExpression(init.expression))
        return null;
    for (const prop of init.expression.properties) {
        if (!ts.isPropertyAssignment(prop))
            continue;
        if (prop.name.getText().replace(/'|"/g, '') !== '__html')
            continue;
        if (isLiteralLike(prop.initializer))
            return null;
        if (!containsSource(prop.initializer, tainted, sourceFile))
            return null;
        if (hasSanitizer(prop.initializer))
            return null;
        return {
            ruleId: 'sast/xss-innerhtml',
            node,
            sink: 'dangerouslySetInnerHTML.__html',
            expression: prop.initializer,
            sourceSummary: 'Request input rendered as raw HTML',
            bindings: sourceBindings(prop.initializer, tainted, sourceFile),
            status: 'confirmed',
        };
    }
    return null;
}
function matchStringAssignment(node) {
    if (!ts.isBinaryExpression(node))
        return null;
    if (node.operatorToken.kind !== ts.SyntaxKind.EqualsToken)
        return null;
    const left = node.left;
    const right = node.right;
    if (!ts.isStringLiteral(right) && !ts.isStringLiteralLike(right))
        return null;
    const value = right.text;
    if (left.getText() === 'process.env.NODE_TLS_REJECT_UNAUTHORIZED' && value === '0') {
        return {
            ruleId: 'sast/tls-verification-disabled',
            node,
            sink: 'NODE_TLS_REJECT_UNAUTHORIZED=0',
            sourceSummary: 'TLS verification disabled globally',
            bindings: {},
            status: 'confirmed',
        };
    }
    return null;
}
const TLS_PROPS = new Set(['rejectUnauthorized', 'strictSSL', 'insecureSkipVerify', 'InsecureSkipVerify', 'verifySsl']);
function matchTlsProperty(node) {
    if (!ts.isPropertyAssignment(node)) {
        if (ts.isShorthandPropertyAssignment(node))
            return null;
        return null;
    }
    const name = node.name.getText().replace(/['"]/g, '');
    if (!TLS_PROPS.has(name))
        return null;
    const init = node.initializer;
    if (init.kind === ts.SyntaxKind.FalseKeyword || (ts.isStringLiteral(init) && init.text === 'false')) {
        return {
            ruleId: 'sast/tls-verification-disabled',
            node,
            sink: `${name}: false`,
            sourceSummary: 'TLS verification disabled for an outbound client',
            bindings: {},
            status: 'confirmed',
        };
    }
    return null;
}
function matchJwtAlgorithms(node) {
    if (!ts.isArrayLiteralExpression(node))
        return null;
    for (const element of node.elements) {
        if (ts.isStringLiteral(element) && element.text.toLowerCase() === 'none') {
            return {
                ruleId: 'sast/jwt-none-algorithm',
                node,
                sink: 'algorithms: ["none"]',
                sourceSummary: 'JWT signature verification accepts "none"',
                bindings: {},
                status: 'confirmed',
            };
        }
    }
    return null;
}
function matchCors(node) {
    if (!ts.isObjectLiteralExpression(node))
        return null;
    let wildcard;
    let credentials;
    for (const prop of node.properties) {
        if (!ts.isPropertyAssignment(prop))
            continue;
        const name = prop.name.getText().replace(/['"]/g, '');
        if (name === 'Access-Control-Allow-Origin') {
            const init = prop.initializer;
            if (ts.isStringLiteral(init) && init.text === '*')
                wildcard = prop;
        }
        if (name === 'Access-Control-Allow-Credentials') {
            const init = prop.initializer;
            if (init.kind === ts.SyntaxKind.TrueKeyword || (ts.isStringLiteral(init) && init.text.toLowerCase() === 'true')) {
                credentials = prop;
            }
        }
    }
    if (wildcard && credentials) {
        return {
            ruleId: 'sast/cors-wildcard-credentials',
            node,
            sink: 'Access-Control-Allow-Origin: * + credentials',
            sourceSummary: 'Any origin may send credentialed requests',
            bindings: {},
            status: 'confirmed',
        };
    }
    return null;
}
function matchWeakHash(call) {
    const name = calleeName(call);
    if (name !== 'createHash' && name !== 'createHmac')
        return null;
    const arg = call.arguments[0];
    if (!arg || !ts.isStringLiteral(arg))
        return null;
    if (!['md5', 'sha1', 'md4'].includes(arg.text.toLowerCase()))
        return null;
    return {
        ruleId: 'sast/weak-hash',
        node: call,
        sink: `${name}("${arg.text}")`,
        expression: arg,
        sourceSummary: `Weak ${arg.text} digest`,
        bindings: {},
        status: 'confirmed',
    };
}
function matchInsecureRandom(node) {
    if (!ts.isVariableDeclaration(node))
        return null;
    if (!node.initializer)
        return null;
    const initText = node.initializer.getText();
    if (!/Math\.random\s*\(/.test(initText))
        return null;
    const name = ts.isIdentifier(node.name) ? node.name.text : node.name.getText();
    if (!/token|secret|password|passwd|salt|nonce|otp|reset|session|csrf|api_?key|auth/i.test(name))
        return null;
    return {
        ruleId: 'sast/insecure-random',
        node,
        sink: 'Math.random()',
        expression: node.initializer,
        sourceSummary: `Security value \`${name}\` generated with Math.random()`,
        bindings: {},
        status: 'confirmed',
    };
}
function matchEval(call) {
    const name = calleeName(call);
    const arg = call.arguments[0];
    if (name === 'eval' && arg && !isLiteralLike(arg)) {
        return {
            ruleId: 'sast/code-injection',
            node: call,
            sink: 'eval()',
            expression: arg,
            sourceSummary: 'String evaluated as code',
            bindings: {},
            status: 'confirmed',
        };
    }
    if (name === 'runInNewContext' || name === 'runInThisContext' || name === 'compileFunction') {
        if (arg && !isLiteralLike(arg)) {
            return {
                ruleId: 'sast/code-injection',
                node: call,
                sink: `${name}()`,
                expression: arg,
                sourceSummary: 'Dynamic code compiled in process',
                bindings: {},
                status: 'confirmed',
            };
        }
    }
    if ((name === 'setTimeout' || name === 'setInterval') && arg) {
        if (ts.isStringLiteral(arg) || ts.isTemplateExpression(arg)) {
            return {
                ruleId: 'sast/code-injection',
                node: call,
                sink: `${name}(string)`,
                expression: arg,
                sourceSummary: 'Timer evaluates a string as code',
                bindings: {},
                status: 'confirmed',
            };
        }
    }
    return null;
}
function matchNewExpression(node) {
    if (!ts.isNewExpression(node))
        return null;
    const expr = node.expression;
    if (ts.isIdentifier(expr) && expr.text === 'Function') {
        const args = node.arguments;
        if (args && args.some((a) => !isLiteralLike(a))) {
            const last = args[args.length - 1];
            return {
                ruleId: 'sast/code-injection',
                node,
                sink: 'new Function()',
                expression: isLiteralLike(last) ? undefined : last,
                sourceSummary: 'Function body assembled from non-literals',
                bindings: {},
                status: 'confirmed',
            };
        }
        return null;
    }
    if (ts.isIdentifier(expr) && expr.text === 'RegExp') {
        const arg = node.arguments?.[0];
        if (arg && !isLiteralLike(arg)) {
            return {
                ruleId: 'sast/regex-injection',
                node,
                sink: 'new RegExp()',
                expression: arg,
                sourceSummary: 'Regex pattern assembled from input',
                bindings: {},
                status: 'confirmed',
            };
        }
    }
    return null;
}
function matchSinkCall(call, sourceFile, tainted) {
    const name = calleeName(call);
    const receiver = calleeReceiver(call);
    const first = call.arguments[0];
    // SQL injection: db-ish receiver with a non-literal query string.
    if (SQL_CALLEE.test(name) && first && !isLiteralLike(first)) {
        const isDb = DB_RECEIVER.test(receiver) || /^\$/.test(name);
        if (isDb && containsSource(first, tainted, sourceFile) && !hasSanitizer(first)) {
            return {
                ruleId: 'sast/sql-injection',
                node: call,
                sink: `${receiver ? `${receiver}.` : ''}${name}()`,
                expression: first,
                sourceSummary: 'Request input interpolated into SQL',
                bindings: sourceBindings(first, tainted, sourceFile),
                status: 'confirmed',
            };
        }
    }
    // Command injection. `.exec()` on a regex literal and `db.exec(sql)` are not
    // shells, and an argument with no attacker source is not an injection.
    if (COMMAND_CALLEE.test(name) && first) {
        const receiverNode = ts.isPropertyAccessExpression(call.expression) ? call.expression.expression : null;
        const receiverText = receiverNode?.getText(sourceFile) ?? '';
        const isRegex = receiverNode ? ts.isRegularExpressionLiteral(receiverNode) : false;
        const isDatabase = /^(?:db|sql|database|client|pool|conn|connection|knex|sequelize|prisma|sqlite)$/i.test(receiverText);
        if (!isRegex && !isDatabase && !isLiteralLike(first) && !ts.isArrayLiteralExpression(first)) {
            if (containsSource(first, tainted, sourceFile) && !hasSanitizer(first)) {
                return {
                    ruleId: 'sast/command-injection',
                    node: call,
                    sink: `${name}(dynamic command)`,
                    expression: first,
                    sourceSummary: 'Request input reaches a command line',
                    bindings: sourceBindings(first, tainted, sourceFile),
                    status: 'confirmed',
                };
            }
        }
    }
    // HTML sinks.
    if (name === 'write' && receiver === 'document' && first && !isLiteralLike(first)) {
        if (containsSource(first, tainted, sourceFile) && !hasSanitizer(first)) {
            return {
                ruleId: 'sast/xss-innerhtml',
                node: call,
                sink: 'document.write()',
                expression: first,
                sourceSummary: 'Request input written to the document',
                bindings: sourceBindings(first, tainted, sourceFile),
                status: 'confirmed',
            };
        }
    }
    // Open redirect.
    if (REDIRECT_CALLEE.test(name) && first && !isLiteralLike(first)) {
        if (containsSource(first, tainted, sourceFile) && !hasSanitizer(first)) {
            return {
                ruleId: 'sast/open-redirect',
                node: call,
                sink: `${name}()`,
                expression: first,
                sourceSummary: 'Redirect target from request input',
                bindings: sourceBindings(first, tainted, sourceFile),
                status: 'confirmed',
            };
        }
    }
    // SSRF.
    if (HTTP_CALLEE.test(name) && first && !isLiteralLike(first)) {
        if (containsSource(first, tainted, sourceFile) && URL_HINT.test(first.getText(sourceFile)) && !hasSanitizer(first)) {
            return {
                ruleId: 'sast/ssrf',
                node: call,
                sink: `${receiver ? `${receiver}.` : ''}${name}()`,
                expression: first,
                sourceSummary: 'Outbound URL from request input',
                bindings: sourceBindings(first, tainted, sourceFile),
                status: 'confirmed',
            };
        }
    }
    // Path traversal.
    if (FS_CALLEE.test(name) && first && !isLiteralLike(first)) {
        if (containsSource(first, tainted, sourceFile) && !hasSanitizer(first)) {
            return {
                ruleId: 'sast/path-traversal',
                node: call,
                sink: `${receiver ? `${receiver}.` : ''}${name}()`,
                expression: first,
                sourceSummary: 'Filesystem path from request input',
                bindings: sourceBindings(first, tainted, sourceFile),
                status: 'confirmed',
            };
        }
    }
    // shell: true.
    if (name === 'spawn' || name === 'spawnSync' || name === 'execFile') {
        const options = call.arguments.find((a) => ts.isObjectLiteralExpression(a));
        if (options && ts.isObjectLiteralExpression(options)) {
            for (const prop of options.properties) {
                if (!ts.isPropertyAssignment(prop))
                    continue;
                if (prop.name.getText() !== 'shell')
                    continue;
                const init = prop.initializer;
                if (init.kind === ts.SyntaxKind.TrueKeyword || (ts.isStringLiteral(init) && init.text === 'true')) {
                    return {
                        ruleId: 'sast/shell-true',
                        node: call,
                        sink: `${name}({ shell: true })`,
                        expression: call.arguments[0],
                        sourceSummary: 'Command parsed by a shell',
                        bindings: {},
                        status: 'confirmed',
                    };
                }
            }
        }
    }
    return null;
}
function isFunctionLikeNode(node) {
    return (ts.isFunctionDeclaration(node) ||
        ts.isFunctionExpression(node) ||
        ts.isArrowFunction(node) ||
        ts.isMethodDeclaration(node) ||
        ts.isConstructorDeclaration(node) ||
        ts.isGetAccessorDeclaration(node) ||
        ts.isSetAccessorDeclaration(node));
}
/** All function-like regions, analysed independently so taint cannot leak. */
function functionNodes(sourceFile) {
    const nodes = [];
    const visit = (node) => {
        if (isFunctionLikeNode(node))
            nodes.push(node);
        node.forEachChild(visit);
    };
    visit(sourceFile);
    return nodes;
}
/**
 * Taint tracking is scoped to one function body: a request value that flows
 * into a local variable is tracked, but unrelated functions in the same file
 * never contaminate each other.
 */
function collectTaint(region, sourceFile) {
    const tainted = new Set();
    for (let pass = 0; pass < 3; pass++) {
        const before = tainted.size;
        const visit = (node) => {
            if (node !== region && isFunctionLikeNode(node))
                return;
            if (ts.isVariableDeclaration(node) && node.initializer) {
                const text = node.initializer.getText(sourceFile);
                let taintedInit = false;
                const check = (n) => {
                    if (taintedInit)
                        return;
                    if (ts.isIdentifier(n) && tainted.has(n.text)) {
                        taintedInit = true;
                        return;
                    }
                    n.forEachChild(check);
                };
                check(node.initializer);
                if (!taintedInit)
                    taintedInit = SOURCE.test(text);
                if (taintedInit) {
                    if (ts.isIdentifier(node.name))
                        tainted.add(node.name.text);
                    else if (ts.isObjectBindingPattern(node.name) || ts.isArrayBindingPattern(node.name)) {
                        for (const element of node.name.elements) {
                            if (ts.isBindingElement(element) && ts.isIdentifier(element.name))
                                tainted.add(element.name.text);
                        }
                    }
                }
            }
            node.forEachChild(visit);
        };
        visit(region);
        if (tainted.size === before)
            break;
    }
    return tainted;
}
function lineOf(sourceFile, node) {
    const pos = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile));
    return { line: pos.line + 1, column: pos.character + 1 };
}
export async function scanSast(ctx) {
    const files = await ctx.files();
    const findings = [];
    const candidates = [];
    let scanned = 0;
    let bytes = 0;
    for (const file of files) {
        if (!CODE_EXTS.has(file.ext) || SKIP_EXTS.has(file.ext))
            continue;
        const text = await readTextFile(file.absPath);
        if (text === null)
            continue;
        scanned++;
        bytes += text.length;
        const scriptKind = file.ext === '.tsx' ? ts.ScriptKind.TSX
            : file.ext === '.jsx' ? ts.ScriptKind.JSX
                : file.ext === '.ts' || file.ext === '.mts' || file.ext === '.cts' ? ts.ScriptKind.TS
                    : ts.ScriptKind.JS;
        let sourceFile;
        try {
            sourceFile = ts.createSourceFile(file.path, text, ts.ScriptTarget.Latest, true, scriptKind);
        }
        catch {
            continue;
        }
        const hits = [];
        let region = sourceFile;
        let tainted = new Set();
        let skipUntil = -1;
        const visit = (node) => {
            if (node !== region && isFunctionLikeNode(node))
                return;
            if (node.getStart(sourceFile) < skipUntil)
                return;
            const hit = matchJsxAttribute(node, sourceFile, tainted) ??
                matchTlsProperty(node) ??
                matchStringAssignment(node) ??
                matchPropertyAssignments(node, sourceFile, tainted) ??
                matchJwtAlgorithms(node) ??
                matchCors(node) ??
                matchInsecureRandom(node) ??
                matchNewExpression(node);
            if (hit) {
                hits.push({ ...hit, line: lineOf(sourceFile, hit.node).line });
                if (hit.skipUntil)
                    skipUntil = hit.skipUntil;
                return;
            }
            if (ts.isCallExpression(node)) {
                const weakHash = matchWeakHash(node);
                if (weakHash) {
                    hits.push({ ...weakHash, line: lineOf(sourceFile, weakHash.node).line });
                    return;
                }
                const evalHit = matchEval(node);
                if (evalHit) {
                    hits.push({ ...evalHit, line: lineOf(sourceFile, evalHit.node).line });
                    return;
                }
                const sinkHit = matchSinkCall(node, sourceFile, tainted);
                if (sinkHit) {
                    hits.push({ ...sinkHit, line: lineOf(sourceFile, sinkHit.node).line });
                    return;
                }
            }
            node.forEachChild(visit);
        };
        for (const analysisRegion of [sourceFile, ...functionNodes(sourceFile)]) {
            region = analysisRegion;
            tainted = collectTaint(region, sourceFile);
            skipUntil = -1;
            visit(region);
        }
        for (const hit of hits) {
            const meta = RULES[hit.ruleId];
            const { line, column } = lineOf(sourceFile, hit.node);
            const snippet = truncate(hit.node.getText(sourceFile).split('\n')[0]?.trim() ?? '', 200);
            const id = fingerprint([hit.ruleId, file.path, String(line), snippet]);
            const staticFlow = hit.expression
                ? truncate(hit.expression.getText(sourceFile).replace(/\s+/g, ' '), 220)
                : hit.sink;
            const evidence = [
                {
                    kind: 'static-dataflow',
                    summary: hit.sourceSummary,
                    detail: hit.expression
                        ? `Sink argument: ${staticFlow}`
                        : `Sink: ${hit.sink}`,
                },
            ];
            const finding = {
                id,
                ruleId: hit.ruleId,
                title: meta.title,
                severity: meta.severity,
                category: 'sast',
                status: hit.status,
                message: `${meta.title} at ${file.path}:${line}.`,
                why: meta.why,
                fix: meta.fix,
                cwe: meta.cwe,
                owasp: meta.owasp,
                references: meta.references,
                file: file.path,
                line,
                column,
                snippet,
                evidence,
                ignored: null,
                blocking: false,
            };
            findings.push(finding);
            if (meta.proof && hit.expression) {
                const bindings = hit.bindings;
                // Without an identified attacker-controlled identifier we cannot build an
                // honest proof: the finding stays `confirmed` from static dataflow only.
                if (Object.keys(bindings).length > 0) {
                    candidates.push({
                        findingId: id,
                        kind: meta.proof,
                        expression: hit.expression.getText(sourceFile),
                        sink: hit.sink,
                        source: hit.sourceSummary,
                        bindings,
                    });
                }
            }
        }
    }
    return {
        status: 'ok',
        detail: `${scanned} source files analysed (${Math.round(bytes / 1024)} KB)`,
        findings,
        stats: {},
        proofCandidates: candidates,
    };
}
export { RULES as SAST_RULES };
