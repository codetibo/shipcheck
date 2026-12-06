import { randomUUID, timingSafeEqual } from 'node:crypto';
import fs from 'node:fs/promises';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadConfig, saveConfig } from '../config.js';
import { encryptionKey } from '../crypto.js';
import { runScan } from '../scan/index.js';
import { getProject, getScan, listProjects, recordScan, dashboardSummary, } from '../store/db.js';
import { envFlag, envOsvUrl, isJsonObject, ShipcheckError } from '../util.js';
import { asFindingId, asProjectId, asScanId } from '../types.js';
import { pathExists } from '../util.js';
const TOKEN_COOKIE = 'shipcheck_token';
const CONTENT_TYPES = {
    '.html': 'text/html; charset=utf-8',
    '.js': 'text/javascript; charset=utf-8',
    '.css': 'text/css; charset=utf-8',
    '.json': 'application/json; charset=utf-8',
    '.svg': 'image/svg+xml',
    '.png': 'image/png',
    '.woff2': 'font/woff2',
    '.ico': 'image/x-icon',
};
function webRoot(options) {
    if (options.webDir)
        return options.webDir;
    const here = path.dirname(fileURLToPath(import.meta.url));
    // dist/src/server -> dist/web ; src/server -> web
    return path.resolve(here, '../../web');
}
/**
 * Every response carries these. The dashboard can accept a risk with one click,
 * so framing it would let another page supply the click; the CSP is also the
 * backstop for any future `innerHTML` mistake in `web/app.js`. Inline *style
 * attributes* are used throughout that file, hence `'unsafe-inline'` for styles
 * only — there are no inline scripts, so `script-src` stays `'self'`.
 */
const SECURITY_HEADERS = {
    'x-frame-options': 'DENY',
    'content-security-policy': "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; " +
        "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; " +
        "object-src 'none'; base-uri 'none'; form-action 'self'",
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'no-referrer',
};
function sendJson(res, status, body) {
    const payload = JSON.stringify(body);
    res.writeHead(status, {
        ...SECURITY_HEADERS,
        'content-type': 'application/json; charset=utf-8',
        'cache-control': 'no-store',
        'content-length': Buffer.byteLength(payload),
    });
    res.end(payload);
}
function sendError(res, status, message) {
    sendJson(res, status, { error: message });
}
/**
 * An unexpected failure is logged with everything needed to find it and
 * answered with nothing: paths, SQLite diagnostics and git stderr are exactly
 * what an attacker probing the filesystem wants, so the client gets an id that
 * points at the server-side log line instead of the message.
 */
function sendInternalError(req, res, error) {
    const requestId = randomUUID();
    const detail = error instanceof Error ? (error.stack ?? error.message) : String(error);
    console.error(`shipcheck: request ${requestId} failed — ${req.method ?? 'GET'} ${req.url ?? '/'}\n${detail}`);
    if (!res.headersSent)
        sendJson(res, 500, { error: 'internal error', requestId });
    else
        res.destroy();
}
/** Where a classified failure becomes an HTTP status. */
function sendClassifiedError(res, error) {
    if (error.code === 'invalid-input') {
        sendError(res, 400, error.message);
        return true;
    }
    if (error.code === 'not-found') {
        sendError(res, 404, error.message);
        return true;
    }
    if (error.code === 'upstream') {
        sendError(res, 502, error.message);
        return true;
    }
    return false;
}
/**
 * Build the request URL, or `null` when the request line or `Host` header is
 * not parseable. `Host` is attacker-controlled and Node's HTTP parser accepts
 * values the WHATWG URL parser rejects (`Host: a b`), so this is the first
 * thing on a request that can throw. Returning `null` keeps that failure inside
 * the handler's error path instead of letting it escape as a rejection.
 */
function parseRequestUrl(req) {
    try {
        return new URL(req.url ?? '/', `http://${req.headers.host ?? 'localhost'}`);
    }
    catch {
        return null;
    }
}
async function readBody(req) {
    const chunks = [];
    let size = 0;
    for await (const chunk of req) {
        const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        size += buffer.length;
        if (size > 1_000_000)
            throw new ShipcheckError('invalid-input', 'request body too large');
        chunks.push(buffer);
    }
    if (size === 0)
        return {};
    try {
        return JSON.parse(Buffer.concat(chunks).toString('utf8'));
    }
    catch {
        throw new ShipcheckError('invalid-input', 'invalid JSON body');
    }
}
/**
 * `readBody` returns `unknown`; every endpoint needs an object. Returning `null`
 * lets the caller answer 400 instead of asserting and throwing on a body of
 * `null`, `42` or `[]` — which used to surface as a 500.
 */
async function readJsonObjectBody(req) {
    const body = await readBody(req);
    return isJsonObject(body) ? body : null;
}
/**
 * Constant-time token comparison. Length is the only thing that leaks, and a
 * length mismatch is not a secret worth keeping.
 */
function tokenMatches(expected, provided) {
    if (provided === null || provided.length === 0)
        return false;
    const a = Buffer.from(expected, 'utf8');
    const b = Buffer.from(provided, 'utf8');
    return a.length === b.length && timingSafeEqual(a, b);
}
/** Header, then query, then the cookie a browser got from `?token=`. */
function suppliedToken(req, url) {
    const header = req.headers['x-shipcheck-token'];
    if (typeof header === 'string' && header.length > 0)
        return header;
    const authorization = req.headers.authorization;
    if (typeof authorization === 'string' && authorization.startsWith('Bearer ')) {
        return authorization.slice('Bearer '.length);
    }
    const query = url.searchParams.get('token');
    if (query !== null && query.length > 0)
        return query;
    for (const part of (req.headers.cookie ?? '').split(';')) {
        const separator = part.indexOf('=');
        if (separator < 0)
            continue;
        if (part.slice(0, separator).trim() !== TOKEN_COOKIE)
            continue;
        return decodeURIComponent(part.slice(separator + 1).trim());
    }
    return null;
}
/**
 * A browser sends `Origin` on cross-site writes. Non-browser clients (curl,
 * scripts, the test suite) send none, and an absent header is allowed; a
 * present one must name this dashboard.
 */
function isSameOrigin(req) {
    const origin = req.headers.origin;
    if (origin === undefined)
        return true;
    try {
        return new URL(origin).host === (req.headers.host ?? '');
    }
    catch {
        return false;
    }
}
/** `application/json` is not a CORS-simple content-type, so requiring it forces
 * a preflight for any cross-origin caller. */
function hasJsonContentType(req) {
    const type = req.headers['content-type'];
    if (typeof type !== 'string')
        return false;
    return type.split(';')[0].trim().toLowerCase() === 'application/json';
}
/**
 * Resolve both sides before comparing, so `..` and symlinks cannot escape a
 * registration root.
 */
async function withinRegisterRoots(candidate, roots) {
    if (roots.length === 0)
        return false;
    const resolved = await fs.realpath(candidate).catch(() => null);
    if (resolved === null)
        return false;
    for (const root of roots) {
        const realRoot = await fs.realpath(root).catch(() => null);
        if (realRoot === null)
            continue;
        if (resolved === realRoot || resolved.startsWith(realRoot + path.sep))
            return true;
    }
    return false;
}
async function scanProject(root) {
    return runScan({
        root,
        offline: envFlag('SHIPCHECK_OFFLINE') === true,
        osvUrl: envOsvUrl(),
        updateBaseline: false,
        ignoreBaseline: false,
        log: () => { },
    });
}
async function serveStatic(root, pathname, res) {
    const relative = pathname === '/' ? 'index.html' : decodeURIComponent(pathname).replace(/^\/+/, '');
    const filePath = path.resolve(root, relative);
    if (!filePath.startsWith(path.resolve(root) + path.sep) && filePath !== path.resolve(root, 'index.html')) {
        sendError(res, 403, 'forbidden');
        return true;
    }
    if (!(await pathExists(filePath)))
        return false;
    const stat = await fs.stat(filePath).catch(() => null);
    if (!stat || !stat.isFile())
        return false;
    const data = await fs.readFile(filePath);
    res.writeHead(200, {
        ...SECURITY_HEADERS,
        'content-type': CONTENT_TYPES[path.extname(filePath)] ?? 'application/octet-stream',
        'cache-control': relative === 'index.html' ? 'no-store' : 'public, max-age=300',
        'content-length': data.length,
    });
    res.end(data);
    return true;
}
function findingFrom(scan, findingId) {
    return scan.findings.find((finding) => finding.id === findingId) ?? null;
}
export async function startServer(options) {
    const root = webRoot(options);
    const assets = await pathExists(path.join(root, 'index.html'));
    if (!assets) {
        throw new Error(`dashboard assets missing at ${root} (run npm run build)`);
    }
    // Scans are CPU-bound, and the dashboard polls while they run. Serialising
    // them keeps a burst of POSTs from running several scans (and their proof
    // children) at once; each caller still awaits its own scan and receives the
    // same response shape as before.
    let scanQueue = Promise.resolve();
    const scanProjectQueued = (projectRoot) => {
        const run = scanQueue.then(() => scanProject(projectRoot));
        scanQueue = run.catch(() => undefined);
        return run;
    };
    const handler = async (req, res) => {
        try {
            const url = parseRequestUrl(req);
            if (url === null) {
                sendError(res, 400, 'invalid request URL');
                return;
            }
            const pathname = url.pathname;
            const method = req.method ?? 'GET';
            // The dashboard is an operator console, not a public service. With a token
            // configured every route needs it except the health probe; a browser lands
            // once with `?token=` and keeps an HttpOnly SameSite cookie, so the
            // existing dashboard JavaScript authenticates without changes.
            const healthProbe = pathname === '/api/health' && method === 'GET';
            if (options.token !== undefined && !healthProbe) {
                const queryToken = url.searchParams.get('token');
                // Only a page request bootstraps a cookie. An API call carrying `?token=`
                // is authenticated by `suppliedToken` below and answered directly, so a
                // scripted client never has to follow a redirect.
                if (queryToken !== null && !pathname.startsWith('/api/')) {
                    if (!tokenMatches(options.token, queryToken)) {
                        sendError(res, 401, 'unauthorized');
                        return;
                    }
                    const cleared = new URL(url.href);
                    cleared.searchParams.delete('token');
                    res.writeHead(302, {
                        ...SECURITY_HEADERS,
                        location: `${cleared.pathname}${cleared.search}`,
                        'set-cookie': `${TOKEN_COOKIE}=${encodeURIComponent(options.token)}; Path=/; HttpOnly; SameSite=Strict`,
                        'cache-control': 'no-store',
                    });
                    res.end();
                    return;
                }
                if (!tokenMatches(options.token, suppliedToken(req, url))) {
                    sendError(res, 401, 'unauthorized');
                    return;
                }
            }
            if (!pathname.startsWith('/api/')) {
                if (method !== 'GET' && method !== 'HEAD') {
                    sendError(res, 405, 'method not allowed');
                    return;
                }
                if (await serveStatic(root, pathname, res))
                    return;
                if (await serveStatic(root, '/index.html', res))
                    return;
                sendError(res, 404, 'not found');
                return;
            }
            // Mutations must be JSON and, when a browser labels the request, same-origin:
            // a text/plain form POST from any website used to reach these routes.
            if (method !== 'GET' && method !== 'HEAD') {
                if (!isSameOrigin(req)) {
                    sendError(res, 403, 'cross-origin request refused');
                    return;
                }
                if (method === 'POST' && !hasJsonContentType(req)) {
                    sendError(res, 415, 'content-type must be application/json');
                    return;
                }
            }
            if (healthProbe) {
                sendJson(res, 200, { ok: true, version: 1 });
                return;
            }
            if (pathname === '/api/summary' && method === 'GET') {
                // `encrypted` is operator state, not database state: the dashboard shows
                // whether the files on disk are envelopes, which is what the browser
                // cannot see for itself.
                sendJson(res, 200, { ...dashboardSummary(options.store), encrypted: encryptionKey() !== null });
                return;
            }
            if (pathname === '/api/projects' && method === 'GET') {
                sendJson(res, 200, { projects: listProjects(options.store) });
                return;
            }
            if (pathname === '/api/projects' && method === 'POST') {
                const body = await readJsonObjectBody(req);
                if (body === null) {
                    sendError(res, 400, 'expected a JSON object body');
                    return;
                }
                const requestedPath = body.path;
                if (typeof requestedPath !== 'string' || requestedPath.length === 0) {
                    sendError(res, 400, 'path is required');
                    return;
                }
                const projectRoot = path.resolve(requestedPath);
                const stat = await fs.stat(projectRoot).catch(() => null);
                if (!stat?.isDirectory()) {
                    sendError(res, 400, `not a directory: ${projectRoot}`);
                    return;
                }
                // Scans read a tree and write SECURITY.md + config into it. Only the
                // directories the server was started with are allowed, resolved through
                // realpath so `..` and symlinks cannot walk out of them.
                if (!(await withinRegisterRoots(projectRoot, options.registerRoots ?? []))) {
                    sendError(res, 403, 'path is outside the registered project roots');
                    return;
                }
                const scan = await scanProjectQueued(projectRoot);
                recordScan(options.store, scan);
                sendJson(res, 201, { project: listProjects(options.store).find((p) => p.path === projectRoot), scan });
                return;
            }
            const projectMatch = /^\/api\/projects\/([^/]+)$/.exec(pathname);
            if (projectMatch && method === 'GET') {
                const detail = getProject(options.store, asProjectId(projectMatch[1]));
                if (!detail) {
                    sendError(res, 404, 'project not found');
                    return;
                }
                sendJson(res, 200, detail);
                return;
            }
            const rescanMatch = /^\/api\/projects\/([^/]+)\/scan$/.exec(pathname);
            if (rescanMatch && method === 'POST') {
                const project = listProjects(options.store).find((p) => p.id === asProjectId(rescanMatch[1]));
                if (!project) {
                    sendError(res, 404, 'project not found');
                    return;
                }
                const scan = await scanProjectQueued(project.path);
                recordScan(options.store, scan);
                sendJson(res, 200, getProject(options.store, project.id));
                return;
            }
            const scanMatch = /^\/api\/scans\/([^/]+)$/.exec(pathname);
            if (scanMatch && method === 'GET') {
                const scan = getScan(options.store, asScanId(scanMatch[1]));
                if (!scan) {
                    sendError(res, 404, 'scan not found');
                    return;
                }
                sendJson(res, 200, scan);
                return;
            }
            const ignoreMatch = /^\/api\/scans\/([^/]+)\/findings\/([^/]+)\/ignore$/.exec(pathname);
            if (ignoreMatch && method === 'POST') {
                const scan = getScan(options.store, asScanId(ignoreMatch[1]));
                if (!scan) {
                    sendError(res, 404, 'scan not found');
                    return;
                }
                const finding = findingFrom(scan, asFindingId(ignoreMatch[2]));
                if (!finding) {
                    sendError(res, 404, 'finding not found');
                    return;
                }
                const body = await readJsonObjectBody(req);
                if (body === null) {
                    sendError(res, 400, 'expected a JSON object body');
                    return;
                }
                const reason = typeof body.reason === 'string' ? body.reason.trim() : '';
                if (reason.length < 4) {
                    sendError(res, 400, 'a written reason of at least 4 characters is required');
                    return;
                }
                let days;
                if (body.days !== undefined) {
                    if (typeof body.days !== 'number' || !Number.isInteger(body.days) || body.days < 1) {
                        sendError(res, 400, 'days must be a whole number between 1 and 3650');
                        return;
                    }
                    days = Math.min(3650, body.days);
                }
                const config = await loadConfig(scan.project.path);
                const expires = days ? new Date(Date.now() + days * 86_400_000).toISOString().slice(0, 10) : undefined;
                config.policy.ignore.push({
                    rules: [finding.ruleId],
                    paths: finding.file ? [finding.file] : undefined,
                    reason,
                    author: 'dashboard',
                    expires,
                });
                await saveConfig(scan.project.path, config);
                const rescan = await scanProjectQueued(scan.project.path);
                recordScan(options.store, rescan);
                const registered = listProjects(options.store).find((p) => p.path === scan.project.path);
                sendJson(res, 200, { ok: true, project: registered ? getProject(options.store, registered.id) : null });
                return;
            }
            const unignoreMatch = /^\/api\/scans\/([^/]+)\/findings\/([^/]+)\/ignore$/.exec(pathname);
            if (unignoreMatch && method === 'DELETE') {
                const scan = getScan(options.store, asScanId(unignoreMatch[1]));
                if (!scan) {
                    sendError(res, 404, 'scan not found');
                    return;
                }
                const finding = findingFrom(scan, asFindingId(unignoreMatch[2]));
                if (!finding) {
                    sendError(res, 404, 'finding not found');
                    return;
                }
                const config = await loadConfig(scan.project.path);
                const index = finding.ignored?.ruleIndex;
                let removed = false;
                if (typeof index === 'number' && config.policy.ignore[index]) {
                    config.policy.ignore.splice(index, 1);
                    removed = true;
                }
                if (!removed) {
                    // The client may be looking at an older scan; find the rule that
                    // actually accepts this finding in the current config.
                    const matchIndex = config.policy.ignore.findIndex((rule) => {
                        const rules = rule.rules ?? [];
                        if (!rules.includes(finding.ruleId))
                            return false;
                        if (!finding.file)
                            return true;
                        return !rule.paths?.length || rule.paths.includes(finding.file);
                    });
                    if (matchIndex >= 0) {
                        config.policy.ignore.splice(matchIndex, 1);
                        removed = true;
                    }
                }
                if (removed) {
                    await saveConfig(scan.project.path, config);
                }
                const rescan = await scanProjectQueued(scan.project.path);
                recordScan(options.store, rescan);
                const registered = listProjects(options.store).find((p) => p.path === scan.project.path);
                sendJson(res, 200, { ok: true, project: registered ? getProject(options.store, registered.id) : null });
                return;
            }
            sendError(res, 404, 'unknown endpoint');
        }
        catch (error) {
            if (error instanceof ShipcheckError && sendClassifiedError(res, error))
                return;
            sendInternalError(req, res, error);
        }
    };
    const server = http.createServer((req, res) => {
        // The handler answers its own failures. This catch is for a throw from
        // outside its try block: without it the rejection is unhandled and Node
        // terminates the process, taking the dashboard down with one request.
        handler(req, res).catch((error) => {
            sendInternalError(req, res, error);
        });
    });
    // Node's HTTP parser rejects malformed requests before the handler runs. A
    // listener owns the response; answering 400 keeps a broken client from
    // holding the connection open or taking the server down.
    server.on('clientError', (error, socket) => {
        const code = 'code' in error ? error.code : undefined;
        if (code === 'ECONNRESET' || !socket.writable) {
            socket.destroy();
            return;
        }
        socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
    });
    await new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(options.port, options.host, () => resolve());
    });
    const address = server.address();
    const port = typeof address === 'object' && address ? address.port : options.port;
    const displayHost = options.host === '0.0.0.0' ? 'localhost' : options.host;
    return {
        server,
        url: `http://${displayHost}:${port}`,
        close: () => new Promise((resolve, reject) => {
            server.close((error) => (error ? reject(error) : resolve()));
        }),
    };
}
