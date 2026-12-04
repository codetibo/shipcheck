#!/usr/bin/env node
/**
 * Post (or update) the shipcheck verdict on a pull request.
 *
 * Reads the scan JSON written by the action, renders a compact markdown report
 * with a stable marker, and creates or patches a single comment. Comment
 * failures are warnings, never build failures: a read-only token on a fork PR
 * must not turn a security gate into a broken pipeline.
 *
 * Env: GITHUB_TOKEN, GITHUB_REPOSITORY, GITHUB_API_URL, GITHUB_EVENT_PATH,
 *      GITHUB_STEP_SUMMARY, SCAN_JSON, PR_NUMBER (optional).
 */
import fs from 'node:fs/promises';

const MARKER = '<!-- shipcheck-report -->';

const token = process.env.GITHUB_TOKEN || '';
const repository = process.env.GITHUB_REPOSITORY || '';
const apiUrl = (process.env.GITHUB_API_URL || 'https://api.github.com').replace(/\/+$/, '');
const scanPath = process.env.SCAN_JSON || 'shipcheck.json';

function cell(value) {
  return String(value ?? '').replace(/\|/g, '\\|').replace(/\n+/g, ' ').trim();
}

function shorten(value, max = 160) {
  const text = String(value ?? '').replace(/\s+/g, ' ').trim();
  return text.length <= max ? text : `${text.slice(0, max - 1)}…`;
}

function render(result) {
  const verdict = result.verdict;
  const counts = verdict.counts;
  const lines = [];
  lines.push(MARKER);
  lines.push(`## shipcheck — ${verdict.status === 'SHIP' ? 'SHIP ✅' : 'NOT YET ❌'}`);
  lines.push('');
  lines.push(`**${verdict.headline.replace(/^(SHIP|NOT YET) — /, '')}**`);
  lines.push('');
  lines.push(
    `Score ${verdict.score}/100 · ${counts.total} findings · ${counts.proven} proven by execution · policy blocks on ${verdict.policy.blockOn.join(', ') || 'nothing'}`,
  );
  lines.push('');
  lines.push('| Critical | High | Medium | Low | Total |');
  lines.push('| ---: | ---: | ---: | ---: | ---: |');
  lines.push(
    `| ${counts.critical} | ${counts.high} | ${counts.medium} | ${counts.low} | ${counts.total} |`,
  );
  lines.push('');

  if (verdict.reasons.length === 0) {
    lines.push('No blocking findings. Every open finding is below the policy threshold.');
    lines.push('');
  } else {
    lines.push('### What is blocking');
    lines.push('');
    lines.push('| Severity | Finding | Count | Status | Where |');
    lines.push('| --- | --- | ---: | --- | --- |');
    for (const reason of verdict.reasons.slice(0, 10)) {
      lines.push(
        `| ${cell(reason.severity.toUpperCase())} | ${cell(reason.title)} (\`${cell(reason.ruleId)}\`) | ${reason.count} | ${cell(reason.status)} | ${cell(reason.locations.slice(0, 3).join(', ') || 'repository')} |`,
      );
    }
    if (verdict.reasons.length > 10) {
      lines.push('');
      lines.push(`_…and ${verdict.reasons.length - 10} more blocking rules. See the full report._`);
    }
    lines.push('');
    lines.push('### Top fixes');
    lines.push('');
    for (const reason of verdict.reasons.slice(0, 4)) {
      lines.push(
        `- **${shorten(reason.title, 90)}** — ${shorten(reason.fix, 300)}`,
      );
    }
    lines.push('');
  }

  const scanned = (result.scanners || [])
    .map((scanner) => `${scanner.name}: ${scanner.status}`)
    .join(' · ');
  if (scanned) {
    lines.push(`<sub>Scanners — ${cell(scanned)}</sub>`);
    lines.push('');
  }

  lines.push(
    '<sub>Full evidence and fixes are in `SECURITY.md` and `.shipcheck/findings.md`. ' +
      'Findings marked <b>proven</b> have executed proofs under `.shipcheck/proofs/`.</sub>',
  );
  lines.push('');

  let body = lines.join('\n');
  if (body.length > 60_000) {
    body = `${body.slice(0, 59_000)}\n\n…report truncated by shipcheck.\n`;
  }
  return body;
}

async function findExistingComment(headers, prNumber) {
  for (let page = 1; page <= 5; page++) {
    const response = await fetch(
      `${apiUrl}/repos/${repository}/issues/${prNumber}/comments?per_page=100&page=${page}`,
      { headers },
    );
    if (!response.ok) {
      console.warn(`shipcheck: cannot list PR comments (${response.status}); will try to post.`);
      return null;
    }
    const comments = await response.json();
    const existing = Array.isArray(comments)
      ? comments.find((comment) => typeof comment.body === 'string' && comment.body.includes(MARKER))
      : null;
    if (existing) return existing;
    if (!Array.isArray(comments) || comments.length < 100) return null;
  }
  return null;
}

async function resolvePrNumber() {
  if (process.env.PR_NUMBER) return Number(process.env.PR_NUMBER);
  if (!process.env.GITHUB_EVENT_PATH) return null;
  try {
    const event = JSON.parse(await fs.readFile(process.env.GITHUB_EVENT_PATH, 'utf8'));
    return event?.pull_request?.number ?? event?.issue?.number ?? null;
  } catch {
    return null;
  }
}

async function main() {
  let result;
  try {
    result = JSON.parse(await fs.readFile(scanPath, 'utf8'));
  } catch {
    console.log('shipcheck: no scan report found, skipping comment');
    return;
  }

  const body = render(result);

  if (process.env.GITHUB_STEP_SUMMARY) {
    await fs.appendFile(process.env.GITHUB_STEP_SUMMARY, `${body.replace(MARKER, '')}\n`).catch(() => {});
  }

  const prNumber = await resolvePrNumber();
  if (!prNumber) {
    console.log('shipcheck: not a pull request context, skipping comment');
    return;
  }
  if (!token || !repository) {
    console.log('shipcheck: no token or repository, skipping comment');
    return;
  }

  const headers = {
    authorization: `Bearer ${token}`,
    accept: 'application/vnd.github+json',
    'content-type': 'application/json',
    'x-github-api-version': '2022-11-28',
    'user-agent': 'shipcheck-action',
  };

  const existing = await findExistingComment(headers, prNumber);
  const url = existing
    ? `${apiUrl}/repos/${repository}/issues/comments/${existing.id}`
    : `${apiUrl}/repos/${repository}/issues/${prNumber}/comments`;
  const method = existing ? 'PATCH' : 'POST';

  const response = await fetch(url, { method, headers, body: JSON.stringify({ body }) });
  if (!response.ok) {
    const detail = await response.text().catch(() => '');
    console.warn(
      `shipcheck: could not ${existing ? 'update' : 'post'} the PR comment (${response.status}). ` +
        'Grant `pull-requests: write` in the workflow permissions.',
    );
    if (detail) console.warn(detail.slice(0, 300));
    return;
  }
  console.log(`shipcheck: ${existing ? 'updated' : 'posted'} the PR verdict comment`);
}

await main();
