/* shipcheck dashboard — vanilla ES modules, no build step. */

const state = {
  projects: [],
  summary: null,
  projectId: null,
  detail: null,
  filters: { severity: 'all', category: 'all', status: 'all', history: 'all', q: '' },
  loading: false,
};

const $ = (selector, root = document) => root.querySelector(selector);

const escapeHtml = (value = '') =>
  String(value).replace(/[&<>"']/g, (char) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;',
  })[char]);

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
const CATEGORIES = ['all', 'sast', 'sca', 'secrets', 'iac'];

async function api(path, options = {}) {
  const response = await fetch(path, {
    headers: { 'content-type': 'application/json' },
    ...options,
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    // Unexpected failures carry only a request id; the detail stays in the server log.
    const suffix = data.requestId ? ` (request ${data.requestId})` : '';
    throw new Error(`${data.error || `${response.status} ${response.statusText}`}${suffix}`);
  }
  return data;
}

function toast(message, isError = false) {
  const node = $('#toast');
  node.textContent = message;
  node.className = `toast show${isError ? ' error' : ''}`;
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => {
    node.className = 'toast';
  }, 3600);
}

function timeAgo(iso) {
  if (!iso) return 'never';
  const seconds = Math.round((Date.now() - new Date(iso).getTime()) / 1000);
  if (seconds < 60) return 'just now';
  if (seconds < 3600) return `${Math.round(seconds / 60)}m ago`;
  if (seconds < 86400) return `${Math.round(seconds / 3600)}h ago`;
  return `${Math.round(seconds / 86400)}d ago`;
}

function severityTag(severity) {
  return `<span class="sev-tag ${escapeHtml(severity)}">${escapeHtml(severity)}</span>`;
}

function provenance(status) {
  const label = status === 'proven' ? 'proven' : status === 'confirmed' ? 'confirmed' : status === 'refuted' ? 'refuted' : 'unverified';
  return `<span class="provenance ${escapeHtml(status)}">${label}</span>`;
}

/* -------------------------------------------------------------- sidebar */

function renderSidebar() {
  const projects = state.projects
    .map((project) => {
      const dot = project.verdict === 'SHIP' ? 'ship' : project.verdict === 'NOT YET' ? 'notyet' : 'none';
      const meta = project.verdict
        ? `${project.blocking} blocking · ${timeAgo(project.updatedAt)}`
        : 'not scanned';
      return `
        <button class="project ${project.id === state.projectId ? 'active' : ''}" data-action="select-project" data-id="${escapeHtml(project.id)}">
          <span class="status-dot ${dot}"></span>
          <span class="project-name" title="${escapeHtml(project.path)}">${escapeHtml(project.name)}</span>
          <span class="project-meta mono">${escapeHtml(meta)}</span>
        </button>`;
    })
    .join('');
  $('#projects').innerHTML = projects || '<div class="project-meta" style="padding:8px 10px">no projects yet</div>';

  const summary = state.summary;
  const notYet = summary ? summary.notYet : state.projects.filter((p) => p.verdict === 'NOT YET').length;
  const blocking = summary ? summary.blocking : state.projects.reduce((total, p) => total + p.blocking, 0);
  $('#side-stats').innerHTML = `
    <div class="stat"><b>${summary ? summary.projects : state.projects.length}</b><span>projects</span></div>
    <div class="stat ${notYet ? 'danger' : ''}"><b>${notYet}</b><span>not yet</span></div>
    <div class="stat ${blocking ? 'danger' : ''}"><b>${blocking}</b><span>blocking</span></div>
    <div class="stat"><b>${summary ? summary.scans : 0}</b><span>scans</span></div>`;

  // Encryption is server state the page cannot otherwise observe.
  const encryption = $('#encryption-state');
  if (encryption) {
    const sealed = summary ? summary.encrypted === true : false;
    encryption.textContent = summary ? (sealed ? 'encrypted at rest' : 'plaintext at rest') : 'checking…';
    encryption.className = sealed ? 'on' : 'off';
    encryption.title = sealed
      ? 'SHIPCHECK_KEY is set: artifacts, proofs and shipcheck.db are encrypted at rest'
      : 'SHIPCHECK_KEY is not set: artifacts, proofs and shipcheck.db are plaintext (0600)';

    // Rotation is only possible while this dashboard is not holding the database.
    const rotation = $('#rotation-hint');
    if (rotation) {
      rotation.hidden = !sealed;
      rotation.title = sealed
        ? 'Stop this dashboard, then run: SHIPCHECK_KEY=<current> SHIPCHECK_NEW_KEY=<new> shipcheck rekey'
        : '';
    }
  }
}

/* ----------------------------------------------------------------- hero */

function renderHero(latest) {
  const verdict = latest.verdict;
  const counts = verdict.counts;
  const chips = SEVERITIES.filter((severity) => counts[severity] > 0)
    .map(
      (severity) =>
        `<span class="chip sev-${severity}">${severity} <b>${counts[severity]}</b></span>`,
    )
    .join('');
  const scanners = latest.scanners
    .map(
      (scanner) =>
        `<span class="scanner ${scanner.status}"><span class="dot"></span>${scanner.name} · ${scanner.status}</span>`,
    )
    .join('');

  return `
    <section class="hero ${verdict.status === 'SHIP' ? 'ship' : 'blocked'}">
      <div class="hero-main">
        <div class="hero-badge">${escapeHtml(verdict.status)}</div>
        <h1>${escapeHtml(verdict.headline)}</h1>
        <p class="hero-sub">
          Scanned ${timeAgo(latest.finishedAt)} · ${latest.findings.length} findings ·
          ${counts.proven} proven by execution · policy blocks on
          ${verdict.policy.blockOn.map((s) => escapeHtml(s)).join(', ') || 'nothing'}
        </p>
        <div class="counts">
          ${chips || '<span class="chip">no findings</span>'}
          ${verdict.policy.baselineCount ? `<span class="chip">${verdict.policy.baselineCount} baselined</span>` : ''}
          ${verdict.policy.ignoreCount ? `<span class="chip">${verdict.policy.ignoreCount} ignored</span>` : ''}
          ${verdict.policy.expiredIgnores ? `<span class="chip sev-medium">${verdict.policy.expiredIgnores} expired ignore</span>` : ''}
        </div>
        <div class="counts">${scanners}</div>
      </div>
      <div class="hero-score">
        <div class="score">${verdict.score}<span>/100</span></div>
        <div class="score-label">posture score</div>
      </div>
    </section>`;
}

function renderPolicy(latest) {
  const policy = latest.verdict.policy;
  const accepted = latest.findings.filter((finding) => finding.ignored);
  const expired = policy.expiredIgnores
    ? `<span class="chip sev-medium">${policy.expiredIgnores} expired ignore${policy.expiredIgnores === 1 ? '' : 's'}</span>`
    : '';
  return `
    <div class="section">
      <div class="section-head">
        <h2>policy</h2>
        <span class="hint">${escapeHtml(latest.configPath || 'defaults — no config file')}</span>
      </div>
      <div class="policy-card">
        <div class="policy-grid">
          <div class="meta"><span>verdict blocks on</span><b>${escapeHtml(policy.blockOn.join(', ').toUpperCase() || 'nothing')}</b></div>
          <div class="meta"><span>heuristics block</span><b>${policy.suspectedBlocks ? 'yes' : 'no'}</b></div>
          <div class="meta"><span>baselined findings</span><b>${policy.baselineCount}</b></div>
          <div class="meta"><span>accepted findings</span><b>${policy.ignoreCount}</b></div>
        </div>
        ${expired}
        ${accepted.length
          ? `<ul class="accepts">${accepted
              .map(
                (finding) =>
                  `<li><span class="mono">${escapeHtml(finding.ruleId)}</span> — ${escapeHtml(finding.ignored.reason)} <span class="mono muted">${finding.ignored.expires ? `expires ${escapeHtml(finding.ignored.expires)}` : 'no expiry'}</span></li>`,
              )
              .join('')}</ul>`
          : '<p class="muted" style="margin-top:12px;font-size:12px">No accepted risks. Findings block until fixed or explicitly accepted with a reason.</p>'}
        <div class="policy-note">Policy lives in <span class="mono">shipcheck.config.json</span>. Accepting a finding from this dashboard writes an ignore rule with your reason and expiry, then rescans.</div>
      </div>
    </div>`;
}

function renderHistory(detail) {
  if (!detail.history?.length) return '';
  const bars = [...detail.history]
    .reverse()
    .map(
      (scan) =>
        `<i class="${scan.status === 'SHIP' ? 'clean' : 'blocked'}" style="height:${Math.max(4, Math.min(26, scan.blocking * 5 + 4))}px" title="${escapeHtml(scan.startedAt)} · ${scan.status} · score ${scan.score}"></i>`,
    )
    .join('');
  return `<div class="section-head" style="margin-top:18px"><h2>history</h2><span class="hint">${detail.history.length} scans</span></div>
    <div class="spark">${bars}</div>`;
}

/* -------------------------------------------------------------- reasons */

function renderReasons(latest) {
  if (!latest.verdict.reasons.length) {
    return `
      <div class="section">
        <div class="section-head"><h2>what is blocking</h2></div>
        <div class="reason" style="border-left-color:var(--ship)">
          <div class="reason-top"><h3 style="color:var(--ship)">Nothing is blocking</h3></div>
          <div class="fix">Every finding at or above the policy threshold is fixed, baselined or ignored with a written reason.</div>
        </div>
      </div>`;
  }
  const reasons = latest.verdict.reasons
    .map(
      (reason) => `
      <div class="reason sev-${escapeHtml(reason.severity)}">
        <div class="reason-top">
          ${severityTag(reason.severity)}
          <h3>${escapeHtml(reason.title)}</h3>
          <span class="count">×${reason.count}</span>
          ${provenance(reason.status)}
          <span class="provenance" style="margin-left:auto">${escapeHtml(reason.category)}</span>
        </div>
        ${reason.locations.length ? `<div class="loc">${reason.locations.map((loc) => `<span>${escapeHtml(loc)}</span>`).join('')}</div>` : ''}
        <div class="fix"><b>Fix:</b> ${escapeHtml(reason.fix)}</div>
      </div>`,
    )
    .join('');
  return `
    <div class="section">
      <div class="section-head">
        <h2>what is blocking</h2>
        <span class="hint">${latest.verdict.blockingCount} findings · ${latest.verdict.reasons.length} rules</span>
      </div>
      <div class="reasons">${reasons}</div>
    </div>`;
}

/* -------------------------------------------------------------- findings */

function filteredFindings(latest) {
  const { severity, category, status, history, q } = state.filters;
  const needle = q.trim().toLowerCase();
  return latest.findings.filter((finding) => {
    if (severity !== 'all' && finding.severity !== severity) return false;
    if (category !== 'all' && finding.category !== category) return false;
    if (history === 'history' && !finding.history) return false;
    if (status === 'blocking' && !finding.blocking) return false;
    if (status === 'proven' && finding.status !== 'proven') return false;
    if (status === 'unverified' && finding.status !== 'suspected') return false;
    if (status === 'accepted' && !finding.ignored && !finding.baseline) return false;
    if (needle) {
      const haystack = `${finding.title} ${finding.ruleId} ${finding.file ?? ''} ${finding.dependency?.name ?? ''}`.toLowerCase();
      if (!haystack.includes(needle)) return false;
    }
    return true;
  });
}

function rendersFindingsSection(latest) {
  const findings = filteredFindings(latest);
  const rows = findings
    .map(
      (finding) => `
      <tr data-action="open-finding" data-id="${escapeHtml(finding.id)}">
        <td><span class="finding-sev ${escapeHtml(finding.severity)}"><span class="bar"></span>${escapeHtml(finding.severity)}</span></td>
        <td>
          <div class="title">${escapeHtml(finding.title)}</div>
          <div class="rule">${escapeHtml(finding.ruleId)}${finding.cwe ? ` · ${escapeHtml(finding.cwe)}` : ''}${finding.history ? ' · from git history' : ''}</div>
        </td>
        <td><span class="where" title="${escapeHtml(finding.file ?? '')}">${escapeHtml(
          finding.file ? `${finding.file}${finding.line ? `:${finding.line}` : ''}` : finding.dependency ? `${finding.dependency.name}@${finding.dependency.version}` : 'repository',
        )}</span></td>
        <td>${provenance(finding.status)}</td>
        <td>${finding.ignored ? '<span class="ignored-flag">ignored</span>' : finding.baseline ? '<span class="ignored-flag">baselined</span>' : finding.blocking ? '<span class="blocking-flag">blocking</span>' : '<span class="ignored-flag">advisory</span>'}</td>
      </tr>`,
    )
    .join('');

  const filterBtn = (group, value, label) =>
    `<button class="filter ${state.filters[group] === value ? 'active' : ''}" data-action="filter" data-group="${group}" data-value="${value}">${label}</button>`;

  return `
    <div class="section">
      <div class="section-head">
        <h2>findings</h2>
        <span class="hint">${findings.length} of ${latest.findings.length}</span>
      </div>
      <div class="filters">
        <div class="filter-group">
          ${filterBtn('severity', 'all', 'all')}
          ${SEVERITIES.map((severity) => filterBtn('severity', severity, severity)).join('')}
        </div>
        <div class="filter-group">
          ${CATEGORIES.map((category) => filterBtn('category', category, category)).join('')}
        </div>
        <div class="filter-group">
          ${filterBtn('status', 'all', 'any status')}
          ${filterBtn('status', 'blocking', 'blocking')}
          ${filterBtn('status', 'proven', 'proven')}
          ${filterBtn('status', 'unverified', 'unverified')}
          ${filterBtn('status', 'accepted', 'accepted')}
        </div>
        <div class="filter-group">
          ${filterBtn('history', 'all', 'all sources')}
          ${filterBtn('history', 'history', 'git history')}
        </div>
        <input class="search" id="search" placeholder="search title, rule or path" value="${escapeHtml(state.filters.q)}" />
      </div>
      <table class="table">
        <thead><tr><th style="width:92px">severity</th><th>finding</th><th>where</th><th style="width:110px">proof</th><th style="width:96px">status</th></tr></thead>
        <tbody>${rows || '<tr><td colspan="5" class="empty-row">no findings match these filters</td></tr>'}</tbody>
      </table>
    </div>`;
}

/* ----------------------------------------------------------------- view */

function renderView() {
  const detail = state.detail;
  const view = $('#view');
  const actions = $('#top-actions');

  if (!detail || !detail.latest) {
    $('#crumbs').innerHTML = '<strong>Overview</strong>';
    actions.innerHTML = `<button class="btn" data-action="add-project">add project</button>`;
    view.innerHTML = `
      <div class="empty">
        <h2>No project selected</h2>
        <p>Scan a repository and its verdict, findings, proofs and policy show up here. Everything stays on this machine.</p>
        <p><code>npx shipcheck scan /path/to/repo</code> &nbsp;or&nbsp; <code>npx shipcheck serve --register /path/to/repos</code></p>
        <button class="btn primary" data-action="add-project">register a project</button>
      </div>`;
    return;
  }

  const latest = detail.latest;
  $('#crumbs').innerHTML = `
    <strong>${escapeHtml(detail.project.name)}</strong>
    <span class="sep">/</span>
    <span>${escapeHtml(detail.project.path)}</span>
    <span class="sep">/</span>
    <span>${escapeHtml(latest.id)}</span>`;
  actions.innerHTML = `
    <button class="btn" data-action="copy-command" data-id="${escapeHtml(detail.project.path)}">copy scan command</button>
    <button class="btn primary" data-action="rescan" data-id="${escapeHtml(detail.project.id)}">rescan</button>`;

  view.innerHTML = `
    ${renderHero(latest)}
    ${renderReasons(latest)}
    ${renderHistory(detail)}
    ${rendersFindingsSection(latest)}
    ${renderPolicy(latest)}`;
}

/* --------------------------------------------------------------- drawer */

function findingById(id) {
  return state.detail?.latest?.findings.find((finding) => finding.id === id) ?? null;
}

function openDrawer(finding) {
  const evidence = finding.evidence
    .map(
      (item) => `
      <div class="evidence">
        <div class="kind">${escapeHtml(item.kind)}</div>
        <div class="summary">${escapeHtml(item.summary)}</div>
        ${item.detail ? `<div class="detail">${escapeHtml(item.detail)}</div>` : ''}
      </div>`,
    )
    .join('');

  const proof = finding.proof
    ? `
      <h4>proof ${finding.proof.ok ? '<span class="proof-ok">passed</span>' : '<span class="proof-fail">did not reproduce</span>'}</h4>
      <div class="proof-head">
        <code>${escapeHtml(finding.proof.command)}</code>
      </div>
      ${finding.proof.payload ? `<div class="detail mono" style="margin-top:6px;font-size:11px">payload: <span style="color:var(--high)">${escapeHtml(finding.proof.payload)}</span></div>` : ''}
      ${finding.proof.output ? `<pre class="transcript">${escapeHtml(finding.proof.output)}</pre>` : ''}`
    : '<h4>proof</h4><p>No dynamic proof for this finding. It is backed by static evidence or an advisory version match.</p>';

  const ignoreBlock = finding.ignored
    ? `
      <h4>accepted</h4>
      <div class="ignore-note">Ignored: ${escapeHtml(finding.ignored.reason)}${finding.ignored.expires ? ` · expires ${escapeHtml(finding.ignored.expires)}` : ' · permanent'}</div>
      <button class="btn" style="margin-top:10px" data-action="unignore" data-id="${escapeHtml(finding.id)}">remove ignore</button>`
    : `
      <h4>accept this risk</h4>
      <form class="ignore-form" id="ignore-form" data-id="${escapeHtml(finding.id)}">
        <div>
          <label for="ignore-reason">reason (stored in shipcheck.config.json)</label>
          <input id="ignore-reason" name="reason" placeholder="e.g. internal admin tool, input is allowlisted" minlength="4" required />
        </div>
        <div class="row">
          <select name="days" aria-label="Expiry">
            <option value="90">expires in 90 days</option>
            <option value="30">expires in 30 days</option>
            <option value="365">expires in 1 year</option>
            <option value="0">no expiry</option>
          </select>
          <button class="btn" type="submit">ignore finding</button>
        </div>
      </form>`;

  $('#drawer').innerHTML = `
    <div class="drawer-head">
      <div>${severityTag(finding.severity)} ${provenance(finding.status)} ${finding.blocking ? '<span class="blocking-flag">· blocking</span>' : ''}</div>
      <button class="close" data-action="close-drawer" aria-label="Close">×</button>
    </div>
    <h2>${escapeHtml(finding.title)}</h2>
    <div class="meta-grid">
      <div class="meta"><span>rule</span><b>${escapeHtml(finding.ruleId)}</b></div>
      <div class="meta"><span>category</span><b>${escapeHtml(finding.category)}</b></div>
      <div class="meta"><span>location</span><b>${escapeHtml(finding.file ? `${finding.file}${finding.line ? `:${finding.line}` : ''}` : finding.dependency ? `${finding.dependency.name}@${finding.dependency.version}` : 'repository')}</b></div>
      <div class="meta"><span>references</span><b>${escapeHtml([finding.cwe, finding.owasp].filter(Boolean).join(' · ') || '—')}</b></div>
      ${finding.history ? `<div class="meta"><span>commit</span><b>${escapeHtml(finding.history.commit.slice(0, 10))}</b></div><div class="meta"><span>history</span><b>removed from HEAD</b></div>` : ''}
    </div>
    <h4>risk</h4>
    <p class="lead">${escapeHtml(finding.why)}</p>
    <h4>fix</h4>
    <p>${escapeHtml(finding.fix)}</p>
    ${finding.snippet ? `<h4>code</h4><pre class="transcript">${escapeHtml(finding.snippet)}</pre>` : ''}
    <h4>evidence</h4>
    <div class="evidence-list">${evidence || '<p>none recorded</p>'}</div>
    ${proof}
    ${ignoreBlock}
  `;
  $('#drawer').classList.add('open');
  $('#drawer').setAttribute('aria-hidden', 'false');
  $('#drawer-backdrop').hidden = false;
}

function closeDrawer() {
  $('#drawer').classList.remove('open');
  $('#drawer').setAttribute('aria-hidden', 'true');
  $('#drawer-backdrop').hidden = true;
}

/* ---------------------------------------------------------------- data */

async function loadProjects() {
  const [projects, summary] = await Promise.all([api('/api/projects'), api('/api/summary')]);
  state.projects = projects.projects;
  state.summary = summary;
  renderSidebar();
}

async function loadProject(id) {
  state.loading = true;
  try {
    const detail = await api(`/api/projects/${encodeURIComponent(id)}`);
    state.projectId = id;
    state.detail = detail;
    renderSidebar();
    renderView();
  } finally {
    // A failed fetch used to leave loading true forever, which turned the
    // 30 s refresh into a permanent no-op on a stale dashboard.
    state.loading = false;
  }
}

async function refresh() {
  try {
    await loadProjects();
    if (state.projectId) {
      await loadProject(state.projectId);
    } else if (state.projects.length) {
      await loadProject(state.projects[0].id);
    } else {
      renderView();
    }
  } catch (error) {
    toast(error.message, true);
  }
}

/* -------------------------------------------------------------- events */

document.addEventListener('click', async (event) => {
  const target = event.target.closest('[data-action]');
  if (!target) return;
  const action = target.dataset.action;
  const id = target.dataset.id;

  if (action === 'select-project' && id) {
    await loadProject(id).catch((error) => toast(error.message, true));
    return;
  }
  if (action === 'add-project') {
    const projectPath = window.prompt('Absolute path to the project to scan');
    if (!projectPath) return;
    toast('scanning…');
    try {
      const created = await api('/api/projects', { method: 'POST', body: JSON.stringify({ path: projectPath }) });
      await loadProjects();
      if (created.project) await loadProject(created.project.id);
      toast(`scanned ${created.project?.name ?? projectPath}`);
    } catch (error) {
      toast(error.message, true);
    }
    return;
  }
  if (action === 'rescan' && id) {
    target.disabled = true;
    target.textContent = 'scanning…';
    try {
      const detail = await api(`/api/projects/${encodeURIComponent(id)}/scan`, { method: 'POST' });
      state.detail = detail;
      state.projectId = id;
      await loadProjects();
      renderSidebar();
      renderView();
      toast(`scan complete — ${detail.latest?.verdict.status ?? 'unknown'}`);
    } catch (error) {
      toast(error.message, true);
    } finally {
      target.disabled = false;
    }
    return;
  }
  if (action === 'copy-command' && id) {
    const command = `npx shipcheck scan ${id}`;
    try {
      await navigator.clipboard.writeText(command);
      toast(`copied: ${command}`);
    } catch {
      toast(command);
    }
    return;
  }
  if (action === 'open-finding' && id) {
    const finding = findingById(id);
    if (finding) openDrawer(finding);
    return;
  }
  if (action === 'close-drawer') {
    closeDrawer();
    return;
  }
  if (action === 'filter') {
    state.filters[target.dataset.group] = target.dataset.value;
    if (state.detail?.latest) {
      $('#view').innerHTML = `${renderHero(state.detail.latest)}${renderReasons(state.detail.latest)}${renderHistory(state.detail)}${rendersFindingsSection(state.detail.latest)}${renderPolicy(state.detail.latest)}`;
    }
    return;
  }
  if (action === 'unignore' && id) {
    const scanId = state.detail?.latest?.id;
    if (!scanId) return;
    try {
      const updated = await api(`/api/scans/${encodeURIComponent(scanId)}/findings/${encodeURIComponent(id)}/ignore`, { method: 'DELETE' });
      state.detail = updated.project;
      closeDrawer();
      await loadProjects();
      renderSidebar();
      renderView();
      toast('ignore removed, rescan complete');
    } catch (error) {
      toast(error.message, true);
    }
  }
});

document.addEventListener('submit', async (event) => {
  const form = event.target.closest('#ignore-form');
  if (!form) return;
  event.preventDefault();
  const findingId = form.dataset.id;
  const reason = form.querySelector('[name="reason"]').value.trim();
  const days = Number(form.querySelector('[name="days"]').value);
  const scanId = state.detail?.latest?.id;
  if (!findingId || !scanId) return;
  try {
    const updated = await api(`/api/scans/${encodeURIComponent(scanId)}/findings/${encodeURIComponent(findingId)}/ignore`, {
      method: 'POST',
      body: JSON.stringify({ reason, days }),
    });
    state.detail = updated.project;
    closeDrawer();
    await loadProjects();
    renderSidebar();
    renderView();
    toast('finding ignored, policy updated');
  } catch (error) {
    toast(error.message, true);
  }
});

document.addEventListener('input', (event) => {
  if (event.target.id !== 'search') return;
  state.filters.q = event.target.value;
  const latest = state.detail?.latest;
  if (!latest) return;
  const tableSection = $('.section:last-child', $('#view'));
  if (tableSection) tableSection.outerHTML = rendersFindingsSection(latest);
  const search = $('#search');
  if (search) {
    search.focus();
    search.setSelectionRange(search.value.length, search.value.length);
  }
});

$('#drawer-backdrop').addEventListener('click', closeDrawer);
document.addEventListener('keydown', (event) => {
  if (event.key === 'Escape') closeDrawer();
});

refresh();
setInterval(() => {
  if (state.loading) return;
  refresh().catch((error) => toast(error.message, true));
}, 30000);
