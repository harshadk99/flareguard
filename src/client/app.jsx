// Client island for both pages. Copy buttons everywhere; on /audit it wires the
// full tool and renders findings through the SAME shared components (hono/jsx/dom),
// so the SSR demo and live results are byte-identical. Bundled to public/app.js.
import { render } from 'hono/jsx/dom';
import { SummaryHeader, FindingsList } from '../ui/components/ui.jsx';
import { SAMPLE_REPORT } from '../ui/sample-report.js';

const $ = (id) => document.getElementById(id);
const scoreColor = (s) => (s >= 85 ? 'var(--pass)' : s >= 65 ? 'var(--accent)' : 'var(--fail)');

// ── copy buttons (both pages) ────────────────────────────────────────────────
document.addEventListener('click', (e) => {
  const b = e.target.closest('[data-copy]');
  if (!b) return;
  navigator.clipboard?.writeText(b.dataset.copy).then(() => {
    const t = b.textContent;
    b.textContent = 'Copied';
    setTimeout(() => { b.textContent = t; }, 1400);
  }).catch(() => {});
});

if ($('tab-scan')) initDashboard();

function initDashboard() {
  let report = null;
  const filters = { status: 'ALL', category: 'ALL' };
  let oauthExpiresAt = null;

  const showAlert = (id, msg, type) => { const el = $(id); el.className = 'alert alert-' + type; el.textContent = msg; el.hidden = false; };
  const hideAlert = (id) => { $(id).hidden = true; };

  // strip whitespace from ID fields as typed/pasted
  document.querySelectorAll('.id-input').forEach((el) => {
    el.addEventListener('input', () => { const c = el.value.replace(/\s+/g, ''); if (c !== el.value) el.value = c; });
  });

  // OAuth handoff: /audit#cf_token=... → token field, then strip the fragment
  (function readHash() {
    if (!location.hash || location.hash.length < 2) return;
    const p = new URLSearchParams(location.hash.slice(1));
    const token = p.get('cf_token'); const error = p.get('cf_error');
    if (!token && !error) return;
    history.replaceState(null, '', location.pathname + location.search);
    if (error) { showAlert('scan-alert', '✗ Connect with Cloudflare failed: ' + error, 'error'); return; }
    $('api-token').value = token;
    if ($('acc-api-token')) $('acc-api-token').value = token;
    const exp = Number(p.get('cf_expires'));
    oauthExpiresAt = exp ? Date.now() + exp * 1000 : null;
    const mins = exp ? Math.round(exp / 60) : null;
    showAlert('scan-alert', '✓ Connected to Cloudflare — read-only token loaded for this session'
      + (mins ? ' (expires in ~' + mins + ' min)' : '') + '. Enter a Zone ID and run the audit.', 'success');
  })();

  // feature gating
  fetch('/api/status').then((r) => r.json()).then((data) => {
    const f = data.features || {};
    if (data.oauth_enabled) ['oauth-connect', 'oauth-connect-account'].forEach((id) => { const el = $(id); if (el) el.hidden = false; });
    document.querySelectorAll('[data-requires]').forEach((tab) => { if (f[tab.dataset.requires]) tab.hidden = false; });
    const missing = [];
    if (!f.audit_history) missing.push('History/Drift (needs D1)');
    if (!f.async_scanning) missing.push('async account scans (needs Queue)');
    if (missing.length && data.mode === 'stateless') {
      const b = $('features-banner'); b.textContent = 'Running in stateless mode — ' + missing.join('; ') + '. Zone audit works without storage.'; b.hidden = false;
    }
    const note = $('account-mode-note');
    if (note) note.textContent = f.async_scanning
      ? 'Queue is enabled — account scans enqueue per-zone jobs.'
      : 'No Queue binding — account scan runs synchronously in this request (fine for small accounts).';
  }).catch(() => {});

  // tabs
  document.querySelectorAll('.tab').forEach((tab) => tab.addEventListener('click', () => {
    document.querySelectorAll('.tab').forEach((t) => t.classList.remove('active'));
    document.querySelectorAll('.tab-panel').forEach((p) => p.classList.remove('active'));
    tab.classList.add('active');
    $('tab-' + tab.dataset.tab).classList.add('active');
  }));

  // test connection
  $('btn-test').addEventListener('click', async () => {
    hideAlert('scan-alert');
    const body = { zone_id: $('zone-id').value.trim(), api_token: $('api-token').value.trim() };
    if ($('account-id').value.trim()) body.account_id = $('account-id').value.trim();
    try {
      const res = await fetch('/api/test-connection', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
      const data = await res.json();
      showAlert('scan-alert', data.success ? '✓ ' + data.message : '✗ ' + (data.error ?? 'Connection failed'), data.success ? 'success' : 'error');
    } catch (e) { showAlert('scan-alert', '✗ ' + e.message, 'error'); }
  });

  // run audit
  $('btn-audit').addEventListener('click', async () => {
    hideAlert('scan-alert');
    if (oauthExpiresAt && Date.now() > oauthExpiresAt) {
      showAlert('scan-alert', '⚠ Your Cloudflare connection has expired. Click "⚡ Connect Cloudflare" to reconnect, or paste a token.', 'error'); return;
    }
    $('scan-spinner').style.display = 'block';
    $('btn-audit').disabled = true;
    const body = { zone_id: $('zone-id').value.trim(), api_token: $('api-token').value.trim() };
    if ($('account-id').value.trim()) body.account_id = $('account-id').value.trim();
    try {
      const res = await fetch('/api/audit/zone', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
      const data = await res.json();
      if (data.error) { showAlert('scan-alert', '✗ ' + data.error, 'error'); return; }
      loadReport(data);
    } catch (e) { showAlert('scan-alert', '✗ ' + e.message, 'error'); }
    finally { $('scan-spinner').style.display = 'none'; $('btn-audit').disabled = false; }
  });

  // sample report
  $('btn-sample').addEventListener('click', () => loadReport(structuredClone(SAMPLE_REPORT)));

  function loadReport(data) {
    report = data;
    filters.status = 'ALL'; filters.category = 'ALL';
    $('intro-card').hidden = true;
    const results = $('results');
    results.hidden = false;
    results.innerHTML = '<div id="r-summary"></div><div class="toolbar" id="r-toolbar"></div><div class="card" id="r-findings-card"><div id="r-findings"></div></div>';
    render(<SummaryHeader report={report} />, $('r-summary'));
    buildToolbar();
    applyFilters();
    results.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  function buildToolbar() {
    const counts = (st) => report.findings.filter((f) => f.status === st).length;
    const cats = ['ALL', ...new Set(report.findings.map((f) => f.category).filter(Boolean))];
    const statusChips = [['ALL', 'All', report.findings.length, ''], ['FAIL', 'Failing', counts('FAIL'), 'c-fail'], ['WARNING', 'Warnings', counts('WARNING'), 'c-warn'], ['PASS', 'Passing', counts('PASS'), 'c-pass']];
    const tb = $('r-toolbar');
    tb.innerHTML = '';
    const chips = el('div', 'chips');
    statusChips.forEach(([val, label, ct, cls]) => {
      const b = el('button', 'chip ' + cls); b.type = 'button';
      b.setAttribute('aria-pressed', String(filters.status === val));
      b.innerHTML = label + ' <span class="ct">' + ct + '</span>';
      b.addEventListener('click', () => { filters.status = val; syncPressed(chips, b); applyFilters(); });
      chips.appendChild(b);
    });
    tb.appendChild(chips);
    // category select
    const sel = el('select', 'chip'); sel.style.cursor = 'pointer';
    cats.forEach((c) => { const o = document.createElement('option'); o.value = c; o.textContent = c === 'ALL' ? 'All categories' : c; sel.appendChild(o); });
    sel.addEventListener('change', () => { filters.category = sel.value; applyFilters(); });
    tb.appendChild(sel);
    // exports
    const exp = el('div', 'exports'); exp.classList.add('spacer');
    [['JSON', () => download(fname('json'), report)], ['SARIF', () => download(fname('sarif'), toSarif(report))], ['OSCAL', () => download(fname('oscal.json'), toOscal(report))]].forEach(([label, fn]) => {
      const b = el('button', 'btn btn-ghost btn-sm'); b.type = 'button'; b.textContent = 'Export ' + label; b.addEventListener('click', fn); exp.appendChild(b);
    });
    tb.appendChild(exp);
  }

  function applyFilters() {
    let fs = report.findings;
    if (filters.status !== 'ALL') fs = fs.filter((f) => f.status === filters.status);
    if (filters.category !== 'ALL') fs = fs.filter((f) => f.category === filters.category);
    render(<FindingsList findings={fs} />, $('r-findings'));
  }

  // delegated expand/collapse
  $('results').addEventListener('click', (e) => {
    const m = e.target.closest('.finding-main[role="button"]'); if (!m) return;
    const f = m.closest('.finding'); const open = f.classList.toggle('open'); m.setAttribute('aria-expanded', String(open));
  });
  $('results').addEventListener('keydown', (e) => {
    if (e.key !== 'Enter' && e.key !== ' ') return;
    const m = e.target.closest('.finding-main[role="button"]'); if (!m) return;
    e.preventDefault(); const f = m.closest('.finding'); const open = f.classList.toggle('open'); m.setAttribute('aria-expanded', String(open));
  });

  // account scan
  $('btn-account-scan').addEventListener('click', async () => {
    hideAlert('account-alert'); $('account-spinner').style.display = 'block'; $('btn-account-scan').disabled = true; $('account-results').innerHTML = '';
    const body = { account_id: $('acc-account-id').value.trim(), api_token: $('acc-api-token').value.trim() };
    try {
      const res = await fetch('/api/audit/account', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
      const data = await res.json();
      if (data.error) { showAlert('account-alert', '✗ ' + data.error, 'error'); return; }
      if (data.queued) showAlert('account-alert', `✓ ${data.zone_count} zone(s) queued. Check Audit History once complete.`, 'info');
      else if (data.zones?.length) render(<AccountResults zones={data.zones} />, $('account-results'));
    } catch (e) { showAlert('account-alert', '✗ ' + e.message, 'error'); }
    finally { $('account-spinner').style.display = 'none'; $('btn-account-scan').disabled = false; }
  });

  // history
  $('btn-history').addEventListener('click', async () => {
    const z = $('hist-zone-id').value.trim(); if (!z) return;
    const token = $('api-token').value.trim();
    if (!token) return renderInto('history-content', <p class="hint">Enter your Cloudflare API token in the Zone Audit tab first — history is only returned for a zone your token can access.</p>);
    $('history-content').innerHTML = '<div class="spinner" style="display:block"></div>';
    try {
      const data = await (await fetch('/api/history/' + z, { headers: { Authorization: 'Bearer ' + token } })).json();
      if (data.error) return renderInto('history-content', <p class="c-fail">{data.error}</p>);
      if (!data.history?.length) return renderInto('history-content', <p class="hint">No audit history found. Run a zone audit first — history requires D1 storage.</p>);
      renderInto('history-content', <HistoryTable rows={data.history} />);
    } catch (e) { renderInto('history-content', <p class="c-fail">{e.message}</p>); }
  });

  // drift
  $('btn-drift').addEventListener('click', async () => {
    const z = $('drift-zone-id').value.trim(); if (!z) return;
    const token = $('api-token').value.trim();
    if (!token) return renderInto('drift-content', <p class="hint">Enter your Cloudflare API token in the Zone Audit tab first — drift is only returned for a zone your token can access.</p>);
    $('drift-content').innerHTML = '<div class="spinner" style="display:block"></div>';
    try {
      const data = await (await fetch('/api/drift/' + z, { headers: { Authorization: 'Bearer ' + token } })).json();
      if (data.error) return renderInto('drift-content', <p class="c-fail">{data.error}</p>);
      if (!data.changes?.length) return renderInto('drift-content', <div class="alert alert-success">✓ No drift — configuration is unchanged between the two most recent audits.</div>);
      renderInto('drift-content', <Drift changes={data.changes} />);
    } catch (e) { renderInto('drift-content', <p class="c-fail">{e.message}</p>); }
  });

  // ── helpers ──
  function fname(ext) { return 'flareguard-' + (report.zone_name ?? report.zone_id ?? 'report').replace(/[^a-z0-9.-]/gi, '_') + '.' + ext; }
}

// ── small DOM + render helpers ───────────────────────────────────────────────
function el(tag, cls) { const e = document.createElement(tag); if (cls) e.className = cls; return e; }
function syncPressed(group, active) { group.querySelectorAll('.chip').forEach((c) => c.setAttribute('aria-pressed', String(c === active))); }
function renderInto(id, node) { const e = document.getElementById(id); e.innerHTML = ''; render(node, e); }
function download(name, obj) {
  const blob = new Blob([typeof obj === 'string' ? obj : JSON.stringify(obj, null, 2)], { type: 'application/json' });
  const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = name; a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}

// ── result tables (JSX, client-rendered) ─────────────────────────────────────
const pillColor = (s) => (s >= 85 ? 'var(--pass)' : s >= 65 ? 'var(--accent)' : 'var(--fail)');
function AccountResults({ zones }) {
  const sorted = [...zones].sort((a, b) => (a.summary?.score ?? 999) - (b.summary?.score ?? 999));
  const avg = Math.round(zones.reduce((s, z) => s + (z.summary?.score ?? 0), 0) / zones.length);
  const atRisk = zones.filter((z) => (z.summary?.score ?? 100) < 70).length;
  return (
    <>
      <div style="display:flex;gap:1rem;margin-bottom:1rem;flex-wrap:wrap">
        <div class="tile" style="flex:1"><div class="n">{zones.length}</div><div class="l">Zones scanned</div></div>
        <div class="tile" style="flex:1"><div class="n" style={`color:${pillColor(avg)}`}>{avg}%</div><div class="l">Avg score</div></div>
        <div class={`tile ${atRisk ? 't-fail' : 't-pass'}`} style="flex:1"><div class="n">{atRisk}</div><div class="l">Below 70%</div></div>
      </div>
      <table>
        <thead><tr><th>Zone</th><th>Score</th><th>Pass</th><th>Fail</th><th>Warn</th></tr></thead>
        <tbody>
          {sorted.map((z) => z.error
            ? <tr><td colspan="5" class="c-fail">{(z.zone_name ?? z.zone_id) + ': ' + z.error}</td></tr>
            : <tr>
                <td style="font-weight:600">{z.zone_name ?? z.zone_id}</td>
                <td><span class="score-pill" style={`background:${pillColor(z.summary.score)}`}>{z.summary.score}%</span></td>
                <td class="c-pass">{z.summary.passed}</td><td class="c-fail">{z.summary.failed}</td><td class="c-warn">{z.summary.warnings}</td>
              </tr>)}
        </tbody>
      </table>
    </>
  );
}
function HistoryTable({ rows }) {
  return (
    <table>
      <thead><tr><th>Date</th><th>Score</th><th>Pass</th><th>Fail</th><th>Warn</th><th>Type</th></tr></thead>
      <tbody>
        {rows.map((h) => (
          <tr>
            <td>{new Date(h.created_at).toLocaleString()}</td>
            <td><span class="score-pill" style={`background:${pillColor(h.score)}`}>{h.score}%</span></td>
            <td class="c-pass">{h.passed}</td><td class="c-fail">{h.failed}</td><td class="c-warn">{h.warnings}</td>
            <td style="color:var(--muted)">{h.scan_type}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
function Drift({ changes }) {
  const col = { PASS: 'var(--pass)', FAIL: 'var(--fail)', WARNING: 'var(--warn)', NA: 'var(--na)', ERROR: 'var(--error)' };
  const danger = changes.filter((c) => c.to === 'FAIL').length;
  return (
    <>
      {danger ? <div class="alert alert-error">⚠ {danger} check(s) regressed to FAIL since the last audit.</div> : null}
      <div class="alert alert-info">{changes.length} change(s) between the two most recent audits.</div>
      {changes.map((c) => (
        <div class="drift-row" style={`border-left:3px solid ${col[c.to] ?? 'var(--border)'}`}>
          <strong style="font-size:.8rem;min-width:110px">{c.check_id}</strong>
          <span style="flex:1;font-size:.82rem;color:var(--muted)">{c.check_name}</span>
          <span><span style={`color:${col[c.from] ?? 'var(--error)'}`}>{c.from}</span> → <span style={`color:${col[c.to] ?? 'var(--error)'};font-weight:700`}>{c.to}</span></span>
        </div>
      ))}
    </>
  );
}

// ── exporters (compact, client-side; the CLI remains canonical) ──────────────
function toSarif(report) {
  const level = (s) => (s === 'FAIL' ? 'error' : s === 'WARNING' ? 'warning' : 'none');
  const kind = (s) => (s === 'PASS' ? 'pass' : s === 'NA' ? 'notApplicable' : s === 'ERROR' ? 'notApplicable' : 'fail');
  const rules = report.findings.map((f) => ({ id: f.id, name: f.name, shortDescription: { text: f.name }, properties: { category: f.category, severity: f.severity } }));
  const results = report.findings.map((f) => ({
    ruleId: f.id, level: level(f.status), kind: kind(f.status),
    message: { text: f.message || f.name },
    properties: { status: f.status, severity: f.severity, nist: f.nist_controls || [], cis: f.cis_controls || [] },
  }));
  return { $schema: 'https://json.schemastore.org/sarif-2.1.0.json', version: '2.1.0', runs: [{ tool: { driver: { name: 'FlareGuard', informationUri: 'https://github.com/harshadk99/flareguard', rules } }, results }] };
}
function toOscalId(id) { return String(id).toLowerCase().replace(/\((\w+)\)/g, '.$1'); }
function toOscal(report) {
  const now = new Date().toISOString();
  const assessed = report.findings.filter((f) => ['PASS', 'FAIL', 'WARNING'].includes(f.status));
  const observations = assessed.map((f) => ({ uuid: crypto.randomUUID(), description: f.name, methods: ['TEST'], props: [{ name: 'check-id', value: f.id }, { name: 'status', value: f.status }, { name: 'severity', value: f.severity }], collected: now }));
  const findings = [];
  for (const f of assessed) {
    const state = f.status === 'PASS' ? 'satisfied' : 'not-satisfied';
    for (const c of f.nist_controls || []) {
      findings.push({ uuid: crypto.randomUUID(), title: `${c} — ${f.name}`, description: f.message || f.name, target: { type: 'statement-id', 'target-id': `${toOscalId(c)}_smt`, status: { state } } });
    }
  }
  return { 'assessment-results': { uuid: crypto.randomUUID(), metadata: { title: `FlareGuard assessment — ${report.zone_name || report.zone_id}`, 'last-modified': now, version: '1.0.0', 'oscal-version': '1.1.2' }, 'import-ap': { href: '#' }, results: [{ uuid: crypto.randomUUID(), title: 'FlareGuard configuration audit', description: 'Automated Cloudflare configuration posture assessment.', start: now, observations, findings }] } };
}
