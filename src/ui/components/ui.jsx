// Presentational components shared by server-side rendering (hono/jsx) and the
// dashboard client island (hono/jsx/dom). Pure and inert: expand/collapse is wired
// by delegated listeners in the client, so the same markup renders in both runtimes.

export const STATUS_ORDER = { FAIL: 0, WARNING: 1, ERROR: 2, PASS: 3, NA: 4 };

export const scoreColor = (s) =>
  s >= 85 ? 'var(--pass)' : s >= 65 ? 'var(--accent)' : 'var(--fail)';

export function ScoreRing({ score }) {
  return (
    <div class="ring" style={`--v:${score};--c:${scoreColor(score)}`}>
      <span class="v">{score}</span>
      <span class="lab">SCORE</span>
    </div>
  );
}

function tileData(s) {
  const na = s.na ?? Math.max(0, (s.total_checks ?? 0) - (s.passed ?? 0) - (s.failed ?? 0) - (s.warnings ?? 0) - (s.errors ?? 0));
  return [
    ['Critical', s.open_critical ?? 0, 't-crit'],
    ['Fail', s.failed ?? 0, 't-fail'],
    ['Warning', s.warnings ?? 0, 't-warn'],
    ['Pass', s.passed ?? 0, 't-pass'],
    ['N/A', na, 't-na'],
    ['Checks', s.total_checks ?? 0, ''],
  ];
}

export function Tiles({ summary }) {
  return (
    <div class="tiles">
      {tileData(summary).map(([l, v, c]) => (
        <div class={`tile ${c}`}>
          <span class="edge" />
          <div class="n">{v}</div>
          <div class="l">{l}</div>
        </div>
      ))}
    </div>
  );
}

export function SummaryHeader({ report }) {
  const s = report.summary;
  const headline = (s.open_critical ?? 0) > 0
    ? `Good posture, ${s.open_critical} critical${s.open_critical > 1 ? 's' : ''} open`
    : (s.failed ?? 0) > 0 ? 'Solid posture, a few gaps to close' : 'Strong posture, no open failures';
  const fv = report.framework_versions || {};
  const assessed = [
    s.scoring === 'severity_weighted' ? 'Severity-weighted' : null,
    report.sample ? 'sample data' : 'assessed just now',
    fv.nist_800_53 && fv.cis_controls ? `${fv.nist_800_53} · ${fv.cis_controls}` : null,
  ].filter(Boolean);
  return (
    <div class="card summary">
      <div class="score-card">
        <ScoreRing score={s.score} />
        <div class="score-meta">
          <h2>{headline}</h2>
          <div class="assessed">
            <b>{report.zone_name || report.zone_id}</b>
            <br />
            {assessed.join(' · ')}
          </div>
        </div>
      </div>
      <Tiles summary={s} />
    </div>
  );
}

function ControlChips({ f }) {
  const chips = [
    ...(f.nist_controls ?? []).map((n) => ['nist', `NIST ${n}`]),
    ...(f.cis_controls ?? []).map((c) => ['cis', `CIS ${c}`]),
    ...(f.nist_ai_rmf ?? []).map((a) => ['ai', `AI RMF ${a}`]),
    ...(f.owasp_llm ?? []).map((o) => ['ai', `OWASP ${o}`]),
  ];
  if (!chips.length) return null;
  return (
    <div class="ctrls">
      {chips.map(([cls, label]) => <span class={`ctrl ${cls}`}>{label}</span>)}
    </div>
  );
}

function ControlCards({ f }) {
  const rc = f.resolved_controls || {};
  const cards = [];
  (rc.nist ?? []).forEach((c) => cards.push(
    <div class="ctrl-card nist">
      <div class="cid">NIST {c.id}</div>
      <div class="ct">{c.title ?? c.id}</div>
      {c.family ? <div class="cf">{c.family} · NIST SP 800-53 Rev 5</div> : null}
      {safeUrl(c.url) ? <a href={c.url} target="_blank" rel="noopener">Reference →</a> : null}
    </div>
  ));
  (rc.cis ?? []).forEach((c) => cards.push(
    <div class="ctrl-card cis">
      <div class="cid">CIS {c.id}</div>
      <div class="ct">{c.title ?? c.id}</div>
      {c.group ? <div class="cf">{c.group} · CIS Controls v8</div> : null}
      {(c.implementation_groups ?? []).length
        ? <div class="igs">{c.implementation_groups.map((g) => <span class="ig">{g}</span>)}</div>
        : null}
    </div>
  ));
  (rc.nist_ai_rmf ?? []).forEach((c) => cards.push(
    <div class="ctrl-card ai">
      <div class="cid">AI RMF {c.id}</div>
      <div class="ct">{c.title ?? c.id}</div>
      <div class="cf">NIST AI RMF 1.0</div>
      {safeUrl(c.url) ? <a href={c.url} target="_blank" rel="noopener">Reference →</a> : null}
    </div>
  ));
  (rc.owasp_llm ?? []).forEach((c) => cards.push(
    <div class="ctrl-card owasp">
      <div class="cid">OWASP {c.id}</div>
      <div class="ct">{c.title ?? c.id}</div>
      <div class="cf">OWASP Top 10 for LLM 2025</div>
      {safeUrl(c.url) ? <a href={c.url} target="_blank" rel="noopener">Reference →</a> : null}
    </div>
  ));
  if (!cards.length) return null;
  return (
    <>
      <div class="card-title" style="margin:.75rem 0 .5rem">Framework controls</div>
      <div class="ctrl-grid">{cards}</div>
    </>
  );
}

const safeUrl = (u) => {
  const low = String(u ?? '').slice(0, 8).toLowerCase();
  return low.startsWith('https://') || low.startsWith('http://') ? String(u) : '';
};

export function FindingCard({ f }) {
  const hasDetail = !!(f.remediation || f.dashboard_hint || (f.resolved_controls &&
    Object.values(f.resolved_controls).some((a) => (a ?? []).length)));
  const statusLabel = f.status === 'WARNING' ? 'WARN' : f.status;
  const showSev = f.status === 'FAIL' || f.status === 'WARNING';
  return (
    <div class={`finding st-${f.status}`}>
      <div class="finding-main" {...(hasDetail ? { role: 'button', tabindex: '0', 'aria-expanded': 'false' } : {})}>
        <div class="badges">
          <span class={`badge badge-status ${f.status}`}>{statusLabel}</span>
          {showSev ? <span class={`badge badge-sev ${f.severity}`}>{String(f.severity).slice(0, 4)}</span> : null}
        </div>
        <div class="fbody">
          <div class="ftitle">{f.name}<span class="fid">{f.id}</span></div>
          {f.message ? <div class="fmsg">{f.message}</div> : null}
          {f.status === 'ERROR'
            ? <div class="fmsg">Could not evaluate — the token may lack the read scope this check needs, or the Cloudflare API was unreachable.</div>
            : null}
          <ControlChips f={f} />
        </div>
        {hasDetail ? <span class="caret" aria-hidden="true">▾</span> : null}
      </div>
      {hasDetail ? (
        <div class="fdetail">
          {f.remediation ? <div class="remediation">⚠ {f.remediation}</div> : null}
          {f.dashboard_hint ? <div class="fixin">↗ Fix in <b>{f.dashboard_hint}</b></div> : null}
          <ControlCards f={f} />
        </div>
      ) : null}
    </div>
  );
}

export function FindingsList({ findings }) {
  if (!findings.length) {
    return <p style="color:var(--muted);padding:.5rem 0">No findings match the current filters.</p>;
  }
  const groups = new Map();
  for (const f of findings) {
    const cat = f.category || 'Other';
    if (!groups.has(cat)) groups.set(cat, []);
    groups.get(cat).push(f);
  }
  const worst = (arr) => Math.min(...arr.map((f) => STATUS_ORDER[f.status] ?? 9));
  const ordered = [...groups.entries()].sort((a, b) => worst(a[1]) - worst(b[1]) || a[0].localeCompare(b[0]));
  return (
    <>
      {ordered.map(([cat, items]) => {
        const sorted = [...items].sort((a, b) => (STATUS_ORDER[a.status] ?? 9) - (STATUS_ORDER[b.status] ?? 9));
        const nf = sorted.filter((f) => f.status === 'FAIL').length;
        const nw = sorted.filter((f) => f.status === 'WARNING').length;
        const np = sorted.filter((f) => f.status === 'PASS').length;
        return (
          <div class="catgroup">
            <div class="cathead">
              <h4>{cat}</h4>
              <div class="mini">
                {nf ? <i class="mf">{nf} fail</i> : null}
                {nw ? <i class="mw">{nw} warn</i> : null}
                {np ? <i class="mp">{np} pass</i> : null}
              </div>
            </div>
            {sorted.map((f) => <FindingCard f={f} />)}
          </div>
        );
      })}
    </>
  );
}
