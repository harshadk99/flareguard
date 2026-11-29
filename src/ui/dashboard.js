export function generateDashboard() {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8"/>
  <meta name="viewport" content="width=device-width, initial-scale=1.0"/>
  <title>FlareGuard — Zone Audit</title>
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=Space+Grotesk:wght@500;600;700&display=swap">
  <style>
    *,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
    :root{
      --orange:#f38020;--accent:#f38020;--accent-ink:#9a4f10;
      --bg:#f5f6f8;--surface:#ffffff;--surface-2:#f0f2f5;--card:#ffffff;
      --border:#e3e7ec;--fg:#18202b;--neutral:#1d1d1d;--gray:#404041;
      --muted:#5a6675;--faint:#8a95a3;
      --critical:#8b2fc9;--high:#dc2626;--med:#c2710c;--low:#2563eb;
      --pass:#15934a;--fail:#d92d20;--warn:#c2710c;--na:#8b97a6;--error:#64748b;
      --pass-bg:#e8f6ee;--fail-bg:#fdecea;--warn-bg:#fbf1e3;
      --ring-track:#e8ebef;
      --shadow:0 1px 2px rgba(16,24,40,.06),0 1px 3px rgba(16,24,40,.04);
      --shadow-lg:0 4px 16px rgba(16,24,40,.10);
      --mono:ui-monospace,"SF Mono",Menlo,Consolas,monospace;
      --sans:"Inter",-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;
      --display:"Space Grotesk","Inter",system-ui,sans-serif;
    }
    body{font-family:var(--sans);background:var(--bg);color:var(--fg);line-height:1.5;font-size:15px}
    h1,h2,h3,h4{font-family:var(--display);line-height:1.25}
    .mono{font-family:var(--mono)}

    /* NAV */
    nav{background:var(--orange);color:#fff;padding:.75rem 2rem;display:flex;align-items:center;gap:1rem}
    nav a.logo{font-family:var(--display);font-size:1.1rem;font-weight:700;color:#fff;text-decoration:none;letter-spacing:-.3px}
    nav a.back{margin-left:auto;color:rgba(255,255,255,.85);text-decoration:none;font-size:.85rem;display:flex;align-items:center;gap:.35rem}
    nav a.back:hover{color:#fff}
    nav .nav-sub{font-size:.8rem;opacity:.8}

    /* LAYOUT */
    .container{max-width:1100px;margin:2rem auto;padding:0 1.5rem}
    .grid-2{display:grid;grid-template-columns:1fr 1fr;gap:1.5rem}
    @media(max-width:700px){.grid-2{grid-template-columns:1fr}}

    /* CARDS */
    .card{background:var(--card);border:1px solid var(--border);border-radius:14px;box-shadow:var(--shadow);padding:1.5rem}
    .card-title{font-size:.72rem;color:var(--faint);font-weight:700;text-transform:uppercase;letter-spacing:.07em;margin-bottom:1rem}

    /* FORM */
    .form-group{margin-bottom:1rem}
    label{display:block;font-size:.85rem;font-weight:600;margin-bottom:.35rem;color:var(--gray)}
    input[type=text],input[type=password]{width:100%;padding:.6rem .75rem;border:1.5px solid var(--border);border-radius:8px;font-size:.9rem;outline:none;transition:border-color .2s;background:var(--surface);color:var(--fg);font-family:inherit}
    input:focus{border-color:var(--orange)}
    .hint{font-size:.72rem;color:var(--muted);margin-top:.25rem}
    .intro{font-size:.84rem;color:var(--muted);margin-bottom:1rem;line-height:1.55}
    .empty-state{text-align:center;color:var(--muted);padding:2.5rem 1rem}
    .empty-state .es-icon{font-size:1.8rem;margin-bottom:.6rem;opacity:.5}
    .empty-state .es-title{font-family:var(--display);font-weight:700;color:var(--fg);font-size:.95rem;margin-bottom:.35rem}
    .empty-state .es-sub{font-size:.8rem;max-width:34ch;margin:0 auto}
    .btn-row{display:flex;gap:.75rem;margin-top:1.25rem;flex-wrap:wrap}
    .btn{padding:.52rem 1.1rem;border:1.5px solid transparent;border-radius:8px;cursor:pointer;font-size:.875rem;font-weight:600;transition:opacity .2s,border-color .2s;font-family:inherit}
    .btn:disabled{opacity:.45;cursor:not-allowed}
    .btn-primary{background:var(--orange);color:#fff}
    .btn-secondary{background:var(--neutral);color:#fff}
    .btn-outline{background:transparent;border-color:var(--orange);color:var(--accent-ink)}
    .btn:not(:disabled):hover{opacity:.88}

    /* TABS */
    .tabs{display:flex;gap:0;border-bottom:2px solid var(--border);margin-bottom:1.5rem;flex-wrap:wrap}
    .tab{font-family:var(--display);padding:.6rem 1.25rem;cursor:pointer;font-size:.875rem;font-weight:600;color:var(--muted);border-bottom:2.5px solid transparent;margin-bottom:-2px;background:none;border-left:none;border-right:none;border-top:none}
    .tab.active{color:var(--accent-ink);border-bottom-color:var(--orange)}
    .tab-panel{display:none}.tab-panel.active{display:block}

    /* SCORE SUMMARY */
    .score-head{display:flex;gap:1.1rem;align-items:center;margin-bottom:1.1rem}
    .ring{--v:0;--c:var(--warn);width:92px;height:92px;flex-shrink:0;border-radius:50%;background:conic-gradient(var(--c) calc(var(--v)*1%),var(--ring-track) 0);display:flex;flex-direction:column;align-items:center;justify-content:center;position:relative}
    .ring::after{content:"";position:absolute;inset:9px;border-radius:50%;background:var(--card)}
    .ring span{position:relative;font-family:var(--display);font-weight:700;font-size:1.5rem;font-variant-numeric:tabular-nums}
    .ring small{position:relative;font-size:.58rem;color:var(--muted);letter-spacing:.08em;margin-top:-1px}
    .zone-name{font-family:var(--display);font-size:1.05rem;font-weight:700}
    .framework-ver{font-size:.7rem;color:var(--faint);margin-top:.15rem}
    .assessed{font-size:.75rem;color:var(--muted);margin-top:.35rem;line-height:1.45}
    .tiles{display:grid;grid-template-columns:repeat(3,1fr);gap:.55rem}
    @media(max-width:400px){.tiles{grid-template-columns:repeat(2,1fr)}}
    .tile{background:var(--surface-2);border:1px solid var(--border);border-radius:10px;padding:.6rem .65rem}
    .tile .n{font-family:var(--display);font-weight:700;font-size:1.4rem;font-variant-numeric:tabular-nums;line-height:1}
    .tile .l{font-size:.64rem;color:var(--muted);text-transform:uppercase;letter-spacing:.05em;margin-top:.3rem}
    .tile .bar{height:3px;border-radius:3px;margin-top:.5rem;background:var(--border)}
    .tile.t-crit .n{color:var(--critical)}.tile.t-crit .bar{background:var(--critical)}
    .tile.t-fail .n{color:var(--fail)}.tile.t-fail .bar{background:var(--fail)}
    .tile.t-warn .n{color:var(--warn)}.tile.t-warn .bar{background:var(--warn)}
    .tile.t-pass .n{color:var(--pass)}.tile.t-pass .bar{background:var(--pass)}
    .tile.t-na .n{color:var(--na)}.tile.t-na .bar{background:var(--na)}

    /* account-scan mini stats */
    .stat{background:var(--surface-2);border:1px solid var(--border);border-radius:10px;padding:.65rem .5rem;text-align:center}
    .stat-val{font-family:var(--display);font-size:1.4rem;font-weight:700;font-variant-numeric:tabular-nums}
    .stat-lbl{font-size:.64rem;color:var(--muted);text-transform:uppercase;letter-spacing:.05em;margin-top:.2rem}
    .c-pass{color:var(--pass)}.c-fail{color:var(--fail)}.c-warn{color:var(--warn)}.c-na{color:var(--na)}

    /* FILTERS */
    .filter-row{display:flex;gap:.4rem;flex-wrap:wrap;margin-bottom:.75rem;align-items:center}
    .filter-group-label{font-size:.64rem;text-transform:uppercase;letter-spacing:.06em;color:var(--faint);margin-right:.25rem;white-space:nowrap}
    .filter-btn{padding:.3rem .75rem;border-radius:999px;border:1.5px solid var(--border);background:var(--surface);cursor:pointer;font-size:.75rem;font-weight:600;color:var(--muted);transition:all .15s;white-space:nowrap}
    .filter-btn:hover{border-color:var(--accent)}
    .filter-btn.active{background:var(--neutral);color:#fff;border-color:var(--neutral)}
    .filter-btn.active.f-fail{background:var(--fail);border-color:var(--fail)}
    .filter-btn.active.f-pass{background:var(--pass);border-color:var(--pass)}
    .filter-btn.active.f-warn{background:var(--warn);border-color:var(--warn)}
    .filter-btn.active.f-cis{background:var(--low);border-color:var(--low)}
    .filter-divider{width:1px;height:20px;background:var(--border);margin:0 .25rem}

    /* FINDINGS — grouped by category */
    .catgroup{margin-top:1.4rem}
    .catgroup:first-child{margin-top:0}
    .cathead{display:flex;align-items:center;gap:.6rem;margin:0 0 .6rem;padding-bottom:.4rem;border-bottom:1px solid var(--border)}
    .cathead h4{font-size:.82rem;letter-spacing:.01em}
    .cathead .mini{margin-left:auto;font-size:.72rem;color:var(--muted);display:flex;gap:.6rem;font-variant-numeric:tabular-nums}
    .cathead .mini i{font-style:normal}
    .cathead .mini .mf{color:var(--fail)}.cathead .mini .mw{color:var(--warn)}.cathead .mini .mp{color:var(--pass)}
    .finding{border-left:4px solid var(--border);margin-bottom:.6rem;background:var(--surface);border:1px solid var(--border);border-left-width:4px;border-radius:0 11px 11px 0;box-shadow:var(--shadow);overflow:hidden;transition:box-shadow .15s}
    .finding:hover{box-shadow:var(--shadow-lg)}
    .finding-main:focus-visible{outline:2px solid var(--orange);outline-offset:-2px}
    .finding.PASS{border-left-color:var(--pass)}
    .finding.FAIL{border-left-color:var(--fail)}
    .finding.WARNING{border-left-color:var(--warn)}
    .finding.NA{border-left-color:var(--na)}
    .finding.ERROR{border-left-color:var(--error)}
    .finding-main{padding:.8rem 1rem;cursor:pointer;display:flex;align-items:flex-start;gap:.8rem}
    .finding-badges{display:flex;flex-direction:column;gap:.3rem;align-items:stretch;width:60px;flex-shrink:0}
    .badge{font-size:.6rem;font-weight:700;padding:.18rem .3rem;border-radius:5px;text-transform:uppercase;letter-spacing:.03em;text-align:center}
    .badge-status{background:transparent;border:1px solid currentColor}
    .badge-status.PASS{color:var(--pass)}.badge-status.FAIL{color:var(--fail)}
    .badge-status.WARNING{color:var(--warn)}.badge-status.NA{color:var(--na)}.badge-status.ERROR{color:var(--error)}
    .badge-sev{color:#fff}
    .badge-sev.CRITICAL{background:var(--critical)}.badge-sev.HIGH{background:var(--high)}
    .badge-sev.MEDIUM{background:var(--med)}.badge-sev.LOW{background:var(--low)}
    .finding-body{flex:1;min-width:0}
    .finding-title{font-size:.9rem;font-weight:650;line-height:1.3}
    .finding-id{font-family:var(--mono);font-size:.72rem;color:var(--faint);margin-left:.2rem;font-weight:500}
    .finding-msg{font-size:.79rem;color:var(--muted);margin-top:.2rem}
    .finding-tags{display:flex;gap:.3rem;flex-wrap:wrap;margin-top:.5rem}
    .ctrl{font-family:var(--mono);font-size:.67rem;padding:.12rem .4rem;border-radius:5px;background:var(--surface-2);border:1px solid var(--border);color:var(--muted);white-space:nowrap}
    .ctrl.nist{border-color:color-mix(in srgb,var(--orange) 40%,var(--border));color:var(--accent-ink)}
    .ctrl.cis{border-color:#bfdbfe;background:#eff6ff;color:#1d4ed8}
    .ctrl.ai{border-color:color-mix(in srgb,var(--orange) 45%,var(--border));color:var(--accent-ink)}
    .finding-expand-icon{color:var(--faint);font-size:.75rem;margin-left:auto;flex-shrink:0;padding-top:.15rem;transition:transform .2s}
    .finding.expanded .finding-expand-icon{transform:rotate(180deg)}

    /* EXPANDED DETAIL */
    .finding-detail{display:none;padding:0 1rem .9rem calc(60px + 1.8rem);border-top:1px solid var(--border)}
    .finding.expanded .finding-detail{display:block}
    .detail-remediation{font-size:.79rem;color:var(--fail);background:var(--fail-bg);padding:.55rem .75rem;border-radius:8px;margin:.75rem 0;border-left:3px solid var(--fail)}
    .detail-hint{font-size:.78rem;color:var(--muted);margin:.4rem 0 .6rem}
    .detail-hint a{color:var(--accent-ink);font-weight:600;text-decoration:none}
    .detail-hint a:hover{text-decoration:underline}
    .controls-section-title{font-size:.64rem;font-weight:700;text-transform:uppercase;letter-spacing:.07em;color:var(--faint);margin:.75rem 0 .5rem}
    .controls-grid{display:grid;grid-template-columns:1fr 1fr;gap:.6rem}
    @media(max-width:600px){.controls-grid{grid-template-columns:1fr}}
    .control-card{background:var(--surface-2);border:1px solid var(--border);border-radius:8px;padding:.7rem;border-left:3px solid var(--border)}
    .control-card.nist{border-left-color:var(--orange)}
    .control-card.cis{border-left-color:var(--low)}
    .control-card.ai{border-left-color:#8b5cf6}
    .control-card.owasp{border-left-color:#0ea5e9}
    .control-id{font-family:var(--mono);font-size:.7rem;font-weight:700;color:var(--muted);margin-bottom:.25rem}
    .control-card.nist .control-id{color:var(--accent-ink)}
    .control-card.cis .control-id{color:var(--low)}
    .control-title{font-size:.8rem;font-weight:650;margin-bottom:.2rem;line-height:1.3}
    .control-family{font-size:.7rem;color:var(--muted);margin-bottom:.4rem}
    .control-igs{display:flex;gap:.25rem;flex-wrap:wrap;margin-bottom:.4rem}
    .ig{font-size:.6rem;font-weight:700;padding:.1rem .35rem;border-radius:4px;background:#dbeafe;color:#1e40af}
    .control-link{font-size:.72rem;color:var(--accent-ink);text-decoration:none;font-weight:600}
    .control-link:hover{text-decoration:underline}

    /* ALERT */
    .alert{padding:.75rem 1rem;border-radius:8px;margin-bottom:1rem;font-size:.85rem}
    .alert-success{background:var(--pass-bg);border-left:4px solid var(--pass);color:#166534}
    .alert-error{background:var(--fail-bg);border-left:4px solid var(--fail);color:#991b1b}
    .alert-info{background:#eff6ff;border-left:4px solid var(--low);color:#1e40af}

    /* SPINNER */
    .spinner{display:none;margin:2rem auto;width:36px;height:36px;border:3px solid var(--border);border-top-color:var(--orange);border-radius:50%;animation:spin .7s linear infinite}
    @keyframes spin{to{transform:rotate(360deg)}}

    /* DRIFT */
    .drift-row{display:flex;align-items:center;gap:.75rem;padding:.6rem .75rem;background:var(--surface-2);border-radius:8px;margin-bottom:.5rem;font-size:.85rem}
    .drift-arrow{font-weight:700}

    /* TABLE */
    table{width:100%;border-collapse:collapse;font-size:.85rem}
    th{text-align:left;padding:.5rem .75rem;background:var(--surface-2);font-size:.68rem;text-transform:uppercase;letter-spacing:.05em;color:var(--muted)}
    td{padding:.5rem .75rem;border-bottom:1px solid var(--border)}
    tr:hover td{background:var(--surface-2)}
    .score-pill{display:inline-block;padding:.15rem .6rem;border-radius:999px;font-weight:700;font-size:.8rem;color:#fff;font-variant-numeric:tabular-nums}

    footer{text-align:center;padding:2rem;color:var(--faint);font-size:.75rem;margin-top:3rem;border-top:1px solid var(--border)}
    footer a{color:var(--accent-ink);text-decoration:none}
  </style>
</head>
<body>
<nav>
  <div>
    <a class="logo" href="/">FlareGuard</a>
    <div class="nav-sub">Cloudflare configuration auditor</div>
  </div>
  <a class="back" href="/">← Back to overview</a>
</nav>

<div class="container">
  <div class="tabs" id="main-tabs">
    <button class="tab active" data-tab="scan">Zone Audit</button>
    <button class="tab" data-tab="account">Account Scan</button>
    <button class="tab" data-tab="history" data-requires="audit_history" hidden>Audit History</button>
    <button class="tab" data-tab="drift" data-requires="drift_detection" hidden>Drift Detection</button>
  </div>
  <div id="features-banner" class="alert alert-info" style="display:none;margin-bottom:1rem"></div>

  <!-- ── Zone Scan ─────────────────────────────────────────────────────────── -->
  <div class="tab-panel active" id="tab-scan">
    <div class="grid-2">
      <div class="card">
        <div class="card-title">Zone credentials</div>
        <p class="intro">Audit a single Cloudflare zone against 38 security checks mapped to NIST 800-53, CIS v8, NIST AI RMF and OWASP LLM Top 10. Your token is used in memory for this request only — never stored, logged, or sent anywhere but Cloudflare's API.</p>
        <div id="scan-alert" class="alert" style="display:none"></div>
        <div id="oauth-connect" style="display:none;margin-bottom:1rem">
          <a class="btn btn-secondary" href="/auth/cf/start" style="display:inline-flex;align-items:center;gap:.4rem;text-decoration:none">⚡ Connect Cloudflare</a>
          <p class="hint">Grant read-only access through Cloudflare — no token to copy or paste. You choose the account on Cloudflare's screen, and can revoke access anytime from your dashboard.</p>
          <div style="display:flex;align-items:center;gap:.6rem;margin:.9rem 0 .2rem;color:var(--faint);font-size:.68rem;letter-spacing:.06em"><span style="flex:1;height:1px;background:var(--border)"></span>OR PASTE A TOKEN<span style="flex:1;height:1px;background:var(--border)"></span></div>
        </div>
        <div class="form-group">
          <label for="zone-id">Zone ID</label>
          <input type="text" id="zone-id" class="id-input" placeholder="32-character zone ID" autocomplete="off" spellcheck="false"/>
        </div>
        <div class="form-group">
          <label for="api-token">API Token</label>
          <input type="password" id="api-token" placeholder="Read-only Cloudflare API token" autocomplete="off"/>
          <p class="hint">Read-only token. Zone checks need: Zone, Zone Settings (SSL/TLS), DNS, Firewall Services (WAF), Bot Management, Page Shield, Logs. Adding an Account ID also needs: Access, Workers Scripts, Account Logs, AI Gateway.</p>
        </div>
        <div class="form-group">
          <label for="account-id">Account ID <span style="font-weight:400;color:var(--muted)">(optional — enables Zero Trust, Workers, Logpush, AI Gateway)</span></label>
          <input type="text" id="account-id" class="id-input" placeholder="32-character account ID" autocomplete="off" spellcheck="false"/>
        </div>
        <div class="btn-row">
          <button class="btn btn-secondary" id="btn-test">Test Connection</button>
          <button class="btn btn-primary" id="btn-audit">Run Audit →</button>
        </div>
        <div class="spinner" id="scan-spinner"></div>
      </div>

      <div class="card" id="score-empty">
        <div class="empty-state">
          <div class="es-icon">🛡️</div>
          <div class="es-title">Your results will appear here</div>
          <div class="es-sub">Connect or paste a read-only token, enter a Zone ID, and run the audit to see a severity-weighted score and per-check findings with framework mappings. Nothing is stored.</div>
        </div>
      </div>
      <div class="card" id="score-card" style="display:none">
        <div class="card-title">Security score</div>
        <div class="score-head">
          <div class="ring" id="score-ring"><span id="score-ring-num">—</span><small>SCORE</small></div>
          <div>
            <div class="zone-name" id="zone-name"></div>
            <div class="framework-ver" id="framework-ver"></div>
            <div class="assessed" id="score-meta"></div>
          </div>
        </div>
        <div class="tiles" id="stat-grid"></div>
        <button class="btn btn-outline" id="btn-download" style="width:100%;margin-top:1rem">Download JSON report</button>
      </div>
    </div>

    <!-- Findings -->
    <div class="card" id="findings-card" style="display:none;margin-top:1.5rem">
      <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:1rem;flex-wrap:wrap;gap:.5rem">
        <div class="card-title" style="margin-bottom:0">Findings <span id="findings-count" style="font-weight:400;color:var(--faint)"></span></div>
      </div>
      <div class="filter-row" id="status-filters">
        <span class="filter-group-label">Status</span>
        <button class="filter-btn active" data-filter="status" data-val="ALL">All</button>
        <button class="filter-btn f-fail" data-filter="status" data-val="FAIL">Fail</button>
        <button class="filter-btn f-warn" data-filter="status" data-val="WARNING">Warning</button>
        <button class="filter-btn f-pass" data-filter="status" data-val="PASS">Pass</button>
        <button class="filter-btn" data-filter="status" data-val="ERROR">Error</button>
        <button class="filter-btn" data-filter="status" data-val="NA">N/A</button>
        <div class="filter-divider"></div>
        <span class="filter-group-label">CIS</span>
        <button class="filter-btn f-cis" data-filter="cis" data-val="CIS">CIS mapped</button>
      </div>
      <div class="filter-row" id="category-filters" style="margin-bottom:.75rem">
        <span class="filter-group-label">Category</span>
      </div>
      <div id="findings-list"></div>
    </div>
  </div>

  <!-- ── Account Scan ───────────────────────────────────────────────────────── -->
  <div class="tab-panel" id="tab-account">
    <div class="card">
      <div class="card-title">Account-wide scan</div>
      <p style="font-size:.875rem;color:var(--muted);margin-bottom:1.25rem">Scans all zones in your account and returns a ranked risk summary — worst zones first.</p>
      <p id="account-mode-note" style="font-size:.78rem;color:var(--muted);margin-bottom:1rem"></p>
      <div id="account-alert" class="alert" style="display:none"></div>
      <div id="oauth-connect-account" style="display:none;margin-bottom:1rem">
        <a class="btn btn-secondary" href="/auth/cf/start" style="display:inline-flex;align-items:center;gap:.4rem;text-decoration:none">⚡ Connect Cloudflare</a>
        <p class="hint">Grant read-only access through Cloudflare — no token to copy or paste. You pick the account on Cloudflare's screen and can revoke anytime.</p>
        <div style="display:flex;align-items:center;gap:.6rem;margin:.9rem 0 .2rem;color:var(--faint);font-size:.68rem;letter-spacing:.06em"><span style="flex:1;height:1px;background:var(--border)"></span>OR PASTE A TOKEN<span style="flex:1;height:1px;background:var(--border)"></span></div>
      </div>
      <div class="form-group">
        <label for="acc-account-id">Account ID</label>
        <input type="text" id="acc-account-id" class="id-input" placeholder="32-character account ID" autocomplete="off" spellcheck="false"/>
      </div>
      <div class="form-group">
        <label for="acc-api-token">API Token</label>
        <input type="password" id="acc-api-token" placeholder="Read-only Cloudflare API token" autocomplete="off"/>
        <p class="hint">Read-only token. Needs Zone (all zones) + Account, plus the per-zone read scopes listed on the Zone Audit tab.</p>
      </div>
      <div class="btn-row">
        <button class="btn btn-primary" id="btn-account-scan">Scan All Zones →</button>
      </div>
      <div class="spinner" id="account-spinner"></div>
      <div id="account-results" style="margin-top:1.25rem"></div>
    </div>
  </div>

  <!-- ── History ────────────────────────────────────────────────────────────── -->
  <div class="tab-panel" id="tab-history">
    <div class="card">
      <div class="card-title">Audit history</div>
      <p style="font-size:.875rem;color:var(--muted);margin-bottom:1rem">Score trend and persistent failures for a zone. Requires D1 persistent storage enabled on the worker.</p>
      <div class="form-group" style="display:flex;gap:.75rem;align-items:flex-end">
        <div style="flex:1"><label for="hist-zone-id">Zone ID</label><input type="text" id="hist-zone-id" class="id-input" placeholder="32-character zone ID" autocomplete="off" spellcheck="false"/></div>
        <button class="btn btn-primary" id="btn-history" style="margin-bottom:0">Load</button>
      </div>
      <div id="history-content" style="margin-top:1rem"><p style="color:var(--faint);font-size:.875rem">Enter a Zone ID and click Load.</p></div>
    </div>
  </div>

  <!-- ── Drift ──────────────────────────────────────────────────────────────── -->
  <div class="tab-panel" id="tab-drift">
    <div class="card">
      <div class="card-title">Drift detection</div>
      <p style="font-size:.875rem;color:var(--muted);margin-bottom:1rem">Compare the two most recent audits for a zone. Highlights every check that changed status. Requires D1 storage enabled.</p>
      <div class="form-group" style="display:flex;gap:.75rem;align-items:flex-end">
        <div style="flex:1"><label for="drift-zone-id">Zone ID</label><input type="text" id="drift-zone-id" class="id-input" placeholder="32-character zone ID" autocomplete="off" spellcheck="false"/></div>
        <button class="btn btn-primary" id="btn-drift" style="margin-bottom:0">Check Drift</button>
      </div>
      <div id="drift-content" style="margin-top:1rem"><p style="color:var(--faint);font-size:.875rem">Enter a Zone ID and click Check Drift.</p></div>
    </div>
  </div>
</div>

<footer>
  <a href="/">FlareGuard</a> — Independent open-source project · Not affiliated with Cloudflare, Inc. ·
  <a href="https://github.com/harshadk99/flareguard" target="_blank">GitHub</a>
</footer>

<script>
// ── Helpers ───────────────────────────────────────────────────────────────────
const $ = id => document.getElementById(id);
const scoreColor = s => s >= 90 ? 'var(--pass)' : s >= 70 ? 'var(--warn)' : 'var(--fail)';
let _features = { audit_history: false, drift_detection: false, async_scanning: false };
let _oauthExpiresAt = null; // epoch ms when an OAuth-loaded token expires (null if pasted)

// Auto-escaping helper (Option A). esc() HTML-escapes any value; values wrapped in
// safe() (or produced by the html tag) pass through untouched. Closes the innerHTML
// XSS class for anything interpolated from the live Cloudflare API (zone names, errors).
class SafeHTML extends String {}
const safe = s => new SafeHTML(s == null ? '' : s);
function esc(v) {
  if (v instanceof SafeHTML) return v.toString();
  return String(v == null ? '' : v).replace(/[&<>"']/g, c => ({ '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;' }[c]));
}
function html(strings, ...values) {
  let out = strings[0];
  for (let i = 0; i < values.length; i++) {
    const v = values[i];
    out += (Array.isArray(v) ? v.map(esc).join('') : esc(v)) + strings[i + 1];
  }
  return new SafeHTML(out);
}
// Only permit http(s) links from API data (block javascript:, data:, etc.)
const safeUrl = u => {
  const low = String(u == null ? '' : u).slice(0, 8).toLowerCase();
  return (low.startsWith('https://') || low.startsWith('http://')) ? String(u) : '';
};
// Strip whitespace from ID fields as the user types/pastes, so a stray leading/trailing
// space can't corrupt the value (the server also trims defensively).
function wireIdInputs() {
  document.querySelectorAll('.id-input').forEach(el => {
    el.addEventListener('input', () => {
      const cleaned = el.value.replace(/\\s+/g, '');
      if (cleaned !== el.value) el.value = cleaned;
    });
  });
}
wireIdInputs();

function showAlert(id, msg, type) {
  const el = $(id); el.className = 'alert alert-' + type;
  el.textContent = msg; el.style.display = 'block';
}
function hideAlert(id) { $(id).style.display = 'none'; }

// ── OAuth handoff ───────────────────────────────────────────────────────────────
// After "Connect Cloudflare", the callback redirects to /audit#cf_token=...
// Read it into the in-memory token field, then strip the fragment so the token
// does not linger in the URL or browser history.
(function readOAuthHash() {
  if (!location.hash || location.hash.length < 2) return;
  const p = new URLSearchParams(location.hash.slice(1));
  const token = p.get('cf_token');
  const error = p.get('cf_error');
  if (!token && !error) return;
  history.replaceState(null, '', location.pathname + location.search);
  if (error) { showAlert('scan-alert', '✗ Connect with Cloudflare failed: ' + error, 'error'); return; }
  $('api-token').value = token;
  if ($('acc-api-token')) $('acc-api-token').value = token;
  const exp = Number(p.get('cf_expires'));
  _oauthExpiresAt = exp ? Date.now() + exp * 1000 : null;
  const mins = exp ? Math.round(exp / 60) : null;
  showAlert('scan-alert', '✓ Connected to Cloudflare — read-only token loaded for this session'
    + (mins ? ' (expires in ~' + mins + ' min)' : '') + '. Enter a Zone ID and run the audit.', 'success');
})();

// Gate History/Drift tabs on /api/status — don't advertise features that aren't bound
fetch('/api/status').then(r => r.json()).then(data => {
  _features = data.features || _features;
  if (data.oauth_enabled) {
    ['oauth-connect', 'oauth-connect-account'].forEach(id => { const oc = $(id); if (oc) oc.style.display = 'block'; });
  }
  document.querySelectorAll('[data-requires]').forEach(tab => {
    const key = tab.dataset.requires;
    if (_features[key]) tab.hidden = false;
  });
  const missing = [];
  if (!_features.audit_history) missing.push('History/Drift (needs D1)');
  if (!_features.async_scanning) missing.push('async account scans (needs Queue)');
  const banner = $('features-banner');
  if (missing.length && data.mode === 'stateless') {
    banner.style.display = 'block';
    banner.textContent = 'Running in stateless mode — ' + missing.join('; ') + '. Zone audit works without storage.';
  }
  const note = $('account-mode-note');
  if (note) {
    note.textContent = _features.async_scanning
      ? 'Queue is enabled — account scans enqueue per-zone jobs (uses CF_API_TOKEN secret on the worker).'
      : 'No Queue binding — account scan runs synchronously in this request (fine for small accounts).';
  }
}).catch(() => {});

// ── Tabs ──────────────────────────────────────────────────────────────────────
document.querySelectorAll('.tab').forEach(tab => {
  tab.addEventListener('click', () => {
    document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
    document.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
    tab.classList.add('active');
    $('tab-' + tab.dataset.tab).classList.add('active');
  });
});

// ── Test Connection ───────────────────────────────────────────────────────────
$('btn-test').addEventListener('click', async () => {
  hideAlert('scan-alert');
  const body = { zone_id: $('zone-id').value.trim(), api_token: $('api-token').value.trim() };
  if ($('account-id').value.trim()) body.account_id = $('account-id').value.trim();
  try {
    const res = await fetch('/api/test-connection', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(body) });
    const data = await res.json();
    showAlert('scan-alert', data.success ? '✓ ' + data.message : '✗ ' + (data.error ?? 'Connection failed'), data.success ? 'success' : 'error');
  } catch(e) { showAlert('scan-alert', '✗ ' + e.message, 'error'); }
});

// ── Zone Audit ────────────────────────────────────────────────────────────────
let _report = null;
let _activeFilters = { status: 'ALL', cis: false, category: 'ALL' };

$('btn-audit').addEventListener('click', async () => {
  hideAlert('scan-alert');
  if (_oauthExpiresAt && Date.now() > _oauthExpiresAt) {
    showAlert('scan-alert', '⚠ Your Cloudflare connection has expired. Click "⚡ Connect Cloudflare" above to reconnect, or paste a token.', 'error');
    return;
  }
  $('scan-spinner').style.display = 'block';
  $('score-card').style.display = 'none';
  $('findings-card').style.display = 'none';
  $('btn-audit').disabled = true;
  const body = { zone_id: $('zone-id').value.trim(), api_token: $('api-token').value.trim() };
  if ($('account-id').value.trim()) body.account_id = $('account-id').value.trim();
  try {
    const res = await fetch('/api/audit/zone', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(body) });
    const data = await res.json();
    if (data.error) { showAlert('scan-alert', '✗ ' + data.error, 'error'); return; }
    _report = data;
    _activeFilters = { status:'ALL', cis:false, category:'ALL' };
    renderReport(data);
    $('score-empty').style.display = 'none';
    $('score-card').style.display = 'block';
    $('findings-card').style.display = 'block';
  } catch(e) {
    showAlert('scan-alert', '✗ ' + e.message, 'error');
  } finally {
    $('scan-spinner').style.display = 'none';
    $('btn-audit').disabled = false;
  }
});

function renderReport(data) {
  const s = data.summary;
  const ring = $('score-ring');
  $('score-ring-num').textContent = s.score + '%';
  ring.style.setProperty('--v', s.score);
  ring.style.setProperty('--c', scoreColor(s.score));
  $('zone-name').textContent = data.zone_name ?? data.zone_id;
  const fv = data.framework_versions;
  $('framework-ver').textContent = fv ? (fv.nist_800_53 + ' · ' + fv.cis_controls) : '';
  const meta = [];
  if (s.scoring === 'severity_weighted') meta.push('Severity-weighted (CRITICAL=10, HIGH=5, MEDIUM=3, LOW=1; WARNING counts half)');
  const open = [];
  if (s.open_critical) open.push(s.open_critical + ' open CRITICAL');
  if (s.open_high) open.push(s.open_high + ' open HIGH');
  if (open.length) meta.push(open.join(' · '));
  $('score-meta').textContent = meta.join(' — ');
  const na = s.na ?? Math.max(0, (s.total_checks ?? 0) - (s.passed ?? 0) - (s.failed ?? 0) - (s.warnings ?? 0) - (s.errors ?? 0));
  $('stat-grid').innerHTML = [
    ['Critical', s.open_critical ?? 0, 't-crit'],
    ['Fail',     s.failed,            't-fail'],
    ['Warning',  s.warnings,          't-warn'],
    ['Pass',     s.passed,            't-pass'],
    ['N/A',      na,                  't-na'],
    ['Checks',   s.total_checks,      ''],
  ].map(([l,v,c]) => \`<div class="tile \${c}"><div class="n">\${v}</div><div class="l">\${l}</div><div class="bar"></div></div>\`).join('');

  buildCategoryFilters(data.findings);
  applyFilters();
}

function buildCategoryFilters(findings) {
  const cats = ['ALL', ...new Set(findings.map(f => f.category).filter(Boolean))];
  const row = $('category-filters');
  // keep the label, remove old buttons
  const label = row.querySelector('.filter-group-label');
  row.innerHTML = '';
  row.appendChild(label);
  cats.forEach(cat => {
    const btn = document.createElement('button');
    btn.className = 'filter-btn' + (cat === 'ALL' ? ' active' : '');
    btn.dataset.filter = 'category';
    btn.dataset.val = cat;
    btn.textContent = cat === 'ALL' ? 'All categories' : cat;
    btn.addEventListener('click', () => {
      row.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      _activeFilters.category = cat;
      applyFilters();
    });
    row.appendChild(btn);
  });
}

// Status + CIS filter wiring
document.querySelectorAll('[data-filter="status"]').forEach(btn => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('[data-filter="status"]').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    _activeFilters.status = btn.dataset.val;
    applyFilters();
  });
});
document.querySelector('[data-filter="cis"]').addEventListener('click', function() {
  _activeFilters.cis = !_activeFilters.cis;
  this.classList.toggle('active', _activeFilters.cis);
  applyFilters();
});

function applyFilters() {
  if (!_report) return;
  let findings = _report.findings;
  if (_activeFilters.status !== 'ALL') findings = findings.filter(f => f.status === _activeFilters.status);
  if (_activeFilters.category !== 'ALL') findings = findings.filter(f => f.category === _activeFilters.category);
  if (_activeFilters.cis) findings = findings.filter(f => f.cis_controls?.length > 0);
  $('findings-count').textContent = '(' + findings.length + ')';
  renderFindings(findings);
}

// Order used both to sort findings within a category and to rank categories.
const STATUS_ORDER = {FAIL:0,WARNING:1,ERROR:2,PASS:3,NA:4};

function controlChips(f) {
  const chip = (cls, label) => \`<span class="ctrl \${cls}">\${esc(label)}</span>\`;
  return [
    ...(f.nist_controls ?? []).map(n => chip('nist', 'NIST ' + n)),
    ...(f.cis_controls ?? []).map(c => chip('cis', 'CIS ' + c)),
    ...(f.nist_ai_rmf ?? []).map(a => chip('ai', 'AI RMF ' + a)),
    ...(f.owasp_llm ?? []).map(o => chip('ai', 'OWASP ' + o)),
  ].join('');
}

function controlCards(f) {
  const rc = f.resolved_controls;
  const nistCards = (rc?.nist ?? []).map(c => \`
    <div class="control-card nist">
      <div class="control-id">NIST \${esc(c.id)}</div>
      <div class="control-title">\${esc(c.title ?? c.id)}</div>
      \${c.family ? \`<div class="control-family">\${esc(c.family)} · NIST SP 800-53 Rev 5</div>\` : ''}
      \${safeUrl(c.url) ? \`<a class="control-link" href="\${esc(safeUrl(c.url))}" target="_blank" rel="noopener">Reference →</a>\` : ''}
    </div>\`).join('');
  const cisCards = (rc?.cis ?? []).map(c => \`
    <div class="control-card cis">
      <div class="control-id">CIS \${esc(c.id)}</div>
      <div class="control-title">\${esc(c.title ?? c.id)}</div>
      \${c.group ? \`<div class="control-family">\${esc(c.group)} · CIS Controls v8</div>\` : ''}
      \${c.implementation_groups?.length ? \`<div class="control-igs">\${c.implementation_groups.map(g=>\`<span class="ig">\${esc(g)}</span>\`).join('')}</div>\` : ''}
    </div>\`).join('');
  const aiCards = (rc?.nist_ai_rmf ?? []).map(c => \`
    <div class="control-card ai">
      <div class="control-id">AI RMF \${esc(c.id)}</div>
      <div class="control-title">\${esc(c.title ?? c.id)}</div>
      <div class="control-family">NIST AI RMF 1.0</div>
      \${safeUrl(c.url) ? \`<a class="control-link" href="\${esc(safeUrl(c.url))}" target="_blank" rel="noopener">Reference →</a>\` : ''}
    </div>\`).join('');
  const owaspCards = (rc?.owasp_llm ?? []).map(c => \`
    <div class="control-card owasp">
      <div class="control-id">OWASP \${esc(c.id)}</div>
      <div class="control-title">\${esc(c.title ?? c.id)}</div>
      <div class="control-family">OWASP Top 10 for LLM 2025</div>
      \${safeUrl(c.url) ? \`<a class="control-link" href="\${esc(safeUrl(c.url))}" target="_blank" rel="noopener">Reference →</a>\` : ''}
    </div>\`).join('');
  return nistCards + cisCards + aiCards + owaspCards;
}

function renderFindingCard(f) {
  const cards = controlCards(f);
  const hasDetail = f.remediation || f.dashboard_hint || cards;
  const statusLabel = f.status === 'WARNING' ? 'WARN' : f.status;
  const sevBadge = (f.status === 'FAIL' || f.status === 'WARNING')
    ? \`<span class="badge badge-sev \${esc(f.severity)}">\${esc(String(f.severity).slice(0,4))}</span>\` : '';
  return \`
    <div class="finding \${esc(f.status)}">
      <div class="finding-main"\${hasDetail ? ' role="button" tabindex="0" aria-expanded="false"' : ''}>
        <div class="finding-badges">
          <span class="badge badge-status \${esc(f.status)}">\${esc(statusLabel)}</span>
          \${sevBadge}
        </div>
        <div class="finding-body">
          <div class="finding-title">\${esc(f.name)} <span class="finding-id">\${esc(f.id)}</span></div>
          \${f.message ? \`<div class="finding-msg">\${esc(f.message)}</div>\` : ''}
          \${f.status === 'ERROR' ? '<div class="finding-msg" style="color:var(--error)">Could not evaluate this check — your token may be missing the read scope it needs, or the Cloudflare API was unreachable.</div>' : ''}
          <div class="finding-tags">\${controlChips(f)}</div>
        </div>
        \${hasDetail ? '<span class="finding-expand-icon" aria-hidden="true">▼</span>' : ''}
      </div>
      \${hasDetail ? \`
      <div class="finding-detail">
        \${f.remediation ? \`<div class="detail-remediation">⚠ \${esc(f.remediation)}</div>\` : ''}
        \${f.dashboard_hint ? \`<div class="detail-hint">↗ Fix in \${esc(f.dashboard_hint)}</div>\` : ''}
        \${cards ? \`
          <div class="controls-section-title">Framework controls</div>
          <div class="controls-grid">\${cards}</div>
        \` : ''}
      </div>\` : ''}
    </div>\`;
}

function renderFindings(findings) {
  if (!findings.length) {
    $('findings-list').innerHTML = '<p style="color:var(--muted);padding:.5rem 0">No findings match the current filters.</p>';
    return;
  }
  // Group by category; rank categories by their worst (lowest-order) finding.
  const groups = new Map();
  for (const f of findings) {
    const cat = f.category || 'Other';
    if (!groups.has(cat)) groups.set(cat, []);
    groups.get(cat).push(f);
  }
  const worst = arr => Math.min(...arr.map(f => STATUS_ORDER[f.status] ?? 9));
  const ordered = [...groups.entries()].sort((a, b) => worst(a[1]) - worst(b[1]) || a[0].localeCompare(b[0]));
  $('findings-list').innerHTML = ordered.map(([cat, items]) => {
    const sorted = [...items].sort((a, b) => (STATUS_ORDER[a.status] ?? 9) - (STATUS_ORDER[b.status] ?? 9));
    const nf = sorted.filter(f => f.status === 'FAIL').length;
    const nw = sorted.filter(f => f.status === 'WARNING').length;
    const np = sorted.filter(f => f.status === 'PASS').length;
    const mini = [
      nf ? \`<i class="mf">\${nf} fail</i>\` : '',
      nw ? \`<i class="mw">\${nw} warn</i>\` : '',
      np ? \`<i class="mp">\${np} pass</i>\` : '',
    ].join('');
    return \`
      <div class="catgroup">
        <div class="cathead"><h4>\${esc(cat)}</h4><div class="mini">\${mini}</div></div>
        \${sorted.map(renderFindingCard).join('')}
      </div>\`;
  }).join('');
}

// Expand/collapse a finding (click or keyboard). Delegated so it survives re-render.
function toggleFinding(mainEl) {
  const finding = mainEl.closest('.finding');
  if (!finding) return;
  const expanded = finding.classList.toggle('expanded');
  mainEl.setAttribute('aria-expanded', expanded ? 'true' : 'false');
}
$('findings-list').addEventListener('click', e => {
  const main = e.target.closest('.finding-main[role="button"]');
  if (main) toggleFinding(main);
});
$('findings-list').addEventListener('keydown', e => {
  if (e.key !== 'Enter' && e.key !== ' ') return;
  const main = e.target.closest('.finding-main[role="button"]');
  if (!main) return;
  e.preventDefault();
  toggleFinding(main);
});

// Download
$('btn-download').addEventListener('click', () => {
  if (!_report) return;
  const blob = new Blob([JSON.stringify(_report, null, 2)], {type:'application/json'});
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'flareguard-' + (_report.zone_name ?? _report.zone_id_hash ?? 'report') + '.json';
  a.click();
});

// ── Account Scan ──────────────────────────────────────────────────────────────
$('btn-account-scan').addEventListener('click', async () => {
  hideAlert('account-alert');
  $('account-spinner').style.display = 'block';
  $('btn-account-scan').disabled = true;
  $('account-results').innerHTML = '';
  const body = { account_id: $('acc-account-id').value.trim(), api_token: $('acc-api-token').value.trim() };
  try {
    const res = await fetch('/api/audit/account', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(body) });
    const data = await res.json();
    if (data.error) { showAlert('account-alert', '✗ ' + data.error, 'error'); return; }
    if (data.queued) {
      showAlert('account-alert', \`✓ \${data.zone_count} zone(s) queued. Check Audit History once complete.\`, 'info');
    } else if (data.zones?.length) {
      renderAccountResults(data.zones);
    }
  } catch(e) {
    showAlert('account-alert', '✗ ' + e.message, 'error');
  } finally {
    $('account-spinner').style.display = 'none';
    $('btn-account-scan').disabled = false;
  }
});

function renderAccountResults(zones) {
  const sorted = [...zones].sort((a,b) => (a.summary?.score ?? 999) - (b.summary?.score ?? 999));
  const avgScore = Math.round(zones.reduce((s,z) => s + (z.summary?.score ?? 0), 0) / zones.length);
  const atRisk = zones.filter(z => (z.summary?.score ?? 100) < 70).length;
  $('account-results').innerHTML = \`
    <div style="display:flex;gap:1rem;margin-bottom:1rem;flex-wrap:wrap">
      <div class="stat" style="flex:1"><div class="stat-val">\${zones.length}</div><div class="stat-lbl">Zones scanned</div></div>
      <div class="stat" style="flex:1"><div class="stat-val" style="color:\${scoreColor(avgScore)}">\${avgScore}%</div><div class="stat-lbl">Avg score</div></div>
      <div class="stat" style="flex:1"><div class="stat-val \${atRisk > 0 ? 'c-fail' : 'c-pass'}">\${atRisk}</div><div class="stat-lbl">Zones below 70%</div></div>
    </div>
    <table>
      <thead><tr><th>Zone</th><th>Score</th><th>Pass</th><th>Fail</th><th>Warn</th></tr></thead>
      <tbody>\${sorted.map(z => z.error ? \`
        <tr><td colspan="5" style="color:var(--fail)">\${esc(z.zone_name ?? z.zone_id)}: \${esc(z.error)}</td></tr>
      \` : \`
        <tr>
          <td style="font-weight:600">\${esc(z.zone_name ?? z.zone_id)}</td>
          <td><span class="score-pill" style="background:\${scoreColor(z.summary.score)}">\${z.summary.score}%</span></td>
          <td class="c-pass">\${z.summary.passed}</td>
          <td class="c-fail">\${z.summary.failed}</td>
          <td class="c-warn">\${z.summary.warnings}</td>
        </tr>
      \`).join('')}</tbody>
    </table>
  \`;
}

// ── History ───────────────────────────────────────────────────────────────────
$('btn-history').addEventListener('click', async () => {
  const zoneId = $('hist-zone-id').value.trim();
  if (!zoneId) return;
  $('history-content').innerHTML = '<div class="spinner" style="display:block"></div>';
  try {
    const res = await fetch('/api/history/' + zoneId);
    const data = await res.json();
    if (data.error) { $('history-content').innerHTML = '<p style="color:var(--fail)">' + esc(data.error) + '</p>'; return; }
    if (!data.history?.length) { $('history-content').innerHTML = '<p style="color:var(--faint)">No audit history found. Run a zone audit first — history requires D1 storage enabled.</p>'; return; }
    $('history-content').innerHTML = \`
      <table>
        <thead><tr><th>Date</th><th>Score</th><th>Pass</th><th>Fail</th><th>Warn</th><th>Type</th></tr></thead>
        <tbody>\${data.history.map(h => \`
          <tr>
            <td>\${new Date(h.created_at).toLocaleString()}</td>
            <td><span class="score-pill" style="background:\${scoreColor(h.score)}">\${h.score}%</span></td>
            <td class="c-pass">\${h.passed}</td><td class="c-fail">\${h.failed}</td><td class="c-warn">\${h.warnings}</td>
            <td style="color:var(--muted)">\${esc(h.scan_type)}</td>
          </tr>
        \`).join('')}</tbody>
      </table>
    \`;
  } catch(e) { $('history-content').innerHTML = '<p style="color:var(--fail)">' + esc(e.message) + '</p>'; }
});

// ── Drift ──────────────────────────────────────────────────────────────────────
$('btn-drift').addEventListener('click', async () => {
  const zoneId = $('drift-zone-id').value.trim();
  if (!zoneId) return;
  $('drift-content').innerHTML = '<div class="spinner" style="display:block"></div>';
  try {
    const res = await fetch('/api/drift/' + zoneId);
    const data = await res.json();
    if (data.error) { $('drift-content').innerHTML = '<p style="color:var(--fail)">' + esc(data.error) + '</p>'; return; }
    if (!data.changes?.length) {
      $('drift-content').innerHTML = \`<div class="alert alert-success">✓ No drift — configuration is unchanged between the two most recent audits. \${esc(data.message ?? '')}</div>\`;
      return;
    }
    const statusColor = {PASS:'var(--pass)',FAIL:'var(--fail)',WARNING:'var(--warn)',NA:'var(--na)',ERROR:'var(--error)'};
    const dangerous = data.changes.filter(c => c.to === 'FAIL');
    $('drift-content').innerHTML = \`
      \${dangerous.length ? \`<div class="alert alert-error">⚠ \${dangerous.length} check(s) regressed to FAIL since last audit.</div>\` : ''}
      <div class="alert alert-info">\${data.changes.length} change(s) detected between the two most recent audits.</div>
      \${data.changes.map(c => \`
        <div class="drift-row" style="border-left:3px solid \${statusColor[c.to] ?? 'var(--border)'}">
          <strong style="font-size:.8rem;min-width:110px">\${esc(c.check_id)}</strong>
          <span style="flex:1;font-size:.82rem;color:var(--muted)">\${esc(c.check_name)}</span>
          <span class="drift-arrow">
            <span style="color:\${statusColor[c.from] ?? 'var(--error)'}">\${esc(c.from)}</span>
            →
            <span style="color:\${statusColor[c.to] ?? 'var(--error)'};font-weight:700">\${esc(c.to)}</span>
          </span>
        </div>
      \`).join('')}
    \`;
  } catch(e) { $('drift-content').innerHTML = '<p style="color:var(--fail)">' + esc(e.message) + '</p>'; }
});
</script>
</body>
</html>`;
}
