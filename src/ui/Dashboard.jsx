import { Document, TopBar, Footer } from './components/Shell.jsx';

function OAuthConnect({ id }) {
  return (
    <div id={id} hidden style="margin-top:1rem">
      <div class="divider-or"><span />OR CONNECT WITH CLOUDFLARE<span /></div>
      <a class="btn btn-ghost" href="/auth/cf/start" style="text-decoration:none">⚡ Connect Cloudflare</a>
      <p class="hint">Grant read-only access through Cloudflare's OAuth screen, with no token to copy or paste. FlareGuard appears there as a third-party app you are authorizing, so Cloudflare notes it has not verified a domain — that is expected. You choose the account and can revoke access anytime. Prefer the scoped token above if you want to control the exact permissions yourself.</p>
    </div>
  );
}

export function Dashboard() {
  return (
    <Document title="FlareGuard — Zone Audit" desc="Audit a Cloudflare zone against 42 security checks, scored and mapped to NIST, CIS, NIST AI RMF and OWASP LLM.">
      <TopBar variant="app" />

      <div class="wrap" style="padding-block:1.8rem 3rem">
        <div class="tabs" id="main-tabs">
          <button class="tab active" data-tab="scan">Zone Audit</button>
          <button class="tab" data-tab="account">Account Scan</button>
          <button class="tab" data-tab="history" data-requires="audit_history" hidden>Audit History</button>
          <button class="tab" data-tab="drift" data-requires="drift_detection" hidden>Drift Detection</button>
        </div>
        <div id="features-banner" class="alert alert-info" hidden />

        {/* ── Zone Audit ─────────────────────────────────────────── */}
        <div class="tab-panel active" id="tab-scan">
          <div class="grid-2">
            <div class="card">
              <div class="card-title">Zone credentials</div>
              <p class="intro">Audit a single Cloudflare zone against 42 security checks mapped to NIST 800-53, CIS v8, NIST AI RMF and OWASP LLM Top 10. Your token is used in memory for this request only, never stored, logged, or sent anywhere but Cloudflare's API.</p>
              <div id="scan-alert" class="alert" hidden />
              <div class="form-group">
                <label for="zone-id">Zone ID</label>
                <input type="text" id="zone-id" class="id-input" placeholder="32-character zone ID" autocomplete="off" spellcheck="false" />
              </div>
              <div class="form-group">
                <label for="api-token">API Token</label>
                <input type="password" id="api-token" placeholder="Read-only Cloudflare API token" autocomplete="off" />
                <p class="hint">Read-only token. Zone checks need: Zone, Zone Settings, DNS, Firewall Services (WAF), Bot Management, Page Shield, Logs. Adding an Account ID also needs: Access, Workers Scripts, Account Logs, AI Gateway, Account Settings, Account API Tokens.</p>
              </div>
              <div class="form-group">
                <label for="account-id">Account ID <span style="font-weight:400;color:var(--muted)">(optional — Zero Trust, Workers, Logpush, AI Gateway)</span></label>
                <input type="text" id="account-id" class="id-input" placeholder="32-character account ID" autocomplete="off" spellcheck="false" />
              </div>
              <OAuthConnect id="oauth-connect" />
              <div class="btn-row">
                <button class="btn btn-ghost" id="btn-test" type="button">Test Connection</button>
                <button class="btn btn-primary" id="btn-audit" type="button">Run Audit →</button>
              </div>
              <div class="spinner" id="scan-spinner" />
            </div>

            <div class="card" id="intro-card">
              <div class="empty">
                <div class="ico">🛡️</div>
                <div class="t">Your results will appear here</div>
                <div class="s">Run a real audit, or load a sample to see the scored summary and findings view with framework mappings. Nothing is stored.</div>
                <button class="btn btn-ghost btn-sm" id="btn-sample" type="button" style="margin-top:.4rem">View sample report</button>
              </div>
            </div>
          </div>

          <div id="results" hidden style="margin-top:1.25rem" />
        </div>

        {/* ── Account Scan ───────────────────────────────────────── */}
        <div class="tab-panel" id="tab-account">
          <div class="card">
            <div class="card-title">Account-wide scan</div>
            <p class="intro">Scans all zones in your account and returns a ranked risk summary, worst zones first.</p>
            <p id="account-mode-note" class="hint" style="margin-bottom:1rem" />
            <div id="account-alert" class="alert" hidden />
            <div class="form-group">
              <label for="acc-account-id">Account ID</label>
              <input type="text" id="acc-account-id" class="id-input" placeholder="32-character account ID" autocomplete="off" spellcheck="false" />
            </div>
            <div class="form-group">
              <label for="acc-api-token">API Token</label>
              <input type="password" id="acc-api-token" placeholder="Read-only Cloudflare API token" autocomplete="off" />
              <p class="hint">Read-only token. Needs Zone (all zones) + Account, plus the per-zone read scopes from the Zone Audit tab.</p>
            </div>
            <OAuthConnect id="oauth-connect-account" />
            <div class="btn-row"><button class="btn btn-primary" id="btn-account-scan" type="button">Scan All Zones →</button></div>
            <div class="spinner" id="account-spinner" />
            <div id="account-results" style="margin-top:1.25rem" />
          </div>
        </div>

        {/* ── History ────────────────────────────────────────────── */}
        <div class="tab-panel" id="tab-history">
          <div class="card">
            <div class="card-title">Audit history</div>
            <p class="intro">Score trend and persistent failures for a zone. Requires D1 persistent storage enabled on the worker.</p>
            <div class="form-group" style="display:flex;gap:.75rem;align-items:flex-end">
              <div style="flex:1"><label for="hist-zone-id">Zone ID</label><input type="text" id="hist-zone-id" class="id-input" placeholder="32-character zone ID" autocomplete="off" spellcheck="false" /></div>
              <button class="btn btn-primary" id="btn-history" type="button" style="margin-bottom:0">Load</button>
            </div>
            <div id="history-content" style="margin-top:1rem"><p class="hint">Enter a Zone ID and click Load.</p></div>
          </div>
        </div>

        {/* ── Drift ──────────────────────────────────────────────── */}
        <div class="tab-panel" id="tab-drift">
          <div class="card">
            <div class="card-title">Drift detection</div>
            <p class="intro">Compare the two most recent audits for a zone. Highlights every check that changed status. Requires D1 storage enabled.</p>
            <div class="form-group" style="display:flex;gap:.75rem;align-items:flex-end">
              <div style="flex:1"><label for="drift-zone-id">Zone ID</label><input type="text" id="drift-zone-id" class="id-input" placeholder="32-character zone ID" autocomplete="off" spellcheck="false" /></div>
              <button class="btn btn-primary" id="btn-drift" type="button" style="margin-bottom:0">Check Drift</button>
            </div>
            <div id="drift-content" style="margin-top:1rem"><p class="hint">Enter a Zone ID and click Check Drift.</p></div>
          </div>
        </div>
      </div>

      <Footer />
      <script type="module" src="/app.js" defer></script>
    </Document>
  );
}
