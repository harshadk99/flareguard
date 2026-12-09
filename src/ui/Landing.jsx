import { Document, TopBar, Footer } from './components/Shell.jsx';
import { SummaryHeader, FindingsList } from './components/ui.jsx';
import { SAMPLE_REPORT } from './sample-report.js';

const NPX = 'npx @harshad99/flareguard audit --zone <id>';

const CHECK_CATEGORIES = [
  ['SSL / TLS', [['HIGH', 'Full (Strict) mode enforced'], ['HIGH', 'Minimum TLS 1.2 or higher'], ['MEDIUM', 'TLS 1.3 enabled'], ['MEDIUM', 'Always Use HTTPS'], ['LOW', 'Opportunistic Encryption']]],
  ['Transport Security', [['HIGH', 'HSTS enabled (CIS 3.10)'], ['MEDIUM', 'HSTS max-age ≥ 6 months'], ['MEDIUM', 'Automatic HTTPS Rewrites'], ['HIGH', 'Authenticated Origin Pulls (mTLS)']]],
  ['WAF', [['CRITICAL', 'OWASP Core Rule Set enabled'], ['HIGH', 'WAF in block mode, not detect-only']]],
  ['Zero Trust', [['HIGH', 'MFA enforced on all Access apps'], ['HIGH', 'Identity provider configured']]],
  ['Observability', [['HIGH', 'Active Logpush job (CIS 6.1, 8.2)'], ['HIGH', 'Page Shield enabled (CIS 8.2)'], ['MEDIUM', 'Page Shield enforcement mode']]],
  ['Workers', [['HIGH', 'No zombie workers (stale + unrouted)'], ['CRITICAL', 'No plain-text secret env vars']]],
  ['DNS', [['HIGH', 'DNSSEC active'], ['MEDIUM', 'CAA restricts cert issuance'], ['LOW', 'SPF record published'], ['MEDIUM', 'DMARC policy enforcing']]],
  ['Protocol Hygiene', [['LOW', 'HTTP/2 enabled (CIS 12.6)'], ['LOW', 'HTTP/3 / QUIC enabled'], ['LOW', 'IPv6 compatibility']]],
  ['Security', [['MEDIUM', 'Browser Integrity Check'], ['LOW', 'Email Obfuscation']]],
  ['Bot Protection', [['HIGH', 'Bot Fight Mode / Bot Management']]],
  ['Rate Limiting', [['MEDIUM', 'Rate limiting rules configured']]],
  ['Content Security', [['LOW', 'Hotlink Protection (CIS 9.3)']]],
  ['Network Policy', [['MEDIUM', 'Zero Trust Gateway enforces flow (AC-4)'], ['LOW', 'No stale Cloudflare Tunnels (CA-9)']]],
  ['Account Security', [['HIGH', 'Two-factor authentication for all members'], ['MEDIUM', 'No stale or non-expiring account API tokens'], ['MEDIUM', 'API tokens scoped (no account-wide or wildcard)']]],
  ['Post-Quantum', [['LOW', 'Origin PQ key agreement enabled']]],
  ['AI Gateway', [['HIGH', 'Authenticated Gateway required'], ['MEDIUM', 'Guardrails enabled (prompt injection)'], ['MEDIUM', 'Data Loss Prevention (DLP) enabled'], ['MEDIUM', 'Rate limiting enforced'], ['LOW', 'Spend limits enforced'], ['LOW', 'Log collection enabled']]],
];

const sevShort = (s) => (s === 'CRITICAL' ? 'CRIT' : s === 'MEDIUM' ? 'MED' : s);

export function Landing() {
  return (
    <Document
      title="FlareGuard — Cloudflare Security Posture Management"
      desc="Open-source Cloudflare configuration auditor. 42 checks mapped to NIST SP 800-53, CIS Controls v8, NIST AI RMF and OWASP LLM Top 10, with SARIF and OSCAL output. Runs as a Worker, no infrastructure required."
    >
      <TopBar />

      <header class="hero">
        <div class="wrap">
          <span class="eyebrow">◈ Open source · Cloudflare CSPM</span>
          <h1>Audit your Cloudflare configuration,<br /><span class="grad-text">with the evidence to prove it.</span></h1>
          <p class="lede">
            42 checks across your zone and account, each mapped to NIST SP 800-53, CIS v8, NIST AI RMF and OWASP LLM Top 10.
            Runs as a Worker or a one-line CLI. Tokens live in memory for a single request; nothing is stored.
          </p>
          <div class="cta-row">
            <div class="cmd">
              <span class="dollar">$</span>
              <code>{NPX}</code>
              <button class="copy" data-copy={NPX} type="button">Copy</button>
            </div>
            <a class="btn btn-primary" href="/audit">Audit your zone →</a>
            <a class="btn btn-ghost" href="https://github.com/harshadk99/flareguard" target="_blank" rel="noopener">View on GitHub</a>
          </div>
          <p class="note">Audits <b>configuration, not code</b>: the posture companion to source-code auditors.</p>
          <div class="trust">
            <div class="t"><div class="n">42</div><div class="l">Security checks</div></div>
            <div class="t"><div class="n">{CHECK_CATEGORIES.length}</div><div class="l">Categories</div></div>
            <div class="t"><div class="n">4</div><div class="l">Frameworks</div></div>
            <div class="t"><div class="n">SARIF</div><div class="l">+ OSCAL output</div></div>
          </div>
        </div>
      </header>

      <hr class="divider" />

      <section>
        <div class="section-label">See it in action</div>
        <div class="section-title">What an audit report looks like</div>
        <div class="section-sub">
          FlareGuard calls the Cloudflare API, scores your configuration against the baseline, and returns findings grouped by
          category with remediation and framework mappings. Below is a sample report.
        </div>
        <div style="margin-top:1.6rem;display:flex;flex-direction:column;gap:1.1rem">
          <SummaryHeader report={SAMPLE_REPORT} />
          <div class="card">
            <FindingsList findings={SAMPLE_REPORT.findings} />
          </div>
        </div>
      </section>

      <hr class="divider" />

      <section>
        <div class="section-label">The problem</div>
        <div class="section-title">The coverage gap nobody talks about</div>
        <div class="section-sub">
          Mainstream CSPM is built for cloud infrastructure: S3 buckets, VMs, IAM. Cloudflare's control plane falls outside their scope.
        </div>
        <div class="gap-grid">
          <div class="card gap-card"><div class="tool">Cloud CSPM tools</div><div class="cov">AWS · GCP · Azure infrastructure</div><div class="blind">No coverage for Cloudflare WAF, Zero Trust, Workers, or DNS posture</div></div>
          <div class="card gap-card"><div class="tool">Network config management</div><div class="cov">On-prem firewall and device policy</div><div class="blind">Not designed for Cloudflare SASE or serverless edge runtime</div></div>
          <div class="card gap-card"><div class="tool">Cloudflare Dashboard</div><div class="cov">Configuration UI, per zone</div><div class="blind">No posture scoring, no cross-zone comparison, no compliance evidence</div></div>
          <div class="card gap-card hl"><div class="tool">FlareGuard</div><div class="cov">Workers · WAF · DNS · Zero Trust · AI Gateway · Logpush</div><div class="blind">✓ Built for the Cloudflare control plane</div></div>
        </div>
      </section>

      <hr class="divider" />

      <section id="checks">
        <div class="section-label">Security baseline</div>
        <div class="section-title">42 checks across 16 categories</div>
        <div class="section-sub">Every check maps to NIST SP 800-53 Rev 5 and/or CIS Controls v8. The baseline is a YAML file; adding a check needs no code.</div>
        <div class="checks-grid">
          {CHECK_CATEGORIES.map(([name, items]) => (
            <div class="card check-cat">
              <h4>{name}<span class="cat-count">{items.length}</span></h4>
              <ul class="check-list">
                {items.map(([sev, label]) => (
                  <li><span class={`sev sev-${sev}`}>{sevShort(sev)}</span>{label}</li>
                ))}
              </ul>
            </div>
          ))}
        </div>
      </section>

      <hr class="divider" />

      <section id="run">
        <div class="section-label">Get started</div>
        <div class="section-title">Three ways to run it</div>
        <div class="section-sub">Same engine everywhere. The token lives in memory for one request, IDs are one-way hashed, and nothing leaves your control.</div>
        <div class="pillars">
          <div class="card pillar">
            <span class="run-badge">Recommended</span>
            <h3>CLI &amp; CI</h3>
            <p>Audit from your terminal or pipeline with a read-only token. Exit codes gate a build: 0 ok, 1 gate failed, 2 error.</p>
            <code class="run-cmd">npx @harshad99/flareguard audit --zone &lt;id&gt; --fail-on high</code>
            <a class="run-link" href="https://github.com/harshadk99/flareguard#run-as-a-cli-npx" target="_blank" rel="noopener">CLI docs →</a>
          </div>
          <div class="card pillar">
            <span class="run-badge">Your account</span>
            <h3>Deploy your own</h3>
            <p>One click deploys FlareGuard as a Worker in your Cloudflare account: stateless, zero config, no database. It audits the same stack it runs on.</p>
            <code class="run-cmd">npx wrangler deploy · or the Deploy button</code>
            <a class="run-link" href="https://deploy.workers.cloudflare.com/?url=https://github.com/harshadk99/flareguard" target="_blank" rel="noopener">Deploy to Cloudflare →</a>
          </div>
          <div class="card pillar">
            <span class="run-badge muted">No install</span>
            <h3>Hosted tool</h3>
            <p>Try it in the browser: paste a read-only token (or use Connect with Cloudflare) and get a scored report in seconds. Nothing is stored.</p>
            <code class="run-cmd">flareguard.harshad-surfer.workers.dev/audit</code>
            <a class="run-link" href="/audit">Open the hosted audit →</a>
          </div>
        </div>
      </section>

      <hr class="divider" />

      <section id="how">
        <div class="section-label">Design principles</div>
        <div class="section-title">Built different from day one</div>
        <div class="pillars">
          <div class="card pillar"><div class="pi">🔒</div><h3>Privacy-first, stateless</h3><p>API tokens exist in memory only for the request. Zone IDs are SHA-256 hashed before any storage write. Nothing is logged, nothing is retained.</p></div>
          <div class="card pillar"><div class="pi">📋</div><h3>Compliance-grade mappings</h3><p>Every finding resolves to full NIST SP 800-53 Rev 5 and CIS v8 metadata, plus NIST AI RMF and OWASP LLM for AI-surface checks. SARIF and OSCAL export.</p></div>
          <div class="card pillar"><div class="pi">⚡</div><h3>Zero infrastructure</h3><p>Runs as a Cloudflare Worker, the same runtime it audits. No database, no agents, no credentials stored server-side.</p></div>
        </div>
      </section>

      <div class="cta-band">
        <div class="wrap">
          <h2>Audit your Cloudflare configuration.</h2>
          <p>Open source, stateless by default. Run it from your terminal, deploy it to your own account, or try the hosted tool.</p>
          <div class="cta-row" style="justify-content:center">
            <a class="btn btn-primary" href="/audit">Audit your zone →</a>
            <a class="btn btn-ghost" href="https://github.com/harshadk99/flareguard" target="_blank" rel="noopener">Star on GitHub</a>
          </div>
        </div>
      </div>

      <Footer />
      <script type="module" src="/app.js" defer></script>
    </Document>
  );
}
