# FlareGuard

**An open-source security configuration auditor for the Cloudflare control plane** — zone settings, WAF, DNS, Zero Trust, Workers, and more. Runs as a Worker; connect through Cloudflare's OAuth consent screen or paste a read-only API token, and get a scored report.

> **Audits your configuration, not your code.** FlareGuard checks how your Cloudflare account is set up (CSPM), so it complements source-code and agentic security auditors (such as `cloudflare/security-audit-skill`) rather than competing with them. Run both for full coverage, and see [Run as an agent skill](#4-run-as-an-agent-skill) to use FlareGuard the same way.

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![npm](https://img.shields.io/npm/v/@harshad99/flareguard?color=cb3837&logo=npm)](https://www.npmjs.com/package/@harshad99/flareguard)
[![Live Demo](https://img.shields.io/badge/demo-live-brightgreen.svg)](https://flareguard.harshad-surfer.workers.dev/)
[![Cloudflare Workers](https://img.shields.io/badge/Cloudflare-Workers-F38020?logo=cloudflare&logoColor=white)](https://workers.cloudflare.com)

<div align="center">
  <br />
  <a href="https://flareguard.harshad-surfer.workers.dev/">
    <img src="https://img.shields.io/badge/Try_Live_Demo-F38020?style=for-the-badge&logo=cloudflare&logoColor=white" alt="Try Live Demo" />
  </a>
  <br /><br />
</div>

---

## The Problem

Mainstream CSPM tools are designed for cloud infrastructure: AWS S3 buckets, Azure VMs, GCP IAM policies. They have no visibility into Cloudflare's control plane.

Yet millions of organizations now run their security perimeter *on* Cloudflare: TLS termination, WAF, Zero Trust Access, Workers, AI Gateway. A misconfigured Cloudflare zone — DNSSEC disabled, WAF in detect-only mode, no MFA on Access applications — exposes the same blast radius as a misconfigured cloud resource. **No existing tool catches it.**

FlareGuard is the missing audit layer for the Cloudflare stack.

---

## What FlareGuard Does

FlareGuard runs as a Cloudflare Worker — the same serverless runtime it audits. It connects to the Cloudflare API using credentials provided at request time, evaluates your configuration against a curated security baseline, and returns a structured report with:

- A **severity-weighted security score** (0–100) — CRITICAL findings weigh more than LOW; WARNING earns half credit; ERROR/N/A are excluded
- **Open CRITICAL / HIGH counts** so risk isn't hidden behind an average
- **Per-finding remediation guidance** with Cloudflare dashboard path hints
- **NIST SP 800-53 Rev 5**, **CIS Controls v8**, **NIST AI RMF 1.0**, and **OWASP Top 10 for LLM Applications** control mappings, resolved to full titles, descriptions, and reference URLs
- **Optional drift / history** when D1 storage is enabled (off by default — privacy-first, stateless deploy)
- **Zombie Worker detection** — stale scripts with no routes on the audited zone

---

## Security Baseline — 42 Checks Across 16 Categories

| Category | Checks | Severity Range | Framework Coverage |
|----------|--------|----------------|--------------------|
| SSL/TLS | 5 | HIGH → LOW | NIST SC-8, SC-13 |
| Security | 2 | MEDIUM → LOW | NIST SI-3, SI-4, SI-19 |
| Transport Security | 4 | HIGH → MEDIUM | NIST SC-8(1), CIS 3.10 |
| WAF | 2 | CRITICAL → HIGH | NIST SI-3, SC-7 |
| DNS | 4 | HIGH → LOW | NIST SC-20, SC-17, SI-8 |
| Bot Protection | 1 | HIGH | NIST SC-5 |
| Rate Limiting | 1 | MEDIUM | NIST SC-5 |
| Zero Trust | 2 | HIGH | NIST IA-2, AC-3 |
| Workers | 2 | CRITICAL → HIGH | NIST CM-8, IA-5 |
| Observability | 3 | HIGH → MEDIUM | NIST AU-2, SI-4, CIS 6.1, 8.2 |
| Protocol Hygiene | 3 | LOW | NIST CM-6, CIS 12.6 |
| Content Security | 1 | LOW | NIST SI-8, CIS 9.3 |
| AI Gateway | 6 | HIGH → LOW | NIST AI RMF, OWASP LLM, NIST SI-4, SC-5, SC-7 |
| Post-Quantum | 1 | LOW | NIST SC-8, SC-13, CIS 3.10 |
| Network Policy | 2 | MEDIUM → LOW | NIST AC-4, SC-7, CA-9 |
| Account Security | 3 | HIGH → MEDIUM | NIST IA-2, IA-5, AC-2, AC-6 |

Selected checks:

| ID | Name | Severity | CIS | NIST |
|----|------|----------|-----|------|
| CF-SSL-001 | SSL/TLS mode is Full (Strict) | HIGH | — | SC-8, SC-13 |
| CF-HSTS-001 | HSTS is enabled | HIGH | 3.10 | SC-8(1) |
| CF-HSTS-002 | HSTS max-age ≥ 6 months (15552000s) | MEDIUM | 3.10 | SC-8(1) |
| CF-ORIGIN-001 | Authenticated Origin Pulls (mTLS) enabled | HIGH | 3.10 | SC-8, MA-9 |
| CF-WAF-001 | OWASP Core Rule Set enabled | CRITICAL | — | SI-3, SC-7 |
| CF-WAF-002 | WAF in block mode, not detect-only | HIGH | — | SI-3, SC-7 |
| CF-DNS-001 | DNSSEC active | HIGH | — | SC-20 |
| CF-LOG-001 | Active Logpush job configured | HIGH | 6.1, 8.2 | AU-2, AU-9 |
| CF-PS-001 | Page Shield enabled | HIGH | 8.2 | SI-3, SA-9 |
| CF-PS-002 | Page Shield in enforcement mode | MEDIUM | 8.2 | SI-3 |
| ZT-001 | MFA enforced on all Access applications | HIGH | — | IA-2, AC-3 |
| ZT-002 | Identity provider configured | HIGH | — | IA-2, IA-8 |
| WRK-001 | No zombie workers (stale + unrouted) | HIGH | — | CM-2, CM-8 |
| WRK-002 | No plain-text secret-like environment variables | CRITICAL | — | IA-5, SC-12 |
| AI-GW-001 | AI Gateways require Authenticated Gateway | HIGH | — | AC-3, IA-2 · AI RMF MANAGE-2.1 · LLM10 |
| AI-GW-002 | AI Gateways enable Guardrails | MEDIUM | — | SI-3 · AI RMF MEASURE-2.6 · LLM01 |

---

## Architecture

FlareGuard is designed for the serverless edge. No databases, no agents, no persistent infrastructure required.

```
POST /api/audit/zone
         │
         ▼
   Cloudflare Worker (flareguard)
         │
         ├── Audit Engine
         │       │
         │       ├── baseline.yaml  ← 42 checks, declarative YAML
         │       ├── Dispatcher     ← routes check.service → evaluator
         │       │
         │       ├── zone-setting   (SSL, TLS, HSTS, HTTP/2+3, mTLS, IPv6...)
         │       ├── waf            (managed rulesets / OWASP CRS, detect-only overrides)
         │       ├── dnssec         (DNSSEC status)
         │       ├── bot            (Bot Fight Mode / Bot Management)
         │       ├── rate-limit     (http_ratelimit phase rulesets)
         │       ├── access         (Zero Trust MFA, IdP — real API calls)
         │       ├── workers        (zombie detection, secret scanning)
         │       ├── page-shield    (Page Shield status + policy mode)
         │       └── logpush        (Logpush jobs, zone + account level)
         │
         ├── Mappings Layer
         │       ├── NIST SP 800-53 Rev 5  (24 controls, fully resolved)
         │       ├── CIS Controls v8       (5 controls, with IG metadata)
         │       ├── NIST AI RMF 1.0       (4 subcategories, AI-surface checks)
         │       └── OWASP LLM Top 10 2025 (3 risks, AI-surface checks)
         │
         └── Report Builder
                 └── score, findings[], resolved_controls[], framework_versions{}
```

**Stateless by default.** The audit runs entirely in-memory. Credentials are used once and discarded. Optional persistent storage (D1 + KV + R2 + Queues) activates only when bindings are present — enabling audit history, drift detection, and async account-wide scanning.

**Privacy-first.** API tokens never leave the request lifecycle. Zone and account IDs are hashed (SHA-256, first 32 hex chars) before any storage write. JSON exports omit plaintext IDs unless you pass `include_raw_ids: true`.

---

## Project Structure

```
flareguard/
├── baseline.yaml                   # 42 security checks — the only file you edit to add checks
├── mappings/
│   ├── index.yaml                  # declares active framework version per framework
│   ├── nist-800-53-r5.yaml         # NIST SP 800-53 Rev 5 — source of truth for 24 controls
│   ├── cis-v8.yaml                 # CIS Controls v8 — source of truth for 5 controls
│   ├── nist-ai-rmf.yaml            # NIST AI RMF 1.0 — source of truth for AI-surface subcategories
│   └── owasp-llm.yaml              # OWASP LLM Top 10 2025 — source of truth for LLM risks
├── migrations/
│   └── 0001_init.sql               # D1 schema (audits, findings, workers tables)
└── src/
    ├── index.js                    # Worker entry point — routing
    ├── api/
    │   └── routes.js               # Request handlers, privacy enforcement, storage guards
    ├── audit/
    │   ├── engine.js               # runZoneAudit, runAccountAudit, dispatcher, report builder
    │   └── evaluators/
    │       ├── zone-setting.js     # expect / expect_one_of / expect_min_tls / expect_nested
    │       ├── waf.js              # OWASP CRS, block mode
    │       ├── dnssec.js           # DNSSEC status
    │       ├── bot.js              # Bot Fight Mode / Bot Management
    │       ├── rate-limit.js       # rate limiting rules
    │       ├── access.js           # Zero Trust MFA + IdP (real API calls)
    │       ├── workers.js          # zombie detection + secret scanning
    │       ├── page-shield.js      # Page Shield status + policy mode
    │       └── logpush.js          # Logpush jobs (zone + account level)
    ├── ui/
    │   ├── landing.js              # Marketing landing page served at /
    │   └── dashboard.js            # Audit tool SPA served at /audit
    ├── utils/
    │   ├── cf-api.js               # Cloudflare API client (all methods)
    │   ├── mappings.js             # Runtime compliance mapping resolver
    │   └── privacy.js              # SHA-256 hash utility
    ├── db/                         # D1 read/write (guarded — no-ops when D1 not bound)
    ├── cache/                      # KV cache (guarded — no-ops when KV not bound)
    ├── storage/                    # R2 report storage (guarded — no-ops when R2 not bound)
    └── queue/                      # Queue enqueue + consumer (guarded — no-ops when Queue not bound)
```

---

## Versioned Compliance Mappings

FlareGuard separates *what to check* (baseline.yaml) from *what a control means* (mappings/).

```
mappings/
  nist-800-53-r5.yaml   ← source of truth for NIST Rev 5
  cis-v8.yaml           ← source of truth for CIS v8
  index.yaml            ← declares active framework version per framework
src/utils/
  mappings.js           ← compiled runtime module (no file I/O at edge)
```

Every finding in the API response carries fully resolved control metadata:

```json
{
  "id": "CF-HSTS-001",
  "status": "FAIL",
  "resolved_controls": {
    "nist": [{
      "id": "SC-8(1)",
      "title": "Transmission Confidentiality and Integrity | Cryptographic Protection",
      "family": "System and Communications Protection",
      "description": "...",
      "url": "https://csrc.nist.gov/..."
    }],
    "cis": [{
      "id": "3.10",
      "title": "Encrypt Sensitive Data in Transit",
      "group": "CIS Control 3: Data Protection",
      "implementation_groups": ["IG1", "IG2", "IG3"]
    }],
    "framework_versions": {
      "nist_800_53": "NIST SP 800-53 Rev 5",
      "cis_controls": "CIS Controls v8"
    }
  }
}
```

When NIST or CIS publishes a new revision: add a new mapping file, update `mappings/index.yaml`. The check definitions in `baseline.yaml` are unaffected unless control IDs themselves change.

---

## Getting Started

Fastest path: run the CLI against a zone with a read-only token — no clone, no deploy, nothing stored. Want it running continuously? Deploy your own copy. Only hacking on FlareGuard itself needs a local checkout.

### Prerequisites
- [Cloudflare](https://cloudflare.com) account with at least one zone
- [Node.js](https://nodejs.org) v18+ (the CLI needs nothing else)
- [Wrangler CLI](https://developers.cloudflare.com/workers/wrangler/) — only for deploying or local development

### 1. Run as a CLI (`npx`) — recommended

Audit a zone straight from your terminal or CI — no deploy, nothing stored, same engine as the Worker:

```bash
export CLOUDFLARE_API_TOKEN=<read-only token>
npx @harshad99/flareguard audit --zone <zone-id>

# every zone in an account (also runs Zero Trust + Worker checks):
npx @harshad99/flareguard audit --account <account-id>
```

Gate a pipeline on the result:

```bash
npx @harshad99/flareguard audit --zone <zone-id> --fail-on high   # exit 1 on any open HIGH or CRITICAL
npx @harshad99/flareguard audit --zone <zone-id> --min-score 80   # exit 1 when the score is below 80
npx @harshad99/flareguard audit --zone <zone-id> --json           # machine-readable report
```

Exit codes: `0` ok (and any gate passed) · `1` gate failed · `2` usage / auth / runtime error. The token lives only in memory for the run; IDs are shown as one-way hashes.

#### GitHub code scanning (SARIF)

FlareGuard can emit [SARIF](https://sarifweb.azurewebsites.net/) 2.1.0 so findings land in your repo's **Security → Code scanning** tab as first-class alerts (severity, dedup across runs, PR annotations). Each finding carries its NIST SP 800-53, CIS v8, NIST AI RMF, and OWASP LLM Top 10 mappings as SARIF taxonomies, so the control↔configuration mapping travels with the report.

```bash
npx @harshad99/flareguard audit --zone <zone-id> --sarif flareguard.sarif
```

A ready-made **GitHub Action** runs the audit and produces the SARIF for you:

```yaml
- id: scan
  uses: harshadk99/flareguard@main   # pin to a tag/SHA in production
  with:
    api-token: ${{ secrets.CLOUDFLARE_API_TOKEN }}
    zone: ${{ secrets.CLOUDFLARE_ZONE_ID }}
    fail-on: high
- if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: ${{ steps.scan.outputs.sarif-file }}
    category: flareguard
```

Full example (scheduled scan + gate): [`examples/github/flareguard-codescan.yml`](examples/github/flareguard-codescan.yml). Action inputs/outputs are documented in [`action.yml`](action.yml). The action never hard-fails on findings — it always writes SARIF so the upload runs, and exposes a `gate-failed` output you can enforce yourself (needs `permissions: security-events: write`).

#### OSCAL assessment results (compliance evidence)

For continuous-assurance and compliance workflows, FlareGuard also emits a [NIST OSCAL](https://pages.nist.gov/OSCAL/) 1.1.2 **assessment-results (SAR)** document — machine-readable evidence keyed to SP 800-53 Rev 5 control IDs and timestamped, ingestible by OSCAL-native continuous-controls-monitoring tools.

```bash
npx @harshad99/flareguard audit --zone <zone-id> --oscal flareguard-oscal.json
```

Only assessed controls appear: `PASS` → `satisfied`, `FAIL`/`WARNING` → `not-satisfied`; `NA` and `ERROR` are excluded (a control that could not be evaluated must not read as either satisfied or failed). This is the config-posture complement to the continuous-assurance argument that automation alone is not proof — the record is kept per control, over time.

#### Continuous assurance (evidence over time)

A single SAR is a point-in-time snapshot. Continuous assurance is about keeping that evidence *over time* — and about the fact that **a missed scan leaves no record of its own**, so a gap in the trail is itself a finding.

Run the audit on a schedule (the GitHub Action above, cron + `npx`, anything) with `--evidence-dir` to append a timestamped OSCAL snapshot each run:

```bash
npx @harshad99/flareguard audit --zone <zone-id> --evidence-dir ./evidence
```

Then check the trail's continuity — gaps, staleness, and per-control regressions:

```bash
npx @harshad99/flareguard assurance --evidence-dir ./evidence --expect-every 1d
```

`--expect-every <dur>` (e.g. `24h`, `1d`, `1w`) sets the cadence you expect, which turns missed scans into explicit findings: a span longer than 1.5× the cadence is a **coverage gap**, and a latest snapshot older than that is a **stale** trail. The command also reports **regressions** — any control that was `satisfied` earlier and `not-satisfied` later. It exits non-zero when the trail is broken (gap or stale), so you can gate on continuity in CI, separately from audit-time `--fail-on` / `--min-score`. Keep `./evidence` in a repo, an artifact store, or an R2 bucket; the snapshots are immutable, portable OSCAL, readable by any OSCAL-native tool.

### 2. Deploy your own (stateless, zero config)

One click — deploys FlareGuard as a Worker in **your** Cloudflare account, no setup:

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/harshadk99/flareguard)

Or from the CLI:

```bash
npx wrangler login
npm run deploy
```

No KV, D1, R2, or Queue provisioning needed. The worker is fully operational stateless. Because it runs in your own account, the "Connect with Cloudflare" button (optional, see below) works without any public-app setup.

### 3. Run locally (for development)

```bash
git clone https://github.com/harshadk99/flareguard.git
cd flareguard
npm install
npm run dev
# → http://localhost:8787
```

### 4. Run as an agent skill

FlareGuard ships a [Claude Code / Agent skill](skill/) that wraps the CLI, so a coding
agent can run an audit on request and explain the findings. It's the CSPM companion to
source-code auditors like `cloudflare/security-audit-skill`.

```bash
# user-level (every project) …
cp -r skill/cloudflare-config-audit ~/.claude/skills/
# … or project-level
mkdir -p .claude/skills && cp -r skill/cloudflare-config-audit .claude/skills/
```

Then ask your agent: *"audit my Cloudflare zone"* or *"check my AI Gateway config."*
See [`skill/README.md`](skill/README.md) for details.

### Enable Persistent Storage (optional)

Unlocks audit history, drift detection, and async account-wide scanning:

```bash
npm run db:create && npm run kv:create && npm run r2:create && npm run queue:create
npm run db:migrate:remote
```

Uncomment the binding sections in `wrangler.toml` and redeploy.

### Enable "Connect with Cloudflare" (OAuth — optional)

Instead of pasting an API token, users can grant FlareGuard **read-only** access
through Cloudflare's own consent screen — the same OAuth model Wrangler uses. No
token is copied or stored; the user picks the account on Cloudflare's screen and
can revoke access anytime from their dashboard. Leave it unconfigured and the
feature is simply hidden; the manual-token flow is unaffected.

1. In the Cloudflare dashboard, go to **Manage Account → OAuth clients** and
   create a **public** client:
   - **Auth method:** Authorization Code + PKCE (`token_endpoint_auth_method: none` — no client secret)
   - **Redirect URIs:** `https://<your-worker-host>/auth/cf/callback` and, for
     local dev, `http://localhost:8787/auth/cf/callback`
   - **Required scopes:** `zone.read zone-settings.read dns.read firewall-services.read bot-management.read page-shield.read`
     — zone `logs.read` is deliberately omitted (the dashboard picker doesn't expose it for self-managed clients; the one zone-Logpush check degrades gracefully under OAuth).
   - **Optional scopes** (unlock Zero Trust / Workers / account Logpush):
     `access.read workers-scripts.metadata_read workers-scripts.content_read workers-routes.read account-logs.read`
     — in the dashboard scope picker these are the **Workers** row's **Content Read** + **Metadata Read** (there is no single "Workers Scripts Read" toggle).
2. Set the client id (public — not a secret) in `wrangler.toml` under `[vars]`:
   ```toml
   CF_OAUTH_CLIENT_ID = "your-oauth-client-id"
   ```
3. Redeploy. A **⚡ Connect Cloudflare** button appears on `/audit`.

The access token is handed to the browser and used per request exactly like a
pasted token — the Worker never stores or logs it.

---

## UI

| URL | Description |
|-----|-------------|
| `/` | Landing page — gap narrative, demo findings preview, checks grid, YAML example |
| `/audit` | Audit tool — zone scan, account scan; History/Drift tabs only if D1 is bound |

**Zone audit features:**
- Security score ring (severity-weighted) with open CRITICAL/HIGH counts
- Findings sorted FAIL → WARNING → ERROR → PASS → NA
- Filter by status (including Error), category, or CIS-mapped only
- Expandable findings with remediation, dashboard path hints, and NIST/CIS cards
- Download JSON report (zone/account IDs hashed by default)

**Account scan features:**
- Ranked zone risk table: worst score first
- Aggregate stats: total zones, average score, count of zones below 70%

**History and drift** require D1 persistent storage (opt-in — see setup below).

---

## API Reference

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/` | Landing page |
| `GET` | `/audit` | Audit tool SPA |
| `GET` | `/api/status` | Worker health, active bindings, privacy attestation |
| `POST` | `/api/test-connection` | Validate credentials against live Cloudflare API |
| `POST` | `/api/audit/zone` | Run a full zone security audit |
| `POST` | `/api/audit/account` | Enqueue account-wide scan across all zones |
| `GET` | `/api/history/:zoneId` | Audit history for a zone (requires D1) |
| `GET` | `/api/drift/:zoneId` | Structured diff between two most recent audits (requires D1) |
| `GET` | `/api/audit/:auditId/findings` | Full findings for a specific audit (requires D1) |

**Zone Audit Request**

```bash
curl -X POST https://flareguard.harshad-surfer.workers.dev/api/audit/zone \
  -H "Content-Type: application/json" \
  -d '{
    "zone_id": "your-zone-id",
    "api_token": "your-cloudflare-api-token",
    "account_id": "your-account-id"
  }'
```

`account_id` is optional but required for Zero Trust, Workers, Logpush, and Page Shield checks.

**Required API Token Permissions**

| Permission | Checks Enabled |
|------------|----------------|
| Zone Read | All zone settings |
| SSL and Certificates Read | TLS, HSTS, Authenticated Origin Pulls |
| Firewall Services Read | WAF, rate limits |
| DNS Read | DNSSEC |
| Account Settings Read | Worker scripts |
| Access: Apps and Policies Read | Zero Trust MFA |
| Logs Read | Logpush jobs |
| Page Shield Read | Page Shield status |

---

## Extending the Baseline

Adding a check for a zone setting requires only YAML — no code:

```yaml
- id: CF-NEW-001
  name: My new security check
  category: Security
  service: zone-setting
  setting: <cloudflare_setting_id>
  expect: "on"              # or: expect_one_of, expect_min_tls, expect_nested
  severity: MEDIUM
  nist_controls: [SC-7]
  cis_controls: ["3.10"]
  remediation: Enable this setting in the Cloudflare dashboard.
```

For checks that require custom API calls, add an evaluator in `src/audit/evaluators/` and register it in `src/audit/engine.js`. The evaluator receives the check definition and a fully authenticated API client.

---

## Why This Matters

Cloudflare serves over 20% of the internet. The organizations running on it — from startups to enterprises — now use Cloudflare as their security perimeter, not just a CDN. Zero Trust Access replaces VPNs. Workers replace origin servers. AI Gateway proxies LLM traffic.

No compliance framework auditor, no CSPM vendor, and no existing open-source tool has kept pace with this shift. FlareGuard is an attempt to close that gap — starting with the 42 controls that matter most, mapped to the frameworks that enterprises actually use for compliance evidence.

---

## Contributing

Contributions are welcome — especially new security checks and compliance mapping updates. Adding a zone-setting check requires editing only `baseline.yaml` (no code). See [CONTRIBUTING.md](CONTRIBUTING.md) for the full guide including evaluator patterns, compliance mapping update process, and PR requirements.

---

## Disclaimer

FlareGuard is an independent open-source project. It is not affiliated with, endorsed by, or associated with Cloudflare, Inc. All Cloudflare product names are trademarks of Cloudflare, Inc.

---

## License

MIT — see [LICENSE](LICENSE)

## Author

[Harshad Sadashiv Kadam](https://harshadsadashivkadam.com)
