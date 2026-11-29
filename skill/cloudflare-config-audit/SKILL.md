---
name: cloudflare-config-audit
description: >
  Audit the security posture (CSPM) of a Cloudflare account or zone with FlareGuard:
  SSL/TLS, HSTS, WAF, DNSSEC, bot protection, rate limiting, Zero Trust / Access,
  Workers, Page Shield, Logpush, and AI Gateway, each mapped to NIST SP 800-53,
  CIS Controls v8, NIST AI RMF, and the OWASP Top 10 for LLM Applications. Use this
  whenever someone wants to check, audit, review, score, or harden their Cloudflare
  configuration, produce compliance evidence for Cloudflare settings, or generate
  SARIF for GitHub code scanning. This audits CONFIGURATION, not source code, so it
  complements agentic/code security auditors rather than competing with them.
---

# Cloudflare Config Audit (FlareGuard)

FlareGuard is an open-source Cloudflare CSPM (Cloud Security Posture Management)
auditor. It reads a Cloudflare account/zone's **configuration** over the public
Cloudflare API and reports where that configuration diverges from a security
baseline, with a severity-weighted score and per-finding remediation.

It does **not** read source code. For code vulnerabilities use a code auditor
(e.g. `cloudflare/security-audit-skill`); use FlareGuard for the config layer.
A thorough review runs both.

## When to use

- "Audit / check / review my Cloudflare config (or a zone / account)."
- "What's my Cloudflare security score?" / "Is my WAF / TLS / DNSSEC / AI Gateway set up safely?"
- "Produce compliance evidence (NIST / CIS / AI RMF / OWASP LLM) for our Cloudflare settings."
- "Generate SARIF so Cloudflare findings show up in GitHub code scanning."
- Gating a pipeline on Cloudflare posture.

Do **not** use it to audit application source code, or to change anything — it is read-only.

## Prerequisites

1. **Node.js 20+** (the tool runs via `npx`, no install needed).
2. A **read-only Cloudflare API token**. The relevant read scopes, by check family:
   - Zone Read, Zone Settings Read (SSL/TLS, HSTS, security settings, protocol hygiene)
   - DNS Read (DNSSEC)
   - Zone WAF / Firewall Services Read (WAF, rate limiting)
   - Bot Management Read (bot protection)
   - Page Shield: Read, Logs Read (observability)
   - Workers Routes Read, Workers Scripts Read (Workers checks — needs `--account`)
   - Access: Apps and Policies Read (Zero Trust — needs `--account`)
   - AI Gateway Read (AI Gateway checks — needs `--account`)
   A token missing a scope yields `ERROR` on only the affected checks; the rest still run.
3. The **Zone ID** and/or **Account ID** (Cloudflare dashboard → the zone's Overview, or the account URL).

**Privacy:** the token is used in-memory for the duration of the run and never stored or
logged. FlareGuard persists only a 16-char SHA-256 hash of zone/account IDs, never raw IDs.

## How to run

Pass the token via the `CLOUDFLARE_API_TOKEN` environment variable (never on the command
line, where it would land in shell history). Ask the user for the token and IDs; do not
guess them, and do not echo the token back.

Audit a single zone:
```bash
CLOUDFLARE_API_TOKEN="$TOKEN" npx @harshad99/flareguard audit --zone <zone-id> --json
```

Audit a zone including account-scoped checks (Zero Trust, Workers, AI Gateway):
```bash
CLOUDFLARE_API_TOKEN="$TOKEN" npx @harshad99/flareguard audit --zone <zone-id> --account <account-id> --json
```

Audit every zone in an account:
```bash
CLOUDFLARE_API_TOKEN="$TOKEN" npx @harshad99/flareguard audit --account <account-id> --json
```

Useful options:
- `--json` — machine-readable report (prefer this; parse it, then summarize for the user).
- `--sarif <file>` — also write SARIF 2.1.0 for GitHub code scanning.
- `--fail-on low|medium|high|critical` — exit 1 if any open finding is at or above that severity.
- `--min-score <0-100>` — exit 1 if the score is below the threshold.

**Exit codes:** `0` ok / gate passed · `1` gate failed · `2` usage, auth, or runtime error.

## Reading the report

The JSON report carries, per zone: a severity-weighted `summary.score` (0–100), open
CRITICAL/HIGH counts, and a `findings[]` array. Each finding has:
- `status` — `PASS` (compliant), `FAIL` (misconfigured), `WARNING` (half-credit),
  `NA` (not applicable, e.g. no AI Gateways on the account), `ERROR` (couldn't evaluate,
  usually a missing token scope — tell the user which scope the message names).
- `severity`, `message`, `remediation`, and `dashboard_path` (where to fix it).
- `resolved_controls` — the NIST 800-53 / CIS v8 / NIST AI RMF / OWASP LLM entries it maps to.

`NA` and `ERROR` are excluded from the score; only PASS/FAIL/WARNING count.

## Recommended workflow for the agent

1. Confirm what to audit (zone, account, or both) and collect the token + IDs from the user.
2. Run with `--json`. If account-scoped checks are wanted, include `--account`.
3. Parse the JSON. Lead with the score and the open CRITICAL/HIGH findings.
4. For each FAIL/WARNING, give the `message`, the `remediation`, the `dashboard_path`,
   and the frameworks it maps to (useful for compliance evidence).
5. Call out any `ERROR` findings as token-scope gaps, not real failures, and say which
   scope to add.
6. Offer to re-run after fixes, or to emit `--sarif` for CI, or to add `--fail-on` /
   `--min-score` as a pipeline gate.

## Safety

- Read-only: never a write/edit token, and FlareGuard never mutates config.
- Only audit Cloudflare accounts the user owns or is authorized to assess.
- Never print, log, or commit the API token. Never add it to a command line or a file.
