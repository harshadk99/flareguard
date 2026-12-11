# Security Policy

FlareGuard is a read-only security posture auditor for the Cloudflare control plane. It is built to be pointed at your own Cloudflare account, so the first question any reviewer should be able to answer is simple: what does it do with my credentials and my data? This policy answers that, and explains how to report a problem.

## Reporting a vulnerability

Please report security issues privately. Do not open a public GitHub issue for a vulnerability.

- Preferred: use GitHub's private vulnerability reporting on this repository (the "Report a vulnerability" button under the Security tab at `https://github.com/harshadk99/flareguard/security`). It opens a private advisory visible only to the maintainer and you.
- We aim to acknowledge a report within 3 business days and to agree on a disclosure timeline with the reporter.
- Please do not test against accounts or zones that are not your own.

When you report, the following helps us triage quickly:

1. Type of issue and the trust boundary it crosses.
2. The affected file(s) and the location in the source.
3. Any configuration needed to reproduce it.
4. Step-by-step reproduction, and a proof of concept if you have one.
5. The impact: who is affected and what they gain.

## Supported versions

Security fixes land on the latest published release line. Upgrade to the newest version before reporting, where you can.

| Version | Supported |
|---------|-----------|
| 2.2.x (latest) | Yes |
| < 2.2 | No, please upgrade |

This covers both the npm package `@harshad99/flareguard` (the `flareguard` CLI) and the Cloudflare Worker built from this repository.

## How FlareGuard handles your credentials and data

These are the guarantees the code is written to keep. They are enforced in `src/api/routes.js`, `src/db/index.js`, and `src/utils/privacy.js`, and they are the invariants a security review of this repository should hold us to.

### Credentials

- Your Cloudflare API token (or OAuth access token) exists only in memory for the duration of a single request. It is never written to disk, never written to a database, KV, R2, or a queue, and never logged.
- No credential is stored in browser storage or cookies. In the web UI, the token is entered in a password field and held in memory only.
- FlareGuard never transmits your token anywhere except to Cloudflare's own API at `https://api.cloudflare.com`. It is not sent to any third party, analytics endpoint, or log aggregator.

### Account identifiers

- Raw Zone IDs and Account IDs are never stored. When optional history is enabled, only a one-way SHA-256 hash (`hashId()` in `src/utils/privacy.js`) is persisted as a lookup key.

### Storage and statelessness

- FlareGuard is stateless by default. Persistent storage (D1, KV, R2, Queues) is inert unless you add the bindings yourself in `wrangler.toml`, and all such bindings are commented out in the default configuration.
- Every storage call is guarded (`if (hasDB(env))`, `if (env.CACHE)`, `if (env.REPORTS)`), so with no bindings nothing is written at all. Audit output stays in your own Cloudflare account or on your own machine.

### Least privilege

FlareGuard only reads configuration. It never needs, requests, or uses write, edit, or purge permissions. Create a token scoped to read-only and give it only the scopes you want audited, for example:

- Zone: Zone Read, Zone Settings Read, SSL and Certificates Read, DNS Read, Firewall Services Read, Page Shield Read.
- Account: Account Settings Read, Workers Scripts Read, Access: Apps and Policies Read, Account API Tokens Read, AI Gateway Read.

Set an expiration on the token, and revoke it when the audit is done. The README lists the exact scopes each category of check requires, so you can grant only the subset you need. If a scope is missing, FlareGuard reports that check as not evaluated rather than failing silently.

## Data flow in one line

Your Cloudflare config is read from `api.cloudflare.com` into a stateless Worker or local CLI process, scored in memory against the baseline, and returned to you. Nothing about your account leaves that path.

## Supply chain

FlareGuard keeps a small, pinned dependency set (`hono`, `js-yaml`, `node-fetch`, `dotenv`) to limit supply-chain exposure, and publishes SARIF so findings can be reviewed in GitHub Code Scanning. Dependency and provenance checks run in CI.

Thank you for helping keep FlareGuard trustworthy for the people who point it at their own infrastructure.
