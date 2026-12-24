# Changelog

All notable changes to FlareGuard will be documented in this file.

## [2.3.0] - 2026-12-24

Brings the published version up to the full live check set: **42 checks across 16 categories**, and adds continuous compliance assurance.

### Added
- **Account-security checks** (new **Account Security** category): account member 2FA enforcement and API-token hygiene (`ACC-003` flags account API tokens with account-wide or wildcard scope). Mapped to NIST IA-2, IA-5, AC-2, AC-6.
- **AI Gateway DLP and spend-limit checks**, with framework mappings completed and enforced across the AI-surface checks.
- **Continuous OSCAL assurance**: an evidence-over-time trail with missed-scan detection. New `assurance` subcommand plus `--evidence-dir` (append a timestamped OSCAL snapshot each run) and `--expect-every <dur>` (turn missed scans into explicit coverage-gap / stale findings, and report per-control regressions). Exits non-zero when the trail is broken, so continuity can be gated in CI separately from `--fail-on` / `--min-score`.

### Changed
- **Onboarding is now token-first** (read-only API token as the lead path; OAuth "Connect with Cloudflare" remains optional).
- Landing page category-count tile and sample-report data corrected to match the live baseline.

### Security
- **Stored read-back endpoints now require zone-access authorization** (`/api/history/:zoneId`, `/api/audit/:auditId/findings`, `/api/drift/:zoneId`), so persisted audit data is not readable without proving access to the zone.

### Fixed
- Corrected three checks that had drifted from current Cloudflare behavior.

## [2.2.0] - 2026-11-29

Brings the published CLI up to the full live check set: **38 checks across 15 categories**.

### Added
- **AI Gateway checks** (account-scoped): authenticated gateway, Guardrails / prompt-injection protection, rate limiting, and log collection. Mapped to NIST AI RMF 1.0 and OWASP LLM Top 10 2025. Fail-safe: indeterminate fields are excluded rather than falsely failed.
- **DNS hygiene checks**: CAA, SPF, and enforcing DMARC (`p=none` is treated as a failure). Missing SPF/DMARC is a warning, since not every zone sends mail.
- **Origin Post-Quantum Encryption check** — audits the edge→origin leg (client→edge PQC is automatic).
- **Network policy plane checks**: Zero Trust Gateway information-flow enforcement (NIST AC-4) and stale-tunnel detection (CA-9).
- **OSCAL assessment-results export** (`--oscal <file>`): NIST OSCAL 1.1.2 with control-level pass/fail, alongside the existing SARIF output.
- **NIST AI RMF 1.0** and **OWASP LLM Top 10 2025** as first-class, versioned framework mappings (added to NIST SP 800-53 Rev 5 and CIS Controls v8).
- **Agent skill** (`cloudflare-config-audit`): lets a coding agent run a CSPM audit and interpret findings — the configuration-posture complement to source-code auditors.

### Changed
- **UI rebuilt on Hono + JSX (server-rendered)** with a premium-dark interface: server-rendered sample report, findings grouped by category with framework control cards, and client-side JSON/SARIF/OSCAL export. Fonts are self-hosted and the Content-Security-Policy is tightened to `script-src 'self'` (no inline scripts).

### Fixed
- AI Gateway: an absent `guardrails` configuration is now a definite failure rather than indeterminate.
- CI: dependency and GitHub Actions version bumps; cross-platform lockfile so `npm ci` passes on Linux.

## [2.1.0] - 2026-11-28

### Added
- **SARIF 2.1.0 output** (`--sarif <file>` on the CLI): findings export to GitHub code scanning (Security tab) as first-class alerts with severity, dedup, and PR annotations. NIST SP 800-53 and CIS v8 mappings are emitted as SARIF taxonomies + per-rule relationships, so the control↔configuration mapping is machine-readable, not a single static link.
- **GitHub Action** (`action.yml`): composite action that runs the audit and produces the SARIF. Inputs for zone/account/fail-on/min-score; outputs `sarif-file` and `gate-failed`. Never hard-fails on findings (so the SARIF upload always runs); gating is the caller's choice. Example workflow at `examples/github/flareguard-codescan.yml`.

## [1.1.0] - 2023-07-15

### Added
- Added real-time API integration for core zone settings
- Added comparison_results.md to document verification findings

### Changed
- **Major**: Now fetches live data from the Cloudflare API instead of using hard-coded values
- Improved accuracy of security audit results
- Renamed custom `fetch` function to `handleRequest` to avoid collision with global `fetch` function
- Updated wrangler.toml to remove site assets configuration that was causing KV namespace errors
- Optimized worker deployment process

### Fixed
- Fixed incorrect audit results due to hard-coded values
- Fixed function name collision with global `fetch` function
- Fixed KV namespace errors during deployment

### Note
- The verification scripts (`verify_working.sh` and `verify_settings.sh`) mentioned in this version are not yet implemented

## [1.0.0] - 2023-06-01

### Added
- Initial release of FlareGuard
- Basic security auditing for Cloudflare zone configurations
- Web dashboard for viewing audit results
- Security baseline defined in YAML
- Remediation guidance for security issues
- NIST controls mapping
- Security scoring system

### Implemented Checks
- SSL/TLS Mode
- Minimum TLS Version
- Always Use HTTPS
- Opportunistic Encryption
- TLS 1.3
- Browser Integrity Check
- Email Obfuscation
- Security Level 