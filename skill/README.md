# FlareGuard as an agent skill

`cloudflare-config-audit/` is a [Claude Code / Agent skill](https://docs.claude.com/en/docs/claude-code/skills)
that lets a coding agent run a FlareGuard Cloudflare configuration audit on request
and interpret the results — a thin wrapper over the published `@harshad99/flareguard`
CLI, so it needs no separate install beyond Node.js.

It is the **configuration-posture (CSPM) companion** to source-code auditors such as
`cloudflare/security-audit-skill`: that skill reads your code, this one reads your
Cloudflare config. Running both covers the two halves of a Cloudflare-hosted app's
security review.

## Install

Copy the skill into your skills directory:

```bash
# User-level (available in every project)
cp -r skill/cloudflare-config-audit ~/.claude/skills/

# or project-level (checked into a specific repo)
mkdir -p .claude/skills && cp -r skill/cloudflare-config-audit .claude/skills/
```

Then, in an agent session, just ask: *"audit my Cloudflare zone"* /
*"what's my Cloudflare security score?"* / *"check my AI Gateway config."* The skill
triggers, asks for a read-only API token and the zone/account IDs, runs the audit, and
summarizes the findings with their NIST / CIS / AI RMF / OWASP LLM mappings.

## What it needs

- Node.js 20+ (the CLI runs via `npx`).
- A **read-only** Cloudflare API token (see the scope list in `cloudflare-config-audit/SKILL.md`).
- A Zone ID and/or Account ID.

The token is used in-memory only; it is never stored, logged, or committed. See the
project [README](../README.md) for the full privacy model.
