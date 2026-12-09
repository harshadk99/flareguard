/**
 * Account-security evaluators.
 *
 * These are the controls that protect the Cloudflare account itself — the blast
 * radius above any single zone. They need account-scoped token permissions
 * (Account Settings Read, Account API Tokens Read) that the default OAuth consent
 * does not request, so under OAuth they degrade to ERROR-with-hint rather than a
 * false FAIL. A pasted token carrying those permissions evaluates them fully.
 */
import { pass, fail, na, unevaluable } from '../finding.js';

const STALE_DAYS = 90;
const DAY_MS = 86_400_000;

export async function evaluateAccountSecurity(check, api, accountId) {
  if (!accountId) {
    return na(check, 'No account ID provided — account-security checks require an account-scoped audit.');
  }
  try {
    switch (check.id) {
      case 'ACC-001': return await evalMemberMFA(check, api, accountId);
      case 'ACC-002': return await evalTokenHygiene(check, api, accountId);
      case 'ACC-003': return await evalTokenScope(check, api, accountId);
      default: return na(check, `Account security check ${check.id} not implemented.`);
    }
  } catch (err) {
    return unevaluable(check, err);
  }
}

async function evalMemberMFA(check, api, accountId) {
  const members = await api.listAccountMembers(accountId);
  // Only accepted members have a usable account; pending invitees haven't set up
  // credentials yet, so their 2FA state is not a misconfiguration.
  const active = (members ?? []).filter(m => m.status === 'accepted');
  if (active.length === 0) {
    return na(check, 'No accepted account members returned — nothing to evaluate.');
  }
  // Only flag members we can positively confirm have 2FA off. An absent flag is
  // unknown, not a violation.
  const without = active.filter(m => m.user?.two_factor_authentication_enabled === false);
  if (without.length === 0) {
    return pass(check, `All ${active.length} accepted account member(s) have two-factor authentication enabled.`);
  }
  const names = without.map(m => m.email ?? m.user?.email ?? m.id).join(', ');
  return fail(
    check,
    `${without.length} of ${active.length} accepted account member(s) do not have two-factor authentication enabled: ${names}.`
  );
}

async function evalTokenHygiene(check, api, accountId) {
  const tokens = await api.listAccountTokens(accountId);
  // Disabled/expired tokens cannot be used, so only active tokens are a risk.
  const active = (tokens ?? []).filter(t => t.status === 'active');
  if (active.length === 0) {
    return na(check, 'No active account-owned API tokens to evaluate.');
  }
  const now = Date.now();
  const problems = [];
  for (const t of active) {
    const reasons = [];
    if (t.expires_on == null) reasons.push('never expires');
    const lastUsed = t.last_used_on ? Date.parse(t.last_used_on) : NaN;
    const issued = t.issued_on ? Date.parse(t.issued_on) : NaN;
    if (!Number.isNaN(lastUsed)) {
      const days = Math.floor((now - lastUsed) / DAY_MS);
      if (days > STALE_DAYS) reasons.push(`unused for ${days}d`);
    } else if (!Number.isNaN(issued)) {
      // Never used — only stale once it has had time to be used.
      const days = Math.floor((now - issued) / DAY_MS);
      if (days > STALE_DAYS) reasons.push(`never used, created ${days}d ago`);
    }
    if (reasons.length) problems.push(`"${t.name ?? t.id}" (${reasons.join(', ')})`);
  }
  if (problems.length === 0) {
    return pass(check, `All ${active.length} active account API token(s) have an expiry and recent use.`);
  }
  return fail(
    check,
    `${problems.length} of ${active.length} active account API token(s) are stale or non-expiring: ${problems.join('; ')}.`
  );
}

// A resource key like "com.cloudflare.api.account.zone.<zoneId>" scopes a token to
// one resource. A key ending in ".*" (all zones / all accounts) or a bare
// whole-account resource grants far more than least privilege.
function describeScope(key) {
  if (/^com\.cloudflare\.api\.account\.zone\.\*$/.test(key)) return 'all zones';
  if (/^com\.cloudflare\.api\.account\.\*$/.test(key)) return 'all accounts';
  if (/^com\.cloudflare\.api\.account\.[0-9a-f]{32}$/.test(key)) return 'entire account';
  if (key.endsWith('.*')) return 'wildcard resource';
  return 'broad resource';
}

function broadScopes(policy) {
  if (policy?.effect !== 'allow') return [];
  const keys = Object.keys(policy.resources ?? {});
  const broad = keys.filter(k =>
    k.endsWith('.*') || /^com\.cloudflare\.api\.account\.[0-9a-f]{32}$/.test(k)
  );
  return [...new Set(broad.map(describeScope))];
}

function policyGrantsWrite(policy) {
  return (policy?.permission_groups ?? []).some(pg => /\b(write|edit)\b/i.test(pg?.name ?? ''));
}

async function evalTokenScope(check, api, accountId) {
  const tokens = await api.listAccountTokens(accountId);
  const active = (tokens ?? []).filter(t => t.status === 'active');
  if (active.length === 0) {
    return na(check, 'No active account-owned API tokens to evaluate.');
  }
  const overbroad = [];
  for (const t of active) {
    const scopes = new Set();
    let write = false;
    for (const p of t.policies ?? []) {
      const b = broadScopes(p);
      if (b.length) {
        b.forEach(s => scopes.add(s));
        if (policyGrantsWrite(p)) write = true;
      }
    }
    if (scopes.size) {
      overbroad.push(`"${t.name ?? t.id}" (${[...scopes].join(', ')}${write ? ', write access' : ''})`);
    }
  }
  if (overbroad.length === 0) {
    return pass(check, `All ${active.length} active account API token(s) are scoped to specific resources.`);
  }
  return fail(
    check,
    `${overbroad.length} of ${active.length} active account API token(s) grant account-wide or wildcard scope: ${overbroad.join('; ')}.`
  );
}
