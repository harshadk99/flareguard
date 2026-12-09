/**
 * Zero Trust / Cloudflare Access evaluator.
 * Requires an account_id to be passed alongside zone_id.
 */
import { pass, fail, warn, na, unevaluable } from '../finding.js';

/**
 * MFA auth_method (AMR) values Cloudflare Access can require in a policy.
 * `pwd` is a single password factor and is intentionally excluded; every other
 * value represents a second factor (security key, hardware key, OTP, PIN,
 * biometric, etc.). Cloudflare's own "Require MFA" policy example uses the
 * auth_method `swk` (security key), which the old `=== 'mfa'` check missed.
 */
const MFA_AUTH_METHODS = new Set([
  'mfa', 'swk', 'hwk', 'otp', 'pin', 'sms', 'tel', 'kba', 'fido', 'mca', 'fpt',
]);

/** A policy enforces MFA when any Require rule demands a second-factor auth method. */
function policyRequiresMFA(policies) {
  return (policies ?? []).some(p =>
    (p.require ?? []).some(r => {
      const am = r.auth_method?.auth_method ?? (typeof r.auth_method === 'string' ? r.auth_method : null);
      if (am && MFA_AUTH_METHODS.has(String(am).toLowerCase())) return true;
      return r.mfa === true;
    })
  );
}

/**
 * Independent MFA (Access-native, shipped 2026-04-15) is enforced on the
 * application via `mfa_config`, not via a policy Require rule. Treat the app as
 * MFA-protected when mfa_config is present and not disabled.
 */
function appHasIndependentMFA(app) {
  const cfg = app?.mfa_config;
  return !!cfg && cfg.mfa_disabled === false;
}

export async function evaluateAccess(check, api, _zoneId, accountId) {
  if (!accountId) {
    return na(check, 'Account ID is required for Zero Trust checks. Provide account_id in your request.');
  }

  if (check.id === 'ZT-001') return checkMFA(check, api, accountId);
  if (check.id === 'ZT-002') return checkIdP(check, api, accountId);
  return na(check, `Access check ${check.id} not implemented.`);
}

async function checkMFA(check, api, accountId) {
  let apps;
  try {
    apps = await api.listAccessApps(accountId);
  } catch (err) {
    return unevaluable(check, err);
  }

  if (!Array.isArray(apps) || apps.length === 0) {
    return na(check, 'No Cloudflare Access applications found for this account.');
  }

  const results = await Promise.allSettled(
    apps.map(app => api.getAccessAppPolicy(accountId, app.id))
  );

  const appsWithoutMFA = [];
  apps.forEach((app, i) => {
    if (appHasIndependentMFA(app)) return; // Access-native MFA enforced on the app
    const outcome = results[i];
    if (outcome.status === 'rejected') return; // policy fetch failed — can't prove absence
    if (!policyRequiresMFA(outcome.value)) appsWithoutMFA.push(app.name ?? app.id);
  });

  if (appsWithoutMFA.length === 0) {
    return pass(check, `MFA is enforced on all ${apps.length} Access application(s).`);
  }
  return fail(check, `MFA not enforced on: ${appsWithoutMFA.join(', ')}`);
}

async function checkIdP(check, api, accountId) {
  let idps;
  try {
    idps = await api.listIdentityProviders(accountId);
  } catch (err) {
    return unevaluable(check, err);
  }

  if (!Array.isArray(idps) || idps.length === 0) {
    return fail(check, 'No identity providers configured for Zero Trust.');
  }

  const nonDefault = idps.filter(p => p.type !== 'onetimepin');
  if (nonDefault.length > 0) {
    return pass(check, `${nonDefault.length} identity provider(s) configured: ${nonDefault.map(p => p.name).join(', ')}`);
  }
  return warn(check, 'Only One-Time PIN (OTP) is configured — consider adding a proper IdP (Okta, Azure AD, Google, etc.)');
}
