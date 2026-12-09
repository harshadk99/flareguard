/**
 * AI Gateway evaluator — audits the security posture of Cloudflare AI Gateway,
 * the control layer in front of LLM traffic. Account-scoped.
 *
 * Findings map to NIST AI RMF 1.0 and the OWASP Top 10 for LLM Applications in
 * addition to NIST SP 800-53 (see baseline.yaml).
 *
 * Fail-safe: a gateway whose config does not expose the relevant field is
 * treated as indeterminate (excluded), never as a failure. A check only FAILs
 * on positive proof that at least one gateway is misconfigured.
 */
import { pass, fail, na, unevaluable } from '../finding.js';

export async function evaluateAIGateway(check, api, accountId) {
  if (!accountId) {
    return na(check, 'Account ID is required for AI Gateway checks. Provide account_id in your request.');
  }

  let gateways;
  try {
    gateways = await api.listAIGateways(accountId);
  } catch (err) {
    return unevaluable(check, err);
  }

  if (!Array.isArray(gateways) || gateways.length === 0) {
    return na(check, 'No AI Gateways are configured on this account — nothing to audit.');
  }

  switch (check.id) {
    case 'AI-GW-001': return assess(check, gateways, gwAuthenticated, 'Authenticated Gateway');
    case 'AI-GW-002': return assess(check, gateways, gwGuardrails, 'Guardrails');
    case 'AI-GW-003': return assess(check, gateways, gwRateLimited, 'Rate limiting');
    case 'AI-GW-004': return assess(check, gateways, gwLogging, 'Log collection');
    case 'AI-GW-005': return assess(check, gateways, gwDLP, 'Data Loss Prevention (DLP)');
    case 'AI-GW-006': return assess(check, gateways, gwSpendLimited, 'Spend limits');
    default: return na(check, `AI Gateway check ${check.id} not implemented.`);
  }
}

const gwName = g => g.name || g.id || 'gateway';

/** First boolean value among candidate keys, else undefined (indeterminate). */
function firstBool(obj, keys) {
  for (const k of keys) if (typeof obj[k] === 'boolean') return obj[k];
  return undefined;
}

function gwAuthenticated(g) {
  return firstBool(g, ['authentication', 'require_authentication', 'authenticated']);
}

function gwLogging(g) {
  return firstBool(g, ['collect_logs', 'collect_log', 'logging']);
}

function gwRateLimited(g) {
  const lim = g.rate_limiting_limit ?? g.rateLimitingLimit;
  if (lim == null) return undefined;
  return Number(lim) > 0;
}

function gwGuardrails(g) {
  // Cloudflare omits `guardrails` entirely when none are configured, so an
  // absent/null value is a definite "off" (FAIL), not indeterminate. Enabled
  // means at least one prompt/response category is set to BLOCK or FLAG.
  const gr = g.guardrails;
  if (gr == null) return false;
  const active = sec => !!sec && Object.values(sec).some(v => v === 'BLOCK' || v === 'FLAG');
  return active(gr.prompt) || active(gr.response);
}

function gwDLP(g) {
  // Data Loss Prevention screens prompts/responses for sensitive data. Cloudflare
  // omits `dlp` (or sets enabled:false) when it is not configured, so an
  // absent/null value is a definite "off" (FAIL), same handling as guardrails.
  const d = g.dlp;
  if (d == null) return false;
  return d.enabled === true;
}

function gwSpendLimited(g) {
  // spend_limits: { enabled, rules[] }. Enabled with at least one active rule
  // caps cumulative inference cost (denial-of-wallet / runaway spend). Absent or
  // disabled = off (FAIL).
  const sl = g.spend_limits;
  if (sl == null) return false;
  return sl.enabled === true && Array.isArray(sl.rules) && sl.rules.some(r => r.enabled !== false);
}

/**
 * Aggregate a boolean predicate across all gateways.
 * PASS when every determinate gateway satisfies it, FAIL when any does not,
 * NA when no gateway exposed the field.
 */
function assess(check, gateways, predicate, label) {
  const violating = [];
  let determinate = 0;

  for (const g of gateways) {
    const v = predicate(g);
    if (v === undefined) continue; // indeterminate — never penalize
    determinate++;
    if (v !== true) violating.push(gwName(g));
  }

  if (determinate === 0) {
    return na(check, `The AI Gateway API response did not expose ${label} for ${gateways.length} gateway(s); cannot evaluate.`);
  }
  if (violating.length === 0) {
    return pass(check, `${label} is configured on all ${determinate} AI Gateway(s).`);
  }
  return fail(check, `${label} is missing on ${violating.length} of ${determinate} AI Gateway(s): ${violating.join(', ')}`);
}
