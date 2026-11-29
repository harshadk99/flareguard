/**
 * "Network policy plane" checks — the control slice a network policy plane
 * enforces or evidences (per the OSCAL SP 800-53 moderate baseline):
 *   CF-GW-001  AC-4  Zero Trust Gateway enforces egress / filtering policies
 *   CF-TUN-001 CA-9  No stale Cloudflare Tunnels (internal system connections)
 *
 * Both are account-scoped. Fail-safe: if the product is not in use at all
 * (no Gateway rules / no tunnels), the control is N/A, not a FAIL.
 */
import { pass, fail, warn, na, unevaluable } from '../finding.js';

// Gateway actions that actually enforce a flow decision (vs. permissive allow/on/off).
const ENFORCING_ACTIONS = new Set([
  'block', 'isolate', 'l4_override', 'quarantine', 'override',
  'safesearch', 'ytrestricted', 'scan', 'egress', 'resolve',
]);

export async function evaluateNetworkPolicy(check, api, accountId) {
  if (!accountId) {
    return na(check, 'Account ID is required for network-policy checks. Provide account_id in your request.');
  }
  if (check.id === 'CF-GW-001') return checkGateway(check, api, accountId);
  if (check.id === 'CF-TUN-001') return checkTunnels(check, api, accountId);
  return na(check, `Network-policy check ${check.id} not implemented.`);
}

async function checkGateway(check, api, accountId) {
  let rules;
  try {
    rules = await api.listGatewayRules(accountId);
  } catch (err) {
    return unevaluable(check, err);
  }
  rules = (Array.isArray(rules) ? rules : []).filter(r => !r.deleted_at);

  if (rules.length === 0) {
    return na(check, 'No Zero Trust Gateway rules found — Gateway is not in use, so this information-flow control does not apply.');
  }
  const enforcing = rules.filter(r => r.enabled && ENFORCING_ACTIONS.has(String(r.action).toLowerCase()));
  if (enforcing.length > 0) {
    return pass(check, `${enforcing.length} of ${rules.length} Gateway rule(s) actively enforce information flow (block/isolate/egress/filtering).`);
  }
  return warn(check, `${rules.length} Gateway rule(s) exist but none are enabled with an enforcing action — traffic is logged/allowed but not controlled.`);
}

async function checkTunnels(check, api, accountId) {
  let tunnels;
  try {
    tunnels = await api.listTunnels(accountId);
  } catch (err) {
    return unevaluable(check, err);
  }
  tunnels = (Array.isArray(tunnels) ? tunnels : []).filter(t => !t.deleted_at);

  if (tunnels.length === 0) {
    return na(check, 'No Cloudflare Tunnels configured — nothing to inventory.');
  }
  const stale = tunnels.filter(t => ['inactive', 'down'].includes(String(t.status).toLowerCase()));
  if (stale.length === 0) {
    return pass(check, `All ${tunnels.length} Cloudflare Tunnel(s) are active (healthy/degraded) — no stale internal connections.`);
  }
  const names = stale.map(t => t.name || t.id).join(', ');
  return warn(check, `${stale.length} of ${tunnels.length} Cloudflare Tunnel(s) are inactive or down (stale internal connections): ${names}. Remove tunnels you no longer use.`);
}
