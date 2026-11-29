/**
 * Network-policy checks: AC-4 Gateway egress enforcement, CA-9 Tunnel inventory.
 * Account-scoped; product-not-in-use -> NA (fail-safe), not FAIL.
 */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { evaluateNetworkPolicy } from '../src/audit/evaluators/network-policy.js';

const check = (id) => ({ id, name: id, severity: 'MEDIUM', remediation: 'fix' });
const gwApi = (rules) => ({ listGatewayRules: async () => rules });
const tunApi = (tunnels) => ({ listTunnels: async () => tunnels });

describe('CF-GW-001 Gateway (AC-4)', () => {
  it('NA without an account id', async () => {
    assert.equal((await evaluateNetworkPolicy(check('CF-GW-001'), gwApi([]), null)).status, 'NA');
  });
  it('NA when no Gateway rules exist (not in use)', async () => {
    assert.equal((await evaluateNetworkPolicy(check('CF-GW-001'), gwApi([]), 'acc')).status, 'NA');
  });
  it('PASS when an enabled enforcing rule exists', async () => {
    const f = await evaluateNetworkPolicy(check('CF-GW-001'), gwApi([{ enabled: true, action: 'block', name: 'r1' }]), 'acc');
    assert.equal(f.status, 'PASS');
  });
  it('WARN when rules exist but none are enabled+enforcing', async () => {
    const f = await evaluateNetworkPolicy(check('CF-GW-001'), gwApi([
      { enabled: true, action: 'allow', name: 'permit' },
      { enabled: false, action: 'block', name: 'disabled' },
    ]), 'acc');
    assert.equal(f.status, 'WARNING');
  });
  it('surfaces an API error as ERROR', async () => {
    const boom = { listGatewayRules: async () => { throw new Error('boom'); } };
    assert.equal((await evaluateNetworkPolicy(check('CF-GW-001'), boom, 'acc')).status, 'ERROR');
  });
});

describe('CF-TUN-001 Tunnels (CA-9)', () => {
  it('NA when no tunnels exist', async () => {
    assert.equal((await evaluateNetworkPolicy(check('CF-TUN-001'), tunApi([]), 'acc')).status, 'NA');
  });
  it('ignores deleted tunnels', async () => {
    const f = await evaluateNetworkPolicy(check('CF-TUN-001'), tunApi([{ status: 'down', name: 'old', deleted_at: '2026-01-01T00:00:00Z' }]), 'acc');
    assert.equal(f.status, 'NA');
  });
  it('PASS when all tunnels are healthy/degraded', async () => {
    const f = await evaluateNetworkPolicy(check('CF-TUN-001'), tunApi([{ status: 'healthy', name: 'a' }, { status: 'degraded', name: 'b' }]), 'acc');
    assert.equal(f.status, 'PASS');
  });
  it('WARN and names inactive/down tunnels', async () => {
    const f = await evaluateNetworkPolicy(check('CF-TUN-001'), tunApi([{ status: 'healthy', name: 'a' }, { status: 'down', name: 'stale-b' }]), 'acc');
    assert.equal(f.status, 'WARNING');
    assert.match(f.message, /stale-b/);
  });
});
