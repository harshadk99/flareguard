import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { evaluateAccountSecurity } from '../src/audit/evaluators/account-security.js';
import { CloudflareAPIError } from '../src/utils/cf-api.js';

const check = (id, over = {}) => ({ id, name: id, category: 'Account Security', severity: 'HIGH', remediation: 'fix', ...over });
const api = ({ members, tokens } = {}) => ({
  listAccountMembers: async () => members,
  listAccountTokens: async () => tokens,
});
const daysAgo = (n) => new Date(Date.now() - n * 86_400_000).toISOString();
const daysAhead = (n) => new Date(Date.now() + n * 86_400_000).toISOString();

describe('Account security — member 2FA (ACC-001)', () => {
  it('PASSes when all accepted members have 2FA enabled', async () => {
    const f = await evaluateAccountSecurity(check('ACC-001'), api({ members: [
      { email: 'a@x.com', status: 'accepted', user: { two_factor_authentication_enabled: true } },
      { email: 'b@x.com', status: 'accepted', user: { two_factor_authentication_enabled: true } },
    ] }), 'acc');
    assert.equal(f.status, 'PASS');
  });

  it('FAILs when an accepted member has 2FA off', async () => {
    const f = await evaluateAccountSecurity(check('ACC-001'), api({ members: [
      { email: 'a@x.com', status: 'accepted', user: { two_factor_authentication_enabled: true } },
      { email: 'b@x.com', status: 'accepted', user: { two_factor_authentication_enabled: false } },
    ] }), 'acc');
    assert.equal(f.status, 'FAIL');
    assert.match(f.message, /b@x\.com/);
  });

  it('ignores pending invitees (no account yet)', async () => {
    const f = await evaluateAccountSecurity(check('ACC-001'), api({ members: [
      { email: 'a@x.com', status: 'accepted', user: { two_factor_authentication_enabled: true } },
      { email: 'p@x.com', status: 'pending', user: { two_factor_authentication_enabled: false } },
    ] }), 'acc');
    assert.equal(f.status, 'PASS');
  });

  it('is NA when there are no accepted members', async () => {
    const f = await evaluateAccountSecurity(check('ACC-001'), api({ members: [] }), 'acc');
    assert.equal(f.status, 'NA');
  });
});

describe('Account security — API token hygiene (ACC-002)', () => {
  it('PASSes when active tokens have an expiry and recent use', async () => {
    const f = await evaluateAccountSecurity(check('ACC-002', { severity: 'MEDIUM' }), api({ tokens: [
      { name: 'ci', status: 'active', expires_on: daysAhead(30), last_used_on: daysAgo(2), issued_on: daysAgo(10) },
    ] }), 'acc');
    assert.equal(f.status, 'PASS');
  });

  it('FAILs a non-expiring active token', async () => {
    const f = await evaluateAccountSecurity(check('ACC-002', { severity: 'MEDIUM' }), api({ tokens: [
      { name: 'forever', status: 'active', expires_on: null, last_used_on: daysAgo(1), issued_on: daysAgo(1) },
    ] }), 'acc');
    assert.equal(f.status, 'FAIL');
    assert.match(f.message, /never expires/);
  });

  it('FAILs a stale (unused 90+d) active token', async () => {
    const f = await evaluateAccountSecurity(check('ACC-002', { severity: 'MEDIUM' }), api({ tokens: [
      { name: 'old', status: 'active', expires_on: daysAhead(30), last_used_on: daysAgo(200), issued_on: daysAgo(400) },
    ] }), 'acc');
    assert.equal(f.status, 'FAIL');
    assert.match(f.message, /unused for \d+d/);
  });

  it('ignores disabled/expired tokens', async () => {
    const f = await evaluateAccountSecurity(check('ACC-002', { severity: 'MEDIUM' }), api({ tokens: [
      { name: 'dead', status: 'expired', expires_on: null },
      { name: 'off', status: 'disabled', expires_on: null },
    ] }), 'acc');
    assert.equal(f.status, 'NA');
  });

  it('does not flag a freshly created, never-used token', async () => {
    const f = await evaluateAccountSecurity(check('ACC-002', { severity: 'MEDIUM' }), api({ tokens: [
      { name: 'new', status: 'active', expires_on: daysAhead(30), last_used_on: null, issued_on: daysAgo(1) },
    ] }), 'acc');
    assert.equal(f.status, 'PASS');
  });
});

describe('Account security — token scope / least privilege (ACC-003)', () => {
  const scoped = { name: 'scoped', status: 'active', policies: [
    { effect: 'allow', resources: { 'com.cloudflare.api.account.zone.22b1de5f1c0e4b3ea97bb1e963b06a43': '*' },
      permission_groups: [{ name: 'DNS Read' }] },
  ] };

  it('PASSes when every active token is scoped to specific resources', async () => {
    const f = await evaluateAccountSecurity(check('ACC-003', { severity: 'MEDIUM' }), api({ tokens: [scoped] }), 'acc');
    assert.equal(f.status, 'PASS');
  });

  it('FAILs a token scoped to all zones (wildcard)', async () => {
    const f = await evaluateAccountSecurity(check('ACC-003', { severity: 'MEDIUM' }), api({ tokens: [
      { name: 'allzones', status: 'active', policies: [
        { effect: 'allow', resources: { 'com.cloudflare.api.account.zone.*': '*' }, permission_groups: [{ name: 'Zone Read' }] },
      ] },
    ] }), 'acc');
    assert.equal(f.status, 'FAIL');
    assert.match(f.message, /all zones/);
  });

  it('FAILs a whole-account token and flags write access', async () => {
    const f = await evaluateAccountSecurity(check('ACC-003', { severity: 'MEDIUM' }), api({ tokens: [
      { name: 'superuser', status: 'active', policies: [
        { effect: 'allow', resources: { 'com.cloudflare.api.account.9a7b1c2d3e4f5061728394a5b6c7d8e9': '*' },
          permission_groups: [{ name: 'Account Settings Write' }] },
      ] },
    ] }), 'acc');
    assert.equal(f.status, 'FAIL');
    assert.match(f.message, /entire account/);
    assert.match(f.message, /write access/);
  });

  it('ignores broad resources granted only by a deny policy', async () => {
    const f = await evaluateAccountSecurity(check('ACC-003', { severity: 'MEDIUM' }), api({ tokens: [
      { name: 'denybroad', status: 'active', policies: [
        { effect: 'allow', resources: { 'com.cloudflare.api.account.zone.22b1de5f1c0e4b3ea97bb1e963b06a43': '*' }, permission_groups: [{ name: 'DNS Read' }] },
        { effect: 'deny', resources: { 'com.cloudflare.api.account.zone.*': '*' }, permission_groups: [{ name: 'Zone Write' }] },
      ] },
    ] }), 'acc');
    assert.equal(f.status, 'PASS');
  });

  it('is NA when there are no active tokens', async () => {
    const f = await evaluateAccountSecurity(check('ACC-003', { severity: 'MEDIUM' }), api({ tokens: [
      { name: 'dead', status: 'expired', policies: [] },
    ] }), 'acc');
    assert.equal(f.status, 'NA');
  });
});

describe('Account security — robustness', () => {
  it('is NA without an account ID', async () => {
    const f = await evaluateAccountSecurity(check('ACC-001'), api({ members: [] }), null);
    assert.equal(f.status, 'NA');
  });

  it('maps a permission error to ERROR with the required-permission hint', async () => {
    const boom = {
      listAccountMembers: async () => {
        throw new CloudflareAPIError({ path: '/accounts/acc/members', status: 403, code: 9109, apiMessage: 'Unauthorized to access requested resource' });
      },
    };
    const f = await evaluateAccountSecurity(check('ACC-001'), boom, 'acc');
    assert.equal(f.status, 'ERROR');
    assert.match(f.message, /Account Settings Read/);
  });
});
