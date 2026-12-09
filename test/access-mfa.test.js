/**
 * ZT-001 Access MFA enforcement.
 *
 * Regression coverage for the detection fix:
 *  - IdP-based MFA uses AMR auth_method values (e.g. "swk" security key), not
 *    just the literal "mfa".
 *  - Independent MFA (Access-native) is enforced via the app's mfa_config,
 *    not a policy Require rule.
 */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { evaluateAccess } from '../src/audit/evaluators/access.js';

const check = (id) => ({ id, name: id, severity: 'HIGH', remediation: 'add mfa' });

// apps: [{ id, name, mfa_config? }]; policies: { appId: [{ require: [...] }] }
function api(apps, policies = {}) {
  return {
    listAccessApps: async () => apps,
    getAccessAppPolicy: async (_acc, appId) => policies[appId] ?? [],
  };
}

describe('ZT-001 Access MFA', () => {
  it('NA without an account id', async () => {
    assert.equal((await evaluateAccess(check('ZT-001'), api([]), 'z', null)).status, 'NA');
  });

  it('NA when no Access apps exist', async () => {
    assert.equal((await evaluateAccess(check('ZT-001'), api([]), 'z', 'acc')).status, 'NA');
  });

  it('PASS when a policy requires a security key (swk), not only literal "mfa"', async () => {
    const f = await evaluateAccess(
      check('ZT-001'),
      api([{ id: 'a1', name: 'app1' }], { a1: [{ require: [{ auth_method: { auth_method: 'swk' } }] }] }),
      'z', 'acc'
    );
    assert.equal(f.status, 'PASS');
  });

  it('PASS when a policy requires auth_method mfa', async () => {
    const f = await evaluateAccess(
      check('ZT-001'),
      api([{ id: 'a1', name: 'app1' }], { a1: [{ require: [{ auth_method: { auth_method: 'mfa' } }] }] }),
      'z', 'acc'
    );
    assert.equal(f.status, 'PASS');
  });

  it('PASS when the app enforces Independent MFA via mfa_config, with no policy rule', async () => {
    const f = await evaluateAccess(
      check('ZT-001'),
      api(
        [{ id: 'a1', name: 'app1', mfa_config: { mfa_disabled: false } }],
        { a1: [{ require: [{ email: { email: 'x@y.z' } }] }] }
      ),
      'z', 'acc'
    );
    assert.equal(f.status, 'PASS');
  });

  it('FAIL when an app requires only a password (pwd) and has no independent MFA', async () => {
    const f = await evaluateAccess(
      check('ZT-001'),
      api(
        [{ id: 'a1', name: 'app1' }, { id: 'a2', name: 'nomfa' }],
        {
          a1: [{ require: [{ auth_method: { auth_method: 'hwk' } }] }],
          a2: [{ require: [{ auth_method: { auth_method: 'pwd' } }] }],
        }
      ),
      'z', 'acc'
    );
    assert.equal(f.status, 'FAIL');
    assert.match(f.message, /nomfa/);
  });

  it('surfaces an API error as ERROR', async () => {
    const boom = { listAccessApps: async () => { throw new Error('boom'); } };
    assert.equal((await evaluateAccess(check('ZT-001'), boom, 'z', 'acc')).status, 'ERROR');
  });
});
