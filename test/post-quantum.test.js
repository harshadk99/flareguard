/**
 * CF-PQC-001 Origin Post-Quantum Encryption: supported/preferred PASS,
 * otherwise NA (informational — the legacy setting is a no-op).
 */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { evaluatePostQuantum } from '../src/audit/evaluators/post-quantum.js';

const check = { id: 'CF-PQC-001', name: 'Origin PQ', severity: 'LOW', remediation: 'enable it' };
const api = (value) => ({ getOriginPostQuantum: async () => ({ value }) });

describe('evaluatePostQuantum', () => {
  it('PASS when supported', async () => {
    assert.equal((await evaluatePostQuantum(check, api('supported'), 'z')).status, 'PASS');
  });
  it('PASS when preferred', async () => {
    assert.equal((await evaluatePostQuantum(check, api('preferred'), 'z')).status, 'PASS');
  });
  it('NA (informational) when off — legacy setting is a no-op, not a failure', async () => {
    const f = await evaluatePostQuantum(check, api('off'), 'z');
    assert.equal(f.status, 'NA');
    assert.match(f.message, /no-op|Automatic Key Exchange/i);
  });
  it('surfaces an API error as ERROR', async () => {
    const boom = { getOriginPostQuantum: async () => { throw new Error('boom'); } };
    assert.equal((await evaluatePostQuantum(check, boom, 'z')).status, 'ERROR');
  });
});
