/**
 * DNS-record checks: CAA, SPF, DMARC. Missing email records WARN (not every zone
 * sends mail); monitor-only DMARC (p=none) FAILs.
 */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { evaluateDnsRecords } from '../src/audit/evaluators/dns-records.js';

const check = (id) => ({ id, name: id, severity: 'MEDIUM', remediation: 'fix' });
const api = (records) => ({ listDNSRecords: async () => records });
const zone = { name: 'example.com' };
const run = (id, records) => evaluateDnsRecords(check(id), api(records), 'z', zone);

describe('CF-DNS-002 CAA', () => {
  it('PASS when a CAA record exists', async () => {
    assert.equal((await run('CF-DNS-002', [{ type: 'CAA', name: 'example.com', content: '0 issue "letsencrypt.org"' }])).status, 'PASS');
  });
  it('WARN when no CAA record', async () => {
    assert.equal((await run('CF-DNS-002', [{ type: 'A', name: 'example.com', content: '1.2.3.4' }])).status, 'WARNING');
  });
});

describe('CF-DNS-003 SPF', () => {
  it('PASS on an apex v=spf1 TXT', async () => {
    assert.equal((await run('CF-DNS-003', [{ type: 'TXT', name: 'example.com', content: '"v=spf1 include:_spf.google.com ~all"' }])).status, 'PASS');
  });
  it('WARN when SPF is absent', async () => {
    assert.equal((await run('CF-DNS-003', [{ type: 'TXT', name: 'example.com', content: '"google-site-verification=abc"' }])).status, 'WARNING');
  });
  it('ignores a v=spf1 TXT that is not at the apex', async () => {
    assert.equal((await run('CF-DNS-003', [{ type: 'TXT', name: 'sub.example.com', content: 'v=spf1 ~all' }])).status, 'WARNING');
  });
});

describe('CF-DNS-004 DMARC', () => {
  it('PASS on an enforcing policy (p=reject)', async () => {
    assert.equal((await run('CF-DNS-004', [{ type: 'TXT', name: '_dmarc.example.com', content: '"v=DMARC1; p=reject; rua=mailto:x@example.com"' }])).status, 'PASS');
  });
  it('FAIL on monitor-only (p=none)', async () => {
    assert.equal((await run('CF-DNS-004', [{ type: 'TXT', name: '_dmarc.example.com', content: 'v=DMARC1; p=none' }])).status, 'FAIL');
  });
  it('WARN when DMARC is absent', async () => {
    assert.equal((await run('CF-DNS-004', [{ type: 'TXT', name: 'example.com', content: 'v=spf1 ~all' }])).status, 'WARNING');
  });
});

it('surfaces an API error as ERROR', async () => {
  const boom = { listDNSRecords: async () => { throw new Error('boom'); } };
  assert.equal((await evaluateDnsRecords(check('CF-DNS-002'), boom, 'z', zone)).status, 'ERROR');
});
