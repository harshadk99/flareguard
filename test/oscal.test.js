/**
 * OSCAL assessment-results exporter: control-id normalization, satisfied vs
 * not-satisfied, assessed-only scoping (NA/ERROR excluded), valid skeleton.
 */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { toOscal, toOscalControlId } from '../src/output/oscal.js';

describe('toOscalControlId', () => {
  it('lowercases and converts enhancements', () => {
    assert.equal(toOscalControlId('SC-8'), 'sc-8');
    assert.equal(toOscalControlId('SC-8(1)'), 'sc-8.1');
    assert.equal(toOscalControlId('AC-3'), 'ac-3');
  });
});

describe('toOscal', () => {
  const report = {
    zone_name: 'example.com',
    findings: [
      { id: 'CF-SSL-001', name: 'SSL strict', service: 'zone-setting', severity: 'HIGH', status: 'FAIL', message: 'not strict', remediation: 'set strict', nist_controls: ['SC-8', 'SC-13'], cis_controls: [], nist_ai_rmf: [], owasp_llm: [] },
      { id: 'CF-TLS-002', name: 'TLS 1.3', service: 'zone-setting', severity: 'MEDIUM', status: 'PASS', message: 'on', nist_controls: ['SC-8'], cis_controls: [], nist_ai_rmf: [], owasp_llm: [] },
      { id: 'ZT-001', name: 'MFA', service: 'access', severity: 'HIGH', status: 'NA', message: 'no account', nist_controls: ['IA-2'], cis_controls: [], nist_ai_rmf: [], owasp_llm: [] },
      { id: 'CF-LOG-001', name: 'Logpush', service: 'logpush', severity: 'HIGH', status: 'ERROR', message: 'no scope', nist_controls: ['AU-2'], cis_controls: [], nist_ai_rmf: [], owasp_llm: [] },
    ],
  };

  it('produces a valid assessment-results skeleton', () => {
    const doc = toOscal(report, { version: '2.2.0' });
    const ar = doc['assessment-results'];
    assert.ok(ar.uuid && ar.metadata && ar.results?.length === 1);
    assert.equal(ar.metadata['oscal-version'], '1.1.2');
    assert.equal(ar.metadata.version, '2.2.0');
    assert.ok(ar['import-ap']);
  });

  it('excludes NA and ERROR (not assessed)', () => {
    const res = toOscal(report)['assessment-results'].results[0];
    // Only CF-SSL-001 (FAIL) and CF-TLS-002 (PASS) are assessed.
    assert.equal(res.observations.length, 2);
    const ids = res.observations.flatMap(o => o.props.filter(p => p.name === 'check-id').map(p => p.value));
    assert.deepEqual(ids.sort(), ['CF-SSL-001', 'CF-TLS-002']);
    assert.ok(!JSON.stringify(res).includes('au-2'), 'errored control must not appear');
    assert.ok(!JSON.stringify(res).includes('ia-2'), 'NA control must not appear');
  });

  it('maps PASS->satisfied and FAIL->not-satisfied per control', () => {
    const res = toOscal(report)['assessment-results'].results[0];
    // CF-SSL-001 FAIL -> not-satisfied findings for sc-8 and sc-13 (with remediation).
    const notSat = res.findings.filter(f => f.target.status.state === 'not-satisfied');
    assert.deepEqual(notSat.map(f => f.target['target-id']).sort(), ['sc-13_smt', 'sc-8_smt']);
    assert.ok(notSat.every(f => f.target.props?.some(p => p.name === 'remediation')));
    // CF-TLS-002 PASS -> a satisfied sc-8 finding.
    const sat = res.findings.filter(f => f.target.status.state === 'satisfied');
    assert.deepEqual(sat.map(f => f.target['target-id']), ['sc-8_smt']);
  });

  it('lists reviewed controls as normalized ids', () => {
    const res = toOscal(report)['assessment-results'].results[0];
    const ids = res['reviewed-controls'][0]['control-selections'][0]['include-controls'].map(c => c['control-id']);
    assert.deepEqual(ids.sort(), ['sc-13', 'sc-8']);
  });
});
