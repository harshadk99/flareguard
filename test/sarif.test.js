/**
 * SARIF 2.1.0 formatter: structure, severity→level mapping, status filtering,
 * rule dedup, and governance-taxonomy emission. No network.
 */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import { toSarif } from '../src/output/sarif.js';

const finding = (over = {}) => ({
  id: 'CF-TLS-001',
  name: 'Minimum TLS version',
  category: 'Transport Security',
  service: 'zone-setting',
  severity: 'HIGH',
  nist_controls: ['SC-8'],
  cis_controls: ['3.10'],
  status: 'FAIL',
  message: 'TLS 1.0 is allowed',
  remediation: 'Set minimum TLS to 1.2',
  ...over,
});

const zoneReport = (findings) => ({
  zone_name: 'example.com',
  summary: { score: 70 },
  findings,
});

describe('toSarif', () => {
  it('produces a valid SARIF 2.1.0 skeleton', () => {
    const s = toSarif(zoneReport([finding()]), { version: '2.0.1' });
    assert.equal(s.version, '2.1.0');
    assert.ok(s.$schema.includes('sarif'));
    assert.equal(s.runs.length, 1);
    assert.equal(s.runs[0].tool.driver.name, 'FlareGuard');
    assert.equal(s.runs[0].tool.driver.version, '2.0.1');
  });

  it('surfaces FAIL/WARNING/ERROR but never PASS or NA', () => {
    const report = zoneReport([
      finding({ id: 'A', status: 'FAIL' }),
      finding({ id: 'B', status: 'WARNING' }),
      finding({ id: 'C', status: 'ERROR' }),
      finding({ id: 'D', status: 'PASS' }),
      finding({ id: 'E', status: 'NA' }),
    ]);
    const ids = toSarif(report).runs[0].results.map(r => r.ruleId).sort();
    assert.deepEqual(ids, ['A', 'B', 'C']);
  });

  it('maps severity to SARIF level and GitHub security-severity', () => {
    const s = toSarif(zoneReport([
      finding({ id: 'crit', severity: 'CRITICAL' }),
      finding({ id: 'med', severity: 'MEDIUM' }),
      finding({ id: 'low', severity: 'LOW' }),
    ]));
    const byId = Object.fromEntries(s.runs[0].results.map(r => [r.ruleId, r.level]));
    assert.equal(byId.crit, 'error');
    assert.equal(byId.med, 'warning');
    assert.equal(byId.low, 'note');
    const rule = s.runs[0].tool.driver.rules.find(r => r.id === 'crit');
    assert.equal(rule.properties['security-severity'], '9.5');
  });

  it('dedups rules across repeated check ids and multiple zones', () => {
    const account = {
      zones: [
        zoneReport([finding({ id: 'CF-X' }), finding({ id: 'CF-X' })]),
        zoneReport([finding({ id: 'CF-X' })]),
      ],
    };
    const s = toSarif(account);
    const rules = s.runs[0].tool.driver.rules.filter(r => r.id === 'CF-X');
    assert.equal(rules.length, 1);
    assert.equal(s.runs[0].results.length, 3); // one result per surfaced finding
  });

  it('emits NIST and CIS taxonomies with only referenced taxa, and rule relationships', () => {
    const s = toSarif(zoneReport([finding()]));
    const tax = s.runs[0].taxonomies;
    assert.equal(tax.length, 2);
    const nist = tax.find(t => t.name.includes('NIST'));
    assert.deepEqual(nist.taxa.map(t => t.id), ['SC-8']);
    const rule = s.runs[0].tool.driver.rules[0];
    assert.ok(rule.relationships.some(r => r.target.id === 'SC-8'));
    assert.ok(rule.relationships.some(r => r.target.id === '3.10'));
    assert.ok(rule.properties.tags.includes('external/nist-800-53/SC-8'));
  });

  it('skips errored zones and still returns a well-formed log', () => {
    const account = { zones: [{ zone_name: 'bad', error: 'boom' }, zoneReport([finding()])] };
    const s = toSarif(account);
    assert.equal(s.runs[0].results.length, 1);
  });

  it('every result ruleId resolves to a declared rule', () => {
    const s = toSarif(zoneReport([finding({ id: 'A' }), finding({ id: 'B', severity: 'LOW' })]));
    const declared = new Set(s.runs[0].tool.driver.rules.map(r => r.id));
    for (const r of s.runs[0].results) assert.ok(declared.has(r.ruleId));
  });
});
