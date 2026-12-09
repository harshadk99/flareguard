import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { analyzeTrail, extractSnapshot, parseDuration } from '../src/assurance/trail.js';
import { toOscal } from '../src/output/oscal.js';

const DAY = 86_400_000;

// Build a minimal zone report with the given {control: status} findings.
const report = (ts, findings) => ({
  timestamp: ts,
  zone_name: 'example.com',
  findings: findings.map(([id, nist, status]) => ({
    id, name: id, service: 'zone-setting', severity: 'MEDIUM', status,
    nist_controls: nist, cis_controls: [], nist_ai_rmf: [], owasp_llm: [],
    message: status, remediation: 'fix',
  })),
});

describe('parseDuration', () => {
  it('parses units and bare-number-as-hours', () => {
    assert.equal(parseDuration('24h'), 24 * 3.6e6);
    assert.equal(parseDuration('1d'), DAY);
    assert.equal(parseDuration('1w'), 7 * DAY);
    assert.equal(parseDuration('30m'), 30 * 6e4);
    assert.equal(parseDuration('2'), 2 * 3.6e6);
    assert.equal(parseDuration('nonsense'), null);
    assert.equal(parseDuration(null), null);
  });
});

describe('extractSnapshot (OSCAL round-trip)', () => {
  it('pulls timestamp + per-control satisfied/not from a real OSCAL SAR', () => {
    const ts = '2026-12-01T00:00:00.000Z';
    const doc = toOscal(report(ts, [['CF-A', ['AC-6'], 'PASS'], ['CF-B', ['IA-5'], 'FAIL']]), { timestamp: ts });
    const snap = extractSnapshot(doc);
    assert.equal(snap.timestamp, ts);
    assert.equal(snap.controls['ac-6'], true);
    assert.equal(snap.controls['ia-5'], false);
  });

  it('treats a control as satisfied only if every finding for it is', () => {
    const ts = '2026-12-01T00:00:00.000Z';
    // Two checks both map to AC-6; one fails -> control not satisfied.
    const doc = toOscal(report(ts, [['CF-A', ['AC-6'], 'PASS'], ['CF-B', ['AC-6'], 'FAIL']]), { timestamp: ts });
    assert.equal(extractSnapshot(doc).controls['ac-6'], false);
  });
});

describe('analyzeTrail — coverage', () => {
  const snap = (ts, controls) => ({ timestamp: ts, controls });

  it('flags a gap when scans are farther apart than the cadence', () => {
    const s = analyzeTrail([
      snap('2026-12-01T00:00:00Z', { 'ac-6': true }),
      snap('2026-12-02T00:00:00Z', { 'ac-6': true }),
      snap('2026-12-06T00:00:00Z', { 'ac-6': true }), // 4-day gap
    ], { expectEveryMs: DAY, now: Date.parse('2026-12-06T01:00:00Z') });
    assert.equal(s.gaps.length, 1);
    assert.equal(s.gaps[0].missed, 3);
    assert.equal(s.ok, false);
  });

  it('is continuous when every scan lands within tolerance', () => {
    const s = analyzeTrail([
      snap('2026-12-01T00:00:00Z', { 'ac-6': true }),
      snap('2026-12-02T00:00:00Z', { 'ac-6': true }),
      snap('2026-12-03T00:00:00Z', { 'ac-6': true }),
    ], { expectEveryMs: DAY, now: Date.parse('2026-12-03T06:00:00Z') });
    assert.equal(s.gaps.length, 0);
    assert.equal(s.stale, false);
    assert.equal(s.ok, true);
  });

  it('marks the trail stale when the latest snapshot is too old (a missed scan)', () => {
    const s = analyzeTrail([
      snap('2026-12-01T00:00:00Z', { 'ac-6': true }),
      snap('2026-12-02T00:00:00Z', { 'ac-6': true }),
    ], { expectEveryMs: DAY, now: Date.parse('2026-12-05T00:00:00Z') });
    assert.equal(s.stale, true);
    assert.equal(s.ok, false);
  });

  it('does not gate on cadence when --expect-every is absent', () => {
    const s = analyzeTrail([
      snap('2026-12-01T00:00:00Z', { 'ac-6': true }),
      snap('2026-12-30T00:00:00Z', { 'ac-6': true }),
    ], { now: Date.parse('2027-02-01T00:00:00Z') });
    assert.equal(s.gaps.length, 0);
    assert.equal(s.stale, false);
    assert.equal(s.ok, true);
  });

  it('is not ok with zero snapshots', () => {
    const s = analyzeTrail([], { expectEveryMs: DAY });
    assert.equal(s.ok, false);
    assert.equal(s.snapshots, 0);
  });
});

describe('analyzeTrail — per-control continuity', () => {
  const snap = (ts, controls) => ({ timestamp: ts, controls });

  it('detects a regression (satisfied earlier, not-satisfied later)', () => {
    const s = analyzeTrail([
      snap('2026-12-01T00:00:00Z', { 'ac-6': true, 'ia-5': true }),
      snap('2026-12-02T00:00:00Z', { 'ac-6': false, 'ia-5': true }),
    ], { expectEveryMs: DAY, now: Date.parse('2026-12-02T06:00:00Z') });
    assert.deepEqual(s.regressions, ['ac-6']);
    assert.equal(s.controls['ac-6'].latest, 'not-satisfied');
    assert.equal(s.controls['ia-5'].regressed, false);
    // A regression alone does not break continuity (that is audit-time's job).
    assert.equal(s.ok, true);
  });

  it('does not count a recovered control (not-satisfied then satisfied) as regressed', () => {
    const s = analyzeTrail([
      snap('2026-12-01T00:00:00Z', { 'ac-6': false }),
      snap('2026-12-02T00:00:00Z', { 'ac-6': true }),
    ], { expectEveryMs: DAY, now: Date.parse('2026-12-02T06:00:00Z') });
    assert.equal(s.controls['ac-6'].regressed, false);
    assert.equal(s.regressions.length, 0);
  });
});
