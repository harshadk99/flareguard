import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  handleHistory,
  handleDrift,
  handleAuditFindings,
  handleReportDownload,
} from '../src/api/routes.js';

// Storage bound (truthy) so the handlers reach the authorization gate rather
// than short-circuiting on "storage not enabled". No real DB/R2 call is made:
// authorization is checked before any lookup.
const ENV = { DB: {}, REPORTS: {} };
const ZONE = 'a'.repeat(32);
const AUDIT = 'audit-123';

const req = (url, headers = {}) => new Request(url, { headers });

test('read-back endpoints reject a caller with no Authorization header', async () => {
  const history = await handleHistory(ZONE, req(`https://fg/api/history/${ZONE}`), ENV);
  assert.equal(history.status, 401, 'history must require auth');

  const drift = await handleDrift(ZONE, req(`https://fg/api/drift/${ZONE}`), ENV);
  assert.equal(drift.status, 401, 'drift must require auth');

  const findings = await handleAuditFindings(AUDIT, req(`https://fg/api/audit/${AUDIT}/findings?zone_id=${ZONE}`), ENV);
  assert.equal(findings.status, 401, 'findings must require auth');

  const report = await handleReportDownload(req(`https://fg/api/report?zone_id=${ZONE}&audit_id=${AUDIT}`), ENV);
  assert.equal(report.status, 401, 'report must require auth');
});

test('read-back endpoints reject a malformed bearer token (before any lookup)', async () => {
  const bad = { Authorization: 'Bearer short' }; // fails TOKEN_RE, no network call
  const history = await handleHistory(ZONE, req(`https://fg/api/history/${ZONE}`, bad), ENV);
  assert.equal(history.status, 401);
  const body = await history.json();
  assert.match(body.error, /Cloudflare API token/i);
});

test('findings still require a zone_id to scope the audit to a zone', async () => {
  const res = await handleAuditFindings(
    AUDIT,
    req(`https://fg/api/audit/${AUDIT}/findings`, { Authorization: 'Bearer ' + 'x'.repeat(40) }),
    ENV,
  );
  assert.equal(res.status, 400, 'missing zone_id must be a 400 before any zone lookup');
});

test('report endpoint rejects a request missing zone_id / audit_id', async () => {
  const res = await handleReportDownload(
    req('https://fg/api/report', { Authorization: 'Bearer ' + 'x'.repeat(40) }),
    ENV,
  );
  assert.equal(res.status, 400);
});
