/**
 * AI Gateway evaluator: aggregate pass/fail across gateways, fail-safe NA on
 * missing account / no gateways / indeterminate config, and the governance
 * mappings (NIST AI RMF + OWASP LLM) flowing through resolveControls + SARIF.
 */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import { evaluateAIGateway } from '../src/audit/evaluators/ai-gateway.js';
import { resolveControls } from '../src/utils/mappings.js';
import { toSarif } from '../src/output/sarif.js';

const check = (id, over = {}) => ({ id, name: id, severity: 'HIGH', remediation: 'fix', ...over });
const api = (gateways) => ({ listAIGateways: async () => gateways });

describe('evaluateAIGateway', () => {
  it('requires an account id (NA otherwise)', async () => {
    const f = await evaluateAIGateway(check('AI-GW-001'), api([]), null);
    assert.equal(f.status, 'NA');
  });

  it('is NA when the account has no gateways', async () => {
    const f = await evaluateAIGateway(check('AI-GW-004'), api([]), 'acc');
    assert.equal(f.status, 'NA');
  });

  it('AI-GW-001 FAILs and names gateways missing Authenticated Gateway', async () => {
    const f = await evaluateAIGateway(check('AI-GW-001'),
      api([{ name: 'g1', authentication: true }, { name: 'g2', authentication: false }]), 'acc');
    assert.equal(f.status, 'FAIL');
    assert.match(f.message, /g2/);
    assert.doesNotMatch(f.message, /g1/);
  });

  it('AI-GW-001 PASSes when every gateway is authenticated', async () => {
    const f = await evaluateAIGateway(check('AI-GW-001'),
      api([{ name: 'g1', authentication: true }]), 'acc');
    assert.equal(f.status, 'PASS');
  });

  it('is NA (indeterminate) when the field is absent from every gateway', async () => {
    const f = await evaluateAIGateway(check('AI-GW-001'), api([{ name: 'g1' }]), 'acc');
    assert.equal(f.status, 'NA');
  });

  it('AI-GW-002 reads guardrails BLOCK/FLAG actions', async () => {
    const on = await evaluateAIGateway(check('AI-GW-002'),
      api([{ name: 'g1', guardrails: { prompt: { P1: 'BLOCK' } } }]), 'acc');
    assert.equal(on.status, 'PASS');
    const off = await evaluateAIGateway(check('AI-GW-002'),
      api([{ name: 'g1', guardrails: { prompt: { P1: 'IGNORE' } } }]), 'acc');
    assert.equal(off.status, 'FAIL');
  });

  it('AI-GW-002 FAILs when the guardrails field is absent (Cloudflare omits it when off)', async () => {
    // Real API shape: a gateway with no guardrails has no `guardrails` key at all.
    const f = await evaluateAIGateway(check('AI-GW-002'),
      api([{ name: 'g1', authentication: true, collect_logs: true, rate_limiting_limit: 0 }]), 'acc');
    assert.equal(f.status, 'FAIL');
  });

  it('matches a real default AI Gateway object (auth+logs PASS, guardrails+rate-limit FAIL)', async () => {
    // Captured verbatim from the Cloudflare API for a default gateway.
    const real = {
      id: 'flareguard-test', rate_limiting_interval: 0, rate_limiting_limit: 0,
      rate_limiting_technique: null, cache_ttl: 0, authentication: true,
      collect_logs: true, cache_invalidate_on_update: false, logpush: false, is_default: false,
    };
    const results = {};
    for (const id of ['AI-GW-001', 'AI-GW-002', 'AI-GW-003', 'AI-GW-004']) {
      results[id] = (await evaluateAIGateway(check(id), api([real]), 'acc')).status;
    }
    assert.deepEqual(results, { 'AI-GW-001': 'PASS', 'AI-GW-002': 'FAIL', 'AI-GW-003': 'FAIL', 'AI-GW-004': 'PASS' });
  });

  it('AI-GW-003 treats rate_limiting_limit 0 as unlimited (FAIL)', async () => {
    const f = await evaluateAIGateway(check('AI-GW-003'), api([{ name: 'g1', rate_limiting_limit: 0 }]), 'acc');
    assert.equal(f.status, 'FAIL');
    const ok = await evaluateAIGateway(check('AI-GW-003'), api([{ name: 'g1', rate_limiting_limit: 100 }]), 'acc');
    assert.equal(ok.status, 'PASS');
  });

  it('AI-GW-005 reads DLP enabled (absent or disabled FAIL, enabled PASS)', async () => {
    const off = await evaluateAIGateway(check('AI-GW-005'), api([{ name: 'g1' }]), 'acc');
    assert.equal(off.status, 'FAIL');
    const disabled = await evaluateAIGateway(check('AI-GW-005'), api([{ name: 'g1', dlp: { enabled: false } }]), 'acc');
    assert.equal(disabled.status, 'FAIL');
    const on = await evaluateAIGateway(check('AI-GW-005'), api([{ name: 'g1', dlp: { enabled: true } }]), 'acc');
    assert.equal(on.status, 'PASS');
  });

  it('AI-GW-006 requires spend_limits enabled with at least one active rule', async () => {
    const off = await evaluateAIGateway(check('AI-GW-006'), api([{ name: 'g1' }]), 'acc');
    assert.equal(off.status, 'FAIL');
    const enabledNoRules = await evaluateAIGateway(check('AI-GW-006'),
      api([{ name: 'g1', spend_limits: { enabled: true, rules: [] } }]), 'acc');
    assert.equal(enabledNoRules.status, 'FAIL');
    const ok = await evaluateAIGateway(check('AI-GW-006'),
      api([{ name: 'g1', spend_limits: { enabled: true, rules: [{ limitType: 'cost', limit: 50, window: 86400 }] } }]), 'acc');
    assert.equal(ok.status, 'PASS');
  });

  it('surfaces an API error as ERROR, not a false FAIL', async () => {
    const boom = { listAIGateways: async () => { throw new Error('boom'); } };
    const f = await evaluateAIGateway(check('AI-GW-001'), boom, 'acc');
    assert.equal(f.status, 'ERROR');
  });
});

describe('AI governance mappings', () => {
  it('resolveControls resolves NIST AI RMF and OWASP LLM ids', () => {
    const r = resolveControls([], [], ['MEASURE-2.7'], ['LLM01']);
    assert.equal(r.nist_ai_rmf[0].id, 'MEASURE-2.7');
    assert.match(r.nist_ai_rmf[0].title, /security and resilience/i);
    assert.equal(r.owasp_llm[0].id, 'LLM01');
    assert.match(r.owasp_llm[0].title, /Prompt Injection/i);
    assert.ok(r.framework_versions.nist_ai_rmf);
  });

  it('SARIF emits AI RMF + OWASP taxonomies and tags for AI findings', () => {
    const report = {
      zone_name: 'example.com',
      findings: [{
        id: 'AI-GW-001', name: 'Auth', category: 'AI Gateway', service: 'ai-gateway',
        severity: 'HIGH', status: 'FAIL', message: 'no auth', remediation: 'turn on',
        nist_controls: ['AC-3'], cis_controls: [], nist_ai_rmf: ['MANAGE-2.1'], owasp_llm: ['LLM10'],
      }],
    };
    const s = toSarif(report);
    const names = s.runs[0].taxonomies.map(t => t.name);
    assert.ok(names.some(n => /AI RMF/.test(n)));
    assert.ok(names.some(n => /OWASP/.test(n)));
    const rule = s.runs[0].tool.driver.rules[0];
    assert.ok(rule.properties.tags.includes('external/nist-ai-rmf/MANAGE-2.1'));
    assert.ok(rule.properties.tags.includes('external/owasp-llm/LLM10'));
    assert.ok(rule.relationships.some(r => r.target.id === 'LLM10'));
  });
});
