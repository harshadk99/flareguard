/**
 * Every control ID referenced in baseline.yaml must resolve to a titled entry in
 * the mapping catalog, not just the bare-id fallback in resolveControls(). Guards
 * against adding a check that cites an unmapped NIST / CIS / AI-RMF / OWASP control
 * (which would render as a bare ID with no title, description, or URL).
 */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { NIST_800_53, CIS_V8, NIST_AI_RMF, OWASP_LLM } from '../src/utils/mappings.js';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const baseline = fs.readFileSync(join(root, 'baseline.yaml'), 'utf8');

function referenced(key) {
  const ids = new Set();
  const re = new RegExp(`${key}:\\s*\\[([^\\]]*)\\]`, 'g');
  let m;
  while ((m = re.exec(baseline))) {
    for (const raw of m[1].split(',')) {
      const v = raw.trim().replace(/^["']|["']$/g, '');
      if (v) ids.add(v);
    }
  }
  return [...ids];
}

const catalogs = {
  nist_controls: NIST_800_53,
  cis_controls: CIS_V8,
  nist_ai_rmf: NIST_AI_RMF,
  owasp_llm: OWASP_LLM,
};

describe('baseline framework mappings are complete', () => {
  for (const [key, catalog] of Object.entries(catalogs)) {
    it(`every ${key} id in baseline.yaml resolves to a catalog entry`, () => {
      const missing = referenced(key).filter((id) => !catalog[id]);
      assert.deepEqual(missing, [], `Unmapped ${key} ids: ${missing.join(', ')}`);
    });
  }
});
