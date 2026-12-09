/**
 * Continuous-assurance analysis over a trail of OSCAL assessment-results (SAR)
 * snapshots.
 *
 * The thesis (NIST OSCAL continuous controls monitoring): compliance evidence
 * must be kept *over time*, per control, timestamped. A *missed* scan leaves no
 * record of its own, so a coverage gap is itself a finding — not a silent
 * absence. This turns a pile of point-in-time SARs into a continuity signal:
 *   - are scans actually happening on the expected cadence? (gaps / staleness)
 *   - has any control regressed (satisfied earlier, not-satisfied later)?
 *
 * Pure functions: no filesystem and no implicit clock (inject `now`). The CLI
 * does the file I/O and feeds parsed OSCAL docs in here.
 */

const STATE_SATISFIED = 'satisfied';

/**
 * Extract a normalized snapshot from one OSCAL SAR document.
 * @param {object} oscalDoc  a doc produced by src/output/oscal.js toOscal()
 * @returns {{ timestamp: string|null, controls: Record<string, boolean> }}
 *   controls maps an OSCAL control id (e.g. "ac-6") to satisfied(true)/not(false).
 *   A control is satisfied for the snapshot only if *every* finding for it is.
 */
export function extractSnapshot(oscalDoc) {
  const ar = oscalDoc?.['assessment-results'];
  const result = ar?.results?.[0];
  const timestamp = result?.start || ar?.metadata?.['last-modified'] || null;
  const controls = {};
  for (const f of result?.findings ?? []) {
    const targetId = f?.target?.['target-id'];
    if (!targetId) continue;
    const controlId = String(targetId).replace(/_smt$/, '');
    const satisfied = f?.target?.status?.state === STATE_SATISFIED;
    controls[controlId] = (controlId in controls) ? (controls[controlId] && satisfied) : satisfied;
  }
  return { timestamp, controls };
}

/** Parse "24h" / "1d" / "30m" / "1w" / "90s" (bare number = hours) to milliseconds. */
export function parseDuration(s) {
  if (s == null) return null;
  const m = String(s).trim().match(/^(\d+(?:\.\d+)?)\s*([smhdw]?)$/i);
  if (!m) return null;
  const mult = { s: 1e3, m: 6e4, h: 3.6e6, d: 8.64e7, w: 6.048e8 }[(m[2] || 'h').toLowerCase()];
  return Number(m[1]) * mult;
}

/**
 * Analyze a trail of snapshots for coverage and per-control continuity.
 * @param {Array<{timestamp:string, controls:Record<string,boolean>}>} snapshots
 * @param {{ expectEveryMs?: number|null, now?: number }} [opts]
 * @returns {object} continuity summary; `ok` is false when a gap or staleness
 *   breaks the evidence trail (the gating signal).
 */
export function analyzeTrail(snapshots, { expectEveryMs = null, now = Date.now() } = {}) {
  const valid = (snapshots ?? [])
    .filter(s => s?.timestamp && !Number.isNaN(Date.parse(s.timestamp)))
    .map(s => ({ t: Date.parse(s.timestamp), timestamp: s.timestamp, controls: s.controls || {} }))
    .sort((a, b) => a.t - b.t);

  const summary = {
    snapshots: valid.length,
    first: valid[0]?.timestamp ?? null,
    last: valid.at(-1)?.timestamp ?? null,
    expected_cadence_ms: expectEveryMs ?? null,
    gaps: [],
    stale: false,
    stale_for_ms: null,
    controls: {},
    regressions: [],
    ok: valid.length > 0,
  };
  if (valid.length === 0) { summary.ok = false; return summary; }

  // Coverage gaps: a span between consecutive snapshots longer than 1.5x the
  // expected cadence means at least one scheduled scan never ran.
  if (expectEveryMs) {
    const tolerance = expectEveryMs * 1.5;
    for (let i = 1; i < valid.length; i++) {
      const gap = valid[i].t - valid[i - 1].t;
      if (gap > tolerance) {
        summary.gaps.push({
          from: valid[i - 1].timestamp,
          to: valid[i].timestamp,
          gap_ms: gap,
          missed: Math.max(1, Math.round(gap / expectEveryMs) - 1),
        });
      }
    }
    const sinceLast = now - valid.at(-1).t;
    if (sinceLast > tolerance) {
      summary.stale = true;
      summary.stale_for_ms = sinceLast;
    }
  }

  // Per-control continuity across the whole trail.
  const allControls = new Set();
  for (const s of valid) for (const c of Object.keys(s.controls)) allControls.add(c);
  for (const c of [...allControls].sort()) {
    const present = valid.filter(s => c in s.controls);
    let everSatisfied = false;
    let regressed = false;
    for (const s of present) {
      if (s.controls[c]) everSatisfied = true;
      else if (everSatisfied) regressed = true;
    }
    const latest = present.at(-1);
    summary.controls[c] = {
      latest: latest.controls[c] ? 'satisfied' : 'not-satisfied',
      regressed,
      coverage: present.length,
    };
    if (regressed) summary.regressions.push(c);
  }

  // The gate is about continuity of evidence, not current posture (that is what
  // audit-time --fail-on / --min-score are for): fail only on gaps or staleness.
  summary.ok = summary.gaps.length === 0 && !summary.stale;
  return summary;
}
