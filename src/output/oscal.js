/**
 * OSCAL Assessment Results (SAR) exporter for FlareGuard reports.
 *
 * Turns an audit into NIST OSCAL 1.1.2 assessment-results so findings become
 * machine-readable compliance *evidence* keyed to SP 800-53 Rev 5 control IDs
 * and timestamped — ingestible by OSCAL-native continuous-controls-monitoring
 * tooling, not just a human-readable report.
 *
 * Scope: only ASSESSED controls appear. PASS -> satisfied, FAIL/WARNING ->
 * not-satisfied. NA and ERROR are *not assessed* and are intentionally excluded
 * (a control we could not evaluate must not read as either satisfied or failed).
 * Only NIST SP 800-53 controls map into the OSCAL catalog; CIS / AI RMF / OWASP
 * mappings ride along as props for traceability.
 *
 * Privacy: zone names come straight from the report (IDs are already hashed by
 * the engine); nothing new is persisted here.
 */
import { uuid } from '../utils/uuid.js';
import { FRAMEWORK_VERSIONS } from '../utils/mappings.js';

const NS = 'https://github.com/harshadk99/flareguard/ns';
const OSCAL_VERSION = '1.1.2';
const INFO_URI = 'https://github.com/harshadk99/flareguard';

/** Statuses that represent an assessed control (vs. NA / ERROR = not assessed). */
const ASSESSED = new Set(['PASS', 'FAIL', 'WARNING']);
const SATISFIED = new Set(['PASS']);

/** "SC-8(1)" -> "sc-8.1", "AC-3" -> "ac-3" (OSCAL catalog control-id form). */
export function toOscalControlId(id) {
  return String(id).toLowerCase().replace(/\((\d+)\)/g, '.$1').replace(/[()]/g, '');
}

/** Flatten a zone or account report into { finding, zoneLabel }[]. */
function collect(report) {
  const out = [];
  const zones = report.zones || [report];
  for (const z of zones) {
    if (z.error) continue;
    const label = z.zone_name || z.zone_id_hash || 'zone';
    for (const f of z.findings || []) {
      if (ASSESSED.has(f.status)) out.push({ finding: f, zoneLabel: label });
    }
  }
  return out;
}

/**
 * @param {object} report  zone report or account report ({ zones: [...] })
 * @param {object} [opts]  { version, timestamp }
 * @returns {object} OSCAL assessment-results document
 */
export function toOscal(report, opts = {}) {
  const now = opts.timestamp || new Date().toISOString();
  const version = opts.version || '0.0.0';
  const collected = collect(report);

  const observations = [];
  const findings = [];
  const controlsSeen = new Set();

  for (const { finding, zoneLabel } of collected) {
    const satisfied = SATISFIED.has(finding.status);
    const obsUuid = uuid();

    const props = [
      { name: 'check-id', ns: NS, value: finding.id },
      { name: 'status', ns: NS, value: finding.status },
      { name: 'severity', ns: NS, value: finding.severity || 'INFO' },
      { name: 'zone', ns: NS, value: zoneLabel },
    ];
    for (const c of finding.cis_controls || []) props.push({ name: 'cis-control', ns: NS, value: c });
    for (const c of finding.nist_ai_rmf || []) props.push({ name: 'nist-ai-rmf', ns: NS, value: c });
    for (const c of finding.owasp_llm || []) props.push({ name: 'owasp-llm', ns: NS, value: c });

    observations.push({
      uuid: obsUuid,
      title: `${finding.id} — ${finding.name}`,
      description: `${finding.name} on ${zoneLabel}: ${finding.message || finding.status}`,
      methods: ['TEST'],
      types: ['control-objective'],
      props,
      collected: now,
      'relevant-evidence': [{ href: INFO_URI, description: `FlareGuard check ${finding.id} (${finding.service || 'config'}).` }],
    });

    // One OSCAL finding per mapped 800-53 control (the same misconfig is
    // evidence against each control it maps to).
    const nist = finding.nist_controls || [];
    for (const raw of nist) {
      const controlId = toOscalControlId(raw);
      controlsSeen.add(controlId);
      findings.push({
        uuid: uuid(),
        title: `${raw}: ${finding.name}`,
        description: finding.message || finding.name,
        target: {
          type: 'statement-id',
          'target-id': `${controlId}_smt`,
          status: { state: satisfied ? 'satisfied' : 'not-satisfied' },
          ...(satisfied ? {} : { props: [{ name: 'remediation', ns: NS, value: finding.remediation || 'See FlareGuard remediation.' }] }),
        },
        'related-observations': [{ 'observation-uuid': obsUuid }],
      });
    }
  }

  const includeControls = [...controlsSeen].sort().map(id => ({ 'control-id': id }));

  return {
    'assessment-results': {
      uuid: uuid(),
      metadata: {
        title: `FlareGuard Cloudflare configuration assessment${report.zone_name ? ` — ${report.zone_name}` : ''}`,
        'last-modified': now,
        version,
        'oscal-version': OSCAL_VERSION,
        props: [
          { name: 'tool', ns: NS, value: 'FlareGuard' },
          { name: 'control-catalog', ns: NS, value: FRAMEWORK_VERSIONS.nist_800_53 },
        ],
      },
      'import-ap': { href: '' },
      results: [{
        uuid: uuid(),
        title: 'FlareGuard automated configuration audit',
        description: 'Point-in-time audit of Cloudflare control-plane configuration against the FlareGuard baseline.',
        start: now,
        end: now,
        'reviewed-controls': [{
          'control-selections': includeControls.length ? [{ 'include-controls': includeControls }] : [{ 'include-all': {} }],
        }],
        observations,
        findings,
      }],
    },
  };
}

export default toOscal;
