/**
 * SARIF 2.1.0 formatter for FlareGuard audit reports.
 *
 * Converts a zone report (or an account report with many zones) into SARIF so
 * GitHub code scanning (Security tab) ingests findings as first-class alerts,
 * with severity, dedup across runs, and PR annotations.
 *
 * Governance mapping travels with the findings: each check's NIST SP 800-53 and
 * CIS Controls v8 references are emitted as SARIF `taxonomies` + per-rule
 * `relationships`, so the framework↔configuration mapping is machine-readable,
 * not a single static link.
 *
 * Privacy: no raw tokens or IDs. Zone names come straight from the report (the
 * engine already hashes raw IDs); nothing new is persisted here.
 */
import { NIST_800_53, CIS_V8, NIST_AI_RMF, OWASP_LLM, FRAMEWORK_VERSIONS } from '../utils/mappings.js';

const SARIF_SCHEMA = 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json';
const INFO_URI = 'https://github.com/harshadk99/flareguard';

/** FlareGuard severity → SARIF level + GitHub `security-severity` (0–10). */
const SEV = {
  CRITICAL: { level: 'error', score: '9.5' },
  HIGH: { level: 'error', score: '8.0' },
  MEDIUM: { level: 'warning', score: '5.0' },
  LOW: { level: 'note', score: '3.0' },
  INFO: { level: 'note', score: '0.0' },
};

/** Statuses that become SARIF results (alerts). PASS / NA are never surfaced. */
const SURFACED = new Set(['FAIL', 'WARNING', 'ERROR']);

function sevInfo(severity) {
  return SEV[severity] || { level: 'warning', score: '5.0' };
}

/** A stable SARIF rule id per check. */
function ruleIdFor(finding) {
  return finding.id;
}

/** One SARIF taxonomy component for a framework, with only its referenced taxa. */
function taxonomyComponent({ name, guid, informationUri, organization, shortDescription, dict, refs }) {
  return {
    name,
    guid,
    informationUri,
    organization,
    shortDescription: { text: shortDescription },
    isComprehensive: false,
    taxa: [...refs].sort().map(id => {
      const c = dict[id] || {};
      const props = {};
      if (c.family) props.family = c.family;
      if (c.function) props.function = c.function;
      if (c.group) { props.group = c.group; props.implementation_groups = c.implementation_groups || []; }
      return {
        id,
        name: c.title || id,
        shortDescription: { text: c.description || c.title || id },
        ...(c.url ? { helpUri: c.url } : {}),
        ...(Object.keys(props).length ? { properties: props } : {}),
      };
    }),
  };
}

/** Build framework taxonomy components (only taxa actually referenced). */
function buildTaxonomies(refs) {
  const taxonomies = [];
  if (refs.nist.size) taxonomies.push(taxonomyComponent({
    name: FRAMEWORK_VERSIONS.nist_800_53, guid: 'a1f3e9b0-1d2c-4a6e-9b7d-000000000053',
    informationUri: 'https://csrc.nist.gov/projects/risk-management/sp800-53-controls',
    organization: 'NIST', shortDescription: 'NIST SP 800-53 Rev 5 security and privacy controls.',
    dict: NIST_800_53, refs: refs.nist,
  }));
  if (refs.cis.size) taxonomies.push(taxonomyComponent({
    name: FRAMEWORK_VERSIONS.cis_controls, guid: 'b2e4f0c1-2e3d-4b7f-ac8e-000000000008',
    informationUri: 'https://www.cisecurity.org/controls/v8',
    organization: 'CIS', shortDescription: 'CIS Controls v8 safeguards.',
    dict: CIS_V8, refs: refs.cis,
  }));
  if (refs.aiRmf.size) taxonomies.push(taxonomyComponent({
    name: FRAMEWORK_VERSIONS.nist_ai_rmf, guid: 'c3f5a1d2-3f4e-4c8a-bd9f-000000000a1f',
    informationUri: 'https://www.nist.gov/itl/ai-risk-management-framework',
    organization: 'NIST', shortDescription: 'NIST AI Risk Management Framework 1.0 subcategories.',
    dict: NIST_AI_RMF, refs: refs.aiRmf,
  }));
  if (refs.owasp.size) taxonomies.push(taxonomyComponent({
    name: FRAMEWORK_VERSIONS.owasp_llm, guid: 'd4a6b2e3-4a5f-4d9b-ce0a-0000000010ff',
    informationUri: 'https://genai.owasp.org/llm-top-10/',
    organization: 'OWASP', shortDescription: 'OWASP Top 10 for LLM Applications 2025.',
    dict: OWASP_LLM, refs: refs.owasp,
  }));
  return taxonomies;
}

/** Relationships linking a rule to its taxa in the taxonomy components. */
function relationshipsFor(finding) {
  const rels = [];
  const link = (ids, frameworkName) => {
    for (const id of ids || []) {
      rels.push({ target: { id, toolComponent: { name: frameworkName } }, kinds: ['relevant'] });
    }
  };
  link(finding.nist_controls, FRAMEWORK_VERSIONS.nist_800_53);
  link(finding.cis_controls, FRAMEWORK_VERSIONS.cis_controls);
  link(finding.nist_ai_rmf, FRAMEWORK_VERSIONS.nist_ai_rmf);
  link(finding.owasp_llm, FRAMEWORK_VERSIONS.owasp_llm);
  return rels;
}

/** First known control URL for a check, for the rule's helpUri. */
function helpUriFor(finding) {
  for (const id of finding.nist_controls || []) {
    if (NIST_800_53[id]?.url) return NIST_800_53[id].url;
  }
  for (const id of finding.cis_controls || []) {
    if (CIS_V8[id]?.url) return CIS_V8[id].url;
  }
  return INFO_URI;
}

function tagsFor(finding) {
  const tags = ['security', 'cloudflare'];
  if (finding.service) tags.push(`service/${finding.service}`);
  if (finding.category) tags.push(`category/${finding.category}`);
  for (const id of finding.nist_controls || []) tags.push(`external/nist-800-53/${id}`);
  for (const id of finding.cis_controls || []) tags.push(`external/cis-v8/${id}`);
  for (const id of finding.nist_ai_rmf || []) tags.push(`external/nist-ai-rmf/${id}`);
  for (const id of finding.owasp_llm || []) tags.push(`external/owasp-llm/${id}`);
  return tags;
}

/** Build a SARIF rule object from a representative finding for that check. */
function ruleFor(finding) {
  const { level } = sevInfo(finding.severity);
  const full = finding.category
    ? `${finding.name} (${finding.category}). Part of FlareGuard's Cloudflare control-plane baseline.`
    : finding.name;
  return {
    id: ruleIdFor(finding),
    name: finding.id.replace(/[^A-Za-z0-9]+/g, ''),
    shortDescription: { text: finding.name },
    fullDescription: { text: full },
    helpUri: helpUriFor(finding),
    help: {
      text: finding.remediation
        ? `${finding.name}\n\nRemediation: ${finding.remediation}`
        : finding.name,
    },
    defaultConfiguration: { level },
    relationships: relationshipsFor(finding),
    properties: {
      tags: tagsFor(finding),
      'security-severity': sevInfo(finding.severity).score,
      'flareguard-severity': finding.severity,
      ...(finding.category ? { category: finding.category } : {}),
      ...(finding.service ? { service: finding.service } : {}),
    },
  };
}

/** A synthetic physical location so GitHub anchors the alert somewhere stable. */
function locationFor(finding, zoneLabel) {
  const uri = `cloudflare/${zoneLabel}/${finding.service || 'config'}`;
  return [{
    physicalLocation: {
      artifactLocation: { uri, uriBaseId: 'SRCROOT' },
      region: { startLine: 1 },
    },
    logicalLocations: [{
      name: zoneLabel,
      fullyQualifiedName: `cloudflare/zone/${zoneLabel}/${finding.id}`,
      kind: 'resource',
    }],
  }];
}

function resultFor(finding, zoneLabel) {
  const { level } = sevInfo(finding.severity);
  const parts = [`${finding.name}: ${finding.message || finding.status}`];
  if (finding.remediation) parts.push(`Remediation: ${finding.remediation}`);
  return {
    ruleId: ruleIdFor(finding),
    level,
    message: { text: parts.join(' ') },
    locations: locationFor(finding, zoneLabel),
    partialFingerprints: {
      flareguardFinding: `${zoneLabel}/${finding.id}`,
    },
    properties: {
      status: finding.status,
      severity: finding.severity,
      zone: zoneLabel,
    },
  };
}

/** Normalize a report (zone or account) into a flat list of { finding, zoneLabel }. */
function collectFindings(report) {
  const out = [];
  const zones = report.zones || [report];
  for (const z of zones) {
    if (z.error) continue;
    const label = z.zone_name || z.zone_id_hash || 'zone';
    for (const f of z.findings || []) {
      if (SURFACED.has(f.status)) out.push({ finding: f, zoneLabel: label });
    }
  }
  return out;
}

/**
 * Convert a FlareGuard report to a SARIF 2.1.0 log.
 * @param {object} report  zone report or account report ({ zones: [...] })
 * @param {object} [opts]
 * @param {string} [opts.version]  tool version string
 * @returns {object} SARIF log
 */
export function toSarif(report, opts = {}) {
  const version = opts.version || '0.0.0';
  const collected = collectFindings(report);

  // Dedup rules by check id; collect referenced taxa across all surfaced findings.
  const rules = new Map();
  const refs = { nist: new Set(), cis: new Set(), aiRmf: new Set(), owasp: new Set() };

  for (const { finding } of collected) {
    if (!rules.has(finding.id)) rules.set(finding.id, ruleFor(finding));
    for (const id of finding.nist_controls || []) refs.nist.add(id);
    for (const id of finding.cis_controls || []) refs.cis.add(id);
    for (const id of finding.nist_ai_rmf || []) refs.aiRmf.add(id);
    for (const id of finding.owasp_llm || []) refs.owasp.add(id);
  }

  const results = collected.map(({ finding, zoneLabel }) => resultFor(finding, zoneLabel));
  const taxonomies = buildTaxonomies(refs);

  return {
    $schema: SARIF_SCHEMA,
    version: '2.1.0',
    runs: [{
      tool: {
        driver: {
          name: 'FlareGuard',
          informationUri: INFO_URI,
          version,
          rules: [...rules.values()],
        },
      },
      ...(taxonomies.length ? { taxonomies } : {}),
      results,
      columnKind: 'utf16CodeUnits',
      originalUriBaseIds: { SRCROOT: { uri: 'file:///' } },
      properties: {
        flareguard: {
          scoring: 'severity_weighted',
          surfaced_statuses: [...SURFACED],
        },
      },
    }],
  };
}

export default toSarif;
