#!/usr/bin/env node
/**
 * FlareGuard CLI — run the Cloudflare control-plane security audit from your
 * terminal or CI, using the same baseline + engine as the Worker.
 *
 *   CLOUDFLARE_API_TOKEN=<token> npx @harshad99/flareguard audit --zone <zone-id>
 *   CLOUDFLARE_API_TOKEN=<token> npx @harshad99/flareguard audit --account <account-id>   # all zones
 *
 * Privacy: the token and IDs live only in memory for the duration of the run.
 * Nothing is stored or transmitted anywhere except Cloudflare's own API, and the
 * report prints to your terminal (IDs are shown only as one-way hashes).
 */
import { parseArgs } from 'node:util';
import { readFileSync, writeFileSync, mkdirSync, readdirSync, realpathSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { runZoneAudit, runAccountAudit } from '../src/audit/engine.js';
import { toSarif } from '../src/output/sarif.js';
import { toOscal } from '../src/output/oscal.js';
import { analyzeTrail, extractSnapshot, parseDuration } from '../src/assurance/trail.js';

const HERE = dirname(fileURLToPath(import.meta.url));
const SEV_RANK = { INFO: 0, LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };
const FAIL_ON_SEV = { low: 'LOW', medium: 'MEDIUM', high: 'HIGH', critical: 'CRITICAL' };

function version() {
  try { return JSON.parse(readFileSync(join(HERE, '..', 'package.json'), 'utf8')).version; }
  catch { return '0.0.0'; }
}

const HELP = () => `flareguard ${version()} — Cloudflare control-plane security audit

USAGE
  flareguard audit --zone <zone-id> [--account <account-id>] [options]
  flareguard audit --account <account-id> [options]      # every zone in the account
  flareguard assurance --evidence-dir <dir> [--expect-every <dur>] [--json]

AUTH
  CLOUDFLARE_API_TOKEN   API token with read access (required; or --token)
  CLOUDFLARE_ACCOUNT_ID  default account (optional; or --account)

AUDIT OPTIONS
  --zone <id>        Zone to audit
  --account <id>     Account id. With --zone it also runs Zero Trust + Worker checks.
                     Without --zone it audits every zone in the account.
  --token <token>    API token (prefer the CLOUDFLARE_API_TOKEN env var)
  --json             Print the raw JSON report instead of the summary
  --sarif <file>     Also write a SARIF 2.1.0 report to <file> (for GitHub code scanning)
  --oscal <file>     Also write an OSCAL 1.1.2 assessment-results (SAR) to <file>
  --evidence-dir <dir>  Append this run's OSCAL SAR to <dir> as a timestamped
                     snapshot, building an evidence trail for the assurance command
  --fail-on <sev>    Exit 1 if any open finding is >= sev: low|medium|high|critical
  --min-score <n>    Exit 1 if the score is below n (0-100)

ASSURANCE OPTIONS (continuous OSCAL evidence over time)
  --evidence-dir <dir>  Directory of OSCAL snapshots written by --evidence-dir
  --expect-every <dur>  Expected scan cadence (e.g. 24h, 1d, 1w); enables
                     missed-scan / staleness detection. A missed scan is a gap
                     in the trail — evidence of its own absence.
  --json             Print the raw continuity summary as JSON

  -h, --help         Show this help
  -v, --version      Show version

EXIT CODES
  0  ok (and any gate passed)   1  gate failed / trail broken   2  usage / auth / runtime error`;

// ── pure helpers (exported for tests) ────────────────────────────────────────
export function openAtOrAbove(findings, minSev) {
  const floor = SEV_RANK[minSev] ?? 0;
  return (findings || []).filter(f =>
    (f.status === 'FAIL' || f.status === 'WARNING') && (SEV_RANK[f.severity] ?? 0) >= floor);
}

export function decideExit(report, { failOn, minScore } = {}) {
  const zones = report.zones || [report];
  let code = 0;
  for (const z of zones) {
    if (z.error) return 2;
    if (failOn && openAtOrAbove(z.findings, FAIL_ON_SEV[failOn]).length > 0) code = 1;
    if (minScore != null && (z.summary?.score ?? 100) < minScore) code = 1;
  }
  return code;
}

// ── formatting ───────────────────────────────────────────────────────────────
const COLOR = process.stdout.isTTY && !process.env.NO_COLOR;
const paint = (c, s) => (COLOR ? `\x1b[${c}m${s}\x1b[0m` : String(s));
const bold = s => paint('1', s), dim = s => paint('2', s);
const red = s => paint('31', s), grn = s => paint('32', s), yel = s => paint('33', s);
const gray = s => paint('90', s), mag = s => paint('35', s);

const SYMBOL = { PASS: grn('✓'), FAIL: red('✗'), WARNING: yel('!'), NA: gray('–'), ERROR: gray('?') };
const SEV_PAINT = { CRITICAL: mag, HIGH: red, MEDIUM: yel, LOW: dim, INFO: dim };
const scoreColor = n => (n >= 80 ? grn(n) : n >= 50 ? yel(n) : red(n));

function formatZone(report) {
  if (report.error) return `${red('✗')} ${bold(report.zone_name || 'zone')} — ${red('error:')} ${report.error}`;
  const s = report.summary;
  const out = [''];
  out.push(`${bold('FlareGuard')} ${dim('·')} ${bold(report.zone_name)}`);
  out.push(`Score ${bold(scoreColor(s.score) + '/100')}   ${s.open_critical} open critical, ${s.open_high} open high`);
  out.push(dim(`${s.total_checks} checks · ${s.passed} pass · ${s.failed} fail · ${s.warnings} warn · ${s.na} n/a · ${s.errors} error`));

  const order = { FAIL: 0, WARNING: 1, ERROR: 2 };
  const actionable = report.findings
    .filter(f => f.status in order)
    .sort((a, b) => (order[a.status] - order[b.status]) || ((SEV_RANK[b.severity] || 0) - (SEV_RANK[a.severity] || 0)));

  if (actionable.length) {
    out.push('', bold('Findings'));
    for (const f of actionable) {
      const sev = (SEV_PAINT[f.severity] || dim)(String(f.severity).padEnd(8));
      out.push(`  ${SYMBOL[f.status]} ${sev} ${f.id}  ${f.name}`);
      if (f.message) out.push(`      ${dim(f.message)}`);
      if (f.remediation) out.push(`      ${dim('→ ' + f.remediation)}`);
    }
  } else {
    out.push('', grn('  ✓ no open findings'));
  }

  const na = report.findings.filter(f => f.status === 'NA');
  if (na.length) {
    out.push('', gray(`n/a (${na.length}, excluded from scoring — plan-gated or not applicable):`));
    out.push(gray('  ' + na.map(f => f.id).join(', ')));
  }
  return out.join('\n');
}

function formatAccount(report) {
  const zones = report.zones || [];
  const out = zones.map(formatZone);
  const ok = zones.filter(z => !z.error);
  if (ok.length) {
    const avg = Math.round(ok.reduce((a, z) => a + (z.summary?.score ?? 0), 0) / ok.length);
    out.push('', bold(`${zones.length} zones scanned · average score ${scoreColor(avg)}/100`));
  }
  return out.join('\n');
}

// ── assurance (continuous OSCAL evidence over time) ──────────────────────────
function humanDuration(ms) {
  if (ms == null) return 'n/a';
  const d = ms / 8.64e7;
  if (d >= 1) return `${d.toFixed(d >= 10 ? 0 : 1)}d`;
  const h = ms / 3.6e6;
  if (h >= 1) return `${h.toFixed(h >= 10 ? 0 : 1)}h`;
  return `${Math.round(ms / 6e4)}m`;
}

/** Read every OSCAL SAR snapshot in a directory into normalized snapshots. */
export function readTrail(dir) {
  const files = readdirSync(dir).filter(f => f.endsWith('.json')).sort();
  const snapshots = [];
  for (const f of files) {
    let doc;
    try { doc = JSON.parse(readFileSync(join(dir, f), 'utf8')); }
    catch { continue; } // skip unreadable / non-JSON files
    if (doc?.['assessment-results']) snapshots.push(extractSnapshot(doc));
  }
  return snapshots;
}

function formatAssurance(s) {
  const out = ['', `${bold('FlareGuard')} ${dim('·')} ${bold('continuous assurance')}`];
  out.push(dim(`${s.snapshots} snapshot(s)` + (s.first ? ` · ${s.first.slice(0, 10)} → ${s.last.slice(0, 10)}` : '')));
  if (s.expected_cadence_ms) {
    if (s.gaps.length === 0 && !s.stale) out.push(grn(`  ✓ no coverage gaps (expected every ${humanDuration(s.expected_cadence_ms)})`));
    for (const g of s.gaps) {
      out.push(red(`  ✗ gap: no evidence for ${humanDuration(g.gap_ms)} (${g.missed} missed) `) + dim(`${g.from.slice(0, 19)} → ${g.to.slice(0, 19)}`));
    }
    if (s.stale) out.push(red(`  ✗ stale: latest evidence is ${humanDuration(s.stale_for_ms)} old`));
  } else {
    out.push(dim('  (pass --expect-every <dur> to detect missed scans)'));
  }
  const controls = Object.entries(s.controls);
  const notSat = controls.filter(([, c]) => c.latest === 'not-satisfied');
  out.push('', dim(`${controls.length} control(s) with evidence · ${controls.length - notSat.length} satisfied · ${notSat.length} not-satisfied`));
  if (s.regressions.length) {
    out.push(yel(`  ! ${s.regressions.length} regressed (satisfied earlier, not-satisfied later): ${s.regressions.join(', ')}`));
  }
  out.push('', s.ok ? grn('  ✓ evidence trail is continuous') : red('  ✗ evidence trail is broken (gap or stale)'));
  return out.join('\n');
}

function runAssurance(v) {
  const dir = v['evidence-dir'];
  if (!dir) { process.stderr.write(red('error: assurance requires --evidence-dir <dir>') + '\n'); return 2; }

  let snapshots;
  try { snapshots = readTrail(dir); }
  catch (err) { process.stderr.write(red(`error: could not read evidence dir ${dir}: ${err.message}`) + '\n'); return 2; }
  if (snapshots.length === 0) { process.stderr.write(red(`error: no OSCAL snapshots found in ${dir}`) + '\n'); return 2; }

  let expectEveryMs = null;
  if (v['expect-every'] != null) {
    expectEveryMs = parseDuration(v['expect-every']);
    if (expectEveryMs == null) { process.stderr.write(red('error: --expect-every must look like 24h, 1d, 1w, or 30m') + '\n'); return 2; }
  }

  const summary = analyzeTrail(snapshots, { expectEveryMs });
  process.stdout.write((v.json ? JSON.stringify(summary, null, 2) : formatAssurance(summary)) + '\n');
  return summary.ok ? 0 : 1;
}

// ── main ──────────────────────────────────────────────────────────────────────
export async function main(argv) {
  let parsed;
  try {
    parsed = parseArgs({
      args: argv,
      allowPositionals: true,
      options: {
        zone: { type: 'string' },
        account: { type: 'string' },
        token: { type: 'string' },
        json: { type: 'boolean', default: false },
        sarif: { type: 'string' },
        oscal: { type: 'string' },
        'evidence-dir': { type: 'string' },
        'expect-every': { type: 'string' },
        'fail-on': { type: 'string' },
        'min-score': { type: 'string' },
        help: { type: 'boolean', short: 'h', default: false },
        version: { type: 'boolean', short: 'v', default: false },
      },
    });
  } catch (err) {
    process.stderr.write(red(`error: ${err.message}`) + '\n\n' + HELP() + '\n');
    return 2;
  }

  const { values: v, positionals } = parsed;
  if (v.version) { process.stdout.write(version() + '\n'); return 0; }
  const cmd = positionals[0] || 'audit';
  if (v.help || cmd === 'help') { process.stdout.write(HELP() + '\n'); return 0; }
  if (cmd === 'assurance') return runAssurance(v);
  if (cmd !== 'audit') { process.stderr.write(red(`unknown command: ${cmd}`) + '\n\n' + HELP() + '\n'); return 2; }

  const token = v.token || process.env.CLOUDFLARE_API_TOKEN;
  const account = v.account || process.env.CLOUDFLARE_ACCOUNT_ID || null;
  const zone = v.zone || null;

  if (!token) { process.stderr.write(red('error: no API token. Set CLOUDFLARE_API_TOKEN or pass --token.') + '\n'); return 2; }
  if (!zone && !account) { process.stderr.write(red('error: specify --zone <id> (or --account <id> to scan every zone).') + '\n'); return 2; }

  const failOn = v['fail-on']?.toLowerCase();
  if (failOn && !FAIL_ON_SEV[failOn]) { process.stderr.write(red('error: --fail-on must be one of low|medium|high|critical') + '\n'); return 2; }
  const minScore = v['min-score'] != null ? Number(v['min-score']) : null;
  if (minScore != null && Number.isNaN(minScore)) { process.stderr.write(red('error: --min-score must be a number') + '\n'); return 2; }

  let report;
  try {
    report = zone
      ? await runZoneAudit(zone, token, account, undefined, undefined, {})
      : await runAccountAudit(account, token, undefined, undefined, {});
  } catch (err) {
    process.stderr.write(red(`audit failed: ${err.message}`) + '\n');
    return 2;
  }

  if (v.sarif) {
    try {
      writeFileSync(v.sarif, JSON.stringify(toSarif(report, { version: version() }), null, 2));
      if (!v.json) process.stderr.write(dim(`SARIF written to ${v.sarif}`) + '\n');
    } catch (err) {
      process.stderr.write(red(`error: could not write SARIF to ${v.sarif}: ${err.message}`) + '\n');
      return 2;
    }
  }

  if (v.oscal) {
    try {
      writeFileSync(v.oscal, JSON.stringify(toOscal(report, { version: version() }), null, 2));
      if (!v.json) process.stderr.write(dim(`OSCAL assessment-results written to ${v.oscal}`) + '\n');
    } catch (err) {
      process.stderr.write(red(`error: could not write OSCAL to ${v.oscal}: ${err.message}`) + '\n');
      return 2;
    }
  }

  if (v['evidence-dir']) {
    try {
      const ts = report.timestamp || new Date().toISOString();
      const file = join(v['evidence-dir'], `flareguard-oscal-${ts.replace(/[:.]/g, '-')}.json`);
      mkdirSync(v['evidence-dir'], { recursive: true });
      // Pin the SAR's internal timestamp to the audit time (not export time) so
      // the assurance analyzer, which reads results[0].start, sees true cadence.
      writeFileSync(file, JSON.stringify(toOscal(report, { version: version(), timestamp: ts }), null, 2));
      if (!v.json) process.stderr.write(dim(`OSCAL evidence snapshot appended to ${file}`) + '\n');
    } catch (err) {
      process.stderr.write(red(`error: could not write evidence snapshot to ${v['evidence-dir']}: ${err.message}`) + '\n');
      return 2;
    }
  }

  process.stdout.write((v.json
    ? JSON.stringify(report, null, 2)
    : (report.zones ? formatAccount(report) : formatZone(report))) + '\n');

  return decideExit(report, { failOn, minScore });
}

// Run only when invoked directly — including via an npm `.bin` symlink (npx /
// global install), where process.argv[1] is a symlink to this file. Resolving
// both sides with realpath makes the comparison robust; importing in tests
// (argv[1] is the test runner) still skips execution.
function invokedDirectly() {
  const argv1 = process.argv[1];
  if (!argv1) return false;
  try {
    return realpathSync(argv1) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (invokedDirectly()) {
  main(process.argv.slice(2))
    .then(code => process.exit(code))
    .catch(err => { process.stderr.write(`fatal: ${err?.stack || err}\n`); process.exit(2); });
}
