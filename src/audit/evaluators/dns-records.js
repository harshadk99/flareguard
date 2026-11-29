/**
 * DNS-record posture checks that read the zone's records directly:
 *   CF-DNS-002  CAA present     — restrict which CAs may issue certificates
 *   CF-DNS-003  SPF present     — anti-spoofing for the domain's mail
 *   CF-DNS-004  DMARC enforcing — anti-spoofing policy (p=quarantine/reject)
 *
 * Not every zone sends email, so a missing SPF/DMARC record is a WARNING
 * (half-credit), not a hard FAIL. A DMARC record set to monitor-only (p=none)
 * IS a FAIL — the owner published a policy but left it unenforced.
 */
import { pass, fail, warn, unevaluable } from '../finding.js';

const norm = s => String(s || '').toLowerCase().replace(/\.$/, '');
const unquote = s => String(s || '').trim().replace(/^"(.*)"$/s, '$1');

export async function evaluateDnsRecords(check, api, zoneId, zone) {
  let records;
  try {
    records = await api.listDNSRecords(zoneId);
  } catch (err) {
    return unevaluable(check, err);
  }
  records = Array.isArray(records) ? records : [];
  const apex = norm(zone?.name);

  if (check.id === 'CF-DNS-002') return checkCAA(check, records);
  if (check.id === 'CF-DNS-003') return checkSPF(check, records, apex);
  if (check.id === 'CF-DNS-004') return checkDMARC(check, records, apex);
  return warn(check, `DNS-record check ${check.id} not implemented.`);
}

function checkCAA(check, records) {
  const caa = records.filter(r => r.type === 'CAA');
  if (caa.length > 0) {
    return pass(check, `${caa.length} CAA record(s) present — certificate issuance is restricted to named CAs.`);
  }
  return warn(check, 'No CAA records found. Any certificate authority can issue certificates for this domain; publish CAA records to restrict issuance.');
}

function txtContents(records) {
  return records.filter(r => r.type === 'TXT').map(r => unquote(r.content));
}

function checkSPF(check, records, apex) {
  // SPF is a TXT record at the zone apex beginning with v=spf1.
  const apexTxt = records.filter(r => r.type === 'TXT' && norm(r.name) === apex).map(r => unquote(r.content));
  const spf = apexTxt.find(c => /^v=spf1\b/i.test(c));
  if (spf) return pass(check, 'An SPF record (v=spf1) is published at the zone apex.');
  return warn(check, 'No SPF record (v=spf1) at the zone apex. If this domain sends email, publish SPF to prevent sender spoofing.');
}

function checkDMARC(check, records, apex) {
  const name = `_dmarc.${apex}`;
  const dmarc = txtContents(records.filter(r => norm(r.name) === name && r.type === 'TXT'))
    .find(c => /v=dmarc1/i.test(c));
  if (!dmarc) {
    return warn(check, `No DMARC record at ${name}. If this domain sends email, publish a DMARC policy to prevent spoofing.`);
  }
  const policy = (dmarc.match(/\bp\s*=\s*(none|quarantine|reject)\b/i)?.[1] || '').toLowerCase();
  if (policy === 'quarantine' || policy === 'reject') {
    return pass(check, `DMARC published with an enforcing policy (p=${policy}).`);
  }
  if (policy === 'none') {
    return fail(check, 'DMARC is published but set to monitor-only (p=none). Move to p=quarantine or p=reject to actually block spoofed mail.');
  }
  return warn(check, 'DMARC record found but its policy (p=) could not be read. Confirm it is set to quarantine or reject.');
}
