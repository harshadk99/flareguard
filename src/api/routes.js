/**
 * API route handlers.
 *
 * Privacy contract (enforced here):
 *   - api_token is NEVER passed to any storage layer.
 *   - zone_id / account_id are hashed before any DB/R2/KV write.
 *   - All storage calls are guarded: if the binding is absent, the code path is skipped.
 *     The audit still runs and returns results — storage is purely opt-in.
 */
import { runZoneAudit, runAccountAudit } from '../audit/engine.js';
import { saveAudit, setReportKey, getAuditHistory, getFindings, getDrift, getAuditMeta, hasDB } from '../db/index.js';
import { ReportStorage } from '../storage/index.js';
import { Cache } from '../cache/index.js';
import { enqueueZoneScan } from '../queue/index.js';
import { hashId } from '../utils/privacy.js';
import { oauthEnabled } from '../auth/routes.js';

const JSON_HEADERS = { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' };
const MAX_BODY_BYTES = 4 * 1024; // 4 KB — credentials + IDs never need more
const json = (data, status = 200) => new Response(JSON.stringify(data), { status, headers: JSON_HEADERS });
const err  = (msg, status = 400) => json({ error: msg }, status);

// ── Input validation ───────────────────────────────────────────────────────────
const ZONE_ID_RE    = /^[a-f0-9]{32}$/i;
const ACCOUNT_ID_RE = /^[a-f0-9]{32}$/i;
// Accepts classic API tokens, OAuth access tokens, and JWT-style tokens.
// This is only an early UX guard — real validity is proven by the live API call.
const TOKEN_RE      = /^[a-zA-Z0-9._~:+/=\-]{20,8192}$/;
const AUDIT_ID_RE   = /^[a-zA-Z0-9_\-]{1,64}$/;   // D1 row IDs are short opaque strings

/**
 * Proof-of-access for the stored read-back endpoints.
 *
 * Stored audits are addressable only by a zone identifier, so a reader must
 * prove current access to that zone the same way a writer does: by presenting
 * a Cloudflare API token (Authorization: Bearer <token>) that the live
 * Cloudflare API accepts for the zone (getZone). Writes already gate on this
 * (runZoneAudit -> getZone); this makes reads symmetric. Without it, anyone
 * who knows a zone_id (not a secret) could read another party's stored posture.
 *
 * Returns null when the caller is authorized, or a Response to return otherwise.
 */
async function authorizeZoneRead(request, zoneId) {
  const auth = (request.headers.get('Authorization') || '').trim();
  const m = /^Bearer\s+(.+)$/i.exec(auth);
  const token = m ? m[1].trim() : '';
  if (!TOKEN_RE.test(token)) {
    return err('A Cloudflare API token with access to this zone is required. Send it as an "Authorization: Bearer <token>" header.', 401);
  }
  const { CloudflareAPI } = await import('../utils/cf-api.js');
  try {
    await new CloudflareAPI(token).getZone(zoneId);
    return null; // token is valid and currently has access to this zone
  } catch {
    return err('Not authorized for this zone, or the zone does not exist.', 403);
  }
}

async function parseBodyWithSizeGuard(request) {
  const ct = request.headers.get('content-length');
  if (ct && parseInt(ct, 10) > MAX_BODY_BYTES) return null;
  const text = await request.text();
  if (text.length > MAX_BODY_BYTES) return null;
  try { return JSON.parse(text); } catch { return null; }
}

function validateInputs(body) {
  // Normalize pasted credentials: strip surrounding whitespace/newlines that
  // commonly ride along on copy-paste, so a trailing space doesn't fail the
  // hex/token checks. Mutates body so downstream audit + hashing use the clean value.
  for (const k of ['zone_id', 'account_id', 'api_token']) {
    if (typeof body[k] === 'string') body[k] = body[k].trim();
  }
  const errors = [];
  if (body.zone_id    && !ZONE_ID_RE.test(body.zone_id))    errors.push('zone_id must be a 32-character hex string.');
  if (body.account_id && !ACCOUNT_ID_RE.test(body.account_id)) errors.push('account_id must be a 32-character hex string.');
  if (!TOKEN_RE.test(body.api_token ?? '')) errors.push('api_token is missing or has an invalid format.');
  return errors;
}

// ── Route handlers ─────────────────────────────────────────────────────────────

/**
 * POST /api/audit/zone
 * Body: { zone_id, api_token, account_id?, include_raw_ids? }
 * Plaintext zone_id / account_id are omitted from the report unless include_raw_ids is true.
 */
export async function handleZoneAudit(request, env) {
  const body = await parseBodyWithSizeGuard(request);
  if (!body) return err('Request body must be valid JSON and under 4 KB.');
  if (!body.zone_id) return err('zone_id is required.');

  const errors = validateInputs(body);
  if (errors.length) return err(errors.join(' '));

  const cache = new Cache(env.CACHE, Number(env.CACHE_TTL_SECONDS ?? 300));
  const includeRawIds = body.include_raw_ids === true;

  let report;
  try {
    report = await runZoneAudit(body.zone_id, body.api_token, body.account_id ?? null, env, cache, { includeRawIds });
  } catch (e) {
    return err(e.message, 400);
  }

  // ── Opt-in persistence (only when bindings are present) ───────────────────
  // Credentials are NOT passed to any storage function. Stored JSON never keeps plaintext IDs.
  let auditId = null;
  if (hasDB(env)) {
    try {
      const zoneHash    = report.zone_id_hash ?? await hashId(body.zone_id);
      const accountHash = report.account_id_hash ?? (body.account_id ? await hashId(body.account_id) : null);
      const { zone_id: _z, account_id: _a, ...privacySafe } = report;
      const storableReport = { ...privacySafe, zone_id_hash: zoneHash, account_id_hash: accountHash };

      auditId = await saveAudit(env, storableReport, 'zone');

      if (env.REPORTS) {
        const storage = new ReportStorage(env.REPORTS);
        const r2Key = await storage.saveReport(auditId, storableReport);
        if (r2Key) await setReportKey(env, auditId, r2Key);
      }
    } catch (e) {
      console.error('Persistence failed (non-fatal):', e.message);
    }
  }

  return json({ ...report, audit_id: auditId, storage_enabled: !!auditId });
}

/**
 * POST /api/audit/account
 * Body: { account_id, api_token, include_raw_ids? }
 */
export async function handleAccountAudit(request, env) {
  const body = await parseBodyWithSizeGuard(request);
  if (!body) return err('Request body must be valid JSON and under 4 KB.');
  if (!body.account_id) return err('account_id is required for account-level scans.');

  const errors = validateInputs(body);
  if (errors.length) return err(errors.join(' '));

  const includeRawIds = body.include_raw_ids === true;

  // Enqueue if Queue is bound
  if (env.SCAN_QUEUE) {
    try {
      const { CloudflareAPI } = await import('../utils/cf-api.js');
      const api = new CloudflareAPI(body.api_token);
      const zones = await api.listZones(body.account_id);
      // Token intentionally excluded from queue messages — queue consumer uses CF_API_TOKEN secret
      await Promise.all(zones.map(z =>
        enqueueZoneScan(env.SCAN_QUEUE, z.id, body.account_id)
      ));
      return json({ queued: true, zone_count: zones.length, message: `${zones.length} zone scan(s) enqueued.` });
    } catch (e) {
      return err(`Failed to enqueue scans: ${e.message}`, 500);
    }
  }

  // Synchronous fallback
  try {
    const result = await runAccountAudit(body.account_id, body.api_token, env, undefined, { includeRawIds });
    return json(result);
  } catch (e) {
    return err(e.message, 400);
  }
}

/**
 * POST /api/test-connection
 * Actually calls the Cloudflare API — does NOT store anything.
 */
export async function handleTestConnection(request, env) {
  const body = await parseBodyWithSizeGuard(request);
  if (!body) return err('Request body must be valid JSON and under 4 KB.');

  const errors = validateInputs(body);
  if (errors.length) return err(errors.join(' '));

  const { CloudflareAPI } = await import('../utils/cf-api.js');
  const api = new CloudflareAPI(body.api_token);

  try {
    if (body.zone_id) {
      const zone = await api.getZone(body.zone_id);
      return json({ success: true, message: `Connected. Zone: ${zone.name} (${zone.status})` });
    }
    if (body.account_id) {
      const zones = await api.listZones(body.account_id);
      return json({ success: true, message: `Connected. Found ${zones.length} zone(s) in account.` });
    }
    return err('Provide either zone_id or account_id.');
  } catch (e) {
    return json({ success: false, error: e.message }, 200);
  }
}

/**
 * GET /api/history/:zoneId   (Authorization: Bearer <cf_token> required)
 * Hashes the zone_id before querying — never looks up by raw ID. The caller
 * must prove access to the zone with a Cloudflare token before any stored
 * audit data is returned.
 */
export async function handleHistory(zoneId, request, env) {
  if (!ZONE_ID_RE.test(zoneId)) return err('Invalid zone_id.');
  if (!hasDB(env)) return json({ zone_id: '[hashed]', history: [], storage_enabled: false, message: 'Storage not enabled. Add D1 binding to activate audit history.' });

  const denied = await authorizeZoneRead(request, zoneId);
  if (denied) return denied;

  try {
    const hash = await hashId(zoneId);
    const history = await getAuditHistory(env, hash);
    return json({ storage_enabled: true, history });
  } catch (e) {
    return err(`DB error: ${e.message}`, 500);
  }
}

/**
 * GET /api/audit/:auditId/findings?zone_id=<zoneId>   (Authorization: Bearer required)
 * The caller proves access to zone_id, and the audit must belong to that zone.
 */
export async function handleAuditFindings(auditId, request, env) {
  if (!AUDIT_ID_RE.test(auditId)) return err('Invalid audit ID format.', 400);
  if (!hasDB(env)) return json({ findings: [], storage_enabled: false });

  const zoneId = (new URL(request.url).searchParams.get('zone_id') || '').trim();
  if (!ZONE_ID_RE.test(zoneId)) return err('A zone_id query parameter is required to read findings.', 400);

  const denied = await authorizeZoneRead(request, zoneId);
  if (denied) return denied;

  try {
    const meta = await getAuditMeta(env, auditId);
    const zoneHash = await hashId(zoneId);
    if (!meta || meta.zone_id_hash !== zoneHash) return err('Audit not found for this zone.', 404);
    const findings = await getFindings(env, auditId);
    return json({ audit_id: auditId, findings });
  } catch (e) {
    return err(`DB error: ${e.message}`, 500);
  }
}

/**
 * GET /api/drift/:zoneId   (Authorization: Bearer <cf_token> required)
 */
export async function handleDrift(zoneId, request, env) {
  if (!ZONE_ID_RE.test(zoneId)) return err('Invalid zone_id.');
  if (!hasDB(env)) return json({ storage_enabled: false, message: 'Drift detection requires D1 storage binding.' });

  const denied = await authorizeZoneRead(request, zoneId);
  if (denied) return denied;

  try {
    const hash = await hashId(zoneId);
    const drift = await getDrift(env, hash);
    if (!drift) return json({ message: 'Need at least 2 audits to detect drift.', changes: [] });
    return json(drift);
  } catch (e) {
    return err(`DB error: ${e.message}`, 500);
  }
}

/**
 * GET /api/report?zone_id=<zoneId>&audit_id=<auditId>   (Authorization: Bearer required)
 * The raw R2 key is never accepted from or returned to the client. The caller
 * proves access to zone_id; the audit must belong to that zone; and the key is
 * resolved server-side.
 */
export async function handleReportDownload(request, env) {
  if (!env.REPORTS || !hasDB(env)) return err('Report storage not enabled.', 404);

  const params = new URL(request.url).searchParams;
  const zoneId = (params.get('zone_id') || '').trim();
  const auditId = (params.get('audit_id') || '').trim();
  if (!ZONE_ID_RE.test(zoneId)) return err('A zone_id query parameter is required.', 400);
  if (!AUDIT_ID_RE.test(auditId)) return err('A valid audit_id query parameter is required.', 400);

  const denied = await authorizeZoneRead(request, zoneId);
  if (denied) return denied;

  try {
    const meta = await getAuditMeta(env, auditId);
    const zoneHash = await hashId(zoneId);
    if (!meta || meta.zone_id_hash !== zoneHash || !meta.report_r2_key) return err('Report not found for this zone.', 404);
    const storage = new ReportStorage(env.REPORTS);
    const report = await storage.getReport(meta.report_r2_key);
    if (!report) return err('Report not found.', 404);
    return json(report);
  } catch (e) {
    return err(`Report error: ${e.message}`, 500);
  }
}

/**
 * GET /api/status
 * Returns which optional features are active.
 */
export function handleStatus(env) {
  return json({
    mode: hasDB(env) ? 'storage' : 'stateless',
    oauth_enabled: oauthEnabled(env),
    features: {
      audit_history:    hasDB(env),
      drift_detection:  hasDB(env),
      report_storage:   !!env.REPORTS,
      api_cache:        !!env.CACHE,
      async_scanning:   !!env.SCAN_QUEUE,
      oauth_login:      oauthEnabled(env),
    },
    privacy: {
      credentials_stored: false,
      zone_ids_stored:    false,
      stored_identifiers: hasDB(env) ? 'hashed (SHA-256, non-reversible)' : 'none',
    },
  });
}
