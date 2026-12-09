/**
 * Post-Quantum posture: Origin Post-Quantum Encryption.
 *
 * Cloudflare already negotiates hybrid post-quantum key agreement
 * (X25519MLKEM768) automatically on the client -> edge leg, so there is nothing
 * to configure there.
 *
 * PQ to the ORIGIN is now governed by Automatic Key Exchange (SSL/TLS >
 * Overview), which is on by default for all zones and prefers PQ when the
 * origin supports it. The legacy `origin_post_quantum_encryption` setting this
 * evaluator reads is now a no-op (Cloudflare: "requests to this API are no-ops
 * and do not change a zone's post-quantum key agreement behavior"). So a value
 * other than preferred/supported is NOT evidence PQ is off — it would produce a
 * false FAIL for the default-on case. This check is therefore informational:
 *
 *   value "preferred" | "supported" -> PASS (legacy setting still advertises PQ)
 *   anything else                   -> NA   (informational; excluded from scoring)
 */
import { pass, na, unevaluable } from '../finding.js';

export async function evaluatePostQuantum(check, api, zoneId) {
  let value;
  try {
    value = (await api.getOriginPostQuantum(zoneId)).value;
  } catch (err) {
    return unevaluable(check, err);
  }

  const v = String(value).toLowerCase();
  if (v === 'preferred' || v === 'supported') {
    return pass(check, `Origin Post-Quantum Encryption is "${v}" — PQ key agreement is advertised to the origin.`);
  }
  return na(check, `Origin Post-Quantum Encryption setting is "${value}". This legacy setting is a no-op; PQ key agreement to the origin is now governed by Automatic Key Exchange (SSL/TLS > Overview), which is on by default. Informational only, not a failure.`);
}
