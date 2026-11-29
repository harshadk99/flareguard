/**
 * Post-Quantum posture: Origin Post-Quantum Encryption.
 *
 * Cloudflare already negotiates hybrid post-quantum key agreement
 * (X25519MLKEM768) automatically on the client -> edge leg, so there is nothing
 * to configure there. This check covers the leg that IS configurable: whether
 * Cloudflare uses PQ key agreement on the edge -> origin connection.
 *
 *   value "preferred" | "supported" -> PASS (PQ advertised to the origin)
 *   value "off"                     -> FAIL (vulnerable to harvest-now-decrypt-later)
 */
import { pass, fail, unevaluable } from '../finding.js';

export async function evaluatePostQuantum(check, api, zoneId) {
  let value;
  try {
    value = (await api.getOriginPostQuantum(zoneId)).value;
  } catch (err) {
    return unevaluable(check, err);
  }

  const v = String(value).toLowerCase();
  if (v === 'preferred' || v === 'supported') {
    return pass(check, `Origin Post-Quantum Encryption is "${v}" — PQ key agreement is used with the origin.`);
  }
  return fail(check, `Origin Post-Quantum Encryption is "${value}". Set it to "preferred" or "supported" so Cloudflare uses post-quantum key agreement to the origin.`);
}
