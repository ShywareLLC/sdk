// identusPresentation.js -- a device enrolls a key on a tenant whose on-chain
// identity provider is "identus": Didit plus the organization's credential.
//
// Both are required. The device must be Didit-enrolled for this tenant (the
// same device credential as attestScope; new devices are approved by Didit),
// and the person presents the tenant's membership credential, which must
// have been issued to them (its holder_ref is their recovery-scope
// identity_hash; clients/credentialRecovery). The enclave asks the tenant's
// Identus Cloud Agent for a connectionless proof request whose challenge
// binds the tenant, the scope and this device's key; the holder's wallet
// answers it; the enclave checks the presentation (issuer on the tenant's
// manifest, holder binding, revocation) and signs the same statement as for
// Didit:
//   idv_attestation_sig = ML-DSA-65_enclave( sha256(device_pub || signed_scope || identity_hash) )
// identity_hash is the person's Didit one for the full scope, so it is the
// same on every device.
//
// Scopes: "tenant/voting/<poll_id>" or "tenant/store/<id>"; signed_scope is
// the full scope for both. On a tenant whose manifest names
// governance.authority_keys, a poll also needs a grant from that authority
// (tenantBallot.js fetchGrant); on a weighted poll the enrollment binds the
// grant's weight: sha256(device_pub || scope || identity_hash || ":weight:" || w).

import { deviceProof, enclavePost, hexToBase64 } from "./enrollment.js";

const KEY_HEX = /^[0-9a-f]{3904}$/; // ML-DSA-65 public key

/**
 * Asks the enclave for a proof request for one scope.
 * @returns {Promise<{presentationId:string, invitationUrl:string}>} invitationUrl: the
 *   DIDComm out-of-band request for the holder's wallet (link or QR code).
 */
export async function requestPresentation({ gateBase, ledger, scope, devicePubHex, fetchImpl }) {
  if (!KEY_HEX.test(devicePubHex || "")) throw new Error("devicePubHex must be a 1952-byte ML-DSA-65 key in hex");
  const r = await enclavePost(gateBase, "/identus/presentation-request", { ledger, scope, voter_pub_key: devicePubHex }, fetchImpl);
  return { presentationId: r.presentation_id, invitationUrl: r.invitation_url };
}

/**
 * Checks once whether the wallet's presentation was verified.
 * @returns {Promise<null | {identity_hash:string, idv_attestation_sig:string, idvAttestationSigHex:string, signed_scope:string}>}
 *   null while the wallet hasn't answered; throws (error.code) when refused:
 *   device_not_enrolled, credential_not_yours, not_verified, challenge_mismatch,
 *   holder_mismatch, no_credential, revoked, expired.
 * @param {object} o.device  the Didit device credential (enrollDeviceSecret), enrolled for this tenant
 */
export async function checkPresentation({ gateBase, ledger, scope, device, devicePubHex, presentationId, grant, fetchImpl = globalThis.fetch }) {
  if (!gateBase) throw new Error("the enrollment authority's URL is not configured");
  const proof = await deviceProof({ device, devicePubHex, scope });
  const res = await fetchImpl(`${gateBase.replace(/\/$/, "")}/identus/attest`, {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ledger, scope, voter_pub_key: devicePubHex, presentation_id: presentationId, ...proof, ...(grant ? { grant } : {}) }),
  });
  const body = await res.json().catch(() => ({}));
  if (res.status === 202) return null;
  if (!res.ok) {
    const error = new Error(body.error ?? `Enclave HTTP ${res.status}`);
    error.status = res.status;
    error.code = body.code;
    throw error;
  }
  return {
    identity_hash: body.identity_hash,
    idv_attestation_sig: hexToBase64(body.idv_attestation_sig),
    idvAttestationSigHex: body.idv_attestation_sig,
    signed_scope: body.signed_scope,
    ...(Number.isSafeInteger(body.weight) ? { weight: body.weight } : {}),
  };
}

/**
 * Polls checkPresentation until the wallet answers.
 * @param {object} o  as checkPresentation, plus
 * @param {number}[o.intervalMs] default 2000
 * @param {number}[o.timeoutMs]  default 300000 (5 minutes)
 * @param {AbortSignal}[o.signal]
 */
export async function awaitPresentation({ intervalMs = 2000, timeoutMs = 300000, signal, ...o }) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    if (signal?.aborted) throw new Error("cancelled");
    const out = await checkPresentation(o);
    if (out) return out;
    if (Date.now() + intervalMs > deadline) {
      const error = new Error("The wallet didn't answer in time. Try again.");
      error.code = "timeout";
      throw error;
    }
    await new Promise((resolve) => setTimeout(resolve, intervalMs));
  }
}
