// credentialRecovery.js -- the device's half of adapters/server/credentialRecovery.cjs.
//
// After a Didit verification (createEnrollmentCommitment -> session ->
// enrollDeviceSecret), the device attests a fresh key for the tenant's
// recovery scope and asks the consumer's server for a credential. On a new
// device the same steps return the same identity_hash, so the server revokes
// the old credential and offers a new one: recovery without a seed phrase.
//
// The result's invitationUrl is a DIDComm out-of-band offer for the holder's
// wallet (e.g. an Identus edge agent) to accept.

import { attestScope } from "./enrollment.js";

const encoder = new TextEncoder();
const toHex = (buf) => Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, "0")).join("");
const toBase64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));

export const recoveryScope = (tenant) => `${tenant}/recovery/holder`;
export const issueMessage = (scope, timestamp, nonce) => `credential-issue:${scope}:${timestamp}:${nonce}`;

/**
 * @param {object} o
 * @param {string} o.apiBase        consumer server, e.g. "https://quorum.bigglom.com"
 * @param {string} o.gateBase       the enclave
 * @param {string} o.ledger         the tenant's ledger name at the enclave (e.g. "community")
 * @param {string} o.tenant
 * @param {object} o.device         from enrollDeviceSecret
 * @param {CryptoKeyPair} o.keypair Ed25519 (createDeviceKey)
 * @param {string} o.devicePubHex
 * @param {string}[o.prefix]        default "/api/credentials"
 * @param {object}[o.headers]       e.g. the consumer's auth header
 * @returns {Promise<{recordId:string, invitationUrl:string|null, replaced:boolean}>}
 */
export async function requestCredential({ apiBase, gateBase, ledger, tenant, device, keypair, devicePubHex, prefix = "/api/credentials", headers = {}, fetchImpl = globalThis.fetch }) {
  const scope = recoveryScope(tenant);
  const { identity_hash, idv_attestation_sig } = await attestScope({ gateBase, device, devicePubHex, scope, ledger, fetchImpl });
  const timestamp = Date.now();
  const nonce = toHex(globalThis.crypto.getRandomValues(new Uint8Array(16)));
  const sig = await globalThis.crypto.subtle.sign({ name: "Ed25519" }, keypair.privateKey, encoder.encode(issueMessage(scope, timestamp, nonce)));
  const r = await fetchImpl(apiBase.replace(/\/$/, "") + prefix + "/issue", {
    method: "POST", headers: { "Content-Type": "application/json", ...headers },
    body: JSON.stringify({ device_pub_key: devicePubHex, identity_hash, idv_attestation_sig, timestamp, nonce, device_sig: toBase64(sig) }),
  });
  const body = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(body.error || `credential request failed (HTTP ${r.status})`);
  return body;
}
