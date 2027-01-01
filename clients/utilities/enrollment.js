// enrollment.js -- how a device becomes a participant, for every core.
//
// One enrollment authority (the IDV enclave); identity providers are modules
// of it. Whatever the provider, the result is the same statement:
//   idv_attestation_sig = ML-DSA-65_enclave( sha256(device_pub || scope || identity_hash) )
// where scope is a voting poll id or "tenant/core/scoping_id" on a shyware
// ledger, and identity_hash is the enclave's, never chosen by the device.
//
// Providers:
//   didit  -- Thumbprint's flow. Before the Didit scan the device commits to a
//             secret (createEnrollmentCommitment); the consumer's server puts
//             the commitment in the session's vendor_data. After approval
//             the device trades the session once for a device credential
//             (enrollDeviceSecret), then attests a key per scope
//             (attestScope) with an HMAC proving it holds the credential. No
//             session id ever travels with a submission.
//   wallet -- the wallet signs an EIP-191 enrollment message (enrollWithWallet).
//
// Every function takes the enclave's base URL; a voting manifest's
// identity.attestation_service_base_url is one source of it.

import { enclaveFetch } from "./enclaveTransport.js";
import { toHex, fromHex } from "./encoding.js";
const encoder = new TextEncoder();

function webCrypto() {
  if (!globalThis.crypto?.subtle) throw new Error("WebCrypto is required");
  return globalThis.crypto;
}
const HEX32 = /^[0-9a-f]{64}$/;
// A device or per-scope key: ML-DSA-65, 1952 bytes (clients/utilities/mldsa.js).
const KEY_HEX = /^[0-9a-f]{3904}$/;

export function hexToBase64(hex) {
  let s = "";
  for (const b of fromHex(hex)) s += String.fromCharCode(b);
  return btoa(s);
}

/** A JSON call to the enclave, sealed with Oblivious HTTP (enclaveTransport.js); throws its refusal. */
export async function enclavePost(gateBase, path, body, fetchImpl = globalThis.fetch, configs) {
  const res = await enclaveFetch(gateBase, path, body, { configs, fetchImpl });
  const decoded = await res.json().catch(() => ({}));
  if (!res.ok) {
    const error = new Error(decoded.error ?? `Enclave HTTP ${res.status}`);
    error.status = res.status;
    error.code = decoded.code;
    throw error;
  }
  return decoded;
}

async function hmacSha256Hex(secretHex, message) {
  const key = await webCrypto().subtle.importKey("raw", fromHex(secretHex), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return toHex(await webCrypto().subtle.sign("HMAC", key, encoder.encode(message)));
}

// ---- didit -------------------------------------------------------------

/// Before a Didit verification starts: a secret only this device keeps, and
/// its SHA-256 commitment for the session's vendor_data (device_commitment).
export async function createEnrollmentCommitment() {
  const secret = webCrypto().getRandomValues(new Uint8Array(32));
  const digest = await webCrypto().subtle.digest("SHA-256", secret);
  return { secretHex: toHex(secret), commitmentHex: toHex(digest) };
}

/// Trades a just-Approved Didit session (once) for this device's credential:
/// { userId, deviceId, secretHex, identityKeyHex }. A 409 (error.code
/// "session_used") means the session was already used. idToken: the account's
/// sign-in ID token, required when the tenant's manifest names a sign-in
/// (auth.oidc); the enclave checks its subject is the account in userId
/// (403, error.code "account_unproven", otherwise).
export async function enrollDeviceSecret({ gateBase, sessionId, userId, enrollmentSecretHex, idToken, fetchImpl }) {
  const enrolled = await enclavePost(gateBase, "/device-secret/enroll", {
    session_id: sessionId, user_id: userId, enrollment_secret: enrollmentSecretHex, ...(idToken ? { id_token: idToken } : {}),
  }, fetchImpl);
  return { userId, deviceId: enrolled.device_id, secretHex: enrolled.secret_hex, identityKeyHex: enrolled.identity_key_hex };
}

/// The Didit device's proof for one request: an HMAC with its credential over
/// the key and scope, fresh for MAX_SKEW at the enclave. Sent with /attest and
/// with /identus/attest (where the device must be enrolled for that tenant).
/// devicePubHex: the ML-DSA-65 public key (1952 bytes, hex) being attested.
export async function deviceProof({ device, devicePubHex, scope }) {
  if (!device?.secretHex || !device.deviceId) throw new Error("a Didit device credential is required (enrollDeviceSecret)");
  if (!KEY_HEX.test(devicePubHex || "")) throw new Error("devicePubHex must be a 1952-byte ML-DSA-65 key in hex");
  const timestamp = new Date().toISOString();
  const mac = await hmacSha256Hex(device.secretHex,
    ["shyware-ballot-key-request-v1", device.userId, device.deviceId, devicePubHex, scope, timestamp].join("\n"));
  return { user_id: device.userId, device_id: device.deviceId, timestamp, mac, identity_key: device.identityKeyHex };
}

/// Attests one signing key for one scope with the device credential.
/// ledger: the ledger's name at the enclave, required for "tenant/core/id"
/// scopes (the enclave checks the tenant's on-chain provider is Didit).
/// Returns { identity_hash, idv_attestation_sig (base64, as the chain takes it), idvAttestationSigHex }.
/// streamNonce: cam scopes only (a channel enrolls one stream): the stream's own submission id (twoListClient.entryNonce).
export async function attestScope({ gateBase, device, devicePubHex, scope, ledger, streamNonce, fetchImpl }) {
  if (streamNonce !== undefined && !/^[0-9a-f]{64}$/.test(streamNonce)) throw new Error("streamNonce must be 32 bytes of hex");
  const proof = await deviceProof({ device, devicePubHex, scope });
  const decoded = await enclavePost(gateBase, "/attest", {
    user_id: proof.user_id, device_id: proof.device_id, voter_pub_key: devicePubHex, poll_id: scope,
    timestamp: proof.timestamp, mac: proof.mac, identity_key: proof.identity_key, ...(ledger ? { ledger } : {}),
    ...(streamNonce ? { stream_nonce: streamNonce } : {}),
  }, fetchImpl);
  return { identity_hash: decoded.identity_hash, idv_attestation_sig: hexToBase64(decoded.idv_attestation_sig), idvAttestationSigHex: decoded.idv_attestation_sig };
}

// ---- wallet ------------------------------------------------------------

/**
 * What the wallet signs to enroll a device (the enclave rebuilds it byte for
 * byte). The device line is the SHA-256 of its ML-DSA-65 key (hex): a line a
 * person can compare, where the 3904-character key would not be.
 */
export async function walletEnrollmentMessage(scope, devicePubHex, issuedAt) {
  const device = toHex(await webCrypto().subtle.digest("SHA-256", fromHex(devicePubHex)));
  return `Shyware enrollment\nscope: ${scope}\ndevice: ${device}\nissued: ${issuedAt}`;
}

/**
 * personalSign: async (message) => "0x..." EIP-191 signature (the browser
 * wallet's personal_sign). Only for tenants whose on-chain manifest names the
 * wallet provider. Returns { identity_hash, idv_attestation_sig (base64) },
 * plus `weight` on a weighted poll.
 *
 * Polls follow the Identus tenant flow (checkPresentation): pass the `grant`
 * the tenant's server signed for this poll (tenantGovernance grant, to your
 * walletHolderRef); a weighted poll's enrollment binds the grant's weight.
 * Errors carry `.code` (scope_refused, grant_refused, grant_not_yours).
 */
export async function enrollWithWallet({ gateBase, ledger, scope, devicePubHex, address, personalSign, grant, now = Date.now, fetchImpl }) {
  if (!KEY_HEX.test(devicePubHex || "")) throw new Error("devicePubHex must be a 1952-byte ML-DSA-65 key in hex");
  if (!/^0x[0-9a-fA-F]{40}$/.test(address || "")) throw new Error("address must be a 0x wallet address");
  const issuedAt = Math.floor(now() / 1000);
  const walletSig = await personalSign(await walletEnrollmentMessage(scope, devicePubHex, issuedAt));
  const body = await enclavePost(gateBase, "/enroll/wallet", {
    ledger, scope, device_pub_key: devicePubHex, wallet_address: address, wallet_sig: walletSig, issued_at: issuedAt, ...(grant ? { grant } : {}),
  }, fetchImpl);
  if (!HEX32.test(body.identity_hash || "") || typeof body.idv_attestation_sig !== "string") throw new Error("unexpected enrollment response");
  return { identity_hash: body.identity_hash, idv_attestation_sig: body.idv_attestation_sig, ...(Number.isSafeInteger(body.weight) ? { weight: body.weight } : {}) };
}

/**
 * The holder_ref a tenant's grant names for this wallet: its identity for
 * "<tenant>/recovery/holder" (as an Identus credential's holder_ref is). Send
 * it to the tenant's grant endpoint; the enclave refuses a grant naming any
 * other holder. One wallet signature.
 */
export async function walletHolderRef({ gateBase, ledger, tenant, devicePubHex, address, personalSign, now, fetchImpl }) {
  const { identity_hash } = await enrollWithWallet({ gateBase, ledger, scope: `${tenant}/recovery/holder`, devicePubHex, address, personalSign, now, fetchImpl });
  return identity_hash;
}

// ---- sign-in (OIDC) ----------------------------------------------------

/**
 * For tenants whose identity provider is "none" and whose manifest names a
 * sign-in (auth.oidc: Cognito, Firebase or any OIDC issuer). idToken: the
 * signed-in account's ID token from that issuer, for one of the manifest's
 * audiences. The enclave verifies it against the issuer's keys; the subject
 * stays in the enclave and only a keyed identity_hash comes back. Returns
 * { identity_hash, idv_attestation_sig (base64) }, plus `weight` on a
 * weighted poll; polls take a `grant` as wallet tenants do. One entry per
 * account per scope: this anchors an account, not a person.
 * Errors carry `.code` (account_refused, scope_refused, grant_refused, grant_not_yours).
 */
/**
 * Proves, now, that the person presenting owns one per-entry entry (a cam
 * stream, a chat message): the enclave recomputes the entry's identity hash
 * from a fresh proof, so no key or nonce needs to survive. idToken for a
 * sign-in tenant (identity.provider "none"); device (the Didit credential)
 * and devicePubHex (any ML-DSA-65 key of this device) for a Didit tenant.
 * Returns {statement, signature} (or {owned} for submissionIds), signed by the enclave for 5 minutes, for the
 * consumer's server (adapters/server/entryOwner). Rejects with status 404 when
 * the entry isn't theirs.
 */
export async function entryOwner({ gateBase, ledger, scope, submissionId, submissionIds, idToken, device, devicePubHex, fetchImpl }) {
  // submissionIds (up to 256): a new device finding its own; answers {owned: [{submission_id, statement, signature}]}.
  const ids = submissionIds ?? [submissionId];
  if (!Array.isArray(ids) || !ids.length || ids.length > 256 || ids.some((id) => !HEX32.test(id || ""))) throw new Error("submission ids must be 32 bytes of hex (at most 256)");
  const body = { ledger, scope, ...(submissionIds ? { submission_ids: ids } : { submission_id: submissionId }) };
  if (idToken) body.id_token = idToken;
  else Object.assign(body, { voter_pub_key: devicePubHex }, await deviceProof({ device, devicePubHex, scope }));
  return enclavePost(gateBase, "/entry/owner", body, fetchImpl);
}

export async function enrollWithAccount({ gateBase, ledger, scope, devicePubHex, idToken, grant, messageNonce, fetchImpl, configs }) {
  if (!KEY_HEX.test(devicePubHex || "")) throw new Error("devicePubHex must be a 1952-byte ML-DSA-65 key in hex");
  if (typeof idToken !== "string" || idToken.split(".").length !== 3) throw new Error("idToken must be the sign-in's ID token");
  // A chat scope (a conversation) enrolls one message: a fresh key and a fresh
  // 32-byte messageNonce per message, so the ledger can't link a member's messages.
  if (messageNonce !== undefined && !HEX32.test(messageNonce)) throw new Error("messageNonce must be 32 bytes of hex");
  const body = await enclavePost(gateBase, "/enroll/oidc", { ledger, scope, device_pub_key: devicePubHex, id_token: idToken, ...(grant ? { grant } : {}), ...(messageNonce ? { message_nonce: messageNonce } : {}) }, fetchImpl, configs);
  if (!HEX32.test(body.identity_hash || "") || typeof body.idv_attestation_sig !== "string") throw new Error("unexpected enrollment response");
  // A registration's enrollment (scope <tenant>/membership/<commitment>) also
  // carries the enclave's binding of it to this account (browserDevice.js).
  const binding = typeof body.account_tag === "string" && typeof body.account_sig === "string"
    ? { account_binding: { account_tag: body.account_tag, account_sig: body.account_sig } } : {};
  return { identity_hash: body.identity_hash, idv_attestation_sig: body.idv_attestation_sig, ...(Number.isSafeInteger(body.weight) ? { weight: body.weight } : {}), ...binding };
}

/** The holder_ref a tenant's grant names for this signed-in account ("<tenant>/recovery/holder"). */
export async function accountHolderRef({ gateBase, ledger, tenant, devicePubHex, idToken, fetchImpl }) {
  const { identity_hash } = await enrollWithAccount({ gateBase, ledger, scope: `${tenant}/recovery/holder`, devicePubHex, idToken, fetchImpl });
  return identity_hash;
}
