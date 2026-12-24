// enrollment.js -- how a device becomes a participant, for every core.
//
// One enrollment authority (the IDV enclave); identity providers are modules
// of it. Whatever the provider, the result is the same statement:
//   idv_attestation_sig = Ed25519_enclave( sha256(device_pub || scope || identity_hash) )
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

const encoder = new TextEncoder();

function webCrypto() {
  if (!globalThis.crypto?.subtle) throw new Error("WebCrypto is required");
  return globalThis.crypto;
}
const toHex = (buf) => Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, "0")).join("");
const fromHex = (hex) => Uint8Array.from(hex.match(/../g) || [], (h) => parseInt(h, 16));
const HEX32 = /^[0-9a-f]{64}$/;

export function hexToBase64(hex) {
  let s = "";
  for (const b of fromHex(hex)) s += String.fromCharCode(b);
  return btoa(s);
}

export async function enclavePost(gateBase, path, body, fetchImpl = globalThis.fetch) {
  if (!gateBase) throw new Error("the enrollment authority's URL is not configured");
  const res = await fetchImpl(`${gateBase.replace(/\/$/, "")}${path}`, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
  });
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
/// "session_used") means the session was already used.
export async function enrollDeviceSecret({ gateBase, sessionId, userId, enrollmentSecretHex, fetchImpl }) {
  const enrolled = await enclavePost(gateBase, "/device-secret/enroll", {
    session_id: sessionId, user_id: userId, enrollment_secret: enrollmentSecretHex,
  }, fetchImpl);
  return { userId, deviceId: enrolled.device_id, secretHex: enrolled.secret_hex, identityKeyHex: enrolled.identity_key_hex };
}

/// The Didit device's proof for one request: an HMAC with its credential over
/// the key and scope, fresh for MAX_SKEW at the enclave. Sent with /attest and
/// with /identus/attest (where the device must be enrolled for that tenant).
/// devicePqPubHex: a hybrid pair's ML-DSA-65 public key (1952 bytes, hex); the MAC
/// then covers its SHA-256 too, so it can't be swapped on the way in.
export async function deviceProof({ device, devicePubHex, scope, devicePqPubHex }) {
  if (!device?.secretHex || !device.deviceId) throw new Error("a Didit device credential is required (enrollDeviceSecret)");
  if (!HEX32.test(devicePubHex || "")) throw new Error("devicePubHex must be 32-byte hex");
  if (devicePqPubHex !== undefined && !/^[0-9a-f]{3904}$/.test(devicePqPubHex)) throw new Error("devicePqPubHex must be a 1952-byte ML-DSA-65 key in hex");
  const timestamp = new Date().toISOString();
  const pqLine = devicePqPubHex === undefined ? [] : ["pq:" + toHex(await webCrypto().subtle.digest("SHA-256", Uint8Array.from(devicePqPubHex.match(/../g), (h) => parseInt(h, 16))))];
  const mac = await hmacSha256Hex(device.secretHex,
    ["shyware-ballot-key-request-v1", device.userId, device.deviceId, devicePubHex, scope, timestamp, ...pqLine].join("\n"));
  return { user_id: device.userId, device_id: device.deviceId, timestamp, mac, identity_key: device.identityKeyHex };
}

/// Attests one signing key for one scope with the device credential.
/// ledger: the ledger's name at the enclave, required for "tenant/core/id"
/// scopes (the enclave checks the tenant's on-chain provider is Didit).
/// devicePqPubHex: the pair's ML-DSA-65 public key, for a hybrid attestation.
/// Returns { identity_hash, idv_attestation_sig (base64, as the chain takes it), idvAttestationSigHex },
/// plus idv_attestation_sig_pq (base64) when the enclave bound a hybrid key.
export async function attestScope({ gateBase, device, devicePubHex, devicePqPubHex, scope, ledger, fetchImpl }) {
  const proof = await deviceProof({ device, devicePubHex, scope, devicePqPubHex });
  const decoded = await enclavePost(gateBase, "/attest", {
    user_id: proof.user_id, device_id: proof.device_id, voter_pub_key: devicePubHex, poll_id: scope,
    ...(devicePqPubHex ? { voter_pub_key_pq: devicePqPubHex } : {}),
    timestamp: proof.timestamp, mac: proof.mac, identity_key: proof.identity_key, ...(ledger ? { ledger } : {}),
  }, fetchImpl);
  return { identity_hash: decoded.identity_hash, idv_attestation_sig: hexToBase64(decoded.idv_attestation_sig), idvAttestationSigHex: decoded.idv_attestation_sig,
    ...(decoded.idv_attestation_sig_pq ? { idv_attestation_sig_pq: decoded.idv_attestation_sig_pq } : {}) };
}

// ---- wallet ------------------------------------------------------------

/** What the wallet signs to enroll a device (the enclave rebuilds it byte for byte). */
export function walletEnrollmentMessage(scope, devicePubHex, issuedAt) {
  return `Shyware enrollment\nscope: ${scope}\ndevice: ${devicePubHex}\nissued: ${issuedAt}`;
}

/** The same message for a hybrid device key: a last line with the SHA-256 of its ML-DSA-65 key (hex). */
export async function walletEnrollmentMessagePq(scope, devicePubHex, issuedAt, devicePqPubHex) {
  const digest = await webCrypto().subtle.digest("SHA-256", fromHex(devicePqPubHex));
  return `${walletEnrollmentMessage(scope, devicePubHex, issuedAt)}\ndevice_pq: ${toHex(digest)}`;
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
export async function enrollWithWallet({ gateBase, ledger, scope, devicePubHex, devicePqPubHex, address, personalSign, grant, now = Date.now, fetchImpl }) {
  if (!HEX32.test(devicePubHex || "")) throw new Error("devicePubHex must be 32-byte hex");
  if (devicePqPubHex !== undefined && !/^[0-9a-f]{3904}$/.test(devicePqPubHex)) throw new Error("devicePqPubHex must be a 1952-byte ML-DSA-65 key in hex");
  if (!/^0x[0-9a-fA-F]{40}$/.test(address || "")) throw new Error("address must be a 0x wallet address");
  const issuedAt = Math.floor(now() / 1000);
  const walletSig = await personalSign(devicePqPubHex === undefined ? walletEnrollmentMessage(scope, devicePubHex, issuedAt) : await walletEnrollmentMessagePq(scope, devicePubHex, issuedAt, devicePqPubHex));
  const body = await enclavePost(gateBase, "/enroll/wallet", {
    ledger, scope, device_pub_key: devicePubHex, ...(devicePqPubHex ? { device_pub_key_pq: devicePqPubHex } : {}), wallet_address: address, wallet_sig: walletSig, issued_at: issuedAt, ...(grant ? { grant } : {}),
  }, fetchImpl);
  if (!HEX32.test(body.identity_hash || "") || typeof body.idv_attestation_sig !== "string") throw new Error("unexpected enrollment response");
  return { identity_hash: body.identity_hash, idv_attestation_sig: body.idv_attestation_sig, ...(Number.isSafeInteger(body.weight) ? { weight: body.weight } : {}),
    ...(body.idv_attestation_sig_pq ? { idv_attestation_sig_pq: body.idv_attestation_sig_pq } : {}) };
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
