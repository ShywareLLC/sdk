// twoListClient.js -- device side of a two-list core on a shyware ledger.
//
// The same flow Thumbprint's ballots use (votingClient.js), for any core whose
// writes go through the admission gate (today: store):
//
//   1. The device holds an Ed25519 key that never leaves it.
//   2. The enclave enrolls that key for one scope (tenant/core/scoping_id):
//      idv_attestation_sig over sha256(device_pub || scope || identity_hash).
//      Wallet tenants prove the wallet with an EIP-191 signature
//      (enrollWithWallet); the identity_hash is the enclave's, never chosen
//      by the device.
//   3. Each write is an envelope the device signs:
//      "<op>:<nonce>:<scope>:<sha256(payload_json) or ''>".
//   4. The consumer's server queues envelopes privately; the ledger API
//      publishes them only as the gate's signed separated release, so the
//      chain holds the scope's submissions and identity hashes as two
//      independently sorted lists with no join between them.
//
// One entry per enrolled identity per scope: "submit" adds it, "replace"
// supersedes it (old_submission_id), "withdraw" removes it and its identity.

const encoder = new TextEncoder();

function webCrypto() {
  const c = globalThis.crypto;
  if (!c?.subtle) throw new Error("WebCrypto is required");
  return c;
}

const toHex = (bytes) => Array.from(new Uint8Array(bytes), (b) => b.toString(16).padStart(2, "0")).join("");
const fromHex = (hex) => Uint8Array.from(hex.match(/../g) || [], (h) => parseInt(h, 16));
const HEX32 = /^[0-9a-f]{64}$/;

function toBase64(bytes) {
  let s = "";
  for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
  return btoa(s);
}

export async function sha256Hex(value) {
  const bytes = typeof value === "string" ? encoder.encode(value) : value;
  return toHex(await webCrypto().subtle.digest("SHA-256", bytes));
}

export const TWO_LIST_CORES = Object.freeze(["store"]);

/** "tenant/core/scoping_id", the string every signature is bound to. */
export function scopeString({ tenant, core, scopingId }) {
  if (!/^[a-z0-9][a-z0-9_-]{0,62}$/.test(tenant || "")) throw new Error("invalid tenant id");
  if (!TWO_LIST_CORES.includes(core)) throw new Error(`core ${core} does not publish through the admission gate`);
  if (!/^[A-Za-z0-9._:-]{1,128}$/.test(scopingId || "")) throw new Error("invalid scoping id");
  return `${tenant}/${core}/${scopingId}`;
}

/** What the wallet signs to enroll a device (the enclave rebuilds it byte for byte). */
export function walletEnrollmentMessage(scope, devicePubHex, issuedAt) {
  return `Shyware enrollment\nscope: ${scope}\ndevice: ${devicePubHex}\nissued: ${issuedAt}`;
}

/** What the device signs for one write. */
export async function deviceMessage(op, nonceHex, scope, payloadJSON) {
  return `${op}:${nonceHex}:${scope}:${payloadJSON == null ? "" : await sha256Hex(payloadJSON)}`;
}

/** The submission identifier: sha256(beacon_block_hash || nonce). */
export async function submissionId(beaconHashHex, nonceHex) {
  const b = fromHex(beaconHashHex), n = fromHex(nonceHex);
  const both = new Uint8Array(b.length + n.length);
  both.set(b);
  both.set(n, b.length);
  return sha256Hex(both);
}

/** owner_hash on the device's List 1 entry: lets the device find its own entry. */
export function ownerHash(devicePubHex, scope) {
  return sha256Hex(`two-list-owner:${devicePubHex}:${scope}`);
}

/**
 * A device key for one scope. Non-extractable by default: keep the CryptoKeyPair
 * itself (IndexedDB stores CryptoKeys without exposing the private key).
 */
export async function createDeviceKey({ extractable = false } = {}) {
  const keypair = await webCrypto().subtle.generateKey({ name: "Ed25519" }, extractable, ["sign", "verify"]);
  const devicePubHex = toHex(await webCrypto().subtle.exportKey("raw", keypair.publicKey));
  return { keypair, devicePubHex };
}

/**
 * Enroll a device for a wallet tenant: the wallet signs the enrollment message
 * (personalSign: async (message) => "0x..." EIP-191 signature, e.g. the
 * browser wallet's personal_sign), the enclave checks the tenant's on-chain
 * manifest names the wallet provider and returns {identity_hash, idv_attestation_sig}.
 */
export async function enrollWithWallet({ gateBase, ledger, scope, devicePubHex, address, personalSign, now = Date.now, fetchImpl = globalThis.fetch }) {
  if (!gateBase) throw new Error("gateBase (the admission gate's URL) is required");
  if (!HEX32.test(devicePubHex || "")) throw new Error("devicePubHex must be 32-byte hex");
  if (!/^0x[0-9a-fA-F]{40}$/.test(address || "")) throw new Error("address must be a 0x wallet address");
  const issuedAt = Math.floor(now() / 1000);
  const walletSig = await personalSign(walletEnrollmentMessage(scope, devicePubHex, issuedAt));
  const res = await fetchImpl(`${gateBase.replace(/\/$/, "")}/enroll/wallet`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ledger, scope, device_pub_key: devicePubHex, wallet_address: address, wallet_sig: walletSig, issued_at: issuedAt }),
  });
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(body.error || `wallet enrollment refused (HTTP ${res.status})`);
  if (!HEX32.test(body.identity_hash || "") || typeof body.idv_attestation_sig !== "string") throw new Error("unexpected enrollment response");
  return { identity_hash: body.identity_hash, idv_attestation_sig: body.idv_attestation_sig };
}

/**
 * Build and sign one write. op: "submit" | "replace" | "withdraw"; payload is
 * any JSON object (omitted for withdraw); replace and withdraw name the
 * entry they supersede in oldSubmissionId.
 */
export async function buildEnvelope({ op, scope, keypair, devicePubHex, enrollment, beacon, payload, oldSubmissionId }) {
  if (!["submit", "replace", "withdraw"].includes(op)) throw new Error("op must be submit, replace or withdraw");
  const scopeStr = scopeString(scope);
  if (op !== "submit" && !HEX32.test(oldSubmissionId || "")) throw new Error(`${op} needs oldSubmissionId`);
  if (op !== "withdraw" && (payload === null || typeof payload !== "object")) throw new Error("payload must be a JSON object");
  if (!HEX32.test(String(beacon?.hash || "").toLowerCase())) throw new Error("beacon {hash, height} is required");
  const nonce = toHex(webCrypto().getRandomValues(new Uint8Array(32)));
  const beaconHash = String(beacon.hash).toLowerCase();
  const payloadJSON = op === "withdraw" ? null : JSON.stringify(payload);
  const sig = await webCrypto().subtle.sign("Ed25519", keypair.privateKey, encoder.encode(await deviceMessage(op, nonce, scopeStr, payloadJSON)));
  const data = {
    scoping_id: scope.scopingId,
    device_pub_key: devicePubHex,
    identity_hash: enrollment.identity_hash,
    idv_attestation_sig: enrollment.idv_attestation_sig,
    submission_nonce: nonce,
    beacon_block_hash: beaconHash,
    beacon_block_height: Number(beacon.height),
    device_sig: toBase64(sig),
  };
  if (payloadJSON != null) data.payload_json = payloadJSON;
  if (op !== "submit") data.old_submission_id = oldSubmissionId;
  return { envelope: { op, data }, submissionId: await submissionId(beaconHash, nonce) };
}

/**
 * Talks to the consumer's own server (twoListRoutes.cjs), which forwards to
 * the ledger API for its tenant: GET beacon, GET records/:scopingId, POST submit.
 */
export function createTwoListClient({ base = "/api/ledger", fetchImpl = globalThis.fetch, getHeaders } = {}) {
  const root = base.replace(/\/$/, "");
  async function call(path, init = {}) {
    const headers = { ...(init.body ? { "Content-Type": "application/json" } : {}), ...(getHeaders ? await getHeaders() : {}) };
    const res = await fetchImpl(root + path, { ...init, headers });
    const body = await res.json().catch(() => ({}));
    if (!res.ok) throw Object.assign(new Error(body.error || `HTTP ${res.status}`), { status: res.status });
    return body;
  }
  return {
    beacon: () => call("/beacon"),
    /** {records: {period, submissions, participants}, records_root} */
    async records(scopingId) {
      const out = await call(`/records/${encodeURIComponent(scopingId)}`);
      return { records: typeof out.records === "string" ? JSON.parse(out.records) : out.records, records_root: out.records_root };
    },
    submit: (envelope) => call("/submit", { method: "POST", body: JSON.stringify(envelope) }),
    /** The device's current entry in the scope, found by its owner_hash. */
    async ownEntry({ scope, devicePubHex }) {
      const { records } = await this.records(scope.scopingId);
      const owner = await ownerHash(devicePubHex, scopeString(scope));
      return (records?.submissions || []).find((s) => s.owner_hash === owner) || null;
    },
  };
}
