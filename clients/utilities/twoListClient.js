// twoListClient.js -- device side of a two-list core on a shyware ledger.
//
// The same flow Thumbprint's ballots use (votingClient.js), for any core whose
// writes go through the admission gate (store, chat):
//
//   1. The device holds an ML-DSA-65 key that never leaves it.
//   2. The enclave enrolls that key for one scope (tenant/core/scoping_id):
//      idv_attestation_sig over sha256(device_pub || scope || identity_hash).
//      Wallet tenants prove the wallet (enrollWithWallet), sign-in tenants
//      the account's ID token (enrollWithAccount); Didit tenants use
//      Thumbprint's device credential (enrollDeviceSecret, then attestScope).
//      The identity_hash is the enclave's, never chosen by the device.
//   3. Each write is an envelope the device signs:
//      "<op>:<nonce>:<scope>:<sha256(payload_json) or ''>".
//   4. The consumer's server queues envelopes privately; the ledger API
//      publishes them only as the gate's signed separated release, so the
//      chain holds the scope's submissions and identity hashes as two
//      independently sorted lists with no join between them.
//
// One entry per enrolled identity per scope: "submit" adds it, "replace"
// supersedes it (old_submission_id), "withdraw" removes it and its identity.

// Enrollment (wallet, Didit) is shared with every core: enrollment.js.
import { approveThisBrowser, currentWebSession, needsWebSession, webSessionField } from "./webSession.js";
export { walletEnrollmentMessage, enrollWithWallet, walletHolderRef, enrollWithAccount, accountHolderRef, createEnrollmentCommitment, enrollDeviceSecret, attestScope } from "./enrollment.js";

import { generateKey, keyFromSeed } from "./mldsa.js";
import { deviceProof, enclavePost } from "./enrollment.js";
import { toHex, fromHex, toBase64, sha256Hex } from "./encoding.js";
import { CoverTrafficDispatcher, encodeDispatch } from "../../adapters/ledger/coverTraffic.js";
export { sha256Hex };

const encoder = new TextEncoder();

function webCrypto() {
  const c = globalThis.crypto;
  if (!c?.subtle) throw new Error("WebCrypto is required");
  return c;
}

const HEX32 = /^[0-9a-f]{64}$/;

export const TWO_LIST_CORES = Object.freeze(["store", "chat", "cam"]);

/** "tenant/core/scoping_id", the string every signature is bound to. */
export function scopeString({ tenant, core, scopingId }) {
  if (!/^[a-z0-9][a-z0-9_-]{0,62}$/.test(tenant || "")) throw new Error("invalid tenant id");
  if (!TWO_LIST_CORES.includes(core)) throw new Error(`core ${core} does not publish through the admission gate`);
  if (!/^[A-Za-z0-9._:-]{1,128}$/.test(scopingId || "")) throw new Error("invalid scoping id");
  return `${tenant}/${core}/${scopingId}`;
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
 * A device key for one scope: ML-DSA-65 (clients/utilities/mldsa.js). Keep
 * seedHex on the device (it is the private key; browsers have no
 * non-extractable ML-DSA key yet) and rebuild the key with deviceKeyFromSeed.
 */
export async function createDeviceKey() {
  const keypair = await generateKey();
  return { keypair, devicePubHex: keypair.publicKeyHex, seedHex: keypair.seedHex };
}

/** The device key createDeviceKey made, from its stored seed. */
export async function deviceKeyFromSeed(seedHex) {
  const keypair = await keyFromSeed(seedHex);
  return { keypair, devicePubHex: keypair.publicKeyHex };
}

/**
 * A per-entry write's nonce and its submission id, chosen before enrollment:
 * chat and cam enroll each entry for its own public id (the enclave hashes the
 * identity over it and the gate checks it), so the same sign-in or Didit scan
 * finds the entry again on any device. Pass {nonce} to buildEnvelope.
 */
export async function entryNonce(beacon) {
  const nonce = toHex(webCrypto().getRandomValues(new Uint8Array(32)));
  return { nonce, id: await submissionId(String(beacon.hash).toLowerCase(), nonce) };
}

/**
 * Build and sign one write. op: "submit" | "replace" | "withdraw"; payload is
 * any JSON object (omitted for withdraw); replace and withdraw name the
 * entry they supersede in oldSubmissionId.
 */
export async function buildEnvelope({ op, scope, keypair, devicePubHex, enrollment, beacon, payload, oldSubmissionId, nonce: chosenNonce }) {
  if (!["submit", "replace", "withdraw"].includes(op)) throw new Error("op must be submit, replace or withdraw");
  const scopeStr = scopeString(scope);
  if (op !== "submit" && !HEX32.test(oldSubmissionId || "")) throw new Error(`${op} needs oldSubmissionId`);
  if (op !== "withdraw" && (payload === null || typeof payload !== "object")) throw new Error("payload must be a JSON object");
  if (!HEX32.test(String(beacon?.hash || "").toLowerCase())) throw new Error("beacon {hash, height} is required");
  if (chosenNonce !== undefined && !HEX32.test(chosenNonce)) throw new Error("nonce must be 32 bytes of hex");
  const nonce = chosenNonce ?? toHex(webCrypto().getRandomValues(new Uint8Array(32)));
  const beaconHash = String(beacon.hash).toLowerCase();
  const payloadJSON = op === "withdraw" ? null : JSON.stringify(payload);
  const sig = await keypair.sign(encoder.encode(await deviceMessage(op, nonce, scopeStr, payloadJSON)));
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
/**
 * The one submitter every core's client uses (store, chat, mail, cam, notes,
 * voting): the consumer server's twoListRoutes at `base`.
 *
 *   submit(envelope)  sends the envelope as a fixed-size dispatch
 *                     (DISPATCH_BYTES, application/octet-stream) of kind
 *                     `core`, so a real write looks like cover traffic. A
 *                     server without /dispatch (404, 405, 415) gets /submit.
 *                     With cover traffic running, the write takes the next
 *                     scheduled slot instead of making a request of its own.
 *                     Returns the server's answer ({queued, submission_id,
 *                     posture, linkage, ...}).
 *   startCoverTraffic({ratePerMinute}) / stopCoverTraffic()
 *                     one dispatch per slot, a dummy when nothing is queued.
 *   presence()        the ledger API's frame for this request's network
 *                     ({location_assessed, recovery_location_allowed, ...}).
 *   writeOnly         true (or a function returning it): the device asks for
 *                     write-only. It keeps nothing; the RA still keeps the
 *                     linkage, so the entry is recoverable from a safe country.
 *   approval          a browser's writes carry this tab's web session
 *                     (webSession.js); a write refused for want of one asks the
 *                     person to approve the browser in the app ({appName}) and
 *                     is sent again once. false: never ask (a server or a test).
 */
export function createTwoListClient({ base = "/api/ledger", core = "store", fetchImpl = globalThis.fetch, getHeaders, transport = "dispatch", writeOnly = false,
  approval = typeof document !== "undefined" ? {} : false } = {}) {
  const root = base.replace(/\/$/, "");
  const fail = (status, body) => Object.assign(new Error(body?.error || `HTTP ${status}`), { status, code: body?.code, reason: body?.reason });
  const headersFor = async (extra = {}) => ({ ...extra, ...(getHeaders ? await getHeaders() : {}),
    ...((typeof writeOnly === "function" ? await writeOnly() : writeOnly) ? { "X-Shyware-Posture": "write_only" } : {}) });
  async function call(path, init = {}) {
    const headers = await headersFor(init.body ? { "Content-Type": "application/json" } : {});
    const res = await fetchImpl(root + path, { ...init, headers });
    const body = await res.json().catch(() => ({}));
    if (!res.ok) throw fail(res.status, body);
    return body;
  }

  // One dispatch on the wire: the padded frame {status, body, ...}, or null
  // when this server has no dispatch route.
  let dispatchRoute = transport === "dispatch";
  async function sendDispatch(encoded) {
    const res = await fetchImpl(root + "/dispatch", { method: "POST", body: encoded, headers: await headersFor({ "Content-Type": "application/octet-stream" }) });
    if ([404, 405, 415].includes(res.status)) return null;
    let frame = null;
    try { frame = JSON.parse(await res.text()); } catch { frame = null; }
    // Not a dispatch frame: no dispatch route here (an unprocessed dispatch
    // wrote nothing, and a nonce is accepted once, so /submit is safe).
    return frame && typeof frame.status === "number" ? frame : null;
  }
  const unwrap = (frame) => {
    if (!frame || typeof frame.status !== "number") throw fail(502, { error: "Not a dispatch reply" });
    if (frame.status >= 300) throw fail(frame.status, frame.body);
    return frame.body ?? {};
  };

  let cover = null;
  async function submit(envelope) {
    try {
      return await submitOnce({ ...envelope, ...webSessionField() });
    } catch (err) {
      if (!approval || !needsWebSession(err) || currentWebSession()) throw err;
      await approveThisBrowser({ base: root, fetchImpl, getHeaders, appName: approval.appName });
      return submitOnce({ ...envelope, ...webSessionField() });
    }
  }
  async function submitOnce(envelope) {
    if (cover) return unwrap(await cover.submit(core, envelope));
    if (dispatchRoute) {
      const frame = await sendDispatch(encodeDispatch(core, envelope, [core]));
      if (frame) return unwrap(frame);
      dispatchRoute = false; // an older server: plain submits from now on
    }
    return call("/submit", { method: "POST", body: JSON.stringify(envelope) });
  }

  return {
    core,
    beacon: () => call("/beacon"),
    presence: () => call("/presence"),
    /** {records: {period, submissions, participants}, records_root} */
    async records(scopingId) {
      const out = await call(`/records/${encodeURIComponent(scopingId)}`);
      return { records: typeof out.records === "string" ? JSON.parse(out.records) : out.records, records_root: out.records_root };
    },
    submit,
    /** Starts cover traffic: one dispatch per slot (a real write, or a dummy). */
    startCoverTraffic({ ratePerMinute = 6, onCoverError } = {}) {
      if (cover) return;
      cover = new CoverTrafficDispatcher(async (encoded) => {
        const frame = await sendDispatch(encoded);
        if (!frame) throw fail(404, { error: "This server has no dispatch route" });
        return frame;
      }, { ratePerMinute, kinds: [core], ...(onCoverError ? { onCoverError } : {}) });
      cover.start();
    },
    stopCoverTraffic() { cover?.stop(); cover = null; },
    /** The RA (reconcilingAuthority.cjs, mounted at this base): which live entry is this identity's, by id only. */
    recoveryTarget: (body) => call("/recovery/target", { method: "POST", body: JSON.stringify(body) }),
    /** The RA's co-signature on the enclave's recovery approval. */
    cosignRecovery: (approval) => call("/recovery/cosign", { method: "POST", body: JSON.stringify(approval) }),
    call,
    /** The device's current entry in the scope, found by its owner_hash. */
    async ownEntry({ scope, devicePubHex }) {
      const { records } = await this.records(scope.scopingId);
      const owner = await ownerHash(devicePubHex, scopeString(scope));
      return (records?.submissions || []).find((s) => s.owner_hash === owner) || null;
    },
  };
}

/** What a device signs to ask the RA which of its person's entries to recover (every core). */
export const recoveryTargetMessage = (scope, identityHash, timestamp) => `shyware-recovery-target:v1:${scope}:${identityHash}:${timestamp}`;

/**
 * After an erase lost the key that owns an entry: replace (or withdraw) it
 * with a new key, as Thumbprint changes a vote after an erase. The new key is
 * enrolled for the same scope (enrollment: a fresh attestation, the same
 * identity_hash); the RA names the entry by id only, the enclave approves the
 * exact write, the RA co-signs, and the gate lets the new key replace it.
 * Every two-list core whose identity hash is per scope (store; chat and cam
 * entries carry a per-entry nonce and are not recoverable this way).
 * @returns {Promise<{queued:any, submissionId:string, oldSubmissionId:string}>}
 */
// device: the Didit device credential (Didit tenants); idToken: the account's
// ID token instead, on sign-in tenants (identity.provider none + auth.oidc).
export async function recoverAndReplace({ client, gateBase, ledger, scope, device, idToken, keypair, devicePubHex, enrollment, op = "replace", payload, now = () => Math.floor(Date.now() / 1000), fetchImpl = globalThis.fetch }) {
  if (!["replace", "withdraw"].includes(op)) throw new Error("recovery replaces or withdraws");
  const scopeStr = scopeString(scope);
  const timestamp = now();
  const sig = await keypair.sign(encoder.encode(recoveryTargetMessage(scopeStr, enrollment.identity_hash, timestamp)));
  const target = await client.recoveryTarget({ scoping_id: scope.scopingId, identity_hash: enrollment.identity_hash, device_pub_key: devicePubHex,
    idv_attestation_sig: enrollment.idv_attestation_sig, timestamp, device_sig: toBase64(sig) });
  // payload may be a function of the entry being taken over (its id): e.g. keep the commitment it names.
  const body = typeof payload === "function" ? await payload(target.old_submission_id) : payload;
  // The approval binds this exact write (nonce, payload), so build first, then authorize it.
  const { envelope, submissionId: id } = await buildEnvelope({ op, scope, keypair, devicePubHex, enrollment, beacon: await client.beacon(), payload: body, oldSubmissionId: target.old_submission_id });
  const proof = idToken ? { id_token: idToken } : await deviceProof({ device, devicePubHex, scope: scopeStr });
  const approval = await enclavePost(gateBase, "/recovery/tenant/authorize", { ledger, scope: scopeStr, op, voter_pub_key: devicePubHex, data: envelope.data, ...proof }, fetchImpl);
  const { reconciliation_signature, chain_reconciliation_signature } = await client.cosignRecovery(approval);
  envelope.data.recovery_authorization = { ...approval, reconciliation_signature, ...(chain_reconciliation_signature ? { chain_reconciliation_signature } : {}) };
  return { queued: await client.submit(envelope), submissionId: id, oldSubmissionId: target.old_submission_id };
}
