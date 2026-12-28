// notesClient.js -- device side of wire notes (core domain/state/shynotes;
// the admission gate's half is the IDV enclave's notesPublication.cjs).
//
// Money as two lists: each note is a List 1 entry {amount, kem_ct} under a
// one-time owner commitment; List 2 holds one holder hash per note that only
// the gate can derive. Payments are payer initiated:
//
//   1. The payee keeps receive keys: an ML-KEM-768 key to receive with and an
//      ML-DSA-65 device key (createReceiveKeys; keep both seeds). The device
//      key's seed also gives the spend secret s, whose spend point
//      P = Poseidon2(s || 3) the address publishes.
//   2. It enrolls the device key for "<tenant>/notes/receive" (attestScope,
//      enrollWithWallet or Identus, as for any scope) and asks the enclave for
//      a reusable receive address (requestReceiveAddress). The address seals
//      the payee's identity_hash to the enclave; share it with payers.
//   3. A payer encapsulates to the address's receive key (payTo): the shared
//      secret gives a one-time tag t, the note's owner is Poseidon2(P || t),
//      and the ciphertext rides in the note so the payee can find it
//      (findMyNotes).
//   4. Spending proves, in zero knowledge, knowledge of s and t for every
//      input, bound to the payment (buildPay; zk/membership notes.rs). The
//      chain checks the proof itself and sees no spend key or address, so it
//      can't link a holder's notes. The tenant authority names a mint's notes
//      in its issuance and co-signs burns (buildMint, signAsAuthority).
//
// Amounts are public, so anyone can check supply from the ledger alone; a
// rare amount can identify its holder, as a rare vote weight can.

import { generateKey, keyFromSeed, PUBLIC_KEY_HEX } from "./mldsa.js";
import { deviceProof, enclavePost } from "./enrollment.js";
import { membershipEngine } from "./membership.js";

export { attestScope, enrollWithWallet } from "./enrollment.js";

const encoder = new TextEncoder();
const HEX32 = /^[0-9a-f]{64}$/;
export const KEM_PUBLIC_KEY_BYTES = 1184;
export const KEM_CIPHERTEXT_BYTES = 1088;
export const MAX_SUPPLY = 2 ** 53 - 1;

const toHex = (bytes) => Array.from(new Uint8Array(bytes), (b) => b.toString(16).padStart(2, "0")).join("");
const fromHex = (hex) => Uint8Array.from(String(hex).match(/../g) || [], (h) => parseInt(h, 16));

function webCrypto() {
  const c = globalThis.crypto;
  if (!c?.subtle) throw new Error("WebCrypto is required");
  return c;
}

function toBase64(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}

function fromBase64(text) {
  const s = atob(text);
  return Uint8Array.from(s, (c) => c.charCodeAt(0));
}

function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
}

async function sha256(value) {
  return new Uint8Array(await webCrypto().subtle.digest("SHA-256", typeof value === "string" ? encoder.encode(value) : value));
}
const sha256Hex = async (value) => toHex(await sha256(value));

let kem;
async function mlKem768() {
  kem ||= (await import("@noble/post-quantum/ml-kem.js")).ml_kem768;
  return kem;
}

/** "<tenant>/notes/receive": the scope a spend key is enrolled for. */
export function receiveScope(tenant) {
  if (!/^[a-z0-9][a-z0-9_-]{0,62}$/.test(tenant || "")) throw new Error("invalid tenant id");
  return `${tenant}/notes/receive`;
}

/**
 * Receive keys from their seeds: spendSeedHex (32 bytes, ML-DSA-65) and
 * kemSeedHex (64 bytes, ML-KEM-768 d || z). The seeds are the private keys:
 * keep them on the device; nothing else needs storing.
 */
export async function receiveKeysFromSeeds({ spendSeedHex, kemSeedHex }) {
  const seed = fromHex(kemSeedHex || "");
  if (seed.length !== 64) throw new Error("an ML-KEM-768 seed is 64 bytes");
  const ml = await mlKem768();
  const { publicKey, secretKey } = ml.keygen(seed);
  const spend = await keyFromSeed(spendSeedHex);
  const spendSecretHex = await sha256Hex(concat(encoder.encode("shynotes-spend-secret-v1\0"), fromHex(spendSeedHex)));
  return {
    spend,
    spendPubHex: spend.publicKeyHex,
    spendSecretHex,
    spendPointHex: await (await membershipEngine()).notePoint(spendSecretHex),
    kemPubHex: toHex(publicKey),
    /** The shared secret for a note's ciphertext (always returns; a wrong key gives a wrong secret). */
    decapsulate: async (cipherText) => ml.decapsulate(cipherText, secretKey),
    spendSeedHex, kemSeedHex,
  };
}

/** Fresh receive keys; store spendSeedHex and kemSeedHex. */
export async function createReceiveKeys() {
  const spend = await generateKey();
  const kemSeed = webCrypto().getRandomValues(new Uint8Array(64));
  return receiveKeysFromSeeds({ spendSeedHex: spend.seedHex, kemSeedHex: toHex(kemSeed) });
}

/** What the device key signs to ask for an address with this receive key and spend point. */
export function addressRequestMessage(tenant, kemPubHex, spendPointHex) {
  return `shynotes-address-request-v2:${tenant}:${kemPubHex}:${spendPointHex}`;
}

/**
 * A reusable receive address from the enclave. enrollment: {identity_hash,
 * idv_attestation_sig (base64)} for receiveScope(tenant) and keys.spendPubHex.
 * Returns {tenant, kem_pub, spend_pub, spend_point, holder, sig}: give it to payers.
 */
export async function requestReceiveAddress({ gateBase, ledger, tenant, keys, enrollment, fetchImpl }) {
  receiveScope(tenant);
  if (!HEX32.test(enrollment?.identity_hash || "") || typeof enrollment.idv_attestation_sig !== "string") throw new Error("an enrollment for the receive scope is required");
  const proof = toBase64(await keys.spend.sign(encoder.encode(addressRequestMessage(tenant, keys.kemPubHex, keys.spendPointHex))));
  const address = await enclavePost(gateBase, "/notes/address", {
    ledger, tenant, kem_pub: keys.kemPubHex, spend_pub: keys.spendPubHex, spend_point: keys.spendPointHex,
    identity_hash: enrollment.identity_hash, idv_attestation_sig: enrollment.idv_attestation_sig, proof,
  }, fetchImpl);
  if (address.spend_pub !== keys.spendPubHex || address.spend_point !== keys.spendPointHex || address.kem_pub !== keys.kemPubHex || address.tenant !== tenant) throw new Error("unexpected address response");
  return address;
}

function checkAddressShape(a) {
  if (!a || typeof a.tenant !== "string" || !PUBLIC_KEY_HEX.test(a.spend_pub || "") || !HEX32.test(a.spend_point || "") || typeof a.kem_pub !== "string"
    || !/^[0-9a-f]+$/.test(a.kem_pub) || a.kem_pub.length !== KEM_PUBLIC_KEY_BYTES * 2 || typeof a.holder !== "string" || typeof a.sig !== "string") {
    throw new Error("not a receive address");
  }
}

/** The address's id (what the enclave signs). */
export function addressId(a) {
  return sha256Hex(`shynotes-address-v2\0${a.tenant}\0${a.kem_pub}\0${a.spend_pub}\0${a.spend_point}\0${a.holder}`);
}

/** A note's owner: Poseidon2(spend point || tag), as the chain's spend proof sees it. */
export async function noteOwner(spendPointHex, tagHex) {
  return (await membershipEngine()).noteOwner(spendPointHex, tagHex);
}

/** The one-time tag from a note's KEM shared secret. */
export async function tagFromSecret(sharedSecret) {
  return sha256Hex(concat(encoder.encode("shynotes-tag-v1\0"), sharedSecret));
}

/** A note's id: sha256(beacon || nonce || uint32 index), as the gate derives it. */
export function noteId(beaconHex, nonceHex, index) {
  const i = new Uint8Array(4);
  new DataView(i.buffer).setUint32(0, index);
  return sha256Hex(concat(fromHex(beaconHex), fromHex(nonceHex), i));
}

/**
 * What a transfer fixes about its outputs (core shynotes.OutputsHash): per
 * note "owner:amount:sha256(kem_ct)", or on a committed asset
 * "owner:commitment:amount_ct:sha256(kem_ct)"; the chain recomputes it.
 */
export async function outputsHash(outputs) {
  const lines = [];
  for (const o of outputs) {
    const k = await sha256Hex(String(o.kem_ct));
    lines.push(o.commitment !== undefined ? `${o.owner_hash}:${o.commitment}:${o.amount_ct}:${k}` : `${o.owner_hash}:${o.amount}:${k}`);
  }
  return sha256Hex(lines.join("\n"));
}

/** A committed asset's note commitment (core shynotes.AmountCommitment). */
export function amountCommitment(assetId, amount, blindHex) {
  return sha256Hex(`shynotes-amount-v1\0${assetId}\0${amount}\0${blindHex}`);
}

/** The blind and amount mask payer and payee derive from a committed note's KEM shared secret. */
export async function amountKeys(sharedSecret) {
  return { blind: await sha256Hex(concat(encoder.encode("shynotes-blind-v1\0"), sharedSecret)),
    mask: (await sha256(concat(encoder.encode("shynotes-amount-mask-v1\0"), sharedSecret))).subarray(0, 8) };
}

function maskAmount(amount, mask) {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(amount));
  for (let i = 0; i < 8; i++) b[i] ^= mask[i];
  return toBase64(b);
}

function unmaskAmount(amountCt, mask) {
  const b = fromBase64(amountCt);
  if (b.length !== 8) return null;
  for (let i = 0; i < 8; i++) b[i] ^= mask[i];
  const v = new DataView(b.buffer, b.byteOffset, 8).getBigUint64(0);
  return v <= BigInt(MAX_SUPPLY) ? Number(v) : null;
}

/** The 32 bytes a payment's spend proof is bound to (core shynotes.PayMessage). */
export async function payMessage({ data }) {
  const inputs = (data.inputs || []).map((i) => i.note_id).join(",");
  return sha256(`shynotes-pay-v2\0${data.scoping_id}\0${data.submission_nonce}\0${data.beacon_block_hash}\0${data.burn || ""}\0${inputs}\0${await outputsHash(data.outputs)}`);
}

/** The 32 bytes the tenant authority signs on a mint or a burning payment (to the gate). */
export async function notesMessage(tenant, { op, data }) {
  const issuance = op === "mint" ? data.issuance_id : data.burn;
  return sha256(`shynotes-${op}-authority-v2\0${tenant}\0${data.scoping_id}\0${data.submission_nonce}\0${data.beacon_block_hash}\0${issuance || ""}\0${(data.inputs || []).map((i) => i.note_id).join(",")}\0${await outputsHash(data.outputs)}`);
}

/**
 * One output paying `amount` to `address`: the payer's half. The tag stays in
 * the envelope for the gate's check and never reaches the ledger. On a
 * committed asset ({committed: true, assetId}) the output also carries the
 * commitment and masked amount the ledger keeps, and the opening (amount,
 * blind) only the gate sees.
 */
export async function payTo(address, amount, { committed = false, assetId } = {}) {
  checkAddressShape(address);
  if (!Number.isSafeInteger(amount) || amount < 1) throw new Error("an amount is a positive integer in the asset's smallest unit");
  const { cipherText, sharedSecret } = (await mlKem768()).encapsulate(fromHex(address.kem_pub));
  const tag = await tagFromSecret(sharedSecret);
  const out = { amount, kem_ct: toBase64(cipherText), owner_hash: await noteOwner(address.spend_point, tag), tag, address };
  if (!committed) return out;
  if (!/^[a-z0-9][a-z0-9._-]{0,63}$/.test(assetId || "")) throw new Error("a committed output names its asset");
  const { blind, mask } = await amountKeys(sharedSecret);
  return { ...out, blind, commitment: await amountCommitment(assetId, amount, blind), amount_ct: maskAmount(amount, mask) };
}

/**
 * The notes in an asset's records that these keys can spend: [{note, tag,
 * amount}], plus `blind` on a committed asset's notes (the amount is read
 * from the masked amount and checked against the commitment; a note whose
 * opening doesn't match is skipped: it can't be spent). One decapsulation
 * per note; nothing about the search leaves the device.
 */
export async function findMyNotes(records, keys) {
  const mine = [];
  const assetId = records?.period?.period_id;
  for (const note of records?.submissions || []) {
    let ct;
    try { ct = fromBase64(note.payload?.kem_ct || ""); } catch { continue; }
    if (ct.length !== KEM_CIPHERTEXT_BYTES) continue;
    const secret = await keys.decapsulate(ct);
    const tag = await tagFromSecret(secret);
    if (note.owner_hash !== await noteOwner(keys.spendPointHex, tag)) continue;
    if (note.payload.commitment === undefined) { mine.push({ note, tag, amount: note.payload.amount }); continue; }
    const { blind, mask } = await amountKeys(secret);
    let amount = null;
    try { amount = unmaskAmount(note.payload.amount_ct, mask); } catch { /* skipped below */ }
    if (amount === null || amount < 1 || await amountCommitment(assetId, amount, blind) !== note.payload.commitment) continue;
    mine.push({ note, tag, amount, blind });
  }
  return mine;
}

function base(fields) {
  if (!HEX32.test(String(fields.beacon?.hash || "").toLowerCase())) throw new Error("beacon {hash, height} is required");
  if (!/^[a-z0-9][a-z0-9._-]{0,63}$/.test(fields.assetId || "")) throw new Error("invalid asset id");
  return {
    scoping_id: fields.assetId,
    submission_nonce: toHex(webCrypto().getRandomValues(new Uint8Array(32))),
    beacon_block_hash: String(fields.beacon.hash).toLowerCase(),
    beacon_block_height: Number(fields.beacon.height),
  };
}

async function withIds(envelope) {
  const { data } = envelope;
  const noteIds = [];
  for (let i = 0; i < data.outputs.length; i++) noteIds.push(await noteId(data.beacon_block_hash, data.submission_nonce, i));
  return { envelope, noteIds };
}

/**
 * A payment. spend: [{note, tag, keys, address}] -- notes from findMyNotes
 * (1 to 8), with the receive keys and address that own them. One spend
 * proof covers them all. outputs: from payTo,
 * summing to the notes spent (less burnAmount when burn names a pending
 * burn issuance; the tenant authority then co-signs with signAsAuthority).
 * Returns {envelope, noteIds}.
 */
export async function buildPay({ tenant, assetId, beacon, spend, outputs, burn }) {
  if (!Array.isArray(spend) || !spend.length || !Array.isArray(outputs)) throw new Error("a payment spends at least one note");
  const data = { ...base({ assetId, beacon }),
    inputs: spend.map((s) => ({ note_id: s.note.submission_id, tag: s.tag, address: s.address, ...(s.blind !== undefined ? { amount: s.amount, blind: s.blind } : {}) })), outputs };
  if (burn !== undefined) {
    if (!HEX32.test(burn)) throw new Error("burn is a pending issuance id");
    data.burn = burn;
  }
  if (spend.length > 8) throw new Error("a payment spends at most 8 notes; pay yourself first to combine them");
  const envelope = { op: "pay", data };
  const proof = await (await membershipEngine()).proveSpend({ inputs: spend.map((s) => ({ secretHex: s.keys.spendSecretHex, tagHex: s.tag })), msg: await payMessage(envelope) });
  data.proof = toBase64(proof);
  return withIds(envelope);
}

/** A pending mint issuance placed into outputs, signed by a tenant authority key (an mldsa.js key). */
export async function buildMint({ tenant, assetId, beacon, issuanceId, outputs, authorityKey }) {
  if (!HEX32.test(issuanceId || "")) throw new Error("issuanceId is a pending issuance id");
  if (!Array.isArray(outputs) || !outputs.length) throw new Error("a mint places its issuance into at least one note");
  const envelope = { op: "mint", data: { ...base({ assetId, beacon }), issuance_id: issuanceId, outputs } };
  return signAsAuthority(tenant, envelope, authorityKey);
}

/** The tenant authority's signature on a mint or a burning payment. */
export async function signAsAuthority(tenant, envelope, authorityKey) {
  envelope.data.authority_sig = toBase64(await authorityKey.sign(await notesMessage(tenant, envelope)));
  return withIds(envelope);
}

/**
 * Picks notes to pay `amount` to `payee` and returns {spend, outputs}: the
 * payee's note and, when the notes exceed it, change to `changeAddress`.
 * mine: from findMyNotes, each with {keys, address} attached. On a committed
 * asset pass {committed: true, assetId}. A committed asset's redemption burns
 * whole notes: pay yourself the exact amount first (changeAddress as payee),
 * then burn that note once it is on the ledger.
 */
export async function planPayment({ mine, amount, payee, changeAddress, committed = false, assetId }) {
  if (!Number.isSafeInteger(amount) || amount < 1) throw new Error("an amount is a positive integer");
  const sorted = [...mine].sort((a, b) => b.amount - a.amount);
  const spend = [];
  let total = 0;
  for (const m of sorted) {
    if (total >= amount || spend.length === 8) break;
    spend.push(m);
    total += m.amount;
  }
  if (total < amount) {
    const all = mine.reduce((t, m) => t + m.amount, 0);
    if (all >= amount) throw Object.assign(new Error("more than 8 notes needed: pay yourself first to combine them"), { code: "combine_notes" });
    throw Object.assign(new Error("insufficient funds"), { code: "insufficient_funds" });
  }
  const options = { committed, assetId };
  const outputs = [await payTo(payee, amount, options)];
  if (total > amount) outputs.push(await payTo(changeAddress, total - amount, options));
  return { spend, outputs };
}

/**
 * Talks to the consumer's own server (twoListRoutes.cjs with core "notes"):
 * GET beacon, assets, records/:asset, issuances/:asset; POST submit.
 */
/** What a device signs to ask the RA which of its person's notes to recover (as recoveryTargetMessage in twoListClient.js). */
export const notesRecoveryTargetMessage = (tenant, assetId, identityHash, timestamp) =>
  `shyware-recovery-target:v1:${tenant}/notes/${assetId}:${identityHash}:${timestamp}`;

/**
 * Registers a receive address with the tenant's reconciling authority, so
 * notes paid to it can be recovered after a lost phone. enrollment: the
 * receive-scope enrollment the address was issued from. Call once per address.
 */
export async function registerReceiveAddress({ client, address, enrollment }) {
  checkAddressShape(address);
  return client.registerAddress({ address, identity_hash: enrollment.identity_hash, idv_attestation_sig: enrollment.idv_attestation_sig });
}

/**
 * After a lost phone: moves the person's notes of an asset to this device's
 * new address. The new device has its Didit credential (device), new receive
 * keys and an address for them, issued from enrollment (receive scope, the
 * same identity_hash). The RA names the notes by id, the enclave approves this
 * exact move (inputs, outputs), the RA co-signs, and the gate and the chain
 * check both. Public assets only. Returns {queued, noteIds, inputs, amount};
 * null when there is nothing to recover.
 */
export async function recoverNotes({ client, gateBase, ledger, tenant, assetId, device, keys, address, enrollment, now = () => Math.floor(Date.now() / 1000), fetchImpl = globalThis.fetch }) {
  checkAddressShape(address);
  if (address.spend_pub !== keys.spendPubHex) throw new Error("the address isn't these keys'");
  const timestamp = now();
  const sig = await keys.spend.sign(encoder.encode(notesRecoveryTargetMessage(tenant, assetId, enrollment.identity_hash, timestamp)));
  let target;
  try {
    target = await client.recoveryTarget({ scoping_id: assetId, identity_hash: enrollment.identity_hash, device_pub_key: keys.spendPubHex,
      idv_attestation_sig: enrollment.idv_attestation_sig, timestamp, device_sig: toBase64(sig) });
  } catch (e) {
    if (e.status === 404) return null;
    throw e;
  }
  const { records } = await client.records(assetId);
  const live = new Map((records?.submissions || []).map((n) => [n.submission_id, n]));
  // Notes this phone already holds stay where they are (a person's other phones aren't lost).
  const held = new Set((await findMyNotes(records, keys)).map((m) => m.note.submission_id));
  const inputs = (target.note_ids || []).filter((id) => live.has(id) && !held.has(id)).slice(0, 32);
  if (!inputs.length) return null;
  const amount = inputs.reduce((t, id) => t + live.get(id).payload.amount, 0);
  if (!Number.isSafeInteger(amount) || amount < 1) throw new Error("only a public asset's notes can be recovered");
  const outputs = [await payTo(address, amount)];
  const data = { ...base({ assetId, beacon: await client.beacon() }), inputs, outputs };
  const scope = `${tenant}/notes/${assetId}`;
  const approval = await enclavePost(gateBase, "/recovery/tenant/authorize", { ledger, scope, op: "recover", voter_pub_key: keys.spendPubHex,
    data: { scoping_id: assetId, identity_hash: enrollment.identity_hash, inputs, submission_nonce: data.submission_nonce, beacon_block_hash: data.beacon_block_hash,
      outputs_hash: await outputsHash(outputs) },
    ...(await deviceProof({ device, devicePubHex: keys.spendPubHex, scope })) }, fetchImpl);
  const { reconciliation_signature, chain_reconciliation_signature } = await client.cosignRecovery(approval);
  data.recovery_authorization = { ...approval, reconciliation_signature, chain_reconciliation_signature };
  const { envelope, noteIds } = await withIds({ op: "recover", data });
  return { queued: await client.submit(envelope), noteIds, inputs, amount };
}

export function createNotesClient({ base: root = "/api/notes", fetchImpl = globalThis.fetch, getHeaders } = {}) {
  const prefix = root.replace(/\/$/, "");
  async function call(path, init = {}) {
    const headers = { ...(init.body ? { "Content-Type": "application/json" } : {}), ...(getHeaders ? await getHeaders() : {}) };
    const res = await fetchImpl(prefix + path, { ...init, headers });
    const body = await res.json().catch(() => ({}));
    if (!res.ok) throw Object.assign(new Error(body.error || `HTTP ${res.status}`), { status: res.status, reason: body.reason });
    return body;
  }
  return {
    beacon: () => call("/beacon"),
    assets: () => call("/assets"),
    /** {records: {period, submissions, participants}, records_root} */
    async records(assetId) {
      const out = await call(`/records/${encodeURIComponent(assetId)}`);
      return { records: typeof out.records === "string" ? JSON.parse(out.records) : out.records, records_root: out.records_root };
    },
    issuances: (assetId) => call(`/issuances/${encodeURIComponent(assetId)}`),
    submit: (envelope) => call("/submit", { method: "POST", body: JSON.stringify(envelope) }),
    /** The RA (reconcilingAuthority.cjs, mounted at this base): a receive address for recovery. */
    registerAddress: (body) => call("/recovery/address", { method: "POST", body: JSON.stringify(body) }),
    /** The RA: this identity's live note ids. */
    recoveryTarget: (body) => call("/recovery/target", { method: "POST", body: JSON.stringify(body) }),
    /** The RA's co-signature on the enclave's recovery approval. */
    cosignRecovery: (approval) => call("/recovery/cosign", { method: "POST", body: JSON.stringify(approval) }),
    /** This device's notes of an asset and their total. */
    async balance(assetId, keys) {
      const { records } = await this.records(assetId);
      const mine = await findMyNotes(records, keys);
      return { notes: mine, total: mine.reduce((t, m) => t + m.amount, 0) };
    },
  };
}
