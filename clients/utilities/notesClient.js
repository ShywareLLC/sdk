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
//   4. Every amount is hidden: a note on the ledger is {commitment, amount_ct,
//      kem_ct}, commitment = Poseidon2(amount limbs, blind) and amount_ct the
//      amount masked, both from the KEM shared secret, so only payer and
//      payee can read it (findMyNotes). One zero-knowledge transfer proof per
//      payment (buildPay; zk/membership notes.rs) shows the payer holds the
//      spend secret and tag of every input and that inputs = outputs + burn,
//      every amount in [0, 2^48). The chain checks it and sees no spend key,
//      address or amount. The tenant authority names a mint's notes in its
//      issuance and proves their total (buildMint), and co-signs burns
//      (signAsAuthority); mint and burn amounts are public, so supply is.
//
// A person's devices share one set of receive keys (deviceLink.js seals the
// seeds from one device to the next), so every device has the same address
// and balance and pays with an ordinary proof. There is no recovery path for
// notes: a lost device is a separate, new-account matter.

import { generateKey, keyFromSeed, PUBLIC_KEY_HEX } from "./mldsa.js";
import { enclavePost } from "./enrollment.js";
import { membershipEngine, MAX_NOTE_AMOUNT } from "./membership.js";

export { attestScope, enrollWithWallet } from "./enrollment.js";

const encoder = new TextEncoder();
const HEX32 = /^[0-9a-f]{64}$/;
export const KEM_PUBLIC_KEY_BYTES = 1184;
export const KEM_CIPHERTEXT_BYTES = 1088;
/** The largest amount one note holds (the transfer circuit's range). */
export const MAX_AMOUNT = MAX_NOTE_AMOUNT;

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
 * note "owner:commitment:amount_ct:sha256(kem_ct)"; the chain recomputes it.
 */
export async function outputsHash(outputs) {
  const lines = [];
  for (const o of outputs) lines.push(`${o.owner_hash}:${o.commitment}:${o.amount_ct}:${await sha256Hex(String(o.kem_ct))}`);
  return sha256Hex(lines.join("\n"));
}

/** A note's value commitment (core zkmembership.NoteValue). */
export async function noteValue(amount, blindHex) {
  return (await membershipEngine()).noteValue(amount, blindHex);
}

/** The blind and amount mask payer and payee derive from a note's KEM shared secret. */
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
  return v <= BigInt(MAX_AMOUNT) ? Number(v) : null;
}

/** The 32 bytes a transfer's proof is bound to (core shynotes.TransferMessage). */
export async function transferMessage({ op, data }) {
  const issuance = op === "mint" ? data.issuance_id : data.burn;
  return sha256(`shynotes-${op}-v3\0${data.scoping_id}\0${data.submission_nonce}\0${data.beacon_block_hash}\0${issuance || ""}\0${(data.inputs || []).map((i) => i.note_id).join(",")}\0${await outputsHash(data.outputs)}`);
}

/** The 32 bytes the tenant authority signs on a mint or a burning payment (to the gate). */
export async function notesMessage(tenant, { op, data }) {
  const issuance = op === "mint" ? data.issuance_id : data.burn;
  return sha256(`shynotes-${op}-authority-v3\0${tenant}\0${data.scoping_id}\0${data.submission_nonce}\0${data.beacon_block_hash}\0${issuance || ""}\0${(data.inputs || []).map((i) => i.note_id).join(",")}\0${await outputsHash(data.outputs)}`);
}

/**
 * One output paying `amount` to `address`: the payer's half. Returns
 * {output, opening}: output goes in the envelope (the tag stays there for the
 * gate's check and never reaches the ledger); opening {amount, blind} stays
 * with the payer to prove with. The gate and the ledger never see it.
 */
export async function payTo(address, amount) {
  checkAddressShape(address);
  if (!Number.isSafeInteger(amount) || amount < 0 || amount > MAX_AMOUNT) throw new Error("an amount is an integer from 0 to 2^48-1 in the asset's smallest unit");
  const { cipherText, sharedSecret } = (await mlKem768()).encapsulate(fromHex(address.kem_pub));
  const tag = await tagFromSecret(sharedSecret);
  const { blind, mask } = await amountKeys(sharedSecret);
  return {
    output: { commitment: await noteValue(amount, blind), amount_ct: maskAmount(amount, mask), kem_ct: toBase64(cipherText),
      owner_hash: await noteOwner(address.spend_point, tag), tag, address },
    opening: { amount, blind },
  };
}

/**
 * The notes in an asset's records that these keys can spend: [{note, tag,
 * amount, blind}]. The amount is read from the masked amount and checked
 * against the commitment; a note whose opening doesn't match is skipped (it
 * can't be spent). One decapsulation per note; nothing leaves the device.
 */
export async function findMyNotes(records, keys) {
  const mine = [];
  for (const note of records?.submissions || []) {
    let ct;
    try { ct = fromBase64(note.payload?.kem_ct || ""); } catch { continue; }
    if (ct.length !== KEM_CIPHERTEXT_BYTES || !HEX32.test(note.payload?.commitment || "")) continue;
    const secret = await keys.decapsulate(ct);
    const tag = await tagFromSecret(secret);
    if (note.owner_hash !== await noteOwner(keys.spendPointHex, tag)) continue;
    const { blind, mask } = await amountKeys(secret);
    let amount = null;
    try { amount = unmaskAmount(note.payload.amount_ct, mask); } catch { /* skipped below */ }
    if (amount === null || await noteValue(amount, blind) !== note.payload.commitment) continue;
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

const MAX_IO = 8;
const outputsOf = (paid) => paid.map((p) => p.output);
const openingsOf = (paid) => paid.map((p) => ({ amount: p.opening.amount, blindHex: p.opening.blind }));

/**
 * A payment. spend: [{note, tag, amount, blind, keys, address}] -- notes from
 * findMyNotes (1 to 8) with the receive keys and address that own them.
 * outputs: from payTo (1 to 8), summing to the notes spent less burnAmount
 * when burn names a pending burn issuance (the tenant authority then
 * co-signs with signAsAuthority). One transfer proof covers it all.
 * Returns {envelope, noteIds}.
 */
export async function buildPay({ assetId, beacon, spend, outputs, burn, burnAmount = 0 }) {
  if (!Array.isArray(spend) || !spend.length || spend.length > MAX_IO) throw new Error("a payment spends 1 to 8 notes; pay yourself first to combine them");
  if (!Array.isArray(outputs) || !outputs.length || outputs.length > MAX_IO) throw new Error("a payment makes 1 to 8 notes");
  const data = { ...base({ assetId, beacon }), inputs: spend.map((s) => ({ note_id: s.note.submission_id, tag: s.tag, address: s.address })), outputs: outputsOf(outputs) };
  if (burn !== undefined) {
    if (!HEX32.test(burn) || !Number.isSafeInteger(burnAmount) || burnAmount < 1) throw new Error("burn is a pending issuance id and burnAmount its amount");
    data.burn = burn;
  } else if (burnAmount) throw new Error("burnAmount needs its burn issuance");
  const envelope = { op: "pay", data };
  const proof = await (await membershipEngine()).proveTransfer({
    inputs: spend.map((s) => ({ secretHex: s.keys.spendSecretHex, tagHex: s.tag, amount: s.amount, blindHex: s.blind })),
    outputs: openingsOf(outputs), burn: burnAmount, msg: await transferMessage(envelope) });
  data.proof = toBase64(proof);
  return withIds(envelope);
}

/**
 * A pending mint issuance placed into outputs (from payTo, totalling the
 * issuance), proven and signed by a tenant authority key (an mldsa.js key).
 */
export async function buildMint({ tenant, assetId, beacon, issuanceId, outputs, authorityKey }) {
  if (!HEX32.test(issuanceId || "")) throw new Error("issuanceId is a pending issuance id");
  if (!Array.isArray(outputs) || !outputs.length || outputs.length > MAX_IO) throw new Error("a mint places its issuance into 1 to 8 notes");
  const envelope = { op: "mint", data: { ...base({ assetId, beacon }), issuance_id: issuanceId, outputs: outputsOf(outputs) } };
  const mint = outputs.reduce((t, p) => t + p.opening.amount, 0);
  const proof = await (await membershipEngine()).proveTransfer({ inputs: [], outputs: openingsOf(outputs), mint, msg: await transferMessage(envelope) });
  envelope.data.proof = toBase64(proof);
  return signAsAuthority(tenant, envelope, authorityKey);
}

/** The tenant authority's signature on a mint or a burning payment. */
export async function signAsAuthority(tenant, envelope, authorityKey) {
  envelope.data.authority_sig = toBase64(await authorityKey.sign(await notesMessage(tenant, envelope)));
  return withIds(envelope);
}

function pick(mine, amount) {
  const sorted = [...mine].sort((a, b) => b.amount - a.amount);
  const spend = [];
  let total = 0;
  for (const m of sorted) {
    if (total >= amount || spend.length === MAX_IO) break;
    spend.push(m);
    total += m.amount;
  }
  if (total < amount) {
    const all = mine.reduce((t, m) => t + m.amount, 0);
    if (all >= amount) throw Object.assign(new Error("more than 8 notes needed: pay yourself first to combine them"), { code: "combine_notes" });
    throw Object.assign(new Error("insufficient funds"), { code: "insufficient_funds" });
  }
  return { spend, total };
}

/**
 * Picks notes to pay `amount` to `payee` and returns {spend, outputs}: the
 * payee's note and, when the notes exceed it, change to `changeAddress`.
 * mine: from findMyNotes, each with {keys, address} attached.
 */
export async function planPayment({ mine, amount, payee, changeAddress }) {
  if (!Number.isSafeInteger(amount) || amount < 1) throw new Error("an amount is a positive integer");
  const { spend, total } = pick(mine, amount);
  const outputs = [await payTo(payee, amount)];
  if (total > amount) outputs.push(await payTo(changeAddress, total - amount));
  return { spend, outputs };
}

/**
 * Picks notes to burn `amount` (a redemption) and returns {spend, outputs}:
 * the change to `changeAddress`, a zero note when nothing is left (every
 * transfer makes at least one note). Pass burnAmount: amount to buildPay.
 */
export async function planRedemption({ mine, amount, changeAddress }) {
  if (!Number.isSafeInteger(amount) || amount < 1) throw new Error("an amount is a positive integer");
  const { spend, total } = pick(mine, amount);
  return { spend, outputs: [await payTo(changeAddress, total - amount)] };
}

/**
 * What one device sends another of the same person's (deviceLink.js
 * sendDeviceLink): the receive seeds and the address issued for them, so
 * both devices hold the same notes and pay from the same balance.
 */
export function notesLinkPayload(tenant, keys, address) {
  checkAddressShape(address);
  if (address.tenant !== tenant || address.spend_pub !== keys.spendPubHex || address.kem_pub !== keys.kemPubHex) throw new Error("the address isn't these keys'");
  return { kind: "shynotes-keys-v1", tenant, spend_seed: keys.spendSeedHex, kem_seed: keys.kemSeedHex, address };
}

/** The new device's half: {keys, address} from a link payload, checked against each other. */
export async function notesFromLink(payload, tenant) {
  if (payload?.kind !== "shynotes-keys-v1" || payload.tenant !== tenant) throw new Error("not this app's notes keys");
  checkAddressShape(payload.address);
  const keys = await receiveKeysFromSeeds({ spendSeedHex: payload.spend_seed, kemSeedHex: payload.kem_seed });
  const a = payload.address;
  if (a.tenant !== tenant || a.spend_pub !== keys.spendPubHex || a.kem_pub !== keys.kemPubHex || a.spend_point !== keys.spendPointHex) throw new Error("the address isn't these keys'");
  return { keys, address: a };
}

/**
 * Talks to the consumer's own server (twoListRoutes.cjs with core "notes"):
 * GET beacon, assets, records/:asset, issuances/:asset; POST submit.
 */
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
    /** This device's notes of an asset and their total. */
    async balance(assetId, keys) {
      const { records } = await this.records(assetId);
      const mine = await findMyNotes(records, keys);
      return { notes: mine, total: mine.reduce((t, m) => t + m.amount, 0) };
    },
  };
}
