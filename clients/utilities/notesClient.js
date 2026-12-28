// notesClient.js -- device side of wire notes (core domain/state/shynotes;
// the admission gate's half is the IDV enclave's notesPublication.cjs).
//
// Money as two lists: each note is a List 1 entry {commitment, amount_ct,
// kem_ct} under a one-time owner; List 2 holds one holder hash per note that
// only the gate can derive. Both lists only grow. Payments are payer initiated:
//
//   1. A person's wire key W comes from two halves, the enclave's and the
//      reconciling authority's, each released on the tenant's identity check
//      (sign-in, or Didit where the config asks for it) and never stored
//      (fetchWireKey). Neither party alone holds W. From W (wireKeys): the
//      spend point P = Poseidon2(W || 3), the ML-KEM-768 receive key, and the
//      key that asks for the address. Every device of the person derives the
//      same ones, so a person has one address and one balance everywhere.
//   2. Each device keeps its own registered secret d (a credential: lost, it
//      is replaced by registering a new one) and registers the leaf
//      deviceLeaf(d, P) in the tenant's member registry (membership.js
//      buildRegistration with pointHex). Suspending a device there stops it
//      spending (membership.js suspendDevices).
//   3. The device enrolls the address key for "<tenant>/notes/receive" and
//      asks the enclave for the receive address (requestReceiveAddress): it
//      seals the person's identity_hash to the enclave. Share it with payers.
//   4. A payer encapsulates to the address's receive key (payTo): the shared
//      secret gives a one-time tag t, the note's owner is Poseidon2(P || t),
//      its value commitment Poseidon2(amount limbs, blind) and amount_ct the
//      masked amount; only payer and payee can read it (findMyNotes).
//   5. One zero-knowledge transfer proof per payment (buildPay; zk/membership
//      notes.rs v4) shows a registered device of the person who owns every
//      input spends them, each input under the chain's note tree, and that
//      inputs + mint = outputs + burn, every amount in [0, 2^48). The chain
//      sees each input's nullifier Poseidon2(nk || t) and the roots, never
//      which note was spent, its owner or its amount: no spend graph. The
//      tenant authority names a mint's notes in its issuance and proves their
//      total (buildMint), and co-signs burns (signAsAuthority); mint and burn
//      amounts are public, so supply is.
//
// Residuals: the enclave and the RA together can derive W, so together they
// can read a person's notes and, with a device leaf they get registered, spend
// them (the same two-party limit as voting's recovery, T25). A payer who
// reuses a tag makes the duplicate notes spendable once.

import { keyFromSeed } from "./mldsa.js";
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

async function sha512(bytes) {
  return new Uint8Array(await webCrypto().subtle.digest("SHA-512", bytes));
}

/** W = sha256("shynotes-wire-key-v1\0" || enclave half || RA half), hex. */
export async function wireKeyFromHalves(enclaveHalfHex, raHalfHex) {
  if (!HEX32.test(enclaveHalfHex || "") || !HEX32.test(raHalfHex || "")) throw new Error("each half is 32 bytes of hex");
  return sha256Hex(concat(encoder.encode("shynotes-wire-key-v1\0"), fromHex(enclaveHalfHex), fromHex(raHalfHex)));
}

/**
 * Everything a device needs from W, the same on every device of the person:
 * {wireKeyHex, spendPointHex, kemPubHex, decapsulate, addressKey,
 * addressPubHex}. Keep it in memory; derive it again after the next sign-in.
 */
export async function wireKeys(wireKeyHex) {
  if (!HEX32.test(wireKeyHex || "")) throw new Error("a wire key is 32 bytes of hex");
  const w = fromHex(wireKeyHex);
  const ml = await mlKem768();
  const { publicKey, secretKey } = ml.keygen(await sha512(concat(encoder.encode("shynotes-receive-kem-v1\0"), w)));
  const addressKey = await keyFromSeed(await sha256Hex(concat(encoder.encode("shynotes-address-key-v1\0"), w)));
  return {
    wireKeyHex,
    spendPointHex: await (await membershipEngine()).notePoint(wireKeyHex),
    kemPubHex: toHex(publicKey),
    /** The shared secret for a note's ciphertext (always returns; a wrong key gives a wrong secret). */
    decapsulate: async (cipherText) => ml.decapsulate(cipherText, secretKey),
    addressKey,
    addressPubHex: addressKey.publicKeyHex,
  };
}

const RA_SEAL = "shynotes-wire-ra-seal-v1\0";
const raAad = (tenant, person) => encoder.encode(`shynotes-wire-ra-half-v1\0${tenant}\0${person}`);

/**
 * The person's wire keys for a tenant, from the two halves.
 * enclave(path, body) -> Response: this app's way to the enclave (its OHTTP
 * client; /notes/wire is served only over Oblivious HTTP). proof: the
 * tenant's identity source for "<tenant>/notes/wire" ({id_token} on sign-in
 * tenants, a Didit device proof MAC'd for that scope on Didit tenants).
 * raHalf(ticket) -> {kem_ct, iv, ct}: posts the enclave's ticket to the
 * tenant's reconciling authority (createNotesClient().raHalf), which seals
 * its half to this device's one-time key. Returns wireKeys(W).
 */
export async function fetchWireKey({ enclave, raHalf, ledger, tenant, proof = {} }) {
  receiveScope(tenant);
  const ml = await mlKem768();
  const once = ml.keygen(webCrypto().getRandomValues(new Uint8Array(64)));
  const kemPub = toHex(once.publicKey);
  const r = await enclave("/notes/wire", { ...proof, ledger, tenant, kem_pub: kemPub });
  const body = await r.json().catch(() => ({}));
  if (!r.ok) throw Object.assign(new Error(body.error || "the enclave refused the wire key"), { status: r.status, code: body.code });
  const { half, ticket } = body;
  if (!HEX32.test(half || "") || ticket?.tenant !== tenant || ticket.kem_pub !== kemPub || !HEX32.test(ticket.person || "")) throw new Error("unexpected wire key response");
  const sealed = await raHalf(ticket);
  const ct = fromBase64(sealed?.kem_ct || ""), iv = fromBase64(sealed?.iv || ""), box = fromBase64(sealed?.ct || "");
  if (ct.length !== KEM_CIPHERTEXT_BYTES || iv.length !== 12 || box.length !== 48) throw new Error("unexpected RA response");
  const ss = ml.decapsulate(ct, once.secretKey);
  const key = await webCrypto().subtle.importKey("raw", await sha256(concat(encoder.encode(RA_SEAL), ss)), "AES-GCM", false, ["decrypt"]);
  let raw;
  try { raw = new Uint8Array(await webCrypto().subtle.decrypt({ name: "AES-GCM", iv, additionalData: raAad(tenant, ticket.person) }, key, box)); }
  catch { throw new Error("the RA's half didn't open: not sealed to this device"); }
  return wireKeys(await wireKeyFromHalves(half, toHex(raw)));
}

/** A device's secret for the member registry (a credential; keep it with the device's sign-in). */
export function newDeviceSecret() {
  return toHex(webCrypto().getRandomValues(new Uint8Array(32)));
}

/** The registry leaf for this device and person (membership.js buildRegistration does the same with pointHex). */
export async function deviceLeaf(deviceSecretHex, keys) {
  return (await membershipEngine()).deviceLeaf(deviceSecretHex, keys.spendPointHex);
}

/** What the address key signs to ask for an address with this receive key and spend point. */
export function addressRequestMessage(tenant, kemPubHex, spendPointHex) {
  return `shynotes-address-request-v4:${tenant}:${kemPubHex}:${spendPointHex}`;
}

/**
 * The person's receive address from the enclave. keys: wireKeys(W);
 * enrollment: {identity_hash, idv_attestation_sig (base64)} for
 * receiveScope(tenant) and keys.addressPubHex. Returns {tenant, kem_pub,
 * spend_point, holder, sig}: the same on every device; give it to payers.
 */
export async function requestReceiveAddress({ gateBase, ledger, tenant, keys, enrollment, fetchImpl }) {
  receiveScope(tenant);
  if (!HEX32.test(enrollment?.identity_hash || "") || typeof enrollment.idv_attestation_sig !== "string") throw new Error("an enrollment for the receive scope is required");
  const proof = toBase64(await keys.addressKey.sign(encoder.encode(addressRequestMessage(tenant, keys.kemPubHex, keys.spendPointHex))));
  const address = await enclavePost(gateBase, "/notes/address", {
    ledger, tenant, kem_pub: keys.kemPubHex, spend_pub: keys.addressPubHex, spend_point: keys.spendPointHex,
    identity_hash: enrollment.identity_hash, idv_attestation_sig: enrollment.idv_attestation_sig, proof,
  }, fetchImpl);
  if (address.spend_point !== keys.spendPointHex || address.kem_pub !== keys.kemPubHex || address.tenant !== tenant) throw new Error("unexpected address response");
  return address;
}

function checkAddressShape(a) {
  if (!a || typeof a.tenant !== "string" || !HEX32.test(a.spend_point || "") || typeof a.kem_pub !== "string"
    || !/^[0-9a-f]+$/.test(a.kem_pub) || a.kem_pub.length !== KEM_PUBLIC_KEY_BYTES * 2 || typeof a.holder !== "string" || typeof a.sig !== "string") {
    throw new Error("not a receive address");
  }
}

/** The address's id (what the enclave signs). */
export function addressId(a) {
  return sha256Hex(`shynotes-address-v4\0${a.tenant}\0${a.kem_pub}\0${a.spend_point}\0${a.holder}`);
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

/** The 32 bytes a transfer's proof is bound to (core shynotes.TransferMessage v4). */
export async function transferMessage({ op, data }) {
  const issuance = op === "mint" ? data.issuance_id : data.burn;
  return sha256(`shynotes-${op}-v4\0${data.scoping_id}\0${data.submission_nonce}\0${data.beacon_block_hash}\0${issuance || ""}\0${(data.nullifiers || []).join(",")}\0${data.notes_root || ""}\0${data.registry_root || ""}\0${await outputsHash(data.outputs)}`);
}

/** The 32 bytes the tenant authority signs on a mint or a burning payment (to the gate). */
export async function notesMessage(tenant, { op, data }) {
  const issuance = op === "mint" ? data.issuance_id : data.burn;
  return sha256(`shynotes-${op}-authority-v4\0${tenant}\0${data.scoping_id}\0${data.submission_nonce}\0${data.beacon_block_hash}\0${issuance || ""}\0${(data.nullifiers || []).join(",")}\0${await outputsHash(data.outputs)}`);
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
 * The person's unspent notes of an asset: [{note, tag, amount, blind, index,
 * nullifier}]. records: the asset's records; chain: {tree: {leaves} (the
 * note tree, /tree/<asset>), nullifiers: [hex] (/nullifiers/<asset>)}. The
 * amount is read from the masked amount and checked against the commitment;
 * a note whose opening doesn't match is skipped (it can't be spent). One
 * decapsulation per note; nothing leaves the device.
 */
export async function findMyNotes(records, keys, chain) {
  if (!Array.isArray(chain?.tree?.leaves) || !Array.isArray(chain?.nullifiers)) throw new Error("findMyNotes needs the note tree and the spent nullifiers");
  const e = await membershipEngine();
  const spent = new Set(chain.nullifiers);
  const at = new Map(chain.tree.leaves.map((l, i) => [l, i]));
  const mine = [];
  for (const note of records?.submissions || []) {
    let ct;
    try { ct = fromBase64(note.payload?.kem_ct || ""); } catch { continue; }
    if (ct.length !== KEM_CIPHERTEXT_BYTES || !HEX32.test(note.payload?.commitment || "")) continue;
    const secret = await keys.decapsulate(ct);
    const tag = await tagFromSecret(secret);
    if (note.owner_hash !== await noteOwner(keys.spendPointHex, tag)) continue;
    const nullifier = await e.noteNullifier(keys.wireKeyHex, tag);
    if (spent.has(nullifier)) continue;
    const index = at.get(await e.noteLeaf(note.owner_hash, note.payload.commitment));
    if (index === undefined) continue;
    const { blind, mask } = await amountKeys(secret);
    let amount = null;
    try { amount = unmaskAmount(note.payload.amount_ct, mask); } catch { /* skipped below */ }
    if (amount === null || await noteValue(amount, blind) !== note.payload.commitment) continue;
    mine.push({ note, tag, amount, blind, index, nullifier });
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
 * A payment. keys: wireKeys(W); deviceSecretHex: this device's registered
 * secret; registry: the tenant's {leaves, roots} (/members/registry); tree:
 * the asset's note tree {leaves, root}; spend: notes from findMyNotes (1 to
 * 8); outputs: from payTo (1 to 8), summing to the notes spent less
 * burnAmount when burn names a pending burn issuance (the tenant authority
 * then co-signs with signAsAuthority). One transfer proof covers it all; the
 * envelope names nullifiers and roots, never the notes spent.
 * Returns {envelope, noteIds}.
 */
export async function buildPay({ assetId, beacon, keys, deviceSecretHex, registry, tree, spend, outputs, burn, burnAmount = 0 }) {
  if (!Array.isArray(spend) || !spend.length || spend.length > MAX_IO) throw new Error("a payment spends 1 to 8 notes; pay yourself first to combine them");
  if (!Array.isArray(outputs) || !outputs.length || outputs.length > MAX_IO) throw new Error("a payment makes 1 to 8 notes");
  const e = await membershipEngine();
  const leaves = registry?.leaves || [];
  const registryRoot = await e.root(leaves);
  if (Array.isArray(registry?.roots) && registry.roots.length && registry.roots[registry.roots.length - 1] !== registryRoot) throw new Error("the registry changed while reading it; read it again");
  const registryIndex = leaves.indexOf(await e.deviceLeaf(deviceSecretHex, keys.spendPointHex));
  if (registryIndex < 0) throw Object.assign(new Error("this device isn't registered (or was suspended)"), { code: "not_registered" });
  const notes = tree?.leaves || [];
  const notesRoot = await e.root(notes);
  if (tree?.root && tree.root !== notesRoot) throw new Error("the note tree changed while reading it; read it again");
  const data = { ...base({ assetId, beacon }), nullifiers: [], notes_root: notesRoot, registry_root: registryRoot, outputs: outputsOf(outputs) };
  for (const s of spend) data.nullifiers.push(await e.noteNullifier(keys.wireKeyHex, s.tag));
  if (burn !== undefined) {
    if (!HEX32.test(burn) || !Number.isSafeInteger(burnAmount) || burnAmount < 1) throw new Error("burn is a pending issuance id and burnAmount its amount");
    data.burn = burn;
  } else if (burnAmount) throw new Error("burnAmount needs its burn issuance");
  const envelope = { op: "pay", data };
  const proof = await e.proveTransfer({
    spender: { wireKeyHex: keys.wireKeyHex, deviceHex: deviceSecretHex, registry: leaves, registryIndex, notes },
    inputs: spend.map((s) => ({ tagHex: s.tag, amount: s.amount, blindHex: s.blind, index: s.index })),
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
 * mine: from findMyNotes.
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
 * Talks to the consumer's own server (twoListRoutes.cjs with core "notes",
 * reconcilingAuthority.cjs mountWireHalfRoute): GET beacon, assets,
 * records/:asset, tree/:asset, nullifiers/:asset, issuances/:asset,
 * registry; POST submit, wire-half.
 */
export function createNotesClient({ base: root = "/api/notes", fetchImpl = globalThis.fetch, getHeaders } = {}) {
  const prefix = root.replace(/\/$/, "");
  async function call(path, init = {}) {
    const headers = { ...(init.body ? { "Content-Type": "application/json" } : {}), ...(getHeaders ? await getHeaders() : {}) };
    const res = await fetchImpl(prefix + path, { ...init, headers });
    const body = await res.json().catch(() => ({}));
    if (!res.ok) throw Object.assign(new Error(body.error || `HTTP ${res.status}`), { status: res.status, reason: body.reason, code: body.code });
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
    /** The note tree {leaves, root}. */
    tree: (assetId) => call(`/tree/${encodeURIComponent(assetId)}`),
    /** Spent nullifiers [hex]. */
    nullifiers: (assetId) => call(`/nullifiers/${encodeURIComponent(assetId)}`),
    issuances: (assetId) => call(`/issuances/${encodeURIComponent(assetId)}`),
    /** The tenant's member registry {leaves, roots}. */
    registry: () => call("/registry"),
    submit: (envelope) => call("/submit", { method: "POST", body: JSON.stringify(envelope) }),
    /** The RA's half of the wire key, sealed to the ticket's one-time key (pass as fetchWireKey's raHalf). */
    raHalf: (ticket) => call("/wire-half", { method: "POST", body: JSON.stringify({ ticket }) }),
    /** The person's unspent notes of an asset and their total. */
    async balance(assetId, keys) {
      const [{ records }, tree, nullifiers] = await Promise.all([this.records(assetId), this.tree(assetId), this.nullifiers(assetId)]);
      const mine = await findMyNotes(records, keys, { tree, nullifiers });
      return { notes: mine, total: mine.reduce((t, m) => t + m.amount, 0), tree };
    },
  };
}
