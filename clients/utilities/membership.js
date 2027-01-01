// membership.js -- the device side of the member registry and zk polls.
// Callers only, no UI.
//
// After its IDV scan each device makes a 32-byte secret that never leaves it
// and registers the commitment H(secret || 1 || 1) in the registry (core
// domain/state/membership.go), its empty vote, with a key the enclave
// attested for that registration's own scope (registrationScope: "~membership:
// <commitment>" on Thumbprint's chain, "<tenant>/membership/<commitment>" on a
// shared one), so a person's registrations share no identity hash. A zk
// poll's cast then carries a zero-knowledge proof (hash-based, post-quantum,
// no trusted setup) that it comes from some registered commitment, and that
// commitment's one tag for the poll. The enclave never sees the secret, so it
// can't cast as the device. A person registers every device they use; one
// vote per person per poll is the poll's own rule. A device that lost its
// secret makes a new one and registers it, as a new device does.
//
// The proof system is the chain's own verifier crate (core zk/membership),
// the same WebAssembly the validators run.

import { toHex, fromHex, toBase64 } from "./encoding.js";
const encoder = new TextEncoder();
const HEX32 = /^[0-9a-f]{64}$/;
const KEY_HEX = /^[0-9a-f]{3904}$/;

/** Every registered commitment's weight (zk polls are unweighted). */
export const MEMBERSHIP_WEIGHT = 1;
/** The largest note amount the transfer circuit ranges over (2^48 - 1). */
export const MAX_NOTE_AMOUNT = 2 ** 48 - 1;
/**
 * The scope one registration is attested for: Thumbprint's chain without a
 * tenant, "<tenant>/membership/<commitment>" with one.
 */
export function registrationScope(commitment, tenant = null) {
  if (!HEX32.test(commitment || "")) throw new Error("a commitment is 32 bytes of hex");
  if (tenant == null) return `~membership:${commitment}`;
  if (!/^[a-z0-9][a-z0-9_-]{0,62}$/.test(tenant)) throw new Error("invalid tenant");
  return `${tenant}/membership/${commitment}`;
}

let engineOnce = null;

async function wasmBytes(source) {
  if (source instanceof Uint8Array || source instanceof ArrayBuffer) return source;
  const url = source || new URL("./membership.wasm", import.meta.url);
  if (String(url).startsWith("file:")) {
    const [{ readFile }, { fileURLToPath }] = await Promise.all([import("node:fs/promises"), import("node:url")]);
    return readFile(fileURLToPath(url));
  }
  const res = await fetch(url);
  if (!res.ok) throw new Error(`membership prover unavailable (HTTP ${res.status})`);
  return res.arrayBuffer();
}

/**
 * The prover. wasm: the module's URL or bytes (default: the copy shipped next
 * to this file). One compiled module; a fresh instance per call, as the chain
 * runs it, so nothing carries over between proofs.
 */
export async function membershipEngine({ wasm } = {}) {
  if (!wasm && engineOnce) return engineOnce;
  const p = (async () => {
    const module = await WebAssembly.compile(await wasmBytes(wasm));
    const run = async (fn) => {
      const { exports: x } = await WebAssembly.instantiate(module, {});
      const put = (bytes) => {
        const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
        const ptr = x.shy_alloc(Math.max(b.length, 1));
        new Uint8Array(x.memory.buffer, ptr, b.length).set(b);
        return ptr;
      };
      const get = (ptr, n) => new Uint8Array(x.memory.buffer, ptr, n).slice();
      return fn(x, put, get);
    };
    const flat = (leaves) => {
      const out = new Uint8Array(32 * leaves.length);
      leaves.forEach((l, i) => {
        if (!HEX32.test(l)) throw new Error("a leaf is a 32-byte hex commitment");
        out.set(fromHex(l), 32 * i);
      });
      return out;
    };
    return {
      commitment: (secretHex) => run((x, put, get) => {
        const o = put(new Uint8Array(32));
        x.shy_commitment(put(fromHex(secretHex)), MEMBERSHIP_WEIGHT, o);
        return toHex(get(o, 32));
      }),
      tag: (secretHex, pollId) => run((x, put, get) => {
        const poll = encoder.encode(pollId);
        const o = put(new Uint8Array(32));
        x.shy_tag(put(fromHex(secretHex)), put(poll), poll.length, o);
        return toHex(get(o, 32));
      }),
      root: (leaves) => run((x, put, get) => {
        const o = put(new Uint8Array(32));
        if (x.shy_root(put(flat(leaves)), leaves.length, o) !== 0) throw new Error("invalid leaves");
        return toHex(get(o, 32));
      }),
      prove: ({ secretHex, leaves, index, pollId, msg }) => run((x, put, get) => {
        const poll = encoder.encode(pollId);
        const seed = globalThis.crypto.getRandomValues(new Uint8Array(32));
        const r = x.shy_prove(put(fromHex(secretHex)), MEMBERSHIP_WEIGHT, put(flat(leaves)), leaves.length, index, put(poll), poll.length, put(msg), msg.length, put(seed));
        const n = new DataView(x.memory.buffer).getUint32(r, true);
        if (!n) throw new Error("this secret's commitment is not that leaf");
        return get(r + 4, n);
      }),
      /** A person's spend point from their wire key: Poseidon2(W || 3) (zk/membership notes.rs). */
      notePoint: (secretHex) => run((x, put, get) => {
        const o = put(new Uint8Array(32));
        x.shy_note_point(put(fromHex(secretHex)), o);
        return toHex(get(o, 32));
      }),
      /** A note's owner from its address's spend point and its 32-byte KEM tag. */
      noteOwner: (pointHex, tagHex) => run((x, put, get) => {
        if (!HEX32.test(pointHex) || !HEX32.test(tagHex)) throw new Error("a spend point and a tag are 32 bytes of hex");
        const o = put(new Uint8Array(32));
        if (x.shy_note_owner(put(fromHex(pointHex)), put(fromHex(tagHex)), o) !== 0) throw new Error("invalid spend point");
        return toHex(get(o, 32));
      }),
      /** A note's value commitment: Poseidon2(amount limbs, blind) (zk/membership notes.rs). */
      noteValue: (amount, blindHex) => run((x, put, get) => {
        if (!Number.isSafeInteger(amount) || amount < 0 || amount > MAX_NOTE_AMOUNT || !HEX32.test(blindHex)) throw new Error("an amount is 0 to 2^48-1 and a blind 32 bytes of hex");
        const o = put(new Uint8Array(32));
        if (x.shy_note_value(BigInt(amount), put(fromHex(blindHex)), o) !== 0) throw new Error("invalid amount");
        return toHex(get(o, 32));
      }),
      /** A note's nullifier: Poseidon2(nk || tag), nk from the person's wire key (notes.rs v4). */
      noteNullifier: (wireKeyHex, tagHex) => run((x, put, get) => {
        if (!HEX32.test(wireKeyHex) || !HEX32.test(tagHex)) throw new Error("a wire key and a tag are 32 bytes of hex");
        const o = put(new Uint8Array(32));
        x.shy_note_nullifier(put(fromHex(wireKeyHex)), put(fromHex(tagHex)), o);
        return toHex(get(o, 32));
      }),
      /** A note's leaf in the chain's note tree: Poseidon2(owner || value). */
      noteLeaf: (ownerHex, valueHex) => run((x, put, get) => {
        if (!HEX32.test(ownerHex) || !HEX32.test(valueHex)) throw new Error("an owner and a value are 32 bytes of hex");
        const o = put(new Uint8Array(32));
        if (x.shy_note_leaf(put(fromHex(ownerHex)), put(fromHex(valueHex)), o) !== 0) throw new Error("invalid note");
        return toHex(get(o, 32));
      }),
      /** A device's registry leaf bound to its person's spend point: Poseidon2(d || 1 || 1 || P). */
      deviceLeaf: (secretHex, pointHex) => run((x, put, get) => {
        if (!HEX32.test(secretHex) || !HEX32.test(pointHex)) throw new Error("a device secret and a spend point are 32 bytes of hex");
        const o = put(new Uint8Array(32));
        if (x.shy_device_leaf(put(fromHex(secretHex)), put(fromHex(pointHex)), o) !== 0) throw new Error("invalid spend point");
        return toHex(get(o, 32));
      }),
      /**
       * One transfer proof (notes.rs v4): a device registered for the person
       * (its leaf at registryIndex of registry) spends notes the person owns
       * (each at index of notes, the chain's note tree), and the hidden values
       * balance (inputs + mint = outputs + burn). spender: {wireKeyHex,
       * deviceHex, registry, registryIndex, notes}; omit it for a mint.
       * inputs: [{tagHex, amount, blindHex, index}] (0 to 8), outputs:
       * [{amount, blindHex}] (1 to 8).
       */
      proveTransfer: ({ spender, inputs, outputs, mint = 0, burn = 0, msg }) => run((x, put, get) => {
        if (inputs.length > 8 || !outputs?.length || outputs.length > 8) throw new Error("a transfer spends 0 to 8 notes into 1 to 8");
        if (inputs.length && !spender) throw new Error("spending needs the spender");
        const zero = "00".repeat(32);
        const sp = spender || { wireKeyHex: zero, deviceHex: zero, registry: [], registryIndex: 0, notes: [] };
        if (!HEX32.test(sp.wireKeyHex) || !HEX32.test(sp.deviceHex)) throw new Error("a wire key and a device secret are 32 bytes of hex");
        const u64 = (v) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, BigInt(v), true); return b; };
        const ins = new Uint8Array(76 * inputs.length);
        inputs.forEach((i, k) => {
          if (!HEX32.test(i.tagHex) || !HEX32.test(i.blindHex) || !Number.isInteger(i.index) || i.index < 0) throw new Error("a tag and a blind are 32 bytes of hex, and an index the note's place in the tree");
          ins.set(fromHex(i.tagHex), 76 * k); ins.set(u64(i.amount), 76 * k + 32); ins.set(fromHex(i.blindHex), 76 * k + 40);
          new DataView(ins.buffer).setUint32(76 * k + 72, i.index, true);
        });
        const outs = new Uint8Array(40 * outputs.length);
        outputs.forEach((o, k) => {
          if (!HEX32.test(o.blindHex)) throw new Error("a blind is 32 bytes of hex");
          outs.set(u64(o.amount), 40 * k); outs.set(fromHex(o.blindHex), 40 * k + 8);
        });
        const seed = globalThis.crypto.getRandomValues(new Uint8Array(32));
        const r = x.shy_transfer_prove(put(fromHex(sp.wireKeyHex)), put(fromHex(sp.deviceHex)), put(flat(sp.registry)), sp.registry.length, sp.registryIndex,
          put(flat(sp.notes)), sp.notes.length, put(ins), inputs.length, put(outs), outputs.length, BigInt(mint), BigInt(burn), put(msg), msg.length, put(seed));
        const n = new DataView(x.memory.buffer).getUint32(r, true);
        if (!n) throw new Error("no proof: a device not registered for this person, notes not theirs, or values that don't balance");
        return get(r + 4, n);
      }),
      /** nullifiers: hex (none for a mint), notesRoot/registryRoot: hex, outputs: value hex. */
      verifyTransfer: ({ proof, nullifiers = [], notesRoot, registryRoot, outputs, mint = 0, burn = 0, msg }) => run((x, put) => {
        if (nullifiers.length > 8 || !outputs?.length || outputs.length > 8) return false;
        const zero = "00".repeat(32);
        return x.shy_transfer_verify(put(proof), proof.length, put(flat(nullifiers)), nullifiers.length, put(fromHex(notesRoot || zero)), put(fromHex(registryRoot || zero)),
          put(flat(outputs)), outputs.length, BigInt(mint), BigInt(burn), put(msg), msg.length) === 1;
      }),
      verify: ({ proof, root, tag, pollId, msg }) => run((x, put) => {
        const poll = encoder.encode(pollId);
        return x.shy_verify(put(proof), proof.length, put(fromHex(root)), put(fromHex(tag)), put(poll), poll.length, MEMBERSHIP_WEIGHT, put(msg), msg.length) === 1;
      }),
    };
  })();
  if (!wasm) engineOnce = p;
  return p;
}

/** A fresh secret (hex). Keep it with the device's credentials; never send it. */
export function newMembershipSecret() {
  return toHex(globalThis.crypto.getRandomValues(new Uint8Array(32)));
}

/** What a zk cast's proof binds (core state.MembershipBallotMessage): the poll, the ballot key and its nonce. */
export async function membershipBallotMessage(pollId, voterPubHex, nonceHex) {
  return new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", encoder.encode("shyware-membership-ballot-v1\0" + pollId + "\0" + voterPubHex + "\0" + nonceHex)));
}

/** What the device signs to register (or replace) its commitment. */
export const registrationMessage = (op, nonceHex, commitment) => `membership-${op}:${nonceHex}:${commitment}`;

/**
 * Builds a registration envelope {op: "register", data}. keypair/voterPubHex:
 * a key the enclave attested for registrationScope(commitment); enrollment:
 * its {identity_hash, idv_attestation_sig}. pointHex: on a wire tenant, the
 * person's spend point (notesClient.js wireKeys): the leaf registered is then
 * the device's leaf bound to that person, deviceLeaf(secret, point), so the
 * device can spend the person's notes and nothing else's.
 */
export async function buildRegistration({ secretHex, pointHex, keypair, voterPubHex, enrollment, beacon, engine }) {
  const op = "register";
  if (!HEX32.test(secretHex || "")) throw new Error("secretHex is 32 bytes of hex");
  if (!KEY_HEX.test(voterPubHex || "")) throw new Error("voterPubHex must be a 1952-byte ML-DSA-65 key in hex");
  const beaconHash = String(beacon?.hash || "").toLowerCase();
  if (!HEX32.test(beaconHash)) throw new Error("beacon {hash, height} is required");
  const e = engine || (await membershipEngine());
  const commitment = pointHex ? await e.deviceLeaf(secretHex, pointHex) : await e.commitment(secretHex);
  const nonce = toHex(globalThis.crypto.getRandomValues(new Uint8Array(32)));
  const sig = await keypair.sign(encoder.encode(registrationMessage(op, nonce, commitment)));
  return {
    op,
    data: {
      scoping_id: "registry", commitment, voter_pub_key: voterPubHex, voter_sig: toBase64(sig),
      identity_hash: enrollment.identity_hash, idv_attestation_sig: enrollment.idv_attestation_sig,
      submission_nonce: nonce, beacon_block_hash: beaconHash, beacon_block_height: Number(beacon.height),
    },
  };
}

/**
 * The proof for one zk cast. registry: the ledger's /membership ({root,
 * leaves}); the device reads every leaf, so it never names its own. Returns
 * {root, tag, proof (base64)} for the envelope's data.membership.
 */
export async function proveMembership({ secretHex, registry, pollId, voterPubHex, nonce, engine }) {
  const e = engine || (await membershipEngine());
  const leaves = registry?.leaves || [];
  const mine = await e.commitment(secretHex);
  const index = leaves.indexOf(mine);
  if (index < 0) throw Object.assign(new Error("this device's commitment is not registered (yet)"), { code: "not_registered" });
  const root = await e.root(leaves);
  if (registry.root && registry.root !== root) throw new Error("the registry changed while reading it; read it again");
  const proof = await e.prove({ secretHex, leaves, index, pollId, msg: await membershipBallotMessage(pollId, voterPubHex, nonce) });
  return { root, tag: await e.tag(secretHex, pollId), proof: toBase64(proof) };
}

/** Whether this secret's leaf is in the registry (a device checks its registration landed as sent); pointHex as for buildRegistration. */
export async function isRegistered({ secretHex, pointHex, registry, engine }) {
  const e = engine || (await membershipEngine());
  return (registry?.leaves || []).includes(pointHex ? await e.deviceLeaf(secretHex, pointHex) : await e.commitment(secretHex));
}

async function postTx(fetchImpl, url, text, what) {
  const posted = await fetchImpl(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: text });
  const body = await posted.json().catch(() => ({}));
  if (!posted.ok || body.ok === false) throw Object.assign(new Error(body.error || `the ledger refused the ${what}`), { status: posted.status });
  return body;
}

async function enclaveJSON(enclave, path, body, notFound) {
  const r = await enclave(path, body);
  const text = await r.text();
  if (r.status === 404) throw Object.assign(new Error(notFound.message), { code: notFound.code });
  if (!r.ok) { let e = {}; try { e = JSON.parse(text || "{}"); } catch {} throw Object.assign(new Error(e.error || `the enclave refused: ${path}`), { status: r.status, code: e.code }); }
  return text;
}

/**
 * Suspends devices in a tenant's member registry (core protocol/registry
 * Suspend, tx 17, reason "owner"): they stay registered and stop counting,
 * so they prove under no later root, until reinstated. suspend: the
 * commitments to suspend; keep: suspend every registration of the person
 * except these (after a theft, keep this device's). proof: the tenant's
 * identity source, as for registering ({id_token} on sign-in tenants, a Didit
 * device proof on Didit tenants, MAC'd for scope "<tenant>/membership/registry").
 * Only the enclave can tell which registrations are the person's. The relay's
 * device memory is the other trigger (a tripped key bound with bindDevice).
 *
 * enclave(path, body) -> Response: how this app reaches the enclave (its OHTTP
 * client or its relay). The enclave answers the signed tx, posted as is to
 * txUrl (a consumer server's twoListRoutes core membership POST
 * <prefix>/suspend, which forwards it) or else the ledger API's
 * /v1/<tenant>/members/tx. Returns {suspended, height}.
 */
export async function suspendDevices({ enclave, apiBase, txUrl, ledger, tenant, suspend, keep, proof = {}, fetchImpl = globalThis.fetch }) {
  if ((suspend === undefined) === (keep === undefined)) throw new Error("name the devices to suspend, or the ones to keep");
  const list = suspend ?? keep;
  if (!Array.isArray(list) || list.some((c) => !HEX32.test(c || "")) || (suspend !== undefined && !list.length)) throw new Error("commitments are 32 bytes of hex");
  const text = await enclaveJSON(enclave, "/membership/suspend", { ...proof, ledger, tenant, ...(suspend !== undefined ? { suspend } : { keep }) },
    { message: "none of these registrations are yours, or they're already suspended", code: "not_owner" });
  const signed = JSON.parse(text);
  if (signed.type !== 17) throw new Error("the enclave returned an unexpected transaction");
  const body = await postTx(fetchImpl, txUrl || `${String(apiBase).replace(/\/$/, "")}/v1/${tenant}/members/tx`, text, "suspension");
  return { suspended: signed.data.commitments, height: body.height };
}

/**
 * Reinstates the person's suspended devices (core protocol/registry Reinstate,
 * tx 19), whoever or whatever suspended them: the enclave signs after the
 * person's identity check (proof as for suspendDevices; on Didit tenants a
 * fresh scan), the tenant's RA co-signs the same message once (raUrl: its
 * <prefix>/membership-reinstate), and the tx goes to txUrl (twoListRoutes
 * POST <prefix>/reinstate) or the ledger API. reinstate: the commitments;
 * keep: every suspended one of the person's except these. Returns {reinstated, height}.
 */
export async function reinstateDevices({ enclave, raUrl, apiBase, txUrl, ledger, tenant, reinstate, keep, proof = {}, fetchImpl = globalThis.fetch }) {
  if ((reinstate === undefined) === (keep === undefined)) throw new Error("name the devices to reinstate, or the ones to leave");
  const list = reinstate ?? keep;
  if (!Array.isArray(list) || list.some((c) => !HEX32.test(c || "")) || (reinstate !== undefined && !list.length)) throw new Error("commitments are 32 bytes of hex");
  if (!raUrl) throw new Error("raUrl: the tenant RA's <prefix>/membership-reinstate");
  const gate = JSON.parse(await enclaveJSON(enclave, "/membership/reinstate", { ...proof, ledger, tenant, ...(reinstate !== undefined ? { reinstate } : { keep }) },
    { message: "none of these registrations are yours and suspended", code: "not_suspended" }));
  const cosigned = await fetchImpl(raUrl, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(gate) });
  const ra = await cosigned.json().catch(() => ({}));
  if (!cosigned.ok || typeof ra.reconciliation_signature !== "string") throw Object.assign(new Error(ra.error || "the reconciling authority refused"), { status: cosigned.status, code: ra.code });
  const tx = { type: 19, data: { reinstatement: gate.reinstatement, reconciliation_signature: ra.reconciliation_signature }, signature: gate.signature };
  const body = await postTx(fetchImpl, txUrl || `${String(apiBase).replace(/\/$/, "")}/v1/${tenant}/members/tx`, JSON.stringify(tx), "reinstatement");
  return { reinstated: gate.reinstatement.commitments, height: body.height };
}

/**
 * Binds this device's App Attest key to its registry leaf at the enclave, so
 * the relay's device memory can suspend the leaf when the key trips.
 * keyToken: {key_token, key_token_sig} from the relay's POST
 * /v1/<tenant>/attest/key-token (or twoListRoutes <prefix>/attest/key-token)
 * under the key's assertion; commitment: this device's leaf; proof as for
 * suspendDevices. Send it over the enclave's OHTTP: the relay never sees the
 * leaf next to the key. One binding per key. Returns {bound: true}.
 */
export async function bindDevice({ enclave, ledger, tenant, commitment, keyToken, proof = {} }) {
  if (!HEX32.test(commitment || "")) throw new Error("commitment is 32 bytes of hex");
  if (typeof keyToken?.key_token !== "string" || typeof keyToken?.key_token_sig !== "string") throw new Error("keyToken: the relay's {key_token, key_token_sig}");
  return JSON.parse(await enclaveJSON(enclave, "/membership/bind", { ...proof, ledger, tenant, commitment, ...keyToken },
    { message: "that registration isn't yours", code: "not_owner" }));
}
