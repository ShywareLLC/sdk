import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { createRequire } from "node:module";

import {
  addressId, addressRequestMessage, buildMint, buildPay, deviceLeaf, fetchWireKey, findMyNotes, newDeviceSecret, noteId, noteOwner, notesMessage,
  noteValue, outputsHash, payTo, planPayment, planRedemption, transferMessage, receiveScope, requestReceiveAddress, signAsAuthority, tagFromSecret,
  wireKeyFromHalves, wireKeys,
} from "../clients/utilities/notesClient.js";
import { generateKey } from "../clients/utilities/mldsa.js";
import { buildRegistration, isRegistered, membershipEngine } from "../clients/utilities/membership.js";
import { mldsaKey } from "./_mldsa.mjs";

const require = createRequire(import.meta.url);
const { mountTwoListRoutes } = require("../adapters/server/twoListRoutes.cjs");
const { createReconcilingAuthority, mountWireHalfRoute, wireTicketMessage } = require("../adapters/server/reconcilingAuthority.cjs");

const sha = (v) => crypto.createHash("sha256").update(v).digest("hex");
const enclave = crypto.generateKeyPairSync("ml-dsa-65");
const enclavePubHex = mldsaKey.rawPublicHex(enclave.publicKey);
const beacon = { hash: "ab".repeat(32), height: 41 };
const TENANT = "oneway";

// Pinned from this SDK; sdk-ios and sdk-android derive the same keys from W = 07*32
// (first 8 bytes of sha256 of each public key).
const WIRE_VECTORS = { kemPub: "8d71ce49d35933e2", addressPub: "a876cb503fad37df" };

// The enclave's /notes/address, as notesPublication.cjs answers it (holder sealing elided, but
// deterministic per person, as the enclave's is).
function fakeEnclave(calls = []) {
  return async (url, init) => {
    const body = JSON.parse(init.body);
    calls.push({ url, body });
    const address = { tenant: body.tenant, kem_pub: body.kem_pub, spend_point: body.spend_point, holder: Buffer.from(sha("holder:" + body.identity_hash), "hex").toString("base64") };
    const msg = crypto.createHash("sha256").update(`shynotes-address-v4\0${address.tenant}\0${address.kem_pub}\0${address.spend_point}\0${address.holder}`).digest();
    return new Response(JSON.stringify({ ...address, sig: crypto.sign(null, msg, enclave.privateKey).toString("base64") }), { status: 200 });
  };
}

// The enclave's /notes/wire (notesPublication.cjs wireHalf + wireTicket), keyed per person.
const enclaveSeed = crypto.randomBytes(32);
function wireEnclave(person, seen = []) {
  return async (path, body) => {
    seen.push({ path, body });
    const half = crypto.createHmac("sha256", enclaveSeed).update(`${body.tenant}\0${person}`).digest("hex");
    const t = { contract: "shynotes-wire-ticket-v1", tenant: body.tenant, person: crypto.createHmac("sha256", enclaveSeed).update(`ticket\0${body.tenant}\0${person}`).digest("hex"),
      kem_pub: body.kem_pub, expires_at: Math.floor(Date.now() / 1000) + 300 };
    return new Response(JSON.stringify({ half, ticket: { ...t, sig: crypto.sign(null, wireTicketMessage(t), enclave.privateKey).toString("base64") } }), { status: 200 });
  };
}

// The RA's store (CockroachDB in production), in memory.
function memoryDb() {
  const rows = new Map();
  return { rows, query: async (sql, params = []) => {
    if (/^CREATE/.test(sql.trim())) return { rows: [] };
    if (/INSERT INTO \w+_wire/.test(sql)) { const k = params[0] + "|" + params[1]; if (!rows.has(k)) rows.set(k, params[2]); return { rows: [] }; }
    if (/SELECT half FROM \w+_wire/.test(sql)) { const h = rows.get(params[0] + "|" + params[1]); return { rows: h ? [{ half: h }] : [] }; }
    return { rows: [] };
  } };
}
const db = memoryDb();
const ra = createReconcilingAuthority({ db, tenant: TENANT, core: "notes", enclavePubKeyHex: enclavePubHex });

async function person(name) {
  const keys = await fetchWireKey({ enclave: wireEnclave(sha(name)), raHalf: (ticket) => ra.wireHalf({ ticket }), ledger: "community", tenant: TENANT, proof: { id_token: "t" } });
  const address = await requestReceiveAddress({ gateBase: "https://enclave", ledger: "community", tenant: TENANT, keys,
    enrollment: { identity_hash: sha(name), idv_attestation_sig: "c2ln" }, fetchImpl: fakeEnclave() });
  return { keys, address, devices: {} };
}

// The chain: append-only records, the note tree (transfer then output order), the registry.
function chain() {
  return { submissions: [], tree: [], nullifiers: [], registry: [] };
}
async function register(c, who, label) {
  const secret = newDeviceSecret();
  c.registry.push(await deviceLeaf(secret, who.keys));
  who.devices[label] = secret;
  return secret;
}
async function publishOutputs(c, envelope) {
  const e = await membershipEngine();
  for (const [i, o] of envelope.data.outputs.entries()) {
    c.submissions.push({ submission_id: await noteId(envelope.data.beacon_block_hash, envelope.data.submission_nonce, i), payload: { commitment: o.commitment, amount_ct: o.amount_ct, kem_ct: o.kem_ct }, owner_hash: o.owner_hash });
    c.tree.push(await e.noteLeaf(o.owner_hash, o.commitment));
  }
  c.nullifiers.push(...(envelope.data.nullifiers || []));
}
const view = (c) => ({ tree: { leaves: c.tree }, nullifiers: c.nullifiers });
const regOf = (c) => ({ leaves: c.registry });
async function mintTo(c, who, amounts) {
  const outputs = [];
  for (const a of amounts) outputs.push(await payTo(who.address, a));
  const { envelope } = await buildMint({ tenant: TENANT, assetId: "usd", beacon, issuanceId: crypto.randomBytes(32).toString("hex"), outputs, authorityKey: await generateKey() });
  await publishOutputs(c, envelope);
  return envelope;
}

test("cross-platform vectors: wire key, its keys, owners, nullifiers and messages", async () => {
  const w = await wireKeyFromHalves("07".repeat(32), "09".repeat(32));
  assert.equal(w, sha(Buffer.concat([Buffer.from("shynotes-wire-key-v1\0"), Buffer.alloc(32, 7), Buffer.alloc(32, 9)])));
  const keys = await wireKeys("07".repeat(32));
  assert.equal(keys.spendPointHex, "cb4c62575402824c8212726f02a3f26119ce001f54211a5fd9dd4c0b5cbcb04b");
  assert.equal(keys.kemPubHex.length, 2368);
  assert.equal(sha(Buffer.from(keys.kemPubHex, "hex")).slice(0, 16), WIRE_VECTORS.kemPub);
  assert.equal(sha(Buffer.from(keys.addressPubHex, "hex")).slice(0, 16), WIRE_VECTORS.addressPub);
  assert.equal(await tagFromSecret(new Uint8Array(32)), sha(Buffer.concat([Buffer.from("shynotes-tag-v1\0"), Buffer.alloc(32)])));
  const e = await membershipEngine();
  assert.equal(await noteOwner(keys.spendPointHex, "09".repeat(32)), "d6b1372c8724b91ff4f3ce172fdf90233961d45bae92e8646a618a17dbe9f41c");
  assert.equal(await e.noteNullifier("07".repeat(32), "09".repeat(32)), "6ea3e36dbd037243e56a5228093be91e9712ce5cc74ee2617c02345aa3a78354");
  assert.equal(await deviceLeaf("08".repeat(32), keys), "daedea52df36556e5663b238ae34b1123b026f30e449f94740debb0c8ad82574");
  // The chain's outputs hash and transfer message (core shynotes TestTransferVectors).
  const note = { owner_hash: sha("o"), commitment: sha("v"), amount_ct: Buffer.alloc(8).toString("base64"), kem_ct: Buffer.alloc(1088).toString("base64") };
  assert.equal(await outputsHash([note]), "1d7ce44a828e5e39d630eb64b3752f858f96e3506f40f6928a287f29ae4ca877");
  const msg = await transferMessage({ op: "pay", data: { scoping_id: "usd", submission_nonce: sha("n"), beacon_block_hash: sha("b"), nullifiers: [sha("i")], notes_root: sha("nr"), registry_root: sha("rr"), outputs: [note] } });
  assert.equal(Buffer.from(msg).toString("hex"), "812fc2f2f9efc67a310d7d37e5964294a398729435913abcf1cc2eafec69b6b2");
  assert.equal(await noteId(sha("b"), sha("n"), 1), "58a8cf0cb97d7b305556134fb8e0aec038f16e15e570b6da635f6ffd0b0ae44b");
  assert.equal(await noteValue(1234, "07".repeat(32)), "d55b4479d0c8d4742eba2a160a95216f8c179405ce37ba1bfeaab0672d08115e");
});

test("the wire key comes from two halves on every sign-in; neither party alone has it", async () => {
  const seen = [];
  const raHalves = [];
  const raHalf = async (ticket) => { const r = await ra.wireHalf({ ticket }); raHalves.push(r); return r; };
  const a = await fetchWireKey({ enclave: wireEnclave(sha("alice"), seen), raHalf, ledger: "community", tenant: TENANT, proof: { id_token: "t" } });
  const b = await fetchWireKey({ enclave: wireEnclave(sha("alice"), seen), raHalf, ledger: "community", tenant: TENANT, proof: { id_token: "t" } });
  assert.equal(a.wireKeyHex, b.wireKeyHex, "the same person gets the same wire key on another device");
  assert.equal(a.kemPubHex, b.kemPubHex);
  assert.notEqual(seen[0].body.kem_pub, seen[1].body.kem_pub, "a fresh one-time key per request");
  const other = await fetchWireKey({ enclave: wireEnclave(sha("bob")), raHalf, ledger: "community", tenant: TENANT });
  assert.notEqual(other.wireKeyHex, a.wireKeyHex);
  const halves = [...db.rows.values()];
  assert.ok(halves.length >= 2, "the RA keeps one half per person, in its store");
  assert.ok(!halves.includes(a.wireKeyHex));
  assert.ok(!halves.some((h) => JSON.stringify(raHalves).includes(h)), "the RA's half crosses only sealed");
  // A ticket the enclave didn't sign, an expired one, another tenant's.
  const res = await wireEnclave(sha("alice"))("/notes/wire", { tenant: TENANT, kem_pub: "ab".repeat(1184) });
  const { ticket } = await res.json();
  await assert.rejects(ra.wireHalf({ ticket: { ...ticket, person: "cd".repeat(32) } }), /isn't the enclave's/);
  await assert.rejects(ra.wireHalf({ ticket: { ...ticket, expires_at: 1 } }), /expired/);
  await assert.rejects(ra.wireHalf({ ticket: { ...ticket, tenant: "vaults" } }), /Invalid wire ticket/);
  // A half sealed to another device's key doesn't open here.
  await assert.rejects(fetchWireKey({ enclave: wireEnclave(sha("alice")), raHalf: async () => ra.wireHalf({ ticket }), ledger: "community", tenant: TENANT }), /didn't open/);
  // The route serves it without asking who is signed in.
  const app = routes();
  mountWireHalfRoute(app, { ra, prefix: "/api/notes" });
  assert.equal(app.handler("POST", "/api/notes/wire-half").length, 1, "no sign-in middleware");
  assert.equal((await call(app.handler("POST", "/api/notes/wire-half"), { ticket })).status, 200);
});

test("one address per person, the same on every device", async () => {
  const calls = [];
  const keys = await wireKeys(crypto.randomBytes(32).toString("hex"));
  const enrollment = { identity_hash: sha("carol"), idv_attestation_sig: "c2ln" };
  const one = await requestReceiveAddress({ gateBase: "https://enclave", ledger: "community", tenant: TENANT, keys, enrollment, fetchImpl: fakeEnclave(calls) });
  const two = await requestReceiveAddress({ gateBase: "https://enclave", ledger: "community", tenant: TENANT, keys: await wireKeys(keys.wireKeyHex), enrollment, fetchImpl: fakeEnclave(calls) });
  assert.equal(await addressId(one), await addressId(two));
  assert.equal(calls[0].url, "https://enclave/notes/address");
  assert.equal(receiveScope(TENANT), "oneway/notes/receive");
  assert.ok(mldsaKey.verify(keys.addressPubHex, addressRequestMessage(TENANT, keys.kemPubHex, keys.spendPointHex), calls[0].body.proof));
  assert.ok(!("spend_pub" in one), "the address names no device key");
  assert.ok(!JSON.stringify(calls).includes(keys.wireKeyHex), "the wire key never leaves the device");
  assert.equal(await addressId(one), sha(`shynotes-address-v4\0oneway\0${one.kem_pub}\0${one.spend_point}\0${one.holder}`));
});

test("a device registers its own leaf bound to the person", async () => {
  const alice = await person("alice");
  const d = newDeviceSecret();
  const scopeKey = await generateKey();
  const reg = await buildRegistration({ secretHex: d, pointHex: alice.keys.spendPointHex, keypair: scopeKey, voterPubHex: scopeKey.publicKeyHex,
    enrollment: { identity_hash: sha("x"), idv_attestation_sig: "c2ln" }, beacon });
  assert.equal(reg.data.commitment, await deviceLeaf(d, alice.keys));
  assert.ok(await isRegistered({ secretHex: d, pointHex: alice.keys.spendPointHex, registry: { leaves: [reg.data.commitment] } }));
  assert.ok(!(await isRegistered({ secretHex: d, registry: { leaves: [reg.data.commitment] } })), "not a voting leaf");
  assert.ok(!JSON.stringify(reg).includes(alice.keys.spendPointHex) && !JSON.stringify(reg).includes(d), "the leaf hides the device secret and the person");
});

test("a payee finds what it was paid; spent notes drop out; no one else reads it", async () => {
  const c = chain();
  const alice = await person("alice"), bob = await person("bob");
  await mintTo(c, alice, [25]);
  await mintTo(c, bob, [5]);
  const records = { submissions: c.submissions };
  const mine = await findMyNotes(records, alice.keys, view(c));
  assert.deepEqual(mine.map((m) => [m.amount, m.index]), [[25, 0]]);
  assert.equal((await findMyNotes(records, bob.keys, view(c)))[0].amount, 5);
  const json = JSON.stringify(records);
  assert.ok(!json.includes(alice.keys.spendPointHex) && !json.includes('"amount"'), "the ledger shows no spend point and no amount");
  assert.equal((await findMyNotes(records, alice.keys, { ...view(c), nullifiers: [mine[0].nullifier] })).length, 0, "a spent note drops out");
  await assert.rejects(findMyNotes(records, alice.keys), /note tree/);
  // A note whose masked amount doesn't open its commitment can't be spent: skipped.
  const lie = structuredClone(c.submissions[0]);
  lie.payload.amount_ct = Buffer.alloc(8, 1).toString("base64");
  assert.equal((await findMyNotes({ submissions: [lie] }, alice.keys, view(c))).length, 0);
});

test("pay: nullifiers and roots, no input ids; any registered device of the person; the adapter's checks", async () => {
  const c = chain();
  const alice = await person("alice"), bob = await person("bob");
  await register(c, alice, "phone"); await register(c, alice, "laptop"); await register(c, bob, "phone");
  await mintTo(c, alice, [60, 30]);
  const mine = await findMyNotes({ submissions: c.submissions }, alice.keys, view(c));
  const plan = await planPayment({ mine, amount: 70, payee: bob.address, changeAddress: alice.address });
  assert.equal(plan.spend.length, 2);
  assert.deepEqual(plan.outputs.map((o) => o.opening.amount), [70, 20]);
  await assert.rejects(planPayment({ mine, amount: 91, payee: bob.address, changeAddress: alice.address }), /insufficient/);

  const payFrom = (keys, device, outputs = plan.outputs) => buildPay({ assetId: "usd", beacon, keys, deviceSecretHex: device, registry: regOf(c), tree: { leaves: c.tree }, spend: plan.spend, outputs });
  const { envelope, noteIds } = await payFrom(alice.keys, alice.devices.phone);
  assert.equal(noteIds[0], await noteId(envelope.data.beacon_block_hash, envelope.data.submission_nonce, 0));
  const e = await membershipEngine();
  assert.deepEqual(envelope.data.nullifiers, mine.slice(0, 2).map((m) => m.nullifier));
  assert.equal(envelope.data.notes_root, await e.root(c.tree));
  assert.equal(envelope.data.registry_root, await e.root(c.registry));
  const json = JSON.stringify(envelope);
  for (const leak of [...mine.map((m) => m.note.submission_id), ...mine.map((m) => m.note.owner_hash), alice.keys.wireKeyHex, alice.devices.phone, '"amount"', '"blind"', '"inputs"']) {
    assert.ok(!json.includes(leak), "no spend graph and no opening: " + leak.slice(0, 10));
  }
  // The chain verifies with nullifiers, roots, output values and the message.
  const msg = await transferMessage(envelope);
  const proof = Buffer.from(envelope.data.proof, "base64");
  const vals = envelope.data.outputs.map((o) => o.commitment);
  const v = (over = {}) => e.verifyTransfer({ proof, nullifiers: envelope.data.nullifiers, notesRoot: envelope.data.notes_root, registryRoot: envelope.data.registry_root, outputs: vals, msg, ...over });
  assert.ok(await v());
  assert.ok(!(await v({ nullifiers: envelope.data.nullifiers.slice(0, 1) })), "bound to every nullifier");
  assert.ok(!(await v({ registryRoot: sha("other") })), "bound to the registry root");
  assert.ok(!(await v({ notesRoot: sha("other") })), "bound to the note tree");
  assert.ok(!(await v({ outputs: [...vals].reverse() })), "bound to the outputs' values");
  assert.ok(!(await v({ burn: 1 })), "bound to the burn");
  // The laptop pays from the same notes; value from nothing has no proof.
  assert.ok((await payFrom(alice.keys, alice.devices.laptop)).envelope.data.proof);
  await assert.rejects(payFrom(alice.keys, alice.devices.phone, [await payTo(bob.address, 91)]), /no proof/);
  // Bob's device can't spend alice's notes, and an unregistered (or suspended) device can't spend at all.
  await assert.rejects(payFrom(bob.keys, bob.devices.phone), /no proof/);
  await assert.rejects(payFrom(alice.keys, newDeviceSecret()), (err) => err.code === "not_registered");

  // The server adapter forwards a proven payment and refuses tampering.
  const forwarded = [];
  const app = routes();
  mountTwoListRoutes(app, { tenant: TENANT, core: "notes", authorityPubKeyHex: enclavePubHex, prefix: "/api/notes",
    fetchImpl: async (url, init = {}) => { forwarded.push({ url, body: init.body && JSON.parse(init.body) }); return new Response(JSON.stringify({ queued: true, note_ids: noteIds }), { status: 202 }); } });
  const submit = app.handler("POST", "/api/notes/submit");
  assert.equal((await call(submit, envelope)).status, 202);
  assert.equal(forwarded[0].url, "http://127.0.0.1:8095/v1/oneway/notes/submit");
  const tamper = (fn) => { const x = structuredClone(envelope); fn(x.data); return x; };
  assert.equal((await call(submit, tamper((d) => delete d.proof))).status, 403, "a payment without its transfer proof");
  assert.equal((await call(submit, tamper((d) => { d.outputs[0].amount = 70; }))).status, 403, "an opening never leaves the payer");
  assert.equal((await call(submit, tamper((d) => { d.outputs[0].address = { ...d.outputs[0].address, sig: d.outputs[1].address.sig }; }))).status, 403, "an address the gate did not issue");
  assert.equal((await call(submit, tamper((d) => { d.inputs = [{ note_id: sha("i") }]; }))).status, 403, "no input ids");
  assert.equal((await call(submit, tamper((d) => { d.nullifiers = []; }))).status, 403, "a pay names its nullifiers");
  assert.equal((await call(submit, tamper((d) => { delete d.registry_root; }))).status, 403, "and its registry root");
  assert.equal((await call(submit, { op: "recover", data: envelope.data })).status, 400, "no recover op");
  assert.equal(forwarded.length, 1);
  for (const q of ["tree", "nullifiers"]) {
    await call(app.handler("GET", `/api/notes/${q}/:scopingId`), undefined, { scopingId: "usd" });
    assert.equal(forwarded.at(-1).url, `http://127.0.0.1:8095/v1/oneway/notes/query/${q}/usd`);
  }
  await call(app.handler("GET", "/api/notes/registry"));
  assert.equal(forwarded.at(-1).url, "http://127.0.0.1:8095/v1/oneway/members/query/registry");
});

test("mint proves its public total; a redemption burns it with the authority's co-signature", async () => {
  const c = chain();
  const alice = await person("alice");
  await register(c, alice, "phone");
  const authority = await generateKey();
  const minted = [await payTo(alice.address, 60), await payTo(alice.address, 40)];
  const { envelope } = await buildMint({ tenant: TENANT, assetId: "usd", beacon, issuanceId: "0a".repeat(32), outputs: minted, authorityKey: authority });
  assert.equal(envelope.op, "mint");
  assert.ok(!("nullifiers" in envelope.data) && !("notes_root" in envelope.data), "a mint names no nullifier or root");
  assert.ok(mldsaKey.verify(authority.publicKeyHex, await notesMessage(TENANT, envelope), envelope.data.authority_sig));
  const e = await membershipEngine();
  const mproof = Buffer.from(envelope.data.proof, "base64");
  const outs = envelope.data.outputs.map((o) => o.commitment);
  assert.ok(await e.verifyTransfer({ proof: mproof, outputs: outs, mint: 100, msg: await transferMessage(envelope) }));
  assert.ok(!(await e.verifyTransfer({ proof: mproof, outputs: outs, mint: 101, msg: await transferMessage(envelope) })), "the issuance's amount");
  await publishOutputs(c, envelope);

  const mine = await findMyNotes({ submissions: c.submissions }, alice.keys, view(c));
  const plan = await planRedemption({ mine, amount: 100, changeAddress: alice.address });
  assert.deepEqual(plan.outputs.map((o) => o.opening.amount), [0], "a whole redemption leaves a zero note");
  const burn = await buildPay({ assetId: "usd", beacon, keys: alice.keys, deviceSecretHex: alice.devices.phone, registry: regOf(c), tree: { leaves: c.tree },
    burn: "0b".repeat(32), burnAmount: 100, spend: plan.spend, outputs: plan.outputs });
  await signAsAuthority(TENANT, burn.envelope, authority);
  assert.ok(mldsaKey.verify(authority.publicKeyHex, await notesMessage(TENANT, burn.envelope), burn.envelope.data.authority_sig));
  const d = burn.envelope.data;
  assert.ok(await e.verifyTransfer({ proof: Buffer.from(d.proof, "base64"), nullifiers: d.nullifiers, notesRoot: d.notes_root, registryRoot: d.registry_root,
    outputs: d.outputs.map((o) => o.commitment), burn: 100, msg: await transferMessage(burn.envelope) }), "the co-signature does not change what the holder proved");
});

// A minimal Express stand-in.
function routes() {
  const table = new Map();
  const add = (method) => (path, ...handlers) => table.set(method + " " + path, handlers);
  return { get: add("GET"), post: add("POST"), handler: (method, path) => table.get(method + " " + path) };
}

async function call(handlers, body, params = {}) {
  return new Promise((resolve) => {
    const res = { statusCode: 200, headers: {}, set(k, v) { this.headers[k] = v; return this; }, status(c) { this.statusCode = c; return this; },
      json(b) { resolve({ status: this.statusCode, body: b }); return this; }, send(b) { resolve({ status: this.statusCode, body: b }); return this; },
      type() { return this; }, end() { resolve({ status: this.statusCode }); return this; } };
    const req = { body, params };
    const run = (i) => handlers[i](req, res, () => run(i + 1));
    run(0);
  });
}
