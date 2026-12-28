import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { createRequire } from "node:module";

import {
  addressId, addressRequestMessage, buildMint, buildPay, createReceiveKeys, findMyNotes, noteId, noteOwner, notesMessage,
  noteValue, outputsHash, payTo, planPayment, planRedemption, transferMessage, receiveKeysFromSeeds, receiveScope, requestReceiveAddress, signAsAuthority, tagFromSecret,
} from "../clients/utilities/notesClient.js";
import { generateKey } from "../clients/utilities/mldsa.js";
import { membershipEngine } from "../clients/utilities/membership.js";
import { mldsaKey } from "./_mldsa.mjs";

const require = createRequire(import.meta.url);
const { mountTwoListRoutes } = require("../adapters/server/twoListRoutes.cjs");

const sha = (v) => crypto.createHash("sha256").update(v).digest("hex");
const enclave = crypto.generateKeyPairSync("ml-dsa-65");
const enclavePubHex = mldsaKey.rawPublicHex(enclave.publicKey);
const beacon = { hash: "ab".repeat(32), height: 41 };

// The enclave's /notes/address, as notesPublication.cjs answers it (holder sealing elided).
function fakeEnclave(calls = []) {
  return async (url, init) => {
    const body = JSON.parse(init.body);
    calls.push({ url, body });
    const address = { tenant: body.tenant, kem_pub: body.kem_pub, spend_pub: body.spend_pub, spend_point: body.spend_point, holder: crypto.randomBytes(60).toString("base64") };
    const msg = crypto.createHash("sha256").update(`shynotes-address-v2\0${address.tenant}\0${address.kem_pub}\0${address.spend_pub}\0${address.spend_point}\0${address.holder}`).digest();
    return new Response(JSON.stringify({ ...address, sig: crypto.sign(null, msg, enclave.privateKey).toString("base64") }), { status: 200 });
  };
}

async function holder(name, calls) {
  const keys = await createReceiveKeys();
  const address = await requestReceiveAddress({ gateBase: "https://enclave", ledger: "community", tenant: "oneway", keys,
    enrollment: { identity_hash: sha(name), idv_attestation_sig: "c2ln" }, fetchImpl: fakeEnclave(calls) });
  return { keys, address };
}

// A note on the ledger as the gate publishes it (payTo's output half).
const published = ({ output }, id) => ({ submission_id: id, payload: { commitment: output.commitment, amount_ct: output.amount_ct, kem_ct: output.kem_ct }, owner_hash: output.owner_hash });
const valuesOf = (outputs) => outputs.map((o) => o.commitment);

test("cross-platform vectors: receive keys from fixed seeds", async () => {
  const keys = await receiveKeysFromSeeds({ spendSeedHex: "07".repeat(32), kemSeedHex: "07".repeat(64) });
  assert.equal(sha(Buffer.from(keys.spendPubHex, "hex")).slice(0, 8), "d3a1e51e", "same ML-DSA-65 vector as every SDK");
  assert.equal(keys.kemPubHex.length, 2368);
  // The same vector pins sdk-ios (CryptoKit / noble) and sdk-android (BouncyCastle).
  assert.equal(sha(Buffer.from(keys.kemPubHex, "hex")), "c12e9e39db6758fc2ba63a638785b04f8efe3d7df23ba09803b4e39ba2fbc707");
  assert.equal(await tagFromSecret(new Uint8Array(32)), sha(Buffer.concat([Buffer.from("shynotes-tag-v1\0"), Buffer.alloc(32)])));
  // Spend point and owner (Poseidon2), pinned by the crate and core.
  const engine = await membershipEngine();
  const point = await engine.notePoint("07".repeat(32));
  assert.equal(point, "cb4c62575402824c8212726f02a3f26119ce001f54211a5fd9dd4c0b5cbcb04b");
  assert.equal(await noteOwner(point, "09".repeat(32)), "d6b1372c8724b91ff4f3ce172fdf90233961d45bae92e8646a618a17dbe9f41c");
  assert.equal(keys.spendSecretHex, sha(Buffer.concat([Buffer.from("shynotes-spend-secret-v1\0"), Buffer.alloc(32, 7)])));
  // The chain's outputs hash and transfer message (core shynotes TestTransferVectors).
  const note = { owner_hash: sha("o"), commitment: sha("v"), amount_ct: Buffer.alloc(8).toString("base64"), kem_ct: Buffer.alloc(1088).toString("base64") };
  assert.equal(await outputsHash([note]), "1d7ce44a828e5e39d630eb64b3752f858f96e3506f40f6928a287f29ae4ca877");
  const msg = await transferMessage({ op: "pay", data: { scoping_id: "usd", submission_nonce: sha("n"), beacon_block_hash: sha("b"), inputs: [{ note_id: sha("i") }], outputs: [note] } });
  assert.equal(Buffer.from(msg).toString("hex"), "266d496c59c76bcd1b08b0cd8b2d224cf6a493c4bbf4fcfd72a2e676afb2a1dd");
  assert.equal(await noteId(sha("b"), sha("n"), 1), "58a8cf0cb97d7b305556134fb8e0aec038f16e15e570b6da635f6ffd0b0ae44b");
  // The value commitment (zk/membership golden vector).
  assert.equal(await noteValue(1234, "07".repeat(32)), "d55b4479d0c8d4742eba2a160a95216f8c179405ce37ba1bfeaab0672d08115e");
  assert.equal(await noteId("11".repeat(32), "22".repeat(32), 1), sha(Buffer.concat([Buffer.alloc(32, 0x11), Buffer.alloc(32, 0x22), Buffer.from([0, 0, 0, 1])])));
});

test("an address request proves the spend key chose the receive key", async () => {
  const calls = [];
  const { keys, address } = await holder("alice", calls);
  const sent = calls[0].body;
  assert.equal(calls[0].url, "https://enclave/notes/address");
  assert.equal(receiveScope("oneway"), "oneway/notes/receive");
  assert.ok(mldsaKey.verify(keys.spendPubHex, addressRequestMessage("oneway", keys.kemPubHex, keys.spendPointHex), sent.proof));
  assert.equal(address.spend_pub, keys.spendPubHex);
  assert.equal(address.spend_point, keys.spendPointHex);
  assert.ok(!JSON.stringify(sent).includes(keys.spendSecretHex), "the spend secret never leaves the device");
});

test("a payee finds what it was paid and reads its amount; no one else does", async () => {
  const alice = await holder("alice"), bob = await holder("bob");
  const out = await payTo(alice.address, 25);
  const other = await payTo(bob.address, 5);
  const records = { submissions: [published(out, "01".repeat(32)), published(other, "02".repeat(32))] };
  const mine = await findMyNotes(records, alice.keys);
  assert.equal(mine.length, 1);
  assert.equal(mine[0].tag, out.output.tag);
  assert.equal(mine[0].amount, 25);
  assert.equal(mine[0].blind, out.opening.blind);
  assert.equal((await findMyNotes(records, bob.keys))[0].amount, 5);
  const json = JSON.stringify(records);
  assert.ok(!json.includes(alice.keys.spendPubHex) && !json.includes(alice.keys.spendPointHex), "the ledger never shows the spend key or point");
  assert.ok(!json.includes('"amount"'), "nor any amount");
  // A note whose masked amount doesn't open its commitment can't be spent: skipped.
  const lie = published(await payTo(alice.address, 7), "03".repeat(32));
  lie.payload.amount_ct = Buffer.alloc(8, 1).toString("base64");
  assert.equal((await findMyNotes({ submissions: [lie] }, alice.keys)).length, 0);
});

test("the same seeds on two devices find the same notes", async () => {
  const alice = await holder("alice");
  const laptop = await receiveKeysFromSeeds({ spendSeedHex: alice.keys.spendSeedHex, kemSeedHex: alice.keys.kemSeedHex });
  const records = { submissions: [published(await payTo(alice.address, 9), "01".repeat(32))] };
  assert.deepEqual((await findMyNotes(records, laptop)).map((m) => m.amount), [9]);
  assert.equal(laptop.spendPointHex, alice.keys.spendPointHex);
});

test("pay: hidden amounts, change, one transfer proof, and the server adapter's checks", async () => {
  const alice = await holder("alice"), bob = await holder("bob");
  const a = await payTo(alice.address, 60), b = await payTo(alice.address, 30);
  const records = { submissions: [published(a, "01".repeat(32)), published(b, "02".repeat(32))] };
  const mine = (await findMyNotes(records, alice.keys)).map((m) => ({ ...m, keys: alice.keys, address: alice.address }));
  const plan = await planPayment({ mine, amount: 70, payee: bob.address, changeAddress: alice.address });
  assert.equal(plan.spend.length, 2);
  assert.deepEqual(plan.outputs.map((o) => o.opening.amount), [70, 20]);
  await assert.rejects(planPayment({ mine, amount: 91, payee: bob.address, changeAddress: alice.address }), /insufficient/);

  const { envelope, noteIds } = await buildPay({ assetId: "usd", beacon, spend: plan.spend, outputs: plan.outputs });
  assert.equal(noteIds.length, 2);
  assert.equal(noteIds[0], await noteId(envelope.data.beacon_block_hash, envelope.data.submission_nonce, 0));
  assert.ok(!JSON.stringify(envelope).includes('"amount"') && !JSON.stringify(envelope).includes('"blind"'), "no opening leaves the payer");
  // The chain verifies the proof with the inputs' owners and values, the outputs' values and the message.
  const engine = await membershipEngine();
  const msg = await transferMessage(envelope);
  const proof = Buffer.from(envelope.data.proof, "base64");
  const inputs = plan.spend.map((s) => ({ owner: s.note.owner_hash, value: s.note.payload.commitment }));
  assert.ok(await engine.verifyTransfer({ proof, inputs, outputs: valuesOf(envelope.data.outputs), msg }));
  assert.ok(!(await engine.verifyTransfer({ proof, inputs: inputs.slice(0, 1), outputs: valuesOf(envelope.data.outputs), msg })), "bound to every input");
  assert.ok(!(await engine.verifyTransfer({ proof, inputs, outputs: valuesOf(envelope.data.outputs).reverse(), msg })), "bound to the outputs' values");
  assert.ok(!(await engine.verifyTransfer({ proof, inputs, outputs: valuesOf(envelope.data.outputs), burn: 1, msg })), "bound to the burn");
  // Value from nothing has no proof.
  await assert.rejects(buildPay({ assetId: "usd", beacon, spend: plan.spend, outputs: [await payTo(bob.address, 91)] }), /balance/);
  // A payer knows the spend point and the tag, but not the secret.
  const steal = await engine.proveTransfer({ inputs: [{ secretHex: bob.keys.spendSecretHex, tagHex: plan.spend[0].tag, amount: 60, blindHex: plan.spend[0].blind }],
    outputs: [{ amount: 60, blindHex: "05".repeat(32) }], msg });
  assert.ok(!(await engine.verifyTransfer({ proof: steal, inputs: inputs.slice(0, 1), outputs: [await noteValue(60, "05".repeat(32))], msg })));
  assert.equal(await addressId(bob.address), sha(`shynotes-address-v2\0oneway\0${bob.address.kem_pub}\0${bob.address.spend_pub}\0${bob.address.spend_point}\0${bob.address.holder}`));

  // The server adapter forwards a proven payment and refuses tampering.
  const forwarded = [];
  const app = routes();
  mountTwoListRoutes(app, { tenant: "oneway", core: "notes", authorityPubKeyHex: enclavePubHex, prefix: "/api/notes",
    fetchImpl: async (url, init) => { forwarded.push({ url, body: JSON.parse(init.body) }); return new Response(JSON.stringify({ queued: true, note_ids: noteIds }), { status: 202 }); } });
  const submit = app.handler("POST", "/api/notes/submit");
  assert.equal((await call(submit, envelope)).status, 202);
  assert.equal(forwarded[0].url, "http://127.0.0.1:8095/v1/oneway/notes/submit");
  const unproved = structuredClone(envelope);
  delete unproved.data.proof;
  assert.equal((await call(submit, unproved)).status, 403, "a payment without its transfer proof");
  const opened = structuredClone(envelope);
  opened.data.outputs[0].amount = 70;
  assert.equal((await call(submit, opened)).status, 403, "an opening never leaves the payer");
  const forged = structuredClone(envelope);
  forged.data.outputs[0].address = { ...forged.data.outputs[0].address, sig: forged.data.inputs[0].address.sig };
  assert.equal((await call(submit, forged)).status, 403, "an address the gate did not issue");
  assert.equal((await call(submit, { op: "recover", data: envelope.data })).status, 400, "no recover op");
  assert.equal(forwarded.length, 1);
});

test("mint proves its public total; a redemption burns it with the authority's co-signature", async () => {
  const alice = await holder("alice");
  const authority = await generateKey();
  const minted = [await payTo(alice.address, 60), await payTo(alice.address, 40)];
  const { envelope } = await buildMint({ tenant: "oneway", assetId: "usd", beacon, issuanceId: "0a".repeat(32), outputs: minted, authorityKey: authority });
  assert.equal(envelope.op, "mint");
  assert.ok(mldsaKey.verify(authority.publicKeyHex, await notesMessage("oneway", envelope), envelope.data.authority_sig));
  const engine = await membershipEngine();
  const mproof = Buffer.from(envelope.data.proof, "base64");
  assert.ok(await engine.verifyTransfer({ proof: mproof, inputs: [], outputs: valuesOf(envelope.data.outputs), mint: 100, msg: await transferMessage(envelope) }));
  assert.ok(!(await engine.verifyTransfer({ proof: mproof, inputs: [], outputs: valuesOf(envelope.data.outputs), mint: 101, msg: await transferMessage(envelope) })), "the issuance's amount");

  const records = { submissions: minted.map((m, i) => published(m, String(i + 3).padStart(2, "0").repeat(32))) };
  const mine = (await findMyNotes(records, alice.keys)).map((m) => ({ ...m, keys: alice.keys, address: alice.address }));
  const plan = await planRedemption({ mine, amount: 100, changeAddress: alice.address });
  assert.deepEqual(plan.outputs.map((o) => o.opening.amount), [0], "a whole redemption leaves a zero note");
  const burn = await buildPay({ assetId: "usd", beacon, burn: "0b".repeat(32), burnAmount: 100, spend: plan.spend, outputs: plan.outputs });
  await signAsAuthority("oneway", burn.envelope, authority);
  assert.ok(mldsaKey.verify(authority.publicKeyHex, await notesMessage("oneway", burn.envelope), burn.envelope.data.authority_sig));
  const inputs = plan.spend.map((s) => ({ owner: s.note.owner_hash, value: s.note.payload.commitment }));
  assert.ok(await engine.verifyTransfer({ proof: Buffer.from(burn.envelope.data.proof, "base64"), inputs, outputs: valuesOf(burn.envelope.data.outputs), burn: 100, msg: await transferMessage(burn.envelope) }),
    "the co-signature does not change what the holder proved");
});

// A minimal Express stand-in.
function routes() {
  const table = new Map();
  const add = (method) => (path, ...handlers) => table.set(method + " " + path, handlers);
  return { get: add("GET"), post: add("POST"), handler: (method, path) => table.get(method + " " + path) };
}

async function call(handlers, body) {
  return new Promise((resolve) => {
    const res = { statusCode: 200, status(c) { this.statusCode = c; return this; }, json(b) { resolve({ status: this.statusCode, body: b }); return this; } };
    const req = { body, params: {} };
    const run = (i) => handlers[i](req, res, () => run(i + 1));
    run(0);
  });
}
