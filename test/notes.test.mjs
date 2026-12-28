import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { createRequire } from "node:module";

import {
  addressId, addressRequestMessage, buildMint, buildPay, createReceiveKeys, findMyNotes, noteId, noteOwner, notesMessage,
  outputsHash, payMessage, payTo, planPayment, receiveKeysFromSeeds, receiveScope, requestReceiveAddress, signAsAuthority, tagFromSecret,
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

// A note on the ledger as the gate publishes it.
const published = (output, id) => ({ submission_id: id, payload: { amount: output.amount, kem_ct: output.kem_ct }, owner_hash: output.owner_hash });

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
  // The chain's outputs hash and pay message (core shynotes TestTransferVectors).
  const kem = Buffer.alloc(1088).toString("base64");
  const oh = await outputsHash([{ owner_hash: sha("o"), amount: 5, kem_ct: kem }]);
  assert.equal(oh, "17ab8988c2228e4a9f8e6833c4eacc50c0ec555dcf06313820a55b704b153309");
  const msg = await payMessage({ data: { scoping_id: "usd", submission_nonce: sha("n"), beacon_block_hash: sha("b"), inputs: [{ note_id: sha("i") }], outputs: [{ owner_hash: sha("o"), amount: 5, kem_ct: kem }] } });
  assert.equal(Buffer.from(msg).toString("hex"), "c141c71f08c7cefe1e61a1f69bb6fe5e63e5657929df5c96087802e180c81dca");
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

test("a payee finds what it was paid, and no one else does", async () => {
  const alice = await holder("alice"), bob = await holder("bob");
  const out = await payTo(alice.address, 25);
  const other = await payTo(bob.address, 5);
  const records = { submissions: [published(out, "01".repeat(32)), published(other, "02".repeat(32))] };
  const mine = await findMyNotes(records, alice.keys);
  assert.equal(mine.length, 1);
  assert.equal(mine[0].tag, out.tag);
  assert.equal((await findMyNotes(records, bob.keys))[0].note.payload.amount, 5);
  assert.ok(!JSON.stringify(records).includes(alice.keys.spendPubHex), "the ledger never shows the spend key");
  assert.ok(!JSON.stringify(records).includes(alice.keys.spendPointHex), "nor the spend point");
});

test("pay: change, one spend proof, and the server adapter's checks", async () => {
  const alice = await holder("alice"), bob = await holder("bob");
  const a = await payTo(alice.address, 60), b = await payTo(alice.address, 30);
  const records = { submissions: [published(a, "01".repeat(32)), published(b, "02".repeat(32))] };
  const mine = (await findMyNotes(records, alice.keys)).map((m) => ({ ...m, keys: alice.keys, address: alice.address }));
  const plan = await planPayment({ mine, amount: 70, payee: bob.address, changeAddress: alice.address });
  assert.equal(plan.spend.length, 2);
  assert.deepEqual(plan.outputs.map((o) => o.amount), [70, 20]);
  await assert.rejects(planPayment({ mine, amount: 91, payee: bob.address, changeAddress: alice.address }), /insufficient/);

  const { envelope, noteIds } = await buildPay({ tenant: "oneway", assetId: "usd", beacon, spend: plan.spend, outputs: plan.outputs });
  assert.equal(noteIds.length, 2);
  assert.equal(noteIds[0], await noteId(envelope.data.beacon_block_hash, envelope.data.submission_nonce, 0));
  // The chain verifies the proof with only the inputs' owners and the message.
  const engine = await membershipEngine();
  const msg = await payMessage(envelope);
  const proof = Buffer.from(envelope.data.proof, "base64");
  const owners = plan.spend.map((s) => s.note.owner_hash);
  assert.ok(await engine.verifySpend({ proof, owners, msg }));
  assert.ok(!(await engine.verifySpend({ proof, owners: owners.slice(0, 1), msg })), "bound to every input");
  const changed = structuredClone(envelope);
  changed.data.outputs[0].amount = 71;
  assert.ok(!(await engine.verifySpend({ proof, owners, msg: await payMessage(changed) })), "bound to the outputs");
  assert.equal(envelope.data.signatures, undefined, "no spend key signs anything the chain sees");
  // A payer knows the spend point and the tag, but not the secret.
  const steal = await engine.proveSpend({ inputs: [{ secretHex: bob.keys.spendSecretHex, tagHex: plan.spend[0].tag }], msg });
  assert.ok(!(await engine.verifySpend({ proof: steal, owners: owners.slice(0, 1), msg })));
  assert.equal(await addressId(bob.address), sha(`shynotes-address-v2\0oneway\0${bob.address.kem_pub}\0${bob.address.spend_pub}\0${bob.address.spend_point}\0${bob.address.holder}`));

  // The server adapter forwards a signed payment and refuses tampering.
  const forwarded = [];
  const app = routes();
  mountTwoListRoutes(app, { tenant: "oneway", core: "notes", authorityPubKeyHex: enclavePubHex, prefix: "/api/notes",
    fetchImpl: async (url, init) => { forwarded.push({ url, body: JSON.parse(init.body) }); return new Response(JSON.stringify({ queued: true, note_ids: noteIds }), { status: 202 }); } });
  const submit = app.handler("POST", "/api/notes/submit");
  assert.equal((await call(submit, envelope)).status, 202);
  assert.equal(forwarded[0].url, "http://127.0.0.1:8095/v1/oneway/notes/submit");
  const unproved = structuredClone(envelope);
  delete unproved.data.proof;
  assert.equal((await call(submit, unproved)).status, 403, "a payment without its spend proof");
  const forged = structuredClone(envelope);
  forged.data.outputs[0].address = { ...forged.data.outputs[0].address, sig: forged.data.inputs[0].address.sig };
  assert.equal((await call(submit, forged)).status, 403, "an address the gate did not issue");
  assert.equal((await call(submit, { op: "submit", data: envelope.data })).status, 400);
  assert.equal(forwarded.length, 1);
});

test("mint and burn carry the tenant authority's signature", async () => {
  const alice = await holder("alice");
  const authority = await generateKey();
  const { envelope } = await buildMint({ tenant: "oneway", assetId: "usd", beacon, issuanceId: "0a".repeat(32), outputs: [await payTo(alice.address, 100)], authorityKey: authority });
  assert.equal(envelope.op, "mint");
  assert.ok(mldsaKey.verify(authority.publicKeyHex, await notesMessage("oneway", envelope), envelope.data.authority_sig));

  const out = envelope.data.outputs[0];
  const [mine] = await findMyNotes({ submissions: [published(out, "03".repeat(32))] }, alice.keys);
  const burn = await buildPay({ tenant: "oneway", assetId: "usd", beacon, burn: "0b".repeat(32),
    spend: [{ ...mine, keys: alice.keys, address: alice.address }], outputs: [await payTo(alice.address, 40)] });
  await signAsAuthority("oneway", burn.envelope, authority);
  const message = await notesMessage("oneway", burn.envelope);
  assert.ok(mldsaKey.verify(authority.publicKeyHex, message, burn.envelope.data.authority_sig));
  const engine = await membershipEngine();
  assert.ok(await engine.verifySpend({ proof: Buffer.from(burn.envelope.data.proof, "base64"), owners: [mine.note.owner_hash], msg: await payMessage(burn.envelope) }),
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
