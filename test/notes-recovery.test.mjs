// Notes recovery end to end with the enclave's own modules: the RA links
// notes to registered addresses, names a lost phone's notes by id, co-signs
// the enclave's approval only for them, the client builds the move
// (recoverNotes), and the gate admits it.
import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { createRequire } from "node:module";
import { mldsaKey } from "./_mldsa.mjs";
import { recoverNotes, createReceiveKeys, payTo, noteId, outputsHash, notesRecoveryTargetMessage } from "../clients/utilities/notesClient.js";

const require = createRequire(import.meta.url);
const { createReconcilingAuthority, addressId } = require("../adapters/server/reconcilingAuthority.cjs");
const { enrollmentDigest, mountTwoListRoutes } = require("../adapters/server/twoListRoutes.cjs");
const N = require("../../idv-enclave/notesPublication.cjs");
const approvals = require("../../idv-enclave/recoveryAuthorizations.cjs");
const { recordsRoot } = require("../../idv-enclave/twoListPublication.cjs");

function sqlite() {
  const d = new DatabaseSync(":memory:");
  return { query: async (text, params = []) => {
    const st = d.prepare(text.replace(/\$(\d+)/g, "?$1"));
    return /^\s*SELECT/is.test(text) ? { rows: st.all(...params) } : (st.run(...params), { rows: [] });
  } };
}
const hex = (k) => mldsaKey.rawPublicHex(k.publicKey);
const sha = (v) => crypto.createHash("sha256").update(v).digest("hex");
const TENANT = "oneway", ASSET = "usd";
const BEACON = sha("block-9");

test("a lost phone's notes: registered addresses, the RA's target and co-sign, the enclave's approval, the gate's admission", async () => {
  const enclave = crypto.generateKeyPairSync("ml-dsa-65");
  const raKey = crypto.generateKeyPairSync("ml-dsa-65");
  const ctx = { keys: N.notesKeys(crypto.randomBytes(32)), publicKey: enclave.publicKey, privateKey: enclave.privateKey };
  const scope = N.RECEIVE_SCOPE(TENANT);

  // A holder's phone: receive keys, an enrollment for the receive scope, an address.
  async function phone(identity) {
    const keys = await createReceiveKeys();
    const enrollment = { identity_hash: identity, idv_attestation_sig: crypto.sign(null, enrollmentDigest(keys.spendPubHex, scope, identity), enclave.privateKey).toString("base64") };
    const proof = Buffer.from(await keys.spend.sign(new TextEncoder().encode(N.addressRequestMessage(TENANT, keys.kemPubHex, keys.spendPointHex)))).toString("base64");
    const address = N.issueAddress({ tenant: TENANT, kem_pub: keys.kemPubHex, spend_pub: keys.spendPubHex, spend_point: keys.spendPointHex, ...enrollment, proof }, ctx);
    return { keys, enrollment, address };
  }
  const alice = sha("alice"), bob = sha("bob");
  const lost = await phone(alice), other = await phone(bob), fresh = await phone(alice);

  // Ledger state: one release so far.
  let release = null;
  const snapshot = () => {
    const records = JSON.stringify({ contract: "shynotes-records-v1", period: { period_id: ASSET, domain_type: "shynotes", start_time: 1, status: "open", created_at: 1 },
      submissions: release ? release.submissions : [], participants: release ? release.participants : [] });
    return { records, records_root: recordsRoot("shynotes", ASSET, records) };
  };
  const fetchImpl = async (url) => {
    assert.match(String(url), /\/v1\/oneway\/notes\/query\/records\/usd$/);
    return { status: 200, json: async () => snapshot() };
  };
  const db = sqlite();
  const ra = createReconcilingAuthority({ db, tenant: TENANT, core: "notes", reconcileKey: raKey.privateKey, enclavePubKeyHex: hex(enclave), fetchImpl, scopeOk: (id) => id === ASSET });

  // Registration needs the enclave's enrollment for that address's key and identity.
  await assert.rejects(ra.registerAddress({ address: lost.address, identity_hash: bob, idv_attestation_sig: lost.enrollment.idv_attestation_sig }), /isn't enrolled/);
  assert.deepEqual(await ra.registerAddress({ address: lost.address, ...lost.enrollment }), { address_id: addressId(lost.address) });
  await ra.registerAddress({ address: other.address, ...other.enrollment });
  await ra.registerAddress({ address: fresh.address, ...fresh.enrollment }); // the new phone registers its own too

  // A mint: alice 60 + 40 on the lost phone, bob 25, and 5 already on alice's new phone; linked as it is queued.
  const authority = crypto.generateKeyPairSync("ml-dsa-65");
  const outs = [await payTo(lost.address, 60), await payTo(lost.address, 40), await payTo(other.address, 25), await payTo(fresh.address, 5)];
  const issuance = { issuance_id: sha("mint"), asset_id: ASSET, delta: 130, applied: false, mint_outputs: N.outputsHash(outs) };
  const mint = { op: "mint", data: { scoping_id: ASSET, submission_nonce: sha("n1"), beacon_block_hash: BEACON, beacon_block_height: 9, issuance_id: issuance.issuance_id, outputs: outs } };
  mint.data.authority_sig = crypto.sign(null, N.notesMessage("mint", { tenant: TENANT, asset_id: ASSET, nonce: mint.data.submission_nonce, beacon_block_hash: BEACON,
    issuance_id: issuance.issuance_id, input_ids: [], outputs: outs }), authority.privateKey).toString("base64");
  release = N.buildNotesRelease({ tenant: TENANT, asset_id: ASSET, snapshot: snapshot(), issuances: [issuance], envelopes: [mint], authorityKeys: [hex(authority)], beacons: { 9: BEACON } }, ctx);
  await ra.onQueued({ core: "notes", op: "mint", scoping_id: ASSET, data: mint.data });
  const aliceNotes = (await Promise.all([0, 1].map((i) => noteId(BEACON, mint.data.submission_nonce, i)))).sort();
  const freshNote = await noteId(BEACON, mint.data.submission_nonce, 3);
  assert.deepEqual([...(await ra.linked(ASSET, alice))].sort(), [...aliceNotes, freshNote].sort());

  // The new phone recovers, through the client, against these services.
  const gate = async (body) => {
    // The enclave's /recovery/tenant/authorize, minus the Didit check (enclave server.js).
    assert.equal(body.scope, `${TENANT}/notes/${ASSET}`);
    assert.equal(body.op, "recover");
    for (const id of body.data.inputs) assert.ok(new Set(release.participants.map((p) => p.identity_hash)).has(N.holderHash(ctx.keys, TENANT, ASSET, body.data.identity_hash, id)));
    return approvals.createNotesRecoveryApproval(TENANT, body.data, enclave.privateKey);
  };
  let submitted = null;
  const client = {
    beacon: async () => ({ hash: BEACON, height: 9 }),
    records: async () => ({ records: JSON.parse(snapshot().records) }),
    recoveryTarget: (b) => ra.recoveryTarget(b),
    cosignRecovery: (a) => ra.cosign(a),
    submit: async (env) => { submitted = env; return { queued: true }; },
  };
  const enclaveFetch = async (url, init) => ({ ok: true, status: 200, json: async () => gate(JSON.parse(init.body)) });
  const device = { userId: "oneway:u", deviceId: "d".repeat(32), secretHex: "11".repeat(32), identityKeyHex: "22".repeat(32) };
  const out = await recoverNotes({ client, gateBase: "https://gate", ledger: "community", tenant: TENANT, assetId: ASSET, device,
    keys: fresh.keys, address: fresh.address, enrollment: fresh.enrollment, fetchImpl: enclaveFetch });
  assert.equal(out.amount, 100);
  assert.deepEqual(out.inputs, aliceNotes, "the new phone's own note stays where it is");
  assert.equal(submitted.op, "recover");

  // The consumer's notes route forwards the recover (it carries no spend proof: the approval stands in).
  const table = new Map();
  const app = { get: (p, ...h) => table.set("GET " + p, h), post: (p, ...h) => table.set("POST " + p, h) };
  const forwarded = [];
  mountTwoListRoutes(app, { tenant: TENANT, core: "notes", authorityPubKeyHex: hex(enclave), prefix: "/api/notes",
    fetchImpl: async (url, init) => { forwarded.push(JSON.parse(init.body)); return new Response(JSON.stringify({ queued: true }), { status: 202 }); } });
  const post = (body) => new Promise((resolve) => {
    const handlers = table.get("POST /api/notes/submit");
    const res = { statusCode: 200, status(c) { this.statusCode = c; return this; }, json(b) { resolve({ status: this.statusCode, body: b }); return this; } };
    const run = (i) => handlers[i]({ body, params: {} }, res, () => run(i + 1));
    run(0);
  });
  assert.equal((await post(submitted)).status, 202, "the route forwards a recover");
  const unapproved = structuredClone(submitted);
  delete unapproved.data.recovery_authorization;
  assert.equal((await post(unapproved)).status, 403, "a recover without its approval stops at the route");
  assert.equal(forwarded.length, 1);

  const moved = N.buildNotesRelease({ tenant: TENANT, asset_id: ASSET, snapshot: snapshot(), issuances: [], envelopes: [submitted],
    authorityKeys: [hex(authority)], beacons: { 9: BEACON }, reconcileKey: raKey.publicKey }, ctx);
  assert.equal(moved.submissions.length, 3);
  assert.equal(moved.transfers[0].op, "recover");
  assert.ok(!JSON.stringify(moved).includes(alice), "no identity on the ledger");

  // Bob's identity can't get alice's notes from the RA: its target names only bob's.
  const ts = Math.floor(Date.now() / 1000);
  const ask = async (p) => ({ scoping_id: ASSET, identity_hash: p.enrollment.identity_hash, device_pub_key: p.keys.spendPubHex, idv_attestation_sig: p.enrollment.idv_attestation_sig, timestamp: ts,
    device_sig: Buffer.from(await p.keys.spend.sign(new TextEncoder().encode(notesRecoveryTargetMessage(TENANT, ASSET, p.enrollment.identity_hash, ts)))).toString("base64") });
  assert.deepEqual(await ra.recoveryTarget(await ask(other)), { note_ids: [await noteId(BEACON, mint.data.submission_nonce, 2)] });
  // And the RA refuses an approval for alice's notes under bob's identity.
  const forged = approvals.createNotesRecoveryApproval(TENANT, { scoping_id: ASSET, identity_hash: bob, inputs: aliceNotes, submission_nonce: sha("n2"), beacon_block_hash: BEACON,
    outputs_hash: await outputsHash([await payTo(other.address, 100)]) }, enclave.privateKey);
  await assert.rejects(ra.cosign(forged), /aren't this person's/);
  // Nor co-signs anything the enclave didn't sign.
  await assert.rejects(ra.cosign(approvals.createNotesRecoveryApproval(TENANT, { scoping_id: ASSET, identity_hash: alice, inputs: aliceNotes, submission_nonce: sha("n3"),
    beacon_block_hash: BEACON, outputs_hash: sha("o") }, raKey.privateKey)), /enrollment authority/);
});
