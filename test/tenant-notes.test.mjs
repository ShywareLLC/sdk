import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { createRequire } from "node:module";

import { wireKeys, notesMessage, findMyNotes, outputsHash } from "../clients/utilities/notesClient.js";
import { membershipEngine } from "../clients/utilities/membership.js";
import { mldsaKey } from "./_mldsa.mjs";

const require = createRequire(import.meta.url);
const { createTenantNotes } = require("../adapters/server/tenantNotes.cjs");
const { openScopeMessage } = require("../adapters/server/tenantPolls.cjs");

const authority = crypto.generateKeyPairSync("ml-dsa-65");
const authorityPub = mldsaKey.rawPublicHex(authority.publicKey);
const seedPem = authority.privateKey.export({ type: "pkcs8", format: "pem" });

// The ledger API (shyware-api) for one tenant, in memory.
function fakeLedger() {
  const state = { txs: [], queued: [], issuances: [], notes: [] };
  const reply = (status, body) => new Response(JSON.stringify(body), { status });
  const fetchImpl = async (url, init = {}) => {
    const path = new URL(url).pathname;
    if (path === "/v1/beacon") return reply(200, { hash: "ab".repeat(32), height: "41" });
    if (path === "/v1/oneway/notes/tx") {
      const tx = JSON.parse(init.body);
      state.txs.push(tx);
      if (tx.type === 2) state.issuances.push({ issuance_id: tx.data.issuance_id, asset_id: tx.data.asset_id, delta: tx.data.delta, applied: false });
      return reply(200, { ok: true, height: "42" });
    }
    if (path === "/v1/oneway/notes/submit") { state.queued.push(JSON.parse(init.body)); return reply(202, { queued: true }); }
    if (path === "/v1/oneway/notes/query/issuances/usdce") return reply(200, state.issuances.filter((i) => !i.applied));
    if (path === "/v1/oneway/notes/query/records/usdce") return reply(200, { records: JSON.stringify({ submissions: state.notes, participants: [] }), records_root: "x" });
    if (path === "/v1/oneway/notes/query/asset/usdce") return reply(200, { asset_id: "usdce", supply: 7 });
    return reply(404, { error: "unknown" });
  };
  return { state, fetchImpl };
}

const address = (k) => ({ tenant: "oneway", kem_pub: k.kemPubHex, spend_point: k.spendPointHex, holder: "aG9sZGVy", sig: "c2ln" });

test("openAsset and issuances are signed by the tenant authority over the open-scope message", async () => {
  const { state, fetchImpl } = fakeLedger();
  const notes = createTenantNotes({ tenant: "oneway", chainId: "c1", authorityKey: seedPem, fetchImpl });
  await notes.openAsset({ assetId: "usdce", name: "oneway USDC", decimals: 2 });
  const { issuance_id } = await notes.redemption({ assetId: "usdce", amount: 30 });
  const [open, burn] = state.txs;
  assert.equal(open.type, 1);
  assert.ok(mldsaKey.verify(authorityPub, openScopeMessage("c1", "oneway", "shynotes", JSON.stringify(open.data)), open.signature));
  assert.equal(burn.type, 2);
  assert.equal(burn.data.delta, -30);
  assert.equal(burn.data.issuance_id, issuance_id);
  await assert.rejects(notes.openAsset({ assetId: "Bad Id", name: "x" }), /Invalid asset/);
});

test("mint records the issuance, then queues a note only the holder can find", async () => {
  const { state, fetchImpl } = fakeLedger();
  const notes = createTenantNotes({ tenant: "oneway", chainId: "c1", authorityKey: seedPem, fetchImpl });
  const holder = await wireKeys(crypto.randomBytes(32).toString("hex"));
  const { issuance_id, note_ids } = await notes.mint({ assetId: "usdce", address: address(holder), amount: 100, reference: "0c".repeat(32) });
  assert.equal(state.txs[0].data.delta, 100);
  assert.equal(state.txs[0].data.reference, "0c".repeat(32));
  // The issuance names the notes the mint places, so the chain checks the gate placed exactly those.
  assert.equal(state.txs[0].data.mint_outputs, await outputsHash(state.queued[0].data.outputs));
  const env = state.queued[0];
  assert.equal(env.op, "mint");
  assert.equal(env.data.issuance_id, issuance_id);
  assert.ok(mldsaKey.verify(authorityPub, await notesMessage("oneway", env), env.data.authority_sig));
  const o = env.data.outputs[0];
  assert.ok(!("amount" in o) && !("blind" in o), "the envelope carries no amount");
  assert.equal(typeof env.data.proof, "string", "the issuer proves the hidden note holds the issuance");
  const published = { submission_id: note_ids[0], payload: { commitment: o.commitment, amount_ct: o.amount_ct, kem_ct: o.kem_ct }, owner_hash: o.owner_hash };
  const tree = { leaves: [await (await membershipEngine()).noteLeaf(o.owner_hash, o.commitment)] };
  assert.deepEqual((await findMyNotes({ submissions: [published] }, holder, { tree, nullifiers: [] })).map((m) => m.amount), [100]);
});

test("cosignBurn adds the authority's signature to a pending burn's payment (the proof shows the amount)", async () => {
  const { state, fetchImpl } = fakeLedger();
  const notes = createTenantNotes({ tenant: "oneway", chainId: "c1", authorityKey: seedPem, fetchImpl });
  const { issuance_id } = await notes.redemption({ assetId: "usdce", amount: 30 });
  const pay = (burn = issuance_id, proof = "cHJvb2Y=") => ({ op: "pay", data: { scoping_id: "usdce", submission_nonce: "22".repeat(32), beacon_block_hash: "ab".repeat(32), beacon_block_height: 41,
    nullifiers: ["01".repeat(32)], notes_root: "02".repeat(32), registry_root: "03".repeat(32),
    outputs: [{ commitment: "cc".repeat(32), amount_ct: "AAAAAAAAAAA=", kem_ct: "Y3Q=", owner_hash: "ff".repeat(32), address: { tenant: "oneway", kem_pub: "k", spend_point: "s", holder: "h", sig: "x" } }],
    burn, ...(proof ? { proof } : {}) } });
  await assert.rejects(notes.cosignBurn(pay(issuance_id, null)), /Not a burning payment/);
  await assert.rejects(notes.cosignBurn(pay("0d".repeat(32))), /not pending/);
  const out = await notes.cosignBurn(pay());
  assert.equal(out.amount, 30);
  const queued = state.queued.at(-1);
  assert.ok(mldsaKey.verify(authorityPub, await notesMessage("oneway", queued), queued.data.authority_sig));
  assert.deepEqual(await notes.supply("usdce"), { asset_id: "usdce", supply: 7 });
});
