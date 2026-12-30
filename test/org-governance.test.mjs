import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { createRequire } from "node:module";
import { mldsaKey } from "./_mldsa.mjs";
const rawHex = (k) => mldsaKey.rawPublicHex(k);

const require = createRequire(import.meta.url);
const { createOrgRoles, PRESETS, memberRef } = require("../adapters/server/orgRoles.cjs");
const { createTenantGovernance, canonical, grantDigest, openScopeMessage, recoveryTargetMessage, tallyOf } = require("../adapters/server/tenantGovernance.cjs");
const { enrollmentDigest } = require("../adapters/server/twoListRoutes.cjs");

// pg-shaped query() over SQLite: $1 -> ?1.
function sqlite() {
  const d = new DatabaseSync(":memory:");
  return { query: async (text, params = []) => {
    const st = d.prepare(text.replace(/\$(\d+)/g, "?$1"));
    return /^\s*(SELECT|UPDATE.*RETURNING|INSERT.*RETURNING)/is.test(text) ? { rows: st.all(...params) } : (st.run(...params), { rows: [] });
  } };
}
const pub = (k) => rawHex(k.publicKey);

test("orgs: author, invites with role and weight, admin limits, always an author", async () => {
  const orgs = createOrgRoles({ db: sqlite(), tenant: "bigglom" });
  const o = await orgs.createOrg("alice", { name: "Glom Co-op", displayName: "Alice" });
  assert.equal(o.role, "author");
  await assert.rejects(orgs.createOrg("alice", { name: "x", preset: "nope" }), /unknown contract preset/);
  const inv = await orgs.createInvite("alice", o.org_id, { role: "admin", weight: 3 });
  assert.deepEqual(await orgs.peekInvite(inv.token), { org_id: o.org_id, name: "Glom Co-op", role: "admin", weight: 3 });
  assert.equal((await orgs.acceptInvite("bob", inv.token)).role, "admin");
  await assert.rejects(orgs.acceptInvite("carol", inv.token), /expired or was already used/);
  await assert.rejects(orgs.createInvite("bob", o.org_id, { role: "admin" }), /Only the author can invite admins/);
  const m = await orgs.createInvite("bob", o.org_id, { weight: 2 });
  await orgs.acceptInvite("carol", m.token, { displayName: "Carol" });
  const view = await orgs.getOrg("carol", o.org_id);
  assert.equal(view.you.weight, 2);
  assert.equal(view.can.propose, false);
  assert.equal(view.members.length, 3);
  assert.ok(view.members.every((x) => /^[0-9a-f]{24}$/.test(x.member_id) && !["alice", "bob", "carol"].includes(x.member_id)), "no auth uids leak to members");
  const ref = (uid) => memberRef("bigglom", o.org_id, uid);
  await assert.rejects(orgs.setWeight("carol", o.org_id, ref("carol"), 9), /role can't/);
  await orgs.setWeight("bob", o.org_id, ref("carol"), 5);
  await assert.rejects(orgs.setRole("bob", o.org_id, ref("alice"), "member"), /author's role/);
  await assert.rejects(orgs.setRole("bob", o.org_id, ref("carol"), "admin"), /Only the author/);
  await assert.rejects(orgs.leave("alice", o.org_id), /Hand authorship/);
  await assert.rejects(orgs.transferAuthorship("alice", o.org_id, ref("carol")), /make them an admin/);
  await orgs.transferAuthorship("alice", o.org_id, ref("bob"));
  assert.equal((await orgs.getOrg("bob", o.org_id)).you.role, "author");
  await orgs.leave("alice", o.org_id);
  assert.deepEqual((await orgs.listOrgs("alice")), []);
  await orgs.removeMember("bob", o.org_id, ref("carol"));
  await assert.rejects(orgs.getOrg("carol", o.org_id), /aren't a member/);
});

test("directory: listed orgs only, public face without members; desk preset", async () => {
  const orgs = createOrgRoles({ db: sqlite(), tenant: "informant-stream", defaultPreset: "desk" });
  const a = await orgs.createOrg("ann", { name: "Harbor Hospital", listed: true, description: "Patient safety desk" });
  const b = await orgs.createOrg("ben", { name: "Hidden Works" });
  assert.equal(a.listed, true);
  assert.equal(b.listed, false);
  assert.deepEqual(await orgs.directory(), [{ org_id: a.org_id, name: "Harbor Hospital", preset: "desk", description: "Patient safety desk" }]);
  assert.equal((await orgs.directory({ q: "harb" })).length, 1);
  assert.equal((await orgs.directory({ q: "zzz" })).length, 0);
  assert.equal((await orgs.directory({ q: "%" })).length, 1, "LIKE wildcards in a query are dropped");
  assert.deepEqual(await orgs.publicOrg(b.org_id), { org_id: b.org_id, name: "Hidden Works", preset: "desk", description: "", listed: false });
  const inv = await orgs.createInvite("ann", a.org_id, { role: "desk" });
  await orgs.acceptInvite("dee", inv.token);
  const dee = await orgs.getOrg("dee", a.org_id);
  assert.equal(dee.can.open_inbox, true);
  assert.equal(dee.can.list, false);
  assert.equal(dee.can.manage_desk_key, false);
  await assert.rejects(orgs.setListing("dee", a.org_id, { listed: false }), /role can't list/);
  await assert.rejects(orgs.setListing("ann", a.org_id, { listed: "yes" }), /true or false/);
  const off = await orgs.setListing("ann", a.org_id, { listed: false });
  assert.equal(off.listed, false);
  assert.equal(off.description, "Patient safety desk", "an omitted description is kept");
  assert.deepEqual(await orgs.directory(), []);
  await assert.rejects(orgs.publicOrg("nope"), /No such organization/);
  const bigglom = createOrgRoles({ db: sqlite(), tenant: "bigglom" });
  const g = await bigglom.createOrg("gus", { name: "Glom Co-op" });
  assert.equal((await bigglom.getOrg("gus", g.org_id)).can.list, true);
});

test("rbf preset: lender votes, roles only, no weights", async () => {
  const orgs = createOrgRoles({ db: sqlite(), tenant: "vau-money", defaultPreset: "rbf" });
  const o = await orgs.createOrg("ann", { name: "Fund 1" });
  assert.equal(o.preset, "rbf");
  const inv = await orgs.createInvite("ann", o.org_id, { role: "lender", weight: 7 });
  assert.equal(inv.weight, 1, "rbf never weighs");
  await orgs.acceptInvite("len", inv.token);
  await orgs.authorize("len", o.org_id, "vote");
  await assert.rejects(orgs.authorize("ann", o.org_id, "vote"), /role can't/);
  await assert.rejects(orgs.createInvite("ann", o.org_id, { role: "auditor" }), /Invalid role/);
  assert.deepEqual(PRESETS.rbf.grant, ["role"]);
});

test("governance: tenant-signed polls, grants, RA linkage and recovery co-sign", async () => {
  const db = sqlite();
  const orgs = createOrgRoles({ db, tenant: "bigglom" });
  const authority = crypto.generateKeyPairSync("ml-dsa-65"), ra = crypto.generateKeyPairSync("ml-dsa-65"), enclave = crypto.generateKeyPairSync("ml-dsa-65");
  assert.throws(() => createTenantGovernance({ db, tenant: "bigglom", chainId: "c1", orgs, authorityKey: authority.privateKey, reconcileKey: authority.privateKey, enclavePubKeyHex: pub(enclave) }), /Claim 56/);
  let posted, votes = [], voters = [];
  const fetchImpl = async (url, init) => {
    if (url.endsWith("/bigglom/voting/tx")) { posted = init.body; return new Response(JSON.stringify({ ok: true, height: "30" })); }
    const poll = JSON.parse(posted).data;
    const records = JSON.stringify({ contract: "shyvoting-inspection-v1", poll: { poll_id: poll.scoping_id, ...poll, status: "pending" }, votes, voters });
    return new Response(JSON.stringify({ records, records_root: "r" }));
  };
  const t = 1_800_000_000;
  // Only ML-DSA-65 keys: an Ed25519 authority key is refused.
  assert.throws(() => createTenantGovernance({ db, tenant: "bigglom", chainId: "c1", orgs, authorityKey: crypto.generateKeyPairSync("ed25519").privateKey, enclavePubKeyHex: pub(enclave) }), /ML-DSA-65/);
  // Portable: a key is its 32-byte seed in hex, as core's seed files hold it.
  const seedHex = crypto.randomBytes(32).toString("hex");
  assert.match(createTenantGovernance({ db, tenant: "bigglom", chainId: "c1", orgs, authorityKey: seedHex, enclavePubKeyHex: pub(enclave) }).authorityPubKeyHex, /^[0-9a-f]{3904}$/);
  const gov = createTenantGovernance({ db, tenant: "bigglom", chainId: "c1", orgs, authorityKey: authority.privateKey, reconcileKey: ra.privateKey,
    enclavePubKeyHex: pub(enclave), fetchImpl, now: () => t });
  const o = await orgs.createOrg("alice", { name: "Co-op" });
  const inv = await orgs.createInvite("alice", o.org_id, { weight: 4 });
  await orgs.acceptInvite("carol", inv.token);
  await assert.rejects(gov.openProposal("carol", o.org_id, { question: "q", options: ["a", "b"] }), /role can't/);
  const p = await gov.openProposal("alice", o.org_id, { question: "Buy the lot?", options: ["yes", "no"] });
  const tx = JSON.parse(posted);
  assert.equal(tx.type, 1);
  assert.equal(tx.data.weighted, true);
  const dataJSON = posted.slice(posted.indexOf(',"data":') + 8, -1);
  assert.ok(crypto.verify(null, openScopeMessage("c1", "bigglom", "shyvoting", dataJSON), authority.publicKey, Buffer.from(tx.signature, "base64")));
  assert.equal(tx.signature_pq, undefined, "one signature");

  const holder = "ab".repeat(32);
  const g = await gov.grant("carol", o.org_id, p.poll_id, { holderRef: holder });
  assert.equal(g.payload.weight, 4);
  assert.equal(g.payload.scope, `bigglom/voting/${p.poll_id}`);
  assert.equal(g.payload.exp, t + 600);
  assert.ok(crypto.verify(null, grantDigest(g.payload), authority.publicKey, Buffer.from(g.signature, "hex")));
  assert.equal(canonical({ b: 1, a: [1, { d: 2, c: "x" }] }), '{"a":[1,{"c":"x","d":2}],"b":1}');
  await assert.rejects(gov.grant("mallory", o.org_id, p.poll_id, { holderRef: holder }), /aren't a member/);

  // A ballot was cast and queued; then the phone was erased.
  const ih = "11".repeat(32), ballot = "22".repeat(32);
  await gov.onQueued({ scoping_id: p.poll_id, identity_hash: ih, submission_id: ballot });
  await gov.onQueued({ scoping_id: p.poll_id, identity_hash: ih, submission_id: "33".repeat(32) }); // a later update the gate refused
  votes = [{ ballot_id: ballot, choices: ["yes"], weight: 4, voter_pub_key_hash: "x" }]; voters = [{ identity_hash: ih }];
  const listed = await gov.listProposals("carol", o.org_id);
  assert.deepEqual(listed[0].tally.counts, { yes: 4, no: 0 });
  assert.equal(listed[0].tally.count_match, true);

  const fresh = crypto.generateKeyPairSync("ml-dsa-65"), scope = `bigglom/voting/${p.poll_id}`;
  const body = { poll_id: p.poll_id, identity_hash: ih, voter_pub_key: pub(fresh), weight: 4, timestamp: t,
    idv_attestation_sig: crypto.sign(null, enrollmentDigest(pub(fresh), scope, ih, 4), enclave.privateKey).toString("hex"),
    device_sig: crypto.sign(null, Buffer.from(recoveryTargetMessage(scope, ih, t)), fresh.privateKey).toString("base64") };
  assert.deepEqual(await gov.recoveryTarget(body), { old_submission_id: ballot }); // the id only, never direction (claim 56)
  await assert.rejects(gov.recoveryTarget({ ...body, weight: 9 }), /isn't enrolled/);
  await assert.rejects(gov.recoveryTarget({ ...body, timestamp: t - 500 }), /stale/);

  const approve = (old, signer = enclave.privateKey) => {
    const payload = Buffer.from(JSON.stringify({ contract: "shyvoting-reconcile-v1", scoping_id: p.poll_id, identity_hash: ih, old_submission_id: old, voter_pub_key: pub(fresh), new_submission_nonce: "44".repeat(32), new_choices: ["no"], user_id: "", expires_at: t + 180 })).toString("base64");
    const dig = (d, x) => crypto.createHash("sha256").update(d + "\0" + x).digest();
    // The chain's copy names no identity; the chain checks both signatures on it.
    const chain_payload = Buffer.from(JSON.stringify({ contract: "shyvoting-chain-reconcile-v1", scoping_id: p.poll_id, old_submission_id: old, voter_pub_key: pub(fresh),
      new_submission_nonce: "44".repeat(32), new_choices: [chainChoice], commitment: "" })).toString("base64");
    return { payload, identity_signature: crypto.sign(null, dig("shyvoting-reconcile-identity-v1", payload), signer).toString("base64"),
      chain_payload, chain_identity_signature: crypto.sign(null, dig("shyvoting-chain-reconcile-v1-identity", chain_payload), signer).toString("base64") };
  };
  let chainChoice = "no";
  const a = approve(ballot);
  const { reconciliation_signature, chain_reconciliation_signature, ...rest } = await gov.cosign(a);
  assert.deepEqual(rest, {}, "two signatures: the approval and the chain's copy");
  assert.ok(crypto.verify(null, crypto.createHash("sha256").update("shyvoting-reconcile-v1\0" + a.payload).digest(), ra.publicKey, Buffer.from(reconciliation_signature, "base64")));
  assert.ok(crypto.verify(null, crypto.createHash("sha256").update("shyvoting-chain-reconcile-v1\0" + a.chain_payload).digest(), ra.publicKey, Buffer.from(chain_reconciliation_signature, "base64")));
  chainChoice = "yes";
  await assert.rejects(gov.cosign(approve(ballot)), /isn't this change's/, "the chain's copy must be the same change");
  chainChoice = "no";
  await assert.rejects(gov.cosign(approve("55".repeat(32))), /isn't this person's/);
  await assert.rejects(gov.cosign(approve(ballot, authority.privateKey)), /enrollment authority/);

  // Closing pauses: the linkage stays. Reopen resumes. Delete erases it all.
  const linkageRows = async () => (await db.query("SELECT count(*) AS n FROM shyware_ra_linkage WHERE scoping_id = $1", [p.poll_id])).rows[0].n;
  await gov.closeProposal("alice", o.org_id, p.poll_id);
  assert.equal(JSON.parse(posted).type, 3);
  assert.equal(await linkageRows(), 2, "a close erases nothing");
  await assert.rejects(gov.reopenProposal("carol", o.org_id, p.poll_id), /role can't/);
  const reopened = await gov.reopenProposal("alice", o.org_id, p.poll_id);
  assert.equal(JSON.parse(posted).type, 13);
  assert.equal(reopened.end_time, 0);
  assert.equal(await linkageRows(), 2);
  await assert.rejects(gov.deleteProposal("carol", o.org_id, p.poll_id), /role can't/);
  const deleted = await gov.deleteProposal("alice", o.org_id, p.poll_id);
  const del = JSON.parse(posted);
  assert.equal(del.type, 14);
  assert.deepEqual(del.data, { scoping_id: p.poll_id });
  assert.ok(crypto.verify(null, openScopeMessage("c1", "bigglom", "shyvoting", JSON.stringify(del.data)), authority.publicKey, Buffer.from(del.signature, "base64")));
  assert.equal(deleted.deleted, true);
  assert.equal(await linkageRows(), 0, "delete erases the RA linkage");
  assert.deepEqual(await gov.listProposals("alice", o.org_id), []);
});

test("tally: weights on weighted polls only; ranked counts first choices", () => {
  const votes = [{ choices: ["a"], weight: 3 }, { choices: ["b"], weight: 1 }];
  assert.deepEqual(tallyOf({ poll: { options: ["a", "b"], weighted: true }, votes, voters: [{}, {}] }).counts, { a: 3, b: 1 });
  assert.deepEqual(tallyOf({ poll: { options: ["a", "b"] }, votes, voters: [{}] }), { counts: { a: 1, b: 1 }, total_weight: 2, ballots: 2, participants: 1, count_match: false });
  assert.deepEqual(tallyOf({ poll: { options: ["a", "b"], voting_method: "ranked" }, votes: [{ choices: ["b", "a"] }], voters: [{}] }).counts, { a: 0, b: 1 });
});
