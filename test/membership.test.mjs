import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { membershipEngine, newMembershipSecret, buildRegistration, proveMembership, membershipBallotMessage, registrationMessage, isRegistered } from "../clients/utilities/membership.js";
import { buildBallot } from "../clients/utilities/tenantBallot.js";
import { mldsaKey } from "./_mldsa.mjs";

// Shared with core protocol/zkmembership (TestEnginesAgreeAndHashesArePinned).
const GOLDEN = {
  commitment01: "6d0101331c05483ff041c34d3585cb4b85ba374a193add249a06de21548a7475",
  tag01poll1: "f736db73797906612df2c03e6b2f776447487048d41af8093c36ee719daac86c",
};

function device() {
  const k = crypto.generateKeyPairSync("ml-dsa-65");
  return { pub: mldsaKey.rawPublicHex(k.publicKey), keypair: { sign: async (m) => crypto.sign(null, Buffer.from(m), k.privateKey) }, publicKey: k.publicKey };
}

test("the shipped prover hashes as the chain does", async () => {
  const e = await membershipEngine();
  assert.equal(await e.commitment("01".repeat(32)), GOLDEN.commitment01);
  assert.equal(await e.tag("01".repeat(32), "poll-1"), GOLDEN.tag01poll1);
});

test("a registered member proves a cast for its key and nonce; anything else fails", async () => {
  const e = await membershipEngine();
  const mine = newMembershipSecret();
  const others = await Promise.all([1, 2, 3].map(() => e.commitment(newMembershipSecret())));
  const leaves = [others[0], await e.commitment(mine), others[1], others[2]];
  const registry = { root: await e.root(leaves), leaves };
  assert.ok(await isRegistered({ secretHex: mine, registry }));
  const d = device();
  const nonce = "ab".repeat(32);
  const m = await proveMembership({ secretHex: mine, registry, pollId: "p1", voterPubHex: d.pub, nonce });
  assert.equal(m.root, registry.root);
  const proof = Buffer.from(m.proof, "base64");
  assert.ok(proof.length < 80000, `proof is ${proof.length} bytes`);
  const msg = await membershipBallotMessage("p1", d.pub, nonce);
  assert.ok(await e.verify({ proof, root: m.root, tag: m.tag, pollId: "p1", msg }));
  assert.equal(await e.verify({ proof, root: m.root, tag: m.tag, pollId: "p2", msg }), false);
  assert.equal(await e.verify({ proof, root: m.root, tag: m.tag, pollId: "p1", msg: await membershipBallotMessage("p1", d.pub, "cd".repeat(32)) }), false);
  await assert.rejects(proveMembership({ secretHex: newMembershipSecret(), registry, pollId: "p1", voterPubHex: d.pub, nonce }), /not registered/);
});

test("registration and a zk cast carry what the gate checks", async () => {
  const d = device();
  const secretHex = newMembershipSecret();
  const enrollment = { identity_hash: "1".repeat(64), idv_attestation_sig: "AA==" };
  const beacon = { hash: "c".repeat(64), height: 7 };
  const reg = await buildRegistration({ secretHex, keypair: d.keypair, voterPubHex: d.pub, enrollment, beacon });
  assert.equal(reg.op, "register");
  assert.equal(reg.data.scoping_id, "registry");
  assert.ok(crypto.verify(null, Buffer.from(registrationMessage("register", reg.data.submission_nonce, reg.data.commitment)), d.publicKey, Buffer.from(reg.data.voter_sig, "base64")));

  const e = await membershipEngine();
  const registry = { leaves: [reg.data.commitment] };
  registry.root = await e.root(registry.leaves);
  const { envelope } = await buildBallot({ pollId: "zk-1", keypair: d.keypair, voterPubHex: d.pub, enrollment, beacon, choices: ["yes"], membership: { secretHex, registry } });
  const m = envelope.data.membership;
  assert.ok(await e.verify({ proof: Buffer.from(m.proof, "base64"), root: m.root, tag: m.tag, pollId: "zk-1", msg: await membershipBallotMessage("zk-1", d.pub, envelope.data.submission_nonce) }));
  assert.ok(JSON.stringify(envelope).length < 131072 - 16384, "a zk cast fits a dispatch");
});
