import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { createRequire } from "node:module";

import { buildBallot, ballotMessage, ballotOwnerHash, recoveryTargetRequest, pollScope } from "../clients/utilities/tenantBallot.js";
import { mldsaKey } from "./_mldsa.mjs";
import { generateKey } from "../clients/utilities/mldsa.js";
const rawHex = (k) => mldsaKey.rawPublicHex(k);

const require = createRequire(import.meta.url);
const { mountTwoListRoutes, enrollmentDigest } = require("../adapters/server/twoListRoutes.cjs");
const enclave = crypto.generateKeyPairSync("ml-dsa-65");
const enclaveHex = rawHex(enclave.publicKey);
const beacon = { hash: "ab".repeat(32), height: 9 };
const ih = "11".repeat(32);

async function deviceKey() {
  const keypair = await generateKey();
  return { keypair, pub: keypair.publicKeyHex };
}
const enroll = (pub, weight) => ({ identity_hash: ih, weight, idv_attestation_sig: crypto.sign(null, enrollmentDigest(pub, pollScope("bigglom", "o1-p"), ih, weight), enclave.privateKey).toString("hex") });

async function serve(onQueued) {
  const routes = {}, seen = [];
  const app = { get: (p, ...h) => (routes["GET " + p] = h), post: (p, ...h) => (routes["POST " + p] = h) };
  mountTwoListRoutes(app, { tenant: "bigglom", core: "voting", prefix: "/api/ledger/voting", authorityPubKeyHex: enclaveHex, onQueued: (x) => onQueued.push(x),
    fetchImpl: async (url, init) => { seen.push([url, init?.body && JSON.parse(init.body)]); return { status: 202, json: async () => ({ queued: true }) }; } });
  const submit = async (body) => {
    const res = { status: 200, set() {}, json() { return this; } };
    res.status = function (c) { this.code = c; return this; };
    res.code = 200;
    for (const h of routes["POST /api/ledger/voting/submit"]) { let next = false; await h({ body: structuredClone(body), params: {} }, res, () => { next = true; }); if (!next) break; }
    return res.code;
  };
  return { submit, seen };
}

test("ballot message matches the core's encoding", () => {
  assert.equal(ballotMessage(2, "n", "p", ["yes", "né"]), "n:p:2|3:yes|3:né");
  assert.equal(ballotMessage(6, "n", "p", []), "update:n:p:0");
});

test("a weighted ballot built on the device is accepted by the server and queued with its linkage", async () => {
  const { keypair, pub } = await deviceKey();
  const queued = [];
  const s = await serve(queued);
  {
    const { envelope, submissionId } = await buildBallot({ pollId: "o1-p", keypair, voterPubHex: pub, enrollment: enroll(pub, 3), beacon, choices: ["yes"] });
    assert.equal(envelope.data.weight, 3);
    assert.equal(await s.submit(envelope), 202);
    assert.equal(s.seen[0][0], "http://127.0.0.1:8095/v1/bigglom/voting/submit");
    assert.deepEqual(queued[0], { op: "cast", scoping_id: "o1-p", identity_hash: ih, old_submission_id: null, submission_id: submissionId });
    // A weight other than the enrolled one is refused before it reaches the ledger.
    const forged = structuredClone(envelope); forged.data.weight = 5;
    assert.equal((await s.submit(forged)), 403);
    // An enrollment for another tenant's poll of the same id is refused.
    const other = await buildBallot({ pollId: "o1-p", keypair, voterPubHex: pub, beacon, choices: ["yes"],
      enrollment: { identity_hash: ih, idv_attestation_sig: crypto.sign(null, enrollmentDigest(pub, "other/voting/o1-p", ih), enclave.privateKey).toString("hex") } });
    assert.equal((await s.submit(other.envelope)), 403);
    const upd = await buildBallot({ type: 6, pollId: "o1-p", keypair, voterPubHex: pub, enrollment: enroll(pub, 3), beacon, choices: ["no"], oldSubmissionId: submissionId });
    assert.equal((await s.submit(upd.envelope)), 202);
    assert.equal(queued[1].op, "update");
    assert.equal(queued[1].old_submission_id, submissionId);
  }
});

test("the device's ballot passes the enclave's release builder", async (t) => {
  let sep;
  try { sep = require(new URL("../../idv-enclave/separatedPublication.cjs", import.meta.url).pathname); } catch { return t.skip("enclave source not on this machine"); }
  const { keypair, pub } = await deviceKey();
  const { envelope } = await buildBallot({ pollId: "o1-p", keypair, voterPubHex: pub, enrollment: enroll(pub, 3), beacon, choices: ["yes"] });
  const poll = { poll_id: "o1-p", options: ["yes", "no"], voting_method: "plurality", status: "pending", start_time: 0, end_time: 9e9, weighted: true };
  const records = JSON.stringify({ contract: "shyvoting-inspection-v1", poll, votes: [], voters: [] });
  const snap = { records, records_root: crypto.createHash("sha256").update("shyvoting-state-v2:poll:o1-p\0" + records).digest("hex") };
  const out = sep.buildSeparatedRelease(snap, [envelope], enclave.publicKey, { 9: beacon.hash }, 100, null, [], { enrollmentScope: "bigglom/voting/o1-p" });
  assert.equal(out.ballots[0].weight, 3);
  assert.equal(out.ballots[0].voter_pub_key_hash, await ballotOwnerHash(pub, "o1-p"));
});

test("recovery target request is signed by the new key", async () => {
  const { keypair, pub } = await deviceKey();
  const body = await recoveryTargetRequest({ tenant: "bigglom", pollId: "o1-p", keypair, voterPubHex: pub, enrollment: enroll(pub, 3), now: () => 77 });
  assert.ok(mldsaKey.verify(pub, `shyware-recovery-target:v1:bigglom/voting/o1-p:${ih}:77`, body.device_sig));
  assert.equal(body.weight, 3);
});

test("sealed ballot: commitment only, then a reveal the gate's adapter accepts", async () => {
  const { sealedCommitment, buildReveal } = await import("../clients/utilities/tenantBallot.js");
  assert.equal(await sealedCommitment("poll", ["yes"], "5".repeat(64)), "3a2d24f43ed843d8558c962db33262b49866257a0b58b95381be287a66f9320c");
  const { keypair, pub } = await deviceKey();
  const cast = await buildBallot({ type: 2, pollId: "o1-p", keypair, voterPubHex: pub, enrollment: enroll(pub), beacon, choices: ["yes"], sealed: true });
  assert.deepEqual(cast.envelope.data.choices, []);
  assert.equal(cast.envelope.data.commitment, await sealedCommitment("o1-p", ["yes"], cast.sealed.salt));
  assert.equal(JSON.stringify(cast.envelope).includes("yes"), false);
  const queued = [];
  const { submit, seen } = await serve(queued);
  assert.equal(await submit(cast.envelope), 202);
  const reveal = await buildReveal({ pollId: "o1-p", keypair, voterPubHex: pub, ballotId: cast.submissionId, choices: cast.sealed.choices, salt: cast.sealed.salt, beacon });
  assert.equal(reveal.envelope.type, 8);
  assert.equal(await submit(reveal.envelope), 202);
  assert.equal(queued.length, 1, "a reveal changes no linkage");
  assert.equal(seen.length, 2);
  const forged = structuredClone(reveal.envelope);
  forged.data.choices = ["no"];
  assert.equal(await submit(forged), 403);
});
