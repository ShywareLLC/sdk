import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";

import { createVotingClient, ballotOwnerCommitment, pickOwnBallot } from "../clients/embodiments/votingClient.js";

const chainCommitment = (pub, poll) =>
  createHash("sha256").update(`partition-migration-auth:${pub}:${poll}`).digest("hex");

test("the owner commitment is the one the chain stores", async () => {
  const pub = "ab".repeat(32);
  assert.equal(await ballotOwnerCommitment(pub, "POLL"), chainCommitment(pub, "POLL"));
});

test("only this key's current ballot is picked", () => {
  const mine = chainCommitment("aa".repeat(32), "P");
  const votes = {
    old: { ballot_id: "old", choices: ["yes"], voter_pub_key_hash: mine, superseded: true },
    cur: { ballot_id: "cur", choices: ["no"], voter_pub_key_hash: mine },
    other: { ballot_id: "other", choices: ["yes"], voter_pub_key_hash: "ff".repeat(32) }
  };
  assert.deepEqual(pickOwnBallot(votes, mine), { submissionId: "cur", choices: ["no"] });
  assert.equal(pickOwnBallot({ other: votes.other }, mine), null, "no ballot of mine");
  assert.equal(pickOwnBallot({}, mine), null);
  assert.equal(pickOwnBallot(null, mine), null);
});

test("findMyBallot reads the public ledger with the device's own key and sends nothing identifying", async () => {
  const keypair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const pub = Buffer.from(await crypto.subtle.exportKey("raw", keypair.publicKey)).toString("hex");
  const calls = [];
  const fetchStub = async (url, init = {}) => {
    calls.push({ url: String(url), init });
    return { ok: true, status: 200, json: async () => ({
      b1: { ballot_id: "b1", choices: ["yes"], voter_pub_key_hash: chainCommitment(pub, "POLL 1") },
      b2: { ballot_id: "b2", choices: ["no"], voter_pub_key_hash: "00".repeat(32) }
    }) };
  };
  const client = createVotingClient({ defaultBase: "https://relay.test", fetchImpl: fetchStub, manifest: { contract_version: "shyvoting-v1" } });
  assert.deepEqual(await client.findMyBallot({ scopingId: "POLL 1", keypair }), { submissionId: "b1", choices: ["yes"] });
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, "https://relay.test/polls/POLL%201/votes");
  assert.equal(calls[0].init.method ?? "GET", "GET");
  assert.equal(JSON.stringify(calls[0].init).includes(pub), false, "the key never leaves the device");
});
