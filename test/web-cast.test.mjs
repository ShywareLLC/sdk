import test from "node:test";
import assert from "node:assert/strict";

import { createVotingClient } from "../clients/embodiments/votingClient.js";
import { generateKey } from "../clients/utilities/mldsa.js";
import { verifies } from "./_mldsa.mjs";

test("a browser cast carries its phone approval and reports a write-only acceptance", async () => {
  const calls = [];
  let writeOnly = false;
  const fetchStub = async (url, init = {}) => {
    calls.push({ url: String(url), body: init.body ? JSON.parse(init.body) : null });
    const json = (value) => ({ ok: true, status: 200, json: async () => value, text: async () => JSON.stringify(value) });
    if (String(url).endsWith("/attest")) return json({ idv_attestation_sig: "abcd", identity_hash: "id-hash" });
    if (String(url).endsWith("/health")) return json({ result: { sync_info: { latest_block_height: "7", latest_block_hash: "AB".repeat(32) } } });
    return json(writeOnly ? { queued: true, write_only: true } : { queued: true });
  };
  const previous = globalThis.fetch;
  globalThis.fetch = fetchStub;
  try {
    const manifest = { contract_version: "shyvoting-v1", identity: { attestation_service_base_url: "https://enclave.test" } };
    const client = createVotingClient({ defaultBase: "https://relay.test", fetchImpl: fetchStub, manifest });
    const keypair = await generateKey();
    const device = { userId: "u", deviceId: "d", secretHex: "00".repeat(32), identityKeyHex: "11" };

    const kept = await client.voteSubmission({ scopingId: "POLL", payload: "yes", device, keypair, webSession: { id: "s", secret: "x" } });
    const cast = calls.find((c) => c.url === "https://relay.test/ballots").body;
    assert.deepEqual(cast.web_session, { id: "s", secret: "x" });
    assert.equal(typeof cast.tx, "string");
    assert.notEqual(kept.writeOnly, true);

    writeOnly = true;
    const unapproved = await client.voteSubmission({ scopingId: "POLL2", payload: "no", device, keypair });
    assert.equal(calls.filter((c) => c.url === "https://relay.test/ballots").at(-1).body.web_session, undefined);
    assert.deepEqual(unapproved, { writeOnly: true });
  } finally {
    globalThis.fetch = previous;
  }
});

test("a zk poll's cast registers first, then carries a membership proof for its key and nonce", async () => {
  const { membershipEngine, newMembershipSecret, membershipBallotMessage } = await import("../clients/utilities/membership.js");
  const e = await membershipEngine();
  const secretHex = newMembershipSecret();
  const leaves = [await e.commitment(newMembershipSecret())];
  const calls = [];
  const fetchStub = async (url, init = {}) => {
    const u = String(url);
    calls.push({ url: u, body: init.body ? JSON.parse(init.body) : null });
    const json = (value, status = 200) => ({ ok: true, status, json: async () => value, text: async () => JSON.stringify(value) });
    if (u.endsWith("/attest")) return json({ idv_attestation_sig: "abcd", identity_hash: "aa".repeat(32) });
    if (u.endsWith("/health")) return json({ result: { sync_info: { latest_block_height: "7", latest_block_hash: "AB".repeat(32) } } });
    if (u.endsWith("/polls/ZK")) return json({ poll_id: "ZK", zk: true });
    if (u.endsWith("/membership")) return json({ root: await e.root(leaves), leaves, members: [] });
    if (u.endsWith("/membership/register")) return json({ queued: true }, 202);
    return json({ queued: true });
  };
  const previous = globalThis.fetch;
  globalThis.fetch = fetchStub;
  try {
    const manifest = { contract_version: "shyvoting-v1", identity: { attestation_service_base_url: "https://enclave.test" } };
    const client = createVotingClient({ defaultBase: "https://relay.test", fetchImpl: fetchStub, manifest });
    const keypair = await generateKey();
    const device = { userId: "u", deviceId: "d", secretHex: "00".repeat(32), identityKeyHex: "11" };

    await assert.rejects(client.voteSubmission({ scopingId: "ZK", payload: "yes", device, keypair }), { code: "membership_required" });
    await assert.rejects(client.voteSubmission({ scopingId: "ZK", payload: "yes", device, keypair, membershipSecretHex: secretHex }), { code: "membership_pending" });
    assert.equal(await client.ensureMembership({ device, secretHex }), false);
    const reg = calls.find((c) => c.url === "https://relay.test/membership/register").body;
    assert.equal(reg.op, "register");
    assert.equal(reg.data.commitment, await e.commitment(secretHex));
    assert.equal(calls.find((c) => c.url === "https://enclave.test/attest").body.poll_id, `~membership:${reg.data.commitment}`);

    leaves.push(reg.data.commitment);
    assert.equal(await client.ensureMembership({ device, secretHex }), true);
    await client.voteSubmission({ scopingId: "ZK", payload: "yes", device, keypair, membershipSecretHex: secretHex });
    const data = JSON.parse(calls.filter((c) => c.url === "https://relay.test/ballots").at(-1).body.tx).data;
    assert.equal(data.membership.root, await e.root(leaves));
    assert.equal(data.membership.tag, await e.tag(secretHex, "ZK"));
    const msg = await membershipBallotMessage("ZK", data.voter_pub_key, data.submission_nonce);
    assert.ok(await e.verify({ proof: Buffer.from(data.membership.proof, "base64"), root: data.membership.root, tag: data.membership.tag, pollId: "ZK", msg }));
  } finally {
    globalThis.fetch = previous;
  }
});

test("a person's second device registers its own commitment, under its own scope", async () => {
  const { membershipEngine, newMembershipSecret } = await import("../clients/utilities/membership.js");
  const e = await membershipEngine();
  const phone = await e.commitment(newMembershipSecret());
  const calls = [];
  const fetchStub = async (url, init = {}) => {
    const u = String(url);
    calls.push({ url: u, body: init.body ? JSON.parse(init.body) : null });
    const json = (value) => ({ ok: true, status: 200, json: async () => value, text: async () => JSON.stringify(value) });
    if (u.endsWith("/attest")) return json({ idv_attestation_sig: "abcd", identity_hash: "bb".repeat(32) });
    if (u.endsWith("/health")) return json({ result: { sync_info: { latest_block_height: "7", latest_block_hash: "AB".repeat(32) } } });
    if (u.endsWith("/membership")) return json({ leaves: [phone], members: ["aa".repeat(32)] });
    return json({ queued: true });
  };
  const manifest = { contract_version: "shyvoting-v1", identity: { attestation_service_base_url: "https://enclave.test" } };
  const previous = globalThis.fetch;
  globalThis.fetch = fetchStub;
  try {
    const client = createVotingClient({ defaultBase: "https://relay.test", fetchImpl: fetchStub, manifest });
    const device = { userId: "u", deviceId: "d", secretHex: "00".repeat(32), identityKeyHex: "11" };
    const secretHex = newMembershipSecret();
    assert.equal(await client.ensureMembership({ device, secretHex }), false);
    const reg = calls.find((c) => c.url.endsWith("/membership/register")).body;
    assert.equal(reg.op, "register");
    assert.equal(reg.data.commitment, await e.commitment(secretHex));
    assert.equal(calls.find((c) => c.url.endsWith("/attest")).body.poll_id, `~membership:${reg.data.commitment}`);
  } finally {
    globalThis.fetch = previous;
  }
});
