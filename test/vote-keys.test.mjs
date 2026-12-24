import test from "node:test";
import assert from "node:assert/strict";
import { createHmac, hkdfSync } from "node:crypto";

import { createVotingClient, castSigMessage } from "../clients/embodiments/votingClient.js";
import { deriveVoteKeypair } from "../clients/utilities/voteKeys.js";
import { keyFromSeed, generateKey, verify as mldsaVerify } from "../clients/utilities/mldsa.js";
import { mldsaKey, verifies } from "./_mldsa.mjs";

test("a poll key is FIPS 204 keygen over HKDF(seed, info|poll): the same key Node and core derive from that seed", async () => {
  const seed = new Uint8Array(32).fill(7);
  const kp = await deriveVoteKeypair(seed, "POLL");
  const pollSeed = Buffer.from(hkdfSync("sha256", seed, new Uint8Array(0), "shyware-vote-key-v1|POLL", 32));
  assert.equal(mldsaKey.rawPublicHex(mldsaKey.privateKey(pollSeed)), kp.publicKeyHex);
  assert.match(kp.publicKeyHex, /^[0-9a-f]{3904}$/);
  const message = new TextEncoder().encode("n:poll:1|3:yes");
  const sig = await kp.sign(message);
  assert.equal(sig.length, 3309);
  assert.ok(verifies(kp.publicKeyHex, message, sig), "Node verifies the browser's signature");
  assert.ok(await mldsaVerify(kp.publicKeyHex, message, sig));
  assert.equal(await mldsaVerify(kp.publicKeyHex, new TextEncoder().encode("other"), sig), false);
  assert.equal((await deriveVoteKeypair(seed, "POLL")).publicKeyHex, kp.publicKeyHex, "deterministic per poll");
  assert.notEqual((await deriveVoteKeypair(seed, "OTHER")).publicKeyHex, kp.publicKeyHex, "one key per poll");
  assert.notEqual((await deriveVoteKeypair(seed, "POLL", { infoPrefix: "x" })).publicKeyHex, kp.publicKeyHex, "prefixes separate apps");
  const fresh = await generateKey();
  assert.equal((await keyFromSeed(fresh.seedHex)).publicKeyHex, fresh.publicKeyHex, "a stored seed is the whole key");
});

test("a cast: the device MACs its ML-DSA-65 key for /attest and signs the ballot with it, no other fields", async () => {
  const calls = [];
  const fetchStub = async (url, init = {}) => {
    calls.push({ url: String(url), body: init.body ? JSON.parse(init.body) : null });
    const json = (value) => ({ ok: true, status: 200, json: async () => value, text: async () => JSON.stringify(value) });
    if (String(url).endsWith("/attest")) return json({ idv_attestation_sig: "ab".repeat(3309), identity_hash: "e".repeat(64) });
    if (String(url).endsWith("/health")) return json({ result: { sync_info: { latest_block_height: "7", latest_block_hash: "AB".repeat(32) } } });
    return json({ queued: true });
  };
  const previous = globalThis.fetch;
  globalThis.fetch = fetchStub;
  try {
    const manifest = { contract_version: "shyvoting-v1", identity: { attestation_service_base_url: "https://enclave.test" } };
    const client = createVotingClient({ defaultBase: "https://relay.test", fetchImpl: fetchStub, manifest });
    const keypair = await deriveVoteKeypair(new Uint8Array(32).fill(3), "POLL");
    const device = { userId: "u", deviceId: "d", secretHex: "00".repeat(32), identityKeyHex: "11".repeat(32) };
    await client.voteSubmission({ scopingId: "POLL", payload: "yes", device, keypair });
    const attest = calls.find((c) => c.url === "https://enclave.test/attest").body;
    assert.equal(attest.voter_pub_key, keypair.publicKeyHex);
    const expected = createHmac("sha256", Buffer.from(device.secretHex, "hex"))
      .update(["shyware-ballot-key-request-v1", "u", "d", keypair.publicKeyHex, "POLL", attest.timestamp].join("\n")).digest("hex");
    assert.equal(attest.mac, expected);
    const data = JSON.parse(calls.find((c) => c.url === "https://relay.test/ballots").body.tx).data;
    assert.equal(data.voter_pub_key, keypair.publicKeyHex);
    assert.ok(verifies(data.voter_pub_key, castSigMessage(data.submission_nonce, "POLL", ["yes"]), data.voter_sig));
    assert.deepEqual(Object.keys(data).filter((k) => k.endsWith("_pq")), [], "no hybrid fields");
  } finally {
    globalThis.fetch = previous;
  }
});
