import test from "node:test";
import assert from "node:assert/strict";
import { createHash, createHmac, createPrivateKey, createPublicKey, verify, hkdfSync } from "node:crypto";

import { createVotingClient, castSigMessage } from "../clients/embodiments/votingClient.js";
import { deriveVoteKeypair, voterPqHalf } from "../clients/utilities/voteKeys.js";

const nodePqPublic = (hex) => createPublicKey({ key: { kty: "AKP", alg: "ML-DSA-65", pub: Buffer.from(hex, "hex").toString("base64url") }, format: "jwk" });

test("the ML-DSA-65 key comes from HKDF over the Ed25519 seed: FIPS 204 keygen, verifiable by Node", async () => {
  const edSeed = new Uint8Array(32).fill(7);
  const pq = await voterPqHalf(edSeed);
  const pqSeed = Buffer.from(hkdfSync("sha256", edSeed, new Uint8Array(0), "shyware-voter-mldsa65-v1", 32));
  const node = createPrivateKey({ key: { kty: "AKP", alg: "ML-DSA-65", priv: pqSeed.toString("base64url"), pub: Buffer.from(pq.publicKeyHex, "hex").toString("base64url") }, format: "jwk" });
  assert.equal(Buffer.from(createPublicKey(node).export({ format: "jwk" }).pub, "base64url").toString("hex"), pq.publicKeyHex, "the same key Node derives from that seed");
  const message = new TextEncoder().encode("n:poll:1|3:yes");
  assert.equal(verify(null, message, nodePqPublic(pq.publicKeyHex), Buffer.from(pq.sign(message), "base64")), true);
  assert.equal((await voterPqHalf(edSeed)).publicKeyHex, pq.publicKeyHex, "deterministic per poll key");
  const kp = await deriveVoteKeypair(new Uint8Array(32).fill(1), "POLL");
  assert.match(kp.pq.publicKeyHex, /^[0-9a-f]{3904}$/);
  assert.notEqual((await deriveVoteKeypair(new Uint8Array(32).fill(1), "OTHER")).pq.publicKeyHex, kp.pq.publicKeyHex, "one PQ key per poll");
});

test("a hybrid cast: the device MACs the PQ key's hash, sends it to /attest, and signs the ballot with both signatures", async () => {
  const calls = [];
  const fetchStub = async (url, init = {}) => {
    calls.push({ url: String(url), body: init.body ? JSON.parse(init.body) : null });
    const json = (value) => ({ ok: true, status: 200, json: async () => value, text: async () => JSON.stringify(value) });
    if (String(url).endsWith("/attest")) return json({ idv_attestation_sig: "ab".repeat(64), identity_hash: "e".repeat(64), idv_attestation_sig_pq: "UFE=" });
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
    assert.equal(attest.voter_pub_key_pq, keypair.pq.publicKeyHex);
    const pqHash = createHash("sha256").update(Buffer.from(keypair.pq.publicKeyHex, "hex")).digest("hex");
    const expected = createHmac("sha256", Buffer.from(device.secretHex, "hex"))
      .update(["shyware-ballot-key-request-v1", "u", "d", keypair.publicKeyHex, "POLL", attest.timestamp, "pq:" + pqHash].join("\n")).digest("hex");
    assert.equal(attest.mac, expected);
    const data = JSON.parse(calls.find((c) => c.url === "https://relay.test/ballots").body.tx).data;
    assert.equal(data.voter_pub_key_pq, keypair.pq.publicKeyHex);
    assert.equal(data.idv_attestation_sig_pq, "UFE=");
    assert.equal(verify(null, castSigMessage(data.submission_nonce, "POLL", ["yes"]), nodePqPublic(data.voter_pub_key_pq), Buffer.from(data.voter_sig_pq, "base64")), true);
  } finally {
    globalThis.fetch = previous;
  }
});
