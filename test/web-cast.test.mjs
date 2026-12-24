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
