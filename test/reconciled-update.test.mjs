import test from "node:test";
import assert from "node:assert/strict";

import { createVotingClient } from "../clients/embodiments/votingClient.js";
import { generateKey } from "../clients/utilities/mldsa.js";
import { verifies } from "./_mldsa.mjs";

test("a browser's reconciled update carries no receipt and its approved web session", async () => {
  const calls = [];
  const fetchStub = async (url, init = {}) => {
    calls.push({ url: String(url), body: init.body ? JSON.parse(init.body) : null });
    const json = (value) => ({ ok: true, status: 200, json: async () => value, text: async () => JSON.stringify(value) });
    if (String(url).endsWith("/attest")) return json({ idv_attestation_sig: "abcd", identity_hash: "id-hash" });
    if (String(url).endsWith("/health")) return json({ result: { sync_info: { latest_block_height: "7", latest_block_hash: "AB".repeat(32) } } });
    return json({ queued: true });
  };
  const previous = globalThis.fetch;
  globalThis.fetch = fetchStub;
  try {
    const manifest = { contract_version: "shyvoting-v1", identity: { attestation_service_base_url: "https://enclave.test" } };
    const client = createVotingClient({ defaultBase: "https://relay.test", fetchImpl: fetchStub, manifest });
    const keypair = await generateKey();
    const device = { userId: "u", deviceId: "d", secretHex: "00".repeat(32), identityKeyHex: "11" };
    const result = await client.updateVoteReconciled({ scopingId: "POLL", newChoices: ["yes"], device, keypair, webSession: { id: "s", secret: "x" } });
    const update = calls.find((c) => c.url === "https://relay.test/ballots/update").body;
    assert.equal(update.old_submission_id, undefined, "the relay finds the old ballot itself");
    assert.equal(update.tx, undefined);
    assert.equal(update.identity_hash, "id-hash");
    assert.deepEqual(update.new_choices, ["yes"]);
    assert.deepEqual(update.web_session, { id: "s", secret: "x" });
    assert.match(result.submissionId, /^[0-9a-f]{64}$/);

    await client.updateVoteReconciled({ scopingId: "POLL", newChoices: [], device, keypair });
    const withdrawal = calls.filter((c) => c.url === "https://relay.test/ballots/update").at(-1).body;
    assert.deepEqual(withdrawal.new_choices, []);
    assert.equal(withdrawal.web_session, undefined);
  } finally {
    globalThis.fetch = previous;
  }
});
