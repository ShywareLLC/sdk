import test from "node:test";
import assert from "node:assert/strict";

import { ledgerTenant, voteScope } from "../clients/utilities/tenancy.js";
import { createVotingClient } from "../clients/embodiments/votingClient.js";

const seda = { contract_version: "shyvoting-v1", app: { id: "seda-haqq" },
  identity: { attestation_service_base_url: "https://enclave.test" },
  deployment: { ledger_tenancy: "shared", deployment_tier: "community" } };

test("a shared-ledger deployment is a tenant there; a dedicated chain is not", () => {
  assert.deepEqual(ledgerTenant(seda), { tenant: "seda-haqq", ledger: "community" });
  assert.equal(voteScope(seda, "P1"), "seda-haqq/voting/P1");
  const thumbprint = { contract_version: "shyvoting-v1", app: { id: "pop-u-list" }, deployment: {} };
  assert.equal(ledgerTenant(thumbprint), null);
  assert.equal(voteScope(thumbprint, "P1"), "P1");
  assert.equal(ledgerTenant({ ...seda, deployment: { ...seda.deployment, ledger_name: "other" } }).ledger, "other");
  assert.throws(() => ledgerTenant({ ...seda, app: { id: "Bad Id" } }));
  assert.throws(() => ledgerTenant({ ...seda, deployment: { ledger_tenancy: "shared", deployment_tier: "self_hosted" } }));
});

test("a tenant's keys are attested for its full scope on its ledger, and the RA read signs over it", async () => {
  const keypair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const pub = Buffer.from(await crypto.subtle.exportKey("raw", keypair.publicKey)).toString("hex");
  const identityHash = "e".repeat(64);
  let attest = null, target = null;
  const fetchStub = async (url, init = {}) => {
    const path = new URL(String(url)).pathname;
    const reply = (status, body) => ({ ok: status < 400, status, json: async () => body, text: async () => JSON.stringify(body) });
    if (path === "/attest") { attest = JSON.parse(init.body); return reply(200, { idv_attestation_sig: "11".repeat(64), identity_hash: identityHash }); }
    if (path === "/recovery/target") { target = JSON.parse(init.body); return reply(200, { submission_id: "b2" }); }
    return reply(200, { b2: { ballot_id: "b2", choices: ["yes"], voter_pub_key_hash: "11".repeat(32) } });
  };
  const original = globalThis.fetch;
  globalThis.fetch = fetchStub;
  try {
    const client = createVotingClient({ defaultBase: "https://relay.test", fetchImpl: fetchStub, manifest: seda });
    const device = { userId: "u1", deviceId: "d1", secretHex: "ab".repeat(32), identityKeyHex: "cd".repeat(32) };
    assert.deepEqual(await client.findMyBallot({ scopingId: "P1", keypair, device }), { submissionId: "b2", choices: ["yes"] });
    assert.equal(attest.poll_id, "seda-haqq/voting/P1");
    assert.equal(attest.ledger, "community");
    assert.equal(target.poll_id, "P1", "the relay is the tenant's: it takes the poll id");
    const key = await crypto.subtle.importKey("raw", Buffer.from(pub, "hex"), { name: "Ed25519" }, false, ["verify"]);
    assert.ok(await crypto.subtle.verify("Ed25519", key, Buffer.from(target.device_sig, "base64"),
      new TextEncoder().encode(`shyware-recovery-target:v1:seda-haqq/voting/P1:${identityHash}:${target.timestamp}`)));
  } finally {
    globalThis.fetch = original;
  }
});
