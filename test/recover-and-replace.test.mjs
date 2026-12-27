import { test } from "node:test";
import assert from "node:assert/strict";
import { recoverAndReplace, createDeviceKey } from "../clients/utilities/twoListClient.js";

test("recoverAndReplace on a sign-in tenant sends the ID token, not a device proof, and attaches both signatures", async () => {
  const { keypair, devicePubHex } = await createDeviceKey();
  const old = "ab".repeat(32), seen = {};
  const client = {
    recoveryTarget: async (b) => { seen.target = b; return { old_submission_id: old }; },
    beacon: async () => ({ hash: "cd".repeat(32), height: 9 }),
    cosignRecovery: async (a) => { seen.cosign = a; return { reconciliation_signature: "ra-sig" }; },
    submit: async (env) => { seen.env = env; return true; },
  };
  const fetchImpl = async (url, init) => {
    seen.url = url; seen.body = JSON.parse(init.body);
    return { ok: true, status: 200, json: async () => ({ payload: "p", identity_signature: "id-sig" }) };
  };
  const out = await recoverAndReplace({ client, gateBase: "https://gate.test", ledger: "community", scope: { tenant: "keybox", core: "store", scopingId: "vault-1" },
    idToken: "a.b.c", keypair, devicePubHex, enrollment: { identity_hash: "12".repeat(32), idv_attestation_sig: "c2ln" }, payload: { content_commitment: "x" }, fetchImpl });
  assert.equal(seen.url, "https://gate.test/recovery/tenant/authorize");
  assert.equal(seen.body.id_token, "a.b.c");
  assert.equal(seen.body.mac, undefined);
  assert.equal(seen.body.op, "replace");
  assert.equal(seen.body.data.old_submission_id, old);
  assert.deepEqual(seen.env.data.recovery_authorization, { payload: "p", identity_signature: "id-sig", reconciliation_signature: "ra-sig" });
  assert.equal(out.oldSubmissionId, old);
});
