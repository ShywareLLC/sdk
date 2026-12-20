import test from "node:test";
import assert from "node:assert/strict";
import { requestPresentation, checkPresentation, awaitPresentation } from "../clients/utilities/identusPresentation.js";

const pub = "c".repeat(64);
const base = { gateBase: "https://enclave/", ledger: "community", scope: "bigglom/voting/p1", devicePubHex: pub };

function enclave(answers) {
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push({ url, body: JSON.parse(init.body) });
    const [status, body] = answers.shift();
    return { ok: status >= 200 && status < 300, status, json: async () => body };
  };
  return { calls, fetchImpl };
}

test("requestPresentation sends the scope and device key", async () => {
  const e = enclave([[200, { presentation_id: "11111111-1111-1111-1111-111111111111", invitation_url: "https://agent/?_oob=x" }]]);
  const out = await requestPresentation({ ...base, fetchImpl: e.fetchImpl });
  assert.deepEqual(out, { presentationId: "11111111-1111-1111-1111-111111111111", invitationUrl: "https://agent/?_oob=x" });
  assert.equal(e.calls[0].url, "https://enclave/identus/presentation-request");
  assert.deepEqual(e.calls[0].body, { ledger: "community", scope: "bigglom/voting/p1", voter_pub_key: pub });
  await assert.rejects(requestPresentation({ ...base, devicePubHex: "zz" }));
});

test("checkPresentation: 202 is pending, 200 returns the base64 attestation, 403 throws with its code", async () => {
  const e = enclave([
    [202, { status: "pending" }],
    [200, { idv_attestation_sig: "00ff", identity_hash: "a".repeat(64), voter_pub_key: pub, signed_scope: "p1" }],
    [403, { error: "Credential revoked", code: "revoked" }],
  ]);
  const o = { ...base, presentationId: "id", fetchImpl: e.fetchImpl };
  assert.equal(await checkPresentation(o), null);
  assert.deepEqual(await checkPresentation(o), { identity_hash: "a".repeat(64), idv_attestation_sig: "AP8=", idvAttestationSigHex: "00ff", signed_scope: "p1" });
  await assert.rejects(checkPresentation(o), (err) => err.code === "revoked" && err.status === 403);
  assert.equal(e.calls[0].body.presentation_id, "id");
});

test("awaitPresentation polls until verified, and times out", async () => {
  const e = enclave([[202, {}], [202, {}], [200, { idv_attestation_sig: "00", identity_hash: "b".repeat(64), signed_scope: "p1" }]]);
  const out = await awaitPresentation({ ...base, presentationId: "id", intervalMs: 1, fetchImpl: e.fetchImpl });
  assert.equal(out.identity_hash, "b".repeat(64)); assert.equal(e.calls.length, 3);
  const slow = enclave([[202, {}], [202, {}], [202, {}]]);
  await assert.rejects(awaitPresentation({ ...base, presentationId: "id", intervalMs: 5, timeoutMs: 8, fetchImpl: slow.fetchImpl }), (err) => err.code === "timeout");
});
