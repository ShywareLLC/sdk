import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { createRequire } from "node:module";
import { mldsaKey } from "./_mldsa.mjs";

const require = createRequire(import.meta.url);
const { createReconcilingAuthority, recoveryTargetMessage } = require("../adapters/server/reconcilingAuthority.cjs");
const { enrollmentDigest } = require("../adapters/server/twoListRoutes.cjs");
// The enclave's own approval code: what /recovery/tenant/authorize returns.
const approvals = require("../../idv-enclave/recoveryAuthorizations.cjs");

function sqlite() {
  const d = new DatabaseSync(":memory:");
  return { query: async (text, params = []) => {
    const st = d.prepare(text.replace(/\$(\d+)/g, "?$1"));
    return /^\s*SELECT|RETURNING/is.test(text) ? { rows: st.all(...params) } : (st.run(...params), { rows: [] });
  } };
}
const hex = (k) => mldsaKey.rawPublicHex(k.publicKey);

test("one RA for a two-list core: linkage, the target by id only, and a co-sign only for this identity's entry", async () => {
  const enclave = crypto.generateKeyPairSync("ml-dsa-65");
  const raKey = crypto.generateKeyPairSync("ml-dsa-65");
  const mine = "a1".repeat(32), theirs = "b2".repeat(32), ih = "e".repeat(64);
  let live = [mine, theirs];
  const fetchImpl = async (url) => {
    assert.match(String(url), /\/v1\/keybox\/store\/query\/records\/vault$/);
    return { status: 200, json: async () => ({ records: JSON.stringify({ submissions: live.map((submission_id) => ({ submission_id })) }) }) };
  };
  const ra = createReconcilingAuthority({ db: sqlite(), tenant: "keybox", core: "store", reconcileKey: raKey.privateKey, enclavePubKeyHex: hex(enclave), fetchImpl,
    scopeOk: (id) => id === "vault" });
  await ra.onQueued({ op: "submit", scoping_id: "vault", identity_hash: ih, submission_id: mine });
  await ra.onQueued({ op: "submit", scoping_id: "vault", identity_hash: "f".repeat(64), submission_id: theirs });

  const device = crypto.generateKeyPairSync("ml-dsa-65");
  const pub = hex(device), scope = "keybox/store/vault", ts = Math.floor(Date.now() / 1000);
  const ask = (o = {}) => ({ scoping_id: "vault", identity_hash: ih, device_pub_key: pub, timestamp: ts,
    idv_attestation_sig: crypto.sign(null, enrollmentDigest(pub, scope, ih), enclave.privateKey).toString("base64"),
    device_sig: crypto.sign(null, Buffer.from(recoveryTargetMessage(scope, ih, ts)), device.privateKey).toString("base64"), ...o });
  assert.deepEqual(await ra.recoveryTarget(ask()), { old_submission_id: mine }, "the id only");
  await assert.rejects(ra.recoveryTarget(ask({ scoping_id: "other" })), /No such scope/);
  await assert.rejects(ra.recoveryTarget(ask({ idv_attestation_sig: "AA==" })), /isn't enrolled/);

  const data = { scoping_id: "vault", identity_hash: ih, old_submission_id: mine, device_pub_key: pub, submission_nonce: "c".repeat(64), payload_json: "{\"commitment\":\"x\"}" };
  const approval = approvals.createTwoListRecoveryApproval("store", "replace", data, enclave.privateKey);
  const { reconciliation_signature, chain_reconciliation_signature } = await ra.cosign(approval);
  const full = { ...approval, reconciliation_signature, chain_reconciliation_signature };
  const chain = approvals.verifyTwoListRecoveryApproval("store", "replace", data, full, enclave.publicKey, raKey.publicKey);
  assert.ok(chain, "the gate accepts it");
  assert.ok(!Buffer.from(chain.payload, "base64").toString().includes(ih), "the chain approval names no identity");
  // A chain approval for another change (here another entry) isn't co-signed.
  const other = approvals.createTwoListRecoveryApproval("store", "replace", { ...data, old_submission_id: "e".repeat(64) }, enclave.privateKey);
  await assert.rejects(ra.cosign({ ...approval, chain_payload: other.chain_payload, chain_identity_signature: other.chain_identity_signature }), /isn't this change's/);
  await assert.rejects(ra.cosign({ payload: approval.payload, identity_signature: approval.identity_signature }), /Missing the chain approval/);
  await assert.rejects(ra.cosign(approvals.createTwoListRecoveryApproval("store", "replace", { ...data, old_submission_id: theirs }, enclave.privateKey)), /isn't this person's/);
  await assert.rejects(ra.cosign(approvals.createTwoListRecoveryApproval("chat", "replace", data, enclave.privateKey)), /Not this core's/);
  await assert.rejects(ra.cosign(approvals.createRecoveryApproval({ ...data, voter_pub_key: pub, new_submission_nonce: data.submission_nonce }, mine, "", enclave.privateKey)), /isn't the enrollment authority's|Not this core's/);
  await assert.rejects(ra.cosign(approvals.createTwoListRecoveryApproval("store", "replace", data, raKey.privateKey)), /enrollment authority/);

  live = [theirs];
  await assert.rejects(ra.recoveryTarget(ask()), /No entry of yours/, "only a live entry");
  await ra.forgetScope("vault");
  assert.equal((await ra.linked("vault", ih)).size, 0);

  const linkageOnly = createReconcilingAuthority({ db: sqlite(), tenant: "scytale", core: "chat" });
  await assert.rejects(linkageOnly.recoveryTarget(ask()), /no reconciling authority/);
  assert.throws(() => createReconcilingAuthority({ db: sqlite(), tenant: "t", core: "chat", reconcileKey: raKey.privateKey }), /needs enclavePubKeyHex/);
});
