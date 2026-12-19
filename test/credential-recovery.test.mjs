import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { createRequire } from "node:module";

import { issueMessage as clientMessage, recoveryScope as clientScope, requestCredential } from "../clients/utilities/credentialRecovery.js";
import { createDeviceKey } from "../clients/utilities/twoListClient.js";

const require = createRequire(import.meta.url);
const { mountCredentialRecovery, identusIssuer, memoryRecords, recoveryScope, issueMessage } = require("../adapters/server/credentialRecovery.cjs");

const enclave = crypto.generateKeyPairSync("ed25519");
const enclavePubHex = enclave.publicKey.export({ format: "der", type: "spki" }).subarray(12).toString("hex");
const SCOPE = "bigglom-com/recovery/holder";
const person = "77".repeat(32);

// A fake enclave /attest: same person -> same identity_hash, whatever the device.
function enclaveFetch(identityHash) {
  return async (url, init) => {
    const b = JSON.parse(init.body);
    const sig = crypto.sign(null, crypto.createHash("sha256").update(b.voter_pub_key + b.poll_id + identityHash).digest(), enclave.privateKey).toString("hex");
    return new Response(JSON.stringify({ identity_hash: identityHash, idv_attestation_sig: sig }), { status: 200 });
  };
}

function fakeIssuer() {
  const calls = [];
  let n = 0;
  return { calls, offer: async ({ claims }) => { calls.push(["offer", claims]); n += 1; return { recordId: `rec-${n}`, invitationUrl: `https://agent/oob?_oob=${n}` }; },
    revoke: async (id) => { calls.push(["revoke", id]); } };
}

// A minimal Express stand-in: captures the handler chain and runs it.
function harness(opts) {
  let chain;
  const app = { post: (_p, ...h) => { chain = h; } };
  mountCredentialRecovery(app, opts);
  const call = async (body) => {
    let status = 200, out;
    const res = { status(s) { status = s; return this; }, json(j) { out = j; return this; } };
    for (const h of chain.slice(0, -1)) await new Promise((next) => h({ body }, res, next));
    await chain.at(-1)({ body }, res);
    return { status, body: out };
  };
  return call;
}

function serverFetch(call) {
  return async (url, init) => {
    if (url.includes("/attest")) return enclaveFetch(person)(url, init);
    const { status, body } = await call(JSON.parse(init.body));
    return new Response(JSON.stringify(body), { status });
  };
}

test("client and server agree on the scope and the signed message", () => {
  assert.equal(recoveryScope("bigglom-com"), SCOPE);
  assert.equal(clientScope("bigglom-com"), SCOPE);
  assert.equal(clientMessage(SCOPE, 1, "ab"), issueMessage(SCOPE, 1, "ab"));
});

test("a new device for the same person revokes the old credential and gets a new one", async () => {
  const issuer = fakeIssuer();
  const call = harness({ tenant: "bigglom-com", authorityPubKeyHex: enclavePubHex, issuer, records: memoryRecords() });
  const device = { userId: "bigglom-com:u1", deviceId: "d", secretHex: "00".repeat(32), identityKeyHex: "11".repeat(32) };
  const ask = async () => { const k = await createDeviceKey(); return requestCredential({ apiBase: "https://x", gateBase: "https://enclave", ledger: "community", tenant: "bigglom-com", device, keypair: k.keypair, devicePubHex: k.devicePubHex, fetchImpl: serverFetch(call) }); };

  const first = await ask();
  assert.deepEqual(first, { recordId: "rec-1", invitationUrl: "https://agent/oob?_oob=1", replaced: false });
  const second = await ask(); // lost phone, new device key, re-verified
  assert.deepEqual(second, { recordId: "rec-2", invitationUrl: "https://agent/oob?_oob=2", replaced: true });
  assert.deepEqual(issuer.calls, [["offer", { member: "bigglom-com" }], ["revoke", "rec-1"], ["offer", { member: "bigglom-com" }]]);
  assert.ok(!JSON.stringify(issuer.calls).includes(person), "identity_hash never reaches the credential");
});

test("refuses unenrolled keys, other scopes, bad device signatures, stale and replayed requests", async () => {
  const issuer = fakeIssuer();
  let t = 1_000_000;
  const call = harness({ tenant: "bigglom-com", authorityPubKeyHex: enclavePubHex, issuer, records: memoryRecords(), now: () => t });
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519");
  const pub = publicKey.export({ format: "der", type: "spki" }).subarray(12).toString("hex");
  const attest = (scope) => crypto.sign(null, crypto.createHash("sha256").update(pub + scope + person).digest(), enclave.privateKey).toString("base64");
  const req = (o = {}) => {
    const timestamp = o.timestamp ?? t, nonce = o.nonce ?? crypto.randomBytes(16).toString("hex");
    return { device_pub_key: pub, identity_hash: person, idv_attestation_sig: o.att ?? attest(SCOPE), timestamp, nonce,
      device_sig: crypto.sign(null, Buffer.from(issueMessage(o.signScope ?? SCOPE, timestamp, nonce)), privateKey).toString("base64") };
  };
  assert.equal((await call(req({ att: attest("keybox/store/vault-1") }))).status, 403);
  assert.equal((await call(req({ att: crypto.randomBytes(64).toString("base64") }))).status, 403);
  assert.equal((await call(req({ signScope: "other/recovery/holder" }))).status, 403);
  assert.equal((await call(req({ timestamp: t - 10 * 60 * 1000 }))).status, 403);
  const ok = req();
  assert.equal((await call(ok)).status, 200);
  assert.equal((await call(ok)).status, 409);
  assert.equal(issuer.calls.length, 1);
});

test("identusIssuer speaks the Cloud Agent's connectionless offer and revoke API", async () => {
  const seen = [];
  const fetchImpl = async (url, init) => {
    seen.push([init.method, url, init.headers.apikey, init.body && JSON.parse(init.body)]);
    if (init.method === "POST") return new Response(JSON.stringify({ recordId: "r1", invitation: { invitationUrl: "https://agent/oob?_oob=abc" } }), { status: 201 });
    return new Response("", { status: 200 });
  };
  const issuer = identusIssuer({ agentUrl: "http://127.0.0.1:8085/cloud-agent/", apiKey: "k", issuingDID: "did:prism:abc", schemaId: "https://s/schema.json", fetchImpl });
  assert.deepEqual(await issuer.offer({ claims: { member: "bigglom-com" } }), { recordId: "r1", invitationUrl: "https://agent/oob?_oob=abc" });
  await issuer.revoke("r1");
  assert.deepEqual(seen, [
    ["POST", "http://127.0.0.1:8085/cloud-agent/issue-credentials/credential-offers/invitation", "k",
      { credentialFormat: "JWT", issuingDID: "did:prism:abc", claims: { member: "bigglom-com" }, automaticIssuance: true, schemaId: "https://s/schema.json" }],
    ["PATCH", "http://127.0.0.1:8085/cloud-agent/credential-status/revoke-credential/r1", "k", undefined],
  ]);
});
