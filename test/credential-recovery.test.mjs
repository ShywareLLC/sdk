import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { createRequire } from "node:module";

import { issueMessage as clientMessage, recoveryScope as clientScope, requestCredential, revokeCredential } from "../clients/utilities/credentialRecovery.js";
import { createDeviceKey } from "../clients/utilities/twoListClient.js";

const require = createRequire(import.meta.url);
const { mountCredentialRecovery, identusIssuer, memoryRecords, sqlRecords, recoveryScope, issueMessage } = require("../adapters/server/credentialRecovery.cjs");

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
  const chains = {};
  const app = { post: (p, ...h) => { chains[p.slice(p.lastIndexOf("/"))] = h; } };
  mountCredentialRecovery(app, opts);
  const call = async (body, path = "/issue") => {
    const chain = chains[path];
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
    const { status, body } = await call(JSON.parse(init.body), url.slice(url.lastIndexOf("/")));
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
  const [o1, r, o2] = issuer.calls;
  assert.deepEqual([o1[0], r, o2[0]], ["offer", ["revoke", "rec-1"], "offer"]);
  assert.equal(o1[1].member, "bigglom-com");
  assert.match(o1[1].holder_ref, /^[0-9a-f]{64}$/);
  assert.equal(o2[1].holder_ref, o1[1].holder_ref, "a re-issue keeps the person's holder_ref");
  assert.equal(o1[1].holder_ref, person, "holder_ref is the recovery-scope identity_hash, so the enclave can tie it to the person's device");
});

test("different people get different holder_refs", async () => {
  const issuer = fakeIssuer();
  const records = memoryRecords();
  const call = harness({ tenant: "bigglom-com", authorityPubKeyHex: enclavePubHex, issuer, records });
  for (const who of ["77", "88"]) {
    const ih = who.repeat(32);
    const { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519");
    const pub = publicKey.export({ format: "der", type: "spki" }).subarray(12).toString("hex");
    const timestamp = Date.now(), nonce = crypto.randomBytes(16).toString("hex");
    const res = await call({ device_pub_key: pub, identity_hash: ih, timestamp, nonce,
      idv_attestation_sig: crypto.sign(null, crypto.createHash("sha256").update(pub + SCOPE + ih).digest(), enclave.privateKey).toString("base64"),
      device_sig: crypto.sign(null, Buffer.from(issueMessage(SCOPE, timestamp, nonce)), privateKey).toString("base64") });
    assert.equal(res.status, 200);
  }
  const refs = issuer.calls.map(([, c]) => c.holder_ref);
  assert.equal(new Set(refs).size, 2);
  assert.equal((await records.get("77".repeat(32))).holderRef, refs[0]);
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

test("identusIssuer.revoke treats a never-issued record as nothing to revoke", async () => {
  const fetchImpl = async (url) => url.endsWith("/never")
    ? new Response(JSON.stringify({ status: 404, detail: "Status List Not Found For Issue Credential Record never" }), { status: 404 })
    : new Response(JSON.stringify({ status: 404, detail: "Credential record not found" }), { status: 404 });
  const issuer = identusIssuer({ agentUrl: "http://agent", apiKey: "k", issuingDID: "did:prism:abc", fetchImpl });
  assert.equal(await issuer.revoke("never"), false);
  const issuer2 = identusIssuer({ agentUrl: "http://agent", apiKey: "k", issuingDID: "did:prism:abc", fetchImpl: async () =>
    new Response(JSON.stringify({ status: 404, detail: "There is no credential status record matching the provided issue credential record identifier: id=x" }), { status: 404 }) });
  assert.equal(await issuer2.revoke("x"), false);
  await assert.rejects(issuer.revoke("other"), /HTTP 404/);
});

test("sqlRecords creates its table once and upserts by identity_hash", async () => {
  const rows = new Map(); const sql = [];
  const db = { async query(text, p = []) {
    sql.push(text.split(" ")[0]);
    if (text.startsWith("SELECT")) { const r = rows.get(p[0]); return { rows: r ? [r] : [] }; }
    if (text.startsWith("INSERT")) rows.set(p[0], { record_id: p[1], holder_ref: p[2], issued_at: p[3] });
    return { rows: [] };
  } };
  const rec = sqlRecords(db);
  const ih = "a".repeat(64);
  assert.equal(await rec.get(ih), null);
  await rec.put(ih, { recordId: "r1", holderRef: "b".repeat(64), issuedAt: "2026-12-20T00:00:00.000Z" });
  await rec.put(ih, { recordId: "r2", holderRef: "b".repeat(64), issuedAt: "2026-12-20T00:01:00.000Z" });
  assert.deepEqual(await rec.get(ih), { recordId: "r2", holderRef: "b".repeat(64), issuedAt: "2026-12-20T00:01:00.000Z" });
  assert.equal(sql.filter((s) => s === "CREATE").length, 1);
  assert.throws(() => sqlRecords(db, "bad;table"));
});

test("revoke: the same person ends their credential; an issue signature can't be replayed as a revoke", async () => {
  const issuer = fakeIssuer();
  const records = memoryRecords();
  const call = harness({ tenant: "bigglom-com", authorityPubKeyHex: enclavePubHex, issuer, records });
  const device = { userId: "bigglom-com:u1", deviceId: "d", secretHex: "00".repeat(32), identityKeyHex: "11".repeat(32) };
  const args = async () => { const k = await createDeviceKey(); return { apiBase: "https://x", gateBase: "https://enclave", ledger: "community", tenant: "bigglom-com", device, keypair: k.keypair, devicePubHex: k.devicePubHex, fetchImpl: serverFetch(call) }; };

  assert.deepEqual(await revokeCredential(await args()), { revoked: false }, "nothing issued yet");
  await requestCredential(await args());
  assert.deepEqual(await revokeCredential(await args()), { revoked: true });
  assert.deepEqual(issuer.calls.map(([k, v]) => (k === "revoke" ? v : k)), ["offer", "rec-1"]);
  assert.equal(await records.get(person), null, "the issuer's record is gone");

  // an /issue request body, replayed at /revoke, fails the signature check
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519");
  const pub = publicKey.export({ format: "der", type: "spki" }).subarray(12).toString("hex");
  const timestamp = Date.now(), nonce = crypto.randomBytes(16).toString("hex");
  const body = { device_pub_key: pub, identity_hash: person, timestamp, nonce,
    idv_attestation_sig: crypto.sign(null, crypto.createHash("sha256").update(pub + SCOPE + person).digest(), enclave.privateKey).toString("base64"),
    device_sig: crypto.sign(null, Buffer.from(issueMessage(SCOPE, timestamp, nonce)), privateKey).toString("base64") };
  assert.equal((await call(body, "/revoke")).status, 403);
});
