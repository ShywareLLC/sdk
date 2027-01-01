import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { createRequire } from "node:module";

import { buildEnvelope, createDeviceKey, deviceMessage, enrollWithWallet, enrollWithAccount, walletHolderRef, ownerHash, scopeString, submissionId, walletEnrollmentMessage } from "../clients/utilities/twoListClient.js";
import { mldsaKey } from "./_mldsa.mjs";
const rawHex = (k) => mldsaKey.rawPublicHex(k);

const require = createRequire(import.meta.url);
const { mountTwoListRoutes } = require("../adapters/server/twoListRoutes.cjs");

const scope = { tenant: "keybox", core: "store", scopingId: "vault-1" };
const beacon = { hash: "AB".repeat(32), height: "41" };
const enrollment = { identity_hash: "11".repeat(32), idv_attestation_sig: "c2ln" };
const authority = crypto.generateKeyPairSync("ml-dsa-65");
const authorityPubKeyHex = rawHex(authority.publicKey);
const enrolled = (devicePubHex) => ({ identity_hash: enrollment.identity_hash,
  idv_attestation_sig: crypto.sign(null, crypto.createHash("sha256").update(devicePubHex + "keybox/store/vault-1" + enrollment.identity_hash).digest(), authority.privateKey).toString("base64") });
const sha = (v) => crypto.createHash("sha256").update(v).digest("hex");

test("an envelope carries the device's signature over op, nonce, scope and payload hash", async () => {
  const { keypair, devicePubHex } = await createDeviceKey();
  const payload = { content_commitment: "<c&1>" };
  const { envelope, submissionId: id } = await buildEnvelope({ op: "submit", scope, keypair, devicePubHex, enrollment, beacon, payload });
  const d = envelope.data;
  assert.equal(envelope.op, "submit");
  assert.equal(d.payload_json, JSON.stringify(payload));
  assert.equal(d.beacon_block_hash, "ab".repeat(32));
  assert.equal(d.beacon_block_height, 41);
  assert.equal(d.old_submission_id, undefined);
  assert.equal(id, sha(Buffer.from(d.beacon_block_hash + d.submission_nonce, "hex")));
  const msg = `submit:${d.submission_nonce}:keybox/store/vault-1:${sha(d.payload_json)}`;
  assert.equal(await deviceMessage("submit", d.submission_nonce, "keybox/store/vault-1", d.payload_json), msg);
  assert.ok(mldsaKey.verify(devicePubHex, msg, d.device_sig));
  assert.equal(await ownerHash(devicePubHex, "keybox/store/vault-1"), sha(`two-list-owner:${devicePubHex}:keybox/store/vault-1`));
});

test("withdraw signs an empty payload hash and replace and withdraw name the old entry", async () => {
  const { keypair, devicePubHex } = await createDeviceKey();
  const old = "22".repeat(32);
  const { envelope } = await buildEnvelope({ op: "withdraw", scope, keypair, devicePubHex, enrollment, beacon, oldSubmissionId: old });
  assert.equal(envelope.data.payload_json, undefined);
  assert.equal(envelope.data.old_submission_id, old);
  await assert.rejects(buildEnvelope({ op: "replace", scope, keypair, devicePubHex, enrollment, beacon, payload: {} }), /oldSubmissionId/);
  assert.throws(() => scopeString({ ...scope, core: "voting" }), /admission gate/);
  assert.throws(() => scopeString({ ...scope, scopingId: "a/b" }), /scoping id/);
});

test("wallet enrollment sends the wallet's signature over the enclave's message", async () => {
  let sent;
  const fetchImpl = async (url, init) => { sent = { url, body: JSON.parse(init.body) }; return { ok: true, json: async () => ({ ...enrollment }) }; };
  const got = await enrollWithWallet({ gateBase: "https://gate.test/", ledger: "community", scope: "keybox/store/vault-1", devicePubHex: "33".repeat(1952),
    address: "0x" + "ab".repeat(20), personalSign: async (m) => "sig:" + m, now: () => 1_700_000_000_000, fetchImpl });
  assert.deepEqual(got, enrollment);
  assert.equal(sent.url, "https://gate.test/enroll/wallet");
  assert.equal(sent.body.wallet_sig, "sig:" + await walletEnrollmentMessage("keybox/store/vault-1", "33".repeat(1952), 1_700_000_000));
  assert.equal(sent.body.issued_at, 1_700_000_000);
});

test("a wallet poll enrollment carries the tenant's grant and returns the weight it binds; refusals keep their code", async () => {
  const sent = [];
  const reply = (status, body) => async (url, init) => { sent.push({ url, body: JSON.parse(init.body) }); return { ok: status === 200, status, json: async () => body }; };
  const base = { gateBase: "https://gate.test", ledger: "community", devicePubHex: "33".repeat(1952), address: "0x" + "ab".repeat(20), personalSign: async (m) => "sig:" + m, now: () => 1_700_000_000_000 };
  const grant = { payload: { contract: "shyware-grant-v1", scope: "dao/voting/p1", weight: 40 }, authority_key: "44".repeat(1952), signature: "55".repeat(3309) };

  const got = await enrollWithWallet({ ...base, scope: "dao/voting/p1", grant, fetchImpl: reply(200, { ...enrollment, weight: 40 }) });
  assert.deepEqual(got, { ...enrollment, weight: 40 });
  assert.deepEqual(sent[0].body.grant, grant);

  await assert.rejects(enrollWithWallet({ ...base, scope: "dao/voting/p1", fetchImpl: reply(403, { error: "This poll needs a grant from the tenant", code: "grant_refused" }) }),
    (e) => e.code === "grant_refused" && e.status === 403);

  assert.equal(await walletHolderRef({ ...base, tenant: "dao", fetchImpl: reply(200, enrollment) }), enrollment.identity_hash);
  assert.equal(sent.at(-1).body.scope, "dao/recovery/holder");
  assert.equal(sent.at(-1).body.grant, undefined);
});

function fakeApp() {
  const routes = {};
  return { routes, get: (p, ...h) => (routes["GET " + p] = h), post: (p, ...h) => (routes["POST " + p] = h) };
}
async function call(handlers, req) {
  const res = { code: 200, body: null, status(c) { this.code = c; return this; }, json(b) { this.body = b; return this; }, set() { return this; } };
  for (const h of handlers) {
    let next = false;
    await h(req, res, () => { next = true; });
    if (!next) break;
  }
  return res;
}

test("the server routes fix the tenant, forward to the ledger API and record linkage", async () => {
  const calls = [], linked = [];
  const fetchImpl = async (url, init = {}) => { calls.push({ url, body: init.body && JSON.parse(init.body) }); return { status: url.endsWith("/submit") ? 202 : 200, json: async () => ({ queued: true }) }; };
  const app = fakeApp();
  mountTwoListRoutes(app, { tenant: "keybox", authorityPubKeyHex, scopes: ["vault-1"], fetchImpl, onQueued: (l) => linked.push(l) });
  const { keypair, devicePubHex } = await createDeviceKey();
  const { envelope, submissionId: id } = await buildEnvelope({ op: "submit", scope, keypair, devicePubHex, enrollment: enrolled(devicePubHex), beacon, payload: { a: 1 } });

  // Not enrolled by the gate, or another device's signature: refused before the ledger or linkage.
  const unenrolled = await buildEnvelope({ op: "submit", scope, keypair, devicePubHex, enrollment, beacon, payload: { a: 1 } });
  assert.equal((await call(app.routes["POST /api/ledger/submit"], { body: unenrolled.envelope, params: {} })).code, 403);
  const thief = await createDeviceKey();
  const stolen = { ...envelope, data: { ...envelope.data, device_pub_key: thief.devicePubHex } };
  assert.equal((await call(app.routes["POST /api/ledger/submit"], { body: stolen, params: {} })).code, 403);
  const tampered = { ...envelope, data: { ...envelope.data, payload_json: JSON.stringify({ a: 2 }) } };
  assert.equal((await call(app.routes["POST /api/ledger/submit"], { body: tampered, params: {} })).code, 403);
  assert.equal(calls.length, 0);

  const res = await call(app.routes["POST /api/ledger/submit"], { body: envelope, params: {} });
  assert.equal(res.code, 202);
  assert.equal(calls[0].url, "http://127.0.0.1:8095/v1/keybox/store/submit");
  assert.deepEqual(calls[0].body, envelope);
  assert.equal(linked.length, 1);
  assert.deepEqual(linked, [{ op: "submit", scoping_id: "vault-1", identity_hash: enrollment.identity_hash, old_submission_id: null, submission_id: id }]);

  const other = await call(app.routes["POST /api/ledger/submit"], { body: { ...envelope, data: { ...envelope.data, scoping_id: "elsewhere" } }, params: {} });
  assert.equal(other.code, 404);
  const records = await call(app.routes["GET /api/ledger/records/:scopingId"], { params: { scopingId: "vault-1" } });
  assert.equal(records.code, 200);
  assert.equal(calls.at(-1).url, "http://127.0.0.1:8095/v1/keybox/store/query/records/vault-1");
  assert.equal(calls.length, 2);
});

test("a Didit device credential attests a ledger scope with the enclave's HMAC request", async () => {
  const { attestScope } = await import("../clients/utilities/enrollment.js");
  let sent;
  const sigHex = "ab".repeat(3309);
  const fetchImpl = async (url, init) => { sent = { url, body: JSON.parse(init.body) }; return { ok: true, json: async () => ({ identity_hash: "44".repeat(32), idv_attestation_sig: sigHex }) }; };
  const device = { userId: "vaults-biz:sub-1", deviceId: "0f0e0d0c-0b0a-4908-8706-050403020100", secretHex: "55".repeat(32), identityKeyHex: "66".repeat(32) };
  const out = await attestScope({ gateBase: "https://gate.test", device, devicePubHex: "77".repeat(1952), scope: "vaults-biz/store/vault-1", ledger: "community", fetchImpl });
  const b = sent.body;
  assert.equal(sent.url, "https://gate.test/attest");
  assert.equal(b.poll_id, "vaults-biz/store/vault-1");
  assert.equal(b.ledger, "community");
  const expected = crypto.createHmac("sha256", Buffer.from(device.secretHex, "hex"))
    .update(["shyware-ballot-key-request-v1", device.userId, device.deviceId, "77".repeat(1952), "vaults-biz/store/vault-1", b.timestamp].join("\n")).digest("hex");
  assert.equal(b.mac, expected);
  assert.equal(out.idv_attestation_sig, Buffer.from(sigHex, "hex").toString("base64"));
  assert.equal(out.identity_hash, "44".repeat(32));
});

test("a consumer's Didit session names the tenant's account and carries only the device's commitment", async () => {
  const { mountDiditSessionRoute } = require("../adapters/server/diditSession.cjs");
  let sent;
  const fetchImpl = async (url, init) => { sent = { url, headers: init.headers, body: JSON.parse(init.body) }; return { ok: true, json: async () => ({ session_id: "sess-1", url: "https://verify.didit.me/s/1" }) }; };
  const app = fakeApp();
  mountDiditSessionRoute(app, { tenant: "vaults-biz", getUid: (req) => req.uid, apiKey: "k", workflowId: "w", callbackUrl: "https://vaults.biz/verified", fetchImpl });
  const handlers = app.routes["POST /api/identity/didit-session"];
  const ok = await call(handlers, { uid: "sub-1", body: { deviceCommitment: "ab".repeat(32), metadata: { userId: "someone-else" } } });
  assert.equal(ok.code, 200);
  assert.deepEqual(ok.body, { sessionId: "sess-1", url: "https://verify.didit.me/s/1", userId: "vaults-biz:sub-1" });
  const vendor = JSON.parse(sent.body.vendor_data);
  assert.equal(vendor.userId, "vaults-biz:sub-1");
  assert.equal(vendor.device_commitment, "ab".repeat(32));
  assert.equal(sent.headers["x-api-key"], "k");
  assert.equal((await call(handlers, { uid: null, body: { deviceCommitment: "ab".repeat(32) } })).code, 401);
  assert.equal((await call(handlers, { uid: "sub-1", body: {} })).code, 400);
});

test("the wallet signs the SHA-256 of the ML-DSA-65 device key, the line the enclave rebuilds", async () => {
  const key = "ab".repeat(1952);
  const msg = await walletEnrollmentMessage("bigglom/voting/p1", key, 1_700_000_000);
  assert.equal(msg, "Shyware enrollment\nscope: bigglom/voting/p1\ndevice: " + sha(Buffer.from(key, "hex")) + "\nissued: 1700000000");
  await assert.rejects(enrollWithWallet({ gateBase: "https://e.example", ledger: "community", scope: "bigglom/voting/p1", devicePubHex: "33".repeat(32),
    address: "0x" + "11".repeat(20), personalSign: async (m) => m, fetchImpl: async () => { throw new Error("not reached"); } }), /ML-DSA-65/);
});

test("chat publishes through the gate like store: a mailbox envelope is scoped to tenant/chat/<mailbox>", async () => {
  const { keypair, devicePubHex } = await createDeviceKey();
  const chatScope = { tenant: "shychat", core: "chat", scopingId: "inbox-1" };
  assert.equal(scopeString(chatScope), "shychat/chat/inbox-1");
  const { envelope } = await buildEnvelope({ op: "submit", scope: chatScope, keypair, devicePubHex, enrollment, beacon, payload: { sealed: "c1" } });
  assert.equal(envelope.op, "submit");
  assert.equal(envelope.data.scoping_id, "inbox-1");
  const express = require("express");
  assert.doesNotThrow(() => mountTwoListRoutes(express(), { tenant: "shychat", core: "chat", authorityPubKeyHex, prefix: "/api/chat" }));
  await assert.rejects(() => buildEnvelope({ op: "submit", scope: { ...chatScope, core: "wire" }, keypair, devicePubHex, enrollment, beacon, payload: {} }));
});

test("sign-in enrollment hands the ID token to the enclave and returns only the keyed enrollment", async () => {
  let sent;
  const fetchImpl = async (url, init) => { sent = { url, body: JSON.parse(init.body) }; return { ok: true, json: async () => ({ ...enrollment }) }; };
  const idToken = "eyJh.eyJz.c2ln";
  const got = await enrollWithAccount({ gateBase: "https://gate.test/", ledger: "community", scope: "shychat/chat/room-1", devicePubHex: "33".repeat(1952), idToken, fetchImpl });
  assert.deepEqual(got, enrollment);
  assert.equal(sent.url, "https://gate.test/enroll/oidc");
  assert.deepEqual(sent.body, { ledger: "community", scope: "shychat/chat/room-1", device_pub_key: "33".repeat(1952), id_token: idToken });
  await assert.rejects(enrollWithAccount({ gateBase: "https://gate.test/", ledger: "community", scope: "shychat/chat/room-1", devicePubHex: "33".repeat(1952), idToken: "nope", fetchImpl }), /ID token/);
});

test("a device-secret enrollment carries the sign-in ID token only when given", async () => {
  const { enrollDeviceSecret } = await import("../clients/utilities/enrollment.js");
  const sent = [];
  const fetchImpl = async (url, init) => { sent.push(JSON.parse(init.body)); return { ok: true, json: async () => ({ device_id: "d", secret_hex: "aa", identity_key_hex: "bb" }) }; };
  await enrollDeviceSecret({ gateBase: "https://gate.test", sessionId: "s", userId: "oneway-wiki:sub", enrollmentSecretHex: "5e", idToken: "a.b.c", fetchImpl });
  await enrollDeviceSecret({ gateBase: "https://gate.test", sessionId: "s", userId: "alice", enrollmentSecretHex: "5e", fetchImpl });
  assert.equal(sent[0].id_token, "a.b.c");
  assert.equal("id_token" in sent[1], false);
});

test("the registry routes forward only a tx 17 suspension to the ledger API, unchanged", async () => {
  const calls = [];
  const fetchImpl = async (url, init = {}) => { calls.push({ url, body: init.body && JSON.parse(init.body) }); return { status: 200, json: async () => ({ ok: true, height: "68" }) }; };
  const app = fakeApp();
  mountTwoListRoutes(app, { tenant: "oneway-wiki", core: "membership", prefix: "/api/members", authorityPubKeyHex, fetchImpl });
  const tx = { type: 17, data: { tenant: "oneway-wiki", commitments: ["ab".repeat(32)] }, signature: "c2ln" };
  for (const bad of [{ ...tx, type: 16 }, { type: 17, data: { commitments: [] } }, { type: 17, data: { commitments: ["xyz"] } }]) {
    assert.equal((await call(app.routes["POST /api/members/suspend"], { body: bad, params: {} })).code, 400);
  }
  assert.equal(calls.length, 0);
  const res = await call(app.routes["POST /api/members/suspend"], { body: tx, params: {} });
  assert.equal(res.code, 200);
  assert.equal(calls[0].url, "http://127.0.0.1:8095/v1/oneway-wiki/members/tx");
  assert.deepEqual(calls[0].body, tx);
});

test("cover traffic: a dummy and a checked envelope pass on as the dispatch's exact bytes; refusals are padded too", async () => {
  const { DISPATCH_BYTES } = require("../adapters/server/twoListRoutes.cjs");
  const { encodeDispatch } = await import("../adapters/ledger/coverTraffic.js");
  const secret = "L".repeat(48);
  const pad = (o) => { const j = JSON.stringify(o); return Buffer.concat([Buffer.from(j), Buffer.alloc(DISPATCH_BYTES - Buffer.byteLength(j), " ")]); };
  const calls = [], linked = [];
  const fetchImpl = async (url, init = {}) => {
    calls.push({ url, headers: init.headers || {}, body: init.body });
    if (url.endsWith("/presence")) return { ok: true, status: 200, json: async () => ({ location_assessed: true, recovery_location_allowed: true, presence_challenge: "p1.9.ab", restricted_regions: ["IR"] }) };
    const inner = JSON.parse(Buffer.from(init.body).toString());
    const reply = pad({ location_assessed: true, presence_challenge: "p1.9.ab", restricted_regions: ["IR"], status: inner.kind === "dummy" ? 200 : 202, body: inner.kind === "dummy" ? { discarded: true } : { submission_id: "x" } });
    return { status: 200, arrayBuffer: async () => reply };
  };
  const app = fakeApp();
  mountTwoListRoutes(app, { tenant: "keybox", authorityPubKeyHex, scopes: ["vault-1"], fetchImpl, locationProof: secret, onQueued: (l) => linked.push(l) });
  assert.throws(() => mountTwoListRoutes(fakeApp(), { tenant: "keybox", authorityPubKeyHex, locationProof: "short" }), /locationProof/);
  const send = async (raw, ip = "172.64.1.1") => {
    const res = { code: 200, sent: null, status(c) { this.code = c; return this; }, json(b) { this.body = b; return this; }, set() { return this; }, send(b) { this.sent = b; return this; } };
    await app.routes["POST /api/ledger/dispatch"][0]({ body: raw, ip, get: (h) => (h === "cf-ipcountry" ? "DE" : undefined), headers: {} }, res);
    return res;
  };
  const decode = (res) => { assert.equal(res.sent.length, DISPATCH_BYTES); return JSON.parse(res.sent.toString()); };

  // A dummy: forwarded unchanged, with the country Cloudflare saw.
  const dummy = Buffer.from(encodeDispatch("dummy", { tx: "" }));
  const d = await send(dummy);
  assert.equal(decode(d).status, 200);
  assert.ok(Buffer.from(calls[0].body).equals(dummy));
  assert.equal(calls[0].url, "http://127.0.0.1:8095/v1/keybox/dispatch");
  assert.deepEqual([calls[0].headers["X-Shyware-Country"], calls[0].headers["X-Shyware-Location-Proof"]], ["DE", secret]);

  // A real envelope: checked as /submit is, then the same bytes go on; linkage recorded.
  const { keypair, devicePubHex } = await createDeviceKey();
  const { envelope, submissionId: id } = await buildEnvelope({ op: "submit", scope, keypair, devicePubHex, enrollment: enrolled(devicePubHex), beacon, payload: { a: 1 } });
  const real = Buffer.from(encodeDispatch("store", envelope, ["store"]));
  const r = await send(real, "10.0.0.1"); // not through Cloudflare: no country passed on
  assert.equal(decode(r).status, 202);
  assert.ok(Buffer.from(calls[1].body).equals(real));
  assert.equal(calls[1].headers["X-Shyware-Country"], undefined);
  assert.deepEqual(linked, [{ op: "submit", scoping_id: "vault-1", identity_hash: enrollment.identity_hash, old_submission_id: null, submission_id: id }]);

  // Refused here: padded, with the ledger API's presence fields, and nothing dispatched.
  const unenrolled = await buildEnvelope({ op: "submit", scope, keypair, devicePubHex, enrollment, beacon, payload: { a: 1 } });
  const before = calls.filter((c) => c.url.endsWith("/dispatch")).length;
  const refused = decode(await send(Buffer.from(encodeDispatch("store", unenrolled.envelope, ["store"]))));
  assert.deepEqual([refused.status, refused.presence_challenge], [403, "p1.9.ab"]);
  assert.equal(decode(await send(Buffer.from(encodeDispatch("notes", envelope, ["notes"])))).status, 400);
  assert.equal(calls.filter((c) => c.url.endsWith("/dispatch")).length, before);
  assert.equal(linked.length, 1);

  // A JSON parser that already consumed the body can't give the exact bytes.
  const res = { code: 200, status(c) { this.code = c; return this; }, json(b) { this.body = b; return this; }, set() { return this; } };
  await app.routes["POST /api/ledger/dispatch"][0]({ body: { version: 1 }, _body: true, get: () => undefined }, res);
  assert.equal(res.code, 415);

  const p = await call(app.routes["GET /api/ledger/presence"], { ip: "172.64.1.1", get: (h) => (h === "cf-ipcountry" ? "DE" : undefined), params: {} });
  assert.equal(calls.at(-1).url, "http://127.0.0.1:8095/v1/keybox/presence");
  assert.equal(calls.at(-1).headers["X-Shyware-Location-Proof"], secret);
  assert.equal(p.code, 200);
});

test("the location secret defaults to the deployment's mode-600 file", async () => {
  const fs = await import("node:fs"), os = await import("node:os"), path = await import("node:path");
  const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "loc-")), "secret");
  fs.writeFileSync(file, "S".repeat(64) + "\n", { mode: 0o600 });
  const calls = [];
  const fetchImpl = async (url, init = {}) => { calls.push(init.headers || {}); return { status: 200, json: async () => ({}) }; };
  process.env.SHYWARE_LOCATION_PROOF_FILE = file;
  try {
    const app = fakeApp();
    mountTwoListRoutes(app, { tenant: "keybox", authorityPubKeyHex, fetchImpl });
    await call(app.routes["GET /api/ledger/presence"], { ip: "172.64.1.1", get: (h) => (h === "cf-ipcountry" ? "DE" : undefined), params: {} });
    assert.equal(calls[0]["X-Shyware-Location-Proof"], "S".repeat(64));
    fs.chmodSync(file, 0o644);
    assert.throws(() => mountTwoListRoutes(fakeApp(), { tenant: "keybox", authorityPubKeyHex, fetchImpl }), /only by its owner/);
  } finally {
    delete process.env.SHYWARE_LOCATION_PROOF_FILE;
  }
});

test("a write-only submission keeps its linkage (recoverable from a safe country); only linkage \"none\" keeps none; attestation rides only a dispatch", async () => {
  const { DISPATCH_BYTES } = require("../adapters/server/twoListRoutes.cjs");
  const { encodeDispatch } = await import("../adapters/ledger/coverTraffic.js");
  const pad = (o) => { const j = JSON.stringify(o); return Buffer.concat([Buffer.from(j), Buffer.alloc(DISPATCH_BYTES - Buffer.byteLength(j), " ")]); };
  let posture = "write_only", linkage = "kept";
  const calls = [], linked = [];
  const fetchImpl = async (url, init = {}) => {
    calls.push({ url, headers: init.headers || {}, body: init.body });
    if (url.endsWith("/dispatch")) return { status: 200, arrayBuffer: async () => pad({ status: 202, body: { submission_id: "x", posture, linkage } }) };
    return { status: url.endsWith("/register") ? 200 : 202, json: async () => ({ queued: true, posture, linkage }) };
  };
  const app = fakeApp();
  mountTwoListRoutes(app, { tenant: "keybox", authorityPubKeyHex, scopes: ["vault-1"], fetchImpl, locationProof: "L".repeat(48), onQueued: (l) => linked.push(l) });
  const { keypair, devicePubHex } = await createDeviceKey();
  const envelope = async () => (await buildEnvelope({ op: "submit", scope, keypair, devicePubHex, enrollment: enrolled(devicePubHex), beacon, payload: { a: 1 } })).envelope;
  const headers = { "cf-ipcountry": "DE", "x-shyware-posture": "write_only", "x-attest-token": "k:a:" + "0".repeat(64), "x-attest-platform": "ios" };
  const req = (body) => ({ body, params: {}, ip: "172.64.1.1", get: (h) => headers[h.toLowerCase()] });

  assert.equal((await call(app.routes["POST /api/ledger/submit"], req(await envelope()))).code, 202);
  assert.equal(linked.length, 1, "write-only: the linkage is kept");
  assert.equal(calls[0].headers["X-Shyware-Country"], "DE");
  assert.equal(calls[0].headers["X-Shyware-Posture"], "write_only");
  assert.equal(calls[0].headers["X-Attest-Token"], undefined, "a re-encoded /submit body can't carry the device's attestation");

  linkage = "none"; // the tenant's default is coercion_resistant
  assert.equal((await call(app.routes["POST /api/ledger/submit"], req(await envelope()))).code, 202);
  assert.equal(linked.length, 1, "linkage none: nothing kept");

  const res = { status() { return this; }, json() { return this; }, set() { return this; }, send(b) { this.sent = b; return this; } };
  await app.routes["POST /api/ledger/dispatch"][0](req(Buffer.from(encodeDispatch("store", await envelope(), ["store"]))), res);
  assert.equal(res.sent.length, DISPATCH_BYTES);
  assert.equal(calls.at(-1).headers["X-Attest-Token"], headers["x-attest-token"]);
  assert.equal(calls.at(-1).headers["X-Attest-Platform"], "ios");
  assert.equal(linked.length, 1, "a linkage-none dispatch keeps none either");

  assert.equal((await call(app.routes["POST /api/ledger/attest/register"], { body: { keyId: "k" }, params: {} })).code, 400);
  assert.equal((await call(app.routes["POST /api/ledger/attest/register"], { body: { keyId: "k", attestation: "a", challenge: "c" }, params: {} })).code, 200);
  assert.equal(calls.at(-1).url, "http://127.0.0.1:8095/v1/keybox/attest/register");

  // Device memory: the exact bytes go on with the assertion; a parsed body can't be forwarded.
  const bytes = Buffer.from('{"signals":["debugger"],"build":"1"}');
  const r2 = { status(c) { this.code = c; return this; }, json(b) { this.body = b; return this; }, set() { return this; } };
  await app.routes["POST /api/ledger/attest/integrity"].at(-1)(req(bytes), r2);
  assert.equal(calls.at(-1).url, "http://127.0.0.1:8095/v1/keybox/attest/integrity");
  assert.equal(calls.at(-1).body, bytes, "the asserted bytes, untouched");
  assert.equal(calls.at(-1).headers["X-Attest-Token"], headers["x-attest-token"]);
  const parsed = { ...req({}), _body: true };
  assert.equal((await call(app.routes["POST /api/ledger/attest/key-token"], parsed)).code, 415);
});

test("recovery routes answer only from a country the ledger API allows for the tenant", async () => {
  const { recoveryLocationGate } = require("../adapters/server/twoListRoutes.cjs");
  const { mountRecoveryRoutes } = require("../adapters/server/reconcilingAuthority.cjs");
  const seen = [];
  const fetchImpl = async (url, init = {}) => {
    seen.push({ url, headers: init.headers });
    return { ok: true, json: async () => ({ location_assessed: true, recovery_location_allowed: init.headers["X-Shyware-Country"] !== "IR" }) };
  };
  const ra = { recoveryTarget: async () => ({ submission_id: "s" }), cosign: async () => ({ ok: true }) };
  const app = fakeApp();
  mountRecoveryRoutes(app, { ra, prefix: "/api/ledger", tenant: "keybox", locationProof: "L".repeat(48), fetchImpl });
  const at = (country, ip = "172.64.1.1") => ({ body: {}, params: {}, ip, get: (h) => ({ "cf-ipcountry": country })[h.toLowerCase()] });
  assert.equal((await call(app.routes["POST /api/ledger/recovery/target"], at("DE"))).code, 200);
  assert.equal(seen[0].url, "http://127.0.0.1:8095/v1/keybox/presence");
  assert.equal((await call(app.routes["POST /api/ledger/recovery/cosign"], at("IR"))).code, 403, "a restricted country");
  assert.equal((await call(app.routes["POST /api/ledger/recovery/cosign"], at("DE", "203.0.113.9"))).code, 403, "not through Cloudflare: unassessed");
  assert.equal((await call(app.routes["POST /api/ledger/recovery/cosign"], at(""))).code, 403, "no country");
  assert.throws(() => mountRecoveryRoutes(fakeApp(), { ra, prefix: "/x" }), /tenant is required/);
  assert.throws(() => recoveryLocationGate({}), /tenant is required/);
});

test("the one submitter sends a write as a fixed-size dispatch of its core, falls back to /submit, and fills cover-traffic slots", async () => {
  const { createTwoListClient } = await import("../clients/utilities/twoListClient.js");
  const { DISPATCH_BYTES } = await import("../adapters/ledger/coverTraffic.js");
  const seen = [];
  let dispatchRoute = true;
  const fetchImpl = async (url, init = {}) => {
    seen.push({ url, init });
    if (url.endsWith("/dispatch")) {
      if (!dispatchRoute) return new Response("{}", { status: 404 });
      const d = JSON.parse(init.body);
      const frame = d.kind === "dummy" ? { status: 202, body: {} } : { status: 202, body: { queued: true, submission_id: "s1", posture: "write_only", linkage: "kept" } };
      return new Response(JSON.stringify(frame), { status: 200 });
    }
    return new Response(JSON.stringify({ queued: true, via: "submit" }), { status: 202 });
  };
  const c = createTwoListClient({ base: "/api/ledger", core: "chat", fetchImpl, writeOnly: true });
  const out = await c.submit({ op: "submit", data: { a: 1 } });
  assert.deepEqual(out, { queued: true, submission_id: "s1", posture: "write_only", linkage: "kept" });
  const sent = seen.at(-1);
  assert.equal(sent.url, "/api/ledger/dispatch");
  assert.equal(sent.init.headers["Content-Type"], "application/octet-stream");
  assert.equal(sent.init.headers["X-Shyware-Posture"], "write_only");
  assert.equal(new TextEncoder().encode(sent.init.body).length, DISPATCH_BYTES);
  assert.equal(JSON.parse(sent.init.body).kind, "chat");

  // A refusal inside the frame is the inner status.
  const refusing = createTwoListClient({ core: "store", fetchImpl: async () => new Response(JSON.stringify({ status: 403, body: { error: "not enrolled", code: "x" } }), { status: 200 }) });
  await assert.rejects(refusing.submit({}), (e) => e.status === 403 && e.code === "x");

  // An older server: one 404 on /dispatch, then plain /submit.
  dispatchRoute = false;
  const old = createTwoListClient({ core: "store", fetchImpl });
  assert.equal((await old.submit({})).via, "submit");
  const n = seen.length;
  assert.equal((await old.submit({})).via, "submit");
  assert.equal(seen.length, n + 1, "no second dispatch try");

  // Cover traffic: the write waits for a slot; an empty slot sends a dummy.
  dispatchRoute = true;
  const covered = createTwoListClient({ core: "chat", fetchImpl });
  covered.startCoverTraffic({ ratePerMinute: 600 });
  const before = seen.length;
  const queued = await covered.submit({ op: "submit" });
  assert.equal(queued.submission_id, "s1");
  await new Promise((r) => setTimeout(r, 250));
  covered.stopCoverTraffic();
  const kinds = seen.slice(before).map((x) => JSON.parse(x.init.body).kind);
  assert.equal(kinds[0], "chat");
  assert.ok(kinds.slice(1).every((k) => k === "dummy") && kinds.length >= 2, kinds.join(","));
});

test("web sessions: the server names the signed-in account, forwards an approval's exact bytes with its attestation, and every submit carries the session", async () => {
  const { webSessionAccount } = require("../adapters/server/twoListRoutes.cjs");
  const calls = [];
  const fetchImpl = async (url, init = {}) => { calls.push({ url, headers: init.headers || {}, body: init.body }); return { status: url.endsWith("/submit") ? 202 : 200, json: async () => ({ queued: true, state: "pending" }) }; };
  const app = fakeApp();
  mountTwoListRoutes(app, { tenant: "keybox", authorityPubKeyHex, scopes: ["vault-1"], fetchImpl });
  const get = (h) => (name) => h[name.toLowerCase()];
  // Not signed in: refused here. A client's own X-Shyware-Account is never forwarded.
  assert.equal((await call(app.routes["POST /api/ledger/web-sessions"], { body: {}, _body: true, get: get({ "x-shyware-account": "a".repeat(43) }) })).code, 401);
  assert.equal(calls.length, 0);
  const opened = await call(app.routes["POST /api/ledger/web-sessions"], { uid: "alice", body: {}, _body: true, get: get({}) });
  assert.equal(opened.code, 200);
  assert.equal(calls[0].url, "http://127.0.0.1:8095/v1/keybox/web-sessions");
  assert.equal(calls[0].headers["X-Shyware-Account"], webSessionAccount("keybox", "alice"));
  assert.notEqual(webSessionAccount("keybox", "alice"), webSessionAccount("oneway-wiki", "alice"));
  // An approval is the app's exact bytes (its attestation signs them), with the token.
  assert.equal((await call(app.routes["POST /api/ledger/web-sessions/approve"], { uid: "alice", body: { session_id: "x" }, _body: true, get: get({}) })).code, 415);
  const raw = Buffer.from('{"session_id":"s","code":"42"}');
  await call(app.routes["POST /api/ledger/web-sessions/approve"], { uid: "alice", body: raw, get: get({ "x-attest-token": "k:a:d", "x-attest-platform": "ios" }) });
  assert.equal(calls.at(-1).url, "http://127.0.0.1:8095/v1/keybox/web-sessions/approve");
  assert.equal(Buffer.compare(Buffer.from(calls.at(-1).body), raw), 0);
  assert.equal(calls.at(-1).headers["X-Attest-Token"], "k:a:d");

  // A browser's submit carries its session to the ledger API, under its account.
  const { keypair, devicePubHex } = await createDeviceKey();
  const { envelope } = await buildEnvelope({ op: "submit", scope, keypair, devicePubHex, enrollment: enrolled(devicePubHex), beacon, payload: { a: 1 } });
  const res = await call(app.routes["POST /api/ledger/submit"], { uid: "alice", body: { ...envelope, web_session: { id: "s", secret: "t" } }, params: {}, get: get({}) });
  assert.equal(res.code, 202);
  assert.deepEqual(JSON.parse(calls.at(-1).body), { ...envelope, web_session: { id: "s", secret: "t" } });
  assert.equal(calls.at(-1).headers["X-Shyware-Account"], webSessionAccount("keybox", "alice"));
});

test("the one submitter asks for a browser approval once when a write is refused for want of one, then sends it with the session", async () => {
  const { createTwoListClient } = await import("../clients/utilities/twoListClient.js");
  const { setApprovalGate, forgetWebSession } = await import("../clients/utilities/webSession.js");
  forgetWebSession();
  const sent = [];
  let polled = 0;
  const reply = (status, body) => ({ ok: status < 300, status, json: async () => body, text: async () => JSON.stringify(body) });
  const fetchImpl = async (url, init = {}) => {
    const body = init.body ? JSON.parse(init.body) : {};
    if (url.endsWith("/web-sessions")) return reply(200, { session_id: "sess", secret: "sec", code: "42", expires_at: Math.floor(Date.now() / 1000) + 300 });
    if (url.endsWith("/web-sessions/status")) return reply(200, ++polled < 2 ? { state: "pending" } : { state: "approved", approved_until: Math.floor(Date.now() / 1000) + 3600, write_only: false });
    sent.push(body);
    return body.web_session ? reply(202, { queued: true, posture: "recoverable" }) : reply(401, { error: "a browser writes only under a web session approved in the app: X-Attest-Token required" });
  };
  let shown = null;
  setApprovalGate(async (session) => { shown = session.code; await session.wait({ intervalMs: 1 }); });
  const client = createTwoListClient({ transport: "submit", fetchImpl, approval: { appName: "Keybox" } });
  const out = await client.submit({ op: "submit", data: { scoping_id: "vault-1" } });
  assert.equal(out.queued, true);
  assert.equal(shown, "42");
  assert.equal(sent.length, 2);
  assert.equal(sent[0].web_session, undefined);
  assert.deepEqual(sent[1].web_session, { id: "sess", secret: "sec" });
  // approval: false (a server or a test) never asks.
  forgetWebSession();
  const strict = createTwoListClient({ transport: "submit", fetchImpl, approval: false });
  await assert.rejects(strict.submit({ op: "submit", data: {} }), (e) => e.status === 401);
  setApprovalGate(null);
});

test("signIn runs on a submit only when it carries a bearer, and names the account the browser's session is kept under", async () => {
  const { webSessionAccount } = require("../adapters/server/twoListRoutes.cjs");
  const calls = [];
  let checks = 0;
  const fetchImpl = async (url, init = {}) => { calls.push({ url, headers: init.headers || {} }); return { status: 202, json: async () => ({ queued: true }) }; };
  const requireAuth = (req, res, next) => { checks++; if (req.headers.authorization !== "Bearer good") return res.status(401).json({ error: "Invalid token" }); req.uid = "bob"; next(); };
  const app = fakeApp();
  mountTwoListRoutes(app, { tenant: "keybox", authorityPubKeyHex, scopes: ["vault-1"], fetchImpl, signIn: [requireAuth] });
  const { keypair, devicePubHex } = await createDeviceKey();
  const { envelope } = await buildEnvelope({ op: "submit", scope, keypair, devicePubHex, enrollment: enrolled(devicePubHex), beacon, payload: { a: 1 } });
  const phone = await call(app.routes["POST /api/ledger/submit"], { body: envelope, params: {}, headers: {}, get: () => undefined });
  assert.equal(phone.code, 202);
  assert.equal(checks, 0);
  assert.equal(calls.at(-1).headers["X-Shyware-Account"], undefined);
  const hdr = { authorization: "Bearer good" };
  const browser = await call(app.routes["POST /api/ledger/submit"], { body: envelope, params: {}, headers: hdr, get: (n) => hdr[n.toLowerCase()] });
  assert.equal(browser.code, 202);
  assert.equal(checks, 1);
  assert.equal(calls.at(-1).headers["X-Shyware-Account"], webSessionAccount("keybox", "bob"));
  const bad = { authorization: "Bearer forged" };
  assert.equal((await call(app.routes["POST /api/ledger/submit"], { body: envelope, params: {}, headers: bad, get: (n) => bad[n.toLowerCase()] })).code, 401);
  // The web-session routes always need the sign-in.
  assert.equal((await call(app.routes["POST /api/ledger/web-sessions"], { body: {}, _body: true, headers: {}, get: () => undefined })).code, 401);
});
