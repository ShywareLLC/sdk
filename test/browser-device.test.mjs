import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { createRequire } from "node:module";

import { buildEnvelope, createDeviceKey, createTwoListClient } from "../clients/utilities/twoListClient.js";
import { admissionMessage, admissionScope, createBrowserDevice, proveAdmission } from "../clients/utilities/browserDevice.js";
import { buildRegistration, membershipEngine, newMembershipSecret, registrationScope } from "../clients/utilities/membership.js";
import { mldsaKey } from "./_mldsa.mjs";

const require = createRequire(import.meta.url);
const { mountTwoListRoutes, webSessionAccount } = require("../adapters/server/twoListRoutes.cjs");

const authority = crypto.generateKeyPairSync("ml-dsa-65");
const authorityPubKeyHex = mldsaKey.rawPublicHex(authority.publicKey);
const identity = "11".repeat(32);
const beacon = { hash: "ab".repeat(32), height: "41" };
const enrolledFor = (devicePubHex, scope) => ({ identity_hash: identity,
  idv_attestation_sig: crypto.sign(null, crypto.createHash("sha256").update(devicePubHex + scope + identity).digest(), authority.privateKey).toString("base64") });
const binding = { account_tag: "t".repeat(43), account_sig: "c2ln" };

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
const memStorage = () => { const m = new Map(); return { getItem: (k) => m.get(k) ?? null, setItem: (k, v) => m.set(k, v), removeItem: (k) => m.delete(k) }; };

test("a browser's registration names the account only behind the sign-in, with the enclave's binding; a device's registration never does", async () => {
  const calls = [];
  const fetchImpl = async (url, init = {}) => { calls.push({ url, headers: init.headers || {}, body: init.body }); return { status: 202, json: async () => ({ queued: true, linkage: "kept" }) }; };
  const requireAuth = (req, res, next) => { if (req.headers.authorization !== "Bearer good") return res.status(401).json({ error: "Invalid token" }); req.uid = "alice"; next(); };
  const app = fakeApp();
  mountTwoListRoutes(app, { tenant: "keybox", core: "membership", prefix: "/api/members", authorityPubKeyHex, fetchImpl, signIn: [requireAuth] });
  const e = await membershipEngine();
  const secretHex = newMembershipSecret();
  const c = await e.commitment(secretHex);
  const { keypair, devicePubHex } = await createDeviceKey();
  const envelope = await buildRegistration({ secretHex, keypair, voterPubHex: devicePubHex, enrollment: enrolledFor(devicePubHex, registrationScope(c, "keybox")), beacon, engine: e });
  const hdr = (h) => ({ headers: h, get: (n) => h[n.toLowerCase()] });

  assert.equal((await call(app.routes["POST /api/members/register-browser"], { body: { ...envelope, account_binding: binding }, ...hdr({}) })).code, 401);
  assert.equal((await call(app.routes["POST /api/members/register-browser"], { body: envelope, ...hdr({ authorization: "Bearer good" }) })).code, 400);
  assert.equal(calls.length, 0);
  const ok = await call(app.routes["POST /api/members/register-browser"], { body: { ...envelope, account_binding: { ...binding, extra: 1 } }, ...hdr({ authorization: "Bearer good" }) });
  assert.equal(ok.code, 202);
  assert.equal(calls[0].url, "http://127.0.0.1:8095/v1/keybox/membership/submit");
  assert.equal(calls[0].headers["X-Shyware-Account"], webSessionAccount("keybox", "alice"));
  assert.deepEqual(JSON.parse(calls[0].body), { ...envelope, account_binding: binding });

  // A phone's registration (attested, by dispatch or /submit) names no account.
  await call(app.routes["POST /api/members/submit"], { uid: "alice", body: { ...envelope, account_binding: binding }, ...hdr({}) });
  assert.equal(calls[1].headers["X-Shyware-Account"], undefined);
  assert.deepEqual(JSON.parse(calls[1].body), envelope);
});

test("a write's admission passes through untouched and alone; a malformed one is refused here", async () => {
  const calls = [];
  const fetchImpl = async (url, init = {}) => { calls.push({ url, headers: init.headers || {}, body: init.body }); return { status: 202, json: async () => ({ queued: true, linkage: "kept" }) }; };
  const app = fakeApp();
  mountTwoListRoutes(app, { tenant: "keybox", authorityPubKeyHex, scopes: ["vault-1"], fetchImpl });
  const scope = { tenant: "keybox", core: "store", scopingId: "vault-1" };
  const { keypair, devicePubHex } = await createDeviceKey();
  const { envelope } = await buildEnvelope({ op: "submit", scope, keypair, devicePubHex, enrollment: enrolledFor(devicePubHex, "keybox/store/vault-1"), beacon, payload: { a: 1 } });
  const admission = { root: "a".repeat(64), tag: "b".repeat(64), proof: "AAAA" };
  const req = (body) => ({ uid: "alice", body, params: {}, headers: {}, get: () => undefined });
  assert.equal((await call(app.routes["POST /api/ledger/submit"], req({ ...envelope, admission: { ...admission, tag: "zz" } }))).code, 400);
  assert.equal(calls.length, 0);
  assert.equal((await call(app.routes["POST /api/ledger/submit"], req({ ...envelope, admission: { ...admission, leaf: "c".repeat(64) } }))).code, 202);
  assert.deepEqual(JSON.parse(calls[0].body), { ...envelope, admission });
  assert.equal(calls[0].headers["X-Shyware-Account"], undefined);
});

test("an admission proof verifies under the chain's verifier for its own write only", async () => {
  const e = await membershipEngine();
  const secretHex = newMembershipSecret();
  const other = await e.commitment(newMembershipSecret());
  const leaves = [other, await e.commitment(secretHex)];
  const registry = { root: await e.root(leaves), leaves };
  const nonce = "12".repeat(32), beaconHash = "ab".repeat(32);
  const a = await proveAdmission({ secretHex, registry, tenant: "keybox", core: "chat", scopingId: "c1", nonce, beacon: beaconHash, engine: e });
  const proof = Buffer.from(a.proof, "base64");
  const verify = (n) => e.verify({ proof, root: a.root, tag: a.tag, pollId: admissionScope("keybox", "chat", "c1", n), msg: admissionMessage("keybox", "chat", "c1", n, beaconHash) });
  assert.equal(await verify(nonce), true);
  assert.equal(await verify("34".repeat(32)), false);
  const b = await proveAdmission({ secretHex, registry, tenant: "keybox", core: "chat", scopingId: "c1", nonce: "34".repeat(32), beacon: beaconHash, engine: e });
  assert.notEqual(a.tag, b.tag, "each write's tag is its own: two messages share nothing");
  await assert.rejects(proveAdmission({ secretHex: newMembershipSecret(), registry, tenant: "keybox", core: "chat", scopingId: "c1", nonce, beacon: beaconHash, engine: e }), (err) => err.code === "not_registered");
});

test("a browser registers once under the phone's approval of its leaf, then every write carries its admission", async () => {
  const e = await membershipEngine();
  const leaves = [];
  const seen = [];
  let polls = 0;
  const fetchImpl = async (url, init = {}) => {
    const path = new URL(url, "http://x").pathname;
    const body = init.body && typeof init.body === "string" ? JSON.parse(init.body) : null;
    seen.push({ path, body, headers: init.headers || {} });
    const reply = (status, out) => ({ ok: status < 300, status, json: async () => out, text: async () => JSON.stringify(out) });
    if (path === "/api/members/registry") return reply(200, { root: await e.root(leaves), leaves: [...leaves] });
    if (path === "/api/members/beacon") return reply(200, beacon);
    if (path === "/api/members/web-sessions") return reply(200, { session_id: "s1", secret: "x", code: "42", expires_at: 9e9 });
    if (path === "/api/members/web-sessions/status") return reply(200, ++polls < 2 ? { state: "pending" } : { state: "approved", approved_until: Date.now() / 1000 + 600 });
    if (path === "/api/members/register-browser") { leaves.push(body.data.commitment); return reply(202, { queued: true }); }
    if (path === "/api/ledger/submit") return reply(202, { queued: true });
    return reply(404, { error: "no route" });
  };
  let enrolledScope = null;
  const device = createBrowserDevice({
    tenant: "keybox", fetchImpl, storage: memStorage(), engine: e,
    getHeaders: async () => ({ Authorization: "Bearer good" }),
    enroll: async ({ scope, devicePubHex }) => { enrolledScope = scope; return { ...enrolledFor(devicePubHex, scope), account_binding: binding }; },
    approvalGate: (session) => session.wait({ intervalMs: 1 }),
  });
  const c = await device.commitment();
  assert.equal(await device.registered(), false);
  const out = await device.register();
  assert.deepEqual(out, { commitment: c, registered: true });
  assert.deepEqual(seen.find((s) => s.path === "/api/members/web-sessions").body, { commitment: c });
  assert.equal(enrolledScope, `keybox/membership/${c}`);
  const reg = seen.find((s) => s.path === "/api/members/register-browser");
  assert.deepEqual(reg.body.account_binding, binding);
  assert.equal(reg.body.data.commitment, c);
  assert.equal(reg.headers.Authorization, "Bearer good");
  // Registered already: no second approval.
  const before = seen.length;
  await device.register();
  assert.equal(seen.slice(before).some((s) => s.path === "/api/members/web-sessions"), false);

  // A write: the admission rides along; nothing else names the browser or the account.
  const client = createTwoListClient({ base: "/api/ledger", core: "store", fetchImpl, transport: "submit", admit: device.admit });
  const scope = { tenant: "keybox", core: "store", scopingId: "vault-1" };
  const { keypair, devicePubHex } = await createDeviceKey();
  const { envelope } = await buildEnvelope({ op: "submit", scope, keypair, devicePubHex, enrollment: enrolledFor(devicePubHex, "keybox/store/vault-1"), beacon, payload: { a: 1 } });
  await client.submit(envelope);
  const write = seen.at(-1);
  assert.equal(write.path, "/api/ledger/submit");
  assert.deepEqual(Object.keys(write.body).sort(), ["admission", "data", "op"]);
  assert.equal(write.headers.Authorization, undefined);
  const proof = Buffer.from(write.body.admission.proof, "base64");
  const n = envelope.data.submission_nonce;
  assert.equal(await e.verify({ proof, root: write.body.admission.root, tag: write.body.admission.tag, pollId: admissionScope("keybox", "store", "vault-1", n), msg: admissionMessage("keybox", "store", "vault-1", n, beacon.hash) }), true);
  assert.equal(JSON.stringify(write.body).includes(c), false, "the write never names the leaf");
});

test("every adapter mounts the registry routes once per app, with register-browser behind the sign-in", async () => {
  const { mountMembers } = require("../adapters/server/twoListRoutes.cjs");
  const app = fakeApp();
  let mounts = 0;
  const post = app.post;
  app.post = (p, ...h) => { if (p === "/api/members/register-browser") mounts++; return post(p, ...h); };
  const signIn = [(req, res, next) => next()];
  mountMembers(app, { tenant: "keybox", authorityPubKeyHex, signIn });
  mountMembers(app, { tenant: "keybox", authorityPubKeyHex, signIn });
  assert.equal(mounts, 1);
  assert.equal(app.routes["POST /api/members/register-browser"][0], signIn[0]);
  assert.ok(app.routes["GET /api/members/registry"] && app.routes["POST /api/members/web-sessions"]);
});

test("a core client admits as this browser only in a browser; a server or test writes as before", async () => {
  const { defaultAdmit } = await import("../clients/utilities/browserDevice.js");
  const o = { tenant: "keybox", ledger: "community", gateBase: "https://enclave.example", getIdToken: async () => "a.b.c" };
  assert.equal(defaultAdmit(o), undefined, "no document: no browser device");
  const shared = { admit: async (e) => e };
  assert.equal(defaultAdmit({ ...o, browserDevice: shared }), shared.admit);
  assert.equal(defaultAdmit({ ...o, browserDevice: false }), undefined);
  globalThis.document = {};
  globalThis.localStorage = memStorage();
  try {
    assert.equal(typeof defaultAdmit(o), "function");
    assert.equal(defaultAdmit({ ...o, gateBase: undefined }), undefined, "without the enclave it can't register");
  } finally {
    delete globalThis.document;
    delete globalThis.localStorage;
  }
});
