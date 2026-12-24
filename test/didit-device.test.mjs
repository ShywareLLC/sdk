import { test } from "node:test";
import assert from "node:assert/strict";
import { createDiditDevice } from "../clients/utilities/diditDevice.js";
import { deriveVoteKeypair } from "../clients/utilities/voteKeys.js";
import { verify as mldsaVerify } from "../clients/utilities/mldsa.js";

class MemStorage {
  constructor() { this.m = new Map(); }
  getItem(k) { return this.m.has(k) ? this.m.get(k) : null; }
  setItem(k, v) { this.m.set(k, String(v)); }
  removeItem(k) { this.m.delete(k); }
}
const env = () => ({ sessionStorage: new MemStorage(), localStorage: new MemStorage() });
const DEVICE = { userId: "u1", deviceId: "d1", secretHex: "ab".repeat(32), identityKeyHex: "cd".repeat(32) };

test("voteKeys: same key per poll, different across polls and prefixes", async () => {
  const seed = new Uint8Array(32).fill(7);
  const a = await deriveVoteKeypair(seed, "p1"), b = await deriveVoteKeypair(seed, "p1");
  const c = await deriveVoteKeypair(seed, "p2"), d = await deriveVoteKeypair(seed, "p1", { infoPrefix: "populist-web-vote-key-v1" });
  assert.match(a.publicKeyHex, /^[0-9a-f]{3904}$/);
  assert.equal(a.publicKeyHex, b.publicKeyHex);
  assert.notEqual(a.publicKeyHex, c.publicKeyHex);
  assert.notEqual(a.publicKeyHex, d.publicKeyHex);
  const sig = await a.sign(new Uint8Array([1, 2]));
  assert.ok(await mldsaVerify(b.publicKeyHex, new Uint8Array([1, 2]), sig));
  await assert.rejects(deriveVoteKeypair(new Uint8Array(8), "p1"));
});

test("start keeps the pending secret in this tab; finish enrolls and stores", async () => {
  const e = env();
  let enrolledWith;
  const dd = createDiditDevice({ env: e, enroll: async (a) => { enrolledWith = a; return DEVICE; } });
  let commitment;
  const out = await dd.start("u1", { openSession: async ({ commitmentHex }) => { commitment = commitmentHex; return { sessionId: "s1", url: "https://didit/x", userId: "bigglom:u1" }; } });
  assert.deepEqual(out, { sessionId: "s1", url: "https://didit/x" });
  assert.match(commitment, /^[0-9a-f]{64}$/);
  assert.ok(dd.hasPending("u1"));
  assert.equal(await dd.finish("u1", { checkStatus: async () => "pending" }), null);
  const device = await dd.finish("u1", { checkStatus: async () => "approved" });
  assert.equal(enrolledWith.userId, "bigglom:u1");
  assert.equal(enrolledWith.sessionId, "s1");
  assert.equal(device.voteSeedHex, undefined); // write-only by default: no signing seed is stored
  assert.ok(!dd.hasPending("u1"));
  assert.equal(dd.get("u1").deviceId, "d1");
  assert.ok(!dd.isTabOnly("u1"));
  assert.ok(e.localStorage.getItem("shyware_didit_device:u1"));
});

test("tabOnly keeps the credential in sessionStorage; forget removes everything", async () => {
  const e = env();
  const dd = createDiditDevice({ env: e, enroll: async () => DEVICE });
  await dd.start("u1", { tabOnly: true, openSession: async () => ({ sessionId: "s", url: "u" }) });
  await dd.finish("u1", { checkStatus: async () => "approved" });
  assert.ok(dd.isTabOnly("u1"));
  assert.equal(e.localStorage.getItem("shyware_didit_device:u1"), null);
  dd.forget("u1");
  assert.equal(dd.get("u1"), null);
});

test("declined clears the pending secret", async () => {
  const dd = createDiditDevice({ env: env(), enroll: async () => DEVICE });
  await dd.start("u1", { openSession: async () => ({ sessionId: "s", url: "u" }) });
  await assert.rejects(dd.finish("u1", { checkStatus: async () => "declined" }), (e) => e.code === "declined");
  assert.ok(!dd.hasPending("u1"));
});

test("without checkStatus, the enclave's bare 403 means still pending", async () => {
  let approved = false;
  const dd = createDiditDevice({ env: env(), enroll: async () => { if (!approved) throw Object.assign(new Error("nope"), { status: 403 }); return DEVICE; } });
  await dd.start("u1", { openSession: async () => ({ sessionId: "s", url: "u" }) });
  assert.equal(await dd.finish("u1"), null);
  assert.ok(dd.hasPending("u1"));
  approved = true;
  assert.equal((await dd.finish("u1")).deviceId, "d1");
});

test("session_used clears the pending secret and rethrows", async () => {
  const dd = createDiditDevice({ env: env(), enroll: async () => { throw Object.assign(new Error("used"), { status: 409, code: "session_used" }); } });
  await dd.start("u1", { openSession: async () => ({ sessionId: "s", url: "u" }) });
  await assert.rejects(dd.finish("u1"), (e) => e.code === "session_used");
  assert.ok(!dd.hasPending("u1"));
});

test("adopt keeps the tab's seed; voteKeypair is stable and needs a credential", async () => {
  let t = 1000;
  const dd = createDiditDevice({ env: env(), now: () => t, keys: { device: (o) => `app_device:${o}`, pending: (o) => `app_pending:${o}` }, voteKeyInfo: "populist-web-vote-key-v1", persistVoteKeys: true });
  await assert.rejects(dd.voteKeypair("u1", "p"), (e) => e.code === "not_enrolled");
  const first = dd.adopt("u1", { ...DEVICE, expiresAt: 5000 }, 3000);
  assert.equal(first.expiresAt, 3000);
  const k1 = await dd.voteKeypair("u1", "p");
  const second = dd.adopt("u1", { ...DEVICE, expiresAt: 9000 }, 8000);
  assert.equal(second.voteSeedHex, first.voteSeedHex);
  assert.equal((await dd.voteKeypair("u1", "p")).publicKeyHex, k1.publicKeyHex);
  const expected = await deriveVoteKeypair(Uint8Array.from(first.voteSeedHex.match(/../g), (h) => parseInt(h, 16)), "p", { infoPrefix: "populist-web-vote-key-v1" });
  assert.equal(k1.publicKeyHex, expected.publicKeyHex);
  t = 9000;
  assert.equal(dd.get("u1"), null); // expired
});

test("by default the signing seed lives in memory for this page only", async () => {
  const e = env();
  const dd = createDiditDevice({ env: e, enroll: async () => DEVICE });
  await dd.start("u1", { openSession: async () => ({ sessionId: "s", url: "u" }) });
  await dd.finish("u1", { checkStatus: async () => "approved" });
  const k1 = await dd.voteKeypair("u1", "p");
  assert.equal((await dd.voteKeypair("u1", "p")).publicKeyHex, k1.publicKeyHex); // same voter within the page
  for (const store of [e.localStorage, e.sessionStorage]) {
    for (let i = 0; i < store.length; i++) assert.ok(!String(store.getItem(store.key(i))).includes("voteSeedHex"));
  }
  const reloaded = createDiditDevice({ env: e, enroll: async () => DEVICE });
  assert.notEqual((await reloaded.voteKeypair("u1", "p")).publicKeyHex, k1.publicKeyHex); // a new page holds nothing that finds the ballot
  dd.adopt("u1", { ...DEVICE, expiresAt: Date.now() + 60000 }, Date.now() + 60000);
  assert.equal(JSON.parse(e.sessionStorage.getItem("shyware_didit_device:u1")).voteSeedHex, undefined);
});

test("persistVoteKeys keeps the seed with the credential", async () => {
  const e = env();
  const dd = createDiditDevice({ env: e, enroll: async () => DEVICE, persistVoteKeys: true });
  await dd.start("u1", { openSession: async () => ({ sessionId: "s", url: "u" }) });
  const device = await dd.finish("u1", { checkStatus: async () => "approved" });
  assert.match(device.voteSeedHex, /^[0-9a-f]{64}$/);
  const k1 = await dd.voteKeypair("u1", "p");
  const reloaded = createDiditDevice({ env: e, enroll: async () => DEVICE, persistVoteKeys: true });
  assert.equal((await reloaded.voteKeypair("u1", "p")).publicKeyHex, k1.publicKeyHex);
});

// The wipe is the read-cache switch: on keeps the seed, off erases it.
test("setReadCache(true) keeps this page's seed; off is the wipe", async () => {
  const e = env();
  const dd = createDiditDevice({ env: e, enroll: async () => DEVICE });
  await dd.start("u1", { openSession: async () => ({ sessionId: "s", url: "u" }) });
  await dd.finish("u1", { checkStatus: async () => "approved" });
  assert.equal(dd.readCache("u1"), false);
  const k1 = await dd.voteKeypair("u1", "p");
  dd.setReadCache("u1", true);
  const reloaded = createDiditDevice({ env: e, enroll: async () => DEVICE });
  assert.equal(reloaded.readCache("u1"), true);
  assert.equal((await reloaded.voteKeypair("u1", "p")).publicKeyHex, k1.publicKeyHex); // the vote cast before turning it on is still findable
  reloaded.setReadCache("u1", false);
  assert.equal(reloaded.readCache("u1"), false);
  assert.ok(reloaded.get("u1"), "the credential stays");
  assert.ok(!e.localStorage.getItem("shyware_didit_device:u1").includes("voteSeedHex"));
  assert.notEqual((await reloaded.voteKeypair("u1", "p")).publicKeyHex, k1.publicKeyHex);
  const again = createDiditDevice({ env: e, enroll: async () => DEVICE, persistVoteKeys: true });
  assert.equal(again.readCache("u1"), false, "the person's off wins over the deployment's default");
  await again.voteKeypair("u1", "p");
  assert.ok(!e.localStorage.getItem("shyware_didit_device:u1").includes("voteSeedHex"));
});
