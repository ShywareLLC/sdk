import test from "node:test";
import assert from "node:assert/strict";
import { erase } from "../clients/utilities/wipe.js";

function fakeStorage(entries) {
  const m = new Map(Object.entries(entries));
  return { get length() { return m.size; }, key: (i) => [...m.keys()][i] ?? null, removeItem: (k) => m.delete(k), clear: () => m.clear(), dump: () => Object.fromEntries(m) };
}
function fakeIdb(names) {
  const dbs = new Set(names);
  return { dbs, databases: async () => [...dbs].map((name) => ({ name })),
    deleteDatabase(name) { const req = {}; queueMicrotask(() => { dbs.delete(name); req.onsuccess?.(); }); return req; } };
}
function fakeCaches(names) {
  const c = new Set(names);
  return { c, keys: async () => [...c], delete: async (n) => c.delete(n) };
}

test("by default the whole origin goes, between the caller's before and after steps", async () => {
  const order = [];
  const env = { localStorage: fakeStorage({ a: "1", shyware_api_base: "x" }), sessionStorage: fakeStorage({ p: "1" }), indexedDB: fakeIdb(["wallet", "other"]), caches: fakeCaches(["v1"]) };
  const out = await erase({
    env,
    before: [{ name: "revoke", run: () => { order.push("revoke"); assert.equal(env.localStorage.length, 2, "before runs while data still exists"); } }],
    after: [{ name: "sign-out", run: () => order.push("sign-out") }],
  });
  assert.equal(out.ok, true);
  assert.deepEqual(out.steps.map((s) => s.step), ["revoke", "localStorage", "sessionStorage", "indexedDB", "caches", "sign-out"]);
  assert.deepEqual(order, ["revoke", "sign-out"]);
  assert.deepEqual(env.localStorage.dump(), {}); assert.deepEqual(env.sessionStorage.dump(), {});
  assert.equal(env.indexedDB.dbs.size, 0); assert.equal(env.caches.c.size, 0);
});

test("origin:false erases only the SDK's keys and the ones named; a failing step doesn't stop the rest", async () => {
  const env = { localStorage: fakeStorage({ shyware_api_base: "x", "bigglom.didit.device": "d", "bigglom.theme": "dark" }), sessionStorage: fakeStorage({ "bigglom.didit.pending": "p", keep: "k" }), indexedDB: fakeIdb(["identus-wallet", "other"]), caches: fakeCaches(["v1"]) };
  const out = await erase({
    env, origin: false, prefixes: ["bigglom.didit."], databases: ["identus-wallet"],
    before: [{ name: "revoke", run: () => { throw new Error("offline"); } }],
  });
  assert.equal(out.ok, false);
  assert.deepEqual(out.steps[0], { step: "revoke", ok: false, error: "offline" });
  assert.deepEqual(env.localStorage.dump(), { "bigglom.theme": "dark" });
  assert.deepEqual(env.sessionStorage.dump(), { keep: "k" });
  assert.deepEqual([...env.indexedDB.dbs], ["other"]);
  assert.equal(env.caches.c.size, 1, "caches stay unless the whole origin is erased");
});
