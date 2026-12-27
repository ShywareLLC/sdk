import test from "node:test";
import assert from "node:assert/strict";
import { hkdfSync } from "node:crypto";

import { CORE_KEY_LABELS, deriveScopeBytes, deriveScopeKey, scopeKeys } from "../clients/utilities/scopeKeys.js";
import { deriveVoteKeypair } from "../clients/utilities/voteKeys.js";
import { createDiditDevice } from "../clients/utilities/diditDevice.js";
import { mldsaKey } from "./_mldsa.mjs";

const seed = new Uint8Array(32).fill(7);

test("voting through scopeKeys is byte-identical to voteKeys (Thumbprint unchanged)", async () => {
  const a = await deriveVoteKeypair(seed, "POLL");
  const b = await deriveScopeKey(seed, "voting", "POLL");
  assert.equal(b.devicePubHex, a.publicKeyHex);
  assert.equal((await deriveVoteKeypair(seed, "POLL", { infoPrefix: "app-x" })).publicKeyHex,
    (await deriveScopeKey(seed, "voting", "POLL", { label: "app-x" })).devicePubHex);
});

test("each core derives HKDF(seed, label|scope[|part]); cores and parts never share a key", async () => {
  for (const [core, label] of Object.entries(CORE_KEY_LABELS)) {
    const want = Buffer.from(hkdfSync("sha256", seed, new Uint8Array(0), `${label}|S`, 32));
    assert.deepEqual(Buffer.from(await deriveScopeBytes(seed, core, "S")), want, core);
    assert.equal((await deriveScopeKey(seed, core, "S")).devicePubHex, mldsaKey.rawPublicHex(mldsaKey.privateKey(want)), core);
  }
  const pubs = new Set();
  for (const core of Object.keys(CORE_KEY_LABELS)) pubs.add((await deriveScopeKey(seed, core, "S")).devicePubHex);
  assert.equal(pubs.size, Object.keys(CORE_KEY_LABELS).length);
  const k64 = await deriveScopeBytes(seed, "notes", "t/notes/receive", { part: "kem", length: 64 });
  assert.equal(k64.length, 64);
  assert.deepEqual(Buffer.from(k64), Buffer.from(hkdfSync("sha256", seed, new Uint8Array(0), "shyware-notes-key-v1|t/notes/receive|kem", 64)));
  await assert.rejects(() => deriveScopeBytes(seed, "nope", "S"), /no key label/);
});

test("a Didit device's keysFor(owner, core) all come from its one seed, which follows the read cache", async () => {
  const mem = () => { const m = new Map(); return { getItem: (k) => m.get(k) ?? null, setItem: (k, v) => m.set(k, String(v)), removeItem: (k) => m.delete(k) }; };
  const env = { sessionStorage: mem(), localStorage: mem() };
  env.localStorage.setItem("shyware_didit_device:u", JSON.stringify({ deviceId: "d", secretHex: "ab", identityKeyHex: "cd" }));
  const device = createDiditDevice({ env });
  const cam = device.keysFor("u", "cam");
  const k1 = await cam.keyFor("ch/1");
  assert.equal((await cam.keyFor("ch/1")).devicePubHex, k1.devicePubHex, "same key every time");
  assert.equal((await device.keysFor("u", "voting").keyFor("P")).devicePubHex, (await device.voteKeypair("u", "P")).publicKeyHex);
  assert.equal(JSON.parse(env.localStorage.getItem("shyware_didit_device:u")).voteSeedHex, undefined, "write-only: nothing stored");
  device.setReadCache("u", true);
  assert.equal((await cam.keyFor("ch/1")).devicePubHex, k1.devicePubHex, "turning the cache on keeps this page's seed");
  assert.match(JSON.parse(env.localStorage.getItem("shyware_didit_device:u")).voteSeedHex, /^[0-9a-f]{64}$/);
  assert.throws(() => scopeKeys(() => seed, "nope"), /no key label/);
});
