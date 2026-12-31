import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { createRequire } from "node:module";

import { ownerKeysFor, keyFromHalves, STORE_SEAL_LABEL } from "../clients/utilities/splitKey.js";
import { passkeyFactor, ownerKeyWithFactor, wrapFactor, unwrapFactor, ownerFactorSalt } from "../clients/utilities/ownerFactor.js";
import { mldsaKey } from "./_mldsa.mjs";

const require = createRequire(import.meta.url);
const { createReconcilingAuthority, wireTicketMessage } = require("../adapters/server/reconcilingAuthority.cjs");

const TENANT = "keybox";
const SCOPE = "keybox/store/vault-1/seal";
const enclaveKey = crypto.generateKeyPairSync("ml-dsa-65");
const enclaveSeed = crypto.randomBytes(32);

// The enclave's /split-key: a half and a ticket per person (notesPublication.cjs).
const enclaveFor = (person) => async (_path, body) => {
  const mac = (s) => crypto.createHmac("sha256", enclaveSeed).update(s).digest("hex");
  const t = { contract: "shynotes-wire-ticket-v1", tenant: body.tenant, person: mac(`ticket\0${body.tenant}\0${person}`), kem_pub: body.kem_pub, expires_at: Math.floor(Date.now() / 1000) + 300 };
  return new Response(JSON.stringify({ half: mac(`${body.tenant}\0${person}`), ticket: { ...t, sig: crypto.sign(null, wireTicketMessage(t), enclaveKey.privateKey).toString("base64") } }));
};

// The RA's store, in memory: halves and factor wraps.
function memoryDb() {
  const halves = new Map(), wraps = [];
  return { halves, wraps, query: async (sql, p = []) => {
    if (/^CREATE/.test(sql.trim())) return { rows: [] };
    if (/INSERT INTO \w+_wire/.test(sql)) { const k = p[0] + "|" + p[1]; if (!halves.has(k)) halves.set(k, p[2]); return { rows: [] }; }
    if (/SELECT half FROM \w+_wire/.test(sql)) { const h = halves.get(p[0] + "|" + p[1]); return { rows: h ? [{ half: h }] : [] }; }
    if (/INSERT INTO \w+_factor/.test(sql)) { if (!wraps.some((w) => w.tenant === p[0] && w.person === p[1] && w.cred === p[2])) wraps.push({ tenant: p[0], person: p[1], cred: p[2], wrap: p[3] }); return { rows: [] }; }
    if (/SELECT cred, wrap FROM \w+_factor/.test(sql)) return { rows: wraps.filter((w) => w.tenant === p[0] && w.person === p[1]) };
    return { rows: [] };
  } };
}

// The consumer server's /wire-half and /wire-half/factor routes.
const raFetch = (ra, log = []) => async (url, init) => {
  const body = JSON.parse(init.body);
  log.push({ url, body });
  try {
    const out = url.endsWith("/factor") ? await ra.addFactorWrap(body) : await ra.wireHalf(body);
    return new Response(JSON.stringify(out), { status: 200 });
  } catch (e) { return new Response(JSON.stringify({ error: e.message, code: e.code }), { status: e.status || 500 }); }
};

// A software passkey provider with PRF (hmac-secret): one secret per credential. synced: the same
// credentials on every "device" that shares the provider (as iCloud Keychain or Google Password Manager).
function softwarePasskeys({ prfAtCreate = false } = {}) {
  const creds = new Map();
  const calls = { create: 0, get: 0 };
  const prfOf = (id, salt) => crypto.createHmac("sha256", creds.get(id)).update(Buffer.from(salt)).digest();
  const b64url = (b) => Buffer.from(b).toString("base64url");
  return { calls, creds,
    async create({ publicKey }) {
      calls.create++;
      const raw = crypto.randomBytes(16);
      creds.set(b64url(raw), crypto.randomBytes(32));
      const prf = prfAtCreate ? { enabled: true, results: { first: prfOf(b64url(raw), publicKey.extensions.prf.eval.first) } } : { enabled: true };
      return { rawId: raw, getClientExtensionResults: () => ({ prf }) };
    },
    async get({ publicKey }) {
      calls.get++;
      const allowed = (publicKey.allowCredentials || []).map((c) => b64url(c.id)).filter((id) => creds.has(id));
      const id = allowed[0] || (publicKey.allowCredentials?.length ? null : [...creds.keys()][0]);
      if (!id) throw Object.assign(new Error("NotAllowedError"), { name: "NotAllowedError" });
      return { rawId: Buffer.from(id, "base64url"), getClientExtensionResults: () => ({ prf: { results: { first: prfOf(id, publicKey.extensions.prf.eval.first) } } }) };
    } };
}

const keysFor = (ra, person, factor, log) => ownerKeysFor({ raHalfUrl: "https://keybox.test/api/ledger/wire-half", ledger: "community", tenant: TENANT, scope: SCOPE,
  proof: { id_token: "t" }, factor, enclave: enclaveFor(person), fetchImpl: raFetch(ra, log) });

test("the owner key adds a passkey part that no operator component holds", async () => {
  const db = memoryDb();
  const ra = createReconcilingAuthority({ db, tenant: TENANT, core: "store", enclavePubKeyHex: mldsaKey.rawPublicHex(enclaveKey.publicKey) });
  const icloud = softwarePasskeys();
  const log = [];
  const first = await keysFor(ra, "alice", passkeyFactor({ rpId: "keybox.test", credentials: icloud }), log);
  assert.notEqual(first.key, first.splitKey, "the factor changes the key");
  assert.equal(icloud.calls.create, 1, "the first device makes a passkey");
  assert.equal(db.wraps.length, 1, "the RA keeps one wrap");
  assert.ok(!JSON.stringify(db.wraps).includes(first.key) && !JSON.stringify(log).includes(first.key), "the key never reaches the RA");

  // Another device on the same synced passkeys: the same key, no new passkey.
  const again = await keysFor(ra, "alice", passkeyFactor({ rpId: "keybox.test", credentials: icloud }));
  assert.equal(again.key, first.key);
  assert.equal(icloud.calls.create, 1);

  // Enclave + RA together: both halves and the wrap, still not the key.
  const split = await keyFromHalves(STORE_SEAL_LABEL, (await (await enclaveFor("alice")("/split-key", { tenant: TENANT, kem_pub: "ab".repeat(1184) })).json()).half, [...db.halves.values()][0]);
  assert.equal(split, first.splitKey, "colluding halves give the split key only");
  assert.notEqual(split, first.key);

  // Another person gets their own factor.
  const bob = await keysFor(ra, "bob", passkeyFactor({ rpId: "keybox.test", credentials: softwarePasskeys({ prfAtCreate: true }) }));
  assert.notEqual(bob.key, first.key);
  assert.equal(db.wraps.length, 2);
});

test("a passkey from another ecosystem joins only through a device that already opened the factor", async () => {
  const db = memoryDb();
  const ra = createReconcilingAuthority({ db, tenant: TENANT, core: "store", enclavePubKeyHex: mldsaKey.rawPublicHex(enclaveKey.publicKey) });
  const icloud = softwarePasskeys(), google = softwarePasskeys();
  const mac = passkeyFactor({ rpId: "keybox.test", credentials: icloud });
  const k = await keysFor(ra, "carol", mac);
  // A phone with only a Google passkey: the account has a wrap, so it doesn't make a new factor.
  await assert.rejects(keysFor(ra, "carol", passkeyFactor({ rpId: "keybox.test", credentials: google })), (e) => e.code === "factor_unopenable" || e.name === "NotAllowedError");
  assert.equal(google.calls.create, 0, "no second factor is made over the first");
  // The Mac adds the Google passkey (a fresh ticket), then the phone opens the same key.
  await keysFor(ra, "carol", mac);
  // The Mac's browser offers both providers (the phone's over hybrid): the new passkey is made in Google's.
  const both = { create: google.create.bind(google), get: async (o) => { try { return await icloud.get(o); } catch { return google.get(o); } } };
  const macWithGoogle = passkeyFactor({ rpId: "keybox.test", credentials: both });
  await keysFor(ra, "carol", macWithGoogle);
  await macWithGoogle.addPasskey();
  assert.equal(db.wraps.length, 2);
  const phone = await keysFor(ra, "carol", passkeyFactor({ rpId: "keybox.test", credentials: google }));
  assert.equal(phone.key, k.key, "the same key from the other ecosystem's passkey");
});

test("a wrap someone else adds opens nothing for the person", async () => {
  const db = memoryDb();
  const ra = createReconcilingAuthority({ db, tenant: TENANT, core: "store", enclavePubKeyHex: mldsaKey.rawPublicHex(enclaveKey.publicKey) });
  const mine = softwarePasskeys();
  const k = await keysFor(ra, "dan", passkeyFactor({ rpId: "keybox.test", credentials: mine }));
  // An operator with a valid ticket (a minted sign-in) adds its own wrap of its own factor.
  const evil = softwarePasskeys({ prfAtCreate: true });
  const evilKeys = await keysFor(ra, "dan", passkeyFactor({ rpId: "keybox.test", credentials: evil }), []).catch((e) => e);
  assert.ok(evilKeys instanceof Error, "a passkey that holds no wrap can't open the factor, and makes none over it");
  const res = await enclaveFor("dan")("/split-key", { tenant: TENANT, kem_pub: "ab".repeat(1184) });
  const { ticket } = await res.json();
  await ra.addFactorWrap({ ticket, cred: "ZXZpbC1jcmVkZW50aWFsLWlk", wrap: await wrapFactor(new Uint8Array(32).fill(9), { tenant: TENANT, person: ticket.person, cred: "ZXZpbC1jcmVkZW50aWFsLWlk" }, "11".repeat(32)) });
  assert.equal((await ownerFactorSalt()).length, 32);
  const again = await keysFor(ra, "dan", passkeyFactor({ rpId: "keybox.test", credentials: mine }));
  assert.equal(again.key, k.key, "the person's own passkey still opens the person's own factor");
  // Refusals: a ticket the enclave didn't sign; a malformed wrap.
  await assert.rejects(ra.addFactorWrap({ ticket: { ...ticket, person: "cd".repeat(32) }, cred: "ZXZpbC1jcmVkZW50aWFsLWlk", wrap: "AAAA".repeat(20) }), /isn't the enclave's/);
  await assert.rejects(ra.addFactorWrap({ ticket, cred: "x", wrap: "AAAA" }), /required/);
});

test("vectors: owner key and wrap", async () => {
  const key = await ownerKeyWithFactor("07".repeat(32), "09".repeat(32));
  assert.equal(key, crypto.createHash("sha256").update(Buffer.concat([Buffer.from("shyware-owner-key-v1\0"), Buffer.alloc(32, 7), Buffer.alloc(32, 9)])).digest("hex"));
  const ctx = { tenant: "t", person: "ab".repeat(32), cred: "Y3JlZGVudGlhbA" };
  const w = await wrapFactor(new Uint8Array(32).fill(5), ctx, "09".repeat(32));
  assert.equal(await unwrapFactor(new Uint8Array(32).fill(5), ctx, w), "09".repeat(32));
  await assert.rejects(unwrapFactor(new Uint8Array(32).fill(6), ctx, w), (e) => e.code === "factor_unopenable");
  await assert.rejects(unwrapFactor(new Uint8Array(32).fill(5), { ...ctx, cred: "b3RoZXI" }, w), (e) => e.code === "factor_unopenable", "bound to its passkey");
});
