import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { createRequire } from "node:module";
import express from "express";

import { createMail, createMailKeys, mailKeysFromSeed, sealMail, openMail, unarmor, rekeyMessage, MAIL_CONTRACT, mailboxSeedsFromOwnerKey } from "../clients/utilities/mailClient.js";
import { passkeyFactor } from "../clients/utilities/ownerFactor.js";
import { verify as mldsaVerify } from "../clients/utilities/mldsa.js";
import { passkeyKeySource, mailKeySeedsFromRoot } from "../clients/utilities/passkeyKeys.js";
import { submissionId } from "../clients/utilities/twoListClient.js";
import { nodeKey } from "./_mldsa.mjs";
import { withDispatch } from "./_dispatch.mjs";

const require = createRequire(import.meta.url);
const { createTenantMail, mountMailRoutes, addressHash } = require("../adapters/server/tenantMail.cjs");
const ohttp = require("../adapters/server/ohttpGateway.cjs");
const { enrollmentDigest } = require("../adapters/server/twoListRoutes.cjs");
const { wireTicketMessage } = require("../adapters/server/reconcilingAuthority.cjs");

function memoryDb() {
  const t = { entries: [], inbound: [], sealed: [], linkage: [] };
  const query = async (sql, p) => {
    if (/^(CREATE (TABLE|INDEX)|ALTER TABLE)/.test(sql)) return { rows: [] };
    if (/SELECT count\(\*\) AS n FROM shymail_entries/.test(sql)) return { rows: [{ n: t.entries.filter((m) => m.owner_ref === p[1]).length }] };
    if (/INSERT INTO shymail_entries/.test(sql)) {
      if (t.entries.some((m) => m.address === p[2])) throw new Error("unique");
      t.entries.push({ mailbox_id: p[1], address: p[2], kind: p[3], owner_ref: p[4], tier: p[5], kem_pub: p[6], owner_pub: p[7], version: 1, history: "[]", created_at: new Date() }); return { rows: [] };
    }
    if (/UPDATE shymail_entries SET kem_pub/.test(sql)) {
      const e = t.entries.find((m) => m.mailbox_id === p[1] && m.version === p[6]);
      if (e) Object.assign(e, { kem_pub: p[2], owner_pub: p[3], version: p[4], history: p[5] });
      return { rows: [] };
    }
    if (/DELETE FROM shymail_entries/.test(sql)) { t.entries = t.entries.filter((m) => m.mailbox_id !== p[1]); return { rows: [] }; }
    if (/FROM shymail_entries WHERE tenant = \$1 AND owner_ref = \$2 ORDER BY/.test(sql)) return { rows: t.entries.filter((m) => m.owner_ref === p[1]) };
    if (/FROM shymail_entries WHERE tenant = \$1 AND owner_ref = \$2 AND address = \$3/.test(sql)) return { rows: t.entries.filter((m) => m.owner_ref === p[1] && m.address === p[2] && m.kind === "mail") };
    if (/FROM shymail_entries WHERE tenant = \$1 AND mailbox_id = \$2 AND owner_ref = \$3/.test(sql)) return { rows: t.entries.filter((m) => m.mailbox_id === p[1] && m.owner_ref === p[2]) };
    if (/FROM shymail_entries WHERE tenant = \$1 AND address = \$2 AND kind = 'mail'/.test(sql)) return { rows: t.entries.filter((m) => m.address === p[1] && m.kind === "mail") };
    if (/FROM shymail_entries WHERE tenant = \$1 AND address = \$2$/.test(sql)) return { rows: t.entries.filter((m) => m.address === p[1]) };
    if (/FROM shymail_entries WHERE tenant = \$1 AND mailbox_id = \$2$/.test(sql)) return { rows: t.entries.filter((m) => m.mailbox_id === p[1]) };
    if (/INSERT INTO shymail_sealed/.test(sql)) { t.sealed.push({ mailbox_id: p[1], id: p[2], payload: p[3], received_at: new Date() }); return { rows: [] }; }
    if (/SELECT id, payload, received_at FROM shymail_sealed/.test(sql)) return { rows: t.sealed.filter((m) => m.mailbox_id === p[1]) };
    if (/DELETE FROM shymail_sealed/.test(sql)) { t.sealed = t.sealed.filter((m) => !(m.mailbox_id === p[1] && m.id === p[2])); return { rows: [] }; }
    if (/INSERT INTO shymail_inbound/.test(sql)) { t.inbound.push({ mailbox_id: p[1], id: p[2], sender: p[3], subject: p[4], body: p[5], received_at: new Date() }); return { rows: [] }; }
    if (/SELECT id, sender, subject, body, received_at FROM shymail_inbound/.test(sql)) return { rows: t.inbound.filter((m) => m.mailbox_id === p[1]) };
    if (/DELETE FROM shymail_inbound/.test(sql)) { t.inbound = t.inbound.filter((m) => !(m.mailbox_id === p[1] && m.id === p[2])); return { rows: [] }; }
    if (/INSERT INTO \w+_wire/.test(sql)) { t.halves ||= new Map(); const k = p[0] + "|" + p[1]; if (!t.halves.has(k)) t.halves.set(k, p[2]); return { rows: [] }; }
    if (/SELECT half FROM \w+_wire/.test(sql)) { const h = t.halves?.get(p[0] + "|" + p[1]); return { rows: h ? [{ half: h }] : [] }; }
    if (/INSERT INTO \w+_factor/.test(sql)) { t.wraps ||= []; if (!t.wraps.some((w) => w.tenant === p[0] && w.person === p[1] && w.cred === p[2])) t.wraps.push({ tenant: p[0], person: p[1], cred: p[2], wrap: p[3] }); return { rows: [] }; }
    if (/SELECT cred, wrap FROM \w+_factor/.test(sql)) return { rows: (t.wraps || []).filter((w) => w.tenant === p[0] && w.person === p[1]) };
    if (/INSERT INTO shyware_ra_linkage/.test(sql)) { t.linkage.push({ core: p[1], submission_id: p[4], identity_hash: p[3], mailbox_id: p[2] }); return { rows: [] }; }
    throw new Error("unexpected SQL " + sql);
  };
  return { t, query };
}

const B64 = (s) => Uint8Array.from(Buffer.from(s, "base64"));

// The community ledger's chat core, as far as mail needs it: the key directory
// (tx 1 mail/key entries, tx 8 owner-signed rekeys) and released records.
function fakeLedger() {
  const ledger = { txs: [], queued: [], released: new Map(), byHash: new Map(), byId: new Map() };
  ledger.fetch = async (url, init = {}) => {
    const u = new URL(url), body = init.body ? JSON.parse(init.body) : null;
    const ok = (status, b) => ({ status, ok: status < 300, json: async () => b });
    if (u.pathname === "/v1/beacon") return ok(200, { hash: "cd".repeat(32), height: 3 });
    if (u.pathname === "/v1/keybox-mail/chat/tx") {
      ledger.txs.push(body);
      const d = body.data;
      if (body.type === 1) {
        if (ledger.byHash.has(d.address_hash)) return ok(422, { error: "that address already has an entry" });
        const e = { mailbox_id: d.mailbox_id, surface_model: d.surface_model, address_hash: d.address_hash, kem_pub: d.kem_pub, owner_pub: d.owner_pub, version: 1, history: [] };
        ledger.byHash.set(d.address_hash, e); ledger.byId.set(d.mailbox_id, e);
      }
      if (body.type === 8) {
        const e = ledger.byId.get(d.mailbox_id);
        const signed = e && d.version === e.version + 1 && await mldsaVerify(e.owner_pub, await rekeyMessage(JSON.stringify(d)), B64(body.signature));
        if (!signed) return ok(422, { error: "a rekey must be signed by the entry's current owner key" });
        e.history.push({ version: e.version, kem_pub: e.kem_pub, owner_pub: e.owner_pub });
        Object.assign(e, { kem_pub: d.kem_pub, owner_pub: d.owner_pub, version: d.version });
      }
      return ok(200, { ok: true, height: 4 });
    }
    if (u.pathname === "/v1/keybox-mail/chat/submit") {
      ledger.queued.push(body);
      const id = await submissionId(body.data.beacon_block_hash, body.data.submission_nonce);
      const list = ledger.released.get(body.data.scoping_id) || [];
      if (body.op === "submit") list.push({ submission_id: id, payload: JSON.parse(body.data.payload_json), identity_hash: body.data.identity_hash });
      if (body.op === "withdraw") list.splice(list.findIndex((s) => s.submission_id === body.data.old_submission_id), 1);
      ledger.released.set(body.data.scoping_id, list);
      return ok(202, { queued: true });
    }
    let m = /^\/v1\/keybox-mail\/chat\/query\/address\/([0-9a-f]{64})$/.exec(u.pathname);
    if (m) return ledger.byHash.has(m[1]) ? ok(200, ledger.byHash.get(m[1])) : ok(502, { error: "no entry for that address" });
    m = /^\/v1\/keybox-mail\/chat\/query\/records\/(.+)$/.exec(u.pathname);
    if (m) {
      const list = ledger.released.get(decodeURIComponent(m[1])) || [];
      return ok(200, { records: JSON.stringify({ submissions: list.map(({ submission_id, payload }) => ({ submission_id, payload })), participants: list.map((s) => ({ identity_hash: s.identity_hash })) }), records_root: "00" });
    }
    return ok(404, { error: "no route " + u.pathname });
  };
  ledger.fetch = withDispatch(ledger.fetch, "keybox-mail", "chat");
  return ledger;
}

// The enclave: /enroll/oidc in the clear, /mail/key only sealed (OHTTP).
async function fakeEnclave(gate) {
  const pair = await ohttp.generateKeyPair("xwing");
  const config = ohttp.keyConfig(2, pair.publicKey, ohttp.SUITES.xwing).toString("hex");
  const gateway = ohttp.createGateway([{ keyId: 2, privateKey: pair.privateKey, kem: "xwing" }]);
  const sealedBodies = [], splitCalls = [];
  const fetchFor = (uid) => async (url, init = {}) => {
    const u = String(url);
    if (u === "https://gate.test/ohttp") {
      sealedBodies.push(Buffer.from(init.body));
      const opened = await gateway.open(init.body);
      const req = ohttp.decodeRequest(opened.request);
      const b = JSON.parse(req.body.toString());
      let answer;
      if (req.path === "/split-key") {
        // The enclave's half and a ticket for the RA's half, per person and scope (notesPublication.cjs).
        assert.equal(b.scope, `${b.tenant}/mail/seal`);
        splitCalls.push(uid);
        const mac = (x) => crypto.createHmac("sha256", "enclave-root").update(x).digest("hex");
        const tk = { contract: "shynotes-wire-ticket-v1", tenant: b.tenant, person: mac(`ticket\0${b.tenant}\0${uid}\0${b.scope}`), kem_pub: b.kem_pub, expires_at: Math.floor(Date.now() / 1000) + 300 };
        answer = JSON.stringify({ half: mac(`half\0${b.tenant}\0${uid}\0${b.scope}`), ticket: { ...tk, sig: crypto.sign(null, wireTicketMessage(tk), gate.privateKey).toString("base64") } });
      } else {
        assert.equal(req.path, "/mail/key");
        answer = JSON.stringify(legacySeeds(uid, b.tenant, b.mailbox_id, b.version));
      }
      const sealed = opened.seal(ohttp.encodeResponse({ status: 200, headers: [["content-type", "application/json"]], body: Buffer.from(answer) }));
      return new Response(sealed, { status: 200 });
    }
    if (u === "https://gate.test/enroll/oidc") {
      const b = JSON.parse(init.body);
      assert.match(b.message_nonce, /^[0-9a-f]{64}$/);
      const identity_hash = crypto.createHash("sha256").update(`${uid}\n${b.scope}\n${b.message_nonce}`).digest("hex");
      const idv_attestation_sig = crypto.sign(null, enrollmentDigest(b.device_pub_key, b.scope, identity_hash), gate.privateKey).toString("base64");
      return { ok: true, status: 200, json: async () => ({ identity_hash, idv_attestation_sig }) };
    }
    return fetch(url, init);
  };
  return { config, fetchFor, sealedBodies, splitCalls };
}
// The enclave's pre-2026-12-31 mailbox keys: from the sign-in alone (/mail/key).
function legacySeeds(uid, tenant, mailboxId, version) {
  const material = crypto.createHmac("sha256", "enclave-root").update([uid, tenant, mailboxId, version].join("\n")).digest();
  const out = Buffer.from(crypto.hkdfSync("sha256", material, Buffer.alloc(0), Buffer.from("shyware-mail-keys-v1"), 96));
  return { kem_seed: out.subarray(0, 64).toString("hex"), owner_seed: out.subarray(64).toString("hex") };
}

test("Keybox x Shyware end to end: ledger directory, keys from the sign-in, sealed and armored delivery, inbound mail, rekey, unsend", async () => {
  const gate = nodeKey(), authority = nodeKey();
  const { t, query } = memoryDb();
  const ledger = fakeLedger();
  const enclave = await fakeEnclave(gate);
  const relayed = [];
  const mail = createTenantMail({ tenant: "keybox-mail", chainId: "testchain", domain: "keybox.fyi", authorityKey: authority.privateKey,
    refSecret: "6b".repeat(32), query, relay: async (m) => { relayed.push(m); return { id: "ses-1" }; }, apiBase: "http://ledger.test", fetchImpl: ledger.fetch,
    enclavePubKeyHex: gate.hex });
  const app = express();
  app.use(express.json({ limit: "1mb" }));
  const signIn = (req, _res, next) => { req.uid = req.get("x-test-uid") || null; next(); };
  const emails = { carol: "carol@gmail.com" };
  mountMailRoutes(app, { mail, uidOf: (req) => req.uid, emailOf: async (req) => emails[req.uid] || null, middleware: [signIn], authorityPubKeyHex: gate.hex,
    gatewayToken: "g".repeat(40), apiBase: "http://ledger.test", fetchImpl: ledger.fetch });
  const server = app.listen(0);
  const base = `http://127.0.0.1:${server.address().port}/api/mail`;
  // Each person's synced passkeys (the same on every device of theirs).
  const passkeys = new Map();
  const passkeysOf = (uid) => passkeys.get(uid) || passkeys.set(uid, softwarePasskeys()).get(uid);
  const as = (uid, { factor = passkeyFactor({ rpId: "keybox.fyi", credentials: passkeysOf(uid) }) } = {}) => createMail({ tenant: "keybox-mail", ledger: "community",
    gateBase: "https://gate.test", ohttpConfigs: [enclave.config], base, factor,
    getIdToken: async () => `hdr.idtokenof${uid}.sig`, getHeaders: async () => ({ "x-test-uid": uid }), fetchImpl: enclave.fetchFor(uid) });

  try {
    const alice = as("alice"), bob = as("bob"), carol = as("carol");
    const aBox = await alice.createMailbox("Alice", { tier: "shyware" });
    const bBox = await bob.createMailbox("bob", { tier: "shyware" });
    assert.equal(aBox.address, "alice@keybox.fyi");
    assert.deepEqual(ledger.txs.map((x) => x.data.surface_model), ["mail", "mail"]);
    // The ledger names addresses only by hash; the keys came sealed from the enclave.
    assert.equal(JSON.stringify(ledger.txs).includes("alice"), false);
    assert.equal(ledger.txs[0].data.address_hash, addressHash("alice@keybox.fyi"));
    assert.ok(enclave.sealedBodies.length >= 2);
    assert.equal(enclave.sealedBodies.some((b) => b.toString("latin1").includes("idtokenof")), false);
    await assert.rejects(bob.createMailbox("alice", { tier: "shyware" }), /already has a key/);
    await assert.rejects(bob.createMailbox("postmaster", { tier: "shyware" }), /another address/);

    // An outside address publishes a key only with its verified email.
    const cKey = await carol.publishKey({ tier: "shyware" });
    assert.deepEqual([cKey.address, cKey.kind], ["carol@gmail.com", "key"]);
    await assert.rejects(bob.publishKey({ tier: "shyware" }), /verified email/);

    // The directory is public ledger state.
    const looked = await (await fetch(`${base}/lookup?address=bob@keybox.fyi`)).json();
    assert.equal(looked.entry.mailbox_id, bBox.id);
    assert.equal(looked.entry.kem_pub, (await bob.keysFor(bBox.id, 1, "shyware")).kemPubHex);
    assert.equal((await fetch(`${base}/lookup?address=nobody@keybox.fyi`)).status, 404);

    // Alice writes to Bob (ledger), Carol (armored, her own mail server) and Dave (no key: relay).
    const sent = await alice.send({ from: aBox.address, to: ["bob@keybox.fyi", "carol@gmail.com", "dave@example.com"], subject: "Lunch", text: "Noon?", copyTo: aBox, keep: true });
    assert.equal(sent.delivered.length, 2);
    assert.equal(sent.armored.length, 1);
    assert.deepEqual(relayed, [{ from: "alice@keybox.fyi", to: ["dave@example.com"], subject: "Lunch", text: "Noon?" }]);
    assert.equal(sent.armored[0].text.includes("Noon"), false);
    assert.equal(unarmor(sent.armored[0].text).mailboxId, cKey.id);
    assert.equal((await carol.openArmored(`Hi,\n\n${sent.armored[0].text}\n`)).text, "Noon?");
    assert.equal(await bob.openArmored(sent.armored[0].text), null);

    // Inbound internet mail to a hosted mailbox is ordinary mail, kept as received.
    const inb = await fetch(`${base}/inbound`, { method: "POST", headers: { "content-type": "application/json", "x-mail-gateway": "g".repeat(40) },
      body: JSON.stringify({ to: "bob@keybox.fyi", from: "erin@example.org", subject: "Hello", text: "plain" }) });
    assert.equal(inb.status, 200);
    assert.equal((await fetch(`${base}/inbound`, { method: "POST", headers: { "content-type": "application/json" }, body: "{}" })).status, 401);

    // A fresh device: Bob's keys come from his sign-in again, nothing stored.
    const bobInbox = await as("bob").read(bBox);
    assert.deepEqual(bobInbox.map((m) => [m.from, m.subject, Boolean(m.sealed)]).sort(), [["alice@keybox.fyi", "Lunch", true], ["erin@example.org", "Hello", false]]);
    // Another account's derived keys open nothing of Bob's.
    await assert.rejects(alice.read({ id: aBox.id, address: bBox.address }), /another mailbox/);

    // Nothing readable or account-identifying on the ledger; one identity hash per message.
    const raw = JSON.stringify(ledger.queued) + JSON.stringify(ledger.txs);
    for (const needle of ["Noon", "Lunch", "alice", "carol", "gmail"]) assert.equal(raw.includes(needle), false, needle);
    const subs = ledger.queued.filter((q) => q.op === "submit");
    assert.equal(new Set(subs.map((q) => q.data.identity_hash)).size, subs.length);

    // Rekey: signed by the current owner key; old mail still opens; senders see the new version.
    await bob.rekey({ address: bBox.address });
    assert.equal(ledger.byId.get(bBox.id).version, 2);
    await alice.send({ from: aBox.address, to: "bob@keybox.fyi", subject: "After", text: "new key" });
    assert.deepEqual((await bob.read(bBox)).filter((m) => m.sealed).map((m) => m.subject).sort(), ["After", "Lunch"]);
    // Someone else's owner key can't rekey Bob's entry.
    const forged = { mailbox_id: bBox.id, version: 3, kem_pub: (await createMailKeys()).kemPubHex, owner_pub: (await alice.keysFor(aBox.id, 1, "shyware")).owner.publicKeyHex };
    const sig = Buffer.from(await (await alice.keysFor(aBox.id, 1, "shyware")).owner.sign(await rekeyMessage(JSON.stringify(forged)))).toString("base64");
    assert.equal((await fetch(`${base}/rekey`, { method: "POST", headers: { "content-type": "application/json", "x-test-uid": "alice" }, body: JSON.stringify({ data: forged, signature: sig }) })).status, 422);

    // Inbound mail is the owner's to delete.
    const erin = (await bob.read(bBox)).find((m) => m.inbound);
    await bob.removeInbound(bBox.id, erin.id);
    assert.equal(t.inbound.length, 0);

    // Unsend what Alice kept.
    const toBob = sent.delivered.find((d) => d.to === "bob@keybox.fyi");
    await alice.unsend({ mailboxId: bBox.id, ...toBob });
    assert.deepEqual((await bob.read(bBox)).map((m) => m.subject), ["After"]);

    // Shyware keys need the passkey part: the split key alone (enclave half + RA half) opens nothing.
    await assert.rejects(as("bob", { factor: null }).read(bBox), (e) => e.code === "passkey_required");
    assert.notEqual((await mailKeysFromSeed(legacySeeds("bob", "keybox-mail", bBox.id, 1).kem_seed)).kemPubHex, looked.entry.kem_pub,
      "the enclave's sign-in-only keys are not this mailbox's");

    // A mailbox published before the owner key (enclave-only keys) moves onto it at its owner's next read;
    // mail sealed to the old key still opens.
    const legacyId = "m-" + "e".repeat(32);
    const old = { ...(await mailKeysFromSeed(legacySeeds("erin", "keybox-mail", legacyId, 1).kem_seed)) };
    const oldOwner = await (await import("../clients/utilities/mldsa.js")).keyFromSeed(Buffer.from(legacySeeds("erin", "keybox-mail", legacyId, 1).owner_seed, "hex"));
    const made = await fetch(`${base}/mailboxes`, { method: "POST", headers: { "content-type": "application/json", "x-test-uid": "erin" },
      body: JSON.stringify({ stem: "erin", tier: "shyware", mailbox_id: legacyId, kem_pub: old.kemPubHex, owner_pub: oldOwner.publicKeyHex }) });
    assert.equal(made.status, 200);
    await alice.send({ from: aBox.address, to: "erin@keybox.fyi", subject: "Before", text: "to the old key" });
    const erinBox = { id: legacyId, address: "erin@keybox.fyi" };
    const first = await as("erin").read(erinBox);
    assert.equal(first.upgraded, true, "moved onto owner-key keys");
    assert.deepEqual(first.filter((m) => m.sealed).map((m) => m.subject), ["Before"], "old mail still opens");
    assert.equal(ledger.byId.get(legacyId).version, 2);
    await alice.send({ from: aBox.address, to: "erin@keybox.fyi", subject: "After upgrade", text: "to the new key" });
    const second = await as("erin").read(erinBox);
    assert.equal(second.upgraded, undefined, "upgraded once");
    assert.deepEqual(second.filter((m) => m.sealed).map((m) => m.subject).sort(), ["After upgrade", "Before"]);
    const ownerKeyed = await as("erin").keysFor(legacyId, 2, "shyware");
    assert.equal(ledger.byId.get(legacyId).kem_pub, ownerKeyed.kemPubHex);
    assert.ok(enclave.splitCalls.includes("erin"));
  } finally {
    server.close();
  }
});

test("sealed mail opens only with the entry's keys and scope", async () => {
  const keys = await createMailKeys();
  const other = await createMailKeys();
  const sealed = await sealMail(keys.kemPubHex, "keybox-mail/chat/m-1", { from: "a@x", to: ["b@x"], subject: "s", text: "hello", at: "t" });
  assert.equal(sealed.v, MAIL_CONTRACT);
  assert.equal(JSON.stringify(sealed).includes("hello"), false);
  assert.equal((await openMail(keys, "keybox-mail/chat/m-1", sealed)).text, "hello");
  assert.equal(await openMail(other, "keybox-mail/chat/m-1", sealed), null);
  assert.equal(await openMail(keys, "keybox-mail/chat/m-2", sealed), null);
  assert.equal((await openMail(await mailKeysFromSeed(keys.kemSeedHex), "keybox-mail/chat/m-1", sealed)).subject, "s");
});

test("address hashes match the core's (tx.AddressHash)", () => {
  // Normalized: trimmed and lowercased before hashing.
  assert.equal(addressHash(" Alice@Keybox.fyi "), addressHash("alice@keybox.fyi"));
  assert.equal(addressHash("alice@keybox.fyi"), crypto.createHash("sha256").update("shychat-address-v1\0alice@keybox.fyi").digest("hex"));
});

// A stand-in for navigator.credentials: one synced passkey per person, whose
// PRF output is a fixed secret of theirs (the same on every device).
function fakePasskeys(personSecret) {
  let prompts = 0;
  const credentials = { get: async ({ publicKey }) => {
    prompts++;
    assert.equal(publicKey.rpId, "keybox.fyi");
    const first = crypto.createHmac("sha256", personSecret).update(Buffer.from(publicKey.extensions.prf.eval.first)).digest();
    return { getClientExtensionResults: () => ({ prf: { results: { first: new Uint8Array(first).buffer } } }) };
  } };
  return { credentials, prompts: () => prompts };
}

test("Keybox (lite, the flagship) end to end: server directory, keys from the passkey, no ledger, no enclave", async () => {
  const { t, query } = memoryDb();
  const noNetwork = async (url) => { throw new Error("lite reached out to " + url); };
  const mail = createTenantMail({ tenant: "keybox-mail", domain: "keybox.fyi", refSecret: "6b".repeat(32), query, fetchImpl: noNetwork });
  const app = express();
  app.use(express.json({ limit: "1mb" }));
  const signIn = (req, _res, next) => { req.uid = req.get("x-test-uid") || null; next(); };
  const emails = { carol: "carol@gmail.com" };
  mountMailRoutes(app, { mail, uidOf: (req) => req.uid, emailOf: async (req) => emails[req.uid] || null, middleware: [signIn], gatewayToken: "g".repeat(40) });
  const server = app.listen(0);
  const base = `http://127.0.0.1:${server.address().port}/api/mail`;
  const devices = {};
  const as = (uid, device = "phone") => {
    const pk = (devices[`${uid}:${device}`] ||= fakePasskeys(`passkey-of-${uid}`));
    return { pk, mail: createMail({ tenant: "keybox-mail", base, keySource: passkeyKeySource({ rpId: "keybox.fyi", credentials: pk.credentials }),
      getHeaders: async () => ({ "x-test-uid": uid }) }) };
  };
  try {
    const alice = as("alice").mail, bobPhone = as("bob"), carol = as("carol").mail;
    const bob = bobPhone.mail;
    const aBox = await alice.createMailbox("alice");
    const bBox = await bob.createMailbox("bob");
    assert.deepEqual([aBox.tier, bBox.tier], ["lite", "lite"]);
    const listed = await (await fetch(`${base}/mailboxes`, { headers: { "x-test-uid": "bob" } })).json();
    assert.deepEqual(listed.tiers, ["lite"]);
    await assert.rejects(bob.createMailbox("x", { tier: "shyware" }), /needs ledger/);
    const k = await bob.keysFor("m-" + "ab".repeat(16), 1);
    const refused = await fetch(`${base}/mailboxes`, { method: "POST", headers: { "content-type": "application/json", "x-test-uid": "bob" },
      body: JSON.stringify({ stem: "x", tier: "shyware", mailbox_id: "m-" + "ab".repeat(16), kem_pub: k.kemPubHex, owner_pub: k.owner.publicKeyHex }) });
    assert.equal(refused.status, 404);
    // The server holds public keys only; they match what the passkey derives.
    const root = new Uint8Array(crypto.createHmac("sha256", "passkey-of-bob").update(crypto.createHash("sha256").update("keybox-mail-root-v1").digest()).digest());
    assert.equal((await bob.keysFor(bBox.id, 1)).kemPubHex, t.entries.find((e) => e.mailbox_id === bBox.id).kem_pub);
    assert.deepEqual(await mailKeySeedsFromRoot(root, bBox.id, 1), await mailKeySeedsFromRoot(root, bBox.id, 1));
    const cKey = await carol.publishKey();
    assert.deepEqual([cKey.kind, cKey.tier], ["key", "lite"]);

    const sent = await alice.send({ from: aBox.address, to: [bBox.address, "carol@gmail.com"], subject: "Lunch", text: "Noon?", copyTo: aBox });
    assert.equal(sent.delivered.length, 2);
    assert.equal(sent.armored.length, 1);
    assert.equal(JSON.stringify(t.sealed).includes("Noon"), false);
    assert.equal((await carol.openArmored(sent.armored[0].text)).text, "Noon?");

    // A second device: the synced passkey gives the same keys; one prompt per session.
    const laptop = as("bob", "laptop");
    const inbox = await laptop.mail.read(bBox);
    assert.deepEqual(inbox.map((m) => [m.subject, m.sealed]), [["Lunch", true]]);
    await laptop.mail.read(bBox);
    assert.equal(laptop.pk.prompts(), 1);
    // Someone else's passkey opens nothing.
    const mallory = createMail({ tenant: "keybox-mail", base, keySource: passkeyKeySource({ rpId: "keybox.fyi", credentials: fakePasskeys("passkey-of-mallory").credentials }),
      getHeaders: async () => ({ "x-test-uid": "bob" }) });
    assert.equal((await mallory.read(bBox)).length, 0);

    // Rekey, checked by the server against the current owner key; old mail still opens.
    await bob.rekey({ address: bBox.address });
    assert.equal(t.entries.find((e) => e.mailbox_id === bBox.id).version, 2);
    await alice.send({ from: aBox.address, to: bBox.address, subject: "After", text: "new key" });
    assert.deepEqual((await as("bob", "tablet").mail.read(bBox)).map((m) => m.subject).sort(), ["After", "Lunch"]);
    const forged = { mailbox_id: bBox.id, version: 3, kem_pub: (await createMailKeys()).kemPubHex, owner_pub: (await alice.keysFor(aBox.id, 1)).owner.publicKeyHex };
    const sig = Buffer.from(await (await alice.keysFor(aBox.id, 1)).owner.sign(await rekeyMessage(JSON.stringify(forged)))).toString("base64");
    assert.equal((await fetch(`${base}/rekey`, { method: "POST", headers: { "content-type": "application/json", "x-test-uid": "alice" }, body: JSON.stringify({ data: forged, signature: sig }) })).status, 422);

    // Sealed mail is the owner's alone, and deletable.
    assert.equal((await fetch(`${base}/sealed/${bBox.id}`, { headers: { "x-test-uid": "alice" } })).status, 404);
    const first = (await bob.read(bBox)).find((m) => m.subject === "Lunch");
    await bob.removeSealed(bBox.id, first.sealedId);
    assert.deepEqual((await bob.read(bBox)).map((m) => m.subject), ["After"]);
  } finally {
    server.close();
  }
});

// A software passkey provider with PRF (as in owner-factor.test.mjs): one secret per credential.
function softwarePasskeys() {
  const creds = new Map();
  const prfOf = (id, salt) => crypto.createHmac("sha256", creds.get(id)).update(Buffer.from(salt)).digest();
  const b64url = (b) => Buffer.from(b).toString("base64url");
  return {
    async create() { const raw = crypto.randomBytes(16); creds.set(b64url(raw), crypto.randomBytes(32)); return { rawId: raw, getClientExtensionResults: () => ({ prf: { enabled: true } }) }; },
    async get({ publicKey }) {
      const allowed = (publicKey.allowCredentials || []).map((c) => b64url(c.id)).filter((id) => creds.has(id));
      const id = allowed[0] || (publicKey.allowCredentials?.length ? null : [...creds.keys()][0]);
      if (!id) throw Object.assign(new Error("NotAllowedError"), { name: "NotAllowedError" });
      return { rawId: Buffer.from(id, "base64url"), getClientExtensionResults: () => ({ prf: { results: { first: prfOf(id, publicKey.extensions.prf.eval.first) } } }) };
    } };
}
