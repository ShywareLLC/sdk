import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { createRequire } from "node:module";
import express from "express";

import { createMail, createMailKeys, mailKeysFromSeed, sealMail, openMail, MAIL_CONTRACT } from "../clients/utilities/mailClient.js";
import { submissionId } from "../clients/utilities/twoListClient.js";
import { nodeKey } from "./_mldsa.mjs";

const require = createRequire(import.meta.url);
const { createTenantMail, mountMailRoutes } = require("../adapters/server/tenantMail.cjs");
const { enrollmentDigest } = require("../adapters/server/twoListRoutes.cjs");

function memoryDb() {
  const t = { mailboxes: [], linkage: [] };
  const query = async (sql, p) => {
    if (/^CREATE (TABLE|INDEX)/.test(sql)) return { rows: [] };
    if (/SELECT count\(\*\) AS n FROM shymail_mailboxes/.test(sql)) return { rows: [{ n: t.mailboxes.filter((m) => m.owner_ref === p[1]).length }] };
    if (/SELECT 1 FROM shymail_mailboxes WHERE tenant = \$1 AND address/.test(sql)) return { rows: t.mailboxes.filter((m) => m.address === p[1]) };
    if (/INSERT INTO shymail_mailboxes/.test(sql)) {
      if (t.mailboxes.some((m) => m.address === p[2])) throw new Error("unique");
      t.mailboxes.push({ mailbox_id: p[1], address: p[2], kem_pub: p[3], owner_ref: p[4], created_at: new Date() }); return { rows: [] };
    }
    if (/WHERE tenant = \$1 AND owner_ref = \$2 AND address = \$3/.test(sql)) return { rows: t.mailboxes.filter((m) => m.owner_ref === p[1] && m.address === p[2]) };
    if (/WHERE tenant = \$1 AND owner_ref = \$2 ORDER BY/.test(sql)) return { rows: t.mailboxes.filter((m) => m.owner_ref === p[1]) };
    if (/WHERE tenant = \$1 AND address = \$2/.test(sql)) return { rows: t.mailboxes.filter((m) => m.address === p[1]) };
    if (/INSERT INTO shymail_linkage/.test(sql)) { t.linkage.push({ submission_id: p[1], identity_hash: p[2], mailbox_id: p[3] }); return { rows: [] }; }
    throw new Error("unexpected SQL " + sql);
  };
  return { t, query };
}

test("sealed mail opens only with the mailbox's keys and scope", async () => {
  const keys = await createMailKeys();
  const other = await createMailKeys();
  const sealed = await sealMail(keys.kemPubHex, "keybox-mail/chat/m-1", { from: "a@x", to: ["b@x"], subject: "s", text: "hello", at: "t" });
  assert.equal(sealed.v, MAIL_CONTRACT);
  assert.equal(JSON.stringify(sealed).includes("hello"), false);
  assert.equal((await openMail(keys, "keybox-mail/chat/m-1", sealed)).text, "hello");
  assert.equal(await openMail(other, "keybox-mail/chat/m-1", sealed), null);
  assert.equal(await openMail(keys, "keybox-mail/chat/m-2", sealed), null);
  // The seed is everything: the same seed opens it again.
  assert.equal((await openMail(await mailKeysFromSeed(keys.kemSeedHex), "keybox-mail/chat/m-1", sealed)).subject, "s");
});

test("mail end to end: mailboxes, directory, sealed delivery to the recipient's key, sent copy, outbound relay, unsend", async () => {
  const gate = nodeKey(), authority = nodeKey();
  const { t, query } = memoryDb();
  const ledger = { txs: [], queued: [], released: new Map() };
  const ledgerFetch = async (url, init = {}) => {
    const u = new URL(url), body = init.body ? JSON.parse(init.body) : null;
    const ok = (status, b) => ({ status, ok: status < 300, json: async () => b });
    if (u.pathname === "/v1/beacon") return ok(200, { hash: "cd".repeat(32), height: 3 });
    if (u.pathname === "/v1/keybox-mail/chat/tx") { ledger.txs.push(body); return ok(200, { ok: true, height: 4 }); }
    if (u.pathname === "/v1/keybox-mail/chat/submit") {
      ledger.queued.push(body);
      const id = await submissionId(body.data.beacon_block_hash, body.data.submission_nonce);
      const list = ledger.released.get(body.data.scoping_id) || [];
      if (body.op === "submit") list.push({ submission_id: id, payload: JSON.parse(body.data.payload_json), identity_hash: body.data.identity_hash });
      if (body.op === "withdraw") list.splice(list.findIndex((s) => s.submission_id === body.data.old_submission_id), 1);
      ledger.released.set(body.data.scoping_id, list);
      return ok(202, { queued: true });
    }
    const m = /^\/v1\/keybox-mail\/chat\/query\/records\/(.+)$/.exec(u.pathname);
    if (m) {
      const list = ledger.released.get(decodeURIComponent(m[1])) || [];
      return ok(200, { records: JSON.stringify({ submissions: list.map(({ submission_id, payload }) => ({ submission_id, payload })), participants: list.map((s) => ({ identity_hash: s.identity_hash })) }), records_root: "00" });
    }
    return ok(404, { error: "no route " + u.pathname });
  };
  const relayed = [];
  const mail = createTenantMail({ tenant: "keybox-mail", chainId: "testchain", domain: "keybox.fyi", authorityKey: authority.privateKey,
    refSecret: "6b".repeat(32), query, relay: async (m) => { relayed.push(m); return { id: "ses-1" }; }, apiBase: "http://ledger.test", fetchImpl: ledgerFetch });
  const app = express();
  app.use(express.json());
  const signIn = (req, _res, next) => { req.uid = req.get("x-test-uid") || null; next(); };
  mountMailRoutes(app, { mail, uidOf: (req) => req.uid, middleware: [signIn], authorityPubKeyHex: gate.hex, gatewayToken: "g".repeat(40),
    apiBase: "http://ledger.test", fetchImpl: ledgerFetch });
  const server = app.listen(0);
  const base = `http://127.0.0.1:${server.address().port}/api/mail`;

  const enrollFetch = (uid) => async (url, init = {}) => {
    if (!String(url).startsWith("https://gate.test/")) return fetch(url, init);
    const b = JSON.parse(init.body);
    assert.match(b.message_nonce, /^[0-9a-f]{64}$/);
    const identity_hash = crypto.createHash("sha256").update(`${uid}\n${b.scope}\n${b.message_nonce}`).digest("hex");
    const idv_attestation_sig = crypto.sign(null, enrollmentDigest(b.device_pub_key, b.scope, identity_hash), gate.privateKey).toString("base64");
    return { ok: true, status: 200, json: async () => ({ identity_hash, idv_attestation_sig }) };
  };
  const as = (uid) => createMail({ tenant: "keybox-mail", ledger: "community", gateBase: "https://gate.test", base,
    getIdToken: async () => "h.p.s", getHeaders: async () => ({ "x-test-uid": uid }), fetchImpl: enrollFetch(uid) });

  try {
    const alice = as("alice"), bob = as("bob");
    const aliceKeys = await createMailKeys(), bobKeys = await createMailKeys();
    const aBox = await alice.createMailbox("Alice", aliceKeys);
    const bBox = await bob.createMailbox("bob", bobKeys);
    assert.equal(aBox.address, "alice@keybox.fyi");
    assert.match(aBox.id, /^m-[0-9a-f]{32}$/);
    assert.deepEqual(ledger.txs.map((x) => x.data.surface_model), ["chat", "chat"]);
    await assert.rejects(bob.createMailbox("alice", bobKeys), /taken/);
    await assert.rejects(bob.createMailbox("postmaster", bobKeys), /another address/);

    // The directory: signed-in accounts and the gateway, nobody else.
    assert.equal((await fetch(`${base}/lookup?address=bob@keybox.fyi`)).status, 401);
    const viaGateway = await (await fetch(`${base}/lookup?address=bob@keybox.fyi`, { headers: { "x-mail-gateway": "g".repeat(40) } })).json();
    assert.equal(viaGateway.mailbox.kem_pub, bobKeys.kemPubHex);
    assert.equal((await fetch(`${base}/lookup?address=bob@keybox.fyi`, { headers: { "x-mail-gateway": "h".repeat(40) } })).status, 401);

    // Alice writes to Bob and an outside address, with a sealed copy to herself.
    const sent = await alice.send({ from: aBox.address, to: ["bob@keybox.fyi", "carol@example.com"], subject: "Lunch", text: "Noon?", copyTo: aBox, keep: true });
    assert.equal(sent.delivered.length, 2);
    assert.deepEqual(sent.outbound, { id: "ses-1" });
    assert.deepEqual(relayed, [{ from: "alice@keybox.fyi", to: ["carol@example.com"], subject: "Lunch", text: "Noon?" }]);
    await bob.send({ from: bBox.address, to: "alice@keybox.fyi", subject: "Re: Lunch", text: "Yes" });

    const bobInbox = await bob.read(bBox.id, bobKeys);
    assert.deepEqual(bobInbox.map((m) => [m.from, m.subject, m.text]), [["alice@keybox.fyi", "Lunch", "Noon?"]]);
    const aliceBox = await alice.read(aBox.id, aliceKeys);
    assert.deepEqual(aliceBox.map((m) => [m.subject, Boolean(m.sent)]).sort(), [["Lunch", true], ["Re: Lunch", false]]);
    // Bob's key can't open Alice's mailbox, and the server never had a key.
    assert.equal((await bob.read(aBox.id, bobKeys)).length, 0);

    // Nothing readable or account-identifying on the ledger; one identity hash per message.
    const raw = JSON.stringify(ledger.queued);
    for (const needle of ["Noon", "Lunch", "alice", "carol"]) assert.equal(raw.includes(needle), false, needle);
    const subs = ledger.queued.filter((q) => q.op === "submit");
    assert.equal(new Set(subs.map((q) => q.data.identity_hash)).size, subs.length);
    assert.equal(JSON.stringify(t.mailboxes).includes("\"alice\""), false);
    assert.equal(JSON.stringify(t.linkage).includes("alice"), false);

    // Outbound only from your own mailbox, only to outside addresses.
    await assert.rejects(bob.send({ from: aBox.address, to: "dave@example.com", text: "x" }), /your own mailboxes/);

    // A changed key is refused once pinned.
    t.mailboxes.find((m) => m.address === "bob@keybox.fyi").kem_pub = (await createMailKeys()).kemPubHex;
    await assert.rejects(alice.send({ from: aBox.address, to: "bob@keybox.fyi", text: "again" }), /key for bob@keybox.fyi changed/);

    // Unsend what Alice kept.
    const toBob = sent.delivered.find((d) => d.to === "bob@keybox.fyi");
    await alice.unsend({ mailboxId: bBox.id, ...toBob });
    assert.equal((await bob.read(bBox.id, bobKeys)).length, 0);
  } finally {
    server.close();
  }
});
