import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { createRequire } from "node:module";
import express from "express";

import { createMessenger, sealMessage, openMessage, MESSAGE_CONTRACT } from "../clients/utilities/messengerClient.js";
import { submissionId } from "../clients/utilities/twoListClient.js";
import { nodeKey } from "./_mldsa.mjs";
import { withDispatch } from "./_dispatch.mjs";

const require = createRequire(import.meta.url);
const { createTenantChat, mountMessengerRoutes } = require("../adapters/server/tenantChat.cjs");
const { enrollmentDigest } = require("../adapters/server/twoListRoutes.cjs");

// An in-memory stand-in for the CockroachDB tables tenantChat keeps.
function memoryDb() {
  const t = { conversations: [], members: [], invites: [], linkage: [], journal: [] };
  const query = async (sql, p) => {
    if (/^CREATE TABLE/.test(sql)) return { rows: [] };
    if (/INSERT INTO shychat_conversations/.test(sql)) { t.conversations.push({ tenant: p[0], conversation_id: p[1], title_sealed: null, created_at: new Date() }); return { rows: [] }; }
    if (/INSERT INTO shychat_members/.test(sql)) { if (!t.members.some((m) => m.conversation_id === p[1] && m.member_ref === p[2])) t.members.push({ tenant: p[0], conversation_id: p[1], member_ref: p[2] }); return { rows: [] }; }
    if (/SELECT 1 FROM shychat_members/.test(sql)) return { rows: t.members.filter((m) => m.conversation_id === p[1] && m.member_ref === p[2]) };
    if (/SELECT c.conversation_id/.test(sql)) return { rows: t.conversations.filter((c) => t.members.some((m) => m.conversation_id === c.conversation_id && m.member_ref === p[1])) };
    if (/UPDATE shychat_conversations/.test(sql)) { t.conversations.find((c) => c.conversation_id === p[1]).title_sealed = JSON.parse(p[2]); return { rows: [] }; }
    if (/INSERT INTO shychat_invites/.test(sql)) { t.invites.push({ code_hash: p[1], conversation_id: p[2] }); return { rows: [] }; }
    if (/SELECT conversation_id FROM shychat_invites/.test(sql)) return { rows: t.invites.filter((i) => i.code_hash === p[1]) };
    if (/DELETE FROM shychat_members/.test(sql)) { t.members = t.members.filter((m) => !(m.conversation_id === p[1] && m.member_ref === p[2])); return { rows: [] }; }
    if (/INSERT INTO shyware_ra_linkage_journal/.test(sql)) { t.journal.push({ seq: p[2], kind: p[3], scope: p[4], submission_id: p[5], reason: p[6], at: p[7], head: p[8] }); return { rows: [] }; }
    if (/FROM shyware_ra_linkage_journal/.test(sql)) return { rows: t.journal.filter((e) => e.seq > p[2]) };
    if (/SELECT scoping_id, submission_id(, identity_hash)? FROM shyware_ra_linkage/.test(sql)) return { rows: [] };
    if (/INSERT INTO shyware_ra_linkage/.test(sql)) { t.linkage.push({ core: p[1], submission_id: p[4], identity_hash: p[3], conversation_id: p[2] }); return { rows: [{ submission_id: p[4] }] }; }
    throw new Error("unexpected SQL " + sql);
  };
  return { t, query };
}

test("a sealed message opens only under its conversation's key and scope", async () => {
  const raw = crypto.randomBytes(32);
  const key = await crypto.webcrypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
  const sealed = await sealMessage(key, "shychat/chat/c-1", { text: "hello", from: "A", at: "2026-12-25T00:00:00Z" });
  assert.equal(sealed.v, MESSAGE_CONTRACT);
  assert.equal(JSON.stringify(sealed).includes("hello"), false);
  assert.deepEqual(await openMessage(key, "shychat/chat/c-1", sealed), { text: "hello", from: "A", at: "2026-12-25T00:00:00Z" });
  assert.equal(await openMessage(key, "shychat/chat/c-2", sealed), null);
});

test("messenger end to end: conversations, invites, one enrollment per message, sealed on the ledger, linkage without accounts", async () => {
  const gate = nodeKey(), authority = nodeKey();
  const { t, query } = memoryDb();
  const ledger = { txs: [], queued: [], released: new Map() };
  // The ledger API (shyware-api): beacon, the authority-signed mailbox open,
  // queued envelopes, and records (here every queued submit is "released").
  const ledgerFetch = async (url, init = {}) => {
    const u = new URL(url), body = init.body ? JSON.parse(init.body) : null;
    const ok = (status, b) => ({ status, ok: status < 300, json: async () => b });
    if (u.pathname === "/v1/beacon") return ok(200, { hash: "ab".repeat(32), height: 7 });
    if (u.pathname === "/v1/shychat/chat/tx") { ledger.txs.push(body); return ok(200, { ok: true, height: 9 }); }
    if (u.pathname === "/v1/shychat/chat/submit") {
      ledger.queued.push(body);
      const id = await submissionId(body.data.beacon_block_hash, body.data.submission_nonce);
      const list = ledger.released.get(body.data.scoping_id) || [];
      if (body.op === "submit") list.push({ submission_id: id, payload: JSON.parse(body.data.payload_json), identity_hash: body.data.identity_hash });
      if (body.op === "withdraw") list.splice(list.findIndex((s) => s.submission_id === body.data.old_submission_id), 1);
      ledger.released.set(body.data.scoping_id, list);
      return ok(202, { queued: true });
    }
    const m = /^\/v1\/shychat\/chat\/query\/records\/(.+)$/.exec(u.pathname);
    if (m) {
      const list = ledger.released.get(decodeURIComponent(m[1])) || [];
      return ok(200, { records: JSON.stringify({ submissions: list.map(({ submission_id, payload }) => ({ submission_id, payload })), participants: list.map((s) => ({ identity_hash: s.identity_hash })) }), records_root: "00" });
    }
    return ok(404, { error: "no route " + u.pathname });
  };
  const ledgerApi = withDispatch(ledgerFetch, "shychat", "chat");
  const chat = createTenantChat({ tenant: "shychat", chainId: "testchain", authorityKey: authority.privateKey, sealerSecret: "5a".repeat(32), query, apiBase: "http://ledger.test", fetchImpl: ledgerApi });
  const app = express();
  app.use(express.json());
  const signIn = (req, _res, next) => { req.uid = req.get("x-test-uid") || null; next(); };
  mountMessengerRoutes(app, { chat, uidOf: (req) => req.uid, middleware: [signIn], authorityPubKeyHex: gate.hex, apiBase: "http://ledger.test", fetchImpl: ledgerApi });
  const server = app.listen(0);
  const base = `http://127.0.0.1:${server.address().port}/api/messenger`;

  // The enclave: one enrollment per message, its hash over the account, scope and nonce.
  const enrolls = [];
  const enclaveFetch = (uid) => async (url, init = {}) => {
    if (!url.startsWith("https://gate.test/")) return fetch(url, init);
    const b = JSON.parse(init.body);
    enrolls.push({ uid, ...b });
    assert.match(b.message_nonce, /^[0-9a-f]{64}$/);
    const identity_hash = crypto.createHash("sha256").update(`${uid}\n${b.scope}\n${b.message_nonce}`).digest("hex");
    // As the enclave signs a message's enrollment: bound to that message's own entry id.
    const idv_attestation_sig = crypto.sign(null, crypto.createHash("sha256").update(b.device_pub_key + b.scope + identity_hash + ":entry:" + b.message_nonce).digest(), gate.privateKey).toString("base64");
    return { ok: true, status: 200, json: async () => ({ identity_hash, idv_attestation_sig }) };
  };
  const seen = [];
  const as = (uid) => {
    const f = enclaveFetch(uid);
    const fetchImpl = async (url, init = {}) => { if (String(url).startsWith(base)) seen.push({ url: String(url), headers: init.headers || {} }); return f(url, init); };
    return createMessenger({ tenant: "shychat", ledger: "community", gateBase: "https://gate.test", base,
      getIdToken: async () => "h.p.s", getHeaders: async () => ({ "x-test-uid": uid }), fetchImpl });
  };
  try {
    const alice = as("alice"), bob = as("bob");
    const conv = await alice.createConversation({ title: "Plans" });
    assert.match(conv.id, /^c-[0-9a-f]{32}$/);
    assert.equal(ledger.txs.length, 1);
    assert.equal(ledger.txs[0].type, 1);
    assert.deepEqual(ledger.txs[0].data, { mailbox_id: conv.id, surface_model: "chat" });
    // Bob can't read before joining; joins by invite.
    await assert.rejects(bob.read(conv.id), /No such conversation/);
    const code = await alice.invite(conv.id);
    assert.equal((await bob.join(code)).id, conv.id);
    assert.equal(await bob.titleOf((await bob.listConversations())[0]), "Plans");

    const a1 = await alice.send({ conversationId: conv.id, text: "first", from: "Alice" });
    const a2 = await alice.send({ conversationId: conv.id, text: "second", from: "Alice", keep: true });
    await bob.send({ conversationId: conv.id, text: "hi both", from: "Bob" });
    assert.equal("seedHex" in a1, false);
    const read = await bob.read(conv.id);
    assert.deepEqual(read.map((m) => [m.from, m.text]), [["Alice", "first"], ["Alice", "second"], ["Bob", "hi both"]]);

    // Each message has its own key and identity hash; nothing readable on the ledger.
    const sub = ledger.queued.filter((q) => q.op === "submit");
    assert.equal(new Set(sub.map((q) => q.data.identity_hash)).size, 3);
    assert.equal(new Set(sub.map((q) => q.data.device_pub_key)).size, 3);
    assert.equal(JSON.stringify(ledger.queued).includes("first"), false);
    assert.equal(JSON.stringify(ledger.queued).includes("Alice"), false);
    // The ledger routes carried no sign-in; the account routes did.
    for (const s of seen.filter((s) => s.url.includes("/ledger/"))) assert.equal("x-test-uid" in s.headers, false);
    // The RA's linkage names messages and identity hashes, never an account.
    assert.equal(t.linkage.length, 3);
    assert.deepEqual(t.journal.map((e) => e.kind), ["add", "add", "add"], "each linkage write is journaled");
    assert.equal(JSON.stringify(t.journal).includes(t.linkage[0].identity_hash), false, "the journal names no identity hash");
    assert.equal(JSON.stringify(t.linkage).includes("alice"), false);
    assert.equal(JSON.stringify(t.members).includes("alice"), false);

    // Unsend with the kept key.
    await alice.unsend({ conversationId: conv.id, ...a2 });
    assert.deepEqual((await alice.read(conv.id)).map((m) => m.text), ["first", "hi both"]);
    // Leaving drops the key.
    await bob.leave(conv.id);
    const res = await fetch(`${base}/conversations/${conv.id}/key`, { headers: { "x-test-uid": "bob" } });
    assert.equal(res.status, 404);
  } finally {
    server.close();
  }
});
