import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const { createTenantPolls, openScopeMessage } = require("../adapters/server/tenantPolls.cjs");

test("a tenant poll is signed by the tenant authority over the exact JSON the chain receives", async () => {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ml-dsa-65");
  let url, sent;
  const fetchImpl = async (u, init) => { url = u; sent = init.body; return new Response(JSON.stringify({ ok: true, height: "40" }), { status: 200 }); };
  const polls = createTenantPolls({ tenant: "seda-haqq", chainId: "c1", authorityKey: privateKey, apiBase: "http://ledger", fetchImpl, now: () => 1000 });
  const out = await polls.open({ pollId: "p1", question: "Who?", options: ["A", "B"], durationSeconds: 3600 });
  assert.equal(url, "http://ledger/v1/seda-haqq/voting/tx");
  const tx = JSON.parse(sent);
  assert.equal(tx.type, 1);
  const dataJSON = sent.slice(sent.indexOf(',"data":') + 8, -1);
  assert.deepEqual(JSON.parse(dataJSON), tx.data);
  assert.ok(crypto.verify(null, openScopeMessage("c1", "seda-haqq", "shyvoting", dataJSON), publicKey, Buffer.from(tx.signature, "base64")));
  assert.ok(!crypto.verify(null, openScopeMessage("c1", "bigglom", "shyvoting", dataJSON), publicKey, Buffer.from(tx.signature, "base64")), "bound to the tenant");
  assert.ok(!crypto.verify(null, openScopeMessage("c2", "seda-haqq", "shyvoting", dataJSON), publicKey, Buffer.from(tx.signature, "base64")), "bound to the chain");
  assert.deepEqual(out, { poll_id: "p1", scope: "seda-haqq/voting/p1", start_time: 1015, end_time: 4615, weighted: false, sealed: false, height: "40" });
});

test("bad polls are refused before anything is signed, and a ledger refusal is reported", async () => {
  const { privateKey } = crypto.generateKeyPairSync("ml-dsa-65");
  let calls = 0;
  const polls = createTenantPolls({ tenant: "t", chainId: "c1", authorityKey: privateKey, fetchImpl: async () => { calls++; return new Response(JSON.stringify({ ok: false, error: "nope" }), { status: 422 }); } });
  for (const bad of [{ question: "", options: ["a", "b"] }, { question: "q", options: ["a"] }, { question: "q", options: ["a", "a"] },
    { question: "q", options: ["a", "b"], votingMethod: "borda" }, { question: "q", options: ["a", "b"], votingMethod: "ranked", weighted: true }]) {
    await assert.rejects(polls.open(bad), (e) => e.status === 400);
  }
  assert.equal(calls, 0);
  await assert.rejects(polls.open({ question: "q", options: ["a", "b"] }), (e) => e.status === 422 && e.message === "nope");
});

test("without a duration a poll is open-ended, and close() is signed by the tenant authority", async () => {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ml-dsa-65");
  const sent = [];
  const fetchImpl = async (u, init) => {
    if (!init.method) return new Response(JSON.stringify({ poll_id: "p2", status: "open" }), { status: 200 });
    sent.push(init.body); return new Response(JSON.stringify({ ok: true, height: "41" }), { status: 200 });
  };
  const polls = createTenantPolls({ tenant: "seda-haqq", chainId: "c1", authorityKey: privateKey, apiBase: "http://ledger", fetchImpl, now: () => 1000 });
  const out = await polls.open({ pollId: "p2", question: "Who?", options: ["A", "B"] });
  assert.equal(out.end_time, 0);
  assert.equal(JSON.parse(sent[0]).data.end_time, 0);
  await assert.rejects(polls.open({ question: "q", options: ["a", "b"], durationSeconds: -5 }), (e) => e.status === 400);
  assert.deepEqual(await polls.close("p2"), { poll_id: "p2", height: "41" });
  const tx = JSON.parse(sent[1]);
  assert.equal(tx.type, 3);
  const dataJSON = sent[1].slice(sent[1].indexOf(',"data":') + 8, -1);
  assert.deepEqual(JSON.parse(dataJSON), { scoping_id: "p2", closing_height: 0, round: 0 });
  assert.ok(crypto.verify(null, openScopeMessage("c1", "seda-haqq", "shyvoting", dataJSON), publicKey, Buffer.from(tx.signature, "base64")));
  await assert.rejects(polls.close("bad id!"), (e) => e.status === 400);
});

test("pause comes before delete: a running poll's delete is refused as not_paused", async () => {
  const { privateKey } = crypto.generateKeyPairSync("ml-dsa-65");
  const polls = createTenantPolls({ tenant: "t", chainId: "c1", authorityKey: privateKey,
    fetchImpl: async () => new Response(JSON.stringify({ ok: false, error: "tx validation failed: pause the poll before deleting it" }), { status: 422 }) });
  await assert.rejects(polls.delete("p1"), (e) => e.status === 409 && e.code === "not_paused" && /Pause the poll/.test(e.message));
});

test("a pause or resume signs the poll's lifecycle round, so it can't be replayed", async () => {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ml-dsa-65");
  const sent = [], read = [];
  let round = 4;
  const fetchImpl = async (u, init) => {
    if (!init.method) { read.push(u); return new Response(JSON.stringify({ poll_id: "p3", lifecycle_round: round }), { status: 200 }); }
    sent.push(init.body); round++; return new Response(JSON.stringify({ ok: true, height: "50" }), { status: 200 });
  };
  const polls = createTenantPolls({ tenant: "seda-haqq", chainId: "c1", authorityKey: privateKey, apiBase: "http://ledger", fetchImpl, now: () => 1000 });
  await polls.close("p3");
  await polls.reopen("p3");
  assert.equal(read[0], "http://ledger/v1/seda-haqq/voting/query/poll/p3");
  const data = sent.map((b) => b.slice(b.indexOf(',"data":') + 8, -1));
  assert.deepEqual(JSON.parse(data[0]), { scoping_id: "p3", closing_height: 0, round: 4 });
  assert.deepEqual(JSON.parse(data[1]), { scoping_id: "p3", end_time: 0, round: 5 });
  for (let i = 0; i < 2; i++) assert.ok(crypto.verify(null, openScopeMessage("c1", "seda-haqq", "shyvoting", data[i]), publicKey, Buffer.from(JSON.parse(sent[i]).signature, "base64")));
  const missing = createTenantPolls({ tenant: "t", chainId: "c1", authorityKey: privateKey, fetchImpl: async () => new Response("{}", { status: 404 }) });
  await assert.rejects(missing.close("nope"), (e) => e.status === 404 && e.code === "not_found");
});
