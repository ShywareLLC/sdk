import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { createRequire } from "node:module";
import { nodeKey, verifies, mldsaKey } from "./_mldsa.mjs";
import { segmentHash, segmentRoot, recordHash, appendMessage, createRecordSigner, verifyRecords, verifySegments, createCamClient } from "../clients/utilities/shycam.js";
import { keyFromSeed } from "../clients/utilities/mldsa.js";

const require = createRequire(import.meta.url);
const { createTenantCam } = require("../adapters/server/tenantCam.cjs");
const { mountTwoListRoutes } = require("../adapters/server/twoListRoutes.cjs");
const { openScopeMessage } = require("../adapters/server/tenantPolls.cjs");

const h32 = (s) => crypto.createHash("sha256").update(s).digest("hex");

test("vectors match the core (domain/state/shycam vector_test.go)", async () => {
  assert.equal(await segmentRoot(["seg0", "seg1", "seg2"].map(h32)), "088d3db8feee649c71275480c86b44f12eb4a34d8a5564135b32cc6613c851c1");
  assert.equal(await recordHash({ channel_id: "live", stream_id: h32("stream-1"), seq: 1, prev: h32("p"), root: h32("r"), first: 3, count: 2, start_ms: 1000, end_ms: 7000, final: true, recorded_at: 99 }),
    "75dac427d187ea2de7e7cebdf7c0ebf3f3d7b03cfc010db9ecf00035bf39d9c2");
  assert.equal(await recordHash({ channel_id: "live", stream_id: h32("stream-1"), seq: 0, root: h32("r"), first: 0, count: 1, start_ms: 0, end_ms: 0 }),
    "817cb9058e59eae123bf8a8e04b468d395bd2d0fa4c3704d5e6726534d2aca25");
  assert.equal(new TextDecoder().decode(await appendMessage("chain-x", "pass", `{"channel_id":"live", "seq":0}`)),
    "shycam-append-v1:chain-x:pass:ce8145c71e72fbed1258eeab0be981cd99875a0f1bb152e788656f3b4c142564");
  assert.equal(await segmentHash(new TextEncoder().encode("seg0")), h32("seg0"));
});

test("a creator stream's records chain, verify, and catch a cut or a swap", async () => {
  const key = await keyFromSeed("07".repeat(32));
  const streamId = h32("s1");
  const signer = createRecordSigner({ chainId: "c1", tenant: "pass", channelId: "live", streamId, key });
  const segs = Array.from({ length: 7 }, (_, i) => h32("segment " + i));
  const a = await signer.next({ segmentHashes: segs.slice(0, 4), startMs: 0, endMs: 24000 });
  assert.equal(a.tx.data.key, key.publicKeyHex, "the first record carries the stream's key");
  assert.ok(verifies(key.publicKeyHex, await appendMessage("c1", "pass", JSON.stringify(a.tx.data)), Buffer.from(a.tx.signature, "base64")));
  await assert.rejects(signer.next({ segmentHashes: segs.slice(4), startMs: 23000, endMs: 30000 }), /starts no earlier/);
  const b = await signer.next({ segmentHashes: segs.slice(4), startMs: 24000, endMs: 42000, final: true });
  assert.equal(b.tx.data.prev, a.hash);
  assert.equal(b.tx.data.key, undefined);
  await assert.rejects(signer.next({ segmentHashes: segs.slice(0, 1), startMs: 42000, endMs: 43000 }), /ended/);

  // The ledger's view of those records.
  const records = [
    { ...a.tx.data, first: 0, recorded_at: 5, hash: a.hash },
    { ...b.tx.data, first: 4, recorded_at: 9, hash: b.hash },
  ].map(({ key: _k, kind: _kind, ...r }) => r);
  const v = await verifyRecords(records);
  assert.equal(v.ok, true);
  assert.equal(v.segments, 7);
  assert.equal(v.final, true);
  assert.deepEqual(await verifySegments(records, segs), { ok: true, checked: 2 });
  const cut = [...segs.slice(0, 2), ...segs.slice(3)];
  assert.equal((await verifySegments(records, cut)).ok, false, "a cut segment");
  const swapped = [...segs];
  [swapped[5], swapped[6]] = [swapped[6], swapped[5]];
  assert.deepEqual(await verifySegments(records, swapped), { ok: false, checked: 1, mismatch: 1 });
  assert.equal((await verifyRecords([records[1]])).ok, false, "records must start at seq 0 or follow a trusted one");
  assert.equal((await verifyRecords([records[0], { ...records[1], prev: h32("x") }])).ok, false);
  assert.deepEqual((await verifyRecords(records, { gapMs: 0 })).gaps, []);
});

test("tenantCam: the authority opens channels, a provider key appends records", async () => {
  const authority = nodeKey(), provider = nodeKey();
  const sent = [];
  const fetchImpl = async (url, init) => {
    sent.push({ url, body: init?.body });
    if (url.includes("/query/stream/")) return new Response(JSON.stringify({ error: "unknown stream" }), { status: 404 });
    return new Response(JSON.stringify({ ok: true }), { status: 200 });
  };
  const cam = createTenantCam({ tenant: "pass", chainId: "c1", authorityKey: authority.privateKey, fetchImpl });
  await assert.rejects(cam.openChannel({ channelId: "mux", name: "Mux", source: "provider" }), /names its key/);
  await cam.openChannel({ channelId: "mux", name: "Mux delivered", source: "provider", providerKeyHex: provider.hex });
  const open = JSON.parse(sent.at(-1).body);
  assert.equal(open.type, 1);
  const dataJSON = sent.at(-1).body.match(/"data":(\{.*\})\}$/)[1];
  assert.ok(verifies(authority.hex, openScopeMessage("c1", "pass", "shycam", dataJSON), open.signature));

  const stream = await cam.provider({ channelId: "mux", providerKey: provider.privateKey }).stream({ kind: "upload" });
  await stream.append({ segmentHashes: [h32("a"), h32("b")], startMs: 0, endMs: 12000, final: true });
  const rec = JSON.parse(sent.at(-1).body);
  assert.match(sent.at(-1).url, /\/v1\/pass\/cam\/tx$/);
  assert.equal(rec.type, 3);
  assert.equal(rec.data.kind, "upload");
  assert.equal(rec.data.key, undefined, "a provider's records carry no key (the channel names it)");
  assert.ok(verifies(provider.hex, await appendMessage("c1", "pass", JSON.stringify(rec.data)), rec.signature));
});

test("twoListRoutes cam: registrations only submit, records pass through, reads relay", async () => {
  const routes = {};
  const app = { get: (p, ...h) => { routes["GET " + p] = h.at(-1); }, post: (p, ...h) => { routes["POST " + p] = h.at(-1); } };
  const calls = [];
  const fetchImpl = async (url, init) => { calls.push({ url, init }); return new Response(JSON.stringify({ ok: true }), { status: 200 }); };
  mountTwoListRoutes(app, { tenant: "pass", core: "cam", prefix: "/api/cam", scopes: ["live"], authorityPubKeyHex: nodeKey().hex, fetchImpl });
  const call = async (key, req) => {
    let status = 200, body;
    const res = { status(s) { status = s; return this; }, json(b) { body = b; return this; } };
    await routes[key]({ params: {}, body: {}, ...req }, res);
    return { status, body };
  };
  assert.equal((await call("POST /api/cam/submit", { body: { op: "withdraw", data: {} } })).status, 400, "a registration is never withdrawn");
  assert.equal((await call("POST /api/cam/append", { body: { type: 3, signature: "x", data: { channel_id: "other" } } })).status, 400, "an unserved channel");
  await call("POST /api/cam/append", { body: { type: 3, signature: "x", data: { channel_id: "live", seq: 0 } } });
  assert.match(calls.at(-1).url, /\/v1\/pass\/cam\/tx$/);
  await call("GET /api/cam/segments/:channelId/:streamId", { params: { channelId: "live", streamId: h32("s") } });
  assert.match(calls.at(-1).url, new RegExp(`/v1/pass/cam/query/segments/live/${h32("s")}/0$`));
  await call("GET /api/cam/stream/:channelId/:streamId", { params: { channelId: "live", streamId: h32("s") } });
  assert.match(calls.at(-1).url, /\/query\/stream\/live\//);
});

test("createCamClient registers a stream with a key enrolled for that stream alone", async () => {
  const gate = nodeKey();
  let enrolled;
  const posts = [];
  const fetchImpl = async (url, init) => {
    if (url.endsWith("/beacon")) return new Response(JSON.stringify({ hash: h32("block"), height: 7 }), { status: 200 });
    posts.push({ url, body: JSON.parse(init.body) });
    return new Response(JSON.stringify({ queued: true }), { status: 202 });
  };
  const seeds = new Map();
  const streamKey = async ({ channelId, streamNonce }) => {
    const k = `${channelId}:${streamNonce}`;
    if (!seeds.has(k)) seeds.set(k, h32("seed:" + k));
    return seeds.get(k);
  };
  const client = createCamClient({ tenant: "pass", chainId: "c1", fetchImpl, streamKey, enroll: async (req) => {
    enrolled = req;
    const identity = h32("creator:" + req.streamNonce);
    const sig = crypto.sign(null, crypto.createHash("sha256").update(req.devicePubHex + req.scope + identity).digest(), gate.privateKey).toString("base64");
    return { identity_hash: identity, idv_attestation_sig: sig };
  } });
  const { streamId, streamNonce, ...rest } = await client.register({ channelId: "live" });
  assert.equal(rest.seedHex, undefined, "no seed leaves register: the key is re-derived");
  assert.match(streamNonce, /^[0-9a-f]{64}$/);
  const seedHex = await streamKey({ channelId: "live", streamNonce });
  assert.equal(enrolled.scope, "pass/cam/live");
  assert.match(enrolled.streamNonce, /^[0-9a-f]{64}$/);
  const env = posts.at(-1).body;
  assert.equal(env.op, "submit");
  const payload = JSON.parse(env.data.payload_json);
  const key = await keyFromSeed(seedHex);
  assert.equal(payload.stream_key, h32(Buffer.from(key.publicKeyHex, "hex")), "the registered key is the enrolled device key");
  assert.equal(payload.kind, "live");
  assert.match(streamId, /^[0-9a-f]{64}$/);
  assert.ok(mldsaKey.PUB_HEX.test(env.data.device_pub_key));
  assert.equal(enrolled.streamNonce, streamNonce, "the nonce kept is the one enrolled");
  await assert.rejects(createCamClient({ tenant: "pass", chainId: "c1", fetchImpl, enroll: async () => ({}) }).register({ channelId: "live" }), /streamKey/);
});

test("ownerTag adapter: asks the enclave with the account's own token, compares in constant time", async () => {
  const { createOwnerTags } = require("../adapters/server/ownerTag.cjs");
  const seen = [];
  const tags = createOwnerTags({ gateBase: "https://gate.example/", ledger: "community", tenant: "pass", purpose: "media",
    fetchImpl: async (url, init) => { seen.push({ url, body: JSON.parse(init.body) });
      return init.body.includes('"id_token":"good"') ? new Response(JSON.stringify({ tag: h32("t") }), { status: 200 })
        : new Response(JSON.stringify({ error: "Invalid ID token" }), { status: 403 }); } });
  assert.equal(await tags.tagFor("good"), h32("t"));
  assert.equal(seen[0].url, "https://gate.example/owner/tag");
  assert.deepEqual(seen[0].body, { ledger: "community", tenant: "pass", purpose: "media", id_token: "good" });
  await assert.rejects(tags.tagFor("bad"), (e) => e.status === 401);
  await assert.rejects(tags.tagFor(""), (e) => e.status === 401);
  assert.ok(tags.matches(h32("t"), h32("t")));
  assert.ok(!tags.matches(h32("t"), h32("u")));
  assert.ok(!tags.matches(h32("t"), undefined));
});
