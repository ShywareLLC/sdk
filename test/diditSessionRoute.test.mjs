import { test } from "node:test";
import assert from "node:assert/strict";
import { diditSessionRoute } from "../clients/utilities/diditDevice.js";

test("posts the commitment to the SDK's session route with the sign-in", async () => {
  const calls = [];
  const open = diditSessionRoute({ base: "https://x.test/api/", getHeaders: async () => ({ Authorization: "Bearer t" }),
    fetchImpl: async (url, init) => { calls.push({ url, init }); return new Response(JSON.stringify({ sessionId: "s", url: "https://didit/x", userId: "u" }), { status: 200 }); } });
  assert.deepEqual(await open({ commitmentHex: "ab" }), { sessionId: "s", url: "https://didit/x", userId: "u" });
  assert.equal(calls[0].url, "https://x.test/api/identity/didit-session");
  assert.equal(calls[0].init.headers.Authorization, "Bearer t");
  assert.deepEqual(JSON.parse(calls[0].init.body), { deviceCommitment: "ab", platform: "web" });
});

test("a refusal carries the server's message", async () => {
  const open = diditSessionRoute({ fetchImpl: async () => new Response(JSON.stringify({ error: "nope" }), { status: 403 }) });
  await assert.rejects(open({ commitmentHex: "ab" }), /nope/);
});
