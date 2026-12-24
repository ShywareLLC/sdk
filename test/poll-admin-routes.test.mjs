import test from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const { mountPollAdminRoutes } = require("../adapters/server/pollAdminRoutes.cjs");
const { TenantPollError } = require("../adapters/server/tenantPolls.cjs");

// A stand-in for express: records routes, runs a request through them.
function fakeApp() {
  const routes = {};
  const add = (method) => (path, ...handlers) => { routes[`${method} ${path}`] = handlers; };
  return {
    routes, post: add("POST"), delete: add("DELETE"),
    async call(method, path, { uid, body } = {}) {
      const key = Object.keys(routes).find((k) => {
        const [m, p] = k.split(" ");
        return m === method && new RegExp("^" + p.replace(/:[^/]+/g, "([^/]+)") + "$").test(path);
      });
      if (!key) return { status: 404 };
      const [, pattern] = key.split(" ");
      const names = [...pattern.matchAll(/:([^/]+)/g)].map((m) => m[1]);
      const values = path.match(new RegExp("^" + pattern.replace(/:[^/]+/g, "([^/]+)") + "$")).slice(1);
      const req = { uid, body, params: Object.fromEntries(names.map((n, i) => [n, values[i]])) };
      const res = { statusCode: 200, headers: {}, set(k, v) { this.headers[k] = v; return this; },
        status(c) { this.statusCode = c; return this; }, json(b) { this.body = b; this.done = true; return this; } };
      for (const h of routes[key]) {
        let next = false;
        await h(req, res, () => { next = true; });
        if (res.done || !next) break;
      }
      return { status: res.statusCode, body: res.body };
    },
  };
}

const calls = [];
const polls = {
  open: async (o) => { calls.push(["open", o]); return { poll_id: "p1" }; },
  close: async (id) => { calls.push(["pause", id]); return { poll_id: id }; },
  reopen: async (id, o) => { calls.push(["resume", id, o]); return { poll_id: id }; },
  delete: async (id) => { if (id === "running") throw new TenantPollError(409, "Pause the poll before deleting it", "not_paused"); calls.push(["delete", id]); return { deleted: true }; },
};

test("only the named administrators act; a missing setting closes administration", async () => {
  const app = fakeApp();
  mountPollAdminRoutes(app, { polls, admins: ["admin-1"] });
  assert.equal((await app.call("POST", "/api/vote/polls/p1/pause", { uid: "someone" })).status, 403);
  assert.equal((await app.call("POST", "/api/vote/polls/p1/pause", { uid: "admin-1" })).status, 200);
  const none = fakeApp();
  mountPollAdminRoutes(none, { polls, admins: [] });
  const r = await none.call("POST", "/api/vote/polls/p1/pause", { uid: "admin-1" });
  assert.equal(r.status, 503);
  assert.equal(r.body.code, "not_configured");
});

test("open, pause, resume and delete reach the signer; a running poll's delete keeps its code", async () => {
  calls.length = 0;
  const app = fakeApp();
  mountPollAdminRoutes(app, { polls, admins: ["a"] });
  assert.equal((await app.call("POST", "/api/vote/polls", { uid: "a", body: { question: "q", options: ["x", "y"] } })).status, 201);
  await app.call("POST", "/api/vote/polls/p1/close", { uid: "a" });
  await app.call("POST", "/api/vote/polls/p1/resume", { uid: "a", body: { duration_seconds: 60 } });
  assert.equal((await app.call("DELETE", "/api/vote/polls/p1", { uid: "a" })).status, 200);
  const refused = await app.call("DELETE", "/api/vote/polls/running", { uid: "a" });
  assert.deepEqual([refused.status, refused.body.code], [409, "not_paused"]);
  assert.deepEqual(calls.map((c) => c[0]), ["open", "pause", "resume", "delete"]);
  assert.deepEqual(calls[2][2], { durationSeconds: 60 });
});

test("a signer with pause/resume names (Thumbprint's) and no open mounts no create route", async () => {
  const app = fakeApp();
  mountPollAdminRoutes(app, { prefix: "/api/shyvoting/polls", admins: ["a"], polls: {
    pause: async (id) => ({ id }), resume: async (id) => ({ id }), delete: async () => { throw new Error("boom"); } },
    logger: { error() {} } });
  assert.equal(app.routes["POST /api/shyvoting/polls"], undefined);
  assert.equal((await app.call("POST", "/api/shyvoting/polls/p/pause", { uid: "a" })).status, 200);
  assert.equal((await app.call("DELETE", "/api/shyvoting/polls/p", { uid: "a" })).status, 503, "an unexpected error says unavailable, nothing more");
});
