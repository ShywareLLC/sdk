import test from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { createRequire } from "node:module";
const require = createRequire(import.meta.url);
const { createOrgRoles, memberRef } = require("../adapters/server/orgRoles.cjs");
const { createOrgKeys: serverOrgKeys } = require("../adapters/server/orgKeys.cjs");
const { createOrgKeys, openWrap } = await import("../clients/utilities/orgKeys.js");
const { sealMail, openMail } = await import("../clients/utilities/mailClient.js");

function sqlite() {
  const d = new DatabaseSync(":memory:");
  return { query: async (text, params = []) => {
    const st = d.prepare(text.replace(/\$(\d+)/g, "?$1"));
    return /^\s*(SELECT|UPDATE.*RETURNING|INSERT.*RETURNING)/is.test(text) ? { rows: st.all(...params) } : (st.run(...params), { rows: [] });
  } };
}
// A fetch that calls the server module directly as `uid`.
function as(uid, keys) {
  const routes = [
    ["GET", /^\/(\w+)\/address$/, (m) => keys.address(m[1])],
    ["POST", /^\/(\w+)\/member-key$/, (m, b) => keys.registerMemberKey(uid, m[1], b)],
    ["GET", /^\/(\w+)\/keys$/, (m) => keys.keysFor(uid, m[1])],
    ["POST", /^\/(\w+)\/keys$/, (m, b) => keys.publishVersion(uid, m[1], b)],
    ["POST", /^\/(\w+)\/keys\/wraps$/, (m, b) => keys.addWraps(uid, m[1], b)],
  ];
  return async (url, init = {}) => {
    const path = url.replace(/^\/api\/orgs/, "");
    for (const [method, re, fn] of routes) {
      const m = path.match(re);
      if (m && method === (init.method || "GET")) {
        try { return new Response(JSON.stringify(await fn(m, init.body ? JSON.parse(init.body) : {})), { status: 200 }); }
        catch (e) { return new Response(JSON.stringify({ error: e.message, code: e.code }), { status: e.status || 500 }); }
      }
    }
    return new Response("{}", { status: 404 });
  };
}
const key = (c) => c.repeat(64);

test("org keys: made on a member's device, wrapped per member, rekeyed when someone leaves", async () => {
  const db = sqlite();
  const orgs = createOrgRoles({ db, tenant: "shylots-yard" });
  const keys = serverOrgKeys({ db, tenant: "shylots-yard", orgs });
  const o = await orgs.createOrg("alice", { name: "Harbor Surplus", preset: "lots" });
  const inv = await orgs.createInvite("alice", o.org_id, { role: "seller" });
  await orgs.acceptInvite("bob", inv.token);
  const inv2 = await orgs.createInvite("alice", o.org_id, {});
  await orgs.acceptInvite("carol", inv2.token);
  const client = (uid) => createOrgKeys({ fetchImpl: as(uid, keys) });

  await assert.rejects(client("x").address(o.org_id), /no recipient key yet/);
  const a1 = await client("alice").open(o.org_id, key("a"));
  assert.equal(a1.current.version, 1);
  const addr = await client("carol").address(o.org_id);
  assert.equal(addr.address, a1.current.address);

  // Bob registers; until a holder wraps for him he holds nothing.
  const b0 = await client("bob").open(o.org_id, key("b"));
  assert.equal(b0.current, null);
  await client("alice").open(o.org_id, key("a"));
  const b1 = await client("bob").open(o.org_id, key("b"));
  assert.equal(b1.current.address, addr.address);

  // Carol is a plain member: her role doesn't hold the key, so nobody may wrap for her.
  const c1 = await client("carol").open(o.org_id, key("c"));
  assert.equal(c1.current, null);
  assert.equal(c1.holds, false);

  // A sealed message to the org opens with Bob's copy.
  const sealed = await sealMail(addr.kem_pub, "t/x", { text: "bid 100" });
  assert.equal((await openMail(b1.current.keys, "t/x", sealed)).text, "bid 100");

  // The server's rows hold only public keys and wraps: no seed opens without a member's key.
  const rows = (await db.query("SELECT wrap FROM shy_org_key_wraps")).rows;
  assert.equal(rows.length, 2);
  const { recipientKeys } = await import("../clients/utilities/sealedVaultClient.js");
  for (const r of rows) await assert.rejects(openWrap(await recipientKeys(key("c")), c1.state.scope, 1, r.wrap), /not sealed to this member/);

  // Bob leaves: Alice's next open rekeys; Bob's wraps are gone, v1 stays readable to Alice.
  await orgs.removeMember("alice", o.org_id, memberRef("shylots-yard", o.org_id, "bob"));
  const a2 = await client("alice").open(o.org_id, key("a"));
  assert.equal(a2.current.version, 2);
  assert.ok(a2.versions.has(1));
  assert.notEqual(a2.current.address, addr.address);
  const bobRows = (await db.query("SELECT count(*) AS n FROM shy_org_key_wraps WHERE member_id = $1", [memberRef("shylots-yard", o.org_id, "bob")])).rows[0].n;
  assert.equal(Number(bobRows), 0);
  assert.equal((await client("carol").address(o.org_id)).version, 2);
});
